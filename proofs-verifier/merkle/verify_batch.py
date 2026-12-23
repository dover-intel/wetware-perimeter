#!/usr/bin/env python3
"""Independent offline verifier for Wetware Clean-Room Evaluation Packs and Canary Slices.

Checks:
  1. Signed `MANIFEST.json` Ed25519 signature, `key_id`, and `receipt_sha256`
  2. Clean-room Zero-PII / Zero-Biometric / EU AI Act Art. 5(1)(f) screen on
     manifest AND every single JSONL record
  3. Exact SHA-256 digest & byte-length check of every manifest artifact
  4. Independent Merkle root recomputation (full batch + per-domain)
  5. Nutrition Card reconciliation against actual JSONL records (counts,
     regime balance, vertical counts, Merkle roots)
  6. For public canary slices: cryptographic Merkle inclusion proof verification
     of every canary row against the full commercial batch Merkle root
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

PIPELINE_DIR = Path(__file__).resolve().parent
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

from canonical import canonical_json_bytes, sha256_file
from crypto import verify_flat_envelope
from merkle import MerkleTree, verify_inclusion_proof
from pii_screen import screen_record
from schemas import DOMAINS, validate_eval_record


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path.name}:{line_no} invalid JSON: {exc}") from exc
    return records


def verify_pack_dir(
    pack_dir: Path,
    public_key_path: Path | None = None,
) -> dict[str, Any]:
    """Verify a commercial batch directory or public canary directory end-to-end."""
    errors: list[str] = []
    checks: dict[str, Any] = {}

    manifest_path = pack_dir / "MANIFEST.json"
    if not manifest_path.exists():
        return {"verified": False, "errors": [f"Missing MANIFEST.json in {pack_dir}"], "checks": {}}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    pub_key = public_key_path or (pack_dir / "public_key.pem")
    if not pub_key.exists():
        return {"verified": False, "errors": [f"Missing public key at {pub_key}"], "checks": {}}

    # 1. Verify signed manifest envelope
    sig_ok, sig_errs = verify_flat_envelope(manifest, pub_key)
    checks["manifest_signature_valid"] = sig_ok
    if not sig_ok:
        errors.extend(f"manifest: {e}" for e in sig_errs)

    # 2. Screen manifest itself for PII / Art. 5(1)(f)
    m_screen = screen_record(manifest)
    checks["manifest_cleanroom_passed"] = m_screen.passed
    if not m_screen.passed:
        errors.append(f"manifest clean-room failure: {m_screen.to_dict()}")

    outcome = manifest.get("outcome", {})
    pack_tier = outcome.get("pack_tier")
    checks["pack_tier"] = pack_tier

    # 3. Verify SHA-256 and byte length of every listed artifact
    artifact_ok = True
    manifest_artifacts = manifest.get("artifacts", outcome.get("artifacts", []))
    if not manifest_artifacts:
        errors.append("Manifest contains no artifact entries")
        artifact_ok = False
    for art in manifest_artifacts:
        art_path = pack_dir / art["name"]
        if not art_path.exists():
            errors.append(f"Missing artifact file: {art['name']}")
            artifact_ok = False
            continue
        actual_bytes = art_path.stat().st_size
        actual_sha = sha256_file(str(art_path))
        if actual_bytes != art["bytes"]:
            errors.append(f"Size mismatch for {art['name']}: expected {art['bytes']}, got {actual_bytes}")
            artifact_ok = False
        if actual_sha != art["sha256"]:
            errors.append(f"SHA-256 mismatch for {art['name']}: expected {art['sha256']}, got {actual_sha}")
            artifact_ok = False
    checks["artifacts_sha256_verified"] = artifact_ok

    expected_merkle_root = manifest.get("merkle_root", outcome.get("merkle_root"))
    expected_card_sha = manifest.get("nutrition_card_sha256")
    actual_card_sha = sha256_file(str(pack_dir / "nutrition_card.json"))
    if expected_card_sha and expected_card_sha != actual_card_sha:
        errors.append("Manifest nutrition_card_sha256 mismatch")

    # 4. Load JSONL records, run schema + clean-room gate, and recompute Merkle roots
    if pack_tier == "commercial_full":
        records_by_domain: dict[str, list[dict[str, Any]]] = {}
        all_records: list[dict[str, Any]] = []
        for domain in DOMAINS:
            recs = _read_jsonl(pack_dir / f"{domain}.jsonl")
            records_by_domain[domain] = recs
            all_records.extend(recs)

        schema_failures = 0
        pii_failures = 0
        for rec in all_records:
            if validate_eval_record(rec):
                schema_failures += 1
            if not screen_record(rec).passed:
                pii_failures += 1

        checks["records_verified"] = len(all_records)
        checks["schema_failures"] = schema_failures
        checks["cleanroom_pii_failures"] = pii_failures
        if schema_failures:
            errors.append(f"{schema_failures} record(s) failed schema validation")
        if pii_failures:
            errors.append(f"{pii_failures} record(s) failed Zero-PII / Art. 5(1)(f) gate")
        if len(all_records) != manifest.get("record_count"):
            errors.append(
                f"Record count mismatch: manifest={manifest.get('record_count')}, actual={len(all_records)}"
            )

        recomputed_full = MerkleTree.from_records(all_records).root_hex
        checks["merkle_root_match"] = recomputed_full == expected_merkle_root
        if not checks["merkle_root_match"]:
            errors.append(
                f"Full Merkle root mismatch: manifest={expected_merkle_root}, actual={recomputed_full}"
            )

        domain_roots_ok = True
        for domain in DOMAINS:
            dom_root = MerkleTree.from_records(records_by_domain[domain]).root_hex
            if dom_root != outcome.get("domain_merkle_roots", {}).get(domain):
                errors.append(f"Domain Merkle root mismatch for {domain}")
                domain_roots_ok = False
        checks["domain_merkle_roots_match"] = domain_roots_ok

        # 5. Reconcile nutrition_card.json directly against JSONL files
        card = json.loads((pack_dir / "nutrition_card.json").read_text(encoding="utf-8"))
        card_ok = True
        if card["totals"]["total_records"] != len(all_records):
            errors.append("Nutrition card total_records mismatch")
            card_ok = False
        if card["cryptographic_commitments"]["full_batch"]["merkle_root"] != recomputed_full:
            errors.append("Nutrition card full_batch.merkle_root mismatch")
            card_ok = False

        actual_verticals = dict(sorted(Counter(r["vertical"] for r in all_records).items()))
        if card["vertical_distribution"] != actual_verticals:
            errors.append("Nutrition card vertical_distribution mismatch")
            card_ok = False

        for domain in DOMAINS:
            actual_regimes = dict(
                sorted(Counter(r["ground_truth"]["regime_label"] for r in records_by_domain[domain]).items())
            )
            if card["domains"][domain]["regime_distribution"] != actual_regimes:
                errors.append(f"Nutrition card regime_distribution mismatch for {domain}")
                card_ok = False
            if card["domains"][domain]["record_count"] != len(records_by_domain[domain]):
                errors.append(f"Nutrition card record_count mismatch for {domain}")
                card_ok = False
        checks["nutrition_card_reconciled"] = card_ok

    elif pack_tier == "public_canary_slice":
        canary_all = _read_jsonl(pack_dir / "canary_all.jsonl")
        canary_by_domain_sum: list[dict[str, Any]] = []
        for domain in DOMAINS:
            canary_by_domain_sum.extend(_read_jsonl(pack_dir / f"canary_{domain}.jsonl"))

        if len(canary_all) != len(canary_by_domain_sum):
            errors.append("canary_all.jsonl count does not match sum of per-domain canary JSONLs")

        schema_failures = 0
        pii_failures = 0
        for rec in canary_all:
            if validate_eval_record(rec):
                schema_failures += 1
            if not screen_record(rec).passed:
                pii_failures += 1

        checks["records_verified"] = len(canary_all)
        checks["schema_failures"] = schema_failures
        checks["cleanroom_pii_failures"] = pii_failures
        if schema_failures:
            errors.append(f"{schema_failures} canary record(s) failed schema validation")
        if pii_failures:
            errors.append(f"{pii_failures} canary record(s) failed Zero-PII / Art. 5(1)(f) gate")

        recomputed_canary = MerkleTree.from_records(canary_all).root_hex
        checks["merkle_root_match"] = recomputed_canary == expected_merkle_root
        if not checks["merkle_root_match"]:
            errors.append(
                f"Canary Merkle root mismatch: manifest={expected_merkle_root}, actual={recomputed_canary}"
            )

        # Verify Merkle inclusion proofs linking every canary row to the full commercial batch root
        proofs_doc = json.loads((pack_dir / "CANARY_PROOFS.json").read_text(encoding="utf-8"))
        expected_full_root = outcome.get("full_batch_merkle_root")
        if proofs_doc.get("full_batch_merkle_root") != expected_full_root:
            errors.append("CANARY_PROOFS.json full_batch_merkle_root mismatches manifest")

        by_id = {r["record_id"]: r for r in canary_all}
        proof_entries = proofs_doc.get("proofs", [])
        if len(proof_entries) != len(canary_all):
            errors.append("Proof entry count does not match canary record count")

        proofs_passed = 0
        for item in proof_entries:
            rec = by_id.get(item["record_id"])
            if rec is None:
                errors.append(f"Proof references unknown canary record_id {item['record_id']}")
                continue
            ok = verify_inclusion_proof(canonical_json_bytes(rec), item["proof"], expected_full_root)
            if ok:
                proofs_passed += 1
            else:
                errors.append(f"Merkle inclusion proof failed for {item['record_id']}")
        checks["merkle_inclusion_proofs_verified"] = proofs_passed == len(canary_all)
        checks["merkle_inclusion_proofs_passed"] = proofs_passed

        # Reconcile canary root inside nutrition_card.json
        card = json.loads((pack_dir / "nutrition_card.json").read_text(encoding="utf-8"))
        card_ok = (
            card["cryptographic_commitments"]["canary_slice"]["merkle_root"] == recomputed_canary
            and card["cryptographic_commitments"]["full_batch"]["merkle_root"] == expected_full_root
            and card["public_canary_slice"]["record_count"] == len(canary_all)
        )
        if not card_ok:
            errors.append("Canary nutrition_card.json reconciliation mismatch")
        checks["nutrition_card_reconciled"] = card_ok
    else:
        errors.append(f"Unrecognized pack_tier: {pack_tier!r}")

    return {
        "verified": len(errors) == 0,
        "pack_dir": pack_dir.resolve().name,
        "run_id": manifest.get("run_id"),
        "receipt_sha256": manifest.get("receipt_sha256"),
        "key_id": manifest.get("signature", {}).get("key_id"),
        "checks": checks,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Wetware Clean-Room Pack or Canary Slice")
    parser.add_argument("pack_dir", type=Path, help="Path to commercial/ or canary/ directory")
    parser.add_argument("--public-key", type=Path, default=None, help="Pinned Ed25519 public key PEM")
    parser.add_argument("--report-out", type=Path, default=None, help="Optional JSON verification report output")
    args = parser.parse_args(argv)

    report = verify_pack_dir(args.pack_dir, public_key_path=args.public_key)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.report_out is not None:
        args.report_out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
