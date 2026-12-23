#!/usr/bin/env python3
"""Append-only Hash-Chained Ed25519-Signed Commit-Reveal Ledger CLI.

Proves empirically that Wetware's fatigue, saturation, and drift predictions
were locked before outcome windows closed without disclosing Wetware's
proprietary scoring formulas, feature weights, or calibration logic.

Cryptographic invariants enforced on every entry:
  1. Strict monotonic sequence (`seq = 1, 2, ...`)
  2. Append-only SHA-256 hash chaining (`prev_hash` == prior `entry_hash`; genesis = 64*'0')
  3. Ed25519 signature over canonical entry bytes with pinned `key_id`
  4. Temporal soundness: `commit.timestamp_utc < commit.window_close_utc <= reveal.timestamp_utc`
  5. Cryptographic binding: `SHA-256(canonical(revealed_prediction)) == commit.commitment_hash`
     with a 32-byte random/derived blinding nonce preventing pre-reveal dictionary attacks
  6. Zero-PII & EU AI Act Art. 5(1)(f) clean-room enforcement on every ledger record
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import secrets
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

COMMIT_REVEAL_DIR = Path(__file__).resolve().parent
MERKLE_DIR = COMMIT_REVEAL_DIR.parent / "merkle"
if str(MERKLE_DIR) not in sys.path:
    sys.path.insert(0, str(MERKLE_DIR))
if str(COMMIT_REVEAL_DIR) not in sys.path:
    sys.path.insert(0, str(COMMIT_REVEAL_DIR))

from canonical import canonical_json_bytes, canonical_json_str, canonical_sha256, sha256_hex
from crypto import public_key_id, sign_bytes_b64url, verify_bytes_b64url
from merkle import MerkleTree
from pii_screen import screen_record
from schemas import DEFAULT_PRIVACY_ATTESTATION

GENESIS_HASH = "0" * 64
LEDGER_SCHEMA_VERSION = "wetware.commit_reveal_ledger.v1"
COMMITMENT_SCHEME = "sha256-canonical-salted-v1"


def parse_utc(ts: str) -> datetime:
    if not isinstance(ts, str) or not ts.endswith("Z"):
        raise ValueError(f"Timestamp must be UTC ISO-8601 ending in Z, got {ts!r}")
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def compute_commitment_hash(blinded_prediction: dict[str, Any]) -> str:
    """Compute SHA-256 commitment digest over canonical blinded prediction payload."""
    return canonical_sha256(blinded_prediction)


def compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute SHA-256 hash of a ledger entry excluding `entry_hash` and `signature`."""
    body = {k: v for k, v in entry.items() if k not in {"entry_hash", "signature"}}
    return canonical_sha256(body)


def _entry_signing_bytes(entry: dict[str, Any]) -> bytes:
    """Return canonical bytes signed by Ed25519 (binds `entry_hash` and `prev_hash`)."""
    body = {k: v for k, v in entry.items() if k != "signature"}
    return canonical_json_bytes(body)


def read_ledger(ledger_path: Path, *, must_exist: bool = False) -> list[dict[str, Any]]:
    if not ledger_path.exists():
        if must_exist:
            raise FileNotFoundError(f"Ledger file not found: {ledger_path}")
        return []
    entries: list[dict[str, Any]] = []
    with open(ledger_path, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{ledger_path}:{line_no} invalid JSON: {exc}") from exc
    return entries


def _append_entry(ledger_path: Path, entry: dict[str, Any]) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with open(ledger_path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(canonical_json_str(entry) + "\n")


def _sign_and_finalize_entry(
    body: dict[str, Any],
    private_key_source: bytes | str | Path,
) -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from crypto import load_private_key

    priv = load_private_key(private_key_source)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    kid = public_key_id(pub_pem)

    entry = dict(body)
    entry["entry_hash"] = compute_entry_hash(entry)
    sig = sign_bytes_b64url(private_key_source, _entry_signing_bytes(entry))
    entry["signature"] = {
        "alg": "ed25519",
        "sig": sig,
        "key_id": kid,
    }
    return entry


def append_commit(
    *,
    ledger_path: Path,
    private_key_source: bytes | str | Path,
    prediction_id: str,
    source_adapter: str,
    domain: str,
    cohort_ref: str,
    observation_cutoff_utc: str,
    window_close_utc: str,
    commit_timestamp_utc: str,
    predicted_label: bool,
    predicted_probability: float,
    predicted_lead_time_hours: float,
    model_build_id: str = "wetware-opaque-engine-v1.0",
    nonce_hex: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Append a blinded, hash-chained, Ed25519-signed commit entry to `ledger_path`.

    Returns `(public_commit_entry, private_reveal_preimage)`.
    The preimage contains the blinding nonce and prediction and MUST remain
    private until after `window_close_utc`.
    """
    cutoff_dt = parse_utc(observation_cutoff_utc)
    close_dt = parse_utc(window_close_utc)
    commit_dt = parse_utc(commit_timestamp_utc)

    if commit_dt >= close_dt:
        raise ValueError(
            f"Commit timestamp ({commit_timestamp_utc}) MUST strictly precede window_close_utc ({window_close_utc})"
        )
    if commit_dt < cutoff_dt:
        raise ValueError(
            f"Commit timestamp ({commit_timestamp_utc}) cannot precede observation_cutoff_utc ({observation_cutoff_utc})"
        )
    if not (0.0 <= float(predicted_probability) <= 1.0):
        raise ValueError("predicted_probability must lie in [0.0, 1.0]")

    existing = read_ledger(ledger_path)
    for e in existing:
        if e.get("entry_type") == "commit" and e.get("prediction_id") == prediction_id:
            raise ValueError(f"Duplicate commit prediction_id: {prediction_id}")

    seq = len(existing) + 1
    prev_hash = existing[-1]["entry_hash"] if existing else GENESIS_HASH
    raw_nonce = nonce_hex or secrets.token_hex(32)
    # Chunk pure 64-hex nonces into 8-char underscore-separated groups so full 256-bit
    # entropy never produces spurious 11-19 digit runs matching CPF/CNPJ/PAN scanners.
    if len(raw_nonce) == 64 and all(c in "0123456789abcdefABCDEF" for c in raw_nonce):
        nonce = "_".join(raw_nonce.lower()[i : i + 8] for i in range(0, 64, 8))
    else:
        nonce = raw_nonce
    if len(nonce.replace("_", "")) < 32:
        raise ValueError("Blinding nonce must carry at least 128 bits (32 hex chars)")

    preimage: dict[str, Any] = {
        "prediction_id": prediction_id,
        "source_adapter": source_adapter,
        "domain": domain,
        "cohort_ref": cohort_ref,
        "observation_cutoff_utc": observation_cutoff_utc,
        "window_close_utc": window_close_utc,
        "predicted_label": bool(predicted_label),
        "predicted_probability": round(float(predicted_probability), 6),
        "predicted_lead_time_hours": round(float(predicted_lead_time_hours), 2),
        "model_build_id": model_build_id,
        "blinding_nonce": nonce,
    }
    commitment_hash = compute_commitment_hash(preimage)

    body: dict[str, Any] = {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "seq": seq,
        "entry_type": "commit",
        "timestamp_utc": commit_timestamp_utc,
        "prev_hash": prev_hash,
        "prediction_id": prediction_id,
        "source_adapter": source_adapter,
        "domain": domain,
        "cohort_ref": cohort_ref,
        "observation_cutoff_utc": observation_cutoff_utc,
        "window_close_utc": window_close_utc,
        "commitment_scheme": COMMITMENT_SCHEME,
        "commit_hash": commitment_hash,
        "privacy_attestation": dict(DEFAULT_PRIVACY_ATTESTATION),
    }

    screen = screen_record(body)
    if not screen.passed:
        raise ValueError(f"Commit entry failed Zero-PII screen: {screen.to_dict()}")
    preimage_screen = screen_record(preimage)
    if not preimage_screen.passed:
        raise ValueError(f"Preimage failed Zero-PII screen: {preimage_screen.to_dict()}")

    entry = _sign_and_finalize_entry(body, private_key_source)
    _append_entry(ledger_path, entry)
    return entry, preimage


def append_reveal(
    *,
    ledger_path: Path,
    private_key_source: bytes | str | Path,
    revealed_prediction: dict[str, Any],
    observed_outcome: dict[str, Any],
    reveal_timestamp_utc: str,
) -> dict[str, Any]:
    """Append a post-window reveal entry cryptographically bound to a prior commit."""
    existing = read_ledger(ledger_path)
    pred_id = revealed_prediction.get("prediction_id")
    commit_entry = None
    for e in existing:
        if e.get("entry_type") == "commit" and e.get("prediction_id") == pred_id:
            commit_entry = e
        if e.get("entry_type") == "reveal" and e.get("prediction_id") == pred_id:
            raise ValueError(f"Duplicate reveal for prediction_id: {pred_id}")

    if commit_entry is None:
        raise ValueError(f"No prior commit found for prediction_id: {pred_id}")

    reveal_dt = parse_utc(reveal_timestamp_utc)
    close_dt = parse_utc(commit_entry["window_close_utc"])
    if reveal_dt < close_dt:
        raise ValueError(
            f"Premature reveal ({reveal_timestamp_utc}) before window_close_utc ({commit_entry['window_close_utc']})"
        )

    computed_commit = compute_commitment_hash(revealed_prediction)
    if computed_commit != commit_entry["commit_hash"]:
        raise ValueError(
            f"Commitment mismatch for {pred_id}: expected {commit_entry['commit_hash']}, got {computed_commit}"
        )

    seq = len(existing) + 1
    prev_hash = existing[-1]["entry_hash"]

    body: dict[str, Any] = {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "seq": seq,
        "entry_type": "reveal",
        "timestamp_utc": reveal_timestamp_utc,
        "prev_hash": prev_hash,
        "prediction_id": pred_id,
        "commit_ref": {
            "seq": commit_entry["seq"],
            "entry_hash": commit_entry["entry_hash"],
        },
        "revealed_prediction": revealed_prediction,
        "observed_outcome": observed_outcome,
        "privacy_attestation": dict(DEFAULT_PRIVACY_ATTESTATION),
    }

    screen = screen_record(body)
    if not screen.passed:
        raise ValueError(f"Reveal entry failed Zero-PII screen: {screen.to_dict()}")

    entry = _sign_and_finalize_entry(body, private_key_source)
    _append_entry(ledger_path, entry)
    return entry


def verify_ledger_entries(
    entries: list[dict[str, Any]],
    public_key_source: bytes | str | Path,
    *,
    allow_empty: bool = False,
) -> dict[str, Any]:
    """Verify hash-chain, Ed25519 signatures, temporal windows, commitment bindings, and Zero-PII."""
    errors: list[str] = []
    expected_kid = public_key_id(public_key_source)
    commits: dict[str, dict[str, Any]] = {}
    reveals: dict[str, dict[str, Any]] = {}

    if not entries and not allow_empty:
        errors.append("Ledger is empty (0 entries); refusing to verify empty chain")

    prev_hash = GENESIS_HASH
    for idx, entry in enumerate(entries, start=1):
        prefix = f"entry[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: entry must be JSON object")
            continue

        if entry.get("seq") != idx:
            errors.append(f"{prefix}: expected seq={idx}, got {entry.get('seq')!r}")

        if entry.get("prev_hash") != prev_hash:
            errors.append(
                f"{prefix}: hash-chain broken (expected prev_hash={prev_hash}, got {entry.get('prev_hash')!r})"
            )

        recomputed_hash = compute_entry_hash(entry)
        if entry.get("entry_hash") != recomputed_hash:
            errors.append(
                f"{prefix}: entry_hash mismatch (stored={entry.get('entry_hash')!r}, actual={recomputed_hash})"
            )

        sig_obj = entry.get("signature")
        if not isinstance(sig_obj, dict) or sig_obj.get("alg") != "ed25519":
            errors.append(f"{prefix}: missing or unsupported Ed25519 signature object")
        else:
            if sig_obj.get("key_id") != expected_kid:
                errors.append(
                    f"{prefix}: key_id mismatch (got {sig_obj.get('key_id')!r}, expected {expected_kid!r})"
                )
            if not verify_bytes_b64url(public_key_source, _entry_signing_bytes(entry), str(sig_obj.get("sig", ""))):
                errors.append(f"{prefix}: Ed25519 signature verification failed")

        # Zero-PII / Art. 5(1)(f) screen
        screen = screen_record(entry)
        if not screen.passed:
            errors.append(f"{prefix}: clean-room gate failure: {[v.code for v in screen.violations]}")

        etype = entry.get("entry_type")
        pred_id = entry.get("prediction_id")
        if etype == "commit":
            if pred_id in commits:
                errors.append(f"{prefix}: duplicate commit for prediction_id={pred_id}")
            else:
                commits[str(pred_id)] = entry
            try:
                c_dt = parse_utc(entry["timestamp_utc"])
                cut_dt = parse_utc(entry["observation_cutoff_utc"])
                win_dt = parse_utc(entry["window_close_utc"])
                if c_dt >= win_dt:
                    errors.append(f"{prefix}: commit timestamp not strictly before window_close_utc")
                if c_dt < cut_dt:
                    errors.append(f"{prefix}: commit timestamp precedes observation_cutoff_utc")
            except (KeyError, ValueError) as exc:
                errors.append(f"{prefix}: invalid commit timestamps: {exc}")

        elif etype == "reveal":
            if pred_id in reveals:
                errors.append(f"{prefix}: duplicate reveal for prediction_id={pred_id}")
            elif pred_id not in commits:
                errors.append(f"{prefix}: reveal references unknown prior commit {pred_id!r}")
            else:
                commit = commits[str(pred_id)]
                reveals[str(pred_id)] = entry
                cref = entry.get("commit_ref", {})
                if not isinstance(cref, dict) or cref.get("seq") != commit.get("seq"):
                    errors.append(f"{prefix}: commit_ref.seq mismatch")
                if not isinstance(cref, dict) or cref.get("entry_hash") != commit.get("entry_hash"):
                    errors.append(f"{prefix}: commit_ref.entry_hash mismatch")

                rev_pred = entry.get("revealed_prediction")
                if not isinstance(rev_pred, dict):
                    errors.append(f"{prefix}: missing revealed_prediction object")
                else:
                    recomputed_commit = compute_commitment_hash(rev_pred)
                    if recomputed_commit != commit.get("commit_hash"):
                        errors.append(
                            f"{prefix}: commitment hash mismatch for {pred_id} (tampered post-commit prediction)"
                        )
                    for field in ("prediction_id", "source_adapter", "domain", "cohort_ref", "observation_cutoff_utc", "window_close_utc"):
                        if rev_pred.get(field) != commit.get(field):
                            errors.append(f"{prefix}: revealed_prediction.{field} disagrees with commit")

                try:
                    rev_dt = parse_utc(entry["timestamp_utc"])
                    win_dt = parse_utc(commit["window_close_utc"])
                    if rev_dt < win_dt:
                        errors.append(f"{prefix}: premature reveal before window_close_utc")
                except (KeyError, ValueError) as exc:
                    errors.append(f"{prefix}: invalid reveal timestamp: {exc}")
        else:
            errors.append(f"{prefix}: invalid entry_type {etype!r}")

        prev_hash = str(entry.get("entry_hash", ""))

    merkle_root = MerkleTree.from_records(entries).root_hex if entries else sha256_hex(b"")
    return {
        "verified": len(errors) == 0,
        "entry_count": len(entries),
        "commit_count": len(commits),
        "reveal_count": len(reveals),
        "entry_hash": entries[-1].get("entry_hash") if entries else GENESIS_HASH,
        "merkle_root": merkle_root,
        "key_id": expected_kid,
        "errors": errors,
    }


def export_anchor_digest(
    ledger_path: Path,
    public_key_source: bytes | str | Path,
    anchor_out: Path | None = None,
) -> dict[str, Any]:
    """Verify ledger and export deterministic anchor digest for OpenTimestamps / Git tags."""
    entries = read_ledger(ledger_path)
    verification = verify_ledger_entries(entries, public_key_source)
    if not verification["verified"]:
        raise ValueError(f"Cannot export anchor for invalid ledger: {verification['errors']}")

    tip = entries[-1] if entries else {}
    anchor_payload = {
        "schema_version": "wetware.ledger_anchor.v1",
        "ledger_entry_count": verification["entry_count"],
        "commit_count": verification["commit_count"],
        "reveal_count": verification["reveal_count"],
        "tip_seq": tip.get("seq", 0),
        "tip_timestamp_utc": tip.get("timestamp_utc", ""),
        "entry_hash": verification["entry_hash"],
        "merkle_root": verification["merkle_root"],
        "key_id": verification["key_id"],
    }
    anchor_digest = canonical_sha256(anchor_payload)
    tag_name = f"wetware-ledger-seq-{anchor_payload['tip_seq']}"

    doc = dict(anchor_payload)
    doc["sha256"] = anchor_digest
    doc["anchoring_instructions"] = {
        "opentimestamps_command": "jq -r .sha256 anchor_digest.json > anchor.sha256 && ots stamp anchor.sha256",
        "git_signed_tag_command": f"git tag -s {tag_name} -F anchor_digest.json",
    }

    if anchor_out is not None:
        anchor_out.parent.mkdir(parents=True, exist_ok=True)
        anchor_out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def run_tamper_checks(
    ledger_path: Path,
    public_key_source: bytes | str | Path,
) -> dict[str, Any]:
    """Run 6 adversarial tamper scenarios on in-memory copies and confirm all are rejected."""
    from crypto import generate_ed25519_keypair

    original = read_ledger(ledger_path)
    base_check = verify_ledger_entries(original, public_key_source)
    if not base_check["verified"] or len(original) < 2:
        raise ValueError("Tamper check requires a valid ledger with at least 1 commit and 1 reveal")

    results: list[dict[str, Any]] = []

    # 1. 1-byte mutation in commit cohort_ref
    t1 = copy.deepcopy(original)
    t1[0]["cohort_ref"] = t1[0]["cohort_ref"] + "X"
    r1 = verify_ledger_entries(t1, public_key_source)
    results.append({"attack": "single_byte_commit_mutation", "rejected": not r1["verified"], "errors": r1["errors"][:2]})

    # 2. Hash-chain link splice (alter prev_hash on entry 2)
    t2 = copy.deepcopy(original)
    t2[1]["prev_hash"] = "f" * 64
    r2 = verify_ledger_entries(t2, public_key_source)
    results.append({"attack": "broken_prev_hash_chain", "rejected": not r2["verified"], "errors": r2["errors"][:2]})

    # 3. Wrong pinned Ed25519 verification key
    _, wrong_pub, _ = generate_ed25519_keypair(seed_bytes=hashlib.sha256(b"wrong-key-seed").digest())
    r3 = verify_ledger_entries(original, wrong_pub)
    results.append({"attack": "wrong_ed25519_public_key", "rejected": not r3["verified"], "errors": r3["errors"][:2]})

    # 4. Post-commit prediction tampering (flip predicted_probability in first reveal)
    t4 = copy.deepcopy(original)
    reveal_idx = next(i for i, e in enumerate(t4) if e["entry_type"] == "reveal")
    t4[reveal_idx]["revealed_prediction"]["predicted_probability"] = 0.01
    r4 = verify_ledger_entries(t4, public_key_source)
    results.append({"attack": "altered_revealed_prediction", "rejected": not r4["verified"], "errors": r4["errors"][:2]})

    # 5. Premature reveal timestamp (set reveal timestamp before window_close_utc)
    t5 = copy.deepcopy(original)
    t5[reveal_idx]["timestamp_utc"] = "2020-01-01T00:00:00Z"
    r5 = verify_ledger_entries(t5, public_key_source)
    results.append({"attack": "premature_reveal_before_window_close", "rejected": not r5["verified"], "errors": r5["errors"][:2]})

    # 6. PII injection into observed_outcome summary
    t6 = copy.deepcopy(original)
    t6[reveal_idx]["observed_outcome"]["evidence_summary"] = "Contact alice.smith@example.com for audit"
    r6 = verify_ledger_entries(t6, public_key_source)
    results.append({"attack": "pii_injection_in_reveal", "rejected": not r6["verified"], "errors": r6["errors"][:2]})

    all_rejected = all(item["rejected"] for item in results)
    return {
        "all_tamper_attacks_rejected": all_rejected,
        "attacks_tested": len(results),
        "attacks_rejected": sum(1 for item in results if item["rejected"]),
        "cases": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wetware Commit-Reveal Track-Record Ledger CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_commit = sub.add_parser("commit", help="Append a blinded pre-window prediction commit")
    p_commit.add_argument("--ledger", type=Path, required=True)
    p_commit.add_argument("--private-key", type=Path, required=True)
    p_commit.add_argument("--preimage-out", type=Path, required=True)
    p_commit.add_argument("--prediction-id", required=True)
    p_commit.add_argument("--source-adapter", required=True)
    p_commit.add_argument("--domain", required=True)
    p_commit.add_argument("--cohort-ref", required=True)
    p_commit.add_argument("--observation-cutoff-utc", required=True)
    p_commit.add_argument("--window-close-utc", required=True)
    p_commit.add_argument("--commit-timestamp-utc", required=True)
    p_commit.add_argument("--predicted-label", choices=("true", "false"), required=True)
    p_commit.add_argument("--predicted-probability", type=float, required=True)
    p_commit.add_argument("--predicted-lead-time-hours", type=float, required=True)

    p_rev = sub.add_parser("reveal", help="Reveal blinded prediction + observed outcome after window close")
    p_rev.add_argument("--ledger", type=Path, required=True)
    p_rev.add_argument("--private-key", type=Path, required=True)
    p_rev.add_argument("--preimage", type=Path, required=True)
    p_rev.add_argument("--outcome", type=Path, required=True)
    p_rev.add_argument("--reveal-timestamp-utc", required=True)

    p_ver = sub.add_parser("verify-chain", help="Verify append-only ledger hash chain, signatures, and bindings")
    p_ver.add_argument("--ledger", type=Path, required=True)
    p_ver.add_argument("--public-key", type=Path, required=True)

    p_tamper = sub.add_parser("tamper-check", help="Run adversarial tamper-rejection suite against ledger")
    p_tamper.add_argument("--ledger", type=Path, required=True)
    p_tamper.add_argument("--public-key", type=Path, required=True)

    p_anchor = sub.add_parser("export-anchor", help="Export deterministic anchor digest for OTS / Git tag")
    p_anchor.add_argument("--ledger", type=Path, required=True)
    p_anchor.add_argument("--public-key", type=Path, required=True)
    p_anchor.add_argument("--output", type=Path, required=True)

    args = parser.parse_args(argv)

    if args.cmd == "commit":
        entry, preimage = append_commit(
            ledger_path=args.ledger,
            private_key_source=args.private_key,
            prediction_id=args.prediction_id,
            source_adapter=args.source_adapter,
            domain=args.domain,
            cohort_ref=args.cohort_ref,
            observation_cutoff_utc=args.observation_cutoff_utc,
            window_close_utc=args.window_close_utc,
            commit_timestamp_utc=args.commit_timestamp_utc,
            predicted_label=(args.predicted_label == "true"),
            predicted_probability=args.predicted_probability,
            predicted_lead_time_hours=args.predicted_lead_time_hours,
        )
        args.preimage_out.parent.mkdir(parents=True, exist_ok=True)
        args.preimage_out.write_text(json.dumps(preimage, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(entry, indent=2, sort_keys=True))
        return 0

    if args.cmd == "reveal":
        preimage = json.loads(args.preimage.read_text(encoding="utf-8"))
        outcome = json.loads(args.outcome.read_text(encoding="utf-8"))
        entry = append_reveal(
            ledger_path=args.ledger,
            private_key_source=args.private_key,
            revealed_prediction=preimage,
            observed_outcome=outcome,
            reveal_timestamp_utc=args.reveal_timestamp_utc,
        )
        print(json.dumps(entry, indent=2, sort_keys=True))
        return 0

    if args.cmd == "verify-chain":
        if not args.ledger.exists():
            res = {
                "verified": False,
                "entry_count": 0,
                "commit_count": 0,
                "reveal_count": 0,
                "entry_hash": GENESIS_HASH,
                "merkle_root": sha256_hex(b""),
                "key_id": public_key_id(args.public_key) if args.public_key.exists() else "",
                "errors": [f"Ledger file not found: {args.ledger}"],
            }
            print(json.dumps(res, indent=2, sort_keys=True))
            return 1
        entries = read_ledger(args.ledger, must_exist=True)
        res = verify_ledger_entries(entries, args.public_key)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["verified"] else 1

    if args.cmd == "tamper-check":
        if not args.ledger.exists():
            print(
                json.dumps(
                    {
                        "all_tamper_attacks_rejected": False,
                        "attacks_tested": 0,
                        "attacks_rejected": 0,
                        "errors": [f"Ledger file not found: {args.ledger}"],
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 1
        res = run_tamper_checks(args.ledger, args.public_key)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["all_tamper_attacks_rejected"] else 1

    if args.cmd == "export-anchor":
        if not args.ledger.exists():
            print(json.dumps({"verified": False, "errors": [f"Ledger file not found: {args.ledger}"]}, indent=2))
            return 1
        doc = export_anchor_digest(args.ledger, args.public_key, args.output)
        print(json.dumps(doc, indent=2, sort_keys=True))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
