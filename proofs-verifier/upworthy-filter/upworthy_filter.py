#!/usr/bin/env python3
"""Deterministic Upworthy Research Archive (CC-BY-4.0) Baseline Filter.

Processes the Upworthy headline A/B experiment CSV (`clickability_test_id`,
`created_at`, `headline`, `impressions`, `clicks`, `winner`), enforcing:
  1. Strict exclusion of the 2024-flagged imbalanced randomization window:
     `2013-06-25` through `2014-01-11` (inclusive).
  2. Strict validation of dates, impression/click bounds, and Zero-PII /
     EU AI Act Art. 5(1)(f) clean-room screening on every retained record.
  3. Mandatory CC-BY-4.0 attribution (Matias et al., 2021) and explicit
     historical 2013-2015 editorial caveat.
  4. Canonical JSONL output, SHA-256 Merkle root, `SHA256SUMS.txt`, and
     Ed25519-signed `wetware.output.v1` `MANIFEST.json` (`jcs` + `sorted-compact`).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

UP_DIR = Path(__file__).resolve().parent
PROOFS_DIR = UP_DIR.parent
MERKLE_DIR = PROOFS_DIR / "merkle"
if str(MERKLE_DIR) not in sys.path:
    sys.path.insert(0, str(MERKLE_DIR))

from canonical import canonical_json_str, sanitize_canonical_numbers, sha256_file
from crypto import generate_ed25519_keypair, sign_flat_envelope, verify_flat_envelope
from merkle import MerkleTree
from pii_screen import POLICY_VERSION, screen_record
from schemas import (
    CLEANROOM_INPUT_SCOPE,
    CLEANROOM_MIME_TYPE,
    CLEANROOM_MODALITY,
    CLEANROOM_PRODUCT_ID,
    DEFAULT_EU_AI_ACT_ATTESTATION,
    DEFAULT_PRIVACY_ATTESTATION,
    OUTPUT_RECEIPT_SCHEMA_VERSION,
)

# 2024 erratum imbalanced randomization window (inclusive bounds)
IMBALANCED_WINDOW_START = date(2013, 6, 25)
IMBALANCED_WINDOW_END = date(2014, 1, 11)

UPWORTHY_ATTRIBUTION: dict[str, Any] = {
    "dataset_title": "The Upworthy Research Archive",
    "citation": (
        "Matias, J. N., Munger, K., Aubin Le Quere, M., & Ebersole, C. (2021). "
        "The Upworthy Research Archive, a time series of 32,487 experiments in U.S. media. "
        "Scientific Data, 8(1), 195. https://doi.org/10.1038/s41597-021-00934-7"
    ),
    "upstream_license": "CC-BY-4.0",
    "historical_caveat": (
        "Historical 2013-2015 U.S. editorial headline clickability experiments only. "
        "Not live EU/UK DSA commercial ad telemetry; excludes the 2024-flagged "
        "imbalanced randomization window 2013-06-25 through 2014-01-11 (inclusive)."
    ),
    "excluded_imbalanced_window": {
        "start_date_inclusive": IMBALANCED_WINDOW_START.isoformat(),
        "end_date_inclusive": IMBALANCED_WINDOW_END.isoformat(),
        "reason": "2024 archive erratum identifying non-uniform package randomization balance.",
    },
}


def is_in_imbalanced_window(created_date: date) -> bool:
    """Return True iff `created_date` lies inside 2013-06-25..2014-01-11 (inclusive)."""
    return IMBALANCED_WINDOW_START <= created_date <= IMBALANCED_WINDOW_END


def _parse_iso_date(raw: str) -> date:
    s = (raw or "").strip()[:10]
    return date.fromisoformat(s)


def _parse_bool(raw: Any) -> bool:
    if isinstance(raw, bool):
        return raw
    return str(raw or "").strip().lower() in {"true", "1", "yes"}


def filter_upworthy_csv(
    *,
    input_csv: Path,
    output_dir: Path,
    pack_version: str = "upworthy-cc-by-4.0-v0.1",
    timestamp_utc: str = "2026-12-22T23:35:00Z",
    key_out_dir: Path | None = None,
) -> dict[str, Any]:
    """Filter Upworthy CSV cleanly, drop imbalanced window, Zero-PII screen, and sign manifest."""
    output_dir.mkdir(parents=True, exist_ok=True)

    total_rows = 0
    dropped_imbalanced = 0
    dropped_invalid = 0
    dropped_pii = 0
    retained: list[dict[str, Any]] = []
    retained_tests: set[str] = set()
    dropped_imbalanced_tests: set[str] = set()

    with open(input_csv, "r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row_idx, row in enumerate(reader, start=1):
            total_rows += 1
            test_id = str(row.get("clickability_test_id") or "").strip()
            headline = str(row.get("headline") or "").strip()
            raw_date = str(row.get("created_at") or "").strip()

            try:
                created_d = _parse_iso_date(raw_date)
                impressions = int(row.get("impressions") or 0)
                clicks = int(row.get("clicks") or 0)
            except (ValueError, TypeError):
                dropped_invalid += 1
                continue

            if not test_id or not headline or impressions <= 0 or clicks < 0 or clicks > impressions:
                dropped_invalid += 1
                continue

            if is_in_imbalanced_window(created_d):
                dropped_imbalanced += 1
                dropped_imbalanced_tests.add(test_id)
                continue

            ctr = round(clicks / impressions, 6)
            rec = sanitize_canonical_numbers(
                {
                    "schema_version": "wetware.upworthy_baseline_record.v1",
                    "record_id": f"upw_{test_id}_{row_idx:04d}",
                    "clickability_test_id": test_id,
                    "created_date": created_d.isoformat(),
                    "headline": headline,
                    "impressions": impressions,
                    "clicks": clicks,
                    "ctr": ctr,
                    "winner": _parse_bool(row.get("winner")),
                    "upstream_license": "CC-BY-4.0",
                    "historical_period": "2013-2015",
                    "input_scope": CLEANROOM_INPUT_SCOPE,
                    "mime_type": CLEANROOM_MIME_TYPE,
                    "modality": CLEANROOM_MODALITY,
                    "privacy_attestation": dict(DEFAULT_PRIVACY_ATTESTATION),
                    "eu_ai_act_art5_1_f_attestation": dict(DEFAULT_EU_AI_ACT_ATTESTATION),
                }
            )

            if not screen_record(rec).passed:
                dropped_pii += 1
                continue

            retained.append(rec)
            retained_tests.add(test_id)

    if not retained:
        raise ValueError("Zero retained rows after filtering; refusing to emit empty benchmark manifest")

    jsonl_path = output_dir / "filtered_upworthy.jsonl"
    with open(jsonl_path, "w", encoding="utf-8", newline="\n") as fh:
        for r in retained:
            fh.write(canonical_json_str(r) + "\n")

    tree = MerkleTree.from_records(retained)
    seed_label = f"wetware-upworthy-baseline:{pack_version}"
    priv_pem, pub_pem, key_id = generate_ed25519_keypair(
        seed_bytes=hashlib.sha256(seed_label.encode("utf-8")).digest()
    )
    (output_dir / "public_key.pem").write_bytes(pub_pem)
    if key_out_dir is not None:
        key_out_dir.mkdir(parents=True, exist_ok=True)
        (key_out_dir / "upworthy_ed25519_private.pem").write_bytes(priv_pem)
        (key_out_dir / "upworthy_ed25519_public.pem").write_bytes(pub_pem)

    summary_doc = sanitize_canonical_numbers(
        {
            "schema_version": "wetware.upworthy_filter_summary.v1",
            "pack_version": pack_version,
            "generated_at_utc": timestamp_utc,
            "source_file": input_csv.name,
            "attribution": UPWORTHY_ATTRIBUTION,
            "privacy_attestation": dict(DEFAULT_PRIVACY_ATTESTATION),
            "eu_ai_act_art5_1_f_attestation": dict(DEFAULT_EU_AI_ACT_ATTESTATION),
            "counts": {
                "input_rows": total_rows,
                "retained_rows": len(retained),
                "retained_unique_tests": len(retained_tests),
                "dropped_imbalanced_window_rows": dropped_imbalanced,
                "dropped_imbalanced_window_tests": len(dropped_imbalanced_tests),
                "dropped_pii_gate_rows": dropped_pii,
                "dropped_invalid_rows": dropped_invalid,
            },
            "date_bounds_retained": {
                "min_date": min(r["created_date"] for r in retained),
                "max_date": max(r["created_date"] for r in retained),
            },
            "merkle_root": tree.root_hex,
            "key_id": key_id,
        }
    )
    summary_path = output_dir / "FILTER_SUMMARY.json"
    summary_path.write_text(json.dumps(summary_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    art_names = ["filtered_upworthy.jsonl", "FILTER_SUMMARY.json", "public_key.pem"]
    artifacts = [
        {"name": n, "bytes": (output_dir / n).stat().st_size, "sha256": sha256_file(str(output_dir / n))}
        for n in art_names
    ]
    (output_dir / "SHA256SUMS.txt").write_text(
        "\n".join(f"{a['sha256']}  {a['name']}" for a in artifacts) + "\n", encoding="utf-8"
    )

    policy_hash = hashlib.sha256(POLICY_VERSION.encode("utf-8")).hexdigest()
    manifest = sign_flat_envelope(
        {
            "schema_version": OUTPUT_RECEIPT_SCHEMA_VERSION,
            "product": CLEANROOM_PRODUCT_ID,
            "run_id": f"wetware-{pack_version}",
            "timestamp_utc": timestamp_utc,
            "input_scope": CLEANROOM_INPUT_SCOPE,
            "cohort_region": "GLOBAL_NON_PERSONAL",
            "privacy_attestation": dict(DEFAULT_PRIVACY_ATTESTATION),
            "record_count": len(retained),
            "status": "VERIFIED",
            "pack_version": pack_version,
            "dataset_version": "0.1.0",
            "canary_slice": False,
            "merkle_root": tree.root_hex,
            "nutrition_card_sha256": sha256_file(str(summary_path)),
            "policy_hash": policy_hash,
            "zero_pii_gate_passed": True,
            "pii_included": False,
            "artifacts": artifacts,
            "summary": {
                "pack_tier": "public_cc_by_4_0_text_baseline",
                "upstream_license": "CC-BY-4.0",
                "historical_period": "2013-2015",
                "retained_rows": len(retained),
                "dropped_imbalanced_window_rows": dropped_imbalanced,
                "dropped_pii_gate_rows": dropped_pii,
            },
            "outcome": {
                "attribution": UPWORTHY_ATTRIBUTION,
                "proprietary_scoring_formulas_disclosed": False,
            },
        },
        priv_pem,
    )
    ok, errs = verify_flat_envelope(manifest, output_dir / "public_key.pem")
    if not ok:
        raise RuntimeError(f"Upworthy manifest verification failed: {errs}")
    (output_dir / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return summary_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Filter Upworthy CC-BY-4.0 CSV & emit signed benchmark manifest")
    parser.add_argument("--input", type=Path, required=True, help="Path to Upworthy headline A/B CSV")
    parser.add_argument("--output-dir", type=Path, required=True, help="Output directory")
    parser.add_argument("--pack-version", default="upworthy-cc-by-4.0-v0.1")
    parser.add_argument("--key-out-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    summary = filter_upworthy_csv(
        input_csv=args.input,
        output_dir=args.output_dir,
        pack_version=args.pack_version,
        key_out_dir=args.key_out_dir,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
