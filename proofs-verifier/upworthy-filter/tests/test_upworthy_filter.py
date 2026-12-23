"""Standalone unit tests for Upworthy Research Archive (CC-BY-4.0) Baseline Filter."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

UP_DIR = Path(__file__).resolve().parents[1]
MERKLE_DIR = UP_DIR.parent / "merkle"
for p in (MERKLE_DIR, UP_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from canonical import sha256_hex  # noqa: E402
from crypto import verify_flat_envelope  # noqa: E402
from upworthy_filter import filter_upworthy_csv, is_in_imbalanced_window  # noqa: E402


class TestUpworthyBaselineFilter(unittest.TestCase):
    def test_imbalanced_window_inclusive_boundaries(self) -> None:
        self.assertFalse(is_in_imbalanced_window(date(2013, 6, 24)))
        self.assertTrue(is_in_imbalanced_window(date(2013, 6, 25)))
        self.assertTrue(is_in_imbalanced_window(date(2013, 10, 15)))
        self.assertTrue(is_in_imbalanced_window(date(2014, 1, 11)))
        self.assertFalse(is_in_imbalanced_window(date(2014, 1, 12)))

    def test_filters_imbalanced_window_pii_and_signs_manifest(self) -> None:
        csv_body = (
            "clickability_test_id,created_at,headline,impressions,clicks,winner\n"
            "t_pre,2013-06-24,A Clear Headline Before The Imbalanced Window,2400,120,True\n"
            "t_start,2013-06-25,Exactly On Window Start Date Must Be Dropped,2200,90,False\n"
            "t_mid,2013-11-04,Inside Imbalanced Window Must Be Dropped,3100,140,True\n"
            "t_end,2014-01-11,Exactly On Window End Date Must Be Dropped,2500,88,False\n"
            "t_post,2014-01-12,A Clean Headline Immediately After The Window,2800,168,True\n"
            "t_pii,2014-05-10,Write editor@example.com about this headline,2100,45,False\n"
            "t_bad,2014-06-01,Impossible clicks exceeding impressions,100,250,False\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            in_csv = Path(tmp) / "upworthy_sample.csv"
            in_csv.write_text(csv_body, encoding="utf-8")
            out_dir = Path(tmp) / "out"

            summary = filter_upworthy_csv(input_csv=in_csv, output_dir=out_dir)
            counts = summary["counts"]
            self.assertEqual(counts["input_rows"], 7)
            self.assertEqual(counts["retained_rows"], 2)
            self.assertEqual(counts["dropped_imbalanced_window_rows"], 3)
            self.assertEqual(counts["dropped_pii_gate_rows"], 1)
            self.assertEqual(counts["dropped_invalid_rows"], 1)

            # Verify CC-BY-4.0 attribution & 2013-2015 caveat
            self.assertEqual(summary["attribution"]["upstream_license"], "CC-BY-4.0")
            self.assertIn("Matias", summary["attribution"]["citation"])
            self.assertIn("2013-2015", summary["attribution"]["historical_caveat"])

            # Verify retained JSONL only has t_pre and t_post
            lines = (out_dir / "filtered_upworthy.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            kept_ids = {json.loads(ln)["clickability_test_id"] for ln in lines}
            self.assertEqual(kept_ids, {"t_pre", "t_post"})

            # Verify signed MANIFEST.json in BOTH JCS and sorted-compact
            manifest = json.loads((out_dir / "MANIFEST.json").read_text(encoding="utf-8"))
            ok, errs = verify_flat_envelope(manifest, out_dir / "public_key.pem")
            self.assertTrue(ok, msg=errs)
            body = {k: v for k, v in manifest.items() if k not in {"receipt_sha256", "signature"}}
            sc_bytes = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.assertEqual(sha256_hex(sc_bytes), manifest["receipt_sha256"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
