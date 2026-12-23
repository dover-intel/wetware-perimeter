"""Standalone unit and integration tests for Wetware Commit-Reveal Ledger & Scorecard Verifier."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

COMMIT_REVEAL_DIR = Path(__file__).resolve().parents[1]
MERKLE_DIR = COMMIT_REVEAL_DIR.parent / "merkle"
for p in (MERKLE_DIR, COMMIT_REVEAL_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from crypto import generate_ed25519_keypair, verify_flat_envelope  # noqa: E402
from ledger import (  # noqa: E402
    append_commit,
    append_reveal,
    export_anchor_digest,
    main as ledger_main,
    read_ledger,
    run_tamper_checks,
    verify_ledger_entries,
)
from scoring import compute_slice_metrics, score_verified_ledger  # noqa: E402


class TestCommitRevealVerifier(unittest.TestCase):
    def test_commit_reveal_temporal_and_binding_guards(self) -> None:
        priv, pub, _ = generate_ed25519_keypair(seed_bytes=hashlib.sha256(b"cr-test").digest())
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "ledger.jsonl"

            # Reject commit AFTER or AT window_close_utc
            with self.assertRaises(ValueError):
                append_commit(
                    ledger_path=ledger_path,
                    private_key_source=priv,
                    prediction_id="p_late",
                    source_adapter="google_ads_transparency_bq_eea",
                    domain="creative_fatigue",
                    cohort_ref="eea_de_01",
                    observation_cutoff_utc="2026-11-10T10:00:00Z",
                    window_close_utc="2026-11-12T10:00:00Z",
                    commit_timestamp_utc="2026-11-12T10:00:00Z",
                    predicted_label=True,
                    predicted_probability=0.85,
                    predicted_lead_time_hours=30.0,
                )

            # Valid commit
            _, preimage = append_commit(
                ledger_path=ledger_path,
                private_key_source=priv,
                prediction_id="p_ok",
                source_adapter="google_ads_transparency_bq_eea",
                domain="creative_fatigue",
                cohort_ref="eea_de_01",
                observation_cutoff_utc="2026-11-10T10:00:00Z",
                window_close_utc="2026-11-12T10:00:00Z",
                commit_timestamp_utc="2026-11-10T11:00:00Z",
                predicted_label=True,
                predicted_probability=0.85,
                predicted_lead_time_hours=30.0,
            )

            outcome = {
                "observed_label": True,
                "observed_event_utc": "2026-11-11T15:00:00Z",
                "baseline_alert_utc": "2026-11-11T23:00:00Z",
                "sha256": "a" * 64,
                "evidence_summary": "Confirmed deactivation onset in public EEA archive.",
            }

            # Reject premature reveal before window_close_utc
            with self.assertRaises(ValueError):
                append_reveal(
                    ledger_path=ledger_path,
                    private_key_source=priv,
                    revealed_prediction=preimage,
                    observed_outcome=outcome,
                    reveal_timestamp_utc="2026-11-12T09:59:59Z",
                )

            # Reject tampered preimage
            bad_pre = dict(preimage, predicted_probability=0.10)
            with self.assertRaises(ValueError):
                append_reveal(
                    ledger_path=ledger_path,
                    private_key_source=priv,
                    revealed_prediction=bad_pre,
                    observed_outcome=outcome,
                    reveal_timestamp_utc="2026-11-12T12:00:00Z",
                )

            # Valid reveal + chain verify + 6/6 tamper checks + anchor export
            append_reveal(
                ledger_path=ledger_path,
                private_key_source=priv,
                revealed_prediction=preimage,
                observed_outcome=outcome,
                reveal_timestamp_utc="2026-11-12T12:00:00Z",
            )
            ver = verify_ledger_entries(read_ledger(ledger_path), pub)
            self.assertTrue(ver["verified"], msg=ver["errors"])

            tamper = run_tamper_checks(ledger_path, pub)
            self.assertTrue(tamper["all_tamper_attacks_rejected"])
            self.assertEqual(tamper["attacks_rejected"], 6)

            anchor = export_anchor_digest(ledger_path, pub)
            self.assertEqual(anchor["tip_seq"], 2)
            self.assertEqual(len(anchor["sha256"]), 64)

    def test_scoring_math_exactness(self) -> None:
        pairs = [
            (
                {"timestamp_utc": "2026-11-10T00:00:00Z"},
                {
                    "revealed_prediction": {"predicted_label": True, "predicted_probability": 0.9},
                    "observed_outcome": {"observed_label": True, "baseline_alert_utc": "2026-11-11T00:00:00Z"},
                },
            ),
            (
                {"timestamp_utc": "2026-11-10T00:00:00Z"},
                {
                    "revealed_prediction": {"predicted_label": True, "predicted_probability": 0.7},
                    "observed_outcome": {"observed_label": False, "baseline_alert_utc": None},
                },
            ),
            (
                {"timestamp_utc": "2026-11-10T00:00:00Z"},
                {
                    "revealed_prediction": {"predicted_label": False, "predicted_probability": 0.2},
                    "observed_outcome": {"observed_label": False, "baseline_alert_utc": None},
                },
            ),
            (
                {"timestamp_utc": "2026-11-10T00:00:00Z"},
                {
                    "revealed_prediction": {"predicted_label": False, "predicted_probability": 0.4},
                    "observed_outcome": {"observed_label": True, "baseline_alert_utc": "2026-11-11T12:00:00Z"},
                },
            ),
        ]
        m = compute_slice_metrics(pairs)
        self.assertEqual((m["tp"], m["fp"], m["tn"], m["fn"]), (1, 1, 1, 1))
        self.assertAlmostEqual(m["precision"], 0.5, places=4)
        self.assertAlmostEqual(m["recall"], 0.5, places=4)
        self.assertAlmostEqual(m["f1"], 0.5, places=4)
        self.assertAlmostEqual(m["accuracy"], 0.5, places=4)
        self.assertAlmostEqual(m["brier_score"], 0.225, places=4)
        self.assertAlmostEqual(m["baseline_brier_climatology"], 0.25, places=4)
        self.assertAlmostEqual(m["brier_skill_score"], 0.1, places=4)
        self.assertEqual(m["lead_time_gain_hours"]["sample_count"], 1)
        self.assertAlmostEqual(m["lead_time_gain_hours"]["mean"], 24.0, places=2)

    def test_end_to_end_commit_reveal_and_signed_scorecard(self) -> None:
        priv, pub, _ = generate_ed25519_keypair(seed_bytes=hashlib.sha256(b"cr-e2e-standalone").digest())
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ledger_path = tdir / "ledger.jsonl"
            pub_path = tdir / "public_key.pem"
            pub_path.write_bytes(pub)

            preimages = []
            cases = [
                ("p1", "creative_fatigue", True, 0.9, True, "2026-11-11T18:00:00Z"),
                ("p2", "messaging_saturation", False, 0.15, False, None),
                ("p3", "conversation_drift", True, 0.85, True, "2026-11-11T22:00:00Z"),
            ]
            for pid, dom, pred_lbl, prob, _, _ in cases:
                _, pre = append_commit(
                    ledger_path=ledger_path,
                    private_key_source=priv,
                    prediction_id=pid,
                    source_adapter="google_ads_transparency_bq_eea",
                    domain=dom,
                    cohort_ref=f"eea_{dom}",
                    observation_cutoff_utc="2026-11-10T00:00:00Z",
                    window_close_utc="2026-11-12T00:00:00Z",
                    commit_timestamp_utc="2026-11-10T06:00:00Z",
                    predicted_label=pred_lbl,
                    predicted_probability=prob,
                    predicted_lead_time_hours=24.0 if pred_lbl else 0.0,
                )
                preimages.append(pre)

            for pre, (_, _, _, _, obs_lbl, baseline_ts) in zip(preimages, cases):
                append_reveal(
                    ledger_path=ledger_path,
                    private_key_source=priv,
                    revealed_prediction=pre,
                    observed_outcome={
                        "observed_label": obs_lbl,
                        "observed_event_utc": "2026-11-11T12:00:00Z" if obs_lbl else None,
                        "baseline_alert_utc": baseline_ts,
                        "sha256": "b" * 64,
                        "evidence_summary": "Verified public archive outcome.",
                    },
                    reveal_timestamp_utc="2026-11-12T06:00:00Z",
                )

            scorecard = score_verified_ledger(
                ledger_path=ledger_path,
                public_key_source=pub_path,
                private_key_source=priv,
                run_id="standalone-cr-test",
                timestamp_utc="2026-11-12T07:00:00Z",
            )
            ok, errs = verify_flat_envelope(scorecard, pub_path)
            self.assertTrue(ok, msg=errs)
            self.assertEqual(scorecard["outcome"]["revealed_and_scored"], 3)
            self.assertFalse(scorecard["outcome"]["proprietary_formula_disclosed"])
            self.assertAlmostEqual(scorecard["outcome"]["overall_metrics"]["precision"], 1.0, places=4)
            self.assertAlmostEqual(scorecard["outcome"]["overall_metrics"]["recall"], 1.0, places=4)

            # Verify JSON round-trip matches sorted-compact SHA-256
            body = {k: v for k, v in scorecard.items() if k not in {"receipt_sha256", "signature"}}
            sc_bytes = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.assertEqual(hashlib.sha256(sc_bytes).hexdigest(), scorecard["receipt_sha256"])

    def test_verify_chain_fails_closed_on_missing_or_empty_ledger(self) -> None:
        _, pub, _ = generate_ed25519_keypair(seed_bytes=hashlib.sha256(b"cr-empty-test").digest())
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "public_key.pem"
            pub_path.write_bytes(pub)
            missing_ledger = Path(tmp) / "nonexistent.jsonl"
            empty_ledger = Path(tmp) / "empty.jsonl"
            empty_ledger.write_text("", encoding="utf-8")

            res_empty_api = verify_ledger_entries([], pub_path)
            self.assertFalse(res_empty_api["verified"])
            self.assertEqual(res_empty_api["entry_count"], 0)

            rc_missing = ledger_main(["verify-chain", "--ledger", str(missing_ledger), "--public-key", str(pub_path)])
            self.assertNotEqual(rc_missing, 0)

            rc_empty = ledger_main(["verify-chain", "--ledger", str(empty_ledger), "--public-key", str(pub_path)])
            self.assertNotEqual(rc_empty, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
