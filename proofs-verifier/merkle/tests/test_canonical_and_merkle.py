"""Standalone unit tests for canonical JSON, Ed25519 receipts, Merkle proofs, and canary verification."""

from __future__ import annotations

import hashlib
import json
import math
import sys
import unittest
from pathlib import Path

MERKLE_DIR = Path(__file__).resolve().parents[1]
SAMPLES_DIR = MERKLE_DIR.parent / "samples" / "canary-format-sample"
if str(MERKLE_DIR) not in sys.path:
    sys.path.insert(0, str(MERKLE_DIR))

from canonical import canonical_json_bytes, canonical_json_str, sha256_hex  # noqa: E402
from crypto import (  # noqa: E402
    generate_ed25519_keypair,
    public_key_b64url,
    public_key_hex,
    public_key_id,
    sign_flat_envelope,
    verify_flat_envelope,
)
from merkle import MerkleTree, verify_inclusion_proof  # noqa: E402
from verify_batch import verify_pack_dir  # noqa: E402


class TestCanonicalAndMerkle(unittest.TestCase):
    def test_canonical_sorting_and_negative_zero(self) -> None:
        a = {"z": 1, "a": {"d": -0.0, "b": 2.0, "c": True}, "m": [1, 2.5]}
        b = {"m": [1, 2.5], "a": {"c": True, "b": 2, "d": 0}, "z": 1}
        self.assertEqual(canonical_json_str(a), canonical_json_str(b))
        self.assertEqual(canonical_json_str(a), '{"a":{"b":2,"c":true,"d":0},"m":[1,2.5],"z":1}')

    def test_canonical_rejects_non_finite_floats(self) -> None:
        with self.assertRaises(ValueError):
            canonical_json_str({"x": math.nan})
        with self.assertRaises(ValueError):
            canonical_json_str({"x": math.inf})

    def test_ed25519_flat_envelope_sign_verify_and_tamper(self) -> None:
        priv, pub, kid = generate_ed25519_keypair(seed_bytes=hashlib.sha256(b"unit-key-1").digest())
        _, wrong_pub, _ = generate_ed25519_keypair(seed_bytes=hashlib.sha256(b"unit-key-2").digest())

        self.assertEqual(len(kid), 16)
        self.assertEqual(kid, public_key_id(pub))

        payload = {
            "schema_version": "wetware.output.v1",
            "product": "clean-room-eval-pack",
            "run_id": "test-run-001",
            "timestamp_utc": "2026-12-22T23:00:00Z",
            "privacy_attestation": {
                "pii_fields_ingested": 0,
                "biometric_inputs": 0,
                "network_egress_bytes": 0,
            },
            "record_count": 10,
            "status": "VERIFIED",
            "outcome": {"ok": True},
        }
        signed = sign_flat_envelope(payload, priv)
        self.assertEqual(signed["signature"]["alg"], "ed25519")
        self.assertEqual(signed["signature"]["key_id"], kid)
        self.assertEqual(len(signed["signature"]["sig"]), 86)

        for key_repr in (pub, public_key_hex(pub), public_key_b64url(pub)):
            ok, errs = verify_flat_envelope(signed, key_repr)
            self.assertTrue(ok, msg=f"Expected valid verification, got {errs}")

        tampered = dict(signed)
        tampered["record_count"] = 11
        ok, errs = verify_flat_envelope(tampered, pub)
        self.assertFalse(ok)
        self.assertTrue(any("receipt_sha256" in e for e in errs))

        ok, errs = verify_flat_envelope(signed, wrong_pub)
        self.assertFalse(ok)
        self.assertTrue(any("key_id" in e or "signature" in e for e in errs))

    def test_sign_flat_envelope_sorted_compact_and_jcs_parity(self) -> None:
        priv, pub, _ = generate_ed25519_keypair(seed_bytes=hashlib.sha256(b"unit-key-parity").digest())
        payload = {
            "schema_version": "wetware.output.v1",
            "product": "clean-room-eval-pack",
            "run_id": "parity-run-001",
            "timestamp_utc": "2026-12-22T23:00:00Z",
            "privacy_attestation": {
                "pii_fields_ingested": 0,
                "biometric_inputs": 0,
                "network_egress_bytes": 0,
            },
            "record_count": 15,
            "status": "VERIFIED",
            "outcome": {"canary_ratio_pct": 2.0, "zero_neg": -0.0, "nested": {"lead": 36.0, "brier": 0.079}},
        }
        signed = sign_flat_envelope(payload, priv)
        self.assertIs(type(signed["outcome"]["canary_ratio_pct"]), int)
        self.assertEqual(signed["outcome"]["canary_ratio_pct"], 2)
        self.assertIs(type(signed["outcome"]["zero_neg"]), int)
        self.assertEqual(signed["outcome"]["zero_neg"], 0)
        self.assertIs(type(signed["outcome"]["nested"]["lead"]), int)
        self.assertEqual(signed["outcome"]["nested"]["lead"], 36)

        body = {k: v for k, v in signed.items() if k not in {"receipt_sha256", "signature"}}
        sorted_compact = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.assertEqual(sha256_hex(sorted_compact), signed["receipt_sha256"])
        ok, errs = verify_flat_envelope(signed, pub)
        self.assertTrue(ok, msg=f"Expected valid verification, got {errs}")

    def test_merkle_tree_inclusion_proofs_and_tamper_rejection(self) -> None:
        records = [{"id": f"r_{i}", "val": i * 3} for i in range(17)]
        tree = MerkleTree.from_records(records)
        for idx, rec in enumerate(records):
            proof = tree.inclusion_proof(idx).to_dict()
            self.assertTrue(verify_inclusion_proof(canonical_json_bytes(rec), proof, tree.root_hex))

            # Tampered leaf fails
            bad_rec = dict(rec, val=rec["val"] + 1)
            self.assertFalse(verify_inclusion_proof(canonical_json_bytes(bad_rec), proof, tree.root_hex))

        # Wrong root fails
        p0 = tree.inclusion_proof(0).to_dict()
        self.assertFalse(verify_inclusion_proof(canonical_json_bytes(records[0]), p0, "0" * 64))

    def test_canary_format_sample_end_to_end_verification(self) -> None:
        report = verify_pack_dir(SAMPLES_DIR)
        self.assertTrue(report["verified"], msg=f"Canary sample failed: {report['errors']}")
        self.assertEqual(report["checks"]["records_verified"], 15)
        self.assertEqual(report["checks"]["merkle_inclusion_proofs_passed"], 15)
        self.assertTrue(report["checks"]["merkle_inclusion_proofs_verified"])
        self.assertTrue(report["checks"]["nutrition_card_reconciled"])
        self.assertEqual(report["checks"]["cleanroom_pii_failures"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
