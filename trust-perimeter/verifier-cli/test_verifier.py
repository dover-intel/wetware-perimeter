#!/usr/bin/env python3
"""End-to-end tests for the Wetware signed receipt verifier CLI.

Tests:
  - RFC 8032 Ed25519 test vectors (OpenSSL backend, pure-Python fallback, Node.js cross-verify)
  - RFC 8785 JCS canonicalization & strict JSON parsing (duplicate keys, NaN/Infinity)
  - All 3 live wetware.doverintel.com delivery modes (wrapped + flat envelopes)
  - Detached wetware.receipt.v1 signing & tamper-evidence
  - End-to-end CLI exit codes: 0 (OK), 2 (I/O/parse), 3 (schema/policy), 4 (PII/Art.5(1)(f)),
    5 (1-byte tamper / digest mismatch), 6 (wrong key / bad signature / key_id spoof)

Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

VERIFIER_DIR = Path(__file__).resolve().parent
GATE_DIR = VERIFIER_DIR.parent / "gate"
sys.path.insert(0, str(VERIFIER_DIR))
sys.path.insert(0, str(GATE_DIR))

import ed25519_crypto as crypto  # noqa: E402
import jcs  # noqa: E402
import wetware_verify as wv  # noqa: E402
import zero_pii_gate as gate  # noqa: E402


def _sample_payloads() -> dict[str, dict]:
    return {
        "local-engine": {
            "schema_version": "wetware.output.v1",
            "product": "local-engine",
            "run_id": "run-local-20261222-001",
            "timestamp_utc": "2026-12-22T15:00:00Z",
            "input_scope": "text_and_timing_only",
            "privacy_attestation": {
                "pii_fields_ingested": 0,
                "biometric_inputs": 0,
                "network_egress_bytes": 0,
            },
            "record_count": 1420,
            "status": "NOMINAL",
            "outcome": {"regime": "stable", "cohort_band": "tier_a"},
        },
        "drift-sentinel-feed": {
            "schema_version": "wetware.output.v1",
            "product": "drift-sentinel-feed",
            "run_id": "run-feed-20261222-002",
            "timestamp_utc": "2026-12-22T15:05:00Z",
            "cohort_region": "EU_UK_PUBLIC_ARCHIVE",
            "privacy_attestation": {
                "pii_fields_ingested": 0,
                "biometric_inputs": 0,
                "network_egress_bytes": 0,
            },
            "record_count": 1864,
            "status": "DRIFT_DETECTED",
            "outcome": {"signal_state": "elevated", "window_hours": 48},
        },
        "clean-room-eval-pack": {
            "schema_version": "wetware.output.v1",
            "product": "clean-room-eval-pack",
            "run_id": "run-pack-20261222-003",
            "timestamp_utc": "2026-12-22T15:10:00Z",
            "input_scope": "anonymized_commercial_eval",
            "privacy_attestation": {
                "pii_fields_ingested": 0,
                "biometric_inputs": 0,
                "network_egress_bytes": 0,
            },
            "record_count": 3200,
            "status": "VERIFIED",
            "outcome": {"pack_state": "clean", "canary_rows": 15},
            "zero_pii_gate_passed": True,
            "pii_included": False,
        },
    }


class TestCryptoAndJcs(unittest.TestCase):
    def test_rfc8032_test_vectors_both_backends_and_node_interop(self) -> None:
        # RFC 8032 Section 7.1 TEST 1, TEST 2, TEST 3
        vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                bytes.fromhex("72"),
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                bytes.fromhex("af82"),
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]
        for seed_h, pub_h, msg, sig_h in vectors:
            seed = bytes.fromhex(seed_h)
            pub_exp = bytes.fromhex(pub_h)
            sig_exp = bytes.fromhex(sig_h)

            kp = crypto.generate_keypair(seed)
            self.assertEqual(kp.public_bytes, pub_exp)
            self.assertEqual(crypto._pure_public_from_seed(seed), pub_exp)
            self.assertEqual(crypto.sign_bytes(seed, msg, force_pure=False), sig_exp)
            self.assertEqual(crypto.sign_bytes(seed, msg, force_pure=True), sig_exp)
            self.assertTrue(crypto.verify_bytes(pub_exp, msg, sig_exp, force_pure=False))
            self.assertTrue(crypto.verify_bytes(pub_exp, msg, sig_exp, force_pure=True))
            self.assertFalse(crypto.verify_bytes(pub_exp, msg + b"\x00", sig_exp, force_pure=True))

        # Cross-verify PEM key + signature directly inside Node.js crypto.verify
        kp = crypto.generate_keypair(bytes.fromhex(vectors[2][0]))
        msg = b'{"a":1,"b":"wetware"}'
        sig = crypto.sign_bytes(kp.private_seed, msg)
        node_code = (
            "const c = require('crypto');"
            f"const pub = c.createPublicKey({json.dumps(kp.public_pem)});"
            f"const ok = c.verify(null, Buffer.from({json.dumps(msg.decode())}), pub, Buffer.from({json.dumps(sig.hex())}, 'hex'));"
            "if (!ok) process.exit(1);"
        )
        r = subprocess.run(["node", "-e", node_code], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_jcs_canonicalization_and_strict_loads(self) -> None:
        # RFC 8785 key ordering (UTF-16 code units) & number normalization
        sample = {"b": -0.0, "a": 1.0, "\u20ac": "Euro", "\ud83d\ude00" if False else "\U0001f600": "emoji", "\ufb33": "dalet"}
        # In UTF-16: 0x0061 ('a') < 0x0062 ('b') < 0x20AC < 0xD83D (high surrogate of U+1F600) < 0xFB33
        out = jcs.canonicalize_str(sample)
        self.assertEqual(out, '{"a":1,"b":0,"\u20ac":"Euro","\U0001f600":"emoji","\ufb33":"dalet"}')

        # Duplicate keys rejected
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.strict_loads('{"a": 1, "a": 2}')

        # NaN / Infinity rejected
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.strict_loads('{"x": NaN}')
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.canonicalize({"x": float("inf")})


class TestVerifierEndToEnd(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(VERIFIER_DIR / "wetware_verify.py"), *args],
            capture_output=True,
            text=True,
        )

    def test_all_three_live_products_wrapped_and_flat_roundtrip_and_key_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            priv_pem = tdir / "signing.key.pem"
            pub_pem = tdir / "pinned.pub.pem"

            kg = self._run_cli("keygen", "--out-private", str(priv_pem), "--out-public", str(pub_pem))
            self.assertEqual(kg.returncode, 0, kg.stderr)
            kg_info = json.loads(kg.stdout)
            self.assertEqual(len(kg_info["key_id"]), 16)

            for prod, payload in _sample_payloads().items():
                p_in = tdir / f"{prod}.payload.json"
                p_in.write_text(json.dumps(payload, indent=2), encoding="utf-8")

                for mode in ("wrapped", "flat"):
                    signed_path = tdir / f"{prod}.{mode}.signed.json"
                    rs = self._run_cli(
                        "sign",
                        str(p_in),
                        "--private-key",
                        str(priv_pem),
                        "--mode",
                        mode,
                        "--attach-policy-hash",
                        "--out",
                        str(signed_path),
                    )
                    self.assertEqual(rs.returncode, 0, rs.stderr)

                    # Verify with PEM file, raw hex literal, and base64url literal
                    for pub_spec in (str(pub_pem), kg_info["public_key_hex"], kg_info["public_key_b64url"]):
                        rv = self._run_cli(
                            "verify",
                            str(signed_path),
                            "--public-key",
                            pub_spec,
                            "--expected-product",
                            prod,
                            "--expected-policy-hash",
                            gate.policy_hash(),
                        )
                        self.assertEqual(rv.returncode, wv.EXIT_OK, f"{prod}/{mode}: {rv.stdout} {rv.stderr}")
                        v_out = json.loads(rv.stdout)
                        self.assertTrue(v_out["verified"])
                        self.assertEqual(v_out["envelope_mode"], mode)
                        self.assertEqual(v_out["key_id"], kg_info["key_id"])

    def test_one_byte_tamper_wrong_key_and_forged_digest_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            priv1, pub1 = tdir / "k1.priv", tdir / "k1.pub"
            priv2, pub2 = tdir / "k2.priv", tdir / "k2.pub"
            self.assertEqual(self._run_cli("keygen", "--out-private", str(priv1), "--out-public", str(pub1)).returncode, 0)
            self.assertEqual(self._run_cli("keygen", "--out-private", str(priv2), "--out-public", str(pub2)).returncode, 0)

            payload_path = tdir / "payload.json"
            signed_path = tdir / "signed.json"
            payload_path.write_text(json.dumps(_sample_payloads()["local-engine"]), encoding="utf-8")
            self.assertEqual(
                self._run_cli("sign", str(payload_path), "--private-key", str(priv1), "--mode", "wrapped", "--out", str(signed_path)).returncode,
                0,
            )

            # 1. Baseline passes
            self.assertEqual(self._run_cli("verify", str(signed_path), "--public-key", str(pub1)).returncode, wv.EXIT_OK)

            # 2. 1-byte tamper in payload -> EXIT_DIGEST_MISMATCH (5)
            tampered_doc = json.loads(signed_path.read_text(encoding="utf-8"))
            tampered_doc["payload"]["record_count"] = 1421  # changed 1420 -> 1421
            tampered_path = tdir / "tampered_payload.json"
            tampered_path.write_text(json.dumps(tampered_doc), encoding="utf-8")
            r_tamp = self._run_cli("verify", str(tampered_path), "--public-key", str(pub1))
            self.assertEqual(r_tamp.returncode, wv.EXIT_DIGEST_MISMATCH, r_tamp.stdout)

            # 3. Attacker recomputes receipt_sha256 for tampered payload without private key -> EXIT_SIGNATURE_INVALID (6)
            forged_doc = copy.deepcopy(tampered_doc)
            forged_doc["receipt_sha256"] = crypto.sha256_hex(jcs.canonicalize(forged_doc["payload"]))
            forged_path = tdir / "forged_digest.json"
            forged_path.write_text(json.dumps(forged_doc), encoding="utf-8")
            r_forge = self._run_cli("verify", str(forged_path), "--public-key", str(pub1))
            self.assertEqual(r_forge.returncode, wv.EXIT_SIGNATURE_INVALID, r_forge.stdout)

            # 4. Wrong pinned public key -> EXIT_SIGNATURE_INVALID (6)
            r_wrong_key = self._run_cli("verify", str(signed_path), "--public-key", str(pub2))
            self.assertEqual(r_wrong_key.returncode, wv.EXIT_SIGNATURE_INVALID, r_wrong_key.stdout)

            # 5. Tamper 1 char inside base64url signature -> EXIT_SIGNATURE_INVALID (6)
            bad_sig_doc = json.loads(signed_path.read_text(encoding="utf-8"))
            orig_sig = bad_sig_doc["signature"]["sig"]
            flipped = ("B" if orig_sig[0] != "B" else "C") + orig_sig[1:]
            bad_sig_doc["signature"]["sig"] = flipped
            bad_sig_path = tdir / "bad_sig.json"
            bad_sig_path.write_text(json.dumps(bad_sig_doc), encoding="utf-8")
            r_badsig = self._run_cli("verify", str(bad_sig_path), "--public-key", str(pub1))
            self.assertEqual(r_badsig.returncode, wv.EXIT_SIGNATURE_INVALID, r_badsig.stdout)

            # 6. Extra top-level key in wrapped envelope -> EXIT_SCHEMA_ERROR (3)
            extra_doc = json.loads(signed_path.read_text(encoding="utf-8"))
            extra_doc["sneaky_extra"] = 123
            extra_path = tdir / "extra_key.json"
            extra_path.write_text(json.dumps(extra_doc), encoding="utf-8")
            r_extra = self._run_cli("verify", str(extra_path), "--public-key", str(pub1))
            self.assertEqual(r_extra.returncode, wv.EXIT_SCHEMA_ERROR, r_extra.stdout)

            # 7. Duplicate key JSON -> EXIT_IO_OR_USAGE (2)
            dup_path = tdir / "dup.json"
            dup_path.write_text('{"payload": {}, "payload": {}, "receipt_sha256": "0"}', encoding="utf-8")
            r_dup = self._run_cli("verify", str(dup_path), "--public-key", str(pub1))
            self.assertEqual(r_dup.returncode, wv.EXIT_IO_OR_USAGE)

    def test_validly_signed_pii_and_art51f_payloads_rejected(self) -> None:
        kp = crypto.generate_keypair()

        # Construct a cryptographically VALID signed envelope whose outcome contains PII
        pii_payload = _sample_payloads()["local-engine"]
        pii_payload["outcome"] = {"note": "Contact user@example.com or CPF 529.982.247-25"}
        canon = jcs.canonicalize(pii_payload)
        valid_sig = crypto.sign_bytes(kp.private_seed, canon)
        pii_envelope = {
            "payload": pii_payload,
            "receipt_sha256": crypto.sha256_hex(canon),
            "signature": {
                "alg": "ed25519",
                "sig": crypto.b64url_encode(valid_sig),
                "key_id": kp.key_id,
            },
        }
        res = wv.verify_envelope(pii_envelope, kp.public_bytes)
        self.assertFalse(res.ok)
        self.assertEqual(res.exit_code, wv.EXIT_PII_VIOLATION)
        self.assertTrue(len(res.gate_findings or []) >= 2)

        # CLI `sign` must also refuse to sign a PII-tainted payload
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            priv = tdir / "priv.pem"
            priv.write_text(kp.private_pem, encoding="utf-8")
            bad_p = tdir / "pii.json"
            bad_p.write_text(json.dumps(pii_payload), encoding="utf-8")
            rs = self._run_cli("sign", str(bad_p), "--private-key", str(priv))
            self.assertEqual(rs.returncode, wv.EXIT_PII_VIOLATION)

        # Validly signed Art. 5(1)(f) workplace monitoring payload must also be rejected
        art_payload = _sample_payloads()["local-engine"]
        art_payload["outcome"] = {"use_case": "employee_monitoring", "status": "flagged"}
        canon2 = jcs.canonicalize(art_payload)
        art_envelope = {
            "payload": art_payload,
            "receipt_sha256": crypto.sha256_hex(canon2),
            "signature": {
                "alg": "ed25519",
                "sig": crypto.b64url_encode(crypto.sign_bytes(kp.private_seed, canon2)),
                "key_id": kp.key_id,
            },
        }
        res2 = wv.verify_envelope(art_envelope, kp.public_bytes)
        self.assertFalse(res2.ok)
        self.assertEqual(res2.exit_code, wv.EXIT_PII_VIOLATION)

    def test_detached_receipt_sign_verify_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            priv, pub = tdir / "k.priv", tdir / "k.pub"
            self.assertEqual(self._run_cli("keygen", "--out-private", str(priv), "--out-public", str(pub)).returncode, 0)

            payload_path = tdir / "pack.json"
            receipt_path = tdir / "pack.receipt.json"
            payload = _sample_payloads()["clean-room-eval-pack"]
            payload_path.write_text(json.dumps(payload), encoding="utf-8")

            rs = self._run_cli(
                "sign-detached",
                str(payload_path),
                "--private-key",
                str(priv),
                "--product",
                "clean-room-eval-pack",
                "--payload-schema-version",
                "wetware.output.v1",
                "--out",
                str(receipt_path),
            )
            self.assertEqual(rs.returncode, 0, rs.stderr)

            rv = self._run_cli(
                "verify-detached",
                str(payload_path),
                "--receipt",
                str(receipt_path),
                "--public-key",
                str(pub),
                "--expected-policy-hash",
                gate.policy_hash(),
            )
            self.assertEqual(rv.returncode, wv.EXIT_OK, rv.stdout + rv.stderr)

            # Tamper timestamp_utc in detached receipt -> EXIT_SIGNATURE_INVALID (6)
            rc = json.loads(receipt_path.read_text(encoding="utf-8"))
            rc["timestamp_utc"] = "2026-12-22T15:11:00Z"
            tampered_rc = tdir / "tampered.receipt.json"
            tampered_rc.write_text(json.dumps(rc), encoding="utf-8")
            rv_t = self._run_cli("verify-detached", str(payload_path), "--receipt", str(tampered_rc), "--public-key", str(pub))
            self.assertEqual(rv_t.returncode, wv.EXIT_SIGNATURE_INVALID, rv_t.stdout)

            # Policy hash downgrade -> EXIT_SCHEMA_ERROR (3)
            rv_pol = self._run_cli(
                "verify-detached",
                str(payload_path),
                "--receipt",
                str(receipt_path),
                "--public-key",
                str(pub),
                "--expected-policy-hash",
                "0" * 64,
            )
            self.assertEqual(rv_pol.returncode, wv.EXIT_SCHEMA_ERROR, rv_pol.stdout)

    def test_canonicalize_cli_and_sorted_compact_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            p_path = tdir / "sample.json"
            payload = _sample_payloads()["drift-sentinel-feed"]
            p_path.write_text(json.dumps(payload, indent=4), encoding="utf-8")

            r_jcs = self._run_cli("canonicalize", str(p_path), "--canonicalization", "jcs")
            r_sc = self._run_cli("canonicalize", str(p_path), "--canonicalization", "sorted-compact")
            self.assertEqual(r_jcs.returncode, 0, r_jcs.stderr)
            self.assertEqual(r_sc.returncode, 0, r_sc.stderr)
            # For ASCII keys & exact integers, RFC 8785 JCS and sorted-keys-utf8-compact-json are byte-identical
            self.assertEqual(json.loads(r_jcs.stdout)["sha256"], json.loads(r_sc.stdout)["sha256"])

    def test_schema_files_valid_and_aligned(self) -> None:
        schemas_dir = VERIFIER_DIR.parent / "schemas"
        expected_files = {
            "wetware-input-record.schema.json",
            "wetware-delivery-envelope.schema.json",
            "wetware-receipt.schema.json",
        }
        actual_files = {p.name for p in schemas_dir.glob("*.schema.json")}
        self.assertEqual(actual_files, expected_files)
        for name in expected_files:
            doc = json.loads((schemas_dir / name).read_text(encoding="utf-8"))
            self.assertEqual(doc["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertTrue(doc["$id"].startswith("https://wetware.doverintel.com/schemas/"))

    def test_flat_envelope_smuggling_and_outer_pii_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            priv, pub = tdir / "k.priv", tdir / "k.pub"
            self.assertEqual(self._run_cli("keygen", "--out-private", str(priv), "--out-public", str(pub)).returncode, 0)

            p_in = tdir / "local.json"
            signed_flat = tdir / "local.flat.json"
            p_in.write_text(json.dumps(_sample_payloads()["local-engine"]), encoding="utf-8")
            self.assertEqual(
                self._run_cli("sign", str(p_in), "--private-key", str(priv), "--mode", "flat", "--out", str(signed_flat)).returncode,
                0,
            )

            # Baseline flat envelope verifies
            self.assertEqual(self._run_cli("verify", str(signed_flat), "--public-key", str(pub)).returncode, wv.EXIT_OK)

            # 1. Inject extra flat envelope keys with smuggled PII into validly signed flat envelope
            smuggled = json.loads(signed_flat.read_text(encoding="utf-8"))
            smuggled["public_key"] = "smuggled.pii@example.com"
            smuggled["hmac_sha256"] = "unverified"
            smuggled_path = tdir / "smuggled.flat.json"
            smuggled_path.write_text(json.dumps(smuggled), encoding="utf-8")

            # Strict schema mode MUST reject extra flat envelope keys with EXIT_SCHEMA_ERROR (3)
            r_strict = self._run_cli("verify", str(smuggled_path), "--public-key", str(pub))
            self.assertEqual(r_strict.returncode, wv.EXIT_SCHEMA_ERROR, r_strict.stdout)

            # Even with --skip-schema-check, outer envelope MUST fail Zero-PII gate with EXIT_PII_VIOLATION (4)
            r_skip = self._run_cli("verify", str(smuggled_path), "--public-key", str(pub), "--skip-schema-check")
            self.assertEqual(r_skip.returncode, wv.EXIT_PII_VIOLATION, r_skip.stdout)
            findings = json.loads(r_skip.stdout)["gate_findings"]
            self.assertTrue(any(f["code"] == "PII_EMAIL" for f in findings), findings)

            # 2. Inject non-PII extra flat envelope key (e.g. hmac_sha256) -> rejected in strict mode (exit 3)
            extra_flat = json.loads(signed_flat.read_text(encoding="utf-8"))
            extra_flat["hmac_sha256"] = "a" * 64
            extra_flat_path = tdir / "extra.flat.json"
            extra_flat_path.write_text(json.dumps(extra_flat), encoding="utf-8")
            r_extra = self._run_cli("verify", str(extra_flat_path), "--public-key", str(pub))
            self.assertEqual(r_extra.returncode, wv.EXIT_SCHEMA_ERROR, r_extra.stdout)

    def test_v1_engine_pack_manifests_and_exporter_envelopes_jcs_and_sorted_compact(self) -> None:
        # Synthetic clean-room envelopes matching Wetware v1 pack manifest and
        # telemetry exporter field structures (zero proprietary scoring constants or formulas).
        hex_a = "a" * 64
        hex_b = "b" * 64
        hex_c = "c" * 64
        adas_manifest_payload = {
            "schema_version": "wetware.output.v1",
            "product": "cleanroom-pack",
            "run_id": "ww-adas-bench-v0.1.0-cycle-20261222T061554Z",
            "timestamp_utc": "2026-12-22T06:15:54Z",
            "input_scope": "text_and_timing_only",
            "privacy_attestation": {
                "pii_fields_ingested": 0,
                "biometric_inputs": 0,
                "network_egress_bytes": 0,
            },
            "artifacts": [
                {"name": "DATASHEET.md", "bytes": 4369, "sha256": hex_a},
                {"name": "records.jsonl", "bytes": 30239, "sha256": hex_b},
                {"name": "records.parquet", "bytes": 18951, "sha256": hex_c},
            ],
            "summary": {
                "artifact_files": ["DATASHEET.md", "records.jsonl", "records.parquet"],
                "biometric_fields_extracted": 0,
                "cohort_count": 5,
                "pack_name": "adas-bench",
                "pack_schema": "wetware.adas_bench.v1",
                "pack_version": "0.1.0",
                "pii_included": False,
                "raw_text_included": False,
                "record_count": 30,
                "source_bundle_sha256": hex_a,
                "zero_pii_verified": True,
            },
        }
        htsc_manifest_payload = {
            "schema_version": "wetware.output.v1",
            "product": "cleanroom-pack",
            "run_id": "ww-htsc-bench-v0.1.0-cycle-20261222T061554Z",
            "timestamp_utc": "2026-12-22T06:15:54Z",
            "input_scope": "text_and_timing_only",
            "privacy_attestation": {
                "pii_fields_ingested": 0,
                "biometric_inputs": 0,
                "network_egress_bytes": 0,
            },
            "artifacts": [
                {"name": "DATASHEET.md", "bytes": 4115, "sha256": hex_a},
                {"name": "cohort_deltas.json", "bytes": 12654, "sha256": hex_b},
                {"name": "records.jsonl", "bytes": 57102, "sha256": hex_c},
            ],
            "summary": {
                "artifact_files": ["DATASHEET.md", "cohort_deltas.json", "records.jsonl"],
                "biometric_fields_extracted": 0,
                "cohort_count": 8,
                "pack_name": "htsc-bench",
                "pack_schema": "wetware.htsc_bench.v1",
                "pack_version": "0.1.0",
                "pii_included": False,
                "raw_text_included": False,
                "record_count": 60,
                "zero_pii_verified": True,
            },
        }
        exporter_drift_feed_payload = {
            "schema_version": "wetware.output.v1",
            "schema": "wetware.intelligence.feed.v1",
            "product": "drift-feed",
            "run_id": "ww-drift-feed-20261222T063000Z",
            "timestamp_utc": "2026-12-22T06:30:00Z",
            "generated_at": "2026-12-22T06:30:00Z",
            "input_scope": "text_and_timing_only",
            "pack_type": "creative_attention_feed",
            "privacy_attestation": {
                "pii_fields_ingested": 0,
                "biometric_inputs": 0,
                "network_egress_bytes": 0,
            },
            "biometric_fields_extracted": 0,
            "raw_text_included": False,
            "pii_included": False,
            "invertible": False,
            "kernel_version": "1.0.0",
            "kernel_backend": "opaque_compiled",
            "model_version": "wetware-kernel/1.0.0",
            "parameter_seed": 20261222,
            "saturation_curve": {"opaque_profile": "black_box_v1"},
            "holdout_calibration_error": {"opaque_metric": "oos_band_v1"},
            "cohort_count": 1,
            "record_count": 12,
            "cohorts": [
                {"cohort_id": "eea_retail_q4", "regime_status": "STABLE", "item_count": 12}
            ],
            "release_gate_notice": ["Zero-PII non-biometric telemetry only; no raw text included."],
            "summary": {"pack_type": "creative_attention_feed", "cohort_count": 1, "record_count": 12},
        }
        exporter_bundle_payload = {
            "schema_version": "wetware.output.v1",
            "schema": "wetware.cleanroom.pack.v1",
            "product": "cleanroom-pack",
            "run_id": "ww-cleanroom-bundle-20261222T063500Z",
            "timestamp_utc": "2026-12-22T06:35:00Z",
            "generated_at": "2026-12-22T06:35:00Z",
            "input_scope": "text_and_timing_only",
            "pack_type": "all",
            "privacy_attestation": {
                "pii_fields_ingested": 0,
                "biometric_inputs": 0,
                "network_egress_bytes": 0,
            },
            "zero_pii_gate_passed": True,
            "biometric_fields_extracted": 0,
            "raw_text_included": False,
            "pii_included": False,
            "invertible": False,
            "packs": {
                "creative_attention_feed": {"record_count": 12, "cohort_count": 1},
                "ai_behavioral_pack": {"record_count": 24, "allowed_front_tiers": ["tier_a"]},
            },
            "sha256sums": {
                "creative_attention_feed.json": hex_a,
                "ai_behavioral_pack.json": hex_b,
            },
            "release_gate_notice": ["Zero-PII clean-room export bundle."],
            "summary": {"pack_type": "all", "total_records": 36, "zero_pii_gate_passed": True},
        }
        eval_only_pack_payload = copy.deepcopy(_sample_payloads()["clean-room-eval-pack"])
        eval_only_pack_payload["eval_only"] = True
        eval_only_pack_payload["training_prohibited"] = True

        cases = [
            ("adas", adas_manifest_payload, "v1-pack-manifest"),
            ("htsc", htsc_manifest_payload, "v1-pack-manifest"),
            ("exporter_feed", exporter_drift_feed_payload, "v1-exporter-feed"),
            ("exporter_bundle", exporter_bundle_payload, "v1-exporter-feed"),
            ("eval_only_pack", eval_only_pack_payload, "live-ai-eval-pack"),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            priv, pub = tdir / "k.priv", tdir / "k.pub"
            priv2, pub2 = tdir / "k2.priv", tdir / "k2.pub"
            self.assertEqual(self._run_cli("keygen", "--out-private", str(priv), "--out-public", str(pub)).returncode, 0)
            self.assertEqual(self._run_cli("keygen", "--out-private", str(priv2), "--out-public", str(pub2)).returncode, 0)

            for name, payload, expected_variant in cases:
                in_path = tdir / f"{name}.json"
                in_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

                for mode in ("flat", "wrapped"):
                    for canon in ("jcs", "sorted-compact"):
                        out_path = tdir / f"{name}.{mode}.{canon}.signed.json"
                        rs = self._run_cli(
                            "sign",
                            str(in_path),
                            "--private-key",
                            str(priv),
                            "--mode",
                            mode,
                            "--canonicalization",
                            canon,
                            "--out",
                            str(out_path),
                        )
                        self.assertEqual(rs.returncode, 0, f"{name}/{mode}/{canon}: {rs.stderr}")

                        rv = self._run_cli(
                            "verify",
                            str(out_path),
                            "--public-key",
                            str(pub),
                            "--canonicalization",
                            canon,
                        )
                        self.assertEqual(rv.returncode, wv.EXIT_OK, f"{name}/{mode}/{canon}: {rv.stdout} {rv.stderr}")
                        v_out = json.loads(rv.stdout)
                        self.assertTrue(v_out["verified"])
                        self.assertEqual(v_out["payload_variant"], expected_variant)

            # Anti-smuggling, tamper, schema, wrong-key, and PII rejection on Wetware v1 pack/exporter envelopes
            adas_flat = tdir / "adas.flat.jcs.signed.json"
            feed_flat = tdir / "exporter_feed.flat.jcs.signed.json"

            # 1. Smuggled flat envelope key + PII -> exit 3 (strict), exit 4 (--skip-schema-check)
            smuggled = json.loads(adas_flat.read_text(encoding="utf-8"))
            smuggled["public_key"] = "smuggled.pii@example.com"
            smuggled["hmac_sha256"] = "unverified"
            smuggled_path = tdir / "adas.smuggled.json"
            smuggled_path.write_text(json.dumps(smuggled), encoding="utf-8")
            self.assertEqual(self._run_cli("verify", str(smuggled_path), "--public-key", str(pub)).returncode, wv.EXIT_SCHEMA_ERROR)
            self.assertEqual(
                self._run_cli("verify", str(smuggled_path), "--public-key", str(pub), "--skip-schema-check").returncode,
                wv.EXIT_PII_VIOLATION,
            )

            # 2. Unknown extra top-level property on v1-exporter-feed -> exit 3 (additionalProperties: false)
            extra_prop = json.loads(feed_flat.read_text(encoding="utf-8"))
            extra_prop["unexpected_field"] = "nope"
            extra_prop_path = tdir / "feed.extra.json"
            extra_prop_path.write_text(json.dumps(extra_prop), encoding="utf-8")
            self.assertEqual(self._run_cli("verify", str(extra_prop_path), "--public-key", str(pub)).returncode, wv.EXIT_SCHEMA_ERROR)

            # 3. 1-byte tamper in adas artifacts[0].bytes -> exit 5 (digest mismatch)
            tampered_adas = json.loads(adas_flat.read_text(encoding="utf-8"))
            tampered_adas["artifacts"][0]["bytes"] = 4370
            tampered_adas_path = tdir / "adas.tampered.json"
            tampered_adas_path.write_text(json.dumps(tampered_adas), encoding="utf-8")
            self.assertEqual(self._run_cli("verify", str(tampered_adas_path), "--public-key", str(pub)).returncode, wv.EXIT_DIGEST_MISMATCH)

            # 4. Wrong pinned key -> exit 6
            self.assertEqual(self._run_cli("verify", str(adas_flat), "--public-key", str(pub2)).returncode, wv.EXIT_SIGNATURE_INVALID)

            # 5. raw_text_included: true on v1-exporter-feed -> exit 3
            raw_true = json.loads(feed_flat.read_text(encoding="utf-8"))
            raw_true["raw_text_included"] = True
            raw_true_path = tdir / "feed.rawtrue.json"
            raw_true_path.write_text(json.dumps(raw_true), encoding="utf-8")
            self.assertEqual(self._run_cli("verify", str(raw_true_path), "--public-key", str(pub)).returncode, wv.EXIT_SCHEMA_ERROR)

            # 6. Validly signed v1-exporter-feed with PII inside cohorts -> exit 4
            kp = crypto.generate_keypair()
            pii_feed = copy.deepcopy(exporter_drift_feed_payload)
            pii_feed["cohorts"] = [{"cohort_id": "eea_q4", "note": "Reach buyer@example.com"}]
            canon_pii = jcs.canonicalize(pii_feed)
            pii_flat = dict(pii_feed)
            pii_flat["receipt_sha256"] = crypto.sha256_hex(canon_pii)
            pii_flat["signature"] = {
                "alg": "ed25519",
                "sig": crypto.b64url_encode(crypto.sign_bytes(kp.private_seed, canon_pii)),
                "key_id": kp.key_id,
            }
            res_pii = wv.verify_envelope(pii_flat, kp.public_bytes)
            self.assertFalse(res_pii.ok)
            self.assertEqual(res_pii.exit_code, wv.EXIT_PII_VIOLATION)

            # 7. Validly signed v1-exporter-feed with PII smuggled in sha256sums object keys -> exit 4
            for bad_key in ("alice@example.com", "call_415-555-0199.txt"):
                key_smuggle = copy.deepcopy(exporter_bundle_payload)
                key_smuggle["sha256sums"] = {bad_key: hex_a}
                canon_ks = jcs.canonicalize(key_smuggle)
                ks_flat = dict(key_smuggle)
                ks_flat["receipt_sha256"] = crypto.sha256_hex(canon_ks)
                ks_flat["signature"] = {
                    "alg": "ed25519",
                    "sig": crypto.b64url_encode(crypto.sign_bytes(kp.private_seed, canon_ks)),
                    "key_id": kp.key_id,
                }
                res_ks = wv.verify_envelope(ks_flat, kp.public_bytes)
                self.assertFalse(res_ks.ok, f"Failed to reject key smuggling {bad_key}")
                self.assertEqual(res_ks.exit_code, wv.EXIT_PII_VIOLATION)


if __name__ == "__main__":
    unittest.main(verbosity=2)
