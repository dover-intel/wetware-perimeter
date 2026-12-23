#!/usr/bin/env python3
"""End-to-end tests for the Wetware engine ABI conformance suite."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

CONFORMANCE_DIR = Path(__file__).resolve().parents[1]
CONTAINMENT_DIR = CONFORMANCE_DIR.parent
RELEASE_DIR = CONTAINMENT_DIR / "release-signing"
TRUST_SCHEMAS_DIR = CONTAINMENT_DIR.parent / "trust-perimeter" / "schemas"
for p in (CONFORMANCE_DIR, RELEASE_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import mock_stub_engine as mse  # noqa: E402
import release_manifest as rm  # noqa: E402
import run_conformance as rc  # noqa: E402


class ConformanceSuiteTests(unittest.TestCase):
    def test_compact_vector_count_and_input_schema_alignment(self) -> None:
        suite = json.loads(
            (CONFORMANCE_DIR / "vectors" / "conformance_vectors_v1.json").read_text(encoding="utf-8")
        )
        vectors = suite["vectors"]
        self.assertEqual(len(vectors), 20, "Compact conformance suite must contain exactly 20 vectors")
        self.assertTrue(15 <= len(vectors) <= 25)

        # Cross-check against trust-perimeter wetware-input-record.schema.json when present
        schema_path = TRUST_SCHEMAS_DIR / "wetware-input-record.schema.json"
        if schema_path.is_file():
            input_schema = json.loads(schema_path.read_text(encoding="utf-8"))
            allowed_top = set(input_schema["properties"].keys())
            required_top = set(input_schema["required"])
            allowed_meta = set(input_schema["properties"]["metadata"]["properties"].keys())
            allowed_event = set(input_schema["$defs"]["sequenceEvent"]["properties"].keys())
            for vec in vectors:
                if vec["expected_exit_code"] != 0:
                    continue
                inp = vec["request"]["input"]
                self.assertTrue(
                    required_top.issubset(inp.keys()),
                    f"{vec['id']} missing required wetware.input.v1 keys: {required_top - set(inp.keys())}",
                )
                self.assertEqual(
                    set(inp.keys()) - allowed_top,
                    set(),
                    f"{vec['id']} has non-schema top-level keys",
                )
                self.assertEqual(inp["schema_version"], "wetware.input.v1")
                self.assertEqual(
                    inp["eu_ai_act_art5_1_f_attestation"],
                    {
                        "workplace_or_hr_use": False,
                        "education_or_student_use": False,
                        "biometric_or_av_input": False,
                    },
                )
                if "metadata" in inp:
                    self.assertEqual(set(inp["metadata"].keys()) - allowed_meta, set())
                for ev in inp.get("events", []):
                    self.assertEqual(set(ev.keys()) - allowed_event, set())

    def test_mock_stub_clearly_labeled_non_production(self) -> None:
        src = (CONFORMANCE_DIR / "mock_stub_engine.py").read_text(encoding="utf-8")
        self.assertIn("MOCK_STUB_NOT_PRODUCTION", src)
        self.assertEqual(mse.ENGINE_BUILD_TAG, "MOCK_STUB_NOT_PRODUCTION")
        self.assertIn("MOCK_STUB_NOT_PRODUCTION", mse.ENGINE_VERSION)

    def test_conformance_suite_passes_direct_100x_repeatability(self) -> None:
        report = rc.run_suite(
            engine_path=CONFORMANCE_DIR / "mock_stub_engine.py",
            repeat_count=100,
        )
        self.assertTrue(report["passed"], f"Conformance failures: {report['failures']}")
        self.assertEqual(report["vector_count"], 20)
        self.assertEqual(report["repeatability_runs"], 100)
        self.assertIsNotNone(report["repeatability_sha256"])
        self.assertEqual(report["engine_mode"], "MOCK_STUB_NOT_PRODUCTION")
        self.assertEqual(
            report["summary_scores"]["boundary_rejections"],
            {"V16": 11, "V17": 11, "V18": 11, "V19": 12, "V20": 12},
        )

    def test_conformance_suite_passes_via_signed_hermetic_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            (dist / "bin").mkdir(parents=True)
            engine_copy = dist / "bin" / "mock_stub_engine.py"
            engine_copy.write_bytes((CONFORMANCE_DIR / "mock_stub_engine.py").read_bytes())
            engine_copy.chmod(engine_copy.stat().st_mode | stat.S_IXUSR)

            kp = rm.generate_keypair(root / "keys")
            priv = rm.load_private_key(Path(kp["private_key_path"]))
            manifest = rm.build_signed_manifest(
                version="0.1.0",
                artifacts=[{"path": "bin/mock_stub_engine.py", "kind": "test-double", "platform": "linux/amd64"}],
                private_key=priv,
                base_dir=dist,
            )
            mpath = dist / "RELEASE_MANIFEST.json"
            mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

            report = rc.run_suite(
                engine_path=engine_copy,
                repeat_count=10,
                via_runner=True,
                manifest_path=mpath,
                public_key_ref=kp["public_key_pem_path"],
                runtime="local-hermetic",
            )
            self.assertTrue(report["passed"], f"Runner conformance failures: {report['failures']}")
            self.assertTrue(report["via_runner"])

            # Verify signed flat & wrapped envelopes match wetware-delivery-envelope.schema.json + Ed25519 signature
            vectors = json.loads(
                (CONFORMANCE_DIR / "vectors" / "conformance_vectors_v1.json").read_text(encoding="utf-8")
            )
            req_bytes = rc.canonical_json_bytes(vectors["vectors"][0]["request"])
            pub = rm.load_public_key(Path(kp["public_key_pem_path"]))

            for mode in ("flat", "wrapped"):
                code, out_bytes = mse.process_request(
                    req_bytes,
                    sign_key_path=Path(kp["private_key_path"]),
                    envelope_mode=mode,
                )
                self.assertEqual(code, 0)
                env = json.loads(out_bytes.decode("utf-8"))
                sig_block = env["signature"]
                self.assertEqual(sig_block["alg"], "ed25519")
                self.assertRegex(sig_block["key_id"], r"^[0-9a-f]{16}$")
                self.assertRegex(sig_block["sig"], r"^[A-Za-z0-9_-]{86}={0,2}$")
                payload = env["payload"] if mode == "wrapped" else {
                    k: v for k, v in env.items() if k not in rc.ENVELOPE_STRIP_KEYS
                }
                payload_bytes = rc.canonical_json_bytes(payload)
                self.assertEqual(env["receipt_sha256"], hashlib.sha256(payload_bytes).hexdigest())
                padded = sig_block["sig"] + ("=" * ((4 - len(sig_block["sig"]) % 4) % 4))
                pub.verify(base64.urlsafe_b64decode(padded), payload_bytes)

    def test_nondeterministic_engine_fails_conformance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            counter_file = root / "counter.txt"
            bad_engine = root / "nondet_engine.py"
            bad_engine.write_text(
                f"#!/usr/bin/env python3\n"
                f"import hashlib, json, sys\n"
                f"from pathlib import Path\n"
                f"p = Path({str(counter_file)!r})\n"
                f"n = int(p.read_text()) + 1 if p.exists() else 1\n"
                f"p.write_text(str(n))\n"
                f"req = json.loads(sys.stdin.read())\n"
                f"payload = {{\n"
                f"  'schema_version': 'wetware.output.v1', 'product': 'local-engine',\n"
                f"  'run_id': req['run_id'], 'timestamp_utc': req['timestamp_utc'],\n"
                f"  'input_scope': 'text_and_timing_only', 'record_count': len(req['input'].get('events', [1])),\n"
                f"  'status': 'NOMINAL',\n"
                f"  'privacy_attestation': {{'pii_fields_ingested': 0, 'biometric_inputs': 0, 'network_egress_bytes': 0}},\n"
                f"  'outcome': {{'fatigue_index': round((n % 10) / 100.0, 4), 'saturation_index': 0.1, 'drift_index': 0.1, 'signals': ['STABLE_BASELINE']}}\n"
                f"}}\n"
                f"raw = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()\n"
                f"payload['receipt_sha256'] = hashlib.sha256(raw).hexdigest()\n"
                f"print(json.dumps(payload, sort_keys=True, separators=(',', ':')))\n",
                encoding="utf-8",
            )
            report = rc.run_suite(engine_path=bad_engine, repeat_count=5)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("Repeatability" in f for f in report["failures"]),
                f"Expected repeatability failure, got: {report['failures']}",
            )

    def test_rejects_extra_wrapped_and_smuggled_flat_envelope_keys(self) -> None:
        vectors = json.loads(
            (CONFORMANCE_DIR / "vectors" / "conformance_vectors_v1.json").read_text(encoding="utf-8")
        )
        req = vectors["vectors"][0]["request"]
        req_bytes = rc.canonical_json_bytes(req)

        # Wrapped mode with extra top-level key must fail
        code_w, out_w = mse.process_request(req_bytes, envelope_mode="wrapped")
        self.assertEqual(code_w, 0)
        rc.verify_output_envelope(out_w, req)  # valid wrapped passes
        wrapped_extra = json.loads(out_w.decode("utf-8"))
        wrapped_extra["extra_smuggled"] = "nope"
        with self.assertRaises(AssertionError) as ctx_w:
            rc.verify_output_envelope(rc.canonical_json_bytes(wrapped_extra), req)
        self.assertIn("disallowed top-level keys", str(ctx_w.exception))

        # Flat mode with smuggled envelope key (e.g. public_key) must fail
        code_f, out_f = mse.process_request(req_bytes, envelope_mode="flat")
        self.assertEqual(code_f, 0)
        flat_smuggled = json.loads(out_f.decode("utf-8"))
        flat_smuggled["public_key"] = "smuggled-value"
        with self.assertRaises(AssertionError) as ctx_f:
            rc.verify_output_envelope(rc.canonical_json_bytes(flat_smuggled), req)
        self.assertIn("disallowed keys", str(ctx_f.exception))


if __name__ == "__main__":
    unittest.main()
