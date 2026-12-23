#!/usr/bin/env python3
"""Unit and adversarial bypass tests for the Wetware zero-PII gate.

Tests both Python (`zero_pii_gate.py`) and Node.js (`zero_pii_gate.mjs`) parity,
covering clean commercial payloads, all PII/secret classes, biometric/AV MIME types,
EU AI Act Art. 5(1)(f) exclusions, adversarial Unicode/URL/camelCase/nested bypasses,
non-interference sanitization, JSONL batch screening, and CLI exit codes.

Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GATE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(GATE_DIR))

import zero_pii_gate as gate  # noqa: E402


def _clean_input_record() -> dict:
    return {
        "schema_version": "wetware.input.v1",
        "record_id": "rec-campaign-2026-001",
        "product": "local-engine",
        "input_scope": "text_and_timing_only",
        "mime_type": "text/plain",
        "use_context": "creative_fatigue",
        "eu_ai_act_art5_1_f_attestation": {
            "workplace_or_hr_use": False,
            "education_or_student_use": False,
            "biometric_or_av_input": False,
        },
        "privacy_attestation": {
            "pii_fields_ingested": 0,
            "biometric_inputs": 0,
            "network_egress_bytes": 0,
        },
        "text": "Spring trail-running footwear drop — 30% lighter sole for wet gravel routes. Version 1.0.0 launched 2026-12-22T15:08:25Z.",
        "timing_events": [
            {"offset_ms": 0, "duration_ms": 2400, "channel_tag": "feed_static"},
            {"offset_ms": 14400000, "duration_ms": 2100, "channel_tag": "feed_static"},
        ],
        "metadata": {
            "campaign_bucket": "eu_q4_footwear",
            "channel": "paid_social",
            "cohort_region": "EU_UK_PUBLIC_ARCHIVE",
            "locale": "en-GB",
            "domain": "creative_fatigue",
        },
    }


def _clean_live_delivery_payloads() -> list[dict]:
    return [
        {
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
            "outcome": {"regime": "stable", "cohort_band": "tier_b"},
            "receipt_sha256": "9ba267a12d646eb78dcd1b7b46ea12d5cc4ab69e52fb3d08f0edf177193257a1",
        },
        {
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
            "outcome": {"alert_level": "elevated", "window_hours": 48},
        },
        {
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
            "outcome": {"pack_integrity": "verified", "canary_count": 15},
            "zero_pii_gate_passed": True,
            "pii_included": False,
        },
    ]


class TestZeroPiiGate(unittest.TestCase):
    def _assert_rejected(self, payload: dict, expected_code_prefix: str | None = None) -> None:
        rep = gate.screen_payload(payload)
        self.assertFalse(rep.passed, f"Expected rejection for payload: {payload}")
        if expected_code_prefix:
            codes = [f.code for f in rep.findings]
            self.assertTrue(
                any(c.startswith(expected_code_prefix) for c in codes),
                f"Expected finding starting with {expected_code_prefix!r}, got {codes}",
            )

    def test_clean_records_pass_zero_false_positives(self) -> None:
        for payload in [_clean_input_record(), *_clean_live_delivery_payloads()]:
            rep = gate.screen_payload(payload)
            self.assertTrue(rep.passed, f"Unexpected false positive findings: {rep.findings}")

    def test_clean_non_biometric_modality_passes(self) -> None:
        rec = _clean_input_record()
        rec["modality"] = "text_and_timing_only"
        rep = gate.screen_payload(rec)
        self.assertTrue(rep.passed, f"Unexpected failure: {rep.findings}")

    def test_english_at_sentences_no_false_positive(self) -> None:
        clean_sentences = [
            "Single-origin beans vacuum-sealed at origin. Priced for weekly subscribers.",
            "Daily flash pricing resets at midnight. Order before cutoff.",
            "Brake sensors engage smoothly, never abruptly at crosswalks. Keep moving.",
            "Export notes mention MP3 at 128kbps. Have you tested lossless text transcripts?",
            "Browse product specs at brandstore.com for seasonal sizing.",
        ]
        for text in clean_sentences:
            rec = _clean_input_record()
            rec["text"] = text
            rep = gate.screen_payload(rec)
            self.assertTrue(rep.passed, f"False positive on {text!r}: {rep.findings}")
            r_js = subprocess.run(
                ["node", str(GATE_DIR / "zero_pii_gate.mjs"), "-"],
                input=json.dumps(rec),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_js.returncode, 0, f"Node.js false positive on {text!r}: {r_js.stdout}")

    def test_rejects_emails_and_obfuscated_emails(self) -> None:
        cases = [
            "Contact buyer at ops.team@merchant-domain.co.uk for pricing.",
            "Write to sales [at] storefront [dot] com today.",
            "Ping alice(at)brand.io for demo.",
            "Send note to alice at brand dot com for quote.",
            "Send note to alice at brand [dot] org for quote.",
            "Spaced alice @ example . com contact.",
            "Hidden mailto:support-desk",
            "URL encoded alice%40example.com in query.",
            "Double URL encoded alice%2540example.com in query.",
            "Zero-width split: a\u200blice@\u200bexample.com",
            "Cyrillic homoglyph: \u0430lice@ex\u0430mple.com",
            "Newline split: alice\n@example.com",
            "Fullwidth: alice\uff20example\uff0ecom",
        ]
        for text in cases:
            rec = _clean_input_record()
            rec["text"] = text
            self._assert_rejected(rec, "PII_EMAIL")

    def test_rejects_phone_numbers_across_locales(self) -> None:
        cases = [
            "Call +1 (415) 555-0199 now!",
            "Reach us at 415-555-0198.",
            "WhatsApp +55 11 98765-4321 for promo.",
            "Ligacao (11) 91234-5678 hoje.",
            "International +44 20 7946 0958 support line.",
            "Obfuscated phone: 4 1 5 - 5 5 5 - 0 1 9 2",
        ]
        for text in cases:
            rec = _clean_input_record()
            rec["text"] = text
            self._assert_rejected(rec, "PII_PHONE")

    def test_rejects_ipv4_and_ipv6(self) -> None:
        for text, code in [
            ("Origin observed at 192.168.10.42 during campaign.", "PII_IPV4"),
            ("Zero-width IP 192.\u200b168.10.42 logged.", "PII_IPV4"),
            ("Gateway 203.0.113.7 logged event.", "PII_IPV4"),
            ("Client came from 2001:0db8:85a3::8a2e:0370:7334", "PII_IPV6"),
            ("Loopback ::1 leaked in header.", "PII_IPV6"),
            ("Link-local fe80::1ff:fe23:4567:890a leaked.", "PII_IPV6"),
        ]:
            rec = _clean_input_record()
            rec["text"] = text
            self._assert_rejected(rec, code)

    def test_rejects_ssn_cpf_cnpj_and_luhn_cards(self) -> None:
        # Valid synthetic checksummed CPF (52998224725) and CNPJ (11222333000181)
        self.assertTrue(gate.is_valid_cpf("52998224725"))
        self.assertFalse(gate.is_valid_cpf("52998224720"))
        self.assertTrue(gate.is_valid_cnpj("11222333000181"))
        self.assertFalse(gate.is_valid_cnpj("11222333000180"))

        cases = [
            ("Applicant SSN 123-45-6789 submitted.", "PII_SSN"),
            ("Dotted SSN 123.45.6789 submitted.", "PII_SSN"),
            ("Zero-width SSN 123\u200b-45-\u200b6789 submitted.", "PII_SSN"),
            ("ssn: 123 45 6789", "PII_SSN"),
            ("CPF 529.982.247-25 cadastrado.", "PII_CPF"),
            ("Zero-width CPF 529.982.\u200b247-25 cadastrado.", "PII_CPF"),
            ("Raw valid CPF 52998224725 in note.", "PII_CPF"),
            ("CNPJ 11.222.333/0001-81 emitted.", "PII_CNPJ"),
            ("Raw valid CNPJ 11222333000181 in note.", "PII_CNPJ"),
            ("Card 4532-0151-1283-0366 charged.", "PII_CREDIT_CARD"),
        ]
        for text, code in cases:
            rec = _clean_input_record()
            rec["text"] = text
            self._assert_rejected(rec, code)

    def test_rejects_secrets_and_social_handles(self) -> None:
        cases = [
            ("Follow @brand_founder_99 for updates.", "PII_SOCIAL_HANDLE"),
            ("Token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789", "SECRET_JWT_TOKEN"),
            ("Header Authorization: Bearer abcdef1234567890xyz", "SECRET_BEARER_TOKEN"),
            ("Leaked Stripe key sk_live_51H7xYzAbCdEfGhIj", "SECRET_STRIPE_OR_API_KEY"),
            ("GitHub PAT ghp_1234567890abcdefghij1234567890", "SECRET_GITHUB_TOKEN"),
            ("AWS key AKIAIOSFODNN7EXAMPLE", "SECRET_AWS_ACCESS_KEY"),
            ("PEM -----BEGIN " + "PRIVATE KEY----- MIIEvA", "SECRET_PEM_PRIVATE_KEY"),
            ("https://api.example.test/v1?api_key=supersecret99", "SECRET_URL_QUERY_SECRET"),
        ]
        for text, code in cases:
            rec = _clean_input_record()
            rec["text"] = text
            self._assert_rejected(rec, code)

    def test_rejects_banned_pii_and_biometric_field_names_including_obfuscations(self) -> None:
        bad_keys = [
            "email",
            "e\u200bmail",
            "emailAddress",
            "phone-number",
            "cpf",
            "ssn",
            "clientIp",
            "user_id",
            "full_name",
            "faceEmbedding",
            "voiceprint",
            "biometric_score",
            "raw_audio",
            "video_url",
            "aws_secret_access_key",
            "private_key",
        ]
        for key in bad_keys:
            rec = _clean_input_record()
            rec["metadata"] = {key: "opaque_non_pii_value"}
            self._assert_rejected(rec, "BANNED_PII_OR_BIOMETRIC_KEY")

    def test_rejects_audio_video_biometric_mime_and_data_uris(self) -> None:
        for bad_mime in [
            "audio/mpeg",
            "audio/wav; codecs=1",
            "video/mp4",
            "video/webm",
            "image/jpeg",
            "image/face",
            "application/biometric",
            "application/octet-stream",
        ]:
            rec = _clean_input_record()
            rec["mime_type"] = bad_mime
            self._assert_rejected(rec, "DISALLOWED_OR_BIOMETRIC_MIME")

        rec_mod = _clean_input_record()
        rec_mod["modality"] = "facial_video"
        self._assert_rejected(rec_mod, "DISALLOWED_OR_BIOMETRIC_MODALITY")

        for bad_text in [
            "Inline stream data:audio/wav;base64,UklGRiQAAABXQVZF",
            "Inline clip data:video/mp4;base64,AAAAIGZ0eXA=",
            "Extracted voiceprint vector attached",
            "Contains face_embedding array",
        ]:
            rec = _clean_input_record()
            rec["text"] = bad_text
            self._assert_rejected(rec, "BIOMETRIC_OR_AV_CONTENT")

    def test_rejects_eu_ai_act_art5_1_f_workplace_hr_student_education(self) -> None:
        # 1. Context values (including camelCase, zero-width, URL-encoded, array tags)
        context_cases = [
            ("use_context", "workplace_monitoring"),
            ("domain", "HR"),
            ("use_case", "employeeMonitoring"),
            ("sector", "education"),
            ("context", "Work\u200bplace"),
            ("purpose", "student%20assessment"),
            ("tags", ["q4", "classroom_monitoring"]),
            ("workflow", "recruiting_pipeline"),
            ("vertical", "k12_proctoring"),
            ("deployment_context", "human resources analytics"),
        ]
        for key, val in context_cases:
            rec = _clean_input_record()
            rec["metadata"] = {key: val}
            self._assert_rejected(rec, "EU_AI_ACT_ART5_1_F_CONTEXT")

        # 2. Banned Art. 5(1)(f) field names
        for key in [
            "employee_id",
            "employeeId",
            "student_id",
            "classroom_id",
            "hr_score",
            "workplace_eval",
            "performance_review",
            "candidate_score",
            "emotion_inference",
        ]:
            rec = _clean_input_record()
            rec["metadata"] = {key: "clean_val"}
            self._assert_rejected(rec, "EU_AI_ACT_ART5_1_F_KEY")

        # 3. Free-text Art. 5(1)(f) phrases
        for text in [
            "Pipeline configured for employee_monitoring on support shifts.",
            "Deploy emotion inference in the workplace to score teams.",
            "Automated exam proctoring and student emotion detection.",
            "Run HR screening on job applicants.",
        ]:
            rec = _clean_input_record()
            rec["text"] = text
            self._assert_rejected(rec, "EU_AI_ACT_ART5_1_F_TEXT")

        # 4. Attestation booleans flipped to true
        for field in ["workplace_or_hr_use", "education_or_student_use", "biometric_or_av_input"]:
            rec = _clean_input_record()
            rec["eu_ai_act_art5_1_f_attestation"][field] = True
            self._assert_rejected(rec, "PRIVACY_ATTESTATION_VIOLATION")

    def test_rejects_nonzero_and_bool_privacy_counters(self) -> None:
        for bad_val in [1, -1, 0.0, False, True, "0", None]:
            rec = _clean_input_record()
            rec["privacy_attestation"]["pii_fields_ingested"] = bad_val
            self._assert_rejected(rec, "NONZERO_PRIVACY_COUNTER")

        rec2 = _clean_input_record()
        rec2["privacy_attestation"]["biometric_inputs"] = 1
        self._assert_rejected(rec2, "NONZERO_PRIVACY_COUNTER")

    def test_sanitizer_noninterference_invariance(self) -> None:
        base = _clean_input_record()
        mutated = _clean_input_record()
        # Mutate out-of-schema auxiliary fields & non-allowlisted metadata & reverse metadata key order
        mutated["x_debug_trace"] = "trace-9999"
        mutated["auxiliary_caller_blob"] = {"arbitrary": [1, 2, 3]}
        mutated["metadata"] = {
            "domain": "creative_fatigue",
            "locale": "en-GB",
            "cohort_region": "EU_UK_PUBLIC_ARCHIVE",
            "channel": "paid_social",
            "campaign_bucket": "eu_q4_footwear",
            "extra_stripped_tag": "must_be_ignored",
        }
        s1 = gate.sanitize_input_record(base)
        s2 = gate.sanitize_input_record(mutated)
        self.assertEqual(
            json.dumps(s1, sort_keys=True, separators=(",", ":")),
            json.dumps(s2, sort_keys=True, separators=(",", ":")),
        )
        rep = gate.screen_payload(mutated, sanitize_input=True)
        self.assertTrue(rep.passed)

    def test_cli_single_and_jsonl_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean_path = Path(tmp) / "clean.json"
            bad_path = Path(tmp) / "bad.json"
            jsonl_ok = Path(tmp) / "batch_ok.jsonl"
            jsonl_bad = Path(tmp) / "batch_bad.jsonl"

            clean_rec = _clean_input_record()
            bad_rec = _clean_input_record()
            bad_rec["text"] = "Email leak: user@example.org"

            clean_path.write_text(json.dumps(clean_rec), encoding="utf-8")
            bad_path.write_text(json.dumps(bad_rec), encoding="utf-8")
            jsonl_ok.write_text(json.dumps(clean_rec) + "\n" + json.dumps(clean_rec) + "\n", encoding="utf-8")
            jsonl_bad.write_text(json.dumps(clean_rec) + "\n" + json.dumps(bad_rec) + "\n", encoding="utf-8")

            r_ok = subprocess.run([sys.executable, str(GATE_DIR / "zero_pii_gate.py"), str(clean_path)], capture_output=True, text=True)
            self.assertEqual(r_ok.returncode, gate.EXIT_OK, r_ok.stdout + r_ok.stderr)

            r_bad = subprocess.run([sys.executable, str(GATE_DIR / "zero_pii_gate.py"), str(bad_path)], capture_output=True, text=True)
            self.assertEqual(r_bad.returncode, gate.EXIT_POLICY_VIOLATION)

            r_jok = subprocess.run([sys.executable, str(GATE_DIR / "zero_pii_gate.py"), str(jsonl_ok)], capture_output=True, text=True)
            self.assertEqual(r_jok.returncode, gate.EXIT_OK, r_jok.stdout + r_jok.stderr)
            self.assertEqual(json.loads(r_jok.stdout)["records_scanned"], 2)

            r_jbad = subprocess.run([sys.executable, str(GATE_DIR / "zero_pii_gate.py"), str(jsonl_bad)], capture_output=True, text=True)
            self.assertEqual(r_jbad.returncode, gate.EXIT_POLICY_VIOLATION)
            self.assertEqual(json.loads(r_jbad.stdout)["records_failed"], 1)

    def test_nodejs_gate_parity_and_policy_hash(self) -> None:
        node_script = GATE_DIR / "zero_pii_gate.mjs"
        # Check identical policy hash between Python and Node.js
        p_hash_check = subprocess.run(
            ["node", "-e", f"import('{node_script}').then(m => console.log(m.policyHash()))"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(p_hash_check.stdout.strip(), gate.policy_hash())

        # Verify parity on clean record (including benign % and @ prose) and adversarial records
        clean_rec = _clean_input_record()
        clean_rec["text"] = "Save 25% today on trail gear — +12.5% grip lift. Shop @ downtown. Open daily."
        self.assertTrue(gate.screen_payload(clean_rec).passed)
        r_clean = subprocess.run(["node", str(node_script), "-"], input=json.dumps(clean_rec), capture_output=True, text=True)
        self.assertEqual(r_clean.returncode, 0, r_clean.stdout + r_clean.stderr)

        adversarial_cases = [
            ("email_zw", lambda r: r.update(text="ping a\u200blice@brand.com")),
            ("email_benign_pct_url", lambda r: r.update(text="Save 25% today — mail alice%40example.com")),
            ("email_benign_pct_double_url", lambda r: r.update(text="Save 25% today — mail alice%2540example.com")),
            ("email_at_obf_dot", lambda r: r.update(text="Write alice@example[dot]com soon.")),
            ("email_spaced_at_word_dot", lambda r: r.update(text="Write alice @ example dot com soon.")),
            ("email_spaced_at_nonlisted_tld", lambda r: r.update(text="Write alice @ example . agency soon.")),
            ("phone_eu_fr", lambda r: r.update(text="Direct mobile +33 6 12 34 56 78 available.")),
            ("phone_eu_de", lambda r: r.update(text="Hotline +49 170 12 34 567 active.")),
            ("cpf", lambda r: r.update(text="cpf 52998224725")),
            ("ssn", lambda r: r.update(text="123-45-6789")),
            ("ipv6", lambda r: r.update(text="host 2001:db8::42")),
            ("mime_audio_mpeg", lambda r: r.update(mime_type="audio/mpeg")),
            ("text_audio_wildcard", lambda r: r.update(text="Accept header audio/* stream")),
            ("text_video_wildcard", lambda r: r.update(text="Accept header video/* stream")),
            ("text_audio_m4a", lambda r: r.update(text="Payload codec audio/x-m4a embedded")),
            ("text_audio_mp4a", lambda r: r.update(text="Payload codec audio/mp4a-latm embedded")),
            ("text_audio_l16", lambda r: r.update(text="PCM stream audio/l16 attached")),
            ("text_audio_xflac", lambda r: r.update(text="Lossless audio/x-flac clip")),
            ("text_audio_xaac", lambda r: r.update(text="Clip audio/x-aac stream")),
            ("text_video_mkv", lambda r: r.update(text="Container video/x-matroska upload")),
            ("text_video_h264", lambda r: r.update(text="Encoded video/h264 frame")),
            ("text_video_hevc", lambda r: r.update(text="Encoded video/hevc frame")),
            ("art51f_ctx", lambda r: r["metadata"].update(use_case="employeeMonitoring")),
            ("art51f_workplace_recog", lambda r: r.update(text="Deploy workplace emotion recognition model.")),
            ("art51f_student_univ", lambda r: r.update(text="Measure student fatigue in university lectures.")),
            ("art51f_student_class", lambda r: r.update(text="Track student fatigue in classroom sessions.")),
        ]
        for label, mutator in adversarial_cases:
            rec = _clean_input_record()
            mutator(rec)
            r_py = gate.screen_payload(rec)
            r_js = subprocess.run(["node", str(node_script), "-"], input=json.dumps(rec), capture_output=True, text=True)
            self.assertFalse(r_py.passed, f"Python failed to reject {label}")
            self.assertEqual(r_js.returncode, 4, f"Node.js failed to reject {label}: {r_js.stdout}")

    def test_sanitize_input_rejects_pii_and_art51f_in_raw_metadata(self) -> None:
        node_script = GATE_DIR / "zero_pii_gate.mjs"
        rec = _clean_input_record()
        rec["x_aux_field"] = "stripped_out_of_schema_aux"
        rec["metadata"]["email"] = "leak@example.com"
        rec["metadata"]["employee_id"] = "EMP99"

        # Python sanitize_input=True MUST reject raw metadata PII/Art.5(1)(f) (matches Lean Gate.runGate)
        rep = gate.screen_payload(rec, sanitize_input=True)
        self.assertFalse(rep.passed)
        codes = {f.code for f in rep.findings}
        self.assertIn("BANNED_PII_OR_BIOMETRIC_KEY", codes)
        self.assertIn("PII_EMAIL", codes)
        self.assertIn("EU_AI_ACT_ART5_1_F_KEY", codes)

        # Node.js --sanitize MUST also reject with exit code 4
        r_js = subprocess.run(
            ["node", str(node_script), "--sanitize", "-"],
            input=json.dumps(rec),
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_js.returncode, 4, r_js.stdout)

    def test_rejects_pii_smuggled_in_object_keys_python_and_node(self) -> None:
        node_script = GATE_DIR / "zero_pii_gate.mjs"
        hex64 = "a" * 64
        key_smuggling_cases = [
            ("email_in_sha256sums_key", {"sha256sums": {"alice@example.com": hex64}}, "PII_EMAIL"),
            ("phone_in_sha256sums_key", {"sha256sums": {"call_415-555-0199.txt": hex64}}, "PII_PHONE"),
            ("cpf_in_summary_key", {"summary": {"529.982.247-25": 1}}, "PII_CPF"),
            ("ipv4_in_outcome_key", {"outcome": {"192.168.10.42": "hit"}}, "PII_IPV4"),
            ("mime_in_outcome_key", {"outcome": {"audio/mpeg": "blob"}}, "BIOMETRIC_OR_AV_CONTENT"),
            ("art51f_in_summary_key", {"summary": {"workplace emotion recognition": True}}, "EU_AI_ACT_ART5_1_F_TEXT"),
        ]
        for label, payload, expected_code in key_smuggling_cases:
            rep = gate.screen_payload(payload)
            self.assertFalse(rep.passed, f"Python failed to reject {label}")
            self.assertIn(expected_code, [f.code for f in rep.findings], f"{label}: {rep.findings}")
            r_js = subprocess.run(
                ["node", str(node_script), "-"],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_js.returncode, 4, f"Node.js failed to reject {label}: {r_js.stdout}")
            js_codes = [f["code"] for f in json.loads(r_js.stdout)["findings"]]
            self.assertIn(expected_code, js_codes, f"Node.js {label}: {js_codes}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
