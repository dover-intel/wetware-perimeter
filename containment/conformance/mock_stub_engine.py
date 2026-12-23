#!/usr/bin/env python3
"""MOCK_STUB_NOT_PRODUCTION: Test double for Wetware Engine ABI.

WARNING: MOCK_STUB_NOT_PRODUCTION
This script is a minimal, transparent test double used ONLY to verify the
hermetic runner, release-signing verification, ABI I/O plumbing, and compact
conformance harness end-to-end. It contains no Wetware
scoring formulas, weights, decay models, or calibration logic.

Replace with the closed compiled Wetware engine binary via `--engine <path>`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

ENGINE_BUILD_TAG = "MOCK_STUB_NOT_PRODUCTION"
ENGINE_VERSION = "0.1.0-MOCK_STUB_NOT_PRODUCTION"
ABI_VERSION = "wetware.engine_abi/v1"
INPUT_SCHEMA_VERSION = "wetware.input.v1"
OUTPUT_SCHEMA_VERSION = "wetware.output.v1"

ALLOWED_USE_CONTEXTS = {
    "creative_fatigue",
    "messaging_saturation",
    "conversation_drift",
    "ai_evaluation",
    "private_deployment",
    "growth_agency_feed",
}
ALLOWED_INPUT_SCOPES = {"text_and_timing_only", "anonymized_commercial_eval"}
ALLOWED_MIME_TYPES = {"text/plain", "text/markdown", "application/json"}

# Live zero-PII / biometric / EU AI Act Art. 5(1)(f) guardrails (aligned with wetware.doverintel.com)
PII_KEY_RE = re.compile(
    r"(?:^|_)(?:email|e_mail|phone|mobile|telephone|cpf|cnpj|ssn|passport|"
    r"full_name|first_name|last_name|birth_date|dob|address|ip_address|"
    r"user_id|customer_name|face|facial|voiceprint|prosody|audio_raw|"
    r"video_raw|credit_card|card_number|api_key|private_key|password)(?:$|_)|biometric",
    re.IGNORECASE,
)
ART5_KEY_RE = re.compile(
    r"(?:^|_)(?:employee_id|employee_name|employee|worker_id|staff_id|"
    r"candidate_name|candidate_score|applicant_id|student_id|pupil_id|"
    r"classroom_id|school_eval|performance_review|workplace_eval|"
    r"workplace_monitoring|emotion_inference|academic_eval|learner_id)(?:$|_)|"
    r"^(?:hr_|workplace_|employee_|student_|classroom_|pupil_|applicant_|candidate_)",
    re.IGNORECASE,
)
CONTEXT_KEYS = {
    "domain", "use_case", "use_context", "usecase", "context", "vertical", "sector",
    "purpose", "product_domain", "deployment_context", "industry", "tag", "tags",
    "category", "policy_context", "scope", "input_scope", "environment", "workflow",
    "task_class", "surface",
}
PROHIBITED_CONTEXTS = {
    "workplace", "workforce", "hr", "human_resources", "employment", "employee",
    "employee_monitoring", "workplace_monitoring", "workplace_eval", "hr_screening",
    "recruiting", "recruitment", "hiring", "education", "student", "pupil",
    "student_monitoring", "classroom", "classroom_monitoring", "school",
    "school_eval", "k12", "proctoring", "university_proctoring",
    "emotion_inference_workplace", "emotion_inference_education",
}
PROHIBITED_TEXT_RE = re.compile(
    r"\b(?:emotion_inference_workplace|emotion_inference_education|"
    r"employee_monitoring|workplace_monitoring|student_monitoring|"
    r"classroom_monitoring|hr_screening)\b",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CPF_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
PHONE_RE = re.compile(r"(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,3}\)?[\s.-]?)\d{4,5}[\s.-]?\d{4}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
SECRET_RE = re.compile(
    r"\b(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|Bearer\s+\S+|"
    r"sk_live_\S+|sk_test_\S+|ghp_\S+|github_pat_\S+|AKIA[0-9A-Z]{16})\b"
)
TOKEN_RE = re.compile(r"[a-z0-9]+")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key: {k}")
        out[k] = v
    return out


def _reject_nonfinite(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {tok}")


def strict_json_loads(raw: bytes) -> Any:
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_reject_dup_keys,
        parse_constant=_reject_nonfinite,
    )


def _scan_boundary(obj: Any, parent_key: str = "") -> tuple[int, str] | None:
    """Return (exit_code, rule_code) if any PII, biometric, or Art. 5(1)(f) rule trips."""
    if isinstance(obj, dict):
        # Check explicit EU AI Act Art. 5(1)(f) attestation block first
        att = obj.get("eu_ai_act_art5_1_f_attestation")
        if isinstance(att, dict):
            if att.get("workplace_or_hr_use") is not False:
                return (12, "ART5_ATTESTATION_WORKPLACE_DENIED")
            if att.get("education_or_student_use") is not False:
                return (12, "ART5_ATTESTATION_EDUCATION_DENIED")
            if att.get("biometric_or_av_input") is not False:
                return (11, "NON_BIOMETRIC_ATTESTATION_DENIED")

        for k, v in obj.items():
            kl = k.lower()
            if kl == "eu_ai_act_art5_1_f_attestation":
                continue
            if ART5_KEY_RE.search(k):
                return (12, f"ART5_FORBIDDEN_KEY:{kl}")
            if PII_KEY_RE.search(k):
                return (11, f"PII_OR_BIOMETRIC_KEY:{kl}")
            if kl in ("biometric_inputs", "biometric_fields_extracted", "pii_fields_ingested"):
                if isinstance(v, bool) or not isinstance(v, int) or v != 0:
                    return (11, f"NONZERO_PRIVACY_COUNTER:{kl}")
            if kl in ("mime_type", "content_type"):
                if not isinstance(v, str) or v.strip().lower() not in ALLOWED_MIME_TYPES:
                    return (11, "NON_TEXT_MIME_REJECTED")
            if kl in CONTEXT_KEYS:
                vals = v if isinstance(v, list) else [v]
                for item in vals:
                    if isinstance(item, str):
                        low = item.strip().lower()
                        tokens = set(re.split(r"[\s,/|;.-]+", low))
                        if low in PROHIBITED_CONTEXTS or (tokens & PROHIBITED_CONTEXTS):
                            return (12, f"ART5_PROHIBITED_CONTEXT:{kl}")
            nested = _scan_boundary(v, kl)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _scan_boundary(item, parent_key)
            if nested is not None:
                return nested
    elif isinstance(obj, str):
        if PROHIBITED_TEXT_RE.search(obj):
            return (12, "ART5_PROHIBITED_TEXT")
        if EMAIL_RE.search(obj):
            return (11, "PII_EMAIL_DETECTED")
        if CPF_RE.search(obj):
            return (11, "PII_CPF_DETECTED")
        if SSN_RE.search(obj):
            return (11, "PII_SSN_DETECTED")
        if PHONE_RE.search(obj):
            return (11, "PII_PHONE_DETECTED")
        if IPV4_RE.search(obj):
            return (11, "PII_IP_DETECTED")
        if SECRET_RE.search(obj):
            return (11, "PII_SECRET_DETECTED")
    return None


def _tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    union = a | b
    return len(a & b) / len(union) if union else 0.0


def _jcs_num(val: float) -> int | float:
    rounded = round(max(0.0, min(1.0, val)), 4)
    if rounded == 0.0:
        return 0
    if rounded == 1.0:
        return 1
    return rounded


def _stub_compute_outcome(use_context: str, clean_events: list[dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    """MOCK_STUB_NOT_PRODUCTION: trivial textbook token-overlap test double ONLY."""
    token_lists = [_tokenize(ev["text"]) for ev in clean_events]
    token_sets = [set(t) for t in token_lists]
    all_tokens = [tok for seq in token_lists for tok in seq]
    total = max(len(all_tokens), 1)
    unique_ratio = len(set(all_tokens)) / total

    if len(token_sets) >= 2:
        adj = [_jaccard(token_sets[i], token_sets[i + 1]) for i in range(len(token_sets) - 1)]
        mean_adj_overlap = sum(adj) / len(adj)
    else:
        mean_adj_overlap = 0.0
    repetition_ratio = max(0.0, min(1.0, 1.0 - unique_ratio))
    fatigue_index = _jcs_num(0.5 * repetition_ratio + 0.5 * mean_adj_overlap)

    freq_vals = [float(ev["frequency_cap"]) for ev in clean_events]
    mean_freq = sum(freq_vals) / len(freq_vals)
    cadence_pressure = max(0.0, min(1.0, math.log1p(max(0.0, mean_freq)) / math.log1p(12.0)))
    saturation_index = _jcs_num(0.55 * cadence_pressure + 0.45 * float(fatigue_index))

    if len(token_sets) >= 2:
        mid = len(token_sets) // 2
        first_half = set().union(*token_sets[:mid])
        second_half = set().union(*token_sets[mid:])
        half_overlap = _jaccard(first_half, second_half)
        vocab_divergence = max(0.0, 1.0 - min(1.0, half_overlap * 3.0))
        len1 = sum(len(t) for t in token_lists[:mid]) / max(mid, 1)
        len2 = sum(len(t) for t in token_lists[mid:]) / max(len(token_lists) - mid, 1)
        len_shift = abs(len1 - len2) / max(len1, len2, 1.0)
        drift_raw = (
            (0.7 * vocab_divergence + 0.3 * len_shift)
            if use_context == "conversation_drift"
            else (0.25 * len_shift)
        )
    else:
        drift_raw = 0.0
    drift_index = _jcs_num(drift_raw)

    signals: list[str] = []
    status = "NOMINAL"
    if use_context == "creative_fatigue" and fatigue_index >= 0.65:
        status = "DEGRADED"
        signals.append("FATIGUE_ELEVATED")
    elif use_context == "messaging_saturation" and saturation_index >= 0.70:
        status = "DEGRADED"
        signals.append("SATURATION_ELEVATED")
    elif use_context == "conversation_drift" and drift_index >= 0.60:
        status = "DRIFT_DETECTED"
        signals.append("DRIFT_DETECTED")
    else:
        signals.append("STABLE_BASELINE")

    outcome = {
        "abi_version": ABI_VERSION,
        "drift_index": drift_index,
        "engine_mode": ENGINE_BUILD_TAG,
        "fatigue_index": fatigue_index,
        "saturation_index": saturation_index,
        "signals": signals,
        "use_context": use_context,
    }
    return status, outcome


def _sign_payload_if_configured(payload_bytes: bytes, sign_key_path: Path | None) -> dict[str, str] | None:
    if sign_key_path is None:
        return None
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = serialization.load_pem_private_key(sign_key_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("sign key must be Ed25519")
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    sig = priv.sign(payload_bytes)
    return {
        "alg": "ed25519",
        "key_id": hashlib.sha256(pub_raw).hexdigest()[:16],
        "sig": base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii"),
    }


def process_request(
    raw_bytes: bytes,
    *,
    sign_key_path: Path | None = None,
    envelope_mode: str = "flat",
) -> tuple[int, bytes]:
    try:
        req = strict_json_loads(raw_bytes)
    except Exception as exc:
        return 10, canonical_json_bytes({"error": "INVALID_JSON", "detail": str(exc)})

    if not isinstance(req, dict) or req.get("abi_version") != ABI_VERSION:
        return 10, canonical_json_bytes({"error": "ABI_VERSION_MISMATCH"})

    inp = req.get("input")
    if not isinstance(inp, dict) or inp.get("schema_version") != INPUT_SCHEMA_VERSION:
        return 10, canonical_json_bytes({"error": "INPUT_SCHEMA_VERSION_MISMATCH"})

    # Mandatory boundary scan BEFORE any scoring (zero-PII, non-biometric, Art. 5(1)(f))
    violation = _scan_boundary(req)
    if violation is not None:
        code, rule = violation
        return code, canonical_json_bytes({"error": "BOUNDARY_REJECTED", "rule": rule})

    run_id = req.get("run_id")
    timestamp_utc = req.get("timestamp_utc")
    use_context = inp.get("use_context")
    input_scope = inp.get("input_scope")
    mime_type = inp.get("mime_type")

    if not isinstance(run_id, str) or len(run_id) < 3 or not isinstance(timestamp_utc, str):
        return 10, canonical_json_bytes({"error": "MISSING_DETERMINISTIC_METADATA"})
    if use_context not in ALLOWED_USE_CONTEXTS or input_scope not in ALLOWED_INPUT_SCOPES:
        return 10, canonical_json_bytes({"error": "INVALID_CONTEXT_OR_SCOPE"})
    if mime_type not in ALLOWED_MIME_TYPES:
        return 11, canonical_json_bytes({"error": "NON_TEXT_MIME_REJECTED"})
    if not isinstance(inp.get("eu_ai_act_art5_1_f_attestation"), dict):
        return 12, canonical_json_bytes({"error": "MISSING_ART5_ATTESTATION"})

    # Project strictly onto scored canonical fields (ignores metadata -> strict non-interference)
    clean_events: list[dict[str, Any]] = []
    if isinstance(inp.get("events"), list) and inp["events"]:
        for ev in inp["events"]:
            if not isinstance(ev, dict) or not isinstance(ev.get("text"), str) or not ev["text"].strip():
                return 10, canonical_json_bytes({"error": "INVALID_EVENT"})
            clean_events.append(
                {
                    "step_index": int(ev.get("step_index", 0)),
                    "offset_ms": int(ev.get("offset_ms", 0)),
                    "frequency_cap": float(ev.get("frequency_cap", 1.0)),
                    "text": ev["text"],
                }
            )
    elif isinstance(inp.get("text"), str) and inp["text"].strip():
        timings = inp.get("timing_events") or []
        cadence_ms = timings[0].get("cadence_ms", 86400000) if timings and isinstance(timings[0], dict) else 86400000
        freq_est = round(86400000.0 / max(float(cadence_ms), 1000.0), 4)
        clean_events.append(
            {
                "step_index": 0,
                "offset_ms": int(timings[0].get("offset_ms", 0)) if timings and isinstance(timings[0], dict) else 0,
                "frequency_cap": freq_est,
                "text": inp["text"],
            }
        )
    else:
        return 10, canonical_json_bytes({"error": "MISSING_TEXT_OR_EVENTS"})

    scored_projection = {
        "input_scope": input_scope,
        "mime_type": mime_type,
        "record_id": inp.get("record_id"),
        "use_context": use_context,
        "events": clean_events,
    }
    input_sha256 = hashlib.sha256(canonical_json_bytes(scored_projection)).hexdigest()
    status, outcome = _stub_compute_outcome(use_context, clean_events)

    # Strictly matches trust-perimeter/schemas/wetware-delivery-envelope.schema.json (privateDeploymentPayload)
    payload: dict[str, Any] = {
        "engine_version": ENGINE_VERSION,
        "input_scope": "text_and_timing_only",
        "input_sha256": input_sha256,
        "outcome": outcome,
        "privacy_attestation": {
            "biometric_inputs": 0,
            "network_egress_bytes": 0,
            "pii_fields_ingested": 0,
        },
        "product": "local-engine",
        "record_count": len(clean_events),
        "run_id": run_id,
        "schema_version": OUTPUT_SCHEMA_VERSION,
        "status": status,
        "timestamp_utc": timestamp_utc,
    }
    payload_bytes = canonical_json_bytes(payload)
    receipt_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    sig_obj = _sign_payload_if_configured(payload_bytes, sign_key_path)

    if envelope_mode == "wrapped":
        envelope: dict[str, Any] = {
            "payload": payload,
            "receipt_sha256": receipt_sha256,
        }
        if sig_obj is not None:
            envelope["signature"] = sig_obj
    else:
        envelope = dict(payload)
        envelope["receipt_sha256"] = receipt_sha256
        if sig_obj is not None:
            envelope["signature"] = sig_obj

    return 0, canonical_json_bytes(envelope) + b"\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="MOCK_STUB_NOT_PRODUCTION Wetware ABI test double"
    )
    parser.add_argument("--in-file", type=Path, default=None)
    parser.add_argument("--out-file", type=Path, default=None)
    parser.add_argument("--sign-key", type=Path, default=None)
    parser.add_argument("--envelope-mode", choices=("flat", "wrapped"), default="flat")
    args = parser.parse_args(argv)

    raw = args.in_file.read_bytes() if args.in_file else sys.stdin.buffer.read()
    code, out = process_request(
        raw, sign_key_path=args.sign_key, envelope_mode=args.envelope_mode
    )
    if code != 0:
        sys.stderr.buffer.write(out + b"\n")
        return code
    if args.out_file:
        args.out_file.parent.mkdir(parents=True, exist_ok=True)
        args.out_file.write_bytes(out)
    else:
        sys.stdout.buffer.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
