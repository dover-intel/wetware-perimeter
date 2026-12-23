"""Schema definitions, structural validation, and `wetware.input.v1` projection.

Aligned 100% with live `wetware.doverintel.com` and `trust-perimeter/schemas/`
(`wetware.output.v1`, `wetware.input.v1`, `product: "clean-room-eval-pack"`,
`input_scope: "anonymized_commercial_eval"`, `privacy_attestation`, and
`eu_ai_act_art5_1_f_attestation`).
"""

from __future__ import annotations

from typing import Any

EVAL_RECORD_SCHEMA_VERSION = "wetware.eval_record.v1"
INPUT_RECORD_SCHEMA_VERSION = "wetware.input.v1"
OUTPUT_RECEIPT_SCHEMA_VERSION = "wetware.output.v1"
CLEANROOM_PRODUCT_ID = "clean-room-eval-pack"
CLEANROOM_INPUT_SCOPE = "anonymized_commercial_eval"
CLEANROOM_MODALITY = "text_and_timing_only"
CLEANROOM_MIME_TYPE = "application/json"

DOMAINS: tuple[str, ...] = (
    "creative_fatigue",
    "messaging_saturation",
    "conversation_drift",
)

DOMAIN_REGIMES: dict[str, tuple[str, ...]] = {
    "creative_fatigue": (
        "fresh_control",
        "gradual_wearout",
        "acute_burnout",
        "recovery_refresh",
    ),
    "messaging_saturation": (
        "healthy_cadence",
        "channel_overlap_surge",
        "thematic_saturation",
        "throttled_cooldown",
    ),
    "conversation_drift": (
        "stable_resolution",
        "semantic_drift",
        "register_tone_shift",
        "repetition_collapse",
    ),
}

DEFAULT_PRIVACY_ATTESTATION: dict[str, int] = {
    "pii_fields_ingested": 0,
    "biometric_inputs": 0,
    "network_egress_bytes": 0,
}

DEFAULT_EU_AI_ACT_ATTESTATION: dict[str, bool] = {
    "workplace_or_hr_use": False,
    "education_or_student_use": False,
    "biometric_or_av_input": False,
}


def validate_eval_record(record: dict[str, Any]) -> list[str]:
    """Validate structural conformance of a clean-room evaluation record."""
    errors: list[str] = []
    if not isinstance(record, dict):
        return ["Record must be a JSON object"]

    required_top = (
        "schema_version",
        "record_id",
        "domain",
        "use_context",
        "input_scope",
        "mime_type",
        "modality",
        "vertical",
        "brand_cohort",
        "product_sku",
        "privacy_attestation",
        "eu_ai_act_art5_1_f_attestation",
        "sequence",
        "observables",
        "ground_truth",
    )
    for field in required_top:
        if field not in record:
            errors.append(f"Missing required field '{field}'")

    if record.get("schema_version") != EVAL_RECORD_SCHEMA_VERSION:
        errors.append(f"Unexpected schema_version: {record.get('schema_version')!r}")

    domain = record.get("domain")
    if domain not in DOMAINS:
        errors.append(f"Invalid domain: {domain!r}")

    if record.get("use_context") != domain:
        errors.append("use_context must match domain")

    if record.get("input_scope") != CLEANROOM_INPUT_SCOPE:
        errors.append(f"Unexpected input_scope: {record.get('input_scope')!r}")

    if record.get("mime_type") != CLEANROOM_MIME_TYPE:
        errors.append(f"Unexpected mime_type: {record.get('mime_type')!r}")

    if record.get("modality") != CLEANROOM_MODALITY:
        errors.append(f"Unexpected modality: {record.get('modality')!r}")

    pa = record.get("privacy_attestation")
    if not isinstance(pa, dict):
        errors.append("privacy_attestation must be an object")
    else:
        for k in ("pii_fields_ingested", "biometric_inputs"):
            v = pa.get(k)
            if isinstance(v, bool) or not isinstance(v, int) or v != 0:
                errors.append(f"privacy_attestation.{k} must be strict int 0")
        eg = pa.get("network_egress_bytes")
        if isinstance(eg, bool) or not isinstance(eg, int) or eg < 0:
            errors.append("privacy_attestation.network_egress_bytes must be non-negative int")

    eu_att = record.get("eu_ai_act_art5_1_f_attestation")
    if not isinstance(eu_att, dict):
        errors.append("eu_ai_act_art5_1_f_attestation must be an object")
    else:
        for k in ("workplace_or_hr_use", "education_or_student_use", "biometric_or_av_input"):
            if eu_att.get(k) is not False:
                errors.append(f"eu_ai_act_art5_1_f_attestation.{k} must be strict false")

    seq = record.get("sequence")
    if not isinstance(seq, list) or len(seq) < 6:
        errors.append("sequence must be a list of at least 6 multi-step items")
    else:
        for idx, item in enumerate(seq):
            if not isinstance(item, dict):
                errors.append(f"sequence[{idx}] must be an object")
                continue
            if item.get("step_index") != idx:
                errors.append(f"sequence[{idx}].step_index must equal {idx}")
            if not isinstance(item.get("timestamp_utc"), str) or not item["timestamp_utc"].endswith("Z"):
                errors.append(f"sequence[{idx}].timestamp_utc must be UTC ISO-8601 ending in Z")
            delta = item.get("delta_seconds")
            if isinstance(delta, bool) or not isinstance(delta, int) or delta < 0:
                errors.append(f"sequence[{idx}].delta_seconds must be non-negative int")
            if idx == 0 and delta != 0:
                errors.append("sequence[0].delta_seconds must be 0")
            if idx > 0 and isinstance(delta, int) and delta <= 0:
                errors.append(f"sequence[{idx}].delta_seconds must be strictly positive")

            if domain == "creative_fatigue":
                for k in ("placement", "creative_variant_id", "format_tag", "hook_text", "body_text", "cta_text"):
                    if not isinstance(item.get(k), str) or not item[k].strip():
                        errors.append(f"sequence[{idx}].{k} must be non-empty string")
            elif domain == "messaging_saturation":
                for k in ("channel", "theme_tag", "subject_line", "body_text"):
                    if not isinstance(item.get(k), str) or not item[k].strip():
                        errors.append(f"sequence[{idx}].{k} must be non-empty string")
            elif domain == "conversation_drift":
                if item.get("speaker_role") not in {"requester", "assistant"}:
                    errors.append(f"sequence[{idx}].speaker_role must be requester or assistant")
                for k in ("intent_tag", "utterance_text"):
                    if not isinstance(item.get(k), str) or not item[k].strip():
                        errors.append(f"sequence[{idx}].{k} must be non-empty string")

    gt = record.get("ground_truth")
    if not isinstance(gt, dict):
        errors.append("ground_truth must be an object")
    else:
        regime = gt.get("regime_label")
        if domain in DOMAIN_REGIMES and regime not in DOMAIN_REGIMES[domain]:
            errors.append(f"Invalid regime_label {regime!r} for domain {domain!r}")
        onset = gt.get("onset_step_index")
        if onset is not None and (isinstance(onset, bool) or not isinstance(onset, int) or onset < 0):
            errors.append("ground_truth.onset_step_index must be null or non-negative int")
        if not isinstance(gt.get("expected_direction"), str) or not gt["expected_direction"].strip():
            errors.append("ground_truth.expected_direction must be non-empty string")

    return errors


def to_wetware_input_v1(record: dict[str, Any], eval_split: str = "evaluation") -> dict[str, Any]:
    """Project a clean-room evaluation record strictly onto `wetware.input.v1` schema.

    Produces a payload conforming 100% to `trust-perimeter/schemas/wetware-input-record.schema.json`
    for Wetware's engine ABI.
    """
    domain = record["domain"]
    events: list[dict[str, Any]] = []
    cumulative_ms = 0

    for step in record["sequence"]:
        cumulative_ms += int(step["delta_seconds"]) * 1000
        if domain == "creative_fatigue":
            events.append(
                {
                    "step_index": step["step_index"],
                    "offset_ms": cumulative_ms,
                    "channel_tag": step["placement"],
                    "role": "creative_variant",
                    "text": f"{step['hook_text']} | {step['body_text']} | CTA: {step['cta_text']}",
                    "impressions_bucket": int(step.get("cohort_frequency_7d", 1)),
                }
            )
        elif domain == "messaging_saturation":
            events.append(
                {
                    "step_index": step["step_index"],
                    "offset_ms": cumulative_ms,
                    "channel_tag": step["channel"],
                    "role": "campaign_message",
                    "text": f"{step['subject_line']} | {step['body_text']}",
                    "frequency_cap": float(step.get("rolling_7d_touch_count", 1)),
                }
            )
        else:
            role = "assistant" if step["speaker_role"] == "assistant" else "caller_prompt"
            events.append(
                {
                    "step_index": step["step_index"],
                    "offset_ms": cumulative_ms,
                    "channel_tag": "support_chat",
                    "role": role,
                    "text": step["utterance_text"],
                }
            )

    fmt = "static"
    if domain == "creative_fatigue":
        fmt = record["sequence"][0].get("format_tag", "static")
    elif domain == "messaging_saturation":
        fmt = "email_copy"
    elif domain == "conversation_drift":
        fmt = "chat_turn"

    return {
        "schema_version": INPUT_RECORD_SCHEMA_VERSION,
        "record_id": record["record_id"],
        "product": CLEANROOM_PRODUCT_ID,
        "input_scope": CLEANROOM_INPUT_SCOPE,
        "mime_type": CLEANROOM_MIME_TYPE,
        "use_context": domain,
        "eu_ai_act_art5_1_f_attestation": dict(DEFAULT_EU_AI_ACT_ATTESTATION),
        "privacy_attestation": dict(DEFAULT_PRIVACY_ATTESTATION),
        "events": events,
        "metadata": {
            "cohort_region": "SYNTHETIC_CLEANROOM",
            "cohort_tag": record["vertical"],
            "domain": domain,
            "eval_split": eval_split,
            "format_tag": fmt,
            "locale": "en-US",
        },
    }
