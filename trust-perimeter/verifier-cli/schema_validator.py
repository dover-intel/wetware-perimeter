"""Zero-dependency structural schema validator for Wetware v1 envelopes, receipts, and inputs.

Enforces the exact constraints expressed in:
  - schemas/wetware-input-record.schema.json
  - schemas/wetware-delivery-envelope.schema.json (all 3 live wetware.doverintel.com
    delivery modes + discriminated Wetware v1 pack manifest and telemetry exporter
    feed/bundle variants, with strict additionalProperties: false enforcement)
  - schemas/wetware-receipt.schema.json

Zero third-party dependencies (Python stdlib only).

Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import re
from typing import Any

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_ID_HEX_RE = re.compile(r"^[0-9a-f]{16}$")
SIG_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]{86}={0,2}$")
ISO_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|\+00:00)$")
RECORD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$")

ALLOWED_STATUSES = frozenset({"NOMINAL", "DRIFT_DETECTED", "VERIFIED", "DEGRADED", "REJECTED"})
ALLOWED_PRODUCTS = frozenset(
    {
        "local-engine",
        "drift-sentinel-feed",
        "drift-feed",
        "clean-room-eval-pack",
        "cleanroom-pack",
    }
)
PRIVATE_PRODUCTS = frozenset({"local-engine"})
FEED_PRODUCTS = frozenset({"drift-sentinel-feed", "drift-feed"})
PACK_PRODUCTS = frozenset({"clean-room-eval-pack", "cleanroom-pack"})
V1_EXPORTER_SCHEMAS = frozenset({"wetware.intelligence.feed.v1", "wetware.cleanroom.pack.v1"})
V1_EXPORTER_PACK_TYPES = frozenset({"creative_attention_feed", "ai_behavioral_pack", "all", "creative", "ai"})
ALLOWED_INPUT_SCOPES = frozenset({"text_and_timing_only", "anonymized_commercial_eval"})

# Exact flat-mode envelope keys stripped by live wetware.doverintel.com assets/verifier.js
LIVE_FLAT_ENVELOPE_KEYS = frozenset(
    {
        "receipt_sha256",
        "signature",
        "signature_alg",
        "signature_algorithm",
        "signature_b64",
        "signature_hex",
        "signature_key_id",
        "public_key",
        "public_key_b64",
        "public_key_hex",
        "hmac_sha256",
        "ed25519_signature",
        "ed25519_public_key",
    }
)

WRAPPED_ENVELOPE_KEYS = frozenset({"payload", "receipt_sha256", "signature"})


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_privacy_attestation(obj: Any, path: str = "privacy_attestation") -> list[str]:
    errors: list[str] = []
    if not isinstance(obj, dict):
        return [f"{path}: must be a JSON object"]
    allowed = {"pii_fields_ingested", "biometric_inputs", "network_egress_bytes"}
    extra = set(obj.keys()) - allowed
    if extra:
        errors.append(f"{path}: unexpected properties {sorted(extra)}")
    for k in ("pii_fields_ingested", "biometric_inputs"):
        if k not in obj:
            errors.append(f"{path}.{k}: missing required field")
        elif not _is_strict_int(obj[k]) or obj[k] != 0:
            errors.append(f"{path}.{k}: must be strict integer 0")
    if "network_egress_bytes" not in obj:
        errors.append(f"{path}.network_egress_bytes: missing required field")
    elif not _is_strict_int(obj["network_egress_bytes"]) or obj["network_egress_bytes"] < 0:
        errors.append(f"{path}.network_egress_bytes: must be integer >= 0")
    return errors


def validate_signature_object(obj: Any, path: str = "signature") -> list[str]:
    errors: list[str] = []
    if not isinstance(obj, dict):
        return [f"{path}: must be an object {{alg, sig, key_id}}"]
    required = {"alg", "sig", "key_id"}
    extra = set(obj.keys()) - required
    if extra:
        errors.append(f"{path}: unexpected properties {sorted(extra)}")
    missing = required - set(obj.keys())
    if missing:
        errors.append(f"{path}: missing required properties {sorted(missing)}")
    if "alg" in obj and obj["alg"] != "ed25519":
        errors.append(f"{path}.alg: must be 'ed25519', got {obj['alg']!r}")
    if "sig" in obj and (not isinstance(obj["sig"], str) or not SIG_B64URL_RE.fullmatch(obj["sig"])):
        errors.append(f"{path}.sig: must be base64url-encoded 64-byte signature")
    if "key_id" in obj and (not isinstance(obj["key_id"], str) or not KEY_ID_HEX_RE.fullmatch(obj["key_id"])):
        errors.append(f"{path}.key_id: must be 16 lowercase hex chars")
    return errors


def _validate_artifacts_list(arts: Any, *, min_items: int = 0) -> list[str]:
    errors: list[str] = []
    if not isinstance(arts, list):
        return ["payload.artifacts: must be an array"]
    if len(arts) < min_items:
        errors.append(f"payload.artifacts: requires at least {min_items} item(s)")
    for idx, item in enumerate(arts):
        if not isinstance(item, dict) or set(item.keys()) != {"name", "bytes", "sha256"}:
            errors.append(f"payload.artifacts[{idx}]: must have exact keys name, bytes, sha256")
        else:
            if not isinstance(item["name"], str) or not item["name"]:
                errors.append(f"payload.artifacts[{idx}].name: must be non-empty string")
            if not _is_strict_int(item["bytes"]) or item["bytes"] < 0:
                errors.append(f"payload.artifacts[{idx}].bytes: must be integer >= 0")
            if not isinstance(item["sha256"], str) or not SHA256_HEX_RE.fullmatch(item["sha256"]):
                errors.append(f"payload.artifacts[{idx}].sha256: must be 64 lowercase hex chars")
    return errors


def classify_delivery_variant(payload: Any) -> str:
    """Return the discriminated wetware.output.v1 payload variant identifier."""
    if not isinstance(payload, dict):
        return "invalid"
    if "schema" in payload:
        return "v1-exporter-feed"
    product = payload.get("product")
    if product in PACK_PRODUCTS and "outcome" not in payload:
        return "v1-pack-manifest"
    if product in PRIVATE_PRODUCTS:
        return "live-private-deployment"
    if product in FEED_PRODUCTS:
        return "live-growth-agency-feed"
    if product in PACK_PRODUCTS:
        return "live-ai-eval-pack"
    return "unknown"


def _validate_common_header(payload: dict[str, Any], errors: list[str]) -> None:
    run_id = payload.get("run_id")
    if not isinstance(run_id, str) or not (3 <= len(run_id) <= 128):
        errors.append("payload.run_id: must be a string (3..128 chars)")

    ts = payload.get("timestamp_utc")
    if not isinstance(ts, str) or not ISO_UTC_RE.fullmatch(ts):
        errors.append(f"payload.timestamp_utc: invalid ISO-8601 UTC timestamp {ts!r}")

    errors.extend(validate_privacy_attestation(payload.get("privacy_attestation"), "payload.privacy_attestation"))

    for hex_field in ("policy_hash", "input_sha256", "merkle_root", "nutrition_card_sha256"):
        if hex_field in payload:
            val = payload[hex_field]
            if not isinstance(val, str) or not SHA256_HEX_RE.fullmatch(val):
                errors.append(f"payload.{hex_field}: must be 64 lowercase hex chars")

    if "zero_pii_gate_passed" in payload and payload["zero_pii_gate_passed"] is not True:
        errors.append("payload.zero_pii_gate_passed: must be boolean true")
    if "pii_included" in payload and payload["pii_included"] is not False:
        errors.append("payload.pii_included: must be boolean false")
    if "raw_text_included" in payload and payload["raw_text_included"] is not False:
        errors.append("payload.raw_text_included: must be boolean false")
    if "invertible" in payload and payload["invertible"] is not False:
        errors.append("payload.invertible: must be boolean false")
    for bool_flag in ("eval_only", "training_prohibited", "canary_slice"):
        if bool_flag in payload and not isinstance(payload[bool_flag], bool):
            errors.append(f"payload.{bool_flag}: must be a boolean")


def _validate_v1_pack_manifest(payload: dict[str, Any], errors: list[str]) -> None:
    req = {
        "schema_version",
        "product",
        "run_id",
        "timestamp_utc",
        "input_scope",
        "privacy_attestation",
        "artifacts",
        "summary",
    }
    allowed = req | {
        "pack_id",
        "pack_version",
        "cohort_region",
        "policy_hash",
        "merkle_root",
        "raw_text_included",
        "pii_included",
        "zero_pii_gate_passed",
        "eval_only",
        "training_prohibited",
    }
    missing = req - set(payload.keys())
    if missing:
        errors.append(f"payload: missing required properties {sorted(missing)}")
    extra = set(payload.keys()) - allowed
    if extra:
        errors.append(f"payload: unexpected properties {sorted(extra)}")

    if payload.get("input_scope") not in ALLOWED_INPUT_SCOPES:
        errors.append(f"payload.input_scope: invalid value {payload.get('input_scope')!r}")
    if "artifacts" in payload:
        errors.extend(_validate_artifacts_list(payload["artifacts"], min_items=1))
    summary = payload.get("summary")
    if not isinstance(summary, dict):
        errors.append("payload.summary: must be a JSON object")
    elif "zero_pii_verified" in summary and summary["zero_pii_verified"] is not True:
        errors.append("payload.summary.zero_pii_verified: must be boolean true")
    _validate_common_header(payload, errors)


def _validate_v1_exporter_feed(payload: dict[str, Any], errors: list[str]) -> None:
    product = payload.get("product")
    if product not in (FEED_PRODUCTS | PACK_PRODUCTS):
        errors.append(f"payload.product: v1-exporter-feed requires drift-feed/cleanroom-pack, got {product!r}")

    req = {
        "schema_version",
        "schema",
        "product",
        "run_id",
        "timestamp_utc",
        "input_scope",
        "privacy_attestation",
        "pack_type",
        "biometric_fields_extracted",
        "raw_text_included",
        "pii_included",
        "summary",
    }
    allowed = req | {
        "generated_at",
        "invertible",
        "zero_pii_gate_passed",
        "kernel_version",
        "kernel_backend",
        "model_version",
        "parameter_seed",
        "saturation_curve",
        "holdout_calibration_error",
        "cohort_count",
        "record_count",
        "cohort_region",
        "cohort_summary",
        "cohorts",
        "records",
        "allowed_front_tiers",
        "packs",
        "sha256sums",
        "release_gate_notice",
        "pack_id",
        "pack_version",
        "policy_hash",
        "merkle_root",
        "artifacts",
        "eval_only",
        "training_prohibited",
    }
    missing = req - set(payload.keys())
    if missing:
        errors.append(f"payload: missing required properties {sorted(missing)}")
    extra = set(payload.keys()) - allowed
    if extra:
        errors.append(f"payload: unexpected properties {sorted(extra)}")

    if payload.get("schema") not in V1_EXPORTER_SCHEMAS:
        errors.append(f"payload.schema: unsupported exporter schema {payload.get('schema')!r}")
    if payload.get("pack_type") not in V1_EXPORTER_PACK_TYPES:
        errors.append(f"payload.pack_type: unsupported pack_type {payload.get('pack_type')!r}")
    if payload.get("input_scope") not in ALLOWED_INPUT_SCOPES:
        errors.append(f"payload.input_scope: invalid value {payload.get('input_scope')!r}")
    if "generated_at" in payload:
        gt = payload["generated_at"]
        if not isinstance(gt, str) or not ISO_UTC_RE.fullmatch(gt):
            errors.append(f"payload.generated_at: invalid ISO-8601 UTC timestamp {gt!r}")
    bfe = payload.get("biometric_fields_extracted")
    if not _is_strict_int(bfe) or bfe != 0:
        errors.append("payload.biometric_fields_extracted: must be strict integer 0")
    if not isinstance(payload.get("summary"), dict):
        errors.append("payload.summary: must be a JSON object")
    for int_field in ("cohort_count", "record_count"):
        if int_field in payload and (not _is_strict_int(payload[int_field]) or payload[int_field] < 0):
            errors.append(f"payload.{int_field}: must be integer >= 0")
    if "parameter_seed" in payload and not _is_strict_int(payload["parameter_seed"]):
        errors.append("payload.parameter_seed: must be an integer")
    for obj_field in ("saturation_curve", "holdout_calibration_error", "cohort_summary", "packs"):
        if obj_field in payload and not isinstance(payload[obj_field], dict):
            errors.append(f"payload.{obj_field}: must be a JSON object")
    for arr_obj_field in ("cohorts", "records"):
        if arr_obj_field in payload:
            val = payload[arr_obj_field]
            if not isinstance(val, list) or not all(isinstance(x, dict) for x in val):
                errors.append(f"payload.{arr_obj_field}: must be an array of JSON objects")
    for arr_str_field in ("release_gate_notice", "allowed_front_tiers"):
        if arr_str_field in payload:
            val = payload[arr_str_field]
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                errors.append(f"payload.{arr_str_field}: must be an array of strings")
    if "sha256sums" in payload:
        sm = payload["sha256sums"]
        if not isinstance(sm, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and SHA256_HEX_RE.fullmatch(v) for k, v in sm.items()
        ):
            errors.append("payload.sha256sums: must map filenames to 64 lowercase hex SHA-256 digests")
    if "artifacts" in payload:
        errors.extend(_validate_artifacts_list(payload["artifacts"], min_items=0))

    _validate_common_header(payload, errors)


def validate_delivery_payload(
    payload: Any,
    *,
    expected_schema: str = "wetware.output.v1",
) -> list[str]:
    """Validate an unwrapped Wetware delivery payload matching wetware.output.v1."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["payload: must be a JSON object"]

    schema_ver = payload.get("schema_version")
    if schema_ver != expected_schema:
        errors.append(f"payload.schema_version: expected {expected_schema!r}, got {schema_ver!r}")

    product = payload.get("product")
    if not isinstance(product, str) or product not in ALLOWED_PRODUCTS:
        errors.append(f"payload.product: unsupported product {product!r}")
        return errors

    variant = classify_delivery_variant(payload)
    if variant == "v1-exporter-feed":
        _validate_v1_exporter_feed(payload, errors)
        return errors
    if variant == "v1-pack-manifest":
        _validate_v1_pack_manifest(payload, errors)
        return errors

    # Live wetware.doverintel.com delivery payload variants
    common_req = {
        "schema_version",
        "product",
        "run_id",
        "timestamp_utc",
        "privacy_attestation",
        "record_count",
        "status",
        "outcome",
    }
    if product in PRIVATE_PRODUCTS:
        req = common_req | {"input_scope"}
        allowed = req | {"input_sha256", "policy_hash", "engine_version", "summary"}
        if payload.get("input_scope") != "text_and_timing_only":
            errors.append("payload.input_scope: local-engine requires 'text_and_timing_only'")
    elif product in FEED_PRODUCTS:
        req = common_req | {"cohort_region"}
        allowed = req | {"input_scope", "policy_hash", "summary"}
        cr = payload.get("cohort_region")
        if not isinstance(cr, str) or not (2 <= len(cr) <= 64):
            errors.append("payload.cohort_region: must be a string (2..64 chars)")
    else:
        req = common_req
        allowed = req | {
            "input_scope",
            "cohort_region",
            "policy_hash",
            "merkle_root",
            "pack_id",
            "pack_version",
            "dataset_version",
            "canary_slice",
            "nutrition_card_sha256",
            "artifacts",
            "summary",
            "zero_pii_gate_passed",
            "pii_included",
            "eval_only",
            "training_prohibited",
        }
        if "input_scope" in payload and payload["input_scope"] not in ALLOWED_INPUT_SCOPES:
            errors.append(f"payload.input_scope: invalid value {payload['input_scope']!r}")

    missing = req - set(payload.keys())
    if missing:
        errors.append(f"payload: missing required properties {sorted(missing)}")
    extra = set(payload.keys()) - allowed
    if extra:
        errors.append(f"payload: unexpected properties {sorted(extra)}")

    rc = payload.get("record_count")
    if not _is_strict_int(rc) or rc < 0:
        errors.append("payload.record_count: must be integer >= 0")

    status = payload.get("status")
    if not isinstance(status, str) or status not in ALLOWED_STATUSES:
        errors.append(f"payload.status: invalid status {status!r}")

    outcome = payload.get("outcome")
    if not isinstance(outcome, (dict, str)):
        errors.append("payload.outcome: must be an object or string")

    if "artifacts" in payload:
        errors.extend(_validate_artifacts_list(payload["artifacts"], min_items=0))

    _validate_common_header(payload, errors)
    return errors


def validate_detached_receipt(receipt: Any) -> list[str]:
    """Validate a standalone wetware.receipt.v1 detached receipt."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return ["receipt: must be a JSON object"]
    required = {
        "schema_version",
        "product",
        "canonicalization",
        "hash_algorithm",
        "receipt_sha256",
        "policy_hash",
        "timestamp_utc",
        "privacy_attestation",
        "signature",
    }
    allowed = required | {"payload_schema_version", "merkle_root"}
    missing = required - set(receipt.keys())
    if missing:
        errors.append(f"receipt: missing required properties {sorted(missing)}")
    extra = set(receipt.keys()) - allowed
    if extra:
        errors.append(f"receipt: unexpected properties {sorted(extra)}")
    if receipt.get("schema_version") != "wetware.receipt.v1":
        errors.append(f"receipt.schema_version: expected 'wetware.receipt.v1', got {receipt.get('schema_version')!r}")
    if receipt.get("product") not in ALLOWED_PRODUCTS:
        errors.append(f"receipt.product: unsupported product {receipt.get('product')!r}")
    if receipt.get("canonicalization") not in ("rfc8785-jcs", "sorted-keys-utf8-compact-json"):
        errors.append(f"receipt.canonicalization: invalid value {receipt.get('canonicalization')!r}")
    if receipt.get("hash_algorithm") != "SHA-256":
        errors.append("receipt.hash_algorithm: must be 'SHA-256'")
    for hf in ("receipt_sha256", "policy_hash"):
        v = receipt.get(hf)
        if not isinstance(v, str) or not SHA256_HEX_RE.fullmatch(v):
            errors.append(f"receipt.{hf}: must be 64 lowercase hex chars")
    if "merkle_root" in receipt:
        v = receipt["merkle_root"]
        if not isinstance(v, str) or not SHA256_HEX_RE.fullmatch(v):
            errors.append("receipt.merkle_root: must be 64 lowercase hex chars")
    ts = receipt.get("timestamp_utc")
    if not isinstance(ts, str) or not ISO_UTC_RE.fullmatch(ts):
        errors.append(f"receipt.timestamp_utc: invalid ISO-8601 UTC timestamp {ts!r}")
    errors.extend(validate_privacy_attestation(receipt.get("privacy_attestation"), "receipt.privacy_attestation"))
    errors.extend(validate_signature_object(receipt.get("signature"), "receipt.signature"))
    return errors
