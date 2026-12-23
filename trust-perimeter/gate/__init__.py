"""Wetware Trust Perimeter — Zero-PII & Non-Biometric Pre-Flight Gate package."""

from .zero_pii_gate import (
    EXIT_IO_OR_USAGE,
    EXIT_OK,
    EXIT_POLICY_VIOLATION,
    GateFinding,
    GateReport,
    policy_hash,
    sanitize_input_record,
    screen_jsonl_file,
    screen_payload,
)

__all__ = [
    "EXIT_OK",
    "EXIT_IO_OR_USAGE",
    "EXIT_POLICY_VIOLATION",
    "GateFinding",
    "GateReport",
    "policy_hash",
    "sanitize_input_record",
    "screen_jsonl_file",
    "screen_payload",
]
