"""Deterministic canonical JSON serialization and SHA-256 helpers.

Matches live `wetware.doverintel.com` (`receiptCanonicalization`:
`sorted-keys-utf8-compact-json`) and RFC 8785 (JCS) for standard JSON objects:
  - Keys sorted by Unicode code point (identical to UTF-16 order for BMP/ASCII)
  - Compact separators (`,` and `:`) with no insignificant whitespace
  - UTF-8 encoding (`ensure_ascii=False`)
  - Finite numbers only (`allow_nan=False`), normalizing `-0.0` to `0`
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


def sanitize_canonical_numbers(value: Any) -> Any:
    """Validate finiteness and normalize integral floats (-0.0 -> 0, 2.0 -> 2) recursively."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float not permitted in canonical JSON: {value!r}")
        if value == 0.0:
            return 0
        if value.is_integer() and abs(value) < 1e21:
            return int(value)
        return value
    if isinstance(value, (list, tuple)):
        return [sanitize_canonical_numbers(item) for item in value]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"JSON object keys must be str, got {type(k).__name__}")
            cleaned[k] = sanitize_canonical_numbers(v)
        return cleaned
    raise TypeError(f"Unsupported type for canonical JSON: {type(value).__name__}")


def canonical_json_str(obj: Any) -> str:
    """Return `sorted-keys-utf8-compact-json` string (JCS-aligned for standard keys)."""
    sanitized = sanitize_canonical_numbers(obj)
    return json.dumps(
        sanitized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_json_bytes(obj: Any) -> bytes:
    """Return UTF-8 bytes of canonical JSON representation."""
    return canonical_json_str(obj).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase 64-char hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    """Stream-compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_sha256(obj: Any) -> str:
    """Compute SHA-256 hex digest of an object's canonical JSON bytes."""
    return sha256_hex(canonical_json_bytes(obj))
