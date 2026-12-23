"""RFC 8785 (JSON Canonicalization Scheme - JCS) deterministic serializer.

Zero-dependency pure-Python implementation for Wetware Trust Perimeter.
Canonicalizes JSON values to deterministic UTF-8 bytes per RFC 8785:
- Object keys sorted by UTF-16 code unit order (RFC 8785 §3.2.3).
- Compact separators (no extraneous whitespace).
- Deterministic string escaping (RFC 8785 §3.2.2.2).
- Deterministic IEEE-754 / ES6 number formatting (RFC 8785 §3.2.2.3).
- Rejects NaN, Infinity, non-string object keys, and duplicate keys on parse.

Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import json
import math
from decimal import Decimal
from typing import Any


class CanonicalizationError(ValueError):
    """Raised when a value cannot be canonically represented in RFC 8785 JCS."""


def _utf16_sort_key(s: str) -> bytes:
    """Return UTF-16BE bytes so Python byte comparison matches UTF-16 code unit order."""
    return s.encode("utf-16-be")


def _escape_jcs_string(s: str) -> str:
    """Serialize a JSON string per RFC 8785 Section 3.2.2.2."""
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        elif 0xD800 <= code <= 0xDFFF:
            raise CanonicalizationError(f"Lone surrogate code point U+{code:04X} not allowed in JCS")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_jcs_number(val: int | float) -> str:
    """Serialize a JSON number per RFC 8785 Section 3.2.2.3 (ECMA-262 Number::toString)."""
    if isinstance(val, bool):
        raise CanonicalizationError("Boolean passed to number formatter")

    if isinstance(val, int):
        # For integers within IEEE-754 exact double range or exact integer JSON:
        # RFC 8785 treats JSON numbers as IEEE-754 double precision; preserve exact
        # integer representation when safely representable (|n| <= 2^53 - 1) and
        # reject values outside finite IEEE-754 double bounds.
        if abs(val) <= 9007199254740991:  # 2^53 - 1
            return str(val)
        fval = float(val)
        if not math.isfinite(fval):
            raise CanonicalizationError(f"Integer overflows IEEE-754 double: {val}")
        val = fval

    # val is float
    if not math.isfinite(val):
        raise CanonicalizationError(f"Non-finite float not permitted in JCS: {val}")
    if val == 0.0:
        # Both +0.0 and -0.0 serialize to "0"
        return "0"

    sign = "-" if val < 0 else ""
    av = abs(val)

    # Python's repr(float) uses David Gay / Ryū shortest round-trip decimal representation,
    # matching ECMAScript Number::toString significant digits.
    d = Decimal(repr(av)).normalize()
    _, digits, exp = d.as_tuple()
    digit_str = "".join(str(x) for x in digits)
    k = len(digit_str)
    # n is the position of the decimal point: value = 0.<digits> * 10^n
    n = k + int(exp)

    if k <= n <= 21:
        # Fixed integer notation with trailing zeros
        body = digit_str + ("0" * (n - k))
    elif 0 < n <= 21:
        # Fixed decimal notation
        body = digit_str[:n] + "." + digit_str[n:]
    elif -6 < n <= 0:
        # Fixed fractional notation
        body = "0." + ("0" * (-n)) + digit_str
    else:
        # Scientific notation per ECMA-262
        e = n - 1
        exp_sign = "+" if e >= 0 else "-"
        if k == 1:
            body = f"{digit_str}e{exp_sign}{abs(e)}"
        else:
            body = f"{digit_str[0]}.{digit_str[1:]}e{exp_sign}{abs(e)}"

    return sign + body


def canonicalize_str(value: Any) -> str:
    """Return the RFC 8785 JCS canonical JSON string for a Python JSON-compatible value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_str(item) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for k in sorted(value.keys(), key=_utf16_sort_key):
            if not isinstance(k, str):
                raise CanonicalizationError(f"JSON object key must be str, got {type(k).__name__}")
            items.append(f"{_escape_jcs_string(k)}:{canonicalize_str(value[k])}")
        return "{" + ",".join(items) + "}"
    raise CanonicalizationError(f"Unsupported type for JCS canonicalization: {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 JCS canonical UTF-8 byte sequence."""
    return canonicalize_str(value).encode("utf-8")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise CanonicalizationError(f"Duplicate JSON object key rejected: {k!r}")
        obj[k] = v
    return obj


def _reject_non_finite_constant(token: str) -> Any:
    raise CanonicalizationError(f"Non-standard JSON constant rejected: {token}")


def strict_loads(raw: str | bytes) -> Any:
    """Parse JSON strictly: rejects duplicate object keys and NaN/Infinity constants."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
    )
