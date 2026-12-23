"""Ed25519 asymmetric cryptography & SHA-256 digest primitives for Wetware Trust Perimeter.

Uses Python's `cryptography` library (OpenSSL-backed, constant-time) when available,
with a standards-compliant pure-Python RFC 8032 Ed25519 fallback so offline verification
works even in zero-dependency Python 3.10+ environments.

Key serialization supports:
- Standard PKCS8 / SubjectPublicKeyInfo PEM files (OpenSSL / Node.js compatible)
- Raw 32-byte hex or base64url encodings for compact pinned keys & receipt metadata
- Deterministic key ID (`ed25519:<first 16 hex chars of SHA-256(raw_pub_bytes)>`)

Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - exercised explicitly in unit tests
    _HAS_CRYPTOGRAPHY = False


# Fixed ASN.1 DER prefixes for Ed25519 (RFC 8410)
_PKCS8_ED25519_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")


class CryptoError(ValueError):
    """Raised on malformed keys, signatures, or verification failures."""


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 fallback (tested against RFC 8032 test vectors
# and cross-verified against OpenSSL / cryptography / Node.js crypto).
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise CryptoError("Invalid Ed25519 curve point encoding")
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _ed_add(
    p: tuple[int, int, int, int],
    q: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_scalarmult(
    pt: tuple[int, int, int, int],
    e: int,
) -> tuple[int, int, int, int]:
    acc = _NEUTRAL
    base = pt
    while e > 0:
        if e & 1:
            acc = _ed_add(acc, base)
        base = _ed_add(base, base)
        e >>= 1
    return acc


def _encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = _inv(z)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    encoded = yp | ((xp & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise CryptoError("Ed25519 point must be 32 bytes")
    val = int.from_bytes(raw, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    if y >= _P:
        raise CryptoError("Non-canonical Ed25519 y-coordinate")
    x = _xrecover(y)
    if x == 0 and sign == 1:
        raise CryptoError("Non-canonical Ed25519 sign bit for x=0")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _pure_public_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise CryptoError("Ed25519 private seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encode_point(_ed_scalarmult(_B, a))


def _pure_sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise CryptoError("Ed25519 private seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub = _encode_point(_ed_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _encode_point(_ed_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def _pure_verify(pub_bytes: bytes, message: bytes, signature: bytes) -> bool:
    if len(pub_bytes) != 32 or len(signature) != 64:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    try:
        a_pt = _decode_point(pub_bytes)
        r_pt = _decode_point(r_bytes)
    except CryptoError:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little") % _L
    lhs = _ed_scalarmult(_B, s)
    rhs = _ed_add(r_pt, _ed_scalarmult(a_pt, k))
    # RFC 8032 cofactored verification equation: [8][s]B == [8]R + [8][k]A
    return _encode_point(_ed_scalarmult(lhs, 8)) == _encode_point(_ed_scalarmult(rhs, 8))


# ---------------------------------------------------------------------------
# Public API (prefers OpenSSL via `cryptography`, transparently compatible
# with pure-Python fallback)
# ---------------------------------------------------------------------------


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    cleaned = text.strip()
    padding = "=" * ((4 - len(cleaned) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(cleaned + padding)
    except Exception as exc:
        raise CryptoError(f"Invalid base64url encoding: {exc}") from exc


def key_id_from_public_bytes(pub_bytes: bytes) -> str:
    """Return 16-char lowercase hex fingerprint: sha256(raw_pub_32B)[:16]."""
    if len(pub_bytes) != 32:
        raise CryptoError("Ed25519 public key must be 32 bytes")
    return sha256_hex(pub_bytes)[:16]


def public_bytes_to_pem(pub_bytes: bytes) -> str:
    if len(pub_bytes) != 32:
        raise CryptoError("Ed25519 public key must be 32 bytes")
    der = _SPKI_ED25519_PREFIX + pub_bytes
    b64 = base64.encodebytes(der).decode("ascii").strip()
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n"


_PKCS8_PEM_BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
_PKCS8_PEM_END = "-----END " + "PRIVATE KEY-----"


def private_seed_to_pem(seed: bytes) -> str:
    if len(seed) != 32:
        raise CryptoError("Ed25519 private seed must be 32 bytes")
    der = _PKCS8_ED25519_PREFIX + seed
    b64 = base64.encodebytes(der).decode("ascii").strip()
    return f"{_PKCS8_PEM_BEGIN}\n{b64}\n{_PKCS8_PEM_END}\n"


def parse_public_key(raw: str | bytes) -> bytes:
    """Parse an Ed25519 public key from PEM, 64-char hex, or 43-char base64url."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    stripped = text.strip()
    if "-----BEGIN PUBLIC KEY-----" in stripped:
        lines = [
            line.strip()
            for line in stripped.splitlines()
            if line.strip() and not line.strip().startswith("-----")
        ]
        der = base64.b64decode("".join(lines))
        if len(der) != len(_SPKI_ED25519_PREFIX) + 32 or not der.startswith(_SPKI_ED25519_PREFIX):
            raise CryptoError("PEM is not a valid Ed25519 SubjectPublicKeyInfo key")
        return der[len(_SPKI_ED25519_PREFIX) :]
    if len(stripped) == 64:
        try:
            b = bytes.fromhex(stripped)
            if len(b) == 32:
                return b
        except ValueError:
            pass
    decoded = b64url_decode(stripped)
    if len(decoded) == 32:
        return decoded
    raise CryptoError("Unsupported Ed25519 public key format (expected PEM, 64-hex, or 32-byte base64url)")


def parse_private_key(raw: str | bytes) -> bytes:
    """Parse an Ed25519 private seed from PKCS8 PEM, 64-char hex, or base64url."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    stripped = text.strip()
    if _PKCS8_PEM_BEGIN in stripped:
        lines = [
            line.strip()
            for line in stripped.splitlines()
            if line.strip() and not line.strip().startswith("-----")
        ]
        der = base64.b64decode("".join(lines))
        if len(der) != len(_PKCS8_ED25519_PREFIX) + 32 or not der.startswith(_PKCS8_ED25519_PREFIX):
            raise CryptoError("PEM is not a valid Ed25519 PKCS8 private key")
        return der[len(_PKCS8_ED25519_PREFIX) :]
    if len(stripped) == 64:
        try:
            b = bytes.fromhex(stripped)
            if len(b) == 32:
                return b
        except ValueError:
            pass
    decoded = b64url_decode(stripped)
    if len(decoded) == 32:
        return decoded
    raise CryptoError("Unsupported Ed25519 private key format (expected PKCS8 PEM, 64-hex, or 32-byte base64url)")


def parse_signature(raw: str | bytes) -> bytes:
    """Parse a 64-byte Ed25519 signature from hex or base64url/base64."""
    if isinstance(raw, bytes):
        if len(raw) == 64:
            return raw
        raw = raw.decode("utf-8")
    stripped = raw.strip()
    if len(stripped) == 128:
        try:
            b = bytes.fromhex(stripped)
            if len(b) == 64:
                return b
        except ValueError:
            pass
    decoded = b64url_decode(stripped)
    if len(decoded) == 64:
        return decoded
    raise CryptoError("Invalid Ed25519 signature encoding (expected 64 bytes in base64url or hex)")


@dataclass(frozen=True)
class KeyPair:
    private_seed: bytes
    public_bytes: bytes

    @property
    def key_id(self) -> str:
        return key_id_from_public_bytes(self.public_bytes)

    @property
    def private_pem(self) -> str:
        return private_seed_to_pem(self.private_seed)

    @property
    def public_pem(self) -> str:
        return public_bytes_to_pem(self.public_bytes)

    @property
    def public_b64url(self) -> str:
        return b64url_encode(self.public_bytes)


def generate_keypair(seed: bytes | None = None) -> KeyPair:
    """Generate a new Ed25519 keypair (or deterministically derive from a 32-byte seed)."""
    raw_seed = os.urandom(32) if seed is None else seed
    if len(raw_seed) != 32:
        raise CryptoError("Ed25519 seed must be 32 bytes")
    if _HAS_CRYPTOGRAPHY:
        priv = Ed25519PrivateKey.from_private_bytes(raw_seed)
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return KeyPair(private_seed=raw_seed, public_bytes=pub)
    return KeyPair(private_seed=raw_seed, public_bytes=_pure_public_from_seed(raw_seed))


def sign_bytes(private_seed: bytes, message: bytes, *, force_pure: bool = False) -> bytes:
    """Sign raw message bytes with Ed25519 (returns 64-byte signature)."""
    if len(private_seed) != 32:
        raise CryptoError("Ed25519 private seed must be 32 bytes")
    if _HAS_CRYPTOGRAPHY and not force_pure:
        priv = Ed25519PrivateKey.from_private_bytes(private_seed)
        return priv.sign(message)
    return _pure_sign(private_seed, message)


def verify_bytes(
    public_bytes: bytes,
    message: bytes,
    signature: bytes,
    *,
    force_pure: bool = False,
) -> bool:
    """Verify a 64-byte Ed25519 signature over message bytes."""
    if len(public_bytes) != 32 or len(signature) != 64:
        return False
    if _HAS_CRYPTOGRAPHY and not force_pure:
        try:
            pub = Ed25519PublicKey.from_public_bytes(public_bytes)
            pub.verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False
    return _pure_verify(public_bytes, message, signature)
