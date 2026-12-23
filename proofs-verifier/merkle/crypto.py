"""Ed25519 asymmetric key management and Wetware receipt/envelope signing.

Aligned 100% with live `wetware.doverintel.com` (`verifier.js`) and
`trust-perimeter/verifier-cli/wetware_verify.py`:
  - `key_id`: first 16 lowercase hex chars of `SHA-256(raw_32B_ed25519_pubkey)`
  - `signature`: `{"alg": "ed25519", "sig": "<base64url-no-pad-64B>", "key_id": "<16-hex>"}`
  - Flat envelope strips `ENVELOPE_KEYS` before computing `receipt_sha256`
    and Ed25519 signature over `canonical_json_bytes(payload)`.
  - Public key loader accepts SPKI PEM, 64-char hex, or base64/base64url raw 32B.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from canonical import canonical_json_bytes, sanitize_canonical_numbers, sha256_hex

ENVELOPE_KEYS: frozenset[str] = frozenset(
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


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    s = encoded.strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    # Accept both standard base64 and base64url
    if "+" in s or "/" in s:
        return base64.b64decode(s + pad, validate=True)
    return base64.urlsafe_b64decode(s + pad)


def public_key_raw_bytes(public_key_source: bytes | str | Path) -> bytes:
    """Extract the raw 32-byte Ed25519 public key from PEM, hex, b64url, or path."""
    pub = load_public_key(public_key_source)
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def public_key_id(public_key_source: bytes | str | Path) -> str:
    """Return deterministic 16-hex key identifier `sha256(raw_32B)[:16]`."""
    raw = public_key_raw_bytes(public_key_source)
    return hashlib.sha256(raw).hexdigest()[:16]


def public_key_b64url(public_key_source: bytes | str | Path) -> str:
    """Return unpadded base64url-encoded raw 32-byte Ed25519 public key."""
    return _b64url_encode(public_key_raw_bytes(public_key_source))


def public_key_hex(public_key_source: bytes | str | Path) -> str:
    """Return 64-char hex raw 32-byte Ed25519 public key."""
    return public_key_raw_bytes(public_key_source).hex()


def generate_ed25519_keypair(seed_bytes: bytes | None = None) -> tuple[bytes, bytes, str]:
    """Generate an Ed25519 keypair as `(private_pem, public_pem, key_id)`.

    If `seed_bytes` (32 bytes) is supplied, derives a deterministic keypair
    suitable ONLY for reproducible offline test/demo runs. Production keys
    MUST be generated from OS CSPRNG (`seed_bytes=None`).
    """
    if seed_bytes is not None:
        if len(seed_bytes) != 32:
            raise ValueError("Ed25519 seed must be exactly 32 bytes")
        priv = Ed25519PrivateKey.from_private_bytes(seed_bytes)
    else:
        priv = Ed25519PrivateKey.generate()

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem, public_key_id(pub_pem)


def load_private_key(pem_or_path: bytes | str | Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM bytes/str or filesystem path."""
    if isinstance(pem_or_path, Path):
        data = pem_or_path.read_bytes()
    elif isinstance(pem_or_path, str) and not pem_or_path.lstrip().startswith("-----BEGIN "):
        data = Path(pem_or_path).read_bytes()
    elif isinstance(pem_or_path, str):
        data = pem_or_path.encode("utf-8")
    else:
        data = pem_or_path
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    return key


def load_public_key(key_source: bytes | str | Path) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM, 64-hex, base64url/base64, or file path."""
    if isinstance(key_source, Path):
        raw_text = key_source.read_bytes()
        if b"BEGIN PUBLIC KEY" in raw_text:
            key = serialization.load_pem_public_key(raw_text)
            if not isinstance(key, Ed25519PublicKey):
                raise TypeError("Expected Ed25519 public key")
            return key
        key_source = raw_text.decode("utf-8").strip()

    if isinstance(key_source, bytes):
        if b"BEGIN PUBLIC KEY" in key_source:
            key = serialization.load_pem_public_key(key_source)
            if not isinstance(key, Ed25519PublicKey):
                raise TypeError("Expected Ed25519 public key")
            return key
        if len(key_source) == 32:
            return Ed25519PublicKey.from_public_bytes(key_source)
        key_source = key_source.decode("utf-8").strip()

    if isinstance(key_source, str):
        s = key_source.strip()
        if "BEGIN PUBLIC KEY" in s:
            key = serialization.load_pem_public_key(s.encode("utf-8"))
            if not isinstance(key, Ed25519PublicKey):
                raise TypeError("Expected Ed25519 public key")
            return key
        if len(s) < 260 and Path(s).exists():
            return load_public_key(Path(s))
        if len(s) == 64:
            try:
                return Ed25519PublicKey.from_public_bytes(bytes.fromhex(s))
            except ValueError:
                pass
        raw = _b64url_decode(s)
        if len(raw) != 32:
            raise ValueError("Invalid raw Ed25519 public key length")
        return Ed25519PublicKey.from_public_bytes(raw)

    raise TypeError(f"Unsupported public key source: {type(key_source).__name__}")


def sign_bytes_b64url(private_key_source: bytes | str | Path, payload: bytes) -> str:
    """Sign raw bytes with Ed25519 and return unpadded base64url signature."""
    priv = load_private_key(private_key_source)
    return _b64url_encode(priv.sign(payload))


def verify_bytes_b64url(
    public_key_source: bytes | str | Path, payload: bytes, signature_str: str
) -> bool:
    """Verify base64url or standard base64 Ed25519 signature over raw bytes."""
    try:
        pub = load_public_key(public_key_source)
        sig = _b64url_decode(signature_str)
        if len(sig) != 64:
            return False
        pub.verify(sig, payload)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def strip_envelope_keys(doc: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of flat envelope dict without signature/receipt metadata keys."""
    return {k: v for k, v in doc.items() if k not in ENVELOPE_KEYS}


def sign_flat_envelope(
    payload: dict[str, Any], private_key_source: bytes | str | Path
) -> dict[str, Any]:
    """Attach `receipt_sha256` and nested Ed25519 `signature` object to a flat payload.

    Normalizes integral floats (e.g. `2.0` -> `2`, `-0.0` -> `0`) on the
    returned payload so on-disk JSON produces identical SHA-256 digests under
    both RFC 8785 JCS and live `wetware.doverintel.com` `sorted-compact`
    (`verifier.js` lexeme-preserving) canonicalization.
    """
    clean = sanitize_canonical_numbers(strip_envelope_keys(payload))
    canonical_bytes = canonical_json_bytes(clean)
    digest = sha256_hex(canonical_bytes)
    priv = load_private_key(private_key_source)
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kid = hashlib.sha256(pub_raw).hexdigest()[:16]
    sig = _b64url_encode(priv.sign(canonical_bytes))

    signed = dict(clean)
    signed["receipt_sha256"] = digest
    signed["signature"] = {
        "alg": "ed25519",
        "sig": sig,
        "key_id": kid,
    }
    return signed


def verify_flat_envelope(
    envelope: dict[str, Any], public_key_source: bytes | str | Path
) -> tuple[bool, list[str]]:
    """Verify flat (or wrapped) Wetware envelope digest and Ed25519 signature."""
    errors: list[str] = []
    if not isinstance(envelope, dict):
        return False, ["Envelope must be a JSON object"]

    if "payload" in envelope and isinstance(envelope["payload"], dict):
        extra = set(envelope.keys()) - {"payload", "receipt_sha256", "signature"}
        if extra:
            errors.append(f"Wrapped envelope contains unexpected top-level keys: {sorted(extra)}")
        payload = envelope["payload"]
    else:
        payload = strip_envelope_keys(envelope)

    canonical_bytes = canonical_json_bytes(payload)
    computed_sha256 = sha256_hex(canonical_bytes)

    expected_sha256 = envelope.get("receipt_sha256")
    if not isinstance(expected_sha256, str) or expected_sha256 != computed_sha256:
        errors.append(
            f"receipt_sha256 mismatch: expected {expected_sha256!r}, computed {computed_sha256!r}"
        )

    sig_obj = envelope.get("signature")
    if not isinstance(sig_obj, dict):
        errors.append("Missing or malformed nested 'signature' object")
        return False, errors

    if sig_obj.get("alg") != "ed25519":
        errors.append(f"Unsupported signature algorithm: {sig_obj.get('alg')!r}")

    expected_kid = public_key_id(public_key_source)
    if sig_obj.get("key_id") != expected_kid:
        errors.append(
            f"key_id mismatch: envelope has {sig_obj.get('key_id')!r}, pinned key is {expected_kid!r}"
        )

    sig_val = sig_obj.get("sig")
    if not isinstance(sig_val, str) or not verify_bytes_b64url(public_key_source, canonical_bytes, sig_val):
        errors.append("Ed25519 signature verification failed")

    return len(errors) == 0, errors
