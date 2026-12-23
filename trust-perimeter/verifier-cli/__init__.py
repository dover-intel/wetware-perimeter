"""Wetware offline signed receipt verifier."""

from .ed25519_crypto import (
    CryptoError,
    KeyPair,
    generate_keypair,
    key_id_from_public_bytes,
    parse_private_key,
    parse_public_key,
    parse_signature,
    sha256_hex,
    sign_bytes,
    verify_bytes,
)
from .jcs import CanonicalizationError, canonicalize, canonicalize_str, strict_loads

__all__ = [
    "CanonicalizationError",
    "CryptoError",
    "KeyPair",
    "canonicalize",
    "canonicalize_str",
    "generate_keypair",
    "key_id_from_public_bytes",
    "parse_private_key",
    "parse_public_key",
    "parse_signature",
    "sha256_hex",
    "sign_bytes",
    "strict_loads",
    "verify_bytes",
]
