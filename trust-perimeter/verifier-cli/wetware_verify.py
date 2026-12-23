#!/usr/bin/env python3
"""Wetware offline signed receipt verifier and signer CLI.

Performs fully offline cryptographic and zero-PII boundary verification of Wetware
signed delivery envelopes (`wetware.output.v1`, both wrapped and flat modes) and
detached receipts (`wetware.receipt.v1`), aligned 100% with live `wetware.doverintel.com`.

Pipeline enforced on `verify`:
  1. Strict JSON parse (rejects duplicate keys, NaN, Infinity).
  2. Structural envelope & schema check (`wetware.output.v1`, strict wrapped 3-key rule
     or flat envelope stripping, `privacy_attestation` zero counters, optional
     `--expected-policy-hash` / `--expected-product`).
  3. Zero-PII, Non-Biometric & EU AI Act Art. 5(1)(f) boundary screening via `gate/`.
  4. Deterministic canonicalization (RFC 8785 JCS default, or `sorted-compact` parity
     mode matching `wetware.doverintel.com` `verifier.js`) + SHA-256 digest check.
  5. Ed25519 asymmetric signature verification against a pinned public key (PEM, hex,
     or base64url) + pinned `key_id` fingerprint check.

Documented Exit Codes:
  0  Verification / command succeeded.
  2  I/O, argument usage, malformed JSON, or key parsing error.
  3  Envelope / schema / policy-hash structural violation.
  4  Zero-PII, non-biometric, or EU AI Act Art. 5(1)(f) gate violation.
  5  SHA-256 canonical payload digest mismatch (tamper detected).
  6  Ed25519 signature or pinned key_id verification failure.

Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERIFIER_DIR = Path(__file__).resolve().parent
TRUST_PERIMETER_DIR = VERIFIER_DIR.parent
GATE_DIR = TRUST_PERIMETER_DIR / "gate"

for _p in (str(VERIFIER_DIR), str(GATE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ed25519_crypto as crypto  # noqa: E402
import jcs  # noqa: E402
import schema_validator as sv  # noqa: E402
import zero_pii_gate as gate  # noqa: E402

EXIT_OK = 0
EXIT_IO_OR_USAGE = 2
EXIT_SCHEMA_ERROR = 3
EXIT_PII_VIOLATION = 4
EXIT_DIGEST_MISMATCH = 5
EXIT_SIGNATURE_INVALID = 6


def canonical_payload_bytes(payload: Any, mode: str = "jcs") -> bytes:
    """Serialize payload deterministically using RFC 8785 JCS or sorted-compact JSON."""
    if mode == "jcs":
        return jcs.canonicalize(payload)
    if mode == "sorted-compact":
        # Exact live wetware.doverintel.com `sorted-keys-utf8-compact-json` parity
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    raise ValueError(f"Unsupported canonicalization mode: {mode!r}")


def _load_key_input(spec: str) -> str:
    """Load key material from a file path if it exists on disk, else treat spec as literal key."""
    p = Path(spec)
    if p.exists() and p.is_file():
        return p.read_text(encoding="utf-8")
    return spec


def _extract_envelope(doc: dict[str, Any]) -> tuple[str, dict[str, Any], str, Any, list[str], list[str]]:
    """Classify and unwrap a wrapped or flat signed envelope.

    Returns `(envelope_mode, payload_dict, receipt_sha256, signature_obj, env_errors, extra_flat_env_keys)`.
    """
    errors: list[str] = []
    if "payload" in doc:
        extra = set(doc.keys()) - sv.WRAPPED_ENVELOPE_KEYS
        if extra:
            errors.append(f"wrapped envelope rejects extra top-level keys: {sorted(extra)}")
        payload = doc.get("payload")
        if not isinstance(payload, dict):
            errors.append("wrapped envelope 'payload' must be a JSON object")
            payload = {}
        receipt_sha = doc.get("receipt_sha256")
        sig_obj = doc.get("signature")
        return ("wrapped", payload, receipt_sha if isinstance(receipt_sha, str) else "", sig_obj, errors, [])

    # Flat envelope mode: identify any extra legacy/smuggled envelope keys beyond
    # canonical {"receipt_sha256", "signature"} (rejected in strict schema mode).
    extra_flat_env_keys = sorted(
        k for k in doc.keys() if k in sv.LIVE_FLAT_ENVELOPE_KEYS and k not in {"receipt_sha256", "signature"}
    )
    payload = {k: v for k, v in doc.items() if k not in sv.LIVE_FLAT_ENVELOPE_KEYS}
    receipt_sha = doc.get("receipt_sha256")
    sig_obj = doc.get("signature")
    return ("flat", payload, receipt_sha if isinstance(receipt_sha, str) else "", sig_obj, errors, extra_flat_env_keys)


@dataclass
class VerificationResult:
    ok: bool
    exit_code: int
    envelope_mode: str | None = None
    payload_variant: str | None = None
    canonicalization: str = "jcs"
    computed_sha256: str | None = None
    expected_sha256: str | None = None
    key_id: str | None = None
    schema_version: str | None = None
    product: str | None = None
    policy_hash: str | None = None
    errors: list[str] | None = None
    gate_findings: list[dict[str, str]] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.ok,
            "exit_code": self.exit_code,
            "envelope_mode": self.envelope_mode,
            "payload_variant": self.payload_variant,
            "canonicalization": self.canonicalization,
            "schema_version": self.schema_version,
            "product": self.product,
            "computed_sha256": self.computed_sha256,
            "receipt_sha256": self.expected_sha256,
            "key_id": self.key_id,
            "policy_hash": self.policy_hash,
            "gate_policy_hash": gate.policy_hash(),
            "errors": self.errors or [],
            "gate_findings": self.gate_findings or [],
        }


def sign_envelope(
    payload: dict[str, Any],
    private_seed: bytes,
    *,
    mode: str = "wrapped",
    canonicalization: str = "jcs",
    attach_policy_hash: bool = False,
) -> dict[str, Any]:
    """Screen a clean delivery payload, compute canonical SHA-256, and sign with Ed25519."""
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a JSON object")
    clean_payload = {k: v for k, v in payload.items() if k not in sv.LIVE_FLAT_ENVELOPE_KEYS}
    if attach_policy_hash:
        clean_payload["policy_hash"] = gate.policy_hash()

    schema_errs = sv.validate_delivery_payload(clean_payload)
    if schema_errs:
        raise ValueError("Payload failed delivery schema validation: " + "; ".join(schema_errs))

    rep = gate.screen_payload(clean_payload)
    if not rep.passed:
        raise PermissionError(
            "Refusing to sign payload with Zero-PII/Art.5(1)(f) violations: "
            + ", ".join(f"{f.code}@{f.path}" for f in rep.findings)
        )

    kp = crypto.generate_keypair(private_seed)
    canon = canonical_payload_bytes(clean_payload, mode=canonicalization)
    digest = crypto.sha256_hex(canon)
    sig_bytes = crypto.sign_bytes(private_seed, canon)
    sig_obj = {
        "alg": "ed25519",
        "sig": crypto.b64url_encode(sig_bytes),
        "key_id": kp.key_id,
    }

    if mode == "wrapped":
        return {
            "payload": clean_payload,
            "receipt_sha256": digest,
            "signature": sig_obj,
        }
    if mode == "flat":
        out = dict(clean_payload)
        out["receipt_sha256"] = digest
        out["signature"] = sig_obj
        return out
    raise ValueError(f"Unsupported envelope mode: {mode!r}")


def verify_envelope(
    envelope: Any,
    pinned_public_bytes: bytes,
    *,
    expected_schema: str = "wetware.output.v1",
    expected_policy_hash: str | None = None,
    expected_product: str | None = None,
    canonicalization: str = "jcs",
    strict_schema: bool = True,
) -> VerificationResult:
    """Verify a wrapped or flat Wetware signed delivery envelope completely offline."""
    if not isinstance(envelope, dict):
        return VerificationResult(
            ok=False,
            exit_code=EXIT_SCHEMA_ERROR,
            canonicalization=canonicalization,
            errors=["Envelope must be a JSON object"],
        )

    env_mode, payload, receipt_sha, sig_obj, env_errs, extra_flat_env_keys = _extract_envelope(envelope)
    payload_variant = sv.classify_delivery_variant(payload)
    pinned_key_id = crypto.key_id_from_public_bytes(pinned_public_bytes)

    schema_errs = list(env_errs)
    if strict_schema and extra_flat_env_keys:
        schema_errs.append(
            f"flat envelope rejects unexpected envelope keys outside {{receipt_sha256, signature}}: {extra_flat_env_keys}"
        )
    if not receipt_sha or not sv.SHA256_HEX_RE.fullmatch(receipt_sha):
        schema_errs.append("Missing or invalid 'receipt_sha256' (expected 64 lowercase hex chars)")
    sig_errs = sv.validate_signature_object(sig_obj)
    if sig_errs:
        schema_errs.extend(sig_errs)

    if strict_schema:
        schema_errs.extend(sv.validate_delivery_payload(payload, expected_schema=expected_schema))
    else:
        if expected_schema and payload.get("schema_version") != expected_schema:
            schema_errs.append(
                f"payload.schema_version mismatch: expected {expected_schema!r}, got {payload.get('schema_version')!r}"
            )

    if expected_product and payload.get("product") != expected_product:
        schema_errs.append(
            f"payload.product mismatch: expected {expected_product!r}, got {payload.get('product')!r}"
        )

    if expected_policy_hash is not None:
        actual_ph = payload.get("policy_hash")
        if actual_ph != expected_policy_hash:
            schema_errs.append(
                f"payload.policy_hash mismatch: expected {expected_policy_hash!r}, got {actual_ph!r}"
            )

    if schema_errs:
        return VerificationResult(
            ok=False,
            exit_code=EXIT_SCHEMA_ERROR,
            envelope_mode=env_mode,
            payload_variant=payload_variant,
            canonicalization=canonicalization,
            expected_sha256=receipt_sha or None,
            key_id=sig_obj.get("key_id") if isinstance(sig_obj, dict) else None,
            schema_version=payload.get("schema_version") if isinstance(payload, dict) else None,
            product=payload.get("product") if isinstance(payload, dict) else None,
            policy_hash=payload.get("policy_hash") if isinstance(payload, dict) else None,
            errors=schema_errs,
        )

    # 2. Zero-PII, Non-Biometric & EU AI Act Art. 5(1)(f) screening over the FULL outer
    # envelope (prevents PII/Art.5(1)(f) smuggling via outer/flat envelope keys even when
    # --skip-schema-check is used).
    gate_report = gate.screen_payload(envelope)
    if not gate_report.passed:
        return VerificationResult(
            ok=False,
            exit_code=EXIT_PII_VIOLATION,
            envelope_mode=env_mode,
            payload_variant=payload_variant,
            canonicalization=canonicalization,
            expected_sha256=receipt_sha,
            key_id=sig_obj["key_id"],
            schema_version=payload.get("schema_version"),
            product=payload.get("product"),
            policy_hash=payload.get("policy_hash"),
            errors=["Zero-PII / Non-Biometric / EU AI Act Art. 5(1)(f) gate rejected envelope"],
            gate_findings=[f.to_dict() for f in gate_report.findings],
        )

    # 3. Deterministic canonicalization + SHA-256 digest binding
    canon_bytes = canonical_payload_bytes(payload, mode=canonicalization)
    computed_sha = crypto.sha256_hex(canon_bytes)
    if computed_sha != receipt_sha:
        return VerificationResult(
            ok=False,
            exit_code=EXIT_DIGEST_MISMATCH,
            envelope_mode=env_mode,
            payload_variant=payload_variant,
            canonicalization=canonicalization,
            computed_sha256=computed_sha,
            expected_sha256=receipt_sha,
            key_id=sig_obj["key_id"],
            schema_version=payload.get("schema_version"),
            product=payload.get("product"),
            policy_hash=payload.get("policy_hash"),
            errors=[f"SHA-256 digest mismatch: computed {computed_sha} != receipt_sha256 {receipt_sha}"],
        )

    # 4. Pinned public key fingerprint & Ed25519 asymmetric signature verification
    if sig_obj["key_id"] != pinned_key_id:
        return VerificationResult(
            ok=False,
            exit_code=EXIT_SIGNATURE_INVALID,
            envelope_mode=env_mode,
            payload_variant=payload_variant,
            canonicalization=canonicalization,
            computed_sha256=computed_sha,
            expected_sha256=receipt_sha,
            key_id=sig_obj["key_id"],
            schema_version=payload.get("schema_version"),
            product=payload.get("product"),
            policy_hash=payload.get("policy_hash"),
            errors=[f"Pinned key_id mismatch: envelope has {sig_obj['key_id']}, pinned key is {pinned_key_id}"],
        )

    try:
        raw_sig = crypto.parse_signature(sig_obj["sig"])
    except crypto.CryptoError as exc:
        return VerificationResult(
            ok=False,
            exit_code=EXIT_SIGNATURE_INVALID,
            envelope_mode=env_mode,
            payload_variant=payload_variant,
            canonicalization=canonicalization,
            computed_sha256=computed_sha,
            expected_sha256=receipt_sha,
            key_id=sig_obj["key_id"],
            schema_version=payload.get("schema_version"),
            product=payload.get("product"),
            policy_hash=payload.get("policy_hash"),
            errors=[f"Malformed Ed25519 signature: {exc}"],
        )

    if not crypto.verify_bytes(pinned_public_bytes, canon_bytes, raw_sig):
        return VerificationResult(
            ok=False,
            exit_code=EXIT_SIGNATURE_INVALID,
            envelope_mode=env_mode,
            payload_variant=payload_variant,
            canonicalization=canonicalization,
            computed_sha256=computed_sha,
            expected_sha256=receipt_sha,
            key_id=sig_obj["key_id"],
            schema_version=payload.get("schema_version"),
            product=payload.get("product"),
            policy_hash=payload.get("policy_hash"),
            errors=["Ed25519 cryptographic signature verification failed"],
        )

    return VerificationResult(
        ok=True,
        exit_code=EXIT_OK,
        envelope_mode=env_mode,
        payload_variant=payload_variant,
        canonicalization=canonicalization,
        computed_sha256=computed_sha,
        expected_sha256=receipt_sha,
        key_id=pinned_key_id,
        schema_version=payload.get("schema_version"),
        product=payload.get("product"),
        policy_hash=payload.get("policy_hash"),
    )


def sign_detached_receipt(
    payload: Any,
    private_seed: bytes,
    *,
    product: str,
    canonicalization: str = "jcs",
    payload_schema_version: str | None = None,
    merkle_root: str | None = None,
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Create a standalone signed `wetware.receipt.v1` detached receipt binding payload digest + policy hash."""
    rep = gate.screen_payload(payload)
    if not rep.passed:
        raise PermissionError(
            "Refusing to issue detached receipt for PII/Art.5(1)(f)-violating payload: "
            + ", ".join(f"{f.code}@{f.path}" for f in rep.findings)
        )
    kp = crypto.generate_keypair(private_seed)
    canon_payload = canonical_payload_bytes(payload, mode=canonicalization)
    payload_digest = crypto.sha256_hex(canon_payload)
    canon_label = "rfc8785-jcs" if canonicalization == "jcs" else "sorted-keys-utf8-compact-json"
    ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    header: dict[str, Any] = {
        "schema_version": "wetware.receipt.v1",
        "product": product,
        "canonicalization": canon_label,
        "hash_algorithm": "SHA-256",
        "receipt_sha256": payload_digest,
        "policy_hash": gate.policy_hash(),
        "timestamp_utc": ts,
        "privacy_attestation": {
            "pii_fields_ingested": 0,
            "biometric_inputs": 0,
            "network_egress_bytes": 0,
        },
    }
    if payload_schema_version:
        header["payload_schema_version"] = payload_schema_version
    if merkle_root:
        header["merkle_root"] = merkle_root

    # Sign canonical receipt header (mirrors Lean 4 `canonicalReceiptJson` binding all header fields!)
    preimage = jcs.canonicalize(header)
    sig_bytes = crypto.sign_bytes(private_seed, preimage)
    out = dict(header)
    out["signature"] = {
        "alg": "ed25519",
        "sig": crypto.b64url_encode(sig_bytes),
        "key_id": kp.key_id,
    }
    return out


def verify_detached_receipt(
    payload: Any,
    receipt: Any,
    pinned_public_bytes: bytes,
    *,
    expected_policy_hash: str | None = None,
) -> VerificationResult:
    """Verify a detached `wetware.receipt.v1` against a payload file and pinned Ed25519 public key."""
    schema_errs = sv.validate_detached_receipt(receipt)
    if expected_policy_hash is not None and isinstance(receipt, dict):
        if receipt.get("policy_hash") != expected_policy_hash:
            schema_errs.append(
                f"receipt.policy_hash mismatch: expected {expected_policy_hash!r}, got {receipt.get('policy_hash')!r}"
            )
    if schema_errs:
        return VerificationResult(
            ok=False,
            exit_code=EXIT_SCHEMA_ERROR,
            envelope_mode="detached",
            errors=schema_errs,
        )

    gate_payload = gate.screen_payload(payload)
    gate_receipt = gate.screen_payload(receipt)
    combined_findings = [f.to_dict() for f in gate_payload.findings] + [f.to_dict() for f in gate_receipt.findings]
    if combined_findings:
        return VerificationResult(
            ok=False,
            exit_code=EXIT_PII_VIOLATION,
            envelope_mode="detached",
            expected_sha256=receipt["receipt_sha256"],
            key_id=receipt["signature"]["key_id"],
            schema_version=receipt["schema_version"],
            product=receipt["product"],
            policy_hash=receipt["policy_hash"],
            errors=["Payload or receipt failed Zero-PII / Non-Biometric / EU AI Act Art. 5(1)(f) screening"],
            gate_findings=combined_findings,
        )

    canon_mode = "jcs" if receipt["canonicalization"] == "rfc8785-jcs" else "sorted-compact"
    computed_sha = crypto.sha256_hex(canonical_payload_bytes(payload, mode=canon_mode))
    if computed_sha != receipt["receipt_sha256"]:
        return VerificationResult(
            ok=False,
            exit_code=EXIT_DIGEST_MISMATCH,
            envelope_mode="detached",
            canonicalization=canon_mode,
            computed_sha256=computed_sha,
            expected_sha256=receipt["receipt_sha256"],
            key_id=receipt["signature"]["key_id"],
            schema_version=receipt["schema_version"],
            product=receipt["product"],
            policy_hash=receipt["policy_hash"],
            errors=[f"SHA-256 digest mismatch: computed {computed_sha} != receipt_sha256 {receipt['receipt_sha256']}"],
        )

    pinned_key_id = crypto.key_id_from_public_bytes(pinned_public_bytes)
    sig_obj = receipt["signature"]
    if sig_obj["key_id"] != pinned_key_id:
        return VerificationResult(
            ok=False,
            exit_code=EXIT_SIGNATURE_INVALID,
            envelope_mode="detached",
            canonicalization=canon_mode,
            computed_sha256=computed_sha,
            expected_sha256=receipt["receipt_sha256"],
            key_id=sig_obj["key_id"],
            schema_version=receipt["schema_version"],
            product=receipt["product"],
            policy_hash=receipt["policy_hash"],
            errors=[f"Pinned key_id mismatch: receipt has {sig_obj['key_id']}, pinned key is {pinned_key_id}"],
        )

    header_without_sig = {k: v for k, v in receipt.items() if k != "signature"}
    preimage = jcs.canonicalize(header_without_sig)
    raw_sig = crypto.parse_signature(sig_obj["sig"])
    if not crypto.verify_bytes(pinned_public_bytes, preimage, raw_sig):
        return VerificationResult(
            ok=False,
            exit_code=EXIT_SIGNATURE_INVALID,
            envelope_mode="detached",
            canonicalization=canon_mode,
            computed_sha256=computed_sha,
            expected_sha256=receipt["receipt_sha256"],
            key_id=sig_obj["key_id"],
            schema_version=receipt["schema_version"],
            product=receipt["product"],
            policy_hash=receipt["policy_hash"],
            errors=["Ed25519 detached receipt signature verification failed"],
        )

    return VerificationResult(
        ok=True,
        exit_code=EXIT_OK,
        envelope_mode="detached",
        canonicalization=canon_mode,
        computed_sha256=computed_sha,
        expected_sha256=receipt["receipt_sha256"],
        key_id=pinned_key_id,
        schema_version=receipt["schema_version"],
        product=receipt["product"],
        policy_hash=receipt["policy_hash"],
    )


def _cmd_keygen(args: argparse.Namespace) -> int:
    seed = bytes.fromhex(args.seed_hex) if args.seed_hex else None
    kp = crypto.generate_keypair(seed)

    priv_path = Path(args.out_private)
    pub_path = Path(args.out_public)
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    if args.format == "pem":
        priv_text, pub_text = kp.private_pem, kp.public_pem
    elif args.format == "hex":
        priv_text, pub_text = kp.private_seed.hex() + "\n", kp.public_bytes.hex() + "\n"
    else:
        priv_text, pub_text = crypto.b64url_encode(kp.private_seed) + "\n", kp.public_b64url + "\n"

    priv_path.write_text(priv_text, encoding="utf-8")
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass
    pub_path.write_text(pub_text, encoding="utf-8")

    print(
        json.dumps(
            {
                "key_id": kp.key_id,
                "format": args.format,
                "private_key_path": str(priv_path),
                "public_key_path": str(pub_path),
                "public_key_b64url": kp.public_b64url,
                "public_key_hex": kp.public_bytes.hex(),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return EXIT_OK


def _cmd_canonicalize(args: argparse.Namespace) -> int:
    raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
    doc = jcs.strict_loads(raw)
    canon = canonical_payload_bytes(doc, mode=args.canonicalization)
    print(
        json.dumps(
            {
                "canonicalization": args.canonicalization,
                "sha256": crypto.sha256_hex(canon),
                "bytes": len(canon),
                "canonical_json": canon.decode("utf-8"),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return EXIT_OK


def _cmd_sign(args: argparse.Namespace) -> int:
    raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
    payload = jcs.strict_loads(raw)
    priv_seed = crypto.parse_private_key(_load_key_input(args.private_key))
    try:
        signed = sign_envelope(
            payload,
            priv_seed,
            mode=args.mode,
            canonicalization=args.canonicalization,
            attach_policy_hash=args.attach_policy_hash,
        )
    except PermissionError as exc:
        print(json.dumps({"signed": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return EXIT_PII_VIOLATION
    except ValueError as exc:
        print(json.dumps({"signed": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return EXIT_SCHEMA_ERROR

    rendered = json.dumps(signed, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
    doc = jcs.strict_loads(raw)
    pub_bytes = crypto.parse_public_key(_load_key_input(args.public_key))
    result = verify_envelope(
        doc,
        pub_bytes,
        expected_schema=args.expected_schema,
        expected_policy_hash=args.expected_policy_hash,
        expected_product=args.expected_product,
        canonicalization=args.canonicalization,
        strict_schema=not args.skip_schema_check,
    )
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return result.exit_code


def _cmd_sign_detached(args: argparse.Namespace) -> int:
    payload = jcs.strict_loads(Path(args.input).read_text(encoding="utf-8"))
    priv_seed = crypto.parse_private_key(_load_key_input(args.private_key))
    try:
        receipt = sign_detached_receipt(
            payload,
            priv_seed,
            product=args.product,
            canonicalization=args.canonicalization,
            payload_schema_version=args.payload_schema_version,
            merkle_root=args.merkle_root,
        )
    except PermissionError as exc:
        print(json.dumps({"signed": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return EXIT_PII_VIOLATION
    rendered = json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return EXIT_OK


def _cmd_verify_detached(args: argparse.Namespace) -> int:
    payload = jcs.strict_loads(Path(args.input).read_text(encoding="utf-8"))
    receipt = jcs.strict_loads(Path(args.receipt).read_text(encoding="utf-8"))
    pub_bytes = crypto.parse_public_key(_load_key_input(args.public_key))
    result = verify_detached_receipt(
        payload,
        receipt,
        pub_bytes,
        expected_policy_hash=args.expected_policy_hash,
    )
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return result.exit_code


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wetware-verify",
        description="Wetware offline signed receipt verifier and signer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate an Ed25519 signing/verification keypair.")
    p_kg.add_argument("--out-private", required=True, help="Output path for private key (chmod 600).")
    p_kg.add_argument("--out-public", required=True, help="Output path for public key.")
    p_kg.add_argument("--format", choices=["pem", "hex", "b64url"], default="pem")
    p_kg.add_argument("--seed-hex", help="Optional deterministic 32-byte seed as 64 hex chars (testing only).")
    p_kg.set_defaults(func=_cmd_keygen)

    p_can = sub.add_parser("canonicalize", help="Canonicalize JSON (RFC 8785 JCS) and compute SHA-256.")
    p_can.add_argument("input", help="Path to JSON file or '-' for stdin.")
    p_can.add_argument("--canonicalization", choices=["jcs", "sorted-compact"], default="jcs")
    p_can.set_defaults(func=_cmd_canonicalize)

    p_sign = sub.add_parser("sign", help="Screen and sign a Wetware delivery payload into an envelope.")
    p_sign.add_argument("input", help="Path to unsigned payload JSON file or '-' for stdin.")
    p_sign.add_argument("--private-key", required=True, help="Ed25519 private key file (PEM/hex/b64url) or literal.")
    p_sign.add_argument("--mode", choices=["wrapped", "flat"], default="wrapped")
    p_sign.add_argument("--canonicalization", choices=["jcs", "sorted-compact"], default="jcs")
    p_sign.add_argument("--attach-policy-hash", action="store_true", help="Bind current gate policy_hash inside payload.")
    p_sign.add_argument("--out", help="Output path for signed envelope JSON (default: stdout).")
    p_sign.set_defaults(func=_cmd_sign)

    p_ver = sub.add_parser("verify", help="Verify a signed Wetware delivery envelope offline.")
    p_ver.add_argument("input", help="Path to signed envelope JSON file or '-' for stdin.")
    p_ver.add_argument("--public-key", required=True, help="Pinned Ed25519 public key file (PEM/hex/b64url) or literal.")
    p_ver.add_argument("--expected-schema", default="wetware.output.v1")
    p_ver.add_argument("--expected-policy-hash", help="Require payload.policy_hash to equal this 64-hex digest.")
    p_ver.add_argument("--expected-product", help="Require payload.product to equal this product identifier.")
    p_ver.add_argument("--canonicalization", choices=["jcs", "sorted-compact"], default="jcs")
    p_ver.add_argument("--skip-schema-check", action="store_true", help="Skip strict wetware.output.v1 schema validation.")
    p_ver.set_defaults(func=_cmd_verify)

    p_sd = sub.add_parser("sign-detached", help="Issue a signed wetware.receipt.v1 detached receipt for a JSON payload.")
    p_sd.add_argument("input", help="Path to JSON payload file.")
    p_sd.add_argument("--private-key", required=True, help="Ed25519 private key file or literal.")
    p_sd.add_argument("--product", required=True, choices=sorted(sv.ALLOWED_PRODUCTS))
    p_sd.add_argument("--canonicalization", choices=["jcs", "sorted-compact"], default="jcs")
    p_sd.add_argument("--payload-schema-version")
    p_sd.add_argument("--merkle-root")
    p_sd.add_argument("--out", help="Output path for detached receipt JSON.")
    p_sd.set_defaults(func=_cmd_sign_detached)

    p_vd = sub.add_parser("verify-detached", help="Verify a detached wetware.receipt.v1 against a payload file.")
    p_vd.add_argument("input", help="Path to JSON payload file.")
    p_vd.add_argument("--receipt", required=True, help="Path to detached receipt JSON file.")
    p_vd.add_argument("--public-key", required=True, help="Pinned Ed25519 public key file or literal.")
    p_vd.add_argument("--expected-policy-hash", help="Require receipt.policy_hash to equal this 64-hex digest.")
    p_vd.set_defaults(func=_cmd_verify_detached)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, json.JSONDecodeError, jcs.CanonicalizationError, crypto.CryptoError, ValueError) as exc:
        print(json.dumps({"verified": False, "exit_code": EXIT_IO_OR_USAGE, "error": str(exc)}, indent=2), file=sys.stderr)
        return EXIT_IO_OR_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
