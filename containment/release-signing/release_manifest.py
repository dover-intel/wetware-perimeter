#!/usr/bin/env python3
"""Wetware Release Manifest generator and offline Ed25519 verifier.

Generates and verifies RELEASE_MANIFEST.json files containing SemVer metadata,
artifact SHA-256 digests, provenance metadata, and domain-separated Ed25519
signatures verified against a caller-pinned public key.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

MANIFEST_VERSION = "wetware.release_manifest/v1"
SIGNING_DOMAIN = "wetware.release_manifest/v1"
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ReleaseVerificationError(Exception):
    """Raised when a release manifest or artifact fails integrity verification."""


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible value to deterministic RFC 8785-style bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_file(path: Path) -> tuple[str, int]:
    """Return (hex_sha256, size_bytes) for a file using bounded streaming reads."""
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def public_key_raw_bytes(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def compute_key_id(pub: Ed25519PublicKey) -> str:
    return hashlib.sha256(public_key_raw_bytes(pub)).hexdigest()[:16]


def load_private_key(path: Path) -> Ed25519PrivateKey:
    data = path.read_bytes()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ReleaseVerificationError("Private key is not an Ed25519 key")
    return key


def load_public_key(key_ref: str | Path) -> Ed25519PublicKey:
    """Load a pinned Ed25519 public key from PEM, 64-hex, base64url, or base64."""
    path = Path(key_ref)
    if path.is_file():
        raw = path.read_bytes().strip()
    elif isinstance(key_ref, str):
        raw = key_ref.strip().encode("utf-8")
    else:
        raise ReleaseVerificationError(f"Public key not found: {key_ref}")

    if raw.startswith(b"-----BEGIN"):
        key = serialization.load_pem_public_key(raw)
        if not isinstance(key, Ed25519PublicKey):
            raise ReleaseVerificationError("PEM public key is not Ed25519")
        return key

    text = raw.decode("ascii", errors="strict")
    if len(text) == 64 and HEX64_RE.match(text.lower()):
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(text))

    try:
        padded = text + ("=" * ((4 - len(text) % 4) % 4))
        decoded = (
            base64.urlsafe_b64decode(padded)
            if ("-" in text or "_" in text)
            else base64.b64decode(padded, validate=True)
        )
    except Exception as exc:
        raise ReleaseVerificationError("Invalid Ed25519 public key encoding") from exc
    if len(decoded) != 32:
        raise ReleaseVerificationError(
            f"Expected 32-byte raw Ed25519 public key, got {len(decoded)} bytes"
        )
    return Ed25519PublicKey.from_public_bytes(decoded)


def generate_keypair(out_dir: Path) -> dict[str, str]:
    """Generate an Ed25519 release signing keypair inside out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    priv_path = out_dir / "release_signing.key"
    pub_pem_path = out_dir / "release_signing.pub"
    pub_b64_path = out_dir / "release_signing.pub.b64"

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(public_key_raw_bytes(pub)).decode("ascii")

    priv_path.write_bytes(priv_pem)
    os.chmod(priv_path, 0o600)
    pub_pem_path.write_bytes(pub_pem)
    pub_b64_path.write_text(pub_b64 + "\n", encoding="utf-8")

    return {
        "key_id": compute_key_id(pub),
        "private_key_path": str(priv_path),
        "public_key_pem_path": str(pub_pem_path),
        "public_key_b64_path": str(pub_b64_path),
        "public_key_b64": pub_b64,
    }


def _validate_safe_relpath(rel_path: str) -> Path:
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        raise ReleaseVerificationError(f"Unsafe artifact path: {rel_path!r}")
    p = Path(rel_path)
    if any(part in ("..", "") for part in p.parts):
        raise ReleaseVerificationError(f"Path traversal rejected: {rel_path!r}")
    return p


def _signing_message(payload_without_sig: dict[str, Any]) -> tuple[bytes, str]:
    canonical = canonical_json_bytes(payload_without_sig)
    payload_sha = hashlib.sha256(canonical).hexdigest()
    msg = SIGNING_DOMAIN.encode("utf-8") + b"\n" + canonical
    return msg, payload_sha


def build_signed_manifest(
    *,
    version: str,
    artifacts: list[dict[str, str]],
    private_key: Ed25519PrivateKey,
    base_dir: Path,
    product: str = "wetware-private-engine",
    tier: str = "private-deployment-perpetual",
    abi_version: str = "wetware.engine_abi/v1",
    schema_version: str = "wetware.output.v1",
    source_commit: str = "0000000000000000000000000000000000000000",
    toolchain: str = "hermetic-builder-v1",
    released_at_utc: str | None = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign a RELEASE_MANIFEST.json object."""
    if not SEMVER_RE.match(version):
        raise ReleaseVerificationError(f"Invalid SemVer version: {version!r}")
    if not artifacts:
        raise ReleaseVerificationError("Manifest must include at least one artifact")

    resolved_base = base_dir.resolve()
    artifact_entries: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    for spec in artifacts:
        rel_path = spec["path"]
        _validate_safe_relpath(rel_path)
        if rel_path in seen_paths:
            raise ReleaseVerificationError(f"Duplicate artifact path: {rel_path}")
        seen_paths.add(rel_path)

        full_path = (resolved_base / rel_path).resolve()
        if not str(full_path).startswith(str(resolved_base) + os.sep):
            raise ReleaseVerificationError(f"Artifact escapes base_dir: {rel_path}")
        if not full_path.is_file():
            raise ReleaseVerificationError(f"Artifact file missing: {full_path}")

        digest, size_bytes = sha256_file(full_path)
        artifact_entries.append(
            {
                "name": spec.get("name") or full_path.name,
                "kind": spec.get("kind") or "native-binary",
                "platform": spec.get("platform") or "linux/amd64",
                "path": rel_path,
                "size_bytes": size_bytes,
                "sha256": digest,
            }
        )

    artifact_entries.sort(key=lambda item: item["path"])
    timestamp = released_at_utc or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    body: dict[str, Any] = {
        "manifest_version": MANIFEST_VERSION,
        "product": product,
        "tier": tier,
        "version": version,
        "abi_version": abi_version,
        "schema_version": schema_version,
        "released_at_utc": timestamp,
        "provenance": {
            "publisher": "Dover Intel",
            "build_mode": "reproducible-offline",
            "network_policy": "zero-network-zero-phone-home",
            "license_model": "perpetual-offline-one-time",
            "source_commit": source_commit,
            "toolchain": toolchain,
        },
        "artifacts": artifact_entries,
    }

    pub = private_key.public_key()
    msg, payload_sha = _signing_message(body)
    sig_bytes = private_key.sign(msg)

    body["signature"] = {
        "algorithm": "Ed25519",
        "domain": SIGNING_DOMAIN,
        "canonicalization": "JCS-RFC8785",
        "key_id": compute_key_id(pub),
        "public_key_b64": base64.b64encode(public_key_raw_bytes(pub)).decode("ascii"),
        "payload_sha256": payload_sha,
        "sig_b64": base64.b64encode(sig_bytes).decode("ascii"),
    }
    return body


def verify_signed_manifest(
    manifest: dict[str, Any],
    pinned_public_key: Ed25519PublicKey,
    *,
    base_dir: Path | None = None,
    target_artifact_path: Path | None = None,
    artifact_relpath: str | None = None,
) -> dict[str, Any]:
    """Verify manifest SemVer, Ed25519 signature against pinned key, and artifact hashes.

    If target_artifact_path is provided, verifies that specific file against the matching
    artifact entry (selected by artifact_relpath or basename). Otherwise, if base_dir is
    provided, verifies EVERY artifact listed in the manifest on disk.
    """
    if not isinstance(manifest, dict):
        raise ReleaseVerificationError("Manifest must be a JSON object")
    if manifest.get("manifest_version") != MANIFEST_VERSION:
        raise ReleaseVerificationError(
            f"Unsupported manifest_version: {manifest.get('manifest_version')!r}"
        )

    version = manifest.get("version")
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        raise ReleaseVerificationError(f"Invalid SemVer in manifest: {version!r}")

    sig_block = manifest.get("signature")
    if not isinstance(sig_block, dict):
        raise ReleaseVerificationError("Manifest missing signature block")
    if sig_block.get("algorithm") != "Ed25519":
        raise ReleaseVerificationError(
            f"Unsupported signature algorithm: {sig_block.get('algorithm')!r}"
        )
    if sig_block.get("domain") != SIGNING_DOMAIN:
        raise ReleaseVerificationError(
            f"Unexpected signing domain: {sig_block.get('domain')!r}"
        )

    pinned_b64 = base64.b64encode(public_key_raw_bytes(pinned_public_key)).decode(
        "ascii"
    )
    pinned_kid = compute_key_id(pinned_public_key)
    embedded_b64 = sig_block.get("public_key_b64")
    if not isinstance(embedded_b64, str) or not hmac.compare_digest(
        embedded_b64, pinned_b64
    ):
        raise ReleaseVerificationError(
            "Manifest public_key_b64 does not match caller-pinned public key"
        )
    if sig_block.get("key_id") != pinned_kid:
        raise ReleaseVerificationError(
            "Manifest key_id does not match caller-pinned public key"
        )

    body = {k: v for k, v in manifest.items() if k != "signature"}
    msg, expected_payload_sha = _signing_message(body)
    claimed_payload_sha = sig_block.get("payload_sha256")
    if not isinstance(claimed_payload_sha, str) or not hmac.compare_digest(
        claimed_payload_sha, expected_payload_sha
    ):
        raise ReleaseVerificationError("Manifest payload_sha256 mismatch (tampered)")

    try:
        sig_bytes = base64.b64decode(sig_block.get("sig_b64", ""), validate=True)
    except Exception as exc:
        raise ReleaseVerificationError("Malformed base64 signature") from exc
    if len(sig_bytes) != 64:
        raise ReleaseVerificationError("Ed25519 signature must be 64 bytes")

    try:
        pinned_public_key.verify(sig_bytes, msg)
    except InvalidSignature as exc:
        raise ReleaseVerificationError(
            "Ed25519 signature verification failed against pinned public key"
        ) from exc

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise ReleaseVerificationError("Manifest contains no artifacts")

    verified_artifacts: list[dict[str, Any]] = []
    if target_artifact_path is not None:
        target_file = target_artifact_path.resolve()
        if not target_file.is_file():
            raise ReleaseVerificationError(f"Target artifact missing: {target_file}")
        matches = []
        for entry in artifacts:
            _validate_artifact_entry(entry)
            if artifact_relpath is not None:
                if entry["path"] == artifact_relpath:
                    matches.append(entry)
            elif Path(entry["path"]).name == target_file.name or entry["name"] == target_file.name:
                matches.append(entry)
        if len(matches) != 1:
            raise ReleaseVerificationError(
                f"Expected 1 matching manifest entry for {target_file.name}, found {len(matches)}"
            )
        entry = matches[0]
        _verify_file_against_entry(target_file, entry)
        verified_artifacts.append(entry)
    elif base_dir is not None:
        resolved_base = base_dir.resolve()
        for entry in artifacts:
            _validate_artifact_entry(entry)
            rel = _validate_safe_relpath(entry["path"])
            full_path = (resolved_base / rel).resolve()
            if not str(full_path).startswith(str(resolved_base) + os.sep):
                raise ReleaseVerificationError(
                    f"Artifact escapes base_dir: {entry['path']}"
                )
            _verify_file_against_entry(full_path, entry)
            verified_artifacts.append(entry)

    return {
        "verified": True,
        "version": version,
        "abi_version": manifest.get("abi_version"),
        "schema_version": manifest.get("schema_version"),
        "key_id": pinned_kid,
        "payload_sha256": expected_payload_sha,
        "verified_artifacts": [a["path"] for a in verified_artifacts],
    }


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ReleaseVerificationError(f"Duplicate JSON object key rejected: {k!r}")
        out[k] = v
    return out


def _reject_non_finite_constant(token: str) -> Any:
    raise ReleaseVerificationError(f"Non-finite JSON constant rejected: {token}")


def strict_json_loads(raw: str | bytes) -> Any:
    """Parse JSON strictly, rejecting duplicate object keys and NaN/Infinity."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
    )


def _validate_artifact_entry(entry: Any) -> None:
    if not isinstance(entry, dict):
        raise ReleaseVerificationError("Artifact entry must be an object")
    for field in ("name", "kind", "platform", "path", "sha256"):
        if not isinstance(entry.get(field), str) or not entry[field]:
            raise ReleaseVerificationError(f"Artifact missing string field: {field}")
    _validate_safe_relpath(entry["path"])
    if not HEX64_RE.match(entry["sha256"]):
        raise ReleaseVerificationError(
            f"Invalid SHA-256 hex digest for {entry['path']}"
        )
    size_val = entry.get("size_bytes")
    if isinstance(size_val, bool) or not isinstance(size_val, int) or size_val < 0:
        raise ReleaseVerificationError(f"Invalid size_bytes for {entry['path']}")


def _verify_file_against_entry(file_path: Path, entry: dict[str, Any]) -> None:
    if not file_path.is_file():
        raise ReleaseVerificationError(f"Artifact file missing on disk: {file_path}")
    actual_sha, actual_size = sha256_file(file_path)
    if actual_size != entry["size_bytes"]:
        raise ReleaseVerificationError(
            f"Size mismatch for {entry['path']}: expected {entry['size_bytes']}, got {actual_size}"
        )
    if not hmac.compare_digest(actual_sha, entry["sha256"]):
        raise ReleaseVerificationError(
            f"SHA-256 mismatch for {entry['path']}: expected {entry['sha256']}, got {actual_sha}"
        )


def _parse_artifact_arg(raw: str) -> dict[str, str]:
    parts = raw.split(":")
    if len(parts) == 1:
        return {"path": parts[0]}
    if len(parts) == 2:
        return {"path": parts[0], "kind": parts[1]}
    if len(parts) == 3:
        return {"path": parts[0], "kind": parts[1], "platform": parts[2]}
    raise argparse.ArgumentTypeError(
        "Artifact spec must be <relpath>[:<kind>[:<platform>]]"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Wetware signed RELEASE_MANIFEST.json generator and verifier"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate Ed25519 signing keypair")
    p_kg.add_argument("--out-dir", required=True, type=Path)

    p_gen = sub.add_parser("generate", help="Generate and sign RELEASE_MANIFEST.json")
    p_gen.add_argument("--version", required=True)
    p_gen.add_argument("--base-dir", required=True, type=Path)
    p_gen.add_argument(
        "--artifact",
        required=True,
        action="append",
        type=_parse_artifact_arg,
        help="Relative artifact path as <relpath>[:<kind>[:<platform>]]",
    )
    p_gen.add_argument("--private-key", required=True, type=Path)
    p_gen.add_argument("--out", required=True, type=Path)
    p_gen.add_argument("--abi-version", default="wetware.engine_abi/v1")
    p_gen.add_argument("--schema-version", default="wetware.output.v1")
    p_gen.add_argument(
        "--source-commit", default="0000000000000000000000000000000000000000"
    )
    p_gen.add_argument("--toolchain", default="hermetic-builder-v1")
    p_gen.add_argument("--released-at", default=None)

    p_ver = sub.add_parser("verify", help="Verify RELEASE_MANIFEST.json and artifacts")
    p_ver.add_argument("--manifest", required=True, type=Path)
    p_ver.add_argument("--public-key", required=True)
    p_ver.add_argument("--base-dir", type=Path, default=None)
    p_ver.add_argument("--artifact", type=Path, default=None)
    p_ver.add_argument("--artifact-relpath", default=None)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "keygen":
            result = generate_keypair(args.out_dir)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0

        if args.cmd == "generate":
            priv = load_private_key(args.private_key)
            manifest = build_signed_manifest(
                version=args.version,
                artifacts=args.artifact,
                private_key=priv,
                base_dir=args.base_dir,
                abi_version=args.abi_version,
                schema_version=args.schema_version,
                source_commit=args.source_commit,
                toolchain=args.toolchain,
                released_at_utc=args.released_at,
            )
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            print(
                json.dumps(
                    {
                        "written": str(args.out),
                        "version": manifest["version"],
                        "key_id": manifest["signature"]["key_id"],
                        "payload_sha256": manifest["signature"]["payload_sha256"],
                        "artifact_count": len(manifest["artifacts"]),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0

        if args.cmd == "verify":
            manifest = strict_json_loads(args.manifest.read_text(encoding="utf-8"))
            pub = load_public_key(args.public_key)
            base_dir = args.base_dir
            if base_dir is None and args.artifact is None:
                base_dir = args.manifest.parent
            report = verify_signed_manifest(
                manifest,
                pub,
                base_dir=base_dir,
                target_artifact_path=args.artifact,
                artifact_relpath=args.artifact_relpath,
            )
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0

        return 2
    except (ReleaseVerificationError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"verified": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
