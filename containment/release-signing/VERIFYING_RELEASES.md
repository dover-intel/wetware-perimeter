# Verifying Releases Offline

Verify every release bundle against an out-of-band pinned Ed25519 public key before starting the engine. Do not trust `signature.public_key_b64` inside `RELEASE_MANIFEST.json` alone.

## Manifest Format (`wetware.release_manifest/v1`)

`RELEASE_MANIFEST.json` binds `version` (SemVer 2.0.0), `abi_version`, `schema_version`, `provenance`, sorted `artifacts` (`path`, `kind`, `platform`, `size_bytes`, `sha256`), and an Ed25519 signature over `utf8("wetware.release_manifest/v1") || 0x0A || jcs(manifest_without_signature)`.

## Verify

```bash
python3 release-signing/release_manifest.py verify \
  --manifest /path/to/RELEASE_MANIFEST.json \
  --public-key /path/to/release_signing.pub \
  --base-dir /path/to/release

python3 release-signing/release_manifest.py verify \
  --manifest /path/to/RELEASE_MANIFEST.json \
  --public-key /path/to/release_signing.pub \
  --artifact /path/to/release/bin/wetware-engine-linux-amd64
```

If verification returns a non-zero exit code, do not launch the engine. `runner/hermetic_runner.py` runs this check before every launch and rejects missing manifests, byte tampers, wrong keys, duplicate JSON keys, bad SemVer, and path traversal.

## Generate

```bash
python3 release-signing/release_manifest.py keygen --out-dir ./keys
python3 release-signing/release_manifest.py generate \
  --version 0.1.0 \
  --base-dir ./dist \
  --artifact bin/wetware-engine-linux-amd64:native-binary:linux/amd64 \
  --private-key ./keys/release_signing.key \
  --out ./dist/RELEASE_MANIFEST.json
```
