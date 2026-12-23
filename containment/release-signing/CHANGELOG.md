# Changelog

Format: Keep a Changelog 1.1.0 and SemVer 2.0.0.

## [0.1.0] - 2026-12-22

### Added
- `abi/ENGINE_ABI.md`: `wetware.engine_abi/v1` transport, schema, isolation, and offline license contract.
- `runner/`: pre-launch Ed25519 and SHA-256 runner (`hermetic_runner.py`), OCI `seccomp.json`, and WASI manifest.
- `release-signing/`: offline `RELEASE_MANIFEST.json` signer and pinned-key verifier (`release_manifest.py`).
- `conformance/`: 20-vector conformance suite (`run_conformance.py`) and `MOCK_STUB_NOT_PRODUCTION` test double.
