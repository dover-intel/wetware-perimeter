# containment

Host isolation, release verification, and conformance tooling for compiled `local-engine` binaries and WASI modules.

## Layout

- `abi/ENGINE_ABI.md`: `wetware.engine_abi/v1` transport, schema, isolation, and exit code spec.
- `runner/`: Pre-flight signature runner (`hermetic_runner.py`), default-deny `seccomp.json`, OCI wrapper, and WASI manifest.
- `release-signing/`: Offline `RELEASE_MANIFEST.json` generator and pinned-key verifier (`release_manifest.py`).
- `conformance/`: 20-vector conformance suite (`run_conformance.py`) and non-production test double (`mock_stub_engine.py`).

## Tests

```bash
python3 -m unittest discover -s release-signing/tests -v
python3 -m unittest discover -s runner/tests -v
python3 -m unittest discover -s conformance/tests -v
python3 conformance/run_conformance.py --engine conformance/mock_stub_engine.py
```
