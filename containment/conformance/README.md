# conformance

20 synthetic test vectors (`vectors/conformance_vectors_v1.json`) that test any compiled engine against `wetware.engine_abi/v1`.

## Vectors

| Group | IDs | Count | Check |
| --- | --- | ---: | --- |
| Controls and repeatability | `V01`–`V04` | 4 | 100 identical runs (`V01`), `NOMINAL` controls, single-text branch (`V04`) |
| Fatigue monotonicity | `V05`–`V08` | 4 | `V05 < V06 < V07 <= V08`, lift `>= 0.30`, `DEGRADED` |
| Saturation monotonicity | `V09`–`V11` | 3 | `V09 < V10 < V11`, lift `>= 0.25`, `DEGRADED` |
| Drift and register shift | `V12`–`V14` | 3 | Control (`V12`) vs topic pivot (`V13`, `DRIFT_DETECTED`, lift `> 0.25`) and collapse (`V14`) |
| Non-interference and rejections | `V15`–`V20` | 6 | `V15 == V01` under metadata change; `V16`–`V18` exit `11`; `V19`–`V20` exit `12` |

`mock_stub_engine.py` (`MOCK_STUB_NOT_PRODUCTION`) is a minimal test double for harness CI only.

## Usage

```bash
python3 conformance/run_conformance.py --engine conformance/mock_stub_engine.py
python3 conformance/run_conformance.py --engine /path/to/wetware-engine --via-runner --manifest /path/to/RELEASE_MANIFEST.json --public-key /path/to/release_signing.pub --runtime local-hermetic
```
