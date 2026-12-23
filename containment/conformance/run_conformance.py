#!/usr/bin/env python3
"""Wetware engine ABI conformance runner.

Tests an engine executable (`--engine <path>`) against the 20-vector suite:
vector count bounds (15..25), 100x byte-identical repeatability, envelope
schema and privacy_attestation checks, zero-PII and EU AI Act Art. 5(1)(f)
rejections, metadata non-interference, and directional monotonicity.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

CONFORMANCE_DIR = Path(__file__).resolve().parent
DEFAULT_VECTORS = CONFORMANCE_DIR / "vectors" / "conformance_vectors_v1.json"
DEFAULT_ENGINE = CONFORMANCE_DIR / "mock_stub_engine.py"
RUNNER_DIR = CONFORMANCE_DIR.parent / "runner"
if str(RUNNER_DIR) not in sys.path:
    sys.path.insert(0, str(RUNNER_DIR))

import hermetic_runner as hr  # noqa: E402

ENVELOPE_STRIP_KEYS = {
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
ALLOWED_PRIVATE_PAYLOAD_KEYS = {
    "schema_version",
    "product",
    "run_id",
    "timestamp_utc",
    "input_scope",
    "privacy_attestation",
    "record_count",
    "status",
    "outcome",
    "input_sha256",
    "policy_hash",
    "engine_version",
    "summary",
}
ALLOWED_STATUS_ENUM = {"NOMINAL", "DRIFT_DETECTED", "VERIFIED", "DEGRADED", "REJECTED"}


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def invoke_engine(
    engine_path: Path,
    request_obj: dict[str, Any],
    *,
    via_runner: bool = False,
    manifest_path: Path | None = None,
    public_key_ref: str | Path | None = None,
    runtime: str = "local-hermetic",
    timeout_s: float = 30.0,
) -> tuple[int, bytes, bytes]:
    stdin_bytes = canonical_json_bytes(request_obj)
    if via_runner:
        if manifest_path is None or public_key_ref is None:
            raise ValueError("--via-runner requires --manifest and --public-key")
        res = hr.run_contained(
            runtime=runtime,
            engine_path=engine_path,
            manifest_path=manifest_path,
            public_key_ref=public_key_ref,
            stdin_bytes=stdin_bytes,
            timeout_s=timeout_s,
        )
        return int(res["returncode"]), bytes(res["stdout"]), bytes(res["stderr"])

    cmd = (
        [sys.executable, "-I", str(engine_path.resolve())]
        if engine_path.suffix == ".py"
        else [str(engine_path.resolve())]
    )
    proc = subprocess.run(
        cmd,
        input=stdin_bytes,
        capture_output=True,
        env=dict(hr.DETERMINISTIC_ENV),
        close_fds=True,
        timeout=timeout_s,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise AssertionError(f"Duplicate JSON object key in engine output: {k!r}")
        out[k] = v
    return out


def verify_output_envelope(raw_stdout: bytes, expected_req: dict[str, Any]) -> dict[str, Any]:
    env = json.loads(raw_stdout.decode("utf-8"), object_pairs_hook=_reject_dup_keys)
    if not isinstance(env, dict):
        raise AssertionError("Engine output must be a JSON object")

    # Support both wrapped and flat wetware.output.v1 envelopes (strict additionalProperties: false)
    if "payload" in env and isinstance(env["payload"], dict):
        extra_wrapped = set(env.keys()) - {"payload", "receipt_sha256", "signature"}
        if extra_wrapped:
            raise AssertionError(
                f"Wrapped envelope contains disallowed top-level keys: {sorted(extra_wrapped)}"
            )
        payload = env["payload"]
    else:
        extra_flat_envelope = set(env.keys()) - (ALLOWED_PRIVATE_PAYLOAD_KEYS | {"receipt_sha256", "signature"})
        if extra_flat_envelope:
            raise AssertionError(
                f"Flat envelope contains disallowed keys: {sorted(extra_flat_envelope)}"
            )
        payload = {k: v for k, v in env.items() if k not in {"receipt_sha256", "signature"}}

    extra_keys = set(payload.keys()) - ALLOWED_PRIVATE_PAYLOAD_KEYS
    if extra_keys:
        raise AssertionError(f"Payload contains non-schema keys: {sorted(extra_keys)}")

    if payload.get("schema_version") != "wetware.output.v1":
        raise AssertionError(f"Unexpected schema_version: {payload.get('schema_version')!r}")
    if payload.get("product") != "local-engine":
        raise AssertionError(f"Unexpected product: {payload.get('product')!r}")
    if payload.get("input_scope") != "text_and_timing_only":
        raise AssertionError(f"Unexpected input_scope: {payload.get('input_scope')!r}")
    if payload.get("status") not in ALLOWED_STATUS_ENUM:
        raise AssertionError(f"Status outside wetware.output.v1 enum: {payload.get('status')!r}")
    if payload.get("run_id") != expected_req["run_id"]:
        raise AssertionError("Output run_id does not echo deterministic input run_id")
    if payload.get("timestamp_utc") != expected_req["timestamp_utc"]:
        raise AssertionError("Output timestamp_utc does not echo input timestamp_utc")

    inp = expected_req["input"]
    expected_count = len(inp["events"]) if "events" in inp else 1
    if payload.get("record_count") != expected_count:
        raise AssertionError(
            f"Output record_count mismatch: expected {expected_count}, got {payload.get('record_count')}"
        )

    att = payload.get("privacy_attestation")
    expected_att = {
        "pii_fields_ingested": 0,
        "biometric_inputs": 0,
        "network_egress_bytes": 0,
    }
    if att != expected_att or any(isinstance(v, bool) for v in att.values()):
        raise AssertionError(f"Invalid privacy_attestation: {att!r}")

    receipt_sha = env.get("receipt_sha256")
    if not isinstance(receipt_sha, str) or len(receipt_sha) != 64:
        raise AssertionError("Missing or malformed receipt_sha256")
    computed_sha = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    if not hmac.compare_digest(receipt_sha, computed_sha):
        raise AssertionError(
            f"receipt_sha256 mismatch: claimed {receipt_sha}, computed {computed_sha}"
        )

    outcome = payload.get("outcome")
    if not isinstance(outcome, dict):
        raise AssertionError("Missing outcome object")
    for idx_key in ("fatigue_index", "saturation_index", "drift_index"):
        val = outcome.get(idx_key)
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not (0.0 <= float(val) <= 1.0):
            raise AssertionError(f"Invalid bounded score {idx_key}: {val!r}")
    return payload


def run_suite(
    *,
    engine_path: Path = DEFAULT_ENGINE,
    vectors_path: Path = DEFAULT_VECTORS,
    repeat_count: int = 100,
    via_runner: bool = False,
    manifest_path: Path | None = None,
    public_key_ref: str | Path | None = None,
    runtime: str = "local-hermetic",
) -> dict[str, Any]:
    suite = json.loads(vectors_path.read_text(encoding="utf-8"))
    vectors: list[dict[str, Any]] = suite["vectors"]
    failures: list[str] = []

    if not (15 <= len(vectors) <= 25):
        failures.append(
            f"Vector count out of bounds: got {len(vectors)} (must be 15..25)"
        )

    results_by_id: dict[str, dict[str, Any]] = {}
    raw_by_id: dict[str, bytes] = {}

    for vec in vectors:
        vid = vec["id"]
        req = vec["request"]
        expected_rc = int(vec["expected_exit_code"])
        rc, out, err = invoke_engine(
            engine_path,
            req,
            via_runner=via_runner,
            manifest_path=manifest_path,
            public_key_ref=public_key_ref,
            runtime=runtime,
        )
        if rc != expected_rc:
            failures.append(
                f"{vid}: expected exit code {expected_rc}, got {rc} (stderr={err.decode('utf-8', 'replace').strip()})"
            )
            continue

        if expected_rc != 0:
            err_text = err.decode("utf-8", errors="replace")
            for forbidden in vec.get("forbidden_stderr_substrings", []):
                if forbidden in err_text:
                    failures.append(f"{vid}: raw PII leaked into stderr")
            if out.strip():
                failures.append(f"{vid}: rejected vector emitted unexpected stdout")
            results_by_id[vid] = {"rejected": True, "exit_code": rc}
            continue

        try:
            payload = verify_output_envelope(out, req)
        except Exception as exc:
            failures.append(f"{vid}: envelope verification failed: {exc}")
            continue

        exp_status = vec.get("expected_status")
        if exp_status and payload.get("status") != exp_status:
            failures.append(
                f"{vid}: expected status {exp_status!r}, got {payload.get('status')!r}"
            )
        exp_signal = vec.get("expected_signal")
        if exp_signal and exp_signal not in payload.get("outcome", {}).get("signals", []):
            failures.append(
                f"{vid}: expected signal {exp_signal!r} missing from {payload.get('outcome', {}).get('signals')!r}"
            )
        results_by_id[vid] = payload
        raw_by_id[vid] = out

    # Repeatability check: 100x byte-identical output and SHA-256 on V01
    v01_vec = next(v for v in vectors if v["id"] == "V01")
    repeat_hashes: set[str] = set()
    repeat_first_bytes: bytes | None = None
    for i in range(repeat_count):
        rc, out, _ = invoke_engine(
            engine_path,
            v01_vec["request"],
            via_runner=via_runner,
            manifest_path=manifest_path,
            public_key_ref=public_key_ref,
            runtime=runtime,
        )
        if rc != 0:
            failures.append(f"Repeatability run {i + 1}/{repeat_count} failed with rc={rc}")
            break
        if repeat_first_bytes is None:
            repeat_first_bytes = out
        elif out != repeat_first_bytes:
            failures.append(f"Repeatability byte divergence detected at run {i + 1}/{repeat_count}")
            break
        repeat_hashes.add(hashlib.sha256(out).hexdigest())

    if len(repeat_hashes) != 1:
        failures.append(
            f"Repeatability failed: expected 1 unique SHA-256 across {repeat_count} runs, got {len(repeat_hashes)}"
        )

    # Non-interference check: V15 (mutated neutral metadata) == V01 byte-for-byte
    if "V01" in results_by_id and "V15" in results_by_id:
        if raw_by_id.get("V01") != raw_by_id.get("V15"):
            failures.append("Non-interference failed: V15 (mutated metadata) diverged from V01")
    else:
        failures.append("Non-interference check skipped because V01 or V15 failed")

    # Directional metamorphic checks
    def _score(vid: str, key: str) -> float:
        return float(results_by_id[vid]["outcome"][key])

    if all(v in results_by_id for v in ("V05", "V06", "V07", "V08")):
        f5, f6, f7, f8 = (_score(v, "fatigue_index") for v in ("V05", "V06", "V07", "V08"))
        if not (f5 < f6 < f7 <= f8):
            failures.append(
                f"Monotonic fatigue ladder failed: V05={f5}, V06={f6}, V07={f7}, V08={f8}"
            )
        if (f8 - f5) < 0.30:
            failures.append(
                f"Fatigue lift insufficient: V08-V05={round(f8 - f5, 4)} (< 0.30)"
            )
    else:
        failures.append("Fatigue ladder vectors incomplete")

    if all(v in results_by_id for v in ("V09", "V10", "V11")):
        s9, s10, s11 = (_score(v, "saturation_index") for v in ("V09", "V10", "V11"))
        if not (s9 < s10 < s11):
            failures.append(
                f"Monotonic saturation ladder failed: V09={s9}, V10={s10}, V11={s11}"
            )
        if (s11 - s9) < 0.25:
            failures.append(
                f"Saturation lift insufficient: V11-V09={round(s11 - s9, 4)} (< 0.25)"
            )
    else:
        failures.append("Saturation ladder vectors incomplete")

    if all(v in results_by_id for v in ("V12", "V13", "V14")):
        d12, d13, d14 = (_score(v, "drift_index") for v in ("V12", "V13", "V14"))
        if not (d13 > d12 + 0.25):
            failures.append(
                f"Abrupt drift signal failed: V13={d13} not > V12={d12} + 0.25"
            )
        if not (d14 > d12):
            failures.append(
                f"Register-collapse drift failed: V14={d14} not > V12={d12}"
            )
    else:
        failures.append("Drift metamorphic vectors incomplete")

    # Control stability check
    for ctrl in ("V01", "V02", "V03", "V04", "V12"):
        if ctrl in results_by_id:
            outc = results_by_id[ctrl]["outcome"]
            for idx_key in ("fatigue_index", "saturation_index", "drift_index"):
                if float(outc[idx_key]) >= 0.45:
                    failures.append(
                        f"Control {ctrl} unstable: {idx_key}={outc[idx_key]} (>= 0.45)"
                    )

    engine_mode = (
        results_by_id.get("V01", {}).get("outcome", {}).get("engine_mode", "opaque-engine")
    )
    return {
        "passed": len(failures) == 0,
        "suite_version": suite["suite_version"],
        "engine_path": str(engine_path),
        "engine_mode": engine_mode,
        "via_runner": via_runner,
        "vector_count": len(vectors),
        "repeatability_runs": repeat_count,
        "repeatability_sha256": next(iter(repeat_hashes)) if len(repeat_hashes) == 1 else None,
        "summary_scores": {
            "fatigue_ladder": {
                v: _score(v, "fatigue_index") for v in ("V05", "V06", "V07", "V08") if v in results_by_id
            },
            "saturation_ladder": {
                v: _score(v, "saturation_index") for v in ("V09", "V10", "V11") if v in results_by_id
            },
            "drift_pair": {
                v: _score(v, "drift_index") for v in ("V12", "V13", "V14") if v in results_by_id
            },
            "boundary_rejections": {
                v: results_by_id[v]["exit_code"]
                for v in ("V16", "V17", "V18", "V19", "V20")
                if v in results_by_id and results_by_id[v].get("rejected")
            },
        },
        "failures": failures,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Wetware engine ABI conformance runner")
    p.add_argument("--engine", type=Path, default=DEFAULT_ENGINE)
    p.add_argument("--vectors", type=Path, default=DEFAULT_VECTORS)
    p.add_argument("--repeat-count", type=int, default=100)
    p.add_argument("--via-runner", action="store_true")
    p.add_argument("--manifest", type=Path, default=None)
    p.add_argument("--public-key", default=None)
    p.add_argument("--runtime", choices=("local-hermetic", "docker", "wasi"), default="local-hermetic")
    args = p.parse_args(argv)

    report = run_suite(
        engine_path=args.engine,
        vectors_path=args.vectors,
        repeat_count=args.repeat_count,
        via_runner=args.via_runner,
        manifest_path=args.manifest,
        public_key_ref=args.public_key,
        runtime=args.runtime,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
