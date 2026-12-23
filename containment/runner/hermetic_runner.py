#!/usr/bin/env python3
"""Wetware hermetic execution runner (<250 LOC core).

Verifies the opaque Wetware engine binary/module against a signed
RELEASE_MANIFEST.json (Ed25519 + SHA-256 + pinned public key) BEFORE launch,
and enforces air-gapped OCI/Docker, capability-stripped WASI, or minimal
local-hermetic isolation with deterministic environment and zero secret access.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import resource
import subprocess
import sys
from pathlib import Path
from typing import Any

RUNNER_DIR = Path(__file__).resolve().parent
DEFAULT_SECCOMP = RUNNER_DIR / "seccomp.json"
RELEASE_SIGNING_DIR = RUNNER_DIR.parent / "release-signing"
if str(RELEASE_SIGNING_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_SIGNING_DIR))

import release_manifest as rm  # noqa: E402

DETERMINISTIC_ENV: dict[str, str] = {
    "LC_ALL": "C",
    "TZ": "UTC",
    "PYTHONHASHSEED": "0",
    "WETWARE_DETERMINISTIC": "1",
    "WETWARE_ENABLE_MEDIA_ADAPTER": "0",
}


class RunnerError(Exception):
    """Raised when pre-flight verification or containment setup fails."""


def verify_engine_preflight(
    engine_path: Path,
    manifest_path: Path,
    public_key_ref: str | Path,
    *,
    expected_sha256: str | None = None,
    artifact_relpath: str | None = None,
) -> dict[str, Any]:
    """Verify Ed25519 release manifest and engine SHA-256 BEFORE launch."""
    if not engine_path.is_file():
        raise RunnerError(f"Engine artifact not found: {engine_path}")
    if not manifest_path.is_file():
        raise RunnerError(f"Release manifest not found: {manifest_path}")
    try:
        manifest = rm.strict_json_loads(manifest_path.read_text(encoding="utf-8"))
        pub = rm.load_public_key(public_key_ref)
        report = rm.verify_signed_manifest(
            manifest, pub, target_artifact_path=engine_path, artifact_relpath=artifact_relpath
        )
    except (rm.ReleaseVerificationError, OSError, json.JSONDecodeError) as exc:
        raise RunnerError(f"Pre-flight signature/hash verification failed: {exc}") from exc

    actual_sha, _ = rm.sha256_file(engine_path)
    if expected_sha256 and not hmac.compare_digest(actual_sha, expected_sha256.lower()):
        raise RunnerError(f"Pinned SHA-256 mismatch: expected {expected_sha256.lower()}, got {actual_sha}")
    report["engine_sha256"] = actual_sha
    return report


def build_docker_command(
    *,
    image: str,
    engine_path: Path | None = None,
    seccomp_path: Path = DEFAULT_SECCOMP,
    in_dir: Path | None = None,
    out_dir: Path | None = None,
    tmpfs_size: str = "16m",
    memory_limit: str = "256m",
    pids_limit: int = 64,
    extra_args: list[str] | None = None,
) -> list[str]:
    """Construct an air-gapped, hardened OCI/Docker execution command."""
    seccomp = seccomp_path.resolve()
    if not seccomp.is_file():
        raise RunnerError(f"Seccomp profile not found: {seccomp}")
    cmd = [
        "docker", "run", "--rm", "-i",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--security-opt=seccomp={seccomp}",
        f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={tmpfs_size}",
        f"--pids-limit={pids_limit}",
        f"--memory={memory_limit}",
        "--cpus=1",
        "--ipc=none",
        "--user=65534:65534",
    ]
    for k, v in DETERMINISTIC_ENV.items():
        cmd.extend(["-e", f"{k}={v}"])
    if engine_path is not None:
        cmd.extend(["-v", f"{engine_path.resolve()}:/opt/wetware/wetware-engine:ro"])
    if in_dir is not None:
        cmd.extend(["-v", f"{in_dir.resolve()}:/work/in:ro"])
    if out_dir is not None:
        cmd.extend(["-v", f"{out_dir.resolve()}:/work/out:rw"])
    cmd.append(image)
    if extra_args:
        cmd.extend(extra_args)
    return cmd


def build_wasi_command(
    *, wasm_path: Path, in_dir: Path, out_dir: Path, extra_args: list[str] | None = None
) -> list[str]:
    """Construct a capability-stripped wasmtime command (zero sockets, /in & /out only)."""
    cmd = [
        "wasmtime", "run",
        "-S", "inherit-network=n",
        "-S", "allow-ip-name-lookup=n",
        "-W", "nan-canonicalization=y",
        "-W", "threads=n",
    ]
    for k, v in DETERMINISTIC_ENV.items():
        cmd.extend(["--env", f"{k}={v}"])
    cmd.extend([
        f"--dir={in_dir.resolve()}::/in",
        f"--dir={out_dir.resolve()}::/out",
        str(wasm_path.resolve()),
        *(extra_args or []),
    ])
    return cmd


def _apply_local_rlimits() -> None:
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    cap = min(64, hard) if hard != resource.RLIM_INFINITY else 64
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(soft, cap), hard))


def run_contained(
    *,
    runtime: str,
    engine_path: Path,
    manifest_path: Path,
    public_key_ref: str | Path,
    stdin_bytes: bytes | None = None,
    in_dir: Path | None = None,
    out_dir: Path | None = None,
    docker_image: str = "wetware-engine:local",
    seccomp_path: Path = DEFAULT_SECCOMP,
    expected_sha256: str | None = None,
    artifact_relpath: str | None = None,
    timeout_s: float = 30.0,
    dry_run: bool = False,
    engine_args: list[str] | None = None,
) -> dict[str, Any]:
    """Verify engine signature/hash first, then execute in the selected containment mode."""
    preflight = verify_engine_preflight(
        engine_path, manifest_path, public_key_ref,
        expected_sha256=expected_sha256, artifact_relpath=artifact_relpath,
    )
    args = list(engine_args or [])
    if runtime == "docker":
        cmd = build_docker_command(
            image=docker_image, engine_path=engine_path, seccomp_path=seccomp_path,
            in_dir=in_dir, out_dir=out_dir, extra_args=args,
        )
        run_env, preexec = None, None
    elif runtime == "wasi":
        if in_dir is None or out_dir is None:
            raise RunnerError("WASI runtime requires explicit --in-dir and --out-dir preopens")
        cmd = build_wasi_command(wasm_path=engine_path, in_dir=in_dir, out_dir=out_dir, extra_args=args)
        run_env, preexec = dict(DETERMINISTIC_ENV), _apply_local_rlimits
    elif runtime == "local-hermetic":
        cmd = ([sys.executable, "-I", str(engine_path.resolve())] if engine_path.suffix == ".py" else [str(engine_path.resolve())]) + args
        run_env, preexec = dict(DETERMINISTIC_ENV), _apply_local_rlimits
    else:
        raise RunnerError(f"Unsupported runtime: {runtime!r}")

    if dry_run:
        return {"preflight": preflight, "dry_run": True, "command": cmd}
    proc = subprocess.run(
        cmd, input=stdin_bytes, capture_output=True, env=run_env,
        close_fds=True, preexec_fn=preexec, timeout=timeout_s, check=False,
    )
    return {
        "preflight": preflight, "command": cmd, "returncode": proc.returncode,
        "stdout": proc.stdout, "stderr": proc.stderr,
        "stdout_sha256": hashlib.sha256(proc.stdout).hexdigest(),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Wetware Hermetic Execution Runner")
    p.add_argument("--runtime", choices=("docker", "wasi", "local-hermetic"), required=True)
    p.add_argument("--engine", required=True, type=Path)
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--public-key", required=True)
    p.add_argument("--expected-sha256", default=None)
    p.add_argument("--artifact-relpath", default=None)
    p.add_argument("--docker-image", default="wetware-engine:local")
    p.add_argument("--seccomp", type=Path, default=DEFAULT_SECCOMP)
    p.add_argument("--in-dir", type=Path, default=None)
    p.add_argument("--out-dir", type=Path, default=None)
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("engine_args", nargs="*")
    a = p.parse_args(argv)
    try:
        stdin_bytes = None if a.dry_run or sys.stdin.isatty() else sys.stdin.buffer.read()
        res = run_contained(
            runtime=a.runtime, engine_path=a.engine, manifest_path=a.manifest,
            public_key_ref=a.public_key, stdin_bytes=stdin_bytes, in_dir=a.in_dir,
            out_dir=a.out_dir, docker_image=a.docker_image, seccomp_path=a.seccomp,
            expected_sha256=a.expected_sha256, artifact_relpath=a.artifact_relpath,
            timeout_s=a.timeout, dry_run=a.dry_run, engine_args=a.engine_args,
        )
    except (RunnerError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1
    if a.dry_run:
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if res["stdout"]:
        sys.stdout.buffer.write(res["stdout"])
    if res["stderr"]:
        sys.stderr.buffer.write(res["stderr"])
    return int(res["returncode"])


if __name__ == "__main__":
    raise SystemExit(main())
