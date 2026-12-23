#!/usr/bin/env python3
"""Automated tests for Wetware Hermetic Execution Runner, seccomp, OCI, and WASI containment."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RUNNER_DIR = Path(__file__).resolve().parents[1]
CONTAINMENT_DIR = RUNNER_DIR.parent
RELEASE_DIR = CONTAINMENT_DIR / "release-signing"
CONFORMANCE_DIR = CONTAINMENT_DIR / "conformance"
for p in (RUNNER_DIR, RELEASE_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import hermetic_runner as hr  # noqa: E402
import release_manifest as rm  # noqa: E402


REQUIRED_DENIED_NET_SYSCALLS = {
    "socket", "socketpair", "connect", "accept", "accept4", "bind", "listen",
    "sendto", "recvfrom", "sendmsg", "recvmsg", "sendmmsg", "recvmmsg",
    "setsockopt", "getsockopt", "shutdown", "getpeername", "getsockname",
}
REQUIRED_DENIED_PRIV_SYSCALLS = {
    "ptrace", "mount", "umount2", "bpf", "unshare", "setns",
    "kexec_load", "init_module", "finit_module", "delete_module",
}


class HermeticRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.keys_dir = self.root / "keys"
        self.dist_dir = self.root / "dist"
        self.dist_dir.mkdir(parents=True)
        self.kp = rm.generate_keypair(self.keys_dir)
        self.priv = rm.load_private_key(Path(self.kp["private_key_path"]))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _sign_artifact(self, rel_path: str, content: bytes, kind: str = "native-binary") -> tuple[Path, Path]:
        target = self.dist_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        target.chmod(target.stat().st_mode | stat.S_IXUSR)
        manifest = rm.build_signed_manifest(
            version="0.1.0",
            artifacts=[{"path": rel_path, "kind": kind, "platform": "linux/amd64"}],
            private_key=self.priv,
            base_dir=self.dist_dir,
            released_at_utc="2026-12-22T00:00:00Z",
        )
        mpath = self.dist_dir / "RELEASE_MANIFEST.json"
        mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        return target, mpath

    def test_core_runner_under_250_loc(self) -> None:
        lines = (RUNNER_DIR / "hermetic_runner.py").read_text(encoding="utf-8").splitlines()
        self.assertLess(len(lines), 250, f"Core runner exceeds 250 LOC ({len(lines)} lines)")

    def test_seccomp_blocks_all_network_and_privilege_syscalls(self) -> None:
        seccomp = json.loads((RUNNER_DIR / "seccomp.json").read_text(encoding="utf-8"))
        self.assertEqual(seccomp["defaultAction"], "SCMP_ACT_ERRNO")
        denied: set[str] = set()
        allowed: set[str] = set()
        for rule in seccomp["syscalls"]:
            if rule["action"] == "SCMP_ACT_ERRNO":
                denied.update(rule["names"])
            elif rule["action"] == "SCMP_ACT_ALLOW":
                allowed.update(rule["names"])

        self.assertTrue(
            REQUIRED_DENIED_NET_SYSCALLS.issubset(denied),
            f"Missing denied socket syscalls: {REQUIRED_DENIED_NET_SYSCALLS - denied}",
        )
        self.assertTrue(
            REQUIRED_DENIED_PRIV_SYSCALLS.issubset(denied),
            f"Missing denied priv syscalls: {REQUIRED_DENIED_PRIV_SYSCALLS - denied}",
        )
        self.assertEqual(
            REQUIRED_DENIED_NET_SYSCALLS & allowed,
            set(),
            "Network syscalls must never appear in SCMP_ACT_ALLOW",
        )
        self.assertEqual(
            REQUIRED_DENIED_PRIV_SYSCALLS & allowed,
            set(),
            "Privilege-escalation syscalls must never appear in SCMP_ACT_ALLOW",
        )

    def test_docker_command_hardening_flags(self) -> None:
        in_dir = self.root / "in"
        out_dir = self.root / "out"
        in_dir.mkdir()
        out_dir.mkdir()
        engine_file = self.root / "engine.bin"
        engine_file.write_bytes(b"opaque")

        cmd = hr.build_docker_command(
            image="wetware-engine:0.1.0",
            engine_path=engine_file,
            in_dir=in_dir,
            out_dir=out_dir,
        )
        self.assertIn("--network=none", cmd)
        self.assertIn("--read-only", cmd)
        self.assertIn("--cap-drop=ALL", cmd)
        self.assertIn("--security-opt=no-new-privileges:true", cmd)
        self.assertIn(f"--security-opt=seccomp={(RUNNER_DIR / 'seccomp.json').resolve()}", cmd)
        self.assertTrue(any(arg.startswith("--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=") for arg in cmd))
        self.assertIn("--ipc=none", cmd)
        self.assertIn("--user=65534:65534", cmd)
        self.assertIn(f"{engine_file.resolve()}:/opt/wetware/wetware-engine:ro", cmd)
        self.assertIn(f"{in_dir.resolve()}:/work/in:ro", cmd)
        self.assertIn(f"{out_dir.resolve()}:/work/out:rw", cmd)
        self.assertIn("WETWARE_ENABLE_MEDIA_ADAPTER=0", cmd)
        self.assertNotIn("--privileged", cmd)

    def test_dockerfile_engine_container_is_scratch_nonroot(self) -> None:
        df = (RUNNER_DIR / "Dockerfile.engine-container").read_text(encoding="utf-8")
        self.assertIn("FROM scratch", df)
        self.assertIn("USER 65534:65534", df)
        self.assertIn('ENTRYPOINT ["/opt/wetware/wetware-engine"]', df)

    def test_wasi_manifest_and_command_hardening(self) -> None:
        manifest = json.loads((RUNNER_DIR / "wasi_manifest.json").read_text(encoding="utf-8"))
        caps = manifest["capabilities"]
        self.assertFalse(caps["network_sockets"])
        self.assertFalse(caps["inherit_network"])
        self.assertFalse(caps["ip_name_lookup"])
        self.assertFalse(caps["http_outbound"])
        self.assertFalse(caps["tcplisten"])
        self.assertFalse(caps["inherit_env"])
        self.assertFalse(caps["host_filesystem_root"])
        self.assertEqual(caps["allowed_env"].get("WETWARE_ENABLE_MEDIA_ADAPTER"), "0")
        guest_dirs = [(d["guest_path"], d["permissions"]) for d in caps["preopened_dirs"]]
        self.assertEqual(guest_dirs, [("/in", "ro"), ("/out", "rw")])

        in_dir = self.root / "wasi_in"
        out_dir = self.root / "wasi_out"
        in_dir.mkdir()
        out_dir.mkdir()
        wasm_mod, mpath = self._sign_artifact("wasm/engine.wasm", b"\x00asm\x01\x00\x00\x00", kind="wasi-module")
        dry = hr.run_contained(
            runtime="wasi",
            engine_path=wasm_mod,
            manifest_path=mpath,
            public_key_ref=self.kp["public_key_pem_path"],
            in_dir=in_dir,
            out_dir=out_dir,
            dry_run=True,
        )
        cmd = dry["command"]
        self.assertIn("inherit-network=n", cmd)
        self.assertIn("allow-ip-name-lookup=n", cmd)
        self.assertIn("nan-canonicalization=y", cmd)
        self.assertIn("threads=n", cmd)
        self.assertIn("WETWARE_ENABLE_MEDIA_ADAPTER=0", cmd)
        self.assertIn(f"--dir={in_dir.resolve()}::/in", cmd)
        self.assertIn(f"--dir={out_dir.resolve()}::/out", cmd)
        self.assertFalse(any("--tcplisten" in a or "--inherit-env" in a for a in cmd))

        tpl = (RUNNER_DIR / "wasi_runner_template.sh").read_text(encoding="utf-8")
        self.assertIn("release_manifest.py", tpl)
        self.assertIn("inherit-network=n", tpl)
        self.assertIn("allow-ip-name-lookup=n", tpl)
        self.assertIn("WETWARE_ENABLE_MEDIA_ADAPTER=0", tpl)

    def test_preflight_rejects_tampered_unsigned_and_wrong_key_before_launch(self) -> None:
        canary = self.root / "MUST_NOT_RUN.canary"
        engine_code = (
            f"#!/usr/bin/env python3\n"
            f"from pathlib import Path\n"
            f"Path({str(canary)!r}).write_text('ran')\n"
            f"print('ok')\n"
        ).encode("utf-8")
        engine_path, mpath = self._sign_artifact("bin/canary_engine.py", engine_code)

        # 1. Wrong pinned public key -> must fail BEFORE execution
        other_kp = rm.generate_keypair(self.root / "other_keys")
        with self.assertRaises(hr.RunnerError):
            hr.run_contained(
                runtime="local-hermetic",
                engine_path=engine_path,
                manifest_path=mpath,
                public_key_ref=other_kp["public_key_pem_path"],
            )
        self.assertFalse(canary.exists(), "Engine ran despite wrong public key!")

        # 2. Pinned SHA-256 mismatch -> must fail BEFORE execution
        with self.assertRaises(hr.RunnerError):
            hr.run_contained(
                runtime="local-hermetic",
                engine_path=engine_path,
                manifest_path=mpath,
                public_key_ref=self.kp["public_key_pem_path"],
                expected_sha256="0" * 64,
            )
        self.assertFalse(canary.exists(), "Engine ran despite pinned SHA-256 mismatch!")

        # 3. Duplicate JSON key in manifest -> must fail BEFORE execution
        dup_mpath = self.root / "dup_manifest.json"
        raw_m = mpath.read_text(encoding="utf-8")
        dup_mpath.write_text(raw_m.replace('"version":', '"version":"9.9.9","version":', 1), encoding="utf-8")
        with self.assertRaises(hr.RunnerError):
            hr.run_contained(
                runtime="local-hermetic",
                engine_path=engine_path,
                manifest_path=dup_mpath,
                public_key_ref=self.kp["public_key_pem_path"],
            )
        self.assertFalse(canary.exists(), "Engine ran despite duplicate key in manifest!")

        # 4. 1-byte tampered engine binary -> must fail BEFORE execution
        engine_path.write_bytes(engine_code + b"\n")
        with self.assertRaises(hr.RunnerError):
            hr.run_contained(
                runtime="local-hermetic",
                engine_path=engine_path,
                manifest_path=mpath,
                public_key_ref=self.kp["public_key_pem_path"],
            )
        self.assertFalse(canary.exists(), "Tampered engine executed!")

        # 5. Unsigned / missing manifest -> must fail BEFORE execution
        mpath.unlink()
        with self.assertRaises(hr.RunnerError):
            hr.run_contained(
                runtime="local-hermetic",
                engine_path=engine_path,
                manifest_path=mpath,
                public_key_ref=self.kp["public_key_pem_path"],
            )
        self.assertFalse(canary.exists(), "Unsigned engine executed!")

    def test_local_hermetic_scrubs_host_secrets_and_runs_e2e(self) -> None:
        probe_src = (
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "data = json.loads(sys.stdin.read())\n"
            "print(json.dumps({'echo': data['k'], 'has_secret': 'WETWARE_HOST_SECRET' in os.environ, "
            "'tz': os.environ.get('TZ'), 'media': os.environ.get('WETWARE_ENABLE_MEDIA_ADAPTER')}, sort_keys=True))\n"
        ).encode("utf-8")
        probe_path, mpath = self._sign_artifact("bin/env_probe.py", probe_src)

        prev = os.environ.get("WETWARE_HOST_SECRET")
        os.environ["WETWARE_HOST_SECRET"] = "super-sensitive-host-credential"
        try:
            res = hr.run_contained(
                runtime="local-hermetic",
                engine_path=probe_path,
                manifest_path=mpath,
                public_key_ref=self.kp["public_key_pem_path"],
                stdin_bytes=b'{"k":"ok"}',
            )
        finally:
            if prev is None:
                os.environ.pop("WETWARE_HOST_SECRET", None)
            else:
                os.environ["WETWARE_HOST_SECRET"] = prev

        self.assertEqual(res["returncode"], 0, res["stderr"])
        out = json.loads(res["stdout"].decode("utf-8"))
        self.assertEqual(out["echo"], "ok")
        self.assertFalse(out["has_secret"], "Host secret leaked into hermetic child process!")
        self.assertEqual(out["tz"], "UTC")
        self.assertEqual(out["media"], "0")

    def test_end_to_end_signed_mock_engine_stdio_and_mount_modes(self) -> None:
        mock_src = (CONFORMANCE_DIR / "mock_stub_engine.py").read_bytes()
        engine_path, mpath = self._sign_artifact("bin/mock_stub_engine.py", mock_src)
        vectors = json.loads((CONFORMANCE_DIR / "vectors" / "conformance_vectors_v1.json").read_text(encoding="utf-8"))
        req_bytes = json.dumps(vectors["vectors"][0]["request"], sort_keys=True, separators=(",", ":")).encode("utf-8")

        # stdio mode
        res_stdio = hr.run_contained(
            runtime="local-hermetic",
            engine_path=engine_path,
            manifest_path=mpath,
            public_key_ref=self.kp["public_key_pem_path"],
            stdin_bytes=req_bytes,
        )
        self.assertEqual(res_stdio["returncode"], 0, res_stdio["stderr"])

        # file-mount mode (--in-file / --out-file)
        in_dir = self.root / "mount_in"
        out_dir = self.root / "mount_out"
        in_dir.mkdir()
        out_dir.mkdir()
        (in_dir / "input.json").write_bytes(req_bytes)
        res_mount = hr.run_contained(
            runtime="local-hermetic",
            engine_path=engine_path,
            manifest_path=mpath,
            public_key_ref=self.kp["public_key_pem_path"],
            engine_args=["--in-file", str(in_dir / "input.json"), "--out-file", str(out_dir / "output.json")],
        )
        self.assertEqual(res_mount["returncode"], 0, res_mount["stderr"])
        self.assertEqual((out_dir / "output.json").read_bytes(), res_stdio["stdout"])

    def test_real_docker_seccomp_denies_socket_syscall(self) -> None:
        if not (shutil.which("docker") and shutil.which("go")):
            self.skipTest("docker or go not available")
        check = subprocess.run(["docker", "ps"], capture_output=True, check=False)
        if check.returncode != 0:
            self.skipTest("docker daemon unavailable")

        probe_dir = self.root / "docker_probe"
        probe_dir.mkdir()
        (probe_dir / "main.go").write_text(
            'package main\n'
            'import ("fmt"; "net"; "os")\n'
            'func main() {\n'
            '  _, err := net.Dial("tcp", "127.0.0.1:80")\n'
            '  if err == nil { os.Exit(99) }\n'
            '  fmt.Printf("NETWORK_BLOCKED:%v\\n", err)\n'
            '}\n',
            encoding="utf-8",
        )
        probe_bin = probe_dir / "probe"
        subprocess.run(
            ["go", "build", "-ldflags=-s -w", "-o", str(probe_bin), str(probe_dir / "main.go")],
            env={"CGO_ENABLED": "0", "PATH": os.environ.get("PATH", "/usr/local/go/bin:/usr/bin:/bin"), "HOME": str(self.root), "GOCACHE": "/tmp/wetware-gocache"},
            check=True,
        )
        (probe_dir / "Dockerfile").write_text(
            'FROM scratch\nCOPY probe /probe\nUSER 65534:65534\nENTRYPOINT ["/probe"]\n',
            encoding="utf-8",
        )
        tag = f"wetware-seccomp-test:{os.getpid()}"
        subprocess.run(["docker", "build", "-q", "-t", tag, str(probe_dir)], check=True, capture_output=True)
        try:
            cmd = hr.build_docker_command(image=tag, seccomp_path=RUNNER_DIR / "seccomp.json")
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("NETWORK_BLOCKED:", proc.stdout)
            self.assertIn("operation not permitted", proc.stdout.lower())
        finally:
            subprocess.run(["docker", "rmi", "-f", tag], capture_output=True, check=False)


if __name__ == "__main__":
    unittest.main()
