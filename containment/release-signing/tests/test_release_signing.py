#!/usr/bin/env python3
"""Automated unit and CLI tests for Wetware signed release manifests."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RELEASE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RELEASE_DIR))

import release_manifest as rm  # noqa: E402


class ReleaseManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.keys_dir = self.root / "keys"
        self.dist_dir = self.root / "dist"
        (self.dist_dir / "bin").mkdir(parents=True)
        (self.dist_dir / "wasm").mkdir(parents=True)

        self.native_bin = self.dist_dir / "bin" / "wetware-engine"
        self.native_bin.write_bytes(b"\x7fELF-mock-opaque-engine-binary-v0.1.0")
        self.wasm_mod = self.dist_dir / "wasm" / "wetware-engine.wasm"
        self.wasm_mod.write_bytes(b"\x00asm\x01\x00\x00\x00-mock-wasi-module")

        self.kp = rm.generate_keypair(self.keys_dir)
        self.priv = rm.load_private_key(Path(self.kp["private_key_path"]))
        self.pub_pem = rm.load_public_key(Path(self.kp["public_key_pem_path"]))
        self.pub_b64 = rm.load_public_key(Path(self.kp["public_key_b64_path"]))

        self.manifest = rm.build_signed_manifest(
            version="0.1.0",
            artifacts=[
                {
                    "path": "bin/wetware-engine",
                    "kind": "native-binary",
                    "platform": "linux/amd64",
                },
                {
                    "path": "wasm/wetware-engine.wasm",
                    "kind": "wasi-module",
                    "platform": "wasm32/wasi",
                },
            ],
            private_key=self.priv,
            base_dir=self.dist_dir,
            released_at_utc="2026-12-22T00:00:00Z",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_manifest_verifies_with_pem_and_raw_b64_keys(self) -> None:
        res_pem = rm.verify_signed_manifest(
            self.manifest, self.pub_pem, base_dir=self.dist_dir
        )
        self.assertTrue(res_pem["verified"])
        self.assertEqual(res_pem["version"], "0.1.0")
        self.assertEqual(
            res_pem["verified_artifacts"],
            ["bin/wetware-engine", "wasm/wetware-engine.wasm"],
        )

        res_b64 = rm.verify_signed_manifest(
            self.manifest, self.pub_b64, target_artifact_path=self.native_bin
        )
        self.assertTrue(res_b64["verified"])
        self.assertEqual(res_b64["verified_artifacts"], ["bin/wetware-engine"])

    def test_rejects_one_byte_binary_tamper(self) -> None:
        raw = bytearray(self.native_bin.read_bytes())
        raw[-1] ^= 0x01
        self.native_bin.write_bytes(bytes(raw))
        with self.assertRaises(rm.ReleaseVerificationError) as ctx:
            rm.verify_signed_manifest(
                self.manifest, self.pub_pem, base_dir=self.dist_dir
            )
        self.assertIn("SHA-256 mismatch", str(ctx.exception))

    def test_rejects_size_tamper(self) -> None:
        self.native_bin.write_bytes(self.native_bin.read_bytes() + b"\x00")
        with self.assertRaises(rm.ReleaseVerificationError) as ctx:
            rm.verify_signed_manifest(
                self.manifest, self.pub_pem, target_artifact_path=self.native_bin
            )
        self.assertIn("Size mismatch", str(ctx.exception))

    def test_rejects_manifest_metadata_tamper(self) -> None:
        tampered = copy.deepcopy(self.manifest)
        tampered["version"] = "0.1.1"
        with self.assertRaises(rm.ReleaseVerificationError) as ctx:
            rm.verify_signed_manifest(tampered, self.pub_pem, base_dir=self.dist_dir)
        self.assertIn("payload_sha256 mismatch", str(ctx.exception))

    def test_rejects_wrong_pinned_public_key(self) -> None:
        other_kp = rm.generate_keypair(self.root / "other_keys")
        other_pub = rm.load_public_key(Path(other_kp["public_key_pem_path"]))
        with self.assertRaises(rm.ReleaseVerificationError) as ctx:
            rm.verify_signed_manifest(
                self.manifest, other_pub, base_dir=self.dist_dir
            )
        self.assertIn("does not match caller-pinned", str(ctx.exception))

    def test_rejects_attacker_re_signed_manifest_with_wrong_key(self) -> None:
        other_kp = rm.generate_keypair(self.root / "attacker_keys")
        attacker_priv = rm.load_private_key(Path(other_kp["private_key_path"]))
        forged = rm.build_signed_manifest(
            version="0.1.0",
            artifacts=[{"path": "bin/wetware-engine"}],
            private_key=attacker_priv,
            base_dir=self.dist_dir,
        )
        with self.assertRaises(rm.ReleaseVerificationError):
            rm.verify_signed_manifest(forged, self.pub_pem, base_dir=self.dist_dir)

    def test_rejects_missing_signature_and_bad_sig_bytes(self) -> None:
        unsigned = copy.deepcopy(self.manifest)
        del unsigned["signature"]
        with self.assertRaises(rm.ReleaseVerificationError):
            rm.verify_signed_manifest(unsigned, self.pub_pem, base_dir=self.dist_dir)

        bad_sig = copy.deepcopy(self.manifest)
        bad_sig["signature"]["sig_b64"] = "A" * 86 + "=="
        with self.assertRaises(rm.ReleaseVerificationError) as ctx:
            rm.verify_signed_manifest(bad_sig, self.pub_pem, base_dir=self.dist_dir)
        self.assertIn("signature verification failed", str(ctx.exception).lower())

    def test_rejects_invalid_semver_and_path_traversal(self) -> None:
        with self.assertRaises(rm.ReleaseVerificationError):
            rm.build_signed_manifest(
                version="v1.0",
                artifacts=[{"path": "bin/wetware-engine"}],
                private_key=self.priv,
                base_dir=self.dist_dir,
            )
        with self.assertRaises(rm.ReleaseVerificationError):
            rm.build_signed_manifest(
                version="0.1.0",
                artifacts=[{"path": "../escape.bin"}],
                private_key=self.priv,
                base_dir=self.dist_dir,
            )

    def test_cli_end_to_end_generate_verify_and_tamper_fail(self) -> None:
        script = str(RELEASE_DIR / "release_manifest.py")
        manifest_path = self.dist_dir / "RELEASE_MANIFEST.json"

        gen = subprocess.run(
            [
                sys.executable,
                script,
                "generate",
                "--version",
                "0.1.0",
                "--base-dir",
                str(self.dist_dir),
                "--artifact",
                "bin/wetware-engine:native-binary:linux/amd64",
                "--artifact",
                "wasm/wetware-engine.wasm:wasi-module:wasm32/wasi",
                "--private-key",
                self.kp["private_key_path"],
                "--out",
                str(manifest_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(gen.returncode, 0, gen.stderr)

        ver_ok = subprocess.run(
            [
                sys.executable,
                script,
                "verify",
                "--manifest",
                str(manifest_path),
                "--public-key",
                self.kp["public_key_pem_path"],
                "--base-dir",
                str(self.dist_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ver_ok.returncode, 0, ver_ok.stderr)
        payload = json.loads(ver_ok.stdout)
        self.assertTrue(payload["verified"])

        # Tamper artifact and expect non-zero exit code
        self.wasm_mod.write_bytes(b"\x00asm\x01\x00\x00\x00-TAMPERED")
        ver_fail = subprocess.run(
            [
                sys.executable,
                script,
                "verify",
                "--manifest",
                str(manifest_path),
                "--public-key",
                self.kp["public_key_pem_path"],
                "--base-dir",
                str(self.dist_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(ver_fail.returncode, 0)
        err = json.loads(ver_fail.stderr)
        self.assertFalse(err["verified"])

    def test_rejects_bool_size_bytes_and_duplicate_json_keys(self) -> None:
        with self.assertRaises(rm.ReleaseVerificationError) as ctx:
            rm._validate_artifact_entry(
                {
                    "name": "engine",
                    "kind": "native-binary",
                    "platform": "linux/amd64",
                    "path": "bin/wetware-engine",
                    "sha256": "a" * 64,
                    "size_bytes": True,
                }
            )
        self.assertIn("Invalid size_bytes", str(ctx.exception))

        # Duplicate key JSON rejected via strict_json_loads and CLI verify
        with self.assertRaises(rm.ReleaseVerificationError) as ctx2:
            rm.strict_json_loads('{"version":"0.1.0","version":"0.2.0"}')
        self.assertIn("Duplicate JSON object key", str(ctx2.exception))

        dup_manifest = self.dist_dir / "DUP_MANIFEST.json"
        raw = json.dumps(self.manifest, sort_keys=True)
        dup_manifest.write_text(
            raw.replace('"version":', '"version":"9.9.9","version":', 1),
            encoding="utf-8",
        )
        ver_dup = subprocess.run(
            [
                sys.executable,
                str(RELEASE_DIR / "release_manifest.py"),
                "verify",
                "--manifest",
                str(dup_manifest),
                "--public-key",
                self.kp["public_key_pem_path"],
                "--base-dir",
                str(self.dist_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(ver_dup.returncode, 0)
        self.assertIn("Duplicate JSON object key", ver_dup.stderr)


if __name__ == "__main__":
    unittest.main()
