#!/usr/bin/env bash
# Capability-stripped WASI runner template for the opaque Wetware .wasm engine.
# Enforces Ed25519 + SHA-256 pre-flight verification before invoking wasmtime
# with zero network sockets, zero inherited host env, and explicit /in & /out
# preopened directories only.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIFY_SCRIPT="${SCRIPT_DIR}/../release-signing/release_manifest.py"

WASM_MODULE="${1:?usage: wasi_runner_template.sh <engine.wasm> <RELEASE_MANIFEST.json> <pinned_pubkey.pub> <in_dir> <out_dir>}"
MANIFEST_PATH="${2:?missing RELEASE_MANIFEST.json path}"
PUBKEY_PATH="${3:?missing pinned Ed25519 public key path}"
IN_DIR="${4:?missing read-only input directory}"
OUT_DIR="${5:?missing output directory}"

if [[ ! -d "${IN_DIR}" || ! -d "${OUT_DIR}" ]]; then
  echo "error: input and output directories must exist before launch" >&2
  exit 2
fi

# 1. Fail-closed Ed25519 + SHA-256 verification BEFORE launching WASI runtime.
python3 "${VERIFY_SCRIPT}" verify \
  --manifest "${MANIFEST_PATH}" \
  --public-key "${PUBKEY_PATH}" \
  --artifact "${WASM_MODULE}" >/dev/null

# 2. Launch capability-stripped wasmtime (zero network, zero host env, explicit /in & /out only).
exec wasmtime run \
  -S inherit-network=n \
  -S allow-ip-name-lookup=n \
  -W nan-canonicalization=y \
  -W threads=n \
  --env LC_ALL=C \
  --env TZ=UTC \
  --env WETWARE_DETERMINISTIC=1 \
  --env WETWARE_ENABLE_MEDIA_ADAPTER=0 \
  --dir="${IN_DIR}::/in" \
  --dir="${OUT_DIR}::/out" \
  "${WASM_MODULE}" \
  --in-file /in/input.json \
  --out-file /out/output.json
