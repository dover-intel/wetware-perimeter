#!/usr/bin/env bash
# Reference air-gapped OCI/Docker launcher wrapping runner/hermetic_runner.py.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/hermetic_runner.py" --runtime docker "$@"
