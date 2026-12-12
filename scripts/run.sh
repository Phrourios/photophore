#!/usr/bin/env bash
# Run Photophore on loopback. Expose through tailscale serve, never a public bind.
set -euo pipefail
cd "$(dirname "$0")/.."
exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port "${PHOTOPHORE_PORT:-8420}"