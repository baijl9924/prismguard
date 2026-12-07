#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [ ! -f ".venv/bin/python" ]; then
  if command -v uv >/dev/null 2>&1; then
    uv venv --python 3.12 .venv
    uv pip install --python .venv/bin/python -e "./backend"
  else
    python3 -m venv .venv
    .venv/bin/pip install -e "./backend"
  fi
fi

PORT="${PRISM_PORT:-8080}"
echo "[PrismGuard] Starting single-port gateway & console on http://127.0.0.1:${PORT}"
echo "[PrismGuard] OpenAI-compatible base_url: http://127.0.0.1:${PORT}/v1"
exec .venv/bin/python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port "$PORT"
