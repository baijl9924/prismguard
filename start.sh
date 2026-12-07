#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# Verify Python >= 3.11 cleanly (no hardcoded 3.12 requirement)
PY_BIN=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>/dev/null; then
      PY_BIN="$cand"
      break
    fi
  fi
done

if [ ! -f ".venv/bin/python" ]; then
  if command -v uv >/dev/null 2>&1; then
    if [ -n "$PY_BIN" ]; then
      uv venv --python "$PY_BIN" .venv
    else
      uv venv .venv
    fi
    uv pip install --python .venv/bin/python -e "./backend"
  else
    if [ -z "$PY_BIN" ]; then
      echo "[PrismGuard] Error: Python >= 3.11 is required (not found in PATH)." >&2
      exit 1
    fi
    "$PY_BIN" -m venv .venv
    .venv/bin/pip install --upgrade pip
    .venv/bin/pip install -e "./backend"
  fi
fi

# Auto-build frontend console if dist/index.html is missing and npm is installed
if [ ! -f "frontend/dist/index.html" ] && command -v npm >/dev/null 2>&1; then
  echo "[PrismGuard] frontend/dist/index.html missing; building Web Console..."
  (cd frontend && ( [ -f package-lock.json ] && npm ci || npm install ) && npm run build)
fi

HOST="${PRISM_HOST:-127.0.0.1}"
PORT="${PRISM_PORT:-8080}"
echo "[PrismGuard] Starting single-port gateway & console on http://${HOST}:${PORT}"
echo "[PrismGuard] OpenAI-compatible base_url: http://${HOST}:${PORT}/v1"
exec .venv/bin/python -m uvicorn app.main:app --app-dir backend --host "$HOST" --port "$PORT"
