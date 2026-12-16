#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# 1. Safely load .env without executing arbitrary shell code or overriding pre-set env vars
if [ -f ".env" ]; then
  while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    line="${raw_line%$'\r'}"
    case "$line" in
      ''|'#'*) continue ;;
    esac
    if [[ "$line" == *=* ]]; then
      key="${line%%=*}"
      val="${line#*=}"
      key="$(printf '%s' "$key" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
      if [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
        val="$(printf '%s' "$val" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        # Strip optional matching surrounding quotes
        if [[ "$val" =~ ^\".*\"$ ]] || [[ "$val" =~ ^\'.*\'$ ]]; then
          val="${val:1:${#val}-2}"
        fi
        if [ -z "${!key+x}" ]; then
          export "$key=$val"
        fi
      fi
    fi
  done < ".env"
fi

# 2. Verify Python >= 3.11 cleanly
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
    uv pip install --python .venv/bin/python -e "./backend[en-ner]"
  else
    if [ -z "$PY_BIN" ]; then
      echo "[PrismGuard] Error: Python >= 3.11 is required (not found in PATH)." >&2
      exit 1
    fi
    "$PY_BIN" -m venv .venv
    .venv/bin/pip install --upgrade pip
    .venv/bin/pip install -e "./backend[en-ner]"
  fi
fi

# 3. Verify core backend dependencies (including pypdf, Pillow & EN NER stack)
if ! .venv/bin/python -c "import fastapi, uvicorn, onnxruntime, tokenizers, cryptography, defusedxml, pypdf, PIL, presidio_analyzer, spacy, en_core_web_sm" 2>/dev/null; then
  echo "[PrismGuard] Installing/updating missing backend dependencies from backend/pyproject.toml..."
  if command -v uv >/dev/null 2>&1; then
    uv pip install --python .venv/bin/python -e "./backend[en-ner]"
  else
    .venv/bin/pip install -e "./backend[en-ner]"
  fi
fi

# 4. Verify offline int8 ONNX model artifacts exist
MODEL_ONNX="models/bge-small-zh-v1.5-int8/model_quantized.onnx"
MODEL_TOK="models/bge-small-zh-v1.5-int8/tokenizer.json"
if [ ! -f "$MODEL_ONNX" ] || [ ! -f "$MODEL_TOK" ]; then
  echo "[PrismGuard] Error: Offline L2 ONNX model missing ($MODEL_ONNX / $MODEL_TOK)." >&2
  echo "[PrismGuard] Ensure repository models/ directory is intact before starting." >&2
  exit 1
fi

# 5. Auto-build frontend console if dist/index.html is missing and npm is installed
if [ ! -f "frontend/dist/index.html" ] && command -v npm >/dev/null 2>&1; then
  echo "[PrismGuard] frontend/dist/index.html missing; building Web Console..."
  (cd frontend && ( [ -f package-lock.json ] && npm ci || npm install ) && npm run build)
fi

HOST="${PRISM_HOST:-127.0.0.1}"
PORT="${PRISM_PORT:-8080}"
WORKERS="${PRISM_WORKERS:-1}"

# 6. Check whether target port is already occupied
if ! .venv/bin/python - "$HOST" "$PORT" <<'PYEOF'
import socket, sys
host = sys.argv[1]
port = int(sys.argv[2])
probe_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
s = socket.socket(socket.AF_INET6 if ":" in probe_host else socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.5)
try:
    in_use = s.connect_ex((probe_host, port)) == 0
finally:
    s.close()
raise SystemExit(1 if in_use else 0)
PYEOF
then
  echo "[PrismGuard] Error: Port ${PORT} is already in use on ${HOST}. Set PRISM_PORT=<free_port> or stop the existing process." >&2
  exit 1
fi

# 7. Security hygiene warning for non-loopback bindings
case "$HOST" in
  127.0.0.1|localhost|::1) ;;
  *)
    if [ -z "${PRISM_ADMIN_TOKEN:-}" ]; then
      echo "[PrismGuard] WARNING: Binding to non-loopback host (${HOST}) with empty PRISM_ADMIN_TOKEN!" >&2
      echo "[PrismGuard]          Non-loopback admin/MCP requests will fail-closed (HTTP 401) until PRISM_ADMIN_TOKEN is set." >&2
    fi
    if [ -z "${PRISM_ALLOWED_ORIGINS:-}" ]; then
      echo "[PrismGuard] TIP: Behind a reverse proxy or custom domain, set PRISM_ALLOWED_ORIGINS and PRISM_TRUSTED_PROXIES in .env." >&2
    fi
    ;;
esac

echo "[PrismGuard] Starting single-port gateway & console on http://${HOST}:${PORT} (workers=${WORKERS})"
echo "[PrismGuard] OpenAI-compatible base_url: http://${HOST}:${PORT}/v1"

UVICORN_ARGS=(
  -m uvicorn app.main:app
  --app-dir backend
  --host "$HOST"
  --port "$PORT"
  --timeout-graceful-shutdown 30
)
if [ -n "${PRISM_TRUSTED_PROXIES:-}" ]; then
  UVICORN_ARGS+=(--proxy-headers --forwarded-allow-ips "${PRISM_TRUSTED_PROXIES}")
fi
if [[ "$WORKERS" =~ ^[0-9]+$ ]] && [ "$WORKERS" -gt 1 ]; then
  UVICORN_ARGS+=(--workers "$WORKERS")
fi

exec .venv/bin/python "${UVICORN_ARGS[@]}"
