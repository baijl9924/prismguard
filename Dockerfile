# syntax=docker/dockerfile:1

# Stage 1: Build the React + Vite frontend bundle
FROM node:22-slim AS frontend-builder
WORKDIR /build/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

# Stage 2: Minimal Python runtime image with offline ONNX model & built SPA
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    OPENBLAS_NUM_THREADS=1 \
    OMP_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    PRISM_ROOT=/app \
    PRISM_HOST=0.0.0.0 \
    PRISM_PORT=8080 \
    PRISM_WORKERS=1

WORKDIR /app

# Create non-root user and persistent data directory
RUN groupadd --system prismguard \
    && useradd --system --gid prismguard --create-home --home-dir /home/prismguard prismguard \
    && mkdir -p /app/backend/data \
    && chown -R prismguard:prismguard /app

# Non-editable wheel install into site-packages (compatible with read_only root filesystem)
COPY backend/pyproject.toml /tmp/prismguard-build/pyproject.toml
COPY backend/app /tmp/prismguard-build/app
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir "/tmp/prismguard-build[en-ner]" \
    && python -c "import presidio_analyzer, spacy, en_core_web_sm" \
    && rm -rf /tmp/prismguard-build

# Copy offline int8 ONNX model, benchmark evidence JSONs, and built frontend assets
COPY models/ /app/models/
COPY benchmarks/report_latest.json benchmarks/real_web_thirdparty_eval.json benchmarks/cross_os_linux_repro.json benchmarks/pv_independent_blind_eval.json benchmarks/live_llm_conformal_proof.json /app/benchmarks/
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist

RUN chown -R prismguard:prismguard /app/backend/data /app/models /app/benchmarks /app/frontend

USER prismguard

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/readyz', timeout=3)" || exit 1

CMD ["sh", "-c", "set -- python -m uvicorn app.main:app --host \"${PRISM_HOST:-0.0.0.0}\" --port \"${PRISM_PORT:-8080}\" --timeout-graceful-shutdown 30; if [ -n \"${PRISM_TRUSTED_PROXIES:-}\" ]; then set -- \"$@\" --proxy-headers --forwarded-allow-ips \"${PRISM_TRUSTED_PROXIES}\"; fi; if [ \"${PRISM_WORKERS:-1}\" -gt 1 ] 2>/dev/null; then set -- \"$@\" --workers \"${PRISM_WORKERS}\"; fi; exec \"$@\""]
