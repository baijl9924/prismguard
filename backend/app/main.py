"""PrismGuard FastAPI Main Application (V4.0 Enterprise Hardened Universal AI Security Gateway).

Wires:
- GatewayRuntime singleton (SQLite WAL KB, L1/Whitened-L2/Conformal/OSS-NER/Skeleton Arbiter,
  Encrypted WAL Vault w/ RootGuard Budget + Prϵϵmpt FPE, Tamper-Evident Audit, Upstream, MCP)
- Pure-ASGI streaming-safe request body size limit middleware (HTTP 413 before JSON OOM)
- Lifespan connection pool startup/shutdown & non-loopback hardened CORS policy
- Modular routers under `app.routes.*` (OpenAI /v1/chat/completions + /v1/responses + /v1/embeddings,
  Anthropic /v1/messages + /v1/messages/count_tokens, MCP Streamable HTTP /mcp, Files, Console, Admin/V4.0 Observability)
- Clean HTTP 404 JSON fallback for unknown `/v1/*` and `/api/*` endpoints (never falsely returns 405!)
- Single-port SPA static hosting (`frontend/dist`) with canonical path confinement
"""

from __future__ import annotations

import inspect
import json
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.cloak.scaler import ConformalScaler
from app.cloak.vault import VaultManager
from app.config import APP_VERSION, DATA_DIR, FRONTEND_DIST_DIR, settings
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.oss_detectors import OpenSourceNEREngine
from app.engine.skeleton_arbiter import MonotonicSkeletonArbiter
from app.mcp_server import PrismMCPDispatcher
from app.proxy.audit import AuditStore
from app.proxy.upstream import UpstreamProxy
from app.routes import (
    admin_api,
    anthropic_proxy,
    console_api,
    files_api,
    mcp_http,
    openai_proxy,
    responses_proxy,
)

# Re-export key helpers for backward compatibility with tests and external callers
from app.routes.proxy_helpers import (  # noqa: F401
    _cloak_messages_with_inspected,
    _derive_conversation_session_id,
    _extract_message_inspect_segments,
)
from app.routes.security import (  # noqa: F401
    _read_upload_bounded,
    verify_admin_request,
    verify_mcp_request,
)


_UPLOAD_BODY_PATHS: frozenset[str] = frozenset(
    {
        "/api/v1/files/cloak",
        "/api/v1/files/cloak-inline",
        "/api/kb/upload",
    }
)


class _PayloadTooLargeError(Exception):
    def __init__(self, limit_bytes: int) -> None:
        super().__init__(f"Payload exceeds {limit_bytes} bytes")
        self.limit_bytes = limit_bytes


class BodySizeLimitMiddleware:
    """Pure-ASGI streaming-safe request body size cap (returns HTTP 413 before `request.json()` can OOM workers)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    @staticmethod
    def _limit_for_path(path: str) -> int:
        if path in _UPLOAD_BODY_PATHS or path.startswith("/api/v1/files/"):
            return int(getattr(settings, "max_upload_body_bytes", 16 * 1024 * 1024))
        return int(getattr(settings, "max_json_body_bytes", 2 * 1024 * 1024))

    @staticmethod
    async def _send_413(send: Any, limit_bytes: int) -> None:
        mb = limit_bytes / (1024 * 1024)
        msg = f"Payload Too Large: request body exceeds {mb:.1f} MB safety limit"
        body = json.dumps(
            {
                "detail": msg,
                "error": {
                    "type": "payload_too_large",
                    "code": "payload_too_large",
                    "message": msg,
                },
            },
            ensure_ascii=False,
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        if method not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "")
        limit = self._limit_for_path(path)

        # Fast-path reject via Content-Length header before reading any bytes
        for hdr_k, hdr_v in scope.get("headers") or ():
            if hdr_k.lower() == b"content-length":
                try:
                    cl = int(hdr_v.decode("ascii").strip())
                    if cl > limit:
                        await self._send_413(send, limit)
                        return
                except (ValueError, UnicodeDecodeError):
                    pass
                break

        received_bytes = 0
        response_started = False

        async def _bounded_receive() -> dict[str, Any]:
            nonlocal received_bytes
            msg = await receive()
            if msg.get("type") == "http.request":
                chunk = msg.get("body") or b""
                received_bytes += len(chunk)
                if received_bytes > limit:
                    raise _PayloadTooLargeError(limit)
            return msg

        async def _tracking_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _bounded_receive, _tracking_send)
        except _PayloadTooLargeError as exc:
            if not response_started:
                await self._send_413(send, exc.limit_bytes)


class GatewayRuntime:
    def __init__(self) -> None:
        kb_sig = inspect.signature(KnowledgeBaseStore.__init__)
        if "db_path" in kb_sig.parameters:
            self.kb = KnowledgeBaseStore(db_path=DATA_DIR / "prismguard_kb.db")  # type: ignore[call-arg]
        else:
            self.kb = KnowledgeBaseStore()
        self.l1 = L1Scanner(self.kb)
        self.l2 = L2SemanticEngine(self.kb)
        self.oss_ner = OpenSourceNEREngine(eager_warmup=True)
        self.arbiter = MonotonicSkeletonArbiter(settings)
        self.decision = PolicyDecisionEngine(self.l1, self.l2, self.oss_ner, self.arbiter)
        # Enable SQLite WAL shared vault so HTTP gateway, multi-workers, & stdio MCP share sessions!
        self.vaults = VaultManager(shared_db_path=DATA_DIR / "prismguard_vaults.db")
        self.scaler = ConformalScaler()
        self.audit = AuditStore()
        self.upstream = UpstreamProxy(settings)
        self.mcp = PrismMCPDispatcher(self)


_runtime_lock = threading.Lock()
runtime: GatewayRuntime | None = None


def get_runtime() -> GatewayRuntime:
    global runtime
    if runtime is None:
        with _runtime_lock:
            if runtime is None:
                runtime = GatewayRuntime()
    return runtime


@asynccontextmanager
async def lifespan(_app: FastAPI):
    rt = get_runtime()
    await rt.upstream.startup()
    try:
        yield
    finally:
        await rt.upstream.shutdown()


app = FastAPI(
    title="PrismGuard LLM Security Gateway",
    version=APP_VERSION,
    description="<100ms Semantic-Preserving Conformal-Cloaking Universal AI Security Gateway V4.0 (OpenAI Chat/Responses/Embeddings + Anthropic + MCP + Document/Encrypted/Multimodal Guard)",
    lifespan=lifespan,
)

# Streaming-safe pure-ASGI request body size cap (applied inside CORS so 413 responses preserve CORS headers)
app.add_middleware(BodySizeLimitMiddleware)

# CORS hardening: when non-loopback deployment explicitly configures PRISM_ALLOWED_ORIGINS,
# do NOT wildcard-allow localhost:* origins (blocks malicious local dev servers from mutating remote gateways).
_is_loopback_bind = (settings.host or "").strip().lower() in {"127.0.0.1", "localhost", "::1"}
_cors_origin_regex = (
    None
    if (settings.allowed_origins and not _is_loopback_bind)
    else r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_origin_regex=_cors_origin_regex,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=[
        "Mcp-Session-Id",
        "MCP-Protocol-Version",
        "X-PrismGuard-Request-Id",
        "X-PrismGuard-Decision",
        "X-PrismGuard-Mode",
        "X-PrismGuard-Session",
        "X-PrismGuard-Numeric-Profile",
        "X-PrismGuard-Multimodal-Images",
        "X-PrismGuard-Detect-Ms",
        "X-PrismGuard-Shadow",
        "X-PrismGuard-Shadow-Would-Action",
        "X-PrismGuard-Privacy-Budget-Escalated",
        "X-PrismGuard-Conformal-Abstained",
        "request-id",
    ],
)

# Mount modular API & protocol routers
_MODULAR_ROUTERS = (
    admin_api.router,
    mcp_http.router,
    console_api.router,
    files_api.router,
    openai_proxy.router,
    responses_proxy.router,
    anthropic_proxy.router,
)
for _router in _MODULAR_ROUTERS:
    app.include_router(_router)

# Snapshot registered route patterns before attaching catch-alls so known paths with wrong HTTP method still return 405
_REGISTERED_API_ROUTES: list[tuple[Any, set[str]]] = []
for _router in _MODULAR_ROUTERS:
    for _route in _router.routes:
        _r_regex = getattr(_route, "path_regex", None)
        _r_methods = getattr(_route, "methods", None)
        if _r_regex is not None and _r_methods:
            _REGISTERED_API_ROUTES.append((_r_regex, set(_r_methods)))


def _allowed_methods_for_path(full_path: str) -> list[str]:
    allowed: set[str] = set()
    for regex, methods in _REGISTERED_API_ROUTES:
        if regex.match(full_path):
            allowed.update(methods)
    return sorted(allowed)


@app.api_route("/v1/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def v1_not_found_fallback(rest: str, request: Request):
    """Return standard OpenAI-shaped HTTP 404 JSON for unknown /v1/* endpoints instead of SPA 405."""
    full_path = f"/v1/{rest}"
    allowed = _allowed_methods_for_path(full_path)
    if allowed:
        return JSONResponse(
            status_code=405,
            headers={"Allow": ", ".join(allowed)},
            content={
                "error": {
                    "type": "invalid_request_error",
                    "message": f"Method {request.method} not allowed for {full_path}",
                }
            },
        )
    return JSONResponse(
        status_code=404,
        content={
            "error": {
                "type": "invalid_request_error",
                "message": f"Unknown endpoint: {full_path}",
            }
        },
    )


@app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def api_not_found_fallback(rest: str, request: Request):
    """Return clean HTTP 404 JSON for unknown /api/* endpoints instead of SPA 405."""
    full_path = f"/api/{rest}"
    allowed = _allowed_methods_for_path(full_path)
    if allowed:
        return JSONResponse(
            status_code=405,
            headers={"Allow": ", ".join(allowed)},
            content={"detail": f"Method {request.method} not allowed for {full_path}"},
        )
    return JSONResponse(
        status_code=404,
        content={"detail": f"API route not found: {full_path}"},
    )


# Single-Port Frontend Static Hosting (frontend/dist)
if FRONTEND_DIST_DIR.exists():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        if (
            full_path.startswith("api/")
            or full_path.startswith("v1/")
            or full_path.startswith("demo/")
            or full_path == "mcp"
            or full_path.startswith("mcp/")
            or full_path == "metrics"
        ):
            raise HTTPException(status_code=404, detail="API route not found")
        # Canonical path confinement prevents Windows drive-letter & traversal arbitrary file read!
        dist_root = FRONTEND_DIST_DIR.resolve()
        if full_path:
            if "\x00" in full_path or "\\" in full_path or ":" in full_path:
                raise HTTPException(status_code=403, detail="Forbidden path")
            try:
                raw_p = Path(full_path)
                if raw_p.is_absolute() or ".." in raw_p.parts:
                    raise HTTPException(status_code=403, detail="Forbidden path")
                candidate = (dist_root / full_path).resolve()
                candidate.relative_to(dist_root)
                is_reg = candidate.is_file()
            except HTTPException:
                raise
            except (ValueError, OSError):
                raise HTTPException(status_code=403, detail="Forbidden path")
            if is_reg:
                return FileResponse(str(candidate))
        return FileResponse(str(dist_root / "index.html"))
