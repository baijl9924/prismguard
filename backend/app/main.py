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

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.cloak.vault.manager import VaultConflict
from app.config import APP_VERSION, FRONTEND_DIST_DIR, PolicyUnavailableError, settings
from app.routes import (
    admin_api,
    anthropic_proxy,
    console_api,
    files_api,
    mcp_http,
    openai_proxy,
    responses_proxy,
)

# Re-export key helpers & runtime accessors for backward compatibility with tests and external callers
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
from app.runtime import (  # noqa: F401
    GatewayConfig,
    GatewayRuntime,
    get_runtime,
    require_runtime,
    set_default_runtime,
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

    @staticmethod
    async def _send_403_path(send: Any) -> None:
        body = json.dumps({"detail": "Forbidden path"}, ensure_ascii=False).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 403,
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

        path = str(scope.get("path") or "")
        raw_path = scope.get("raw_path") or b""
        if "\x00" in path or (isinstance(raw_path, (bytes, bytearray)) and (b"\x00" in raw_path or b"%00" in raw_path.lower())):
            await self._send_403_path(send)
            return

        method = str(scope.get("method") or "GET").upper()
        if method not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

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


def create_app(
    *,
    runtime_override: GatewayRuntime | None = None,
    runtime_config: GatewayConfig | None = None,
) -> FastAPI:
    """Composition root factory creating a wired PrismGuard FastAPI app with injectable runtime."""
    resolved_override = (
        runtime_override
        if runtime_override is not None
        else (GatewayRuntime(config=runtime_config) if runtime_config is not None else None)
    )

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI):
        rt = resolved_override if resolved_override is not None else get_runtime()
        fastapi_app.state.runtime = rt
        await rt.upstream.startup()
        try:
            yield
        finally:
            await rt.upstream.shutdown()

    fastapi_app = FastAPI(
        title="PrismGuard LLM Security Gateway",
        version=APP_VERSION,
        description="<100ms Semantic-Preserving Conformal-Cloaking Universal AI Security Gateway V4.0 (OpenAI Chat/Responses/Embeddings + Anthropic + MCP + Document/Encrypted/Multimodal Guard)",
        lifespan=lifespan,
    )
    if resolved_override is not None:
        fastapi_app.state.runtime = resolved_override

    # Streaming-safe pure-ASGI request body size cap (applied inside CORS so 413 responses preserve CORS headers)
    fastapi_app.add_middleware(BodySizeLimitMiddleware)

    # CORS hardening: when non-loopback deployment explicitly configures PRISM_ALLOWED_ORIGINS,
    # do NOT wildcard-allow localhost:* origins (blocks malicious local dev servers from mutating remote gateways).
    is_loopback_bind = (settings.host or "").strip().lower() in {"127.0.0.1", "localhost", "::1"}
    cors_origin_regex = (
        None
        if (settings.allowed_origins and not is_loopback_bind)
        else r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$"
    )

    fastapi_app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_origin_regex=cors_origin_regex,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=[
            "Mcp-Session-Id",
            "MCP-Protocol-Version",
            "X-PrismGuard-Request-Id",
            "X-PrismGuard-Decision",
            "X-PrismGuard-Mode",
            "X-PrismGuard-Policy-Version",
            "X-PrismGuard-Policy-Digest",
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

    for router in _MODULAR_ROUTERS:
        fastapi_app.include_router(router)

    @fastapi_app.exception_handler(VaultConflict)
    async def vault_conflict_handler(_request: Request, _exc: VaultConflict):
        return JSONResponse(status_code=503, content={"detail": "Vault changed during rendering, retry request"})

    @fastapi_app.exception_handler(PolicyUnavailableError)
    async def policy_unavailable_handler(_request: Request, exc: PolicyUnavailableError):
        return JSONResponse(
            status_code=503,
            content={
                "detail": str(exc),
                "error": {
                    "type": "prismguard_policy_unavailable",
                    "code": "policy_unavailable",
                    "message": str(exc),
                },
            },
        )

    @fastapi_app.api_route("/v1/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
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

    @fastapi_app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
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
            fastapi_app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @fastapi_app.get("/{full_path:path}")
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
                except (ValueError, OSError) as exc:
                    raise HTTPException(status_code=403, detail="Forbidden path") from exc
                if is_reg:
                    return FileResponse(str(candidate))
            return FileResponse(str(dist_root / "index.html"))

    return fastapi_app


app = create_app()
