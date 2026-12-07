"""Native MCP Streamable HTTP Endpoint Routes (/mcp GET / POST / DELETE — MCP 2025-03-26, V3.5 Hardened)."""

from __future__ import annotations

import threading
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse

from app.config import APP_VERSION, settings
from app.mcp_server import MCP_PROTOCOL_VERSION, MCP_RESOURCES, MCP_TOOLS, _jsonrpc_error
from app.routes.security import enforce_rate_limit, verify_mcp_request

router = APIRouter()

MCP_SESSION_TTL_SECONDS = 3600.0
MCP_MAX_SESSIONS = 4096
MCP_MAX_BATCH_SIZE = 20

_mcp_active_sessions_lock = threading.Lock()
_mcp_active_sessions: dict[str, float] = {}  # session_id -> monotonic expiry timestamp


def _prune_sessions_locked(now: float) -> None:
    expired = [sid for sid, exp in _mcp_active_sessions.items() if exp <= now]
    for sid in expired:
        del _mcp_active_sessions[sid]
    if len(_mcp_active_sessions) >= MCP_MAX_SESSIONS:
        oldest = sorted(_mcp_active_sessions.items(), key=lambda kv: kv[1])[: MCP_MAX_SESSIONS // 2]
        for sid, _ in oldest:
            _mcp_active_sessions.pop(sid, None)


def _mint_session_id() -> str:
    sid = f"mcps_{uuid.uuid4().hex[:16]}"
    now = time.monotonic()
    with _mcp_active_sessions_lock:
        _prune_sessions_locked(now)
        _mcp_active_sessions[sid] = now + MCP_SESSION_TTL_SECONDS
    return sid


def _validate_and_touch_session(sid: str) -> bool:
    now = time.monotonic()
    with _mcp_active_sessions_lock:
        _prune_sessions_locked(now)
        exp = _mcp_active_sessions.get(sid)
        if exp is None or exp <= now:
            _mcp_active_sessions.pop(sid, None)
            return False
        _mcp_active_sessions[sid] = now + MCP_SESSION_TTL_SECONDS
        return True


def _delete_session(sid: str) -> None:
    with _mcp_active_sessions_lock:
        _mcp_active_sessions.pop(sid, None)


def _contains_initialize(payload: Any) -> bool:
    if isinstance(payload, dict):
        return payload.get("method") == "initialize"
    if isinstance(payload, list):
        return any(isinstance(item, dict) and item.get("method") == "initialize" for item in payload)
    return False


@router.get("/mcp", dependencies=[Depends(verify_mcp_request), Depends(enforce_rate_limit)])
def mcp_discovery(request: Request):
    # Per MCP 2025-03-26 Streamable HTTP spec: servers that do not expose an outbound GET SSE
    # stream MUST return 405 Method Not Allowed when client explicitly asks for text/event-stream!
    accept = request.headers.get("accept", "").lower()
    if "text/event-stream" in accept and "application/json" not in accept:
        return Response(status_code=405, headers={"Allow": "POST, DELETE, OPTIONS"})
    visible_tools = [
        t for t in MCP_TOOLS if (t["name"] != "prism_restore" or settings.mcp_allow_restore_tool)
    ]
    return {
        "name": "prismguard-mcp",
        "version": APP_VERSION,
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": "streamable-http",
        "endpoint": "/mcp",
        "tools": visible_tools,
        "resources": MCP_RESOURCES,
    }


@router.delete("/mcp", dependencies=[Depends(verify_mcp_request), Depends(enforce_rate_limit)])
def mcp_close_session(request: Request):
    sid = (request.headers.get("mcp-session-id") or "").strip()
    if sid:
        _delete_session(sid)
    return Response(status_code=204)


@router.post("/mcp", dependencies=[Depends(verify_mcp_request), Depends(enforce_rate_limit)])
async def mcp_http_endpoint(request: Request):
    from app.main import get_runtime

    rt = get_runtime()
    try:
        payload = await request.json()
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
        )

    if isinstance(payload, list):
        if not payload:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: empty batch"}},
            )
        if len(payload) > MCP_MAX_BATCH_SIZE:
            return JSONResponse(
                status_code=400,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": f"Invalid Request: batch size {len(payload)} exceeds maximum limit of {MCP_MAX_BATCH_SIZE}",
                    },
                },
            )

    incoming_sid = (request.headers.get("mcp-session-id") or "").strip()
    is_init = _contains_initialize(payload)
    resp_sid: str | None = None

    # Strict MCP 2025-03-26 session lifecycle:
    # - Only `initialize` mints a new session ID.
    # - Any inbound `Mcp-Session-Id` on non-initialize requests MUST exist in the active TTL table;
    #   deleted, expired, or unknown sessions MUST return HTTP 404!
    if is_init:
        resp_sid = _mint_session_id()
    elif incoming_sid:
        if not _validate_and_touch_session(incoming_sid):
            req_id = payload.get("id") if isinstance(payload, dict) else None
            return JSONResponse(
                status_code=404,
                headers={"MCP-Protocol-Version": MCP_PROTOCOL_VERSION},
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": "MCP session not found, expired, or terminated (re-initialize required)",
                    },
                },
            )
        resp_sid = incoming_sid

    headers: dict[str, str] = {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION}
    if resp_sid:
        headers["Mcp-Session-Id"] = resp_sid

    async def _safe_handle(msg: Any) -> dict[str, Any] | None:
        try:
            return await rt.mcp.handle_message(msg, request=request)
        except Exception as exc:
            rid = msg.get("id") if isinstance(msg, dict) else None
            if rid is None and isinstance(msg, dict) and "id" not in msg:
                return None
            return _jsonrpc_error(rid, -32603, f"Internal error: {type(exc).__name__}")

    if isinstance(payload, list):
        responses = []
        for item in payload:
            r = await _safe_handle(item)
            if r is not None:
                responses.append(r)
        if not responses:
            return Response(status_code=202, headers=headers)
        return JSONResponse(content=responses, headers=headers)

    resp = await _safe_handle(payload)
    if resp is None:
        return Response(status_code=202, headers=headers)
    return JSONResponse(content=resp, headers=headers)
