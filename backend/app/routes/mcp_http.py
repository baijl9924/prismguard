"""Native MCP Streamable HTTP Endpoint Routes (/mcp GET / POST / DELETE — MCP 2025-03-26)."""

from __future__ import annotations

import threading
import uuid

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse

from app.config import APP_VERSION, settings
from app.mcp_server import MCP_PROTOCOL_VERSION, MCP_RESOURCES, MCP_TOOLS
from app.routes.security import verify_mcp_request

router = APIRouter()

_mcp_active_sessions_lock = threading.Lock()
_mcp_active_sessions: set[str] = set()


@router.get("/mcp", dependencies=[Depends(verify_mcp_request)])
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


@router.delete("/mcp", dependencies=[Depends(verify_mcp_request)])
def mcp_close_session(request: Request):
    sid = request.headers.get("mcp-session-id")
    if sid:
        with _mcp_active_sessions_lock:
            _mcp_active_sessions.discard(sid)
    return Response(status_code=204)


@router.post("/mcp", dependencies=[Depends(verify_mcp_request)])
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

    mcp_session_id = request.headers.get("mcp-session-id") or f"mcps_{uuid.uuid4().hex[:12]}"
    with _mcp_active_sessions_lock:
        if len(_mcp_active_sessions) > 4096:
            _mcp_active_sessions.clear()
        _mcp_active_sessions.add(mcp_session_id)
    headers = {
        "Mcp-Session-Id": mcp_session_id,
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
    }

    if isinstance(payload, list):
        if not payload:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: empty batch"}},
            )
        responses = []
        for item in payload:
            r = await rt.mcp.handle_message(item)
            if r is not None:
                responses.append(r)
        if not responses:
            return Response(status_code=202, headers=headers)
        return JSONResponse(content=responses, headers=headers)

    resp = await rt.mcp.handle_message(payload)
    if resp is None:
        return Response(status_code=202, headers=headers)
    return JSONResponse(content=resp, headers=headers)
