"""Native MCP Streamable HTTP Endpoint Routes (/mcp GET / POST / DELETE — MCP 2025-03-26, V4.0 Multi-Worker SQLite WAL)."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse

from app.config import APP_VERSION, DATA_DIR, settings
from app.infra.sqlite_wal import SqliteWalStore, prune_expiring_rows
from app.mcp_catalog import MCP_SUPPORTED_VERSIONS
from app.mcp_server import MCP_PROTOCOL_VERSION, MCP_RESOURCES, MCP_TOOLS, _jsonrpc_error
from app.routes.proxy_helpers import resolve_scoped_tenant_ns
from app.routes.security import (
    enforce_rate_limit,
    enforce_rate_limit_cost,
    is_valid_admin_token,
    verify_mcp_request,
)
from app.runtime import GatewayRuntime, require_runtime

router = APIRouter()

MCP_SESSION_TTL_SECONDS = 3600.0
MCP_MAX_SESSIONS = 4096
MCP_MAX_BATCH_SIZE = 20

_MCP_DDL = (
    """
    CREATE TABLE IF NOT EXISTS mcp_sessions (
        session_id TEXT PRIMARY KEY,
        tenant_ns TEXT NOT NULL,
        expires_at REAL NOT NULL,
        created_at REAL NOT NULL,
        protocol_version TEXT NOT NULL DEFAULT '2025-03-26'
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_mcp_sessions_expires ON mcp_sessions(expires_at)",
)


def _resolve_mcp_tenant_ns(request: Request | None) -> str:
    """Bind each MCP HTTP session to its tenant namespace (preventing cross-tenant hijack & DELETE)."""
    return resolve_scoped_tenant_ns(request, purpose="mcp-ip")


class MCPSessionStore:
    """Multi-worker SQLite WAL session registry binding `(session_id, tenant_ns, expires_at)`."""

    def __init__(
        self,
        db_path: Path | None = None,
        *,
        ttl_seconds: float = MCP_SESSION_TTL_SECONDS,
        max_sessions: int = MCP_MAX_SESSIONS,
    ) -> None:
        env_db = os.environ.get("PRISM_MCP_SESSION_DB_PATH", "").strip()
        self.db_path = db_path or (Path(env_db) if env_db else (DATA_DIR / "prismguard_mcp_sessions.db"))
        self._ttl = float(ttl_seconds)
        self._max_sessions = max(16, int(max_sessions))
        self._wal = SqliteWalStore(self.db_path, timeout_sec=5.0, max_retries=6)
        self._wal.init_schema(_MCP_DDL, secure_perms=True)
        self._ensure_protocol_version_column()

    def _ensure_protocol_version_column(self) -> None:
        def _migrate(conn: sqlite3.Connection) -> None:
            cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(mcp_sessions)").fetchall()}
            if "protocol_version" not in cols:
                conn.execute(
                    f"ALTER TABLE mcp_sessions ADD COLUMN protocol_version TEXT NOT NULL DEFAULT '{MCP_PROTOCOL_VERSION}'"
                )

        self._wal.write_tx(_migrate)

    def mint(self, tenant_ns: str, *, protocol_version: str = MCP_PROTOCOL_VERSION) -> str:
        sid = f"mcps_{uuid.uuid4().hex[:16]}"
        now = time.time()
        exp = now + self._ttl
        chosen_ver = protocol_version if protocol_version in MCP_SUPPORTED_VERSIONS else MCP_PROTOCOL_VERSION

        def _tx(conn: sqlite3.Connection) -> str:
            prune_expiring_rows(
                conn,
                table="mcp_sessions",
                key_col="session_id",
                exp_col="expires_at",
                now=now,
                max_rows=self._max_sessions,
            )
            conn.execute(
                "INSERT INTO mcp_sessions (session_id, tenant_ns, expires_at, created_at, protocol_version) "
                "VALUES (?, ?, ?, ?, ?)",
                (sid, tenant_ns, exp, now, chosen_ver),
            )
            return sid

        return self._wal.write_tx(_tx)

    def validate_and_touch_with_version(
        self,
        sid: str,
        tenant_ns: str,
        *,
        allow_any_tenant: bool = False,
    ) -> tuple[bool, str]:
        now = time.time()
        new_exp = now + self._ttl

        def _tx(conn: sqlite3.Connection) -> tuple[bool, str]:
            row = conn.execute(
                "SELECT tenant_ns, expires_at, protocol_version FROM mcp_sessions WHERE session_id = ?",
                (sid,),
            ).fetchone()
            if row is None:
                return False, MCP_PROTOCOL_VERSION
            row_tenant, row_exp = str(row[0]), float(row[1])
            row_ver = str(row[2] or MCP_PROTOCOL_VERSION) if len(row) > 2 else MCP_PROTOCOL_VERSION
            if row_exp <= now:
                conn.execute("DELETE FROM mcp_sessions WHERE session_id = ?", (sid,))
                return False, MCP_PROTOCOL_VERSION
            if not allow_any_tenant and row_tenant != tenant_ns:
                return False, MCP_PROTOCOL_VERSION
            conn.execute(
                "UPDATE mcp_sessions SET expires_at = ? WHERE session_id = ?",
                (new_exp, sid),
            )
            return True, row_ver

        return self._wal.write_tx(_tx)

    def validate_and_touch(self, sid: str, tenant_ns: str, *, allow_any_tenant: bool = False) -> bool:
        ok, _ = self.validate_and_touch_with_version(sid, tenant_ns, allow_any_tenant=allow_any_tenant)
        return ok

    def delete(self, sid: str, tenant_ns: str, *, allow_any_tenant: bool = False) -> bool:
        def _tx(conn: sqlite3.Connection) -> bool:
            if allow_any_tenant:
                cur = conn.execute("DELETE FROM mcp_sessions WHERE session_id = ?", (sid,))
            else:
                cur = conn.execute(
                    "DELETE FROM mcp_sessions WHERE session_id = ? AND tenant_ns = ?",
                    (sid, tenant_ns),
                )
            return cur.rowcount > 0

        return self._wal.write_tx(_tx)


_mcp_session_store = MCPSessionStore()


def _mint_session_id(request: Request | None = None, *, protocol_version: str = MCP_PROTOCOL_VERSION) -> str:
    return _mcp_session_store.mint(_resolve_mcp_tenant_ns(request), protocol_version=protocol_version)


def _validate_and_touch_session(sid: str, request: Request | None = None) -> bool:
    return _mcp_session_store.validate_and_touch(
        sid,
        _resolve_mcp_tenant_ns(request),
        allow_any_tenant=is_valid_admin_token(request),
    )


def _validate_and_touch_session_with_version(sid: str, request: Request | None = None) -> tuple[bool, str]:
    return _mcp_session_store.validate_and_touch_with_version(
        sid,
        _resolve_mcp_tenant_ns(request),
        allow_any_tenant=is_valid_admin_token(request),
    )


def _extract_negotiated_protocol_version(payload: Any) -> str:
    items = payload if isinstance(payload, list) else [payload]
    for item in items:
        if isinstance(item, dict) and item.get("method") == "initialize":
            params = item.get("params")
            if isinstance(params, dict):
                client_ver = str(params.get("protocolVersion", MCP_PROTOCOL_VERSION))
                return client_ver if client_ver in MCP_SUPPORTED_VERSIONS else MCP_PROTOCOL_VERSION
    return MCP_PROTOCOL_VERSION


def _delete_session(sid: str, request: Request | None = None) -> bool:
    return _mcp_session_store.delete(
        sid,
        _resolve_mcp_tenant_ns(request),
        allow_any_tenant=is_valid_admin_token(request),
    )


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
async def mcp_close_session(request: Request):
    sid = (request.headers.get("mcp-session-id") or "").strip()
    if sid:
        await asyncio.to_thread(_delete_session, sid, request)
    return Response(status_code=204)


@router.post("/mcp", dependencies=[Depends(verify_mcp_request), Depends(enforce_rate_limit)])
async def mcp_http_endpoint(
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
):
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
        # Count remaining (batch_size - 1) requests against rate limit (1 token already charged by dependency)
        if len(payload) > 1:
            enforce_rate_limit_cost(request, len(payload) - 1)

    incoming_sid = (request.headers.get("mcp-session-id") or "").strip()
    is_init = _contains_initialize(payload)
    resp_sid: str | None = None
    negotiated_ver = MCP_PROTOCOL_VERSION

    # Strict MCP multi-worker session lifecycle (SQLite WAL + tenant binding + negotiated protocol_version):
    if is_init:
        negotiated_ver = _extract_negotiated_protocol_version(payload)
        resp_sid = await asyncio.to_thread(_mint_session_id, request, protocol_version=negotiated_ver)
    elif incoming_sid:
        valid, session_ver = await asyncio.to_thread(_validate_and_touch_session_with_version, incoming_sid, request)
        if not valid:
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
        negotiated_ver = session_ver

    headers: dict[str, str] = {"MCP-Protocol-Version": negotiated_ver}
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
