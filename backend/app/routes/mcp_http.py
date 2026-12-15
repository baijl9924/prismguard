"""Native MCP Streamable HTTP Endpoint Routes (/mcp GET / POST / DELETE — MCP 2025-03-26, V4.0 Multi-Worker SQLite WAL)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse

from app.config import APP_VERSION, DATA_DIR, settings
from app.mcp_server import MCP_PROTOCOL_VERSION, MCP_RESOURCES, MCP_TOOLS, _jsonrpc_error
from app.routes.proxy_helpers import resolve_tenant_id
from app.routes.security import (
    enforce_rate_limit,
    enforce_rate_limit_cost,
    get_client_ip,
    is_loopback_client,
    is_valid_admin_token,
    verify_mcp_request,
)

router = APIRouter()

MCP_SESSION_TTL_SECONDS = 3600.0
MCP_MAX_SESSIONS = 4096
MCP_MAX_BATCH_SIZE = 20


def _is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _resolve_mcp_tenant_ns(request: Request | None) -> str:
    """Bind each MCP HTTP session to its tenant namespace (preventing cross-tenant hijack & DELETE)."""
    if request is None:
        return "local"
    tenant_id, _ = resolve_tenant_id(request)
    if tenant_id:
        return tenant_id
    if is_loopback_client(request):
        return "loopback"
    client_ip = get_client_ip(request)
    tag = hmac.new(
        settings.session_hmac_secret,
        f"mcp-ip:{client_ip}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]
    return f"ip_{tag}"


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
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self, *, isolation_level: str | None = "") -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=isolation_level)
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        for attempt in range(6):
            backoff: float | None = None
            with self._lock:
                try:
                    with closing(self._connect()) as conn:
                        cur_jm = conn.execute("PRAGMA journal_mode;").fetchone()
                        if not cur_jm or str(cur_jm[0]).lower() != "wal":
                            conn.execute("PRAGMA journal_mode=WAL;")
                        conn.execute("PRAGMA synchronous=NORMAL;")
                        conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS mcp_sessions (
                                session_id TEXT PRIMARY KEY,
                                tenant_ns TEXT NOT NULL,
                                expires_at REAL NOT NULL,
                                created_at REAL NOT NULL
                            )
                            """
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS idx_mcp_sessions_expires ON mcp_sessions(expires_at)"
                        )
                        conn.commit()
                    break
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < 5:
                        backoff = min(0.3, 0.02 * (1.6 ** attempt)) + (secrets.randbelow(15) / 1000.0)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    def mint(self, tenant_ns: str) -> str:
        sid = f"mcps_{uuid.uuid4().hex[:16]}"
        now = time.time()
        exp = now + self._ttl
        for attempt in range(6):
            backoff: float | None = None
            with self._lock:
                try:
                    with closing(self._connect(isolation_level=None)) as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            conn.execute("DELETE FROM mcp_sessions WHERE expires_at <= ?", (now,))
                            cnt_row = conn.execute("SELECT COUNT(*) FROM mcp_sessions").fetchone()
                            if cnt_row is not None and int(cnt_row[0]) >= self._max_sessions:
                                keep = max(1, self._max_sessions - 1)
                                conn.execute(
                                    """
                                    DELETE FROM mcp_sessions
                                    WHERE session_id NOT IN (
                                        SELECT session_id FROM mcp_sessions
                                        ORDER BY expires_at DESC
                                        LIMIT ?
                                    )
                                    """,
                                    (keep,),
                                )
                            conn.execute(
                                "INSERT INTO mcp_sessions (session_id, tenant_ns, expires_at, created_at) VALUES (?, ?, ?, ?)",
                                (sid, tenant_ns, exp, now),
                            )
                            conn.execute("COMMIT")
                            return sid
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < 5:
                        backoff = min(0.3, 0.02 * (1.6 ** attempt)) + (secrets.randbelow(15) / 1000.0)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)
        return sid

    def validate_and_touch(self, sid: str, tenant_ns: str, *, allow_any_tenant: bool = False) -> bool:
        now = time.time()
        new_exp = now + self._ttl
        for attempt in range(6):
            backoff: float | None = None
            with self._lock:
                try:
                    with closing(self._connect(isolation_level=None)) as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            row = conn.execute(
                                "SELECT tenant_ns, expires_at FROM mcp_sessions WHERE session_id = ?",
                                (sid,),
                            ).fetchone()
                            if row is None:
                                conn.execute("COMMIT")
                                return False
                            row_tenant, row_exp = str(row[0]), float(row[1])
                            if row_exp <= now:
                                conn.execute("DELETE FROM mcp_sessions WHERE session_id = ?", (sid,))
                                conn.execute("COMMIT")
                                return False
                            if not allow_any_tenant and row_tenant != tenant_ns:
                                conn.execute("COMMIT")
                                return False
                            conn.execute(
                                "UPDATE mcp_sessions SET expires_at = ? WHERE session_id = ?",
                                (new_exp, sid),
                            )
                            conn.execute("COMMIT")
                            return True
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < 5:
                        backoff = min(0.3, 0.02 * (1.6 ** attempt)) + (secrets.randbelow(15) / 1000.0)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)
        return False

    def delete(self, sid: str, tenant_ns: str, *, allow_any_tenant: bool = False) -> bool:
        for attempt in range(6):
            backoff: float | None = None
            with self._lock:
                try:
                    with closing(self._connect(isolation_level=None)) as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            if allow_any_tenant:
                                cur = conn.execute("DELETE FROM mcp_sessions WHERE session_id = ?", (sid,))
                            else:
                                cur = conn.execute(
                                    "DELETE FROM mcp_sessions WHERE session_id = ? AND tenant_ns = ?",
                                    (sid, tenant_ns),
                                )
                            conn.execute("COMMIT")
                            return cur.rowcount > 0
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < 5:
                        backoff = min(0.3, 0.02 * (1.6 ** attempt)) + (secrets.randbelow(15) / 1000.0)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)
        return False


_mcp_session_store = MCPSessionStore()


def _mint_session_id(request: Request | None = None) -> str:
    return _mcp_session_store.mint(_resolve_mcp_tenant_ns(request))


def _validate_and_touch_session(sid: str, request: Request | None = None) -> bool:
    return _mcp_session_store.validate_and_touch(
        sid,
        _resolve_mcp_tenant_ns(request),
        allow_any_tenant=is_valid_admin_token(request),
    )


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
        # Count remaining (batch_size - 1) requests against rate limit (1 token already charged by dependency)
        if len(payload) > 1:
            enforce_rate_limit_cost(request, len(payload) - 1)

    incoming_sid = (request.headers.get("mcp-session-id") or "").strip()
    is_init = _contains_initialize(payload)
    resp_sid: str | None = None

    # Strict MCP 2025-03-26 multi-worker session lifecycle (SQLite WAL + tenant binding):
    if is_init:
        resp_sid = await asyncio.to_thread(_mint_session_id, request)
    elif incoming_sid:
        valid = await asyncio.to_thread(_validate_and_touch_session, incoming_sid, request)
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
