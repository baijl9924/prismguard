"""OpenAI Responses API Proxy Route (`POST /v1/responses` — OpenAI SDK v2, Codex CLI & Agents SDK).

Supports:
- `input` as plain string OR structured item array (`message`, `input_text`, `input_image`, `input_file`,
  `function_call`, `function_call_output`)
- `instructions`, `tools`, `tool_choice`, `previous_response_id` (linked to tenant-scoped SQLite WAL Vault session!)
- `stream: true | false` with authentic OpenAI Responses SSE event lifecycle:
  `response.created`, `response.in_progress`, `response.output_item.added`, `response.content_part.added`,
  `response.output_text.delta`, `response.output_text.done`, `response.content_part.done`,
  `response.function_call_arguments.delta`, `response.function_call_arguments.done`,
  `response.output_item.done`, `response.completed`
- Direct upstream `/v1/responses` passthrough with transparent fallback to `/v1/chat/completions` / local Mock SSE
  when upstream providers do not implement `/v1/responses` (HTTP 404/405/501)
"""

from __future__ import annotations

import asyncio
import logging
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.config import DATA_DIR
from app.infra.sqlite_wal import SqliteWalStore, prune_expiring_rows
from app.proxy.codecs import OPENAI_RESPONSES_CODEC
from app.proxy.gateway import BlockedOutcome, IngressRequest, ProceedOutcome, is_method_monkeypatched
from app.routes.proxy_helpers import (
    _safe_float,
    _safe_int,
    resolve_scoped_tenant_ns,
    resolve_upstream_model,
)
from app.routes.responses_helpers import (
    _build_response_shell,
    _normalize_responses_input_to_messages,
    _rebuild_native_responses_payload,
    _restore_responses_object,
    _translate_responses_messages_to_chat,
    _translate_responses_tools_to_chat,
    build_responses_chat_extra,
    build_responses_upstream_error_json,
    complete_translated_responses,
    stream_native_responses_sse,
    stream_translated_responses_sse,
)
from app.routes.security import (
    enforce_rate_limit,
    verify_client_auth,
)
from app.runtime import GatewayRuntime, require_runtime

logger = logging.getLogger("prismguard.responses_proxy")

router = APIRouter()

_RESP_SESSION_TTL_SEC = 7200.0
_RESP_SESSION_MAX_ROWS = 4096
_RESP_DDL = (
    """
    CREATE TABLE IF NOT EXISTS response_sessions (
        response_id TEXT PRIMARY KEY,
        tenant_ns TEXT NOT NULL,
        session_id TEXT NOT NULL,
        expires_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_resp_sess_exp ON response_sessions(expires_at)",
)


def _response_tenant_ns(request: Request) -> str:
    return resolve_scoped_tenant_ns(request, purpose="resp-ip")


class _ResponseSessionLinkStore:
    """Multi-worker SQLite WAL mapping `response_id -> (tenant_ns, session_id)` for `previous_response_id`."""

    def __init__(self, db_path: Path | None = None) -> None:
        env_db = os.environ.get("PRISM_RESPONSES_DB_PATH", "").strip()
        self.db_path = db_path or (Path(env_db) if env_db else (DATA_DIR / "prismguard_responses.db"))
        self._wal = SqliteWalStore(self.db_path, timeout_sec=5.0, max_retries=6)
        try:
            self._wal.init_schema(_RESP_DDL, secure_perms=True)
        except Exception as exc:
            logger.warning("Responses session store init failed (%s): %s", self.db_path, exc)

    def bind(self, response_id: str, tenant_ns: str, session_id: str) -> None:
        now = time.time()
        exp = now + _RESP_SESSION_TTL_SEC

        def _tx(conn: sqlite3.Connection) -> None:
            prune_expiring_rows(
                conn,
                table="response_sessions",
                key_col="response_id",
                exp_col="expires_at",
                now=now,
                max_rows=_RESP_SESSION_MAX_ROWS,
            )
            conn.execute(
                """
                INSERT INTO response_sessions (response_id, tenant_ns, session_id, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(response_id) DO UPDATE SET
                    tenant_ns = excluded.tenant_ns,
                    session_id = excluded.session_id,
                    expires_at = excluded.expires_at
                """,
                (response_id, tenant_ns, session_id, exp),
            )

        try:
            self._wal.write_tx(_tx)
        except Exception as exc:
            logger.warning("Responses session bind failed (%s): %s", response_id, exc)

    def resolve(self, response_id: str, tenant_ns: str) -> str | None:
        now = time.time()

        def _query(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                "SELECT tenant_ns, session_id, expires_at FROM response_sessions WHERE response_id = ?",
                (response_id,),
            ).fetchone()
            if row is None or float(row[2]) <= now or str(row[0]) != tenant_ns:
                return None
            return str(row[1])

        try:
            return self._wal.read(_query)
        except Exception as exc:
            logger.warning("Responses session resolve failed (%s): %s", response_id, exc)
            return None


_resp_session_links = _ResponseSessionLinkStore()


async def _try_native_responses_nonstream(
    *,
    rt: GatewayRuntime,
    outcome: ProceedOutcome,
    body: dict[str, Any],
    provenance: list[tuple[str, int]],
    upstream_model_id: str,
    response_id: str,
    tenant_ns: str,
) -> JSONResponse | None:
    native_payload = _rebuild_native_responses_payload(
        body, outcome.forward_messages, provenance, outcome.schema_overrides, upstream_model_id
    )
    native_payload["stream"] = False
    try:
        client = rt.upstream.get_async_client()
        base_url = outcome.policy.upstream_base_url.rstrip("/")
        hdrs = rt.upstream.build_headers(base_url, outcome.session_id)
        r_up = await client.post(f"{base_url}/responses", json=native_payload, headers=hdrs)
        if r_up.status_code == 200:
            raw_resp = r_up.json()
            up_resp_id = str(raw_resp.get("id") or response_id)
            await asyncio.to_thread(_resp_session_links.bind, up_resp_id, tenant_ns, outcome.session_id)
            async with outcome.egress.open() as egress:
                restored_obj, total_restores = _restore_responses_object(raw_resp, egress.vault)
                egress.add_restores(total_restores)
            return JSONResponse(headers=outcome.headers, content=restored_obj)
        if r_up.status_code not in {404, 405, 501}:
            return build_responses_upstream_error_json(
                status_code=r_up.status_code,
                base_headers=outcome.headers,
                request_id=outcome.inspect_result.request_id,
                code=f"http_{r_up.status_code}",
                message=f"Upstream Responses API HTTP {r_up.status_code}",
            )
    except Exception:
        # Fall through cleanly to translated /v1/chat/completions
        pass
    return None


async def _try_native_responses_stream(
    *,
    rt: GatewayRuntime,
    request: Request,
    outcome: ProceedOutcome,
    body: dict[str, Any],
    provenance: list[tuple[str, int]],
    upstream_model_id: str,
    response_id: str,
    tenant_ns: str,
) -> StreamingResponse | JSONResponse | None:
    native_payload = _rebuild_native_responses_payload(
        body, outcome.forward_messages, provenance, outcome.schema_overrides, upstream_model_id
    )
    native_payload["stream"] = True
    client = rt.upstream.get_async_client()
    base_url = outcome.policy.upstream_base_url.rstrip("/")
    hdrs = rt.upstream.build_headers(base_url, outcome.session_id)
    try:
        native_cm = client.stream("POST", f"{base_url}/responses", json=native_payload, headers=hdrs)
        r_up = await native_cm.__aenter__()
    except Exception:
        return None

    if r_up.status_code == 200:
        async def _bind_upstream_resp(up_resp_id: str) -> None:
            await asyncio.to_thread(_resp_session_links.bind, up_resp_id, tenant_ns, outcome.session_id)

        return StreamingResponse(
            stream_native_responses_sse(
                request=request,
                outcome=outcome,
                r_up=r_up,
                native_cm=native_cm,
                response_id=response_id,
                bind_response_fn=_bind_upstream_resp,
            ),
            media_type="text/event-stream",
            headers=outcome.headers,
        )

    status_code = r_up.status_code
    try:
        await native_cm.__aexit__(None, None, None)
    except Exception:
        pass
    if status_code not in {404, 405, 501}:
        return build_responses_upstream_error_json(
            status_code=status_code,
            base_headers=outcome.headers,
            request_id=outcome.inspect_result.request_id,
            code=f"http_{status_code}",
            message=f"Upstream Responses API HTTP {status_code}",
        )
    return None


@router.post(
    "/v1/responses",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def openai_responses_proxy(
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
):
    """Inspected & Conformal-Cloaked OpenAI Responses API Proxy (`POST /v1/responses`)."""
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("JSON body must be an object")
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"error": {"type": "invalid_request_error", "message": f"Invalid JSON: {exc}"}},
        )

    raw_input = body.get("input")
    if raw_input is None or (not isinstance(raw_input, (str, list))):
        return JSONResponse(
            status_code=400,
            content={"error": {"type": "invalid_request_error", "message": "'input' must be a string or array of items"}},
        )

    instructions = body.get("instructions") if isinstance(body.get("instructions"), str) else None
    stream = bool(body.get("stream", False))
    prev_resp_id = str(body.get("previous_response_id") or "").strip() or None
    temperature = _safe_float(body.get("temperature"), 0.2) if body.get("temperature") is not None else None
    max_tokens = (
        _safe_int(body.get("max_output_tokens"), 4096)
        if body.get("max_output_tokens") is not None
        else (_safe_int(body.get("max_tokens"), 4096) if body.get("max_tokens") is not None else None)
    )

    unified_messages, provenance = _normalize_responses_input_to_messages(raw_input, instructions)

    # Link `previous_response_id` to its tenant-scoped Vault session_id so multi-turn scale factor k stays locked!
    tenant_ns = _response_tenant_ns(request)
    linked_sid = (
        await asyncio.to_thread(_resp_session_links.resolve, prev_resp_id, tenant_ns)
        if prev_resp_id
        else None
    )

    outcome = await rt.gateway.admit(
        IngressRequest(
            request=request,
            raw_body=body,
            unified_messages=unified_messages,
            linked_session_id=linked_sid,
            upstream_mode_label_fn=lambda eff: f"responses:{eff}",
        ),
        OPENAI_RESPONSES_CODEC,
    )
    if isinstance(outcome, BlockedOutcome):
        return OPENAI_RESPONSES_CODEC.format_block_response(outcome)

    pol = outcome.policy
    model = str(body.get("model") or pol.upstream_model)
    response_id = f"resp_{outcome.inspect_result.request_id}"

    # Bind response_id -> session_id for follow-up `previous_response_id` turns!
    await asyncio.to_thread(_resp_session_links.bind, response_id, tenant_ns, outcome.session_id)

    created_ts = int(time.time())
    upstream_model_id = resolve_upstream_model(model, pol.upstream_model)

    # Try native upstream POST /v1/responses when in live mode (and not monkey-patched),
    # transparently falling back to translated /v1/chat/completions on HTTP 404/405/501!
    can_try_native_responses = (
        outcome.effective_upstream == "live"
        and not is_method_monkeypatched(rt.upstream, "complete_chat")
        and not is_method_monkeypatched(rt.upstream, "stream_chat_deltas")
    )
    if can_try_native_responses:
        native_resp = (
            await _try_native_responses_stream(
                rt=rt,
                request=request,
                outcome=outcome,
                body=body,
                provenance=provenance,
                upstream_model_id=upstream_model_id,
                response_id=response_id,
                tenant_ns=tenant_ns,
            )
            if stream
            else await _try_native_responses_nonstream(
                rt=rt,
                outcome=outcome,
                body=body,
                provenance=provenance,
                upstream_model_id=upstream_model_id,
                response_id=response_id,
                tenant_ns=tenant_ns,
            )
        )
        if native_resp is not None:
            return native_resp

    chat_messages = _translate_responses_messages_to_chat(outcome.forward_messages)
    chat_extra = build_responses_chat_extra(body, outcome.schema_overrides)

    if stream:
        return StreamingResponse(
            stream_translated_responses_sse(
                rt=rt,
                request=request,
                outcome=outcome,
                chat_messages=chat_messages,
                upstream_model_id=upstream_model_id,
                model=model,
                response_id=response_id,
                created_ts=created_ts,
                prev_resp_id=prev_resp_id,
                temperature=temperature,
                max_tokens=max_tokens,
                chat_extra=chat_extra,
            ),
            media_type="text/event-stream",
            headers=outcome.headers,
        )

    return await complete_translated_responses(
        rt=rt,
        outcome=outcome,
        chat_messages=chat_messages,
        upstream_model_id=upstream_model_id,
        model=model,
        response_id=response_id,
        created_ts=created_ts,
        prev_resp_id=prev_resp_id,
        temperature=temperature,
        max_tokens=max_tokens,
        chat_extra=chat_extra,
    )


__all__ = [
    "_ResponseSessionLinkStore",
    "_build_response_shell",
    "_normalize_responses_input_to_messages",
    "_rebuild_native_responses_payload",
    "_resp_session_links",
    "_response_tenant_ns",
    "_restore_responses_object",
    "_translate_responses_messages_to_chat",
    "_translate_responses_tools_to_chat",
    "openai_responses_proxy",
    "router",
]
