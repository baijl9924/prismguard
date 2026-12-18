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
import base64
import json
import logging
import os
import sqlite3
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.cloak.vault.crypto import derive_vault_subkey
from app.config import DATA_DIR, settings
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
    extract_native_assistant_turn,
    has_minimal_responses_structure,
    preflight_native_responses_stream,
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
_RESP_HISTORY_MAX_MSGS = 32
_RESP_HISTORY_MAX_BYTES = 262_144
_RESP_ENC_PREFIX = "enc:resp1:"
_HistoryStatus = Literal["none", "ok", "missing", "expired", "tenant_mismatch", "decrypt_failed", "empty_history"]


@dataclass(frozen=True)
class _HistoryResolution:
    session_id: str | None
    history: list[dict[str, Any]]
    status: _HistoryStatus
_RESP_DDL = (
    """
    CREATE TABLE IF NOT EXISTS response_sessions (
        response_id TEXT PRIMARY KEY,
        tenant_ns TEXT NOT NULL,
        session_id TEXT NOT NULL,
        expires_at REAL NOT NULL,
        history_blob TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_resp_sess_exp ON response_sessions(expires_at)",
)


def _response_tenant_ns(request: Request) -> str:
    return resolve_scoped_tenant_ns(request, purpose="resp-ip")


def _strip_ephemeral_instructions(
    chat_messages: list[dict[str, Any]],
    provenance: list[tuple[str, int]],
) -> list[dict[str, Any]]:
    """Drop Turn-N top-level `instructions` before persisting history (per OpenAI Responses API spec)."""
    return [
        m
        for idx, m in enumerate(chat_messages)
        if not (idx < len(provenance) and provenance[idx][0] == "instructions")
    ]


def _history_turns(messages: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Keep an assistant's calls, tool results and follow-up together with the user turn."""
    turns: list[list[dict[str, Any]]] = []
    for message in messages:
        if not turns or message.get("role") in {"user", "system", "developer"}:
            turns.append([])
        turns[-1].append(message)
    return turns


def _recent_turns(messages: list[dict[str, Any]], budget: int) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for turn in reversed(_history_turns(messages)):
        if len(turn) > budget:
            break
        if turn[0].get("role") in {"assistant", "tool"} and not turn[0].get("tool_calls"):
            break  # ignore orphaned prefixes in older, tail-sliced rows
        selected[:0] = turn
        budget -= len(turn)
    return selected


def _merge_prior_chat_history(
    prior: list[dict[str, Any]],
    current: list[dict[str, Any]],
    *,
    current_has_instructions: bool = False,
) -> list[dict[str, Any]]:
    if len(current) > _RESP_HISTORY_MAX_MSGS:
        raise ValueError("Current input and instructions exceed the message limit")
    history = _recent_turns(prior, _RESP_HISTORY_MAX_MSGS - len(current))
    split = 1 if current_has_instructions else 0
    # An unfinished call must not precede an unrelated new question.
    if history and history[-1].get("tool_calls") and current[split:] and current[split].get("role") != "tool":
        history = history[:-len(_history_turns(history)[-1])]
    return current[:split] + history + current[split:]


def _history_bytes(messages: list[dict[str, Any]]) -> bytes:
    return json.dumps(messages, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _compact_history_message(message: dict[str, Any], budget: int) -> dict[str, Any]:
    # Never slice serialized function arguments or tool result JSON.
    entry = dict(message)
    marker = '{"_prismguard_truncated":true}'
    if len(_history_bytes([entry])) <= budget:
        return entry
    content = entry.get("content")
    if isinstance(content, str):
        if entry.get("role") == "tool":
            entry["content"] = marker
        else:
            # JSON escaping costs up to six bytes per character.
            entry["content"] = content[:budget // 8] + "\n...[truncated for history budget]"
    elif isinstance(content, list):
        entry["content"] = "[multimodal content truncated for history budget]"
    if entry.get("tool_calls"):
        entry["tool_calls"] = [
            {**call, "function": {**call["function"], "arguments": marker}}
            for call in entry["tool_calls"]
        ]
    return entry


def _truncate_oversized_history(trimmed: list[dict[str, Any]], max_bytes: int) -> list[dict[str, Any]]:
    if not trimmed:
        return []
    turns = _history_turns(trimmed)
    while len(turns) > 1 and len(_history_bytes(trimmed)) > max_bytes:
        trimmed = trimmed[len(turns.pop(0)):]
    if len(_history_bytes(trimmed)) <= max_bytes:
        return trimmed
    budget = max_bytes // len(trimmed)
    return [_compact_history_message(message, budget) for message in trimmed]


def _append_assistant_turn(
    chat_messages: list[dict[str, Any]],
    raw_content: str,
    raw_tool_calls: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    history = list(chat_messages)
    if raw_content or raw_tool_calls:
        asst: dict[str, Any] = {"role": "assistant", "content": raw_content or None}
        if raw_tool_calls:
            asst["tool_calls"] = raw_tool_calls
        history.append(asst)
    return _recent_turns(history, _RESP_HISTORY_MAX_MSGS)


class _ResponseSessionLinkStore:
    """Multi-worker SQLite WAL mapping `response_id -> (tenant_ns, session_id, encrypted cloaked history)`."""

    def __init__(self, db_path: Path | None = None) -> None:
        env_db = os.environ.get("PRISM_RESPONSES_DB_PATH", "").strip()
        self.db_path = db_path or (Path(env_db) if env_db else (DATA_DIR / "prismguard_responses.db"))
        self._wal = SqliteWalStore(self.db_path, timeout_sec=5.0, max_retries=6)
        self._cipher = AESGCM(derive_vault_subkey(settings.session_hmac_secret, "responses_history"))
        try:
            self._wal.init_schema(_RESP_DDL, secure_perms=True)
            self._ensure_history_column()
        except Exception as exc:
            logger.warning("Responses session store init failed (%s): %s", self.db_path, exc)

    def _ensure_history_column(self) -> None:
        def _migrate(conn: sqlite3.Connection) -> None:
            cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(response_sessions)").fetchall()}
            if "history_blob" not in cols:
                conn.execute("ALTER TABLE response_sessions ADD COLUMN history_blob TEXT NOT NULL DEFAULT ''")

        self._wal.write_tx(_migrate)

    def _encrypt_history(self, response_id: str, tenant_ns: str, history: list[dict[str, Any]] | None) -> str:
        if not history:
            return ""
        recent = _recent_turns(history, _RESP_HISTORY_MAX_MSGS)
        if not recent:
            return ""
        raw_bytes = _history_bytes(recent)
        # Compress whole tool turns losslessly inside the authenticated envelope.
        # Bound both the on-disk payload and the decoded working set.
        if _RESP_HISTORY_MAX_BYTES < len(raw_bytes) <= 4 * _RESP_HISTORY_MAX_BYTES and any(
            m.get("tool_calls") or m.get("role") == "tool" for m in recent
        ):
            raw_bytes = b"z1:" + zlib.compress(raw_bytes)
        if len(raw_bytes) > _RESP_HISTORY_MAX_BYTES:
            raw_bytes = _history_bytes(_truncate_oversized_history(recent, _RESP_HISTORY_MAX_BYTES))
            if len(raw_bytes) > _RESP_HISTORY_MAX_BYTES:
                logger.warning(
                    "Responses history metadata for %s exceeded %d bytes after compaction; storing empty history",
                    response_id,
                    _RESP_HISTORY_MAX_BYTES,
                )
                return ""
        nonce = os.urandom(12)
        aad = f"resp-hist:{tenant_ns}:{response_id}".encode("utf-8")
        ct = self._cipher.encrypt(nonce, raw_bytes, aad)
        return _RESP_ENC_PREFIX + base64.b64encode(nonce + ct).decode("ascii")

    def _decrypt_history_with_status(
        self,
        response_id: str,
        tenant_ns: str,
        blob: str | None,
    ) -> tuple[list[dict[str, Any]], _HistoryStatus]:
        if not blob:
            return [], "empty_history"
        if not blob.startswith(_RESP_ENC_PREFIX):
            return [], "decrypt_failed"
        try:
            raw = base64.b64decode(blob[len(_RESP_ENC_PREFIX) :].encode("ascii"))
            if len(raw) < 28:
                return [], "decrypt_failed"
            aad = f"resp-hist:{tenant_ns}:{response_id}".encode("utf-8")
            plain = self._cipher.decrypt(raw[:12], raw[12:], aad)
            if plain.startswith(b"z1:"):
                decoder = zlib.decompressobj()
                plain = decoder.decompress(plain[3:], 4 * _RESP_HISTORY_MAX_BYTES)
                if not decoder.eof or decoder.unused_data:
                    return [], "decrypt_failed"
            parsed = json.loads(plain.decode("utf-8"))
            if isinstance(parsed, list):
                items = [m for m in parsed if isinstance(m, dict)]
                return (items, "ok") if items else ([], "empty_history")
        except Exception:
            return [], "decrypt_failed"
        return [], "decrypt_failed"

    def _decrypt_history(self, response_id: str, tenant_ns: str, blob: str | None) -> list[dict[str, Any]]:
        items, _ = self._decrypt_history_with_status(response_id, tenant_ns, blob)
        return items

    def bind(
        self,
        response_id: str,
        tenant_ns: str,
        session_id: str,
        *,
        history: list[dict[str, Any]] | None = None,
    ) -> None:
        now = time.time()
        exp = now + _RESP_SESSION_TTL_SEC
        hist_blob = self._encrypt_history(response_id, tenant_ns, history)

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
                INSERT INTO response_sessions (response_id, tenant_ns, session_id, expires_at, history_blob)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(response_id) DO UPDATE SET
                    tenant_ns = excluded.tenant_ns,
                    session_id = excluded.session_id,
                    expires_at = excluded.expires_at,
                    history_blob = CASE
                        WHEN excluded.history_blob != '' THEN excluded.history_blob
                        ELSE response_sessions.history_blob
                    END
                """,
                (response_id, tenant_ns, session_id, exp, hist_blob),
            )

        try:
            self._wal.write_tx(_tx)
        except Exception as exc:
            logger.warning("Responses session bind failed (%s): %s", response_id, exc)

    def resolve_with_history_status(self, response_id: str, tenant_ns: str) -> _HistoryResolution:
        now = time.time()

        def _query(conn: sqlite3.Connection) -> tuple[str | None, str, _HistoryStatus]:
            row = conn.execute(
                "SELECT tenant_ns, session_id, expires_at, history_blob FROM response_sessions WHERE response_id = ?",
                (response_id,),
            ).fetchone()
            if row is None:
                return None, "", "missing"
            if float(row[2]) <= now:
                return None, "", "expired"
            if str(row[0]) != tenant_ns:
                return None, "", "tenant_mismatch"
            return str(row[1]), str(row[3] or ""), "ok"

        try:
            sid, blob, q_status = self._wal.read(_query)
            if sid is None:
                return _HistoryResolution(session_id=None, history=[], status=q_status)
            hist, h_status = self._decrypt_history_with_status(response_id, tenant_ns, blob)
            return _HistoryResolution(session_id=sid, history=hist, status=h_status)
        except Exception as exc:
            logger.warning("Responses session resolve failed (%s): %s", response_id, exc)
            return _HistoryResolution(session_id=None, history=[], status="decrypt_failed")

    def resolve_with_history(self, response_id: str, tenant_ns: str) -> tuple[str | None, list[dict[str, Any]]]:
        res = self.resolve_with_history_status(response_id, tenant_ns)
        return res.session_id, res.history

    def resolve(self, response_id: str, tenant_ns: str) -> str | None:
        sid, _ = self.resolve_with_history(response_id, tenant_ns)
        return sid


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
    persistable_base_history: list[dict[str, Any]],
) -> JSONResponse | None:
    native_payload = _rebuild_native_responses_payload(
        body, outcome.forward_messages, provenance, outcome.schema_overrides, upstream_model_id
    )
    native_payload["stream"] = False
    client = rt.upstream.get_async_client()
    base_url = outcome.policy.upstream_base_url.rstrip("/")
    hdrs = rt.upstream.build_headers(base_url, outcome.session_id)
    try:
        r_up = await client.post(f"{base_url}/responses", json=native_payload, headers=hdrs)
    except httpx.TimeoutException:
        return build_responses_upstream_error_json(
            status_code=504,
            base_headers=outcome.headers,
            request_id=outcome.inspect_result.request_id,
            code="upstream_timeout",
            message="Upstream Responses API timed out (not retried to prevent duplicate billing)",
        )
    except Exception as exc:
        return build_responses_upstream_error_json(
            status_code=502,
            base_headers=outcome.headers,
            request_id=outcome.inspect_result.request_id,
            code="upstream_network_error",
            message=f"Upstream Responses API transport error: {type(exc).__name__}",
        )

    if r_up.status_code == 200:
        try:
            raw_resp = r_up.json()
            if not has_minimal_responses_structure(raw_resp):
                raise ValueError("Upstream Responses API JSON missing required response fields")
        except Exception:
            return build_responses_upstream_error_json(
                status_code=502,
                base_headers=outcome.headers,
                request_id=outcome.inspect_result.request_id,
                code="invalid_upstream_json",
                message="Upstream Responses API returned invalid or empty JSON (not retried to prevent duplicate billing)",
            )
        up_resp_id = str(raw_resp.get("id") or response_id)
        # Persist cloaked conversational history BEFORE restoration so a later fallback turn never loses context!
        raw_asst_txt, raw_asst_tcs = extract_native_assistant_turn(raw_resp)
        updated_hist = _append_assistant_turn(persistable_base_history, raw_asst_txt, raw_asst_tcs)
        await asyncio.to_thread(
            _resp_session_links.bind, up_resp_id, tenant_ns, outcome.session_id, history=updated_hist
        )
        if up_resp_id != response_id:
            await asyncio.to_thread(
                _resp_session_links.bind, response_id, tenant_ns, outcome.session_id, history=updated_hist
            )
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
    persistable_base_history: list[dict[str, Any]],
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
    except httpx.TimeoutException:
        return build_responses_upstream_error_json(
            status_code=504,
            base_headers=outcome.headers,
            request_id=outcome.inspect_result.request_id,
            code="upstream_timeout",
            message="Upstream Responses API stream timed out (not retried to prevent duplicate billing)",
        )
    except Exception as exc:
        return build_responses_upstream_error_json(
            status_code=502,
            base_headers=outcome.headers,
            request_id=outcome.inspect_result.request_id,
            code="upstream_network_error",
            message=f"Upstream Responses API stream error: {type(exc).__name__}",
        )

    if r_up.status_code == 200:
        err_code, err_msg, first_ev, line_iter = await preflight_native_responses_stream(r_up)
        if err_code is not None:
            try:
                await native_cm.__aexit__(None, None, None)
            except Exception:
                pass
            return build_responses_upstream_error_json(
                status_code=502,
                base_headers=outcome.headers,
                request_id=outcome.inspect_result.request_id,
                code=err_code,
                message=err_msg or "Upstream Responses API returned invalid SSE stream",
            )

        async def _bind_upstream_resp(
            up_resp_id: str, raw_txt: str, raw_tcs: list[dict[str, Any]]
        ) -> None:
            updated_hist = _append_assistant_turn(persistable_base_history, raw_txt, raw_tcs)
            await asyncio.to_thread(
                _resp_session_links.bind, up_resp_id, tenant_ns, outcome.session_id, history=updated_hist
            )
            if up_resp_id != response_id:
                await asyncio.to_thread(
                    _resp_session_links.bind, response_id, tenant_ns, outcome.session_id, history=updated_hist
                )

        return StreamingResponse(
            stream_native_responses_sse(
                request=request,
                outcome=outcome,
                r_up=r_up,
                native_cm=native_cm,
                response_id=response_id,
                bind_response_fn=_bind_upstream_resp,
                prefetched_event=first_ev,
                line_iter=line_iter,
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

    if len(unified_messages) > _RESP_HISTORY_MAX_MSGS:
        return JSONResponse(status_code=400, content={"error": {
            "type": "invalid_request_error", "code": "current_turn_too_large",
            "message": f"Input and instructions may contain at most {_RESP_HISTORY_MAX_MSGS} messages",
        }})

    # Link `previous_response_id` to its tenant-scoped Vault session_id AND encrypted cloaked multi-turn history!
    tenant_ns = _response_tenant_ns(request)
    if prev_resp_id:
        hist_res = await asyncio.to_thread(
            _resp_session_links.resolve_with_history_status, prev_resp_id, tenant_ns
        )
    else:
        hist_res = _HistoryResolution(session_id=None, history=[], status="none")
    linked_sid, prior_history = hist_res.session_id, hist_res.history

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

    current_has_instructions = bool(provenance and provenance[0][0] == "instructions")
    current_chat_messages = _translate_responses_messages_to_chat(outcome.forward_messages)
    persistable_current_msgs = _strip_ephemeral_instructions(current_chat_messages, provenance)
    persistable_base_history = _merge_prior_chat_history(
        prior_history, persistable_current_msgs, current_has_instructions=False
    )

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
                persistable_base_history=persistable_base_history,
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
                persistable_base_history=persistable_base_history,
            )
        )
        if native_resp is not None:
            return native_resp

    # Chat Completions fallback: fail explicitly if `previous_response_id` cannot be reconstructed locally
    if prev_resp_id and hist_res.status != "ok":
        return JSONResponse(
            status_code=400,
            headers=outcome.headers,
            content={
                "error": {
                    "type": "invalid_request_error",
                    "code": f"previous_response_{hist_res.status}",
                    "message": (
                        f"Cannot reconstruct conversation history for previous_response_id '{prev_resp_id}' "
                        f"on Chat Completions fallback (reason: {hist_res.status}). "
                        "Resend full conversation items in `input` or use a native Responses upstream."
                    ),
                    "request_id": outcome.inspect_result.request_id,
                }
            },
        )

    chat_messages = _merge_prior_chat_history(
        prior_history, current_chat_messages, current_has_instructions=current_has_instructions
    )
    if prev_resp_id and persistable_current_msgs and persistable_current_msgs[0].get("role") == "tool":
        history_end = len(chat_messages) - len(persistable_current_msgs)
        pending = chat_messages[history_end - 1].get("tool_calls", []) if history_end else []
        ids = {call.get("id") for call in pending}
        if not ids or persistable_current_msgs[0].get("tool_call_id") not in ids:
            return JSONResponse(status_code=400, headers=outcome.headers, content={"error": {
                "type": "invalid_request_error", "code": "incomplete_tool_turn",
                "message": "Cannot fit the requested tool result and its call in one history window",
            }})
    try:
        chat_extra = build_responses_chat_extra(body, outcome.schema_overrides)
    except ValueError as exc:
        return JSONResponse(
            status_code=400,
            headers=outcome.headers,
            content={
                "error": {
                    "type": "invalid_request_error",
                    "code": "unsupported_fallback_constraint",
                    "message": str(exc),
                    "request_id": outcome.inspect_result.request_id,
                }
            },
        )

    async def _save_turn_history(raw_content: str, raw_tool_calls: list[dict[str, Any]]) -> None:
        # Persist ONLY conversational turns (never Turn N's ephemeral top-level `instructions`)
        updated_hist = _append_assistant_turn(persistable_base_history, raw_content, raw_tool_calls)
        await asyncio.to_thread(
            _resp_session_links.bind,
            response_id,
            tenant_ns,
            outcome.session_id,
            history=updated_hist,
        )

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
                save_history_fn=_save_turn_history,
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
        save_history_fn=_save_turn_history,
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
