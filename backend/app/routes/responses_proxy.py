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
import json
import logging
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.cloak.vault import SessionVault
from app.config import DATA_DIR
from app.infra.sqlite_wal import SqliteWalStore, prune_expiring_rows
from app.proxy.codecs import OPENAI_RESPONSES_CODEC
from app.proxy.gateway import BlockedOutcome, IngressRequest, is_method_monkeypatched
from app.proxy.upstream import UpstreamStreamError
from app.routes.proxy_helpers import (
    ToolCallStreamRestorerAdapter,
    _safe_float,
    _safe_int,
    _sse_event,
    make_tool_call_restorer,
    resolve_scoped_tenant_ns,
    resolve_upstream_model,
    restore_text_with_vault,
    restore_tool_arguments,
    restore_tool_name,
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


def _normalize_responses_input_to_messages(
    raw_input: Any,
    instructions: str | None,
) -> tuple[list[dict[str, Any]], list[tuple[str, int]]]:
    """Convert Responses API `instructions` + `input` into unified messages for inspection/cloaking.

    Returns `(messages, provenance)` where `provenance` helps reconstruct native Responses API `input`
    items when forwarding to native `/v1/responses` upstream.
    """
    messages: list[dict[str, Any]] = []
    provenance: list[tuple[str, int]] = []  # ("instructions" | "input_str" | "input_item", index)

    if isinstance(instructions, str) and instructions.strip():
        messages.append({"role": "system", "content": instructions})
        provenance.append(("instructions", -1))

    if isinstance(raw_input, str):
        messages.append({"role": "user", "content": raw_input})
        provenance.append(("input_str", 0))
        return messages, provenance

    if isinstance(raw_input, list):
        for idx, item in enumerate(raw_input):
            if isinstance(item, str):
                messages.append({"role": "user", "content": item})
                provenance.append(("input_item_str", idx))
            elif isinstance(item, dict):
                itype = str(item.get("type") or "").strip().lower()
                if itype == "function_call_output":
                    out_val = item.get("output", "")
                    out_text = out_val if isinstance(out_val, str) else json.dumps(out_val, ensure_ascii=False)
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": str(item.get("call_id") or f"call_{idx}"),
                            "content": out_text,
                        }
                    )
                    provenance.append(("function_call_output", idx))
                elif itype == "function_call":
                    args = item.get("arguments", "{}")
                    args_str = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
                    messages.append(
                        {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": str(item.get("call_id") or item.get("id") or f"call_{idx}"),
                                    "type": "function",
                                    "function": {
                                        "name": str(item.get("name") or ""),
                                        "arguments": args_str,
                                    },
                                }
                            ],
                        }
                    )
                    provenance.append(("function_call", idx))
                elif itype in {"input_text", "input_image", "input_file", "input_audio", "text", "image_url", "file"}:
                    messages.append({"role": "user", "content": [item]})
                    provenance.append(("input_part", idx))
                else:
                    # Standard Responses message item `{"type": "message", "role": "user", "content": ...}`
                    role = str(item.get("role") or "user")
                    if role == "developer":
                        role = "system"
                    messages.append({"role": role, "content": item.get("content", "")})
                    provenance.append(("message_item", idx))
    return messages, provenance


def _translate_responses_tools_to_chat(raw_tools: Any) -> list[dict[str, Any]] | None:
    """Translate Responses API flat function tools into OpenAI Chat Completions `tools[]` format."""
    if not isinstance(raw_tools, list) or not raw_tools:
        return None
    out: list[dict[str, Any]] = []
    for t in raw_tools:
        if not isinstance(t, dict):
            continue
        if t.get("type") == "function" and isinstance(t.get("function"), dict):
            out.append(t)
        elif t.get("type") == "function" and isinstance(t.get("name"), str):
            fn: dict[str, Any] = {"name": t["name"]}
            if isinstance(t.get("description"), str):
                fn["description"] = t["description"]
            if isinstance(t.get("parameters"), dict):
                fn["parameters"] = t["parameters"]
            out.append({"type": "function", "function": fn})
    return out or None


def _translate_responses_messages_to_chat(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert normalized Responses API messages (`input_text`/`input_image`/`input_file`) into Chat Completions format."""
    chat_msgs: list[dict[str, Any]] = []
    for m in messages:
        m2 = dict(m)
        content = m2.get("content")
        if isinstance(content, list):
            new_parts: list[Any] = []
            for p in content:
                if isinstance(p, dict):
                    pt = p.get("type")
                    if pt in {"input_text", "output_text"}:
                        new_parts.append({"type": "text", "text": str(p.get("text", ""))})
                    elif pt == "input_image":
                        url = p.get("image_url")
                        if isinstance(url, str):
                            new_parts.append({"type": "image_url", "image_url": {"url": url}})
                        elif isinstance(url, dict):
                            new_parts.append({"type": "image_url", "image_url": url})
                    elif pt == "input_file":
                        f_obj = {k: v for k, v in p.items() if k != "type"}
                        new_parts.append({"type": "file", "file": f_obj})
                    else:
                        new_parts.append(p)
                else:
                    new_parts.append(p)
            # Collapse text-only lists to plain string for broader Chat Completions compatibility
            if new_parts and all(isinstance(x, dict) and x.get("type") == "text" for x in new_parts):
                m2["content"] = "\n".join(str(x.get("text", "")) for x in new_parts)
            else:
                m2["content"] = new_parts
        chat_msgs.append(m2)
    return chat_msgs


def _rebuild_native_responses_payload(
    orig_body: dict[str, Any],
    cloaked_messages: list[dict[str, Any]],
    provenance: list[tuple[str, int]],
    schema_overrides: dict[str, Any],
    upstream_model_id: str,
) -> dict[str, Any]:
    """Reconstruct a cloaked native OpenAI `/v1/responses` JSON payload."""
    payload = dict(orig_body)
    payload["model"] = upstream_model_id

    raw_input = orig_body.get("input")
    rebuilt_items: list[Any] = list(raw_input) if isinstance(raw_input, list) else []
    new_instructions = orig_body.get("instructions")

    for msg, (kind, idx) in zip(cloaked_messages, provenance):
        if kind == "instructions":
            new_instructions = msg.get("content")
        elif kind == "input_str":
            payload["input"] = msg.get("content", "")
        elif kind == "input_item_str" and 0 <= idx < len(rebuilt_items):
            rebuilt_items[idx] = msg.get("content", "")
        elif kind == "function_call_output" and 0 <= idx < len(rebuilt_items):
            it = dict(rebuilt_items[idx])
            it["output"] = msg.get("content", "")
            rebuilt_items[idx] = it
        elif kind == "function_call" and 0 <= idx < len(rebuilt_items):
            it = dict(rebuilt_items[idx])
            tcs = msg.get("tool_calls") or []
            if tcs and isinstance(tcs[0], dict):
                fn = tcs[0].get("function") or {}
                if fn.get("name"):
                    it["name"] = fn["name"]
                if fn.get("arguments") is not None:
                    it["arguments"] = fn["arguments"]
            rebuilt_items[idx] = it
        elif kind == "input_part" and 0 <= idx < len(rebuilt_items):
            c = msg.get("content")
            if isinstance(c, list) and c:
                rebuilt_items[idx] = c[0]
        elif kind == "message_item" and 0 <= idx < len(rebuilt_items):
            it = dict(rebuilt_items[idx])
            it["content"] = msg.get("content", "")
            rebuilt_items[idx] = it

    if new_instructions is not None:
        payload["instructions"] = new_instructions
    if isinstance(raw_input, list):
        payload["input"] = rebuilt_items

    for k in ("tools", "tool_choice", "metadata", "user"):
        if k in schema_overrides:
            payload[k] = schema_overrides[k]
    return payload


def _restore_responses_object(resp_obj: dict[str, Any], vault: SessionVault | None) -> tuple[dict[str, Any], int]:
    """Restore cloaked entities/numbers inside a non-streaming or `response.completed` OpenAI Responses object."""
    if vault is None or not isinstance(resp_obj, dict):
        return resp_obj, 0
    out = json.loads(json.dumps(resp_obj, ensure_ascii=False))
    total = 0

    output_items = out.get("output")
    collected_texts: list[str] = []
    if isinstance(output_items, list):
        for item in output_items:
            if not isinstance(item, dict):
                continue
            itype = item.get("type")
            if itype == "message" and isinstance(item.get("content"), list):
                for part in item["content"]:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        restored, tr = restore_text_with_vault(part["text"], vault)
                        part["text"] = restored
                        total += len(tr)
                        collected_texts.append(restored)
            elif itype == "function_call":
                if isinstance(item.get("name"), str) and item["name"]:
                    r_name, nm_cnt = restore_tool_name(item["name"], vault)
                    item["name"] = r_name
                    total += nm_cnt
                if isinstance(item.get("arguments"), str) and item["arguments"]:
                    r_args, tr = restore_tool_arguments(item["arguments"], vault)
                    item["arguments"] = r_args
                    total += len(tr)
            elif itype == "reasoning" and isinstance(item.get("summary"), list):
                for s_part in item["summary"]:
                    if isinstance(s_part, dict) and isinstance(s_part.get("text"), str):
                        restored, tr = restore_text_with_vault(s_part["text"], vault)
                        s_part["text"] = restored
                        total += len(tr)

    if isinstance(out.get("output_text"), str):
        if collected_texts:
            out["output_text"] = "".join(collected_texts)
        else:
            r_ot, tr = restore_text_with_vault(out["output_text"], vault)
            out["output_text"] = r_ot
            total += len(tr)
    return out, total


def _build_response_shell(
    *,
    response_id: str,
    created_ts: int,
    model: str,
    status: str,
    output: list[dict[str, Any]],
    output_text: str,
    usage: dict[str, Any] | None = None,
    previous_response_id: str | None = None,
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "id": response_id,
        "object": "response",
        "created_at": created_ts,
        "status": status,
        "model": model,
        "output": output,
        "output_text": output_text,
        "previous_response_id": previous_response_id,
        "error": None,
        "incomplete_details": None,
    }
    if usage is not None:
        obj["usage"] = usage
    return obj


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
    inspect_res = outcome.inspect_result
    base_headers = outcome.headers
    forward_messages = outcome.forward_messages
    schema_overrides = outcome.schema_overrides
    session_id = outcome.session_id
    upstream_hdr = outcome.upstream_override
    eff_upstream = outcome.effective_upstream
    response_id = f"resp_{inspect_res.request_id}"

    # Bind response_id -> session_id for follow-up `previous_response_id` turns!
    await asyncio.to_thread(_resp_session_links.bind, response_id, tenant_ns, session_id)

    created_ts = int(time.time())
    upstream_model_id = resolve_upstream_model(model, pol.upstream_model)
    chat_messages = _translate_responses_messages_to_chat(forward_messages)
    chat_extra: dict[str, Any] = {}
    chat_tools = _translate_responses_tools_to_chat(schema_overrides.get("tools", body.get("tools")))
    if chat_tools is not None:
        chat_extra["tools"] = chat_tools
    if "tool_choice" in schema_overrides:
        chat_extra["tool_choice"] = schema_overrides["tool_choice"]
    elif body.get("tool_choice") is not None:
        chat_extra["tool_choice"] = body["tool_choice"]
    if body.get("top_p") is not None:
        chat_extra["top_p"] = _safe_float(body.get("top_p"), 1.0)
    if "user" in schema_overrides:
        chat_extra["user"] = schema_overrides["user"]
    elif isinstance(body.get("user"), str):
        chat_extra["user"] = body["user"]

    # Try native upstream POST /v1/responses when in live mode (and not monkey-patched),
    # transparently falling back to translated /v1/chat/completions on HTTP 404/405/501!
    can_try_native_responses = (
        eff_upstream == "live"
        and not is_method_monkeypatched(rt.upstream, "complete_chat")
        and not is_method_monkeypatched(rt.upstream, "stream_chat_deltas")
    )

    if can_try_native_responses and not stream:
        native_payload = _rebuild_native_responses_payload(
            body, forward_messages, provenance, schema_overrides, upstream_model_id
        )
        native_payload["stream"] = False
        try:
            client = rt.upstream.get_async_client()
            base_url = pol.upstream_base_url.rstrip("/")
            hdrs = rt.upstream.build_headers(base_url, session_id)
            r_up = await client.post(f"{base_url}/responses", json=native_payload, headers=hdrs)
            if r_up.status_code == 200:
                raw_resp = r_up.json()
                up_resp_id = str(raw_resp.get("id") or response_id)
                await asyncio.to_thread(_resp_session_links.bind, up_resp_id, tenant_ns, session_id)
                async with outcome.egress.open() as egress:
                    restored_obj, total_restores = _restore_responses_object(raw_resp, egress.vault)
                    egress.add_restores(total_restores)
                return JSONResponse(headers=base_headers, content=restored_obj)
            if r_up.status_code not in {404, 405, 501}:
                http_status = r_up.status_code if 400 <= r_up.status_code < 500 else 502
                return JSONResponse(
                    status_code=http_status,
                    headers=base_headers,
                    content={
                        "error": {
                            "type": "prismguard_upstream_error",
                            "code": f"http_{r_up.status_code}",
                            "message": f"Upstream Responses API HTTP {r_up.status_code}",
                            "request_id": inspect_res.request_id,
                        }
                    },
                )
        except Exception:
            # Fall through cleanly to translated /v1/chat/completions
            pass

    if can_try_native_responses and stream:
        native_payload = _rebuild_native_responses_payload(
            body, forward_messages, provenance, schema_overrides, upstream_model_id
        )
        native_payload["stream"] = True
        client = rt.upstream.get_async_client()
        base_url = pol.upstream_base_url.rstrip("/")
        hdrs = rt.upstream.build_headers(base_url, session_id)
        try:
            native_cm = client.stream("POST", f"{base_url}/responses", json=native_payload, headers=hdrs)
            r_up = await native_cm.__aenter__()
        except Exception:
            native_cm = None
            r_up = None

        if r_up is not None and r_up.status_code == 200:
            async def _native_responses_sse_gen() -> AsyncIterator[str]:
                tool_restorers_native: dict[str, ToolCallStreamRestorerAdapter] = {}
                cur_event_name = ""
                data_buf: list[str] = []

                def _item_key(ev_d: dict[str, Any]) -> str:
                    iid = ev_d.get("item_id")
                    if isinstance(iid, str) and iid:
                        return iid
                    return f"idx_{ev_d.get('output_index', 0)}"

                async with outcome.egress.open() as egress:
                    try:
                        async for raw_line in r_up.aiter_lines():
                            if await request.is_disconnected():
                                break
                            if raw_line.startswith("event:"):
                                cur_event_name = raw_line[6:].strip()
                                continue
                            if raw_line.startswith("data:"):
                                data_buf.append(raw_line[5:].strip())
                                continue
                            if raw_line.strip() != "":
                                continue
                            if not data_buf:
                                cur_event_name = ""
                                continue
                            raw_data = "\n".join(data_buf)
                            data_buf = []
                            if raw_data == "[DONE]":
                                yield "data: [DONE]\n\n"
                                cur_event_name = ""
                                continue
                            try:
                                ev_data = json.loads(raw_data)
                            except json.JSONDecodeError:
                                if cur_event_name:
                                    yield f"event: {cur_event_name}\ndata: {raw_data}\n\n"
                                else:
                                    yield f"data: {raw_data}\n\n"
                                cur_event_name = ""
                                continue

                            ev_type = str(ev_data.get("type") or cur_event_name or "")
                            emit_name = cur_event_name or ev_type or "message"
                            cur_event_name = ""

                            if ev_type == "response.output_text.delta" and isinstance(ev_data.get("delta"), str):
                                if egress.is_active and ev_data["delta"]:
                                    out_d = egress.feed_text(ev_data["delta"])
                                    if not out_d:
                                        continue
                                    ev_data["delta"] = out_d
                                yield _sse_event(emit_name, ev_data)
                                continue

                            if ev_type == "response.output_text.done":
                                rem = egress.flush_text()
                                if rem:
                                    yield _sse_event(
                                        "response.output_text.delta",
                                        {
                                            "type": "response.output_text.delta",
                                            "item_id": ev_data.get("item_id", ""),
                                            "output_index": ev_data.get("output_index", 0),
                                            "content_index": ev_data.get("content_index", 0),
                                            "delta": rem,
                                        },
                                    )
                                if egress.vault is not None and isinstance(ev_data.get("text"), str):
                                    r_txt, _ = restore_text_with_vault(ev_data["text"], egress.vault)
                                    ev_data["text"] = r_txt
                                yield _sse_event(emit_name, ev_data)
                                continue

                            if ev_type == "response.output_item.added" and isinstance(ev_data.get("item"), dict):
                                item = dict(ev_data["item"])
                                if item.get("type") == "function_call":
                                    if isinstance(item.get("name"), str):
                                        item["name"] = egress.restore_tool_name(item["name"])
                                    if egress.vault is not None:
                                        ikey = str(item.get("id") or f"idx_{ev_data.get('output_index', 0)}")
                                        tool_restorers_native[ikey] = make_tool_call_restorer(egress.vault)
                                ev_data["item"] = item
                                yield _sse_event(emit_name, ev_data)
                                continue

                            if ev_type == "response.function_call_arguments.delta" and isinstance(ev_data.get("delta"), str):
                                if egress.vault is not None and ev_data["delta"]:
                                    ikey = _item_key(ev_data)
                                    t_rest = tool_restorers_native.get(ikey)
                                    if t_rest is None:
                                        t_rest = make_tool_call_restorer(egress.vault)
                                        tool_restorers_native[ikey] = t_rest
                                    out_arg, cnt = t_rest.feed(ev_data["delta"])
                                    egress.add_restores(cnt)
                                    if not out_arg:
                                        continue
                                    ev_data["delta"] = out_arg
                                yield _sse_event(emit_name, ev_data)
                                continue

                            if ev_type == "response.function_call_arguments.done":
                                ikey = _item_key(ev_data)
                                t_rest = tool_restorers_native.pop(ikey, None)
                                if t_rest is not None:
                                    rem_arg, cnt = t_rest.flush()
                                    egress.add_restores(cnt)
                                    if rem_arg:
                                        yield _sse_event(
                                            "response.function_call_arguments.delta",
                                            {
                                                "type": "response.function_call_arguments.delta",
                                                "item_id": ev_data.get("item_id", ""),
                                                "output_index": ev_data.get("output_index", 0),
                                                "delta": rem_arg,
                                            },
                                        )
                                if egress.vault is not None and isinstance(ev_data.get("arguments"), str):
                                    r_args, _ = restore_tool_arguments(ev_data["arguments"], egress.vault)
                                    ev_data["arguments"] = r_args
                                yield _sse_event(emit_name, ev_data)
                                continue

                            if ev_type == "response.content_part.done" and isinstance(ev_data.get("part"), dict):
                                part = dict(ev_data["part"])
                                if egress.vault is not None and isinstance(part.get("text"), str):
                                    part["text"], _ = restore_text_with_vault(part["text"], egress.vault)
                                ev_data["part"] = part
                                yield _sse_event(emit_name, ev_data)
                                continue

                            if ev_type == "response.output_item.done" and isinstance(ev_data.get("item"), dict):
                                item = dict(ev_data["item"])
                                if item.get("type") == "function_call":
                                    if isinstance(item.get("name"), str):
                                        item["name"], _ = restore_tool_name(item["name"], egress.vault)
                                    if egress.vault is not None and isinstance(item.get("arguments"), str):
                                        item["arguments"], _ = restore_tool_arguments(item["arguments"], egress.vault)
                                elif item.get("type") == "message" and isinstance(item.get("content"), list) and egress.vault is not None:
                                    new_c = []
                                    for cp in item["content"]:
                                        if isinstance(cp, dict) and isinstance(cp.get("text"), str):
                                            cp2 = dict(cp)
                                            cp2["text"], _ = restore_text_with_vault(cp2["text"], egress.vault)
                                            new_c.append(cp2)
                                        else:
                                            new_c.append(cp)
                                    item["content"] = new_c
                                ev_data["item"] = item
                                yield _sse_event(emit_name, ev_data)
                                continue

                            if ev_type == "response.completed" and isinstance(ev_data.get("response"), dict):
                                rem = egress.flush_text()
                                if rem:
                                    yield _sse_event(
                                        "response.output_text.delta",
                                        {
                                            "type": "response.output_text.delta",
                                            "item_id": f"msg_{inspect_res.request_id}",
                                            "output_index": 0,
                                            "content_index": 0,
                                            "delta": rem,
                                        },
                                    )
                                for ikey, t_rest in list(tool_restorers_native.items()):
                                    rem_arg, cnt = t_rest.flush()
                                    egress.add_restores(cnt)
                                    if rem_arg:
                                        yield _sse_event(
                                            "response.function_call_arguments.delta",
                                            {
                                                "type": "response.function_call_arguments.delta",
                                                "item_id": ikey,
                                                "output_index": 0,
                                                "delta": rem_arg,
                                            },
                                        )
                                tool_restorers_native.clear()
                                up_resp_id = str(ev_data["response"].get("id") or response_id)
                                await asyncio.to_thread(_resp_session_links.bind, up_resp_id, tenant_ns, session_id)
                                restored_obj, _ = _restore_responses_object(ev_data["response"], egress.vault)
                                ev_data["response"] = restored_obj
                                yield _sse_event(emit_name, ev_data)
                                continue

                            yield _sse_event(emit_name, ev_data)
                    except Exception:
                        yield _sse_event(
                            "error",
                            {
                                "type": "error",
                                "error": {
                                    "type": "prismguard_upstream_error",
                                    "code": "upstream_stream_interrupted",
                                    "message": "Upstream Responses API stream interrupted",
                                },
                            },
                        )
                    finally:
                        if native_cm is not None:
                            try:
                                await native_cm.__aexit__(None, None, None)
                            except Exception:
                                pass

            return StreamingResponse(_native_responses_sse_gen(), media_type="text/event-stream", headers=base_headers)

        if r_up is not None and native_cm is not None:
            status_code = r_up.status_code
            try:
                await native_cm.__aexit__(None, None, None)
            except Exception:
                pass
            if status_code not in {404, 405, 501}:
                http_status = status_code if 400 <= status_code < 500 else 502
                return JSONResponse(
                    status_code=http_status,
                    headers=base_headers,
                    content={
                        "error": {
                            "type": "prismguard_upstream_error",
                            "code": f"http_{status_code}",
                            "message": f"Upstream Responses API HTTP {status_code}",
                            "request_id": inspect_res.request_id,
                        }
                    },
                )

    if stream:
        async def _responses_sse_gen() -> AsyncIterator[str]:
            msg_item_id = f"msg_{inspect_res.request_id}"
            text_started = False
            text_parts: list[str] = []
            tool_items: dict[int, dict[str, Any]] = {}
            tool_arg_bufs: dict[int, list[str]] = {}
            upstream_usage: dict[str, Any] | None = None

            async with outcome.egress.open() as egress:
                shell_created = _build_response_shell(
                    response_id=response_id,
                    created_ts=created_ts,
                    model=model,
                    status="in_progress",
                    output=[],
                    output_text="",
                    previous_response_id=prev_resp_id,
                )
                yield _sse_event("response.created", {"type": "response.created", "response": shell_created})
                yield _sse_event("response.in_progress", {"type": "response.in_progress", "response": shell_created})

                try:
                    async for ev in rt.upstream.stream_chat_events(
                        chat_messages,
                        model=upstream_model_id,
                        session_id=session_id,
                        upstream_mode_override=upstream_hdr,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        allow_fallback_mock=False,
                        extra_params=chat_extra,
                    ):
                        if await request.is_disconnected():
                            break
                        if ev.type == "content_delta" and ev.text:
                            out_txt = egress.feed_text(ev.text)
                            if out_txt:
                                if not text_started:
                                    text_started = True
                                    yield _sse_event(
                                        "response.output_item.added",
                                        {
                                            "type": "response.output_item.added",
                                            "output_index": 0,
                                            "item": {
                                                "id": msg_item_id,
                                                "type": "message",
                                                "status": "in_progress",
                                                "role": "assistant",
                                                "content": [],
                                            },
                                        },
                                    )
                                    yield _sse_event(
                                        "response.content_part.added",
                                        {
                                            "type": "response.content_part.added",
                                            "item_id": msg_item_id,
                                            "output_index": 0,
                                            "content_index": 0,
                                            "part": {"type": "output_text", "text": "", "annotations": []},
                                        },
                                    )
                                text_parts.append(out_txt)
                                yield _sse_event(
                                    "response.output_text.delta",
                                    {
                                        "type": "response.output_text.delta",
                                        "item_id": msg_item_id,
                                        "output_index": 0,
                                        "content_index": 0,
                                        "delta": out_txt,
                                    },
                                )
                        elif ev.type == "tool_call_delta" and ev.tool_call is not None:
                            tc = ev.tool_call
                            tc_idx = int(tc.get("index", 0) or 0)
                            raw_fn = tc.get("function")
                            fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
                            if tc_idx not in tool_items:
                                call_id = str(tc.get("id") or f"call_{uuid.uuid4().hex[:12]}")
                                item_id = f"fc_{call_id}"
                                r_name = egress.restore_tool_name(str(fn.get("name") or ""))
                                out_idx = (1 if text_started else 0) + len(tool_items)
                                tool_items[tc_idx] = {
                                    "id": item_id,
                                    "type": "function_call",
                                    "status": "in_progress",
                                    "call_id": call_id,
                                    "name": r_name,
                                    "arguments": "",
                                    "_output_index": out_idx,
                                }
                                tool_arg_bufs[tc_idx] = []
                                yield _sse_event(
                                    "response.output_item.added",
                                    {
                                        "type": "response.output_item.added",
                                        "output_index": out_idx,
                                        "item": {
                                            "id": item_id,
                                            "type": "function_call",
                                            "status": "in_progress",
                                            "call_id": call_id,
                                            "name": r_name,
                                            "arguments": "",
                                        },
                                    },
                                )
                            raw_arg = fn.get("arguments")
                            if isinstance(raw_arg, str) and raw_arg:
                                r_arg = egress.feed_tool_args(tc_idx, raw_arg)
                                if r_arg:
                                    tool_arg_bufs[tc_idx].append(r_arg)
                                    t_meta = tool_items[tc_idx]
                                    yield _sse_event(
                                        "response.function_call_arguments.delta",
                                        {
                                            "type": "response.function_call_arguments.delta",
                                            "item_id": t_meta["id"],
                                            "output_index": t_meta["_output_index"],
                                            "delta": r_arg,
                                        },
                                    )
                        elif ev.type == "usage" and ev.usage is not None:
                            upstream_usage = ev.usage
                except UpstreamStreamError as uerr:
                    yield _sse_event(
                        "error",
                        {
                            "type": "error",
                            "error": {
                                "type": "prismguard_upstream_error",
                                "code": uerr.reason_code,
                                "message": str(uerr),
                            },
                        },
                    )
                    return

                rem = egress.flush_text()
                if rem:
                    if not text_started:
                        text_started = True
                        yield _sse_event(
                            "response.output_item.added",
                            {
                                "type": "response.output_item.added",
                                "output_index": 0,
                                "item": {
                                    "id": msg_item_id,
                                    "type": "message",
                                    "status": "in_progress",
                                    "role": "assistant",
                                    "content": [],
                                },
                            },
                        )
                        yield _sse_event(
                            "response.content_part.added",
                            {
                                "type": "response.content_part.added",
                                "item_id": msg_item_id,
                                "output_index": 0,
                                "content_index": 0,
                                "part": {"type": "output_text", "text": "", "annotations": []},
                            },
                        )
                    text_parts.append(rem)
                    yield _sse_event(
                        "response.output_text.delta",
                        {
                            "type": "response.output_text.delta",
                            "item_id": msg_item_id,
                            "output_index": 0,
                            "content_index": 0,
                            "delta": rem,
                        },
                    )

                final_output: list[dict[str, Any]] = []
                full_text = "".join(text_parts)
                if text_started:
                    yield _sse_event(
                        "response.output_text.done",
                        {
                            "type": "response.output_text.done",
                            "item_id": msg_item_id,
                            "output_index": 0,
                            "content_index": 0,
                            "text": full_text,
                        },
                    )
                    part_done = {"type": "output_text", "text": full_text, "annotations": []}
                    yield _sse_event(
                        "response.content_part.done",
                        {
                            "type": "response.content_part.done",
                            "item_id": msg_item_id,
                            "output_index": 0,
                            "content_index": 0,
                            "part": part_done,
                        },
                    )
                    msg_item_done = {
                        "id": msg_item_id,
                        "type": "message",
                        "status": "completed",
                        "role": "assistant",
                        "content": [part_done],
                    }
                    yield _sse_event(
                        "response.output_item.done",
                        {"type": "response.output_item.done", "output_index": 0, "item": msg_item_done},
                    )
                    final_output.append(msg_item_done)

                for tc_idx in sorted(tool_items):
                    t_meta = tool_items[tc_idx]
                    rem_arg = egress.flush_tool_args(tc_idx)
                    if rem_arg:
                        tool_arg_bufs[tc_idx].append(rem_arg)
                        yield _sse_event(
                            "response.function_call_arguments.delta",
                            {
                                "type": "response.function_call_arguments.delta",
                                "item_id": t_meta["id"],
                                "output_index": t_meta["_output_index"],
                                "delta": rem_arg,
                            },
                        )
                    full_args = "".join(tool_arg_bufs.get(tc_idx, []))
                    yield _sse_event(
                        "response.function_call_arguments.done",
                        {
                            "type": "response.function_call_arguments.done",
                            "item_id": t_meta["id"],
                            "output_index": t_meta["_output_index"],
                            "arguments": full_args,
                        },
                    )
                    fc_done = {
                        "id": t_meta["id"],
                        "type": "function_call",
                        "status": "completed",
                        "call_id": t_meta["call_id"],
                        "name": t_meta["name"],
                        "arguments": full_args,
                    }
                    yield _sse_event(
                        "response.output_item.done",
                        {
                            "type": "response.output_item.done",
                            "output_index": t_meta["_output_index"],
                            "item": fc_done,
                        },
                    )
                    final_output.append(fc_done)

                in_tok = max(1, outcome.input_char_count // 2)
                out_tok = max(1, (len(full_text) + sum(len("".join(v)) for v in tool_arg_bufs.values())) // 2)
                usage_obj = (
                    {
                        "input_tokens": int(upstream_usage.get("prompt_tokens", in_tok)),
                        "output_tokens": int(upstream_usage.get("completion_tokens", out_tok)),
                        "total_tokens": int(upstream_usage.get("total_tokens", in_tok + out_tok)),
                    }
                    if upstream_usage
                    else {"input_tokens": in_tok, "output_tokens": out_tok, "total_tokens": in_tok + out_tok}
                )
                completed_resp = _build_response_shell(
                    response_id=response_id,
                    created_ts=created_ts,
                    model=model,
                    status="completed",
                    output=final_output,
                    output_text=full_text,
                    usage=usage_obj,
                    previous_response_id=prev_resp_id,
                )
                yield _sse_event(
                    "response.completed",
                    {"type": "response.completed", "response": completed_resp},
                )

        return StreamingResponse(_responses_sse_gen(), media_type="text/event-stream", headers=base_headers)

    # Non-streaming completion via translated /v1/chat/completions or local Mock SSE
    try:
        comp = await rt.upstream.complete_chat_structured(
            chat_messages,
            model=upstream_model_id,
            session_id=session_id,
            upstream_mode_override=upstream_hdr,
            temperature=temperature,
            max_tokens=max_tokens,
            allow_fallback_mock=False,
            extra_params=chat_extra,
        )
    except UpstreamStreamError as uerr:
        http_status = uerr.status_code if (uerr.status_code is not None and 400 <= uerr.status_code < 500) else 502
        return JSONResponse(
            status_code=http_status,
            headers=base_headers,
            content={
                "error": {
                    "type": "prismguard_upstream_error",
                    "code": uerr.reason_code,
                    "message": str(uerr),
                    "request_id": inspect_res.request_id,
                }
            },
        )

    async with outcome.egress.open() as egress:
        final_reply = egress.restore_text(comp.content)
        restored_tcs = egress.restore_tool_calls(comp.tool_calls)

    output_items: list[dict[str, Any]] = []
    if final_reply or not restored_tcs:
        output_items.append(
            {
                "id": f"msg_{inspect_res.request_id}",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": final_reply, "annotations": []}],
            }
        )
    for tc in restored_tcs:
        raw_fn2 = tc.get("function")
        fn2: dict[str, Any] = raw_fn2 if isinstance(raw_fn2, dict) else {}
        call_id = str(tc.get("id") or f"call_{uuid.uuid4().hex[:12]}")
        output_items.append(
            {
                "id": f"fc_{call_id}",
                "type": "function_call",
                "status": "completed",
                "call_id": call_id,
                "name": str(fn2.get("name") or ""),
                "arguments": str(fn2.get("arguments") or "{}"),
            }
        )

    in_tok = max(1, outcome.input_char_count // 2)
    out_tok = max(1, (len(final_reply) + len(json.dumps(restored_tcs, ensure_ascii=False))) // 2)
    if comp.usage is not None:
        usage_obj = {
            "input_tokens": int(comp.usage.get("prompt_tokens", in_tok)),
            "output_tokens": int(comp.usage.get("completion_tokens", out_tok)),
            "total_tokens": int(comp.usage.get("total_tokens", in_tok + out_tok)),
        }
    else:
        usage_obj = {"input_tokens": in_tok, "output_tokens": out_tok, "total_tokens": in_tok + out_tok}

    resp_obj = _build_response_shell(
        response_id=response_id,
        created_ts=created_ts,
        model=model,
        status="completed",
        output=output_items,
        output_text=final_reply,
        usage=usage_obj,
        previous_response_id=prev_resp_id,
    )
    return JSONResponse(headers=base_headers, content=resp_obj)
