"""Protocol translation, payload reconstruction, and SSE/non-stream adapters for OpenAI Responses API (`/v1/responses`)."""

from __future__ import annotations

import json
import uuid
from typing import Any, AsyncIterator, Awaitable, Callable

from fastapi import Request
from fastapi.responses import JSONResponse

from app.cloak.vault import SessionVault
from app.proxy.gateway import ProceedOutcome
from app.proxy.upstream import UpstreamStreamError, UpstreamStreamEvent
from app.routes.proxy_helpers import (
    ToolCallStreamRestorerAdapter,
    _safe_float,
    _sse_event,
    make_tool_call_restorer,
    restore_text_with_vault,
    restore_tool_arguments,
    restore_tool_name,
)
from app.runtime import GatewayRuntime


def _normalize_responses_input_to_messages(
    raw_input: Any,
    instructions: str | None,
) -> tuple[list[dict[str, Any]], list[tuple[str, int]]]:
    """Convert Responses API `instructions` + `input` into unified messages for inspection/cloaking.

    Returns `(messages, provenance)` where `provenance` helps reconstruct native Responses API `input`
    items when forwarding to native `/v1/responses` upstream.
    """
    messages: list[dict[str, Any]] = []
    provenance: list[tuple[str, int]] = []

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


def build_responses_chat_extra(
    body: dict[str, Any],
    schema_overrides: dict[str, Any],
) -> dict[str, Any]:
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
    return chat_extra


def build_responses_upstream_error_json(
    *,
    status_code: int | None,
    base_headers: dict[str, str],
    request_id: str,
    code: str,
    message: str,
) -> JSONResponse:
    http_status = (
        status_code
        if (status_code is not None and (400 <= status_code < 500 or status_code == 504))
        else 502
    )
    return JSONResponse(
        status_code=http_status,
        headers=base_headers,
        content={
            "error": {
                "type": "prismguard_upstream_error",
                "code": code,
                "message": message,
                "request_id": request_id,
            }
        },
    )


class _NativeResponsesSseAdapter:
    """Restores cloaked text, tool names, and JSON tool arguments across native OpenAI `/v1/responses` SSE frames."""

    def __init__(self, *, response_id: str, request_id: str) -> None:
        self.response_id = response_id
        self.request_id = request_id
        self.tool_restorers: dict[str, ToolCallStreamRestorerAdapter] = {}

    @staticmethod
    def _item_key(ev_d: dict[str, Any]) -> str:
        iid = ev_d.get("item_id")
        if isinstance(iid, str) and iid:
            return iid
        return f"idx_{ev_d.get('output_index', 0)}"

    def _on_output_text_delta(self, emit_name: str, ev_data: dict[str, Any], egress: Any) -> list[str]:
        if egress.is_active and ev_data["delta"]:
            out_d = egress.feed_text(ev_data["delta"])
            if not out_d:
                return []
            ev_data["delta"] = out_d
        return [_sse_event(emit_name, ev_data)]

    def _on_output_text_done(self, emit_name: str, ev_data: dict[str, Any], egress: Any) -> list[str]:
        evs: list[str] = []
        rem = egress.flush_text()
        if rem:
            evs.append(
                _sse_event(
                    "response.output_text.delta",
                    {
                        "type": "response.output_text.delta",
                        "item_id": ev_data.get("item_id", ""),
                        "output_index": ev_data.get("output_index", 0),
                        "content_index": ev_data.get("content_index", 0),
                        "delta": rem,
                    },
                )
            )
        if egress.vault is not None and isinstance(ev_data.get("text"), str):
            r_txt, _ = restore_text_with_vault(ev_data["text"], egress.vault)
            ev_data["text"] = r_txt
        evs.append(_sse_event(emit_name, ev_data))
        return evs

    def _on_output_item_added(self, emit_name: str, ev_data: dict[str, Any], egress: Any) -> list[str]:
        item = dict(ev_data["item"])
        if item.get("type") == "function_call":
            if isinstance(item.get("name"), str):
                item["name"] = egress.restore_tool_name(item["name"])
            if egress.vault is not None:
                ikey = str(item.get("id") or f"idx_{ev_data.get('output_index', 0)}")
                self.tool_restorers[ikey] = make_tool_call_restorer(egress.vault)
        ev_data["item"] = item
        return [_sse_event(emit_name, ev_data)]

    def _on_fn_args_delta(self, emit_name: str, ev_data: dict[str, Any], egress: Any) -> list[str]:
        if egress.vault is not None and ev_data["delta"]:
            ikey = self._item_key(ev_data)
            t_rest = self.tool_restorers.get(ikey)
            if t_rest is None:
                t_rest = make_tool_call_restorer(egress.vault)
                self.tool_restorers[ikey] = t_rest
            out_arg, cnt = t_rest.feed(ev_data["delta"])
            egress.add_restores(cnt)
            if not out_arg:
                return []
            ev_data["delta"] = out_arg
        return [_sse_event(emit_name, ev_data)]

    def _on_fn_args_done(self, emit_name: str, ev_data: dict[str, Any], egress: Any) -> list[str]:
        evs: list[str] = []
        ikey = self._item_key(ev_data)
        t_rest = self.tool_restorers.pop(ikey, None)
        if t_rest is not None:
            rem_arg, cnt = t_rest.flush()
            egress.add_restores(cnt)
            if rem_arg:
                evs.append(
                    _sse_event(
                        "response.function_call_arguments.delta",
                        {
                            "type": "response.function_call_arguments.delta",
                            "item_id": ev_data.get("item_id", ""),
                            "output_index": ev_data.get("output_index", 0),
                            "delta": rem_arg,
                        },
                    )
                )
        if egress.vault is not None and isinstance(ev_data.get("arguments"), str):
            r_args, _ = restore_tool_arguments(ev_data["arguments"], egress.vault)
            ev_data["arguments"] = r_args
        evs.append(_sse_event(emit_name, ev_data))
        return evs

    def _on_content_part_done(self, emit_name: str, ev_data: dict[str, Any], egress: Any) -> list[str]:
        part = dict(ev_data["part"])
        if egress.vault is not None and isinstance(part.get("text"), str):
            part["text"], _ = restore_text_with_vault(part["text"], egress.vault)
        ev_data["part"] = part
        return [_sse_event(emit_name, ev_data)]

    def _on_output_item_done(self, emit_name: str, ev_data: dict[str, Any], egress: Any) -> list[str]:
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
        return [_sse_event(emit_name, ev_data)]

    async def _on_response_completed(
        self,
        emit_name: str,
        ev_data: dict[str, Any],
        egress: Any,
        bind_response_fn: Callable[[str], Awaitable[None]],
    ) -> list[str]:
        evs: list[str] = []
        rem = egress.flush_text()
        if rem:
            evs.append(
                _sse_event(
                    "response.output_text.delta",
                    {
                        "type": "response.output_text.delta",
                        "item_id": f"msg_{self.request_id}",
                        "output_index": 0,
                        "content_index": 0,
                        "delta": rem,
                    },
                )
            )
        for ikey, t_rest in list(self.tool_restorers.items()):
            rem_arg, cnt = t_rest.flush()
            egress.add_restores(cnt)
            if rem_arg:
                evs.append(
                    _sse_event(
                        "response.function_call_arguments.delta",
                        {
                            "type": "response.function_call_arguments.delta",
                            "item_id": ikey,
                            "output_index": 0,
                            "delta": rem_arg,
                        },
                    )
                )
        self.tool_restorers.clear()
        up_resp_id = str(ev_data["response"].get("id") or self.response_id)
        await bind_response_fn(up_resp_id)
        restored_obj, _ = _restore_responses_object(ev_data["response"], egress.vault)
        ev_data["response"] = restored_obj
        evs.append(_sse_event(emit_name, ev_data))
        return evs

    async def process_event(
        self,
        emit_name: str,
        ev_type: str,
        ev_data: dict[str, Any],
        egress: Any,
        bind_response_fn: Callable[[str], Awaitable[None]],
    ) -> list[str]:
        if ev_type == "response.output_text.delta" and isinstance(ev_data.get("delta"), str):
            return self._on_output_text_delta(emit_name, ev_data, egress)
        if ev_type == "response.output_text.done":
            return self._on_output_text_done(emit_name, ev_data, egress)
        if ev_type == "response.output_item.added" and isinstance(ev_data.get("item"), dict):
            return self._on_output_item_added(emit_name, ev_data, egress)
        if ev_type == "response.function_call_arguments.delta" and isinstance(ev_data.get("delta"), str):
            return self._on_fn_args_delta(emit_name, ev_data, egress)
        if ev_type == "response.function_call_arguments.done":
            return self._on_fn_args_done(emit_name, ev_data, egress)
        if ev_type == "response.content_part.done" and isinstance(ev_data.get("part"), dict):
            return self._on_content_part_done(emit_name, ev_data, egress)
        if ev_type == "response.output_item.done" and isinstance(ev_data.get("item"), dict):
            return self._on_output_item_done(emit_name, ev_data, egress)
        if ev_type == "response.completed" and isinstance(ev_data.get("response"), dict):
            return await self._on_response_completed(emit_name, ev_data, egress, bind_response_fn)
        return [_sse_event(emit_name, ev_data)]


async def stream_native_responses_sse(
    *,
    request: Request,
    outcome: ProceedOutcome,
    r_up: Any,
    native_cm: Any,
    response_id: str,
    bind_response_fn: Callable[[str], Awaitable[None]],
) -> AsyncIterator[str]:
    adapter = _NativeResponsesSseAdapter(response_id=response_id, request_id=outcome.inspect_result.request_id)
    cur_event_name = ""
    data_buf: list[str] = []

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
                    yield f"event: {cur_event_name}\ndata: {raw_data}\n\n" if cur_event_name else f"data: {raw_data}\n\n"
                    cur_event_name = ""
                    continue

                ev_type = str(ev_data.get("type") or cur_event_name or "")
                emit_name = cur_event_name or ev_type or "message"
                cur_event_name = ""
                for out_ev in await adapter.process_event(emit_name, ev_type, ev_data, egress, bind_response_fn):
                    yield out_ev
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


class _TranslatedResponsesSseBuilder:
    """Translates OpenAI Chat Completions `UpstreamStreamEvent` stream into OpenAI Responses SSE frames."""

    def __init__(
        self,
        *,
        response_id: str,
        request_id: str,
        created_ts: int,
        model: str,
        prev_resp_id: str | None,
        input_char_count: int,
    ) -> None:
        self.response_id = response_id
        self.msg_item_id = f"msg_{request_id}"
        self.created_ts = created_ts
        self.model = model
        self.prev_resp_id = prev_resp_id
        self.input_char_count = input_char_count
        self.text_started = False
        self.text_parts: list[str] = []
        self.raw_text_parts: list[str] = []
        self.tool_items: dict[int, dict[str, Any]] = {}
        self.tool_arg_bufs: dict[int, list[str]] = {}
        self.raw_tool_items: dict[int, dict[str, Any]] = {}
        self.raw_tool_arg_bufs: dict[int, list[str]] = {}
        self.upstream_usage: dict[str, Any] | None = None

    def initial_events(self) -> list[str]:
        shell_created = _build_response_shell(
            response_id=self.response_id,
            created_ts=self.created_ts,
            model=self.model,
            status="in_progress",
            output=[],
            output_text="",
            previous_response_id=self.prev_resp_id,
        )
        return [
            _sse_event("response.created", {"type": "response.created", "response": shell_created}),
            _sse_event("response.in_progress", {"type": "response.in_progress", "response": shell_created}),
        ]

    def _emit_text_chunk(self, text: str) -> list[str]:
        evs: list[str] = []
        if not self.text_started:
            self.text_started = True
            evs.append(
                _sse_event(
                    "response.output_item.added",
                    {
                        "type": "response.output_item.added",
                        "output_index": 0,
                        "item": {
                            "id": self.msg_item_id,
                            "type": "message",
                            "status": "in_progress",
                            "role": "assistant",
                            "content": [],
                        },
                    },
                )
            )
            evs.append(
                _sse_event(
                    "response.content_part.added",
                    {
                        "type": "response.content_part.added",
                        "item_id": self.msg_item_id,
                        "output_index": 0,
                        "content_index": 0,
                        "part": {"type": "output_text", "text": "", "annotations": []},
                    },
                )
            )
        self.text_parts.append(text)
        evs.append(
            _sse_event(
                "response.output_text.delta",
                {
                    "type": "response.output_text.delta",
                    "item_id": self.msg_item_id,
                    "output_index": 0,
                    "content_index": 0,
                    "delta": text,
                },
            )
        )
        return evs

    def _on_tool_call_delta(self, tc: dict[str, Any], egress: Any) -> list[str]:
        evs: list[str] = []
        tc_idx = int(tc.get("index", 0) or 0)
        raw_fn = tc.get("function")
        fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
        if tc_idx not in self.tool_items:
            call_id = str(tc.get("id") or f"call_{uuid.uuid4().hex[:12]}")
            item_id = f"fc_{call_id}"
            raw_name = str(fn.get("name") or "")
            r_name = egress.restore_tool_name(raw_name)
            out_idx = (1 if self.text_started else 0) + len(self.tool_items)
            self.tool_items[tc_idx] = {
                "id": item_id,
                "type": "function_call",
                "status": "in_progress",
                "call_id": call_id,
                "name": r_name,
                "arguments": "",
                "_output_index": out_idx,
            }
            self.tool_arg_bufs[tc_idx] = []
            self.raw_tool_items[tc_idx] = {
                "id": call_id,
                "type": "function",
                "function": {"name": raw_name, "arguments": ""},
            }
            self.raw_tool_arg_bufs[tc_idx] = []
            evs.append(
                _sse_event(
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
            )
        raw_arg = fn.get("arguments")
        if isinstance(raw_arg, str) and raw_arg:
            self.raw_tool_arg_bufs[tc_idx].append(raw_arg)
            r_arg = egress.feed_tool_args(tc_idx, raw_arg)
            if r_arg:
                self.tool_arg_bufs[tc_idx].append(r_arg)
                t_meta = self.tool_items[tc_idx]
                evs.append(
                    _sse_event(
                        "response.function_call_arguments.delta",
                        {
                            "type": "response.function_call_arguments.delta",
                            "item_id": t_meta["id"],
                            "output_index": t_meta["_output_index"],
                            "delta": r_arg,
                        },
                    )
                )
        return evs

    def handle_event(self, ev: UpstreamStreamEvent, egress: Any) -> list[str]:
        if ev.type == "content_delta" and ev.text:
            self.raw_text_parts.append(ev.text)
            out_txt = egress.feed_text(ev.text)
            return self._emit_text_chunk(out_txt) if out_txt else []
        if ev.type == "tool_call_delta" and ev.tool_call is not None:
            return self._on_tool_call_delta(ev.tool_call, egress)
        if ev.type == "usage" and ev.usage is not None:
            self.upstream_usage = ev.usage
        return []

    def raw_assistant_turn(self) -> tuple[str, list[dict[str, Any]]]:
        raw_tcs: list[dict[str, Any]] = []
        for idx in sorted(self.raw_tool_items):
            item = dict(self.raw_tool_items[idx])
            fn = dict(item["function"])
            fn["arguments"] = "".join(self.raw_tool_arg_bufs.get(idx, []))
            item["function"] = fn
            raw_tcs.append(item)
        return "".join(self.raw_text_parts), raw_tcs

    def finalize_events(self, egress: Any) -> list[str]:
        evs: list[str] = []
        rem = egress.flush_text()
        if rem:
            evs.extend(self._emit_text_chunk(rem))

        final_output: list[dict[str, Any]] = []
        full_text = "".join(self.text_parts)
        if self.text_started:
            evs.append(
                _sse_event(
                    "response.output_text.done",
                    {
                        "type": "response.output_text.done",
                        "item_id": self.msg_item_id,
                        "output_index": 0,
                        "content_index": 0,
                        "text": full_text,
                    },
                )
            )
            part_done = {"type": "output_text", "text": full_text, "annotations": []}
            evs.append(
                _sse_event(
                    "response.content_part.done",
                    {
                        "type": "response.content_part.done",
                        "item_id": self.msg_item_id,
                        "output_index": 0,
                        "content_index": 0,
                        "part": part_done,
                    },
                )
            )
            msg_item_done = {
                "id": self.msg_item_id,
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [part_done],
            }
            evs.append(
                _sse_event(
                    "response.output_item.done",
                    {"type": "response.output_item.done", "output_index": 0, "item": msg_item_done},
                )
            )
            final_output.append(msg_item_done)

        for tc_idx in sorted(self.tool_items):
            t_meta = self.tool_items[tc_idx]
            rem_arg = egress.flush_tool_args(tc_idx)
            if rem_arg:
                self.tool_arg_bufs[tc_idx].append(rem_arg)
                evs.append(
                    _sse_event(
                        "response.function_call_arguments.delta",
                        {
                            "type": "response.function_call_arguments.delta",
                            "item_id": t_meta["id"],
                            "output_index": t_meta["_output_index"],
                            "delta": rem_arg,
                        },
                    )
                )
            full_args = "".join(self.tool_arg_bufs.get(tc_idx, []))
            evs.append(
                _sse_event(
                    "response.function_call_arguments.done",
                    {
                        "type": "response.function_call_arguments.done",
                        "item_id": t_meta["id"],
                        "output_index": t_meta["_output_index"],
                        "arguments": full_args,
                    },
                )
            )
            fc_done = {
                "id": t_meta["id"],
                "type": "function_call",
                "status": "completed",
                "call_id": t_meta["call_id"],
                "name": t_meta["name"],
                "arguments": full_args,
            }
            evs.append(
                _sse_event(
                    "response.output_item.done",
                    {
                        "type": "response.output_item.done",
                        "output_index": t_meta["_output_index"],
                        "item": fc_done,
                    },
                )
            )
            final_output.append(fc_done)

        in_tok = max(1, self.input_char_count // 2)
        out_tok = max(1, (len(full_text) + sum(len("".join(v)) for v in self.tool_arg_bufs.values())) // 2)
        usage_obj = (
            {
                "input_tokens": int(self.upstream_usage.get("prompt_tokens", in_tok)),
                "output_tokens": int(self.upstream_usage.get("completion_tokens", out_tok)),
                "total_tokens": int(self.upstream_usage.get("total_tokens", in_tok + out_tok)),
            }
            if self.upstream_usage
            else {"input_tokens": in_tok, "output_tokens": out_tok, "total_tokens": in_tok + out_tok}
        )
        completed_resp = _build_response_shell(
            response_id=self.response_id,
            created_ts=self.created_ts,
            model=self.model,
            status="completed",
            output=final_output,
            output_text=full_text,
            usage=usage_obj,
            previous_response_id=self.prev_resp_id,
        )
        evs.append(_sse_event("response.completed", {"type": "response.completed", "response": completed_resp}))
        return evs


async def stream_translated_responses_sse(
    *,
    rt: GatewayRuntime,
    request: Request,
    outcome: ProceedOutcome,
    chat_messages: list[dict[str, Any]],
    upstream_model_id: str,
    model: str,
    response_id: str,
    created_ts: int,
    prev_resp_id: str | None,
    temperature: float | None,
    max_tokens: int | None,
    chat_extra: dict[str, Any],
    save_history_fn: Callable[[str, list[dict[str, Any]]], Awaitable[None]] | None = None,
) -> AsyncIterator[str]:
    builder = _TranslatedResponsesSseBuilder(
        response_id=response_id,
        request_id=outcome.inspect_result.request_id,
        created_ts=created_ts,
        model=model,
        prev_resp_id=prev_resp_id,
        input_char_count=outcome.input_char_count,
    )
    async with outcome.egress.open() as egress:
        for init_ev in builder.initial_events():
            yield init_ev
        try:
            async for ev in rt.upstream.stream_chat_events(
                chat_messages,
                model=upstream_model_id,
                session_id=outcome.session_id,
                upstream_mode_override=outcome.upstream_override,
                temperature=temperature,
                max_tokens=max_tokens,
                allow_fallback_mock=False,
                extra_params=chat_extra,
            ):
                if await request.is_disconnected():
                    break
                for out_ev in builder.handle_event(ev, egress):
                    yield out_ev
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

        if save_history_fn is not None:
            raw_text, raw_tcs = builder.raw_assistant_turn()
            await save_history_fn(raw_text, raw_tcs)

        for fin_ev in builder.finalize_events(egress):
            yield fin_ev


async def complete_translated_responses(
    *,
    rt: GatewayRuntime,
    outcome: ProceedOutcome,
    chat_messages: list[dict[str, Any]],
    upstream_model_id: str,
    model: str,
    response_id: str,
    created_ts: int,
    prev_resp_id: str | None,
    temperature: float | None,
    max_tokens: int | None,
    chat_extra: dict[str, Any],
    save_history_fn: Callable[[str, list[dict[str, Any]]], Awaitable[None]] | None = None,
) -> JSONResponse:
    inspect_res = outcome.inspect_result
    base_headers = outcome.headers
    try:
        comp = await rt.upstream.complete_chat_structured(
            chat_messages,
            model=upstream_model_id,
            session_id=outcome.session_id,
            upstream_mode_override=outcome.upstream_override,
            temperature=temperature,
            max_tokens=max_tokens,
            allow_fallback_mock=False,
            extra_params=chat_extra,
        )
    except UpstreamStreamError as uerr:
        return build_responses_upstream_error_json(
            status_code=uerr.status_code,
            base_headers=base_headers,
            request_id=inspect_res.request_id,
            code=uerr.reason_code,
            message=str(uerr),
        )

    if save_history_fn is not None:
        await save_history_fn(comp.content, comp.tool_calls)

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
