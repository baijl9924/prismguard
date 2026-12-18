r"""Standard Anthropic Messages API Proxy Routes: /v1/messages & /v1/messages/count_tokens.

V3.5 Protocol Fidelity & Security Hardening:
- Monotonic strictness gating (`resolve_effective_mode`, `resolve_effective_image_guard`) & `PRISM_CLIENT_KEYS`
- Full inspection & cloaking of `tools[].{name,description,input_schema}` (closes zero-inspection tool smuggling!)
- Native Anthropic `document` block support (FlateDecode PDF text extraction via `extract_pdf_text_bytes`,
  encrypted PDF Fail-Closed 403, clean text translation — NEVER corrupts dicts via `str(part)`!)
- Forged image base64 payload detection & `multimodal_image_unscanned` audit logging
- Preserves `tool_result.is_error` and `thinking` blocks in OpenAI translation, AND supports verbatim native
  Anthropic upstream passthrough (preserving `thinking`, `cache_control`, `document`, `is_error`) when configured
- Streaming `input_json_delta` restoration via `JsonToolCallRestorer` (UTF-8 / `\uXXXX` / quote-safe JSON)
- Shadow mode observability & upstream 4xx status code passthrough
"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.proxy.codecs import ANTHROPIC_MESSAGES_CODEC
from app.proxy.gateway import BlockedOutcome, IngressRequest, ProceedOutcome, is_method_monkeypatched
from app.proxy.upstream import UpstreamStreamError, UpstreamStreamEvent
from app.routes.proxy_helpers import (
    _collect_json_strings,
    _extract_message_inspect_segments,
    _extract_tools_and_schema_segments,
    _safe_float,
    _safe_int,
    _sse_event,
    remember_signed_thinking,
    resolve_upstream_model,
)
from app.routes.security import (
    enforce_rate_limit,
    verify_client_auth,
)
from app.runtime import GatewayRuntime, require_runtime

from app.routes.anthropic_translate import (
    _map_finish_reason_to_anthropic,
    _restore_native_anthropic_response,
    _translate_anthropic_messages_to_openai,
    _translate_anthropic_tool_choice,
    _translate_anthropic_tools,
)

router = APIRouter()



def _collect_count_tokens_segments(body: dict[str, Any]) -> list[str]:
    segs: list[str] = []
    if body.get("system") is not None:
        _collect_json_strings(body.get("system"), segs)
    for m in body.get("messages") or []:
        if isinstance(m, dict):
            segs.extend(_extract_message_inspect_segments(m))
    segs.extend(_extract_tools_and_schema_segments(body))
    return segs


@router.post(
    "/v1/messages/count_tokens",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def anthropic_count_tokens(request: Request):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("JSON body must be an object")
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"type": "error", "error": {"type": "invalid_request_error", "message": str(exc)}},
        )

    # Offload PDF decompression/extraction in document blocks off the asyncio event loop
    segs = await asyncio.to_thread(_collect_count_tokens_segments, body)
    est_tokens = max(1, sum(len(s) for s in segs) // 2)
    return {"input_tokens": est_tokens}


def _extract_anthropic_openai_extra_params(body: dict[str, Any]) -> dict[str, Any]:
    extra_params: dict[str, Any] = {}
    oai_tools = _translate_anthropic_tools(body.get("tools"))
    if oai_tools is not None:
        extra_params["tools"] = oai_tools
    oai_tool_choice = _translate_anthropic_tool_choice(body.get("tool_choice"))
    if oai_tool_choice is not None:
        extra_params["tool_choice"] = oai_tool_choice
    if body.get("top_p") is not None:
        extra_params["top_p"] = _safe_float(body.get("top_p"), 1.0)
    if body.get("stop_sequences") is not None:
        extra_params["stop"] = body["stop_sequences"]
    return extra_params


def _apply_anthropic_schema_overrides(
    body: dict[str, Any],
    schema_overrides: dict[str, Any],
    extra_params: dict[str, Any],
) -> tuple[Any, Any, Any, Any]:
    cloaked_raw_tools = schema_overrides.get("tools", body.get("tools"))
    cloaked_raw_tool_choice = schema_overrides.get("tool_choice", body.get("tool_choice"))
    cloaked_stop_sequences = schema_overrides.get("stop_sequences", body.get("stop_sequences"))
    cloaked_metadata = schema_overrides.get("metadata", body.get("metadata"))
    if "tools" in schema_overrides:
        oai_tools = _translate_anthropic_tools(cloaked_raw_tools)
        if oai_tools is not None:
            extra_params["tools"] = oai_tools
    if "tool_choice" in schema_overrides:
        oai_tc = _translate_anthropic_tool_choice(cloaked_raw_tool_choice)
        if oai_tc is not None:
            extra_params["tool_choice"] = oai_tc
    if "stop_sequences" in schema_overrides:
        extra_params["stop"] = cloaked_stop_sequences
    return cloaked_raw_tools, cloaked_raw_tool_choice, cloaked_stop_sequences, cloaked_metadata


def _build_native_anthropic_payload(
    body: dict[str, Any],
    raw_system: Any,
    forward_messages: list[dict[str, Any]],
    *,
    cloaked_raw_tools: Any,
    cloaked_raw_tool_choice: Any,
    cloaked_stop_sequences: Any,
    cloaked_metadata: Any,
) -> dict[str, Any]:
    native_payload = dict(body)
    if raw_system is not None and forward_messages and forward_messages[0].get("role") == "system":
        native_payload["system"] = forward_messages[0].get("content")
        native_payload["messages"] = forward_messages[1:]
    else:
        native_payload["messages"] = forward_messages
    if cloaked_raw_tools is not None:
        native_payload["tools"] = cloaked_raw_tools
    if cloaked_raw_tool_choice is not None:
        native_payload["tool_choice"] = cloaked_raw_tool_choice
    if cloaked_stop_sequences is not None:
        native_payload["stop_sequences"] = cloaked_stop_sequences
    if cloaked_metadata is not None:
        native_payload["metadata"] = cloaked_metadata
    return native_payload


class _NativeAnthropicSseProcessor:
    """Stateful restorer for native Anthropic Messages SSE events (preserving thinking signatures & tool JSON)."""

    def __init__(self) -> None:
        self.block_types: dict[int, str] = {}
        self.block_raw_thinking: dict[int, list[str]] = {}
        self.block_sig_parts: dict[int, list[str]] = {}

    def _handle_block_start(self, obj: dict[str, Any], egress: Any) -> list[str]:
        b_idx = int(obj.get("index", 0) or 0)
        cb = obj.get("content_block")
        if isinstance(cb, dict):
            cb_type = str(cb.get("type") or "text")
            self.block_types[b_idx] = cb_type
            if egress.is_active and cb_type == "tool_use" and isinstance(cb.get("name"), str):
                restored_nm = egress.restore_tool_name(cb["name"])
                if restored_nm != cb["name"]:
                    obj2 = dict(obj)
                    cb2 = dict(cb)
                    cb2["name"] = restored_nm
                    obj2["content_block"] = cb2
                    return [_sse_event("content_block_start", obj2)]
        return [_sse_event("content_block_start", obj)]

    def _handle_block_delta(self, obj: dict[str, Any], egress: Any) -> list[str]:
        b_idx = int(obj.get("index", 0) or 0)
        delta = obj.get("delta") or {}
        dtype = delta.get("type")
        if dtype in {"text_delta", "thinking_delta"}:
            self.block_types.setdefault(b_idx, "thinking" if dtype == "thinking_delta" else "text")
            field_k = "text" if dtype == "text_delta" else "thinking"
            raw_piece = delta.get(field_k, "")
            if isinstance(raw_piece, str) and raw_piece:
                if dtype == "thinking_delta":
                    self.block_raw_thinking.setdefault(b_idx, []).append(raw_piece)
                out_p = egress.feed_block_text(b_idx, raw_piece)
                if not out_p:
                    return []
                obj2 = dict(obj)
                d2 = dict(delta)
                d2[field_k] = out_p
                obj2["delta"] = d2
                return [_sse_event("content_block_delta", obj2)]
            return [_sse_event("content_block_delta", obj)]

        if dtype == "signature_delta":
            # Flush pending thinking_delta BEFORE yielding signature_delta!
            evs: list[str] = []
            rem = egress.flush_block_text(b_idx)
            if rem:
                evs.append(
                    _sse_event(
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": b_idx,
                            "delta": {"type": "thinking_delta", "thinking": rem},
                        },
                    )
                )
            sig_piece = delta.get("signature", "")
            if isinstance(sig_piece, str) and sig_piece:
                self.block_sig_parts.setdefault(b_idx, []).append(sig_piece)
            evs.append(_sse_event("content_block_delta", obj))
            return evs

        if dtype == "input_json_delta":
            self.block_types.setdefault(b_idx, "tool_use")
            raw_p = delta.get("partial_json", "")
            if isinstance(raw_p, str) and raw_p:
                out_p = egress.feed_block_tool_json(b_idx, raw_p)
                if not out_p:
                    return []
                obj2 = dict(obj)
                d2 = dict(delta)
                d2["partial_json"] = out_p
                obj2["delta"] = d2
                return [_sse_event("content_block_delta", obj2)]
            return [_sse_event("content_block_delta", obj)]

        return [_sse_event("content_block_delta", obj)]

    def _handle_block_stop(self, obj: dict[str, Any], egress: Any) -> list[str]:
        evs: list[str] = []
        b_idx = int(obj.get("index", 0) or 0)
        b_type = self.block_types.pop(b_idx, "text")
        rem, is_json = egress.flush_block_any(b_idx)
        if rem:
            if is_json or b_type == "tool_use":
                delta_body = {"type": "input_json_delta", "partial_json": rem}
            elif b_type == "thinking":
                delta_body = {"type": "thinking_delta", "thinking": rem}
            else:
                delta_body = {"type": "text_delta", "text": rem}
            evs.append(
                _sse_event(
                    "content_block_delta",
                    {"type": "content_block_delta", "index": b_idx, "delta": delta_body},
                )
            )
        raw_t_parts = self.block_raw_thinking.pop(b_idx, None)
        sig_parts = self.block_sig_parts.pop(b_idx, None)
        if raw_t_parts and sig_parts and egress.vault is not None:
            remember_signed_thinking(
                egress.vault.session_id,
                "".join(sig_parts),
                "".join(raw_t_parts),
            )
        evs.append(_sse_event("content_block_stop", obj))
        return evs

    def process_event(self, ev_name: str, obj: dict[str, Any], egress: Any) -> list[str]:
        if ev_name == "content_block_start":
            return self._handle_block_start(obj, egress)
        if egress.is_active and ev_name == "content_block_delta":
            return self._handle_block_delta(obj, egress)
        if egress.is_active and ev_name == "content_block_stop":
            return self._handle_block_stop(obj, egress)
        return [_sse_event(ev_name, obj)]


async def _stream_native_anthropic_sse(
    *,
    rt: GatewayRuntime,
    request: Request,
    outcome: ProceedOutcome,
    native_payload: dict[str, Any],
    anth_ver: str | None,
    anth_beta: str | None,
) -> AsyncIterator[str]:
    processor = _NativeAnthropicSseProcessor()
    async with outcome.egress.open() as egress:
        try:
            async for ev_name, obj in rt.upstream.stream_anthropic_native(
                native_payload, anthropic_version=anth_ver, anthropic_beta=anth_beta
            ):
                if await request.is_disconnected():
                    break
                for out_ev in processor.process_event(ev_name, obj, egress):
                    yield out_ev
        except UpstreamStreamError as uerr:
            yield _sse_event(
                "error",
                {
                    "type": "error",
                    "error": {"type": "api_error", "code": uerr.reason_code, "message": str(uerr)},
                },
            )
            return
        finally:
            egress.flush_all_blocks()


async def _proxy_native_anthropic(
    *,
    rt: GatewayRuntime,
    request: Request,
    outcome: ProceedOutcome,
    native_payload: dict[str, Any],
    stream: bool,
) -> StreamingResponse | JSONResponse:
    anth_ver = request.headers.get("anthropic-version")
    anth_beta = request.headers.get("anthropic-beta")
    if stream:
        return StreamingResponse(
            _stream_native_anthropic_sse(
                rt=rt,
                request=request,
                outcome=outcome,
                native_payload=native_payload,
                anth_ver=anth_ver,
                anth_beta=anth_beta,
            ),
            media_type="text/event-stream",
            headers=outcome.headers,
        )

    try:
        native_resp = await rt.upstream.complete_anthropic_native(
            native_payload, anthropic_version=anth_ver, anthropic_beta=anth_beta
        )
    except UpstreamStreamError as uerr:
        http_status = uerr.status_code if (uerr.status_code is not None and 400 <= uerr.status_code < 500) else 502
        return JSONResponse(
            status_code=http_status,
            headers=outcome.headers,
            content={
                "type": "error",
                "error": {"type": "api_error", "code": uerr.reason_code, "message": str(uerr)},
            },
        )
    async with outcome.egress.open() as egress:
        restored_resp, total_restores = _restore_native_anthropic_response(native_resp, egress.vault)
        egress.add_restores(total_restores)
    return JSONResponse(headers=outcome.headers, content=restored_resp)


class _AnthropicSseTranslator:
    """Translates OpenAI UpstreamStreamEvent sequence into authentic Anthropic Messages SSE frames."""

    def __init__(self) -> None:
        self.out_chars = 0
        self.next_block_idx = 0
        self.thinking_block_idx: int | None = None
        self.thinking_block_closed = False
        self.text_block_idx: int | None = None
        self.text_block_closed = False
        self.tool_block_map: dict[int, int] = {}
        self.upstream_usage: dict[str, Any] | None = None
        self.final_finish_reason = "stop"

    def _emit_thinking_piece(self, piece: str) -> list[str]:
        evs: list[str] = []
        if self.thinking_block_idx is None:
            self.thinking_block_idx = self.next_block_idx
            self.next_block_idx += 1
            evs.append(
                _sse_event(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": self.thinking_block_idx,
                        "content_block": {"type": "thinking", "thinking": ""},
                    },
                )
            )
        self.out_chars += len(piece)
        evs.append(
            _sse_event(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": self.thinking_block_idx,
                    "delta": {"type": "thinking_delta", "thinking": piece},
                },
            )
        )
        return evs

    def _emit_text_piece(self, piece: str) -> list[str]:
        evs: list[str] = []
        if self.text_block_idx is None:
            self.text_block_idx = self.next_block_idx
            self.next_block_idx += 1
            evs.append(
                _sse_event(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": self.text_block_idx,
                        "content_block": {"type": "text", "text": ""},
                    },
                )
            )
        self.out_chars += len(piece)
        evs.append(
            _sse_event(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": self.text_block_idx,
                    "delta": {"type": "text_delta", "text": piece},
                },
            )
        )
        return evs

    def _close_thinking(self, egress: Any) -> list[str]:
        if self.thinking_block_closed:
            return []
        evs: list[str] = []
        rem_rc = egress.flush_reasoning()
        if rem_rc:
            evs.extend(self._emit_thinking_piece(rem_rc))
        if self.thinking_block_idx is not None:
            evs.append(_sse_event("content_block_stop", {"type": "content_block_stop", "index": self.thinking_block_idx}))
        self.thinking_block_closed = True
        return evs

    def _close_text(self, egress: Any) -> list[str]:
        if self.text_block_closed:
            return []
        evs: list[str] = []
        rem_txt = egress.flush_text()
        if rem_txt:
            evs.extend(self._emit_text_piece(rem_txt))
        if self.text_block_idx is not None:
            evs.append(_sse_event("content_block_stop", {"type": "content_block_stop", "index": self.text_block_idx}))
        self.text_block_closed = True
        return evs

    def _handle_tool_call_delta(self, tc: dict[str, Any], egress: Any) -> list[str]:
        evs: list[str] = []
        if self.thinking_block_idx is not None and not self.thinking_block_closed:
            evs.extend(self._close_thinking(egress))
        if not self.text_block_closed:
            evs.extend(self._close_text(egress))

        tc_idx = int(tc.get("index", 0) or 0)
        raw_fn = tc.get("function")
        fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
        if tc_idx not in self.tool_block_map:
            blk_idx = self.next_block_idx
            self.next_block_idx += 1
            self.tool_block_map[tc_idx] = blk_idx
            tc_id = str(tc.get("id") or f"toolu_{uuid.uuid4().hex[:12]}")
            tc_name = egress.restore_tool_name(str(fn.get("name") or ""))
            evs.append(
                _sse_event(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": blk_idx,
                        "content_block": {
                            "type": "tool_use",
                            "id": tc_id,
                            "name": tc_name,
                            "input": {},
                        },
                    },
                )
            )

        blk_idx = self.tool_block_map[tc_idx]
        raw_arg = fn.get("arguments")
        if isinstance(raw_arg, str) and raw_arg:
            restored_arg = egress.feed_tool_args(tc_idx, raw_arg)
            if restored_arg:
                self.out_chars += len(restored_arg)
                evs.append(
                    _sse_event(
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": blk_idx,
                            "delta": {"type": "input_json_delta", "partial_json": restored_arg},
                        },
                    )
                )
        return evs

    def handle_event(self, ev: UpstreamStreamEvent, egress: Any) -> list[str]:
        if ev.type == "reasoning_delta" and ev.text:
            out_rc = egress.feed_reasoning(ev.text)
            return self._emit_thinking_piece(out_rc) if out_rc else []
        if ev.type == "content_delta" and ev.text:
            evs: list[str] = []
            if self.thinking_block_idx is not None and not self.thinking_block_closed:
                evs.extend(self._close_thinking(egress))
            out_txt = egress.feed_text(ev.text)
            if out_txt:
                evs.extend(self._emit_text_piece(out_txt))
            return evs
        if ev.type == "tool_call_delta" and ev.tool_call is not None:
            return self._handle_tool_call_delta(ev.tool_call, egress)
        if ev.type == "usage" and ev.usage is not None:
            self.upstream_usage = ev.usage
        elif ev.type == "finish_reason" and ev.finish_reason:
            self.final_finish_reason = ev.finish_reason
        return []

    def finalize(self, egress: Any) -> list[str]:
        evs: list[str] = []
        evs.extend(self._close_thinking(egress))
        evs.extend(self._close_text(egress))

        for tc_idx in sorted(self.tool_block_map):
            blk_idx = self.tool_block_map[tc_idx]
            rem_arg = egress.flush_tool_args(tc_idx)
            if rem_arg:
                self.out_chars += len(rem_arg)
                evs.append(
                    _sse_event(
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": blk_idx,
                            "delta": {"type": "input_json_delta", "partial_json": rem_arg},
                        },
                    )
                )
            evs.append(_sse_event("content_block_stop", {"type": "content_block_stop", "index": blk_idx}))

        anth_stop_reason = _map_finish_reason_to_anthropic(
            self.final_finish_reason, has_tool_use=bool(self.tool_block_map)
        )
        out_tok = (
            int(self.upstream_usage.get("completion_tokens", 0))
            if (self.upstream_usage and self.upstream_usage.get("completion_tokens") is not None)
            else max(1, self.out_chars // 2)
        )
        evs.append(
            _sse_event(
                "message_delta",
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": anth_stop_reason, "stop_sequence": None},
                    "usage": {"output_tokens": out_tok},
                },
            )
        )
        evs.append(_sse_event("message_stop", {"type": "message_stop"}))
        return evs


async def _stream_translated_anthropic_sse(
    *,
    rt: GatewayRuntime,
    request: Request,
    outcome: ProceedOutcome,
    upstream_messages: list[dict[str, Any]],
    upstream_model_id: str,
    model: str,
    msg_id: str,
    in_tok: int,
    temperature: float | None,
    max_tokens: int,
    extra_params: dict[str, Any],
) -> AsyncIterator[str]:
    translator = _AnthropicSseTranslator()
    async with outcome.egress.open() as egress:
        yield _sse_event(
            "message_start",
            {
                "type": "message_start",
                "message": {
                    "id": msg_id,
                    "type": "message",
                    "role": "assistant",
                    "content": [],
                    "model": model,
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": in_tok, "output_tokens": 0},
                },
            },
        )
        try:
            async for ev in rt.upstream.stream_chat_events(
                upstream_messages,
                model=upstream_model_id,
                session_id=outcome.session_id,
                upstream_mode_override=outcome.upstream_override,
                temperature=temperature,
                max_tokens=max_tokens,
                allow_fallback_mock=False,
                extra_params=extra_params,
            ):
                if await request.is_disconnected():
                    break
                for out_ev in translator.handle_event(ev, egress):
                    yield out_ev
        except UpstreamStreamError as uerr:
            yield _sse_event(
                "error",
                {
                    "type": "error",
                    "error": {"type": "api_error", "code": uerr.reason_code, "message": str(uerr)},
                },
            )
            return

        for out_ev in translator.finalize(egress):
            yield out_ev


def _build_anthropic_nonstream_blocks(
    final_reasoning: str,
    final_reply: str,
    restored_tcs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    content_blocks: list[dict[str, Any]] = []
    if final_reasoning:
        content_blocks.append({"type": "thinking", "thinking": final_reasoning})
    if final_reply or not restored_tcs:
        content_blocks.append({"type": "text", "text": final_reply})
    for tc in restored_tcs:
        raw_fn2 = tc.get("function")
        fn2: dict[str, Any] = raw_fn2 if isinstance(raw_fn2, dict) else {}
        raw_args = fn2.get("arguments", "{}")
        parsed_input: dict[str, Any]
        if isinstance(raw_args, dict):
            parsed_input = raw_args
        elif isinstance(raw_args, str) and raw_args.strip():
            try:
                loaded = json.loads(raw_args)
                parsed_input = loaded if isinstance(loaded, dict) else {"value": loaded}
            except json.JSONDecodeError:
                parsed_input = {"raw": raw_args}
        else:
            parsed_input = {}
        content_blocks.append(
            {
                "type": "tool_use",
                "id": str(tc.get("id") or f"toolu_{uuid.uuid4().hex[:12]}"),
                "name": str(fn2.get("name") or ""),
                "input": parsed_input,
            }
        )
    return content_blocks


async def _complete_translated_anthropic(
    *,
    rt: GatewayRuntime,
    outcome: ProceedOutcome,
    upstream_messages: list[dict[str, Any]],
    upstream_model_id: str,
    model: str,
    msg_id: str,
    in_tok: int,
    temperature: float | None,
    max_tokens: int,
    extra_params: dict[str, Any],
) -> JSONResponse:
    base_headers = outcome.headers
    try:
        comp = await rt.upstream.complete_chat_structured(
            upstream_messages,
            model=upstream_model_id,
            session_id=outcome.session_id,
            upstream_mode_override=outcome.upstream_override,
            temperature=temperature,
            max_tokens=max_tokens,
            allow_fallback_mock=False,
            extra_params=extra_params,
        )
    except UpstreamStreamError as uerr:
        http_status = uerr.status_code if (uerr.status_code is not None and 400 <= uerr.status_code < 500) else 502
        return JSONResponse(
            status_code=http_status,
            headers=base_headers,
            content={
                "type": "error",
                "error": {"type": "api_error", "code": uerr.reason_code, "message": str(uerr)},
            },
        )

    async with outcome.egress.open() as egress:
        final_reply = egress.restore_text(comp.content)
        final_reasoning = egress.restore_text(comp.reasoning_content) if comp.reasoning_content else ""
        restored_tcs = egress.restore_tool_calls(comp.tool_calls)

    content_blocks = _build_anthropic_nonstream_blocks(final_reasoning, final_reply, restored_tcs)
    anth_stop_reason = _map_finish_reason_to_anthropic(comp.finish_reason, has_tool_use=bool(restored_tcs))
    if comp.usage is not None:
        usage_out = {
            "input_tokens": int(comp.usage.get("prompt_tokens", in_tok)),
            "output_tokens": int(comp.usage.get("completion_tokens", max(1, len(final_reply) // 2))),
        }
    else:
        usage_out = {
            "input_tokens": in_tok,
            "output_tokens": max(1, (len(final_reply) + len(json.dumps(restored_tcs, ensure_ascii=False))) // 2),
        }

    # Strict pure Anthropic JSON schema (PrismGuard telemetry lives cleanly in X-PrismGuard-* headers!)
    return JSONResponse(
        headers=base_headers,
        content={
            "id": msg_id,
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": content_blocks,
            "stop_reason": anth_stop_reason,
            "stop_sequence": None,
            "usage": usage_out,
        },
    )


@router.post(
    "/v1/messages",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def anthropic_messages_proxy(
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("JSON body must be an object")
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"type": "error", "error": {"type": "invalid_request_error", "message": f"Invalid JSON: {exc}"}},
        )

    raw_messages = body.get("messages") or []
    if not isinstance(raw_messages, list):
        return JSONResponse(
            status_code=400,
            content={"type": "error", "error": {"type": "invalid_request_error", "message": "'messages' must be an array"}},
        )

    raw_system = body.get("system")
    stream: bool = bool(body.get("stream", False))
    temperature: float | None = (
        _safe_float(body.get("temperature"), 0.2) if body.get("temperature") is not None else None
    )
    max_tokens: int = _safe_int(body.get("max_tokens"), 1200)
    extra_params = _extract_anthropic_openai_extra_params(body)

    unified_messages: list[dict[str, Any]] = []
    if raw_system is not None:
        unified_messages.append({"role": "system", "content": raw_system})
    for m in raw_messages:
        if isinstance(m, dict):
            unified_messages.append({"role": m.get("role", "user"), "content": m.get("content", "")})

    native_configured = rt.upstream.is_native_anthropic_configured()
    native_eligible = (
        native_configured
        and not is_method_monkeypatched(rt.upstream, "complete_chat")
        and not is_method_monkeypatched(rt.upstream, "stream_chat_deltas")
    )

    outcome = await rt.gateway.admit(
        IngressRequest(
            request=request,
            raw_body=body,
            unified_messages=unified_messages,
            for_anthropic_native_check=native_configured,
            upstream_mode_label_fn=lambda eff: (
                f"anthropic-native:{eff}" if (eff == "live" and native_eligible) else f"anthropic:{eff}"
            ),
        ),
        ANTHROPIC_MESSAGES_CODEC,
    )
    if isinstance(outcome, BlockedOutcome):
        return ANTHROPIC_MESSAGES_CODEC.format_block_response(outcome)

    cloaked_raw_tools, cloaked_raw_tool_choice, cloaked_stop_sequences, cloaked_metadata = (
        _apply_anthropic_schema_overrides(body, outcome.schema_overrides, extra_params)
    )

    # Native Anthropic upstream passthrough (preserves thinking, signature, redacted_thinking, cache_control, document, is_error!)
    if outcome.effective_upstream == "live" and native_eligible:
        native_payload = _build_native_anthropic_payload(
            body,
            raw_system,
            outcome.forward_messages,
            cloaked_raw_tools=cloaked_raw_tools,
            cloaked_raw_tool_choice=cloaked_raw_tool_choice,
            cloaked_stop_sequences=cloaked_stop_sequences,
            cloaked_metadata=cloaked_metadata,
        )
        return await _proxy_native_anthropic(
            rt=rt,
            request=request,
            outcome=outcome,
            native_payload=native_payload,
            stream=stream,
        )

    model: str = str(body.get("model") or outcome.policy.upstream_model)
    upstream_messages = _translate_anthropic_messages_to_openai(outcome.forward_messages)
    upstream_model_id = resolve_upstream_model(model, outcome.policy.upstream_model)
    msg_id = f"msg_{outcome.inspect_result.request_id}"
    in_tok = max(1, outcome.input_char_count // 2)

    if stream:
        return StreamingResponse(
            _stream_translated_anthropic_sse(
                rt=rt,
                request=request,
                outcome=outcome,
                upstream_messages=upstream_messages,
                upstream_model_id=upstream_model_id,
                model=model,
                msg_id=msg_id,
                in_tok=in_tok,
                temperature=temperature,
                max_tokens=max_tokens,
                extra_params=extra_params,
            ),
            media_type="text/event-stream",
            headers=outcome.headers,
        )

    return await _complete_translated_anthropic(
        rt=rt,
        outcome=outcome,
        upstream_messages=upstream_messages,
        upstream_model_id=upstream_model_id,
        model=model,
        msg_id=msg_id,
        in_tok=in_tok,
        temperature=temperature,
        max_tokens=max_tokens,
        extra_params=extra_params,
    )
