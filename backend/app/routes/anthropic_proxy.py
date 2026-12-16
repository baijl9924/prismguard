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
from app.proxy.gateway import BlockedOutcome, IngressRequest, is_method_monkeypatched
from app.proxy.upstream import UpstreamStreamError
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

    pol = outcome.policy
    model: str = str(body.get("model") or pol.upstream_model)
    inspect_res = outcome.inspect_result
    base_headers = outcome.headers
    forward_messages = outcome.forward_messages
    session_id = outcome.session_id
    upstream_hdr = outcome.upstream_override
    eff_upstream = outcome.effective_upstream

    cloaked_raw_tools = outcome.schema_overrides.get("tools", body.get("tools"))
    cloaked_raw_tool_choice = outcome.schema_overrides.get("tool_choice", body.get("tool_choice"))
    cloaked_stop_sequences = outcome.schema_overrides.get("stop_sequences", body.get("stop_sequences"))
    cloaked_metadata = outcome.schema_overrides.get("metadata", body.get("metadata"))
    if "tools" in outcome.schema_overrides:
        oai_tools = _translate_anthropic_tools(cloaked_raw_tools)
        if oai_tools is not None:
            extra_params["tools"] = oai_tools
    if "tool_choice" in outcome.schema_overrides:
        oai_tc = _translate_anthropic_tool_choice(cloaked_raw_tool_choice)
        if oai_tc is not None:
            extra_params["tool_choice"] = oai_tc
    if "stop_sequences" in outcome.schema_overrides:
        extra_params["stop"] = cloaked_stop_sequences

    use_native_anthropic = eff_upstream == "live" and native_eligible

    # Native Anthropic upstream passthrough (preserves thinking, signature, redacted_thinking, cache_control, document, is_error!)
    if use_native_anthropic:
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
        anth_ver = request.headers.get("anthropic-version")
        anth_beta = request.headers.get("anthropic-beta")

        if stream:
            async def _native_anth_sse() -> AsyncIterator[str]:
                block_types: dict[int, str] = {}
                block_raw_thinking: dict[int, list[str]] = {}
                block_sig_parts: dict[int, list[str]] = {}
                async with outcome.egress.open() as egress:
                    try:
                        async for ev_name, obj in rt.upstream.stream_anthropic_native(
                            native_payload, anthropic_version=anth_ver, anthropic_beta=anth_beta
                        ):
                            if await request.is_disconnected():
                                break
                            if ev_name == "content_block_start":
                                b_idx = int(obj.get("index", 0) or 0)
                                cb = obj.get("content_block")
                                if isinstance(cb, dict):
                                    cb_type = str(cb.get("type") or "text")
                                    block_types[b_idx] = cb_type
                                    if egress.is_active and cb_type == "tool_use" and isinstance(cb.get("name"), str):
                                        restored_nm = egress.restore_tool_name(cb["name"])
                                        if restored_nm != cb["name"]:
                                            obj2 = dict(obj)
                                            cb2 = dict(cb)
                                            cb2["name"] = restored_nm
                                            obj2["content_block"] = cb2
                                            yield _sse_event(ev_name, obj2)
                                            continue
                            elif egress.is_active and ev_name == "content_block_delta":
                                b_idx = int(obj.get("index", 0) or 0)
                                delta = obj.get("delta") or {}
                                dtype = delta.get("type")
                                if dtype in {"text_delta", "thinking_delta"}:
                                    block_types.setdefault(b_idx, "thinking" if dtype == "thinking_delta" else "text")
                                    field_k = "text" if dtype == "text_delta" else "thinking"
                                    raw_piece = delta.get(field_k, "")
                                    if isinstance(raw_piece, str) and raw_piece:
                                        if dtype == "thinking_delta":
                                            block_raw_thinking.setdefault(b_idx, []).append(raw_piece)
                                        out_p = egress.feed_block_text(b_idx, raw_piece)
                                        if out_p:
                                            obj2 = dict(obj)
                                            d2 = dict(delta)
                                            d2[field_k] = out_p
                                            obj2["delta"] = d2
                                            yield _sse_event(ev_name, obj2)
                                        continue
                                elif dtype == "signature_delta":
                                    # Flush pending thinking_delta BEFORE yielding signature_delta!
                                    rem = egress.flush_block_text(b_idx)
                                    if rem:
                                        yield _sse_event(
                                            "content_block_delta",
                                            {
                                                "type": "content_block_delta",
                                                "index": b_idx,
                                                "delta": {"type": "thinking_delta", "thinking": rem},
                                            },
                                        )
                                    sig_piece = delta.get("signature", "")
                                    if isinstance(sig_piece, str) and sig_piece:
                                        block_sig_parts.setdefault(b_idx, []).append(sig_piece)
                                    yield _sse_event(ev_name, obj)
                                    continue
                                elif dtype == "input_json_delta":
                                    block_types.setdefault(b_idx, "tool_use")
                                    raw_p = delta.get("partial_json", "")
                                    if isinstance(raw_p, str) and raw_p:
                                        out_p = egress.feed_block_tool_json(b_idx, raw_p)
                                        if out_p:
                                            obj2 = dict(obj)
                                            d2 = dict(delta)
                                            d2["partial_json"] = out_p
                                            obj2["delta"] = d2
                                            yield _sse_event(ev_name, obj2)
                                        continue
                            elif egress.is_active and ev_name == "content_block_stop":
                                b_idx = int(obj.get("index", 0) or 0)
                                b_type = block_types.pop(b_idx, "text")
                                rem, is_json = egress.flush_block_any(b_idx)
                                if rem:
                                    if is_json or b_type == "tool_use":
                                        delta_body = {"type": "input_json_delta", "partial_json": rem}
                                    elif b_type == "thinking":
                                        delta_body = {"type": "thinking_delta", "thinking": rem}
                                    else:
                                        delta_body = {"type": "text_delta", "text": rem}
                                    yield _sse_event(
                                        "content_block_delta",
                                        {"type": "content_block_delta", "index": b_idx, "delta": delta_body},
                                    )
                                raw_t_parts = block_raw_thinking.pop(b_idx, None)
                                sig_parts = block_sig_parts.pop(b_idx, None)
                                if raw_t_parts and sig_parts and egress.vault is not None:
                                    remember_signed_thinking(
                                        egress.vault.session_id,
                                        "".join(sig_parts),
                                        "".join(raw_t_parts),
                                    )
                            yield _sse_event(ev_name, obj)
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

            return StreamingResponse(_native_anth_sse(), media_type="text/event-stream", headers=base_headers)

        try:
            native_resp = await rt.upstream.complete_anthropic_native(
                native_payload, anthropic_version=anth_ver, anthropic_beta=anth_beta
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
            restored_resp, total_restores = _restore_native_anthropic_response(native_resp, egress.vault)
            egress.add_restores(total_restores)
        return JSONResponse(headers=base_headers, content=restored_resp)

    upstream_messages = _translate_anthropic_messages_to_openai(forward_messages)
    upstream_model_id = resolve_upstream_model(model, pol.upstream_model)

    msg_id = f"msg_{inspect_res.request_id}"
    in_tok = max(1, outcome.input_char_count // 2)

    if stream:
        async def _anthropic_sse_gen() -> AsyncIterator[str]:
            out_chars = 0
            next_block_idx = 0
            thinking_block_idx: int | None = None
            thinking_block_closed = False
            text_block_idx: int | None = None
            text_block_closed = False
            tool_block_map: dict[int, int] = {}
            upstream_usage: dict[str, Any] | None = None
            final_finish_reason = "stop"

            async with outcome.egress.open() as egress:
                def _close_thinking_events() -> list[str]:
                    nonlocal thinking_block_idx, thinking_block_closed, next_block_idx, out_chars
                    evs: list[str] = []
                    if thinking_block_closed:
                        return evs
                    rem_rc = egress.flush_reasoning()
                    if rem_rc:
                        if thinking_block_idx is None:
                            thinking_block_idx = next_block_idx
                            next_block_idx += 1
                            evs.append(
                                _sse_event(
                                    "content_block_start",
                                    {
                                        "type": "content_block_start",
                                        "index": thinking_block_idx,
                                        "content_block": {"type": "thinking", "thinking": ""},
                                    },
                                )
                            )
                        out_chars += len(rem_rc)
                        evs.append(
                            _sse_event(
                                "content_block_delta",
                                {
                                    "type": "content_block_delta",
                                    "index": thinking_block_idx,
                                    "delta": {"type": "thinking_delta", "thinking": rem_rc},
                                },
                            )
                        )
                    if thinking_block_idx is not None:
                        evs.append(_sse_event("content_block_stop", {"type": "content_block_stop", "index": thinking_block_idx}))
                    thinking_block_closed = True
                    return evs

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
                        session_id=session_id,
                        upstream_mode_override=upstream_hdr,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        allow_fallback_mock=False,
                        extra_params=extra_params,
                    ):
                        if await request.is_disconnected():
                            break
                        if ev.type == "reasoning_delta" and ev.text:
                            out_rc = egress.feed_reasoning(ev.text)
                            if out_rc:
                                if thinking_block_idx is None:
                                    thinking_block_idx = next_block_idx
                                    next_block_idx += 1
                                    yield _sse_event(
                                        "content_block_start",
                                        {
                                            "type": "content_block_start",
                                            "index": thinking_block_idx,
                                            "content_block": {"type": "thinking", "thinking": ""},
                                        },
                                    )
                                out_chars += len(out_rc)
                                yield _sse_event(
                                    "content_block_delta",
                                    {
                                        "type": "content_block_delta",
                                        "index": thinking_block_idx,
                                        "delta": {"type": "thinking_delta", "thinking": out_rc},
                                    },
                                )
                        elif ev.type == "content_delta" and ev.text:
                            if thinking_block_idx is not None and not thinking_block_closed:
                                for cev in _close_thinking_events():
                                    yield cev
                            out_txt = egress.feed_text(ev.text)
                            if out_txt:
                                if text_block_idx is None:
                                    text_block_idx = next_block_idx
                                    next_block_idx += 1
                                    yield _sse_event(
                                        "content_block_start",
                                        {
                                            "type": "content_block_start",
                                            "index": text_block_idx,
                                            "content_block": {"type": "text", "text": ""},
                                        },
                                    )
                                out_chars += len(out_txt)
                                yield _sse_event(
                                    "content_block_delta",
                                    {
                                        "type": "content_block_delta",
                                        "index": text_block_idx,
                                        "delta": {"type": "text_delta", "text": out_txt},
                                    },
                                )
                        elif ev.type == "tool_call_delta" and ev.tool_call is not None:
                            if thinking_block_idx is not None and not thinking_block_closed:
                                for cev in _close_thinking_events():
                                    yield cev
                            if not text_block_closed:
                                rem_txt = egress.flush_text()
                                if rem_txt:
                                    if text_block_idx is None:
                                        text_block_idx = next_block_idx
                                        next_block_idx += 1
                                        yield _sse_event(
                                            "content_block_start",
                                            {
                                                "type": "content_block_start",
                                                "index": text_block_idx,
                                                "content_block": {"type": "text", "text": ""},
                                            },
                                        )
                                    out_chars += len(rem_txt)
                                    yield _sse_event(
                                        "content_block_delta",
                                        {
                                            "type": "content_block_delta",
                                            "index": text_block_idx,
                                            "delta": {"type": "text_delta", "text": rem_txt},
                                        },
                                    )
                                if text_block_idx is not None:
                                    yield _sse_event(
                                        "content_block_stop",
                                        {"type": "content_block_stop", "index": text_block_idx},
                                    )
                                text_block_closed = True

                            tc = ev.tool_call
                            tc_idx = int(tc.get("index", 0) or 0)
                            raw_fn = tc.get("function")
                            fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
                            if tc_idx not in tool_block_map:
                                blk_idx = next_block_idx
                                next_block_idx += 1
                                tool_block_map[tc_idx] = blk_idx
                                tc_id = str(tc.get("id") or f"toolu_{uuid.uuid4().hex[:12]}")
                                tc_name = egress.restore_tool_name(str(fn.get("name") or ""))
                                yield _sse_event(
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

                            blk_idx = tool_block_map[tc_idx]
                            raw_arg = fn.get("arguments")
                            if isinstance(raw_arg, str) and raw_arg:
                                restored_arg = egress.feed_tool_args(tc_idx, raw_arg)
                                if restored_arg:
                                    out_chars += len(restored_arg)
                                    yield _sse_event(
                                        "content_block_delta",
                                        {
                                            "type": "content_block_delta",
                                            "index": blk_idx,
                                            "delta": {"type": "input_json_delta", "partial_json": restored_arg},
                                        },
                                    )
                        elif ev.type == "usage" and ev.usage is not None:
                            upstream_usage = ev.usage
                        elif ev.type == "finish_reason" and ev.finish_reason:
                            final_finish_reason = ev.finish_reason
                except UpstreamStreamError as uerr:
                    yield _sse_event(
                        "error",
                        {
                            "type": "error",
                            "error": {"type": "api_error", "code": uerr.reason_code, "message": str(uerr)},
                        },
                    )
                    return

                if not thinking_block_closed:
                    for cev in _close_thinking_events():
                        yield cev

                if not text_block_closed:
                    rem = egress.flush_text()
                    if rem:
                        if text_block_idx is None:
                            text_block_idx = next_block_idx
                            next_block_idx += 1
                            yield _sse_event(
                                "content_block_start",
                                {
                                    "type": "content_block_start",
                                    "index": text_block_idx,
                                    "content_block": {"type": "text", "text": ""},
                                },
                            )
                        out_chars += len(rem)
                        yield _sse_event(
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": text_block_idx,
                                "delta": {"type": "text_delta", "text": rem},
                            },
                        )
                    if text_block_idx is not None:
                        yield _sse_event("content_block_stop", {"type": "content_block_stop", "index": text_block_idx})

                for tc_idx in sorted(tool_block_map):
                    blk_idx = tool_block_map[tc_idx]
                    rem_arg = egress.flush_tool_args(tc_idx)
                    if rem_arg:
                        out_chars += len(rem_arg)
                        yield _sse_event(
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": blk_idx,
                                "delta": {"type": "input_json_delta", "partial_json": rem_arg},
                            },
                        )
                    yield _sse_event("content_block_stop", {"type": "content_block_stop", "index": blk_idx})

                anth_stop_reason = _map_finish_reason_to_anthropic(
                    final_finish_reason, has_tool_use=bool(tool_block_map)
                )
                out_tok = (
                    int(upstream_usage.get("completion_tokens", 0))
                    if (upstream_usage and upstream_usage.get("completion_tokens") is not None)
                    else max(1, out_chars // 2)
                )
                yield _sse_event(
                    "message_delta",
                    {
                        "type": "message_delta",
                        "delta": {"stop_reason": anth_stop_reason, "stop_sequence": None},
                        "usage": {"output_tokens": out_tok},
                    },
                )
                yield _sse_event("message_stop", {"type": "message_stop"})

        return StreamingResponse(_anthropic_sse_gen(), media_type="text/event-stream", headers=base_headers)

    try:
        comp = await rt.upstream.complete_chat_structured(
            upstream_messages,
            model=upstream_model_id,
            session_id=session_id,
            upstream_mode_override=upstream_hdr,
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

    anth_stop_reason = _map_finish_reason_to_anthropic(
        comp.finish_reason, has_tool_use=bool(restored_tcs)
    )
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
