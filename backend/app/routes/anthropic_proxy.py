"""Standard Anthropic Messages API Proxy Routes: /v1/messages & /v1/messages/count_tokens.

Full protocol translation:
- Anthropic `messages` (text, image, tool_use -> OpenAI assistant.tool_calls, tool_result -> OpenAI role='tool')
- Anthropic `tools` / `tool_choice` / `top_p` / `stop_sequences` -> OpenAI equivalents
- Upstream OpenAI `tool_calls` (streaming & non-streaming) -> native Anthropic `tool_use` content blocks
  with `content_block_start`, `input_json_delta`, `content_block_stop`, and `stop_reason: "tool_use"`,
  including sliding-window `StreamRestorer` restoration over tool arguments!
- Honest non-virtual model routing (respects client model name when not a virtual alias).
"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import SessionVault
from app.config import settings
from app.proxy.upstream import UpstreamStreamError
from app.routes.proxy_helpers import (
    VALID_NUMERIC_PROFILES,
    _FailClosedZeroMappingError,
    _cloak_messages_with_inspected,
    _collect_json_strings,
    _content_to_plain_text,
    _count_multimodal_images,
    _derive_conversation_session_id,
    _extract_last_user_content,
    _extract_message_inspect_segments,
    _safe_float,
    _safe_int,
    _sse_event,
    resolve_upstream_model,
    restore_tool_calls,
)
from app.routes.security import enforce_rate_limit, resolve_upstream_override
from app.schemas import NumericCloakProfile, PolicyMode

router = APIRouter()


def _translate_anthropic_tools(raw_tools: Any) -> list[dict[str, Any]] | None:
    if not isinstance(raw_tools, list) or not raw_tools:
        return None
    out: list[dict[str, Any]] = []
    for t in raw_tools:
        if not isinstance(t, dict):
            continue
        if t.get("type") == "function" and isinstance(t.get("function"), dict):
            out.append(t)
            continue
        name = t.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        fn_def: dict[str, Any] = {"name": name}
        if isinstance(t.get("description"), str):
            fn_def["description"] = t["description"]
        schema = t.get("input_schema") if isinstance(t.get("input_schema"), dict) else {"type": "object", "properties": {}}
        fn_def["parameters"] = schema
        out.append({"type": "function", "function": fn_def})
    return out or None


def _translate_anthropic_tool_choice(raw_choice: Any) -> Any:
    if raw_choice is None:
        return None
    if isinstance(raw_choice, str):
        return raw_choice
    if isinstance(raw_choice, dict):
        ctype = str(raw_choice.get("type") or "").lower()
        if ctype == "auto":
            return "auto"
        if ctype == "any":
            return "required"
        if ctype == "none":
            return "none"
        if ctype == "tool" and isinstance(raw_choice.get("name"), str):
            return {"type": "function", "function": {"name": raw_choice["name"]}}
    return None


def _translate_anthropic_messages_to_openai(forward_messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Translate cloaked Anthropic messages into native OpenAI messages preserving tool_use, tool_result & images."""
    oai_messages: list[dict[str, Any]] = []
    for m in forward_messages:
        role = str(m.get("role", "user"))
        content = m.get("content", "")

        if role == "system":
            oai_messages.append({"role": "system", "content": _content_to_plain_text(content)})
            continue

        if isinstance(content, str):
            oai_messages.append({"role": role, "content": content})
            continue

        if not isinstance(content, list):
            oai_messages.append({"role": role, "content": _content_to_plain_text(content)})
            continue

        if role == "assistant":
            text_parts: list[str] = []
            tool_calls: list[dict[str, Any]] = []
            for part in content:
                if isinstance(part, str):
                    if part:
                        text_parts.append(part)
                elif isinstance(part, dict):
                    ptype = part.get("type")
                    if ptype == "text" and isinstance(part.get("text"), str):
                        text_parts.append(part["text"])
                    elif ptype == "tool_use":
                        raw_inp = part.get("input", {})
                        args_str = raw_inp if isinstance(raw_inp, str) else json.dumps(raw_inp, ensure_ascii=False)
                        tool_calls.append(
                            {
                                "id": str(part.get("id") or f"call_{uuid.uuid4().hex[:12]}"),
                                "type": "function",
                                "function": {
                                    "name": str(part.get("name", "")),
                                    "arguments": args_str,
                                },
                            }
                        )
            msg_out: dict[str, Any] = {
                "role": "assistant",
                "content": "\n".join(text_parts) if text_parts else (None if tool_calls else ""),
            }
            if tool_calls:
                msg_out["tool_calls"] = tool_calls
            oai_messages.append(msg_out)
            continue

        # User (or other) message: extract Anthropic tool_result blocks into OpenAI role='tool' messages,
        # and preserve remaining text & image blocks cleanly!
        tool_result_msgs: list[dict[str, Any]] = []
        user_parts: list[dict[str, Any]] = []
        has_image = False

        for part in content:
            if isinstance(part, str):
                if part:
                    user_parts.append({"type": "text", "text": part})
            elif isinstance(part, dict):
                ptype = part.get("type")
                if ptype == "tool_result":
                    tool_result_msgs.append(
                        {
                            "role": "tool",
                            "tool_call_id": str(part.get("tool_use_id") or ""),
                            "content": _content_to_plain_text(part.get("content", "")),
                        }
                    )
                elif ptype == "text":
                    user_parts.append({"type": "text", "text": str(part.get("text", ""))})
                elif ptype == "image" and isinstance(part.get("source"), dict):
                    src = part["source"]
                    if src.get("type") == "base64":
                        mtype = str(src.get("media_type") or "image/png")
                        b64 = str(src.get("data") or "")
                        user_parts.append({"type": "image_url", "image_url": {"url": f"data:{mtype};base64,{b64}"}})
                        has_image = True
                    elif src.get("type") == "url" and src.get("url"):
                        user_parts.append({"type": "image_url", "image_url": {"url": str(src["url"])}})
                        has_image = True
                elif ptype == "image_url":
                    user_parts.append(part)
                    has_image = True
                else:
                    txt = _content_to_plain_text(part)
                    if txt:
                        user_parts.append({"type": "text", "text": txt})

        oai_messages.extend(tool_result_msgs)
        if user_parts:
            if has_image:
                oai_messages.append({"role": role, "content": user_parts})
            else:
                oai_messages.append(
                    {"role": role, "content": "\n".join(str(p.get("text", "")) for p in user_parts)}
                )

    return oai_messages


def _map_finish_reason_to_anthropic(finish_reason: str | None, *, has_tool_use: bool) -> str:
    if has_tool_use or finish_reason == "tool_calls":
        return "tool_use"
    if finish_reason == "length":
        return "max_tokens"
    return "end_turn"


@router.post("/v1/messages/count_tokens", dependencies=[Depends(enforce_rate_limit)])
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

    segs: list[str] = []
    if body.get("system") is not None:
        _collect_json_strings(body.get("system"), segs)
    for m in body.get("messages") or []:
        if isinstance(m, dict):
            segs.extend(_extract_message_inspect_segments(m))
    est_tokens = max(1, sum(len(s) for s in segs) // 2)
    return {"input_tokens": est_tokens}


@router.post("/v1/messages", dependencies=[Depends(enforce_rate_limit)])
async def anthropic_messages_proxy(request: Request):
    from app.main import get_runtime

    rt = get_runtime()
    pol = settings.get_policy_snapshot()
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
    model: str = str(body.get("model") or pol.upstream_model)
    temperature: float = _safe_float(body.get("temperature"), 0.2)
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

    session_id = _derive_conversation_session_id(request, unified_messages, fallback_prefix="anth")
    mode_hdr = request.headers.get("x-prismguard-mode")
    mode_override: PolicyMode | None = mode_hdr if mode_hdr in {"strict", "smart_cloak"} else None
    num_prof_hdr = request.headers.get("x-prismguard-numeric-profile")
    eff_num_profile: NumericCloakProfile = (
        num_prof_hdr if num_prof_hdr in VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
    )
    upstream_hdr = resolve_upstream_override(request, request.headers.get("x-prismguard-upstream"), pol)

    _, last_user_text = _extract_last_user_content(unified_messages)
    img_guard_hdr = request.headers.get("x-prismguard-image-guard")
    eff_img_guard = img_guard_hdr if img_guard_hdr in {"audit", "block", "allow"} else pol.multimodal_image_guard
    multimodal_img_count = _count_multimodal_images(unified_messages)
    if multimodal_img_count > 0 and eff_img_guard == "block":
        req_id = f"req_{uuid.uuid4().hex[:12]}"
        await asyncio.to_thread(
            rt.audit.record,
            req_id=req_id,
            session_id=session_id,
            mode=mode_override or pol.mode,
            action="BLOCK",
            risk_category="multimodal_image_bypass",
            l1_ms=0.05,
            l2_ms=0.0,
            cloak_ms=0.0,
            total_detect_ms=0.05,
            upstream_mode="none (anthropic multimodal image blocked)",
            prompt_preview=f"[MULTIMODAL IMAGE x{multimodal_img_count}] {last_user_text[:120]}",
            cloaked_preview="[BLOCKED AT INGRESS - MULTIMODAL IMAGE GUARD - 0 BYTES EGRESS]",
            hits_summary=[{"category": "multimodal_image_bypass", "count": multimodal_img_count}],
        )
        return JSONResponse(
            status_code=403,
            headers={
                "request-id": req_id,
                "X-PrismGuard-Request-Id": req_id,
                "X-PrismGuard-Decision": "BLOCK",
                "X-PrismGuard-Mode": mode_override or pol.mode,
                "X-PrismGuard-Session": session_id,
                "X-PrismGuard-Multimodal-Images": str(multimodal_img_count),
                "X-PrismGuard-Detect-Ms": "0.05",
            },
            content={
                "type": "error",
                "error": {
                    "type": "permission_error",
                    "message": f"[PrismGuard Multimodal BLOCK] 已拦截 {multimodal_img_count} 张未脱敏图片外发（防止截图绕过文本网关，0 字节外发）",
                },
            },
        )

    inspect_segments: list[str] = []
    for m in unified_messages:
        inspect_segments.extend(_extract_message_inspect_segments(m))

    inspect_res, per_seg = await rt.decision.inspect_many_with_l1_async(
        inspect_segments,
        pol,
        mode_override,
        async_client=rt.upstream.get_async_client(),
    )
    eff_upstream = rt.upstream.effective_mode(upstream_hdr)

    base_headers = {
        "request-id": inspect_res.request_id,
        "X-PrismGuard-Request-Id": inspect_res.request_id,
        "X-PrismGuard-Decision": inspect_res.action,
        "X-PrismGuard-Mode": inspect_res.mode,
        "X-PrismGuard-Session": session_id,
        "X-PrismGuard-Detect-Ms": str(inspect_res.latency.total_detect_ms),
    }
    if multimodal_img_count > 0:
        base_headers["X-PrismGuard-Multimodal-Images"] = str(multimodal_img_count)

    if inspect_res.action == "BLOCK":
        await asyncio.to_thread(
            rt.audit.record,
            req_id=inspect_res.request_id,
            session_id=session_id,
            mode=inspect_res.mode,
            action="BLOCK",
            risk_category=inspect_res.risk_category,
            l1_ms=inspect_res.latency.l1_ms,
            l2_ms=inspect_res.latency.l2_ms,
            cloak_ms=0.0,
            total_detect_ms=inspect_res.latency.total_detect_ms,
            upstream_mode="none (anthropic blocked)",
            prompt_preview=last_user_text,
            cloaked_preview="[BLOCKED AT INGRESS - 0 BYTES EGRESS]",
            hits_summary=[h.model_dump() for h in inspect_res.hits],
        )
        return JSONResponse(
            status_code=403,
            headers=base_headers,
            content={
                "type": "error",
                "error": {
                    "type": "permission_error",
                    "message": f"[PrismGuard BLOCK] {inspect_res.safe_reason}",
                },
            },
        )

    forward_messages = [dict(m) for m in unified_messages]
    vault_for_restore: SessionVault | None = None
    restorer: StreamRestorer | None = None
    cloaked_preview = last_user_text
    cloak_ms = 0.0

    if inspect_res.action == "CLOAK" and forward_messages:
        try:
            vault = await asyncio.to_thread(rt.vaults.get_or_create, session_id, False, "proxy")
        except ValueError as exc:
            base_headers["X-PrismGuard-Decision"] = "BLOCK"
            return JSONResponse(
                status_code=403,
                headers=base_headers,
                content={"error": {"type": "prismguard_session_conflict", "message": str(exc)}},
            )
        try:
            forward_messages, cloak_ms, total_mappings = await asyncio.to_thread(
                _cloak_messages_with_inspected, forward_messages, per_seg, rt, vault, eff_num_profile
            )
            if total_mappings == 0:
                raise _FailClosedZeroMappingError(inspect_res.risk_category)
        except _FailClosedZeroMappingError as fc_err:
            inspect_res.action = "BLOCK"
            inspect_res.risk_category = fc_err.risk_category
            base_headers["X-PrismGuard-Decision"] = "BLOCK"
            await asyncio.to_thread(
                rt.audit.record,
                req_id=inspect_res.request_id,
                session_id=session_id,
                mode=inspect_res.mode,
                action="BLOCK",
                risk_category=inspect_res.risk_category,
                l1_ms=inspect_res.latency.l1_ms,
                l2_ms=inspect_res.latency.l2_ms,
                cloak_ms=cloak_ms,
                total_detect_ms=inspect_res.latency.total_detect_ms,
                upstream_mode="none (anthropic fail-closed)",
                prompt_preview=last_user_text,
                cloaked_preview="[BLOCKED FAIL-CLOSED - 0 MAPPINGS]",
                hits_summary=[h.model_dump() for h in inspect_res.hits],
            )
            return JSONResponse(
                status_code=403,
                headers=base_headers,
                content={
                    "type": "error",
                    "error": {
                        "type": "permission_error",
                        "message": "[PrismGuard BLOCK] 检出无明确替换锚点的改写机密，按 Fail-Closed 阻断外发（0 字节）",
                    },
                },
            )
        await asyncio.to_thread(rt.vaults.persist, vault)
        inspect_res.latency.cloak_ms = cloak_ms
        inspect_res.latency.total_detect_ms = round(inspect_res.latency.total_detect_ms + cloak_ms, 3)
        base_headers["X-PrismGuard-Detect-Ms"] = str(inspect_res.latency.total_detect_ms)
        base_headers["X-PrismGuard-Numeric-Profile"] = vault.numeric_profile
        _, cloaked_preview = _extract_last_user_content(forward_messages)
        vault_for_restore = vault
        restorer = StreamRestorer(vault)

    upstream_messages = _translate_anthropic_messages_to_openai(forward_messages)
    upstream_model_id = resolve_upstream_model(model, pol.upstream_model)

    await asyncio.to_thread(
        rt.audit.record,
        req_id=inspect_res.request_id,
        session_id=session_id,
        mode=inspect_res.mode,
        action=inspect_res.action,
        risk_category=inspect_res.risk_category,
        l1_ms=inspect_res.latency.l1_ms,
        l2_ms=inspect_res.latency.l2_ms,
        cloak_ms=cloak_ms,
        total_detect_ms=inspect_res.latency.total_detect_ms,
        upstream_mode=f"anthropic:{eff_upstream}",
        prompt_preview=last_user_text,
        cloaked_preview=cloaked_preview,
        hits_summary=[h.model_dump() for h in inspect_res.hits],
    )

    msg_id = f"msg_{inspect_res.request_id}"
    in_tok = max(1, sum(len(s) for s in inspect_segments) // 2)

    if stream:
        async def _anthropic_sse_gen() -> AsyncIterator[str]:
            total_restores = 0
            out_chars = 0
            next_block_idx = 0
            text_block_idx: int | None = None
            text_block_closed = False
            tool_block_map: dict[int, int] = {}
            tool_restorers: dict[int, StreamRestorer] = {}
            upstream_usage: dict[str, Any] | None = None
            final_finish_reason = "stop"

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
                    if ev.type == "content_delta" and ev.text:
                        if restorer is not None:
                            out_txt, traces = restorer.feed(ev.text)
                            total_restores += len(traces)
                        else:
                            out_txt = ev.text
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
                        # Flush & close any active/pending text block before starting tool_use blocks
                        if not text_block_closed:
                            if restorer is not None:
                                rem_txt, traces = restorer.flush()
                                total_restores += len(traces)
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
                        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                        if tc_idx not in tool_block_map:
                            blk_idx = next_block_idx
                            next_block_idx += 1
                            tool_block_map[tc_idx] = blk_idx
                            tc_id = str(tc.get("id") or f"toolu_{uuid.uuid4().hex[:12]}")
                            tc_name = str(fn.get("name") or "")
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
                            if vault_for_restore is not None:
                                tool_restorers[tc_idx] = StreamRestorer(vault_for_restore)

                        blk_idx = tool_block_map[tc_idx]
                        raw_arg = fn.get("arguments")
                        if isinstance(raw_arg, str) and raw_arg:
                            if tc_idx in tool_restorers:
                                restored_arg, traces = tool_restorers[tc_idx].feed(raw_arg)
                                total_restores += len(traces)
                            else:
                                restored_arg = raw_arg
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

            if not text_block_closed:
                if restorer is not None:
                    rem, traces = restorer.flush()
                    total_restores += len(traces)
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
                if tc_idx in tool_restorers:
                    rem_arg, traces = tool_restorers[tc_idx].flush()
                    total_restores += len(traces)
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

            if total_restores > 0:
                await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)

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
        return JSONResponse(
            status_code=502,
            headers=base_headers,
            content={
                "type": "error",
                "error": {"type": "api_error", "code": uerr.reason_code, "message": str(uerr)},
            },
        )

    total_restores = 0
    if restorer is not None and comp.content:
        o1, t1 = restorer.feed(comp.content)
        o2, t2 = restorer.flush()
        final_reply = o1 + o2
        total_restores += len(t1) + len(t2)
    else:
        final_reply = comp.content

    restored_tcs, tc_restores = restore_tool_calls(comp.tool_calls, vault_for_restore)
    total_restores += tc_restores
    if total_restores > 0:
        await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)

    content_blocks: list[dict[str, Any]] = []
    if final_reply or not restored_tcs:
        content_blocks.append({"type": "text", "text": final_reply})
    for tc in restored_tcs:
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        raw_args = fn.get("arguments", "{}")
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
                "name": str(fn.get("name") or ""),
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
