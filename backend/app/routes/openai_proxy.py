"""Standard OpenAI-Compatible Proxy Routes: GET /v1/models & POST /v1/chat/completions."""

from __future__ import annotations

import asyncio
import json
import time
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
    _count_multimodal_images,
    _derive_conversation_session_id,
    _extract_last_user_content,
    _extract_message_inspect_segments,
    _safe_float,
    _safe_int,
    extract_openai_extra_params,
    resolve_upstream_model,
    restore_tool_calls,
)
from app.routes.security import enforce_rate_limit, resolve_upstream_override
from app.schemas import NumericCloakProfile, PolicyMode

router = APIRouter()


@router.get("/v1/models")
def openai_list_models() -> dict[str, Any]:
    pol = settings.get_policy_snapshot()
    now = int(time.time())
    model_ids = [
        pol.upstream_model,
        "prismguard-auto",
        "gpt-4o",
        "deepseek-chat",
        "claude-sonnet-4-5",
    ]
    seen: set[str] = set()
    data = []
    for mid in model_ids:
        if mid in seen:
            continue
        seen.add(mid)
        data.append({"id": mid, "object": "model", "created": now, "owned_by": "prismguard"})
    return {"object": "list", "data": data}


@router.post("/v1/chat/completions", dependencies=[Depends(enforce_rate_limit)])
async def openai_chat_completions(request: Request):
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
            content={"error": {"type": "invalid_request_error", "message": f"Invalid JSON: {exc}"}},
        )

    messages: list[dict[str, Any]] = body.get("messages") or []
    if not isinstance(messages, list):
        return JSONResponse(
            status_code=400,
            content={"error": {"type": "invalid_request_error", "message": "'messages' must be an array"}},
        )

    stream: bool = bool(body.get("stream", False))
    model: str | None = body.get("model") if isinstance(body.get("model"), str) else None
    temperature: float = _safe_float(body.get("temperature"), 0.2)
    max_tokens: int = _safe_int(
        body.get("max_completion_tokens") if body.get("max_completion_tokens") is not None else body.get("max_tokens"),
        4096,
    )
    extra_params = extract_openai_extra_params(body)

    session_id = _derive_conversation_session_id(request, messages, fallback_prefix="s")
    mode_hdr = request.headers.get("x-prismguard-mode")
    mode_override: PolicyMode | None = mode_hdr if mode_hdr in {"strict", "smart_cloak"} else None
    num_prof_hdr = request.headers.get("x-prismguard-numeric-profile")
    eff_num_profile: NumericCloakProfile = (
        num_prof_hdr if num_prof_hdr in VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
    )
    upstream_hdr = resolve_upstream_override(request, request.headers.get("x-prismguard-upstream"), pol)

    _, last_user_text = _extract_last_user_content(messages)
    img_guard_hdr = request.headers.get("x-prismguard-image-guard")
    eff_img_guard = img_guard_hdr if img_guard_hdr in {"audit", "block", "allow"} else pol.multimodal_image_guard
    multimodal_img_count = _count_multimodal_images(messages)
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
            upstream_mode="none (multimodal image blocked)",
            prompt_preview=f"[MULTIMODAL IMAGE x{multimodal_img_count}] {last_user_text[:120]}",
            cloaked_preview="[BLOCKED AT INGRESS - MULTIMODAL IMAGE GUARD - 0 BYTES EGRESS]",
            hits_summary=[{"category": "multimodal_image_bypass", "count": multimodal_img_count}],
        )
        return JSONResponse(
            status_code=403,
            headers={
                "X-PrismGuard-Request-Id": req_id,
                "X-PrismGuard-Decision": "BLOCK",
                "X-PrismGuard-Mode": mode_override or pol.mode,
                "X-PrismGuard-Session": session_id,
                "X-PrismGuard-Multimodal-Images": str(multimodal_img_count),
                "X-PrismGuard-Detect-Ms": "0.05",
            },
            content={
                "error": {
                    "type": "prismguard_multimodal_blocked",
                    "message": f"多模态图像 Fail-Closed 守卫已拦截 {multimodal_img_count} 张未脱敏图片外发（防止截图绕过文本网关，0 字节外发）",
                    "request_id": req_id,
                    "risk_category": "multimodal_image_bypass",
                    "image_count": multimodal_img_count,
                }
            },
        )

    # Inspect EACH message/tool_call turn independently (zero cross-turn public-keyword poisoning!)
    inspect_segments: list[str] = []
    for m in messages:
        if isinstance(m, dict):
            inspect_segments.extend(_extract_message_inspect_segments(m))

    inspect_res, per_seg = await rt.decision.inspect_many_with_l1_async(
        inspect_segments,
        pol,
        mode_override,
        async_client=rt.upstream.get_async_client(),
    )
    eff_upstream = rt.upstream.effective_mode(upstream_hdr)

    base_headers = {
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
            upstream_mode="none (blocked)",
            prompt_preview=last_user_text,
            cloaked_preview="[BLOCKED AT INGRESS - 0 BYTES EGRESS]",
            hits_summary=[h.model_dump() for h in inspect_res.hits],
        )
        return JSONResponse(
            status_code=403,
            headers=base_headers,
            content={
                "error": {
                    "type": "prismguard_blocked",
                    "message": inspect_res.safe_reason,
                    "request_id": inspect_res.request_id,
                    "risk_category": inspect_res.risk_category,
                    "latency_ms": inspect_res.latency.model_dump(),
                }
            },
        )

    forward_messages = [dict(m) for m in messages if isinstance(m, dict)]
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
                upstream_mode="none (fail-closed zero-mapping)",
                prompt_preview=last_user_text,
                cloaked_preview="[BLOCKED FAIL-CLOSED - 0 MAPPINGS]",
                hits_summary=[h.model_dump() for h in inspect_res.hits],
            )
            return JSONResponse(
                status_code=403,
                headers=base_headers,
                content={
                    "error": {
                        "type": "prismguard_blocked",
                        "message": "检出无明确替换锚点的改写机密，按 Fail-Closed 升级阻断（外发 0 字节）",
                        "request_id": inspect_res.request_id,
                        "risk_category": inspect_res.risk_category,
                    }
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
        upstream_mode=eff_upstream,
        prompt_preview=last_user_text,
        cloaked_preview=cloaked_preview,
        hits_summary=[h.model_dump() for h in inspect_res.hits],
    )

    created_ts = int(time.time())
    resp_model = model or pol.upstream_model
    upstream_model_id = resolve_upstream_model(model, pol.upstream_model)

    if stream:
        async def _openai_sse_gen() -> AsyncIterator[str]:
            total_restores = 0
            tool_restorers: dict[int, StreamRestorer] = {}
            saw_tool_calls = False
            final_finish_reason = "stop"
            upstream_usage: dict[str, Any] | None = None

            init_chunk = {
                "id": f"chatcmpl-{inspect_res.request_id}",
                "object": "chat.completion.chunk",
                "created": created_ts,
                "model": resp_model,
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}],
            }
            yield f"data: {json.dumps(init_chunk, ensure_ascii=False)}\n\n"

            try:
                async for ev in rt.upstream.stream_chat_events(
                    forward_messages,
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
                            chunk = {
                                "id": f"chatcmpl-{inspect_res.request_id}",
                                "object": "chat.completion.chunk",
                                "created": created_ts,
                                "model": resp_model,
                                "choices": [{"index": 0, "delta": {"content": out_txt}, "finish_reason": None}],
                            }
                            yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
                    elif ev.type == "tool_call_delta" and ev.tool_call is not None:
                        saw_tool_calls = True
                        tc = ev.tool_call
                        idx = int(tc.get("index", 0) or 0)
                        out_tc: dict[str, Any] = {"index": idx}
                        if tc.get("id"):
                            out_tc["id"] = tc["id"]
                        if tc.get("type"):
                            out_tc["type"] = tc["type"]
                        fn = tc.get("function")
                        if isinstance(fn, dict):
                            out_fn: dict[str, Any] = {}
                            if fn.get("name") is not None:
                                out_fn["name"] = fn["name"]
                            if isinstance(fn.get("arguments"), str):
                                raw_arg = fn["arguments"]
                                if vault_for_restore is not None:
                                    tr = tool_restorers.get(idx)
                                    if tr is None:
                                        tr = StreamRestorer(vault_for_restore)
                                        tool_restorers[idx] = tr
                                    restored_arg, traces = tr.feed(raw_arg)
                                    total_restores += len(traces)
                                    if restored_arg or ("name" in out_fn) or ("id" in out_tc):
                                        out_fn["arguments"] = restored_arg
                                else:
                                    out_fn["arguments"] = raw_arg
                            if out_fn:
                                out_tc["function"] = out_fn
                        if len(out_tc) > 1:
                            chunk = {
                                "id": f"chatcmpl-{inspect_res.request_id}",
                                "object": "chat.completion.chunk",
                                "created": created_ts,
                                "model": resp_model,
                                "choices": [{"index": 0, "delta": {"tool_calls": [out_tc]}, "finish_reason": None}],
                            }
                            yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
                    elif ev.type == "usage" and ev.usage is not None:
                        upstream_usage = ev.usage
                    elif ev.type == "finish_reason" and ev.finish_reason:
                        final_finish_reason = ev.finish_reason
            except UpstreamStreamError as uerr:
                err_chunk = {
                    "id": f"chatcmpl-{inspect_res.request_id}",
                    "object": "chat.completion.chunk",
                    "created": created_ts,
                    "model": resp_model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "error"}],
                    "error": {
                        "type": "prismguard_upstream_error",
                        "code": uerr.reason_code,
                        "message": str(uerr),
                    },
                }
                yield f"data: {json.dumps(err_chunk, ensure_ascii=False)}\n\n"
                yield "data: [DONE]\n\n"
                return

            if restorer is not None:
                rem, traces = restorer.flush()
                total_restores += len(traces)
                if rem:
                    chunk = {
                        "id": f"chatcmpl-{inspect_res.request_id}",
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": resp_model,
                        "choices": [{"index": 0, "delta": {"content": rem}, "finish_reason": None}],
                    }
                    yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"

            for idx in sorted(tool_restorers):
                rem_arg, traces = tool_restorers[idx].flush()
                total_restores += len(traces)
                if rem_arg:
                    chunk = {
                        "id": f"chatcmpl-{inspect_res.request_id}",
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": resp_model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"tool_calls": [{"index": idx, "function": {"arguments": rem_arg}}]},
                                "finish_reason": None,
                            }
                        ],
                    }
                    yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"

            if total_restores > 0:
                await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)

            stop_reason = "tool_calls" if (saw_tool_calls and final_finish_reason == "stop") else final_finish_reason
            stop_chunk = {
                "id": f"chatcmpl-{inspect_res.request_id}",
                "object": "chat.completion.chunk",
                "created": created_ts,
                "model": resp_model,
                "choices": [{"index": 0, "delta": {}, "finish_reason": stop_reason}],
            }
            yield f"data: {json.dumps(stop_chunk, ensure_ascii=False)}\n\n"

            if upstream_usage is not None:
                usage_chunk = {
                    "id": f"chatcmpl-{inspect_res.request_id}",
                    "object": "chat.completion.chunk",
                    "created": created_ts,
                    "model": resp_model,
                    "choices": [],
                    "usage": upstream_usage,
                }
                yield f"data: {json.dumps(usage_chunk, ensure_ascii=False)}\n\n"

            yield "data: [DONE]\n\n"

        return StreamingResponse(_openai_sse_gen(), media_type="text/event-stream", headers=base_headers)

    try:
        comp = await rt.upstream.complete_chat_structured(
            forward_messages,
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
                "error": {
                    "type": "prismguard_upstream_error",
                    "code": uerr.reason_code,
                    "message": str(uerr),
                    "request_id": inspect_res.request_id,
                }
            },
        )

    total_restores = 0
    if restorer is not None and comp.content:
        out1, tr1 = restorer.feed(comp.content)
        out2, tr2 = restorer.flush()
        final_reply = out1 + out2
        total_restores += len(tr1) + len(tr2)
    else:
        final_reply = comp.content

    restored_tcs, tc_restores = restore_tool_calls(comp.tool_calls, vault_for_restore)
    total_restores += tc_restores
    if total_restores > 0:
        await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)

    msg_obj: dict[str, Any] = {
        "role": "assistant",
        "content": final_reply if (final_reply or not restored_tcs) else None,
    }
    if restored_tcs:
        msg_obj["tool_calls"] = restored_tcs

    finish_reason = "tool_calls" if (restored_tcs and comp.finish_reason == "stop") else (comp.finish_reason or "stop")

    if comp.usage is not None:
        usage_payload = comp.usage
    else:
        in_tok = max(1, sum(len(s) for s in inspect_segments) // 2)
        out_tok = max(1, (len(final_reply) + len(json.dumps(restored_tcs, ensure_ascii=False))) // 2)
        usage_payload = {"prompt_tokens": in_tok, "completion_tokens": out_tok, "total_tokens": in_tok + out_tok}

    return JSONResponse(
        headers=base_headers,
        content={
            "id": f"chatcmpl-{inspect_res.request_id}",
            "object": "chat.completion",
            "created": created_ts,
            "model": resp_model,
            "choices": [
                {
                    "index": 0,
                    "message": msg_obj,
                    "finish_reason": finish_reason,
                }
            ],
            "usage": usage_payload,
            "prismguard": {
                "decision": inspect_res.action,
                "detect_ms": inspect_res.latency.total_detect_ms,
                "cloaked_request_preview": cloaked_preview,
                "arbiter": inspect_res.arbiter.model_dump(),
            },
        },
    )
