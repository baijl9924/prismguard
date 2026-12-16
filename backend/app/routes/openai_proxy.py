"""Standard OpenAI-Compatible Proxy Routes: GET /v1/models, POST /v1/chat/completions, POST /v1/embeddings."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.config import settings
from app.proxy.codecs import OPENAI_CHAT_CODEC
from app.proxy.gateway import BlockedOutcome, IngressRequest
from app.proxy.upstream import UpstreamStreamError
from app.routes.proxy_helpers import (
    VALID_NUMERIC_PROFILES,
    _derive_conversation_session_id,
    _safe_float,
    _safe_int,
    apply_shadow_mode,
    audit_record_safe,
    extract_openai_extra_params,
    resolve_upstream_model,
    sanitize_session_id_header,
)
from app.routes.security import (
    enforce_rate_limit,
    resolve_effective_mode,
    resolve_upstream_override,
    verify_client_auth,
)
from app.runtime import GatewayRuntime, require_runtime
from app.schemas import NumericCloakProfile

router = APIRouter()


@router.get("/v1/models", dependencies=[Depends(verify_client_auth)])
def openai_list_models() -> dict[str, Any]:
    pol = settings.get_policy_snapshot()
    now = int(time.time())
    model_ids = [
        pol.upstream_model,
        "prismguard-auto",
        "prismguard-strict",
    ]
    seen: set[str] = set()
    data = []
    for mid in model_ids:
        if mid in seen:
            continue
        seen.add(mid)
        data.append({"id": mid, "object": "model", "created": now, "owned_by": "prismguard"})
    return {"object": "list", "data": data}


@router.post(
    "/v1/chat/completions",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def openai_chat_completions(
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
    # V3.5: Forward temperature & max_tokens ONLY when explicitly provided (preserves o1/o3/o4-mini compatibility!)
    temperature: float | None = (
        _safe_float(body.get("temperature"), 0.2) if body.get("temperature") is not None else None
    )
    max_tokens: int | None = (
        _safe_int(body.get("max_tokens"), 4096) if body.get("max_tokens") is not None else None
    )
    extra_params = extract_openai_extra_params(body)

    outcome = await rt.gateway.admit(
        IngressRequest(
            request=request,
            raw_body=body,
            unified_messages=[m for m in messages if isinstance(m, dict)],
        ),
        OPENAI_CHAT_CODEC,
    )
    if isinstance(outcome, BlockedOutcome):
        return OPENAI_CHAT_CODEC.format_block_response(outcome)

    for sk in ("tools", "functions", "response_format", "tool_choice", "stop", "user"):
        if sk in outcome.schema_overrides and sk in extra_params:
            extra_params[sk] = outcome.schema_overrides[sk]

    pol = outcome.policy
    inspect_res = outcome.inspect_result
    base_headers = outcome.headers
    forward_messages = outcome.forward_messages
    session_id = outcome.session_id
    upstream_hdr = outcome.upstream_override
    eff_mode = outcome.effective_mode
    shadow_would_action = outcome.shadow_would_action
    cloaked_preview = outcome.cloaked_preview

    created_ts = int(time.time())
    resp_model = model or pol.upstream_model
    upstream_model_id = resolve_upstream_model(model, pol.upstream_model)

    if stream:
        async def _openai_sse_gen() -> AsyncIterator[str]:
            saw_tool_calls = False
            final_finish_reason = "stop"
            upstream_usage: dict[str, Any] | None = None

            async with outcome.egress.open() as egress:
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
                        if await request.is_disconnected():
                            break
                        if ev.type == "reasoning_delta" and ev.text:
                            out_rc = egress.feed_reasoning(ev.text)
                            if out_rc:
                                chunk = {
                                    "id": f"chatcmpl-{inspect_res.request_id}",
                                    "object": "chat.completion.chunk",
                                    "created": created_ts,
                                    "model": resp_model,
                                    "choices": [{"index": 0, "delta": {"reasoning_content": out_rc}, "finish_reason": None}],
                                }
                                yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
                        elif ev.type == "content_delta" and ev.text:
                            out_txt = egress.feed_text(ev.text)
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
                                    out_fn["name"] = egress.restore_tool_name(str(fn["name"]))
                                if isinstance(fn.get("arguments"), str):
                                    raw_arg = fn["arguments"]
                                    if egress.is_active:
                                        restored_arg = egress.feed_tool_args(idx, raw_arg)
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

                rem_rc = egress.flush_reasoning()
                if rem_rc:
                    chunk = {
                        "id": f"chatcmpl-{inspect_res.request_id}",
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": resp_model,
                        "choices": [{"index": 0, "delta": {"reasoning_content": rem_rc}, "finish_reason": None}],
                    }
                    yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"

                rem = egress.flush_text()
                if rem:
                    chunk = {
                        "id": f"chatcmpl-{inspect_res.request_id}",
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": resp_model,
                        "choices": [{"index": 0, "delta": {"content": rem}, "finish_reason": None}],
                    }
                    yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"

                for idx, rem_arg in sorted(egress.iter_tool_arg_flushes()):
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
        # V3.5: Pass through upstream 4xx status codes verbatim (400/401/403/404/422/429); 502 only for upstream 5xx/network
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
        final_reasoning = egress.restore_text(comp.reasoning_content)
        restored_tcs = egress.restore_tool_calls(comp.tool_calls)

    msg_obj: dict[str, Any] = {
        "role": "assistant",
        "content": final_reply if (final_reply or not restored_tcs) else None,
    }
    if final_reasoning:
        msg_obj["reasoning_content"] = final_reasoning
    if restored_tcs:
        msg_obj["tool_calls"] = restored_tcs

    finish_reason = "tool_calls" if (restored_tcs and comp.finish_reason == "stop") else (comp.finish_reason or "stop")

    if comp.usage is not None:
        usage_payload = comp.usage
    else:
        in_tok = max(1, outcome.input_char_count // 2)
        out_tok = max(1, (len(final_reply) + len(json.dumps(restored_tcs, ensure_ascii=False))) // 2)
        usage_payload = {"prompt_tokens": in_tok, "completion_tokens": out_tok, "total_tokens": in_tok + out_tok}

    strict_schema_hdr = request.headers.get("x-prismguard-strict-schema", "").strip().lower()
    include_meta_hdr = request.headers.get("x-prismguard-include-meta", "").strip().lower()
    if strict_schema_hdr in {"1", "true", "yes"} or include_meta_hdr in {"0", "false", "no"}:
        include_meta = False
    elif include_meta_hdr in {"1", "true", "yes"}:
        include_meta = True
    else:
        include_meta = not settings.openai_strict_schema

    resp_body: dict[str, Any] = {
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
    }
    if include_meta:
        resp_body["prismguard"] = {
            "decision": inspect_res.action,
            "detect_ms": inspect_res.latency.total_detect_ms,
            "cloaked_request_preview": cloaked_preview,
            "arbiter": inspect_res.arbiter.model_dump(),
            **({"shadow_would_action": shadow_would_action} if eff_mode == "shadow" else {}),
        }

    return JSONResponse(headers=base_headers, content=resp_body)


@router.post(
    "/v1/embeddings",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def openai_embeddings(
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
):
    """Inspected & Conformal-Cloaked OpenAI-Compatible POST /v1/embeddings proxy."""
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

    raw_input = body.get("input")
    if isinstance(raw_input, str):
        input_list = [raw_input]
    elif isinstance(raw_input, list) and raw_input:
        if all(isinstance(x, str) for x in raw_input):
            input_list = list(raw_input)
        else:
            # Raw integer token-ID arrays bypass text inspection -> fail-closed 403!
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "type": "prismguard_blocked",
                        "message": "Fail-Closed: 禁止直接发送预分词 Token ID 数组至 /v1/embeddings（请发送明文字符串以经过网关检测）",
                        "risk_category": "opaque_token_ids_bypass",
                    }
                },
            )
    else:
        return JSONResponse(
            status_code=400,
            content={"error": {"type": "invalid_request_error", "message": "'input' must be a non-empty string or string array"}},
        )

    model = str(body.get("model") or "text-embedding-3-small")
    eff_mode = resolve_effective_mode(request, request.headers.get("x-prismguard-mode"), pol.mode)
    num_prof_hdr = request.headers.get("x-prismguard-numeric-profile")
    eff_num_profile: NumericCloakProfile = (
        num_prof_hdr if num_prof_hdr in VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
    )
    upstream_hdr = resolve_upstream_override(request, request.headers.get("x-prismguard-upstream"), pol)
    session_id = _derive_conversation_session_id(
        request,
        [{"role": "user", "content": input_list[0]}],
        fallback_prefix="emb",
    )
    safe_session_hdr = sanitize_session_id_header(session_id)

    raw_user = body.get("user")
    user_seg = raw_user.strip() if isinstance(raw_user, str) else ""
    has_user_seg = bool(user_seg)
    emb_inspect_list = list(input_list) + ([user_seg] if has_user_seg else [])

    inspect_res, per_seg = await rt.decision.inspect_many_with_l1_async(
        emb_inspect_list,
        pol,
        eff_mode,
        async_client=rt.upstream.get_async_client(),
    )
    inspect_res, shadow_would_action = apply_shadow_mode(inspect_res, eff_mode)
    eff_upstream = rt.upstream.effective_mode(upstream_hdr)

    base_headers: dict[str, str] = {
        "X-PrismGuard-Request-Id": inspect_res.request_id,
        "X-PrismGuard-Decision": inspect_res.action,
        "X-PrismGuard-Mode": inspect_res.mode,
        "X-PrismGuard-Session": safe_session_hdr,
        "X-PrismGuard-Detect-Ms": str(inspect_res.latency.total_detect_ms),
    }
    if eff_mode == "shadow":
        base_headers["X-PrismGuard-Shadow"] = "true"
        base_headers["X-PrismGuard-Shadow-Would-Action"] = shadow_would_action or "PASS"
    if getattr(inspect_res.l2_scores, "conformal_abstained", False):
        base_headers["X-PrismGuard-Conformal-Abstained"] = "true"

    preview_in = input_list[0][:160]
    if inspect_res.action == "BLOCK":
        await asyncio.to_thread(
            audit_record_safe,
            rt.audit,
            req_id=inspect_res.request_id,
            session_id=session_id,
            mode=inspect_res.mode,
            action="BLOCK",
            risk_category=inspect_res.risk_category,
            l1_ms=inspect_res.latency.l1_ms,
            l2_ms=inspect_res.latency.l2_ms,
            cloak_ms=0.0,
            total_detect_ms=inspect_res.latency.total_detect_ms,
            upstream_mode="none (embeddings blocked)",
            prompt_preview=preview_in,
            cloaked_preview="[BLOCKED AT INGRESS - EMBEDDINGS 0 BYTES EGRESS]",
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
                }
            },
        )

    forward_inputs = list(input_list)
    forward_user: str | None = raw_user if isinstance(raw_user, str) else None
    cloak_ms = 0.0
    if inspect_res.action == "CLOAK":
        try:
            vault = await asyncio.to_thread(rt.vaults.get_or_create, session_id, False, "proxy")
        except ValueError as exc:
            base_headers["X-PrismGuard-Decision"] = "BLOCK"
            return JSONResponse(
                status_code=403,
                headers=base_headers,
                content={"error": {"type": "prismguard_session_conflict", "message": str(exc)}},
            )
        cloaked_items: list[str] = []
        total_maps = 0
        for idx, txt in enumerate(input_list):
            seg_res, seg_l1 = per_seg[idx]
            if seg_res.action == "PASS":
                cloaked_items.append(txt)
                continue
            c_res = await asyncio.to_thread(
                rt.scaler.cloak_text,
                txt,
                seg_l1,
                vault,
                numeric_profile=eff_num_profile,
                append_delegation_brief=False,
                policy=pol,
            )
            if len(c_res.mappings) == 0:
                base_headers["X-PrismGuard-Decision"] = "BLOCK"
                await asyncio.to_thread(
                    audit_record_safe,
                    rt.audit,
                    req_id=inspect_res.request_id,
                    session_id=session_id,
                    mode=inspect_res.mode,
                    action="BLOCK",
                    risk_category=seg_res.risk_category,
                    l1_ms=inspect_res.latency.l1_ms,
                    l2_ms=inspect_res.latency.l2_ms,
                    cloak_ms=round(cloak_ms, 3),
                    total_detect_ms=inspect_res.latency.total_detect_ms,
                    upstream_mode="none (embeddings fail-closed)",
                    prompt_preview=preview_in,
                    cloaked_preview="[BLOCKED FAIL-CLOSED - 0 MAPPINGS]",
                    hits_summary=[h.model_dump() for h in inspect_res.hits],
                )
                return JSONResponse(
                    status_code=403,
                    headers=base_headers,
                    content={
                        "error": {
                            "type": "prismguard_blocked",
                            "message": "向量化输入含无明确替换锚点的敏感机密，按 Fail-Closed 阻断外发（0 字节）",
                            "request_id": inspect_res.request_id,
                            "risk_category": seg_res.risk_category,
                        }
                    },
                )
            cloak_ms += c_res.cloak_ms
            total_maps += len(c_res.mappings)
            cloaked_items.append(c_res.cloaked_text)

        if has_user_seg and isinstance(raw_user, str):
            u_res, u_l1 = per_seg[len(input_list)]
            if u_res.action != "PASS":
                cu = await asyncio.to_thread(
                    rt.scaler.cloak_text,
                    raw_user,
                    u_l1,
                    vault,
                    numeric_profile=eff_num_profile,
                    append_delegation_brief=False,
                    policy=pol,
                )
                if len(cu.mappings) == 0:
                    base_headers["X-PrismGuard-Decision"] = "BLOCK"
                    return JSONResponse(
                        status_code=403,
                        headers=base_headers,
                        content={
                            "error": {
                                "type": "prismguard_blocked",
                                "message": "向量化 user 字段含敏感机密，按 Fail-Closed 阻断外发（0 字节）",
                                "request_id": inspect_res.request_id,
                                "risk_category": u_res.risk_category,
                            }
                        },
                    )
                cloak_ms += cu.cloak_ms
                total_maps += len(cu.mappings)
                forward_user = cu.cloaked_text

        await asyncio.to_thread(rt.vaults.persist, vault)
        forward_inputs = cloaked_items
        inspect_res.latency.cloak_ms = round(cloak_ms, 3)
        inspect_res.latency.total_detect_ms = round(inspect_res.latency.total_detect_ms + cloak_ms, 3)
        base_headers["X-PrismGuard-Detect-Ms"] = str(inspect_res.latency.total_detect_ms)

    await asyncio.to_thread(
        audit_record_safe,
        rt.audit,
        req_id=inspect_res.request_id,
        session_id=session_id,
        mode=inspect_res.mode,
        action=inspect_res.action,
        risk_category=inspect_res.risk_category,
        l1_ms=inspect_res.latency.l1_ms,
        l2_ms=inspect_res.latency.l2_ms,
        cloak_ms=round(cloak_ms, 3),
        total_detect_ms=inspect_res.latency.total_detect_ms,
        upstream_mode=f"embeddings:{eff_upstream}",
        prompt_preview=preview_in,
        cloaked_preview=forward_inputs[0][:160],
        hits_summary=[h.model_dump() for h in inspect_res.hits],
        shadow_would_action=shadow_would_action or None,
    )

    emb_extra = {k: body.get(k) for k in ("encoding_format", "dimensions") if body.get(k) is not None}
    if forward_user is not None:
        emb_extra["user"] = forward_user

    try:
        emb_resp = await rt.upstream.create_embeddings(
            inputs=forward_inputs,
            model=model,
            session_id=session_id,
            upstream_mode_override=upstream_hdr,
            extra_params=emb_extra,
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

    return JSONResponse(headers=base_headers, content=emb_resp)
