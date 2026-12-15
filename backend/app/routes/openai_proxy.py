"""Standard OpenAI-Compatible Proxy Routes: GET /v1/models, POST /v1/chat/completions, POST /v1/embeddings."""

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
    ToolCallStreamRestorerAdapter,
    _FailClosedZeroMappingError,
    _cloak_messages_with_inspected,
    _cloak_tools_and_schema,
    _count_multimodal_images,
    _derive_conversation_session_id,
    _extract_last_user_content,
    _extract_message_inspect_segments,
    _extract_tools_and_schema_segments,
    _safe_float,
    _safe_int,
    apply_shadow_mode,
    audit_record_safe,
    detect_encrypted_document_in_messages,
    detect_forged_image_in_messages,
    extract_openai_extra_params,
    make_tool_call_restorer,
    resolve_upstream_model,
    restore_tool_calls,
    restore_tool_name,
    sanitize_session_id_header,
)
from app.routes.security import (
    enforce_rate_limit,
    resolve_effective_image_guard,
    resolve_effective_mode,
    resolve_upstream_override,
    verify_client_auth,
)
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
    # V3.5: Forward temperature & max_tokens ONLY when explicitly provided (preserves o1/o3/o4-mini compatibility!)
    temperature: float | None = (
        _safe_float(body.get("temperature"), 0.2) if body.get("temperature") is not None else None
    )
    max_tokens: int | None = (
        _safe_int(body.get("max_tokens"), 4096) if body.get("max_tokens") is not None else None
    )
    extra_params = extract_openai_extra_params(body)

    session_id = _derive_conversation_session_id(request, messages, fallback_prefix="s")
    safe_session_hdr = sanitize_session_id_header(session_id)
    eff_mode = resolve_effective_mode(request, request.headers.get("x-prismguard-mode"), pol.mode)
    num_prof_hdr = request.headers.get("x-prismguard-numeric-profile")
    eff_num_profile: NumericCloakProfile = (
        num_prof_hdr if num_prof_hdr in VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
    )
    upstream_hdr = resolve_upstream_override(request, request.headers.get("x-prismguard-upstream"), pol)

    _, last_user_text = _extract_last_user_content(messages)
    eff_img_guard = resolve_effective_image_guard(
        request, request.headers.get("x-prismguard-image-guard"), pol.multimodal_image_guard
    )
    multimodal_img_count = await asyncio.to_thread(_count_multimodal_images, messages)
    shadow_would_override = ""

    # P0 Encrypted PDF/document check inside OpenAI `file` blocks
    enc_doc_reason = await asyncio.to_thread(detect_encrypted_document_in_messages, messages)
    if enc_doc_reason:
        if eff_mode == "shadow":
            shadow_would_override = "BLOCK"
        else:
            req_id = f"req_{uuid.uuid4().hex[:12]}"
            await asyncio.to_thread(
                audit_record_safe,
                rt.audit,
                req_id=req_id,
                session_id=session_id,
                mode=eff_mode,
                action="BLOCK",
                risk_category="encrypted_file_bypass",
                l1_ms=0.2,
                l2_ms=0.0,
                cloak_ms=0.0,
                total_detect_ms=0.2,
                upstream_mode="none (openai encrypted file blocked)",
                prompt_preview=f"[ENCRYPTED FILE] {last_user_text[:120]}",
                cloaked_preview="[BLOCKED AT INGRESS - ENCRYPTED FILE PAYLOAD - 0 BYTES EGRESS]",
                hits_summary=[{"category": "encrypted_file_bypass", "text": "", "source": "L1_REGEX"}],
            )
            return JSONResponse(
                status_code=403,
                headers={
                    "X-PrismGuard-Request-Id": req_id,
                    "X-PrismGuard-Decision": "BLOCK",
                    "X-PrismGuard-Mode": eff_mode,
                    "X-PrismGuard-Session": safe_session_hdr,
                    "X-PrismGuard-Detect-Ms": "0.2",
                },
                content={
                    "error": {
                        "type": "prismguard_blocked",
                        "message": enc_doc_reason,
                        "request_id": req_id,
                        "risk_category": "encrypted_file_bypass",
                    }
                },
            )

    # P0 Forged image/audio & PNG tEXt/iTXt / JPEG COM/EXIF metadata stego check
    forged_img_reason = await asyncio.to_thread(
        detect_forged_image_in_messages, messages, l1_scanner=rt.l1
    )
    if forged_img_reason:
        if eff_mode == "shadow":
            shadow_would_override = "BLOCK"
        else:
            req_id = f"req_{uuid.uuid4().hex[:12]}"
            await asyncio.to_thread(
                audit_record_safe,
                rt.audit,
                req_id=req_id,
                session_id=session_id,
                mode=eff_mode,
                action="BLOCK",
                risk_category="encoded_smuggling_bypass",
                l1_ms=0.2,
                l2_ms=0.0,
                cloak_ms=0.0,
                total_detect_ms=0.2,
                upstream_mode="none (forged image blocked)",
                prompt_preview=f"[FORGED IMAGE] {last_user_text[:120]}",
                cloaked_preview="[BLOCKED AT INGRESS - FORGED IMAGE PAYLOAD - 0 BYTES EGRESS]",
                hits_summary=[{"category": "encoded_smuggling_bypass", "text": "", "source": "L1_REGEX"}],
            )
            return JSONResponse(
                status_code=403,
                headers={
                    "X-PrismGuard-Request-Id": req_id,
                    "X-PrismGuard-Decision": "BLOCK",
                    "X-PrismGuard-Mode": eff_mode,
                    "X-PrismGuard-Session": session_id,
                    "X-PrismGuard-Detect-Ms": "0.2",
                },
                content={
                    "error": {
                        "type": "prismguard_blocked",
                        "message": forged_img_reason,
                        "request_id": req_id,
                        "risk_category": "encoded_smuggling_bypass",
                    }
                },
            )

    if multimodal_img_count > 0 and eff_img_guard == "block":
        if eff_mode == "shadow":
            shadow_would_override = "BLOCK"
        else:
            req_id = f"req_{uuid.uuid4().hex[:12]}"
            await asyncio.to_thread(
                audit_record_safe,
                rt.audit,
                req_id=req_id,
                session_id=session_id,
                mode=eff_mode,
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
                    "X-PrismGuard-Mode": eff_mode,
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

    # Inspect EACH message/tool_call turn AND tools/functions/response_format.json_schema segments
    # isolating `meta_segments` from chat turns & passing `segment_roles` to defeat 3-turn split smuggling!
    msg_segments: list[str] = []
    msg_roles: list[str] = []
    for m in messages:
        if isinstance(m, dict):
            m_role = str(m.get("role") or "user").strip().lower()
            m_segs = _extract_message_inspect_segments(m)
            msg_segments.extend(m_segs)
            msg_roles.extend([m_role] * len(m_segs))
    meta_segments = _extract_tools_and_schema_segments(body)
    inspect_segments = msg_segments + meta_segments

    inspect_res, per_seg = await rt.decision.inspect_many_with_l1_async(
        msg_segments,
        pol,
        eff_mode,
        async_client=rt.upstream.get_async_client(),
        meta_segments=meta_segments,
        segment_roles=msg_roles,
    )
    inspect_res, shadow_would_action = apply_shadow_mode(inspect_res, eff_mode)
    if shadow_would_override and eff_mode == "shadow":
        shadow_would_action = shadow_would_override
    msg_per_seg = per_seg[: len(msg_segments)]
    meta_per_seg = per_seg[len(msg_segments) :]

    eff_upstream = rt.upstream.effective_mode(upstream_hdr)

    base_headers: dict[str, str] = {
        "X-PrismGuard-Request-Id": inspect_res.request_id,
        "X-PrismGuard-Decision": inspect_res.action,
        "X-PrismGuard-Mode": inspect_res.mode,
        "X-PrismGuard-Session": safe_session_hdr,
        "X-PrismGuard-Detect-Ms": str(inspect_res.latency.total_detect_ms),
    }
    if multimodal_img_count > 0:
        base_headers["X-PrismGuard-Multimodal-Images"] = str(multimodal_img_count)
    if eff_mode == "shadow":
        base_headers["X-PrismGuard-Shadow"] = "true"
        base_headers["X-PrismGuard-Shadow-Would-Action"] = shadow_would_action or "PASS"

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
                    "code": "content_filter_blocked",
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

    if inspect_res.action == "CLOAK" and (forward_messages or meta_segments):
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
            msg_cloak_ms = 0.0
            msg_mappings = 0
            if forward_messages and msg_per_seg:
                forward_messages, msg_cloak_ms, msg_mappings = await asyncio.to_thread(
                    _cloak_messages_with_inspected, forward_messages, msg_per_seg, rt, vault, eff_num_profile
                )
            schema_cloak_ms = 0.0
            schema_mappings = 0
            if meta_segments and meta_per_seg:
                schema_overrides, schema_cloak_ms, schema_mappings = await asyncio.to_thread(
                    _cloak_tools_and_schema, body, meta_per_seg, rt, vault, eff_num_profile
                )
                for sk in ("tools", "functions", "response_format", "tool_choice", "stop", "user"):
                    if sk in schema_overrides and sk in extra_params:
                        extra_params[sk] = schema_overrides[sk]
            cloak_ms = round(msg_cloak_ms + schema_cloak_ms, 3)
            total_mappings = msg_mappings + schema_mappings
            if total_mappings == 0:
                raise _FailClosedZeroMappingError(inspect_res.risk_category)
        except _FailClosedZeroMappingError as fc_err:
            inspect_res.action = "BLOCK"
            inspect_res.risk_category = fc_err.risk_category
            base_headers["X-PrismGuard-Decision"] = "BLOCK"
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

    audit_risk_cat = inspect_res.risk_category
    audit_hits = [h.model_dump() for h in inspect_res.hits]
    if multimodal_img_count > 0 and eff_img_guard == "audit":
        if audit_risk_cat == "benign":
            audit_risk_cat = "multimodal_image_unscanned"
        audit_hits.append({"category": "multimodal_image_unscanned", "count": multimodal_img_count})

    await asyncio.to_thread(
        audit_record_safe,
        rt.audit,
        req_id=inspect_res.request_id,
        session_id=session_id,
        mode=inspect_res.mode,
        action=inspect_res.action,
        risk_category=audit_risk_cat,
        l1_ms=inspect_res.latency.l1_ms,
        l2_ms=inspect_res.latency.l2_ms,
        cloak_ms=cloak_ms,
        total_detect_ms=inspect_res.latency.total_detect_ms,
        upstream_mode=eff_upstream,
        prompt_preview=last_user_text,
        cloaked_preview=cloaked_preview,
        hits_summary=audit_hits,
        shadow_would_action=shadow_would_action or None,
    )

    created_ts = int(time.time())
    resp_model = model or pol.upstream_model
    upstream_model_id = resolve_upstream_model(model, pol.upstream_model)

    if stream:
        async def _openai_sse_gen() -> AsyncIterator[str]:
            total_restores = 0
            reasoning_restorer: StreamRestorer | None = (
                StreamRestorer(vault_for_restore) if vault_for_restore is not None else None
            )
            tool_restorers: dict[int, ToolCallStreamRestorerAdapter] = {}
            saw_tool_calls = False
            final_finish_reason = "stop"
            upstream_usage: dict[str, Any] | None = None
            stream_errored = False

            try:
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
                            if reasoning_restorer is not None:
                                out_rc, traces = reasoning_restorer.feed(ev.text)
                                total_restores += len(traces)
                            else:
                                out_rc = ev.text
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
                                    r_nm, nm_cnt = restore_tool_name(str(fn["name"]), vault_for_restore)
                                    total_restores += nm_cnt
                                    out_fn["name"] = r_nm
                                if isinstance(fn.get("arguments"), str):
                                    raw_arg = fn["arguments"]
                                    if vault_for_restore is not None:
                                        tr = tool_restorers.get(idx)
                                        if tr is None:
                                            tr = make_tool_call_restorer(vault_for_restore)
                                            tool_restorers[idx] = tr
                                        restored_arg, cnt = tr.feed(raw_arg)
                                        total_restores += cnt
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
                    stream_errored = True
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

                if reasoning_restorer is not None:
                    rem_rc, traces = reasoning_restorer.flush()
                    total_restores += len(traces)
                    if rem_rc:
                        chunk = {
                            "id": f"chatcmpl-{inspect_res.request_id}",
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": resp_model,
                            "choices": [{"index": 0, "delta": {"reasoning_content": rem_rc}, "finish_reason": None}],
                        }
                        yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"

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
                    rem_arg, cnt = tool_restorers[idx].flush()
                    total_restores += cnt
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
            finally:
                if not stream_errored and total_restores > 0:
                    try:
                        await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)
                    except Exception:
                        pass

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

    total_restores = 0
    if restorer is not None and comp.content:
        out1, tr1 = restorer.feed(comp.content)
        out2, tr2 = restorer.flush()
        final_reply = out1 + out2
        total_restores += len(tr1) + len(tr2)
    else:
        final_reply = comp.content

    final_reasoning = comp.reasoning_content
    if vault_for_restore is not None and final_reasoning:
        rc_r = StreamRestorer(vault_for_restore)
        r1, rt1 = rc_r.feed(final_reasoning)
        r2, rt2 = rc_r.flush()
        final_reasoning = r1 + r2
        total_restores += len(rt1) + len(rt2)

    restored_tcs, tc_restores = restore_tool_calls(comp.tool_calls, vault_for_restore)
    total_restores += tc_restores
    if total_restores > 0:
        await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)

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
        in_tok = max(1, sum(len(s) for s in inspect_segments) // 2)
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
async def openai_embeddings(request: Request):
    """Inspected & Conformal-Cloaked OpenAI-Compatible POST /v1/embeddings proxy."""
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
    has_user_seg = isinstance(raw_user, str) and bool(raw_user.strip())
    emb_inspect_list = list(input_list) + ([raw_user.strip()] if has_user_seg else [])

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
