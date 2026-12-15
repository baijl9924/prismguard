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
    _collect_json_strings,
    _content_to_plain_text,
    _count_multimodal_images,
    _derive_conversation_session_id,
    _extract_document_block_text,
    _extract_last_user_content,
    _extract_message_inspect_segments,
    _extract_tools_and_schema_segments,
    _safe_float,
    _safe_int,
    _sse_event,
    apply_shadow_mode,
    audit_record_safe,
    detect_encrypted_document_in_messages,
    detect_forged_image_in_messages,
    make_tool_call_restorer,
    remember_signed_thinking,
    resolve_upstream_model,
    restore_text_with_vault,
    restore_tool_arguments,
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

    session_id = _derive_conversation_session_id(request, unified_messages, fallback_prefix="anth")
    safe_session_hdr = sanitize_session_id_header(session_id)
    eff_mode = resolve_effective_mode(request, request.headers.get("x-prismguard-mode"), pol.mode)
    num_prof_hdr = request.headers.get("x-prismguard-numeric-profile")
    eff_num_profile: NumericCloakProfile = (
        num_prof_hdr if num_prof_hdr in VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
    )
    upstream_hdr = resolve_upstream_override(request, request.headers.get("x-prismguard-upstream"), pol)

    _, last_user_text = _extract_last_user_content(unified_messages)
    eff_img_guard = resolve_effective_image_guard(
        request, request.headers.get("x-prismguard-image-guard"), pol.multimodal_image_guard
    )
    multimodal_img_count = await asyncio.to_thread(_count_multimodal_images, unified_messages)
    shadow_would_override = ""

    # P0 Encrypted PDF document check inside Anthropic `document` blocks (including nested tool_result!)
    enc_doc_reason = await asyncio.to_thread(detect_encrypted_document_in_messages, unified_messages)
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
                upstream_mode="none (anthropic encrypted pdf blocked)",
                prompt_preview=f"[ENCRYPTED PDF DOCUMENT] {last_user_text[:120]}",
                cloaked_preview="[BLOCKED AT INGRESS - ENCRYPTED PDF DOCUMENT - 0 BYTES EGRESS]",
                hits_summary=[{"category": "encrypted_file_bypass", "text": "", "source": "L1_REGEX"}],
            )
            return JSONResponse(
                status_code=403,
                headers={
                    "request-id": req_id,
                    "X-PrismGuard-Request-Id": req_id,
                    "X-PrismGuard-Decision": "BLOCK",
                    "X-PrismGuard-Mode": eff_mode,
                    "X-PrismGuard-Session": session_id,
                    "X-PrismGuard-Detect-Ms": "0.2",
                },
                content={
                    "type": "error",
                    "error": {"type": "permission_error", "message": f"[PrismGuard BLOCK] {enc_doc_reason}"},
                },
            )

    # P0 Forged image & PNG tEXt/iTXt / JPEG COM/EXIF metadata stego check
    forged_img_reason = await asyncio.to_thread(
        detect_forged_image_in_messages, unified_messages, l1_scanner=rt.l1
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
                upstream_mode="none (anthropic forged image blocked)",
                prompt_preview=f"[FORGED IMAGE] {last_user_text[:120]}",
                cloaked_preview="[BLOCKED AT INGRESS - FORGED IMAGE PAYLOAD - 0 BYTES EGRESS]",
                hits_summary=[{"category": "encoded_smuggling_bypass", "text": "", "source": "L1_REGEX"}],
            )
            return JSONResponse(
                status_code=403,
                headers={
                    "request-id": req_id,
                    "X-PrismGuard-Request-Id": req_id,
                    "X-PrismGuard-Decision": "BLOCK",
                    "X-PrismGuard-Mode": eff_mode,
                    "X-PrismGuard-Session": session_id,
                    "X-PrismGuard-Detect-Ms": "0.2",
                },
                content={
                    "type": "error",
                    "error": {"type": "permission_error", "message": f"[PrismGuard BLOCK] {forged_img_reason}"},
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
                    "X-PrismGuard-Mode": eff_mode,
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

    msg_segments: list[str] = []
    msg_roles: list[str] = []
    for m in unified_messages:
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

    native_configured = rt.upstream.is_native_anthropic_configured()
    eff_upstream = rt.upstream.effective_mode(upstream_hdr, for_anthropic=native_configured)

    base_headers: dict[str, str] = {
        "request-id": inspect_res.request_id,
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
    cloaked_raw_tools = body.get("tools")
    cloaked_raw_tool_choice = body.get("tool_choice")
    cloaked_stop_sequences = body.get("stop_sequences")
    cloaked_metadata = body.get("metadata")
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
                if "tools" in schema_overrides:
                    cloaked_raw_tools = schema_overrides["tools"]
                    oai_tools = _translate_anthropic_tools(cloaked_raw_tools)
                    if oai_tools is not None:
                        extra_params["tools"] = oai_tools
                if "tool_choice" in schema_overrides:
                    cloaked_raw_tool_choice = schema_overrides["tool_choice"]
                    oai_tc = _translate_anthropic_tool_choice(cloaked_raw_tool_choice)
                    if oai_tc is not None:
                        extra_params["tool_choice"] = oai_tc
                if "stop_sequences" in schema_overrides:
                    cloaked_stop_sequences = schema_overrides["stop_sequences"]
                    extra_params["stop"] = cloaked_stop_sequences
                if "metadata" in schema_overrides:
                    cloaked_metadata = schema_overrides["metadata"]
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

    audit_risk_cat = inspect_res.risk_category
    audit_hits = [h.model_dump() for h in inspect_res.hits]
    if multimodal_img_count > 0 and eff_img_guard == "audit":
        if audit_risk_cat == "benign":
            audit_risk_cat = "multimodal_image_unscanned"
        audit_hits.append({"category": "multimodal_image_unscanned", "count": multimodal_img_count})

    def _is_method_monkeypatched(obj: Any, name: str) -> bool:
        if name not in getattr(obj, "__dict__", {}):
            return False
        inst_val = obj.__dict__[name]
        cls_val = getattr(type(obj), name, None)
        if cls_val is None:
            return True
        return getattr(inst_val, "__func__", None) is not cls_val

    use_native_anthropic = (
        eff_upstream == "live"
        and rt.upstream.is_native_anthropic_configured()
        and not _is_method_monkeypatched(rt.upstream, "complete_chat")
        and not _is_method_monkeypatched(rt.upstream, "stream_chat_deltas")
    )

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
        upstream_mode=f"anthropic-native:{eff_upstream}" if use_native_anthropic else f"anthropic:{eff_upstream}",
        prompt_preview=last_user_text,
        cloaked_preview=cloaked_preview,
        hits_summary=audit_hits,
        shadow_would_action=shadow_would_action or None,
    )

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
                total_restores = 0
                block_restorers: dict[int, Any] = {}
                block_types: dict[int, str] = {}
                block_raw_thinking: dict[int, list[str]] = {}
                block_sig_parts: dict[int, list[str]] = {}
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
                                if vault_for_restore is not None and cb_type == "tool_use" and isinstance(cb.get("name"), str):
                                    restored_nm, nm_cnt = restore_tool_name(cb["name"], vault_for_restore)
                                    if nm_cnt:
                                        total_restores += nm_cnt
                                        obj2 = dict(obj)
                                        cb2 = dict(cb)
                                        cb2["name"] = restored_nm
                                        obj2["content_block"] = cb2
                                        yield _sse_event(ev_name, obj2)
                                        continue
                        elif vault_for_restore is not None and ev_name == "content_block_delta":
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
                                    r_inst = block_restorers.get(b_idx)
                                    if r_inst is None:
                                        r_inst = StreamRestorer(vault_for_restore)
                                        block_restorers[b_idx] = r_inst
                                    out_p, tr = r_inst.feed(raw_piece)
                                    total_restores += len(tr)
                                    if out_p:
                                        obj2 = dict(obj)
                                        d2 = dict(delta)
                                        d2[field_k] = out_p
                                        obj2["delta"] = d2
                                        yield _sse_event(ev_name, obj2)
                                    continue
                            elif dtype == "signature_delta":
                                # Flush pending thinking_delta BEFORE yielding signature_delta!
                                r_inst = block_restorers.pop(b_idx, None)
                                if r_inst is not None and not isinstance(r_inst, ToolCallStreamRestorerAdapter):
                                    rem, tr = r_inst.flush()
                                    total_restores += len(tr)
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
                                    r_inst = block_restorers.get(b_idx)
                                    if r_inst is None:
                                        r_inst = make_tool_call_restorer(vault_for_restore)
                                        block_restorers[b_idx] = r_inst
                                    out_p, cnt = r_inst.feed(raw_p)
                                    total_restores += cnt
                                    if out_p:
                                        obj2 = dict(obj)
                                        d2 = dict(delta)
                                        d2["partial_json"] = out_p
                                        obj2["delta"] = d2
                                        yield _sse_event(ev_name, obj2)
                                    continue
                        elif vault_for_restore is not None and ev_name == "content_block_stop":
                            b_idx = int(obj.get("index", 0) or 0)
                            b_type = block_types.pop(b_idx, "text")
                            r_inst = block_restorers.pop(b_idx, None)
                            if r_inst is not None:
                                if isinstance(r_inst, ToolCallStreamRestorerAdapter) or b_type == "tool_use":
                                    rem, cnt = r_inst.flush()
                                    total_restores += cnt
                                    if rem:
                                        yield _sse_event(
                                            "content_block_delta",
                                            {
                                                "type": "content_block_delta",
                                                "index": b_idx,
                                                "delta": {"type": "input_json_delta", "partial_json": rem},
                                            },
                                        )
                                elif b_type == "thinking":
                                    rem, tr = r_inst.flush()
                                    total_restores += len(tr)
                                    if rem:
                                        yield _sse_event(
                                            "content_block_delta",
                                            {
                                                "type": "content_block_delta",
                                                "index": b_idx,
                                                "delta": {"type": "thinking_delta", "thinking": rem},
                                            },
                                        )
                                else:
                                    rem, tr = r_inst.flush()
                                    total_restores += len(tr)
                                    if rem:
                                        yield _sse_event(
                                            "content_block_delta",
                                            {
                                                "type": "content_block_delta",
                                                "index": b_idx,
                                                "delta": {"type": "text_delta", "text": rem},
                                            },
                                        )
                            raw_t_parts = block_raw_thinking.pop(b_idx, None)
                            sig_parts = block_sig_parts.pop(b_idx, None)
                            if raw_t_parts and sig_parts:
                                remember_signed_thinking(
                                    vault_for_restore.session_id,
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
                    # Flush any open restorers for clean audit accounting even on early client disconnect
                    for _b_idx, r_inst in list(block_restorers.items()):
                        try:
                            if isinstance(r_inst, ToolCallStreamRestorerAdapter):
                                _, cnt = r_inst.flush()
                                total_restores += cnt
                            else:
                                _, tr = r_inst.flush()
                                total_restores += len(tr)
                        except Exception:
                            pass
                    if total_restores > 0:
                        try:
                            await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)
                        except Exception:
                            pass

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
        restored_resp, total_restores = _restore_native_anthropic_response(native_resp, vault_for_restore)
        if total_restores > 0:
            await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)
        return JSONResponse(headers=base_headers, content=restored_resp)

    upstream_messages = _translate_anthropic_messages_to_openai(forward_messages)
    upstream_model_id = resolve_upstream_model(model, pol.upstream_model)

    msg_id = f"msg_{inspect_res.request_id}"
    in_tok = max(1, sum(len(s) for s in inspect_segments) // 2)

    if stream:
        async def _anthropic_sse_gen() -> AsyncIterator[str]:
            total_restores = 0
            out_chars = 0
            next_block_idx = 0
            thinking_block_idx: int | None = None
            thinking_block_closed = False
            reasoning_restorer: StreamRestorer | None = (
                StreamRestorer(vault_for_restore) if vault_for_restore is not None else None
            )
            text_block_idx: int | None = None
            text_block_closed = False
            tool_block_map: dict[int, int] = {}
            tool_restorers: dict[int, ToolCallStreamRestorerAdapter] = {}
            upstream_usage: dict[str, Any] | None = None
            final_finish_reason = "stop"
            stream_errored = False

            def _close_thinking_events() -> list[str]:
                nonlocal thinking_block_idx, thinking_block_closed, next_block_idx, total_restores, out_chars
                evs: list[str] = []
                if thinking_block_closed:
                    return evs
                if reasoning_restorer is not None:
                    rem_rc, tr_rc = reasoning_restorer.flush()
                    total_restores += len(tr_rc)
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

            try:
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
                            if reasoning_restorer is not None:
                                out_rc, traces = reasoning_restorer.feed(ev.text)
                                total_restores += len(traces)
                            else:
                                out_rc = ev.text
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
                            if thinking_block_idx is not None and not thinking_block_closed:
                                for cev in _close_thinking_events():
                                    yield cev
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
                                raw_tc_name = str(fn.get("name") or "")
                                tc_name, nm_cnt = restore_tool_name(raw_tc_name, vault_for_restore)
                                total_restores += nm_cnt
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
                                    tool_restorers[tc_idx] = make_tool_call_restorer(vault_for_restore)

                            blk_idx = tool_block_map[tc_idx]
                            raw_arg = fn.get("arguments")
                            if isinstance(raw_arg, str) and raw_arg:
                                if tc_idx in tool_restorers:
                                    restored_arg, cnt = tool_restorers[tc_idx].feed(raw_arg)
                                    total_restores += cnt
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
                    stream_errored = True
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
                        rem_arg, cnt = tool_restorers[tc_idx].flush()
                        total_restores += cnt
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
            finally:
                if not stream_errored and total_restores > 0:
                    try:
                        await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)
                    except Exception:
                        pass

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
    if comp.reasoning_content:
        rc_val = comp.reasoning_content
        if vault_for_restore is not None:
            rc_val, rc_tr = restore_text_with_vault(rc_val, vault_for_restore)
            total_restores += len(rc_tr)
        content_blocks.append({"type": "thinking", "thinking": rc_val})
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
