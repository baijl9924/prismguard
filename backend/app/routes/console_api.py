"""3-Column Console Stream & Direct Inspect / Cloak / Restore REST API Routes (V3.5 Hardened)."""

from __future__ import annotations

import asyncio
import hmac
import time
import uuid
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.cloak.sse_restorer import StreamRestorer
from app.config import settings
from app.engine.l1_scanner import L1ScanOutput
from app.proxy.upstream import UpstreamStreamError
from app.routes.proxy_helpers import (
    _sse_event,
    acquire_vault_checked,
    apply_shadow_mode,
    audit_record_safe,
    namespace_session_id,
    restore_text_with_vault,
)
from app.routes.security import (
    enforce_rate_limit,
    is_valid_admin_token,
    resolve_effective_mode,
    resolve_upstream_override,
    verify_admin_request,
    verify_client_auth,
)
from app.schemas import (
    ConsoleStreamRequest,
    DirectCloakRequest,
    DirectInspectRequest,
    DirectRestoreRequest,
    NumericCloakProfile,
    RestoreTrace,
)

router = APIRouter()


@router.post(
    "/api/v1/inspect",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def api_v1_inspect(req: DirectInspectRequest, request: Request) -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    eff_mode = resolve_effective_mode(request, req.mode, pol.mode)
    res, _ = await rt.decision.inspect_async(
        req.text,
        pol,
        eff_mode,
        arbiter_mode_override=req.arbiter_mode,
        async_client=rt.upstream.get_async_client(),
        simulate_hallucination_unlock=req.simulate_hallucination_unlock,
    )
    res, _ = apply_shadow_mode(res, eff_mode)
    data = res.model_dump()
    # P0 Information Disclosure defense: strip confidential internal KB prototype text for non-admin callers
    if not is_valid_admin_token(request):
        l2_obj = data.get("l2_scores")
        if isinstance(l2_obj, dict) and "top_matched_prototype" in l2_obj:
            l2_obj["top_matched_prototype"] = ""
    return data


@router.post(
    "/api/v1/cloak",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def api_v1_cloak(req: DirectCloakRequest, request: Request):
    from app.main import get_runtime

    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    eff_mode = resolve_effective_mode(request, req.mode, pol.mode)
    raw_sid = req.session_id or f"api_{uuid.uuid4().hex[:10]}"
    session_id = namespace_session_id(request, raw_sid)
    supplied_tok = req.restore_token or request.headers.get("x-prismguard-restore-token")

    res, l1_out = await rt.decision.inspect_async(
        req.text, pol, eff_mode, async_client=rt.upstream.get_async_client()
    )
    res, shadow_would_action = apply_shadow_mode(res, eff_mode)

    if res.action == "BLOCK":
        return JSONResponse(
            status_code=403,
            content={
                "action": "BLOCK",
                "request_id": res.request_id,
                "risk_category": res.risk_category,
                "egress_bytes": 0,
                "reason": res.safe_reason,
                "arbiter": res.arbiter.model_dump(),
            },
        )
    if res.action == "PASS":
        payload: dict[str, Any] = {
            "action": "PASS",
            "session_id": session_id,
            "cloaked_text": req.text,
            "scale_factor": None,
            "mappings": [],
            "latency": res.latency.model_dump(),
            "arbiter": res.arbiter.model_dump(),
        }
        if eff_mode == "shadow":
            payload["shadow_mode"] = True
            payload["shadow_would_action"] = shadow_would_action or "PASS"
        return payload

    eff_num_profile: NumericCloakProfile = req.numeric_profile or pol.numeric_cloak_profile
    try:
        vault, is_new = await asyncio.to_thread(
            acquire_vault_checked,
            rt.vaults,
            session_id,
            channel="api",
            supplied_restore_token=supplied_tok,
        )
    except (ValueError, PermissionError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    cloak_res = await asyncio.to_thread(
        rt.scaler.cloak_text, req.text, l1_out, vault, numeric_profile=eff_num_profile
    )
    if len(cloak_res.mappings) == 0:
        return JSONResponse(
            status_code=403,
            content={
                "action": "BLOCK",
                "request_id": res.request_id,
                "risk_category": res.risk_category,
                "egress_bytes": 0,
                "reason": "改写机密无明确替换锚点，按 Fail-Closed 阻断外发（0 字节）",
            },
        )
    await asyncio.to_thread(rt.vaults.persist, vault)
    resp_out: dict[str, Any] = {
        "action": "CLOAK",
        "session_id": session_id,
        "cloaked_text": cloak_res.cloaked_text,
        "scale_factor": cloak_res.scale_factor,
        "numeric_profile": cloak_res.numeric_profile,
        "effective_profile": cloak_res.effective_profile,
        "magnitude_tier": cloak_res.magnitude_tier,
        "reporting_intent": cloak_res.reporting_intent,
        "mappings": [m.model_dump() for m in cloak_res.mappings],
        "latency": res.latency.model_dump(),
        "arbiter": res.arbiter.model_dump(),
    }
    # P0 restore_token theft defense: emit restore_token ONLY on newly created Vault!
    if is_new:
        resp_out["restore_token"] = vault.restore_token
    return resp_out


@router.post(
    "/api/v1/restore",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def api_v1_restore(req: DirectRestoreRequest, request: Request) -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    vault = await asyncio.to_thread(rt.vaults.get, req.session_id)
    if vault is None:
        ns_sid = namespace_session_id(request, req.session_id)
        if ns_sid != req.session_id:
            vault = await asyncio.to_thread(rt.vaults.get, ns_sid)
    if vault is None:
        raise HTTPException(status_code=404, detail=f"Session vault '{req.session_id}' not found")
    # P2-1: Reject direct restore of internal proxy sessions & enforce restore_token across all mcp/api vaults
    if vault.channel == "proxy":
        raise HTTPException(status_code=403, detail="Direct restore of internal proxy session vaults is forbidden")
    if not req.restore_token or not hmac.compare_digest(vault.restore_token, req.restore_token):
        raise HTTPException(status_code=403, detail="Missing or invalid restore_token for session vault")
    restored_text, traces = await asyncio.to_thread(restore_text_with_vault, req.text, vault)
    return {
        "session_id": req.session_id,
        "restored_text": restored_text,
        "restore_count": len(traces),
        "traces": [t.model_dump() for t in traces],
    }


@router.post("/api/console/stream", dependencies=[Depends(enforce_rate_limit)])
async def console_stream(req: ConsoleStreamRequest, request: Request):
    from app.main import get_runtime

    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    eff_mode = resolve_effective_mode(request, req.mode, pol.mode)
    raw_sid = req.session_id or f"console_{uuid.uuid4().hex[:8]}"
    session_id = namespace_session_id(request, raw_sid)
    http_client = rt.upstream.get_async_client()
    safe_upstream_override = resolve_upstream_override(request, req.upstream_mode, pol)

    # P0-4: Inspect system_prompt and user prompt independently, keeping BOTH (res, l1_out) pairs!
    sys_raw = (req.system_prompt or "").strip()
    sys_res = None
    l1_sys: L1ScanOutput | None = None
    if sys_raw:
        sys_res, l1_sys = await rt.decision.inspect_async(sys_raw, pol, eff_mode, async_client=http_client)
    usr_res, l1_out = await rt.decision.inspect_async(req.prompt, pol, eff_mode, async_client=http_client)

    inspect_res = usr_res
    if sys_res is not None:
        if sys_res.action == "BLOCK":
            inspect_res = sys_res
        elif sys_res.action == "CLOAK" and inspect_res.action == "PASS":
            inspect_res = inspect_res.model_copy(update={"action": "CLOAK", "risk_category": sys_res.risk_category})
        # Also combine shadow_would_action when both ran under shadow mode
        if eff_mode == "shadow":
            rank = {"PASS": 0, "CLOAK": 1, "BLOCK": 2}
            w_sys = getattr(sys_res, "shadow_would_action", None) or sys_res.action
            w_usr = getattr(usr_res, "shadow_would_action", None) or usr_res.action
            worst = w_sys if rank.get(str(w_sys), 0) >= rank.get(str(w_usr), 0) else w_usr
            inspect_res = inspect_res.model_copy(update={"shadow_mode": True, "shadow_would_action": worst})

    inspect_res, shadow_would_action = apply_shadow_mode(inspect_res, eff_mode)
    eff_upstream = rt.upstream.effective_mode(safe_upstream_override)

    async def _gen() -> AsyncIterator[str]:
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
                prompt_preview=req.prompt,
                cloaked_preview="[BLOCKED AT INGRESS - 0 BYTES EGRESS]",
                hits_summary=[h.model_dump() for h in inspect_res.hits],
            )
            yield _sse_event("inspect", inspect_res.model_dump())
            yield _sse_event(
                "blocked",
                {"request_id": inspect_res.request_id, "reason": inspect_res.reason, "egress_bytes": 0},
            )
            yield _sse_event("done", {"request_id": inspect_res.request_id, "restore_count": 0})
            return

        eff_num_profile: NumericCloakProfile = req.numeric_profile or pol.numeric_cloak_profile
        default_sys = (
            "你是企业资深光伏经营与技术分析助手。请基于用户提供的信息进行严谨、简洁的中文分析与数值计算，"
            "保留用户使用的金额单位（如亿元、万元、元/W），给出清晰的分点结论。"
        )
        send_sys = sys_raw or default_sys
        restorer: StreamRestorer | None = None
        cloaked_prompt = req.prompt
        cloak_payload_info: dict[str, Any] = {
            "cloaked_text": req.prompt,
            "scale_factor": None,
            "mappings": [],
            "upstream_mode": eff_upstream,
            "numeric_profile": eff_num_profile,
            "effective_profile": "wide_anonymous",
            "magnitude_tier": "",
            "reporting_intent": False,
            **({"shadow_mode": True, "shadow_would_action": shadow_would_action} if eff_mode == "shadow" else {}),
        }

        if inspect_res.action == "CLOAK":
            try:
                vault = await asyncio.to_thread(rt.vaults.get_or_create, session_id, False, "proxy")
            except ValueError as exc:
                yield _sse_event("inspect", inspect_res.model_dump())
                yield _sse_event("blocked", {"request_id": inspect_res.request_id, "reason": str(exc), "egress_bytes": 0})
                yield _sse_event("done", {"request_id": inspect_res.request_id, "restore_count": 0})
                return
            fail_closed_zero = False
            cloak_ms_tot = 0.0
            cloak_mappings: list[Any] = []
            scale_factor_out: float | None = None
            effective_profile_out = vault.numeric_profile
            magnitude_tier_out = vault.magnitude_tier
            reporting_intent_out = False

            if sys_raw and sys_res is not None and sys_res.action == "CLOAK" and l1_sys is not None:
                csys = await asyncio.to_thread(
                    rt.scaler.cloak_text,
                    sys_raw,
                    l1_sys,
                    vault,
                    numeric_profile=eff_num_profile,
                    append_delegation_brief=False,
                )
                if len(csys.mappings) == 0:
                    fail_closed_zero = True
                else:
                    send_sys = csys.cloaked_text
                    cloak_ms_tot += csys.cloak_ms
                    scale_factor_out = csys.scale_factor
                    effective_profile_out = csys.effective_profile
                    magnitude_tier_out = csys.magnitude_tier

            if not fail_closed_zero and usr_res.action == "CLOAK":
                cloak_res = await asyncio.to_thread(
                    rt.scaler.cloak_text,
                    req.prompt,
                    l1_out,
                    vault,
                    numeric_profile=eff_num_profile,
                    append_delegation_brief=True,
                )
                if len(cloak_res.mappings) == 0:
                    fail_closed_zero = True
                else:
                    cloaked_prompt = cloak_res.cloaked_text
                    cloak_ms_tot += cloak_res.cloak_ms
                    cloak_mappings = [m.model_dump() for m in cloak_res.mappings]
                    scale_factor_out = cloak_res.scale_factor
                    effective_profile_out = cloak_res.effective_profile
                    magnitude_tier_out = cloak_res.magnitude_tier
                    reporting_intent_out = cloak_res.reporting_intent

            if fail_closed_zero:
                inspect_res.action = "BLOCK"
                inspect_res.reason = "检出无明确替换锚点的改写商密，按 Fail-Closed 升级阻断（0 字节外发）"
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
                    cloak_ms=round(cloak_ms_tot, 3),
                    total_detect_ms=inspect_res.latency.total_detect_ms,
                    upstream_mode="none (fail-closed)",
                    prompt_preview=req.prompt,
                    cloaked_preview="[BLOCKED FAIL-CLOSED - 0 MAPPINGS]",
                    hits_summary=[h.model_dump() for h in inspect_res.hits],
                )
                yield _sse_event("inspect", inspect_res.model_dump())
                yield _sse_event(
                    "blocked",
                    {"request_id": inspect_res.request_id, "reason": inspect_res.reason, "egress_bytes": 0},
                )
                yield _sse_event("done", {"request_id": inspect_res.request_id, "restore_count": 0})
                return

            if not sys_raw and effective_profile_out == "tier_symbolic":
                send_sys = (
                    "你是企业资深光伏经营与战略汇报顾问。请严格结合用户报文中的“体量档位”与精确比率"
                    "撰写有区分度的管理层定性评价与建议；凡涉及具体金额处，请严格原样保留形如 [[FIN_1]]、"
                    "[[FIN_DIFF]]、[[FIN_DIFF_WAN]]、[[FIN_INC10]] 的占位符，切勿自行编造数字或改写占位符。"
                )

            await asyncio.to_thread(rt.vaults.persist, vault)
            inspect_res.latency.cloak_ms = round(cloak_ms_tot, 3)
            inspect_res.latency.total_detect_ms = round(inspect_res.latency.total_detect_ms + cloak_ms_tot, 3)
            cloak_payload_info = {
                "cloaked_text": cloaked_prompt,
                "scale_factor": scale_factor_out,
                "mappings": cloak_mappings,
                "upstream_mode": eff_upstream,
                "numeric_profile": eff_num_profile,
                "effective_profile": effective_profile_out,
                "magnitude_tier": magnitude_tier_out,
                "reporting_intent": reporting_intent_out,
            }
            restorer = StreamRestorer(vault)

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": send_sys},
            {"role": "user", "content": cloaked_prompt},
        ]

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
            cloak_ms=inspect_res.latency.cloak_ms,
            total_detect_ms=inspect_res.latency.total_detect_ms,
            upstream_mode=eff_upstream,
            prompt_preview=req.prompt,
            cloaked_preview=cloaked_prompt,
            hits_summary=[h.model_dump() for h in inspect_res.hits],
            shadow_would_action=shadow_would_action or None,
        )

        yield _sse_event("inspect", inspect_res.model_dump())
        yield _sse_event("cloaked_request", cloak_payload_info)

        all_traces: list[RestoreTrace] = []
        raw_chars = 0
        restored_chars = 0
        restored_parts: list[str] = []
        upstream_t0 = time.perf_counter()
        upstream_status = "ok"
        upstream_error_msg: str | None = None
        try:
            async for raw_delta in rt.upstream.stream_chat_deltas(
                messages,
                session_id=session_id,
                upstream_mode_override=safe_upstream_override,
                max_tokens=6144,
                allow_fallback_mock=False,
            ):
                raw_chars += len(raw_delta)
                yield _sse_event("upstream_chunk", {"delta": raw_delta})
                if restorer is not None:
                    restored_delta, traces = restorer.feed(raw_delta)
                    if traces:
                        all_traces.extend(traces)
                        yield _sse_event("restore_traces", {"traces": [t.model_dump() for t in traces]})
                    if restored_delta:
                        restored_chars += len(restored_delta)
                        restored_parts.append(restored_delta)
                        yield _sse_event("restored_chunk", {"delta": restored_delta})
                else:
                    restored_chars += len(raw_delta)
                    restored_parts.append(raw_delta)
                    yield _sse_event("restored_chunk", {"delta": raw_delta})
        except UpstreamStreamError as uerr:
            upstream_status = "error"
            upstream_error_msg = str(uerr)
            yield _sse_event(
                "upstream_error",
                {
                    "request_id": inspect_res.request_id,
                    "code": uerr.reason_code,
                    "message": str(uerr),
                    "reasoning_chars": uerr.reasoning_chars,
                },
            )

        if restorer is not None and upstream_status == "ok":
            rem, traces = restorer.flush()
            if traces:
                all_traces.extend(traces)
                yield _sse_event("restore_traces", {"traces": [t.model_dump() for t in traces]})
            if rem:
                restored_chars += len(rem)
                restored_parts.append(rem)
                yield _sse_event("restored_chunk", {"delta": rem})

        if all_traces:
            await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, len(all_traces))

        upstream_ms = round((time.perf_counter() - upstream_t0) * 1000.0, 2)
        sym_restored = sorted({t.cloaked_text for t in all_traces if t.kind == "symbolic_slot"})
        expected_sym = (
            sorted(restorer.vault.symbolic_slots.keys())
            if (restorer is not None and cloak_payload_info.get("effective_profile") == "tier_symbolic")
            else []
        )
        sym_missing = [s for s in expected_sym if s not in sym_restored]
        if upstream_status == "ok" and expected_sym and not sym_restored:
            upstream_status = "symbolic_slot_ignored"

        restore_verification = (
            restorer.verify_restoration_integrity("".join(restored_parts))
            if (restorer is not None and upstream_status == "ok")
            else {"verified": True, "residual_tokens": [], "checked_anchors": 0}
        )
        unique_restore_count = len({(t.cloaked_text, t.restored_text) for t in all_traces})

        yield _sse_event(
            "done",
            {
                "request_id": inspect_res.request_id,
                "restore_count": len(all_traces),
                "unique_restore_count": unique_restore_count,
                "restore_verification": restore_verification,
                "upstream_mode": eff_upstream,
                "upstream_status": upstream_status,
                "upstream_error": upstream_error_msg,
                "upstream_ms": upstream_ms,
                "raw_chars": raw_chars,
                "restored_chars": restored_chars,
                "symbolic_slots_expected": expected_sym,
                "symbolic_slots_restored": sym_restored,
                "symbolic_slots_missing": sym_missing,
            },
        )

    return StreamingResponse(_gen(), media_type="text/event-stream")
