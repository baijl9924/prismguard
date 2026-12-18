"""3-Column Multi-Turn Console Stream & Direct Inspect / Cloak / Restore REST API Routes (V4.0 Hardened)."""

from __future__ import annotations

import asyncio
import hmac
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import (
    apply_alias_remaps_to_mappings,
    apply_alias_remaps_to_payload,
    apply_alias_remaps_to_text,
)
from app.config import PolicySnapshot
from app.proxy.audit import compute_request_cost_metrics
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
    is_admin_authorized,
    is_valid_admin_token,
    is_valid_client_key,
    resolve_effective_mode,
    resolve_upstream_override,
    verify_client_auth,
    verify_console_auth,
    verify_restore_auth,
)
from app.runtime import GatewayRuntime, require_runtime
from app.schemas import (
    CloakResult,
    ConsoleStreamRequest,
    DirectCloakRequest,
    DirectInspectRequest,
    DirectRestoreRequest,
    NumericCloakProfile,
    RestoreTrace,
)

router = APIRouter()


def _cloak_text_compat(
    rt: Any,
    text: str,
    l1_out: Any,
    vault: Any,
    *,
    numeric_profile: NumericCloakProfile,
    append_delegation_brief: bool = True,
    policy: Any = None,
) -> CloakResult:
    """Invoke `rt.scaler.cloak_text` with explicit typed arguments (no runtime signature reflection)."""
    return rt.scaler.cloak_text(
        text,
        l1_out,
        vault,
        numeric_profile=numeric_profile,
        append_delegation_brief=append_delegation_brief,
        policy=policy,
    )


def _policy_response_headers(pol_snap: PolicySnapshot, decision: str) -> dict[str, str]:
    return {
        "X-PrismGuard-Decision": decision,
        "X-PrismGuard-Policy-Version": str(pol_snap.version),
        "X-PrismGuard-Policy-Digest": pol_snap.digest,
    }


def _build_protection_receipt(
    *,
    decision: str,
    pol_snap: PolicySnapshot,
    detected_spans: int,
    replaced_mappings: int,
    residual_plaintext_count: int | None,
    conformal_abstained: bool,
    detect_ms: float,
) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "decision": decision,
        "policy_version": pol_snap.version,
        "policy_digest": pol_snap.digest,
        "detected_spans": detected_spans,
        "replaced_mappings": replaced_mappings,
        "conformal_abstained": conformal_abstained,
        "detect_ms": detect_ms,
        "coverage_scope": (
            "Verifies detected-field replacement and zero residual plaintext across known replaced mappings only; "
            "unknown novel entities remain subject to L2/conformal risk bounds."
        ),
    }
    if residual_plaintext_count is not None:
        receipt["residual_plaintext_check_passed"] = residual_plaintext_count == 0
        receipt["residual_plaintext_count"] = residual_plaintext_count
    return receipt


@router.post(
    "/api/v1/inspect",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def api_v1_inspect(
    req: DirectInspectRequest,
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
):
    pol_snap = rt.settings.ensure_policy_usable()
    pol = pol_snap.policy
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
    data["policy_version"] = pol_snap.version
    data["policy_digest"] = pol_snap.digest
    data["protection_receipt"] = _build_protection_receipt(
        decision=res.action,
        pol_snap=pol_snap,
        detected_spans=len(res.hits),
        replaced_mappings=0,
        residual_plaintext_count=None,
        conformal_abstained=bool(getattr(res.l2_scores, "conformal_abstained", False)),
        detect_ms=res.latency.total_detect_ms,
    )
    # P0 Information Disclosure defense: strip confidential internal KB prototype text for non-admin callers
    if not is_valid_admin_token(request):
        l2_obj = data.get("l2_scores")
        if isinstance(l2_obj, dict) and "top_matched_prototype" in l2_obj:
            l2_obj["top_matched_prototype"] = ""
    return JSONResponse(content=data, headers=_policy_response_headers(pol_snap, res.action))


@router.post(
    "/api/v1/cloak",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def api_v1_cloak(
    req: DirectCloakRequest,
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
):
    pol_snap = rt.settings.ensure_policy_usable()
    pol = pol_snap.policy
    eff_mode = resolve_effective_mode(request, req.mode, pol.mode)
    raw_sid = req.session_id or f"api_{uuid.uuid4().hex[:10]}"
    session_id = namespace_session_id(request, raw_sid)
    supplied_tok = req.restore_token or request.headers.get("x-prismguard-restore-token")

    res, l1_out = await rt.decision.inspect_async(
        req.text, pol, eff_mode, async_client=rt.upstream.get_async_client()
    )
    res, shadow_would_action = apply_shadow_mode(res, eff_mode)
    conformal_abstained = bool(getattr(res.l2_scores, "conformal_abstained", False))

    if res.action == "BLOCK":
        return JSONResponse(
            status_code=403,
            headers=_policy_response_headers(pol_snap, "BLOCK"),
            content={
                "action": "BLOCK",
                "policy_version": pol_snap.version,
                "policy_digest": pol_snap.digest,
                "request_id": res.request_id,
                "risk_category": res.risk_category,
                "egress_bytes": 0,
                "reason": res.safe_reason,
                "arbiter": res.arbiter.model_dump(),
                "protection_receipt": _build_protection_receipt(
                    decision="BLOCK",
                    pol_snap=pol_snap,
                    detected_spans=len(res.hits),
                    replaced_mappings=0,
                    residual_plaintext_count=0,
                    conformal_abstained=conformal_abstained,
                    detect_ms=res.latency.total_detect_ms,
                ),
            },
        )
    if res.action == "PASS":
        payload: dict[str, Any] = {
            "action": "PASS",
            "policy_version": pol_snap.version,
            "policy_digest": pol_snap.digest,
            "session_id": session_id,
            "cloaked_text": req.text,
            "scale_factor": None,
            "mappings": [],
            "latency": res.latency.model_dump(),
            "arbiter": res.arbiter.model_dump(),
            "protection_receipt": _build_protection_receipt(
                decision="PASS",
                pol_snap=pol_snap,
                detected_spans=len(res.hits),
                replaced_mappings=0,
                residual_plaintext_count=None,
                conformal_abstained=conformal_abstained,
                detect_ms=res.latency.total_detect_ms,
            ),
        }
        if eff_mode == "shadow":
            payload["shadow_mode"] = True
            payload["shadow_would_action"] = shadow_would_action or "PASS"
        return JSONResponse(content=payload, headers=_policy_response_headers(pol_snap, "PASS"))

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

    async def render(vault: Any) -> Any:
        cloak_res = await asyncio.to_thread(
            _cloak_text_compat,
            rt,
            req.text,
            l1_out,
            vault,
            numeric_profile=eff_num_profile,
            policy=pol,
        )
        if not cloak_res.mappings:
            return cloak_res
        remaps = await asyncio.to_thread(rt.vaults.persist, vault)
        if remaps:
            cloak_res.cloaked_text = apply_alias_remaps_to_text(cloak_res.cloaked_text, remaps)
            apply_alias_remaps_to_mappings(cloak_res.mappings, remaps)
        return cloak_res

    vault, cloak_res = await rt.vaults.render_with_retry(vault, render)
    if len(cloak_res.mappings) == 0:
        return JSONResponse(
            status_code=403,
            headers=_policy_response_headers(pol_snap, "BLOCK"),
            content={
                "action": "BLOCK",
                "policy_version": pol_snap.version,
                "policy_digest": pol_snap.digest,
                "request_id": res.request_id,
                "risk_category": res.risk_category,
                "egress_bytes": 0,
                "reason": "改写机密无明确替换锚点，按 Fail-Closed 阻断外发（0 字节）",
                "protection_receipt": _build_protection_receipt(
                    decision="BLOCK",
                    pol_snap=pol_snap,
                    detected_spans=len(res.hits),
                    replaced_mappings=0,
                    residual_plaintext_count=0,
                    conformal_abstained=conformal_abstained,
                    detect_ms=res.latency.total_detect_ms,
                ),
            },
        )
    residual_hits = [
        m.original
        for m in cloak_res.mappings
        if m.original and m.original != m.cloaked and len(m.original) >= 3 and m.original in cloak_res.cloaked_text
    ]
    resp_out: dict[str, Any] = {
        "action": "CLOAK",
        "policy_version": pol_snap.version,
        "policy_digest": pol_snap.digest,
        "session_id": session_id,
        "cloaked_text": cloak_res.cloaked_text,
        "scale_factor": cloak_res.scale_factor,
        "numeric_profile": cloak_res.numeric_profile,
        "effective_profile": cloak_res.effective_profile,
        "magnitude_tier": cloak_res.magnitude_tier,
        "reporting_intent": cloak_res.reporting_intent,
        "privacy_budget_escalated": bool(getattr(cloak_res, "privacy_budget_escalated", False)),
        "privacy_budget_max_exposures": int(getattr(cloak_res, "privacy_budget_max_exposures", 0)),
        "privacy_budget_limit": int(getattr(cloak_res, "privacy_budget_limit", pol.cross_session_budget_limit)),
        "public_anchor_escalated": bool(getattr(cloak_res, "public_anchor_escalated", False)),
        "fpe_token_count": int(getattr(cloak_res, "fpe_token_count", 0)),
        "mappings": [m.model_dump() for m in cloak_res.mappings],
        "latency": res.latency.model_dump(),
        "arbiter": res.arbiter.model_dump(),
        "protection_receipt": _build_protection_receipt(
            decision="CLOAK",
            pol_snap=pol_snap,
            detected_spans=len(res.hits),
            replaced_mappings=len(cloak_res.mappings),
            residual_plaintext_count=len(residual_hits),
            conformal_abstained=conformal_abstained,
            detect_ms=res.latency.total_detect_ms,
        ),
    }
    # Emit restore_token ONLY on newly created Vault!
    if is_new:
        resp_out["restore_token"] = vault.restore_token
    return JSONResponse(content=resp_out, headers=_policy_response_headers(pol_snap, "CLOAK"))


@router.post(
    "/api/v1/restore",
    dependencies=[Depends(verify_restore_auth), Depends(enforce_rate_limit)],
)
async def api_v1_restore(
    req: DirectRestoreRequest,
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Locally restore cloaked text for an authorized tenant or admin session.

    V4.0 Tenant Isolation & MCP Zero-Token-Leak Support:
    - Always looks up STRICTLY inside `namespace_session_id(request, req.session_id)` (never allows
      cross-tenant fallback to un-namespaced `vaults.get(req.session_id)` for non-admin callers!).
    - Forbids direct restore of internal `proxy` and `console` channel vaults (HTTP 403).
    - If `restore_token` is supplied, validates it in constant time (`hmac.compare_digest`).
    - For `mcp` channel sessions (which omit `restore_token` from MCP tool_result to protect cloud LLM
      context), allows same-tenant authenticated client key or authorized local/admin callers to restore
      their own namespaced session without requiring `restore_token`.
    """
    ns_sid = namespace_session_id(request, req.session_id)
    vault = await asyncio.to_thread(rt.vaults.get, ns_sid)
    # Only an explicitly authenticated Admin Token holder may look up an already-namespaced foreign session_id
    if vault is None and is_valid_admin_token(request) and ns_sid != req.session_id:
        vault = await asyncio.to_thread(rt.vaults.get, req.session_id)
    if vault is None:
        raise HTTPException(status_code=404, detail=f"Session vault '{req.session_id}' not found")

    # Reject direct restore of internal proxy/console sessions
    if vault.channel in {"proxy", "console"}:
        raise HTTPException(
            status_code=403,
            detail=f"Direct restore of internal '{vault.channel}' session vaults is forbidden",
        )

    supplied_tok = (req.restore_token or request.headers.get("x-prismguard-restore-token") or "").strip()
    if supplied_tok:
        if not hmac.compare_digest(vault.restore_token, supplied_tok):
            raise HTTPException(status_code=403, detail="Missing or invalid restore_token for session vault")
    else:
        # Allow tokenless same-tenant local restore ONLY for `mcp` vaults (since MCP never leaks restore_token)
        if not (vault.channel == "mcp" and (is_valid_client_key(request) or is_admin_authorized(request))):
            raise HTTPException(status_code=403, detail="Missing or invalid restore_token for session vault")

    restored_text, traces = await asyncio.to_thread(restore_text_with_vault, req.text, vault)
    return {
        "session_id": vault.session_id,
        "restored_text": restored_text,
        "restore_count": len(traces),
        "traces": [t.model_dump() for t in traces],
    }


_DEFAULT_CONSOLE_SYSTEM_PROMPT = (
    "你是企业级安全合规智能助手，擅长经营分析、技术研发与商业决策支持。"
    "请基于用户提供的信息进行严谨、简洁的中文分析与数值计算，"
    "保留用户使用的金额单位（如亿元、万元、元/W），给出清晰的分点结论。"
)
_TIER_SYMBOLIC_CONSOLE_SYSTEM_PROMPT = (
    "你是企业级经营与战略汇报顾问。请严格结合用户报文中的“体量档位”与精确比率"
    "撰写有区分度的管理层定性评价与建议；凡涉及具体金额处，请严格原样保留形如 [[FIN_1]]、"
    "[[FIN_DIFF]]、[[FIN_DIFF_WAN]]、[[FIN_INC10]] 的占位符，切勿自行编造数字或改写占位符。"
)


def _clean_console_history(raw_history: list[Any] | None) -> list[dict[str, str]]:
    clean_history: list[dict[str, str]] = []
    for item in raw_history or []:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "").strip().lower()
        content = item.get("content")
        if role in {"user", "assistant"} and isinstance(content, str) and content.strip():
            clean_history.append({"role": role, "content": content})
    return clean_history


def _build_console_inspect_segments(
    sys_raw: str,
    clean_history: list[dict[str, str]],
    prompt: str,
) -> tuple[list[str], list[str], int | None, int, int]:
    all_segments: list[str] = []
    all_roles: list[str] = []
    sys_seg_idx: int | None = None
    if sys_raw:
        sys_seg_idx = len(all_segments)
        all_segments.append(sys_raw)
        all_roles.append("system")
    hist_start_idx = len(all_segments)
    for h_turn in clean_history:
        all_segments.append(h_turn["content"])
        all_roles.append(h_turn["role"])
    prompt_seg_idx = len(all_segments)
    all_segments.append(prompt)
    all_roles.append("user")
    return all_segments, all_roles, sys_seg_idx, hist_start_idx, prompt_seg_idx


def _build_console_inspect_payload(
    inspect_res: Any,
    session_id: str,
    conformal_set: list[str],
    conformal_abstained: bool,
    conformal_alpha: float,
) -> dict[str, Any]:
    d = inspect_res.model_dump()
    d["session_id"] = session_id
    d["conformal_prediction_set"] = conformal_set
    d["conformal_abstained"] = conformal_abstained
    d["conformal_alpha"] = conformal_alpha
    cost = compute_request_cost_metrics(inspect_res.latency.total_detect_ms)
    d["cost_comparison"] = {
        "gateway_cost_per_1k_usd": cost["gateway_cost_per_1k_usd"],
        "llm_guard_cost_per_1k_usd": cost["llm_guard_cost_per_1k_usd"],
        "savings_pct": cost["cost_savings_pct"],
    }
    return d


@dataclass
class _ConsoleCloakBundle:
    send_sys: str
    cloaked_prompt: str
    cloaked_history: list[dict[str, str]]
    cloak_payload_info: dict[str, Any]
    restorer: StreamRestorer | None = None
    fail_closed_zero: bool = False
    cloak_ms_tot: float = 0.0
    privacy_budget_escalated: bool = False
    privacy_budget_max_exposures: int = 0
    public_anchor_escalated: bool = False
    fpe_token_count: int = 0


@dataclass
class _ConsoleCloakMeta:
    scale_factor: float | None
    effective_profile: str
    magnitude_tier: str
    privacy_budget_limit: int
    reporting_intent: bool = False
    privacy_budget_escalated: bool = False
    privacy_budget_max_exposures: int = 0
    public_anchor_escalated: bool = False
    fpe_token_count: int = 0
    cloak_ms_tot: float = 0.0
    cloak_mappings: list[Any] = field(default_factory=list)

    def absorb(self, cr: CloakResult) -> None:
        if cr.effective_profile == "tier_symbolic":
            self.scale_factor = None
        elif cr.scale_factor is not None:
            self.scale_factor = cr.scale_factor
        self.effective_profile = cr.effective_profile
        if cr.magnitude_tier:
            self.magnitude_tier = cr.magnitude_tier
        if cr.reporting_intent:
            self.reporting_intent = True
        if getattr(cr, "privacy_budget_escalated", False):
            self.privacy_budget_escalated = True
        self.privacy_budget_max_exposures = max(
            self.privacy_budget_max_exposures,
            int(getattr(cr, "privacy_budget_max_exposures", 0)),
        )
        self.privacy_budget_limit = int(getattr(cr, "privacy_budget_limit", self.privacy_budget_limit))
        if getattr(cr, "public_anchor_escalated", False):
            self.public_anchor_escalated = True
        self.fpe_token_count += int(getattr(cr, "fpe_token_count", 0))
        self.cloak_ms_tot += cr.cloak_ms


def _has_l1_concrete_anchor(l1_out: Any) -> bool:
    return bool(
        l1_out.entity_hits
        or l1_out.pii_hits
        or l1_out.finance_num_hits
        or l1_out.credential_hits
        or l1_out.process_term_hits
        or l1_out.process_unit_hits
    )


async def _cloak_console_history(
    *,
    rt: GatewayRuntime,
    clean_history: list[dict[str, str]],
    per_seg: list[tuple[Any, Any]],
    hist_start_idx: int,
    vault: Any,
    eff_num_profile: NumericCloakProfile,
    pol: Any,
    meta: _ConsoleCloakMeta,
) -> tuple[list[dict[str, str]], bool]:
    new_hist: list[dict[str, str]] = []
    for h_idx, h_turn in enumerate(clean_history):
        h_res, l1_h = per_seg[hist_start_idx + h_idx]
        if h_res.action != "CLOAK":
            new_hist.append(h_turn)
            continue
        ch = await asyncio.to_thread(
            _cloak_text_compat,
            rt,
            h_turn["content"],
            l1_h,
            vault,
            numeric_profile=eff_num_profile,
            append_delegation_brief=False,
            policy=pol,
        )
        if len(ch.mappings) == 0:
            if h_turn["role"] == "assistant" and not _has_l1_concrete_anchor(l1_h):
                new_hist.append(
                    {
                        "role": "assistant",
                        "content": "[历史助手回复含未锚定敏感语义，已由 PrismGuard 脱敏省略]",
                    }
                )
                continue
            return new_hist, True
        meta.absorb(ch)
        new_hist.append({"role": h_turn["role"], "content": ch.cloaked_text})
    return new_hist, False


async def _prepare_console_cloak_bundle(
    *,
    rt: GatewayRuntime,
    req: ConsoleStreamRequest,
    pol: Any,
    inspect_res: Any,
    per_seg: list[tuple[Any, Any]],
    sys_raw: str,
    sys_seg_idx: int | None,
    clean_history: list[dict[str, str]],
    hist_start_idx: int,
    prompt_seg_idx: int,
    session_id: str,
    eff_mode: str,
    eff_upstream: str,
    shadow_would_action: str | None,
    conformal_set: list[str],
    conformal_abstained: bool,
    preacquired_vault: Any,
) -> _ConsoleCloakBundle:
    eff_num_profile: NumericCloakProfile = req.numeric_profile or pol.numeric_cloak_profile
    send_sys = sys_raw or _DEFAULT_CONSOLE_SYSTEM_PROMPT
    base_payload: dict[str, Any] = {
        "session_id": session_id,
        "cloaked_text": req.prompt,
        "scale_factor": None,
        "mappings": [],
        "upstream_mode": eff_upstream,
        "numeric_profile": eff_num_profile,
        "effective_profile": "wide_anonymous",
        "magnitude_tier": "",
        "reporting_intent": False,
        "privacy_budget_escalated": False,
        "privacy_budget_max_exposures": 0,
        "privacy_budget_limit": pol.cross_session_budget_limit,
        "public_anchor_escalated": False,
        "fpe_token_count": 0,
        "history_turns": len(clean_history),
        "conformal_prediction_set": conformal_set,
        "conformal_abstained": conformal_abstained,
        **({"shadow_mode": True, "shadow_would_action": shadow_would_action} if eff_mode == "shadow" else {}),
    }
    if inspect_res.action != "CLOAK":
        return _ConsoleCloakBundle(
            send_sys=send_sys,
            cloaked_prompt=req.prompt,
            cloaked_history=list(clean_history),
            cloak_payload_info=base_payload,
        )

    vault = preacquired_vault
    meta = _ConsoleCloakMeta(
        scale_factor=vault.scale_factor,
        effective_profile=vault.numeric_profile,
        magnitude_tier=vault.magnitude_tier,
        privacy_budget_limit=pol.cross_session_budget_limit,
    )
    fail_closed_zero = False
    cloaked_prompt = req.prompt
    cloaked_history = list(clean_history)

    # 1. Cloak system_prompt if flagged
    if sys_seg_idx is not None:
        sys_res, l1_sys = per_seg[sys_seg_idx]
        if sys_res.action == "CLOAK":
            csys = await asyncio.to_thread(
                _cloak_text_compat,
                rt,
                sys_raw,
                l1_sys,
                vault,
                numeric_profile=eff_num_profile,
                append_delegation_brief=False,
                policy=pol,
            )
            if len(csys.mappings) == 0:
                fail_closed_zero = True
            else:
                send_sys = csys.cloaked_text
                meta.absorb(csys)

    # 2. Cloak multi-turn history preserving the exact same Vault scale factor k & aliases
    if not fail_closed_zero and clean_history:
        cloaked_history, fail_closed_zero = await _cloak_console_history(
            rt=rt,
            clean_history=clean_history,
            per_seg=per_seg,
            hist_start_idx=hist_start_idx,
            vault=vault,
            eff_num_profile=eff_num_profile,
            pol=pol,
            meta=meta,
        )

    # 3. Cloak current user prompt (attaching delegation brief only on current turn)
    usr_res, l1_usr = per_seg[prompt_seg_idx]
    if not fail_closed_zero and usr_res.action == "CLOAK":
        cloak_res = await asyncio.to_thread(
            _cloak_text_compat,
            rt,
            req.prompt,
            l1_usr,
            vault,
            numeric_profile=eff_num_profile,
            append_delegation_brief=True,
            policy=pol,
        )
        if len(cloak_res.mappings) == 0:
            fail_closed_zero = True
        else:
            cloaked_prompt = cloak_res.cloaked_text
            meta.cloak_mappings = [m.model_dump() for m in cloak_res.mappings]
            meta.absorb(cloak_res)

    if fail_closed_zero:
        return _ConsoleCloakBundle(
            send_sys=send_sys,
            cloaked_prompt=cloaked_prompt,
            cloaked_history=cloaked_history,
            cloak_payload_info=base_payload,
            fail_closed_zero=True,
            cloak_ms_tot=meta.cloak_ms_tot,
        )

    if not sys_raw and meta.effective_profile == "tier_symbolic":
        send_sys = _TIER_SYMBOLIC_CONSOLE_SYSTEM_PROMPT

    remaps = await asyncio.to_thread(rt.vaults.persist, vault)
    if remaps:
        send_sys = apply_alias_remaps_to_text(send_sys, remaps)
        cloaked_prompt = apply_alias_remaps_to_text(cloaked_prompt, remaps)
        cloaked_history = apply_alias_remaps_to_payload(cloaked_history, remaps)
        for m_item in meta.cloak_mappings:
            if isinstance(m_item, dict) and m_item.get("cloaked") in remaps:
                m_item["cloaked"] = remaps[m_item["cloaked"]]
    inspect_res.latency.cloak_ms = round(meta.cloak_ms_tot, 3)
    inspect_res.latency.total_detect_ms = round(inspect_res.latency.total_detect_ms + meta.cloak_ms_tot, 3)
    cloak_payload_info = {
        "session_id": session_id,
        "cloaked_text": cloaked_prompt,
        "scale_factor": meta.scale_factor,
        "mappings": meta.cloak_mappings,
        "upstream_mode": eff_upstream,
        "numeric_profile": eff_num_profile,
        "effective_profile": meta.effective_profile,
        "magnitude_tier": meta.magnitude_tier,
        "reporting_intent": meta.reporting_intent,
        "privacy_budget_escalated": meta.privacy_budget_escalated,
        "privacy_budget_max_exposures": meta.privacy_budget_max_exposures,
        "privacy_budget_limit": meta.privacy_budget_limit,
        "public_anchor_escalated": meta.public_anchor_escalated,
        "fpe_token_count": meta.fpe_token_count,
        "history_turns": len(clean_history),
        "conformal_prediction_set": conformal_set,
        "conformal_abstained": conformal_abstained,
    }
    return _ConsoleCloakBundle(
        send_sys=send_sys,
        cloaked_prompt=cloaked_prompt,
        cloaked_history=cloaked_history,
        cloak_payload_info=cloak_payload_info,
        restorer=StreamRestorer(vault),
        cloak_ms_tot=meta.cloak_ms_tot,
        privacy_budget_escalated=meta.privacy_budget_escalated,
        privacy_budget_max_exposures=meta.privacy_budget_max_exposures,
        public_anchor_escalated=meta.public_anchor_escalated,
        fpe_token_count=meta.fpe_token_count,
    )


def _build_console_restore_verification(
    restorer: StreamRestorer | None,
    upstream_status: str,
    expected_sym: list[str],
    restored_full: str,
    upstream_full: str,
) -> dict[str, Any]:
    if restorer is not None and upstream_status == "ok":
        return restorer.verify_restoration_integrity(restored_full, upstream_text=upstream_full)
    if upstream_status == "symbolic_slot_ignored":
        return {
            "verified": False,
            "warning": "Upstream ignored all PAPILLON symbolic slots.",
            "residual_tokens": [],
            "checked_anchors": len(expected_sym),
            "input_symbolic_slots": expected_sym,
            "upstream_referenced_symbolic_slots": [],
            "unreferenced_optional_slots": expected_sym,
            "unrestored_symbolic_slots": expected_sym,
            "symbolic_slots_missing": expected_sym,
        }
    return {
        "verified": upstream_status == "ok",
        "warning": "" if upstream_status == "ok" else f"Upstream status: {upstream_status}",
        "residual_tokens": [],
        "checked_anchors": 0,
        "input_symbolic_slots": expected_sym,
        "upstream_referenced_symbolic_slots": [],
        "unreferenced_optional_slots": expected_sym,
        "unrestored_symbolic_slots": [],
        "symbolic_slots_missing": [],
    }


async def _emit_console_blocked_sse(
    *,
    rt: GatewayRuntime,
    inspect_res: Any,
    session_id: str,
    prompt: str,
    inspect_payload: dict[str, Any],
    upstream_mode: str,
    cloaked_preview: str,
    cloak_ms: float = 0.0,
    conformal_done_fields: dict[str, Any] | None = None,
) -> AsyncIterator[str]:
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
        cloak_ms=round(cloak_ms, 3),
        total_detect_ms=inspect_res.latency.total_detect_ms,
        upstream_mode=upstream_mode,
        prompt_preview=prompt,
        cloaked_preview=cloaked_preview,
        hits_summary=[h.model_dump() for h in inspect_res.hits],
    )
    yield _sse_event("inspect", inspect_payload)
    yield _sse_event(
        "blocked",
        {
            "request_id": inspect_res.request_id,
            "session_id": session_id,
            "reason": inspect_res.reason,
            "egress_bytes": 0,
        },
    )
    done_payload: dict[str, Any] = {
        "request_id": inspect_res.request_id,
        "session_id": session_id,
        "restore_count": 0,
    }
    if conformal_done_fields:
        done_payload.update(conformal_done_fields)
    yield _sse_event("done", done_payload)


async def _stream_console_sse(
    *,
    rt: GatewayRuntime,
    request: Request,
    req: ConsoleStreamRequest,
    inspect_res: Any,
    session_id: str,
    eff_mode: str,
    eff_upstream: str,
    safe_upstream_override: str | None,
    shadow_would_action: str | None,
    conformal_set: list[str],
    conformal_abstained: bool,
    conformal_alpha: float,
    bundle: _ConsoleCloakBundle,
) -> AsyncIterator[str]:
    def _inspect_payload() -> dict[str, Any]:
        return _build_console_inspect_payload(
            inspect_res, session_id, conformal_set, conformal_abstained, conformal_alpha
        )

    if inspect_res.action == "BLOCK":
        async for ev in _emit_console_blocked_sse(
            rt=rt,
            inspect_res=inspect_res,
            session_id=session_id,
            prompt=req.prompt,
            inspect_payload=_inspect_payload(),
            upstream_mode="none (blocked)",
            cloaked_preview="[BLOCKED AT INGRESS - 0 BYTES EGRESS]",
            conformal_done_fields={
                "conformal_prediction_set": conformal_set,
                "conformal_abstained": conformal_abstained,
            },
        ):
            yield ev
        return

    if bundle.fail_closed_zero:
        inspect_res.action = "BLOCK"
        inspect_res.reason = "检出无明确替换锚点的改写商密，按 Fail-Closed 升级阻断（0 字节外发）"
        async for ev in _emit_console_blocked_sse(
            rt=rt,
            inspect_res=inspect_res,
            session_id=session_id,
            prompt=req.prompt,
            inspect_payload=_inspect_payload(),
            upstream_mode="none (fail-closed)",
            cloaked_preview="[BLOCKED FAIL-CLOSED - 0 MAPPINGS]",
            cloak_ms=bundle.cloak_ms_tot,
        ):
            yield ev
        return

    messages: list[dict[str, Any]] = [{"role": "system", "content": bundle.send_sys}]
    messages.extend(bundle.cloaked_history)
    messages.append({"role": "user", "content": bundle.cloaked_prompt})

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
        cloaked_preview=bundle.cloaked_prompt,
        hits_summary=[h.model_dump() for h in inspect_res.hits],
        shadow_would_action=shadow_would_action or None,
    )

    yield _sse_event("inspect", _inspect_payload())
    yield _sse_event("cloaked_request", bundle.cloak_payload_info)

    restorer = bundle.restorer
    all_traces: list[RestoreTrace] = []
    raw_chars = 0
    restored_chars = 0
    upstream_parts: list[str] = []
    restored_parts: list[str] = []
    upstream_t0 = time.perf_counter()
    upstream_status = "ok"
    upstream_error_msg: str | None = None
    try:
        try:
            async for raw_delta in rt.upstream.stream_chat_deltas(
                messages,
                session_id=session_id,
                upstream_mode_override=safe_upstream_override,
                max_tokens=6144,
                allow_fallback_mock=False,
            ):
                if await request.is_disconnected():
                    break
                raw_chars += len(raw_delta)
                upstream_parts.append(raw_delta)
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

        upstream_ms = round((time.perf_counter() - upstream_t0) * 1000.0, 2)
        upstream_full = "".join(upstream_parts)
        restored_full = "".join(restored_parts)
        sym_restored = sorted({t.cloaked_text for t in all_traces if t.kind == "symbolic_slot"})
        expected_sym = (
            sorted(restorer.vault.symbolic_slots.keys())
            if (restorer is not None and bundle.cloak_payload_info.get("effective_profile") == "tier_symbolic")
            else []
        )
        if upstream_status == "ok" and expected_sym and not sym_restored:
            upstream_status = "symbolic_slot_ignored"

        restore_verification = _build_console_restore_verification(
            restorer, upstream_status, expected_sym, restored_full, upstream_full
        )
        unique_restore_count = len({(t.cloaked_text, t.restored_text) for t in all_traces})
        yield _sse_event(
            "done",
            {
                "request_id": inspect_res.request_id,
                "session_id": session_id,
                "restore_count": len(all_traces),
                "unique_restore_count": unique_restore_count,
                "restore_verification": restore_verification,
                "restoration_integrity": restore_verification,
                "conformal_prediction_set": conformal_set,
                "conformal_abstained": conformal_abstained,
                "privacy_budget_escalated": bundle.privacy_budget_escalated,
                "privacy_budget_max_exposures": bundle.privacy_budget_max_exposures,
                "public_anchor_escalated": bundle.public_anchor_escalated,
                "fpe_token_count": bundle.fpe_token_count,
                "upstream_mode": eff_upstream,
                "upstream_status": upstream_status,
                "upstream_error": upstream_error_msg,
                "upstream_ms": upstream_ms,
                "raw_chars": raw_chars,
                "restored_chars": restored_chars,
                "symbolic_slots_expected": expected_sym,
                "input_symbolic_slots": expected_sym,
                "upstream_referenced_symbolic_slots": list(
                    restore_verification.get("upstream_referenced_symbolic_slots", [])
                ),
                "unreferenced_optional_slots": list(restore_verification.get("unreferenced_optional_slots", [])),
                "symbolic_slots_restored": sym_restored,
                "symbolic_slots_missing": list(restore_verification.get("symbolic_slots_missing", [])),
            },
        )
    finally:
        if all_traces:
            try:
                await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, len(all_traces))
            except Exception:
                pass


@router.post(
    "/api/console/stream",
    dependencies=[Depends(verify_console_auth), Depends(enforce_rate_limit)],
)
async def console_stream(
    req: ConsoleStreamRequest,
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
):
    pol_snap = rt.settings.ensure_policy_usable()
    pol = pol_snap.policy
    eff_mode = resolve_effective_mode(request, req.mode, pol.mode)
    raw_sid = req.session_id or f"console_{uuid.uuid4().hex[:8]}"
    session_id = namespace_session_id(request, raw_sid)
    supplied_tok = (req.restore_token or request.headers.get("x-prismguard-restore-token") or "").strip() or None
    http_client = rt.upstream.get_async_client()
    safe_upstream_override = resolve_upstream_override(request, req.upstream_mode, pol)

    sys_raw = (req.system_prompt or "").strip()
    clean_history = _clean_console_history(req.history)
    all_segments, all_roles, sys_seg_idx, hist_start_idx, prompt_seg_idx = _build_console_inspect_segments(
        sys_raw, clean_history, req.prompt
    )

    inspect_res, per_seg = await rt.decision.inspect_many_with_l1_async(
        all_segments,
        pol,
        eff_mode,
        async_client=http_client,
        segment_roles=all_roles,
    )
    inspect_res, shadow_would_action = apply_shadow_mode(inspect_res, eff_mode)
    eff_upstream = rt.upstream.effective_mode(safe_upstream_override)

    conformal_set = list(getattr(inspect_res.l2_scores, "conformal_prediction_set", []) or [])
    conformal_abstained = bool(getattr(inspect_res.l2_scores, "conformal_abstained", False))
    conformal_alpha = float(getattr(inspect_res.l2_scores, "conformal_alpha", pol.conformal_risk_alpha))

    # Pre-acquire & isolate Console vault BEFORE opening SSE stream so cross-channel hijacks fail fast with HTTP 403!
    preacquired_vault: Any = None
    if inspect_res.action == "CLOAK":
        allow_console_reuse = supplied_tok is None and (
            is_admin_authorized(request) or is_valid_client_key(request)
        )
        try:
            preacquired_vault, _ = await asyncio.to_thread(
                acquire_vault_checked,
                rt.vaults,
                session_id,
                channel="console",
                supplied_restore_token=supplied_tok,
                allow_same_channel_reuse=allow_console_reuse,
            )
        except (ValueError, PermissionError) as exc:
            return JSONResponse(
                status_code=403,
                content={
                    "action": "BLOCK",
                    "request_id": inspect_res.request_id,
                    "session_id": session_id,
                    "reason": str(exc),
                    "detail": str(exc),
                    "egress_bytes": 0,
                },
            )

    async def render(vault: Any) -> _ConsoleCloakBundle:
        return await _prepare_console_cloak_bundle(
            rt=rt,
            req=req,
            pol=pol,
            inspect_res=inspect_res,
            per_seg=per_seg,
            sys_raw=sys_raw,
            sys_seg_idx=sys_seg_idx,
            clean_history=clean_history,
            hist_start_idx=hist_start_idx,
            prompt_seg_idx=prompt_seg_idx,
            session_id=session_id,
            eff_mode=eff_mode,
            eff_upstream=eff_upstream,
            shadow_would_action=shadow_would_action,
            conformal_set=conformal_set,
            conformal_abstained=conformal_abstained,
            preacquired_vault=vault,
        )

    # A failed commit must still be able to change the HTTP status.
    if preacquired_vault is None:
        bundle = await render(None)
    else:
        _, bundle = await rt.vaults.render_with_retry(preacquired_vault, render)
    return StreamingResponse(
        _stream_console_sse(
            rt=rt,
            request=request,
            req=req,
            inspect_res=inspect_res,
            session_id=session_id,
            eff_mode=eff_mode,
            eff_upstream=eff_upstream,
            safe_upstream_override=safe_upstream_override,
            shadow_would_action=shadow_would_action,
            conformal_set=conformal_set,
            conformal_abstained=conformal_abstained,
            conformal_alpha=conformal_alpha,
            bundle=bundle,
        ),
        media_type="text/event-stream",
    )
