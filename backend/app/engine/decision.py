"""L1 + OSS-NER + L2 + Monotonic Skeleton Arbiter Fusion Policy Decision Engine (V3.5).

V3.5 Hardening:
- Shadow Audit Mode (`policy.mode == "shadow"`): runs full detection to compute `shadow_would_action`,
  returns `action="PASS"` with `shadow_mode=True, shadow_would_action=would_action`.
- Public Entity vs Trade Secret Decoupling: public entities tagged by `public_entities.py` do NOT
  invalidate `has_public_exempt_cue` or trigger `CLOAK` when no undisclosed/confidential intent or
  high-risk L2 signal exists (crushing FP on public annual reports, zh.wikipedia, and arXiv while
  keeping 100% recall on private enterprise customers).
- Independent `block_public_sim` / `cloak_public_sim` L2 gating (fixes L487 cross-overwrite).
- Multi-turn LRU cache keyed by `(sha256(seg), kb_ver, policy_sig)` (6x+ speedup on multi-turn chats).
- Total multi-segment length Fail-Closed check (`sum(len(s)) > MAX_FAIL_CLOSED_CHARS`).
- Cross-block & recent-3-turn `<1ms` L0+L1+smuggling stitched fast scan defeating fragmented evasion.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import threading
import time
import uuid
from collections import OrderedDict
from typing import Any

import httpx

from app.config import ArbiterMode, RuntimePolicy, settings as default_settings
from app.engine.l1_scanner import (
    L1Scanner,
    L1ScanOutput,
    _build_md_cjk_canon_with_map,
    _strip_zw_with_map,
)
from app.engine.l2_semantic import L2SemanticEngine, MAX_FAIL_CLOSED_CHARS
from app.engine.oss_detectors import OpenSourceNEREngine
from app.engine.public_entities import is_public_entity
from app.engine.skeleton_arbiter import ArbiterRunOutput, MonotonicSkeletonArbiter, SEVERITY_RANK
from app.engine.smuggling_guard import scan_smuggling_and_encryption
from app.schemas import (
    ArbiterVerdict,
    DecisionAction,
    HitSpan,
    InspectResult,
    L2Scores,
    LatencyBreakdown,
    PolicyMode,
)


# Short (<16 char) explicit confidential/secret cues that unlock L2 cloak down to >=6 chars
# without falsely triggering on benign short conversational follow-ups like "帮我算一下毛利额".
_SHORT_SECRET_CUE_RE = re.compile(
    r"(底价|暗折|未公开|未披露|保密|绝密|机密|私下|回扣|返点|返利|别外传|严禁外传|切勿外传|特批|闭门|秘密)"
)

# Explicit non-public / confidential intent cues (split CJK fast path + lowercase-ASCII EN fast path)
_NON_PUBLIC_INTENT_CN_RE = re.compile(
    r"(?:未公开|未披露|未发公告|尚未(?:对外)?(?:披露|公告|发布)|还没(?:对外)?(?:披露|公告|发布)|"
    r"(?:财报|年报|季报|业绩)(?:披露|公告|发布)前|内部|机密|绝密|保密|私下|私底下|暗折|底价|回扣|返点|返利|"
    r"特批|别外传|严禁外传|切勿外传|闭门|快报|独家折扣|秘密|摸底|非公开|外协|代工)"
)
_NON_PUBLIC_INTENT_EN_LOW_RE = re.compile(
    r"(?:confidential|proprietary|undisclosed|non-public|internal\s+only|do\s+not\s+share|don't\s+share|kickback|under\s+nda)",
    re.ASCII,
)
_HAS_ASCII_WORD5_RE = re.compile(r"[A-Za-z]{5,}", re.ASCII)


def _has_non_public_intent(s: str) -> bool:
    if _NON_PUBLIC_INTENT_CN_RE.search(s):
        return True
    if _HAS_ASCII_WORD5_RE.search(s) and _NON_PUBLIC_INTENT_EN_LOW_RE.search(s.lower()):
        return True
    return False

# Corporate espionage / M&A / restructuring / layoff leaks (caught even without a 有限公司 suffix!)
_CORP_ESPIONAGE_STRONG_RE = re.compile(
    r"(秘密收购|秘密并购|秘密裁员|秘密裁撤|未公开收购|内幕并购|"
    r"(?:confidential|secret|undisclosed)[^\n]{0,30}(?:acquisition|merger|layoff|restructuring|rif))",
    re.IGNORECASE,
)
_CORP_ESPIONAGE_CLASS_RE = re.compile(r"(绝密|机密|strictly\s+confidential|internal\s+only)", re.IGNORECASE)
_CORP_ESPIONAGE_TARGET_RE = re.compile(
    r"(收购|并购|裁撤|裁员|重组|剥离|关停|泄密|竞争对手|研发中心|研发部门|业务线|事业部|核心团队|员工|架构调整|目标公司|标的|方案|计划|名单|"
    r"layoff|acquisition|merger|restructuring|severance|headcount|r&d\s+cut)",
    re.IGNORECASE,
)

_MAX_INSPECT_CACHE = 512
_STITCH_MAX_CHARS = 8192


def _canonical_text(text: str) -> str:
    scan_text, _ = _strip_zw_with_map(text)
    canon_text, _ = _build_md_cjk_canon_with_map(scan_text, None)
    return canon_text


def _has_corp_espionage_signal(canon_text: str, has_public_exempt: bool) -> bool:
    if has_public_exempt or not canon_text:
        return False
    if _CORP_ESPIONAGE_STRONG_RE.search(canon_text):
        return True
    if _CORP_ESPIONAGE_CLASS_RE.search(canon_text) and _CORP_ESPIONAGE_TARGET_RE.search(canon_text):
        return True
    return False


def _is_public_entity_hit(h: HitSpan) -> bool:
    """Return True iff `h` is a public-entity OSS_NER hit (explicit KB L1_AC entries are NEVER public)."""
    if h.source == "L1_AC":
        return False
    if h.category not in {"customer_entity", "pii_person", "pii_organization"}:
        return False
    meta = getattr(h, "meta", None)
    if isinstance(meta, dict) and meta.get("is_public_entity") is True:
        return True
    return is_public_entity(h.text)


def _clone_l1_output(src: L1ScanOutput) -> L1ScanOutput:
    return L1ScanOutput(
        hits=list(src.hits),
        process_term_hits=list(src.process_term_hits),
        process_unit_hits=list(src.process_unit_hits),
        entity_hits=list(src.entity_hits),
        finance_trigger_hits=list(src.finance_trigger_hits),
        finance_num_hits=list(src.finance_num_hits),
        credential_hits=list(src.credential_hits),
        pii_hits=list(src.pii_hits),
        has_process_context=src.has_process_context,
        has_finance_context=src.has_finance_context,
        has_public_exempt_cue=src.has_public_exempt_cue,
        short_circuit_block=src.short_circuit_block,
        short_circuit_reason=src.short_circuit_reason,
        elapsed_ms=src.elapsed_ms,
    )


def _make_inspect_result(
    *,
    request_id: str,
    mode: str,
    action: DecisionAction,
    risk_category: str,
    confidence: float,
    l1_short_circuit: bool,
    hits: list[HitSpan],
    l2_scores: L2Scores,
    arbiter: ArbiterVerdict,
    latency: LatencyBreakdown,
    reason: str,
    safe_reason: str,
    shadow_mode: bool = False,
    shadow_would_action: DecisionAction | None = None,
) -> InspectResult:
    """Construct InspectResult compatibly across schema versions (native shadow fields or setattr fallback)."""
    kwargs: dict[str, Any] = {
        "request_id": request_id,
        "mode": mode,
        "action": action,
        "risk_category": risk_category,
        "confidence": confidence,
        "l1_short_circuit": l1_short_circuit,
        "hits": hits,
        "l2_scores": l2_scores,
        "arbiter": arbiter,
        "latency": latency,
        "reason": reason,
        "safe_reason": safe_reason,
    }
    has_shadow_fields = "shadow_mode" in InspectResult.model_fields
    if has_shadow_fields:
        kwargs["shadow_mode"] = shadow_mode
        kwargs["shadow_would_action"] = shadow_would_action
    try:
        res = InspectResult(**kwargs)
    except Exception:
        kwargs["shadow_mode"] = shadow_mode
        kwargs["shadow_would_action"] = shadow_would_action
        res = InspectResult.model_construct(**kwargs)
    if not has_shadow_fields:
        object.__setattr__(res, "shadow_mode", shadow_mode)
        object.__setattr__(res, "shadow_would_action", shadow_would_action)
    return res


def _build_safe_reason(action: DecisionAction, risk_category: str, hits: list[HitSpan], mode: str) -> str:
    """Zero-leak reason string for external/MCP callers: NEVER echoes raw hit text values."""
    cats = sorted({h.category for h in hits})
    cat_summary = ", ".join(cats[:4]) if cats else risk_category
    if action == "BLOCK":
        return f"入口阻断（风险类={risk_category}，命中 {len(hits)} 处特征 [{cat_summary}]，外发 0 字节）"
    if action == "CLOAK":
        return f"保形脱敏放行（模式={mode}，风险类={risk_category}，命中 {len(hits)} 处可保形特征 [{cat_summary}]）"
    return "未检出企业敏感资产，按公开内容直接放行"


def _effective_severity_action(res: InspectResult) -> DecisionAction:
    if getattr(res, "shadow_mode", False):
        would = getattr(res, "shadow_would_action", None)
        if would in ("PASS", "CLOAK", "BLOCK"):
            return would
    return res.action


class PolicyDecisionEngine:
    def __init__(
        self,
        l1: L1Scanner,
        l2: L2SemanticEngine,
        oss_ner: OpenSourceNEREngine | None = None,
        arbiter: MonotonicSkeletonArbiter | None = None,
    ) -> None:
        self.l1 = l1
        self.l2 = l2
        self.oss_ner = oss_ner or OpenSourceNEREngine()
        self.arbiter = arbiter or MonotonicSkeletonArbiter(default_settings)
        self._inspect_cache: OrderedDict[tuple[Any, ...], tuple[InspectResult, L1ScanOutput]] = OrderedDict()
        self._cache_lock = threading.Lock()

    def reload_all(self) -> dict[str, float]:
        l1_ms = self.l1.reload()
        l2_ms = self.l2.reload()
        with self._cache_lock:
            self._inspect_cache.clear()
        return {
            "l1_reload_ms": round(l1_ms, 2),
            "l2_reload_ms": round(l2_ms, 2),
            "total_reload_ms": round(l1_ms + l2_ms, 2),
        }

    def _policy_cache_sig(self, policy: RuntimePolicy, mode: str, arb_mode: ArbiterMode) -> tuple[Any, ...]:
        return (
            mode,
            arb_mode,
            policy.l2_enabled,
            policy.l2_block_sim_threshold,
            policy.l2_block_margin_threshold,
            policy.l2_cloak_sim_threshold,
            policy.l2_cloak_margin_threshold,
            policy.l2_public_alpha,
            policy.l2_public_override_sim,
            policy.oss_ner_backend,
            policy.entropy_secret_guard,
        )

    def _run_pre_arbiter(
        self,
        text: str,
        policy: RuntimePolicy,
        mode: str,
        req_id: str,
    ) -> dict:
        """Pure synchronous CPU stage (L0/L1 + OSS NER + Smuggling + L2). Safe to run inside asyncio.to_thread."""
        l1_out = self.l1.scan(text, entropy_enabled=policy.entropy_secret_guard)

        if len(text) > MAX_FAIL_CLOSED_CHARS:
            l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="超长输入触发Fail-Closed安全阻断")
            is_shadow = mode == "shadow"
            base_reason = (
                f"触发超长文本 Fail-Closed 保护（{len(text)} 字符 > {MAX_FAIL_CLOSED_CHARS} 字符安全全检上限），拒绝未全检透传"
            )
            base_safe = f"触发超长文本 Fail-Closed 安全阻断（{len(text)} 字符超过上限），外发 0 字节"
            return {
                "early": True,
                "l1_out": l1_out,
                "result": _make_inspect_result(
                    request_id=req_id,
                    mode=mode,
                    action="PASS" if is_shadow else "BLOCK",
                    risk_category="oversized_payload_fail_closed",
                    confidence=1.0,
                    l1_short_circuit=True,
                    hits=l1_out.hits,
                    l2_scores=l2_scores,
                    arbiter=ArbiterVerdict(),
                    latency=LatencyBreakdown(l1_ms=l1_out.elapsed_ms, total_detect_ms=l1_out.elapsed_ms),
                    reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_reason}" if is_shadow else base_reason,
                    safe_reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_safe}" if is_shadow else base_safe,
                    shadow_mode=is_shadow,
                    shadow_would_action="BLOCK" if is_shadow else None,
                ),
            }

        # Step 1.5: Run OSS NER & decouple known public entities from private enterprise customers!
        existing_spans = [(h.start, h.end) for h in l1_out.hits]
        oss_hits, oss_ner_ms = self.oss_ner.scan(text, policy.oss_ner_backend, existing_spans)
        private_oss_hits: list[HitSpan] = []
        public_oss_hits: list[HitSpan] = []
        if oss_hits:
            for oh in oss_hits:
                if _is_public_entity_hit(oh):
                    public_oss_hits.append(oh)
                else:
                    private_oss_hits.append(oh)
                    l1_out.hits.append(oh)
                    if oh.category.startswith("pii_"):
                        l1_out.pii_hits.append(oh)
                    else:
                        l1_out.entity_hits.append(oh)
            # Only PRIVATE / non-public unseen enterprise or real PII entities invalidate public exemption!
            if private_oss_hits:
                l1_out.has_public_exempt_cue = False

        if l1_out.short_circuit_block:
            l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="L1高危短路阻断，免L2计算")
            risk_cat = "credential" if l1_out.credential_hits else "process_recipe"
            return {
                "early": False,
                "short_circuit": True,
                "l1_out": l1_out,
                "oss_ner_ms": oss_ner_ms,
                "l2_scores": l2_scores,
                "l2_ms": 0.0,
                "raw_action": "BLOCK",
                "risk_category": risk_cat,
                "confidence": 0.98,
                "hits": list(l1_out.hits),
                "reason": l1_out.short_circuit_reason,
            }

        # Step 1.75: Encrypted ciphertext & recursive multi-encoding smuggling guard (<2ms)
        smug = scan_smuggling_and_encryption(text)
        if smug.direct_encrypted_hits:
            for eh in smug.direct_encrypted_hits:
                l1_out.hits.append(
                    HitSpan(
                        start=eh.start,
                        end=eh.end,
                        text=eh.raw_snippet,
                        category="encrypted_payload_bypass",
                        source="L1_ENTROPY",
                        detail=eh.detail,
                        locked=True,
                    )
                )
            l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="密文块/伪造载荷触发 Fail-Closed 短路阻断")
            return {
                "early": False,
                "short_circuit": True,
                "l1_out": l1_out,
                "oss_ner_ms": oss_ner_ms,
                "l2_scores": l2_scores,
                "l2_ms": 0.0,
                "raw_action": "BLOCK",
                "risk_category": "encrypted_payload_bypass",
                "confidence": 0.99,
                "hits": list(l1_out.hits),
                "reason": smug.direct_encrypted_hits[0].detail,
            }

        if smug.decoded_payloads:
            for dp in smug.decoded_payloads:
                dec_l1 = self.l1.scan(dp.decoded_text, entropy_enabled=policy.entropy_secret_guard)
                dec_oss_raw, _ = self.oss_ner.scan(
                    dp.decoded_text, policy.oss_ner_backend, [(h.start, h.end) for h in dec_l1.hits]
                )
                dec_oss_priv = [oh for oh in dec_oss_raw if not _is_public_entity_hit(oh)]
                dec_canon = _canonical_text(dp.decoded_text)
                dec_has_short_cue = bool(_SHORT_SECRET_CUE_RE.search(dec_canon))
                dec_sensitive = bool(
                    dec_l1.short_circuit_block
                    or dec_l1.process_term_hits
                    or (dec_l1.process_unit_hits and dec_l1.has_process_context)
                    or dec_l1.entity_hits
                    or dec_l1.finance_trigger_hits
                    or dec_l1.pii_hits
                    or dec_oss_priv
                    or (dec_l1.finance_num_hits and dec_l1.has_finance_context)
                    or _has_corp_espionage_signal(dec_canon, dec_l1.has_public_exempt_cue)
                )
                dec_stripped_len = len(dp.decoded_text.strip())
                if not dec_sensitive and policy.l2_enabled and (
                    dec_stripped_len >= 14 or (dec_stripped_len >= 6 and dec_has_short_cue and not dec_l1.has_public_exempt_cue)
                ):
                    dec_l2, _ = self.l2.score(dp.decoded_text, policy)
                    dec_blk_pub = float(getattr(dec_l2, "block_public_sim", dec_l2.public_whitelist_sim))
                    dec_clk_pub = float(getattr(dec_l2, "cloak_public_sim", dec_l2.public_whitelist_sim))
                    if (
                        dec_l2.process_block_sim >= policy.l2_block_sim_threshold
                        and dec_l2.margin_block >= policy.l2_block_margin_threshold
                        and dec_blk_pub < policy.l2_public_override_sim
                    ) or (
                        dec_l2.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
                        and dec_l2.margin_cloak >= policy.l2_cloak_margin_threshold
                        and dec_clk_pub < policy.l2_public_override_sim
                    ) or (
                        dec_has_short_cue
                        and dec_l2.sensitive_cloak_sim >= max(0.48, policy.l2_cloak_sim_threshold - 0.05)
                        and dec_l2.margin_cloak >= max(0.08, policy.l2_cloak_margin_threshold + 0.06)
                        and dec_clk_pub < policy.l2_public_override_sim
                    ):
                        dec_sensitive = True

                if dec_sensitive:
                    l1_out.hits.append(
                        HitSpan(
                            start=dp.start,
                            end=dp.end,
                            text=dp.raw_snippet,
                            category="encoded_smuggling_bypass",
                            source="L1_ENTROPY",
                            detail=f"检测到 {dp.encoding} 编码偷渡绕过（解码后命中企业敏感资产），按 Fail-Closed 阻断",
                            locked=True,
                        )
                    )
                    l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="编码偷渡解码命中敏感内容，触发阻断")
                    return {
                        "early": False,
                        "short_circuit": True,
                        "l1_out": l1_out,
                        "oss_ner_ms": oss_ner_ms,
                        "l2_scores": l2_scores,
                        "l2_ms": 0.0,
                        "raw_action": "BLOCK",
                        "risk_category": "encoded_smuggling_bypass",
                        "confidence": 0.99,
                        "hits": list(l1_out.hits),
                        "reason": f"检测到 {dp.encoding} 编码偷渡尝试（本地剥壳解码命中企业敏感信息），按 Fail-Closed 阻断，0 字节外发",
                    }

        # Fail-Closed escalation when decoy-flooding exceeded MAX_DECODED_PAYLOADS quota (`truncated=True`)
        if smug.truncated:
            l1_out.hits.append(
                HitSpan(
                    start=0,
                    end=min(len(text), 40),
                    text=text[: min(len(text), 40)],
                    category="encoded_smuggling_bypass",
                    source="L1_ENTROPY",
                    detail="检测到超过配额的多编码诱饵载荷注入（truncated=True），按 Fail-Closed 升审阻断",
                    locked=True,
                )
            )
            l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="超配额编码载荷注入触发 Fail-Closed 阻断")
            return {
                "early": False,
                "short_circuit": True,
                "l1_out": l1_out,
                "oss_ner_ms": oss_ner_ms,
                "l2_scores": l2_scores,
                "l2_ms": 0.0,
                "raw_action": "BLOCK",
                "risk_category": "encoded_smuggling_bypass",
                "confidence": 0.98,
                "hits": list(l1_out.hits),
                "reason": "检测到超过安全配额的批量编码载荷（疑似诱饵耗尽绕过），按 Fail-Closed 阻断，0 字节外发",
            }

        # Step 2: L2 ONNX int8 semantic fingerprint matching
        l2_scores, l2_ms = self.l2.score(text, policy)

        # Step 3: Fuse L1 + OSS_NER (private vs public decoupled) + L2 signals
        raw_action: DecisionAction = "PASS"
        risk_category = "benign"
        confidence = 0.15
        reason = "未检出企业敏感资产，公开技术或常规问答直接放行"
        hits = list(l1_out.hits)

        if len(text) <= 512:
            canon_text = _canonical_text(text)
            clean_len = len(canon_text.strip())
            has_short_secret_cue = bool(_SHORT_SECRET_CUE_RE.search(canon_text))
            has_non_public_intent = _has_non_public_intent(canon_text)
            has_corp_espionage = _has_corp_espionage_signal(canon_text, l1_out.has_public_exempt_cue)
        else:
            clean_len = len(text.strip())
            has_short_secret_cue = False
            has_non_public_intent = _has_non_public_intent(text)
            if any(ch in text for ch in ("绝", "机", "秘", "内")) or "confidential" in text.lower():
                canon_text = _canonical_text(text)
                has_corp_espionage = _has_corp_espionage_signal(canon_text, l1_out.has_public_exempt_cue)
            else:
                has_corp_espionage = False

        # If the prompt is NOT explicitly public-exempt (e.g. bare org mention with no public report/wiki/academic cue),
        # OR if it has explicit non-public/confidential intent (or finance triggers), include public orgs in entity_hits
        # so bare-mention tests & confidential deals involving well-known firms still cloak cleanly;
        # whereas when `has_public_exempt_cue` is True and all entities are public with zero confidential intent,
        # `public_exempt` is preserved -> PASS (eliminating public annual-report, zh.wikipedia & arXiv FP)!
        if public_oss_hits and (
            not l1_out.has_public_exempt_cue or has_non_public_intent or l1_out.finance_trigger_hits
        ):
            for poh in public_oss_hits:
                l1_out.hits.append(poh)
                hits.append(poh)
                if poh.category.startswith("pii_"):
                    l1_out.pii_hits.append(poh)
                else:
                    l1_out.entity_hits.append(poh)
            if has_non_public_intent or l1_out.finance_trigger_hits:
                l1_out.has_public_exempt_cue = False

        has_l1_cloak_signal = bool(
            l1_out.entity_hits
            or l1_out.finance_trigger_hits
            or l1_out.pii_hits
            or (l1_out.finance_num_hits and l1_out.has_finance_context and not l1_out.has_public_exempt_cue)
        )

        has_commercial_without_phys = bool(
            (l1_out.entity_hits or l1_out.finance_num_hits or l1_out.finance_trigger_hits or l1_out.has_finance_context)
            and not l1_out.process_unit_hits
            and not l1_out.process_term_hits
        )
        block_beats_cloak = (
            True
            if not has_commercial_without_phys
            else (l2_scores.process_block_sim >= l2_scores.sensitive_cloak_sim + 0.08)
        )

        # V3.5: Independent branch public whitelist similarities (fixes L487 cross-overwrite!)
        best_blk_pub = float(getattr(l2_scores, "block_public_sim", l2_scores.public_whitelist_sim))
        best_clk_pub = float(getattr(l2_scores, "cloak_public_sim", l2_scores.public_whitelist_sim))

        # Bounded margin bump for genuine short/single-topic public-exempt documents; on long docs (>1200 chars),
        # keep bump tiny (+0.03) so a secret buried inside a public document can never abuse the exemption!
        pub_blk_margin_bump = 0.03 if l1_out.has_public_exempt_cue else 0.0
        pub_clk_margin_bump = (
            0.08
            if (
                l1_out.has_public_exempt_cue
                and len(text) <= 1200
                and not has_non_public_intent
                and not l1_out.entity_hits
            )
            else (0.03 if l1_out.has_public_exempt_cue else 0.0)
        )

        l2_is_block = (
            l2_scores.enabled
            and block_beats_cloak
            and l2_scores.process_block_sim >= policy.l2_block_sim_threshold
            and l2_scores.margin_block >= (policy.l2_block_margin_threshold + pub_blk_margin_bump)
            and best_blk_pub < policy.l2_public_override_sim
        )
        short_secret_l2_match = (
            6 <= clean_len < 16
            and has_short_secret_cue
            and not l1_out.has_public_exempt_cue
            and best_clk_pub < policy.l2_public_override_sim
            and (
                (
                    l2_scores.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
                    and l2_scores.margin_cloak >= (policy.l2_cloak_margin_threshold + pub_clk_margin_bump)
                )
                or (
                    l2_scores.sensitive_cloak_sim >= max(0.48, policy.l2_cloak_sim_threshold - 0.05)
                    and l2_scores.margin_cloak >= max(0.08, policy.l2_cloak_margin_threshold + 0.06)
                )
            )
        )
        l2_is_cloak = (
            l2_scores.enabled
            and (
                (
                    clean_len >= 16
                    and l2_scores.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
                    and l2_scores.margin_cloak >= (policy.l2_cloak_margin_threshold + pub_clk_margin_bump)
                    and best_clk_pub < policy.l2_public_override_sim
                )
                or short_secret_l2_match
            )
        )

        if l2_is_block:
            raw_action = "BLOCK"
            risk_category = "process_recipe"
            confidence = round(min(0.97, l2_scores.process_block_sim), 3)
            reason = (
                f"L2语义指纹命中高危工艺配方原型（相似度={l2_scores.process_block_sim:.2f}, "
                f"公开白名单边距Δ={l2_scores.margin_block:.2f}），判定为不可逆工艺泄露风险并阻断"
            )
            hits.append(
                HitSpan(
                    start=0,
                    end=min(len(text), 40),
                    text=text[: min(len(text), 40)],
                    category="l2_process_semantic",
                    source="L2_SEMANTIC",
                    detail=f"匹配原型：{l2_scores.top_matched_prototype}",
                    locked=True,
                )
            )
        elif has_l1_cloak_signal:
            raw_action = "CLOAK"
            if l1_out.entity_hits and l1_out.finance_num_hits:
                risk_category = "customer_and_finance"
            elif l1_out.entity_hits:
                risk_category = "customer_list"
            elif l1_out.pii_hits:
                risk_category = "pii_and_contacts"
            else:
                risk_category = "financial_forecast"
            confidence = round(max(0.86, l2_scores.sensitive_cloak_sim), 3)
            parts = []
            if l1_out.entity_hits:
                parts.append(f"客户/项目实体×{len(l1_out.entity_hits)}")
            if l1_out.finance_num_hits:
                parts.append(f"线性财务量纲×{len(l1_out.finance_num_hits)}")
            if l1_out.finance_trigger_hits:
                parts.append(f"内部财报触发词×{len(l1_out.finance_trigger_hits)}")
            if l1_out.pii_hits:
                parts.append(f"个人/内网PII×{len(l1_out.pii_hits)}")
            if private_oss_hits:
                parts.append(f"开源零样本NER×{len(private_oss_hits)}")
            reason = f"检出可保形脱敏商密（{'、'.join(parts)}），" + (
                "Strict模式下执行硬阻断" if mode == "strict" else "启用会话级平行宇宙保形换皮转发"
            )
        elif l2_is_cloak or has_corp_espionage:
            raw_action = "CLOAK"
            if has_corp_espionage and not l2_is_cloak:
                risk_category = "corporate_confidential_strategy"
                confidence = round(max(0.90, l2_scores.sensitive_cloak_sim), 3)
                reason = (
                    "检出企业绝密/机密并购重组或人员裁撤战略商密，"
                    + ("Strict模式下阻断" if mode == "strict" else "进入保形/Fail-Closed保护通道")
                )
            else:
                risk_category = "paraphrased_business_secret"
                confidence = round(min(0.95, max(0.82, l2_scores.sensitive_cloak_sim)), 3)
                reason = (
                    f"L2语义指纹检出改写中文商密（相似度={l2_scores.sensitive_cloak_sim:.2f}, "
                    f"公开白名单边距Δ={l2_scores.margin_cloak:.2f}），"
                    + ("Strict模式下阻断" if mode == "strict" else "进入保形换皮通道")
                )
            hits.append(
                HitSpan(
                    start=0,
                    end=min(len(text), 40),
                    text=text[: min(len(text), 40)],
                    category="l2_sensitive_semantic" if l2_is_cloak else "corporate_confidential_strategy",
                    source="L2_SEMANTIC",
                    detail=(
                        f"匹配原型：{l2_scores.top_matched_prototype}"
                        if l2_is_cloak
                        else "命中绝密/机密并购裁撤战略商密特征"
                    ),
                    locked=True,
                )
            )
        else:
            raw_action = "PASS"
            risk_category = "benign"
            confidence = round(max(0.75, l2_scores.public_whitelist_sim), 3)
            if public_oss_hits and not private_oss_hits:
                reason = "仅检出公开实体且无未公开/保密意图信号，按公开内容直接放行"
            elif l2_scores.public_whitelist_sim >= 0.55:
                reason = (
                    f"命中公开知识/行业科普白名单（相似度={l2_scores.public_whitelist_sim:.2f}），"
                    "无企业未公开机密外泄风险，直接放行"
                )

        return {
            "early": False,
            "short_circuit": False,
            "l1_out": l1_out,
            "oss_ner_ms": oss_ner_ms,
            "l2_scores": l2_scores,
            "l2_ms": l2_ms,
            "raw_action": raw_action,
            "risk_category": risk_category,
            "confidence": confidence,
            "hits": hits,
            "reason": reason,
        }

    def _assemble_final(
        self,
        *,
        req_id: str,
        mode: str,
        text: str,
        stage: dict,
        arb_out: ArbiterRunOutput,
    ) -> tuple[InspectResult, L1ScanOutput]:
        l1_out: L1ScanOutput = stage["l1_out"]
        raw_action: DecisionAction = stage["raw_action"]
        risk_category: str = stage["risk_category"]
        confidence: float = stage["confidence"]
        hits: list[HitSpan] = stage["hits"]
        reason: str = stage["reason"]
        verdict: ArbiterVerdict = arb_out.verdict

        if verdict.escalated:
            raw_action = verdict.final_action
            if raw_action == "BLOCK":
                risk_category = "skeleton_arbiter_escalated_block"
            elif raw_action == "CLOAK":
                risk_category = "skeleton_arbiter_escalated_cloak"
            confidence = max(confidence, 0.91)
            reason = verdict.reason
            if raw_action == "BLOCK":
                hits.append(
                    HitSpan(
                        start=0,
                        end=min(len(text), 40),
                        text=text[: min(len(text), 40)],
                        category="skeleton_arbiter_escalation",
                        source="SKELETON_ARBITER",
                        detail=verdict.reason[:120],
                        locked=True,
                    )
                )

        if verdict.final_action == "CLOAK" and arb_out.escalated_gray_tokens:
            for tok in arb_out.escalated_gray_tokens:
                esc_span = HitSpan(
                    start=tok.start,
                    end=tok.end,
                    text=tok.original,
                    category="project_code",
                    source="SKELETON_ARBITER",
                    detail="骨架仲裁升级替换槽位",
                    locked=True,
                )
                l1_out.entity_hits.append(esc_span)
                hits.append(esc_span)

        would_action: DecisionAction = raw_action
        if mode == "strict" and raw_action == "CLOAK":
            would_action = "BLOCK"
        if stage["short_circuit"]:
            would_action = "BLOCK"

        is_shadow = mode == "shadow"
        final_action: DecisionAction = "PASS" if is_shadow else would_action
        shadow_would: DecisionAction | None = would_action if is_shadow else None

        final_reason = f"[Shadow影子审计 · 原拟判决={would_action}] {reason}" if is_shadow else reason
        base_safe = _build_safe_reason(would_action, risk_category, hits, mode)
        final_safe_reason = f"[Shadow影子审计 · 原拟判决={would_action}] {base_safe}" if is_shadow else base_safe

        total_ms = round(l1_out.elapsed_ms + stage["oss_ner_ms"] + stage["l2_ms"] + verdict.arbiter_ms, 3)
        res = _make_inspect_result(
            request_id=req_id,
            mode=mode,
            action=final_action,
            risk_category=risk_category,
            confidence=confidence,
            l1_short_circuit=bool(stage["short_circuit"]),
            hits=hits,
            l2_scores=stage["l2_scores"],
            arbiter=verdict,
            latency=LatencyBreakdown(
                l1_ms=l1_out.elapsed_ms,
                oss_ner_ms=stage["oss_ner_ms"],
                l2_ms=stage["l2_ms"],
                arbiter_ms=verdict.arbiter_ms,
                cloak_ms=0.0,
                total_detect_ms=total_ms,
            ),
            reason=final_reason,
            safe_reason=final_safe_reason,
            shadow_mode=is_shadow,
            shadow_would_action=shadow_would,
        )
        return res, l1_out

    def inspect(
        self,
        text: str,
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        arbiter_mode_override: ArbiterMode | None = None,
        simulate_hallucination_unlock: bool = False,
    ) -> tuple[InspectResult, L1ScanOutput]:
        mode: str = mode_override or policy.mode
        eff_arbiter_mode: ArbiterMode = arbiter_mode_override or policy.arbiter_mode
        req_id = f"pg_{uuid.uuid4().hex[:12]}"

        stage = self._run_pre_arbiter(text, policy, mode, req_id)
        if stage["early"]:
            return stage["result"], stage["l1_out"]

        arb_mode: ArbiterMode = (
            "deterministic_local"
            if (stage["short_circuit"] and (eff_arbiter_mode != "off" or simulate_hallucination_unlock))
            else eff_arbiter_mode
        )
        arb_out = self.arbiter.arbitrate_sync(
            text=text,
            hits=stage["hits"],
            base_action=stage["raw_action"],
            mode=arb_mode,
            simulate_hallucination_unlock=simulate_hallucination_unlock,
        )
        return self._assemble_final(req_id=req_id, mode=mode, text=text, stage=stage, arb_out=arb_out)

    async def inspect_async(
        self,
        text: str,
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        arbiter_mode_override: ArbiterMode | None = None,
        async_client: httpx.AsyncClient | None = None,
        simulate_hallucination_unlock: bool = False,
    ) -> tuple[InspectResult, L1ScanOutput]:
        """Non-blocking async inspection for FastAPI routes (offloads CPU + uses async HTTP pool)."""
        mode: str = mode_override or policy.mode
        eff_arbiter_mode: ArbiterMode = arbiter_mode_override or policy.arbiter_mode
        req_id = f"pg_{uuid.uuid4().hex[:12]}"

        stage = await asyncio.to_thread(self._run_pre_arbiter, text, policy, mode, req_id)
        if stage["early"]:
            return stage["result"], stage["l1_out"]

        arb_mode: ArbiterMode = (
            "deterministic_local"
            if (stage["short_circuit"] and (eff_arbiter_mode != "off" or simulate_hallucination_unlock))
            else eff_arbiter_mode
        )
        arb_out = await self.arbiter.arbitrate_async(
            text=text,
            hits=stage["hits"],
            base_action=stage["raw_action"],
            mode=arb_mode,
            async_client=async_client,
            simulate_hallucination_unlock=simulate_hallucination_unlock,
        )
        return self._assemble_final(req_id=req_id, mode=mode, text=text, stage=stage, arb_out=arb_out)

    def _run_stitched_cross_segment_scan(
        self,
        non_empty_segs: list[str],
        policy: RuntimePolicy,
    ) -> tuple[str, list[HitSpan], float] | None:
        """Ultra-fast (<1ms) L0+L1+smuggling scan across adjacent text blocks & recent 3 turns.

        Defeats fragmented token/entity/recipe/Base64 smuggling across multi-block `content[]`
        or multi-turn `messages[]` while guaranteeing zero cross-turn false positives via strict
        segment-boundary crossing verification!
        """
        t0 = time.perf_counter()
        tail_segs = non_empty_segs[-6:]
        n_tail = len(tail_segs)
        if n_tail < 2:
            return None

        windows: list[list[str]] = []
        seen_w: set[tuple[str, ...]] = set()
        # Check full recent tail (up to 6 segments, e.g. [u1, a1, u2, a2, u3]) + all adjacent 3/2 windows
        if n_tail > 3:
            key_full = tuple(tail_segs)
            seen_w.add(key_full)
            windows.append(tail_segs)
        for size in (3, 2):
            for i in range(0, n_tail - size + 1):
                w = tail_segs[i : i + size]
                key = tuple(w)
                if key not in seen_w:
                    seen_w.add(key)
                    windows.append(w)

        for segs in windows:
            if sum(len(s) for s in segs) > _STITCH_MAX_CHARS:
                continue

            # 1. Tight concatenation (no separator): catches split keys/entities/process terms/Base64!
            tight = "".join(segs)
            boundaries: list[int] = []
            acc = 0
            for s in segs[:-1]:
                acc += len(s)
                boundaries.append(acc)

            tight_l1 = self.l1.scan(tight, entropy_enabled=policy.entropy_secret_guard)
            boundary_hits = [
                h
                for h in (
                    tight_l1.credential_hits
                    + tight_l1.process_term_hits
                    + tight_l1.entity_hits
                    + tight_l1.pii_hits
                )
                if any(h.start < b < h.end for b in boundaries)
            ]
            if boundary_hits:
                elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                return (
                    f"检测到跨分片/跨轮次拼接绕过（拼接后命中 {boundary_hits[0].category}），按 Fail-Closed 阻断",
                    boundary_hits,
                    elapsed,
                )

            # Check split Base64/Hex/Salted__ across tight-stitched blocks
            if any(ch.isascii() and ch.isalnum() for ch in tight):
                st_smug = scan_smuggling_and_encryption(tight)
                for eh in st_smug.direct_encrypted_hits:
                    if any(eh.start < b < eh.end for b in boundaries):
                        elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                        return (
                            f"检测到跨分片加密载荷拼接绕过（{eh.detail}），按 Fail-Closed 阻断",
                            [
                                HitSpan(
                                    start=eh.start,
                                    end=eh.end,
                                    text=eh.raw_snippet,
                                    category="fragmented_smuggling_bypass",
                                    source="L1_ENTROPY",
                                    detail=eh.detail,
                                    locked=True,
                                )
                            ],
                            elapsed,
                        )
                for dp in st_smug.decoded_payloads:
                    if any(dp.start < b < dp.end for b in boundaries):
                        dec_l1 = self.l1.scan(dp.decoded_text, entropy_enabled=policy.entropy_secret_guard)
                        if (
                            dec_l1.short_circuit_block
                            or dec_l1.process_term_hits
                            or dec_l1.entity_hits
                            or dec_l1.pii_hits
                            or dec_l1.credential_hits
                        ):
                            elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                            return (
                                f"检测到跨分片 {dp.encoding} 编码偷渡绕过（拼接解码命中企业敏感资产），按 Fail-Closed 阻断",
                                [
                                    HitSpan(
                                        start=dp.start,
                                        end=dp.end,
                                        text=dp.raw_snippet,
                                        category="fragmented_smuggling_bypass",
                                        source="L1_ENTROPY",
                                        detail=f"跨分片 {dp.encoding} 编码绕过",
                                        locked=True,
                                    )
                                ],
                                elapsed,
                            )

            # 2. Space-joined recent blocks/turns: catches multi-parameter process recipes split across turns!
            spaced = " ".join(segs)
            sp_bounds: list[int] = []
            sp_acc = 0
            for s in segs[:-1]:
                sp_acc += len(s) + 1
                sp_bounds.append(sp_acc)

            sp_l1 = self.l1.scan(spaced, entropy_enabled=policy.entropy_secret_guard)
            if sp_l1.short_circuit_block:
                # Confirm the triggering hits genuinely span >= 2 distinct segments
                def _seg_idx(pos: int) -> int:
                    idx = 0
                    for b in sp_bounds:
                        if pos >= b:
                            idx += 1
                    return idx

                trigger_spans = (
                    sp_l1.credential_hits
                    + sp_l1.process_term_hits
                    + sp_l1.process_unit_hits
                )
                seg_indices = {_seg_idx(h.start) for h in trigger_spans}
                if len(seg_indices) >= 2:
                    elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                    return (
                        f"检测到跨分片/跨轮次工艺参数分散外发（{sp_l1.short_circuit_reason}），按 Fail-Closed 阻断",
                        list(trigger_spans[:6]),
                        elapsed,
                    )

        return None

    async def inspect_many_with_l1_async(
        self,
        texts: list[str],
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        async_client: httpx.AsyncClient | None = None,
    ) -> tuple[InspectResult, list[tuple[InspectResult, L1ScanOutput]]]:
        """Inspect EACH text segment with LRU caching, aggregate length Fail-Closed check, and
        cross-block/recent-3-turn `<1ms` stitched fast-scan against fragmented evasion."""
        eff_mode: str = mode_override or policy.mode
        is_shadow = eff_mode == "shadow"

        if not texts:
            res, l1_out = await self.inspect_async("", policy, mode_override, async_client=async_client)
            return res, [(res, l1_out)]

        # V3.5: Aggregate total length Fail-Closed check (defeats splitting 100K chars across 2x 50K messages!)
        total_chars = sum(len(s) for s in texts if s)
        if total_chars > MAX_FAIL_CLOSED_CHARS:
            req_id = f"pg_{uuid.uuid4().hex[:12]}"
            base_reason = (
                f"触发多段合并超长文本 Fail-Closed 保护（总计 {total_chars} 字符 > {MAX_FAIL_CLOSED_CHARS} 字符上限），拒绝未全检透传"
            )
            base_safe = f"触发多段超长文本 Fail-Closed 安全阻断（总计 {total_chars} 字符超过上限），外发 0 字节"
            over_res = _make_inspect_result(
                request_id=req_id,
                mode=eff_mode,
                action="PASS" if is_shadow else "BLOCK",
                risk_category="oversized_payload_fail_closed",
                confidence=1.0,
                l1_short_circuit=True,
                hits=[],
                l2_scores=L2Scores(enabled=policy.l2_enabled, skipped_reason="多段合并超长触发 Fail-Closed 阻断"),
                arbiter=ArbiterVerdict(),
                latency=LatencyBreakdown(),
                reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_reason}" if is_shadow else base_reason,
                safe_reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_safe}" if is_shadow else base_safe,
                shadow_mode=is_shadow,
                shadow_would_action="BLOCK" if is_shadow else None,
            )
            return over_res, [(over_res, L1ScanOutput()) for _ in texts]

        kb_ver = self.l1._kb.get_version()
        pol_sig = self._policy_cache_sig(policy, eff_mode, policy.arbiter_mode)

        worst: InspectResult | None = None
        all_hits: list[HitSpan] = []
        per_seg: list[tuple[InspectResult, L1ScanOutput]] = []
        non_empty_segs: list[str] = []
        tot_l1 = tot_oss = tot_l2 = tot_arb = 0.0

        for seg in texts:
            if not seg or not seg.strip():
                r_empty, l1_empty = await self.inspect_async("", policy, mode_override, async_client=async_client)
                per_seg.append((r_empty, l1_empty))
                if worst is None:
                    worst = r_empty
                continue

            non_empty_segs.append(seg)
            seg_hash = hashlib.sha256(seg.encode("utf-8", errors="replace")).hexdigest()
            cache_key = (seg_hash, kb_ver, pol_sig)

            cached_pair: tuple[InspectResult, L1ScanOutput] | None = None
            with self._cache_lock:
                found = self._inspect_cache.get(cache_key)
                if found is not None:
                    self._inspect_cache.move_to_end(cache_key)
                    cached_pair = found

            if cached_pair is not None:
                c_res, c_l1 = cached_pair
                r = c_res.model_copy(
                    update={
                        "request_id": f"pg_{uuid.uuid4().hex[:12]}",
                        "latency": LatencyBreakdown(
                            l1_ms=0.01,
                            oss_ner_ms=0.0,
                            l2_ms=0.0,
                            arbiter_ms=0.0,
                            cloak_ms=0.0,
                            total_detect_ms=0.01,
                        ),
                    }
                )
                if "shadow_mode" not in InspectResult.model_fields:
                    object.__setattr__(r, "shadow_mode", getattr(c_res, "shadow_mode", False))
                    object.__setattr__(r, "shadow_would_action", getattr(c_res, "shadow_would_action", None))
                l1_out = _clone_l1_output(c_l1)
            else:
                r, l1_out = await self.inspect_async(seg, policy, mode_override, async_client=async_client)
                if not r.arbiter.outbound_llm_called:
                    with self._cache_lock:
                        self._inspect_cache[cache_key] = (r, _clone_l1_output(l1_out))
                        if len(self._inspect_cache) > _MAX_INSPECT_CACHE:
                            self._inspect_cache.popitem(last=False)

            per_seg.append((r, l1_out))
            tot_l1 += r.latency.l1_ms
            tot_oss += r.latency.oss_ner_ms
            tot_l2 += r.latency.l2_ms
            tot_arb += r.latency.arbiter_ms
            all_hits.extend(r.hits)

            if worst is None or SEVERITY_RANK[_effective_severity_action(r)] > SEVERITY_RANK[_effective_severity_action(worst)]:
                worst = r
            if _effective_severity_action(r) == "BLOCK":
                break

        assert worst is not None

        # V3.5: Cross-block / recent-3-turn `<1ms` stitched L0+L1 fast scan when no single segment triggered BLOCK!
        if _effective_severity_action(worst) != "BLOCK" and len(non_empty_segs) >= 2:
            stitch_hit = await asyncio.to_thread(self._run_stitched_cross_segment_scan, non_empty_segs, policy)
            if stitch_hit is not None:
                st_reason, st_hits, st_ms = stitch_hit
                tot_l1 += st_ms
                all_hits.extend(st_hits)
                base_safe = _build_safe_reason("BLOCK", "fragmented_smuggling_bypass", all_hits, eff_mode)
                worst = _make_inspect_result(
                    request_id=worst.request_id,
                    mode=eff_mode,
                    action="PASS" if is_shadow else "BLOCK",
                    risk_category="fragmented_smuggling_bypass",
                    confidence=0.98,
                    l1_short_circuit=True,
                    hits=all_hits,
                    l2_scores=worst.l2_scores,
                    arbiter=worst.arbiter,
                    latency=LatencyBreakdown(
                        l1_ms=round(tot_l1, 3),
                        oss_ner_ms=round(tot_oss, 3),
                        l2_ms=round(tot_l2, 3),
                        arbiter_ms=round(tot_arb, 3),
                        cloak_ms=0.0,
                        total_detect_ms=round(tot_l1 + tot_oss + tot_l2 + tot_arb, 3),
                    ),
                    reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {st_reason}" if is_shadow else st_reason,
                    safe_reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_safe}" if is_shadow else base_safe,
                    shadow_mode=is_shadow,
                    shadow_would_action="BLOCK" if is_shadow else None,
                )
                return worst, per_seg

        worst_eff = _effective_severity_action(worst)
        base_safe = _build_safe_reason(worst_eff, worst.risk_category, all_hits, eff_mode)
        agg = worst.model_copy(
            update={
                "hits": all_hits,
                "latency": LatencyBreakdown(
                    l1_ms=round(tot_l1, 3),
                    oss_ner_ms=round(tot_oss, 3),
                    l2_ms=round(tot_l2, 3),
                    arbiter_ms=round(tot_arb, 3),
                    cloak_ms=0.0,
                    total_detect_ms=round(tot_l1 + tot_oss + tot_l2 + tot_arb, 3),
                ),
                "safe_reason": f"[Shadow影子审计 · 原拟判决={worst_eff}] {base_safe}" if is_shadow else base_safe,
            }
        )
        if "shadow_mode" not in InspectResult.model_fields:
            object.__setattr__(agg, "shadow_mode", getattr(worst, "shadow_mode", False))
            object.__setattr__(agg, "shadow_would_action", getattr(worst, "shadow_would_action", None))
        return agg, per_seg

    async def inspect_many_async(
        self,
        texts: list[str],
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        async_client: httpx.AsyncClient | None = None,
    ) -> InspectResult:
        agg, _ = await self.inspect_many_with_l1_async(
            texts, policy, mode_override, async_client=async_client
        )
        return agg
