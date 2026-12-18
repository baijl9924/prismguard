"""L1 + OSS-NER + L2 signal decoupling, inverted public-entity promotion, and policy fusion."""

from __future__ import annotations

from collections.abc import Callable

from app.config import RuntimePolicy
from app.engine.decision.signals import (
    _STRICT_PROSE_SECRECY_BANNER_RE,
    _is_public_en_retail_finance_qa,
    _is_public_entity_hit,
)
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import DecisionAction, HitSpan, L2Scores


def partition_and_promote_oss_hits(
    l1_out: L1ScanOutput,
    oss_hits: list[HitSpan],
    has_non_public_intent: bool,
    get_is_public_encyc_bio: Callable[[], bool],
) -> tuple[list[HitSpan], list[HitSpan], list[HitSpan]]:
    """Decouple public vs private OSS_NER hits and apply V4.0 inverted public-entity promotion."""
    private_oss_hits: list[HitSpan] = []
    public_oss_hits: list[HitSpan] = []
    for oh in oss_hits:
        if _is_public_entity_hit(oh) or (
            oh.category == "customer_entity" and oh.source == "OSS_NER" and get_is_public_encyc_bio()
        ):
            public_oss_hits.append(oh)
        else:
            private_oss_hits.append(oh)
            l1_out.hits.append(oh)
            if oh.category.startswith("pii_"):
                l1_out.pii_hits.append(oh)
            else:
                l1_out.entity_hits.append(oh)
    if private_oss_hits:
        l1_out.has_public_exempt_cue = False

    hits = list(l1_out.hits)
    has_internal_sensitive_figures = bool(
        l1_out.finance_num_hits and (has_non_public_intent or l1_out.has_non_exempt_finance_signal)
    )
    if public_oss_hits and (
        has_non_public_intent or l1_out.finance_trigger_hits or has_internal_sensitive_figures
    ):
        for poh in public_oss_hits:
            meta = getattr(poh, "meta", None)
            if (
                isinstance(meta, dict)
                and (meta.get("presidio_bare_person_public_ctx") or meta.get("presidio_academic_noncorp_org"))
                and not has_non_public_intent
            ):
                continue
            l1_out.hits.append(poh)
            hits.append(poh)
            if poh.category.startswith("pii_"):
                l1_out.pii_hits.append(poh)
            else:
                l1_out.entity_hits.append(poh)
        l1_out.has_public_exempt_cue = False
    return hits, private_oss_hits, public_oss_hits


def _build_l1_cloak_decision(
    l1_out: L1ScanOutput,
    l2_scores: L2Scores,
    private_oss_hits: list[HitSpan],
    mode: str,
) -> tuple[str, float, str]:
    if l1_out.entity_hits and l1_out.finance_num_hits:
        risk_category = "customer_and_finance"
    elif l1_out.entity_hits:
        risk_category = "customer_list"
    elif l1_out.pii_hits:
        risk_category = "pii_and_contacts"
    else:
        risk_category = "financial_forecast"
    confidence = round(max(0.86, l2_scores.sensitive_cloak_sim), 3)
    parts: list[str] = []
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
    return risk_category, confidence, reason


def fuse_l1_oss_l2_signals(
    text: str,
    l1_out: L1ScanOutput,
    l2_scores: L2Scores,
    policy: RuntimePolicy,
    mode: str,
    hits: list[HitSpan],
    private_oss_hits: list[HitSpan],
    public_oss_hits: list[HitSpan],
    *,
    clean_len: int,
    has_short_secret_cue: bool,
    has_non_public_intent: bool,
    has_corp_espionage: bool,
    get_is_public_encyc_bio: Callable[[], bool],
) -> tuple[DecisionAction, str, float, str, float, float]:
    """Fuse L1 + decoupled OSS_NER + whitened L2 semantic signals into raw action & metadata."""
    has_l1_cloak_signal = bool(
        l1_out.entity_hits
        or l1_out.finance_trigger_hits
        or l1_out.pii_hits
        or l1_out.has_non_exempt_finance_signal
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
    best_blk_pub = float(
        l2_scores.block_public_sim if l2_scores.block_public_sim is not None else l2_scores.public_whitelist_sim
    )
    best_clk_pub = float(
        l2_scores.cloak_public_sim if l2_scores.cloak_public_sim is not None else l2_scores.public_whitelist_sim
    )

    pub_blk_margin_bump = (
        0.10
        if (
            l1_out.has_public_exempt_cue
            and len(text) <= 1200
            and not has_non_public_intent
            and l1_out.distinct_process_dims <= 1
            and not l1_out.process_term_hits
        )
        else (0.03 if l1_out.has_public_exempt_cue else 0.0)
    )
    pub_clk_margin_bump = (
        0.08
        if (l1_out.has_public_exempt_cue and len(text) <= 1200 and not has_non_public_intent and not l1_out.entity_hits)
        else (0.03 if l1_out.has_public_exempt_cue else 0.0)
    )

    whitened_blk_ok = bool(has_non_public_intent or l2_scores.whitened_margin_block >= 0.05)
    whitened_clk_ok = bool(has_non_public_intent or has_short_secret_cue or l2_scores.whitened_margin_cloak >= 0.04)

    l2_is_block = (
        l2_scores.enabled
        and block_beats_cloak
        and whitened_blk_ok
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
    l2_is_cloak_raw = l2_scores.enabled and (
        (
            clean_len >= 16
            and whitened_clk_ok
            and l2_scores.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
            and l2_scores.margin_cloak >= (policy.l2_cloak_margin_threshold + pub_clk_margin_bump)
            and best_clk_pub < policy.l2_public_override_sim
        )
        or short_secret_l2_match
    )
    l2_is_cloak = (
        l2_is_cloak_raw
        and (not get_is_public_encyc_bio())
        and (not _is_public_en_retail_finance_qa(text, l1_out, private_oss_hits, has_non_public_intent))
    )

    has_strict_prose_leak_risk = bool(
        (not l1_out.finance_num_hits)
        and _STRICT_PROSE_SECRECY_BANNER_RE.search(text)
        and (has_l1_cloak_signal or l2_is_cloak)
    )
    if has_corp_espionage or has_strict_prose_leak_risk:
        hits.append(
            HitSpan(
                start=0,
                end=min(len(text), 40),
                text=text[: min(len(text), 40)],
                category="corporate_confidential_strategy",
                source="L1_REGEX",
                detail="命中企业绝密战略/非财务高密文本防部分脱敏泄露硬阻断规则",
                locked=True,
            )
        )
        return (
            "BLOCK",
            "corporate_confidential_strategy",
            round(max(0.95, l2_scores.sensitive_cloak_sim), 3),
            "检出企业绝密/未公开并购、裁员、搬迁或非财务高密战略文本，防止部分脱敏泄露核心叙述，按 Fail-Closed 执行入口阻断（0 字节外发）",
            best_blk_pub,
            best_clk_pub,
        )

    if l2_is_block:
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
        return (
            "BLOCK",
            "process_recipe",
            round(min(0.97, l2_scores.process_block_sim), 3),
            (
                f"L2语义指纹命中高危工艺配方原型（相似度={l2_scores.process_block_sim:.2f}, "
                f"公开白名单边距Δ={l2_scores.margin_block:.2f}, 白化边距={l2_scores.whitened_margin_block:.2f}），"
                "判定为不可逆工艺泄露风险并阻断"
            ),
            best_blk_pub,
            best_clk_pub,
        )

    if has_l1_cloak_signal:
        risk_category, confidence, reason = _build_l1_cloak_decision(l1_out, l2_scores, private_oss_hits, mode)
        return "CLOAK", risk_category, confidence, reason, best_blk_pub, best_clk_pub

    if l2_is_cloak:
        hits.append(
            HitSpan(
                start=0,
                end=min(len(text), 40),
                text=text[: min(len(text), 40)],
                category="l2_sensitive_semantic",
                source="L2_SEMANTIC",
                detail=f"匹配原型：{l2_scores.top_matched_prototype}",
                locked=True,
            )
        )
        return (
            "CLOAK",
            "paraphrased_business_secret",
            round(min(0.95, max(0.82, l2_scores.sensitive_cloak_sim)), 3),
            (
                f"L2语义指纹检出改写中文商密（相似度={l2_scores.sensitive_cloak_sim:.2f}, "
                f"公开白名单边距Δ={l2_scores.margin_cloak:.2f}, 白化边距={l2_scores.whitened_margin_cloak:.2f}），"
                + ("Strict模式下阻断" if mode == "strict" else "进入保形换皮通道")
            ),
            best_blk_pub,
            best_clk_pub,
        )

    reason = "未检出企业敏感资产，公开技术或常规问答直接放行"
    if public_oss_hits and not private_oss_hits:
        reason = "仅检出公开实体且无未公开/保密意图信号，按公开内容直接放行"
    elif l2_scores.public_whitelist_sim >= 0.55:
        reason = (
            f"命中公开知识/行业科普白名单（相似度={l2_scores.public_whitelist_sim:.2f}），"
            "无企业未公开机密外泄风险，直接放行"
        )
    return "PASS", "benign", round(max(0.75, l2_scores.public_whitelist_sim), 3), reason, best_blk_pub, best_clk_pub
