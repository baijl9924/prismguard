"""L1 + OSS-NER + L2 + Monotonic Skeleton Arbiter Fusion Policy Decision Engine."""

from __future__ import annotations

import asyncio
import uuid

import httpx

from app.config import ArbiterMode, RuntimePolicy, settings as default_settings
from app.engine.l1_scanner import L1Scanner, L1ScanOutput
from app.engine.l2_semantic import L2SemanticEngine, MAX_FAIL_CLOSED_CHARS
from app.engine.oss_detectors import OpenSourceNEREngine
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


def _build_safe_reason(action: DecisionAction, risk_category: str, hits: list[HitSpan], mode: PolicyMode) -> str:
    """Zero-leak reason string for external/MCP callers: NEVER echoes raw hit text values."""
    cats = sorted({h.category for h in hits})
    cat_summary = ", ".join(cats[:4]) if cats else risk_category
    if action == "BLOCK":
        return f"入口阻断（风险类={risk_category}，命中 {len(hits)} 处特征 [{cat_summary}]，外发 0 字节）"
    if action == "CLOAK":
        return f"保形脱敏放行（模式={mode}，风险类={risk_category}，命中 {len(hits)} 处可保形特征 [{cat_summary}]）"
    return "未检出企业敏感资产，按公开内容直接放行"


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

    def reload_all(self) -> dict[str, float]:
        l1_ms = self.l1.reload()
        l2_ms = self.l2.reload()
        return {
            "l1_reload_ms": round(l1_ms, 2),
            "l2_reload_ms": round(l2_ms, 2),
            "total_reload_ms": round(l1_ms + l2_ms, 2),
        }

    def _run_pre_arbiter(
        self,
        text: str,
        policy: RuntimePolicy,
        mode: PolicyMode,
        req_id: str,
    ) -> dict:
        """Pure synchronous CPU stage (L0/L1 + OSS NER + L2). Safe to run inside asyncio.to_thread."""
        l1_out = self.l1.scan(text, entropy_enabled=policy.entropy_secret_guard)

        if len(text) > MAX_FAIL_CLOSED_CHARS:
            l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="超长输入触发Fail-Closed安全阻断")
            return {
                "early": True,
                "l1_out": l1_out,
                "result": InspectResult(
                    request_id=req_id,
                    mode=mode,
                    action="BLOCK",
                    risk_category="oversized_payload_fail_closed",
                    confidence=1.0,
                    l1_short_circuit=True,
                    hits=l1_out.hits,
                    l2_scores=l2_scores,
                    latency=LatencyBreakdown(l1_ms=l1_out.elapsed_ms, total_detect_ms=l1_out.elapsed_ms),
                    reason=f"触发超长文本 Fail-Closed 保护（{len(text)} 字符 > {MAX_FAIL_CLOSED_CHARS} 字符安全全检上限），拒绝未全检透传",
                    safe_reason=f"触发超长文本 Fail-Closed 安全阻断（{len(text)} 字符超过上限），外发 0 字节",
                ),
            }

        # Step 1.5: Run OSS NER even before L1 short-circuit skeletonization so skeleton hides unseen entities too
        existing_spans = [(h.start, h.end) for h in l1_out.hits]
        oss_hits, oss_ner_ms = self.oss_ner.scan(text, policy.oss_ner_backend, existing_spans)
        if oss_hits:
            for oh in oss_hits:
                l1_out.hits.append(oh)
                if oh.category.startswith("pii_"):
                    l1_out.pii_hits.append(oh)
                else:
                    l1_out.entity_hits.append(oh)
            # An unseen enterprise/PII entity invalidates public exemption!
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

        # Step 1.75 (V3.3): Encrypted ciphertext & Base64/Hex/URL encoded smuggling guard (<0.4ms)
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
            l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="密文块触发 Fail-Closed 短路阻断")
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
                dec_oss, _ = self.oss_ner.scan(
                    dp.decoded_text, policy.oss_ner_backend, [(h.start, h.end) for h in dec_l1.hits]
                )
                dec_sensitive = bool(
                    dec_l1.short_circuit_block
                    or dec_l1.entity_hits
                    or dec_l1.finance_trigger_hits
                    or dec_l1.pii_hits
                    or dec_oss
                    or (dec_l1.finance_num_hits and dec_l1.has_finance_context)
                )
                if not dec_sensitive and policy.l2_enabled and len(dp.decoded_text.strip()) >= 14:
                    dec_l2, _ = self.l2.score(dp.decoded_text, policy)
                    if (
                        dec_l2.process_block_sim >= policy.l2_block_sim_threshold
                        and dec_l2.margin_block >= policy.l2_block_margin_threshold
                        and dec_l2.public_whitelist_sim < policy.l2_public_override_sim
                    ) or (
                        dec_l2.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
                        and dec_l2.margin_cloak >= policy.l2_cloak_margin_threshold
                        and dec_l2.public_whitelist_sim < policy.l2_public_override_sim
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

        # Step 2: L2 ONNX int8 semantic fingerprint matching
        l2_scores, l2_ms = self.l2.score(text, policy)

        # Step 3: Fuse L1 + OSS_NER + L2 signals
        raw_action: DecisionAction = "PASS"
        risk_category = "benign"
        confidence = 0.15
        reason = "未检出企业敏感资产，公开技术或常规问答直接放行"
        hits = list(l1_out.hits)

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
        # P1-1: Never allow a bare '科普'/'什么是'/'原理' prefix to unconditionally veto L2 semantic detection!
        # Instead apply only a tiny bounded margin bump (+0.03) when a genuine public-exempt cue is present.
        # Also skip L2-only paraphrase classification on ultra-short (<16 char) cue-free conversational follow-ups
        # (e.g. "帮我算一下毛利额", "查询客户账单") so multi-turn follow-up turns are not falsely blocked.
        pub_margin_bump = 0.03 if l1_out.has_public_exempt_cue else 0.0
        l2_is_block = (
            l2_scores.enabled
            and block_beats_cloak
            and l2_scores.process_block_sim >= policy.l2_block_sim_threshold
            and l2_scores.margin_block >= (policy.l2_block_margin_threshold + pub_margin_bump)
            and l2_scores.public_whitelist_sim < policy.l2_public_override_sim
        )
        l2_is_cloak = (
            l2_scores.enabled
            and len(text.strip()) >= 16
            and l2_scores.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
            and l2_scores.margin_cloak >= (policy.l2_cloak_margin_threshold + pub_margin_bump)
            and l2_scores.public_whitelist_sim < policy.l2_public_override_sim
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
            if oss_hits:
                parts.append(f"开源零样本NER×{len(oss_hits)}")
            reason = f"检出可保形脱敏商密（{'、'.join(parts)}），" + (
                "Strict模式下执行硬阻断" if mode == "strict" else "启用会话级平行宇宙保形换皮转发"
            )
        elif l2_is_cloak:
            raw_action = "CLOAK"
            risk_category = "paraphrased_business_secret"
            confidence = round(min(0.95, l2_scores.sensitive_cloak_sim), 3)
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
                    category="l2_sensitive_semantic",
                    source="L2_SEMANTIC",
                    detail=f"匹配原型：{l2_scores.top_matched_prototype}",
                    locked=True,
                )
            )
        else:
            raw_action = "PASS"
            risk_category = "benign"
            confidence = round(max(0.75, l2_scores.public_whitelist_sim), 3)
            if l2_scores.public_whitelist_sim >= 0.55:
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
        mode: PolicyMode,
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

        # Always inject Skeleton Arbiter escalated gray tokens whenever final_action is CLOAK
        # (even when base_action was already CLOAK from L2!) so ConformalScaler actually cloaks them.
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

        final_action: DecisionAction = raw_action
        if mode == "strict" and raw_action == "CLOAK":
            final_action = "BLOCK"
        if stage["short_circuit"]:
            final_action = "BLOCK"

        total_ms = round(l1_out.elapsed_ms + stage["oss_ner_ms"] + stage["l2_ms"] + verdict.arbiter_ms, 3)
        res = InspectResult(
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
            reason=reason,
            safe_reason=_build_safe_reason(final_action, risk_category, hits, mode),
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
        mode: PolicyMode = mode_override or policy.mode
        eff_arbiter_mode: ArbiterMode = arbiter_mode_override or policy.arbiter_mode
        req_id = f"pg_{uuid.uuid4().hex[:12]}"

        stage = self._run_pre_arbiter(text, policy, mode, req_id)
        if stage["early"]:
            return stage["result"], stage["l1_out"]

        # Short-circuit BLOCK NEVER invokes cloud LLM (0 bytes egress invariant!)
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
        mode: PolicyMode = mode_override or policy.mode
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

    async def inspect_many_with_l1_async(
        self,
        texts: list[str],
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        async_client: httpx.AsyncClient | None = None,
    ) -> tuple[InspectResult, list[tuple[InspectResult, L1ScanOutput]]]:
        """Inspect EACH text segment independently and return BOTH the strictest aggregate verdict AND
        per-segment (InspectResult, L1ScanOutput) pairs so downstream cloaking reuses Skeleton Arbiter
        escalations and enforces Fail-Closed zero-mapping checks per segment!"""
        if not texts:
            res, l1_out = await self.inspect_async("", policy, mode_override, async_client=async_client)
            return res, [(res, l1_out)]

        worst: InspectResult | None = None
        all_hits: list[HitSpan] = []
        per_seg: list[tuple[InspectResult, L1ScanOutput]] = []
        tot_l1 = tot_oss = tot_l2 = tot_arb = 0.0

        for seg in texts:
            if not seg or not seg.strip():
                r_empty, l1_empty = await self.inspect_async("", policy, mode_override, async_client=async_client)
                per_seg.append((r_empty, l1_empty))
                if worst is None:
                    worst = r_empty
                continue
            r, l1_out = await self.inspect_async(seg, policy, mode_override, async_client=async_client)
            per_seg.append((r, l1_out))
            tot_l1 += r.latency.l1_ms
            tot_oss += r.latency.oss_ner_ms
            tot_l2 += r.latency.l2_ms
            tot_arb += r.latency.arbiter_ms
            all_hits.extend(r.hits)
            if worst is None or SEVERITY_RANK[r.action] > SEVERITY_RANK[worst.action]:
                worst = r
            if r.action == "BLOCK":
                # Fail-closed immediate stop on first BLOCK turn
                break

        assert worst is not None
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
                "safe_reason": _build_safe_reason(worst.action, worst.risk_category, all_hits, worst.mode),
            }
        )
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
