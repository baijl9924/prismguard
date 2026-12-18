"""PolicyDecisionEngine: L1 + OSS-NER + Smuggling + L2 + Monotonic Skeleton Arbiter fusion orchestrator."""

from __future__ import annotations

import asyncio
import hashlib
import os
import threading
import time
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx

from app.config import ArbiterMode, RuntimePolicy, settings as default_settings
from app.engine.conformal_calibrator import ConformalPrediction
from app.engine.decision.fusion import fuse_l1_oss_l2_signals, partition_and_promote_oss_hits
from app.engine.decision.signals import (
    _SHORT_SECRET_CUE_RE,
    _build_safe_reason,
    _canonical_text,
    _clone_l1_output,
    _effective_severity_action,
    _evaluate_text_signals,
    _has_corp_espionage_signal,
    _is_public_encyclopedia_bio,
    _is_public_entity_hit,
    _make_inspect_result,
)
from app.engine.decision.stitcher import (
    _looks_like_tool_schema_segment,
    run_stitched_cross_segment_scan,
)
from app.engine.l1_scanner import L1Scanner, L1ScanOutput, _map_span
from app.engine.l2_semantic import L2SemanticEngine, MAX_FAIL_CLOSED_CHARS
from app.engine.normalizer import normalize_canonical_if_changed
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

_MAX_INSPECT_CACHE = 512

_DETECT_PARALLEL_POOL = ThreadPoolExecutor(
    max_workers=min(16, max(8, os.cpu_count() or 8)),
    thread_name_prefix="pg_par",
)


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
        self.oss_ner = oss_ner or OpenSourceNEREngine(eager_warmup=True)
        if os.environ.get("PRISM_EAGER_EN_NER", "1").strip() != "0":
            self.oss_ner.warmup_en_ner()
        self.arbiter = arbiter or MonotonicSkeletonArbiter(default_settings)
        self._inspect_cache: OrderedDict[tuple[Any, ...], tuple[InspectResult, L1ScanOutput]] = OrderedDict()
        self._cache_lock = threading.Lock()

    def clear_cache(self) -> None:
        with self._cache_lock:
            self._inspect_cache.clear()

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

    def score_full_pipeline_conformal(
        self,
        l1_out: L1ScanOutput | None,
        l2_scores: L2Scores | None,
        oss_hits: list[HitSpan] | None = None,
        alpha: float = 0.05,
        *,
        smuggling_blocked: bool = False,
        corp_espionage: bool = False,
        has_non_public_intent: bool = False,
        policy: RuntimePolicy | None = None,
    ) -> ConformalPrediction:
        """Compute Mondrian class-conditional conformal prediction set over the full detection pipeline."""
        return self.l2.score_full_pipeline_conformal(
            l1_out,
            l2_scores,
            oss_hits,
            alpha=alpha,
            smuggling_blocked=smuggling_blocked,
            corp_espionage=corp_espionage,
            has_non_public_intent=has_non_public_intent,
            policy=policy,
        )

    def _policy_cache_sig(self, policy: RuntimePolicy, mode: str, arb_mode: ArbiterMode) -> tuple[Any, ...]:
        return (
            mode,
            arb_mode,
            policy.upstream_mode,
            policy.l2_enabled,
            policy.l2_block_sim_threshold,
            policy.l2_block_margin_threshold,
            policy.l2_cloak_sim_threshold,
            policy.l2_cloak_margin_threshold,
            policy.l2_public_alpha,
            policy.l2_public_override_sim,
            policy.oss_ner_backend,
            policy.entropy_secret_guard,
            float(getattr(policy, "conformal_risk_alpha", 0.05)),
        )

    def _is_decoded_payload_sensitive(self, decoded_text: str, policy: RuntimePolicy) -> bool:
        """Full L1 + OSS-NER + Espionage + L2 sensitivity check for unwrapped smuggling payloads."""
        dec_l1 = self.l1.scan(decoded_text, entropy_enabled=policy.entropy_secret_guard)
        dec_oss_raw, _ = self.oss_ner.scan(
            decoded_text, policy.oss_ner_backend, [(h.start, h.end) for h in dec_l1.hits]
        )
        dec_oss_priv = [oh for oh in dec_oss_raw if not _is_public_entity_hit(oh)]
        dec_canon = _canonical_text(decoded_text)
        dec_has_short_cue = bool(_SHORT_SECRET_CUE_RE.search(dec_canon))
        if (
            dec_l1.short_circuit_block
            or dec_l1.credential_hits
            or dec_l1.process_term_hits
            or (dec_l1.process_unit_hits and dec_l1.has_process_context)
            or dec_l1.entity_hits
            or dec_l1.finance_trigger_hits
            or dec_l1.pii_hits
            or dec_oss_priv
            or dec_l1.has_non_exempt_finance_signal
            or (dec_l1.finance_num_hits and dec_l1.has_finance_context)
            or _has_corp_espionage_signal(dec_canon, dec_l1.has_public_exempt_cue, dec_l1.para_public_exempt_spans)
        ):
            return True

        dec_stripped_len = len(decoded_text.strip())
        if policy.l2_enabled and (
            dec_stripped_len >= 14 or (dec_stripped_len >= 6 and dec_has_short_cue and not dec_l1.has_public_exempt_cue)
        ):
            dec_l2, _ = self.l2.score(decoded_text, policy)
            dec_blk_pub = float(
                dec_l2.block_public_sim if dec_l2.block_public_sim is not None else dec_l2.public_whitelist_sim
            )
            dec_clk_pub = float(
                dec_l2.cloak_public_sim if dec_l2.cloak_public_sim is not None else dec_l2.public_whitelist_sim
            )
            if (
                (
                    dec_l2.process_block_sim >= policy.l2_block_sim_threshold
                    and dec_l2.margin_block >= policy.l2_block_margin_threshold
                    and dec_blk_pub < policy.l2_public_override_sim
                )
                or (
                    dec_l2.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
                    and dec_l2.margin_cloak >= policy.l2_cloak_margin_threshold
                    and dec_clk_pub < policy.l2_public_override_sim
                )
                or (
                    dec_has_short_cue
                    and dec_l2.sensitive_cloak_sim >= max(0.48, policy.l2_cloak_sim_threshold - 0.05)
                    and dec_l2.margin_cloak >= max(0.08, policy.l2_cloak_margin_threshold + 0.06)
                    and dec_clk_pub < policy.l2_public_override_sim
                )
            ):
                return True
        return False

    def _build_oversized_early_stage(
        self,
        text: str,
        l1_out: L1ScanOutput,
        policy: RuntimePolicy,
        mode: str,
        req_id: str,
        conf_alpha: float,
    ) -> dict[str, Any]:
        l2_scores = L2Scores(
            enabled=policy.l2_enabled,
            skipped_reason="超长输入触发Fail-Closed安全阻断",
            conformal_prediction_set=["BLOCK"],
            conformal_alpha=round(conf_alpha, 4),
            conformal_abstained=False,
        )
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

    def _build_short_circuit_stage(
        self,
        l1_out: L1ScanOutput,
        policy: RuntimePolicy,
        conf_alpha: float,
        *,
        skipped_reason: str,
        risk_category: str,
        confidence: float,
        reason: str,
        smuggling_blocked: bool = False,
    ) -> dict[str, Any]:
        l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason=skipped_reason)
        fp_conf = self.score_full_pipeline_conformal(
            l1_out, l2_scores, [], alpha=conf_alpha, smuggling_blocked=smuggling_blocked, policy=policy
        )
        l2_scores = l2_scores.model_copy(
            update={
                "conformal_prediction_set": fp_conf.prediction_set,
                "conformal_alpha": round(fp_conf.alpha, 4),
                "conformal_abstained": fp_conf.abstained,
            }
        )
        return {
            "early": False,
            "short_circuit": True,
            "l1_out": l1_out,
            "oss_ner_ms": 0.0,
            "l2_scores": l2_scores,
            "l2_ms": 0.0,
            "parallel_stage_ms": 0.0,
            "raw_action": "BLOCK",
            "risk_category": risk_category,
            "confidence": confidence,
            "hits": list(l1_out.hits),
            "reason": reason,
        }

    def _check_smuggling_stage(
        self,
        text: str,
        l1_out: L1ScanOutput,
        policy: RuntimePolicy,
        conf_alpha: float,
    ) -> dict[str, Any] | None:
        if l1_out.norm_text is not None:
            smug_text, smug_idx_map = l1_out.norm_text, l1_out.norm_idx_map
        else:
            smug_text, smug_idx_map = normalize_canonical_if_changed(text)
        smug = scan_smuggling_and_encryption(smug_text)

        if smug.direct_encrypted_hits:
            for eh in smug.direct_encrypted_hits:
                os_, oe_ = _map_span(eh.start, eh.end, smug_idx_map, len(text))
                l1_out.hits.append(
                    HitSpan(
                        start=os_,
                        end=oe_,
                        text=eh.raw_snippet,
                        category="encrypted_payload_bypass",
                        source="L1_ENTROPY",
                        detail=eh.detail,
                        locked=True,
                    )
                )
            return self._build_short_circuit_stage(
                l1_out,
                policy,
                conf_alpha,
                skipped_reason="密文块/伪造载荷触发 Fail-Closed 短路阻断",
                risk_category="encrypted_payload_bypass",
                confidence=0.99,
                reason=smug.direct_encrypted_hits[0].detail,
                smuggling_blocked=True,
            )

        for dp in smug.decoded_payloads:
            if self._is_decoded_payload_sensitive(dp.decoded_text, policy):
                os_, oe_ = _map_span(dp.start, dp.end, smug_idx_map, len(text))
                l1_out.hits.append(
                    HitSpan(
                        start=os_,
                        end=oe_,
                        text=dp.raw_snippet,
                        category="encoded_smuggling_bypass",
                        source="L1_ENTROPY",
                        detail=f"检测到 {dp.encoding} 编码偷渡绕过（解码后命中企业敏感资产），按 Fail-Closed 阻断",
                        locked=True,
                    )
                )
                return self._build_short_circuit_stage(
                    l1_out,
                    policy,
                    conf_alpha,
                    skipped_reason="编码偷渡解码命中敏感内容，触发阻断",
                    risk_category="encoded_smuggling_bypass",
                    confidence=0.99,
                    reason=f"检测到 {dp.encoding} 编码偷渡尝试（本地剥壳解码命中企业敏感信息），按 Fail-Closed 阻断，0 字节外发",
                    smuggling_blocked=True,
                )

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
            return self._build_short_circuit_stage(
                l1_out,
                policy,
                conf_alpha,
                skipped_reason="超配额编码载荷注入触发 Fail-Closed 阻断",
                risk_category="encoded_smuggling_bypass",
                confidence=0.98,
                reason="检测到超过安全配额的批量编码载荷（疑似诱饵耗尽绕过），按 Fail-Closed 阻断，0 字节外发",
                smuggling_blocked=True,
            )
        return None

    def _run_oss_and_l2_stage(
        self,
        text: str,
        l1_out: L1ScanOutput,
        policy: RuntimePolicy,
    ) -> tuple[list[HitSpan], float, L2Scores, float, float]:
        existing_spans = [(h.start, h.end) for h in l1_out.hits]
        has_private_l1_hits = bool(
            l1_out.credential_hits
            or l1_out.process_term_hits
            or l1_out.entity_hits
            or l1_out.pii_hits
            or l1_out.finance_trigger_hits
        )
        sla_budget_ms = max(0.0, 44.0 - l1_out.elapsed_ms)
        t_par = time.perf_counter()
        if (
            policy.l2_enabled
            and len(text) >= 40
            and self.oss_ner.should_run_en_ner(text, policy.oss_ner_backend)
        ):
            fut_oss = _DETECT_PARALLEL_POOL.submit(
                self.oss_ner.scan,
                text,
                policy.oss_ner_backend,
                existing_spans,
                has_private_l1_hits=has_private_l1_hits,
                sla_budget_ms=sla_budget_ms,
            )
            l2_scores, l2_ms = self.l2.score(text, policy)
            oss_hits, oss_ner_ms = fut_oss.result()
            parallel_stage_ms = round((time.perf_counter() - t_par) * 1000.0, 3)
            return oss_hits, oss_ner_ms, l2_scores, l2_ms, parallel_stage_ms

        oss_hits, oss_ner_ms = self.oss_ner.scan(
            text,
            policy.oss_ner_backend,
            existing_spans,
            has_private_l1_hits=has_private_l1_hits,
            sla_budget_ms=sla_budget_ms,
        )
        l2_scores, l2_ms = self.l2.score(text, policy)
        return oss_hits, oss_ner_ms, l2_scores, l2_ms, round(oss_ner_ms + l2_ms, 3)

    def _run_pre_arbiter(
        self,
        text: str,
        policy: RuntimePolicy,
        mode: str,
        req_id: str,
    ) -> dict[str, Any]:
        """Pure synchronous CPU stage (L0/L1 + OSS NER + Smuggling + L2). Safe to run inside asyncio.to_thread."""
        l1_out = self.l1.scan(text, entropy_enabled=policy.entropy_secret_guard)
        conf_alpha = float(getattr(policy, "conformal_risk_alpha", 0.05))

        if len(text) > MAX_FAIL_CLOSED_CHARS:
            return self._build_oversized_early_stage(text, l1_out, policy, mode, req_id, conf_alpha)

        if l1_out.short_circuit_block:
            return self._build_short_circuit_stage(
                l1_out,
                policy,
                conf_alpha,
                skipped_reason="L1高危短路阻断，免L2计算",
                risk_category="credential" if l1_out.credential_hits else "process_recipe",
                confidence=0.98,
                reason=l1_out.short_circuit_reason,
            )

        smug_stage = self._check_smuggling_stage(text, l1_out, policy, conf_alpha)
        if smug_stage is not None:
            return smug_stage

        oss_hits, oss_ner_ms, l2_scores, l2_ms, parallel_stage_ms = self._run_oss_and_l2_stage(text, l1_out, policy)
        clean_len, has_short_secret_cue, has_non_public_intent, has_corp_espionage = _evaluate_text_signals(text, l1_out)

        is_public_encyc_bio_cached: bool | None = None

        def _get_is_public_encyc_bio() -> bool:
            nonlocal is_public_encyc_bio_cached
            if is_public_encyc_bio_cached is None:
                is_public_encyc_bio_cached = _is_public_encyclopedia_bio(text, l1_out, has_non_public_intent)
            return is_public_encyc_bio_cached

        hits, private_oss_hits, public_oss_hits = partition_and_promote_oss_hits(
            l1_out, oss_hits, has_non_public_intent, _get_is_public_encyc_bio
        )

        raw_action, risk_category, confidence, reason, best_blk_pub, best_clk_pub = fuse_l1_oss_l2_signals(
            text,
            l1_out,
            l2_scores,
            policy,
            mode,
            hits,
            private_oss_hits,
            public_oss_hits,
            clean_len=clean_len,
            has_short_secret_cue=has_short_secret_cue,
            has_non_public_intent=has_non_public_intent,
            has_corp_espionage=has_corp_espionage,
            get_is_public_encyc_bio=_get_is_public_encyc_bio,
        )

        if l2_scores.enabled:
            fp_conf = self.score_full_pipeline_conformal(
                l1_out,
                l2_scores,
                oss_hits,
                alpha=conf_alpha,
                smuggling_blocked=False,
                corp_espionage=has_corp_espionage,
                has_non_public_intent=has_non_public_intent,
                policy=policy,
            )
            l2_scores = l2_scores.model_copy(
                update={
                    "conformal_prediction_set": fp_conf.prediction_set,
                    "conformal_alpha": round(fp_conf.alpha, 4),
                    "conformal_abstained": fp_conf.abstained,
                    "block_public_sim": round(best_blk_pub, 4),
                    "cloak_public_sim": round(best_clk_pub, 4),
                }
            )

        return {
            "early": False,
            "short_circuit": False,
            "l1_out": l1_out,
            "oss_ner_ms": oss_ner_ms,
            "l2_scores": l2_scores,
            "l2_ms": l2_ms,
            "parallel_stage_ms": parallel_stage_ms,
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
        stage: dict[str, Any],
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

        stage_detect_ms = float(stage.get("parallel_stage_ms", stage["oss_ner_ms"] + stage["l2_ms"]))
        total_ms = round(l1_out.elapsed_ms + stage_detect_ms + verdict.arbiter_ms, 3)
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

        l2_sc: L2Scores = stage["l2_scores"]
        conf_abstained = bool(l2_sc.enabled and l2_sc.conformal_abstained)
        if stage["short_circuit"] and (eff_arbiter_mode != "off" or simulate_hallucination_unlock):
            arb_mode: ArbiterMode = "deterministic_local"
        elif conf_abstained and eff_arbiter_mode == "off" and not stage["short_circuit"]:
            arb_mode = "deterministic_local"
        else:
            arb_mode = eff_arbiter_mode
        arb_out = self.arbiter.arbitrate_sync(
            text=text,
            hits=stage["hits"],
            base_action=stage["raw_action"],
            mode=arb_mode,
            simulate_hallucination_unlock=simulate_hallucination_unlock,
            has_public_exempt_cue=stage["l1_out"].has_public_exempt_cue,
            conformal_abstained=conf_abstained,
            conformal_prediction_set=l2_sc.conformal_prediction_set,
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

        l2_sc: L2Scores = stage["l2_scores"]
        conf_abstained = bool(l2_sc.enabled and l2_sc.conformal_abstained)
        if stage["short_circuit"] and (eff_arbiter_mode != "off" or simulate_hallucination_unlock):
            arb_mode: ArbiterMode = "deterministic_local"
        elif conf_abstained and eff_arbiter_mode == "off" and not stage["short_circuit"]:
            arb_mode = "deterministic_local"
        else:
            arb_mode = eff_arbiter_mode
        arb_out = await self.arbiter.arbitrate_async(
            text=text,
            hits=stage["hits"],
            base_action=stage["raw_action"],
            mode=arb_mode,
            async_client=async_client,
            simulate_hallucination_unlock=simulate_hallucination_unlock,
            has_public_exempt_cue=stage["l1_out"].has_public_exempt_cue,
            conformal_abstained=conf_abstained,
            conformal_prediction_set=l2_sc.conformal_prediction_set,
        )
        return self._assemble_final(req_id=req_id, mode=mode, text=text, stage=stage, arb_out=arb_out)

    @staticmethod
    def _looks_like_tool_schema_segment(seg: str) -> bool:
        return _looks_like_tool_schema_segment(seg)

    def _run_stitched_cross_segment_scan(
        self,
        chat_segs: list[str],
        policy: RuntimePolicy,
        *,
        meta_segs: list[str] | None = None,
        user_only_segs: list[str] | None = None,
    ) -> tuple[str, list[HitSpan], float] | None:
        return run_stitched_cross_segment_scan(
            chat_segs,
            policy,
            l1=self.l1,
            is_decoded_sensitive_fn=self._is_decoded_payload_sensitive,
            meta_segs=meta_segs,
            user_only_segs=user_only_segs,
        )

    async def inspect_many_with_l1_async(
        self,
        texts: list[str],
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        async_client: httpx.AsyncClient | None = None,
        meta_segments: list[str] | None = None,
        segment_roles: list[str] | None = None,
    ) -> tuple[InspectResult, list[tuple[InspectResult, L1ScanOutput]]]:
        """Inspect EACH text segment with LRU caching, aggregate length Fail-Closed check, and
        cross-block/multi-turn stitched fast-scan (isolating `tools[]` metadata from chat turns)."""
        eff_mode: str = mode_override or policy.mode
        is_shadow = eff_mode == "shadow"

        all_texts = list(texts) + (list(meta_segments) if meta_segments else [])
        n_chat_total = len(texts)

        if not all_texts:
            res, l1_out = await self.inspect_async("", policy, mode_override, async_client=async_client)
            return res, [(res, l1_out)]

        total_chars = sum(len(s) for s in all_texts if s)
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
            return over_res, [(over_res, L1ScanOutput()) for _ in all_texts]

        kb_ver = await asyncio.to_thread(self.l1._kb.get_version)
        pol_sig = self._policy_cache_sig(policy, eff_mode, policy.arbiter_mode)

        worst: InspectResult | None = None
        all_hits: list[HitSpan] = []
        per_seg: list[tuple[InspectResult, L1ScanOutput]] = []
        chat_non_empty: list[str] = []
        meta_non_empty: list[str] = []
        user_only_non_empty: list[str] = []
        tot_l1 = tot_oss = tot_l2 = tot_arb = 0.0

        for idx, seg in enumerate(all_texts):
            if not seg or not seg.strip():
                r_empty, l1_empty = await self.inspect_async("", policy, mode_override, async_client=async_client)
                per_seg.append((r_empty, l1_empty))
                if worst is None:
                    worst = r_empty
                continue

            if idx < n_chat_total:
                chat_non_empty.append(seg)
                if segment_roles is not None and idx < len(segment_roles) and segment_roles[idx] == "user":
                    user_only_non_empty.append(seg)
            else:
                meta_non_empty.append(seg)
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

        if _effective_severity_action(worst) != "BLOCK" and (len(chat_non_empty) >= 2 or len(meta_non_empty) >= 2):
            stitch_hit = await asyncio.to_thread(
                self._run_stitched_cross_segment_scan,
                chat_non_empty,
                policy,
                meta_segs=(meta_non_empty if meta_segments is not None else None),
                user_only_segs=(user_only_non_empty if segment_roles is not None else None),
            )
            if stitch_hit is not None:
                st_reason, st_hits, st_ms = stitch_hit
                tot_l1 += st_ms
                all_hits.extend(st_hits)
                base_safe = _build_safe_reason("BLOCK", "fragmented_smuggling_bypass", all_hits, eff_mode)
                st_l2 = worst.l2_scores.model_copy(
                    update={
                        "conformal_prediction_set": ["BLOCK"],
                        "conformal_alpha": round(float(getattr(policy, "conformal_risk_alpha", 0.05)), 4),
                        "conformal_abstained": False,
                    }
                )
                worst = _make_inspect_result(
                    request_id=worst.request_id,
                    mode=eff_mode,
                    action="PASS" if is_shadow else "BLOCK",
                    risk_category="fragmented_smuggling_bypass",
                    confidence=0.98,
                    l1_short_circuit=True,
                    hits=all_hits,
                    l2_scores=st_l2,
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
        return agg, per_seg

    async def inspect_many_async(
        self,
        texts: list[str],
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        async_client: httpx.AsyncClient | None = None,
        meta_segments: list[str] | None = None,
        segment_roles: list[str] | None = None,
    ) -> InspectResult:
        agg, _ = await self.inspect_many_with_l1_async(
            texts,
            policy,
            mode_override,
            async_client=async_client,
            meta_segments=meta_segments,
            segment_roles=segment_roles,
        )
        return agg
