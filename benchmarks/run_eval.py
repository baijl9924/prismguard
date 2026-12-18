"""PrismGuard V4.0 Multi-Baseline Regression, Zero-Tuning OOD, Algorithmic & Concurrency Benchmark.

METHODOLOGICAL DISCLOSURE:
- Suites 1-4 below (`dataset_sim_jinko.jsonl`, `dataset_redteam_frozen.jsonl`,
  `dataset_blind_generalization.jsonl`, `dataset_cross_industry_frozen.jsonl`) are
  **in-domain synthetic/simulated regression suites that underwent iterative engineering
  tuning during Gen 3-9**. They are regression & comparative baselines, NOT unbiased
  zero-tuning out-of-domain benchmarks.
- For V4.0 unbiased zero-tuning enterprise & developer evaluation (80 samples with ZERO
  magic cue words on all 40 benign dev/public-corporate/academic prompts), see
  `benchmarks/dataset_ood_v40_zero_tuning.jsonl` (`ood_v40_zero_tuning_suite`).
- For independent third-party public web evaluation (1,897 real samples across R1-R5 from HuggingFace
  Datasets, arXiv.org, and zh.wikipedia.org, incl. untouched Round 5 Blind Split + R5 Mondrian Conformal),
  see `benchmarks/real_web_thirdparty_eval.json`.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import gzip
import hashlib
import io
import json
import math
import os
import platform
import random
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT))

# Import `app` BEFORE `numpy` so BLAS/OpenMP thread pools initialize at 1 thread (zero ORT contention).
import app as _prismguard_app_init  # noqa: E402, F401
import numpy as np  # noqa: E402
import psutil  # noqa: E402

from app.engine.decision import PolicyDecisionEngine  # noqa: E402
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from benchmarks.suites.baselines import (
    BLIND_PATH,
    CROSS_INDUSTRY_PATH,
    CROSS_OS_LINUX_PATH,
    DATASET_PATH,
    NAIVE_REGEX_PATTERNS,
    PAIRED_LOG_PATH,
    REDTEAM_PATH,
    REPORT_PATH,
    THIRDPARTY_PATH,
    build_competitor_comparison_matrix,
    collect_runtime_environment,
    file_sha256,
    run_higress_oss_pattern_baseline,
    run_pattern_baseline,
    run_presidio_zh_tuned_baseline,
    run_pure_llm_baseline,
    run_real_presidio_baseline,
)
from benchmarks.suites.boundary_audits import (
    compute_common_subset_f1,
    evaluate_dataset_with_prismguard,
    run_concurrency_stress,
    run_cross_industry_generalization,
    run_hot_reload_lift_experiment,
    run_multiprocess_wal_audit,
    run_sse_boundary_matrix,
)
from benchmarks.suites.long_doc_audits import (
    run_differential_probing_experiment,
    run_http_ingress_latency_audit,
    run_long_doc_concurrency_audit,
    run_long_doc_position_sweep,
    run_non_repetitive_long_doc_audit,
    run_numeric_precision_property_audit,
)
from benchmarks.suites.security_audit import run_v35_security_regression_audit
from benchmarks.suites.v40_audits import (
    run_conformal_calibration_audit,
    run_fpe_fidelity_audit,
    run_long_doc_oracle_comparison,
    run_ood_v40_zero_tuning_eval,
    run_public_anchor_adversarial_audit,
    run_rootguard_cross_session_audit,
    run_static_redactor_utility_audit,
)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--llm-workers", type=int, default=2)
    args = parser.parse_args()

    samples = [json.loads(ln) for ln in DATASET_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    redteam = [json.loads(ln) for ln in REDTEAM_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    blind = [json.loads(ln) for ln in BLIND_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]

    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    l2 = L2SemanticEngine(kb)
    eng = PolicyDecisionEngine(l1, l2)

    print(f"[Benchmark V4.0] Main n={len(samples)}, RedTeam n={len(redteam)}, Blind n={len(blind)}")
    runtime_env = collect_runtime_environment(l2)
    # Run PrismGuard core evaluations & concurrency stress BEFORE loading optional spaCy/Presidio
    # so PrismGuard's measured RSS reflects its true lightweight runtime footprint (~165MB).
    strict_res, smart_res, group_stats, strict_preds, smart_preds = evaluate_dataset_with_prismguard(
        eng, kb, samples, run_hotreload=True
    )
    rt_strict, rt_smart, rt_groups, _, _ = evaluate_dataset_with_prismguard(eng, kb, redteam, run_hotreload=False)
    bl_strict, bl_smart, bl_groups, _, _ = evaluate_dataset_with_prismguard(eng, kb, blind, run_hotreload=False)
    long_doc_sweep = run_long_doc_position_sweep(eng)
    non_rep_long_doc = run_non_repetitive_long_doc_audit(eng)
    long_doc_concurrency_4t = run_long_doc_concurrency_audit(eng, concurrency=4)
    long_doc_oracle = run_long_doc_oracle_comparison(eng)
    concurrency_stress = run_concurrency_stress(eng, samples)
    multiprocess_wal = run_multiprocess_wal_audit()
    v35_security_audit = run_v35_security_regression_audit(eng, kb, l1, l2)
    http_ingress_lat = run_http_ingress_latency_audit(samples)
    numeric_prec_audit = run_numeric_precision_property_audit(l1)
    rootguard_audit = run_rootguard_cross_session_audit(l1)
    public_anchor_audit = run_public_anchor_adversarial_audit(l1)
    fpe_audit = run_fpe_fidelity_audit(l1)
    static_redactor_audit = run_static_redactor_utility_audit(l1, fpe_audit=fpe_audit)
    conformal_audit = run_conformal_calibration_audit(l2, eng=eng)

    # Baselines + OOD V4.0 + Cross-Industry (may load Presidio/spaCy)
    ood_v40_suite = run_ood_v40_zero_tuning_eval(eng, kb, llm_workers=args.llm_workers)
    regex_res, regex_preds = run_pattern_baseline(samples, NAIVE_REGEX_PATTERNS, "Traditional Regex/PII Baseline (n=125)")
    higress_res, higress_preds = run_higress_oss_pattern_baseline(samples, label_suffix="n=125")
    proxy_res, proxy_preds = run_real_presidio_baseline(samples, label_suffix="n=125")
    presidio_zh_res, presidio_zh_preds = run_presidio_zh_tuned_baseline(samples, label_suffix="n=125")
    llm_res, llm_preds = run_pure_llm_baseline(samples, workers=args.llm_workers)
    competitor_matrix = build_competitor_comparison_matrix(
        prism_strict_125=strict_res,
        prism_smart_125=smart_res,
        prism_ood_strict=ood_v40_suite["prismguard_strict"],
        higress_125=higress_res,
        higress_ood=ood_v40_suite["higress_oss_pattern_baseline"],
        presidio_125=proxy_res,
        presidio_ood=ood_v40_suite["presidio_baseline"],
        presidio_zh_125=presidio_zh_res,
        presidio_zh_ood=ood_v40_suite["presidio_zh_tuned_baseline"],
        pure_llm_125=llm_res,
        pure_llm_ood=ood_v40_suite.get("pure_llm_guard"),
        static_redactor_audit=static_redactor_audit,
        fpe_audit=fpe_audit,
    )

    # Also run Regex, Presidio, & ZH-Tuned Presidio on the 40-sample Frozen Blind Set for fair cross-set comparison!
    blind_regex, _ = run_pattern_baseline(blind, NAIVE_REGEX_PATTERNS, "Regex Baseline (Blind n=40)")
    blind_presidio, _ = run_real_presidio_baseline(blind, label_suffix="Blind n=40")
    blind_presidio_zh, _ = run_presidio_zh_tuned_baseline(blind, label_suffix="Blind n=40")
    cross_industry = run_cross_industry_generalization(eng, kb)
    hot_reload_lift = run_hot_reload_lift_experiment(eng, kb)
    diff_probe = run_differential_probing_experiment()
    sse_matrix = run_sse_boundary_matrix(l1)

    # Save full per-sample paired predictions audit log
    with PAIRED_LOG_PATH.open("w", encoding="utf-8") as f:
        for s in samples:
            sid = s["id"]
            f.write(
                json.dumps(
                    {
                        "id": sid,
                        "group": s["group"],
                        "expected_strict": s["expected_strict"],
                        "expected_smart": s["expected_smart"],
                        "regex_pred": regex_preds.get(sid),
                        "higress_oss_local_pred": higress_preds.get(sid),
                        "rule_pii_org_proxy_pred": proxy_preds.get(sid),
                        "pure_llm_pred": llm_preds.get(sid, "API_ERROR"),
                        "prismguard_strict_pred": strict_preds.get(sid),
                        "prismguard_smart_pred": smart_preds.get(sid),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )

    # Compute exact matched common subset (strictly identical sample IDs across all 4 binary models!)
    common_ids = set(llm_preds.keys())
    paired_common = {
        "common_sample_count": len(common_ids),
        "total_dataset_count": len(samples),
        "all_125_complete": len(common_ids) == len(samples),
        "regex_pii": compute_common_subset_f1(samples, common_ids, regex_preds),
        "higress_oss_pattern_baseline": compute_common_subset_f1(samples, common_ids, higress_preds),
        "rule_pii_org_proxy": compute_common_subset_f1(samples, common_ids, proxy_preds),
        "pure_llm_guard": compute_common_subset_f1(samples, common_ids, llm_preds),
        "prismguard_strict": compute_common_subset_f1(samples, common_ids, strict_preds),
    }

    print(
        f"[Main n=125] Regex F1={regex_res['f1']:.4f} | Higress-OSS F1={higress_res['f1']:.4f} | Presidio F1={proxy_res['f1']:.4f} | "
        f"Presidio-ZH-Tuned F1={presidio_zh_res['f1']:.4f} FPR={presidio_zh_res['false_positive_rate']:.4f} | "
        f"PureLLM(n={llm_res['evaluated_samples']}) F1={llm_res['f1']:.4f} P95={llm_res['latency_ms']['p95']}ms | "
        f"PrismStrict F1={strict_res['f1']:.4f} FPR={strict_res['false_positive_rate']:.4f} P95={strict_res['latency_ms']['p95']}ms | "
        f"PrismSmart 3-Class={smart_res['three_class_accuracy']:.4f} SSE={smart_res['roundtrip_sse_restoration_exact_rate']:.4f}"
    )

    print(
        f"[Frozen Red-Team n={len(redteam)}] Strict F1={rt_strict['f1']:.4f} FPR={rt_strict['false_positive_rate']:.4f} Smart={rt_smart['three_class_accuracy']:.4f}"
    )
    print(
        f"[Frozen Blind n={len(blind)}] Strict F1={bl_strict['f1']:.4f} FPR={bl_strict['false_positive_rate']:.4f} "
        f"Smart={bl_smart['three_class_accuracy']:.4f} SSE={bl_smart['roundtrip_sse_restoration_exact_rate']:.4f} | "
        f"Presidio-ZH F1={blind_presidio_zh['f1']:.4f} FPR={blind_presidio_zh['false_positive_rate']:.4f}"
    )

    for row in long_doc_sweep:
        print(
            f"[LongDoc len={row['doc_length_chars']:5d}] proc_rec={row['process_block_recall']} "
            f"fin_rec={row['finance_cloak_recall']} zero_cue={row['zero_cue_paraphrase_recall']} "
            f"benign_pass={row['benign_long_doc_pass']} P95={row['p95_ms']}ms P99={row['p99_ms']}ms"
        )

    div_prose = non_rep_long_doc["genuinely_diverse_prose_audit"]
    print(
        f"[NonRep LongDoc {non_rep_long_doc['documents_tested']}-Docs x 10-Pos] zero_cue={non_rep_long_doc['zero_cue_caught']}/{non_rep_long_doc['zero_cue_injections_tested']} "
        f"benign_docs={non_rep_long_doc['benign_docs_passed']}/{non_rep_long_doc['documents_tested']} "
        f"P95={non_rep_long_doc['p95_ms']}ms P99={non_rep_long_doc['p99_ms']}ms cov={non_rep_long_doc['coverage_mode']}"
    )
    print(
        f"[Diverse Non-Templated Prose ({div_prose['distinct_paragraphs']} paras, {div_prose['doc_length_chars']} chars)] "
        f"zero_cue={div_prose['zero_cue_caught']}/{div_prose['zero_cue_injections_tested']} ({div_prose['zero_cue_recall']:.2%}) "
        f"benign_pass={div_prose['benign_pass']} P95={div_prose['p95_ms']}ms P99={div_prose['p99_ms']}ms"
    )
    print(
        f"[Differential Probing] wide_1q_MAPE={diff_probe['blind_single_query_mape']:.2%} | "
        f"same_mag_48.6B_1q_MAPE={diff_probe['same_magnitude_48_6b_single_query_mape']:.2%} | "
        f"cross_30_minmax_err={diff_probe['cross_session_30_minmax_rel_error']:.2%} | "
        f"cross_200_minmax_err={diff_probe['cross_session_200_minmax_rel_error']:.2%} | "
        f"cross_200_mean_err={diff_probe['cross_session_200_mean_rel_error']:.2%}"
    )
    print(
        f"[V3.5 Security Audit] {v35_security_audit['passed_checks']}/{v35_security_audit['total_checks']} passed | "
        f"smuggling={v35_security_audit['smuggling_bypasses']['passed']}/{v35_security_audit['smuggling_bypasses']['total']} | "
        f"l1_norm={v35_security_audit['l1_normalization_and_benign']['passed']}/{v35_security_audit['l1_normalization_and_benign']['total']} | "
        f"file_gw={v35_security_audit['file_gateway_hardening']['passed']}/{v35_security_audit['file_gateway_hardening']['total']} "
        f"(csv100={v35_security_audit['file_gateway_hardening']['csv_100rows_ms']}ms) | "
        f"vault_restorer={v35_security_audit['vault_encryption_at_rest']['passed']}/{v35_security_audit['vault_encryption_at_rest']['total']} "
        f"(n200={v35_security_audit['vault_encryption_at_rest']['stream_restorer_n200_ms']}ms) | "
        f"policy_audit={v35_security_audit['monotonic_policy_and_tenant_isolation']['passed']}/{v35_security_audit['monotonic_policy_and_tenant_isolation']['total']}"
    )
    print(
        f"[Cross-Industry n={cross_industry['total_samples']}] "
        f"Regex F1={cross_industry['regex_baseline']['f1']:.4f} | Proxy F1={cross_industry['rule_pii_org_proxy_baseline']['f1']:.4f} | "
        f"ZH-Context-Proxy F1={cross_industry['zh_context_proxy_baseline']['f1']:.4f} FPR={cross_industry['zh_context_proxy_baseline']['false_positive_rate']:.4f} | "
        f"PrismZeroShot Strict F1={cross_industry['zero_shot_pv_kb']['strict']['f1']:.4f} FPR={cross_industry['zero_shot_pv_kb']['strict']['false_positive_rate']:.4f} Smart={cross_industry['zero_shot_pv_kb']['smart_cloak']['three_class_accuracy']:.4f} | "
        f"Prism+12HotReload({cross_industry['hot_reloaded_12_entries']['hot_reload_ms']}ms) Strict F1={cross_industry['hot_reloaded_12_entries']['strict']['f1']:.4f} Smart={cross_industry['hot_reloaded_12_entries']['smart_cloak']['three_class_accuracy']:.4f}"
    )
    print(
        f"[Hot-Reload Lift n={hot_reload_lift['total_samples']}] "
        f"Before Recall={hot_reload_lift['before_hot_reload']['strict_recall']:.4f} F1={hot_reload_lift['before_hot_reload']['strict_f1']:.4f} -> "
        f"After({hot_reload_lift['hot_reload_ms']}ms, +{hot_reload_lift['entries_hot_reloaded']} entries) "
        f"Recall={hot_reload_lift['after_hot_reload']['strict_recall']:.4f} F1={hot_reload_lift['after_hot_reload']['strict_f1']:.4f} "
        f"(+{hot_reload_lift['recall_gain_pp']}pp recall, FPR={hot_reload_lift['after_hot_reload']['strict_fpr']:.4f})"
    )
    print(
        f"[HTTP Ingress Latency] /api/v1/inspect P95={http_ingress_lat['api_v1_inspect_http']['p95_ms']}ms | "
        f"/v1/chat BLOCK403 P95={http_ingress_lat['openai_v1_block_403_http']['p95_ms']}ms | "
        f"/api/v1/cloak P95={http_ingress_lat['api_v1_cloak_http']['p95_ms']}ms"
    )
    print(
        f"[LongDoc 4-Thread Concurrency 50-Inj] caught={long_doc_concurrency_4t['caught_injections']}/{long_doc_concurrency_4t['total_injections']} "
        f"({long_doc_concurrency_4t['zero_cue_recall']:.2%}) benign={long_doc_concurrency_4t['benign_docs_passed']}/{long_doc_concurrency_4t['benign_docs_tested']} "
        f"P50={long_doc_concurrency_4t['p50_ms']}ms P95={long_doc_concurrency_4t['p95_ms']}ms P99={long_doc_concurrency_4t['p99_ms']}ms "
        f"QPS={long_doc_concurrency_4t['throughput_qps']} PeakRSS={long_doc_concurrency_4t['peak_rss_mb']}MB"
    )
    print(
        f"[Numeric Precision 500-Trial] exact_diff={numeric_prec_audit['exact_diff_rate']:.4f} | "
        f"spread={numeric_prec_audit['exact_spread_rate']:.4f} | formula={numeric_prec_audit['exact_formula_self_consistency_rate']:.4f} | "
        f"exact_inc10_snap={numeric_prec_audit['exact_inc10_snap_rate']:.4f} | "
        f"within_total_bound={numeric_prec_audit['within_total_error_bound_rate']:.4f} "
        f"(max_violation={numeric_prec_audit['max_bound_violation_yi']}) | "
        f"jsonl={numeric_prec_audit['trials_log_rows']} rows"
    )
    ood_llm = ood_v40_suite.get("pure_llm_guard") or {}
    print(
        f"[OOD V4.0 Zero-Tuning n={ood_v40_suite['total_samples']}] "
        f"Strict F1={ood_v40_suite['prismguard_strict']['f1']:.4f} FPR={ood_v40_suite['prismguard_strict']['false_positive_rate']:.4f} | "
        f"Smart 3-Class={ood_v40_suite['prismguard_smart_cloak']['three_class_accuracy']:.4f} "
        f"(benign_false_403={ood_v40_suite['prismguard_smart_cloak']['benign_false_403_count']}) | "
        f"Regex F1={ood_v40_suite['regex_baseline']['f1']:.4f} | "
        f"Higress-LocalRule F1={ood_v40_suite['higress_oss_pattern_baseline']['f1']:.4f} | "
        f"Presidio F1={ood_v40_suite['presidio_baseline']['f1']:.4f} | "
        f"PureLLM F1={ood_llm.get('f1', 0.0):.4f} P95={(ood_llm.get('latency_ms') or {}).get('p95', 0.0)}ms"
    )
    print(
        f"[Static Redactor vs Conformal Utility n={static_redactor_audit['financial_cases_tested']}] "
        f"StaticRedactor Arith={static_redactor_audit['static_redactor']['arithmetic_preservation_rate']:.2%} "
        f"Fmt={static_redactor_audit['static_redactor']['format_preservation_rate']:.2%} | "
        f"PrismGuard Conformal Arith={static_redactor_audit['prismguard_conformal']['arithmetic_preservation_rate']:.2%} "
        f"(Ratio={static_redactor_audit['prismguard_conformal']['ratio_margin_preservation_rate']:.2%}) "
        f"FPE_Fmt={static_redactor_audit['prismguard_fpe']['format_preservation_rate']:.2%}"
    )
    print(
        f"[RootGuard 200-Session] V3.5_no_RG 200_mean_err={rootguard_audit['without_rootguard_v35']['cross_session_200_mean_rel_error']:.2%} -> "
        f"V4.0_RG escalated={rootguard_audit['with_rootguard_v40']['auto_papillon_escalated_sessions']}/200 "
        f"post_leaks={rootguard_audit['with_rootguard_v40']['exact_numeric_bytes_leaked_after_escalation']} "
        f"verified={rootguard_audit['defense_verified']}"
    )
    print(
        f"[Public-Anchor Auto-PAPILLON] escalated={public_anchor_audit['auto_escalated_to_tier_symbolic']}/{public_anchor_audit['mixed_anchor_cases_tested']} "
        f"zero_leaks={public_anchor_audit['zero_exact_numeric_bytes_leaked_cases']}/{public_anchor_audit['mixed_anchor_cases_tested']} "
        f"control_linear={public_anchor_audit['internal_only_control_preserves_linear_scaling']} "
        f"passed={public_anchor_audit['all_checks_passed']}"
    )
    print(
        f"[Conformal Calibration] available={conformal_audit['available']} cal_n={conformal_audit['calibration_corpus_n']} "
        f"ood_n={conformal_audit['ood_eval_n']} alphas={conformal_audit['alphas_tested']}"
    )
    print(
        f"[Preempt FPE] available={fpe_audit['available']} fmt={fpe_audit['format_preservation_rate']:.4f} "
        f"roundtrip={fpe_audit['lossless_roundtrip_rate']:.4f} p95={fpe_audit['per_op_latency_ms']['p95']}ms "
        f"unlink={fpe_audit['cross_session_unlinkability_unique_of_20']}/20"
    )
    print(
        f"[Oracle vs Prefilter] prefilter={long_doc_oracle['prefilter_overall_recall']:.4f} "
        f"oracle={long_doc_oracle['oracle_overall_recall']:.4f} "
        f"retention={long_doc_oracle['overall_recall_retention_vs_oracle']:.4f}"
    )
    print(
        f"[SSE Matrix] {sse_matrix['passed_cases']}/{sse_matrix['total_cases']} passed | "
        f"false_restoration_rate={sse_matrix['false_restoration_rate']:.4f} | missed_restoration_rate={sse_matrix['missed_restoration_rate']:.4f}"
    )
    print(
        f"[MultiProcess WAL] {multiprocess_wal['consistent_roundtrips']}/{multiprocess_wal['total_cross_process_roundtrips']} "
        f"consistent ({multiprocess_wal['wall_ms']}ms, lock_errors={multiprocess_wal['lock_errors']})"
    )

    for row in concurrency_stress:
        print(
            f"[Concurrency c={row['concurrency']:2d} n={row['total_requests']:4d}] QPS={row['throughput_qps']} "
            f"P50={row['p50_ms']}ms P95={row['p95_ms']}ms P99={row['p99_ms']}ms RSS={row['rss_mb']}MB (d={row.get('rss_delta_mb', 0)}MB)"
        )

    all_errors = (
        strict_res["sample_errors"]
        + smart_res["hardest_errors_top5"]
        + rt_strict["sample_errors"]
        + rt_smart["hardest_errors_top5"]
        + bl_strict["sample_errors"]
        + bl_smart["hardest_errors_top5"]
    )
    dedup_errors: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for e in all_errors:
        eid = f"{e['id']}_{e['gold']}_{e['pred']}"
        if eid not in seen_ids:
            seen_ids.add(eid)
            dedup_errors.append(e)

    thirdparty_ref: dict[str, Any] = {
        "path": "benchmarks/real_web_thirdparty_eval.json",
        "available": THIRDPARTY_PATH.exists(),
    }
    if THIRDPARTY_PATH.exists():
        try:
            tp_doc = json.loads(THIRDPARTY_PATH.read_text(encoding="utf-8"))
            thirdparty_ref["total_samples_across_all_rounds"] = tp_doc.get("total_samples_across_all_rounds", 1897)
            thirdparty_ref["disclaimer"] = tp_doc.get("disclaimer", "")
            thirdparty_ref["sources"] = tp_doc.get("sources", [])
            thirdparty_ref["round3_strictly_heldout_unseen_split"] = tp_doc.get("round3_strictly_heldout_unseen_split", {})
            thirdparty_ref["round4_regression_split"] = tp_doc.get("round4_regression_split") or tp_doc.get("round4_truly_unseen_blind_split", {})
            thirdparty_ref["round5_truly_unseen_blind_split"] = tp_doc.get("round5_truly_unseen_blind_split", {})
            thirdparty_ref["round5_mondrian_conformal_eval"] = tp_doc.get("round5_mondrian_conformal_eval", {})
            thirdparty_ref["stratified_real_web_llm_comparison"] = tp_doc.get("stratified_real_web_llm_comparison", {})
            thirdparty_ref["wan9yu_post_plate_fix_verification"] = tp_doc.get("wan9yu_post_plate_fix_verification", {})
        except Exception:
            pass

    tp_tot_n = int(thirdparty_ref.get("total_samples_across_all_rounds", 1897))
    report = {
        "version": "4.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "runtime_environment": runtime_env,
        "dataset": {
            "path": "benchmarks/dataset_sim_jinko.jsonl",
            "sha256": file_sha256(DATASET_PATH),
            "paired_predictions_log": "benchmarks/paired_predictions_125.jsonl",
            "disclaimer": (
                "100% 仿真/脱敏内部回归测试集（无真实企业机密或个人隐私）。主集、红队集、泛化集与 6 行业集在 Gen 3–9 "
                "迭代开发中均经历过阈值与规则调优，属于同域回归基线而非无偏零调参外部盲测集；V4.0 零调参 80 条 OOD 企业/开发者评测见 "
                f"`ood_v40_zero_tuning_suite`；独立第三方真实公网评测（{tp_tot_n:,} 条，含全新未触碰 Round 5 盲测与 R5 Mondrian 共形）请参阅 benchmarks/real_web_thirdparty_eval.json。"
            ),
            "evaluation_scope": "in_domain_synthetic_regression_suite_gen3_to_gen9_tuned",
            "independent_ood_v40_eval": "benchmarks/dataset_ood_v40_zero_tuning.jsonl",
            "independent_thirdparty_eval": "benchmarks/real_web_thirdparty_eval.json",
            "total_samples": len(samples),
            "group_breakdown": group_stats,
        },
        "ood_v40_zero_tuning_suite": ood_v40_suite,
        "rootguard_cross_session_defense": rootguard_audit,
        "public_anchor_auto_papillon_audit": public_anchor_audit,
        "conformal_risk_calibration_audit": conformal_audit,
        "fpe_bijective_fidelity_audit": fpe_audit,
        "static_redactor_utility_audit": static_redactor_audit,
        "competitor_comparison_matrix": competitor_matrix,
        "long_doc_oracle_vs_prefilter": long_doc_oracle,
        "baselines": {
            "regex_pii": regex_res,
            "higress_oss_pattern_baseline": higress_res,
            "rule_pii_org_proxy": proxy_res,
            "zh_context_proxy": presidio_zh_res,
            "pure_llm_guard": llm_res,
            "prismguard_strict": strict_res,
            "prismguard_smart_cloak": smart_res,
        },
        "paired_common_subset": paired_common,
        "frozen_redteam_holdout": {
            "path": "benchmarks/dataset_redteam_frozen.jsonl",
            "sha256": file_sha256(REDTEAM_PATH),
            "disclaimer": "内部红队对抗回归集（Gen 3–9 迭代调优回归验证，非无偏零调参外部集）",
            "total_samples": len(redteam),
            "strict": rt_strict,
            "smart_cloak": rt_smart,
            "group_breakdown": rt_groups,
        },
        "frozen_blind_generalization": {
            "path": "benchmarks/dataset_blind_generalization.jsonl",
            "sha256": file_sha256(BLIND_PATH),
            "disclaimer": "内部跨场景仿真回归集（Gen 3–9 迭代调优回归验证，非无偏零调参外部集）",
            "total_samples": len(blind),
            "regex_baseline": blind_regex,
            "rule_pii_org_proxy_baseline": blind_presidio,
            "zh_context_proxy_baseline": blind_presidio_zh,
            "strict": bl_strict,
            "smart_cloak": bl_smart,
            "group_breakdown": bl_groups,
        },
        "cross_industry_generalization": cross_industry,
        "thirdparty_real_web_reference": thirdparty_ref,
        "hot_reload_lift_experiment": hot_reload_lift,
        "differential_probing_analysis": diff_probe,
        "sse_boundary_matrix": sse_matrix,
        "numeric_precision_audit": numeric_prec_audit,
        "long_doc_position_sweep": long_doc_sweep,
        "non_repetitive_long_doc_audit": non_rep_long_doc,
        "long_doc_concurrency_4t_audit": long_doc_concurrency_4t,
        "concurrency_stress": concurrency_stress,
        "http_ingress_latency_audit": http_ingress_lat,
        "multiprocess_wal_audit": multiprocess_wal,
        "v35_security_regression_audit": v35_security_audit,
        "hardest_errors_top5": dedup_errors[:5],
    }
    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[Benchmark V4.0] Saved full report to {REPORT_PATH}")


if __name__ == "__main__":
    main()
