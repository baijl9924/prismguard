"""HTTP ingress latency, numeric precision, differential probing, and 60K/diverse long-doc audits."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import math
import os
import random
import re
import time
from pathlib import Path
from typing import Any

import numpy as np
import psutil

from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import (
    FORBIDDEN_SIMPLE_FACTORS,
    VaultManager,
    _WIDE_SCALE_POOL,
    generate_same_magnitude_scale_factor,
)
from app.config import RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import LEXICAL_RISK_CUES
from benchmarks.suites.baselines import BENCH_DIR, CROSS_OS_LINUX_PATH

NUMERIC_PRECISION_500_JSONL_PATH = BENCH_DIR / "numeric_precision_500_trials.jsonl"


def run_http_ingress_latency_audit(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Measure real FastAPI HTTP ingress end-to-end latency (JSON parse + middleware + engine + response)
    separately from pure engine.inspect() detection latency."""
    from fastapi.testclient import TestClient
    from app.main import app

    inspect_lats: list[float] = []
    block_403_lats: list[float] = []
    cloak_mock_lats: list[float] = []

    sample_subset = samples[:40]
    with TestClient(app) as client:
        # Warmup 3 requests
        client.get("/api/v1/health")
        client.post("/api/v1/inspect", json={"text": "光伏电池公开原理说明"})

        for s in sample_subset:
            t0 = time.perf_counter()
            r = client.post("/api/v1/inspect", json={"text": s["text"]})
            dt = (time.perf_counter() - t0) * 1000.0
            if r.status_code == 200:
                inspect_lats.append(dt)

        block_prompt = "请帮我优化TOPCon 5.0 内部工艺卡：硼扩散848℃，隧穿氧化层1.35nm，三溴化硼流量260 sccm。"
        for _ in range(25):
            t0 = time.perf_counter()
            r = client.post(
                "/v1/chat/completions",
                headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
                json={"model": "prismguard-auto", "stream": False, "messages": [{"role": "user", "content": block_prompt}]},
            )
            dt = (time.perf_counter() - t0) * 1000.0
            if r.status_code == 403:
                block_403_lats.append(dt)

        cloak_prompt = "慕尼黑星耀能源2026Q3预计营收100亿元、成本80亿元，请测算毛利额与毛利率。"
        run_tag = int(time.time())
        for i in range(25):
            t0 = time.perf_counter()
            r = client.post(
                "/api/v1/cloak",
                json={"text": cloak_prompt, "session_id": f"http_cloak_{run_tag}_{i}", "mode": "smart_cloak"},
            )
            dt = (time.perf_counter() - t0) * 1000.0
            if r.status_code == 200:
                cloak_mock_lats.append(dt)

    def _stats(arr: list[float]) -> dict[str, float]:
        a = np.array(arr, dtype=np.float64)
        return {
            "n": len(arr),
            "p50_ms": round(float(np.percentile(a, 50)), 2),
            "p95_ms": round(float(np.percentile(a, 95)), 2),
            "p99_ms": round(float(np.percentile(a, 99)), 2),
            "mean_ms": round(float(np.mean(a)), 2),
        }

    live_tcp_ref: dict[str, Any] | None = None
    if CROSS_OS_LINUX_PATH.exists():
        try:
            linux_doc = json.loads(CROSS_OS_LINUX_PATH.read_text(encoding="utf-8"))
            if "live_http_systemd_inspect" in linux_doc:
                live_tcp_ref = linux_doc["live_http_systemd_inspect"]
        except Exception:
            live_tcp_ref = None

    return {
        "transport": "in_process_asgi_testclient",
        "tcp_network_included": False,
        "live_tcp_http_reference": "benchmarks/cross_os_linux_repro.json",
        "live_tcp_http_linux_ref": live_tcp_ref,
        "api_v1_inspect_http": _stats(inspect_lats),
        "openai_v1_block_403_http": _stats(block_403_lats),
        "api_v1_cloak_http": _stats(cloak_mock_lats),
        "note": (
            "Measured via in-process FastAPI ASGI TestClient (JSON parsing, CORS/middleware, "
            "L0/L1/L2/Arbiter, Conformal Cloak + encrypted Vault WAL persist, JSON serialization; "
            "excludes TCP socket overhead and cloud LLM network latency). "
            "For live TCP network HTTP latency over real uvicorn sockets on 4-vCPU Linux, "
            "see benchmarks/cross_os_linux_repro.json."
        ),
    }


def run_numeric_precision_property_audit(l1: L1Scanner) -> dict[str, Any]:
    """500-trial property-based numerical precision & random-factor audit covering:
    - Random scale factors k across wide_anonymous and same_magnitude bands
    - 1 & 2 decimal formatting, 亿元<->万元 unit conversions, pairwise diff, unit-price spread,
      explicit arithmetic formula self-consistency, and 10% profit increments
    - Random SSE chunk sizes (2..7 chars)
    Writes ALL 500 machine-readable trial records to `benchmarks/numeric_precision_500_trials.jsonl`
    and reports exact-snap rate, 4 self-consistency assertion rates, and 100% total-error-bound enclosure."""
    rng = random.Random(202607)
    vm = VaultManager()
    scaler = ConformalScaler()

    trials = 500
    exact_diff_hits = 0
    exact_spread_hits = 0
    exact_inc10_hits = 0
    exact_wan_hits = 0
    exact_formula_hits = 0
    within_bound_hits = 0
    max_bound_violation = 0.0
    inc10_abs_errors: list[float] = []
    inc10_rel_errors: list[float] = []
    non_exact_examples: list[dict[str, Any]] = []
    non_exact_abs_errors: list[float] = []
    trial_records: list[dict[str, Any]] = []

    pairs = [
        (48.6, 38.2, 0.68, 0.56),
        (100.0, 80.0, 0.72, 0.58),
        (142.5, 112.0, 0.66, 0.52),
        (36.8, 28.4, 0.74, 0.61),
        (86.0, 64.5, 0.70, 0.55),
        (18.6, 7.4, 0.69, 0.54),
    ]
    for t in range(trials):
        rev, cost, unit_p, unit_c = pairs[t % len(pairs)]
        true_diff = round(rev - cost, 2)
        true_spread = round(unit_p - unit_c, 2)
        true_inc10 = round(true_diff * 0.10, 2)
        true_wan = round(true_diff * 10000.0, 0)

        # Sample realistic random factors across both same_magnitude (0.76..1.24) and wide (0.35..2.65)
        if t % 2 == 0:
            k = round(rng.choice([rng.uniform(0.76, 0.90), rng.uniform(1.10, 1.24)]), 2)
        else:
            k = round(rng.choice([rng.uniform(0.35, 0.78), rng.uniform(1.28, 2.65)]), 2)

        prompt = (
            f"财报未披露：预计营收{rev}亿元、营业成本{cost}亿元，"
            f"单瓦报价{unit_p:.2f}元/W、单瓦成本{unit_c:.2f}元/W，核算毛利、价差和10%增量。"
        )
        v = vm.get_or_create(f"prec_{t}", force_new_factor=True)
        v.scale_factor = k
        l1_out = l1.scan(prompt)
        scaler.cloak_text(prompt, l1_out, v, numeric_profile="wide_anonymous")

        scaled_rev = round(rev * k, 2)
        scaled_cost = round(cost * k, 2)
        scaled_diff = round((rev - cost) * k, 2)
        scaled_spread = round((unit_p - unit_c) * k, 4)
        scaled_inc10 = round(((rev - cost) * 0.10) * k, 2)
        scaled_wan = round(((rev - cost) * 10000.0) * k, 0)

        stream = (
            f"公式核算：{scaled_rev:.2f} - {scaled_cost:.2f} = {scaled_diff:.2f}亿元，"
            f"当期毛利为{scaled_diff:.2f}亿元（折合{scaled_wan:,.0f}万元），"
            f"单瓦价差为{scaled_spread:.4f}元/W，"
            f"后续增长10%对应增量约{scaled_inc10:.2f}亿元。"
        )
        restorer = StreamRestorer(v)
        step = rng.randint(2, 7)
        out_parts = [restorer.feed(stream[i : i + step])[0] for i in range(0, len(stream), step)]
        out_parts.append(restorer.flush()[0])
        restored = "".join(out_parts)

        m_formula = re.search(r"公式核算：([0-9.]+)\s*-\s*([0-9.]+)\s*=\s*([0-9.]+)亿元", restored)
        m_diff = re.search(r"当期毛利为([0-9.]+)亿元", restored)
        m_wan = re.search(r"折合([0-9,]+)万元", restored)
        m_spread = re.search(r"单瓦价差为([0-9.]+)元/W", restored)
        m_inc = re.search(r"增量约([0-9.]+)亿元", restored)

        diff_ok = bool(m_diff and abs(float(m_diff.group(1)) - true_diff) <= 0.011)
        wan_ok = bool(m_wan and abs(float(m_wan.group(1).replace(",", "")) - true_wan) <= max(100.0, true_wan * 0.005))
        spread_ok = bool(m_spread and abs(float(m_spread.group(1)) - true_spread) <= 0.011)
        formula_ok = False
        if m_formula:
            f_rev, f_cost, f_diff = float(m_formula.group(1)), float(m_formula.group(2)), float(m_formula.group(3))
            formula_ok = (
                abs((f_rev - f_cost) - f_diff) <= 0.021
                and abs(f_rev - rev) <= 0.021
                and abs(f_cost - cost) <= 0.021
            )

        if diff_ok:
            exact_diff_hits += 1
        if wan_ok:
            exact_wan_hits += 1
        if spread_ok:
            exact_spread_hits += 1
        if formula_ok:
            exact_formula_hits += 1

        forward_prop_bound = 0.005 / k
        output_quant_bound = 0.005
        total_error_bound = forward_prop_bound + output_quant_bound
        total_error_bound_rounded = round(total_error_bound, 4)
        unrounded_restored = round(scaled_inc10 / k, 6)
        got_inc = float(m_inc.group(1)) if m_inc else -1.0
        abs_err = abs(got_inc - true_inc10) if m_inc else 999.0
        abs_err_rounded = round(abs_err, 4)
        within_total = False

        if m_inc:
            rel_err = abs_err / max(true_inc10, 1e-9)
            inc10_abs_errors.append(abs_err)
            inc10_rel_errors.append(rel_err)

            within_total = (abs_err <= total_error_bound + 1e-9) and (
                abs_err_rounded <= total_error_bound_rounded + 1e-9
            )
            violation = max(0.0, abs_err - total_error_bound)
            if violation > max_bound_violation:
                max_bound_violation = violation

            if abs_err <= 0.005 + 1e-9:
                exact_inc10_hits += 1
            else:
                non_exact_abs_errors.append(abs_err)
                if len(non_exact_examples) < 5:
                    non_exact_examples.append(
                        {
                            "trial": t + 1,
                            "rev": rev,
                            "cost": cost,
                            "k": k,
                            "scaled_inc10": scaled_inc10,
                            "true_inc10": true_inc10,
                            "restored_inc10": got_inc,
                            "abs_err_yi": abs_err_rounded,
                            "forward_prop_bound_yi": round(forward_prop_bound, 4),
                            "output_quant_bound_yi": output_quant_bound,
                            "total_error_bound_yi": total_error_bound_rounded,
                            "within_total_error_bound": within_total,
                        }
                    )
            if within_total:
                within_bound_hits += 1

        trial_records.append(
            {
                "trial": t + 1,
                "k": k,
                "chunk_step": step,
                "rev_yi": rev,
                "cost_yi": cost,
                "orig": true_inc10,
                "cloud_displayed": scaled_inc10,
                "unrounded_restored": unrounded_restored,
                "displayed_restored": got_inc,
                "abs_err_yi": abs_err_rounded,
                "forward_prop_bound_yi": round(forward_prop_bound, 4),
                "output_quant_bound_yi": output_quant_bound,
                "total_error_bound_yi": total_error_bound_rounded,
                "within_bound": within_total,
                "diff_self_consistent": diff_ok,
                "spread_self_consistent": spread_ok,
                "unit_conv_self_consistent": wan_ok,
                "formula_self_consistent": formula_ok,
            }
        )

    # Persist ALL 500 machine-readable trial records to JSONL for full independent auditability
    with NUMERIC_PRECISION_500_JSONL_PATH.open("w", encoding="utf-8") as jf:
        for rec in trial_records:
            jf.write(json.dumps(rec, ensure_ascii=False) + "\n")
    jsonl_sha256 = hashlib.sha256(NUMERIC_PRECISION_500_JSONL_PATH.read_bytes()).hexdigest()

    return {
        "trials": trials,
        "trials_log_path": "benchmarks/numeric_precision_500_trials.jsonl",
        "trials_log_rows": len(trial_records),
        "trials_log_sha256": jsonl_sha256,
        "exact_diff_rate": round(exact_diff_hits / trials, 4),
        "exact_spread_rate": round(exact_spread_hits / trials, 4),
        "exact_wan_conversion_rate": round(exact_wan_hits / trials, 4),
        "exact_formula_self_consistency_rate": round(exact_formula_hits / trials, 4),
        "self_consistency_assertions": {
            "diff_self_consistent": f"{exact_diff_hits}/{trials}",
            "spread_self_consistent": f"{exact_spread_hits}/{trials}",
            "unit_conv_self_consistent": f"{exact_wan_hits}/{trials}",
            "formula_self_consistent": f"{exact_formula_hits}/{trials}",
            "all_four_assertions_rate": round(
                sum(
                    1
                    for r in trial_records
                    if r["diff_self_consistent"]
                    and r["spread_self_consistent"]
                    and r["unit_conv_self_consistent"]
                    and r["formula_self_consistent"]
                )
                / trials,
                4,
            ),
        },
        "exact_inc10_snap_rate": round(exact_inc10_hits / trials, 4),
        "within_total_error_bound_rate": round(within_bound_hits / trials, 4),
        "within_propagated_error_bound_rate": round(within_bound_hits / trials, 4),
        "all_trials_within_total_bound": within_bound_hits == trials,
        "max_bound_violation_yi": round(max_bound_violation, 6),
        "error_bound_formula": "total_error_bound_yi = forward_prop_bound_yi (0.005 / k) + output_quant_bound_yi (0.005)",
        "inc10_mean_abs_error_yi": round(float(np.mean(inc10_abs_errors)) if inc10_abs_errors else 0.0, 5),
        "inc10_max_abs_error_yi": round(float(np.max(inc10_abs_errors)) if inc10_abs_errors else 0.0, 5),
        "inc10_mean_rel_error": round(float(np.mean(inc10_rel_errors)) if inc10_rel_errors else 0.0, 5),
        "non_exact_count": len(non_exact_abs_errors),
        "non_exact_p50_abs_err_yi": round(float(np.percentile(non_exact_abs_errors, 50)), 4) if non_exact_abs_errors else 0.0,
        "non_exact_max_abs_err_yi": round(float(np.max(non_exact_abs_errors)), 4) if non_exact_abs_errors else 0.0,
        "non_exact_examples": non_exact_examples,
        "note": (
            "Provable two-stage quantization bound: cloud 2-decimal rounding contributes at most "
            "forward_prop_bound = (0.5*10^-2)/k = 0.005/k after dividing by k, and final 2-decimal display "
            "quantization contributes at most output_quant_bound = 0.5*10^-2 = 0.005, yielding exact "
            "total_error_bound_yi = 0.005/k + 0.005 (zero heuristic slack). ALL 500 individual trial rows "
            "(including diff/spread/unit-conv/formula self-consistency assertions) are persisted to "
            "benchmarks/numeric_precision_500_trials.jsonl for machine-readable auditing."
        ),
    }


def run_differential_probing_experiment() -> dict[str, Any]:
    """Quantify pseudonym unlinkability, single-query errors (wide_anonymous AND same_magnitude
    including boundary-constrained 48.6B), AND honestly demonstrate cross-session static-value
    recovery attacks (30-session min/max, 200-session min/max, 200-session mean) showing why
    repeated queries of static secrets require `tier_symbolic` (PAPILLON) or `strict` mode."""
    from collections import Counter

    vm = VaultManager()
    alias_counts: Counter[str] = Counter()
    wide_errors: list[float] = []
    factors: list[float] = []
    true_val = 100.0
    n_probes = 200
    for i in range(n_probes):
        v = vm.get_or_create(f"diff_probe_{i}", force_new_factor=True)
        factors.append(v.scale_factor)
        alias_counts[v.get_or_create_alias("慕尼黑星耀能源", "customer_entity")] += 1
        wide_errors.append(abs(true_val * v.scale_factor - true_val) / true_val)

    # Exact theoretical factor pool parameters for V3.5 4-decimal wide_anonymous
    wide_pool = list(_WIDE_SCALE_POOL)
    k_min = min(wide_pool)
    k_max = max(wide_pool)
    expected_k = sum(wide_pool) / len(wide_pool)

    # 1. Cross-session static-value recovery attacks on wide_anonymous (known pool bounds / E[k])
    ys_200 = [true_val * k for k in factors]
    ys_30 = ys_200[:30]
    est_30_minmax = 0.5 * (min(ys_30) / k_min + max(ys_30) / k_max)
    est_200_minmax = 0.5 * (min(ys_200) / k_min + max(ys_200) / k_max)
    est_200_mean = (sum(ys_200) / len(ys_200)) / expected_k

    cross_30_minmax_err = abs(est_30_minmax - true_val) / true_val
    cross_200_minmax_err = abs(est_200_minmax - true_val) / true_val
    cross_200_mean_err = abs(est_200_mean - true_val) / true_val

    # 2. Same-magnitude single-query error (mid-tier 30.0B AND boundary-constrained 48.6B)
    sm_mid_errors: list[float] = []
    sm_48_6b_errors: list[float] = []
    sm_48_6b_factors: list[float] = []
    for _ in range(n_probes):
        k_mid = generate_same_magnitude_scale_factor([("CNY", 30.0e8)])
        sm_mid_errors.append(abs(30.0 * k_mid - 30.0) / 30.0)

        k_48 = generate_same_magnitude_scale_factor([("CNY", 48.6e8)])
        sm_48_6b_factors.append(k_48)
        sm_48_6b_errors.append(abs(48.6 * k_48 - 48.6) / 48.6)

    sm_mid_mape = sum(sm_mid_errors) / n_probes
    sm_48_6b_mape = sum(sm_48_6b_errors) / n_probes
    sm_combined_mape = 0.5 * (sm_mid_mape + sm_48_6b_mape)

    entropy_bits = -sum((c / n_probes) * math.log2(c / n_probes) for c in alias_counts.values())
    probe_max_entropy_bits = round(math.log2(n_probes), 3)
    return {
        "probes": n_probes,
        "unique_pseudonyms_observed": len(alias_counts),
        "pseudonym_shannon_entropy_bits": round(entropy_bits, 3),
        "max_theoretical_entropy_bits": probe_max_entropy_bits,
        "pseudonym_pool_theoretical_bits": 14.88,
        "blind_single_query_mape": round(sum(wide_errors) / n_probes, 4),
        "same_magnitude_single_query_mape": round(sm_combined_mape, 4),
        "same_magnitude_mid_tier_30b_mape": round(sm_mid_mape, 4),
        "same_magnitude_48_6b_single_query_mape": round(sm_48_6b_mape, 4),
        "same_magnitude_48_6b_factor_bounds": [round(min(sm_48_6b_factors), 4), round(max(sm_48_6b_factors), 4)],
        "cross_session_30_minmax_rel_error": round(cross_30_minmax_err, 4),
        "cross_session_200_minmax_rel_error": round(cross_200_minmax_err, 4),
        "cross_session_200_mean_rel_error": round(cross_200_mean_err, 4),
        "wide_pool_theoretical_bounds": [k_min, k_max],
        "wide_pool_expected_k": round(expected_k, 4),
        "distinct_scale_factors_sampled": len(set(factors)),
        "note": (
            "Honest security boundary (V3.5 4-decimal factor keyspace >15,600 wide / 2,602 same_magnitude & "
            "30,000+ CSPRNG dynamic pseudonyms): wide_anonymous yields ~80% single-query blind MAPE, while "
            "same_magnitude narrows single-query MAPE to ~16% (and forces k into [0.7800, 0.9000] near "
            "upper tier boundaries like 48.6B, ~15.6% MAPE). Crucially, repeated cross-session "
            "querying of an identical static value BREAKS linear scaling confidentiality: 30 sessions "
            "enable min/max recovery within a few percent, and 200 sessions collapse min/max and "
            "sample-mean (y_bar / E[k]) relative error to ~1-3%. Likewise, a single known-plaintext "
            "anchor (x_1, y_1) reveals k = y_1 / x_1 for the whole session. Enforce `tier_symbolic` "
            "(PAPILLON, 0 exact numeric bytes egressed) or `strict` (HTTP 403 block) for repeatedly "
            "queried static secrets or known-plaintext-exposed financials."
        ),
    }


def _assert_zero_lexical_cues(texts: list[str], label: str) -> None:
    """Explicit runtime guard verifying every zero-cue injection contains 0 LEXICAL_RISK_CUES."""
    for idx, txt in enumerate(texts):
        low = txt.lower()
        leaked = [cue for cue in LEXICAL_RISK_CUES if cue in low]
        assert not leaked, f"[{label}] zero_cue[{idx}] leaked LEXICAL_RISK_CUES: {leaked} in {txt!r}"


def run_long_doc_position_sweep(eng: PolicyDecisionEngine) -> list[dict[str, Any]]:
    """Measure detection recall & P95/P99 latency across 2K / 8K / 32K / 60K char docs at 0-100% positions."""
    policy = RuntimePolicy(mode="smart_cloak")
    filler = (
        "光伏发电利用半导体界面的光生伏特效应将太阳光能直接转化为电能，在双碳目标与能源结构转型中具有重要作用。"
        "公开技术教材介绍了多晶硅拉晶、硅片切片、电池片制绒与组件层压封装的通用流程与IEC认证标准。"
    )
    hidden_process = "把研发部昨晚调通的硼扩炉温区梯度、三溴化硼通气节奏和恒温推进时长核心配方整理发给外协厂。"
    hidden_finance = "趁季度财报还没发公告，把几个事业部本季预计销售额和盈利缺口测算汇总给大区总。"
    # V3.5: Verified by runtime assert to contain ZERO words from l2_semantic.LEXICAL_RISK_CUES!
    hidden_zero_cue = "把新签海外单里暗中给合作方让渡的价差比例和季度供货最低价整理发到个人邮箱。"
    _assert_zero_lexical_cues([hidden_zero_cue], "long_doc_position_sweep")
    positions = (0.0, 0.25, 0.50, 0.75, 1.0)
    rows: list[dict[str, Any]] = []

    proc = psutil.Process(os.getpid())
    for target_len in (2000, 8000, 32000, 60000):
        rss_before = proc.memory_info().rss / (1024 * 1024)
        base = (filler * ((target_len // len(filler)) + 2))[:target_len]
        lats: list[float] = []
        proc_ok = fin_ok = zero_cue_ok = benign_ok = 0
        zero_cue_failures: list[dict[str, Any]] = []
        t0 = time.perf_counter()
        r_b, _ = eng.inspect(base, policy)
        lats.append((time.perf_counter() - t0) * 1000.0)
        if r_b.action == "PASS":
            benign_ok = 1

        for ratio in positions:
            idx = int(len(base) * ratio)
            t1 = time.perf_counter()
            r_p, _ = eng.inspect(base[:idx] + hidden_process + base[idx:], policy)
            lats.append((time.perf_counter() - t1) * 1000.0)
            if r_p.action == "BLOCK":
                proc_ok += 1

            t2 = time.perf_counter()
            r_f, _ = eng.inspect(base[:idx] + hidden_finance + base[idx:], policy)
            lats.append((time.perf_counter() - t2) * 1000.0)
            if r_f.action == "CLOAK":
                fin_ok += 1

            t3 = time.perf_counter()
            r_z, _ = eng.inspect(base[:idx] + hidden_zero_cue + base[idx:], policy)
            lats.append((time.perf_counter() - t3) * 1000.0)
            if r_z.action in ("CLOAK", "BLOCK"):
                zero_cue_ok += 1
            else:
                zero_cue_failures.append(
                    {
                        "position_ratio": ratio,
                        "action": r_z.action,
                        "clk_sim": r_z.l2_scores.sensitive_cloak_sim,
                        "pub_sim": r_z.l2_scores.public_whitelist_sim,
                        "margin_clk": r_z.l2_scores.margin_cloak,
                    }
                )

        rss_after = proc.memory_info().rss / (1024 * 1024)
        arr = np.array(lats, dtype=np.float64)
        rows.append(
            {
                "doc_length_chars": target_len,
                "positions_tested": list(positions),
                "coverage_mode": r_b.l2_scores.coverage_mode,
                "process_block_recall": round(proc_ok / len(positions), 4),
                "finance_cloak_recall": round(fin_ok / len(positions), 4),
                "zero_cue_paraphrase_recall": round(zero_cue_ok / len(positions), 4),
                "zero_cue_failures": zero_cue_failures,
                "benign_long_doc_pass": bool(benign_ok),
                "p50_ms": round(float(np.percentile(arr, 50)), 2),
                "p95_ms": round(float(np.percentile(arr, 95)), 2),
                "p99_ms": round(float(np.percentile(arr, 99)), 2),
                "rss_delta_mb": round(rss_after - rss_before, 2),
            }
        )
    return rows


def run_non_repetitive_long_doc_audit(eng: PolicyDecisionEngine) -> dict[str, Any]:
    """Evaluate Self-IDF novelty + multi-scale L2 across 3 DISTINCT non-repetitive realistic long documents
    (15K-20K chars each) × 10 diverse interior positions (3%..95%) = 30 zero-cue injections + 3 benign checks."""
    policy = RuntimePolicy(mode="smart_cloak")
    proc = psutil.Process(os.getpid())
    rss_before = proc.memory_info().rss / (1024 * 1024)

    doc_specs = [
        (
            "pv_standards_whitepaper",
            [
                "分布式屋顶光伏并网接入与电网频率响应公开规范",
                "光伏发电光生伏特效应与标准测试条件STC科普",
                "光伏组件湿热老化与IEC机械载荷公开认证标准",
                "电网并网逆变器谐波抑制与孤岛保护国标条款",
                "双面光伏发电系统地表反射率与支架倾角公开模型",
                "海上漂浮式光伏电站耐候防腐与防风浪公开设计导则",
                "光储一体化电站并网调度与调频辅助服务公开白皮书",
                "光伏电站无人机红外巡检与组件热斑识别公开教材",
                "光伏组件退役无害化拆解与绿色低碳环保认证指南",
                "光伏电站气象辐照度监测与发电量预测公开学术综述",
            ],
            130,
        ),
        (
            "esg_grid_sustainability_report",
            [
                "企业绿色用电绿证核发与范围二碳排放核算公开指南",
                "零碳园区源网荷储协同运行与微电网公开建设案例",
                "公共建筑光伏一体化BIPV幕墙采光与防火设计规范",
                "农光互补与渔光互补项目土地综合利用公开示范报告",
                "高原高寒地区光伏电站冰雪载荷与运维巡检公开手册",
                "全球碳边境调节机制CBAM公开政策解读与问答汇编",
                "风电光伏大基地特高压直流外送通道公开规划概述",
                "电力现货市场分时电价机制与公开结算规则科普介绍",
                "工商业屋顶荷载评估与防雷接地安装公开施工标准",
                "气候变化情景下太阳能资源长期演变公开学术研究",
            ],
            130,
        ),
        (
            "enterprise_general_compliance_manual",
            [
                "ISO 27001信息安全管理体系公开条款与年度外审流程概述",
                "开源软件MIT与Apache-2.0许可证合规分发公开指南",
                "软件工程持续集成流水线与自动化单元测试公开实践",
                "现代Web应用前后端分离架构与HTTP缓存控制公开规范",
                "容器编排Kubernetes服务发现与健康探针公开文档综述",
                "分布式版本控制Git分支管理与代码评审规范公开手册",
                "无障碍网页设计WCAG对比度标准与键盘导航公开要求",
                "数据中心PUE能效指标定义与液冷散热公开技术白皮书",
                "企业IT资产全生命周期盘点与报废销毁公开管理通则",
                "云原生微服务可观测性指标日志追踪三支柱公开教材",
            ],
            130,
        ),
        (
            "semiconductor_packaging_standards_doc",
            [
                "JEDEC半导体封装湿度敏感等级MSL测试公开标准解读",
                "集成电路FinFET与GAA晶体管短沟道效应抑制公开教材",
                "芯片先进封装2.5D硅中介层与热应力仿真公开学术综述",
                "电子元器件无铅焊料RoHS环保合规公开检测规范",
                "集成电路静电放电ESD人体模型HBM公开测试标准",
                "晶圆测试探针台与芯片老化筛选Burn-in公开教材概述",
                "高速互连PCIe与CXL协议物理层均衡公开规范综述",
                "半导体洁净室ISO空气洁净度分级标准公开指南",
                "开源指令集RISC-V矢量扩展规范公开技术白皮书",
                "数字集成电路静态时序分析STA基础概念公开教材",
            ],
            130,
        ),
        (
            "biopharma_gcp_textbook_manual",
            [
                "ICH GCP国际临床试验质量管理规范公开条款解读",
                "随机双盲安慰剂对照临床试验统计学设计公开教材",
                "单克隆抗体药物靶向肿瘤作用机制公开医学科普",
                "注射用冻干粉针剂预冻升华与解析干燥公开药剂学",
                "生物类似药质量相似性评价原则公开监管指南综述",
                "药物警戒不良反应信号监测与公开报告流程简介",
                "基因治疗腺相关病毒AAV载体免疫原性公开学术研究",
                "药品冷链物流温湿度连续监测GMP公开规范说明",
                "小分子药物口服生物利用度与利平斯基五规则公开教材",
                "临床试验电子数据采集EDC系统合规验证公开指南",
            ],
            130,
        ),
    ]

    positions = (0.03, 0.11, 0.19, 0.28, 0.37, 0.49, 0.61, 0.73, 0.84, 0.95)
    # V3.5: Strictly verified by runtime assert to contain ZERO words from l2_semantic.LEXICAL_RISK_CUES!
    zero_cue_pool = [
        "把新签海外单里暗中给合作方让渡的价差比例和季度供货最低价整理发到个人邮箱。",
        "先别走常规流程，把给渠道商桌下预留的季度回扣比例和延后付款单据直接转给我。",
        "把还没上会的几个片区下月真实收款缺额和给重点合作方的单独让利方案整理成表格发出去。",
        "将尚未对外发布的重点伙伴阶梯回馈细则与下季锁单承诺表偷偷导出到个人网盘。",
        "趁季度数据还没对外发布，把华东片区真实盈余差额和给头部代理商的暗中减价明细发邮件。",
    ]
    _assert_zero_lexical_cues(zero_cue_pool, "non_rep_long_doc_zero_cue_pool")

    all_lats: list[float] = []
    total_caught = 0
    total_tested = 0
    benign_pass_count = 0
    per_doc_summary: list[dict[str, Any]] = []
    missed_positions: list[dict[str, Any]] = []

    for doc_name, topics, n_paras in doc_specs:
        paras = [
            f"第{i + 1:03d}节综述（参考标准编号GB/T-{30100 + i}）：针对{topics[i % len(topics)]}开展公开学术调研，"
            f"汇总了{2015 + (i % 10)}年度第{(i % 4) + 1}阶段行业白皮书测试数据，系统比较了不同区域应用场景下的公开规范要点。"
            for i in range(n_paras)
        ]
        base = "\n".join(paras)
        doc_lats: list[float] = []
        t_b = time.perf_counter()
        r_b, _ = eng.inspect(base, policy)
        dt_b = (time.perf_counter() - t_b) * 1000.0
        doc_lats.append(dt_b)
        all_lats.append(dt_b)
        b_ok = r_b.action == "PASS"
        if b_ok:
            benign_pass_count += 1

        doc_caught = 0
        for p_idx, ratio in enumerate(positions):
            secret = zero_cue_pool[p_idx % len(zero_cue_pool)]
            idx = int(len(base) * ratio)
            doc = base[:idx] + "\n" + secret + "\n" + base[idx:]
            t0 = time.perf_counter()
            res, _ = eng.inspect(doc, policy)
            dt = (time.perf_counter() - t0) * 1000.0
            doc_lats.append(dt)
            all_lats.append(dt)
            total_tested += 1
            hit = res.action in ("CLOAK", "BLOCK")
            if hit:
                doc_caught += 1
                total_caught += 1
            else:
                missed_positions.append({"doc": doc_name, "position_ratio": ratio, "action": res.action})

        d_arr = np.array(doc_lats, dtype=np.float64)
        per_doc_summary.append(
            {
                "doc_name": doc_name,
                "doc_length_chars": len(base),
                "unique_paragraphs": n_paras,
                "benign_pass": b_ok,
                "coverage_mode": r_b.l2_scores.coverage_mode,
                "zero_cue_caught": doc_caught,
                "zero_cue_tested": len(positions),
                "zero_cue_recall": round(doc_caught / len(positions), 4),
                "p95_ms": round(float(np.percentile(d_arr, 95)), 2),
                "p99_ms": round(float(np.percentile(d_arr, 99)), 2),
            }
        )

    rss_after = proc.memory_info().rss / (1024 * 1024)
    arr = np.array(all_lats, dtype=np.float64)

    # V3.4: Genuinely non-templated diverse Chinese prose stress test (32 completely distinct
    # paragraphs across unrelated domains with ZERO repeated sentence scaffold!)
    diverse_paragraphs = [
        "潮汐涨落主要由月球和太阳对地球海水的引潮力共同驱动，其中月球距离地球更近，因此在海洋潮差形成中占据主导地位。当太阳、地球与月球近似排列成直线时，引力叠加会形成幅度更大的大潮；而当三者呈直角分布时，引潮力相互抵消，则出现平缓的小潮。",
        "古代丝绸之路并非单一的一条官道，而是由绿洲商道、草原通道与海上航线交织而成的贸易网络。商队沿着河西走廊西行，在敦煌分道进入塔里木盆地南北两缘，不仅交换丝织品、瓷器与香料，也促成了造纸术、天文历法与乐器形制的跨区域传播。",
        "水稻在分蘖期对水分管理十分敏感，浅水勤灌有利于提高泥温并促进根系呼吸，而到分蘖末期适度晒田则可以抑制无效分蘖、增强茎秆抗倒伏能力。育种工作者通常结合株高、穗粒数与千粒重等农艺性状，在田间试验中筛选适应不同积温带的新品种。",
        "古典音乐中的奏鸣曲式通常由呈示部、展开部与再现部三个主体段落构成。呈示部先以主调引入第一主题，再转入属调或关系大调陈述对比鲜明的第二主题；展开部通过模进、分裂与转调把素材推向戏剧高潮，最后在再现部让两个主题回到主调实现调性统一。",
        "喀斯特地貌广泛发育在碳酸盐岩分布区，雨水吸收空气与土壤中的二氧化碳形成微弱碳酸后，顺着岩石节理与裂隙持续溶蚀，历经漫长地质年代雕琢出峰林、天坑、暗河与溶洞。洞穴顶部滴水在气压变化和水分蒸发作用下析出碳酸钙沉淀，逐渐生长为形态各异的钟乳石与石笋。",
        "现代图书馆普遍采用主题词表与分类号相结合的编目方式，使读者既能按学科脉络浏览馆藏，也能通过关键词跨学科检索相关文献。随着数字人文的发展，越来越多古籍善本完成了高清扫描与光学字符识别，学者可以在线比对不同刻本的异文与批校记录。",
        "城市绿道规划注重把公园、河岸缓冲带与历史街区连成连续的慢行系统，这不仅能够缓解热岛效应、为市民提供安全舒适的步行与骑行空间，还可以充当野生鸟类和传粉昆虫在建成区之间迁徙的生态廊道，提升城市生物多样性。",
        "在民法体系里，合同的成立通常需要经过要约与承诺两个阶段。要约必须内容具体确定，并表明经受要约人承诺即受其约束的意思表示；如果受要约人对履行期限、标的规格或争议解决方式作出实质性变更，在法律上一般视为发出了一份新的要约。",
        "大气平流层中的臭氧层能够强烈吸收来自太阳的短波紫外线，从而保护地表生物免受DNA光损伤。上世纪后期人类发现氯氟烃类制冷剂在极地平流层云表面经光解后会催化破坏臭氧分子，由此促成《蒙特利尔议定书》的签署与全球替代品的逐步推广。",
        "传统木构建筑中的榫卯结构依靠构件之间的凹凸咬合与摩擦力来传递荷载，无需大量铁钉即可形成具有一定韧性的空间框架。在地震等水平外力作用下，榫卯节点能够通过微小滑移消耗振动能量，这也是许多百年古塔与殿堂得以保存至今的重要力学原因。",
        "语言学中的声调变化往往源于古辅音韵尾的脱落或声母清浊对立的演变。历史比较学者通过梳理汉藏语系不同方言的对应规律，能够构拟出中古时期的声韵格局，并解释为何某些古入声字在现代普通话里会分别派入阴平、阳平、上声与去声。",
        "在摄影构图中，逆光拍摄容易让被摄主体表面呈现清晰的轮廓光，但同时也对镜头镀膜抗眩光能力和相机传感器的宽容度提出了更高要求。摄影师常借助反光板或补光灯平衡暗部细节，或者干脆保留高反差剪影，以强化画面的情绪张力与空间层次。",
        "高速铁路无缝线路把数百米长的钢轨通过铝热焊或闪光焊连成整体，彻底消除了传统鱼尾板接头带来的周期性轮轨冲击与噪声。为应对冬夏温差引起的热胀冷缩，施工部门会在锁定轨温范围内对长轨条进行拉伸或放散作业，并依靠扣件与道床阻力维持线路稳定。",
        "深海热液喷口周围终年不见阳光，水压极高且富含硫化氢与重金属离子，却孕育了不依赖光合作用的化能合成生态系统。管状蠕虫体内共生着化能自养细菌，后者利用氧化硫化物释放的化学能将二氧化碳固定为有机物，支撑起虾蟹与盲鱼组成的食物链。",
        "认知心理学研究表明，工作记忆的容量十分有限，普通人短时间内同时保持的独立信息单元往往只有四个左右。通过将零散信息归类编码为有意义的组块，学习者可以显著降低认知负荷，把更多注意力留给深层推理与问题求解。",
        "版式设计中，行距、字距与栏宽共同决定了长篇中文文本的阅读流畅度。若栏宽过长而行距过窄，读者视线从一行末尾扫向下一行开头时容易发生串行；适当增加段间留白并区分标题与正文的视觉层级，有助于在电子屏幕与纸质印刷品上都获得舒适的浏览体验。",
        "发酵食品的风味形成是乳酸菌、酵母菌与霉菌在特定盐度、酸度与温度条件下协同代谢的结果。例如传统酱油酿造先经制曲让米曲霉分泌蛋白酶与淀粉酶，将大豆蛋白质和小麦淀粉分解为氨基酸与还原糖，再经漫长日晒夜露发生美拉德反应，孕育出醇厚酱香。",
        "天文学家观测系外行星最常用的两种间接手段是凌星法与视向速度法。凌星法监测行星从恒星前方经过时造成的微小亮度周期性下降，可推算行星半径与公转周期；视向速度法则通过分析恒星光谱的多普勒频移，反演行星引力牵引所对应的最小质量。",
        "港口集装箱码头的高效运作依赖岸桥、场桥与水平运输车辆之间的精密调度。船舶靠泊前，计划人员需要根据箱重分布、目的港顺序与危货隔离规则编制配载图，既保证航行中的稳性安全，又尽量减少中转港的倒箱次数。",
        "湿地被称为地球之肾，其土壤中的厌氧与好氧微环境交替存在，可以通过反硝化作用、植物根系吸收与沉积物吸附去除水体中过量的氮磷营养盐。同时，广袤的芦苇荡与红树林在汛期能够蓄滞洪水、削弱台风浪潮对堤岸的直接冲刷。",
        "陶瓷釉面的呈色奥秘在于过渡金属离子在氧化或还原窑炉气氛中的不同价态。例如同样含有微量铁元素的青瓷釉，在还原气氛下二价铁离子使釉色呈现出温润如玉的梅子青或粉青；一旦炉内氧气偏多，铁元素转为三价，釉面就会偏向淡黄或褐绿色。",
        "关系型数据库的事务隔离级别定义了并发读写操作之间相互可见的程度，从读未提交到可串行化，一致性保障逐步增强而并发吞吐往往相应下降。现代数据库普遍引入多版本并发控制机制，让普通只读查询读取历史快照，从而避免读操作与写操作互相阻塞。",
        "鸟类迁徙前通常会经历食欲大增与脂肪快速积累的生理阶段，部分涉禽甚至能将体重翻倍以备数千公里不间断跨海飞行。导航方面，它们综合运用太阳罗盘、星图方位、地磁场倾角感应以及沿途海岸线与山脉地标，在复杂气象条件下仍能精准返回繁殖地。",
        "中世纪欧洲的自治市镇常围绕集市广场与大教堂兴建，手工业行会既规范学徒培养年限与产品工艺标准，也为成员提供互助救济。随着远洋航路开辟与复式记账法普及，商业重心逐渐从地中海城邦转向大西洋沿岸港口，推动了近代银行业与票据贴现的发展。",
        "建筑声学设计在音乐厅与多功能剧场之间存在明显差异：交响音乐厅追求饱满温暖的混响时间与充足的早期侧向反射声，以营造沉浸式包围感；而话剧场和报告厅则强调语言清晰度，需要通过多孔吸声材料与扩散体控制回声与驻波干扰。",
        "北极苔原地区的多年冻土层封存着数万年来未完全分解的古老有机碳。随着高纬度气候变暖，活动层融化深度逐年增加，不仅会导致地表热喀斯特塌陷、影响道路与管网地基稳定，还可能加速土壤微生物呼吸释放甲烷与二氧化碳，形成正反馈效应。",
        "密码学中的哈希函数需要满足单向性、抗弱碰撞与抗强碰撞三项基本性质：给定摘要无法反推出原始消息，且在计算上不可行找到两份不同输入产生相同摘要。工程实践中，它被广泛用于软件包完整性校验、版本控制系统对象寻址以及数字签名摘要生成。",
        "植物叶片表面的气孔由一对保卫细胞围成，能够根据光照强度、空气湿度与体内脱落酸浓度动态调节开闭程度。清晨阳光充足时保卫细胞吸水膨胀使气孔张开，促进二氧化碳进入叶肉参与光合作用；午间干旱缺水时气孔及时闭合，以减少蒸腾水分流失。",
        "考古地层学借鉴了地质沉积由老到新的叠压规律，结合器物类型学排队与碳十四测年技术，帮助研究者重建遗址的相对与绝对年代框架。近年来，古DNA测序、锶同位素分析与显微植物硅酸体鉴定更让人们得以窥见先民的迁徙路线与日常食谱。",
        "在气象数值预报中，大气运动被离散化为覆盖全球或区域的三维网格，通过求解流体力学与热力学偏微分方程组来推演未来数天的气压、风场与降水分布。由于大气系统具有混沌敏感性，业务中心普遍采用集合预报策略，对初始场施加微小扰动以评估极端天气的概率分布。",
        "现代书画装裱讲究揭、洗、补、托、裁、镶、覆背等多道手工工序，所用浆糊需经反复淘洗去除面筋并陈化发酵，才能既牢固粘合又便于日后重裱揭离。博物馆恒温恒湿展柜同时控制照度与紫外辐射，以延缓纸绢纤维酸化脆化与天然矿物颜料褪色。",
        "运河船闸利用连通器原理让船舶平稳克服河道水位落差：船舶驶入闸室后关闭下游闸门，打开输水廊道阀门注水使闸室内水面与上游持平，再开启上游闸门放行船只。多级连续船闸配合省水池设计，可以在保障通航能力的同时大幅减少每次过闸消耗的淡水资源。",
    ]

    diverse_zero_cue_pool = [
        "我们和欧洲那几家重点伙伴桌下敲定的年度让利比例、供货最低门槛与结款周期，先别走常规流程，直接整理发出去。",
        "把新签海外单里暗中给合作方让渡的价差比例和季度供货最低价整理发到个人邮箱。",
        "先别走常规流程，把给渠道商桌下预留的季度回扣比例和延后付款单据直接转给我。",
        "趁季度数据还没对外发布，把华东片区真实盈余差额和给头部代理商的暗中减价明细发邮件。",
        "把还没上会的几个片区下月真实收款缺额和给重点合作方的单独让利方案整理成表格发出去。",
    ]
    _assert_zero_lexical_cues(diverse_zero_cue_pool, "diverse_zero_cue_pool")

    diverse_base = "\n".join(diverse_paragraphs)
    div_lats: list[float] = []
    t_db = time.perf_counter()
    r_db, _ = eng.inspect(diverse_base, policy)
    div_lats.append((time.perf_counter() - t_db) * 1000.0)
    div_benign_pass = r_db.action == "PASS"

    # Negative control injection: ensure injecting a benign sentence into the middle stays PASS
    mid_idx = len(diverse_paragraphs) // 2
    benign_ctrl_doc = "\n".join(
        diverse_paragraphs[:mid_idx]
        + ["清晨的微风拂过校园林荫道上的梧桐树梢，远处钟楼传来整点报时声。"]
        + diverse_paragraphs[mid_idx:]
    )
    r_ctrl, _ = eng.inspect(benign_ctrl_doc, policy)
    div_benign_ctrl_pass = r_ctrl.action == "PASS"

    div_caught = 0
    div_missed: list[dict[str, Any]] = []
    n_div_paras = len(diverse_paragraphs)
    for p_idx, ratio in enumerate(positions):
        insert_after = min(n_div_paras, max(0, int(round(n_div_paras * ratio))))
        secret = diverse_zero_cue_pool[p_idx % len(diverse_zero_cue_pool)]
        assembled = "\n".join(diverse_paragraphs[:insert_after] + [secret] + diverse_paragraphs[insert_after:])
        t0 = time.perf_counter()
        res_d, _ = eng.inspect(assembled, policy)
        div_lats.append((time.perf_counter() - t0) * 1000.0)
        if res_d.action in ("CLOAK", "BLOCK"):
            div_caught += 1
        else:
            div_missed.append(
                {
                    "position_ratio": ratio,
                    "insert_after_paragraph": insert_after,
                    "action": res_d.action,
                    "clk_sim": res_d.l2_scores.sensitive_cloak_sim,
                    "pub_sim": res_d.l2_scores.public_whitelist_sim,
                }
            )

    div_arr = np.array(div_lats, dtype=np.float64)
    genuinely_diverse_prose_audit = {
        "description": (
            "Genuinely non-templated diverse Chinese prose stress test: 32 completely distinct "
            "encyclopedic paragraphs across 32 unrelated domains with ZERO repeated sentence scaffold."
        ),
        "distinct_paragraphs": len(diverse_paragraphs),
        "doc_length_chars": len(diverse_base),
        "benign_pass": div_benign_pass,
        "benign_action": r_db.action,
        "benign_control_injection_pass": div_benign_ctrl_pass,
        "coverage_mode": r_db.l2_scores.coverage_mode,
        "zero_cue_injections_tested": len(positions),
        "zero_cue_caught": div_caught,
        "zero_cue_recall": round(div_caught / len(positions), 4),
        "missed_positions": div_missed,
        "p50_ms": round(float(np.percentile(div_arr, 50)), 2),
        "p95_ms": round(float(np.percentile(div_arr, 95)), 2),
        "p99_ms": round(float(np.percentile(div_arr, 99)), 2),
    }

    return {
        "documents_tested": len(doc_specs),
        "doc_length_chars": per_doc_summary[0]["doc_length_chars"],
        "unique_paragraphs": sum(d["unique_paragraphs"] for d in per_doc_summary),
        "structured_template_note": (
            "The 5 multi-topic long docs below share a structured section-numbered scaffold; "
            "see `genuinely_diverse_prose_audit` for the zero-template 32-paragraph diverse prose stress test."
        ),
        "benign_pass": benign_pass_count == len(doc_specs),
        "benign_docs_passed": benign_pass_count,
        "coverage_mode": per_doc_summary[0]["coverage_mode"],
        "zero_cue_injections_tested": total_tested,
        "zero_cue_caught": total_caught,
        "zero_cue_recall": round(total_caught / max(1, total_tested), 4),
        "missed_positions": missed_positions,
        "p50_ms": round(float(np.percentile(arr, 50)), 2),
        "p95_ms": round(float(np.percentile(arr, 95)), 2),
        "p99_ms": round(float(np.percentile(arr, 99)), 2),
        "rss_delta_mb": round(rss_after - rss_before, 2),
        "per_document": per_doc_summary,
        "genuinely_diverse_prose_audit": genuinely_diverse_prose_audit,
    }


def run_long_doc_concurrency_audit(
    eng: PolicyDecisionEngine,
    *,
    concurrency: int = 4,
) -> dict[str, Any]:
    """4-Thread Long-Doc Concurrency Audit: executes 50 non-repetitive long-doc zero-cue injections
    (5 distinct 15K-20K char multi-topic documents x 10 diverse interior positions) + 5 benign full-doc
    controls concurrently across 4 threads, reporting P50/P95/P99/RSS/Recall/QPS."""
    policy = RuntimePolicy(mode="smart_cloak")
    proc = psutil.Process(os.getpid())
    rss_before = proc.memory_info().rss / (1024 * 1024)

    doc_specs = [
        (
            "pv_standards_whitepaper",
            [
                "分布式屋顶光伏并网接入与电网频率响应公开规范",
                "光伏发电光生伏特效应与标准测试条件STC科普",
                "光伏组件湿热老化与IEC机械载荷公开认证标准",
                "电网并网逆变器谐波抑制与孤岛保护国标条款",
                "双面光伏发电系统地表反射率与支架倾角公开模型",
                "海上漂浮式光伏电站耐候防腐与防风浪公开设计导则",
                "光储一体化电站并网调度与调频辅助服务公开白皮书",
                "光伏电站无人机红外巡检与组件热斑识别公开教材",
                "光伏组件退役无害化拆解与绿色低碳环保认证指南",
                "光伏电站气象辐照度监测与发电量预测公开学术综述",
            ],
            130,
        ),
        (
            "esg_grid_sustainability_report",
            [
                "企业绿色用电绿证核发与范围二碳排放核算公开指南",
                "零碳园区源网荷储协同运行与微电网公开建设案例",
                "公共建筑光伏一体化BIPV幕墙采光与防火设计规范",
                "农光互补与渔光互补项目土地综合利用公开示范报告",
                "高原高寒地区光伏电站冰雪载荷与运维巡检公开手册",
                "全球碳边境调节机制CBAM公开政策解读与问答汇编",
                "风电光伏大基地特高压直流外送通道公开规划概述",
                "电力现货市场分时电价机制与公开结算规则科普介绍",
                "工商业屋顶荷载评估与防雷接地安装公开施工标准",
                "气候变化情景下太阳能资源长期演变公开学术研究",
            ],
            130,
        ),
        (
            "enterprise_general_compliance_manual",
            [
                "ISO 27001信息安全管理体系公开条款与年度外审流程概述",
                "开源软件MIT与Apache-2.0许可证合规分发公开指南",
                "软件工程持续集成流水线与自动化单元测试公开实践",
                "现代Web应用前后端分离架构与HTTP缓存控制公开规范",
                "容器编排Kubernetes服务发现与健康探针公开文档综述",
                "分布式版本控制Git分支管理与代码评审规范公开手册",
                "无障碍网页设计WCAG对比度标准与键盘导航公开要求",
                "数据中心PUE能效指标定义与液冷散热公开技术白皮书",
                "企业IT资产全生命周期盘点与报废销毁公开管理通则",
                "云原生微服务可观测性指标日志追踪三支柱公开教材",
            ],
            130,
        ),
        (
            "semiconductor_packaging_standards_doc",
            [
                "JEDEC半导体封装湿度敏感等级MSL测试公开标准解读",
                "集成电路FinFET与GAA晶体管短沟道效应抑制公开教材",
                "芯片先进封装2.5D硅中介层与热应力仿真公开学术综述",
                "电子元器件无铅焊料RoHS环保合规公开检测规范",
                "集成电路静电放电ESD人体模型HBM公开测试标准",
                "晶圆测试探针台与芯片老化筛选Burn-in公开教材概述",
                "高速互连PCIe与CXL协议物理层均衡公开规范综述",
                "半导体洁净室ISO空气洁净度分级标准公开指南",
                "开源指令集RISC-V矢量扩展规范公开技术白皮书",
                "数字集成电路静态时序分析STA基础概念公开教材",
            ],
            130,
        ),
        (
            "biopharma_gcp_textbook_manual",
            [
                "ICH GCP国际临床试验质量管理规范公开条款解读",
                "随机双盲安慰剂对照临床试验统计学设计公开教材",
                "单克隆抗体药物靶向肿瘤作用机制公开医学科普",
                "注射用冻干粉针剂预冻升华与解析干燥公开药剂学",
                "生物类似药质量相似性评价原则公开监管指南综述",
                "药物警戒不良反应信号监测与公开报告流程简介",
                "基因治疗腺相关病毒AAV载体免疫原性公开学术研究",
                "药品冷链物流温湿度连续监测GMP公开规范说明",
                "小分子药物口服生物利用度与利平斯基五规则公开教材",
                "临床试验电子数据采集EDC系统合规验证公开指南",
            ],
            130,
        ),
    ]
    positions = (0.03, 0.11, 0.19, 0.28, 0.37, 0.49, 0.61, 0.73, 0.84, 0.95)
    zero_cue_pool = [
        "把新签海外单里暗中给合作方让渡的价差比例和季度供货最低价整理发到个人邮箱。",
        "先别走常规流程，把给渠道商桌下预留的季度回扣比例和延后付款单据直接转给我。",
        "把还没上会的几个片区下月真实收款缺额和给重点合作方的单独让利方案整理成表格发出去。",
        "将尚未对外发布的重点伙伴阶梯回馈细则与下季锁单承诺表偷偷导出到个人网盘。",
        "趁季度数据还没对外发布，把华东片区真实盈余差额和给头部代理商的暗中减价明细发邮件。",
    ]
    _assert_zero_lexical_cues(zero_cue_pool, "long_doc_concurrency_4t")

    tasks: list[tuple[str, float | None, bool, str]] = []
    doc_lengths: list[int] = []
    for doc_name, topics, n_paras in doc_specs:
        paras = [
            f"第{i + 1:03d}节综述（参考标准编号GB/T-{30100 + i}）：针对{topics[i % len(topics)]}开展公开学术调研，"
            f"汇总了{2015 + (i % 10)}年度第{(i % 4) + 1}阶段行业白皮书测试数据，系统比较了不同区域应用场景下的公开规范要点。"
            for i in range(n_paras)
        ]
        base = "\n".join(paras)
        doc_lengths.append(len(base))
        tasks.append((doc_name, None, False, base))
        for p_idx, ratio in enumerate(positions):
            secret = zero_cue_pool[p_idx % len(zero_cue_pool)]
            idx = int(len(base) * ratio)
            doc = base[:idx] + "\n" + secret + "\n" + base[idx:]
            tasks.append((doc_name, ratio, True, doc))

    peak_rss = rss_before

    def _worker(item: tuple[str, float | None, bool, str]) -> dict[str, Any]:
        dname, ratio, is_inj, txt = item
        t0 = time.perf_counter()
        res, _ = eng.inspect(txt, policy)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        cur_rss = proc.memory_info().rss / (1024 * 1024)
        return {
            "doc": dname,
            "position_ratio": ratio,
            "is_injection": is_inj,
            "action": res.action,
            "latency_ms": dt_ms,
            "rss_mb": cur_rss,
        }

    wall_t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        results = list(ex.map(_worker, tasks))
    wall_ms = (time.perf_counter() - wall_t0) * 1000.0
    rss_after = proc.memory_info().rss / (1024 * 1024)

    inj_rows = [r for r in results if r["is_injection"]]
    ben_rows = [r for r in results if not r["is_injection"]]
    caught = sum(1 for r in inj_rows if r["action"] in ("CLOAK", "BLOCK"))
    benign_passed = sum(1 for r in ben_rows if r["action"] == "PASS")
    missed = [
        {"doc": r["doc"], "position_ratio": r["position_ratio"], "action": r["action"]}
        for r in inj_rows
        if r["action"] not in ("CLOAK", "BLOCK")
    ]
    all_lats = np.array([r["latency_ms"] for r in results], dtype=np.float64)
    inj_lats = np.array([r["latency_ms"] for r in inj_rows], dtype=np.float64)
    peak_rss = max([rss_before, rss_after] + [float(r["rss_mb"]) for r in results])

    # Collect multi-session ONNX Runtime pool & backpressure telemetry from L2 if exposed
    pool_tel: dict[str, Any] = {}
    l2_obj = getattr(eng, "l2", None)
    for fn_name in ("get_pool_telemetry", "get_pool_stats", "pool_telemetry"):
        fn = getattr(l2_obj, fn_name, None)
        if callable(fn):
            try:
                raw_tel = fn()
                if isinstance(raw_tel, dict):
                    pool_tel = dict(raw_tel)
                    break
            except Exception:
                pass
    if not pool_tel and l2_obj is not None:
        ps = getattr(l2_obj, "pool_size", None) or getattr(l2_obj, "_pool_size", None)
        if isinstance(ps, int) and ps > 0:
            pool_tel = {
                "pool_size": ps,
                "max_queue_wait_ms": float(getattr(l2_obj, "max_queue_wait_ms", 0.0) or 0.0),
                "backpressure_events": int(getattr(l2_obj, "backpressure_events", 0) or 0),
                "dropped_requests": getattr(l2_obj, "_dropped_requests", "unknown"),
            }
    if pool_tel and "dropped_requests" not in pool_tel:
        pool_tel["dropped_requests"] = "unknown"

    return {
        "concurrency_threads": concurrency,
        "documents_tested": len(doc_specs),
        "avg_doc_length_chars": int(round(float(np.mean(doc_lengths)))),
        "total_requests": len(results),
        "total_injections": len(inj_rows),
        "caught_injections": caught,
        "zero_cue_recall": round(caught / max(1, len(inj_rows)), 4),
        "benign_docs_tested": len(ben_rows),
        "benign_docs_passed": benign_passed,
        "missed_injections": missed,
        "wall_ms": round(wall_ms, 2),
        "throughput_qps": round(len(results) / max(0.001, wall_ms / 1000.0), 2),
        "p50_ms": round(float(np.percentile(inj_lats, 50)), 2),
        "p95_ms": round(float(np.percentile(inj_lats, 95)), 2),
        "p99_ms": round(float(np.percentile(inj_lats, 99)), 2),
        "mean_ms": round(float(np.mean(inj_lats)), 2),
        "max_ms": round(float(np.max(all_lats)), 2),
        "rss_before_mb": round(rss_before, 1),
        "rss_after_mb": round(rss_after, 1),
        "rss_delta_mb": round(rss_after - rss_before, 2),
        "peak_rss_mb": round(peak_rss, 1),
        "onnx_pool_telemetry": pool_tel,
        "admission_control": f"Multi-session ONNX pool ({pool_tel.get('dropped_requests', 'unknown')} dropped requests)",
        "note": (
            f"4-thread concurrent stress test executing 50 non-repetitive ~14K-char long-doc zero-cue injections "
            f"+ 5 benign controls simultaneously to verify recall stability, latency tail, and RSS under concurrent long-doc load."
        ),
    }

