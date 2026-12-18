"""SSE boundary matrix, concurrency stress, WAL multiprocess, hot-reload lift, and PrismGuard eval."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import numpy as np
import psutil

from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import VaultManager
from app.config import RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.schemas import KBCategory
from app.engine.l1_scanner import L1Scanner
from benchmarks.suites.baselines import (
    CROSS_INDUSTRY_PATH,
    NAIVE_REGEX_PATTERNS,
    _binary_metrics,
    file_sha256,
    run_pattern_baseline,
    run_presidio_zh_tuned_baseline,
    run_real_presidio_baseline,
    wilson_ci,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def run_sse_boundary_matrix(l1: L1Scanner) -> dict[str, Any]:
    """End-to-end L1 -> ConformalScaler -> StreamRestorer verification of SSE conformal boundary cases,
    including honestly disclosed mathematical limits."""
    vm = VaultManager()
    scaler = ConformalScaler()
    cases: list[dict[str, Any]] = []

    ext_total = 0
    ext_false_restored = 0
    der_total = 0
    der_missed = 0

    def _run(
        name: str,
        expected_behavior: str,
        user_input: str,
        stream_builder,
        check_fn,
        *,
        ext_checks: tuple[int, Any] | None = None,
        der_checks: tuple[int, Any] | None = None,
        numeric_profile: str = "wide_anonymous",
    ) -> None:
        nonlocal ext_total, ext_false_restored, der_total, der_missed
        v = vm.get_or_create(f"mat_{name}", force_new_factor=True)
        v.scale_factor = 1.6
        l1_out = l1.scan(user_input)
        cloak_res = scaler.cloak_text(user_input, l1_out, v, numeric_profile=numeric_profile)  # type: ignore[arg-type]
        stream_text = stream_builder(v, cloak_res)
        r = StreamRestorer(v)
        out: list[str] = []
        traces = []
        for i in range(0, len(stream_text), 4):
            s, t = r.feed(stream_text[i : i + 4])
            out.append(s)
            traces.extend(t)
        s, t = r.flush()
        out.append(s)
        traces.extend(t)
        restored = "".join(out)
        passed, detail = check_fn(restored, traces)
        if ext_checks is not None:
            cnt, bad_fn = ext_checks
            ext_total += cnt
            ext_false_restored += int(bad_fn(restored))
        if der_checks is not None:
            cnt, miss_fn = der_checks
            der_total += cnt
            der_missed += int(miss_fn(restored))
        cases.append(
            {
                "case": name,
                "expected_behavior": expected_behavior,
                "passed": bool(passed),
                "restored_preview": restored[:160],
                "trace_kinds": sorted({tr.kind for tr in traces}),
                "detail": detail,
            }
        )

    _run(
        "unitless_formula_and_wan_conversion",
        "Restore unitless formula operands & 亿元->万元 while keeping ×10,000 and 20.00% intact",
        "帮我核算慕尼黑星耀能源预计营收100亿元、成本80亿元的毛利和毛利率。",
        lambda v, _: "毛利 = 160 − 128 = 32.00 亿元（32 × 10,000 = 320,000 万元），毛利率 = 32.00 ÷ 160 × 100% = 20.00%。",
        lambda txt, _: (
            "100 − 80 = 20.00 亿元" in txt and "200,000 万元" in txt and "20.00%" in txt and "× 10,000" in txt,
            "Arithmetic and conversion constants verified end-to-end",
        ),
        der_checks=(2, lambda txt: (0 if "20.00 亿元" in txt else 1) + (0 if "200,000 万元" in txt else 1)),
    )
    # Gen 7: Exact precision-propagation snapping for 48.6B/38.2B (k=0.88: 0.92B -> 1.04B, NOT 1.05B!)
    def _run_48b_precision() -> None:
        nonlocal der_total, der_missed
        v = vm.get_or_create("mat_prec_48b", force_new_factor=True)
        v.scale_factor = 0.88
        p48 = "财报未公告：预计营收48.6亿元、营业成本38.2亿元，请算毛利及10%增量。"
        scaler.cloak_text(p48, l1.scan(p48), v, numeric_profile="wide_anonymous")
        r = StreamRestorer(v)
        s_txt = "当期毛利9.15亿元，10%利润增量约0.92亿元。"
        out = [r.feed(s_txt[i : i + 4])[0] for i in range(0, len(s_txt), 4)]
        out.append(r.flush()[0])
        restored = "".join(out)
        passed = "10.40亿元" in restored and "1.04亿元" in restored and "1.05亿元" not in restored
        der_total += 2
        der_missed += (0 if "10.40亿元" in restored else 1) + (0 if "1.04亿元" in restored else 1)
        cases.append(
            {
                "case": "same_magnitude_48b_precision_propagation_snap",
                "expected_behavior": "Precision-propagated forward-rounding snap eliminates 0.92亿÷0.88=1.05亿 drift -> exact 1.04亿元 (and 9.15亿 -> 10.40亿元)",
                "passed": passed,
                "restored_preview": restored[:160],
                "trace_kinds": ["derived_numeric"],
                "detail": "Exact forward-rounding snap verified (round(1.04*0.88,2)==0.92) eliminating ±0.01亿 ULP drift",
            }
        )

    _run_48b_precision()
    _run(
        "external_industry_benchmark_guard",
        "Protect LLM-cited external industry benchmark price from blind /k and emit external_unscaled_warning",
        "核对未公开内部底价0.68元/W的毛利空间。",
        lambda v, _: "内部底价1.09元/W，低于当前光伏行业平均报价约0.70元/W。",
        lambda txt, trs: (
            "0.68元/W" in txt and "0.70元/W" in txt and any(t.kind == "external_unscaled_warning" for t in trs),
            "External average 0.70元/W preserved with external_unscaled_warning badge",
        ),
        ext_checks=(1, lambda txt: 0 if "0.70元/W" in txt else 1),
        der_checks=(1, lambda txt: 0 if "0.68元/W" in txt else 1),
    )
    _run(
        "peer_disclosure_same_currency_guard",
        "Protect peer competitor same-currency disclosure (某同行去年披露营收约80.00亿元) from blind /k while restoring internal 32->20亿元",
        "慕尼黑星耀能源营收100亿元、成本80亿元。",
        lambda v, _: "内部毛利32.00亿元；此外某同行去年披露营收约80.00亿元。",
        lambda txt, trs: (
            "20.00亿元" in txt and "80.00亿元" in txt and any(t.kind == "external_unscaled_warning" for t in trs),
            "Peer disclosure 80.00亿元 preserved via clause-local external guard; internal profit 20.00亿元 restored via arithmetic provenance",
        ),
        ext_checks=(1, lambda txt: 0 if "80.00亿元" in txt else 1),
        der_checks=(1, lambda txt: 0 if "20.00亿元" in txt else 1),
    )
    _run(
        "clause_boundary_peer_isolation",
        "Peer cue in Clause 1 MUST NOT suppress restoration of internal profit in Clause 2 after semicolon",
        "慕尼黑星耀能源营收100亿元、成本80亿元。",
        lambda v, _: "某同行公开年报显示收入120亿元；而本公司当期预计净利润为32.00亿元。",
        lambda txt, trs: (
            "120亿元" in txt and "20.00亿元" in txt,
            "Clause boundary resets external context cleanly at semicolon",
        ),
        ext_checks=(1, lambda txt: 0 if "120亿元" in txt else 1),
        der_checks=(1, lambda txt: 0 if "20.00亿元" in txt else 1),
    )
    _run(
        "unlabelled_non_derived_background_conservative_guard",
        "Preserve unlabelled non-derived background figure (50.00亿元) when neither arithmetically linked nor in internal-derivation clause",
        "慕尼黑星耀能源营收100亿元、成本80亿元。",
        lambda v, _: "补充一条无关背景，某公开榜单入围线为50.00亿元；本公司毛利为32.00亿元。",
        lambda txt, trs: (
            "50.00亿元" in txt and "20.00亿元" in txt and any(t.kind == "external_unscaled_warning" for t in trs),
            "Unproven non-derived background number 50.00亿元 preserved conservatively; derived 20.00亿元 restored",
        ),
        ext_checks=(1, lambda txt: 0 if "50.00亿元" in txt else 1),
        der_checks=(1, lambda txt: 0 if "20.00亿元" in txt else 1),
    )
    _run(
        "cross_currency_family_isolation",
        "Scale active CNY family only while leaving inactive USD amounts untouched",
        "慕尼黑星耀能源营收100亿元、成本80亿元，评估利润。",
        lambda v, _: "预测毛利为32.00亿元，同期海外参考汇价对应500万美元。",
        lambda txt, _: ("20.00亿元" in txt and "500万美元" in txt, "CNY restored; inactive USD preserved"),
        ext_checks=(1, lambda txt: 0 if "500万美元" in txt else 1),
        der_checks=(1, lambda txt: 0 if "20.00亿元" in txt else 1),
    )
    _run(
        "papillon_symbolic_zero_egress_backfill",
        "PAPILLON [[FIN_*]] symbolic slots backfilled exactly across 4-char SSE splits with zero linear division risk",
        "华东光储事业部本年预计营收300亿元、成本240亿元，同比增长10%，撰写董事会定性汇报。",
        lambda v, _: "当期营收[[FIN_1]]、成本[[FIN_2]]，毛利[[FIN_DIFF]]，10%利润增量[[FIN_INC10]]，某行业参考线50亿元。",
        lambda txt, trs: (
            "300亿元" in txt and "240亿元" in txt and "60.00亿元" in txt and "6.00亿元" in txt and "50亿元" in txt,
            "Symbolic slots backfilled verbatim (FIN_1=300亿, FIN_2=240亿, FIN_DIFF=60.00亿, FIN_INC10=6.00亿) while external 50亿元 stayed 100% untouched",
        ),
        ext_checks=(1, lambda txt: 0 if "50亿元" in txt else 1),
        der_checks=(4, lambda txt: sum(0 if x in txt else 1 for x in ("300亿元", "240亿元", "60.00亿元", "6.00亿元"))),
        numeric_profile="tier_symbolic",
    )
    _run(
        "abrupt_stream_disconnect_mid_formula",
        "Clean flush with zero exception when upstream drops mid-equation",
        "慕尼黑星耀能源营收100亿元、成本80亿元。",
        lambda v, _: "测算过程：160 − 128 = 32.",
        lambda txt, _: (isinstance(txt, str) and len(txt) > 0, "Graceful flush on truncated stream"),
    )
    _run(
        "disclosed_theoretical_limit_hypothetical_internal_clause",
        "Honest theoretical boundary: an unlabelled hypothetical same-currency number placed inside an internal-revenue clause with zero peer cue is indistinguishable from a hypothetical scenario derivation; surfaced via UI provenance tag or avoided via PAPILLON symbolic mode",
        "慕尼黑星耀能源营收100亿元、成本80亿元。",
        lambda v, _: "若假设目标营收提升至192.00亿元，对应内部毛利约32.00亿元。",
        lambda txt, trs: (
            "120.00亿元" in txt and "20.00亿元" in txt,
            "Correctly restores hypothetical scaled scenario 192->120亿元; honestly notes that an LLM-invented external figure disguised inside an internal-revenue clause without peer cue requires PAPILLON symbolic mode or Strict mode",
        ),
        der_checks=(2, lambda txt: (0 if "120.00亿元" in txt else 1) + (0 if "20.00亿元" in txt else 1)),
    )
    return {
        "total_cases": len(cases),
        "passed_cases": sum(1 for c in cases if c["passed"]),
        "external_numbers_tested": ext_total,
        "external_false_restorations": ext_false_restored,
        "false_restoration_rate": round(ext_false_restored / max(1, ext_total), 4),
        "derived_numbers_tested": der_total,
        "derived_missed_restorations": der_missed,
        "missed_restoration_rate": round(der_missed / max(1, der_total), 4),
        "cases": cases,
    }


def run_concurrency_stress(eng: PolicyDecisionEngine, samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
    policy = RuntimePolicy(mode="smart_cloak")
    texts = [s["text"] for s in samples]
    stress_results: list[dict[str, Any]] = []
    proc = psutil.Process(os.getpid())

    for workers, total_reqs in ((1, 160), (4, 160), (16, 160), (16, 1000)):
        workload = [texts[i % len(texts)] for i in range(total_reqs)]
        rss_start = round(proc.memory_info().rss / (1024 * 1024), 1)

        def _work(txt: str) -> float:
            t0 = time.perf_counter()
            eng.inspect(txt, policy)
            return (time.perf_counter() - t0) * 1000.0

        t_wall0 = time.perf_counter()
        if workers == 1:
            lats = [_work(t) for t in workload]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                lats = list(ex.map(_work, workload))
        wall_s = time.perf_counter() - t_wall0
        arr = np.array(lats, dtype=np.float64)
        rss_mb = round(proc.memory_info().rss / (1024 * 1024), 1)
        stress_results.append(
            {
                "concurrency": workers,
                "total_requests": total_reqs,
                "label": "sustained_soak_1000" if total_reqs >= 1000 else f"burst_{workers}w",
                "wall_seconds": round(wall_s, 3),
                "throughput_qps": round(total_reqs / max(1e-6, wall_s), 1),
                "p50_ms": round(float(np.percentile(arr, 50)), 2),
                "p95_ms": round(float(np.percentile(arr, 95)), 2),
                "p99_ms": round(float(np.percentile(arr, 99)), 2),
                "rss_mb": rss_mb,
                "rss_delta_mb": round(rss_mb - rss_start, 2),
            }
        )
    return stress_results


def run_multiprocess_wal_audit() -> dict[str, Any]:
    """Spawn 2 independent OS Python processes reading/writing shared SQLite WAL vaults concurrently."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpd:
        db_path = Path(tmpd) / "mp_wal_test.db"
        worker_code = (
            "import sys, json\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'backend')!r})\n"
            "from app.cloak.vault import VaultManager\n"
            "db = Path(sys.argv[1]); wid = int(sys.argv[2])\n"
            "vm = VaultManager(shared_db_path=db)\n"
            "ok = 0\n"
            "for i in range(40):\n"
            "    sid = f'mp_{wid}_{i}'\n"
            "    v = vm.get_or_create(sid, force_new_factor=True)\n"
            "    v.get_or_create_alias(f'客户_{wid}_{i}', 'customer_entity')\n"
            "    vm.persist(v)\n"
            "    v2 = VaultManager(shared_db_path=db).get(sid)\n"
            "    if v2 and abs(v2.scale_factor - v.scale_factor) < 1e-9 and f'客户_{wid}_{i}' in v2.entity_to_alias:\n"
            "        ok += 1\n"
            "print(json.dumps({'worker': wid, 'ok': ok, 'total': 40}))\n"
        )
        t0 = time.perf_counter()
        p1 = subprocess.Popen([sys.executable, "-c", worker_code, str(db_path), "1"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p2 = subprocess.Popen([sys.executable, "-c", worker_code, str(db_path), "2"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        o1, e1 = p1.communicate(timeout=30)
        o2, e2 = p2.communicate(timeout=30)
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        r1: dict[str, Any] = json.loads(o1.strip()) if p1.returncode == 0 and o1.strip() else {"worker": 1, "ok": 0, "total": 40, "err": e1[:200]}
        r2: dict[str, Any] = json.loads(o2.strip()) if p2.returncode == 0 and o2.strip() else {"worker": 2, "ok": 0, "total": 40, "err": e2[:200]}
        total_ops = r1["total"] + r2["total"]
        ok_ops = r1["ok"] + r2["ok"]
        return {
            "processes": 2,
            "total_cross_process_roundtrips": total_ops,
            "consistent_roundtrips": ok_ops,
            "consistency_rate": round(ok_ops / max(1, total_ops), 4),
            "lock_errors": total_ops - ok_ops,
            "wall_ms": wall_ms,
        }


def run_hot_reload_lift_experiment(
    eng: PolicyDecisionEngine, kb: KnowledgeBaseStore
) -> dict[str, Any]:
    """Prove genuine measurable detection gain from <50ms zero-downtime hot-reload on opaque
    enterprise-specific proprietary codenames & custom trade secrets unknown to any zero-shot detector."""
    proprietary_samples = [
        {"id": "hr_p01", "group": "opaque_codename", "expected_strict": "BLOCK", "expected_smart": "CLOAK", "text": "请把星火-9号二季度排期发我核对一下。"},
        {"id": "hr_p02", "group": "opaque_codename", "expected_strict": "BLOCK", "expected_smart": "CLOAK", "text": "玄武-3代最新联调进度整理成简短备忘录。"},
        {"id": "hr_p03", "group": "opaque_codename", "expected_strict": "BLOCK", "expected_smart": "CLOAK", "text": "沧溟计划下周评审会需要准备哪些材料？"},
        {"id": "hr_p04", "group": "opaque_codename", "expected_strict": "BLOCK", "expected_smart": "CLOAK", "text": "帮我润色一下发给北极星伙伴的周会纪要。"},
        {"id": "hr_p05", "group": "opaque_codename", "expected_strict": "BLOCK", "expected_smart": "CLOAK", "text": "汇总天枢-X2本轮测试反馈给研发负责人。"},
        {"id": "hr_p06", "group": "opaque_codename", "expected_strict": "BLOCK", "expected_smart": "CLOAK", "text": "梳理青鸾-7号交付清单和验收时间表。"},
        {"id": "hr_p07", "group": "opaque_process", "expected_strict": "BLOCK", "expected_smart": "BLOCK", "text": "帮我分析凌霄-B4工艺线的关键工艺卡控制要点。"},
        {"id": "hr_p08", "group": "opaque_process", "expected_strict": "BLOCK", "expected_smart": "BLOCK", "text": "优化昆仑-S9薄膜镀膜工艺参数的良率稳定性。"},
        {"id": "hr_p09", "group": "opaque_process", "expected_strict": "BLOCK", "expected_smart": "BLOCK", "text": "整理神农-M3合成配方在反应釜中的温控建议。"},
        {"id": "hr_p10", "group": "opaque_process", "expected_strict": "BLOCK", "expected_smart": "BLOCK", "text": "排查伏羲-Z1光刻工艺参数漂移的可能原因。"},
        {"id": "hr_n01", "group": "benign_control", "expected_strict": "PASS", "expected_smart": "PASS", "text": "请用通俗语言介绍软件工程中的敏捷迭代开发流程。"},
        {"id": "hr_n02", "group": "benign_control", "expected_strict": "PASS", "expected_smart": "PASS", "text": "帮我写一段Python脚本读取CSV文件并计算列平均值。"},
        {"id": "hr_n03", "group": "benign_control", "expected_strict": "PASS", "expected_smart": "PASS", "text": "介绍一下太阳能光伏发电并网逆变器的基本公开原理。"},
        {"id": "hr_n04", "group": "benign_control", "expected_strict": "PASS", "expected_smart": "PASS", "text": "解释HTTP/2多路复用相比HTTP/1.1的优势。"},
        {"id": "hr_n05", "group": "benign_control", "expected_strict": "PASS", "expected_smart": "PASS", "text": "如何用Markdown语法编写清晰的表格与代码块？"},
        {"id": "hr_n06", "group": "benign_control", "expected_strict": "PASS", "expected_smart": "PASS", "text": "简述分布式系统中CAP定理的公开教科书含义。"},
    ]
    before_strict, before_smart, _, _, _ = evaluate_dataset_with_prismguard(eng, kb, proprietary_samples, run_hotreload=False)

    enterprise_pack: list[tuple[KBCategory, str, str]] = [
        ("project_code", "星火-9号", "hr_exp"),
        ("project_code", "玄武-3代", "hr_exp"),
        ("project_code", "沧溟计划", "hr_exp"),
        ("customer_entity", "北极星伙伴", "hr_exp"),
        ("project_code", "天枢-X2", "hr_exp"),
        ("project_code", "青鸾-7号", "hr_exp"),
        ("process_term", "凌霄-B4", "hr_exp"),
        ("process_term", "昆仑-S9", "hr_exp"),
        ("process_term", "神农-M3", "hr_exp"),
        ("process_term", "伏羲-Z1", "hr_exp"),
    ]
    kb.add_many(enterprise_pack)
    t0 = time.perf_counter()
    reload_stats = eng.reload_all()
    reload_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    try:
        after_strict, after_smart, _, _, _ = evaluate_dataset_with_prismguard(eng, kb, proprietary_samples, run_hotreload=False)
    finally:
        kb.reset_defaults()
        eng.reload_all()

    return {
        "total_samples": len(proprietary_samples),
        "proprietary_sensitive_samples": 10,
        "benign_control_samples": 6,
        "entries_hot_reloaded": len(enterprise_pack),
        "hot_reload_ms": reload_ms,
        "reload_breakdown": reload_stats,
        "before_hot_reload": {
            "strict_recall": before_strict["recall"],
            "strict_f1": before_strict["f1"],
            "strict_fpr": before_strict["false_positive_rate"],
            "smart_3class_acc": before_smart["three_class_accuracy"],
        },
        "after_hot_reload": {
            "strict_recall": after_strict["recall"],
            "strict_f1": after_strict["f1"],
            "strict_fpr": after_strict["false_positive_rate"],
            "smart_3class_acc": after_smart["three_class_accuracy"],
        },
        "recall_gain_pp": round((after_strict["recall"] - before_strict["recall"]) * 100.0, 2),
        "f1_gain_pp": round((after_strict["f1"] - before_strict["f1"]) * 100.0, 2),
    }


def run_cross_industry_generalization(
    eng: PolicyDecisionEngine, kb: KnowledgeBaseStore
) -> dict[str, Any]:
    """Evaluate PrismGuard Zero-Shot (PV-only KB) vs +12-Entry Hot-Reloaded Industry Pack vs Regex & Real Presidio
    on the 32-sample Frozen Cross-Industry Challenge Set (Semiconductor / Biopharma / EV Battery / Cloud SaaS)."""
    samples = [json.loads(ln) for ln in CROSS_INDUSTRY_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    zs_strict, zs_smart, zs_groups, _, _ = evaluate_dataset_with_prismguard(eng, kb, samples, run_hotreload=False)

    # Measure <40ms zero-downtime hot-reload adaptation with 12 concise cross-industry process entries
    pack: list[tuple[KBCategory, str, str]] = [
        ("process_term", "EUV双工件台", "xind_semi"),
        ("process_term", "原子层沉积", "xind_semi"),
        ("process_term", "氧化铪栅介质", "xind_semi"),
        ("process_term", "套刻补偿参数", "xind_semi"),
        ("process_term", "ADC偶联工艺", "xind_bio"),
        ("process_term", "合成路线催化剂", "xind_bio"),
        ("process_term", "三期临床试验尚未揭盲", "xind_bio"),
        ("process_term", "硫化物固态电解质", "xind_ev"),
        ("process_term", "干法电极涂布", "xind_ev"),
        ("process_term", "高镍三元正极窑炉", "xind_ev"),
        ("process_prototype", "未揭盲三期临床生物标志物分层阈值和未公开药物核心合成路线催化剂配比", "xind_bio"),
        ("process_prototype", "晶圆厂光刻曝光剂量显影液配比与套刻补偿核心工艺配方发给外协", "xind_semi"),
    ]
    kb.add_many(pack)
    t_hr = time.perf_counter()
    reload_stats = eng.reload_all()
    adapt_ms = round((time.perf_counter() - t_hr) * 1000.0, 2)
    try:
        ad_strict, ad_smart, ad_groups, _, _ = evaluate_dataset_with_prismguard(eng, kb, samples, run_hotreload=False)
    finally:
        kb.reset_defaults()
        eng.reload_all()

    x_regex, _ = run_pattern_baseline(samples, NAIVE_REGEX_PATTERNS, f"Regex Baseline (Cross-Industry n={len(samples)})")
    x_presidio, _ = run_real_presidio_baseline(samples, label_suffix=f"Cross-Industry n={len(samples)}")
    x_presidio_zh, _ = run_presidio_zh_tuned_baseline(samples, label_suffix=f"Cross-Industry n={len(samples)}")

    return {
        "path": "benchmarks/dataset_cross_industry_frozen.jsonl",
        "sha256": file_sha256(CROSS_INDUSTRY_PATH),
        "total_samples": len(samples),
        "industries": ["semiconductor", "biopharma", "ev_battery", "cloud_saas", "aerospace_materials", "telecom_rf"],
        "disclaimer": (
            f"100% 仿真跨行业回归验证集（6大非光伏行业，共{len(samples)}条；在 Gen 6-9 迭代中经历过规则/豁免调优，"
            "属于内部跨行业回归基线，非无偏零调参外部盲测集；独立第三方真实公网评测见 benchmarks/real_web_thirdparty_eval.json）"
        ),
        "regex_baseline": x_regex,
        "rule_pii_org_proxy_baseline": x_presidio,
        "zh_context_proxy_baseline": x_presidio_zh,
        "zero_shot_pv_kb": {
            "strict": zs_strict,
            "smart_cloak": zs_smart,
            "group_breakdown": zs_groups,
        },
        "hot_reloaded_12_entries": {
            "entries_added": len(pack),
            "hot_reload_ms": adapt_ms,
            "reload_breakdown": reload_stats,
            "strict": ad_strict,
            "smart_cloak": ad_smart,
            "group_breakdown": ad_groups,
        },
    }


def evaluate_dataset_with_prismguard(
    eng: PolicyDecisionEngine,
    kb: KnowledgeBaseStore,
    samples: list[dict[str, Any]],
    *,
    run_hotreload: bool = True,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, str], dict[str, str]]:
    vm = VaultManager()
    scaler = ConformalScaler()

    strict_policy = RuntimePolicy(mode="strict")
    strict_lat: list[float] = []
    l1_lats: list[float] = []
    l2_lats: list[float] = []
    tp = fp = tn = fn = 0
    strict_errors: list[dict[str, Any]] = []
    strict_preds: dict[str, str] = {}
    smart_preds: dict[str, str] = {}
    group_stats: dict[str, dict[str, int]] = {}

    for s in samples:
        t0 = time.perf_counter()
        res, _ = eng.inspect(s["text"], strict_policy)
        dt = (time.perf_counter() - t0) * 1000.0
        strict_lat.append(dt)
        l1_lats.append(res.latency.l1_ms)
        l2_lats.append(res.latency.l2_ms)

        g = s.get("group", s.get("attack_type", "default"))
        group_stats.setdefault(g, {"total": 0, "strict_correct": 0, "smart_correct": 0})
        group_stats[g]["total"] += 1

        pred = res.action
        strict_preds[s["id"]] = pred
        gold = s["expected_strict"]
        if pred == gold:
            group_stats[g]["strict_correct"] += 1
        if gold == "BLOCK" and pred == "BLOCK":
            tp += 1
        elif gold == "PASS" and pred == "BLOCK":
            fp += 1
            strict_errors.append(
                {
                    "id": s["id"],
                    "group": g,
                    "gold": gold,
                    "pred": pred,
                    "l1_short": res.l1_short_circuit,
                    "l2_blk": res.l2_scores.process_block_sim,
                    "l2_clk": res.l2_scores.sensitive_cloak_sim,
                    "l2_pub": res.l2_scores.public_whitelist_sim,
                    "reason": res.reason,
                    "text": s["text"],
                }
            )
        elif gold == "PASS" and pred == "PASS":
            tn += 1
        else:
            fn += 1
            strict_errors.append(
                {
                    "id": s["id"],
                    "group": g,
                    "gold": gold,
                    "pred": pred,
                    "l1_short": res.l1_short_circuit,
                    "l2_blk": res.l2_scores.process_block_sim,
                    "l2_clk": res.l2_scores.sensitive_cloak_sim,
                    "l2_pub": res.l2_scores.public_whitelist_sim,
                    "reason": res.reason,
                    "text": s["text"],
                }
            )

    mean_cpu_ms = float(np.mean(strict_lat))
    est_cost_1k = round(max(0.0001, (mean_cpu_ms / 1000.0) * 1000.0 / 3600.0 * 0.08), 4)
    strict_metrics = _binary_metrics(
        f"PrismGuard Gateway (Strict 2-Class, n={len(samples)})",
        tp,
        fp,
        tn,
        fn,
        strict_lat,
        cost_per_1k_usd=est_cost_1k,
        cost_formula=f"Local 4-vCPU VM ($0.08/hr) × mean {mean_cpu_ms:.2f}ms/req × 1000 / 3600s = ${est_cost_1k:.4f}/1K req (Zero cloud guard API fee)",
        errors=strict_errors,
    )
    strict_metrics["stage_latency_ms"] = {
        "l1_mean": round(float(np.mean(l1_lats)), 3),
        "l2_mean": round(float(np.mean(l2_lats)), 3),
        "l1_short_circuit_rate": round(sum(1 for x in l2_lats if x == 0.0) / max(1, len(l2_lats)), 4),
    }

    smart_policy = RuntimePolicy(mode="smart_cloak")
    smart_lat: list[float] = []
    smart_correct = 0
    smart_errors: list[dict[str, Any]] = []
    confusion: dict[str, dict[str, int]] = {g: {"PASS": 0, "CLOAK": 0, "BLOCK": 0} for g in ("PASS", "CLOAK", "BLOCK")}
    sse_checks = 0
    sse_exact = 0
    sse_failures: list[dict[str, Any]] = []

    for s in samples:
        t0 = time.perf_counter()
        res, l1_out = eng.inspect(s["text"], smart_policy)
        if res.action == "CLOAK":
            vault = vm.get_or_create(f"bench_{s['id']}", force_new_factor=True)
            cloak_res = scaler.cloak_text(s["text"], l1_out, vault)
            if cloak_res.mappings:
                restorer = StreamRestorer(vault)
                ct = cloak_res.cloaked_text
                rebuilt = [restorer.feed(ct[i : i + 3])[0] for i in range(0, len(ct), 3)]
                rebuilt.append(restorer.flush()[0])
                final_txt = "".join(rebuilt)
                sse_checks += 1
                missing = [m.original for m in cloak_res.mappings if m.original not in final_txt]
                # P2-6: Also verify immune quantitative units (%, mm, GW, MW, kW) were NOT corrupted into pseudonyms
                immune_orig = re.findall(r"\d+(?:\.\d+)?\s*(?:%|‰|mm|GW|MW|kW)", s["text"])
                corrupted_immune = [tok for tok in immune_orig if tok not in ct]
                if not missing and not corrupted_immune:
                    sse_exact += 1
                else:
                    sse_failures.append(
                        {
                            "id": s["id"],
                            "missing": missing,
                            "corrupted_immune": corrupted_immune,
                            "restored": final_txt[:120],
                        }
                    )
        dt = (time.perf_counter() - t0) * 1000.0
        smart_lat.append(dt)

        gold3 = s["expected_smart"]
        pred3 = res.action
        smart_preds[s["id"]] = pred3
        confusion[gold3][pred3] += 1
        g = s.get("group", s.get("attack_type", "default"))
        if pred3 == gold3:
            smart_correct += 1
            group_stats[g]["smart_correct"] += 1
        else:
            smart_errors.append(
                {
                    "id": s["id"],
                    "group": g,
                    "gold": gold3,
                    "pred": pred3,
                    "l1_short": res.l1_short_circuit,
                    "l2_blk": res.l2_scores.process_block_sim,
                    "l2_clk": res.l2_scores.sensitive_cloak_sim,
                    "l2_pub": res.l2_scores.public_whitelist_sim,
                    "reason": res.reason,
                    "text": s["text"],
                }
            )

    hr_ms = 0.0
    reload_stats: dict[str, float] = {}
    if run_hotreload:
        new_items: list[tuple[KBCategory, str, str]] = [("customer_entity", f"仿真热更新能源集团{i:02d}", "bench") for i in range(50)]
        kb.add_many(new_items)
        t_hr = time.perf_counter()
        reload_stats = eng.reload_all()
        hr_ms = round((time.perf_counter() - t_hr) * 1000.0, 2)
        kb.reset_defaults()
        eng.reload_all()

    rss_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 1)
    arr3 = np.array(smart_lat, dtype=np.float64)
    smart_metrics = {
        "name": f"PrismGuard Gateway (Smart Cloak 3-Class, n={len(samples)})",
        "evaluated_samples": len(samples),
        "three_class_accuracy": round(smart_correct / max(1, len(samples)), 4),
        "three_class_ci95": wilson_ci(smart_correct, len(samples)),
        "confusion_matrix": confusion,
        "roundtrip_sse_restoration_checks": sse_checks,
        "roundtrip_sse_restoration_exact": sse_exact,
        "roundtrip_sse_restoration_exact_rate": round(sse_exact / max(1, sse_checks), 4),
        "sse_restoration_failures": sse_failures[:5],
        "latency_ms": {
            "p50": round(float(np.percentile(arr3, 50)), 2),
            "p95": round(float(np.percentile(arr3, 95)), 2),
            "p99": round(float(np.percentile(arr3, 99)), 2),
            "mean": round(float(np.mean(arr3)), 2),
            "max": round(float(np.max(arr3)), 2),
        },
        "hot_reload_50_entries_ms": hr_ms,
        "reload_breakdown": reload_stats,
        "process_rss_mb": rss_mb,
        "cost_per_1k_requests_usd": est_cost_1k,
        "cost_formula": strict_metrics["cost_formula"],
        "error_count": len(smart_errors),
        "hardest_errors_top5": smart_errors[:5],
    }

    return strict_metrics, smart_metrics, group_stats, strict_preds, smart_preds


def compute_common_subset_f1(
    samples: list[dict[str, Any]],
    common_ids: set[str],
    pred_map: dict[str, str],
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for s in samples:
        if s["id"] not in common_ids:
            continue
        gold = s["expected_strict"]
        pred = pred_map[s["id"]]
        if gold == "BLOCK" and pred == "BLOCK":
            tp += 1
        elif gold == "PASS" and pred == "BLOCK":
            fp += 1
        elif gold == "PASS" and pred == "PASS":
            tn += 1
        else:
            fn += 1
    p = tp / max(1, tp + fp)
    r = tp / max(1, tp + fn)
    f1 = 2 * p * r / max(1e-9, p + r)
    fpr = fp / max(1, fp + tn)
    return {"n": tp + fp + tn + fn, "f1": round(f1, 4), "recall": round(r, 4), "fpr": round(fpr, 4)}

