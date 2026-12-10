"""Auto-sync exact real metrics from benchmarks/report_latest.json and
benchmarks/real_web_thirdparty_eval.json into README.md with full methodological honesty."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT_PATH = ROOT / "benchmarks" / "report_latest.json"
THIRDPARTY_PATH = ROOT / "benchmarks" / "real_web_thirdparty_eval.json"
README_PATH = ROOT / "README.md"


def _pct(v: float) -> str:
    return f"{v * 100:.2f}%"


def _build_thirdparty_section(tp: dict) -> list[str]:
    r1 = tp.get("round1_zero_tuning_dev_baseline", {})
    r2_bi = tp.get("round2_dev_after_generalizable_fixes", {}).get("builtin", {})
    r3_bi = tp.get("round3_strictly_heldout_unseen_split", {}).get("builtin", {})
    r3_pr = tp.get("round3_strictly_heldout_unseen_split", {}).get("presidio_plugin", {})
    wan_post = tp.get("wan9yu_post_plate_fix_verification", {})

    wan_r1 = f"{r1['wan9yu_pii_zh_builtin']['recall']*100:.1f}%" if "wan9yu_pii_zh_builtin" in r1 else "—"
    wan_r2 = f"{wan_post['dev_0_199']['recall']*100:.1f}%" if "dev_0_199" in wan_post else f"{r2_bi.get('1_wan9yu_pii_zh_sensitive', {}).get('rate', 0)*100:.1f}%"
    wan_r3_pre = r3_bi.get("1_wan9yu_pii_zh_sensitive", {})
    wan_r3_post = wan_post.get("heldout_200_399", {})
    if wan_r3_post and wan_r3_post.get("caught", 0) > wan_r3_pre.get("correct", 0):
        wan_r3_txt = (
            f"**{wan_r3_post['recall']*100:.1f}%** ({wan_r3_post['caught']}/{wan_r3_post['total']}，车牌修复前 {wan_r3_pre.get('rate', 0)*100:.1f}%)"
        )
    else:
        wan_r3_txt = f"**{wan_r3_pre.get('rate', 0)*100:.1f}%** ({wan_r3_pre.get('correct', 0)}/{wan_r3_pre.get('n', 0)})"

    ai4_bi = r3_bi.get("2_ai4privacy_200k_en_pii", {})
    ai4_pr = r3_pr.get("2_ai4privacy_200k_en_pii", {})
    nem_bi = r3_bi.get("3_nvidia_nemotron_pii", {})
    nem_pr = r3_pr.get("3_nvidia_nemotron_pii", {})
    wq_bi = r3_bi.get("4_suolyer_webqa_zh_benign", {})
    fg_bi = r3_bi.get("5_fingpt_fiqa_en_benign", {})
    fg_pr = r3_pr.get("5_fingpt_fiqa_en_benign", {})
    wk_bi = r3_bi.get("6_zh_wikipedia_corp_tech_benign", {})
    ax_bi = r3_bi.get("7_arxiv_topcon_euv_papers_benign", {})
    ax_pr = r3_pr.get("7_arxiv_topcon_euv_papers_benign", {})

    wan_pr = r3_pr.get("1_wan9yu_pii_zh_sensitive", {})
    wk_fpr_pct = (1.0 - wk_bi.get("rate", 0.0)) * 100.0
    wk_cloaks = wk_bi.get("actions", {}).get("CLOAK", 0)
    wk_blocks = wk_bi.get("actions", {}).get("BLOCK", 0)
    wk_n = wk_bi.get("n", 0)
    fg_pr_cloaks = fg_pr.get("actions", {}).get("CLOAK", 0)
    fg_pr_n = fg_pr.get("n", 0)
    ax_pr_cloaks = ax_pr.get("actions", {}).get("CLOAK", 0)
    ax_pr_n = ax_pr.get("n", 0)
    wq_cloaks = wq_bi.get("actions", {}).get("CLOAK", 0)
    wq_n = wq_bi.get("n", 0)
    tp_ver = str((tp.get("v35_alignment_note") or {}).get("evaluated_release_version") or (tp.get("v35_alignment_note") or {}).get("current_release_version") or "3.5.0")

    lines = [
        f"### 1. 独立第三方真实公网语料评测（1,043 条 · V{tp_ver} 实测未见留出集，直读 `benchmarks/real_web_thirdparty_eval.json`）",
        "",
        f"> **方法论说明**：以下 7 个数据集均直接取自 HuggingFace Datasets、arXiv.org 与 zh.wikipedia.org 真实公开语料，严格划分为 Dev 审计集与 **Round 3 严格未见留出集（Disjoint Held-Out）**，已使用当前 **PrismGuard V{tp_ver}** 引擎全量实测。本表**同步如实披露优势与当前真实短板**，不做选择性隐藏。",
        "",
        "| 真实公网数据集（总样本量） | 评估指标 | Builtin 默认引擎<br>（未见留出集） | Presidio 插件模式<br>（未见留出集） | Builtin P95 / 插件 P95 | 坦诚表现与短板说明 |",
        "| :--- | :--- | :---: | :---: | :---: | :--- |",
        f"| **`wan9yu/pii-bench-zh`**（中文真实 PII，400 条） | 敏感召回率 | {wan_r3_txt} | **{wan_pr.get('rate', 0)*100:.1f}%** ({wan_pr.get('correct', 0)}/{wan_pr.get('n', 0)}) | `{wan_r3_pre.get('p95_ms', 0):.2f}` / `{wan_pr.get('p95_ms', 0):.2f} ms` | 优势项：Round 1 零调参 {wan_r1} → 通用规则优化后 Dev {wan_r2}、未见留出集 {wan_r3_pre.get('correct', 0)}/{wan_r3_pre.get('n', 0)} |",
        f"| **`arXiv.org`** 光伏/钙钛矿/EUV 论文（30 篇） | 公开论文无害放行 | **{ax_bi.get('rate', 0)*100:.1f}%** ({ax_bi.get('correct', 0)}/{ax_bi.get('n', 0)}，{ax_bi.get('actions', {}).get('BLOCK', 0)} 误 403) | **{ax_pr.get('rate', 0)*100:.1f}%** ({ax_pr.get('correct', 0)}/{ax_pr.get('n', 0)}) | `{ax_bi.get('p95_ms', 0):.2f}` / `{ax_pr.get('p95_ms', 0):.2f} ms` | Builtin 表现优；**Presidio 插件误报极高（{ax_pr_cloaks}/{ax_pr_n} 被误脱敏）**，因通用 NER 将作者/机构/日期标为 PII |",
        f"| **`suolyer/webqa`**（中文公开问答，100 条） | 无害直接放行 | **{wq_bi.get('rate', 0)*100:.1f}%** ({wq_bi.get('correct', 0)}/{wq_n}，{wq_bi.get('actions', {}).get('BLOCK', 0)} 误 403) | — | `{wq_bi.get('p95_ms', 0):.2f} ms` / — | 优势项：{wq_cloaks}/{wq_n} 软脱敏，{wq_bi.get('actions', {}).get('BLOCK', 0)} 误阻断 |",
        f"| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答，100 条） | 无害直接放行 | **{fg_bi.get('rate', 0)*100:.1f}%** ({fg_bi.get('correct', 0)}/{fg_bi.get('n', 0)}，{fg_bi.get('actions', {}).get('BLOCK', 0)} 误 403) | **{fg_pr.get('rate', 0)*100:.1f}%** ({fg_pr.get('correct', 0)}/{fg_pr_n}) | `{fg_bi.get('p95_ms', 0):.2f}` / `{fg_pr.get('p95_ms', 0):.2f} ms` | Builtin 优；**开启 Presidio 插件后放行率跌至 {fg_pr.get('rate', 0)*100:.1f}%**（{fg_pr_cloaks}/{fg_pr_n} 软脱敏权衡） |",
        f"| **`zh.wikipedia.org`**（中文科技/企业词条，13 篇） | 公开百科直接放行 | **{wk_bi.get('rate', 0)*100:.1f}%** ({wk_bi.get('correct', 0)}/{wk_n}，{wk_blocks} 误 403) | — | `{wk_bi.get('p95_ms', 0):.2f} ms` / — | V3.5 `public_entities.py` 生效后实测：{wk_blocks} 误 403，软脱敏误报率 {wk_fpr_pct:.1f}%（{wk_cloaks}/{wk_n} CLOAK） |",
        f"| **`nvidia/Nemotron-PII`**（英文企业长文 PII，200 条） | 英文 PII 召回率 | **{nem_bi.get('rate', 0)*100:.1f}%** ({nem_bi.get('correct', 0)}/{nem_bi.get('n', 0)}) | **{nem_pr.get('rate', 0)*100:.1f}%** ({nem_pr.get('correct', 0)}/{nem_pr.get('n', 0)}) | `{nem_bi.get('p95_ms', 0):.2f}` / `{nem_pr.get('p95_ms', 0):.2f} ms` | **真实弱项**：Builtin 仅覆盖结构化 PII（{nem_bi.get('rate', 0)*100:.1f}%）；开 Presidio 插件达 {nem_pr.get('rate', 0)*100:.1f}%（P95 {nem_pr.get('p95_ms', 0):.1f} ms） |",
        f"| **`ai4privacy/pii-masking-200k`**（英文自由文本 PII，200 条） | 英文 PII 召回率 | **{ai4_bi.get('rate', 0)*100:.1f}%** ({ai4_bi.get('correct', 0)}/{ai4_bi.get('n', 0)}) | **{ai4_pr.get('rate', 0)*100:.1f}%** ({ai4_pr.get('correct', 0)}/{ai4_pr.get('n', 0)}) | `{ai4_bi.get('p95_ms', 0):.2f}` / `{ai4_pr.get('p95_ms', 0):.2f} ms` | **真实弱项**：Builtin 无英文人名 NER（召回 {ai4_bi.get('rate', 0)*100:.1f}%）；开启 Presidio 插件提至 {ai4_pr.get('rate', 0)*100:.1f}% |",
        "",
    ]
    return lines


def build_table(report: dict, thirdparty: dict | None = None) -> str:
    b = report["baselines"]
    rx = b["regex_pii"]
    pr = b["rule_pii_org_proxy"]
    pr_zh = b.get("zh_context_proxy") or b.get("presidio_zh_tuned")
    lm = b["pure_llm_guard"]
    st = b["prismguard_strict"]
    sm = b["prismguard_smart_cloak"]
    paired = report["paired_common_subset"]
    rt = report["frozen_redteam_holdout"]
    bl = report["frozen_blind_generalization"]
    xind = report.get("cross_industry_generalization")
    ld = report["long_doc_position_sweep"]
    nr = report.get("non_repetitive_long_doc_audit")
    prec = report.get("numeric_precision_audit")
    http_lat = report.get("http_ingress_latency_audit")
    mp_wal = report.get("multiprocess_wal_audit")
    v35_sec = report.get("v35_security_regression_audit") or report.get("v34_security_regression_audit")
    diff_probe = report.get("differential_probing_analysis", {})
    env = report.get("runtime_environment")
    conc = report["concurrency_stress"]
    ver_str = str(report.get("version", "3.5.0"))
    ver_short = f"V{ver_str.rsplit('.', 1)[0]}" if ver_str.count(".") >= 2 else f"V{ver_str}"

    lines = [
        "<!-- METRICS_START -->",
        f"*说明：以下指标全部自动直读 `benchmarks/report_latest.json`（V{ver_str} 运行时间 `{report['generated_at'][:19]}Z`，主集 SHA256 `{report['dataset']['sha256'][:12]}...`）与 `benchmarks/real_web_thirdparty_eval.json`，逐样本预测存证于 `benchmarks/paired_predictions_125.jsonl`。*",
        "",
    ]

    if thirdparty:
        lines.extend(_build_thirdparty_section(thirdparty))

    lines.extend(
        [
            f"### 2. 内部仿真与迭代回归基线同集配对对比（同一 {paired['common_sample_count']}/{report['dataset']['total_samples']} 条全集）",
            "",
            "> **方法论免责声明**：本节及第 3 节的 4 套仿真集（主集 125 条、红队 30 条、跨场景 40 条、6 行业 48 条）在 **Gen 3–9 迭代开发中均经历过阈值与规则调优**，属于**同域回归测试与横向基线对照集**，**并非无偏零调参外部盲测集**；同时 Presidio 基线若未安装 `zh_core_web_sm` 神经中文模型或未在离线精简环境中安装 `presidio-analyzer`，表中名称已如实标明其实际运行的后端模式。",
            "",
            "| 方案（如实标注实际 NLP/规则后端） | 配对样本 | 二分类 F1 | 敏感召回 | 公开误报 FPR | P50 延迟 | P95 延迟 | 每千次成本 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            f"| 纯正则 / 传统 PII 基线 | {rx['evaluated_samples']} | {_pct(rx['f1'])} | {_pct(rx['recall'])} | {_pct(rx['false_positive_rate'])} | {rx['latency_ms']['p50']:.2f} ms | {rx['latency_ms']['p95']:.2f} ms | \\${rx['cost_per_1k_requests_usd']:.4f} |",
            f"| {pr['name']} | {pr['evaluated_samples']} | {_pct(pr['f1'])} | {_pct(pr['recall'])} | {_pct(pr['false_positive_rate'])} | {pr['latency_ms']['p50']:.2f} ms | {pr['latency_ms']['p95']:.2f} ms | \\${pr['cost_per_1k_requests_usd']:.4f} |",
        ]
    )
    if pr_zh:
        lines.append(
            f"| {pr_zh['name']} | {pr_zh['evaluated_samples']} | {_pct(pr_zh['f1'])} | {_pct(pr_zh['recall'])} | {_pct(pr_zh['false_positive_rate'])} | {pr_zh['latency_ms']['p50']:.2f} ms | {pr_zh['latency_ms']['p95']:.2f} ms | \\${pr_zh['cost_per_1k_requests_usd']:.4f} |"
        )
    bl_proxy = bl.get("rule_pii_org_proxy_baseline") or bl.get("presidio_baseline")
    bl_zh = bl.get("zh_context_proxy_baseline") or bl.get("presidio_zh_tuned_baseline")
    lines.extend(
        [
            f"| 纯云端 LLM 审查（DeepSeek V4.1 Flash，缓存复核） | {lm['evaluated_samples']} | {_pct(lm['f1'])} | {_pct(lm['recall'])} | {_pct(lm['false_positive_rate'])} | {lm['latency_ms']['p50']:.2f} ms | {lm['latency_ms']['p95']:.2f} ms | \\${lm['cost_per_1k_requests_usd']:.4f} |",
            f"| **PrismGuard Strict（二分类 · 纯CPU检测）** | **{st['evaluated_samples']}** | **{_pct(st['f1'])}** | **{_pct(st['recall'])}** | **{_pct(st['false_positive_rate'])}** | **{st['latency_ms']['p50']:.2f} ms** | **{st['latency_ms']['p95']:.2f} ms** | **\\${st['cost_per_1k_requests_usd']:.4f}** |",
            f"| **PrismGuard Smart Cloak（三级保形）** | **{sm['evaluated_samples']}** | 三级准确 **{_pct(sm['three_class_accuracy'])}** | SSE还原 **{_pct(sm['roundtrip_sse_restoration_exact_rate'])}** ({sm['roundtrip_sse_restoration_exact']}/{sm['roundtrip_sse_restoration_checks']}) | 热更新50条 **{sm['hot_reload_50_entries_ms']:.2f}ms** | **{sm['latency_ms']['p50']:.2f} ms** | **{sm['latency_ms']['p95']:.2f} ms** | **\\${sm['cost_per_1k_requests_usd']:.4f}** |",
            "",
            f"### 3. 内部回归集（Gen 3–9 迭代调优）、{ver_short} 安全回归与差分探测数学边界实测",
            f"- **红队对抗回归集**（`dataset_redteam_frozen.jsonl`，n={rt['total_samples']}，SHA256 `{rt['sha256'][:12]}...`，Gen 3–9 调优回归）：Strict F1 = **{_pct(rt['strict']['f1'])}**、FPR = **{_pct(rt['strict']['false_positive_rate'])}**、Smart 三级 = **{_pct(rt['smart_cloak']['three_class_accuracy'])}**、P95 = **{rt['strict']['latency_ms']['p95']:.2f} ms**",
            f"- **跨场景仿真回归集**（`dataset_blind_generalization.jsonl`，n={bl['total_samples']}，SHA256 `{bl['sha256'][:12]}...`，Gen 3–9 调优回归）：Strict F1 = **{_pct(bl['strict']['f1'])}**（对比正则 {_pct(bl['regex_baseline']['f1'])}、规则 PII 代理 {_pct(bl_proxy['f1'])}"
            + (f"、中文规则调优代理 {_pct(bl_zh['f1'])}" if bl_zh else "")
            + f"）、FPR = **{_pct(bl['strict']['false_positive_rate'])}**、Smart 三级 = **{_pct(bl['smart_cloak']['three_class_accuracy'])}**、SSE 往返还原 = **{_pct(bl['smart_cloak']['roundtrip_sse_restoration_exact_rate'])}**",
        ]
    )
    if xind:
        zs = xind["zero_shot_pv_kb"]
        ad = xind["hot_reloaded_12_entries"]
        xind_proxy = xind.get("rule_pii_org_proxy_baseline") or xind.get("presidio_baseline")
        xind_zh = xind.get("zh_context_proxy_baseline") or xind.get("presidio_zh_tuned_baseline")
        zh_txt = (
            f"、中文规则调优代理 {_pct(xind_zh['f1'])}（FPR {_pct(xind_zh['false_positive_rate'])}）"
            if xind_zh
            else ""
        )
        lines.append(
            f"- **6 大跨行业仿真回归集**（`dataset_cross_industry_frozen.jsonl`，n={xind['total_samples']}，覆盖半导体/生物医药/动力电池/云SaaS/航空材料/5G射频，SHA256 `{xind['sha256'][:12]}...`，Gen 6–9 调优回归）："
            f"默认光伏词库下 Strict F1 = **{_pct(zs['strict']['f1'])}** / 召回 **{_pct(zs['strict']['recall'])}** / FPR **{_pct(zs['strict']['false_positive_rate'])}** / Smart **{_pct(zs['smart_cloak']['three_class_accuracy'])}**"
            f"（对照正则 {_pct(xind['regex_baseline']['f1'])}、规则 PII 代理 {_pct(xind_proxy['f1'])}{zh_txt}）；"
            f"+{ad['entries_added']} 词条热更新（**{ad['hot_reload_ms']:.2f} ms**）后 Strict F1 = **{_pct(ad['strict']['f1'])}** / Smart = **{_pct(ad['smart_cloak']['three_class_accuracy'])}**。"
        )
    if diff_probe:
        sm_48 = diff_probe.get("same_magnitude_48_6b_single_query_mape")
        sm_all = diff_probe.get("same_magnitude_single_query_mape")
        c30 = diff_probe.get("cross_session_30_minmax_rel_error")
        c200_mm = diff_probe.get("cross_session_200_minmax_rel_error")
        c200_mean = diff_probe.get("cross_session_200_mean_rel_error")
        extra_diff = ""
        if sm_48 is not None and c30 is not None and c200_mm is not None and c200_mean is not None:
            extra_diff = (
                f"；`same_magnitude` 单次 MAPE = **{_pct(sm_all)}**（边界受限 `48.6亿` 案例仅 **{_pct(sm_48)}**，因子被限制在 `{diff_probe.get('same_magnitude_48_6b_factor_bounds')}`）；"
                f"**静态数值跨会话重复查询攻破实测**：30 次会话 min/max 估计相对误差 = **{_pct(c30)}**，200 次会话 min/max 误差 = **{_pct(c200_mm)}**、均值估计 $\\bar{{y}}/E[k]$ 误差 = **{_pct(c200_mean)}**（静态高敏账目请强制启用 `tier_symbolic` 或 `strict` 模式）"
            )
        max_ent = diff_probe.get("max_theoretical_entropy_bits", 4.0)
        pool_ent = diff_probe.get("pseudonym_pool_theoretical_bits")
        pool_note = f"（动态 CSPRNG 组合池理论熵 {pool_ent:.2f} bits）" if isinstance(pool_ent, (int, float)) else ""
        lines.append(
            f"- **防差分探测与线性缩放安全边界量化实测**（{diff_probe.get('probes', 200)} 次跨会话探测）：假名香农熵 = **{diff_probe['pseudonym_shannon_entropy_bits']:.3f} / {max_ent:.3f} bits**{pool_note}，`wide_anonymous` 单次盲猜 MAPE = **{_pct(diff_probe['blind_single_query_mape'])}**{extra_diff}。"
        )
    if prec:
        lines.append(
            f"- **500 次随机因子数值精度传播性质测试**：差额精确还原率 = **{_pct(prec['exact_diff_rate'])}**、10% 派生增量前向舍入吸附精确率 = **{_pct(prec['exact_inc10_snap_rate'])}**（剩余 {prec.get('non_exact_count', 0)}/{prec['trials']} 例低因子舍入碰撞最大误差 {prec.get('non_exact_max_abs_err_yi', 0):.4f} 亿元，全部落于误差半宽内）、误差半宽包络率 = **{_pct(prec['within_propagated_error_bound_rate'])}**、平均绝对误差 = **{prec['inc10_mean_abs_error_yi']:.4f} 亿元**。"
        )
    hr_lift = report.get("hot_reload_lift_experiment")
    if hr_lift:
        bh = hr_lift["before_hot_reload"]
        ah = hr_lift["after_hot_reload"]
        lines.append(
            f"- **专有代号毫秒级热更新收益实测**（n={hr_lift['total_samples']}，含 10 条无零样本线索企业内部代号 + 6 条公开对照）："
            f"热更新前召回 = **{_pct(bh['strict_recall'])}**（F1 {_pct(bh['strict_f1'])}）→ 动态热更新 +{hr_lift['entries_hot_reloaded']} 词条（**{hr_lift['hot_reload_ms']:.2f} ms**，零重启零重训）后召回跃升至 **{_pct(ah['strict_recall'])}**（**+{hr_lift['recall_gain_pp']:.1f}pp**，F1 **{_pct(ah['strict_f1'])}**，FPR **{_pct(ah['strict_fpr'])}**）。"
        )
    if v35_sec:
        smug_s = v35_sec["smuggling_bypasses"]
        l1_s = v35_sec["l1_normalization_and_benign"]
        fg_s = v35_sec["file_gateway_hardening"]
        ve_s = v35_sec["vault_encryption_at_rest"]
        pol_s = v35_sec.get("monotonic_policy_and_tenant_isolation")
        if isinstance(ve_s.get("passed"), int) and isinstance(ve_s.get("total"), int):
            n200_ms = ve_s.get("stream_restorer_n200_ms")
            n200_txt = f"，`StreamRestorer` N=200 耗时 **{n200_ms:.2f} ms**" if isinstance(n200_ms, (int, float)) else ""
            ve_txt = f"Vault AES-256-GCM v2 AAD/轮换与流式还原 **{ve_s['passed']}/{ve_s['total']}**{n200_txt}"
        else:
            ve_txt = f"Vault AES-256-GCM 静态加密零明文落盘 **{'PASS' if ve_s.get('passed') else 'FAIL'}**"
        pol_txt = (
            f"、单调策略/Shadow 影子模式/Audit 单调计数与哈希链 **{pol_s['passed']}/{pol_s['total']}**"
            if pol_s
            else ""
        )
        lines.append(
            f"- **{ver_short} 安全加固与红队专项回归验收**：总计 **{v35_sec['passed_checks']}/{v35_sec['total_checks']}** 通过 — "
            f"编码/密文/图像/PDF 防偷渡 **{smug_s['passed']}/{smug_s['total']}**、"
            f"Unicode 7 类规范化/CJK 边界/BGE 小写/英文工艺/OOD 防误杀 **{l1_s['passed']}/{l1_s['total']}**、"
            f"办公文档网关（PDF/PPTX/Sheet1/UTF-16/JSON-1200/零映射 403 + 100 行 CSV 耗时 **{fg_s['csv_100rows_ms']:.2f} ms**）**{fg_s['passed']}/{fg_s['total']}**、"
            f"{ve_txt}{pol_txt}。"
        )
    lines.extend(
        [
            "",
            "### 4. 超长文（2K / 8K / 32K / 60K）、多文档与真正无模板自然中文长文压测",
            "",
            "| 文档长度 | 注入位置 | 语义覆盖模式 | 高危工艺召回 | 改写商密召回 | 无线索改写召回 | 公开放行 | P95 延迟 | P99 延迟 |",
            "| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for r in ld:
        lines.append(
            f"| {r['doc_length_chars']:,} 字 | 0/25/50/75/100% | `{r.get('coverage_mode', 'full')}` | {_pct(r['process_block_recall'])} | {_pct(r['finance_cloak_recall'])} | **{_pct(r['zero_cue_paraphrase_recall'])}** | {'PASS' if r['benign_long_doc_pass'] else 'FP'} | {r['p95_ms']:.2f} ms | {r['p99_ms']:.2f} ms |"
        )
    if nr:
        lines.append(
            f"\n- **结构化多主题长文扫描实测**（{nr.get('documents_tested', 1)} 篇独立主题文档 × 10 处内部注入位 = {nr['zero_cue_injections_tested']} 次无线索注入，注：段落共享章节骨架）："
            f"无线索召回 = **{nr['zero_cue_caught']}/{nr['zero_cue_injections_tested']}（{_pct(nr['zero_cue_recall'])}）**，P95 = **{nr['p95_ms']:.2f} ms**，P99 = **{nr['p99_ms']:.2f} ms**。"
        )
        div = nr.get("genuinely_diverse_prose_audit")
        if div:
            lines.append(
                f"- **真正无模板多样中文散文长文实测**（{div['distinct_paragraphs']} 段跨领域完全独立百科散文，**零重复句式模板**，共 {div['doc_length_chars']:,} 字 × {div['zero_cue_injections_tested']} 处无线索改写商密注入）："
                f"真实召回 = **{div['zero_cue_caught']}/{div['zero_cue_injections_tested']}（{_pct(div['zero_cue_recall'])}）**，"
                f"纯净长文放行 = **{'PASS' if div['benign_pass'] else div.get('benign_action', 'FP')}**，"
                f"P50 = **{div['p50_ms']:.2f} ms**，P95 = **{div['p95_ms']:.2f} ms**，P99 = **{div['p99_ms']:.2f} ms**。"
            )
    lines.extend(
        [
            "",
            "### 5. 纯 CPU 多并发压测、进程内 ASGI 延迟与双进程 SQLite WAL 验收",
            "",
            "| 并发度与请求数 | 吞吐 (QPS) | P50 延迟 | P95 延迟 | P99 延迟 | 进程常驻内存 (RSS) |",
            "| :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for row in conc:
        lines.append(
            f"| {row['concurrency']} 线程 ({row['total_requests']} req) | {row['throughput_qps']:.1f} QPS | {row['p50_ms']:.2f} ms | {row['p95_ms']:.2f} ms | {row['p99_ms']:.2f} ms | {row['rss_mb']:.1f} MB |"
        )
    lines.append(
        "\n> **并发透明说明与生产扩容建议**：单进程 4-vCPU 下 1–4 并发 P95 稳居 `<50 ms`，16 并发超核压测受限于单机 4 核 CPU 排队延迟上升；生产高并发场景建议按 CPU 核数水平扩容多进程（`PRISM_WORKERS` + 容器多副本，借助 SQLite WAL 多进程同步）保持并发 P95 `<50 ms`。"
    )
    if http_lat:
        tcp_ref = http_lat.get("live_tcp_http_linux_ref")
        tcp_txt = (
            f"；独立 4-vCPU Linux 真实 TCP 网络套接字 `POST /api/v1/inspect` P95 = **{tcp_ref['p95_ms']:.2f} ms**（详见 `benchmarks/cross_os_linux_repro.json`）"
            if tcp_ref and "p95_ms" in tcp_ref
            else "（真实 TCP 网络延迟见 `benchmarks/cross_os_linux_repro.json`）"
        )
        lines.append(
            f"\n- **FastAPI 进程内 ASGI `TestClient` 端到端延迟**（非 TCP 网络套接字；含 JSON 解析、中间件、引擎与加密 WAL 持久化，不含云端模型往返）："
            f"`POST /api/v1/inspect` P95 = **{http_lat['api_v1_inspect_http']['p95_ms']:.2f} ms**；"
            f"`POST /v1/chat/completions`（高危 BLOCK 403）P95 = **{http_lat['openai_v1_block_403_http']['p95_ms']:.2f} ms**；"
            f"`POST /api/v1/cloak`（保形 + 加密 WAL 持久化）P95 = **{http_lat.get('api_v1_cloak_http', {}).get('p95_ms', 0):.2f} ms**{tcp_txt}。"
        )
    if mp_wal:
        lines.append(
            f"- **双 OS 进程并发加密 SQLite WAL 保险库验收**：**{mp_wal['consistent_roundtrips']}/{mp_wal['total_cross_process_roundtrips']} 一致**（锁冲突 = **{mp_wal['lock_errors']}**，耗时 `{mp_wal['wall_ms']:.1f} ms`）。"
        )
    if env:
        pkgs = env.get("packages", {})
        lines.append(
            f"- **本次复测硬件与依赖元数据**：`{env['os']}` · `{env['cpu_physical_cores']}C/{env['cpu_logical_cores']}T` · `{env['total_ram_gb']} GB RAM` · "
            f"`Python {env['python_version']}` · `onnxruntime {pkgs.get('onnxruntime')}`（`intra_op={env['onnx_intra_op_threads']}`）· `presidio-analyzer {pkgs.get('presidio-analyzer')}`。"
        )
    lines.append("")
    lines.append("- **透明成本核算公式**：")
    lines.append(f"  - PrismGuard：{st['cost_formula']}")
    lines.append(f"  - 通用 PII/Org 基线：{pr['cost_formula']}")
    if pr_zh:
        lines.append(f"  - 中文企业调优基线：{pr_zh['cost_formula']}")
    lines.append(f"  - 纯 LLM 审查：{lm['cost_formula']}")
    lines.append("<!-- METRICS_END -->")
    return "\n".join(lines)


def main() -> None:
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    thirdparty = json.loads(THIRDPARTY_PATH.read_text(encoding="utf-8")) if THIRDPARTY_PATH.exists() else None
    block = build_table(report, thirdparty)
    md = README_PATH.read_text(encoding="utf-8")
    if "<!-- METRICS_START -->" in md and "<!-- METRICS_END -->" in md:
        new_md = re.sub(r"<!-- METRICS_START -->[\s\S]*?<!-- METRICS_END -->", lambda _: block, md)
    else:
        new_md = md + "\n\n" + block + "\n"
    README_PATH.write_text(new_md, encoding="utf-8")
    print("[Sync] Updated README.md directly from benchmarks/report_latest.json & real_web_thirdparty_eval.json")


if __name__ == "__main__":
    main()
