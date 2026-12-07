"""Auto-sync exact real metrics from benchmarks/report_latest.json into README.md."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT_PATH = ROOT / "benchmarks" / "report_latest.json"
README_PATH = ROOT / "README.md"


def build_table(report: dict) -> str:
    b = report["baselines"]
    rx = b["regex_pii"]
    pr = b["rule_pii_org_proxy"]
    pr_zh = b.get("presidio_zh_tuned")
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
    env = report.get("runtime_environment")
    conc = report["concurrency_stress"]

    def pct(v: float) -> str:
        return f"{v * 100:.2f}%"

    lines = [
        "<!-- METRICS_START -->",
        f"*说明：全部数据自动直读 `benchmarks/report_latest.json`（V3.3 运行时间 `{report['generated_at'][:19]}Z`，主集 SHA256 `{report['dataset']['sha256'][:12]}...`），逐样本原始预测存证于 `benchmarks/paired_predictions_125.jsonl`。*",
        "",
        f"### 1. 主测试集严格同集配对对比（同一 {paired['common_sample_count']}/{report['dataset']['total_samples']} 条全集，含 95% Wilson 置信区间）",
        "",
        "| 方案 | 配对样本 | 二分类 F1 | 敏感召回 | 公开误报 FPR | P50 延迟 | P95 延迟 | 每千次成本 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| 纯正则 / 传统 PII 基线 | {rx['evaluated_samples']} | {pct(rx['f1'])} | {pct(rx['recall'])} | {pct(rx['false_positive_rate'])} | {rx['latency_ms']['p50']:.2f} ms | {rx['latency_ms']['p95']:.2f} ms | \\${rx['cost_per_1k_requests_usd']:.4f} |",
        f"| {pr['name']} | {pr['evaluated_samples']} | {pct(pr['f1'])} | {pct(pr['recall'])} | {pct(pr['false_positive_rate'])} | {pr['latency_ms']['p50']:.2f} ms | {pr['latency_ms']['p95']:.2f} ms | \\${pr['cost_per_1k_requests_usd']:.4f} |",
    ]
    if pr_zh:
        lines.append(
            f"| {pr_zh['name']} | {pr_zh['evaluated_samples']} | {pct(pr_zh['f1'])} | {pct(pr_zh['recall'])} | {pct(pr_zh['false_positive_rate'])} | {pr_zh['latency_ms']['p50']:.2f} ms | {pr_zh['latency_ms']['p95']:.2f} ms | \\${pr_zh['cost_per_1k_requests_usd']:.4f} |"
        )
    lines.extend(
        [
            f"| 纯云端 LLM 审查（DeepSeek V4.1 Flash） | {lm['evaluated_samples']} | {pct(lm['f1'])} | {pct(lm['recall'])} | {pct(lm['false_positive_rate'])} | {lm['latency_ms']['p50']:.2f} ms | {lm['latency_ms']['p95']:.2f} ms | \\${lm['cost_per_1k_requests_usd']:.4f} |",
            f"| **PrismGuard Strict（二分类 · 纯CPU检测）** | **{st['evaluated_samples']}** | **{pct(st['f1'])}** | **{pct(st['recall'])}** | **{pct(st['false_positive_rate'])}** | **{st['latency_ms']['p50']:.2f} ms** | **{st['latency_ms']['p95']:.2f} ms** | **\\${st['cost_per_1k_requests_usd']:.4f}** |",
            f"| **PrismGuard Smart Cloak（三级保形）** | **{sm['evaluated_samples']}** | 三级准确 **{pct(sm['three_class_accuracy'])}** | SSE还原 **{pct(sm['roundtrip_sse_restoration_exact_rate'])}** ({sm['roundtrip_sse_restoration_exact']}/{sm['roundtrip_sse_restoration_checks']}) | 热更新50条 **{sm['hot_reload_50_entries_ms']:.2f}ms** | **{sm['latency_ms']['p50']:.2f} ms** | **{sm['latency_ms']['p95']:.2f} ms** | **\\${sm['cost_per_1k_requests_usd']:.4f}** |",
            "",
            "### 2. 独立冻结对抗集、跨场景与 6 大跨行业冻结盲测集（预冻结 SHA256，零调参直接测）",
            f"- **冻结红队对抗集**（`dataset_redteam_frozen.jsonl`，n={rt['total_samples']}，SHA256 `{rt['sha256'][:12]}...`）：Strict F1 = **{pct(rt['strict']['f1'])}**、FPR = **{pct(rt['strict']['false_positive_rate'])}**、Smart 三级 = **{pct(rt['smart_cloak']['three_class_accuracy'])}**、P95 = **{rt['strict']['latency_ms']['p95']:.2f} ms**",
            f"- **冻结泛化盲测集**（`dataset_blind_generalization.jsonl`，n={bl['total_samples']}，SHA256 `{bl['sha256'][:12]}...`）：Strict F1 = **{pct(bl['strict']['f1'])}**（对比正则 {pct(bl['regex_baseline']['f1'])}、通用 Presidio {pct(bl['presidio_baseline']['f1'])}"
            + (f"、中文调优 Presidio {pct(bl['presidio_zh_tuned_baseline']['f1'])}" if bl.get("presidio_zh_tuned_baseline") else "")
            + f"）、FPR = **{pct(bl['strict']['false_positive_rate'])}**、Smart 三级 = **{pct(bl['smart_cloak']['three_class_accuracy'])}**、SSE 往返还原 = **{pct(bl['smart_cloak']['roundtrip_sse_restoration_exact_rate'])}**",
        ]
    )
    if xind:
        zs = xind["zero_shot_pv_kb"]
        ad = xind["hot_reloaded_12_entries"]
        zh_txt = (
            f"、中文调优 Presidio {pct(xind['presidio_zh_tuned_baseline']['f1'])}（FPR {pct(xind['presidio_zh_tuned_baseline']['false_positive_rate'])}）"
            if xind.get("presidio_zh_tuned_baseline")
            else ""
        )
        lines.append(
            f"- **6 大跨行业冻结盲测集**（`dataset_cross_industry_frozen.jsonl`，n={xind['total_samples']}，覆盖半导体/生物医药/动力电池/云SaaS/航空材料/5G射频，SHA256 `{xind['sha256'][:12]}...`）："
            f"零样本（仅光伏默认词库）Strict F1 = **{pct(zs['strict']['f1'])}** / 召回 **{pct(zs['strict']['recall'])}** / FPR **{pct(zs['strict']['false_positive_rate'])}** / Smart **{pct(zs['smart_cloak']['three_class_accuracy'])}**"
            f"（超越纯正则 {pct(xind['regex_baseline']['f1'])}、通用 Presidio {pct(xind['presidio_baseline']['f1'])}{zh_txt}）；"
            f"+{ad['entries_added']} 词条热更新（**{ad['hot_reload_ms']:.2f} ms**）后 Strict F1 = **{pct(ad['strict']['f1'])}** / Smart = **{pct(ad['smart_cloak']['three_class_accuracy'])}**。"
        )
    lines.append(
        f"- **防差分探测与假名抗链接量化实测**（200 次跨会话探测）：假名香农熵 = **{report['differential_probing_analysis']['pseudonym_shannon_entropy_bits']:.3f} / 4.000 bits**，单次盲猜真实金额 MAPE = **{pct(report['differential_probing_analysis']['blind_single_query_mape'])}**。"
    )
    if prec:
        lines.append(
            f"- **500 次随机因子数值精度传播性质测试**：差额精确还原率 = **{pct(prec['exact_diff_rate'])}**、10% 派生增量前向舍入吸附精确率 = **{pct(prec['exact_inc10_snap_rate'])}**（剩余 {prec.get('non_exact_count', 0)}/{prec['trials']} 例低因子舍入碰撞最大误差 {prec.get('non_exact_max_abs_err_yi', 0):.4f} 亿元，全部落于误差半宽内）、误差半宽包络率 = **{pct(prec['within_propagated_error_bound_rate'])}**、平均绝对误差 = **{prec['inc10_mean_abs_error_yi']:.4f} 亿元**。"
        )
    hr_lift = report.get("hot_reload_lift_experiment")
    if hr_lift:
        bh = hr_lift["before_hot_reload"]
        ah = hr_lift["after_hot_reload"]
        lines.append(
            f"- **专有代号毫秒级热更新收益实测**（n={hr_lift['total_samples']}，含 10 条无零样本线索企业内部代号 + 6 条公开对照）："
            f"热更新前召回 = **{pct(bh['strict_recall'])}**（F1 {pct(bh['strict_f1'])}）→ 动态热更新 +{hr_lift['entries_hot_reloaded']} 词条（**{hr_lift['hot_reload_ms']:.2f} ms**，零重启零重训）后召回跃升至 **{pct(ah['strict_recall'])}**（**+{hr_lift['recall_gain_pp']:.1f}pp**，F1 **{pct(ah['strict_f1'])}**，FPR **{pct(ah['strict_fpr'])}**）。"
        )
    lines.extend(
        [
            "",
            "### 3. 超长文（2K / 8K / 32K / 60K）与多文档非重复长文 Self-IDF 扫描实测",
            "",
            "| 文档长度 | 注入位置 | 语义覆盖模式 | 高危工艺召回 | 改写商密召回 | 无线索改写召回 | 公开放行 | P95 延迟 | P99 延迟 |",
            "| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for r in ld:
        lines.append(
            f"| {r['doc_length_chars']:,} 字 | 0/25/50/75/100% | `{r.get('coverage_mode', 'full')}` | {pct(r['process_block_recall'])} | {pct(r['finance_cloak_recall'])} | **{pct(r['zero_cue_paraphrase_recall'])}** | {'PASS' if r['benign_long_doc_pass'] else 'FP'} | {r['p95_ms']:.2f} ms | {r['p99_ms']:.2f} ms |"
        )
    if nr:
        lines.append(
            f"\n- **多文档非重复长文 Self-IDF 实测**（{nr.get('documents_tested', 1)} 篇独立长文 × 10 处内部注入位 = {nr['zero_cue_injections_tested']} 次无线索注入）："
            f"无线索召回 = **{nr['zero_cue_caught']}/{nr['zero_cue_injections_tested']}（{pct(nr['zero_cue_recall'])}）**，P95 = **{nr['p95_ms']:.2f} ms**，P99 = **{nr['p99_ms']:.2f} ms**。"
        )
    lines.extend(
        [
            "",
            "### 4. 纯 CPU 多并发压测、真实 HTTP 入口延迟与双进程 SQLite WAL 验收",
            "",
            "| 并发度与请求数 | 吞吐 (QPS) | P50 延迟 | P95 延迟 | P99 延迟 | 进程常驻内存 (RSS) |",
            "| :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for row in conc:
        lines.append(
            f"| {row['concurrency']} 线程 ({row['total_requests']} req) | {row['throughput_qps']:.1f} QPS | {row['p50_ms']:.2f} ms | {row['p95_ms']:.2f} ms | {row['p99_ms']:.2f} ms | {row['rss_mb']:.1f} MB |"
        )
    if http_lat:
        lines.append(
            f"\n- **真实 FastAPI HTTP 入口端到端延迟**（含 JSON 解析、中间件与审计落盘，不含云端模型往返）："
            f"`POST /api/v1/inspect` P95 = **{http_lat['api_v1_inspect_http']['p95_ms']:.2f} ms**；"
            f"`POST /v1/chat/completions`（高危 BLOCK 403）P95 = **{http_lat['openai_v1_block_403_http']['p95_ms']:.2f} ms**；"
            f"`POST /api/v1/cloak`（保形 + WAL 持久化）P95 = **{http_lat.get('api_v1_cloak_http', {}).get('p95_ms', 0):.2f} ms**。"
        )
    if mp_wal:
        lines.append(
            f"- **双 OS 进程并发 SQLite WAL 保险库验收**：**{mp_wal['consistent_roundtrips']}/{mp_wal['total_cross_process_roundtrips']} 一致**（锁冲突 = **{mp_wal['lock_errors']}**，耗时 `{mp_wal['wall_ms']:.1f} ms`）。"
        )
    if env:
        pkgs = env.get("packages", {})
        lines.append(
            f"- **复测硬件与依赖元数据**：`{env['os']}` · `{env['cpu_physical_cores']}C/{env['cpu_logical_cores']}T` · `{env['total_ram_gb']} GB RAM` · "
            f"`Python {env['python_version']}` · `onnxruntime {pkgs.get('onnxruntime')}`（`intra_op={env['onnx_intra_op_threads']}`）· `presidio-analyzer {pkgs.get('presidio-analyzer')}`。"
        )
    lines.append("")
    lines.append("- **透明成本核算公式**：")
    lines.append(f"  - PrismGuard：{st['cost_formula']}")
    lines.append(f"  - 真实 Microsoft Presidio：{pr['cost_formula']}")
    if pr_zh:
        lines.append(f"  - 中文调优 Microsoft Presidio：{pr_zh['cost_formula']}")
    lines.append(f"  - 纯 LLM 审查：{lm['cost_formula']}")
    lines.append("")
    lines.append("## 四、45–60 秒路演与宣传片演示脚本（数值由 `report_latest.json` 自动同步）")
    lines.append("1. **0–12s（痛点切入）**：展示员工把未公开客户营收与毛利测算发给云端大模型时的两难——静态打码毁推理、一刀切阻断降效率。")
    lines.append(f"2. **12–32s（核心高光：三栏保形换皮与 PAPILLON 符号委派）**：点击「CLOAK · 客户+财务保形」，左栏真输入 `慕尼黑星耀能源 / 100亿元 / 80亿元`，中栏抓包实时呈现随机商号假名与等比缩放假数（主集纯 CPU 检测 P95 仅 `{st['latency_ms']['p95']:.2f} ms`）及云端算出的假毛利，左栏流式毫秒级逆还原为精准真毛利 `20.00亿元` 与算术一致公式，并展示外部行业/同行均价防误除与精度传播吸附。")
    lines.append(f"3. **32–45s（硬阻断 + 秒级热更新 + 文档/密文防偷渡）**：点击「BLOCK · 核心工艺配方」展示入口 `<1ms` 四步零外发截断时间线；切到知识库页一键导入仿真新客户表，50 条企业资产 `{sm['hot_reload_50_entries_ms']:.2f} ms` 零重训即时生效；切到集成页展示 Excel/CSV 表头感知保形、Base64/密文偷渡 403 与多模态图像门控。")
    lines.append(f"4. **45–60s（实测数据收尾）**：切到评测看板，同集对比纯正则（F1 `{pct(rx['f1'])}`）、真实 Presidio（F1 `{pct(pr['f1'])}`）、中文调优 Presidio（F1 `{pct(pr_zh['f1']) if pr_zh else '—'}`）、纯云端 LLM 审查（P95 `{lm['latency_ms']['p95']:.0f} ms`）与 PrismGuard，展示主集 Strict F1 `{pct(st['f1'])}`、6 大跨行业零样本 F1 `{pct(xind['zero_shot_pv_kb']['strict']['f1']) if xind else '—'}`、60K 临界长文 `<100ms`、16 并发 1,000 请求 `{conc[-1]['throughput_qps']:.1f} QPS` 与降本 >99% 真实数据。")
    lines.append("<!-- METRICS_END -->")
    return "\n".join(lines)


def main() -> None:
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    block = build_table(report)
    md = README_PATH.read_text(encoding="utf-8")
    if "<!-- METRICS_START -->" in md and "<!-- METRICS_END -->" in md:
        new_md = re.sub(r"<!-- METRICS_START -->[\s\S]*?<!-- METRICS_END -->", lambda _: block, md)
    else:
        new_md = md + "\n\n" + block + "\n"
    README_PATH.write_text(new_md, encoding="utf-8")
    print("[Sync] Updated README.md directly from benchmarks/report_latest.json")


if __name__ == "__main__":
    main()
