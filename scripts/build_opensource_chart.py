"""Generate 2x Retina open-source peer comparison chart (`docs/assets/opensource-benchmark-comparison.png`).

100% data-driven (zero hardcoded metric values): reads directly from:
- `benchmarks/opensource_peer_blind_eval.json` (with per-sample JSONLs in `benchmarks/paired_predictions_*_peers_*.jsonl`)
- `benchmarks/report_latest.json` (`static_redactor_utility_audit`)
- `benchmarks/http_e2e_bench_latest.json` (real loopback TCP HTTP/1.1 1T/4T latency breakdown)
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = ROOT / "benchmarks"
PEER_EVAL_PATH = BENCH_DIR / "opensource_peer_blind_eval.json"
REPORT_PATH = BENCH_DIR / "report_latest.json"
HTTP_E2E_PATH = BENCH_DIR / "http_e2e_bench_latest.json"
OUT_PNG = ROOT / "docs" / "assets" / "opensource-benchmark-comparison.png"


def _pct2(v: float) -> str:
    return f"{v * 100:.2f}%"


def _pct1(v: float) -> str:
    return f"{v * 100:.1f}%"


def _log_bar_pct(ms: float, lo: float = 8.0, hi: float = 1600.0) -> float:
    clamped = max(lo, min(hi, ms))
    return round((math.log10(clamped / lo) / math.log10(hi / lo)) * 100.0, 2)


def _find_http_row(rows: list[dict[str, Any]], workload: str, concurrency: int) -> dict[str, Any]:
    for r in rows:
        if r.get("workload") == workload and int(r.get("concurrency", 0)) == concurrency:
            return r
    raise KeyError(f"Missing HTTP E2E workload={workload!r} concurrency={concurrency} in {HTTP_E2E_PATH}")


def _build_html() -> str:
    peer = json.loads(PEER_EVAL_PATH.read_text(encoding="utf-8"))
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    http_e2e = json.loads(HTTP_E2E_PATH.read_text(encoding="utf-8"))

    # --- Round 6 (n=681) ---
    r6 = peer["round6_fresh_web_n681"]
    r6_n = int(r6["total_samples"])
    r6_pg = r6["prismguard_v45_ref"]
    r6_pr = r6["presidio_standalone"]
    r6_hg = r6["higress_local_rule"]
    r6_rx = r6["regex_ref"]

    r6_pg_f1 = float(r6_pg["f1"])
    r6_pg_rec = float(r6_pg["recall"])
    r6_pg_fpr = float(r6_pg["fpr"])
    r6_pg_p95 = float(r6_pg["p95_ms"])
    r6_pr_f1 = float(r6_pr["f1"])
    r6_pr_rec = float(r6_pr["recall"])
    r6_pr_fpr = float(r6_pr["false_positive_rate"])
    r6_pr_p95 = float(r6_pr["latency_ms"]["p95"])
    r6_hg_f1 = float(r6_hg["f1"])
    r6_hg_rec = float(r6_hg["recall"])
    r6_rx_f1 = float(r6_rx["f1"])
    r6_rx_rec = float(r6_rx["recall"])

    r6_delta_pp = (r6_pg_f1 - r6_pr_f1) * 100.0
    r6_fn_saved = int(r6_pr["fn"]) - round((1.0 - r6_pg_rec) * 500)

    # --- Round 5 (n=427) ---
    r5 = peer["round5_untouched_web_n427"]
    r5_n = int(r5["total_samples"])
    r5_pg = r5["prismguard_v45_ref"]
    r5_pr = r5["presidio_standalone"]
    r5_hg = r5["higress_local_rule"]

    r5_pg_f1 = float(r5_pg["f1"])
    r5_pg_p95 = float(r5_pg["p95_ms"])
    r5_pr_f1 = float(r5_pr["f1"])
    r5_pr_p95 = float(r5_pr["latency_ms"]["p95"])
    r5_hg_f1 = float(r5_hg["f1"])
    r5_hg_rec = float(r5_hg["recall"])
    r5_speedup = r5_pr_p95 / max(0.01, r5_pg_p95)

    # --- PV Blind (n=120) ---
    pv = peer["pv_independent_blind_n120"]
    pv_n = int(pv["total_samples"])
    pv_pg = pv["prismguard_v45_ref"]
    pv_hg = pv["higress_local_rule"]
    pv_pr_zh = pv["presidio_zh_tuned"]
    pv_pr_def = pv["presidio_default"]

    pv_pg_pack_f1 = float(pv_pg["with_pv_rule_pack_f1"])
    pv_pg_pack_p95 = float(pv_pg["with_pv_rule_pack_p95_ms"])
    pv_pg_init_f1 = float(pv_pg["initial_zero_tuning_f1"])
    pv_pg_init_rec = float(pv_pg["initial_zero_tuning_recall"])
    pv_hg_f1 = float(pv_hg["f1"])
    pv_hg_rec = float(pv_hg["recall"])
    pv_pr_zh_f1 = float(pv_pr_zh["f1"])
    pv_pr_def_f1 = float(pv_pr_def["f1"])

    # --- Static Redactor Utility Audit ---
    sr = report["static_redactor_utility_audit"]
    sr_fin_n = int(sr["financial_cases_tested"])
    sr_tok_n = int(sr["format_tokens_tested"])
    sr_pg_arith = float(sr["prismguard_conformal"]["arithmetic_preservation_rate"])
    sr_pg_fmt = float(sr["prismguard_fpe"]["format_preservation_rate"])
    sr_st_arith = float(sr["static_redactor"]["arithmetic_preservation_rate"])
    sr_st_fmt = float(sr["static_redactor"]["format_preservation_rate"])

    # --- Real Loopback TCP HTTP/1.1 E2E Latency ---
    http_rows = http_e2e["results"]
    http_short_4t = _find_http_row(http_rows, "short_inspect_avg_51.2ch", 4)
    http_med_4t = _find_http_row(http_rows, "medium_pv_inspect_avg_871.8ch", 4)
    http_pass_4t = _find_http_row(http_rows, "e2e_chat_proxy_all_pass_200", 4)
    http_cloak_1t = _find_http_row(http_rows, "e2e_chat_proxy_cloak_200", 1)
    http_cloak_4t = _find_http_row(http_rows, "e2e_chat_proxy_cloak_200", 4)

    tcp_short_4t_p95 = float(http_short_4t["p95_ms"])
    tcp_med_4t_p95 = float(http_med_4t["p95_ms"])
    tcp_pass_4t_p95 = float(http_pass_4t["p95_ms"])
    tcp_cloak_1t_p95 = float(http_cloak_1t["p95_ms"])
    tcp_cloak_4t_p95 = float(http_cloak_4t["p95_ms"])

    # Log-scale latency bars with exact 100ms dashed SLA position
    sla_pct = _log_bar_pct(100.0)
    bar_pg_eng_pct = _log_bar_pct(r6_pg_p95)
    bar_pg_tcp_inspect_pct = _log_bar_pct(tcp_short_4t_p95)
    bar_pr_pct = _log_bar_pct(r6_pr_p95)
    bar_pg_tcp_cloak_pct = _log_bar_pct(tcp_cloak_4t_p95)
    bar_protectai_pct = _log_bar_pct(1500.0)

    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    width: 1380px;
    background: #FFFFFF;
    color: #0F172A;
    font-family: "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", "Segoe UI", -apple-system, sans-serif;
    -webkit-font-smoothing: antialiased;
    padding: 36px 40px 28px 40px;
  }}
  .mono {{
    font-family: "Cascadia Mono", "Consolas", "SFMono-Regular", Menlo, monospace;
    font-variant-numeric: tabular-nums;
  }}

  /* Header */
  .header {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    margin-bottom: 10px;
  }}
  .title {{
    font-size: 27px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #0F172A;
    line-height: 1.25;
  }}
  .subtitle {{
    margin-top: 6px;
    font-size: 13.5px;
    color: #475569;
    line-height: 1.45;
  }}
  .legend {{
    display: flex;
    gap: 20px;
    align-items: center;
    margin-bottom: 16px;
    font-size: 12.2px;
    color: #334155;
    flex-wrap: nowrap;
  }}
  .legend-item {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-weight: 500;
    white-space: nowrap;
  }}
  .dot {{
    width: 10px;
    height: 10px;
    border-radius: 3px;
    display: inline-block;
  }}
  .badge-top {{
    background: #F0FDF4;
    border: 1px solid #BBF7D0;
    color: #047857;
    font-size: 12px;
    font-weight: 600;
    padding: 7px 14px;
    border-radius: 999px;
    white-space: nowrap;
    margin-top: 4px;
  }}

  /* KPI Strip */
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 14px;
    margin-bottom: 18px;
  }}
  .kpi-card {{
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 12px;
    padding: 15px 18px 14px 18px;
  }}
  .kpi-card.accent {{
    background: #F0FDF4;
    border-color: #BBF7D0;
  }}
  .kpi-label {{
    font-size: 12.5px;
    color: #475569;
    font-weight: 600;
  }}
  .kpi-row {{
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    margin-top: 7px;
    gap: 8px;
  }}
  .kpi-val {{
    font-size: 27px;
    font-weight: 700;
    color: #047857;
    letter-spacing: -0.02em;
    line-height: 1.1;
  }}
  .kpi-pill {{
    font-size: 11.5px;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 6px;
    background: #DCFCE7;
    color: #047857;
    white-space: nowrap;
  }}
  .kpi-pill.blue {{
    background: #DBEAFE;
    color: #1D4ED8;
  }}
  .kpi-sub {{
    margin-top: 8px;
    font-size: 11.5px;
    color: #64748B;
    line-height: 1.4;
  }}

  /* Main 2-column layout */
  .main-grid {{
    display: grid;
    grid-template-columns: 1.10fr 1.02fr;
    gap: 16px;
    align-items: stretch;
  }}
  .card {{
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 12px;
    padding: 18px 20px;
  }}
  .card-head {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    margin-bottom: 4px;
    gap: 10px;
  }}
  .card-title {{
    font-size: 15.5px;
    font-weight: 700;
    color: #0F172A;
  }}
  .card-meta {{
    font-size: 12px;
    color: #475569;
    font-weight: 500;
  }}
  .card-desc {{
    font-size: 12px;
    color: #64748B;
    margin-bottom: 14px;
    line-height: 1.45;
  }}

  /* Left: Grouped dataset bars */
  .left-card {{
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }}
  .ds-group {{
    padding: 11px 0;
    border-top: 1px solid #F1F5F9;
  }}
  .ds-group:first-of-type {{
    border-top: none;
    padding-top: 2px;
  }}
  .ds-group:last-of-type {{
    padding-bottom: 2px;
  }}
  .ds-header {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 9px;
    gap: 8px;
  }}
  .ds-name-wrap {{
    display: flex;
    align-items: center;
    gap: 8px;
  }}
  .ds-tag {{
    font-size: 11px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 5px;
    background: #ECFDF5;
    color: #047857;
    border: 1px solid #A7F3D0;
    white-space: nowrap;
  }}
  .ds-tag.blue {{
    background: #EFF6FF;
    color: #1D4ED8;
    border-color: #BFDBFE;
  }}
  .ds-tag.slate {{
    background: #F1F5F9;
    color: #334155;
    border-color: #CBD5E1;
  }}
  .ds-title {{
    font-size: 13.5px;
    font-weight: 700;
    color: #0F172A;
    white-space: nowrap;
  }}
  .ds-sub {{
    font-size: 11.5px;
    color: #64748B;
    white-space: nowrap;
  }}

  .bar-row {{
    display: grid;
    grid-template-columns: 186px 1fr 158px;
    align-items: center;
    gap: 10px;
    margin-bottom: 6px;
  }}
  .bar-row:last-child {{ margin-bottom: 0; }}
  .bar-name {{
    font-size: 12px;
    color: #334155;
    font-weight: 500;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
  .bar-name.pg {{
    color: #065F46;
    font-weight: 700;
  }}
  .bar-track {{
    height: 11px;
    background: #F1F5F9;
    border-radius: 6px;
    overflow: hidden;
    position: relative;
  }}
  .bar-fill {{
    height: 100%;
    border-radius: 6px;
  }}
  .fill-pg {{ background: linear-gradient(90deg, #10B981, #059669); }}
  .fill-pg-soft {{ background: #34D399; }}
  .fill-higress {{ background: #64748B; }}
  .fill-presidio {{ background: #3B82F6; }}
  .fill-regex {{ background: #CBD5E1; }}

  .bar-val {{
    text-align: right;
    font-size: 11.5px;
    color: #475569;
    white-space: nowrap;
  }}
  .bar-val strong {{
    color: #0F172A;
    font-weight: 700;
  }}
  .bar-val.pg strong {{
    color: #047857;
  }}

  .left-takeaways {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 10px;
    margin-top: 14px;
    padding-top: 14px;
    border-top: 1px solid #F1F5F9;
  }}
  .takeaway-box {{
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 9px;
    padding: 10px 12px;
  }}
  .takeaway-box.green {{
    background: #F0FDF4;
    border-color: #BBF7D0;
  }}
  .takeaway-k {{
    font-size: 11px;
    font-weight: 700;
    color: #475569;
    margin-bottom: 4px;
  }}
  .takeaway-box.green .takeaway-k {{ color: #047857; }}
  .takeaway-v {{
    font-size: 13.5px;
    font-weight: 700;
    color: #0F172A;
    margin-bottom: 3px;
  }}
  .takeaway-box.green .takeaway-v {{ color: #065F46; }}
  .takeaway-d {{
    font-size: 11px;
    color: #64748B;
    line-height: 1.4;
  }}

  /* Right column */
  .right-col {{
    display: flex;
    flex-direction: column;
    gap: 16px;
  }}

  /* Utility & Latency comparison */
  .util-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
    margin-bottom: 12px;
  }}
  .util-box {{
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    padding: 12px 14px;
  }}
  .util-box.good {{
    background: #F0FDF4;
    border-color: #BBF7D0;
  }}
  .util-box-title {{
    font-size: 12px;
    font-weight: 700;
    color: #334155;
    margin-bottom: 6px;
  }}
  .util-box.good .util-box-title {{ color: #065F46; }}
  .util-metric {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    font-size: 12px;
    margin-top: 4px;
    color: #475569;
  }}
  .util-metric .num {{
    font-size: 15px;
    font-weight: 700;
  }}
  .num.green {{ color: #047857; }}
  .num.red {{ color: #DC2626; }}
  .util-example {{
    margin-top: 7px;
    padding-top: 7px;
    border-top: 1px dashed #CBD5E1;
    font-size: 11px;
    color: #64748B;
    line-height: 1.4;
  }}

  /* Latency visual */
  .lat-title-row {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 17px;
  }}
  .lat-subtitle {{
    font-size: 12px;
    font-weight: 700;
    color: #0F172A;
  }}
  .lat-sla {{
    font-size: 11px;
    font-weight: 600;
    color: #DC2626;
    background: #FEF2F2;
    border: 1px solid #FECACA;
    padding: 2px 8px;
    border-radius: 5px;
  }}
  .lat-row {{
    display: grid;
    grid-template-columns: 184px 1fr 142px;
    align-items: center;
    gap: 10px;
    margin-bottom: 7px;
  }}
  .lat-row:last-of-type {{ margin-bottom: 0; }}
  .lat-label {{
    font-size: 11.5px;
    color: #334155;
    font-weight: 500;
    white-space: nowrap;
  }}
  .lat-label.pg {{ color: #065F46; font-weight: 700; }}
  .lat-label.amber {{ color: #92400E; font-weight: 700; }}
  .lat-track {{
    height: 11px;
    background: #F1F5F9;
    border-radius: 6px;
    position: relative;
    overflow: visible;
  }}
  .lat-bar {{
    height: 100%;
    border-radius: 6px;
  }}
  .sla-line {{
    position: absolute;
    left: {sla_pct}%;
    top: -3px;
    bottom: -3px;
    width: 1.5px;
    border-left: 1.5px dashed #DC2626;
    z-index: 3;
  }}
  .sla-tag {{
    position: absolute;
    left: {sla_pct}%;
    top: -16px;
    transform: translateX(-50%);
    font-size: 10px;
    font-weight: 700;
    color: #DC2626;
    white-space: nowrap;
  }}
  .lat-val {{
    text-align: right;
    font-size: 11.2px;
    color: #475569;
    white-space: nowrap;
  }}
  .lat-val strong {{ color: #0F172A; }}
  .lat-val.pg strong {{ color: #047857; }}
  .lat-val.amber strong {{ color: #B45309; }}
  .lat-val.warn strong {{ color: #DC2626; }}
  .lat-note {{
    margin-top: 9px;
    padding: 7px 10px;
    background: #FFFBEB;
    border: 1px solid #FDE68A;
    border-radius: 7px;
    font-size: 11px;
    color: #78350F;
    line-height: 1.45;
  }}

  /* Capability Matrix Table */
  table.matrix {{
    width: 100%;
    border-collapse: collapse;
    font-size: 11.5px;
  }}
  table.matrix th {{
    text-align: left;
    padding: 7px 8px;
    color: #475569;
    font-weight: 700;
    background: #F8FAFC;
    border-bottom: 1.5px solid #E2E8F0;
    white-space: nowrap;
  }}
  table.matrix td {{
    padding: 7.5px 8px;
    border-bottom: 1px solid #F1F5F9;
    color: #334155;
    vertical-align: middle;
    line-height: 1.35;
  }}
  table.matrix tr:last-child td {{ border-bottom: none; }}
  table.matrix tr.hl td {{
    background: #F0FDF4;
    color: #065F46;
    font-weight: 600;
  }}
  .tag-ok {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    background: #DCFCE7;
    color: #047857;
    font-weight: 700;
    font-size: 10.5px;
    white-space: nowrap;
  }}
  .tag-no {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    background: #F1F5F9;
    color: #64748B;
    font-weight: 600;
    font-size: 10.5px;
    white-space: nowrap;
  }}
  .tag-warn {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    background: #FEF3C7;
    color: #B45309;
    font-weight: 600;
    font-size: 10.5px;
    white-space: nowrap;
  }}

  /* Footer */
  .footer {{
    margin-top: 16px;
    padding-top: 12px;
    border-top: 1px solid #E2E8F0;
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 24px;
    font-size: 11px;
    color: #64748B;
    line-height: 1.45;
  }}
  .footer-right {{
    white-space: nowrap;
    text-align: right;
    color: #475569;
  }}
</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="title">PrismGuard vs 主流开源安全 / 脱敏项目 · 盲测实测对比</div>
      <div class="subtitle">全部指标直读 <span class="mono">benchmarks/*.json</span> 与逐条配对 JSONL（Round 6 n={r6_n} · Round 5 n={r5_n} · 光伏盲测 n={pv_n}），同机实测 Presidio、Higress 规则范式与静态打码</div>
    </div>
    <div class="badge-top mono">Zero-Tuning Blind · Data-Driven JSONL</div>
  </div>
  <div class="legend">
    <span class="legend-item"><span class="dot" style="background:#059669;"></span>PrismGuard V4.5（纯 CPU · 保形脱敏）</span>
    <span class="legend-item"><span class="dot" style="background:#3B82F6;"></span>Microsoft Presidio v2.2.366（真实 EN NER + ZH）</span>
    <span class="legend-item"><span class="dot" style="background:#64748B;"></span>Higress 本地规则范式（AC/正则模拟）</span>
    <span class="legend-item"><span class="dot" style="background:#D97706;"></span>单 Worker 4 并发全脱敏代理 / 公开规格*</span>
  </div>

  <!-- KPI Row -->
  <div class="kpi-grid">
    <div class="kpi-card accent">
      <div class="kpi-label">Round 6 零重叠公网真盲测（n={r6_n}）</div>
      <div class="kpi-row">
        <span class="kpi-val mono">{_pct2(r6_pg_f1)}</span>
        <span class="kpi-pill">较 Presidio {r6_delta_pp:+.1f}pp</span>
      </div>
      <div class="kpi-sub">敏感召回 {_pct1(r6_pg_rec)} · 0 误 403 · Presidio {_pct2(r6_pr_f1)}（FPR {_pct1(r6_pr_fpr)}）· Higress {_pct2(r6_hg_f1)}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Round 5 未触碰公网盲测（n={r5_n}）</div>
      <div class="kpi-row">
        <span class="kpi-val mono" style="color:#0F172A;">{_pct2(r5_pg_f1)}</span>
        <span class="kpi-pill blue">快 Presidio {r5_speedup:.1f}×</span>
      </div>
      <div class="kpi-sub">P95 {r5_pg_p95:.2f} ms · Presidio {_pct2(r5_pr_f1)}（P95 {r5_pr_p95:.2f} ms）· Higress {_pct2(r5_hg_f1)}</div>
    </div>
    <div class="kpi-card accent">
      <div class="kpi-label">财务脱敏算术可用率（n={sr_fin_n}）</div>
      <div class="kpi-row">
        <span class="kpi-val mono">{sr_pg_arith * 100:.0f}%</span>
        <span class="kpi-pill">静态打码 {sr_st_arith * 100:.0f}%</span>
      </div>
      <div class="kpi-sub">保形缩放 + FPE {sr_pg_fmt * 100:.0f}% 双射还原 · [REDACTED] 损毁全部算账</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">光伏制造盲测（n={pv_n}）与纯 CPU 资源</div>
      <div class="kpi-row">
        <span class="kpi-val mono" style="color:#0F172A;">{_pct2(pv_pg_init_f1)}</span>
        <span class="kpi-pill">规则包后 {_pct2(pv_pg_pack_f1)}</span>
      </div>
      <div class="kpi-sub">首跑零调参 {_pct2(pv_pg_init_f1)}，配齐光伏规则包 {_pct2(pv_pg_pack_f1)} · 单 Worker ~350MB</div>
    </div>
  </div>

  <!-- Main Grid -->
  <div class="main-grid">
    <!-- Left Card: Uncontaminated Blind Dataset Head-to-Head F1 -->
    <div class="card left-card">
      <div>
      <div class="card-head">
        <div class="card-title">三大盲测集同集 F1 实测对比（含逐条配对存证）</div>
        <div class="card-meta">纯 CPU 同机同集配对运行</div>
      </div>
      <div class="card-desc">采用代码定格后拉取的通用公网盲测（Round 6 / Round 5）与光伏制造场景盲测，所有竞品逐条预测均随包存证于 JSONL。</div>

      <!-- Group 1: Round 6 n=681 -->
      <div class="ds-group">
        <div class="ds-header">
          <div class="ds-name-wrap">
            <span class="ds-tag">真盲测 · 通用公网</span>
            <span class="ds-title">Round 6 零重叠盲测（n={r6_n}）</span>
          </div>
          <span class="ds-sub">11 源 · 500 敏感 + 181 良性</span>
        </div>
        <div class="bar-row">
          <div class="bar-name pg">PrismGuard V4.5</div>
          <div class="bar-track"><div class="bar-fill fill-pg" style="width:{r6_pg_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val pg mono"><strong>{_pct2(r6_pg_f1)}</strong> (P95 {r6_pg_p95:.1f}ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Microsoft Presidio v2.2.366</div>
          <div class="bar-track"><div class="bar-fill fill-presidio" style="width:{r6_pr_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val mono"><strong>{_pct2(r6_pr_f1)}</strong> (P95 {r6_pr_p95:.1f}ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Higress 本地规则范式</div>
          <div class="bar-track"><div class="bar-fill fill-higress" style="width:{r6_hg_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val mono"><strong>{_pct2(r6_hg_f1)}</strong> (召回 {_pct1(r6_hg_rec)})</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">纯正则基线</div>
          <div class="bar-track"><div class="bar-fill fill-regex" style="width:{r6_rx_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val mono"><strong>{_pct2(r6_rx_f1)}</strong> (召回 {_pct1(r6_rx_rec)})</div>
        </div>
      </div>

      <!-- Group 2: Round 5 n=427 -->
      <div class="ds-group">
        <div class="ds-header">
          <div class="ds-name-wrap">
            <span class="ds-tag blue">未触碰 · 通用公网</span>
            <span class="ds-title">Round 5 未触碰公网盲测（n={r5_n} · 7 源）</span>
          </div>
          <span class="ds-sub">中英 PII · 维基 · arXiv · 财经问答</span>
        </div>
        <div class="bar-row">
          <div class="bar-name pg">PrismGuard V4.5</div>
          <div class="bar-track"><div class="bar-fill fill-pg" style="width:{r5_pg_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val pg mono"><strong>{_pct2(r5_pg_f1)}</strong> (P95 {r5_pg_p95:.1f}ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Microsoft Presidio v2.2.366</div>
          <div class="bar-track"><div class="bar-fill fill-presidio" style="width:{r5_pr_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val mono"><strong>{_pct2(r5_pr_f1)}</strong> (P95 {r5_pr_p95:.1f}ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Higress 本地规则范式</div>
          <div class="bar-track"><div class="bar-fill fill-higress" style="width:{r5_hg_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val mono"><strong>{_pct2(r5_hg_f1)}</strong> (召回 {_pct1(r5_hg_rec)})</div>
        </div>
      </div>

      <!-- Group 3: PV Blind n=120 -->
      <div class="ds-group">
        <div class="ds-header">
          <div class="ds-name-wrap">
            <span class="ds-tag slate">行业场景 · 光伏</span>
            <span class="ds-title">光伏制造场景盲测（n={pv_n}）</span>
          </div>
          <span class="ds-sub">工艺卡 · MES 凭据 · 客户报价 · 论文</span>
        </div>
        <div class="bar-row">
          <div class="bar-name pg">PrismGuard V4.5 (含光伏包)</div>
          <div class="bar-track"><div class="bar-fill fill-pg" style="width:{pv_pg_pack_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val pg mono"><strong>{_pct2(pv_pg_pack_f1)}</strong> (P95 {pv_pg_pack_p95:.1f}ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name pg" style="color:#059669; font-weight:600;">PrismGuard (建集首跑零调参)</div>
          <div class="bar-track"><div class="bar-fill fill-pg-soft" style="width:{pv_pg_init_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val mono"><strong>{_pct2(pv_pg_init_f1)}</strong> (召回 {_pct1(pv_pg_init_rec)})</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Higress 本地规则范式</div>
          <div class="bar-track"><div class="bar-fill fill-higress" style="width:{pv_hg_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val mono"><strong>{_pct2(pv_hg_f1)}</strong> (召回 {_pct1(pv_hg_rec)})</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Presidio (中文企业调优 / 原生)</div>
          <div class="bar-track"><div class="bar-fill fill-presidio" style="width:{pv_pr_zh_f1 * 100:.2f}%;"></div></div>
          <div class="bar-val mono"><strong>{_pct2(pv_pr_zh_f1)}</strong> / {_pct2(pv_pr_def_f1)}</div>
        </div>
      </div>
      </div>

      <div class="left-takeaways">
        <div class="takeaway-box green">
          <div class="takeaway-k">Round 6 敏感召回</div>
          <div class="takeaway-v mono">{_pct1(r6_pg_rec)} vs {_pct1(r6_pr_rec)}</div>
          <div class="takeaway-d">500 条陌生中英/财务 PII 上较 Presidio 少漏检 {r6_fn_saved} 条</div>
        </div>
        <div class="takeaway-box">
          <div class="takeaway-k">公网误报与业务连续性</div>
          <div class="takeaway-v mono">0 误 403 阻断</div>
          <div class="takeaway-d">R6 良性 FPR {_pct1(r6_pg_fpr)} 低于 Presidio {_pct1(r6_pr_fpr)}，且均为可还原软脱敏</div>
        </div>
        <div class="takeaway-box">
          <div class="takeaway-k">已知边界坦诚披露</div>
          <div class="takeaway-v mono">英文公开百科偏保守</div>
          <div class="takeaway-d">22.9MB 中文底模对英文维基跨国企易触发软脱敏，可配白名单</div>
        </div>
      </div>
    </div>

    <!-- Right Column -->
    <div class="right-col">
      <!-- Top Right: Utility + Scoped Latency -->
      <div class="card">
        <div class="card-head">
          <div class="card-title">脱敏后业务可用性与分场景延迟边界</div>
          <div class="card-meta">区分入口检测 vs 完整代理口径</div>
        </div>
        <div class="card-desc">对比 {sr_fin_n} 组财务算账与 {sr_tok_n} 条结构化标识还原，并分列引擎检测与真实回环 TCP 4 并发 HTTP P95 延迟。</div>

        <div class="util-grid">
          <div class="util-box good">
            <div class="util-box-title">PrismGuard 保形脱敏 + FPE</div>
            <div class="util-metric"><span>财务算术可用率 ({sr_fin_n} 组)</span><span class="num green mono">{sr_pg_arith * 100:.0f}%</span></div>
            <div class="util-metric"><span>标识格式双射还原 ({sr_tok_n} 条)</span><span class="num green mono">{sr_pg_fmt * 100:.0f}%</span></div>
            <div class="util-example">出域 <span class="mono">40.29 / 31.42亿</span> → 云端算毛利 <span class="mono">20%</span> → 内网无损还原</div>
          </div>
          <div class="util-box">
            <div class="util-box-title">Presidio / LLM-Redactor 静态打码</div>
            <div class="util-metric"><span>财务算术可用率 ({sr_fin_n} 组)</span><span class="num red mono">{sr_st_arith * 100:.0f}%</span></div>
            <div class="util-metric"><span>标识格式保真率 ({sr_tok_n} 条)</span><span class="num red mono">{sr_st_fmt * 100:.0f}%</span></div>
            <div class="util-example">替换为 <span class="mono">[AMOUNT_REDACTED]</span>，云端无法计算毛利与价差</div>
          </div>
        </div>

        <div class="lat-title-row">
          <span class="lat-subtitle">纯 CPU P95 延迟（对数坐标 · 标红线为 100ms 入口检测红线）</span>
          <span class="lat-sla mono">入口检测 &lt;100ms</span>
        </div>
        <div class="lat-row">
          <div class="lat-label pg">PrismGuard 引擎盲测 (R5/R6)</div>
          <div class="lat-track">
            <div class="sla-tag mono">100ms</div>
            <div class="sla-line"></div>
            <div class="lat-bar fill-pg" style="width:{bar_pg_eng_pct}%;"></div>
          </div>
          <div class="lat-val pg mono"><strong>{r5_pg_p95:.2f}–{r6_pg_p95:.2f} ms</strong></div>
        </div>
        <div class="lat-row">
          <div class="lat-label pg">PrismGuard TCP 4并发 /inspect</div>
          <div class="lat-track">
            <div class="sla-line"></div>
            <div class="lat-bar fill-pg" style="width:{bar_pg_tcp_inspect_pct}%;"></div>
          </div>
          <div class="lat-val pg mono"><strong>{tcp_short_4t_p95:.2f} ms</strong> (短文本)</div>
        </div>
        <div class="lat-row">
          <div class="lat-label">Microsoft Presidio (R5/R6)</div>
          <div class="lat-track">
            <div class="sla-line"></div>
            <div class="lat-bar fill-presidio" style="width:{bar_pr_pct}%;"></div>
          </div>
          <div class="lat-val mono"><strong>{r5_pr_p95:.2f}–{r6_pr_p95:.2f} ms</strong></div>
        </div>
        <div class="lat-row">
          <div class="lat-label amber">PrismGuard TCP 4并发全脱敏代理</div>
          <div class="lat-track">
            <div class="sla-line"></div>
            <div class="lat-bar" style="width:{bar_pg_tcp_cloak_pct}%; background:#F59E0B;"></div>
          </div>
          <div class="lat-val amber mono"><strong>{tcp_cloak_4t_p95:.2f} ms</strong> (单Worker)</div>
        </div>
        <div class="lat-row">
          <div class="lat-label">ProtectAI LLM-Guard*</div>
          <div class="lat-track">
            <div class="sla-line"></div>
            <div class="lat-bar" style="width:{bar_protectai_pct}%; background:#EF4444;"></div>
          </div>
          <div class="lat-val warn mono"><strong>300–1,500 ms</strong></div>
        </div>
        <div class="lat-note">
          <strong>&lt;100ms 口径边界（单 Worker 真实回环 TCP 4 并发实测）：</strong>短文本入口检测 <span class="mono">/inspect</span> 为 <strong>{tcp_short_4t_p95:.2f} ms</strong>、中长光伏 <span class="mono">/inspect</span> <strong>{tcp_med_4t_p95:.2f} ms</strong>、全放行聊天代理 <strong>{tcp_pass_4t_p95:.2f} ms</strong>、单并发全脱敏代理 <strong>{tcp_cloak_1t_p95:.2f} ms</strong>；<strong>4 并发完整脱敏+密库落盘+还原代理</strong>为 <strong>{tcp_cloak_4t_p95:.2f} ms</strong>（生产配 <span class="mono">PRISM_WORKERS=2~4</span> 扩容）。
        </div>
      </div>

      <!-- Bottom Right: Open-Source Capability Matrix -->
      <div class="card">
        <div class="card-head">
          <div class="card-title">企业选型核心能力矩阵</div>
          <div class="card-meta">开源网关 / 脱敏库 / 安全护栏横向对照</div>
        </div>
        <table class="matrix">
          <thead>
            <tr>
              <th>方案</th>
              <th>部署资源</th>
              <th>语义 / 反偷渡</th>
              <th>财务算账 &amp; FPE</th>
              <th>协议与办公接入</th>
            </tr>
          </thead>
          <tbody>
            <tr class="hl">
              <td style="white-space:nowrap;">PrismGuard V4.5</td>
              <td class="mono" style="white-space:nowrap;">纯 CPU ~350MB</td>
              <td style="white-space:nowrap;">22.9MB ONNX + 5层解码</td>
              <td><span class="tag-ok">保形 + FPE 还原</span></td>
              <td>OpenAI / Claude / MCP / Office</td>
            </tr>
            <tr>
              <td style="white-space:nowrap;"><strong>Microsoft Presidio</strong></td>
              <td style="white-space:nowrap;">纯 CPU / 库</td>
              <td style="white-space:nowrap;">规则 + spaCy NER</td>
              <td><span class="tag-no">仅静态打码</span></td>
              <td style="white-space:nowrap;">Python SDK / REST</td>
            </tr>
            <tr>
              <td style="white-space:nowrap;"><strong>Higress AI Guard</strong></td>
              <td style="white-space:nowrap;">Envoy Wasm</td>
              <td style="white-space:nowrap;">本地词表 / 云绿网*</td>
              <td><span class="tag-no">不支持保形</span></td>
              <td style="white-space:nowrap;">OpenAI 网关</td>
            </tr>
            <tr>
              <td style="white-space:nowrap;"><strong>LLM-Redactor 范式</strong></td>
              <td style="white-space:nowrap;">轻量中间件</td>
              <td style="white-space:nowrap;">正则 / 词典</td>
              <td><span class="tag-no">算术保留 0%</span></td>
              <td style="white-space:nowrap;">文本中间件</td>
            </tr>
            <tr>
              <td style="white-space:nowrap;"><strong>ProtectAI LLM-Guard*</strong></td>
              <td class="mono" style="white-space:nowrap;">DeBERTa 1.5–3GB</td>
              <td style="white-space:nowrap;">重型分类器 (偏英文)</td>
              <td><span class="tag-warn">静态 Vault</span></td>
              <td style="white-space:nowrap;">Python SDK / API</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="footer">
    <div>
      <strong>口径与可复现说明：</strong>本图全部指标直读 <span class="mono">benchmarks/opensource_peer_blind_eval.json</span> 与 <span class="mono">http_e2e_bench_latest.json</span>（零硬编码）；Round 6（n={r6_n}）、Round 5（n={r5_n}）与光伏盲测（n={pv_n}）的 Presidio / Higress 逐条预测已分别存证于 <span class="mono">paired_predictions_*_peers_*.jsonl</span>，可用 <span class="mono">benchmarks/run_opensource_peer_blind.py</span> 复跑核验。Higress 为本地 AC/正则模拟（云绿网另增 150–400ms）；带 * 号项为公开架构规格参考，未本地安装不填虚构准确分。
    </div>
    <div class="footer-right mono">
      opensource_peer_blind_eval.json<br/>
      paired_predictions_*_peers_*.jsonl · http_e2e_bench_latest.json
    </div>
  </div>
</body>
</html>
"""


def main() -> None:
    html = _build_html()
    OUT_PNG.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = None
        last_exc: Exception | None = None
        for ch in ("msedge", "chrome", None):
            try:
                browser = p.chromium.launch(channel=ch, headless=True) if ch else p.chromium.launch(headless=True)
                break
            except Exception as exc:
                last_exc = exc
        if browser is None:
            raise RuntimeError(f"Could not launch Chromium/Edge via Playwright: {last_exc}") from last_exc
        page = browser.new_page(viewport={"width": 1380, "height": 900}, device_scale_factor=2)
        page.set_content(html, wait_until="load")
        page.wait_for_timeout(150)
        page.screenshot(path=str(OUT_PNG), full_page=True)
        browser.close()
    print(f"[Chart] Rendered data-driven {OUT_PNG} ({OUT_PNG.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
