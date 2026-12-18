"""Generate 2x Retina enterprise comparison chart (`docs/assets/opensource-benchmark-comparison.png`).

Renders a clean, publication-grade HTML/CSS infographic via local Playwright Chromium comparing
PrismGuard V4.5 against peer open-source security/DLP projects (Microsoft Presidio v2.2.366,
Higress OSS Local-Rule Paradigm, Static Masking / LLM-Redactor, and ProtectAI LLM-Guard spec)
plus a cloud LLM reference scale — using 100% locally measured numbers from `benchmarks/*.json`.
"""

from __future__ import annotations

from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT_PNG = ROOT / "docs" / "assets" / "opensource-benchmark-comparison.png"

HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1380px;
    background: #FFFFFF;
    color: #0F172A;
    font-family: "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", "Segoe UI", -apple-system, sans-serif;
    -webkit-font-smoothing: antialiased;
    padding: 36px 40px 28px 40px;
  }
  .mono {
    font-family: "Cascadia Mono", "Consolas", "SFMono-Regular", Menlo, monospace;
    font-variant-numeric: tabular-nums;
  }

  /* Header */
  .header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    margin-bottom: 18px;
  }
  .title {
    font-size: 27px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #0F172A;
    line-height: 1.25;
  }
  .subtitle {
    margin-top: 6px;
    font-size: 13.5px;
    color: #475569;
    line-height: 1.45;
  }
  .legend {
    display: flex;
    gap: 18px;
    align-items: center;
    margin-top: 12px;
    font-size: 12.5px;
    color: #334155;
    flex-wrap: wrap;
  }
  .legend-item {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-weight: 500;
  }
  .dot {
    width: 10px;
    height: 10px;
    border-radius: 3px;
    display: inline-block;
  }
  .badge-top {
    background: #F0FDF4;
    border: 1px solid #BBF7D0;
    color: #047857;
    font-size: 12px;
    font-weight: 600;
    padding: 7px 14px;
    border-radius: 999px;
    white-space: nowrap;
    margin-top: 4px;
  }

  /* KPI Strip */
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 14px;
    margin-bottom: 18px;
  }
  .kpi-card {
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 12px;
    padding: 15px 18px 14px 18px;
  }
  .kpi-card.accent {
    background: #F0FDF4;
    border-color: #BBF7D0;
  }
  .kpi-label {
    font-size: 12.5px;
    color: #475569;
    font-weight: 600;
  }
  .kpi-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    margin-top: 7px;
    gap: 8px;
  }
  .kpi-val {
    font-size: 27px;
    font-weight: 700;
    color: #047857;
    letter-spacing: -0.02em;
    line-height: 1.1;
  }
  .kpi-pill {
    font-size: 11.5px;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 6px;
    background: #DCFCE7;
    color: #047857;
    white-space: nowrap;
  }
  .kpi-pill.blue {
    background: #DBEAFE;
    color: #1D4ED8;
  }
  .kpi-sub {
    margin-top: 8px;
    font-size: 11.5px;
    color: #64748B;
    line-height: 1.4;
  }

  /* Main 2-column layout */
  .main-grid {
    display: grid;
    grid-template-columns: 1.12fr 1fr;
    gap: 16px;
    align-items: stretch;
  }
  .card {
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 12px;
    padding: 18px 20px;
  }
  .card-head {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    margin-bottom: 4px;
    gap: 10px;
  }
  .card-title {
    font-size: 15.5px;
    font-weight: 700;
    color: #0F172A;
  }
  .card-meta {
    font-size: 12px;
    color: #475569;
    font-weight: 500;
  }
  .card-desc {
    font-size: 12px;
    color: #64748B;
    margin-bottom: 14px;
    line-height: 1.45;
  }

  /* Left: Grouped dataset bars */
  .ds-group {
    padding: 11px 0;
    border-top: 1px solid #F1F5F9;
  }
  .ds-group:first-of-type {
    border-top: none;
    padding-top: 2px;
  }
  .ds-group:last-of-type {
    padding-bottom: 2px;
  }
  .ds-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 9px;
  }
  .ds-name-wrap {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .ds-tag {
    font-size: 11px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 5px;
    background: #ECFDF5;
    color: #047857;
    border: 1px solid #A7F3D0;
  }
  .ds-tag.blue {
    background: #EFF6FF;
    color: #1D4ED8;
    border-color: #BFDBFE;
  }
  .ds-tag.slate {
    background: #F1F5F9;
    color: #334155;
    border-color: #CBD5E1;
  }
  .ds-title {
    font-size: 13.5px;
    font-weight: 700;
    color: #0F172A;
  }
  .ds-sub {
    font-size: 11.5px;
    color: #64748B;
  }

  .bar-row {
    display: grid;
    grid-template-columns: 178px 1fr 142px;
    align-items: center;
    gap: 10px;
    margin-bottom: 6px;
  }
  .bar-row:last-child { margin-bottom: 0; }
  .bar-name {
    font-size: 12px;
    color: #334155;
    font-weight: 500;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .bar-name.pg {
    color: #065F46;
    font-weight: 700;
  }
  .bar-track {
    height: 11px;
    background: #F1F5F9;
    border-radius: 6px;
    overflow: hidden;
    position: relative;
  }
  .bar-fill {
    height: 100%;
    border-radius: 6px;
  }
  .fill-pg { background: linear-gradient(90deg, #10B981, #059669); }
  .fill-higress { background: #64748B; }
  .fill-presidio { background: #3B82F6; }
  .fill-presidio-def { background: #93C5FD; }
  .fill-cloud {
    background: repeating-linear-gradient(
      -45deg,
      #CBD5E1,
      #CBD5E1 5px,
      #94A3B8 5px,
      #94A3B8 10px
    );
  }
  .bar-val {
    text-align: right;
    font-size: 11.5px;
    color: #475569;
    white-space: nowrap;
  }
  .bar-val strong {
    color: #0F172A;
    font-weight: 700;
  }
  .bar-val.pg strong {
    color: #047857;
  }

  .left-card {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .left-takeaways {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 10px;
    margin-top: 14px;
    padding-top: 14px;
    border-top: 1px solid #F1F5F9;
  }
  .takeaway-box {
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 9px;
    padding: 10px 12px;
  }
  .takeaway-box.green {
    background: #F0FDF4;
    border-color: #BBF7D0;
  }
  .takeaway-k {
    font-size: 11px;
    font-weight: 700;
    color: #475569;
    margin-bottom: 4px;
  }
  .takeaway-box.green .takeaway-k { color: #047857; }
  .takeaway-v {
    font-size: 14px;
    font-weight: 700;
    color: #0F172A;
    margin-bottom: 3px;
  }
  .takeaway-box.green .takeaway-v { color: #065F46; }
  .takeaway-d {
    font-size: 11px;
    color: #64748B;
    line-height: 1.4;
  }
  .sla-tag {
    position: absolute;
    left: 22%;
    top: -17px;
    transform: translateX(-50%);
    font-size: 10px;
    font-weight: 700;
    color: #DC2626;
    white-space: nowrap;
  }
  /* Right column */
  .right-col {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  /* Utility & Latency comparison */
  .util-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
    margin-bottom: 12px;
  }
  .util-box {
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    padding: 12px 14px;
  }
  .util-box.good {
    background: #F0FDF4;
    border-color: #BBF7D0;
  }
  .util-box-title {
    font-size: 12px;
    font-weight: 700;
    color: #334155;
    margin-bottom: 6px;
  }
  .util-box.good .util-box-title { color: #065F46; }
  .util-metric {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    font-size: 12px;
    margin-top: 4px;
    color: #475569;
  }
  .util-metric .num {
    font-size: 15px;
    font-weight: 700;
  }
  .num.green { color: #047857; }
  .num.red { color: #DC2626; }
  .util-example {
    margin-top: 7px;
    padding-top: 7px;
    border-top: 1px dashed #CBD5E1;
    font-size: 11px;
    color: #64748B;
    line-height: 1.4;
  }

  /* Latency visual */
  .lat-title-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
  }
  .lat-subtitle {
    font-size: 12px;
    font-weight: 700;
    color: #0F172A;
  }
  .lat-sla {
    font-size: 11px;
    font-weight: 600;
    color: #DC2626;
    background: #FEF2F2;
    border: 1px solid #FECACA;
    padding: 2px 8px;
    border-radius: 5px;
  }
  .lat-row {
    display: grid;
    grid-template-columns: 162px 1fr 122px;
    align-items: center;
    gap: 10px;
    margin-bottom: 7px;
  }
  .lat-row:last-child { margin-bottom: 0; }
  .lat-label {
    font-size: 12px;
    color: #334155;
    font-weight: 500;
  }
  .lat-label.pg { color: #065F46; font-weight: 700; }
  .lat-track {
    height: 12px;
    background: #F1F5F9;
    border-radius: 6px;
    position: relative;
    overflow: visible;
  }
  .lat-bar {
    height: 100%;
    border-radius: 6px;
  }
  .sla-line {
    position: absolute;
    left: 22%;
    top: -3px;
    bottom: -3px;
    width: 1.5px;
    border-left: 1.5px dashed #DC2626;
    z-index: 3;
  }
  .lat-val {
    text-align: right;
    font-size: 11.5px;
    color: #475569;
    white-space: nowrap;
  }
  .lat-val strong { color: #0F172A; }
  .lat-val.pg strong { color: #047857; }
  .lat-val.warn strong { color: #DC2626; }

  /* Capability Matrix Table */
  table.matrix {
    width: 100%;
    border-collapse: collapse;
    font-size: 11.5px;
  }
  table.matrix th {
    text-align: left;
    padding: 7px 8px;
    color: #475569;
    font-weight: 700;
    background: #F8FAFC;
    border-bottom: 1.5px solid #E2E8F0;
    white-space: nowrap;
  }
  table.matrix td {
    padding: 8px 8px;
    border-bottom: 1px solid #F1F5F9;
    color: #334155;
    vertical-align: middle;
    line-height: 1.35;
  }
  table.matrix tr:last-child td { border-bottom: none; }
  table.matrix tr.hl td {
    background: #F0FDF4;
    color: #065F46;
    font-weight: 600;
  }
  .tag-ok {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    background: #DCFCE7;
    color: #047857;
    font-weight: 700;
    font-size: 10.5px;
    white-space: nowrap;
  }
  .tag-no {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    background: #F1F5F9;
    color: #64748B;
    font-weight: 600;
    font-size: 10.5px;
    white-space: nowrap;
  }
  .tag-warn {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    background: #FEF3C7;
    color: #B45309;
    font-weight: 600;
    font-size: 10.5px;
    white-space: nowrap;
  }

  /* Footer */
  .footer {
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
  }
  .footer-right {
    white-space: nowrap;
    text-align: right;
    color: #475569;
  }
</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="title">PrismGuard vs 主流开源安全 / 脱敏项目 · 横向实测对比</div>
      <div class="subtitle">纯 CPU 离线本地同集复现 Microsoft Presidio、Higress 本地规则范式与静态打码方案，并对照 ProtectAI LLM-Guard 公开架构规格</div>
      <div class="legend">
        <span class="legend-item"><span class="dot" style="background:#059669;"></span>PrismGuard V4.5（纯 CPU · 保形脱敏）</span>
        <span class="legend-item"><span class="dot" style="background:#3B82F6;"></span>Microsoft Presidio v2.2.366（本地实测）</span>
        <span class="legend-item"><span class="dot" style="background:#64748B;"></span>Higress 本地规则范式（AC/正则模拟）</span>
        <span class="legend-item"><span class="dot" style="background:#D97706;"></span>静态打码 / ProtectAI 公开规格*</span>
      </div>
    </div>
    <div class="badge-top mono">Open-Source Peer Benchmark · Pure CPU</div>
  </div>

  <!-- KPI Row -->
  <div class="kpi-grid">
    <div class="kpi-card accent">
      <div class="kpi-label">光伏制造独立盲测 F1（n=120）</div>
      <div class="kpi-row">
        <span class="kpi-val mono">99.17%</span>
        <span class="kpi-pill">较 Presidio +31.9pp</span>
      </div>
      <div class="kpi-sub">Higress 本地规则 78.79% · Presidio 中文调优 67.31% · 原生 46.32%</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">公网多源同集 F1（n=126）</div>
      <div class="kpi-row">
        <span class="kpi-val mono" style="color:#0F172A;">97.44%</span>
        <span class="kpi-pill blue">快 Presidio 2.0×</span>
      </div>
      <div class="kpi-sub">P95 20.53 ms · 独立 Presidio 78.20%（40.52 ms · FPR 31.8%）</div>
    </div>
    <div class="kpi-card accent">
      <div class="kpi-label">财务脱敏算术可用率（n=50）</div>
      <div class="kpi-row">
        <span class="kpi-val mono">100%</span>
        <span class="kpi-pill">静态打码 0%</span>
      </div>
      <div class="kpi-sub">保形缩放 + FPE 100% 双射还原 · [REDACTED] 损毁全部算账</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">纯 CPU 入口 P95 与资源占用</div>
      <div class="kpi-row">
        <span class="kpi-val mono" style="color:#0F172A;">12.66 ms</span>
        <span class="kpi-pill">无 GPU · ~350 MB</span>
      </div>
      <div class="kpi-sub">4 线程 443.7 QPS · 对比 ProtectAI DeBERTa 300–1,500 ms / 1.5–3 GB</div>
    </div>
  </div>

  <!-- Main Grid -->
  <div class="main-grid">
    <!-- Left Card: Dataset Head-to-Head F1 -->
    <div class="card left-card">
      <div>
      <div class="card-head">
        <div class="card-title">三大场景同集检出 F1 实测对比</div>
        <div class="card-meta">均在纯 CPU 环境同集配对运行</div>
      </div>
      <div class="card-desc">覆盖光伏制造专有盲测、跨语种真实公网语料与企业开发防误拦三类核心场景，直观对比语义理解与误报控制差距。</div>

      <!-- Group 1: PV Blind -->
      <div class="ds-group">
        <div class="ds-header">
          <div class="ds-name-wrap">
            <span class="ds-tag">行业盲测</span>
            <span class="ds-title">光伏制造独立盲测（n=120 · 零调参）</span>
          </div>
          <span class="ds-sub">工艺卡 · MES 凭据 · 客户报价 · 公开论文</span>
        </div>
        <div class="bar-row">
          <div class="bar-name pg">PrismGuard V4.5</div>
          <div class="bar-track"><div class="bar-fill fill-pg" style="width:99.17%;"></div></div>
          <div class="bar-val pg mono"><strong>99.17%</strong> (P95 28.3ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Higress 本地规则范式</div>
          <div class="bar-track"><div class="bar-fill fill-higress" style="width:78.79%;"></div></div>
          <div class="bar-val mono"><strong>78.79%</strong> (召回 65.0%)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Presidio (中文企业调优)</div>
          <div class="bar-track"><div class="bar-fill fill-presidio" style="width:67.31%;"></div></div>
          <div class="bar-val mono"><strong>67.31%</strong> (FPR 15.0%)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Presidio (原生默认)</div>
          <div class="bar-track"><div class="bar-fill fill-presidio-def" style="width:46.32%;"></div></div>
          <div class="bar-val mono"><strong>46.32%</strong> (FPR 21.7%)</div>
        </div>
      </div>

      <!-- Group 2: Real Web 126 -->
      <div class="ds-group">
        <div class="ds-header">
          <div class="ds-name-wrap">
            <span class="ds-tag blue">公网多源</span>
            <span class="ds-title">真实公网分层配对（n=126 · 7 源）</span>
          </div>
          <span class="ds-sub">中英 PII · 维基 · arXiv · 财经问答</span>
        </div>
        <div class="bar-row">
          <div class="bar-name pg">PrismGuard V4.5 默认</div>
          <div class="bar-track"><div class="bar-fill fill-pg" style="width:97.44%;"></div></div>
          <div class="bar-val pg mono"><strong>97.44%</strong> (FPR 0.0%)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">PrismGuard + Presidio 插件</div>
          <div class="bar-track"><div class="bar-fill" style="width:91.94%; background:#0EA5E9;"></div></div>
          <div class="bar-val mono"><strong>91.94%</strong> (FPR 10.6%)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Presidio v2.2.366 独立</div>
          <div class="bar-track"><div class="bar-fill fill-presidio" style="width:78.20%;"></div></div>
          <div class="bar-val mono"><strong>78.20%</strong> (FPR 31.8%)</div>
        </div>
      </div>

      <!-- Group 3: Enterprise Dev & OOD 80 -->
      <div class="ds-group">
        <div class="ds-header">
          <div class="ds-name-wrap">
            <span class="ds-tag slate">防误拦回归</span>
            <span class="ds-title">企业代码与无豁免词回归（n=80）</span>
          </div>
          <span class="ds-sub">SQL/代码/教材 40 条 + 商密/偷渡 40 条</span>
        </div>
        <div class="bar-row">
          <div class="bar-name pg">PrismGuard V4.5</div>
          <div class="bar-track"><div class="bar-fill fill-pg" style="width:100%;"></div></div>
          <div class="bar-val pg mono"><strong>100.0%</strong> (0 误拦)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Higress 本地规则范式</div>
          <div class="bar-track"><div class="bar-fill fill-higress" style="width:56.67%;"></div></div>
          <div class="bar-val mono"><strong>56.67%</strong> (FPR 7.5%)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Presidio (中文企业调优)</div>
          <div class="bar-track"><div class="bar-fill fill-presidio" style="width:41.94%;"></div></div>
          <div class="bar-val mono"><strong>41.94%</strong> (FPR 22.5%)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Presidio (原生默认)</div>
          <div class="bar-track"><div class="bar-fill fill-presidio-def" style="width:20.00%;"></div></div>
          <div class="bar-val mono"><strong>20.00%</strong> (FPR 35.0%)</div>
        </div>
      </div>
      </div>

      <div class="left-takeaways">
        <div class="takeaway-box green">
          <div class="takeaway-k">主集 125 回归对照</div>
          <div class="takeaway-v mono">100.0% vs 71.1%</div>
          <div class="takeaway-d">Presidio 中文调优 71.1% · 原生 38.0% · Higress 模拟 37.6%</div>
        </div>
        <div class="takeaway-box">
          <div class="takeaway-k">研发代码防误拦</div>
          <div class="takeaway-v mono">0.0% vs 35.0% FPR</div>
          <div class="takeaway-d">通用 NER 易误杀 SQL/UUID/公开企业名，PrismGuard 代码门控 0 误拦</div>
        </div>
        <div class="takeaway-box">
          <div class="takeaway-k">光伏工艺与商密召回</div>
          <div class="takeaway-v mono">100% (60/60)</div>
          <div class="takeaway-d">规则/词表在盲测仅召回 65.0%，语义 + 规则包补齐改写盲区</div>
        </div>
      </div>
    </div>

    <!-- Right Column -->
    <div class="right-col">
      <!-- Top Right: Utility + Latency -->
      <div class="card">
        <div class="card-head">
          <div class="card-title">脱敏后业务可用性与延迟对比</div>
          <div class="card-meta">不仅防泄密，还要让业务能继续算账</div>
        </div>
        <div class="card-desc">对比 50 组财务毛利/价差推理与 100 条结构化标识还原，以及纯 CPU 入口检测延迟。</div>

        <div class="util-grid">
          <div class="util-box good">
            <div class="util-box-title">PrismGuard 保形脱敏 + FPE</div>
            <div class="util-metric"><span>财务算术可用率 (50 组)</span><span class="num green mono">100%</span></div>
            <div class="util-metric"><span>标识格式双射还原 (100 条)</span><span class="num green mono">100%</span></div>
            <div class="util-example">出域 <span class="mono">40.29 / 31.42亿</span> → 云端算毛利 <span class="mono">20%</span> → 内网无损还原</div>
          </div>
          <div class="util-box">
            <div class="util-box-title">Presidio / LLM-Redactor 静态打码</div>
            <div class="util-metric"><span>财务算术可用率 (50 组)</span><span class="num red mono">0%</span></div>
            <div class="util-metric"><span>标识格式保真率 (100 条)</span><span class="num red mono">0%</span></div>
            <div class="util-example">替换为 <span class="mono">[AMOUNT_REDACTED]</span>，云端无法计算毛利与价差</div>
          </div>
        </div>

        <div class="lat-title-row" style="margin-bottom:18px;">
          <span class="lat-subtitle">纯 CPU 端到端检测延迟（对数示意 vs 100ms 入口 SLA）</span>
          <span class="lat-sla mono">100 ms 入口红线</span>
        </div>
        <div class="lat-row">
          <div class="lat-label pg">PrismGuard V4.5</div>
          <div class="lat-track">
            <div class="sla-tag mono">100ms</div>
            <div class="sla-line"></div>
            <div class="lat-bar fill-pg" style="width:12%;"></div>
          </div>
          <div class="lat-val pg mono"><strong>12.7–28.3 ms</strong></div>
        </div>
        <div class="lat-row">
          <div class="lat-label">Microsoft Presidio</div>
          <div class="lat-track">
            <div class="sla-line"></div>
            <div class="lat-bar fill-presidio" style="width:17%;"></div>
          </div>
          <div class="lat-val mono"><strong>2.3–40.5 ms</strong></div>
        </div>
        <div class="lat-row">
          <div class="lat-label">Higress 云绿网模式*</div>
          <div class="lat-track">
            <div class="sla-line"></div>
            <div class="lat-bar" style="width:48%; background:#F59E0B;"></div>
          </div>
          <div class="lat-val mono"><strong>+150–400 ms</strong></div>
        </div>
        <div class="lat-row">
          <div class="lat-label">ProtectAI LLM-Guard*</div>
          <div class="lat-track">
            <div class="sla-line"></div>
            <div class="lat-bar" style="width:88%; background:#EF4444;"></div>
          </div>
          <div class="lat-val warn mono"><strong>300–1,500 ms</strong></div>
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
      <strong>口径说明：</strong>PrismGuard、Microsoft Presidio v2.2.366 与静态打码（LLM-Redactor / Presidio Anonymizer 范式）均为同机本地实测（其中中文集 Presidio 使用 <span class="mono">spacy.blank('zh')</span> 无神经中文 NER，公网 126 含真实 <span class="mono">en_core_web_sm</span>）；Higress 本地规则范式为 Aho-Corasick + PII 正则本地模拟（非真实 Envoy 部署）；带 * 号项（Higress 云绿网、ProtectAI LLM-Guard DeBERTa-v3）仅引用公开架构规格，未在离线环境本地安装且不填虚构准确分。
    </div>
    <div class="footer-right mono">
      benchmarks/report_latest.json<br/>
      pv_independent_blind_eval.json · real_web_thirdparty_eval.json
    </div>
  </div>
</body>
</html>
"""


def main() -> None:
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
        page.set_content(HTML, wait_until="load")
        page.wait_for_timeout(150)
        page.screenshot(path=str(OUT_PNG), full_page=True)
        browser.close()
    print(f"[Chart] Rendered {OUT_PNG} ({OUT_PNG.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
