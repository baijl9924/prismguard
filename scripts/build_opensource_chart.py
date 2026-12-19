"""Generate 2x Retina open-source peer comparison chart (`docs/assets/opensource-benchmark-comparison.png`).

Compares PrismGuard V4.5 against peer open-source security/DLP projects (Microsoft Presidio v2.2.366
with real bilingual `en_core_web_sm` + ZH recognizers, Higress OSS Local-Rule Paradigm, Static
Masking / LLM-Redactor, and ProtectAI LLM-Guard architecture spec) on uncontaminated blind splits:
- Round 6 zero-overlap post-freeze public web blind set (n=681)
- Round 5 untouched public web blind set (n=427)
- PV manufacturing blind set (n=120, disclosing both initial zero-tuning 95.93% and post-rule-pack 99.17%)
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
  .left-card {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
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
    gap: 8px;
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
    white-space: nowrap;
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
    white-space: nowrap;
  }
  .ds-sub {
    font-size: 11.5px;
    color: #64748B;
    white-space: nowrap;
  }

  .bar-row {
    display: grid;
    grid-template-columns: 186px 1fr 158px;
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
  .fill-pg-soft { background: #34D399; }
  .fill-higress { background: #64748B; }
  .fill-presidio { background: #3B82F6; }
  .fill-presidio-def { background: #93C5FD; }
  .fill-regex { background: #CBD5E1; }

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
    font-size: 13.5px;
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
    margin-bottom: 18px;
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
    left: 28%;
    top: -3px;
    bottom: -3px;
    width: 1.5px;
    border-left: 1.5px dashed #DC2626;
    z-index: 3;
  }
  .sla-tag {
    position: absolute;
    left: 28%;
    top: -17px;
    transform: translateX(-50%);
    font-size: 10px;
    font-weight: 700;
    color: #DC2626;
    white-space: nowrap;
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
      <div class="title">PrismGuard vs 主流开源安全 / 脱敏项目 · 盲测实测对比</div>
      <div class="subtitle">基于未参与回归调参的公网盲测集（Round 6 n=681 · Round 5 n=427）与光伏制造场景盲测（n=120），同机实测 Microsoft Presidio、Higress 本地规则范式与静态打码</div>
      <div class="legend">
        <span class="legend-item"><span class="dot" style="background:#059669;"></span>PrismGuard V4.5（纯 CPU · 保形脱敏）</span>
        <span class="legend-item"><span class="dot" style="background:#3B82F6;"></span>Microsoft Presidio v2.2.366（真实 EN NER + ZH）</span>
        <span class="legend-item"><span class="dot" style="background:#64748B;"></span>Higress 本地规则范式（AC/正则模拟）</span>
        <span class="legend-item"><span class="dot" style="background:#D97706;"></span>静态打码 / ProtectAI 公开规格*</span>
      </div>
    </div>
    <div class="badge-top mono">Zero-Tuning Blind Sets · Pure CPU</div>
  </div>

  <!-- KPI Row -->
  <div class="kpi-grid">
    <div class="kpi-card accent">
      <div class="kpi-label">Round 6 零重叠公网真盲测（n=681）</div>
      <div class="kpi-row">
        <span class="kpi-val mono">93.14%</span>
        <span class="kpi-pill">较 Presidio +8.7pp</span>
      </div>
      <div class="kpi-sub">敏感召回 95.0% · 0 误 403 · Presidio 84.44%（FPR 31.5%）· Higress 53.86%</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Round 5 未触碰公网盲测（n=427）</div>
      <div class="kpi-row">
        <span class="kpi-val mono" style="color:#0F172A;">95.33%</span>
        <span class="kpi-pill blue">快 Presidio 2.7×</span>
      </div>
      <div class="kpi-sub">P95 24.17 ms · Presidio 81.09%（P95 64.20 ms）· Higress 56.12%</div>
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
      <div class="kpi-label">光伏制造盲测（n=120）与纯 CPU 资源</div>
      <div class="kpi-row">
        <span class="kpi-val mono" style="color:#0F172A;">95.93%</span>
        <span class="kpi-pill">规则包后 99.17%</span>
      </div>
      <div class="kpi-sub">首跑零调参 95.93%，配齐光伏规则包 99.17% · 单 Worker ~350MB</div>
    </div>
  </div>

  <!-- Main Grid -->
  <div class="main-grid">
    <!-- Left Card: Uncontaminated Blind Dataset Head-to-Head F1 -->
    <div class="card left-card">
      <div>
      <div class="card-head">
        <div class="card-title">三大盲测集同集 F1 实测对比（非回归调参集）</div>
        <div class="card-meta">纯 CPU 同机同集配对运行</div>
      </div>
      <div class="card-desc">采用代码定格后拉取的通用公网盲测（Round 6 / Round 5）与光伏制造场景盲测，不采用已用于内部调参的 80/125 回归集。</div>

      <!-- Group 1: Round 6 n=681 -->
      <div class="ds-group">
        <div class="ds-header">
          <div class="ds-name-wrap">
            <span class="ds-tag">真盲测 · 通用公网</span>
            <span class="ds-title">Round 6 零重叠盲测（n=681）</span>
          </div>
          <span class="ds-sub">11 源 · 500 敏感 + 181 良性</span>
        </div>
        <div class="bar-row">
          <div class="bar-name pg">PrismGuard V4.5</div>
          <div class="bar-track"><div class="bar-fill fill-pg" style="width:93.14%;"></div></div>
          <div class="bar-val pg mono"><strong>93.14%</strong> (P95 32.6ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Microsoft Presidio v2.2.366</div>
          <div class="bar-track"><div class="bar-fill fill-presidio" style="width:84.44%;"></div></div>
          <div class="bar-val mono"><strong>84.44%</strong> (P95 71.5ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Higress 本地规则范式</div>
          <div class="bar-track"><div class="bar-fill fill-higress" style="width:53.86%;"></div></div>
          <div class="bar-val mono"><strong>53.86%</strong> (召回 37.0%)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">纯正则基线</div>
          <div class="bar-track"><div class="bar-fill fill-regex" style="width:50.60%;"></div></div>
          <div class="bar-val mono"><strong>50.60%</strong> (召回 34.0%)</div>
        </div>
      </div>

      <!-- Group 2: Round 5 n=427 -->
      <div class="ds-group">
        <div class="ds-header">
          <div class="ds-name-wrap">
            <span class="ds-tag blue">未触碰 · 通用公网</span>
            <span class="ds-title">Round 5 未触碰公网盲测（n=427 · 7 源）</span>
          </div>
          <span class="ds-sub">中英 PII · 维基 · arXiv · 财经问答</span>
        </div>
        <div class="bar-row">
          <div class="bar-name pg">PrismGuard V4.5</div>
          <div class="bar-track"><div class="bar-fill fill-pg" style="width:95.33%;"></div></div>
          <div class="bar-val pg mono"><strong>95.33%</strong> (P95 24.2ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Microsoft Presidio v2.2.366</div>
          <div class="bar-track"><div class="bar-fill fill-presidio" style="width:81.09%;"></div></div>
          <div class="bar-val mono"><strong>81.09%</strong> (P95 64.2ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Higress 本地规则范式</div>
          <div class="bar-track"><div class="bar-fill fill-higress" style="width:56.12%;"></div></div>
          <div class="bar-val mono"><strong>56.12%</strong> (召回 39.0%)</div>
        </div>
      </div>

      <!-- Group 3: PV Blind n=120 -->
      <div class="ds-group">
        <div class="ds-header">
          <div class="ds-name-wrap">
            <span class="ds-tag slate">行业场景 · 光伏</span>
            <span class="ds-title">光伏制造场景盲测（n=120）</span>
          </div>
          <span class="ds-sub">工艺卡 · MES 凭据 · 客户报价 · 论文</span>
        </div>
        <div class="bar-row">
          <div class="bar-name pg">PrismGuard V4.5 (含光伏包)</div>
          <div class="bar-track"><div class="bar-fill fill-pg" style="width:99.17%;"></div></div>
          <div class="bar-val pg mono"><strong>99.17%</strong> (P95 28.3ms)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name pg" style="color:#059669; font-weight:600;">PrismGuard (建集首跑零调参)</div>
          <div class="bar-track"><div class="bar-fill fill-pg-soft" style="width:95.93%;"></div></div>
          <div class="bar-val mono"><strong>95.93%</strong> (召回 98.3%)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Higress 本地规则范式</div>
          <div class="bar-track"><div class="bar-fill fill-higress" style="width:78.79%;"></div></div>
          <div class="bar-val mono"><strong>78.79%</strong> (召回 65.0%)</div>
        </div>
        <div class="bar-row">
          <div class="bar-name">Presidio (中文企业调优 / 原生)</div>
          <div class="bar-track"><div class="bar-fill fill-presidio" style="width:67.31%;"></div></div>
          <div class="bar-val mono"><strong>67.31%</strong> / 46.32%</div>
        </div>
      </div>
      </div>

      <div class="left-takeaways">
        <div class="takeaway-box green">
          <div class="takeaway-k">Round 6 敏感召回</div>
          <div class="takeaway-v mono">95.0% vs 81.4%</div>
          <div class="takeaway-d">500 条陌生中英/财务 PII 上较 Presidio 少漏检 68 条</div>
        </div>
        <div class="takeaway-box">
          <div class="takeaway-k">公网误报与业务连续性</div>
          <div class="takeaway-v mono">0 误 403 阻断</div>
          <div class="takeaway-d">R6 良性 FPR 24.9% 低于 Presidio 31.5%，且均为可还原软脱敏</div>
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
      <!-- Top Right: Utility + Latency -->
      <div class="card">
        <div class="card-head">
          <div class="card-title">脱敏后业务可用性与延迟对比</div>
          <div class="card-meta">不仅防泄密，还要让业务能继续算账</div>
        </div>
        <div class="card-desc">对比 50 组财务毛利/价差推理与 100 条结构化标识还原，以及真实公网盲测纯 CPU P95 延迟。</div>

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

        <div class="lat-title-row">
          <span class="lat-subtitle">公网盲测纯 CPU P95 延迟（对数示意 vs 100ms 入口 SLA）</span>
          <span class="lat-sla mono">100 ms 入口红线</span>
        </div>
        <div class="lat-row">
          <div class="lat-label pg">PrismGuard V4.5</div>
          <div class="lat-track">
            <div class="sla-tag mono">100ms</div>
            <div class="sla-line"></div>
            <div class="lat-bar fill-pg" style="width:15%;"></div>
          </div>
          <div class="lat-val pg mono"><strong>24.2–32.6 ms</strong></div>
        </div>
        <div class="lat-row">
          <div class="lat-label">Microsoft Presidio</div>
          <div class="lat-track">
            <div class="sla-line"></div>
            <div class="lat-bar fill-presidio" style="width:24%;"></div>
          </div>
          <div class="lat-val mono"><strong>64.2–71.5 ms</strong></div>
        </div>
        <div class="lat-row">
          <div class="lat-label">Higress 云绿网模式*</div>
          <div class="lat-track">
            <div class="sla-line"></div>
            <div class="lat-bar" style="width:52%; background:#F59E0B;"></div>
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
      <strong>口径说明：</strong>Round 6（n=681）与 Round 5（n=427）均为未参与调参的外部公网盲测集，Microsoft Presidio v2.2.366 使用真实英文 <span class="mono">en_core_web_sm</span> + 中文 PII 识别器同机实测；光伏盲测（n=120）同步披露建集首跑零调参（95.93%）与扩充光伏规则包后（99.17%）口径（中文集 Presidio 使用 <span class="mono">spacy.blank('zh')</span>）；Higress 为本地 AC/正则模拟（非真实 Envoy 部署）；带 * 号项为公开架构规格参考，未本地安装不填虚构准确分。
    </div>
    <div class="footer-right mono">
      round6_fresh_web_vs_ds_eval.json<br/>
      real_web_thirdparty_eval.json · pv_independent_blind_eval.json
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
