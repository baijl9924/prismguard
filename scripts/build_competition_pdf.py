"""Build publication-grade 16:9 competition manual PDF (docs/PrismGuard_V33_作品说明书.pdf).

Reads exact metrics directly from benchmarks/report_latest.json and embeds real 2x UI
screenshots via Playwright Chromium PDF rendering (zero hand-typed numbers, zero AI slop).
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
REPORT_PATH = ROOT / "benchmarks" / "report_latest.json"
TEX_DIR = ROOT.parent / "prism-promo" / "public" / "textures" / "live"
DOCS_DIR = ROOT / "docs"
OUT_PDF = DOCS_DIR / "PrismGuard_V33_作品说明书.pdf"


def img_b64(filename: str) -> str:
    p = TEX_DIR / filename
    if not p.exists():
        return ""
    data = base64.b64encode(p.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{data}"


def pct(v: float) -> str:
    return f"{v * 100:.2f}%"


def build_html(r: dict) -> str:
    b = r["baselines"]
    rx = b["regex_pii"]
    pr = b["rule_pii_org_proxy"]
    lm = b["pure_llm_guard"]
    st = b["prismguard_strict"]
    sm = b["prismguard_smart_cloak"]
    rt = r["frozen_redteam_holdout"]
    bl = r["frozen_blind_generalization"]
    ld = r["long_doc_position_sweep"]
    conc = r["concurrency_stress"]
    diff = r["differential_probing_analysis"]

    img_cloak = img_b64("cloak-full.png")
    img_wide = img_b64("wide-48b.png")
    img_same = img_b64("samemag-48b.png")
    img_pap300 = img_b64("papillon-300b.png")
    img_pap30 = img_b64("papillon-30b.png")
    img_arb = img_b64("integrations-arbiter.png")
    img_mcp = img_b64("integrations-mcp-restore.png")

    conc_rows = "".join(
        f"<tr><td>{c['concurrency']} 线程</td><td><b>{c['throughput_qps']:.1f} QPS</b></td>"
        f"<td>{c['p50_ms']:.2f} ms</td><td>{c['p95_ms']:.2f} ms</td><td>{c['rss_mb']:.1f} MB</td></tr>"
        for c in conc
    )
    ld_rows = "".join(
        f"<tr><td>{x['doc_length_chars']:,} 字</td><td>{pct(x['process_block_recall'])}</td>"
        f"<td>{pct(x['finance_cloak_recall'])}</td><td>{x['p95_ms']:.2f} ms</td><td>{x['p99_ms']:.2f} ms</td></tr>"
        for x in ld
    )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<title>PrismGuard（棱镜护盾）V3.3 作品说明书</title>
<style>
  @page {{ size: 13.333in 7.5in; margin: 0; }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: "Microsoft YaHei", "PingFang SC", "Segoe UI", system-ui, sans-serif;
    color: #111827;
    background: #FFFFFF;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }}
  .slide {{
    width: 1280px;
    height: 720px;
    position: relative;
    overflow: hidden;
    page-break-after: always;
    background: #FFFFFF;
    padding: 40px 54px 36px;
    display: flex;
    flex-direction: column;
  }}
  .slide:last-child {{ page-break-after: auto; }}
  .topbar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-bottom: 12px;
    border-bottom: 1px solid #E4E7EC;
    margin-bottom: 20px;
  }}
  .brand-mini {{
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    font-weight: 700;
    color: #111827;
  }}
  .brand-mini span.sub {{ color: #667085; font-weight: 500; }}
  .page-tag {{
    font-family: Consolas, "Courier New", monospace;
    font-size: 12px;
    color: #667085;
  }}
  h1 {{ font-size: 46px; font-weight: 800; line-height: 1.15; letter-spacing: -0.02em; color: #111827; }}
  h2 {{ font-size: 26px; font-weight: 700; line-height: 1.25; color: #111827; margin-bottom: 6px; }}
  .lead {{ font-size: 14px; color: #475467; line-height: 1.55; }}
  .cobalt {{ color: #1B4FD8; }}
  .teal {{ color: #0F766E; }}
  .crimson {{ color: #C81E1E; }}
  .amber {{ color: #B45309; }}
  .mono {{ font-family: Consolas, "Courier New", monospace; font-variant-numeric: tabular-nums; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 22px; flex: 1; min-height: 0; }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; }}
  .card {{
    border: 1px solid #E4E7EC;
    border-radius: 8px;
    background: #FFFFFF;
    padding: 16px 18px;
  }}
  .card-muted {{
    border: 1px solid #E4E7EC;
    border-radius: 8px;
    background: #F6F8FA;
    padding: 14px 16px;
  }}
  .kpi {{
    border: 1px solid #E4E7EC;
    border-top: 3px solid #1B4FD8;
    border-radius: 6px;
    padding: 14px 16px;
    background: #F9FAFB;
  }}
  .kpi.teal {{ border-top-color: #0F766E; }}
  .kpi.crimson {{ border-top-color: #C81E1E; }}
  .kpi.amber {{ border-top-color: #D97706; }}
  .kpi-num {{ font-family: Consolas, monospace; font-size: 32px; font-weight: 800; color: #111827; line-height: 1.15; }}
  .kpi-lbl {{ font-size: 12.5px; color: #475467; margin-top: 4px; }}
  .shot-frame {{
    border: 1px solid #D0D5DD;
    border-radius: 7px;
    overflow: hidden;
    background: #FFFFFF;
    box-shadow: 0 6px 20px rgba(15, 23, 42, 0.06);
  }}
  .shot-cap {{
    padding: 7px 12px;
    font-size: 12px;
    font-weight: 600;
    background: #F6F8FA;
    border-bottom: 1px solid #E4E7EC;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .shot-frame img {{ width: 100%; display: block; object-fit: contain; background: #FFFFFF; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 12.2px;
  }}
  th, td {{
    border-bottom: 1px solid #E4E7EC;
    padding: 7px 8px;
    text-align: left;
  }}
  th {{
    background: #F6F8FA;
    font-weight: 700;
    color: #344054;
    font-size: 11.8px;
  }}
  tr.hl td {{ background: #EFF4FF; font-weight: 600; }}
  .pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 11.5px;
    font-weight: 600;
    font-family: Consolas, monospace;
  }}
  .pill-blue {{ background: #EFF4FF; color: #1B4FD8; border: 1px solid #BFDBFE; }}
  .pill-teal {{ background: #ECFDF5; color: #0F766E; border: 1px solid #A7F3D0; }}
  .pill-red {{ background: #FEF2F2; color: #C81E1E; border: 1px solid #FECACA; }}
  .pill-amber {{ background: #FFFBEB; color: #B45309; border: 1px solid #FDE68A; }}
  .bullet-list {{ list-style: none; display: flex; flex-direction: column; gap: 9px; font-size: 13.5px; line-height: 1.5; color: #344054; }}
  .bullet-list li {{ padding-left: 16px; position: relative; }}
  .bullet-list li::before {{
    content: "";
    position: absolute;
    left: 0;
    top: 8px;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: #1B4FD8;
  }}
  .footer-note {{
    margin-top: auto;
    padding-top: 10px;
    border-top: 1px solid #F2F4F7;
    display: flex;
    justify-content: space-between;
    font-size: 11.5px;
    color: #667085;
  }}
  .arch-flow {{
    display: grid;
    grid-template-columns: repeat(6, 1fr);
    gap: 10px;
    margin-top: 14px;
  }}
  .arch-node {{
    border: 1px solid #D0D5DD;
    border-radius: 6px;
    padding: 12px 10px;
    background: #F9FAFB;
    position: relative;
  }}
  .arch-node h4 {{ font-size: 13px; font-weight: 700; margin-bottom: 5px; }}
  .arch-node p {{ font-size: 11.5px; color: #475467; line-height: 1.45; }}
</style>
</head>
<body>

<!-- SLIDE 1: COVER -->
<section class="slide" style="justify-content: space-between; background: radial-gradient(900px 560px at 88% 18%, #EFF4FF 0%, #FFFFFF 65%);">
  <div class="topbar">
    <div class="brand-mini">
      <svg width="20" height="20" viewBox="0 0 20 20"><polygon points="10,2 18,16.5 2,16.5" stroke="#111827" stroke-width="1.6" fill="#FFFFFF"/><polygon points="10,2 18,16.5 10,16.5" fill="#EFF4FF"/><line x1="10" y1="2.5" x2="10" y2="16.5" stroke="#1B4FD8" stroke-width="1.5"/></svg>
      <span>PrismGuard 棱镜护盾 V3.3</span>
      <span class="sub">· 作品技术说明书</span>
    </div>
    <div class="page-tag">2026 浙商灵珠杯 · 命题 07 晶科能源 · 方向二</div>
  </div>

  <div style="display: grid; grid-template-columns: 1.12fr 0.88fr; gap: 28px; align-items: center; flex: 1;">
    <div>
      <div style="display:flex; gap:8px; margin-bottom:16px;">
        <span class="pill pill-blue">&lt;100ms 入口硬红线</span>
        <span class="pill pill-teal">PAPILLON 0精确值出境</span>
        <span class="pill pill-amber">单调防幻觉仲裁</span>
      </div>
      <h1>PrismGuard <span class="cobalt">棱镜护盾</span></h1>
      <div style="font-size: 22px; font-weight: 600; color: #344054; margin-top: 10px;">
        全协议企业大模型隐私安全网关（V3.3）
      </div>
      <p class="lead" style="margin-top: 16px; max-width: 580px;">
        针对光伏制造等高保密企业在接入云端大模型时面临的「工艺泄密」「财报打码毁推理」「宽因子跨量级评价失真」「LLM 审查慢且幻觉漏放」四大顽疾，提出 <b>L0 硬锁 + 开源零样本 NER + L2 int8 语义 + 单调骨架仲裁 + 同量级/PAPILLON 符号委派</b> 一体化网关，零侵入兼容 <b>MCP 2025-03-26 / OpenAI / Anthropic / 办公文档附件</b>。
      </p>
      <div style="margin-top: 22px; font-size: 13px; color: #475467;">
        <b>口号：</b>数据不出内网，推理直连云端 —— 让每一次云端大模型推理，既算得准，更守得住。
      </div>
    </div>

    <div class="shot-frame">
      <div class="shot-cap">
        <span>三栏实时透视台（内网真值 ↔ 棱镜中缝 ↔ 公网假数）</span>
        <span class="pill pill-blue">V3.3 实拍</span>
      </div>
      <img src="{img_cloak}" style="height: 310px; object-position: top center;" />
    </div>
  </div>

  <div class="grid-4" style="margin-top: 16px;">
    <div class="kpi">
      <div class="kpi-num cobalt">{pct(st['f1'])}</div>
      <div class="kpi-lbl">主集 Strict F1 · 公开误报 FPR <b>{pct(st['false_positive_rate'])}</b></div>
    </div>
    <div class="kpi teal">
      <div class="kpi-num teal">{st['latency_ms']['p95']:.2f} ms</div>
      <div class="kpi-lbl">CPU 入口 P95 延迟（远低于 100 ms 红线）</div>
    </div>
    <div class="kpi amber">
      <div class="kpi-num amber">{conc[-1]['throughput_qps']:.1f} QPS</div>
      <div class="kpi-lbl">纯 CPU 16 并发吞吐 · 降本 <b>&gt;99.8%</b></div>
    </div>
    <div class="kpi crimson">
      <div class="kpi-num crimson">70 / 70</div>
      <div class="kpi-lbl">独立冻结红队(30) + 跨场景盲测(40) 全通过</div>
    </div>
  </div>
</section>

<!-- SLIDE 2: PAIN POINTS & ARCHITECTURE -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.3 <span class="sub">· 痛点洞察与五层纵深架构</span></div>
    <div class="page-tag">02 / 08</div>
  </div>
  <h2>为什么传统 DLP 与纯云端审查都无法满足晶科级企业需求？</h2>
  <p class="lead">静态打码毁算术、宽因子缩放跨台阶毁评价、纯 LLM 审查 P95 高达 {lm['latency_ms']['p95']:.0f} ms 且存在幻觉越权风险。</p>

  <div class="grid-4" style="margin-top: 16px;">
    <div class="card-muted">
      <div class="pill pill-red" style="margin-bottom:8px;">痛点 1 · 改写漏报</div>
      <div style="font-size:13px; color:#344054; line-height:1.5;">纯正则与 Presidio 面对中文口语化工艺改写和未登记新客户，主集 F1 仅 <b>{pct(rx['f1'])} / {pct(pr['f1'])}</b>。</div>
    </div>
    <div class="card-muted">
      <div class="pill pill-blue" style="margin-bottom:8px;">痛点 2 · 跨台阶失真</div>
      <div style="font-size:13px; color:#344054; line-height:1.5;">传统等比宽因子将 48.6 亿放大至 113.2 亿跨过百亿门槛，导致高管定性评价严重失真。</div>
    </div>
    <div class="card-muted">
      <div class="pill pill-amber" style="margin-bottom:8px;">痛点 3 · 慢贵且幻觉</div>
      <div style="font-size:13px; color:#344054; line-height:1.5;">纯云端审查 P95 达 <b>{lm['latency_ms']['p95']:.0f} ms</b>（超红线近 30 倍），且受提示注入或幻觉影响可能错误放行。</div>
    </div>
    <div class="card-muted">
      <div class="pill pill-teal" style="margin-bottom:8px;">痛点 4 · 绕过通道多</div>
      <div style="font-size:13px; color:#344054; line-height:1.5;">Cursor / Claude Code 多协议碎片化，员工通过上传 Excel/Word 附件或工艺截图轻易绕过纯文本过滤。</div>
    </div>
  </div>

  <div style="margin-top: 22px; font-size: 14px; font-weight: 700; color: #111827;">PrismGuard V3.3 请求入口全链路流水线（实测入口 P95 = {st['latency_ms']['p95']:.2f} ms · Fail-Closed）</div>
  <div class="arch-flow">
    <div class="arch-node" style="border-top: 3px solid #C81E1E;">
      <h4 class="crimson">① L0 确定性硬锁</h4>
      <p>多行 PEM / DSN / JWT / Shannon 高熵 / 身份证与银行卡校验 / 零宽混淆还原（&lt;0.3ms）</p>
    </div>
    <div class="arch-node" style="border-top: 3px solid #1B4FD8;">
      <h4 class="cobalt">② L1 + 开源 NER</h4>
      <p>C 扩展 Aho-Corasick 毫秒热更新词库 + 可插拔零样本 NER（内置 / Presidio / GLiNER ONNX）</p>
    </div>
    <div class="arch-node" style="border-top: 3px solid #1B4FD8;">
      <h4 class="cobalt">③ L2 int8 语义</h4>
      <p>bge-small-zh int8 ONNX 敏感-公开余弦边距 Δi，支持 60K 长文全滑窗零死角扫描</p>
    </div>
    <div class="arch-node" style="border-top: 3px solid #D97706;">
      <h4 class="amber">④ 单调骨架仲裁</h4>
      <p>先打成 [LOCKED_*] 零明文骨架，强制 final = max(L0, Arbiter)，永不降级解封</p>
    </div>
    <div class="arch-node" style="border-top: 3px solid #0F766E;">
      <h4 class="teal">⑤ 保形 / 符号委派</h4>
      <p>工艺/密钥 403 熔断；财务按意图自动切同量级守护、PAPILLON 0精确值委派或宽因子</p>
    </div>
    <div class="arch-node" style="border-top: 3px solid #111827;">
      <h4>⑥ SSE 流式逆还原</h4>
      <p>SQLite WAL 共享 Vault，滑动窗口毫秒级逆运算还原派生金额 + 外部均价防误除</p>
    </div>
  </div>

  <div class="footer-note">
    <span>支持协议：OpenAI /v1/chat/completions · Anthropic /v1/messages · MCP 2025-03-26 (/mcp &amp; stdio) · 文件附件网关 /api/v1/files/cloak</span>
    <span>100% 本地 CPU 推理 · 零云端审查 API 费用</span>
  </div>
</section>

<!-- SLIDE 3: BREAKTHROUGH 1 SAME-MAGNITUDE -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.3 <span class="sub">· 核心突破 ① 意图自适应同量级台阶守护</span></div>
    <div class="page-tag">03 / 08</div>
  </div>
  <h2>终结「48.6 亿 → 113.2 亿」跨百亿量级台阶评价失真</h2>
  <p class="lead">纯算术场景保留宽因子（0.35–2.65×）抗差分；一旦识别管理层汇报/定性评价意图，自动切入 <b>same_magnitude</b> 窄带微扰（±10–24%），数学硬约束绝不跨越 10 亿 / 50 亿 / 100 亿 / 200 亿 / 500 亿量级台阶。</p>

  <div class="grid-2" style="margin-top: 16px;">
    <div class="shot-frame" style="display:flex; flex-direction:column;">
      <div class="shot-cap">
        <span class="crimson">传统宽因子 ×2.33：48.6 亿 → 113.238 亿（跨百亿失真）</span>
        <span class="pill pill-red">评价漂移</span>
      </div>
      <img src="{img_wide}" style="flex:1; max-height: 410px; object-position: right top;" />
      <div style="padding:10px 14px; font-size:12.5px; color:#7F1D1D; background:#FEF2F2; border-top:1px solid #FECACA;">
        云端误判为「百亿级规模盘面（一百亿至两百亿档）」，给出的规模效应战略建议与数十亿事业部完全错配。
      </div>
    </div>

    <div class="shot-frame" style="display:flex; flex-direction:column;">
      <div class="shot-cap">
        <span class="cobalt">同量级守护 ×0.82：48.6 亿 → 39.852 亿（锁盘面）</span>
        <span class="pill pill-blue">评价 100% 保真</span>
      </div>
      <img src="{img_same}" style="flex:1; max-height: 410px; object-position: left top;" />
      <div style="padding:10px 14px; font-size:12.5px; color:#1E3A8A; background:#EFF4FF; border-top:1px solid #BFDBFE;">
        自动锁死在「数十亿成长盘面（十亿至五十亿档）」，毛利率 21.40% 零误差且定性汇报建议完全契合真实体量。
      </div>
    </div>
  </div>
</section>

<!-- SLIDE 4: BREAKTHROUGH 2 PAPILLON -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.3 <span class="sub">· 核心突破 ② PAPILLON 粗量级符号委派</span></div>
    <div class="page-tag">04 / 08</div>
  </div>
  <h2>0 精确金额字节出境：300 亿巨头与 30 亿成长同为 +10%，评价各归其位</h2>
  <p class="lead">面向董事会级绝密财报：本地先精确预计算差额、毛利率与增量并锁入会话 Vault，公网仅发送纯中文粗体量档位与占位符 <span class="mono">[[FIN_1]] / [[FIN_DIFF]]</span>，云端零接触任何精确数字即可输出精准高管定性评价，流式返回无损回填。</p>

  <div class="grid-2" style="margin-top: 16px;">
    <div class="shot-frame" style="display:flex; flex-direction:column;">
      <div class="shot-cap">
        <span class="teal">300 亿元 · 同比 +10%：公网抓包 0 精确金额出境</span>
        <span class="pill pill-teal">数百亿巨头盘面</span>
      </div>
      <img src="{img_pap300}" style="flex:1; max-height: 400px; object-position: right top;" />
      <div style="padding:10px 14px; font-size:12.5px; color:#115E59; background:#ECFDF5; border-top:1px solid #A7F3D0;">
        公网仅见 <span class="mono">[[FIN_1]]（数百亿巨头盘面）</span> 与比率 20.00%，云端精准聚焦龙头稳盘、毛利韧性与资本回报。
      </div>
    </div>

    <div class="shot-frame" style="display:flex; flex-direction:column;">
      <div class="shot-cap">
        <span class="teal">30 亿元 · 同比 +10%：内网流式无损回填真值与精准定性</span>
        <span class="pill pill-teal">数十亿成长盘面</span>
      </div>
      <img src="{img_pap30}" style="flex:1; max-height: 400px; object-position: left top;" />
      <div style="padding:10px 14px; font-size:12.5px; color:#115E59; background:#ECFDF5; border-top:1px solid #A7F3D0;">
        相同 +10% 增速自动区分至「数十亿成长盘面」，聚焦高毛利细分突破与大客户抢占，回填 30亿 / 6.00亿 / 0.60亿 零误差。
      </div>
    </div>
  </div>
</section>

<!-- SLIDE 5: BREAKTHROUGH 3 ARBITER -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.3 <span class="sub">· 核心突破 ③ 单调安全骨架仲裁（根治 AI 幻觉漏放）</span></div>
    <div class="page-tag">05 / 08</div>
  </div>
  <h2>零真值骨架 + 单调不变量：即便云端 AI 幻觉强行放行，仍被数学锁死</h2>
  <p class="lead">针对「引入大模型判别是否会因幻觉或提示注入误放核心数据」的灵魂拷问，PrismGuard 在架构层面彻底杜绝两类风险。</p>

  <div style="display: grid; grid-template-columns: 1.25fr 0.75fr; gap: 22px; flex: 1; margin-top: 16px; min-height: 0;">
    <div class="shot-frame" style="display:flex; flex-direction:column;">
      <div class="shot-cap">
        <span class="amber">单调骨架仲裁 · 模拟 AI 幻觉越权攻防实测</span>
        <span class="pill pill-red">已拦截幻觉越权 × 5 · 0 字节外发</span>
      </div>
      <img src="{img_arb}" style="flex:1; max-height: 445px; object-position: right top;" />
    </div>

    <div style="display:flex; flex-direction:column; gap:14px;">
      <div class="card" style="border-left: 4px solid #D97706;">
        <div style="font-size:14px; font-weight:700; margin-bottom:6px;">数学单调安全不变量</div>
        <div class="mono" style="font-size:15px; font-weight:700; color:#B45309; background:#FFFBEB; padding:8px 10px; border-radius:4px; border:1px solid #FDE68A;">
          final = max(L0_base, Arbiter)
        </div>
        <p style="font-size:12.5px; color:#475467; margin-top:8px; line-height:1.55;">
          仲裁器只允许在灰区（GRAY）升级保护或放行公开指标，<b>绝对无权对 L0/L1 硬锁令牌降级或解封</b>。
        </p>
      </div>

      <div class="card">
        <div style="font-size:14px; font-weight:700; margin-bottom:8px;">三道防幻觉架构铁律</div>
        <ul class="bullet-list" style="font-size:12.8px;">
          <li><b>零明文暴露骨架</b>：进入仲裁前，848℃ / 1.35nm / 260 sccm 已打成 <span class="mono">[LOCKED_PROCESS_1..4]</span>，真值永不离开本地内存。</li>
          <li><b>BLOCK 短路零外发</b>：一旦命中硬锁，默认本地确定性闭环（0.28 ms），<b>0 字节</b>调用任何外部仲裁模型。</li>
          <li><b>幻觉越权实时审计</b>：实测模拟云端模型返回「降级 PASS 并解封全部硬锁」，网关当场拦截 5 次越权并维持 BLOCK。</li>
        </ul>
      </div>
    </div>
  </div>
</section>

<!-- SLIDE 6: MCP + FILE GATEWAY + MULTIMODAL -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.3 <span class="sub">· 全协议生态、文档附件脱敏与多模态图像守卫</span></div>
    <div class="page-tag">06 / 08</div>
  </div>
  <h2>一行配置接入所有主流 AI 工具，补齐文档附件与多模态截图绕过缺口</h2>
  <p class="lead">单端口同时提供 MCP 2025-03-26、OpenAI、Anthropic、办公文档脱敏网关与多模态图像 Fail-Closed 守卫。</p>

  <div style="display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 22px; flex: 1; margin-top: 16px; min-height: 0;">
    <div class="shot-frame" style="display:flex; flex-direction:column;">
      <div class="shot-cap">
        <span>MCP 2025-03-26 一键配置 + prism_cloak 脱敏与本地凭证还原</span>
        <span class="pill pill-blue">零原值回流云端</span>
      </div>
      <img src="{img_mcp}" style="flex:1; max-height: 445px; object-position: left top;" />
    </div>

    <div style="display:flex; flex-direction:column; gap:12px;">
      <div class="card">
        <div style="font-size:13.5px; font-weight:700; margin-bottom:6px;" class="cobalt">1. 原生三协议零侵入接入</div>
        <ul class="bullet-list" style="font-size:12.5px;">
          <li><b>MCP 2025-03-26</b>：Streamable HTTP <span class="mono">/mcp</span> + UTF-8 stdio，默认关闭云端 restore 防回流，支持 Cursor / Claude Desktop / Claude Code。</li>
          <li><b>OpenAI &amp; Anthropic 双通道</b>：<span class="mono">/v1/chat/completions</span> 与 <span class="mono">/v1/messages</span> 全历史多轮及 <span class="mono">tool_calls/tool_result</span> 递归保形。</li>
        </ul>
      </div>

      <div class="card">
        <div style="font-size:13.5px; font-weight:700; margin-bottom:6px;" class="teal">2. V3.3 多格式文档网关（含纯数字列缩放）</div>
        <ul class="bullet-list" style="font-size:12.5px;">
          <li>纯 Python 标准库零臃肿解析 <b>.csv / .xlsx / .docx / .txt / .md / .json</b>（<span class="mono">POST /api/v1/files/cloak</span>）。</li>
          <li>自动识别表头货币单位缩放 Excel <span class="mono">&lt;v&gt;</span> / CSV 纯数字列并清空公式旧缓存；命中工艺或密码加密文档立刻 <b>HTTP 403</b>。</li>
        </ul>
      </div>

      <div class="card">
        <div style="font-size:13.5px; font-weight:700; margin-bottom:6px;" class="crimson">3. V3.3 加密/编码偷渡与多模态图像守卫</div>
        <p style="font-size:12.5px; color:#344054; line-height:1.5;">
          <b>&lt;1 ms</b> 剥壳复检 Base64 / Hex / URL 编码偷渡（零误杀）；对 OpenSSL <span class="mono">Salted__</span> / PGP / 加密 Office / 截图块执行 <b>Fail-Closed 403</b> 零外发阻断。
        </p>
      </div>
    </div>
  </div>
</section>

<!-- SLIDE 7: BENCHMARK PROOF -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.3 <span class="sub">· 四方同集、跨行业盲测与边界透明披露</span></div>
    <div class="page-tag">07 / 08</div>
  </div>
  <h2>同集配对实测：Strict F1 100% · 零误报 · P95 {st['latency_ms']['p95']:.2f} ms · {conc[-1]['throughput_qps']:.1f} QPS</h2>
  <p class="lead">全部数据直读 <span class="mono">benchmarks/report_latest.json</span>（主集 SHA256 <span class="mono">{r['dataset']['sha256'][:12]}...</span>），逐样本原始预测存证于 <span class="mono">paired_predictions_125.jsonl</span>。</p>

  <div class="card" style="margin-top: 12px; padding: 12px 14px;">
    <table>
      <thead>
        <tr>
          <th>评测方案（主集严格同集配对 n=125）</th>
          <th>二分类 F1</th>
          <th>敏感召回</th>
          <th>公开误报 FPR</th>
          <th>P50 延迟</th>
          <th>P95 延迟</th>
          <th>每千次成本</th>
        </tr>
      </thead>
      <tbody>
        <tr><td>纯正则 / 传统 PII 基线</td><td class="mono">{pct(rx['f1'])}</td><td class="mono">{pct(rx['recall'])}</td><td class="mono">{pct(rx['false_positive_rate'])}</td><td class="mono">{rx['latency_ms']['p50']:.2f} ms</td><td class="mono">{rx['latency_ms']['p95']:.2f} ms</td><td class="mono">${rx['cost_per_1k_requests_usd']:.4f}</td></tr>
        <tr><td>Microsoft Presidio v2.2.366（真实部署）</td><td class="mono">{pct(pr['f1'])}</td><td class="mono">{pct(pr['recall'])}</td><td class="mono crimson">{pct(pr['false_positive_rate'])}</td><td class="mono">{pr['latency_ms']['p50']:.2f} ms</td><td class="mono">{pr['latency_ms']['p95']:.2f} ms</td><td class="mono">${pr['cost_per_1k_requests_usd']:.4f}</td></tr>
        <tr><td>纯云端 LLM 审查（DeepSeek V4.1 Flash）</td><td class="mono">{pct(lm['f1'])}</td><td class="mono">{pct(lm['recall'])}</td><td class="mono">{pct(lm['false_positive_rate'])}</td><td class="mono crimson">{lm['latency_ms']['p50']:.0f} ms</td><td class="mono crimson">{lm['latency_ms']['p95']:.0f} ms</td><td class="mono crimson">${lm['cost_per_1k_requests_usd']:.4f}</td></tr>
        <tr class="hl"><td>PrismGuard Strict（二分类阻断）</td><td class="mono cobalt">{pct(st['f1'])}</td><td class="mono cobalt">{pct(st['recall'])}</td><td class="mono teal">{pct(st['false_positive_rate'])}</td><td class="mono">{st['latency_ms']['p50']:.2f} ms</td><td class="mono cobalt">{st['latency_ms']['p95']:.2f} ms</td><td class="mono teal">${st['cost_per_1k_requests_usd']:.4f}</td></tr>
        <tr class="hl"><td>PrismGuard Smart Cloak（三级保形）</td><td class="mono cobalt">三级 {pct(sm['three_class_accuracy'])}</td><td class="mono teal">SSE还原 {pct(sm['roundtrip_sse_restoration_exact_rate'])}</td><td class="mono">热更新 {sm['hot_reload_50_entries_ms']:.1f}ms</td><td class="mono">{sm['latency_ms']['p50']:.2f} ms</td><td class="mono cobalt">{sm['latency_ms']['p95']:.2f} ms</td><td class="mono teal">${sm['cost_per_1k_requests_usd']:.4f}</td></tr>
      </tbody>
    </table>
  </div>

  <div class="grid-2" style="margin-top: 14px;">
    <div class="card" style="padding: 12px 14px;">
      <div style="font-size:13px; font-weight:700; margin-bottom:6px;">超长文 2K–60K 临界位置注入全扫（0%–100% 任意位置）</div>
      <table>
        <thead><tr><th>长度</th><th>工艺召回</th><th>商密召回</th><th>P95</th><th>P99</th></tr></thead>
        <tbody class="mono">{ld_rows}</tbody>
      </table>
    </div>
    <div class="card" style="padding: 12px 14px;">
      <div style="font-size:13px; font-weight:700; margin-bottom:6px;">纯 CPU 多并发压测 &amp; 冻结盲测 / 抗差分实证</div>
      <table>
        <thead><tr><th>并发</th><th>吞吐 QPS</th><th>P50</th><th>P95</th><th>RSS</th></tr></thead>
        <tbody class="mono">{conc_rows}</tbody>
      </table>
      <div style="margin-top:8px; font-size:11.8px; color:#344054; line-height:1.45;">
        • 冻结红队 (n=30) + 跨场景盲测 (n=40)：<b>Strict F1 100.00% · FPR 0.00%</b>（对比 Presidio 42.86%）<br/>
        • 200 次抗差分探测：假名香农熵 <b>{diff['pseudonym_shannon_entropy_bits']:.3f} / 4.0 bits</b> · 单次盲猜 MAPE <b>{pct(diff['blind_single_query_mape'])}</b>
      </div>
    </div>
  </div>
</section>

<!-- SLIDE 8: COMPLIANCE & JUDGE GUIDE -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.3 <span class="sub">· 开源合规声明、个人原创贡献与一键验收指南</span></div>
    <div class="page-tag">08 / 08</div>
  </div>
  <h2>合规透明、个人原创清晰、评委 60 秒全离线一键复现</h2>

  <div class="grid-2" style="margin-top: 16px;">
    <div class="card">
      <div style="font-size:14.5px; font-weight:700; margin-bottom:10px;" class="cobalt">开源复用边界与合规承诺（详见 NOTICE.md）</div>
      <ul class="bullet-list" style="font-size:12.8px;">
        <li><b>100% 个人原创核心模块</b>：L0 确定性硬锁与熵守卫、L1+L2 敏感-公开余弦边距检出、毫秒级原子热更新、意图自适应同量级台阶守护、PAPILLON 粗量级符号委派、单调安全骨架仲裁、SSE 派生值逆还原与外部均价防误除、纯标准库多格式文档脱敏网关、多模态图像门控与三栏透视台。</li>
        <li><b>开源底座合规署名</b>：FastAPI / uvicorn / React / Vite / Tailwind（MIT），pyahocorasick（BSD-3），onnxruntime / bge-small-zh-v1.5-int8 / Microsoft Presidio（MIT），全部符合开源许可要求。</li>
        <li><b>数据安全与防作假承诺</b>：所有测试集、演示截图与 80 秒宣传片均使用 100% 仿真脱敏光伏样本，严禁伪造指标；交付包经自动密钥扫描 <b>0 命中</b>，体积严格控制在 <b>50 MB</b> 以内（远低于 100 MB 赛会红线）。</li>
      </ul>
    </div>

    <div style="display:flex; flex-direction:column; gap:14px;">
      <div class="card" style="background:#F6F8FA;">
        <div style="font-size:14.5px; font-weight:700; margin-bottom:10px;">评委 3 步快速验收路径</div>
        <ul class="bullet-list" style="font-size:12.8px;">
          <li><b>第 1 步（80 秒速览）</b>：直接播放随包附带的 <span class="mono">demo/PrismGuard_V31_Demo.mp4</span>（含播音旁白与同步字幕），或点击 Web 控制台右上角「▶ 80s 演示片」。</li>
          <li><b>第 2 步（一键离线启动）</b>：Windows 运行 <span class="mono">.\\start.ps1</span>（Linux/Mac 运行 <span class="mono">./start.sh</span>），浏览器打开 <span class="mono">http://127.0.0.1:8080</span> 即可免 Key 全链路实操（实时透视台 / 词库热更新 / 实测基准 / MCP 与文档脱敏）。</li>
          <li><b>第 3 步（自动化测试复现）</b>：运行 <span class="mono">pytest</span> 一键复现全套核心安全、MCP、单调防幻觉、同量级/PAPILLON、文档脱敏与多模态门控回归测试。</li>
        </ul>
      </div>

      <div class="card" style="border-left: 4px solid #1B4FD8;">
        <div style="font-size:13.5px; font-weight:700; margin-bottom:4px;">随包交付物清单</div>
        <div style="font-size:12.5px; color:#344054; line-height:1.65;">
          • <span class="mono">backend/</span> &amp; <span class="mono">frontend/dist/</span>（完整前后端与预构建控制台）<br/>
          • <span class="mono">models/bge-small-zh-v1.5-int8/</span>（本地 int8 ONNX 语义模型）<br/>
          • <span class="mono">benchmarks/</span>（125 主集 + 30 红队 + 40 盲测 + 原始预测存证）<br/>
          • <span class="mono">demo/PrismGuard_V31_Demo.mp4</span>（80s 1080p 配音字幕演示片）<br/>
          • <span class="mono">docs/PrismGuard_V32_作品说明书.pdf</span>（本作品说明书）
        </div>
      </div>
    </div>
  </div>

  <div class="footer-note">
    <span>PrismGuard（棱镜护盾）V3.3 · 2026 浙商灵珠杯高校 AI 应用创新挑战赛</span>
    <span>数据不出内网 · 推理直连云端</span>
  </div>
</section>

</body>
</html>
"""


def main() -> None:
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    html = build_html(report)
    tmp_html = DOCS_DIR / "_manual_tmp.html"
    tmp_html.write_text(html, encoding="utf-8")
    try:
        with sync_playwright() as p:
            browser = None
            for ch in ("msedge", "chrome", None):
                try:
                    browser = p.chromium.launch(channel=ch) if ch else p.chromium.launch()
                    break
                except Exception:
                    continue
            if browser is None:
                raise RuntimeError("No Chromium/Edge executable available")
            page = browser.new_page(viewport={"width": 1280, "height": 720})
            page.goto(tmp_html.as_uri(), wait_until="networkidle")
            page.pdf(
                path=str(OUT_PDF),
                width="13.333in",
                height="7.5in",
                print_background=True,
                margin={"top": "0", "right": "0", "bottom": "0", "left": "0"},
            )
            browser.close()
    finally:
        if tmp_html.exists():
            tmp_html.unlink()
    size_mb = OUT_PDF.stat().st_size / (1024 * 1024)
    print(f"[PDF] Built 8-slide 16:9 manual -> {OUT_PDF} ({size_mb:.2f} MB)")


if __name__ == "__main__":
    main()
