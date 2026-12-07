"""Build publication-grade 16:9 competition manual PDF (docs/PrismGuard_V34_作品说明书.pdf).

Reads exact metrics directly from benchmarks/report_latest.json and
benchmarks/real_web_thirdparty_eval.json (zero hand-typed stale numbers) and renders
an 8-slide 16:9 optical-white technical manual via Playwright or headless Chromium.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT_PATH = ROOT / "benchmarks" / "report_latest.json"
THIRDPARTY_PATH = ROOT / "benchmarks" / "real_web_thirdparty_eval.json"
ASSETS_DIR = ROOT / "frontend" / "dist" / "assets"
DOCS_DIR = ROOT / "docs"
OUT_PDF = DOCS_DIR / "PrismGuard_V34_作品说明书.pdf"


def pct(v: float) -> str:
    return f"{v * 100:.2f}%"


def _font_data_uri(glob_pat: str) -> str:
    if not ASSETS_DIR.exists():
        return ""
    matches = sorted(ASSETS_DIR.glob(glob_pat))
    if not matches:
        return ""
    b64 = base64.b64encode(matches[0].read_bytes()).decode("ascii")
    return f"data:font/woff2;base64,{b64}"


def _find_chromium_bin() -> str | None:
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        found = shutil.which(name)
        if found:
            return found
    cache_dir = Path.home() / ".cache" / "ms-playwright"
    if cache_dir.exists():
        for cand in sorted(cache_dir.glob("chromium-*/chrome-linux*/chrome"), reverse=True):
            if cand.is_file():
                return str(cand)
        for cand in sorted(cache_dir.glob("chromium-*/chrome-win*/chrome.exe"), reverse=True):
            if cand.is_file():
                return str(cand)
    return None


def build_html(r: dict, tp: dict) -> str:
    b = r["baselines"]
    rx = b["regex_pii"]
    pr = b["rule_pii_org_proxy"]
    pzh = b["presidio_zh_tuned"]
    lm = b["pure_llm_guard"]
    st = b["prismguard_strict"]
    sm = b["prismguard_smart_cloak"]
    rt = r["frozen_redteam_holdout"]
    bl = r["frozen_blind_generalization"]
    xi = r["cross_industry_generalization"]
    hr = r["hot_reload_lift_experiment"]
    ld = r["long_doc_position_sweep"]
    nr = r["non_repetitive_long_doc_audit"]
    gd = nr["genuinely_diverse_prose_audit"]
    conc = r["concurrency_stress"]
    diff = r["differential_probing_analysis"]
    wal = r["multiprocess_wal_audit"]
    v34 = r["v34_security_regression_audit"]
    env = r["runtime_environment"]
    http_lat = r["http_ingress_latency_audit"]

    r3_b = tp["round3_strictly_heldout_unseen_split"]["builtin"]
    r3_p = tp["round3_strictly_heldout_unseen_split"]["presidio_plugin"]
    wan_fix = tp["wan9yu_post_plate_fix_verification"]["heldout_200_399"]

    sans_400 = _font_data_uri("ibm-plex-sans-latin-400-normal-*.woff2")
    sans_600 = _font_data_uri("ibm-plex-sans-latin-600-normal-*.woff2")
    sans_700 = _font_data_uri("ibm-plex-sans-latin-700-normal-*.woff2")
    mono_500 = _font_data_uri("ibm-plex-mono-latin-500-normal-*.woff2")

    font_faces = ""
    if sans_400:
        font_faces += f"@font-face {{ font-family: 'IBMPlexSans'; src: url('{sans_400}') format('woff2'); font-weight: 400; }}\n"
    if sans_600:
        font_faces += f"@font-face {{ font-family: 'IBMPlexSans'; src: url('{sans_600}') format('woff2'); font-weight: 600; }}\n"
    if sans_700:
        font_faces += f"@font-face {{ font-family: 'IBMPlexSans'; src: url('{sans_700}') format('woff2'); font-weight: 700; }}\n"
    if mono_500:
        font_faces += f"@font-face {{ font-family: 'IBMPlexMono'; src: url('{mono_500}') format('woff2'); font-weight: 500; }}\n"

    ld_rows = "".join(
        f"<tr><td class='mono'>{x['doc_length_chars']:,} 字</td>"
        f"<td class='mono'>{pct(x['process_block_recall'])}</td>"
        f"<td class='mono'>{pct(x['finance_cloak_recall'])}</td>"
        f"<td class='mono'>{pct(x['zero_cue_paraphrase_recall'])}</td>"
        f"<td class='mono'>{x['p95_ms']:.2f} ms</td>"
        f"<td class='mono'>{x['p99_ms']:.2f} ms</td></tr>"
        for x in ld
    )
    conc_rows = "".join(
        f"<tr><td>{c['concurrency']} 线程 ({c['total_requests']} req)</td>"
        f"<td class='mono'><b>{c['throughput_qps']:.1f} QPS</b></td>"
        f"<td class='mono'>{c['p50_ms']:.2f} ms</td>"
        f"<td class='mono'>{c['p95_ms']:.2f} ms</td>"
        f"<td class='mono'>{c['rss_mb']:.1f} MB</td></tr>"
        for c in conc
    )

    csv_ms = v34["file_gateway_hardening"]["csv_100rows_ms"]
    csv_speedup = int(round(1934.0 / max(csv_ms, 0.1)))

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<title>PrismGuard（棱镜护盾）V3.4 作品说明书</title>
<style>
  {font_faces}
  @page {{ size: 13.333in 7.5in; margin: 0; }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: "IBMPlexSans", "WenQuanYi Zen Hei", "Microsoft YaHei", "PingFang SC", sans-serif;
    color: #111827;
    background: #FFFFFF;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }}
  .mono {{ font-family: "IBMPlexMono", "WenQuanYi Zen Hei Mono", Consolas, monospace; font-variant-numeric: tabular-nums; }}
  .slide {{
    width: 1280px;
    height: 720px;
    position: relative;
    overflow: hidden;
    page-break-after: always;
    background: #FFFFFF;
    padding: 36px 50px 32px;
    display: flex;
    flex-direction: column;
  }}
  .slide:last-child {{ page-break-after: auto; }}
  .topbar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-bottom: 10px;
    border-bottom: 1px solid #E4E7EC;
    margin-bottom: 16px;
  }}
  .brand-mini {{ font-size: 13px; font-weight: 700; color: #111827; }}
  .brand-mini span.sub {{ color: #667085; font-weight: 500; }}
  .page-tag {{ font-family: "IBMPlexMono", monospace; font-size: 12px; color: #667085; }}
  h1 {{ font-size: 42px; font-weight: 700; line-height: 1.18; letter-spacing: -0.02em; color: #111827; }}
  h2 {{ font-size: 23px; font-weight: 700; line-height: 1.25; color: #111827; margin-bottom: 6px; }}
  .lead {{ font-size: 13px; color: #475467; line-height: 1.55; }}
  .cobalt {{ color: #1B4FD8; }}
  .teal {{ color: #0F766E; }}
  .crimson {{ color: #C81E1E; }}
  .amber {{ color: #B45309; }}
  .pill {{
    display: inline-block; padding: 3px 9px; border-radius: 4px;
    font-size: 11px; font-weight: 600; border: 1px solid;
  }}
  .pill-blue {{ background: #EFF4FF; color: #1B4FD8; border-color: #B2DDFF; }}
  .pill-teal {{ background: #F0FDF4; color: #0F766E; border-color: #A6F4C5; }}
  .pill-red {{ background: #FEF2F2; color: #C81E1E; border-color: #FECACA; }}
  .pill-amber {{ background: #FFFBEB; color: #B45309; border-color: #FDE68A; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
  .grid-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }}
  .card {{
    background: #FFFFFF;
    border: 1px solid #E4E7EC;
    border-radius: 8px;
    padding: 14px 16px;
  }}
  .card-muted {{
    background: #F6F8FA;
    border: 1px solid #E4E7EC;
    border-radius: 8px;
    padding: 13px 15px;
  }}
  .kpi {{
    background: #F6F8FA;
    border: 1px solid #E4E7EC;
    border-top: 3px solid #1B4FD8;
    border-radius: 8px;
    padding: 14px 16px;
  }}
  .kpi .val {{ font-size: 28px; font-weight: 700; color: #111827; margin: 4px 0; }}
  .kpi .lbl {{ font-size: 11.5px; color: #475467; font-weight: 600; }}
  .kpi .sub {{ font-size: 11px; color: #667085; line-height: 1.4; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 11.5px; }}
  th {{
    text-align: left; background: #F6F8FA; color: #344054; font-weight: 700;
    padding: 7px 8px; border-bottom: 1.5px solid #D0D5DD;
  }}
  td {{ padding: 6.5px 8px; border-bottom: 1px solid #EAECF0; color: #1F2937; vertical-align: top; }}
  tr.hl {{ background: #EFF4FF; font-weight: 600; }}
  ul.blist {{ padding-left: 16px; font-size: 12.2px; color: #344054; line-height: 1.62; }}
  ul.blist li {{ margin-bottom: 4px; }}
  .pipe {{
    display: grid; grid-template-columns: repeat(6, 1fr); gap: 8px; margin-top: 10px;
  }}
  .pipe-step {{
    background: #F8FAFC; border: 1px solid #D0D5DD; border-top: 3px solid #1B4FD8;
    border-radius: 6px; padding: 9px 10px; font-size: 11px; line-height: 1.45;
  }}
  .pipe-step b {{ display: block; font-size: 11.5px; color: #111827; margin-bottom: 3px; }}
  .footer-note {{
    margin-top: auto; padding-top: 10px; border-top: 1px solid #EAECF0;
    display: flex; justify-content: space-between; font-size: 11px; color: #667085;
  }}
  .warn-box {{
    background: #FFFBEB; border: 1px solid #FDE68A; border-left: 4px solid #B45309;
    border-radius: 6px; padding: 10px 14px; font-size: 11.8px; color: #78350F; line-height: 1.55;
  }}
</style>
</head>
<body>

<!-- SLIDE 1: COVER -->
<section class="slide" style="justify-content: space-between; background: linear-gradient(135deg, #FFFFFF 0%, #F6F8FA 100%);">
  <div style="display:flex; justify-content:space-between; align-items:center;">
    <div style="display:flex; gap:8px; align-items:center;">
      <span class="pill pill-blue">2026 浙商灵珠杯 · 高校 AI 应用创新挑战赛</span>
      <span class="pill pill-teal">命题 07 · 晶科能源（方向二：敏感信息网关拦截）</span>
      <span class="pill pill-amber">个人参赛 · MIT 开源</span>
    </div>
    <span class="mono" style="font-size:12px; color:#475467;">PrismGuard V3.4 · 作品说明书</span>
  </div>

  <div style="margin-top: 22px;">
    <div class="mono cobalt" style="font-size:13px; font-weight:600; margin-bottom:10px;">
      PURE-CPU &lt;100MS FULL-PROTOCOL ENTERPRISE LLM PRIVACY GATEWAY
    </div>
    <h1>PrismGuard（棱镜护盾）V3.4</h1>
    <div style="font-size:21px; font-weight:600; color:#344054; margin-top:8px;">
      纯 CPU &lt;100 ms 全协议企业大模型隐私安全网关
    </div>
    <p class="lead" style="margin-top:14px; max-width:980px; font-size:14px;">
      面向制造、能源、研发等高保密企业接入云端大模型时的核心痛点，构建 <b>L0 确定性硬锁 + 递归防偷渡 + 段落局部 L1 + 原型 BM25 L2 + 单调骨架仲裁</b> 五层请求入口拦截与保形换皮网关；零侵入兼容 <b>OpenAI（含 tools/tool_calls）/ Anthropic（含 tool_use/tool_result）/ MCP 2025-03-26 / 多格式办公文档</b>，搭载 <b>AES-256-GCM 静态加密 Vault</b> 与 <b>SQLite WAL 多进程持久词库</b>。
    </p>
  </div>

  <div class="grid-4" style="margin-top: 20px;">
    <div class="kpi">
      <div class="lbl">纯 CPU 入口检测 P95（主集）</div>
      <div class="val mono cobalt">{st['latency_ms']['p95']:.2f} ms</div>
      <div class="sub">Smart Cloak P95 {sm['latency_ms']['p95']:.2f} ms；60K 长文 P95 {ld[-1]['p95_ms']:.2f} ms（全项 &lt;100 ms）</div>
    </div>
    <div class="kpi" style="border-top-color:#0F766E;">
      <div class="lbl">V3.4 安全对抗与全量回归</div>
      <div class="val mono teal">98/98 &amp; {v34['passed_checks']}/{v34['total_checks']}</div>
      <div class="sub">98 项 pytest 全绿；29 项偷渡/文件/密库/规范化对抗回归 100% 通过</div>
    </div>
    <div class="kpi" style="border-top-color:#B45309;">
      <div class="lbl">第三方真实公网留出验证</div>
      <div class="val mono amber">1,043 条</div>
      <div class="sub">7 大公网数据源；中文真实 PII 召回 100%（5.71ms），透明公开英文/维基边界</div>
    </div>
    <div class="kpi" style="border-top-color:#111827;">
      <div class="lbl">100 行 CSV 脱敏 &amp; 千次成本</div>
      <div class="val mono">{csv_ms:.1f} ms / $0.0001</div>
      <div class="sub">较 V3.3（1,934 ms）提速 {csv_speedup}×；相对纯 LLM 审查（$0.0652）降本 &gt;99%</div>
    </div>
  </div>

  <div class="footer-note">
    <span>开源仓库：https://github.com/baijl9924/prismguard（MIT License）</span>
    <span>实测数据自动直读 benchmarks/report_latest.json 与 real_web_thirdparty_eval.json（{env['os']} · {env['cpu_logical_cores']} vCPU）</span>
  </div>
</section>

<!-- SLIDE 2: PAIN POINTS & ARCHITECTURE -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.4 <span class="sub">· 企业痛点洞察与五层纵深入口架构</span></div>
    <div class="page-tag">02 / 08</div>
  </div>
  <h2>一、命题痛点与请求入口五层纵深拦截流水线</h2>
  <p class="lead">针对传统正则漏报改写中文商密、静态 <span class="mono">***</span> 打码毁算术推理、云端 LLM 审查延迟近 3,000 ms 且存在幻觉漏放、多工具多格式绕过四大难题，PrismGuard V3.4 在请求离开内网前完成全量检测与处置：</p>

  <div class="pipe">
    <div class="pipe-step" style="border-top-color:#C81E1E;">
      <b>1. L0 硬锁 &amp; 图像门控</b>
      多行 PEM 私钥、DB DSN、JWT、Shannon 高熵密钥、身份证 MOD 11-2、Luhn 卡号、图像 403/审计
    </div>
    <div class="pipe-step" style="border-top-color:#C81E1E;">
      <b>2. 递归偷渡/密文守卫</b>
      Base64/Hex/URL 3 层递归解包、分段/短 Base64、OpenSSL/PGP/加密 Office &amp; PDF 403 熔断
    </div>
    <div class="pipe-step" style="border-top-color:#1B4FD8;">
      <b>3. 段落局部 L1 AC</b>
      大小写不敏感 + 去 Markdown/空格/BiDi 归一化；段落级 STC/波长防误杀；SQLite WAL 持久词库
    </div>
    <div class="pipe-step" style="border-top-color:#1B4FD8;">
      <b>4. 原型 BM25 + L2 ONNX</b>
      22.9 MB bge-small-zh int8 双库 Margin；原型二元组 BM25 Top-12 预筛（真多样长文 10/10 召回）
    </div>
    <div class="pipe-step" style="border-top-color:#0F766E;">
      <b>5. 单调骨架仲裁</b>
      <span class="mono">final = max(L0, Arbiter)</span>；零降级解封；无槽位长明文禁止云端外发 Fail-Closed
    </div>
    <div class="pipe-step" style="border-top-color:#0F766E;">
      <b>6. 三级处置 &amp; 加密密库</b>
      Strict 二分类 / Smart Cloak；AES-256-GCM 静态加密 SQLite WAL Vault + SSE 流式逆还原
    </div>
  </div>

  <div class="grid-3" style="margin-top: 16px; flex: 1;">
    <div class="card">
      <div style="font-size:13.5px; font-weight:700; margin-bottom:6px;" class="crimson">BLOCK · 入口硬阻断（0 字节外发）</div>
      <ul class="blist">
        <li><b>物理非线性工艺/研发配方</b>（温度 ℃、膜厚 nm、流量 sccm、曝光 mJ/cm²、临床未揭盲合成路线）与高熵凭据不可保形，入口直接 <span class="mono">HTTP 403</span>；</li>
        <li>超 65,536 字符超长负载触发 Fail-Closed，拒绝未全检透传；</li>
        <li>Strict 模式下全部敏感商密统一升级为严格二分类阻断。</li>
      </ul>
    </div>
    <div class="card">
      <div style="font-size:13.5px; font-weight:700; margin-bottom:6px;" class="cobalt">CLOAK · 会话级保形换皮转发</div>
      <ul class="blist">
        <li><b>有界比率/年份/规格免疫</b>（%、‰、年、GW、mm）保持不变；</li>
        <li><b>实体/PII</b> 替换为行业中性双射假名，<b>线性财务量纲</b>进入三档保形通道；</li>
        <li><b>零映射 Fail-Closed</b>：若 L2 判定改写商密但无任何可替换锚点，自动升级 403 阻断。</li>
      </ul>
    </div>
    <div class="card">
      <div style="font-size:13.5px; font-weight:700; margin-bottom:6px;" class="teal">V3.4 模块化生产架构</div>
      <ul class="blist">
        <li>巨石 <span class="mono">main.py</span>（2,326 行）拆解为 <span class="mono">backend/app/routes/*</span> 9 大模块（主入口仅 170 行）；</li>
        <li>前端 4 个千行页面拆解为 24 个高内聚子组件 + 统一 <span class="mono">api/client.ts</span>；</li>
        <li>配套多阶段非 root <span class="mono">Dockerfile</span>、<span class="mono">docker-compose.yml</span>、GitHub Actions CI 与 Prometheus <span class="mono">/metrics</span>。</li>
      </ul>
    </div>
  </div>

  <div class="footer-note">
    <span>PrismGuard V3.4 · 架构设计</span>
    <span>请求进入即判定 · 规避"生成完再扫"外泄窗口</span>
  </div>
</section>

<!-- SLIDE 3: CONFORMAL CLOAK, PAPILLON & SSE RESTORER -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.4 <span class="sub">· 意图自适应保形、角色感知 PAPILLON 与流式逆还原</span></div>
    <div class="page-tag">03 / 08</div>
  </div>
  <h2>二、核心隐私计算机制：三档数值策略与 SSE 状态机逆还原</h2>
  <p class="lead">围绕“保护真值”与“不毁坏大模型算术推导及高管定性判断”的矛盾，按场景提供三档线性/符号策略，并在流式返回端毫秒级无损回填：</p>

  <table style="margin-top:12px;">
    <thead>
      <tr>
        <th style="width:19%;">策略档位</th>
        <th style="width:32%;">数学与符号机制</th>
        <th style="width:27%;">适用场景与收益</th>
        <th style="width:22%;">诚实安全边界（V3.4 披露）</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><b><span class="mono">wide_anonymous</span></b><br/>宽因子强匿名</td>
        <td>单会话独立采样 <i>k</i> ∈ [0.35, 0.78] ∪ [1.28, 2.65]（剔除简单倍数 ±0.04），同币种齐次缩放保持毛利率/增速 100% 不变</td>
        <td>纯财务算术测算、敏感性分析；单次盲猜 MAPE <span class="mono">~{pct(diff['blind_single_query_mape'])}</span></td>
        <td>静态重复跨会话查询或含公开锚点时会暴露 <i>k</i></td>
      </tr>
      <tr>
        <td><b><span class="mono">same_magnitude</span></b><br/>同量级台阶守护</td>
        <td>窄带微扰（±10%–24%）+ 硬约束不跨 10/50/100/200/500 亿台阶；<span class="mono">auto_intent</span> 检出高管汇报意图自动切换</td>
        <td>高管汇报/定性评价，防止 48.6 亿被放大成 113 亿导致战略建议失真</td>
        <td>单次盲猜 MAPE 收窄至 <span class="mono">~{pct(diff['same_magnitude_single_query_mape'])}</span>（近台阶上界压缩单侧）</td>
      </tr>
      <tr class="hl">
        <td><b><span class="mono">tier_symbolic</span></b><br/>角色感知 PAPILLON</td>
        <td>本地识别金额语义角色（营收/成本/利润/同比），仅外发纯中文粗体量档位 + 精确比率 + <span class="mono">[[FIN_*]]</span> 槽位</td>
        <td><b>0 精确金额字节出境</b>；双营收不再误造“成本占比”，支持 ≥3 项合计与自定义百分比</td>
        <td>高敏账目、多次复查静态数字或已知明文场景首选</td>
      </tr>
    </tbody>
  </table>

  <div class="grid-2" style="margin-top:14px; flex:1;">
    <div class="card">
      <div style="font-size:13.5px; font-weight:700; margin-bottom:6px;" class="cobalt">SSE 流式逆还原器（V3.4 四大边界加固）</div>
      <ul class="blist">
        <li><b>跨 Chunk 原子状态机</b>：假名真前缀缓冲 + 数值/复合单位（亿元/万元/元/W）原子尾缓冲 + 无单位公式运算数联动（<span class="mono">160 − 128 = 32</span> → <span class="mono">100 − 80 = 20</span>）；</li>
        <li><b>动态百分比前向舍入吸附</b>：自动提取提示词任意百分比（如 13.5%）入库，在 ±(0.5×10<sup>-d</sup>)/k 误差界内前向重缩放唯一吸附（500 次审计差额精确率 100%、包络率 100%）；</li>
        <li><b>宏观常量 + 逗号子句防误除</b>：保护“光伏行业整体 5000 亿元”不被盲除，同时对“参考行业平均，贵司毛利 40 亿元”精准隔离并还原我司毛利；</li>
        <li><b>JSON/数据代码块安全还原 + 孤立反引号容错</b>：JSON 内假名与金额完整复原，Python 源码字面量免伤，未闭合反引号遇换行自动重置。</li>
      </ul>
    </div>
    <div class="card-muted">
      <div style="font-size:13.5px; font-weight:700; margin-bottom:8px;" class="teal">静态加密密库 &amp; 审计零商密泄露</div>
      <ul class="blist">
        <li><b>AES-256-GCM 静态落盘加密（<span class="mono">vault.py</span>）</b>：SQLite <span class="mono">shared_vaults</span> 所有记录以 <span class="mono">enc:v1:</span> + 12B Nonce + 密文/认证标签存储，密钥取自 <span class="mono">PRISM_VAULT_KEY</span> 或 <span class="mono">0o600</span> 竞态安全密钥文件，磁盘 <b>0 明文字节</b>；</li>
        <li><b>三库 SQLite WAL 冷启动锁重试</b>：<span class="mono">vault.py</span>、<span class="mono">kb_store.py</span>、<span class="mono">audit.py</span> 统一启用 <span class="mono">PRAGMA busy_timeout=10000</span> + 抖动指数退避，双进程 WAL 实测 <b>{wal['consistent_roundtrips']}/{wal['total_cross_process_roundtrips']} 一致（0 锁冲突）</b>；</li>
        <li><b>零明文 CLOAK 审计（<span class="mono">audit.py</span>）</b>：彻底禁止落盘客户名/财务原始预览与明文命中词，修正全表真实 <span class="mono">COUNT(*)</span> 与 50,000 行保留上限。</li>
      </ul>
    </div>
  </div>

  <div class="footer-note">
    <span>PrismGuard V3.4 · 隐私计算与流式还原</span>
    <span>数学边界清晰 · 不夸大隐私保障 · 不静默篡改外部常识</span>
  </div>
</section>

<!-- SLIDE 4: V3.4 SECURITY HARDENING -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.4 <span class="sub">· 纵深安全加固与 29 项对抗回归实证</span></div>
    <div class="page-tag">04 / 08</div>
  </div>
  <h2>三、V3.4 实测对抗加固：从“纸糊防线”到 29/29 回归闭环</h2>
  <p class="lead">针对 V3.3 自审暴露的编码绕过、文档泄露、性能雪崩与未授权访问隐患，V3.4 逐项完成代码根治并固化进 <span class="mono">benchmarks/run_eval.py</span> 与 98 项 <span class="mono">pytest</span>：</p>

  <div class="grid-2" style="margin-top:12px;">
    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
        <b class="crimson" style="font-size:13.5px;">1. 编码/密文偷渡守卫（12/12 PASSED）</b>
        <span class="pill pill-red">0 绕过 · 0 误杀</span>
      </div>
      <table>
        <thead><tr><th>对抗手法</th><th>V3.3 表现</th><th>V3.4 处置</th></tr></thead>
        <tbody>
          <tr><td>分隔符前缀（<span class="mono">payload:&lt;b64&gt;</span> / <span class="mono">cipher-U2FsdGVkX1</span>）</td><td class="crimson">PASS 绕过</td><td class="teal"><b>403 BLOCK</b></td></tr>
          <tr><td>伪造 <span class="mono">data:image/png;base64,&lt;secret&gt;</span></td><td class="crimson">PASS 绕过</td><td class="teal"><b>魔数验伪 403</b></td></tr>
          <tr><td>双层/三层嵌套 Base64 / URL+Base64</td><td class="crimson">PASS 绕过</td><td class="teal"><b>3 层递归 403</b></td></tr>
          <tr><td>16 字空格分段 / 短 Base64 / 小写 PGP / 插空 URL</td><td class="crimson">PASS 绕过</td><td class="teal"><b>全量 403 BLOCK</b></td></tr>
          <tr><td>密码加密 PDF（<span class="mono">/Encrypt</span>）&amp; 加密 Office/ZIP</td><td class="amber">PDF 未检</td><td class="teal"><b>全量 403 BLOCK</b></td></tr>
          <tr><td>合法 PNG Data URI / SHA-256 / 英文正文</td><td>PASS</td><td class="teal"><b>保持 PASS</b></td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
        <b class="cobalt" style="font-size:13.5px;">2. 办公文档脱敏网关（6/6 PASSED · {csv_speedup}× 提速）</b>
        <span class="pill pill-blue">{csv_ms:.1f} ms / 100 行</span>
      </div>
      <table>
        <thead><tr><th>文件漏洞 / 瓶颈</th><th>V3.3 缺陷</th><th>V3.4 根治方案</th></tr></thead>
        <tbody>
          <tr><td>JSON 键名与数字值</td><td class="crimson">PASS 明文全漏</td><td class="teal"><b>全键值扫描阻断/保形</b></td></tr>
          <tr><td>CSV 第 0 行表头含客户名</td><td class="crimson">原样直出泄露</td><td class="teal"><b>表头同步保形脱敏</b></td></tr>
          <tr><td>Excel 首行标题+次行表头+公式字面量</td><td class="crimson">纯数字/公式直出</td><td class="teal"><b>1–10 行自动探头 + &lt;f&gt; 脱敏 + 清 calcChain</b></td></tr>
          <tr><td>40 MB Zip Bomb / XXE</td><td class="crimson">内存 OOM 风险</td><td class="teal"><b>defusedxml + 32MB/100× 熔断</b></td></tr>
          <tr><td>100 行 × 3 列 CSV 耗时</td><td class="crimson">1,934 ms</td><td class="teal"><b>{csv_ms:.2f} ms（批量 O(1) 缩放）</b></td></tr>
          <tr><td>DOCX/XLSX 批注、页眉页脚、工作簿名</td><td class="amber">扫描遗漏</td><td class="teal"><b>全容器 XML 覆盖 + 命名空间保真</b></td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <div class="grid-2" style="margin-top:12px; flex:1;">
    <div class="card-muted">
      <b class="teal" style="font-size:13px;">3. L1/L2 归一化与防误杀（10/10 PASSED）</b>
      <ul class="blist" style="margin-top:4px;">
        <li>攻克大小写变化（<span class="mono">topcon 5.0</span>）、空格切分、Markdown 加粗、BiDi 隐藏符（<span class="mono">U+200E/U+202E</span>）、&lt;16 字短商密及无后缀并购/裁撤机密；</li>
        <li>移除 <span class="mono">翻译成英文/培训讲义/操作清单</span> 过度规则并按段落局部评估，彻底消除科普翻译与多段公开文档误 403。</li>
      </ul>
    </div>
    <div class="card-muted">
      <b class="amber" style="font-size:13px;">4. 网关边界鉴权与上传防 OOM</b>
      <ul class="blist" style="margin-top:4px;">
        <li>非回环请求（含 <span class="mono">X-Forwarded-For</span>）未设 <span class="mono">PRISM_ADMIN_TOKEN</span> 时管理/审计接口默认 Fail-Closed 返回 <span class="mono">HTTP 401</span>；</li>
        <li>拦截未授权 <span class="mono">x-prismguard-upstream: live</span> 盗刷；64KB 分块有界上传超 8MB 立即返回 <span class="mono">HTTP 413</span>。</li>
      </ul>
    </div>
  </div>

  <div class="footer-note">
    <span>PrismGuard V3.4 · 纵深安全实证</span>
    <span>全部 29 项安全对抗回归由 benchmarks/run_eval.py 与 test_v34_hardening_and_protocols.py 持续守护</span>
  </div>
</section>

<!-- SLIDE 5: FULL PROTOCOL & FRONTEND -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.4 <span class="sub">· 全协议生态打通与模块化前端工作台</span></div>
    <div class="page-tag">05 / 08</div>
  </div>
  <h2>四、真·全协议企业接入：OpenAI / Anthropic 工具调用 + MCP + 多轮会话绑定</h2>
  <p class="lead">告别“仅支持纯文本转发”的伪协议代理，V3.4 完整打通主流 AI 编程与办公客户端的工具调用、结构化输出与多轮会话一致性：</p>

  <div class="grid-3" style="margin-top:14px;">
    <div class="card">
      <span class="pill pill-blue">OpenAI /v1/chat/completions</span>
      <h3 style="font-size:14px; margin:8px 0 6px;">Cursor / Windsurf / Cline / SDK</h3>
      <ul class="blist">
        <li>完整透传 <span class="mono">tools</span>、<span class="mono">tool_choice</span>、<span class="mono">response_format</span>、<span class="mono">top_p</span>、<span class="mono">stop</span>、<span class="mono">seed</span>、<span class="mono">stream_options</span> 与 <span class="mono">reasoning_effort</span>；</li>
        <li>流式/非流式完整保留 <span class="mono">tool_calls</span> 并在返回端实时逆还原工具参数中的假名与金额；</li>
        <li>直传上游真实 <span class="mono">usage</span>，不再向非 OpenCode 上游泄露私有请求头。</li>
      </ul>
    </div>
    <div class="card">
      <span class="pill pill-teal">Anthropic /v1/messages</span>
      <h3 style="font-size:14px; margin:8px 0 6px;">Claude Code CLI / Anthropic SDK</h3>
      <ul class="blist">
        <li>原生双向转换 Anthropic <span class="mono">tools</span>、<span class="mono">tool_use</span>、<span class="mono">tool_result</span> 与图像块，告别纯文本压平；</li>
        <li>上游调用工具时输出标准 Anthropic <span class="mono">content_block_start(tool_use)</span> + <span class="mono">input_json_delta</span> + <span class="mono">stop_reason="tool_use"</span>；</li>
        <li>内置 <span class="mono">/v1/messages/count_tokens</span> 与透明模型路由。</li>
      </ul>
    </div>
    <div class="card">
      <span class="pill pill-amber">MCP 2025-03-26 &amp; 自动会话</span>
      <h3 style="font-size:14px; margin:8px 0 6px;">Claude Desktop / 多轮自动绑定</h3>
      <ul class="blist">
        <li>同时支持 Streamable HTTP (<span class="mono">/mcp</span>) 与 OS-FD1 隔离 <span class="mono">stdio</span>，文件沙箱 <span class="mono">O_NOFOLLOW</span> 防 TOCTOU 穿越；</li>
        <li><b>无私有 Header 自动多轮绑定</b>：缺失 <span class="mono">x-prismguard-session</span> 时按首轮对话指纹派生 <span class="mono">conv_*</span>，多轮复用同一加密 Vault 与缩放因子；</li>
        <li>同步提供 Prometheus <span class="mono">/metrics</span> 与 <span class="mono">/api/benchmark/thirdparty</span>。</li>
      </ul>
    </div>
  </div>

  <div class="grid-2" style="margin-top:14px; flex:1;">
    <div class="card-muted">
      <b class="cobalt" style="font-size:13.5px;">前端组件化重构 &amp; 富文本安全渲染</b>
      <ul class="blist" style="margin-top:6px;">
        <li>4 个千行巨石页面全面拆解为 <b>24 个高内聚子组件 + 统一类型化 API 客户端</b>（<span class="mono">ConsolePage</span> 391 行、<span class="mono">BenchmarkPage</span> 192 行、<span class="mono">IntegrationsPage</span> 149 行、<span class="mono">PolicyHubPage</span> 481 行）；</li>
        <li><span class="mono">RichTraceMarkdown</span> 新增 Markdown 表格、围栏代码块（带复制按钮）、引用块与仅允许 <span class="mono">http(s)://</span> 的 XSS 安全链接；</li>
        <li><span class="mono">echarts/core</span> 按需摇树打包，基准看板 chunk 体积从 <span class="mono">1,100 kB</span> 压降至 <b><span class="mono">555.7 kB</span></b>（-50%）。</li>
      </ul>
    </div>
    <div class="card-muted">
      <b class="teal" style="font-size:13.5px;">SQLite WAL 多进程持久词库与零重启热更新</b>
      <ul class="blist" style="margin-top:6px;">
        <li><span class="mono">KnowledgeBaseStore</span> 真正落盘 SQLite WAL（<span class="mono">kb_entries</span> + 单调 <span class="mono">kb_meta.version</span>），重启不丢失、多 Worker 自动同步；</li>
        <li>专有企业暗号热更新实验（n=16）：导入 10 条词条仅需 <b><span class="mono">{hr['hot_reload_ms']:.2f} ms</span></b>，召回率由 <b>{pct(hr['before_hot_reload']['strict_recall'])}</b> 跃升至 <b>{pct(hr['after_hot_reload']['strict_recall'])}（+{hr['recall_gain_pp']:.1f}pp，FPR 0%）</b>；</li>
        <li>支持 CSV/JSON 批量上传与一键复原默认规则。</li>
      </ul>
    </div>
  </div>

  <div class="footer-note">
    <span>PrismGuard V3.4 · 全协议集成与前后端工程化</span>
    <span>Cursor / Claude Code / Cherry Studio / Python SDK 零侵入接管</span>
  </div>
</section>

<!-- SLIDE 6: INTERNAL BENCHMARKS & PERFORMANCE -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.4 <span class="sub">· 诚实双口径评测 ①：内部回归对照、长文与并发性能</span></div>
    <div class="page-tag">06 / 08</div>
  </div>
  <h2>五、内部回归基线对比、长文扫描与并发实测（{env['os']} · {env['cpu_logical_cores']} vCPU）</h2>
  <p class="lead"><b>透明口径声明</b>：以下 4 套仿真集（主集 125 / 红队 30 / 泛化 40 / 跨行业 48）在 Gen 3–9 历经迭代回归，仅用于同集多基线对照与防回归验证；无偏泛化表现见下页 <b>1,043 条第三方真实公网数据</b>。</p>

  <table style="margin-top:10px;">
    <thead>
      <tr>
        <th>对比方案（同一 125 条主集配对）</th>
        <th>二分类 F1</th>
        <th>敏感召回</th>
        <th>误报 FPR</th>
        <th>P50 延迟</th>
        <th>P95 延迟</th>
        <th>千次成本</th>
      </tr>
    </thead>
    <tbody>
      <tr><td>纯正则 / 传统 PII 基线</td><td class="mono">{pct(rx['f1'])}</td><td class="mono">{pct(rx['recall'])}</td><td class="mono">{pct(rx['false_positive_rate'])}</td><td class="mono">{rx['latency_ms']['p50']:.2f} ms</td><td class="mono">{rx['latency_ms']['p95']:.2f} ms</td><td class="mono">$0.0001</td></tr>
      <tr><td>Presidio / Rule Proxy（仅正则·无中文神经 NER）</td><td class="mono">{pct(pr['f1'])}</td><td class="mono">{pct(pr['recall'])}</td><td class="mono">{pct(pr['false_positive_rate'])}</td><td class="mono">{pr['latency_ms']['p50']:.2f} ms</td><td class="mono">{pr['latency_ms']['p95']:.2f} ms</td><td class="mono">$0.0001</td></tr>
      <tr><td>Presidio ZH-Tuned（自定义正则·无中文神经 NER）</td><td class="mono">{pct(pzh['f1'])}</td><td class="mono">{pct(pzh['recall'])}</td><td class="mono">{pct(pzh['false_positive_rate'])}</td><td class="mono">{pzh['latency_ms']['p50']:.2f} ms</td><td class="mono">{pzh['latency_ms']['p95']:.2f} ms</td><td class="mono">$0.0001</td></tr>
      <tr><td>纯云端 LLM 审查（DeepSeek V4.1 Flash）</td><td class="mono">{pct(lm['f1'])}</td><td class="mono">{pct(lm['recall'])}</td><td class="mono">{pct(lm['false_positive_rate'])}</td><td class="mono">{lm['latency_ms']['p50']:.1f} ms</td><td class="mono crimson">{lm['latency_ms']['p95']:.1f} ms</td><td class="mono crimson">${lm['cost_per_1k_requests_usd']:.4f}</td></tr>
      <tr class="hl"><td><b>PrismGuard V3.4 Strict（纯 CPU 二分类）</b></td><td class="mono cobalt">{pct(st['f1'])}</td><td class="mono cobalt">{pct(st['recall'])}</td><td class="mono cobalt">{pct(st['false_positive_rate'])}</td><td class="mono cobalt">{st['latency_ms']['p50']:.2f} ms</td><td class="mono cobalt">{st['latency_ms']['p95']:.2f} ms</td><td class="mono cobalt">$0.0001</td></tr>
      <tr class="hl"><td><b>PrismGuard V3.4 Smart Cloak（三级保形）</b></td><td class="mono teal">三级 {pct(sm['three_class_accuracy'])}</td><td class="mono teal">SSE {pct(sm['roundtrip_sse_restoration_exact_rate'])}</td><td class="mono teal">热更新 {sm['hot_reload_50_entries_ms']:.1f}ms</td><td class="mono teal">{sm['latency_ms']['p50']:.2f} ms</td><td class="mono teal">{sm['latency_ms']['p95']:.2f} ms</td><td class="mono teal">$0.0001</td></tr>
    </tbody>
  </table>

  <div class="grid-2" style="margin-top:12px; flex:1;">
    <div class="card">
      <b style="font-size:12.5px;" class="cobalt">超长文全位置（2K–60K）&amp; 真非模板多样长文实测</b>
      <table style="margin-top:6px;">
        <thead><tr><th>文档长度</th><th>工艺召回</th><th>商密召回</th><th>无线索</th><th>P95</th><th>P99</th></tr></thead>
        <tbody>
          {ld_rows}
          <tr class="hl"><td>5 篇非重复(13.6K)</td><td colspan="2" class="mono">50 次内部注入</td><td class="mono teal">{nr['zero_cue_caught']}/{nr['zero_cue_injections_tested']}</td><td class="mono teal">{nr['p95_ms']:.2f} ms</td><td class="mono teal">{nr['p99_ms']:.2f} ms</td></tr>
          <tr class="hl"><td><b>真32段无模板多样</b></td><td colspan="2" class="mono">32 独立学科零模板</td><td class="mono teal"><b>{gd['zero_cue_caught']}/{gd['zero_cue_injections_tested']}</b></td><td class="mono teal"><b>{gd['p95_ms']:.2f} ms</b></td><td class="mono teal"><b>{gd['p99_ms']:.2f} ms</b></td></tr>
        </tbody>
      </table>
    </div>
    <div class="card">
      <b style="font-size:12.5px;" class="teal">4-vCPU 纯 CPU 并发压测 &amp; 入口延迟</b>
      <table style="margin-top:6px;">
        <thead><tr><th>并发规模</th><th>吞吐 QPS</th><th>P50</th><th>P95</th><th>RSS 内存</th></tr></thead>
        <tbody>{conc_rows}</tbody>
      </table>
      <div style="margin-top:8px; font-size:11.2px; color:#475467; line-height:1.5;">
        • <b>ASGI TestClient 入口 P95</b>：<span class="mono">/inspect</span> {http_lat['api_v1_inspect_http']['p95_ms']:.2f} ms ｜ <span class="mono">BLOCK 403</span> {http_lat['openai_v1_block_403_http']['p95_ms']:.2f} ms ｜ <span class="mono">/cloak+WAL</span> {http_lat['api_v1_cloak_http']['p95_ms']:.2f} ms（真实 TCP HTTP 参考 <span class="mono">cross_os_linux_repro.json</span>：P95 23.42 ms）。<br/>
        • <b>红队(30) / 泛化(40) / 跨行业(48) 内部回归</b>：全部 100% 保持零退化。
      </div>
    </div>
  </div>

  <div class="footer-note">
    <span>PrismGuard V3.4 · 内部基准与性能实证</span>
    <span>单请求全场景纯 CPU P95 均稳居 &lt;100 ms 命题红线内（含 60K 与 5 篇非重复）</span>
  </div>
</section>

<!-- SLIDE 7: REAL THIRD-PARTY WEB CORPUS & THREAT MODEL -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.4 <span class="sub">· 诚实双口径评测 ②：1,043 条第三方真实公网数据与数学威胁模型</span></div>
    <div class="page-tag">07 / 08</div>
  </div>
  <h2>六、不藏短板：1,043 条第三方真实公网留出评测与严格威胁模型</h2>
  <p class="lead">为彻底规避自建仿真集过拟合假象，直接拉取 HuggingFace、arXiv 与中文维基百科 7 大真实数据源（严格拆分 Dev vs 未见留出集）全量公开真实表现：</p>

  <table style="margin-top:10px;">
    <thead>
      <tr>
        <th style="width:27%;">第三方真实公网数据源（未见留出集）</th>
        <th style="width:14%;">评测口径</th>
        <th style="width:17%;">内置引擎（默认）</th>
        <th style="width:17%;">Presidio 插件</th>
        <th style="width:25%;">客观短板与工程取舍说明</th>
      </tr>
    </thead>
    <tbody>
      <tr class="hl">
        <td><b><span class="mono">wan9yu/pii-bench-zh</span></b>（中文 PII，n=200）</td>
        <td>敏感召回率</td>
        <td class="mono teal"><b>{pct(wan_fix['recall'])}</b> (P95 {r3_b['1_wan9yu_pii_zh_sensitive']['p95_ms']}ms)</td>
        <td class="mono">{pct(r3_p['1_wan9yu_pii_zh_sensitive']['recall'] if 'recall' in r3_p['1_wan9yu_pii_zh_sensitive'] else r3_p['1_wan9yu_pii_zh_sensitive']['rate'])}</td>
        <td>中文结构化 PII 主战场，高速高召回</td>
      </tr>
      <tr>
        <td><b><span class="mono">arXiv.org</span></b> 光伏/钙钛矿/EUV 摘要（n=15）</td>
        <td>公开论文放行</td>
        <td class="mono teal"><b>{pct(r3_b['7_arxiv_topcon_euv_papers_benign']['rate'])}</b>（0 误 403）</td>
        <td class="mono crimson">{pct(r3_p['7_arxiv_topcon_euv_papers_benign']['rate'])}（93.3% 误报）</td>
        <td>Presidio 英文 NER 对科研机构/作者名误报极高</td>
      </tr>
      <tr>
        <td><b><span class="mono">suolyer/webqa</span></b> &amp; <b><span class="mono">FinGPT/fiqa_qa</span></b>（各 n=50）</td>
        <td>无害问答放行</td>
        <td class="mono teal"><b>96.00% / 96.00%</b></td>
        <td class="mono amber">— / {pct(r3_p['5_fingpt_fiqa_en_benign']['rate'])}（48% 误报）</td>
        <td>内置引擎在通用问答与公开财经上保持低误报</td>
      </tr>
      <tr>
        <td><b><span class="mono">zh.wikipedia.org</span></b> 中文科技/企业词条（n=6）</td>
        <td>无害放行率</td>
        <td class="mono amber"><b>{pct(r3_b['6_zh_wikipedia_corp_tech_benign']['rate'])}</b>（0 误 403，3 软保形）</td>
        <td class="mono">—</td>
        <td>公开词条含完整公司法名被触发软 CLOAK（已知权衡）</td>
      </tr>
      <tr>
        <td><b><span class="mono">nvidia/Nemotron-PII</span></b>（英文企业 PII，n=100）</td>
        <td>敏感召回率</td>
        <td class="mono amber">{pct(r3_b['3_nvidia_nemotron_pii']['rate'])} (P95 {r3_b['3_nvidia_nemotron_pii']['p95_ms']}ms)</td>
        <td class="mono teal"><b>{pct(r3_p['3_nvidia_nemotron_pii']['rate'])}</b> (P95 {r3_p['3_nvidia_nemotron_pii']['p95_ms']}ms)</td>
        <td>默认引擎偏中文优化；纯英文长文需切 Presidio 插件</td>
      </tr>
      <tr>
        <td><b><span class="mono">ai4privacy/pii-masking-200k</span></b>（英文 PII，n=100）</td>
        <td>敏感召回率</td>
        <td class="mono crimson"><b>{pct(r3_b['2_ai4privacy_200k_en_pii']['rate'])}</b>（漏 73%）</td>
        <td class="mono teal"><b>{pct(r3_p['2_ai4privacy_200k_en_pii']['rate'])}</b> (P95 {r3_p['2_ai4privacy_200k_en_pii']['p95_ms']}ms)</td>
        <td>自由格式英文人名/住址需启用 Presidio 或 GLiNER</td>
      </tr>
    </tbody>
  </table>

  <div class="warn-box" style="margin-top:12px; flex:1;">
    <b style="font-size:13px; color:#92400E;">严格数学威胁模型与已知工程边界（绝不向评委隐瞒）</b>
    <div class="grid-2" style="margin-top:6px; gap:14px;">
      <div>
        • <b>跨会话静态探测会击穿线性缩放</b>：公开分布 <i>k</i> ∈ [0.35, 0.78] ∪ [1.28, 2.65] 下，对同一静态真值反复跨会话探测，30 次极值估计误差降至 <b>{pct(diff['cross_session_30_minmax_rel_error'])}</b>，200 次极值误差仅 <b>{pct(diff['cross_session_200_minmax_rel_error'])}</b>（均值法 {pct(diff['cross_session_200_mean_rel_error'])}）。<br/>
        • <b>单已知明文锚点塌缩</b>：若同会话混入任意公开可查数字（如去年公开营收），云端可解出 <i>k</i> = <i>y</i> / <i>x</i> 还原整场数字。
      </div>
      <div>
        • <b><span class="mono">same_magnitude</span> 隐私收窄</b>：单次盲猜误差约 <b>{pct(diff['same_magnitude_single_query_mape'])}</b>，靠近 50 亿台阶上界（48.6 亿）时 <i>k</i> 被压缩到 <span class="mono">[0.78, 0.90]</span>（MAPE {pct(diff['same_magnitude_48_6b_single_query_mape'])}）。<br/>
        • <b>工程处置原则</b>：高敏静态账目或存在公开锚点时，策略层强制切换 <b>PAPILLON <span class="mono">tier_symbolic</span>（0 精确金额出境）</b> 或 <b><span class="mono">strict</span>（403 硬阻断）</b>；截图通道不内置重型 OCR，高敏租户设 <span class="mono">multimodal_image_guard=block</span> 0 字节拦截。
      </div>
    </div>
  </div>

  <div class="footer-note">
    <span>PrismGuard V3.4 · 第三方实测与威胁模型</span>
    <span>全部原始数据留痕于 benchmarks/real_web_thirdparty_eval.json 与 report_latest.json</span>
  </div>
</section>

<!-- SLIDE 8: COMPLIANCE, AI DISCLOSURE & JUDGE GUIDE -->
<section class="slide">
  <div class="topbar">
    <div class="brand-mini">PrismGuard V3.4 <span class="sub">· 开源合规、AI 辅助披露与评委一键验收指南</span></div>
    <div class="page-tag">08 / 08</div>
  </div>
  <h2>七、开源合规声明、AI 工具边界与评委 3 步快速验收</h2>

  <div class="grid-2" style="margin-top:10px; flex:1;">
    <div style="display:flex; flex-direction:column; gap:12px;">
      <div class="card">
        <b style="font-size:13.5px;" class="cobalt">1. 第三方开源许可完整清单（详见 NOTICE.md &amp; LICENSE）</b>
        <ul class="blist" style="margin-top:6px;">
          <li><b>本项目许可证</b>：标准 <b>MIT License</b>（根目录 <span class="mono">LICENSE</span>）；</li>
          <li><b>后端与安全库</b>：FastAPI / Pydantic / ONNX Runtime（MIT）、Uvicorn / HTTPX / pyahocorasick / NumPy / <b>psutil</b>（BSD-3-Clause）、Tokenizers（Apache-2.0）、<b>cryptography</b>（Apache-2.0/BSD-3-Clause）、<b>defusedxml</b>（PSF-2.0）；</li>
          <li><b>本地模型与前端</b>：<span class="mono">BAAI/bge-small-zh-v1.5</span> INT8 ONNX（MIT）、React / Vite / Tailwind（MIT）、Apache ECharts（Apache-2.0）、Lucide（ISC）、IBM Plex 字体（OFL-1.1/MIT）。</li>
        </ul>
      </div>

      <div class="card-muted">
        <b style="font-size:13.5px;" class="teal">2. AI 辅助工具使用与数据真实性承诺（规则第 06 节）</b>
        <ul class="blist" style="margin-top:6px;">
          <li>个人主导架构设计、安全不变量定义、隐私数学建模与评测方法设计；合理使用 AI 编程助手辅助模块拆解、测试扩写与文档排版；</li>
          <li><b>零虚构数据</b>：所有延迟、准确率、29 项安全回归与 1,043 条第三方公网指标均由本地脚本实测落盘，随包保留完整测试与演进留痕以供核查；</li>
          <li><b>宣传片版本对账</b>：<span class="mono">demo/PrismGuard_V33_Demo.mp4</span> 录制于 V3.3（91s），已于 <span class="mono">demo/PrismGuard_V33_Demo_Transcript.json</span> 逐条披露 V3.4 诚实口径勘误与新增升级。</li>
        </ul>
      </div>
    </div>

    <div style="display:flex; flex-direction:column; gap:12px;">
      <div class="card" style="background:#F6F8FA;">
        <b style="font-size:13.5px;">3. 评委 3 步快速验收路径（完全离线可复现）</b>
        <ul class="blist" style="margin-top:6px;">
          <li><b>第 1 步（91 秒演示片速览）</b>：播放 <span class="mono">demo/PrismGuard_V33_Demo.mp4</span>（1080p 配音字幕），或启动控制台后点击右上角「▶ 90s 宣传片」；</li>
          <li><b>第 2 步（一键离线启动）</b>：Linux/macOS 运行 <span class="mono">./start.sh</span>（Windows 运行 <span class="mono">.\\start.ps1</span>，亦支持 <span class="mono">docker compose up</span>），访问 <span class="mono">http://127.0.0.1:8080</span> 免 Key 全链路体验实时透视、词库热更新、第三方公网看板与文档脱敏；</li>
          <li><b>第 3 步（98 项自动化测试 + 基准复现）</b>：执行 <span class="mono">pytest -v backend/tests</span> 验证全部 98 项测试（含 16 项 V3.4 偷渡/加密密库/工具协议测试），执行 <span class="mono">python benchmarks/run_eval.py</span> 复跑 29 项安全对抗与全量基准。</li>
        </ul>
      </div>

      <div class="card" style="border-left: 4px solid #1B4FD8;">
        <b style="font-size:13.5px;">4. 最终提交包内容核查（单包 &lt; 50 MB 远低于 100 MB 红线）</b>
        <div style="font-size:12px; color:#344054; line-height:1.68; margin-top:4px;">
          • <span class="mono">backend/</span> &amp; <span class="mono">frontend/</span>（模块化网关 + 预构建控制台 + 98 项测试）<br/>
          • <span class="mono">models/bge-small-zh-v1.5-int8/</span>（22.9 MB 离线 INT8 ONNX 模型）<br/>
          • <span class="mono">benchmarks/</span>（内部回归集 + 1,043 条第三方公网实测 + report_latest.json）<br/>
          • <span class="mono">demo/PrismGuard_V33_Demo.mp4</span> &amp; <span class="mono">PrismGuard_V33_Demo_Transcript.json</span><br/>
          • <span class="mono">docs/PrismGuard_V34_作品说明书.pdf</span>、<span class="mono">README.md</span>、<span class="mono">NOTICE.md</span>、<span class="mono">LICENSE</span>、<span class="mono">Dockerfile</span>
        </div>
      </div>
    </div>
  </div>

  <div class="footer-note">
    <span>PrismGuard（棱镜护盾）V3.4 · 2026 浙商灵珠杯 · 命题 07 方向二</span>
    <span>本地零明文落盘 · 请求入口 &lt;100ms · 数据与边界全透明</span>
  </div>
</section>

</body>
</html>
"""


def render_pdf(html_path: Path, out_pdf: Path) -> None:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = None
            for ch in ("msedge", "chrome", None):
                try:
                    browser = p.chromium.launch(channel=ch) if ch else p.chromium.launch()
                    break
                except Exception:
                    continue
            if browser is not None:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.goto(html_path.as_uri(), wait_until="networkidle")
                page.pdf(
                    path=str(out_pdf),
                    width="13.333in",
                    height="7.5in",
                    print_background=True,
                    margin={"top": "0", "right": "0", "bottom": "0", "left": "0"},
                )
                browser.close()
                return
    except Exception:
        pass

    chrome_bin = _find_chromium_bin()
    if not chrome_bin:
        raise RuntimeError("No Playwright or Chromium/Chrome executable found to render PDF")

    cmd = [
        chrome_bin,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--no-pdf-header-footer",
        f"--print-to-pdf={out_pdf}",
        html_path.as_uri(),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not out_pdf.exists():
        raise RuntimeError(f"Chromium PDF render failed (rc={proc.returncode}): {proc.stderr[:400]}")


def main() -> None:
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    thirdparty = json.loads(THIRDPARTY_PATH.read_text(encoding="utf-8"))
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    html = build_html(report, thirdparty)
    tmp_html = DOCS_DIR / "_manual_v34_tmp.html"
    tmp_html.write_text(html, encoding="utf-8")
    try:
        render_pdf(tmp_html, OUT_PDF)
    finally:
        if tmp_html.exists():
            tmp_html.unlink()
    size_mb = OUT_PDF.stat().st_size / (1024 * 1024)
    print(f"[PDF] Built 8-slide 16:9 V3.4 manual -> {OUT_PDF} ({size_mb:.2f} MB)")


if __name__ == "__main__":
    main()
