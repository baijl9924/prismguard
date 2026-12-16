# PrismGuard（棱镜护盾）V4.0 — 企业内网 LLM 敏感信息安全网关

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **2026 浙商灵珠杯 · 命题 07（晶科能源《AI 赋能企业智能体效能与安全》方向二：敏感信息网关拦截）· 个人参赛 · MIT 开源**  
> **文档导航**：[完整评测报告与负载口径](docs/BENCHMARKS.md) · [V4.0 架构说明书 PDF](docs/PrismGuard_V40_作品说明书.pdf) · <!-- DEMO_LINK_START -->[V4.0 实拍功能演示片](demo/PrismGuard_V40_Demo.mp4)<!-- DEMO_LINK_END --> · [运维与架构手册](HANDOFF.md) · [开源许可与原创说明](NOTICE.md) · [演进记录](EVOLUTION_LOG.md)

PrismGuard 部署在企业内网 LLM 请求入口，单机纯 CPU 运行，客户端只需改一行 `base_url` 即可接入 OpenAI（含 `/v1/responses`）、Anthropic、Cursor、MCP 与 Office/PDF 办公文档：
- **研发工艺卡与生产密钥**：在请求入口 `<3 ms` 返回 `HTTP 403`，**0 字节外发**，日常开发代码与公开论文不误拦；
- **财务报价与敏感指标**：发往云端大模型前替换为假名并按会话隐藏系数等比保形缩放，云端照常完成毛利/价差计算，流式返回时在内网毫秒级还原真实金额。

---

## 一、命题对齐与真实云端抓包

<!-- ALIGN_START -->
| 命题考核点 | PrismGuard V4.0 对应实现与实测 |
| :--- | :--- |
| **研发工艺卡入口拦截、不误伤代码和论文**<br>（避免“生成后再审”时信息已经外发） | 员工粘贴工艺配方、生产密钥或编码隐藏内容时，在请求入口 **`<3 ms`** 返回 `HTTP 403`，**0 字节外发**；日常开发代码（SQL/UUID/localhost）和公开光伏论文、教材直接放行（arXiv 论文 **100%** 放行）。 |
| **财务用云端大模型算账不漏底价**<br>（解决静态 `***` 打码导致无法计算的问题） | 财务把真实客户名和报价发往云端大模型（已完成 `deepseek-v4.1-flash` 和 `kimi-k3.1-pro` 两家厂商共 5 组实测抓包），云端只看到假名和按隐藏系数等比缩放后的数字，客户端在流式返回时按会话密钥还原真实金额与毛利率；跨会话重复探测满 3 次或混入上市年报对比时，自动切到零精确数字模式。 |
| **单机纯 CPU 延迟与成本（降本 99.7%）** | 短文本主集（均长 47 字，引擎直调）P95 **`18.08 ms`**、4 线程 **`313.3 QPS` / P95 `34.74 ms`**（16 线程突发 `326.2 QPS`）；60K 长文单并发 P99 **`71.76 ms`**、4 线程 14K 长文并发 **`P95 91.76 ms` / `P99 97.86 ms`**（召回 `50/50`）；中长文本（~435 字）高并发 HTTP 压测下 L2 语义计算为主要瓶颈，生产按 `PRISM_WORKERS=2~4` 多进程扩容（4 Worker 单进程 RSS 约 274 MB）。千次成本 **`$0.0002`**，较云端审查（`$0.0652`）降本 **`99.7%`**。 |
| **盲测与多场景准确度实测** | **独立光伏盲测（n=120，SHA-256 冻结，零调参）** F1 **`95.93%`**（召回 `98.33%`，正则基线 `78.43%`，P95 `33.31 ms`）；**1,897 条公网语料**（全新未触碰 Round 5 盲测 n=427 综合 F1 `95.33%`） 公开全部错例；**80 条企业零魔法词回归集** F1 **`100.00%`**（正则 `53.33%` / Higress 本地规则模拟 `56.67%` / 真实 Presidio `20.00%` / 纯LLM `100.00%` (`5938ms`)）；静态打码算术保留率 **`0%`**，本方案 **`100%`**。 |
| **低成本接入与数据反哺** | 修改一行 `base_url` 即可接入 OpenAI（含 `/v1/responses`）、Claude、Cursor、MCP 和 Excel/Word/PPT/PDF；提供 **`GET /api/audit/export-labeled`** 导出无明文打标语料，可用于方向一对话打标和方向三模型评测。 |
<!-- ALIGN_END -->

<details>
<summary>展开 60 秒路演逐字稿（答辩/盲审参考）</summary>

<!-- PITCH_START -->
> **【0–12s · 业务痛点】** 各位评委好，我是 PrismGuard 棱镜护盾作者。晶科能源这类制造企业用大模型最担心两件事：研发误贴工艺卡泄露参数，财务发报表泄露客户底价。传统规则容易误拦开发代码，静态打星号又让模型算不了账，请云端大模型审核动辄 2 秒还贵几百倍。  
> **【12–30s · 工作方式：入口拦工艺 + 云端脱敏算账】** 我们把网关放在企业内网请求入口，纯 CPU 毫秒级分流：遇到工艺配方、生产密钥或编码隐藏内容，3 毫秒内直接拦下，云端 0 字节触达；遇到财务报价，自动换假名、按隐藏系数等比缩放数字再发给 DeepSeek 等云端大模型，云端照常算出净营收和毛利率，返回时在内网还原真实金额；遇到反复探测或混入上市年报对比，自动切到零精确数字模式。  
> **【30–48s · 成本与盲测数据】** 单机纯 CPU 常规短文本检测 P95 约 18ms（60K 长文单并发 P99 `71.8ms`，4 线程 14K 预筛并发 P95 `<92ms`；中长文本高并发按多进程水平扩容），千次成本 `$0.0002`，比云端审核降本 **`99.7%`**。独立光伏场景零调参盲测 F1 达 `95.93%`（召回 `98.33%`、P95 `33.3ms`），加上 1,897 条公网语料和 80 条企业回归集，全部数据和错例都可离线一键复跑。  
> **【48–60s · 接入方式】** 客户端只需改一行 `base_url`，就能接入 OpenAI、Claude、Cursor、MCP 和 Excel/Word/PPT/PDF 文档，并支持导出无明文打标语料供企业模型评测使用。请各位评委审阅。
<!-- PITCH_END -->

</details>

<!-- LIVE_PROOF_START -->
### 真实云端大模型脱敏计算抓包（`deepseek-v4.1-flash + kimi-k3.1-pro`，非 Mock）

> 完整抓包记录见 [`benchmarks/live_llm_conformal_proof.json`](benchmarks/live_llm_conformal_proof.json)（控制台首页可直接跳转基准页查看）。以下 **5 组**请求经由 PrismGuard 发往真实云端 `deepseek-v4.1-flash + kimi-k3.1-pro`，真实客户名与财务原值 **0 字节外发**，客户端流式还原全部校验通过：

| 业务场景 | ① 内网原始输入 | ② 云端模型实际收到内容（0 字节泄密） | ③ 客户端流式还原结果 | 本地检测 |
| :--- | :--- | :--- | :--- | :---: |
| **财务报价算毛利**<br>（`deepseek-v4.1-flash` · `k=1.6786`） | 客户 `慕尼黑星耀能源`：营收 `24.00亿元`、成本 `18.72亿元`、返点 `0.48亿元` | 换假名 `瑞湾物流股份` + 假数 `40.2864 / 31.4234 / 0.8057亿元`；云端算出净营收 `39.4807亿元`、毛利 `8.0573亿元` (`20.00%`) | **`慕尼黑星耀能源`**：净营收 **`23.5200亿元`**、实际毛利 **`4.8000亿元`**、毛利率 **`20.00%`**（4 位精度零误差） | `28.15 ms` |
| **多量纲单瓦价差与敏感性**<br>（`元/W` + `亿元` 同步） | `华光光伏有限公司`：指导价 `0.70元/W`、特批底价 `0.61元/W`；营收 `12.50亿元`、成本 `10.00亿元` | 换假名 `南澜投资控股` + 假数 `1.1567 / 1.008元/W` 与 `20.6562 / 16.525亿元`；云端算出价差 `0.1487元/W`、毛利 `4.1312亿元`、1%敏感性 `0.16525亿元` | **`华光光伏有限公司`**：价差 **`0.0900元/W`** (`12.86%`)、毛利 **`2.5000亿元`** (`20.00%`)、1%成本敏感性 **`0.10000亿元`** | `30.44 ms` |
| **公开年报锚点防反推**<br>（自动切 PAPILLON 隔离） | 对照 `隆基绿能` 公开年报 `1294.98亿元`，分析 `华光光伏` 内部营收 `25.00亿元` / 成本 `20.00亿元` | 检测到公开年报锚点，切换零精确数模式：只发送 `[[FIN_1]]`（千亿龙头盘面）与 `[[FIN_2]]`/`[[FIN_3]]`/`[[FIN_DIFF]]`（数十亿成长盘面 + `20.00%`） | 全文 **14 处锚点**回填为 **`隆基绿能 1294.98亿元`**、**`华光光伏 25.00/20.00亿元`**、毛利 **`5.00亿元（50,000万元）`** 与增量 **`0.50亿元`** | `31.37 ms` |
| **研发工艺卡拦截**<br>（0 字节外发对照） | 中试线 TOPCon 硼扩散 `848℃`、`260 sccm`、`1.35nm`、`115 Ω/sq` | **入口返回 `HTTP 403`，未向云端发送任何字节（`0 Bytes`）** | 客户端直接收到拦截提示，工艺参数未外发 | **`0.73 ms`** |
| **跨厂商对照**<br>（`kimi-k3.1-pro` · `k=1.7628`） | 未入词库新客户 `奥斯陆极光能源有限公司`：营收 `30.00亿元`、生产成本 `22.50亿元`、物流保险 `1.50亿元` | 换假名 `衡康投资控股` + 假数 `52.884 / 39.663 / 2.6442亿元`；Kimi 算出总成本 `42.3072亿元`、利润 `10.5768亿元` (`20.00%`) | **`奥斯陆极光能源有限公司`**：总成本 **`24.0000亿元`**、税前利润 **`6.0000亿元`**、利润率 **`20.00%`**（零误差） | `27.45 ms` |
<!-- LIVE_PROOF_END -->

---

## 二、核心架构与策略档位

请求经由统一代理层 `GovernanceGateway` + 无状态 `ProtocolCodec`（`backend/app/proxy/`）进入五层纯 CPU 检测与脱敏流水线：

1. **规范化与 L0/防偷渡**：7 类 Unicode NFKC/BiDi/同形字与反引号规整前置，随后进行 5 层解码（Base32/85/Gzip/ROT13/反转密钥/`\xNN` Hex/空距 Base64）与 PNG `tEXt`/JPEG EXIF 元数据扫描。
2. **段落级 L1、代码防误杀与公开实体 Trie**：豁免词限定在段落级防跨段投毒；多行 YAML/JSON 配方聚合拦截；用语言无关代码语法与国际标准模式替代硬编码框架白名单；支持运行时热增删公开实体（`/api/public-entities`）。
3. **均值中心化 BGE L2 + Mondrian Split Conformal**：22.9 MB `bge-small-zh-v1.5` int8 ONNX 多会话池 + 各向同性均值中心化（Isotropy Centering）+ 类别条件 Split Conformal 预测集 $C_\alpha(x)$（弃权时触发单调骨架仲裁与跨轮分片拼接）。
4. **隐私代数与流式逆还原**：4 位高精度保形缩放（两阶段总误差界 `0.005/k + 0.005`）、类 FF1 6 轮 HMAC-Feistel FPE（`cloak/fpe.py`）、RootGuard 零明文 3 位有效数字量化分桶 HMAC 跨会话暴露预算（默认满 3 次自动切 PAPILLON `tier_symbolic`）、AES-256-GCM v2 AAD 密库，以及支持 Markdown 表格/LaTeX/1 字符流的 `StreamRestorer`。
5. **共享持久层与 Web 控制台**：`GatewayRuntime` 显式 DI 组合根（`app/runtime.py`），策略、词库、Vault、MCP 会话与跨 Worker 限流统一基于 `SqliteWalStore`（`app/infra/`）；前端采用自研 SVG 图表（无 ECharts，Vitest 32/32 · Playwright 24/24）。

| 策略档位 | 处理方式 | 适用场景 |
| :--- | :--- | :--- |
| **`shadow`** | 全量检测并写入 `shadow_would_action` 哈希链审计，返回 `PASS` 不阻断 | 灰度试运行与误报基线评估 |
| **`strict`** | 入口返回 `HTTP 403`（0 字节外发，单调门控不可降级） | 核心工艺配方、高熵密钥、并购/裁员等高密内容 |
| **`tier_symbolic`（PAPILLON）** | 本地预计算差额与比率，仅外发粗量级档位与 `[[FIN_*]]` 占位符 | RootGuard 满额升档、含公开年报锚点或要求零误差回填 |
| **`same_magnitude`** | 窄带 4 位因子微扰，不跨越 `10/50/100/200/500 亿` 量级台阶 | 一次性定性汇报（允许知晓粗体量） |
| **`wide_anonymous`** | 宽随机 4 位因子（单次盲猜 MAPE ~85%）+ Prϵϵmpt FPE | 一次性算术测算（`auto_intent` 按意图自动切换宽/窄档） |

---

## 三、评测摘要与测试负载口径

<!-- METRICS_START -->
*以下数据自动同步自 `benchmarks/report_latest.json`（V4.0.0）、`benchmarks/pv_independent_blind_eval.json`、`benchmarks/real_web_thirdparty_eval.json` 与 `benchmarks/release_manifest.json`。请结合负载长度与调用方式分别解读短文本吞吐与中长文本并发表现。*

| 评测/压测项 | 数据集与样本数 | 文本长度（均长 / 范围） | 调用方式与并发 | 核心结果与边界说明 |
| :--- | :--- | :---: | :--- | :--- |
| **短文本吞吐压测**<br>(`concurrency_stress`) | 主集 `dataset_sim_jinko.jsonl` (n=125) | 均长 **47.2 字**<br>(27–70 字) | 进程内 Python 引擎直调 + 多线程（无 HTTP 层） | 1T `163.4 QPS` (P95 `18.25ms`)；4T `313.3 QPS` (P95 `34.74ms`)；16T 突发 `326.2 QPS` (P95 `103.55ms` / P99 `111.51ms`) |
| **中长文本盲测**<br>(`pv_independent_blind`) | 光伏独立盲测 (n=120，SHA-256 冻结零调参) | 均长 **434.9 字**<br>(48–1,499 字，为主集 9.2×) | 进程内 Python 引擎单线程顺序评估 | Smart F1 **`95.93%`**（召回 `98.33%`，正则 `78.43%`，单并发 P95 `33.31ms`）。**中长文单进程高并发 HTTP 压测下 L2 语义计算为主要瓶颈（如 8 并发 P95 可超 100ms），生产按多进程水平扩容** |
| **超长文 4 线程并发**<br>(`long_doc_concurrency_4t`) | 5 篇独立主题长文 × 10 注点 + 5 对照 (55 req) | 均长 **13,867 字** | 进程内 Python 引擎 4 线程直调 + Top-5 窗 BM25/Self-IDF 预筛 | 召回 `50/50 (100%)`，P95 **`91.76ms`** / P99 **`97.86ms`**，`53.54 QPS`，峰值 RSS `355.8 MB` |
| **超长文位置扫描**<br>(`long_doc_position_sweep`) | 2K / 8K / 32K / 60K 长文 + 32 段无模板散文 | 2,000–60,000 字 | 进程内 Python 引擎单线程直调 | 60K P95 `68.24ms` / P99 **`71.76ms`**；无线索召回 `100%` |
| **HTTP 入口延迟**<br>(`http_ingress_latency`) | 40 / 25 条短文本样本 | 常规短文本 | 本地 ASGI `TestClient`（单并发，无 TCP）；Linux 4-vCPU Uvicorn 真实 TCP（单并发，V3.5.0 留存） | ASGI `/inspect` P95 `12.47ms`、BLOCK 403 `21.55ms`、`/cloak` `57.32ms`；Linux TCP `/inspect` P95 `21.26ms` |
| **第三方真实公网**<br>(`real_web_thirdparty_eval`) | 7 个公网源共 **1,897 条**（含未触碰 Round 5 n=427） | 中英短问答至 arXiv/维基长段 | 进程内 Python 引擎单线程直调 | Round 5 Smart/Strict F1 **`95.33%`**，P95 `24.17ms`（Smart 0 误 403；Strict 14 BLOCK：10 条 FinGPT + 4 条中文维基） |
| **企业零魔法词回归**<br>(`ood_v40_zero_tuning`) | `dataset_ood_v40_zero_tuning.jsonl` (n=80) | 均长 **139.1 字**<br>(39–353 字) | 进程内 Python 引擎单线程直调（内部多场景防误杀回归集） | Strict/Smart **`100.00%`**（0 误报），P95 `25.21ms` |

- **算法与对比要点**：静态 `[REDACTED]` 打码算术/格式保留率为 **`0%` / `0%`**，本方案保形与 Prϵϵmpt FPE 为 **`100%` / `100%`**（P95 `0.0803 ms`）；RootGuard 200 次跨会话探测中 **`198/200`** 自动切 PAPILLON（精确外发 `0 B`）；双进程 SQLite WAL 并发压测 **`80/80` 一致**（0 锁冲突）；千次检测成本 **`$0.0002`**，较纯云端 LLM（`$0.0652`）降本 **`99.7%`**。
- **验收与环境**：后端 `pytest` **`230/230`** · 前端 `Vitest` **`32/32`** · `Playwright E2E` **`24/24`** · 复测环境 `Windows 11 (AMD64)` / `8C/16T` / `Python 3.12.6` / `onnxruntime 1.32.0` / `presidio-analyzer 2.2.366`。
- **完整评测报表**：各数据集分切片明细、Presidio/Higress/纯 LLM 配对表、Mondrian 共形曲线、全窗 Oracle 对比、60K 位置扫描、71 项红队回归与透明成本公式见 **[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)**。
<!-- METRICS_END -->

---

## 四、安全边界与已知限制

| 边界项 | 现状与处理机制 | 建议配置 |
| :--- | :--- | :--- |
| **已知明文锚点塌缩** | 线性缩放满足 $y_i = k \cdot x_i$。`auto_intent` 会自动识别公开年报/招股书锚点与内部预测混输并切到 `tier_symbolic`（3/3 通过）。 | 对隐式未标注的外部已知数值，建议显式使用 `tier_symbolic` 或 `strict`。 |
| **跨会话重复探测** | 开启 RootGuard（`cross_session_budget_limit=3`）后，第 3 次跨会话暴露同一数值（含 ±0.01% 微扰）自动切 `tier_symbolic`（198/200 会话 0 精确数值外发）。 | 保持默认值 `3`；高敏静态账目设为 `1`。 |
| **中长文本高并发 CPU 瓶颈** | 短文本（均长 47 字）单进程 1–4 线程 P95 `<35 ms`；中长文本（~435 字）在单进程 Uvicorn 高并发下，L2 ONNX 多窗语义计算会成为主要瓶颈（8 并发 P95 可超 100 ms）。 | 中长文本高并发生产部署按 CPU 核数启用多进程 `PRISM_WORKERS=2~4` + 容器多副本（SQLite WAL 跨进程同步）。 |
| **图像与双语 NER 权衡** | 为保持纯 CPU 低延迟未内置重型本地 OCR；英文自由 PII 漏检与百科软脱敏错例全部公开在 [docs/BENCHMARKS.md](docs/BENCHMARKS.md)。 | 高保密租户设 `PRISM_MULTIMODAL_IMAGE_GUARD=block`（HTTP 403 零外发）。 |

---

## 五、快速启动、客户端接入与测试验收

### 1. 本地一键启动与验收（Python >= 3.11，离线可用）
```powershell
# Windows PowerShell：离线 4 阶段全量验收 & 启动控制台（http://127.0.0.1:8080）
.\verify_all.ps1
.\start.ps1
```
```bash
# Linux / macOS（或使用 Docker：cp .env.example .env && docker compose up -d --build）
chmod +x verify_all.sh start.sh && ./verify_all.sh && ./start.sh
```
未配置 `UPSTREAM_API_KEY` 时默认使用本地 Mock SSE；复制 `.env.example` 为 `.env` 填入真实上游密钥即可切 Live。健康与观测接口：`GET /health`、`GET /readyz`、`GET /metrics`、`GET /api/audit/verify`。

### 2. 主流 AI 客户端接入
- **OpenAI SDK / Codex CLI / Cherry Studio / Cline**：将 `base_url` 设为 `"http://127.0.0.1:8080/v1"`，兼容 `/v1/chat/completions`、`/v1/responses` 与 `/v1/embeddings`。
- **Anthropic / Claude Code**：
  ```bash
  export ANTHROPIC_BASE_URL=http://127.0.0.1:8080
  export ANTHROPIC_API_KEY=prismguard-local
  # 原生 MCP 2025-03-26 Streamable HTTP（多 Worker SQLite WAL 会话）：
  claude mcp add --transport http prismguard http://127.0.0.1:8080/mcp
  ```
- **Cursor / Windsurf**（`~/.cursor/mcp.json`）：`{ "mcpServers": { "prismguard": { "url": "http://127.0.0.1:8080/mcp" } } }`；**Claude Desktop（stdio）**：运行 `python -m app.mcp_server`。

### 3. 开发测试与基准复现命令
```bash
# 1. 运行后端 Ruff（含 C901 复杂度）、Mypy 静态类型门禁与全量 pytest（230/230 全绿，含规则包外置、PAPILLON 区间模式、独立 TCP 出站取证与隐私代数回归）
ruff check --config backend/pyproject.toml backend/app
mypy --config-file backend/pyproject.toml backend/app
.venv/bin/python -m pytest -v backend/tests

# 2. 复跑基准与公网评测并同步 README.md / docs/BENCHMARKS.md
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
PYTHONUTF8=1 .venv/bin/python benchmarks/run_thirdparty_web_eval.py
.venv/bin/python scripts/sync_readme_metrics.py

# 3. 前端类型检查、Vitest 32/32 契约测试与生产构建（BenchmarkPage 118.0 kB，零 ECharts）
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build
```

---

## 六、原创说明与开源许可

本项目以 **MIT License** 开源（见 [LICENSE](LICENSE)）。核心架构、检测/校准引擎（`backend/app/engine/`）、隐私代数与文档网关（`backend/app/cloak/`）、共享基础设施与统一代理层（`backend/app/infra/`、`runtime.py`、`proxy/`、`routes/`）、前端控制台（`frontend/src/`）及企业零魔法词回归集/竞品/1,897 公网（含全新未触碰 Round 5 盲测 n=427）评测体系（`benchmarks/`）由参赛者个人主导完成，开发与文档过程合理使用了 AI 编程助手，全部指标均由本地脚本实测直读。完整第三方开源许可与论文引用清单见 [NOTICE.md](NOTICE.md)。
