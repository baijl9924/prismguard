<div align="center">

<img src="docs/assets/prismguard-logo.svg" width="48" height="48" alt="PrismGuard" />

# PrismGuard

**企业级纯 CPU 毫秒级 LLM 敏感信息防泄密网关**  
零 GPU 依赖，部署于企业内网大模型出口，一行配置接管 OpenAI、Anthropic、Cursor、MCP 与 Office 办公流量。

<p>
  <a href="https://github.com/baijl9924/prismguard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/baijl9924/prismguard/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Runtime-Pure_CPU-0F766E?style=flat-square" alt="Pure CPU" />
  <img src="https://img.shields.io/badge/Protocols-OpenAI_%7C_Anthropic_%7C_MCP-1B4FD8?style=flat-square" alt="Supported Protocols" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-475467?style=flat-square" alt="MIT License" /></a>
</p>

<p>
  <a href="#三层基线实测对比同类网关--脱敏引擎--云端-llm-参照上界">三层实测对比</a> ·
  <a href="#工程演进与长文延迟曲线">演进曲线</a> ·
  <a href="#核心能力与系统架构">核心架构</a> ·
  <a href="#快速部署与客户端接入">部署接入</a> ·
  <a href="#控制台视图">控制台</a> ·
  <a href="docs/BENCHMARKS.md">完整评测报告</a> ·
  <a href="https://baijl9924.github.io/prismguard/">只读沙箱</a>
</p>

<img src="docs/assets/hero-console-cloak.png" alt="PrismGuard 双域光学棱镜控制台：左侧内网明文对话与流式逆还原，中轴棱镜桥卡实时显示缩放因子，右侧镜像公网出域密文与保形映射表" width="100%" />

</div>

<!-- HERO_KPI_START -->
| 短文本入口检测 P95 | 单机纯 CPU 吞吐（4T） | 较云端 LLM 审查降本 | 保形算术保留率 | 独立盲测 F1（行业 / 公网 R5） |
| :---: | :---: | :---: | :---: | :---: |
| **`12.66 ms`**<br><sub>无 GPU 依赖</sub> | **`443.7 QPS`**<br><sub>P95 `24.07 ms`</sub> | **`99.8%`**<br><sub>`$0.0001` vs `$0.0652` / 1K</sub> | **`100%`**<br><sub>50 组对照（静态打码 `0%`）</sub> | **`99.17%` / `95.33%`**<br><sub>光伏 n=120 · 公网总 `1,897` 条</sub> |
<!-- HERO_KPI_END -->

---

## 三层基线实测对比：同类网关 · 脱敏引擎 · 云端 LLM 参照上界

为避免“拿轻量网关与通用聊天大模型跨品类硬比”，评测严格按**三层对照组**设计，每层承担明确角色：

| 对照层级 | 代表基线 | 对照角色 | 核心实测对比（同集配对，纯 CPU 复现） |
| :--- | :--- | :--- | :--- |
| **① 规则与开源网关下界** | 正则基线 / **Higress** 本地规则范式 | 同为 `<1ms` 零 GPU 规则方案，验证语义改写与行业商密召回差距 | OOD 零魔法词（`n=80`）：PrismGuard F1 **`100.0%`** vs Higress 本地规则 `56.7%` / 正则 `53.3%`；光伏独立盲测（`n=120`）：**`99.17%`** vs 正则 `78.43%`；Round 6 全新公网（`n=681`）：**`93.14%`** vs 正则 `50.60%` |
| **② 同类开源脱敏引擎** | **Microsoft Presidio**（原生 & 中文调优） | 同赛道直接对手：对比中文/跨语种检出精度、延迟与**脱敏后可用性** | 外部公网同集配对（`n=126`）：PrismGuard 默认 F1 **`97.44%`** / P95 **`20.53 ms`** vs Presidio 独立引擎 F1 **`78.20%`** / P95 **`40.52 ms`**（F1 `+19.2pp`、延迟快 `2×`）；50 组财务算账对照中，静态 `[REDACTED]` 打码算术可用率 **`0%`**，PrismGuard 保形还原 **`100%`** |
| **③ 云端 LLM 参照上界** | 阿里云 **`deepseek-v4.1-flash`**（LLM-as-a-Judge 逐条审核） | **非同类网关竞品，仅作“语义精度天花板 + 延迟/算力代价上限”参照标尺** | 证明无需把原文发往云端审核接口、无需 GPU，也能逼近大模型语义召回，同时把延迟压入 `<100ms` 入口红线并砍掉 `99.56%–99.8%` 审核算力成本 |

> **方法论与竞品边界说明**：PrismGuard 与云端大模型是**“本地轻量护盾 + 云端强模型推理”的分工配合关系**而非替代关系；拉入 `LLM-as-a-Judge` 对照组仅用于量化“不用大模型逐条审核时，精度损失多少、能省下多少延迟与成本”。此外，业界专职安全护栏小模型（如 Llama Guard / Qwen3Guard / ShieldGemma 等）未纳入本轮纯 CPU 实测——此类模型通常依赖 GPU 推理且仅提供二分类放行/阻断，不具备面向财务报价与办公文档的**保形缩放计算与流式无损还原**能力。

### 参照上界专项：Round 6 全新公网 681 条 1:1 配对（纯 CPU 本地 vs 阿里云 DeepSeek 逐条审核）

在**零改代码、零调参**前提下，使用从公网全新拉取的 **681 条零重叠盲测样本**（11 个外部源，`SHA-256` 冻结），与阿里云百炼 **`deepseek-v4.1-flash-1214`**（显式关闭深度思考以给云端最低延迟与 Token）完成 **681/681 全量 1:1 配对实测**：

<img src="docs/assets/round6-vs-deepseek-benchmark.png" alt="PrismGuard V4.5 vs 阿里云 DeepSeek Round 6 全新公网盲测 1:1 实测对比：11 源逐项配对、延迟红线与精确 Token 成本账本" width="100%" />

- **召回逼近上界且零原文外发**：500 条全新敏感样本总召回 **`95.00%`**（475/500），小幅高于同集云端 DeepSeek 逐条审核（`94.60%`），在全新财务 PII（Gretel）上达 **`90.0%` vs `81.0%`**，且本地完成检测无需先将敏感原文发往云端审核接口。
- **时延与算力成本标尺**：P95 **`32.55 ms` vs `770.19 ms`**（快 **`23.7×`**，稳居 100ms 入口红线内）；本地检测消耗 **`0` 云端 Token**（DeepSeek 实耗 `172,295` tokens），按 10 万条/天折算 **`¥0.23/天` vs `¥31.9–52.4/天`**（降本 **`99.56%`**，低 `139–225×`）。
- **能力边界透明披露**：PrismGuard 在本集 181 条良性样本上未发生误 `403` 阻断，但受限于本地 22.9 MB 轻量模型，对 17 篇英文维基企业词条与部分天文/跨领域英文 arXiv 触发了可还原软脱敏 `CLOAK`（综合 F1 `93.14%` vs DeepSeek 参照上界 `97.23%` vs 正则下界 `50.60%`）。
- **公开存证**：[原始盲测集 (681 条)](benchmarks/dataset_round6_fresh_web_blind.jsonl) · [逐条配对结果与 Token 账本](benchmarks/paired_predictions_round6_681.jsonl) · [汇总 JSON](benchmarks/round6_fresh_web_vs_ds_eval.json) · [完整拆解（含 Presidio / Higress / 光伏盲测明细）](docs/BENCHMARKS.md)

---

## 工程演进与长文延迟曲线

<img src="docs/assets/evolution-and-curves.png" alt="PrismGuard Gen 1 到 V4.5 工程演进、三轮对抗审计闭环与 2K-60K 长文亚线性延迟曲线" width="100%" />

- **V4.2 纯 CPU 引擎提速与结构化识别**：自适应 ONNX 微批拆分将混合长短窗 P95 从 `52.07 ms` 压至 **`23.89 ms`（`-54.1%`）**；新增财务成本裸分项上下文单位继承与 10–24 位对公银行账号 6 轮 Feistel FPE 双射还原。
- **V4.3 → V4.5 生产闭环加固**：完成 3 轮独立对抗审计（已记录待修项 `21 → 10 → 0` 全部闭环），覆盖多 Worker 策略 CAS 与 Fail-Closed、密库原子认领与冲突重映射、OpenAI Responses/MCP/Office 全格式保真与 1,000/1,000 无表 FPE 往返；全仓 **Ruff 0 · Mypy 0（145 文件）· 独立验收 113/113**（演进明细见 [EVOLUTION_LOG.md](EVOLUTION_LOG.md)）。

<details>
<summary>展开全量基准与负载口径明细（自动同步自 <code>benchmarks/*.json</code>）</summary>

<!-- METRICS_START -->
*以下数据自动同步自 `benchmarks/report_latest.json`（V4.0.0）、`benchmarks/pv_independent_blind_eval.json`、`benchmarks/real_web_thirdparty_eval.json` 与 `benchmarks/release_manifest.json`。请结合负载长度与调用方式分别解读短文本吞吐与中长文本并发表现。*

| 评测/压测项 | 数据集与样本数 | 文本长度（均长 / 范围） | 调用方式与并发 | 核心结果与边界说明 |
| :--- | :--- | :---: | :--- | :--- |
| **短文本吞吐压测**<br>(`concurrency_stress`) | 主集 `dataset_sim_jinko.jsonl` (n=125) | 均长 **47.2 字**<br>(27–70 字) | 进程内 Python 引擎直调 + 多线程（无 HTTP 层） | 1T `237.2 QPS` (P95 `11.98ms`)；4T `443.7 QPS` (P95 `24.07ms`)；16T 突发 `424.0 QPS` (P95 `79.96ms` / P99 `93.57ms`) |
| **中长文本盲测**<br>(`pv_independent_blind`) | 光伏独立盲测 (n=120，SHA-256 冻结零调参) | 均长 **434.9 字**<br>(48–1,499 字，为主集 9.2×) | 进程内 Python 引擎单线程顺序评估 | Smart F1 **`99.17%`**（召回 `100.00%`，正则 `78.43%`，单并发 P95 `28.28ms`）。**中长文单进程高并发 HTTP 压测下 L2 语义计算为主要瓶颈（如 8 并发 P95 可超 100ms），生产按多进程水平扩容** |
| **超长文 4 线程并发**<br>(`long_doc_concurrency_4t`) | 5 篇独立主题长文 × 10 注点 + 5 对照 (55 req) | 均长 **13,867 字** | 进程内 Python 引擎 4 线程直调 + Top-5 窗 BM25/Self-IDF 预筛 | 召回 `50/50 (100%)`，P95 **`68.39ms`** / P99 **`80.15ms`**，`74.50 QPS`，峰值 RSS `355.3 MB` |
| **超长文位置扫描**<br>(`long_doc_position_sweep`) | 2K / 8K / 32K / 60K 长文 + 32 段无模板散文 | 2,000–60,000 字 | 进程内 Python 引擎单线程直调 | 60K P95 `48.27ms` / P99 **`48.65ms`**；无线索召回 `100%` |
| **HTTP 入口延迟**<br>(`http_ingress_latency`) | 40 / 25 条短文本样本 | 常规短文本 | 本地 ASGI `TestClient`（单并发，无 TCP）；Linux 4-vCPU Uvicorn 真实 TCP（单并发，V3.5.0 留存） | ASGI `/inspect` P95 `10.40ms`、BLOCK 403 `18.07ms`、`/cloak` `47.06ms`；Linux TCP `/inspect` P95 `21.26ms` |
| **第三方真实公网**<br>(`real_web_thirdparty_eval`) | 7 个公网源共 **1,897 条**（含未触碰 Round 5 n=427） | 中英短问答至 arXiv/维基长段 | 进程内 Python 引擎单线程直调 | Round 5 Smart/Strict F1 **`95.33%`**，P95 `24.17ms`（Smart 0 误 403；Strict 14 BLOCK：10 条 FinGPT + 4 条中文维基） |
| **企业零魔法词回归**<br>(`ood_v40_zero_tuning`) | `dataset_ood_v40_zero_tuning.jsonl` (n=80) | 均长 **139.1 字**<br>(39–353 字) | 进程内 Python 引擎单线程直调（内部多场景防误杀回归集） | Strict/Smart **`100.00%`**（0 误报），P95 `17.29ms` |

- **算法与对比要点**：50 组财务算术对照中，静态 `[REDACTED]` 打码算术/格式保留率为 **`0%` / `0%`**，本方案保形与 Prϵϵmpt FPE 为 **`100%` / `100%`**（FPE P95 `0.0650 ms`）；RootGuard 200 次跨会话模拟中 **`198/200`** 自动切 PAPILLON（后续不再外发精确原值）；双进程 SQLite WAL 并发压测 **`80/80` 一致**（0 锁冲突）；千次检测成本 **`$0.0001`**，较纯云端 LLM（`$0.0652`）降本 **`99.8%`**。
- **验收与环境**：后端 `pytest` **`304/304`** · 前端 `Vitest` **`37/37`** · `Playwright E2E` **`24/24`** · 复测环境 `Windows 11 (AMD64)` / `8C/16T` / `Python 3.12.6` / `onnxruntime 1.32.0` / `presidio-analyzer 2.2.366`。
- **完整评测报表**：各数据集分切片明细、Presidio/Higress/纯 LLM 配对表、Mondrian 共形曲线、全窗 Oracle 对比、60K 位置扫描、71 项红队回归与透明成本公式见 **[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)**。
<!-- METRICS_END -->

</details>

---

## 核心能力与系统架构

| 动作 | 适用场景 | 网关机制与实测表现 |
| :---: | :--- | :--- |
| **`BLOCK`** | 研发工艺配方、生产密钥、多轮分片与编码偷渡 | 命中后入口 `<3 ms` 返回 `HTTP 403`（不向上游转发），同步写入脱敏哈希链取证 |
| **`CLOAK`** | 客户名、内部报价底价、未公开财测与 PII | 假名 + 4 位高精度保形缩放 / FPE，流式逆还原；50 组对照算术与格式保留 `100%`，高频探测自动切 PAPILLON |
| **`PASS`** | 研发代码（SQL/Python/UUID）、公开论文与年报 | 原样透传；R5 光伏 arXiv 样本（n=15）全放行，80 条企业回归集未见误报（跨领域英文百科/论文边界见 Round 6） |
| **`SHADOW`** | 灰度上线与新规则评估 | 全量检测写入审计链但返回 `PASS` 不阻断业务 |

```mermaid
flowchart LR
    Client["企业客户端<br/>OpenAI / Claude / Cursor / MCP / Office"] --> GW["GovernanceGateway<br/>多协议统一代理"]
    GW --> L0["L0 规范化与隐写解包<br/>NFKC · 5层解码 · EXIF/tEXt"]
    L0 --> L1["L1 确定性硬锁<br/>AC · YAML 规则包 · 代码门控"]
    L1 --> L2["L2 语义与共形仲裁<br/>22.9MB int8 ONNX · Mondrian C(x)"]

    L2 -->|"工艺 / 密钥 / 跨轮拼接"| BLK["BLOCK · HTTP 403<br/>入口阻断不外发"]
    L2 -->|"财务 / 客户 / PII"| CLK["CLOAK 隐私代数<br/>保形缩放 / FPE / PAPILLON"]
    L2 -->|"代码 / 公开知识"| PAS["PASS 透明透传"]

    CLK --> Cloud["云端大模型上游"]
    PAS --> Cloud
    Cloud -->|"SSE 流式响应"| Restore["StreamRestorer 流式逆还原<br/>误差界校验"] --> Client
    Store[("SqliteWalStore<br/>策略 CAS · AES-256-GCM 密库 · RootGuard")] -.-> L1 & CLK & Restore
```

- **L0 规范化**：NFKC / BiDi / 同形字净化 + 5 层编码解包（Base32/64/85、Gzip、ROT13、Hex）及 PNG/JPEG 元数据扫描。
- **L1 硬锁与外置规则包**：声明式 YAML 行业规则包（`PRISM_RULE_PACKS`）+ 段落级豁免防跨段投毒 + 代码语法门控 + 运行时公开白名单热更新。
- **L2 轻量化语义仲裁**：22.9 MB `bge-small-zh-v1.5` int8 ONNX 多会话池 + 自适应微批拆分 + 均值中心化与 Mondrian Split Conformal 风险校准。
- **隐私代数与多进程状态**：4 位等比保形缩放（含成本拆分单位继承）、类 FF1 6 轮 Feistel FPE、RootGuard 跨会话预算自动升档 PAPILLON、AES-256-GCM 密库与跨 Worker SQLite WAL 强一致。

<details>
<summary>展开 5 组真实云端联调抓包（<code>deepseek-v4.1-flash</code> + <code>kimi-k3.1-pro</code>，实测未发送原始敏感值）</summary>

<!-- LIVE_PROOF_START -->
> 以下 **5 组**端到端联调记录由网关直连 **`deepseek-v4.1-flash + kimi-k3.1-pro`** 生成，完整报文存证见 [`benchmarks/live_llm_conformal_proof.json`](benchmarks/live_llm_conformal_proof.json)。在所测 5 组用例中，出域报文未包含原始客户名与原始金额，客户端流式还原均校验通过：

| 业务场景 | ① 内网原始输入 | ② 云端实际收到内容（实测不含敏感原值） | ③ 客户端流式还原结果 | 本地检测 |
| :--- | :--- | :--- | :--- | :---: |
| **财务报价算毛利**<br><sub>`deepseek-v4.1-flash` · `k=1.6786`</sub> | 客户 `慕尼黑星耀能源`：营收 `24.00亿元`、成本 `18.72亿元`、返点 `0.48亿元` | 换假名 `瑞湾物流股份` + 假数 `40.2864 / 31.4234 / 0.8057亿元`；云端算出净营收 `39.4807亿元`、毛利 `8.0573亿元` (`20.00%`) | **`慕尼黑星耀能源`**：净营收 **`23.5200亿元`**、毛利 **`4.8000亿元`**、毛利率 **`20.00%`**（本例误差 `0.00`） | `28.15 ms` |
| **多量纲价差与敏感性**<br><sub>`元/W` + `亿元` 同步</sub> | `华光光伏有限公司`：指导价 `0.70元/W`、底价 `0.61元/W`；营收 `12.50亿元`、成本 `10.00亿元` | 换假名 `南澜投资控股` + 假数 `1.1567 / 1.008元/W` 与 `20.6562 / 16.525亿元`；云端算出价差 `0.1487元/W`、毛利 `4.1312亿元` | **`华光光伏有限公司`**：价差 **`0.0900元/W`** (`12.86%`)、毛利 **`2.5000亿元`** (`20.00%`)、1%敏感性 **`0.10000亿元`** | `30.44 ms` |
| **公开年报锚点防反推**<br><sub>自动切 PAPILLON</sub> | 对照 `隆基绿能` 公开年报 `1294.98亿元`，分析 `华光光伏` 内部营收 `25.00亿元` / 成本 `20.00亿元` | 识别公开年报锚点后切零精确数模式：仅发 `[[FIN_1]]`（千亿龙头盘面）与 `[[FIN_2]]`/`[[FIN_3]]`/`[[FIN_DIFF]]`（数十亿成长盘面 + `20.00%`） | 全文 **14 处锚点**回填为 **`隆基绿能 1294.98亿元`**、**`华光光伏 25.00/20.00亿元`**、毛利 **`5.00亿元`** 与增量 **`0.50亿元`** | `31.37 ms` |
| **研发工艺卡拦截**<br><sub>入口 403 阻断对照</sub> | 中试线 TOPCon 硼扩散 `848℃`、`260 sccm`、`1.35nm`、`115 Ω/sq` | **入口返回 `HTTP 403`，该请求未向上游转发（`0 Bytes`）** | 客户端直接收到拦截取证与合规改写草稿，工艺参数未离境 | **`0.73 ms`** |
| **跨厂商保形对照**<br><sub>`kimi-k3.1-pro` · `k=1.7628`</sub> | 新客户 `奥斯陆极光能源有限公司`：营收 `30.00亿元`、生产成本 `22.50亿元`、物流保险 `1.50亿元` | 换假名 `衡康投资控股` + 假数 `52.884 / 39.663 / 2.6442亿元`；Kimi 算出总成本 `42.3072亿元`、利润 `10.5768亿元` (`20.00%`) | **`奥斯陆极光能源有限公司`**：总成本 **`24.0000亿元`**、税前利润 **`6.0000亿元`**、利润率 **`20.00%`**（本例误差 `0.00`） | `27.45 ms` |
<!-- LIVE_PROOF_END -->

</details>

---

## 快速部署与客户端接入

```bash
# Docker Compose 生产部署（推荐）
cp .env.example .env   # 配置 UPSTREAM_* / PRISM_ADMIN_TOKEN / PRISM_CLIENT_KEYS / PRISM_WORKERS=4
docker compose up -d --build
curl -fsS http://127.0.0.1:8080/readyz

# 单机离线运行（Python >= 3.11；Windows 运行 .\start.ps1）
./start.sh
```

| 客户端 / 协议 | 接入配置 | 覆盖能力 |
| :--- | :--- | :--- |
| **OpenAI SDK / Codex / Cline** | `base_url = "http://127.0.0.1:8080/v1"` | `/v1/chat/completions`、`/v1/responses`、`/v1/embeddings` |
| **Anthropic / Claude Code** | `ANTHROPIC_BASE_URL=http://127.0.0.1:8080` | `/v1/messages`（流式逆还原与工具调用透传） |
| **Claude Code / Cursor MCP** | Streamable HTTP `http://127.0.0.1:8080/mcp` | `prism_inspect` / `prism_cloak` / `prism_safe_read_file` / `prism_safe_ask` |
| **Office 文档与审计导出** | 控制台「协议接入」· `GET /api/audit/export-labeled` | Excel / Word / PPT / PDF 保形脱敏与无明文评测语料导出 |

> 未配置 `UPSTREAM_API_KEY` 时自动进入本地离线验证通道；运维接口包含 `/health`、`/readyz`、`/metrics` 与 `/api/audit/verify`。

---

## 控制台视图

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/console-home-ops.png" alt="双域光学棱镜控制台" width="100%" />
      <p align="center"><sub><strong>安全控制台</strong> · 底置对话栏 + 4 项验证场景 + 右侧实时抓包探针</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/console-block-rcz.png" alt="入口拦截与 HTTP 403 取证视图" width="100%" />
      <p align="center"><sub><strong>入口熔断（HTTP 403）</strong> · 命中后 <code>&lt;1 ms</code> 拦截不转发并给出合规改写建议</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/policy-yaml-studio.png" alt="统一规则词库与声明式 YAML 规则包工作室" width="100%" />
      <p align="center"><sub><strong>策略与 YAML 规则工作室</strong> · 行业规则包毫秒级热重载与参数调节</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/integrations-mcp.png" alt="多协议接入配置中心与 MCP 工具台" width="100%" />
      <p align="center"><sub><strong>协议接入与红队工作台</strong> · 客户端一键配置、MCP 调试与 6 向量逐层追踪</sub></p>
    </td>
  </tr>
</table>

---

## 安全边界与文档

- **生产建议**：非回环部署必配 `PRISM_ADMIN_TOKEN` + `PRISM_CLIENT_KEYS` 与前置 TLS；高敏静态账目将 RootGuard `cross_session_budget_limit` 设为 `1` 或启用 `tier_symbolic`；中长文本高并发按宿主机核数扩容 `PRISM_WORKERS=2~4`；高保密租户可设 `PRISM_MULTIMODAL_IMAGE_GUARD=block`（未内置重型本地 OCR）。

<details>
<summary>展开本地验证与基准复现命令</summary>

```bash
ruff check --config backend/pyproject.toml backend/app
mypy --config-file backend/pyproject.toml backend/app
.venv/bin/python -m pytest -v backend/tests
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build
```

</details>

- **[完整评测报告](docs/BENCHMARKS.md)**（全量基线、Round 6 vs DeepSeek、60K 扫描与错例）· **[运维手册](HANDOFF.md)** · **[演进日志](EVOLUTION_LOG.md)** · **[许可与引用](NOTICE.md)** · **[MIT License](LICENSE)**
