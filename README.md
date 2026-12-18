<div align="center">

<img src="docs/assets/prismguard-logo.svg" width="48" height="48" alt="PrismGuard" />

# PrismGuard

**企业级纯 CPU 毫秒级 LLM 敏感信息防泄密网关**  
部署于企业内网大模型出口，零 GPU 依赖，一行配置接管 OpenAI、Anthropic、Cursor、MCP 与 Office 办公流量。

<p>
  <a href="https://github.com/baijl9924/prismguard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/baijl9924/prismguard/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Runtime-Pure_CPU-0F766E?style=flat-square" alt="Pure CPU" />
  <img src="https://img.shields.io/badge/Protocols-OpenAI_%7C_Anthropic_%7C_MCP-1B4FD8?style=flat-square" alt="Supported Protocols" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-475467?style=flat-square" alt="MIT License" /></a>
</p>

<p>
  <a href="#企业级应用场景">应用场景</a> ·
  <a href="#生产部署与客户端接入">部署与接入</a> ·
  <a href="#控制台工作台">控制台视图</a> ·
  <a href="#系统架构与策略机制">系统架构</a> ·
  <a href="#端到端云端联调实测">联调实测</a> ·
  <a href="#性能基准与安全模型">基准与安全边界</a> ·
  <a href="https://baijl9924.github.io/prismguard/">只读评估沙箱</a>
</p>

<img src="docs/assets/hero-console-cloak.png" alt="PrismGuard 双域光学棱镜控制台：左侧内网明文对话与流式逆还原，中轴棱镜桥卡实时显示缩放因子，右侧镜像公网出域密文与保形映射表" width="100%" />

PrismGuard 双域光学棱镜控制台：左侧内网可信域输入业务提问，经中轴棱镜完成 L0/L1/L2 判定与保形脱敏，右侧实时镜像公网出域密文与会话映射表。

</div>

---

## 企业级应用场景

企业在内部研发、财务与办公环节规模化接入云端大模型时，面临两类典型矛盾：**传统正则规则易误杀日常代码与公开资料**，而**静态 `***` 打码会直接破坏财务核算能力**；引入云端大模型做二次内容审核又会带来数秒延迟与高昂调用成本。

PrismGuard 作为透明代理部署在企业内网 LLM 出口，单机纯 CPU 即可实现毫秒级分流防护：

| 策略动作 | 适用业务场景 | 网关处理机制 | 生产实测效果 |
| :---: | :--- | :--- | :--- |
| **`BLOCK`**<br><sub>入口熔断</sub> | 研发工艺配方、生产密钥、数据库凭据、多轮分片与编码偷渡 | 入口直接返回 `HTTP 403`，**0 字节外发**，同步记录零明文取证 | `<3 ms` 短路拦截，支持多行 YAML/JSON 配方与跨轮聚合阻断 |
| **`CLOAK`**<br><sub>保形脱敏</sub> | 客户名称、内部报价底价、未公开财务预测与个人 PII | 假名替换 + 4 位高精度等比保形缩放 / Prϵϵmpt FPE，流式返回内网还原 | 算术与格式保留率 **`100%`**；高频探测或公开年报锚点自动切 PAPILLON 零精确数模式 |
| **`PASS`**<br><sub>透明放行</sub> | 研发代码（SQL / Python / UUID / localhost）、公开论文与上市公司年报 | 0 改写原样透传，保障研发与日常办公效率 | arXiv 论文 **`100%`** 放行；80 条零魔法词企业回归集 **`0`** 误报 |
| **`SHADOW`**<br><sub>影子审计</sub> | 生产流量灰度切入与新规则上线前评估 | 全量执行检测并写入防篡改审计链，返回 `PASS` 不阻断业务 | 零业务中断验证策略命中分布与误报基线 |

### 核心运行指标

<!-- HERO_KPI_START -->
| 短文本入口检测 P95 | 单机纯 CPU 吞吐（4T） | 较云端 LLM 审查降本 | 保形算术保留率 | 独立盲测 F1（行业 / 公网 R5） |
| :---: | :---: | :---: | :---: | :---: |
| **`12.66 ms`**<br><sub>无 GPU 依赖</sub> | **`443.7 QPS`**<br><sub>P95 `24.07 ms`</sub> | **`99.8%`**<br><sub>`$0.0001` vs `$0.0652` / 1K</sub> | **`100%`**<br><sub>静态打码为 `0%`</sub> | **`99.17%` / `95.33%`**<br><sub>光伏 n=120 · 公网总 `1,897` 条</sub> |
<!-- HERO_KPI_END -->

---

## 生产部署与客户端接入

### 1. Docker Compose 生产部署（推荐）

```bash
cp .env.example .env
```

在 `.env` 中配置生产必需参数：

```env
# 上游大模型路由（支持任意 OpenAI / Anthropic 兼容端点）
UPSTREAM_BASE_URL=https://api.deepseek.com/v1
UPSTREAM_API_KEY=sk-your-upstream-key
UPSTREAM_MODEL=deepseek-chat

# 生产鉴权与多进程扩容（共享 SQLite WAL）
PRISM_ADMIN_TOKEN=replace-with-strong-admin-token
PRISM_CLIENT_KEYS=prism-client-key-1,prism-client-key-2
PRISM_WORKERS=4
```

启动服务并检查健康探针：

```bash
docker compose up -d --build
curl -fsS http://127.0.0.1:8080/health
curl -fsS http://127.0.0.1:8080/readyz
```

### 2. 单机部署（Python >= 3.11，支持内网离线环境）

```bash
# Linux / macOS
chmod +x start.sh verify_all.sh
./start.sh
```

```powershell
# Windows PowerShell
.\start.ps1
```

> 默认监听 `http://127.0.0.1:8080`。未配置 `UPSTREAM_API_KEY` 时自动进入离线验证通道，可在不产生外部调用费用的情况下验证规则与脱敏链路；配置上游密钥后即可切换生产上游。  
> **运维与观测接口**：`GET /health`（存活探针）、`GET /readyz`（就绪探针）、`GET /metrics`（Prometheus 指标）、`GET /api/audit/verify`（SHA-256 审计哈希链校验）。  
> *如需免安装快速评估界面与声明式 YAML 规则引擎，可访问 [浏览器只读沙箱](https://baijl9924.github.io/prismguard/)。*

### 3. 业务客户端零侵入接入

所有主流 IDE、CLI 与 SDK 仅需将代理入口指向内网网关地址：

| 客户端 / 接入方式 | 配置方法 | 覆盖能力 |
| :--- | :--- | :--- |
| **OpenAI SDK / Codex CLI / Cherry Studio / Cline** | `base_url = "http://127.0.0.1:8080/v1"` | `/v1/chat/completions`、`/v1/responses`、`/v1/embeddings` |
| **Anthropic / Claude Code** | `export ANTHROPIC_BASE_URL=http://127.0.0.1:8080`<br>`export ANTHROPIC_API_KEY=<client-key>` | `/v1/messages`（含流式逆还原与工具调用透传） |
| **Claude Code MCP（Streamable HTTP）** | `claude mcp add --transport http prismguard http://127.0.0.1:8080/mcp` | MCP 2025-03-26 原生 HTTP，多 Worker WAL 会话共享 |
| **Cursor / Windsurf** | `~/.cursor/mcp.json` 配置 `{"mcpServers":{"prismguard":{"url":"http://127.0.0.1:8080/mcp"}}}` | `prism_inspect` / `prism_cloak` / `prism_safe_read_file` / `prism_safe_ask` |
| **Claude Desktop（stdio）** | 运行 `python -m app.mcp_server` | 本地目录白名单隔离读文件与脱敏问答 |
| **办公文档网关与语料导出** | 控制台「协议接入 → 文档与图像」；`GET /api/audit/export-labeled` | Excel / Word / PPT / PDF 脱敏；导出无明文打标语料供企业模型评测 |

---

## 控制台工作台

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/console-home-ops.png" alt="双域光学棱镜控制台：底置对话栏、4 项快捷验证场景与右侧公网抓包探针" width="100%" />
      <p align="center"><sub><strong>安全控制台与双域镜像态</strong><br/>底置对话输入框与 4 项一键验证场景（配常驻示例用例菜单），右侧实时呈现检测流水线与近期审计摘要</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/console-block-rcz.png" alt="入口硬阻断与 0 字节外发取证" width="100%" />
      <p align="center"><sub><strong>入口熔断与零外发取证（HTTP 403）</strong><br/>高危工艺参数与密钥在 <code>&lt;1 ms</code> 内硬阻断，中轴桥卡标明 0 B 外发并生成合规改写草稿与 4 步取证链路</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/policy-yaml-studio.png" alt="统一规则词库目录与声明式 YAML 行业规则包工作室" width="100%" />
      <p align="center"><sub><strong>统一规则词库与策略工作室</strong><br/>合并检索自定义词条与 YAML 解析规则并毫秒级热重载，左侧集中配置 FPE / RootGuard / Conformal α</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/integrations-mcp.png" alt="多协议接入配置中心与 MCP 工具台" width="100%" />
      <p align="center"><sub><strong>协议接入中心与 MCP / 红队工具台</strong><br/>按操作系统生成主流 AI 工具配置，内置 MCP 2025-03-26、6 向量红队逐层追踪与办公文档脱敏校验</sub></p>
    </td>
  </tr>
</table>

---

## 系统架构与策略机制

```mermaid
flowchart LR
    Client["企业 AI 客户端<br/>OpenAI / Claude / Cursor / MCP / Office"] --> GW["GovernanceGateway + ProtocolCodec<br/>统一多协议入口代理"]
    GW --> L0["L0 规范化与解码<br/>NFKC · 5层编码还原 · EXIF/tEXt"]
    L0 --> L1["L1 确定性硬锁<br/>AC 自动机 · YAML 规则包 · 语法门控"]
    L1 --> L2["L2 本地语义与共形仲裁<br/>bge-small-zh int8 ONNX · Mondrian C(x)"]

    L2 -->|"高危工艺 / 密钥 / 跨轮拼接"| BLK["BLOCK · HTTP 403<br/>0 字节外发 + 审计取证"]
    L2 -->|"财务 / 客户 / PII"| CLK["CLOAK 隐私代数<br/>保形缩放 / FPE / RootGuard → PAPILLON"]
    L2 -->|"代码 / 论文 / 公开财报"| PAS["PASS 透明透传"]

    CLK --> Cloud["云端大模型上游<br/>DeepSeek / Kimi / GPT / Claude"]
    PAS --> Cloud
    Cloud -->|"SSE 流式响应"| Restore["StreamRestorer 流式逆还原<br/>4 位误差界校验 · 0 残留自检"]
    Restore --> Client

    Store[("SqliteWalStore<br/>策略 · 词库 · AES-256-GCM 密库 · HMAC 预算账本")] -.-> L1
    Store -.-> CLK
    Store -.-> Restore
```

### 五层纯 CPU 引擎与可扩展规则包

1. **L0 规范化与隐写解包**：前置 7 类 Unicode NFKC / BiDi / 同形字与反引号规整，执行 5 层解码（Base32/85、Gzip、ROT13、反转密钥、`\xNN` Hex、空距 Base64）及 PNG `tEXt` / JPEG EXIF 元数据扫描。
2. **L1 确定性硬锁与外置 YAML 规则包**：支持通过 `PRISM_RULE_PACKS` 加载声明式行业规则包与自定义 Overlay（`mode: extend | replace`），免改代码适配光伏、半导体、生物医药、金融等行业语境；豁免词限定段落级防跨段投毒，多行 YAML/JSON 配方自动聚合拦截，语言无关代码语法门控防止误拦开发语句；显式上下文识别对公/银行账号（`oss_detectors/secrets.py`），并支持运行时热增删公开实体白名单（`/api/public-entities`）。
3. **L2 均值中心化语义模型 + 自适应 ONNX 微批 + Mondrian Split Conformal**：22.9 MB `bge-small-zh-v1.5` int8 ONNX 多会话池 + **自适应长度微批拆分**（`l2_semantic/engine.py`，降低混合短/长窗填充开销，实测 P95 最高降延 `54.1%` 且零决策漂移）+ 各向同性均值中心化 + 类别条件 Split Conformal 预测集 $C_\alpha(x)$，弃权时触发单调骨架仲裁与跨轮分片拼接。
4. **隐私代数与流式无损还原**：4 位高精度保形缩放（两阶段总误差界 `0.005/k + 0.005`）、**财务成本拆分上下文单位继承与无损还原**（`scaler/candidates.py` Pass 2f + `sse_restorer/numeric.py` Pass 3b，如 `合计成本0.14元/W，其中人工0.021、折旧0.038...` 裸分项自动继承主单位同因子缩放并精确回填）、类 FF1 6 轮 HMAC-Feistel FPE（`cloak/fpe.py`，覆盖 Luhn 卡号及 10–24 位对公银行账号）、RootGuard 零明文量化 HMAC 跨会话暴露预算（默认满 3 次自动切换 PAPILLON `tier_symbolic`）、AES-256-GCM v2 AAD 加密密库，以及兼容 Markdown 表格 / LaTeX / 单字符流的 `StreamRestorer`。
5. **模块化后端、多进程共享存储与轻量化前端**：核心检测与脱敏引擎按职责拆分为 `scaler/`、`l1_scanner/`、`l2_semantic/`、`decision/`、`oss_detectors/` 五大子包（全仓 93 个源码文件通过 `Ruff C901 <= 25` 0 忽略项与 `Mypy` 0 错误）；`GatewayRuntime` 显式依赖注入（`app/runtime.py`），策略、词库、Vault、MCP 会话与跨 Worker 限流统一基于 `SqliteWalStore`（`app/infra/`）；控制台采用双域光学棱镜布局与 React + 自研 SVG 图表（零 ECharts 依赖）。

### 防护策略与脱敏档位

| 策略档位 | 处理方式 | 适用生产场景 |
| :--- | :--- | :--- |
| **`shadow`** | 全量检测并写入 `shadow_would_action` 哈希链审计，返回 `PASS` 不阻断 | 灰度试运行与误报基线评估 |
| **`strict`** | 入口返回 `HTTP 403`（0 字节外发，单调门控不可降级） | 核心研发工艺、生产密钥、高密并购/人事信息 |
| **`tier_symbolic`（PAPILLON）** | 本地预计算差额与比率，仅外发粗量级档位与 `[[FIN_*]]` 占位符 | RootGuard 预算耗尽升档、含公开年报锚点或零精确数出境要求 |
| **`same_magnitude`** | 窄带 4 位因子微扰，不跨越 `10/50/100/200/500 亿` 量级台阶 | 管理层定性汇报（保留体量语感） |
| **`wide_anonymous`** | 宽随机 4 位因子（单次盲猜 MAPE ~85%）+ Prϵϵmpt FPE | 常规财务算术推演（`auto_intent` 按意图自动切换宽/窄档） |

---

## 端到端云端联调实测

<!-- LIVE_PROOF_START -->
> 以下 **5 组**端到端联调记录由网关直连 **`deepseek-v4.1-flash + kimi-k3.1-pro`** 生成，完整报文存证见 [`benchmarks/live_llm_conformal_proof.json`](benchmarks/live_llm_conformal_proof.json)。真实客户名与财务原值 **0 字节外发**，客户端流式还原全部校验通过：

| 业务场景 | ① 内网原始输入 | ② 云端实际收到内容（0 字节泄密） | ③ 客户端流式还原结果 | 本地检测 |
| :--- | :--- | :--- | :--- | :---: |
| **财务报价算毛利**<br><sub>`deepseek-v4.1-flash` · `k=1.6786`</sub> | 客户 `慕尼黑星耀能源`：营收 `24.00亿元`、成本 `18.72亿元`、返点 `0.48亿元` | 换假名 `瑞湾物流股份` + 假数 `40.2864 / 31.4234 / 0.8057亿元`；云端算出净营收 `39.4807亿元`、毛利 `8.0573亿元` (`20.00%`) | **`慕尼黑星耀能源`**：净营收 **`23.5200亿元`**、毛利 **`4.8000亿元`**、毛利率 **`20.00%`**（零误差） | `28.15 ms` |
| **多量纲价差与敏感性**<br><sub>`元/W` + `亿元` 同步</sub> | `华光光伏有限公司`：指导价 `0.70元/W`、底价 `0.61元/W`；营收 `12.50亿元`、成本 `10.00亿元` | 换假名 `南澜投资控股` + 假数 `1.1567 / 1.008元/W` 与 `20.6562 / 16.525亿元`；云端算出价差 `0.1487元/W`、毛利 `4.1312亿元` | **`华光光伏有限公司`**：价差 **`0.0900元/W`** (`12.86%`)、毛利 **`2.5000亿元`** (`20.00%`)、1%敏感性 **`0.10000亿元`** | `30.44 ms` |
| **公开年报锚点防反推**<br><sub>自动切 PAPILLON</sub> | 对照 `隆基绿能` 公开年报 `1294.98亿元`，分析 `华光光伏` 内部营收 `25.00亿元` / 成本 `20.00亿元` | 识别公开年报锚点后切零精确数模式：仅发 `[[FIN_1]]`（千亿龙头盘面）与 `[[FIN_2]]`/`[[FIN_3]]`/`[[FIN_DIFF]]`（数十亿成长盘面 + `20.00%`） | 全文 **14 处锚点**回填为 **`隆基绿能 1294.98亿元`**、**`华光光伏 25.00/20.00亿元`**、毛利 **`5.00亿元`** 与增量 **`0.50亿元`** | `31.37 ms` |
| **研发工艺卡拦截**<br><sub>0 字节外发对照</sub> | 中试线 TOPCon 硼扩散 `848℃`、`260 sccm`、`1.35nm`、`115 Ω/sq` | **入口返回 `HTTP 403`，未向云端发送任何字节（`0 Bytes`）** | 客户端直接收到拦截取证与合规改写草稿，工艺参数未离境 | **`0.73 ms`** |
| **跨厂商保形对照**<br><sub>`kimi-k3.1-pro` · `k=1.7628`</sub> | 新客户 `奥斯陆极光能源有限公司`：营收 `30.00亿元`、生产成本 `22.50亿元`、物流保险 `1.50亿元` | 换假名 `衡康投资控股` + 假数 `52.884 / 39.663 / 2.6442亿元`；Kimi 算出总成本 `42.3072亿元`、利润 `10.5768亿元` (`20.00%`) | **`奥斯陆极光能源有限公司`**：总成本 **`24.0000亿元`**、税前利润 **`6.0000亿元`**、利润率 **`20.00%`**（零误差） | `27.45 ms` |
<!-- LIVE_PROOF_END -->

---

## 性能基准与安全模型

<!-- METRICS_START -->
*以下数据自动同步自 `benchmarks/report_latest.json`（V4.0.0）、`benchmarks/pv_independent_blind_eval.json`、`benchmarks/real_web_thirdparty_eval.json` 与 `benchmarks/release_manifest.json`。请结合负载长度与调用方式分别解读短文本吞吐与中长文本并发表现。*

| 评测/压测项 | 数据集与样本数 | 文本长度（均长 / 范围） | 调用方式与并发 | 核心结果与边界说明 |
| :--- | :--- | :---: | :--- | :--- |
| **短文本吞吐压测**<br>(`concurrency_stress`) | 主集 `dataset_sim_jinko.jsonl` (n=125) | 均长 **47.2 字**<br>(27–70 字) | 进程内 Python 引擎直调 + 多线程（无 HTTP 层） | 1T `237.2 QPS` (P95 `11.98ms`)；4T `443.7 QPS` (P95 `24.07ms`)；16T 突发 `424.0 QPS` (P95 `79.96ms` / P99 `93.57ms`) |
| **中长文本盲测**<br>(`pv_independent_blind`) | 光伏独立盲测 (n=120，SHA-256 冻结零调参) | 均长 **434.9 字**<br>(48–1,499 字，为主集 9.2×) | 进程内 Python 引擎单线程顺序评估 | Smart F1 **`99.17%`**（召回 `100.00%`，正则 `78.43%`，单并发 P95 `29.85ms`）。**中长文单进程高并发 HTTP 压测下 L2 语义计算为主要瓶颈（如 8 并发 P95 可超 100ms），生产按多进程水平扩容** |
| **超长文 4 线程并发**<br>(`long_doc_concurrency_4t`) | 5 篇独立主题长文 × 10 注点 + 5 对照 (55 req) | 均长 **13,867 字** | 进程内 Python 引擎 4 线程直调 + Top-5 窗 BM25/Self-IDF 预筛 | 召回 `50/50 (100%)`，P95 **`68.39ms`** / P99 **`80.15ms`**，`74.50 QPS`，峰值 RSS `355.3 MB` |
| **超长文位置扫描**<br>(`long_doc_position_sweep`) | 2K / 8K / 32K / 60K 长文 + 32 段无模板散文 | 2,000–60,000 字 | 进程内 Python 引擎单线程直调 | 60K P95 `48.27ms` / P99 **`48.65ms`**；无线索召回 `100%` |
| **HTTP 入口延迟**<br>(`http_ingress_latency`) | 40 / 25 条短文本样本 | 常规短文本 | 本地 ASGI `TestClient`（单并发，无 TCP）；Linux 4-vCPU Uvicorn 真实 TCP（单并发，V3.5.0 留存） | ASGI `/inspect` P95 `10.40ms`、BLOCK 403 `18.07ms`、`/cloak` `47.06ms`；Linux TCP `/inspect` P95 `21.26ms` |
| **第三方真实公网**<br>(`real_web_thirdparty_eval`) | 7 个公网源共 **1,897 条**（含未触碰 Round 5 n=427） | 中英短问答至 arXiv/维基长段 | 进程内 Python 引擎单线程直调 | Round 5 Smart/Strict F1 **`95.33%`**，P95 `24.17ms`（Smart 0 误 403；Strict 14 BLOCK：10 条 FinGPT + 4 条中文维基） |
| **企业零魔法词回归**<br>(`ood_v40_zero_tuning`) | `dataset_ood_v40_zero_tuning.jsonl` (n=80) | 均长 **139.1 字**<br>(39–353 字) | 进程内 Python 引擎单线程直调（内部多场景防误杀回归集） | Strict/Smart **`100.00%`**（0 误报），P95 `17.29ms` |

- **算法与对比要点**：静态 `[REDACTED]` 打码算术/格式保留率为 **`0%` / `0%`**，本方案保形与 Prϵϵmpt FPE 为 **`100%` / `100%`**（P95 `0.0650 ms`）；RootGuard 200 次跨会话探测中 **`198/200`** 自动切 PAPILLON（精确外发 `0 B`）；双进程 SQLite WAL 并发压测 **`80/80` 一致**（0 锁冲突）；千次检测成本 **`$0.0001`**，较纯云端 LLM（`$0.0652`）降本 **`99.8%`**。
- **验收与环境**：后端 `pytest` **`304/304`** · 前端 `Vitest` **`37/37`** · `Playwright E2E` **`24/24`** · 复测环境 `Windows 11 (AMD64)` / `8C/16T` / `Python 3.12.6` / `onnxruntime 1.32.0` / `presidio-analyzer 2.2.366`。
- **完整评测报表**：各数据集分切片明细、Presidio/Higress/纯 LLM 配对表、Mondrian 共形曲线、全窗 Oracle 对比、60K 位置扫描、71 项红队回归与透明成本公式见 **[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)**。
<!-- METRICS_END -->

### V4.2 纯 CPU 引擎专项优化实测

在维持纯 CPU、22.9 MB 量化模型与零 GPU 依赖路线下，V4.2 新增三项低成本引擎优化（详见 [`backend/tests/test_v42_adaptive_and_context.py`](backend/tests/test_v42_adaptive_and_context.py)）：

1. **自适应 ONNX 动态微批拆分（`l2_semantic/engine.py`）**：同一推理批次内存在显著短/长序列长度差时，按填充冗余比自适应拆分为多个紧凑微批（本地 `bge-small-zh-v1.5-int8` 40 轮交替实测，余弦相似度 `min_cos = 1.0000`，120/120 光伏盲测零决策漂移 `F1 = 99.17%`）：

| 批内序列 Token 长度分布 | 拆分前 P95 | 自适应拆批 P95 | 延迟变化 |
| :--- | :---: | :---: | :---: |
| `[12, 16, 20, 150]`（极不均匀混合窗） | `52.07 ms` | **`23.89 ms`** | **`-54.1%`** |
| `[12, 16, 140, 150]`（双短双长混合） | `54.20 ms` | **`33.17 ms`** | **`-38.8%`** |
| `[28, 40, 44, 96]`（中度长短混合） | `33.97 ms` | **`24.28 ms`** | **`-28.5%`** |
| `[32, 34, 36, 40]`（均匀短批，自动跳过拆分） | `16.02 ms` | **`15.78 ms`** | **`-1.5%`（无退化）** |

2. **财务拆分上下文单位继承与无损还原（`scaler/candidates.py`、`sse_restorer/numeric.py`）**：识别 `合计成本 0.14 元/W，其中人工 0.021、折旧 0.038、水电 0.024、辅材 0.031、其他 0.026` 类裸分项数字并继承主单位参与同一因子 `k` 缩放；对 `<0.1` 的高精度小额单瓦分项自适应保留 5–6 位小数并在流式响应中无损还原。
3. **显式上下文对公/银行账号检测与 Prϵϵmpt FPE（`oss_detectors/secrets.py`、`cloak/fpe.py`）**：在「对公账号 / 银行账户 / 收款账号 / 回款账号 / bank account」等显式上下文下精准检出 10–24 位非 Luhn 对公银行账号并执行 6 轮 HMAC-Feistel 双射脱敏与无损还原，同时隔离 `ORDER_ID`、`INVOICE_ID` 与裸时间戳避免误报。

### V4.3 → V4.4 多 Worker 强一致性、协议保真与双语结构化 PII 加固

针对多 Worker 并发、容器重部署与端到端协议兼容场景，V4.3–V4.4 完成两轮深度工程审计与架构加固（详见 [`backend/tests/test_v43_production_hardening.py`](backend/tests/test_v43_production_hardening.py)、[`backend/tests/test_v44_multiworker_and_protocol.py`](backend/tests/test_v44_multiworker_and_protocol.py) 与 [`benchmarks/run_http_e2e_bench.py`](benchmarks/run_http_e2e_bench.py)）：

- **多 Worker 策略与密库强一致（参考 OPA Bundles / LiteLLM 共享状态）**：
  - 策略启动合并与管理员更新统一采用版本条件 CAS（`WHERE id = 1 AND version = ?`）与 `policy_digest` 摘要校验，杜绝并发覆盖管理员策略；控制面策略库保留 `WAL + synchronous=FULL` 断电耐久语义，数据面密库/审计库/就绪探针统一 `WAL + synchronous=NORMAL`；
  - 策略库损坏、缺行或表写入故障时 `/readyz` 与冷启动业务入口均严格 Fail-Closed 返回 `HTTP 503`（绝不降级默认策略放行），修复后自动自愈恢复；单次请求在单把锁内原子捕获 `PolicySnapshot(policy, version, digest)`，贯穿执行与回执（所有 `/api/v1/inspect`、`/api/v1/cloak` 与代理路由在 PASS/CLOAK/BLOCK 下均一致返回 `policy_version`、`policy_digest`、`protection_receipt` 与 `X-PrismGuard-Policy-Version/Digest` 头）；
  - `docker-compose.yml` 透传 `PRISM_UPSTREAM_MODE` 并将所有管理面可变项改为空默认 `${VAR:-}`，容器重启不再覆盖管理员持久化的 `strict`/`block` 策略；
  - 同会话多 Worker 并发脱敏改为会话密钥化确定性假名派生 + `BEGIN IMMEDIATE` 已提交胜出合并与自动冲突重映射（`persist()` 返回 `remaps` 并在出域前完成单趟重写），零别名覆盖与丢失。
- **OpenAI Responses / Chat / MCP / Office 协议保真与无表 FPE 修复**：
  - `/v1/responses` 仅在明确 `404/405/501` 降级 `/v1/chat/completions`（超时 `504`、非法 JSON/非 SSE/空流 `502` 杜绝重复计费）；原生 200（流式与非流式）同步落盘加密脱敏历史以支持跨协议续接，超长历史优雅截断而非清空，未知 `previous_response_id` 降级显式返回 `400`；遵循 OpenAI 规范不继承上轮顶层 `instructions`；降级完整透传 `tools[].strict`、嵌套 `tool_choice` 与 `text.format → response_format`；原生流中途畸形 JSON 或缺失终止事件输出 `event: error` + `response.failed`；
  - `/v1/chat/completions` 对未支持的 `n != 1` 显式返回 `HTTP 400`；`/mcp` 随 SQLite 会话持久化协商版本并在 `MCP-Protocol-Version` 响应头中一致回显；DOCX/PPTX 跨 Run 替换改为偏移映射保留未改动加粗/斜体样式；
  - 修复 `fpe.py` 国际电话无表双射分区漂移（`+1`/`+44`/`+61`/`+86` 等 10 类 × 100 密钥共 `1,000/1,000` 次往返 `0` 失败）。
- **纯 CPU 运行时线程控制与通用双语 PII 覆盖**：
  - `app/__init__.py` 新增运行时 `ctypes` OpenBLAS 线程限制，即使在 `numpy` 先于 `app` 导入时仍可压至 `1` 线程（同时尊重显式 `OPENBLAS_NUM_THREADS` 覆盖）；`L2SemanticEngine.get_pool_telemetry()` 暴露真实 `dropped_requests` 计数；
  - 补齐 `+86` 全跨度手机、显式标注中文姓名/座机/生日/工号/微信号/邮编、双语工号与显式卡号 Luhn 识别，并排除 `Email`/`Phone` 等表单标签 `PERSON` 误报与纯地理百科问句误改写（独立光伏盲测 `n=120` 保持 Smart F1 `99.17%` 零漂移）。
- **单 Worker 真实回环 TCP HTTP/1.1 分离负载实测（`benchmarks/http_e2e_bench_latest.json`，含真实上游调用计数）**：
  - 短文本 `/api/v1/inspect`（均长 `51.2` 字）：1T `65.4 QPS` (P95 `24.66 ms`) / 4T `130.8 QPS` (P95 `36.87 ms`) / 8T `132.2 QPS` (P95 `81.44 ms`，RSS `364.9 MB`)；
  - 中长光伏 `/api/v1/inspect`（均长 `871.8` 字）：1T `35.2 QPS` (P95 `38.29 ms`) / 4T `95.6 QPS` (P95 `63.43 ms`)；
  - `/v1/chat/completions` 全放行 `200` 转发（80/80 真实本地 TCP 上游调用）：1T `29.8 QPS` (P95 `40.23 ms`) / 4T **`78.4 QPS`** (P95 **`83.81 ms`**)；
  - `/v1/chat/completions` 全量保形脱敏+还原 `200` 转发（80/80 真实上游调用）：1T `15.8 QPS` (P95 `78.15 ms`) / 4T **`31.1 QPS`** (P95 `167.45 ms`)；
  - `/v1/chat/completions` 混合策略负载（4T 共 80 请求含 70 次入口 `403` 阻断 + 10 次 `200` 上游转发）：总吞吐 `60.8 QPS`、`200` 转发吞吐 `7.6 QPS`（RSS `369.3 MB`）。

### V4.5 生产闭环与 Round 6 全新公网盲测配对（n=681，vs 阿里云 DeepSeek）

V4.5 在第 3 轮独立对抗审计基础上彻底闭环了策略初始化哨兵与单调激活、密库首次缩放系数原子认领、文件全格式冲突重渲染、Responses 整轮窗口与 `zlib` 工具历史压缩及等值多精度/跨单位/全角金额精确还原（全仓 `ruff check .` 0 违规、`mypy .` 145 文件 0 错、`pytest 304/304`、113 项独立验收矩阵 **113/113 0 失败**、严格 98ms 4T 14K SLA **5/5 通过**）。

同时，我们在**零改代码、零调参**前提下从公网实时拉取了 **681 条与历史 2,277 条样本 0 重叠**的全新盲测集（原始数据集见 [`benchmarks/dataset_round6_fresh_web_blind.jsonl`](benchmarks/dataset_round6_fresh_web_blind.jsonl)，`SHA-256 = b472505eef5c7b4f...`，覆盖 7 经典外部源全新分片/官方 `test` 集 `n=431` + 4 个历史上从未测过的全新外部源 `Gretel 财务多语 PII test` / `ai4privacy-400k val` / `en.wikipedia 跨国企业` / `arXiv 软工·量化金融·安全` `n=250`），与阿里云百炼 **`deepseek-v4.1-flash-1214`**（关闭深度思考 `enable_thinking: False`，把云端时延与 token 压至最低）完成 **681/681 全量 1:1 配对实测**（汇总见 [`benchmarks/round6_fresh_web_vs_ds_eval.json`](benchmarks/round6_fresh_web_vs_ds_eval.json)，逐条配对预测与 Token 账本见 [`benchmarks/paired_predictions_round6_681.jsonl`](benchmarks/paired_predictions_round6_681.jsonl)，详细拆解见 [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) 第 8 节）：

| 方案（同一 681 条 Round 6 全新零重叠公网盲集） | 敏感召回<br>(`n=500`) | 良性误 403 | 综合 F1 | P50 / P95 延迟 | 实测云端 Token<br>（681 条合计） | 每千次成本<br>（百炼 ¥2/¥8 标价） | 10 万条/天成本 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **PrismGuard V4.5（纯 CPU 本地）** | **`95.00%`**<br>(475/500) | **`0`**<br>(0/181) | `93.14%`<br><sub>A组 `94.91%`</sub> | **`13.46 / 32.55 ms`** | **`0` tokens** | **`¥0.0023`**<br><sub>4核 ECS 折算</sub> | **`¥0.23 / 天`** |
| **阿里云 `deepseek-v4.1-flash-1214`**<br><sub>非思考极速模式 · 681/681 0 报错</sub> | `94.60%`<br>(473/500) | `0`<br>(0/181) | **`97.23%`**<br><sub>A组 `98.65%`</sub> | `538.48 / 770.19 ms`<br><sub>超 100ms 红线 7.7×</sub> | **`172,295` tokens**<br><sub>入170,252+出2,043 · 缓存51.2%</sub> | `¥0.5240`<br><sub>含缓存折后 `¥0.3194`</sub> | `¥52.40 / 天`<br><sub>含缓存 `¥31.94` · 2,530万 tok</sub> |
| 纯正则基线 | `34.00%` | `2` | `50.60%` | `<0.1 ms` | `0` tokens | `¥0.0001` | — |

> **关键对比结论与能力边界披露**：
> - **召回与零明文出域**：PrismGuard V4.5 在 500 条全新敏感样本上的总召回（`95.00%`）略高于云端 DeepSeek（`94.60%`），在从未见过的 `Gretel` 财务多语 PII 上达到 **`90.0%` vs DeepSeek `81.0%`（`+9.0 pp`）**，且无需把企业原始敏感文本先发往公网 API；
> - **时延与计算成本**：PrismGuard P95 延迟快 **`23.7×`**（P50 快 **`40.0×`**），千次成本低 **`99.56%`**（无缓存便宜 **`225×`**，计入 DeepSeek 实测 51.2% 前缀缓存仍便宜 **`139×`**）；
> - **客观短板披露**：DeepSeek 凭借大模型世界知识在 181 条良性公网文档上做到 `100.0%` 直接放行（0 误报），而 PrismGuard 本地 22.9 MB 引擎虽保持 **0 条良性误 403 阻断**，但对 17 篇英文维基百科企业词条（`15.0%` 直接放行）与 9 篇天文「Solar」/跨领域英文 arXiv 论文触发了可还原的软脱敏 `CLOAK`。

### 安全边界与生产调优建议

| 边界项 | 现状与机制 | 生产建议配置 |
| :--- | :--- | :--- |
| **管理面与调用面鉴权** | 本机回环开发默认免密；非回环生产部署需开启双层令牌校验。 | 必配 `PRISM_ADMIN_TOKEN` 与 `PRISM_CLIENT_KEYS`，前置内网 TLS 终止代理。 |
| **已知明文锚点塌缩** | 线性缩放满足 $y_i = k \cdot x_i$。`auto_intent` 可自动识别公开年报/招股书锚点与内部预测混输并切到 `tier_symbolic`（3/3 通过）。 | 对隐式未标注的外部已知数值，显式指定 `tier_symbolic` 或 `strict`。 |
| **跨会话重复探测** | 开启 RootGuard（`cross_session_budget_limit=3`）后，第 3 次跨会话暴露同一数值（含 ±0.01% 微扰）自动切 `tier_symbolic`（198/200 会话 0 精确数值外发）。 | 常规财务保持默认值 `3`；高敏静态账目设为 `1`。 |
| **中长文本高并发 CPU 瓶颈** | 短文本单进程 1–4 线程 P95 `<35 ms`；中长文本（~435 字）单进程高并发下 L2 ONNX 多窗计算成为主要瓶颈。 | 按宿主机核数启用 `PRISM_WORKERS=2~4` 并配合容器多副本水平扩容。 |
| **图像与双语 NER 权衡** | 为维持纯 CPU 毫秒级预算未内置重型本地 OCR；英文自由 PII 漏检与百科软脱敏错例全部公开在 [docs/BENCHMARKS.md](docs/BENCHMARKS.md)。 | 高保密租户设 `PRISM_MULTIMODAL_IMAGE_GUARD=block`（未扫描图像直接 `HTTP 403`）。 |

<details>
<summary>展开本地开发验证与基准复现命令</summary>

```bash
# 1. 后端静态检查（Ruff 含 C901 复杂度门禁、Mypy 类型检查）与全量测试
ruff check --config backend/pyproject.toml backend/app
mypy --config-file backend/pyproject.toml backend/app
.venv/bin/python -m pytest -v backend/tests

# 2. 复跑核心基准与第三方公网评测并同步文档数据
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
PYTHONUTF8=1 .venv/bin/python benchmarks/run_thirdparty_web_eval.py
.venv/bin/python scripts/sync_readme_metrics.py

# 3. 前端类型检查、Vitest 契约测试与生产构建
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build
```

</details>

---

## 技术文档与开源许可

- **[完整评测报告与负载口径](docs/BENCHMARKS.md)** — 多基线配对表、Mondrian 共形曲线、全窗 Oracle 对比、60K 位置扫描与错例披露
- **[架构与生产运维手册](HANDOFF.md)** — 模块清单、环境变量说明、容器部署与日常运维巡检
- **[版本演进记录](EVOLUTION_LOG.md)** — 核心架构演进、性能调优与红队加固历程
- **[第三方许可与学术引用](NOTICE.md)** — 开源依赖许可声明与相关论文引用清单

本项目基于 **[MIT License](LICENSE)** 开源。
