<div align="center">

<img src="docs/assets/prismguard-logo.svg" width="48" height="48" alt="PrismGuard" />

# PrismGuard

**企业级纯 CPU 毫秒级大模型防泄密网关**  
面向制造与光伏/半导体等核心研发型企业，部署于内网大模型出口，零 GPU 依赖，一行配置接管 OpenAI、Anthropic、Cursor、MCP 与 Office 文档流量——既在入口拦住研发工艺与生产密钥，也让财务报价和商务分析在云端照常算账。

<p>
  <a href="https://github.com/baijl9924/prismguard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/baijl9924/prismguard/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Runtime-Pure_CPU-0F766E?style=flat-square" alt="Pure CPU" />
  <img src="https://img.shields.io/badge/Protocols-OpenAI_%7C_Anthropic_%7C_MCP-1B4FD8?style=flat-square" alt="Supported Protocols" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-475467?style=flat-square" alt="MIT License" /></a>
</p>

<p>
  <a href="#典型业务场景与处置机制">业务场景</a> ·
  <a href="#快速部署与企业接入">快速部署</a> ·
  <a href="#系统架构与控制台">架构与控制台</a> ·
  <a href="#实测对比与工程验证">实测与成本</a> ·
  <a href="#生产运维与文档索引">运维指南</a> ·
  <a href="docs/BENCHMARKS.md">完整评测报告</a> ·
  <a href="https://baijl9924.github.io/prismguard/">只读沙箱</a>
</p>

<img src="docs/assets/hero-console-cloak.png" alt="PrismGuard 双域光学棱镜控制台：左侧内网明文对话与流式逆还原，中轴棱镜桥卡实时显示缩放因子，右侧镜像公网出域密文与保形映射表" width="100%" />

</div>

<!-- HERO_KPI_START -->
| 短文本入口检测 P95 | 单机纯 CPU 吞吐（4T） | 较云端审核降本 | 财务脱敏算术保留 | 场景盲测 F1（光伏 / 公网） |
| :---: | :---: | :---: | :---: | :---: |
| **`12.66 ms`**<br><sub>无需 GPU</sub> | **`443.7 QPS`**<br><sub>P95 `24.07 ms`</sub> | **`99.8%`**<br><sub>`$0.0001` vs `$0.0652` / 1K</sub> | **`100%`**<br><sub>50 组对照（静态打码 `0%`）</sub> | **`99.17%` / `95.33%`**<br><sub>光伏 n=120 · 公网 `1,897` 条</sub> |
<!-- HERO_KPI_END -->

---

## 典型业务场景与处置机制

制造企业接入云端大模型时，常见的两难是：**管得太严**（一刀切拦截或静态 `***` 打码），员工算不了毛利、写不了代码，只能私下绕过网关；**管得太松**，研发工艺卡、MES 凭据和客户底价直接明文发往外部 API。PrismGuard 按资产可逆性自动分流：

| 业务场景 | 典型输入内容 | 网关动作 | 业务体验与防护效果 |
| :--- | :--- | :---: | :--- |
| **研发工艺与核心机密** | 拉晶/切片/TOPCon 工艺卡参数、MES/数据库凭据、私钥、未公开并购裁员、编码/图片元数据偷渡 | **`BLOCK`** | 请求入口 **`<3 ms`** 返回 `HTTP 403`，**0 字节转发至云端**，同步写入防篡改审计链并给出合规改写提示 |
| **财务测算与商务报价** | 客户名、内部报价底价、返点政策、未公开财测、手机号/身份证/对公银行账号 | **`CLOAK`** | 替换为自然假名 + 等比缩放金额 / 格式保持加密（FPE），云端正常计算毛利与价差，内网流式返回时自动还原真实值；高频探测或混入公开年报对比时自动切换零精确数符号模式 |
| **日常开发与公开资料** | SQL / Python / UUID / 本地调试日志、公开论文摘要、上市公司年报与公开型号 | **`PASS`** | 原样透传不打断研发与检索；R5 光伏 arXiv 样本（n=15）与 80 条企业开发回归集均直接放行 |
| **新策略与部门灰度** | 首次接入生产部门、试运行新行业词库 | **`SHADOW`** | 全量执行检测并统计潜在拦截/脱敏命中（`/api/audit/shadow-summary`），但放行不中断业务 |

<details>
<summary>展开 5 组真实云端联调抓包（<code>deepseek-v4.1-flash</code> + <code>kimi-k3.1-pro</code>，出域零敏感原值）</summary>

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

## 快速部署与企业接入

无需修改业务代码，也不依赖 GPU 显卡，普通 4 核 CPU 服务器或 2 GB 内存容器即可启动：

```bash
# 方式一：Docker Compose 生产部署（推荐，默认只读根文件系统 + 非 root 运行）
cp .env.example .env   # 配置 UPSTREAM_* / PRISM_ADMIN_TOKEN / PRISM_CLIENT_KEYS / PRISM_WORKERS=4
docker compose up -d --build
curl -fsS http://127.0.0.1:8080/readyz

# 方式二：单机离线启动（Python >= 3.11；Windows 运行 .\start.ps1）
./start.sh
```

> 未配置 `UPSTREAM_API_KEY` 时自动进入本地离线验证模式；开箱提供 `/health`、`/readyz`、`/metrics`（Prometheus）与 `/api/audit/verify`（哈希链验签）。

### 客户端与办公文档接入

| 接入对象 | 配置方式 | 支持能力 |
| :--- | :--- | :--- |
| **OpenAI SDK / Codex / Cline** | `base_url = "http://127.0.0.1:8080/v1"` | `/v1/chat/completions`、`/v1/responses`、`/v1/embeddings` |
| **Anthropic / Claude Code** | `ANTHROPIC_BASE_URL=http://127.0.0.1:8080` | `/v1/messages`（含流式逆还原与工具调用透传） |
| **Claude Code / Cursor MCP** | Streamable HTTP `http://127.0.0.1:8080/mcp` | `prism_inspect` / `prism_cloak` / `prism_safe_read_file` / `prism_safe_ask` |
| **办公文档与合规数据反哺** | 控制台「协议接入」· `GET /api/audit/export-labeled` | Excel / Word / PPT 保形重建、PDF 文本脱敏与加密/扫描件拦截；导出无明文打标语料供内部模型评测 |

### 推荐企业灰度上线路径

1. **第一阶段 · 影子观察（`SHADOW`）**：切入试点部门流量，通过 `/api/audit/shadow-summary` 盘点高敏触发点与公开词误报，不中断业务。
2. **第二阶段 · 词库定制与智能护航（`SMART_CLOAK`）**：基于内置光伏/半导体规则包（[`pv_semiconductor.yaml`](backend/app/engine/packs/pv_semiconductor.yaml)），通过 `PRISM_RULE_PACKS` 或控制台热更新企业自有项目代号与公开白名单（毫秒级生效、无需重启），正式开启研发拦截 + 财务保形。
3. **第三阶段 · 分级严管（`STRICT`）**：对核心中试研发网段启用严格阻断，对高敏静态账目收紧防反推阈值（`cross_session_budget_limit=1` 或直接启用符号占位模式）并开启 `PRISM_MULTIMODAL_IMAGE_GUARD=block`。

---

## 系统架构与控制台

```mermaid
flowchart LR
    Client["企业客户端<br/>OpenAI / Claude / Cursor / MCP / Office"] --> GW["GovernanceGateway<br/>多协议统一代理与鉴权"]
    GW --> L0["L0 规范化与反绕过<br/>NFKC · 5层解码 · EXIF/tEXt"]
    L0 --> L1["L1 确定性硬锁与行业词库<br/>AC · YAML 规则包 · 代码门控"]
    L1 --> L2["L2 纯 CPU 轻量语义检测<br/>22.9MB int8 ONNX · 置信度校准"]

    L2 -->|"工艺 / 密钥 / 跨轮拼接"| BLK["BLOCK · HTTP 403<br/>入口阻断不外发"]
    L2 -->|"财务 / 客户 / PII"| CLK["CLOAK 保形脱敏引擎<br/>等比缩放 / FPE / 零精确数符号"]
    L2 -->|"代码 / 公开知识"| PAS["PASS 透明透传"]

    CLK --> Cloud["云端大模型上游"]
    PAS --> Cloud
    Cloud -->|"SSE 流式响应"| Restore["StreamRestorer 流式逆还原<br/>格式保真与误差校验"] --> Client
    Store[("SqliteWalStore<br/>策略 CAS · AES-256-GCM 密库 · 防反推账本")] -.-> L1 & CLK & Restore
```

- **L0 规范化与反绕过**：NFKC / 零宽字符 / 同形字清洗 + 5 层编码递归解包（Base32/64/85、Gzip、ROT13、Hex）及 PNG/JPEG 元数据深扫，阻断常见编码与隐写绕过。
- **L1 确定性硬锁与声明式规则包**：内置面向光伏晶硅/TOPCon 制造与半导体的 YAML 规则包（支持 Overlay 叠加与毫秒热更新），结合段落级公开豁免、代码语法识别和运行时公开实体白名单降低研发误拦。
- **L2 纯 CPU 语义引擎与单调仲裁**：22.9 MB `bge-small-zh-v1.5` int8 ONNX 多会话池 + 自适应长度微批拆分（混合长度 P95 降延 `54.1%`）+ 去中心向量边距与类别条件置信度校准（Split Conformal），歧义请求经单调防降级仲裁器复核。
- **保形脱敏与多进程强一致**：4 位等比缩放（支持财务成本分项单位继承）、6 轮 Feistel 格式保持加密（手机号/银行卡/对公账号/工单号双射还原）、跨会话防反推预算（重复探测或混入公开年报自动切零精确数符号模式，对应 RootGuard / PAPILLON 思路）、AES-256-GCM 密库与跨 Worker SQLite WAL 强一致。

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

## 实测对比与工程验证

企业在选型大模型安全网关时，通常关注四个现实问题：**检出准不准、拖不拖慢响应、审核贵不贵、脱敏后业务还能不能用**。我们按三类常见方案做了同集配对实测：

| 方案类型 | 代表对照 | 在企业选型中的定位 | 同集实测对比（纯 CPU 本地复现） |
| :--- | :--- | :--- | :--- |
| **传统规则 / 开源网关** | 正则基线 / **Higress** 本地规则范式 | 毫秒级零 GPU 规则拦截，但难应对语义改写与行业商密 | 光伏独立盲测（`n=120`）：PrismGuard F1 **`99.17%`** vs 正则 `78.43%`；企业无豁免词回归（`n=80`）：**`100.0%`** vs Higress 本地规则模拟 `56.7%`；Round 6 公网盲测（`n=681`）：**`93.14%`** vs 正则 `50.60%` |
| **开源脱敏引擎** | **Microsoft Presidio**（原生 & 中文调优） | 同赛道直接对比：中英文检出精度、延迟与**脱敏后可用性** | 公网分层配对（`n=126`）：PrismGuard 默认 F1 **`97.44%`** / P95 **`20.53 ms`** vs Presidio 独立引擎 **`78.20%`** / P95 **`40.52 ms`**；50 组财务算账对照中，静态 `[REDACTED]` 打码算术可用率 **`0%`**，PrismGuard 保形还原 **`100%`** |
| **云端大模型逐条审核** | 阿里云 **`deepseek-v4.1-flash`** | **仅作语义精度与审核成本标尺**（生产中与本地网关是“本地护盾 + 云端推理”的配合关系） | 验证无需把原文先发往云端审核、无需 GPU 也能逼近大模型语义召回，同时把检测延迟压入 `<100ms` 并砍掉 `99.56%–99.8%` 审核算力成本 |

> **选型口径说明**：业界专职 GPU 安全护栏小模型（如 Llama Guard / Qwen3Guard / ShieldGemma）通常依赖 GPU 且仅做二分类放行/阻断，不具备面向财务报价与办公文档的保形缩放和流式还原能力，未纳入本轮纯 CPU 实测。

### 与云端大模型审核的 1:1 成本与延迟对比（681 条未重叠公网盲测）

在**零改代码、零调参**前提下，使用 681 条全新公网盲测样本（11 个外部源，`SHA-256` 冻结），与阿里云百炼 **`deepseek-v4.1-flash-1214`**（关闭深度思考，给云端最低延迟与 Token 消耗）逐条配对实测：

<img src="docs/assets/round6-vs-deepseek-benchmark.png" alt="PrismGuard V4.5 vs 阿里云 DeepSeek Round 6 全新公网盲测 1:1 实测对比：11 源逐项配对、延迟红线与精确 Token 成本账本" width="100%" />

- **召回持平且原文不出内网**：500 条敏感样本总召回 **`95.00%`**（475/500），小幅高于同集云端 DeepSeek（`94.60%`），全新财务 PII（Gretel）达 **`90.0%` vs `81.0%`**，且本地检测无需先把原文送往第三方审核接口。
- **延迟与年化账单差距显著**：P95 **`32.55 ms` vs `770.19 ms`**（快 **`23.7×`**）；本地检测消耗 **`0` 云端 Token**（DeepSeek 实耗 `172,295` tokens），按企业日均 10 万条请求折算仅 **`¥0.23/天`（约 `¥84/年`）vs `¥31.9–52.4/天`（约 `¥1.17 万–1.91 万/年`）**，降本 **`99.56%`**。
- **已知短板透明说明**：181 条良性样本实现 **0 误 `403` 阻断**；但受限于 22.9 MB 中文轻量底模，在 17 篇英文维基跨国企业词条与部分跨领域英文 arXiv 摘要上触发了可还原软脱敏 `CLOAK`（综合 F1 `93.14%` vs DeepSeek `97.23%` vs 正则 `50.60%`），适合以中文/光伏制造为核心场景，若英文公开检索占比高建议配合白名单扩充。
- **数据存证**：[681 条盲测集](benchmarks/dataset_round6_fresh_web_blind.jsonl) · [逐条配对与 Token 账本](benchmarks/paired_predictions_round6_681.jsonl) · [汇总 JSON](benchmarks/round6_fresh_web_vs_ds_eval.json) · [完整评测拆解](docs/BENCHMARKS.md)

### 工程稳定性与长文性能验证

<img src="docs/assets/evolution-and-curves.png" alt="PrismGuard 工程演进、三轮对抗审计闭环与 2K-60K 长文延迟曲线" width="100%" />

- **长文档扫描不掉队**：2K–60K 字符长文位置扫描 P99 保持 **`48.65 ms`**；14K 均长文档 4 线程并发 P95 **`68.39 ms`**（`74.50 QPS`，50/50 注入全检出）；多 Worker 共享 SQLite WAL 策略 CAS、密库冲突重映射与 1,000/1,000 FPE 往返均已验证。
- **自动化验收**：完成 3 轮安全对抗审计闭环（已记录待修项 `21 → 10 → 0`），全仓 **Ruff 0 · Mypy 0（145 文件）**，后端 `pytest` **`304/304`**、前端 `Vitest` **`37/37`**、`Playwright E2E` **`24/24`** 与独立验收 **`113/113`**（迭代细节见 [EVOLUTION_LOG.md](EVOLUTION_LOG.md)）。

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

- **脱敏可用性与稳定性要点**：50 组财务算术对照中，静态 `[REDACTED]` 打码算术/格式保留率为 **`0%` / `0%`**，本方案保形缩放与格式保持加密（FPE）为 **`100%` / `100%`**（FPE P95 `0.0650 ms`）；跨会话防反推测试（200 次重复探测）中 **`198/200`** 自动切入零精确数符号模式；双进程 SQLite WAL 并发压测 **`80/80` 一致**（0 锁冲突）；千次检测成本 **`$0.0001`**，较纯云端审查（`$0.0652`）降本 **`99.8%`**。
- **自动化验收与测试环境**：后端 `pytest` **`304/304`** · 前端 `Vitest` **`37/37`** · `Playwright E2E` **`24/24`** · 环境 `Windows 11 (AMD64)` / `8C/16T` / `Python 3.12.6` / `onnxruntime 1.32.0` / `presidio-analyzer 2.2.366`。
- **完整技术评测报告**：各数据集分切片明细、Presidio/Higress/纯 LLM 配对表、置信度校准（Mondrian Conformal）曲线、60K 长文扫描、71 项红队回归与透明成本公式见 **[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)**。
<!-- METRICS_END -->

</details>

---

## 生产运维与文档索引

- **鉴权与网络边界**：非本机部署必配 `PRISM_ADMIN_TOKEN`、`PRISM_CLIENT_KEYS`、强随机 32 字节 `PRISM_VAULT_KEY` 与前置 HTTPS 反向代理（并按需配置 `PRISM_TRUSTED_PROXIES` 与 `PRISM_ALLOWED_ORIGINS`）。
- **容量规划与高保密选项**：中长文本高并发按宿主机核数设置 `PRISM_WORKERS=2~4`（4 Worker 单进程约 `274 MB` RSS，2 GB 容器限额可稳跑）；高敏静态账目建议将 `cross_session_budget_limit` 设为 `1` 或启用 `tier_symbolic`；高保密租户可设 `PRISM_MULTIMODAL_IMAGE_GUARD=block`（未内置重型本地 OCR）。
- **审计与探活**：接管监控使用 `/readyz`（探活 SQLite 写能力，故障 Fail-Closed 返回 `503`）、`/metrics`（Prometheus）及 `/api/audit/verify`（防篡改哈希链验签）。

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

- **[架构与运维交接手册](HANDOFF.md)** · **[完整评测报告](docs/BENCHMARKS.md)** · **[演进日志](EVOLUTION_LOG.md)** · **[开源许可与引用披露](NOTICE.md)** · **[MIT License](LICENSE)**
