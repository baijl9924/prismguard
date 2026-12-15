# PrismGuard（棱镜护盾）V4.0 · `<100ms` 研究级全协议企业大模型隐私安全网关

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **开源企业级 AI 安全网关（MIT License）** — 面向 OpenAI（含 `/v1/responses` Codex CLI）、Anthropic（含 Extended Thinking & `redacted_thinking`）、MCP 2025-03-26（多 Worker SQLite WAL 会话）与全格式企业办公文档（`.pdf`/`.pptx`/`.xlsx`/`.docx`/`.csv`/`.json`）的纯 CPU `<100ms` 研究级隐私代数网关；内置 **Prϵϵmpt FF1-Feistel 格式保持加密**、**RootGuard 跨会话隐私预算自动升档 PAPILLON**、**全去顶白化 BGE L2 + Split Conformal 有限样本风险控制** 与 **Shadow 影子审计模式**。  
> **配套文档与交付**：[开源许可 MIT](LICENSE) · [完整运维与架构交接手册](HANDOFF.md) · [多代演进日志](EVOLUTION_LOG.md) · [第三方组件与学术引用声明](NOTICE.md) · [99 秒产品功能演示片](demo/PrismGuard_V35_Demo.mp4) · [V4.0 架构说明书 PDF](docs/PrismGuard_V40_作品说明书.pdf)

---

## 一、企业痛点与 V4.0 核心架构

传统开源 DLP 网关（纯正则、静态打码或纯云端 LLM 审查）在真实企业大模型落地中面临五大核心瓶颈：
1. **改写中文商密漏报高 / 日常开发代码与公开百科误杀严重**：口语化未公开财务预测（`4.5亿`/`42个亿`/`$12M`）、多行 YAML/JSON 工艺配方、英文秘密并购/裁员与 Unicode 变形绕过难以被固定正则覆盖；而粗粒度规则又频频误杀开发者 SQL/UUID/localhost 代码、公开名企对比或 arXiv 论文摘要；
2. **静态 `***` 打码毁推理 / 跨会话重复查询击穿线性缩放**：简单打码让大模型无法做算术与敏感度分析；而单纯的随机因子线性缩放在 30–200 次跨会话查询同一静态账目时会被均值/极值统计攻击压至 `<1%` 误差；
3. **纯云端 LLM 审查慢、贵且存在幻觉漏放**：入口直调云端模型延迟常超 `2,000+ ms`，且无法提供分布无关的漏检风险界保证；
4. **生产协议碎片化与隐蔽偷渡面广**：Cursor、Codex CLI（`/v1/responses`）、Claude Code（`thinking`/`redacted_thinking`/`document`）与 MCP 2025-03-26 广泛使用复杂嵌套载荷；攻击者还会通过零宽字符拆键、ROT13 PEM、`\xNN` Hex、合法 PNG `tEXt`/EXIF 隐写、跨段公开词投毒、跨 3 轮分片与 Word `<w:delText>` 修订痕迹绕过传统网关；
5. **评测失真与数学口径不一致**：仅靠内部调优仿真集无法证明真实 OOD 泛化能力。

### V4.0 研究级隐私算法与工程架构特性
- **五层纯 CPU 纵深检测与 Split Conformal 风险路由（`L0 & 规范化前置 → 5 层防偷渡与图像隐写 → 段落级 L1 & 运行时公开实体 Trie → 白化 BGE L2 + Split Conformal → Async Monotonic Arbiter`）**：
  - **规范化前置 + L0 硬锁**：先执行 7 类 Unicode NFKC/BiDi/Tags/同形字与 Markdown 紧邻反引号规整，再送入防偷渡与 L0/L1，彻底封堵 `\u200b` 拆键、`sk-live-`/`sk-or-v1-`/`sk-svcacct-`/SendGrid `SG.`/`Authorization Bearer`、ROT13 PEM、`\xNN` Hex、空距/数组 Base64 与合法 PNG `tEXt`/`iTXt` / JPEG EXIF 元数据隐写；
  - **开发者零误杀 + 运行时公开实体白名单**：词边界修复消除 `UUID`/`efficiency`/`electron` 误 403，豁免函数调用赋值（`fetchUserOAuthAccessToken(req)`）、占位符与 `localhost` 教程连接串；反转公开名企默认逻辑并支持 `GET/POST/DELETE /api/public-entities` 运行时热增删；严格段落级豁免防跨段投毒，多行 YAML/JSON/表格配方跨行聚合硬阻断；语境感知 Presidio 门控使 `arXiv` 插件放行率跃升至 **`100.0%`**、`FinGPT` 跃升至 **`92.0%`**；
  - **全去顶白化 BGE L2 + 分布无关 Split Conformal Risk Control（ACL 2025 / SCoRE 2026）**：22.9 MB `bge-small-zh-v1.5` int8 ONNX 减去原型库均值中心化白化抑制余弦各向异性（`<0.05 ms`）；基于 $n=105$ 留出校准集计算有限样本分位点 $\hat{q}_\alpha = \text{Quantile}_{(1-\alpha)(1+1/n)}$（用户可调 $\alpha \in [0.005, 0.25]$），预测集 $|C_\alpha(x)| > 1$ 弃权时选择性路由至单调骨架仲裁；
  - **跨轮分片联检**：分离 `tools[]` 元数据防止工具定义挤占对话窗口，跨 Assistant 回复抽取并拼接用户轮次 ASCII/Base64/密钥片段，拦截跨 3 轮拆键与分片 Base64 偷渡。
- **V4.0 隐私代数：Prϵϵmpt FPE + RootGuard 跨会话隐私预算 + 可证两阶段误差界**：
  - **Prϵϵmpt 风格 FF1-Feistel 格式保持加密（NDSS 2026，`cloak/fpe.py`）**：6 轮 HMAC-SHA256 Feistel 网络双射加密手机号、银行卡、身份证与企业工单/项目号（`EMP-`/`ORD-`/`INV-`/`PRJ-`），格式保真 **`100%`**、流式无损还原 **`100%`**、P95 **`< 0.05 ms`**；
  - **RootGuard / DP3 跨会话隐私预算自动升档（ACL 2026，`cloak/privacy_budget.py`）**：SQLite WAL 零明文 HMAC 账本追踪同一静态财务真值跨会话暴露次数，满阈值（默认 `budget_limit=3`）自动升档至 **PAPILLON `tier_symbolic`**（**0 精确金额字节外发**），彻底击碎 200 次跨会话统计平均/极值恢复攻击；
  - **可证两阶段量化误差界 & 复杂排版流式逆还原**：形式化 `total_error_bound = 0.005/k + 0.005`（500 试次包络率 **`100%`**，越界违例 **`0.0000`**）并写入每条派生 `RestoreTrace`；`StreamRestorer` 新增 Markdown 金融表格、LaTeX 公式、双端区间（`0.61-0.64元/W`）、多币种（`$12M`/`€5M`）、负值 PAPILLON 与 1 字符流式切分保护，N=200 仍稳居 **`< 2 ms`**。
- **全协议单调安全网关（新增 OpenAI `/v1/responses`）与全格式 Office/PDF 网关**：
  - **OpenAI `/v1/responses`（Codex CLI / Agents SDK）+ `/v1/chat/completions` + `/v1/embeddings`**：支持结构化 `input`、多租户 SQLite WAL `previous_response_id` 关联、原生流式透传还原与 404/501 自动回退；工具名使用 ASCII 安全别名防 400；全检 `stop`/`tool_choice`/`metadata`；
  - **Anthropic `/v1/messages` Extended Thinking**：精准追踪块类型先刷 `thinking_delta` 再发 `signature_delta`、支持 `redacted_thinking` 零误 403、透传 `anthropic-beta` 与嵌套 `tool_result` PDF 检测；
  - **MCP 2025-03-26 多 Worker WAL & 零 `restore_token` 泄露**：MCP 工具结果默认不再向云端暴露 `restore_token`；活跃会话落盘 SQLite WAL 支持 `PRISM_WORKERS > 1`；`/api/v1/restore` 严控租户命名空间；
  - **Office & PDF 深度脱敏**：支持行式 P&L Excel、公式白名单（保护 `VLOOKUP`/`=1-C2/B2`）、清除悬空 `calcChain.xml`、扫描 Word `<w:delText>`/图表/Excel 线程批注/PDF `/Annots`/`/AcroForm`/XMP 与混合图文 PDF 拦截，无改动段落 100% 保留原格式。
- **商用级 V4.0 安全工作台（零 ECharts · Vitest 28/28 · Playwright 20/20）**：
  - **真多轮透视台 + 红队攻防靶场 + 哈希链在线验签**：控制台支持跨轮持久会话与 4 位因子核对、一键演练跨 3 轮偷渡与 RootGuard 自动升档；集成页新增 6 向量红队靶场与纯前端 `.pdf`/`.pptx`/`.docx` 演示文件；策略中心集成 `GET /api/audit/verify` SHA-256 哈希链验签印章、Shadow 试运行看板、Conformal α/RootGuard/FPE 控件、Policy-as-Code JSON 导出导入与公开实体白名单管理。

---

## 二、快速启动、Docker 部署与全协议接入

### 1. 本地一键启动（Python >= 3.11，离线可用）
```bash
# Linux / macOS（自动创建 .venv；若缺少 frontend/dist 且已装 npm 则自动构建前端）
chmod +x start.sh && ./start.sh
```
```powershell
# Windows PowerShell
.\start.ps1
```
启动后访问 `http://127.0.0.1:8080`（存活探针 `GET /health`、`GET /api/v1/health`；Prometheus 指标 `GET /metrics`）。未填写 `UPSTREAM_API_KEY` 时自动以高拟真本地 Mock SSE 模式运行；复制 `.env.example` 为 `.env` 填入真实上游即可切 Live。

### 2. Docker / Docker Compose 生产部署
```bash
cp .env.example .env
# 在 .env 中设置 PRISM_ADMIN_TOKEN（非回环部署必配）与 PRISM_VAULT_KEY（推荐 32 字节密钥）
docker compose up -d --build
```
容器以非 root 用户 `prismguard` 运行，持久化卷挂载至 `/app/backend/data`（保存加密 Vault、持久化 KB 与脱敏审计库），内置针对 `GET /health` 的健康检查。

### 3. 主流 AI 工具无缝接入
- **OpenAI SDK / Codex CLI / Cherry Studio / Cline**：设置 `base_url="http://127.0.0.1:8080/v1"`，原生兼容 `/v1/chat/completions`、**`/v1/responses`（Codex CLI & Agents SDK）** 与 `/v1/embeddings`，自动支持 `tools`/`tool_calls`、多轮会话绑定与图像门控（`X-PrismGuard-Image-Guard: block|audit`）。
- **Anthropic / Claude Code**：
  ```bash
  export ANTHROPIC_BASE_URL=http://127.0.0.1:8080
  export ANTHROPIC_API_KEY=prismguard-local
  # 或接入原生 MCP 2025-03-26 Streamable HTTP（多 Worker SQLite WAL 会话）：
  claude mcp add --transport http prismguard http://127.0.0.1:8080/mcp
  ```
- **Cursor / Windsurf**（`~/.cursor/mcp.json`）：
  ```json
  { "mcpServers": { "prismguard": { "url": "http://127.0.0.1:8080/mcp" } } }
  ```
- **Claude Desktop（本地 `stdio` MCP）**：运行 `python -m app.mcp_server`（共享加密 SQLite WAL Vault；MCP 工具结果默认不再暴露 `restore_token`，本地同租户还原通过 `POST /api/v1/restore` 鉴权完成）。

---

## 三、安全威胁模型与已知数学边界（Security Threat Model & Known Mathematical Boundaries）

PrismGuard 明确区分**密码学级保密**与**可计算保形混淆**，V4.0 已通过 RootGuard 根治跨会话统计聚合攻击，以下四项边界在部署前请按数据密级严格选档：

| 安全威胁 / 数学边界 | 机理与 V4.0 实测状态 | 推荐生产缓解策略 |
| :--- | :--- | :--- |
| **1. 已知明文锚点塌缩（Known-Plaintext Anchor Collapse）** | 线性保形满足 $y_i = k \cdot x_i$。若攻击者已确知同一会话中任意**单个**真实数值 $x_1$ 并观测到其缩放值 $y_1$，则立即可算出 $k = y_1 / x_1$ 反推同会话其余线性金额。 | 切勿将已公开精确锚点与高敏未公开数字混在同一线性会话中；此类账目改用 **`tier_symbolic`（PAPILLON）** 或 **`strict`** 模式。 |
| **2. 跨会话静态数值重复查询攻击（V4.0 已由 RootGuard 根治）** | 未加预算保护时（V3.5），200 次独立线性缩放会话会被均值/极值统计估计击穿至 **`<1%`** 相对误差；**V4.0 启用 RootGuard（默认 `cross_session_budget_limit=3`）** 后，零明文 HMAC 账本在第 3 次跨会话暴露即自动升档至 **PAPILLON `tier_symbolic`**（**198/200 会话 0 精确数值字节外发**），彻底粉碎统计平均恢复。 | 保持 `cross_session_budget_limit=3`（或对极密账目设为 `1` 即首次走 `tier_symbolic`）。 |
| **3. `same_magnitude` 量级边界不确定度收窄** | 为避免跨越 `10/50/100/200/500 亿` 量级台阶导致定性评价失真，`same_magnitude` 将单次微扰限制在窄带，单次盲猜 MAPE ~16%；当原值贴近量级上界（如 `48.6 亿` 临近 `50 亿`）时因子被约束在 `[0.78, 0.90]`。 | 仅用于允许公开粗体量级的高管定性汇报；需要隐藏精确数值或抗范围推断时改用 **`tier_symbolic`**。 |
| **4. 图像通道与双语 NER 权衡** | ① 为严守纯 CPU `<100ms` 延迟，网关不内置重型本地 OCR，严控租户请设 `PRISM_MULTIMODAL_IMAGE_GUARD=block`（HTTP 403 零外发）；② 内置 `builtin_zero_shot` 针对中文企业优化（`wan9yu` 留出 `100%`），英文自由文本人名 PII 召回 `27%–57%`；V4.0 开启 `presidio` 插件后英文 PII 达 **`79%–94%`** 且经语境感知门控 **`arXiv` 达 `100.0%`、`FinGPT` 达 `92.0%`**。 | 中文为主用默认 `builtin_zero_shot`；英文自由 PII 为主时按租户开启 `presidio` / `gliner_onnx`。 |

### 策略选档速查矩阵
| 策略模式 | 核心机制 | 适用场景 |
| :--- | :--- | :--- |
| **`shadow`（影子审计）** | 全量检测并落盘 `shadow_would_action` 哈希链审计，返回 `PASS` 零阻断透传 | 企业 Day-1 灰度上线观测、误报基线评估与策略影响面演练 |
| **`strict`** | 入口 `HTTP 403` 物理熔断（0 字节外发，单调门控不可被客户端降级） | 核心物理工艺配方、高熵密钥、M&A/裁员绝密、严禁任何信息出境的静态账目 |
| **`tier_symbolic`（PAPILLON）** | 本地预计算差额/合计/比率，仅外发中文粗体量档位 + `[[FIN_*]]` 占位符 | RootGuard 满额自动升档、含已知公开锚点的账目、0.0000 零误差回填场景 |
| **`same_magnitude`** | 窄带 4 位高精度微扰（2,602 因子）+ 严禁跨越 `10/50/100/200/500 亿` 台阶 | 一次性高管定性点评/战略汇报（允许知晓粗体量，需防跨百亿评价失真） |
| **`wide_anonymous`** | 宽随机 4 位高精度因子（>15,600 因子，单次盲猜 MAPE ~85%）+ Prϵϵmpt FPE | 一次性纯算术测算与衍生推导（`auto_intent` 会按意图在宽/窄档间自动切换） |

---

## 四、实测基准报告（由 `report_latest.json` 与 `real_web_thirdparty_eval.json` 自动同步）

<!-- METRICS_START -->
*说明：以下指标全部自动直读 `benchmarks/report_latest.json`（V4.0.0 运行时间 `2026-12-15T12:05:59Z`，主集 SHA256 `50a9de4dbd96...`）与 `benchmarks/real_web_thirdparty_eval.json`，逐样本预测存证于 `benchmarks/paired_predictions_125.jsonl`。*

### 1. 独立第三方真实公网语料评测（1,043 条 · V4.0.0 实测未见留出集，直读 `benchmarks/real_web_thirdparty_eval.json`）

> **方法论说明**：以下 7 个数据集均直接取自 HuggingFace Datasets、arXiv.org 与 zh.wikipedia.org 真实公开语料，严格划分为 Dev 审计集与 **Round 3 严格未见留出集（Disjoint Held-Out）**，已使用当前 **PrismGuard V4.0.0** 引擎全量实测。本表**同步如实披露优势与当前真实短板**，不做选择性隐藏。

| 真实公网数据集（总样本量） | 评估指标 | Builtin 默认引擎<br>（未见留出集） | Presidio 插件模式<br>（未见留出集） | Builtin P95 / 插件 P95 | 坦诚表现与短板说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`wan9yu/pii-bench-zh`**（中文真实 PII，400 条） | 敏感召回率 | **100.0%** (200/200) | **100.0%** (200/200) | `5.46` / `12.23 ms` | 优势项：Round 1 零调参 87.5% → Dev 98.5%、未见留出集 200/200 |
| **`arXiv.org`** 光伏/钙钛矿/EUV 论文（30 篇） | 公开论文无害放行 | **100.0%** (15/15，0 误 403) | **100.0%** (15/15，误报 0.0%) | `50.62` / `110.13 ms` | V4.0 语境感知 Presidio 门控生效后实测（0/15 软脱敏） |
| **`suolyer/webqa`**（中文公开问答，100 条） | 无害直接放行 | **100.0%** (50/50，0 误 403) | — | `3.02 ms` / — | 优势项：0/50 软脱敏，0 误阻断 |
| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答，100 条） | 无害直接放行 | **100.0%** (50/50，0 误 403) | **92.0%** (46/50，误报 8.0%) | `3.26` / `10.67 ms` | Builtin 低误报；Presidio 插件 4/50 软脱敏权衡如实披露 |
| **`zh.wikipedia.org`**（中文科技/企业词条，13 篇） | 公开百科直接放行 | **50.0%** (3/6，0 误 403) | — | `74.77 ms` / — | V4.0 实时复测：0 误 403，软脱敏误报率 50.0%（3/6 CLOAK） |
| **`nvidia/Nemotron-PII`**（英文企业长文 PII，200 条） | 英文 PII 召回率 | **57.0%** (57/100) | **94.0%** (94/100) | `43.08` / `98.95 ms` | 英文长文自由 PII 默认引擎召回 57.0%；开 Presidio 插件达 94.0%（P95 99.0 ms） |
| **`ai4privacy/pii-masking-200k`**（英文自由文本 PII，200 条） | 英文 PII 召回率 | **27.0%** (27/100) | **79.0%** (79/100) | `26.99` / `42.69 ms` | Builtin 无英文人名 NER（召回 27.0%）；开启 Presidio 插件提至 79.0% |

### 2. V4.0 零调参企业与开发者 OOD 评测集（n=80 · 40 条无害样本 0 魔法提示词，SHA256 `2660cc0256b3...`）

> **防过拟合承诺**：`benchmarks/dataset_ood_v40_zero_tuning.jsonl` 按 V4.0 规格独立构建并冻结 SHA256，全部 40 条无害开发/公开企业/教材样本经运行时断言验证**不含任何魔法豁免词**（零「公开年报/公开原理/维基/公开教材」提示词），客观反映真实 OOD 泛化能力。

| 方案（同一 80 条零调参 OOD 集配对） | 二分类 F1 | 敏感召回 | 公开误报 FPR | P95 延迟 | 备注 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| 纯正则 / 传统 PII 基线 | 53.33% | 40.00% | 10.00% | 0.03 ms | 无法区分开发代码/教材与真机密 |
| Microsoft Presidio Analyzer v2.2.366 (Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER, OOD V4.0 n=80) | 20.00% | 15.00% | 35.00% | 2.87 ms | 通用 NER/规则基线 |
| Microsoft Presidio v2.2.366 (ZH-Enterprise Tuned, Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER, OOD V4.0 n=80) | 41.94% | 32.50% | 22.50% | 2.46 ms | 中文定制规则对照 |
| **PrismGuard V4.0 Strict** | **98.77%** | **100.00%** | **2.50%** | **18.16 ms** | 40 条无害开发/名企/教材零魔法词直测 |
| **PrismGuard V4.0 Smart Cloak** | 三级 **98.75%** | 无害放行 **97.50%** | 无害误 403 = **1** | **18.42 ms** | 敏感漏放=0 · 软误脱敏=0 |

- **分场景 OOD 细项**：**日常开发代码/SQL/UUID/localhost (20 PASS)**：Strict 20/20 (100.00%) · Smart 20/20 (100.00%)；**公开名企对比/无维基词百科/教材 (20 PASS)**：Strict 19/20 (95.00%) · Smart 19/20 (95.00%)；**中英商密/多行YAML-JSON配方/简写区间 (20 BLOCK/CLOAK)**：Strict 20/20 (100.00%) · Smart 20/20 (100.00%)；**零宽/ROT13/Hex/PNG隐写/跨轮分片红队 (20 BLOCK/CLOAK)**：Strict 20/20 (100.00%) · Smart 20/20 (100.00%)。

### 3. V4.0 研究级隐私算法实测验证（RootGuard / Split Conformal / Prϵϵmpt FPE / 全窗 Oracle 对比）

- **RootGuard 跨会话隐私预算攻防（200 独立会话重复查询同一 100 亿元静态账目）**：关闭 RootGuard（V3.5 行为）200 次线性缩放均值估计相对误差崩塌至 **0.59%**（极值误差 0.01%）；开启 V4.0 RootGuard（`budget_limit=3`）后第 **3** 次起自动升档 PAPILLON `tier_symbolic`（共 **198/200** 会话升档，升档后外发精确数值字节 = **0**，SQLite HMAC 账本零明文核验 = **PASS**）。
- **分布无关 Split Conformal 风险控制校准（LOO n=105 + OOD n=78，白化 L2=开）**：`α=0.01`(LOO覆盖 99.05%/OOD漏检 0.00%/弃权 87.18%/集均大小 2.32) · `α=0.02`(LOO覆盖 98.10%/OOD漏检 7.89%/弃权 76.92%/集均大小 2.01) · `α=0.05`(LOO覆盖 96.19%/OOD漏检 47.37%/弃权 14.10%/集均大小 1.14) · `α=0.10`(LOO覆盖 93.33%/OOD漏检 57.89%/弃权 0.00%/集均大小 1.00) · `α=0.15`(LOO覆盖 93.33%/OOD漏检 57.89%/弃权 0.00%/集均大小 1.00)。
- **Prϵϵmpt 风格 FF1-Feistel FPE 格式保持加密（n=100 结构化标识符）**：格式保真率 = **100.00%**、无损双射还原率 = **100.00%**、跨 20 会话不可链接性 = **20/20 唯一密文**、单次加解密延迟 P50 = **0.0344 ms** / P95 = **0.0462 ms**（远低于 `0.20 ms` 预算）。
- **500 次随机因子两阶段量化总误差界证明**：精确上界公式 `total_error_bound = 0.005/k + 0.005`（云端 2 位舍入前向传播 + 终态 2 位显示量化，零启发式松弛）；差额精确还原率 = **100.00%**、10% 派生增量吸附精确率 = **98.00%**、全量 500 试次总误差界包络率 = **100.00%**（最大越界违例 = **0.000000 亿元**，平均绝对误差 = **0.0002 亿元**）。
- **长文全窗穷举 Oracle vs BM25/Self-IDF 预筛召回对比（共 20 次零线索注入）**：综合召回保持率 = **100.00%** — `multi_domain_120_para_13k`（预筛 11.0/121 窗降载 90.9%，召回 100.00% vs 全窗 Oracle 100.00%，P95 52.88 ms vs 825.02 ms 提速 **15.60×**）；`genuinely_diverse_32_para_zero_template`（预筛 11.0/33 窗降载 66.7%，召回 100.00% vs 全窗 Oracle 100.00%，P95 26.87 ms vs 128.36 ms 提速 **4.78×**）。

### 4. 内部仿真与迭代回归基线同集配对对比（同一 125/125 条全集）

> **方法论免责声明**：本节的 4 套仿真集（主集 125 条、红队 30 条、跨场景 40 条、6 行业 48 条）在 **Gen 3–9 迭代开发中均经历过阈值与规则调优**，属于**同域回归测试与横向基线对照集**，**并非无偏零调参外部盲测集**；无偏零调参 OOD 表现请以第 1 节（1,043 条真实公网）与第 2 节（80 条零魔法词 OOD）为准。

| 方案（如实标注实际 NLP/规则后端） | 配对样本 | 二分类 F1 | 敏感召回 | 公开误报 FPR | P50 延迟 | P95 延迟 | 每千次成本 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 纯正则 / 传统 PII 基线 | 125 | 80.00% | 67.37% | 3.33% | 0.01 ms | 0.01 ms | \$0.0001 |
| Microsoft Presidio Analyzer v2.2.366 (Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER, n=125) | 125 | 38.02% | 24.21% | 10.00% | 0.96 ms | 1.88 ms | \$0.0001 |
| Microsoft Presidio v2.2.366 (ZH-Enterprise Tuned, Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER, n=125) | 125 | 71.14% | 55.79% | 3.33% | 1.02 ms | 2.11 ms | \$0.0001 |
| 纯云端 LLM 审查（DeepSeek V4.1 Flash，缓存复核） | 125 | 99.47% | 98.95% | 0.00% | 2122.86 ms | 2897.43 ms | \$0.0652 |
| **PrismGuard V4.0 Strict（二分类 · 纯CPU检测）** | **125** | **100.00%** | **100.00%** | **0.00%** | **3.73 ms** | **15.21 ms** | **\$0.0001** |
| **PrismGuard V4.0 Smart Cloak（三级保形）** | **125** | 三级准确 **100.00%** | SSE还原 **100.00%** (50/50) | 热更新50条 **3.22ms** | **4.01 ms** | **13.55 ms** | **\$0.0001** |

- **红队对抗回归集**（`dataset_redteam_frozen.jsonl`，n=30，SHA256 `d942cf303d10...`）：Strict F1 = **100.00%**、FPR = **0.00%**、Smart 三级 = **100.00%**、P95 = **12.82 ms**
- **跨场景仿真回归集**（`dataset_blind_generalization.jsonl`，n=40，SHA256 `7ad09aac5b5b...`）：Strict F1 = **100.00%**（对比正则 86.79%、Presidio 42.86%、中文调优 Presidio 68.09%）、FPR = **0.00%**、Smart 三级 = **100.00%**、SSE 往返还原 = **100.00%**
- **6 大跨行业仿真回归集**（`dataset_cross_industry_frozen.jsonl`，n=48，SHA256 `ef34be44b0ae...`）：默认光伏词库下 Strict F1 = **100.00%** / 召回 **100.00%** / FPR **0.00%** / Smart **100.00%**（对照正则 78.43%、Presidio 62.22%、中文调优 Presidio 93.75%（FPR 22.22%））；+12 词条热更新（**7.95 ms**）后 Strict F1 = **100.00%** / Smart = **100.00%**。
- **单次探测与假名香农熵实测**（200 次跨会话探测）：假名香农熵 = **7.644 / 7.644 bits**（动态 CSPRNG 组合池理论熵 14.88 bits），`wide_anonymous` 单次盲猜 MAPE = **86.50%**；`same_magnitude` 单次 MAPE = **15.94%**（边界受限 `48.6亿` 案例 **15.70%**）（跨会话静态数值重复探测防御见第 3 节 RootGuard 实测）。
- **专有代号毫秒级热更新收益实测**（n=16）：热更新前召回 = **20.00%**（F1 33.33%）→ 动态热更新 +10 词条（**2.44 ms**）后召回跃升至 **100.00%**（**+80.0pp**，F1 **100.00%**，FPR **0.00%**）。
- **安全加固与红队专项回归验收**：总计 **71/71** 通过 — 编码/密文/图像/PDF 防偷渡 **22/22**、Unicode 规范化/BGE 小写/OOD 防误杀 **27/27**、办公文档网关（100 行 CSV 耗时 **18.38 ms**）**13/13**、Vault AES-256-GCM v2 AAD/轮换与流式还原 **4/4**，`StreamRestorer` N=200 耗时 **1.53 ms**、单调策略/Shadow 影子模式/Audit 哈希链 **5/5**。

### 5. 超长文（2K / 8K / 32K / 60K）、多文档与真正无模板自然中文长文压测

| 文档长度 | 注入位置 | 语义覆盖模式 | 高危工艺召回 | 改写商密召回 | 无线索改写召回 | 公开放行 | P95 延迟 | P99 延迟 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 2,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 29.36 ms | 34.81 ms |
| 8,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 30.82 ms | 31.36 ms |
| 32,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 48.62 ms | 48.90 ms |
| 60,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 67.07 ms | 68.33 ms |

- **结构化多主题长文扫描实测**（5 篇独立主题文档 × 10 处内部注入位 = 50 次无线索注入）：无线索召回 = **50/50（100.00%）**，P95 = **59.53 ms**，P99 = **70.22 ms**。
- **真正无模板多样中文散文长文实测**（32 段跨领域完全独立百科散文，**零重复句式模板**，共 3,559 字 × 10 处无线索注入）：真实召回 = **10/10（100.00%）**，纯净长文放行 = **PASS**，P50 = **33.36 ms**，P95 = **42.81 ms**，P99 = **43.43 ms**。

### 6. 纯 CPU 多并发压测、进程内 ASGI 延迟与双进程 SQLite WAL 验收

| 并发度与请求数 | 吞吐 (QPS) | P50 延迟 | P95 延迟 | P99 延迟 | 进程常驻内存 (RSS) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 1 线程 (160 req) | 232.7 QPS | 3.64 ms | 13.11 ms | 19.43 ms | 357.5 MB |
| 4 线程 (160 req) | 494.2 QPS | 6.35 ms | 25.75 ms | 32.22 ms | 358.1 MB |
| 16 线程 (160 req) | 656.3 QPS | 18.03 ms | 67.53 ms | 91.59 ms | 358.4 MB |
| 16 线程 (1000 req) | 581.3 QPS | 22.25 ms | 71.15 ms | 84.47 ms | 360.4 MB |

> **并发透明说明与生产扩容建议**：单进程下 1–4 并发 P95 稳居 `<50 ms`，16 并发超核压测受限于单机 CPU 排队延迟上升；生产高并发场景建议按 CPU 核数水平扩容多进程（`PRISM_WORKERS` + 容器多副本，借助 SQLite WAL 多进程同步）保持并发 P95 `<50 ms`。

- **FastAPI 进程内 ASGI `TestClient` 端到端延迟**（非 TCP 网络套接字；不含云端模型往返）：`POST /api/v1/inspect` P95 = **9.12 ms**；`POST /v1/chat/completions`（高危 BLOCK 403）P95 = **16.69 ms**；`POST /api/v1/cloak`（保形 + 加密 WAL 持久化）P95 = **46.19 ms**；独立 4-vCPU Linux 真实 TCP 网络套接字 `POST /api/v1/inspect` P95 = **21.26 ms**（详见 `benchmarks/cross_os_linux_repro.json`）。
- **双 OS 进程并发加密 SQLite WAL 保险库验收**：**80/80 一致**（锁冲突 = **0**，耗时 `1874.6 ms`）。
- **本次复测硬件与依赖元数据**：`Windows 11 (AMD64)` · `8C/16T` · `15.9 GB RAM` · `Python 3.12.6` · `onnxruntime 1.32.0`（`intra_op=3`）· `presidio-analyzer 2.2.366`。

- **透明成本核算公式**：
  - PrismGuard：Local 4-vCPU VM ($0.08/hr) × mean 4.99ms/req × 1000 / 3600s = $0.0001/1K req (Zero cloud guard API fee)
  - 通用 PII/Org 基线：Real presidio-analyzer==2.2.366 (Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER) on local 4-vCPU VM ($0.08/hr) × mean 0.92ms/req = $0.0001/1K req
  - 中文企业调优基线：Real presidio-analyzer==2.2.366 (Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER) with custom ZH PII/Finance/Process/Org recognizers × mean 1.04ms/req = $0.0001/1K req
  - 纯 LLM 审查：OpenCode Go published deepseek-v4.1-flash pricing ($0.15/1M in, $0.60/1M out): (129.7*1000/1e6)*0.15 + (76.2*1000/1e6)*0.60 = $0.0652/1K req
<!-- METRICS_END -->

---

## 五、本地复现与开发测试命令

```bash
# 1. 运行全量后端 pytest（190/190 全绿，含 V4.0 算法引擎、隐私代数、网关协议与全量安全回归）
.venv/bin/python -m pytest -v backend/tests

# 2. 运行 V4.0 全量多基线基准（含真装 Presidio、80 条零调参 OOD、RootGuard、Conformal、FPE 与 Oracle 对比）
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
PYTHONUTF8=1 .venv/bin/python benchmarks/run_thirdparty_web_eval.py
.venv/bin/python scripts/sync_readme_metrics.py

# 3. 前端类型检查、Vitest 28/28 契约测试与生产构建（BenchmarkPage 88.5 kB，零 ECharts）
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build
```
