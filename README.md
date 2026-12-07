# PrismGuard（棱镜护盾）V3.4 · `<100ms` 全协议企业大模型隐私安全网关

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **开源企业级 AI 安全网关（MIT License）** — 面向 OpenAI、Anthropic、MCP 2025-03-26 与企业办公文档的纯 CPU 本地化敏感信息检测、保形脱敏（Conformal Cloaking）与流式逆还原网关。  
> **配套文档与交付**：[开源许可 MIT](LICENSE) · [完整运维与架构交接手册](HANDOFF.md) · [多代演进日志](EVOLUTION_LOG.md) · [第三方组件声明](NOTICE.md) · [91 秒功能演示片](demo/PrismGuard_V33_Demo.mp4) · [架构说明书 PDF](docs/PrismGuard_V34_作品说明书.pdf)

---

## 一、企业痛点与 V3.4 核心架构

传统开源 DLP 网关（纯正则、静态打码或纯云端 LLM 审查）在真实企业大模型落地中面临四大核心瓶颈：
1. **改写中文商密漏报高**：口语化未公开财务预测、私下议价返点、企业 M&A/裁员机密与研发工艺配方难以被固定正则覆盖；
2. **静态 `***` 打码破坏算术推导 / 宽因子缩放失真**：简单打码让大模型无法做毛利与敏感度计算；而不受约束的大范围缩放会把成长业务跨过十亿/百亿量级台阶，导致定性战略建议失真；
3. **纯云端 LLM 审查慢且存在幻觉漏放**：入口直调云端模型延迟常超 `2,000+ ms`，且存在提示注入与幻觉放行风险；
4. **生产协议碎片化与安全绕过面广**：IDE/Agent（Cursor、Claude Code、Cherry Studio、OpenAI/Anthropic SDK）大量使用 `tools` / `tool_calls` / `tool_use` 与多轮会话，员工还会通过 Base64/URL 嵌套编码、加密 PDF/Office、Excel 公式/JSON 键名或截图绕过纯文本网关。

### V3.4 核心安全与生产级加固特性
- **四层纯 CPU 检测与零真值单调仲裁（`L0 → 递归防偷渡 → L1/OSS-NER → L2 ONNX → Monotonic Arbiter`）**：
  - **L0 确定性硬锁**：PEM 私钥、DB DSN、JWT、高熵凭据、GB 11643 身份证校验与 Luhn 银行卡；
  - **递归编码/加密防偷渡守卫（V3.4 全面封堵 8 类绕过）**：支持最高 3 层递归解包（双层 Base64、Base64+URL/Hex 嵌套）、`payload:`/`cipher-` 定界符前缀、伪造 `data:image/png;base64,<secret>` 魔数核验、16 字符空格分块与短 Base64、大小写无关 `-----begin pgp message-----`、空格交错 URL 编码（`%E7%A1%BC %E6%89%A9`）及密码加密 PDF（`/Encrypt`）/ Office（OLE2 `EncryptedPackage`）/ 加密 ZIP 入口 `HTTP 403` 熔断；
  - **L1 规范化防绕过 + 按段隔离防误杀**：清理全量零宽/BiDi 不可见字符，Aho-Corasick 大小写无关匹配 + Markdown 粗体/汉字插空次级规范化，按段落独立评估公开波长豁免（`193nm ArF` / `13.5nm EUV` / `25℃ STC`）避免跨段误杀，支持 `<16` 字短秘密与 M&A/裁员机密拦截；
  - **L2 语义引擎（22.9 MB `bge-small-zh-v1.5` int8 ONNX）**：原型引导快速字符二元组预筛 + Self-IDF 稀有度联合选窗（Top-12 预筛 / 至多 20 窗批量推理），攻克真正无模板多样自然中文长文中的无线索改写商密并稳居 `<100 ms` P95；
  - **单调安全骨架仲裁（`final = max(L0, Arbiter)`）**：确定性代码先脱敏为 `[LOCKED_*]` / `[GRAY_*]` 骨架再仲裁，绝不因模型幻觉或注入降级解封，未骨架化的长文本拒绝裸发云端。
- **意图自适应数值保形 & PAPILLON 粗量级符号委派**：
  - **`auto_intent`（默认）** / **`wide_anonymous`** / **`same_magnitude`**（严禁跨越 `10/50/100/200/500 亿` 量级台阶）/ **`tier_symbolic`（PAPILLON · 0 精确金额字节出境）**；
  - **V3.4 角色感知 PAPILLON**：自动从上下文识别营收/成本/利润角色，同类指标（如两区营收）仅输出合计 `[[FIN_SUM]]`、差值 `[[FIN_DIFF]]` 与占比，绝不凭空伪造「成本占比/毛利率」；动态提取用户提及的任意百分比（如 `7%`、`15%`）；
  - **V3.4 硬化 SSE 流式逆还原**：外部宏观/全行业规模守卫（`5000 亿` 行业规模不被误除）、同句内部分句主语恢复（`参考行业平均水平，贵司预计毛利 40.00 亿元` 准确还原）、JSON/数据内联代码保形还原（同时保持编程语言赋值字面量豁免）以及孤立反引号换行自动复位。
- **全协议生产网关（OpenAI + Anthropic + MCP 2025-03-26 + 文档网关）**：
  - **OpenAI `/v1/chat/completions`**：完整透传 `tools`、`tool_choice`、`response_format`、`top_p`、`stop`、`seed`、`stream_options` 等标准参数，流式与非流式 `tool_calls` 参数自动逆还原，透传真实上游 `usage`，非 OpenCode 上游零私有头泄露；
  - **Anthropic `/v1/messages`**：原生翻译 `tools` / `tool_choice` / `tool_use` / `tool_result`，上游工具调用按原生 Anthropic `tool_use` 内容块与 `stop_reason: "tool_use"` 返回；
  - **自动多轮会话 Vault 绑定**：未显式传入 `x-prismguard-session` 时自动按首轮对话指纹绑定同一 `SessionVault`，标准 OpenAI SDK / Cursor / Claude Code 多轮共享同一缩放因子与假名；
  - **硬化多格式办公文档网关（`POST /api/v1/files/cloak`）**：使用 `defusedxml` + Zip Bomb 防护（解压上限 `32 MB`、压缩比 `<= 100x`）、支持 `.csv / .xlsx / .docx / .txt / .md / .json`；全覆盖 JSON 键名与金融数值、CSV 第 0 行表头、XLSX 第 1–10 行表头自动探测与 `<f>` 公式字面量脱敏、OOXML 批注/页眉页脚/属性，O(1) 批量数值缩放将 100 行 CSV 耗时由 `1,934 ms` 降至 **`< 100 ms`**。
- **生产级安全持久化、鉴权与可观测性（V3.4）**：
  - **AES-256-GCM 静态加密 Vault**：SQLite WAL `shared_vaults` 全量密文存储（`enc:v1:`），支持 `PRISM_VAULT_KEY` 环境变量或自动原子生成 `0o600` 密钥文件，磁盘零明文客户名、金额、因子与 `restore_token`；
  - **SQLite WAL 持久化知识库**：`prismguard_kb.db` 持久化 + 原子版本号递增，多 Worker 自动热重载；
  - **零明文 `CLOAK` 审计日志**：SQLite `audit_logs` 严禁落盘原始客户名与金额，提供全表精确 `COUNT(*)` 统计与 50,000 行自动滞留清理；
  - **非回环管理接口 Fail-Closed 鉴权**：未配置 `PRISM_ADMIN_TOKEN` 时自动拒绝非 `127.0.0.1/::1` 客户端访问管理路由（`HTTP 401`，除非显式开启 `PRISM_ALLOW_INSECURE_PUBLIC_ADMIN=true`）；上传流式分块限容（`HTTP 413`）；内置 Prometheus `GET /metrics`、独立第三方评测端点 `GET /api/benchmark/thirdparty`、多阶段 `Dockerfile`、`docker-compose.yml` 与 GitHub Actions CI。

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
- **OpenAI SDK / Cherry Studio / Cline**：设置 `base_url="http://127.0.0.1:8080/v1"`，自动支持 `tools`/`tool_calls`、多轮自动会话绑定与图像门控（`X-PrismGuard-Image-Guard: block|audit`）。
- **Anthropic / Claude Code**：
  ```bash
  export ANTHROPIC_BASE_URL=http://127.0.0.1:8080
  export ANTHROPIC_API_KEY=prismguard-local
  # 或接入原生 MCP 2025-03-26 Streamable HTTP：
  claude mcp add --transport http prismguard http://127.0.0.1:8080/mcp
  ```
- **Cursor / Windsurf**（`~/.cursor/mcp.json`）：
  ```json
  { "mcpServers": { "prismguard": { "url": "http://127.0.0.1:8080/mcp" } } }
  ```
- **Claude Desktop（本地 `stdio` MCP）**：运行 `python -m app.mcp_server`（共享加密 SQLite WAL Vault；默认关闭云端 `prism_restore`，本地还原通过 `POST /api/v1/restore` + `restore_token`）。

---

## 三、安全威胁模型与已知数学边界（Security Threat Model & Known Mathematical Boundaries）

PrismGuard 明确区分**密码学级保密**与**可计算保形混淆**，以下四项数学与工程边界在设计上无法靠调参消除，部署前请按数据密级严格选档：

| 安全威胁 / 数学边界 | 机理与实测量化影响 | 推荐生产缓解策略 |
| :--- | :--- | :--- |
| **1. 已知明文锚点塌缩（Known-Plaintext Anchor Collapse）** | 线性保形满足 $y_i = k \cdot x_i$。若攻击者已确知同一会话中任意**单个**真实数值 $x_1$（例如某已公开的去年同期营收）并观测到其缩放值 $y_1$，则立即可算出 $k = y_1 / x_1$，从而反推出同会话其余所有线性缩放金额。 | 切勿将已公开精确财务锚点与高敏未公开数字混在同一线性会话中；高敏账目改用 **`tier_symbolic`（PAPILLON）** 或 **`strict`** 模式。 |
| **2. 跨会话静态数值重复查询攻破（Cross-Session Min/Max & Mean Recovery）** | 即使每次会话独立抽取 $k_t \in [0.35, 0.78] \cup [1.28, 2.65]$，若同一**静态不变数值** $x$ 被跨多个独立会话重复发送给同一外部云端模型，攻击者利用公开因子池边界 $[k_{\min}, k_{\max}]$ 与期望 $E[k]$：约 **30 次会话**即可用极值法恢复 $x$ 至数个百分点误差，**200 次会话**下极值法与均值法 $\bar{y}/E[k]$ 均将误差压至 **~1%–3%**（精确复测值见下文第 4 节）。 | 对高频重复查询的静态核心账目、底价表或长期财务指标，**强制使用 `tier_symbolic`（PAPILLON · 0 精确数值出境）** 或 **`strict`（HTTP 403 阻断）**。 |
| **3. `same_magnitude` 量级边界不确定度收窄** | 为避免跨越 `10/50/100/200/500 亿` 量级台阶导致定性评价失真，`same_magnitude` 将单次微扰限制在窄带，单次盲猜 MAPE 降至 ~16%；当原值贴近量级上界（如 **`48.6 亿`** 临近 `50 亿`）时，因子被强约束在 **`[0.78, 0.90]`**（单次 MAPE 仅 **~15.6%**，知情攻击者可推得约 ±7% 窄区间）。 | 仅用于允许公开粗体量级的高管定性汇报；需要隐藏精确数值或抗范围推断时改用 **`tier_symbolic`（仅发中文粗档位标签）**。 |
| **4. 图像通道与双语 NER 权衡** | ① 为严守纯 CPU `<100ms` 延迟与轻量化部署，网关不内置重型本地 OCR，需在严控租户将 `PRISM_MULTIMODAL_IMAGE_GUARD` 设为 `block`（HTTP 403 零外发）；② 内置 `builtin_zero_shot` 针对中文企业 PII/商密优化（留出集中文 PII `100%`），英文自由文本人名 PII 召回仅 `27%–60%`，而开启 `presidio` 插件虽可提升英文召回至 `78%–96%`，但在学术/英文财经语料上会引入显著误脱敏（见下文真实公网表）。 | 中文为主且追求低误报用默认 `builtin_zero_shot`；英文自由文本 PII 为主时按租户开启 `presidio` / `gliner_onnx` 并调优白名单。 |

### 策略选档速查矩阵
| 策略模式 | 核心机制 | 适用场景 |
| :--- | :--- | :--- |
| **`strict`** | 入口 `HTTP 403` 物理熔断（0 字节外发） | 核心物理工艺配方、高熵密钥、M&A/裁员绝密、严禁任何信息出境的静态账目 |
| **`tier_symbolic`（PAPILLON）** | 本地预计算差额/合计/比率，仅外发中文粗体量档位 + `[[FIN_*]]` 占位符 | 高频重复查询的静态财务数据、含已知公开锚点的账目、0.0000 零误差回填场景 |
| **`same_magnitude`** | 窄带微扰 + 严禁跨越 `10/50/100/200/500 亿` 台阶 | 一次性高管定性点评/战略汇报（允许知晓粗体量，需防跨百亿评价失真） |
| **`wide_anonymous`** | 宽随机因子 $k \in [0.35, 0.78] \cup [1.28, 2.65]$（单次盲猜 MAPE ~80%） | 一次性纯算术测算与衍生推导（`auto_intent` 会按意图在宽/窄档间自动切换） |

---

## 四、实测基准报告（由 `report_latest.json` 与 `real_web_thirdparty_eval.json` 自动同步）

<!-- METRICS_START -->
*说明：以下指标全部自动直读 `benchmarks/report_latest.json`（V3.4.0 运行时间 `2026-12-07T13:14:52Z`，主集 SHA256 `bfabe9835172...`）与 `benchmarks/real_web_thirdparty_eval.json`，逐样本预测存证于 `benchmarks/paired_predictions_125.jsonl`。*

### 1. 独立第三方真实公网语料评测（1,043 条 · 严格未见留出集，直读 `benchmarks/real_web_thirdparty_eval.json`）

> **方法论说明**：以下 7 个数据集均直接取自 HuggingFace Datasets、arXiv.org 与 zh.wikipedia.org 真实公开语料，严格划分为 Dev 审计集与 **Round 3 严格未见留出集（Disjoint Held-Out）**。本表**同步如实披露优势与当前真实短板**，不做选择性隐藏。

| 真实公网数据集（总样本量） | 评估指标 | Builtin 默认引擎<br>（未见留出集） | Presidio 插件模式<br>（未见留出集） | Builtin P95 / 插件 P95 | 坦诚表现与短板说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`wan9yu/pii-bench-zh`**（中文真实 PII，400 条） | 敏感召回率 | **100.0%** (200/200，车牌修复前 99.0%) | **99.0%** (198/200) | `5.71` / `13.28 ms` | 优势项：Round 1 零调参 87.5% → 通用车牌/住址修复后 Dev 98.5%、留出集 200/200 |
| **`arXiv.org`** 光伏/钙钛矿/EUV 论文（30 篇） | 公开论文无害放行 | **93.3%** (14/15，0 误 403) | **6.7%** (1/15) | `25.05` / `68.60 ms` | Builtin 表现优；**Presidio 插件误报极高（14/15 被误脱敏）**，因通用 NER 将作者/机构/日期标为 PII |
| **`suolyer/webqa`**（中文公开问答，100 条） | 无害直接放行 | **96.0%** (48/50，0 误 403) | — | `39.09 ms` / — | 优势项：2/50 软脱敏，0 误阻断 |
| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答，100 条） | 无害直接放行 | **96.0%** (48/50，0 误 403) | **52.0%** (26/50) | `19.45` / `43.16 ms` | Builtin 优；**开启 Presidio 插件后放行率跌至 52.0%**（24/50 软脱敏权衡） |
| **`zh.wikipedia.org`**（中文科技/企业词条，13 篇） | 公开百科直接放行 | **50.0%** (3/6，0 误 403) | — | `41.97 ms` / — | **真实弱项**：虽无 403 硬误杀，但**软脱敏误报率达 50.0%（3/6 CLOAK）**（Dev 集 5/7 CLOAK），因公开企业百科含公司名与财报数字 |
| **`nvidia/Nemotron-PII`**（英文企业长文 PII，200 条） | 英文 PII 召回率 | **60.0%** (60/100) | **96.0%** (96/100) | `41.37` / `102.89 ms` | **真实弱项**：Builtin 仅覆盖结构化 PII（60%）；需开 Presidio 插件才达 96%（但 P95 升至 102.9 ms） |
| **`ai4privacy/pii-masking-200k`**（英文自由文本 PII，200 条） | 英文 PII 召回率 | **27.0%** (27/100) | **78.0%** (78/100) | `20.60` / `41.70 ms` | **真实弱项**：Builtin 无英文人名 NER（召回 27%）；开启 Presidio 插件提至 78% |

### 2. 内部仿真与迭代回归基线同集配对对比（同一 125/125 条全集）

> **方法论免责声明**：本节及第 3 节的 4 套仿真集（主集 125 条、红队 30 条、跨场景 40 条、6 行业 48 条）在 **Gen 3–9 迭代开发中均经历过阈值与规则调优**，属于**同域回归测试与横向基线对照集**，**并非无偏零调参外部盲测集**；同时 Presidio 基线若未安装 `zh_core_web_sm` 神经中文模型或未在离线精简环境中安装 `presidio-analyzer`，表中名称已如实标明其实际运行的后端模式。

| 方案（如实标注实际 NLP/规则后端） | 配对样本 | 二分类 F1 | 敏感召回 | 公开误报 FPR | P50 延迟 | P95 延迟 | 每千次成本 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 纯正则 / 传统 PII 基线 | 125 | 80.00% | 67.37% | 3.33% | 0.01 ms | 0.01 ms | \$0.0001 |
| Rule-Based PII+Org Proxy Baseline (Regex/Pattern-Only; Presidio not installed: ModuleNotFoundError, n=125) | 125 | 38.02% | 24.21% | 10.00% | 0.01 ms | 0.02 ms | \$0.0001 |
| ZH-Enterprise Tuned Pattern+Context Proxy (Regex/Pattern-Only; Presidio not installed: ModuleNotFoundError, n=125) | 125 | 87.06% | 77.89% | 3.33% | 0.01 ms | 0.02 ms | \$0.0001 |
| 纯云端 LLM 审查（DeepSeek V4.1 Flash，缓存复核） | 125 | 99.47% | 98.95% | 0.00% | 2122.86 ms | 2897.43 ms | \$0.0652 |
| **PrismGuard Strict（二分类 · 纯CPU检测）** | **125** | **100.00%** | **100.00%** | **0.00%** | **8.14 ms** | **9.98 ms** | **\$0.0002** |
| **PrismGuard Smart Cloak（三级保形）** | **125** | 三级准确 **100.00%** | SSE还原 **100.00%** (50/50) | 热更新50条 **1.45ms** | **8.64 ms** | **11.23 ms** | **\$0.0002** |

### 3. 内部回归集（Gen 3–9 迭代调优）、V3.4 安全回归与差分探测数学边界实测
- **红队对抗回归集**（`dataset_redteam_frozen.jsonl`，n=30，SHA256 `d942cf303d10...`，Gen 3–9 调优回归）：Strict F1 = **100.00%**、FPR = **0.00%**、Smart 三级 = **100.00%**、P95 = **12.16 ms**
- **跨场景仿真回归集**（`dataset_blind_generalization.jsonl`，n=40，SHA256 `7ad09aac5b5b...`，Gen 3–9 调优回归）：Strict F1 = **100.00%**（对比正则 86.79%、规则/Presidio 基线 42.86%、中文调优规则/Presidio 93.10%）、FPR = **0.00%**、Smart 三级 = **100.00%**、SSE 往返还原 = **100.00%**
- **6 大跨行业仿真回归集**（`dataset_cross_industry_frozen.jsonl`，n=48，覆盖半导体/生物医药/动力电池/云SaaS/航空材料/5G射频，SHA256 `ef34be44b0ae...`，Gen 6–9 调优回归）：默认光伏词库下 Strict F1 = **100.00%** / 召回 **100.00%** / FPR **0.00%** / Smart **100.00%**（对照正则 78.43%、通用基线 55.81%、中文调优规则/Presidio 93.75%（FPR 22.22%））；+12 词条热更新（**12.95 ms**）后 Strict F1 = **100.00%** / Smart = **100.00%**。
- **防差分探测与线性缩放安全边界量化实测**（200 次跨会话探测）：假名香农熵 = **3.952 / 4.000 bits**，`wide_anonymous` 单次盲猜 MAPE = **81.58%**；`same_magnitude` 单次 MAPE = **16.23%**（边界受限 `48.6亿` 案例仅 **15.81%**，因子被限制在 `[0.78, 0.9]`）；**静态数值跨会话重复查询攻破实测**：30 次会话 min/max 估计相对误差 = **7.44%**，200 次会话 min/max 误差 = **0.19%**、均值估计 $\bar{y}/E[k]$ 误差 = **1.17%**（静态高敏账目请强制启用 `tier_symbolic` 或 `strict` 模式）。
- **500 次随机因子数值精度传播性质测试**：差额精确还原率 = **100.00%**、10% 派生增量前向舍入吸附精确率 = **98.00%**（剩余 10/500 例低因子舍入碰撞最大误差 0.0100 亿元，全部落于误差半宽内）、误差半宽包络率 = **100.00%**、平均绝对误差 = **0.0002 亿元**。
- **专有代号毫秒级热更新收益实测**（n=16，含 10 条无零样本线索企业内部代号 + 6 条公开对照）：热更新前召回 = **10.00%**（F1 18.18%）→ 动态热更新 +10 词条（**1.21 ms**，零重启零重训）后召回跃升至 **100.00%**（**+90.0pp**，F1 **100.00%**，FPR **0.00%**）。
- **V3.4 安全加固专项回归验收**：总计 **29/29** 通过 — 编码/密文/PDF 防偷渡 **12/12**、L1 规范化绕过与无害防误杀 **10/10**、办公文档网关（JSON/CSV/XLSX/ZipBomb + 100 行 CSV 耗时 **23.03 ms**）**6/6**、Vault AES-256-GCM 静态加密零明文落盘 **PASS**。

### 4. 超长文（2K / 8K / 32K / 60K）、多文档与真正无模板自然中文长文压测

| 文档长度 | 注入位置 | 语义覆盖模式 | 高危工艺召回 | 改写商密召回 | 无线索改写召回 | 公开放行 | P95 延迟 | P99 延迟 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 2,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 61.24 ms | 61.58 ms |
| 8,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 64.93 ms | 66.25 ms |
| 32,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 75.19 ms | 76.78 ms |
| 60,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 85.42 ms | 86.71 ms |

- **结构化多主题长文扫描实测**（5 篇独立主题文档 × 10 处内部注入位 = 50 次无线索注入，注：段落共享章节骨架）：无线索召回 = **50/50（100.00%）**，P95 = **91.74 ms**，P99 = **107.65 ms**。
- **真正无模板多样中文散文长文实测**（32 段跨领域完全独立百科散文，**零重复句式模板**，共 3,559 字 × 10 处无线索改写商密注入）：真实召回 = **10/10（100.00%）**，纯净长文放行 = **PASS**，P50 = **61.09 ms**，P95 = **65.17 ms**，P99 = **67.47 ms**。

### 5. 纯 CPU 多并发压测、进程内 ASGI 延迟与双进程 SQLite WAL 验收

| 并发度与请求数 | 吞吐 (QPS) | P50 延迟 | P95 延迟 | P99 延迟 | 进程常驻内存 (RSS) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 1 线程 (160 req) | 169.9 QPS | 7.74 ms | 9.86 ms | 10.30 ms | 187.4 MB |
| 4 线程 (160 req) | 271.1 QPS | 11.39 ms | 38.58 ms | 48.80 ms | 188.1 MB |
| 16 线程 (160 req) | 190.1 QPS | 67.60 ms | 166.47 ms | 203.88 ms | 190.3 MB |
| 16 线程 (1000 req) | 229.7 QPS | 68.63 ms | 156.72 ms | 196.06 ms | 192.0 MB |

- **FastAPI 进程内 ASGI `TestClient` 端到端延迟**（非 TCP 网络套接字；含 JSON 解析、中间件、引擎与加密 WAL 持久化，不含云端模型往返）：`POST /api/v1/inspect` P95 = **14.58 ms**；`POST /v1/chat/completions`（高危 BLOCK 403）P95 = **10.15 ms**；`POST /api/v1/cloak`（保形 + 加密 WAL 持久化）P95 = **22.31 ms**；独立 4-vCPU Linux 真实 TCP 网络套接字 `POST /api/v1/inspect` P95 = **23.42 ms**（详见 `benchmarks/cross_os_linux_repro.json`）。
- **双 OS 进程并发加密 SQLite WAL 保险库验收**：**80/80 一致**（锁冲突 = **0**，耗时 `415.0 ms`）。
- **本次复测硬件与依赖元数据**：`Linux 6.1.0-10-amd64 (x86_64)` · `4C/4T` · `3.8 GB RAM` · `Python 3.13.18` · `onnxruntime 1.32.0`（`intra_op=4`）· `presidio-analyzer not_installed`。

- **透明成本核算公式**：
  - PrismGuard：Local 4-vCPU VM ($0.08/hr) × mean 6.78ms/req × 1000 / 3600s = $0.0002/1K req (Zero cloud guard API fee)
  - 通用 PII/Org 基线：Pure regex CPU ~0.01ms/req on 4-vCPU VM ($0.08/hr) => ~$0.0001/1K req
  - 中文企业调优基线：Pure-Python regex+context proxy (presidio-analyzer not installed in env) => ~$0.0001/1K req
  - 纯 LLM 审查：OpenCode Go published deepseek-v4.1-flash pricing ($0.15/1M in, $0.60/1M out): (129.7*1000/1e6)*0.15 + (76.2*1000/1e6)*0.60 = $0.0652/1K req
<!-- METRICS_END -->

---

## 五、本地复现与开发测试命令

```bash
# 1. 运行全量后端 pytest（含 V3.4 安全加固、协议合规、文件网关与加解密测试）
.venv/bin/python -m pytest -v backend/tests

# 2. 运行多基线评测 + V3.4 安全回归 + 自动同步 README 指标
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
.venv/bin/python scripts/sync_readme_metrics.py

# 3. 前端类型检查与生产构建
cd frontend && npm ci && npm run build
```
