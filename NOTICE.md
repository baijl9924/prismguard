# 开源组件许可声明、学术研究引用、AI 辅助披露与原创贡献界定（NOTICE）

依据「2026 浙商灵珠杯 · 高校 AI 应用创新挑战赛」《大赛参赛说明》第 06 节（信息真实、独立创作、AI 工具与第三方素材合规要求），现将本项目 **PrismGuard（棱镜护盾）V4.0** 引用的全部第三方开源库、模型权重、公开评测语料、前沿学术论文谱系，以及 AI 工具辅助范围与参赛者核心原创贡献逐项声明如下。

---

## 一、第三方开源软件、模型与公开语料许可清单

### 1.1 运行时核心开源依赖与模型

| 组件 / 模型 | 用途 | 许可证 | 来源 |
| :--- | :--- | :--- | :--- |
| FastAPI / Starlette / Pydantic | 异步 HTTP、OpenAI（含 `/v1/responses`）/Anthropic/MCP 全协议网关与 Schema 校验 | MIT | Tiangolo / Encode / Pydantic |
| Uvicorn / HTTPX | ASGI 服务器与异步流式连接池 | BSD-3-Clause | Encode |
| pyahocorasick | L1 C 扩展微秒级 Aho-Corasick 多模式匹配与运行时公开实体 Trie | BSD-3-Clause | Wojciech Muła |
| ONNX Runtime | L2 本地 CPU INT8 模型推理引擎 | MIT | Microsoft |
| HuggingFace Tokenizers | L2 Rust 加速中文 Fast Tokenizer | Apache-2.0 | Hugging Face |
| NumPy | L2 内存向量白化矩阵点积与 Split Conformal 校准计算 | BSD-3-Clause | NumPy |
| **`cryptography`** | **SessionVault AES-256-GCM v2 AAD 认证加密、密钥环轮换、`scrypt` 派生与 HMAC 基础设施** | **Apache-2.0 / BSD-3-Clause** | **PyCA (`pyca/cryptography`)** |
| **`defusedxml`** | **Office OOXML（`.xlsx`/`.docx`/`.pptx`）防 XML 实体膨胀安全解析** | **PSF-2.0** | **Christian Heimes (`tiran/defusedxml`)** |
| **`pypdf`** | **未加密 `.pdf` 文本/注释/表单提取与 `/En#63rypt` 混淆加密检测（配合 `zlib` 兜底）** | **BSD-3-Clause** | **py-pdf (`py-pdf/pypdf`)** |
| **`Pillow`** | **多模态图像与 Data URI 完整解码验伪 + PNG `tEXt/iTXt/zTXt` & JPEG `COM`/EXIF 隐写元数据检测** | **MIT-CMU / HPND** | **Jeffrey A. Clark & Contributors (`python-pillow/Pillow`)** |
| python-multipart | FastAPI 文档附件上传流式解析（配合流式有界防 OOM 守卫与 HTTP 413 限流） | Apache-2.0 | Kludex |
| `BAAI/bge-small-zh-v1.5` (Xenova INT8 ONNX) | 本地 22.9 MB 中文语义指纹向量模型（小写化 0% `[UNK]` + All-but-the-Top 白化） | MIT | BAAI / Xenova |
| React / Vite / Tailwind CSS / TypeScript | 前端控制台工程底座（自研零依赖响应式 SVG 柱状图，零 Apache ECharts） | MIT | Meta / Evan You / Tailwind Labs |
| Lucide Icons | 控制台线性图标集 | ISC | Lucide Contributors |
| `@fontsource/ibm-plex-sans` & `@fontsource/ibm-plex-mono` | 本地离线打包的无衬线与等宽数字字体（仅打包 `.woff2`） | OFL-1.1 / MIT | IBM / Fontsource |

### 1.2 开发、测试与评测对照依赖（核心网关运行时不强制依赖）

| 组件 / 语料 | 用途 | 许可证 | 来源 |
| :--- | :--- | :--- | :--- |
| `pytest` / `pytest-asyncio` | **223 项**后端单元测试、全协议集成（含 `GovernanceGateway`、`/v1/responses`、Anthropic Extended Thinking、MCP WAL）、V4.0 隐私代数、工程加固与红队安全回归测试 | MIT / Apache-2.0 | pytest-dev |
| **`Ruff`** | **后端 Python 静态代码门禁（`E9 / F / B904`），接入 `backend/pyproject.toml` 与 GitHub Actions CI** | **MIT** | **Astral (`astral-sh/ruff`)** |
| **`Vitest` / `@testing-library/react` / `@testing-library/jest-dom` / `jsdom`** | **前端 5 套件 32 项自动化单元与防漂移真实 JSON 契约测试** | **MIT** | **Vitest & Testing Library Contributors** |
| **`Playwright`** | **V4.0 24/24 真实浏览器全链路自动化 E2E 回归验证与 1440×900 视觉审计** | **Apache-2.0** | **Microsoft (`microsoft/playwright-python`)** |
| **`psutil`** | **评测脚本 CPU/内存 RSS 采集与硬件环境元数据记录** | **BSD-3-Clause** | **Giampaolo Rodola (`giampaolo/psutil`)** |
| Microsoft Presidio Analyzer (`presidio-analyzer==2.2.366`) & spaCy (`en_core_web_sm`) | 评测脚本真实开源 DLP 对照基线与可选语境感知 NER 插件 | MIT | Microsoft / Explosion AI |
| SSE Tail-Buffer 思路参考 | 借鉴 `zolderio/token-proxy` (Apache-2.0) 与 `larsderidder/context-lens` (MIT) 的跨 Chunk 缓冲设计思想（代码全量独立实现） | Apache-2.0 / MIT | GitHub Open Source |
| 第三方公网验证语料（1,897 条，含降级后 Round 4 回归 427 条与全新未触碰 Round 5 盲测 427 条） | `wan9yu/pii-bench-zh`、`ai4privacy/pii-masking-200k`、`nvidia/Nemotron-PII`、`suolyer/webqa`、`FinGPT/fingpt-fiqa_qa`、arXiv.org、zh.wikipedia.org（仅用于公开基准评测与短板透明披露，原始公网缓存不随 ZIP 分发） | 遵循各公开数据集原许可（CC-BY / Apache-2.0 / MIT 等） | HuggingFace / arXiv / Wikipedia |

---

## 二、2025–2026 前沿学术研究谱系引用（Research Lineage）

PrismGuard V4.0 将多项近期顶会/前沿隐私与安全路由思想转化为纯 CPU `<100ms` 工程实现（全部代码原创实现，未拷贝任何论文源码）：

1. **Prϵϵmpt (NDSS 2026 / arXiv:2504.05147)** — 启发 `backend/app/cloak/fpe.py` 的格式保持加密设计：以纯 Python/HMAC-SHA256 6 轮类 FF1（FF1-Inspired）Feistel 网络（轻量纯 CPU 变体，非 NIST 标准 10 轮 AES-FF1）实现结构化标识符（手机号、银行卡、身份证、企业工单号）的会话级双射加密与无损流式还原（P95 `<0.06 ms`）。
2. **DP3 (ACL 2026) & RootGuard: Dependency-Aware Privacy for Multi-turn LLM Agents (2026)** — 启发 `backend/app/cloak/privacy_budget.py` 的跨会话暴露预算账本：通过 SQLite WAL 零明文 3 位有效数字量化分桶 HMAC 暴露计数器（抗 ±0.01% 微扰绕过；注：属工程量化暴露账本，非正式 $(\varepsilon,\delta)$-DP 会计）阻止跨会话重复探测攻破线性缩放，满阈值自动升档至 PAPILLON 符号模式（0 精确数值字节出境）。
3. **PAPILLON (NAACL 2025)** — 启发 `backend/app/cloak/scaler.py` 的粗量级符号委派机制（`tier_symbolic`）：本地预计算派生差额/比率、仅外发体量档位与符号槽位 `[[FIN_*]]`，实现 0 精确金额字节出境与零误差本地回填。
4. **Conformal LLM Routing (ACL 2025) & SCoRE (2026)** — 启发 `backend/app/engine/conformal_calibrator.py` 的分布无关 Split Conformal Prediction 风险控制：以精确有限样本分位点 $\hat{q}_\alpha = \text{Quantile}_{(1-\alpha)(1+1/n)}$ 构造多分类预测集 $C_\alpha(x)$，弃权时选择性路由至单调骨架仲裁。
5. **All-but-the-Top / Embedding Isotropy Centering (Mu & Viswanath)** — 启发 `backend/app/engine/l2_semantic.py` 的去中心白化原型边距（`whitened_margin_block` / `whitened_margin_cloak`），有效消除小尺寸句向量模型的余弦各向异性误报。

> **合规与数据安全核查声明**：
> 1. 本项目以 **MIT License** 开源（见根目录 `LICENSE`），**未拷贝**任何无明确许可证仓库的源代码；
> 2. 仓库内全部仿真企业测试数据（`benchmarks/dataset_*.jsonl`）及 V4.0 企业零魔法词回归集（`benchmarks/dataset_ood_v40_zero_tuning.jsonl`）均为脱敏合成样本，不含任何真实企业商业机密或真实个人隐私；
> 3. 所有本地密钥（`.env`、`*.key`）、运行时数据库（`backend/data/*.db*`）、公网拉取缓存与内部自动化脚手架均严格排除在交付 ZIP 之外，并经 `scripts/package_submission_zip.py` 强制校验 0 密钥、0 个人路径、0 非私网 IP 与 0 死链。

---

## 三、AI 工具辅助范围披露与真实性承诺（对齐大赛说明第 06 节）

1. **AI 工具辅助范围**：本项目在个人主导系统架构设计、隐私代数建模（类 FF1 Prϵϵmpt FPE / RootGuard 量化暴露账本 / Split Conformal / 两阶段误差界）、安全不变量定义与零调参盲测方法设计的前提下，合理使用 AI 编程助手辅助模块化重构、红队测试扩写、前端交互实现与文档排版。
2. **禁止未经核实的 AI 输出**：`README.md`、`docs/PrismGuard_V40_作品说明书.pdf` 与 `benchmarks/report_latest.json` 中披露的每一项延迟、准确率、真实 Presidio 指标、80 条企业零魔法词回归集、120 条光伏独立零调参盲测、71 项红队回归与 1,897 条公网指标，均由本地自动化测试（后端 `pytest` 223/223 + 前端 Vitest 32/32 + Playwright E2E 24/24）与评测脚本（`benchmarks/run_eval.py`、`benchmarks/run_thirdparty_web_eval.py`）真实运行生成并可一键复现，**绝不将未经核实的 AI 生成内容当作实测结果**。
3. **过程留痕可核查**：完整测试套件（`backend/tests/`、`frontend/src/__tests__/`）、逐样本配对预测（`benchmarks/paired_predictions_125.jsonl`、`benchmarks/paired_predictions_ood80.jsonl`、`benchmarks/paired_predictions_real_web_126.jsonl`、`benchmarks/thirdparty_predictions_r3_r4_r5.jsonl`）、500 次精度日志（`benchmarks/numeric_precision_500_trials.jsonl`）、Round 4/5 冻结盲测清单（`benchmarks/round4_blind_split_manifest.json`、`benchmarks/round5_blind_split_manifest.json`）、唯一版本化清单（`benchmarks/release_manifest.json`）、自动化零漂移门禁（`scripts/assert_zero_drift.py`）与清洁同包复跑验证脚本（`scripts/verify_clean_zip_repro.py`）及完整跨代迭代记录（`EVOLUTION_LOG.md`）均随包保留以备复核。
4. **评测基线透明度**：`Higress OSS Local-Rule Paradigm` 明确标注为本地 Regex/AC 规则范式模拟而非真实 Envoy Wasm 部署；`verify_clean_zip_repro.py` 为本机完全隔离临时目录解包复跑（产物写于包外以保证单一冻结候选 ZIP 同 SHA256 核验），尚未包含外部第三方独立机器复测。

---

## 四、参赛者核心原创工程贡献

1. **白化语义、Split Conformal 风险控制与全链路防偷渡检测引擎（`backend/app/engine/`）**：构建 `normalizer.py`（7 类 NFKC/同形字/Markdown 反引号规整）、`smuggling_guard/`（规范化前置 + 5 层递归解包 + ROT13/Hex `\xNN`/空距数组 B64 + Pillow 验伪 + PNG `tEXt`/JPEG EXIF 隐写）、`public_entities.py`（SQLite WAL 线程安全运行时可增删公开实体 Trie）、`l1_scanner.py` & `oss_detectors.py`（段落级豁免防投毒、多行 YAML/JSON 配方聚合、单维教科书 vs 多维配方区分、开发者 SQL/UUID/localhost 零误杀、语境感知 Presidio 门控）、`l2_semantic.py` & `conformal_calibrator.py`（All-but-the-Top 白化原型边距 + 有限样本 Split Conformal 风险控制）及 `decision.py`（跨轮分片 ASCII/Base64 拼接 + 单调骨架仲裁）。
2. **V4.0 研究级隐私代数、多 Worker 加密密库与结构感知流式逆还原（`backend/app/cloak/`）**：实现 `fpe.py`（类 FF1 Prϵϵmpt 6 轮 HMAC-SHA256 Feistel）、`privacy_budget.py`（RootGuard 零明文 3 位有效数字量化分桶 HMAC SQLite WAL 跨会话预算自动升档 PAPILLON）、`vault/`（AES-256-GCM v2 AAD 密钥环 + `BEGIN IMMEDIATE` 并发原子创建 + 严格 `total_restoration_error_bound(k) = 0.005/k + 0.005`）、`scaler.py`（双端区间/多币种含 `CNY/W` & `RMB/W`/简写单位/负值 PAPILLON）、`sse_restorer/`（Markdown 表格/LaTeX 公式/JSON 数值/1 字符流安全/O(log K) `<2ms`）及 `file_gateway/`（行式 P&L Excel/公式白名单/Word `<w:delText>`/PDF `/Annots` 与混合图文拦截）。
3. **全协议单调安全网关、组合根 DI 与多 Worker 生产运维基建（`backend/app/infra/`, `runtime.py`, `proxy/`, `routes/`, `mcp_server.py`）**：抽离统一 `SqliteWalStore` 与原子密钥加载基础设施、构建 `GatewayRuntime` 显式 DI 组合根（`create_app(runtime_override=...)` 零反向依赖）与 `GovernanceGateway` + `EgressHandle` + 无状态 `ProtocolCodec` 深度代理层；支持 SQLite WAL 跨 Worker 限流、OpenAI `/v1/responses`（Codex CLI / Agents SDK）、Anthropic `thinking`/`redacted_thinking` 精准流式块管理、MCP SQLite WAL 多 Worker 会话与零 `restore_token` 泄露、租户隔离 `/api/v1/restore`、`/api/console/stream` 鉴权与多轮 `history`、HTTP 413 限体、`/readyz` 数据库探活及 8 项 V4.0 可观测治理 API。
4. **科学盲测评测体系与商用级零 ECharts 工作台（`benchmarks/`, `frontend/src/`）**：构建 120 条独立光伏零调参盲测、80 条企业零魔法词多场景回归集、RootGuard 200 会话攻防实验、Mondrian 全链路 Split Conformal α 曲线、类 FF1 Prϵϵmpt FPE 审计、全窗穷举 Oracle vs 预筛对比、严格两阶段量化总误差界证明（500 试次 JSONL 日志）、4 线程长文并发压测及 1,897 条真实公网（含评测前冻结 SHA256 的全新未触碰 Round 5 盲测 n=427）+ 分层公网/OOD 纯 LLM 同集实测；前端实现真多轮透视台、红队攻防靶场、SHA-256 哈希链一键验签、Shadow 看板与零布局抖动 SVG 图表（Vitest 32/32 + Playwright 24/24）。
