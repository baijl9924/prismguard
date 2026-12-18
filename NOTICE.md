# 开源组件许可、学术引用、AI 辅助披露与原创贡献说明（NOTICE）

依据「2026 浙商灵珠杯 · 高校 AI 应用创新挑战赛」《大赛参赛说明》第 06 节关于信息真实、独立创作、AI 工具与第三方素材的合规要求，以下列出 **PrismGuard（棱镜护盾）V4.5（V4.0 契约兼容）** 使用的全部第三方开源库、模型权重、公开评测语料、参考论文，以及 AI 工具辅助范围与个人原创贡献边界。

---

## 一、第三方开源组件、模型与公开语料清单

### 1.1 运行时依赖与模型

| 组件 / 模型 | 用途 | 许可证 | 来源 |
| :--- | :--- | :--- | :--- |
| FastAPI / Starlette / Pydantic | 异步 HTTP、OpenAI（含 `/v1/responses`）/Anthropic/MCP 协议网关与 Schema 校验 | MIT | Tiangolo / Encode / Pydantic |
| Uvicorn / HTTPX | ASGI 服务器与异步流式连接池 | BSD-3-Clause | Encode |
| pyahocorasick | L1 C 扩展 Aho-Corasick 多模式匹配与运行时公开实体 Trie | BSD-3-Clause | Wojciech Muła |
| ONNX Runtime | L2 本地 CPU INT8 模型推理引擎 | MIT | Microsoft |
| HuggingFace Tokenizers | L2 Rust 中文 Fast Tokenizer | Apache-2.0 | Hugging Face |
| NumPy | L2 向量白化矩阵点积与 Split Conformal 校准计算 | BSD-3-Clause | NumPy |
| `cryptography` | SessionVault AES-256-GCM v2 AAD 认证加密、密钥环轮换、`scrypt` 派生与 HMAC | Apache-2.0 / BSD-3-Clause | PyCA (`pyca/cryptography`) |
| `defusedxml` | Office OOXML（`.xlsx`/`.docx`/`.pptx`）防 XML 实体膨胀解析 | PSF-2.0 | Christian Heimes (`tiran/defusedxml`) |
| `pypdf` | 未加密 `.pdf` 文本/注释/表单提取与 `/En#63rypt` 混淆加密检测（配合 `zlib` 兜底） | BSD-3-Clause | py-pdf (`py-pdf/pypdf`) |
| `Pillow` | 多模态图像与 Data URI 完整解码验伪、PNG `tEXt/iTXt/zTXt` 与 JPEG `COM`/EXIF 隐写检测 | MIT-CMU / HPND | Jeffrey A. Clark & Contributors (`python-pillow/Pillow`) |
| python-multipart | FastAPI 文档上传流式解析（配合流式有界防 OOM 守卫与 HTTP 413 限体） | Apache-2.0 | Kludex |
| `BAAI/bge-small-zh-v1.5` (Xenova INT8 ONNX) | 本地 22.9 MB 中文句向量模型（小写化 0% `[UNK]` + All-but-the-Top 白化） | MIT | BAAI / Xenova |
| React / Vite / Tailwind CSS / TypeScript | 前端控制台框架（自研 SVG 柱状图，不依赖 Apache ECharts） | MIT | Meta / Evan You / Tailwind Labs |
| Lucide Icons | 控制台线性图标集 | ISC | Lucide Contributors |
| `@fontsource/ibm-plex-sans` & `@fontsource/ibm-plex-mono` | 本地离线打包的无衬线与等宽数字字体（仅 `.woff2`） | OFL-1.1 / MIT | IBM / Fontsource |

### 1.2 开发、测试与评测依赖（核心网关运行时不强制依赖）

| 组件 / 语料 | 用途 | 许可证 | 来源 |
| :--- | :--- | :--- | :--- |
| `pytest` / `pytest-asyncio` | **304 项**后端单元测试，覆盖 `GovernanceGateway`、`/v1/responses`、Anthropic Extended Thinking、MCP WAL、V4.0 隐私代数、V4.2 自适应微批/单位继承/对公账号 FPE、V4.3–V4.5 多 Worker 强一致/密库原子认领/文件重渲染/无表 FPE 与红队安全回归 | MIT / Apache-2.0 | pytest-dev |
| `Ruff` / `Mypy` | 后端 Python 静态检查（`E9 / F / B904 / C901 <= 25` 零忽略项 + 145 文件类型检查），接入 `backend/pyproject.toml` 与 GitHub Actions CI | MIT | Astral (`astral-sh/ruff`) / Mypy |
| `Vitest` / `@testing-library/react` / `@testing-library/jest-dom` / `jsdom` | 前端 5 套件 37 项自动化单元与防漂移真实 JSON 契约测试 | MIT | Vitest & Testing Library Contributors |
| `Playwright` | V4.0 24/24 真实浏览器全链路自动化 E2E 回归与 1440×900 视觉检查 | Apache-2.0 | Microsoft (`microsoft/playwright-python`) |
| `psutil` | 评测脚本 CPU/内存 RSS 采集与硬件环境记录 | BSD-3-Clause | Giampaolo Rodola (`giampaolo/psutil`) |
| Microsoft Presidio Analyzer (`presidio-analyzer==2.2.366`) & spaCy (`en_core_web_sm`) | 评测脚本真实开源 DLP 对照基线与可选语境感知 NER 插件 | MIT | Microsoft / Explosion AI |
| SSE Tail-Buffer 思路参考 | 参考 `zolderio/token-proxy` (Apache-2.0) 与 `larsderidder/context-lens` (MIT) 的跨 Chunk 缓冲思路（代码全部独立编写） | Apache-2.0 / MIT | GitHub Open Source |
| 第三方公网验证语料（R1–R5 共 1,897 条，含降级后 Round 4 回归 427 条与全新未触碰 Round 5 盲测 427 条；外加 V4.5 全新零重叠 Round 6 盲测 681 条） | `wan9yu/pii-bench-zh`、`ai4privacy/pii-masking-200k`、`nvidia/Nemotron-PII`、`suolyer/webqa`、`FinGPT/fingpt-fiqa_qa`、arXiv.org、zh.wikipedia.org，以及 Round 6 新增 4 源 `gretelai/synthetic_pii_finance_multilingual`、`ai4privacy/pii-masking-400k`、`en.wikipedia.org`、`arXiv (cs.SE/q-fin/cs.CR)`（仅用于公开基准评测与错例披露） | 遵循各公开数据集原许可（CC-BY / Apache-2.0 / MIT / CC-BY-SA 等） | HuggingFace / arXiv / Wikipedia |

---

## 二、参考学术文献

以下论文启发了本项目的部分纯 CPU 算法设计，全部代码独立实现，未拷贝任何论文源码：

1. **Prϵϵmpt (NDSS 2026 / arXiv:2504.05147)**：启发 `backend/app/cloak/fpe.py` 的格式保持加密设计。采用纯 Python/HMAC-SHA256 6 轮类 FF1（FF1-Inspired）Feistel 网络（轻量变体，非 NIST 10 轮 AES-FF1），对手机号、银行卡、身份证和企业工单号做会话级双射加密与流式还原（P95 `<0.06 ms`）。
2. **DP3 (ACL 2026) & RootGuard: Dependency-Aware Privacy for Multi-turn LLM Agents (2026)**：启发 `backend/app/cloak/privacy_budget.py` 的跨会话暴露预算账本。用 SQLite WAL 零明文 3 位有效数字量化分桶 HMAC 计数（抗 ±0.01% 微扰；属工程量化暴露账本，非正式 $(\varepsilon,\delta)$-DP），达到阈值后自动切到 PAPILLON 符号模式（0 精确数值外发）。
3. **PAPILLON (NAACL 2025)**：启发 `backend/app/cloak/scaler/` 的粗量级符号委派机制（`tier_symbolic`）。本地预计算差额与比率，只发送体量档位和 `[[FIN_*]]` 占位符，返回后按本地缓存精确回填。
4. **Conformal LLM Routing (ACL 2025) & SCoRE (2026)**：启发 `backend/app/engine/conformal_calibrator.py` 的 Split Conformal Prediction 风险控制。用有限样本分位点 $\hat{q}_\alpha = \text{Quantile}_{(1-\alpha)(1+1/n)}$ 构造多分类预测集 $C_\alpha(x)$，弃权时路由到单调骨架仲裁。
5. **All-but-the-Top / Embedding Isotropy Centering (Mu & Viswanath)**：启发 `backend/app/engine/l2_semantic/` 的去中心白化原型边距（`whitened_margin_block` / `whitened_margin_cloak`），减少小模型句向量各向异性导致的误报。

**合规与数据安全说明**：
1. 本项目以 **MIT License** 开源（见根目录 `LICENSE`），未拷贝任何无明确许可证仓库的代码；
2. 仓库内全部仿真企业测试数据（`benchmarks/dataset_*.jsonl`）及企业零魔法词回归集（`benchmarks/dataset_ood_v40_zero_tuning.jsonl`）均为脱敏合成样本，不含真实企业商业机密或真实个人隐私；
3. 本地密钥（`.env`、`*.key`）、运行时数据库（`backend/data/*.db*`）、公网拉取缓存与内部脚手架均排除在交付 ZIP 之外，并由 `scripts/package_submission_zip.py` 校验 0 密钥、0 个人路径、0 非私网 IP 与 0 死链。

---

## 三、AI 工具辅助范围与真实性声明

1. **AI 工具辅助范围**：系统架构设计、隐私代数建模（类 FF1 Prϵϵmpt FPE、RootGuard 量化暴露账本、Split Conformal、两阶段误差界）、安全不变量定义与盲测方法由参赛者主导；编码重构、红队测试扩写、前端实现与文档排版过程中合理使用了 AI 编程助手。
2. **禁止未经核实的 AI 输出**：`README.md`、`docs/BENCHMARKS.md`、`docs/PrismGuard_V40_作品说明书.pdf` 与 `benchmarks/report_latest.json` 中披露的延迟、准确率、Presidio 实测、80 条企业零魔法词回归集、120 条光伏独立零调参盲测、71 项红队回归、1,897 条公网（含 Round 5 盲测）及 681 条 Round 6 零重叠公网 vs 阿里云 DeepSeek 实测，均来自本地自动化测试（后端 `pytest` 304/304 + 前端 Vitest 37/37 + Playwright E2E 24/24 + 独立验收 113/113）和评测脚本的真实运行输出，不将未经核实的 AI 生成内容当作实测结果。
3. **可核查留痕**：测试套件（`backend/tests/`、`frontend/src/__tests__/`）、逐样本配对预测（`paired_predictions_125.jsonl`、`paired_predictions_ood80.jsonl`、`paired_predictions_real_web_126.jsonl`、`thirdparty_predictions_r3_r4_r5.jsonl`、`paired_predictions_round6_681.jsonl`）、Round 6 原始盲集与汇总（`dataset_round6_fresh_web_blind.jsonl`、`round6_fresh_web_vs_ds_eval.json`）、HTTP 实测压测（`http_e2e_bench_latest.json`）、500 试次精度日志（`numeric_precision_500_trials.jsonl`）、Round 4/5 冻结盲测清单（`round4_blind_split_manifest.json`、`round5_blind_split_manifest.json`）、版本化发布清单（`release_manifest.json`）、零漂移校验脚本（`scripts/assert_zero_drift.py`）、隔离复跑脚本（`scripts/verify_clean_zip_repro.py`）与迭代记录（`EVOLUTION_LOG.md`）均保留在仓库中供复核。
4. **基线口径说明**：`Higress OSS Local-Rule Paradigm` 明确标为本地 Regex/AC 规则范式模拟，不是真实 Envoy Wasm 部署；`verify_clean_zip_repro.py` 为本机隔离临时目录解包复跑（产物写于包外以保证候选 ZIP SHA-256 一致），尚未包含外部第三方独立机器复测。

---

## 四、参赛者原创工程贡献

1. **检测与校准引擎（`backend/app/engine/`）**：
   - `normalizer.py`：7 类 Unicode NFKC/BiDi/Tags/同形字与 Markdown 反引号规整；
   - `smuggling_guard/`：规范化前置 + 5 层递归解包 + ROT13/Hex `\xNN`/空距数组 B64 + Pillow 验伪 + PNG `tEXt`/JPEG EXIF 隐写检测；
   - `public_entities.py`、`rule_packs.py`、`l1_scanner/`、`oss_detectors/`：SQLite WAL 运行时公开实体 Trie、声明式 YAML 行业规则包与 Overlay 热重载、段落级豁免、多行 YAML/JSON 配方聚合、单维教材与多维配方区分、语言无关开发代码防误杀、显式上下文对公/银行账号检测与线程安全 Presidio 门控；
   - `l2_semantic/`、`conformal_calibrator.py`、`decision/`：All-but-the-Top 白化原型边距、自适应 ONNX 长度微批拆分（混合长短窗 P95 降延最高 54.1% 且零决策漂移）、有限样本 Split Conformal 风险控制、跨轮分片拼接与单调骨架仲裁。
2. **隐私代数、加密密库与文档脱敏（`backend/app/cloak/`）**：
   - `fpe.py`、`privacy_budget.py`：类 FF1 Prϵϵmpt 6 轮 HMAC-SHA256 Feistel（覆盖 10–24 位非 Luhn 对公银行账号）与 RootGuard 零明文 3 位有效数字量化分桶 HMAC 跨会话预算账本；
   - `vault/`、`scaler/`：AES-256-GCM v2 AAD 密钥环、`BEGIN IMMEDIATE` 并发原子创建、总误差界 `0.005/k + 0.005`、财务成本拆分上下文单位继承（Pass 2f）、双端区间、多币种（含 `CNY/W` & `RMB/W`）、简写单位与负值 PAPILLON；
   - `sse_restorer/`、`file_gateway/`：Markdown 表格/LaTeX/JSON 与无单位财务分项（Pass 3b）数值还原、1 字符流保护、O(log K) `<2ms` 流式逆还原，以及行式 P&L Excel、公式白名单、Word `<w:delText>`、PDF `/Annots` 与混合图文拦截。
3. **多协议网关与多 Worker 强一致基础设施（`backend/app/infra/`、`runtime.py`、`proxy/`、`routes/`、`mcp_server.py`）**：
   - 统一 `SqliteWalStore` 与原子密钥加载基础设施，`GatewayRuntime` 显式 DI 组合根（`create_app(runtime_override=...)` 消除反向依赖），以及 `GovernanceGateway` + `EgressHandle` + 无状态 `ProtocolCodec` 代理层；
   - 实现多 Worker 策略 CAS 与 Fail-Closed `/readyz`、单次请求 `PolicySnapshot` 原子透传、同会话密库首次缩放系数原子认领与冲突重映射、文件全格式冲突重渲染、Responses 整轮窗口与 `zlib` 工具历史压缩、无表国际电话 FPE（1,000/1,000 往返）及运行时 OpenBLAS 线程控制；
   - 支持 SQLite WAL 跨 Worker 限流、OpenAI `/v1/responses`、Anthropic `thinking`/`redacted_thinking` 流式块管理、MCP SQLite WAL 多 Worker 会话（持久化协商版本，默认不返回 `restore_token`）、租户隔离 `/api/v1/restore`、`/api/console/stream` 鉴权与多轮 `history`、HTTP 413 限体、`/readyz` 探活及 8 项 V4.0 可观测接口。
4. **评测体系与 Web 控制台（`benchmarks/`、`frontend/src/`）**：
   - 构建 120 条光伏独立零调参盲测、80 条企业零魔法词多场景回归集、RootGuard 200 会话攻防实验、Mondrian Split Conformal α 曲线、Prϵϵmpt FPE 审计、全窗 Oracle 对比、500 试次误差界 JSONL 日志、4 线程长文并发压测、真实回环 TCP HTTP/1.1 压测（`http_e2e_bench_latest.json`）、1,897 条真实公网（含评测前冻结 SHA256 的全新未触碰 Round 5 盲测 n=427）+ 分层公网/OOD 纯 LLM 同集实测，以及 **681 条全新零重叠 Round 6 公网盲集 vs 阿里云 DeepSeek 1:1 Token/成本配对实测**；
   - 前端实现多轮控制台、红队靶场、SHA-256 哈希链验签、Shadow 看板与自研响应式 SVG 图表（Vitest 37/37 + Playwright 24/24）。
