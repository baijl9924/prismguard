# 开源组件许可声明、AI 辅助披露与个人原创贡献界定（NOTICE）

依据「2026 浙商灵珠杯 · 高校 AI 应用创新挑战赛」《大赛参赛说明》第 06 节（信息真实、独立创作、AI 工具与第三方素材合规要求），现将本项目 **PrismGuard（棱镜护盾）V3.5** 引用的全部第三方开源库、模型权重、公开评测语料与设计参考，以及 AI 工具辅助范围与参赛者个人核心原创贡献逐项声明如下。

---

## 一、第三方开源软件、模型与公开语料许可清单

### 1.1 运行时核心开源依赖与模型

| 组件 / 模型 | 用途 | 许可证 | 来源 |
| :--- | :--- | :--- | :--- |
| FastAPI / Starlette / Pydantic | 异步 HTTP、OpenAI/Anthropic/MCP 全协议网关与 Schema 校验 | MIT | Tiangolo / Encode / Pydantic |
| Uvicorn / HTTPX | ASGI 服务器与异步流式连接池 | BSD-3-Clause | Encode |
| pyahocorasick | L1 C 扩展微秒级 Aho-Corasick 多模式匹配 | BSD-3-Clause | Wojciech Muła |
| ONNX Runtime | L2 本地 CPU INT8 模型推理引擎 | MIT | Microsoft |
| HuggingFace Tokenizers | L2 Rust 加速中文 Fast Tokenizer | Apache-2.0 | Hugging Face |
| NumPy | L2 内存向量矩阵余弦点积检索 | BSD-3-Clause | NumPy |
| **`cryptography`** | **SessionVault SQLite 静态落盘 AES-256-GCM v2 AAD 认证加密与密钥环轮换（CWE-312 修复）** | **Apache-2.0 / BSD-3-Clause** | **PyCA (`pyca/cryptography`)** |
| **`defusedxml`** | **Office OOXML（`.xlsx`/`.docx`/`.pptx`）防 XML 实体膨胀安全解析** | **PSF-2.0** | **Christian Heimes (`tiran/defusedxml`)** |
| **`pypdf`** | **V3.5 未加密 `.pdf` 文本提取与 `/Encrypt` 混淆加密检测（配合 stdlib `zlib` 兜底）** | **BSD-3-Clause** | **py-pdf (`py-pdf/pypdf`)** |
| **`Pillow`** | **V3.5 多模态图像与 Data URI 完整解码验伪及尾附载荷防护（防伪造 `GIF89a`/PNG）** | **MIT-CMU / HPND** | **Jeffrey A. Clark & Contributors (`python-pillow/Pillow`)** |
| python-multipart | FastAPI 文档附件上传流式解析（配合 64KB 分块有界防 OOM 守卫） | Apache-2.0 | Kludex |
| `BAAI/bge-small-zh-v1.5` (Xenova INT8 ONNX) | 本地 22.9 MB 中文语义指纹向量模型（V3.5 小写化 0% `[UNK]`） | MIT | BAAI / Xenova |
| React / Vite / Tailwind CSS / TypeScript | 前端控制台工程底座（V3.5 自研零依赖响应式 SVG 柱状图，已移除 Apache ECharts） | MIT | Meta / Evan You / Tailwind Labs |
| Lucide Icons | 控制台线性图标集 | ISC | Lucide Contributors |
| `@fontsource/ibm-plex-sans` & `@fontsource/ibm-plex-mono` | 本地离线打包的无衬线与等宽数字字体（V3.5 仅打包 `.woff2`） | OFL-1.1 / MIT | IBM / Fontsource |

### 1.2 开发、测试与评测对照依赖（核心网关运行时不强制依赖）

| 组件 / 语料 | 用途 | 许可证 | 来源 |
| :--- | :--- | :--- | :--- |
| `pytest` / `pytest-asyncio` | 133 项后端单元测试、全协议集成与 V3.5 红队对抗安全回归测试（含 V3.5 密级触发词脱敏、跨币种公式与缩写假名流式还原验证） | MIT / Apache-2.0 | pytest-dev |
| **`Vitest` / `@testing-library/react` / `@testing-library/jest-dom` / `jsdom`** | **V3.5 前端 4 套件 18 项自动化单元与防漂移 JSON 契约测试** | **MIT** | **Vitest & Testing Library Contributors** |
| **`psutil`** | **评测脚本 CPU/内存 RSS 采集与硬件环境元数据记录** | **BSD-3-Clause** | **Giampaolo Rodola (`giampaolo/psutil`)** |
| Microsoft Presidio Analyzer (`presidio-analyzer==2.2.366`) & spaCy | 评测脚本真实开源 DLP 对照基线与可选 NER 插件 | MIT | Microsoft / Explosion AI |
| SSE Tail-Buffer 思路参考 | 借鉴 `zolderio/token-proxy` (Apache-2.0) 与 `larsderidder/context-lens` (MIT) 的跨 Chunk 缓冲设计思想（代码全量重写） | Apache-2.0 / MIT | GitHub Open Source |
| 第三方公网验证语料（1,043 条） | `wan9yu/pii-bench-zh`、`ai4privacy/pii-masking-200k`、`nvidia/Nemotron-PII`、`suolyer/webqa`、`FinGPT/fingpt-fiqa_qa`、arXiv.org、zh.wikipedia.org（仅用于公开基准评测与误差透明披露，不随包二次分发原始数据集） | 遵循各公开数据集原许可（CC-BY / Apache-2.0 / MIT 等） | HuggingFace / arXiv / Wikipedia |

> **合规与数据安全核查声明**：
> 1. 本项目以 **MIT License** 开源（见根目录 `LICENSE`），**未拷贝**任何无明确许可证仓库的源代码；
> 2. 仓库内全部仿真企业测试数据（`benchmarks/dataset_*.jsonl`）均为人工构造的**脱敏仿真样本**，不含任何真实企业商业机密或真实个人隐私；
> 3. 所有本地密钥（`.env`、`*.key`）、运行时数据库（`backend/data/*.db*`）与内部开发脚手架均严格排除在交付 ZIP 之外。

---

## 二、AI 工具辅助范围披露与真实性承诺（对齐大赛说明第 06 节）

1. **AI 工具辅助范围**：本项目在个人主导架构设计、安全不变量定义、数学建模与评测方案的前提下，合理使用了 AI 编程助手进行部分模块代码重构（如 `main.py` 拆分为 `backend/app/routes/*`、前端页面组件拆解）、测试用例扩写、文档校对以及宣传片配音字幕合成。
2. **禁止未经核实的 AI 输出**：`README.md`、`docs/PrismGuard_V35_作品说明书.pdf` 与 `benchmarks/report_latest.json` 中披露的每一项延迟、准确率、安全回归与第三方公网评测数字，均由本地自动化测试（后端 `pytest` 133/133 + 前端 Vitest 18/18）与评测脚本（`benchmarks/run_eval.py`）真实运行生成并可一键复现，**绝不将未经核实的 AI 生成内容当作实测结果**。
3. **过程留痕可核查**：完整测试套件（`backend/tests/`）、逐样本配对预测（`benchmarks/paired_predictions_125.jsonl`）、第三方公网验证留痕（`benchmarks/real_web_thirdparty_eval.json`）及跨代迭代记录（`EVOLUTION_LOG.md`）均随包保留以备复核。

---

## 三、参赛者个人核心原创贡献

1. **全链路规范化、公开实体解耦与原型导向长文检测引擎（`backend/app/engine/`）**：将 Strict 二分类、Smart Cloak 三级处置与 **V3.5 Shadow 影子审计模式**统一于纯 CPU `<100ms` 引擎；构建 L0 校验和/高熵硬锁（CJK ASCII 边界修复）+ 5 层递归防偷渡守卫（`smuggling_guard.py`，覆盖 Base32/Base85/Gzip/JSON `\uXXXX`/HTML 实体/36 诱饵优先抽样/Pillow 完整验伪/PDF `/En#63rypt` 混淆检测）+ 全量 Unicode NFKC/BiDi/Tags/同形字规范化（`normalizer.py`）+ 离线公开实体 Aho-Corasick Trie（`public_entities.py`，0.08ms 压降 OOD 误报）+ 小写化 0% `[UNK]` 的 `bge-small-zh-v1.5` int8 ONNX 与扣除公开惩罚的 BM25 Top-11 长文预筛（`l2_semantic.py`）+ `asyncio.to_thread` 异步单调骨架仲裁（`skeleton_arbiter.py`）+ 跨轮 LRU 缓存与跨块分片快检（`decision.py`）。
2. **AES-256-GCM v2 AAD 加密密库、4 位高精度因子与角色感知 PAPILLON（`backend/app/cloak/vault.py`, `scaler.py`）**：设计绑定 `session_id` AAD、支持 `PRISM_VAULT_KEYS_JSON` 密钥环平滑轮换与 `scrypt` 派生的加密 SQLite WAL Vault；升级 4 位小数高精度因子池（`wide_anonymous` >15,600 / `same_magnitude` 2,602）、CGNAT 假 IP 与 30,000+ 动态 CSPRNG 假名；实现跨逗号/跨主体防护与跨单位配对的角色感知 PAPILLON，支持飞书/钉钉口语数值单位（`42个亿`），并在文档中诚实量化跨会话差分攻击与单锚点已知明文威胁模型。
3. **O(log K) 毫秒级 SSE 与工具调用 JSON 流式逆还原器（`backend/app/cloak/sse_restorer.py`）**：基于有界派生表 + `bisect` 检索消除大表冻死隐患（N=200/pct=15 耗时 `<1 ms`）；实现 Pass 1–4 单遍区间保护、URL 精准还原、内联代码非赋值公式还原、未闭合围栏自动熔断及原生兼容 `ensure_ascii=True` `\uXXXX` 的 `JsonToolCallRestorer`。
4. **全协议单调安全网关、多租户隔离、防篡改审计与多格式文档脱敏（`backend/app/routes/`, `proxy/`, `mcp_server.py`, `file_gateway.py`）**：实施单调严格度门控（客户端 Header 禁降级）、HMAC 多租户会话隔离与 `restore_token` 一次性签发、可信反代 `PRISM_TRUSTED_PROXIES` XFF 防伪造、`PRISM_CLIENT_KEYS` 与非回环 MCP 401 鉴权；覆盖 OpenAI `/v1/chat/completions`（含 `tools`/`response_format.json_schema` 入检）& `/v1/embeddings`、Anthropic `/v1/messages`（含 `document` FlateDecode PDF 块与 `thinking`/`cache_control` 透传）、MCP 2025-03-26（严格 404 TTL 会话与全路径段沙箱）及多格式文档脱敏（`.pdf/.pptx/.xlsx/.docx/.csv/.json/.txt/.md`，覆盖大小写无关 `Sheet1.xml`、省略 `<row r>`、UTF-16/32 BOM、迭代栈 JSON 与零映射 Fail-Closed 403）；审计库升级持久化单调 Counter 表与 SHA-256 防篡改哈希链（支持检索与 CSV/JSON 导出）。
5. **透明双口径评测体系与去 ECharts 轻量化前端工作台（`benchmarks/`, `frontend/src/`）**：除自建多基线回归与 V3.5 全量安全对抗审计外，独立引入 7 个第三方真实公网数据源（1,043 条语料）并如实公开短板；前端彻底移除 ECharts 改用零依赖响应式 SVG 柱状图（`BenchmarkPage` 降至 `71.8 kB`，瘦身 87.1%），补齐全局 401 Admin Token 登录弹窗、Shadow 三档切换、视频 V3.5 口径对账提示条、URL Hash 路由与 4 套件 18 项 Vitest 自动化契约测试。
