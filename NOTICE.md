# 开源组件许可声明、AI 辅助披露与个人原创贡献界定（NOTICE）

依据「2026 浙商灵珠杯 · 高校 AI 应用创新挑战赛」《大赛参赛说明》第 06 节（信息真实、独立创作、AI 工具与第三方素材合规要求），现将本项目 **PrismGuard（棱镜护盾）V3.4** 引用的全部第三方开源库、模型权重、公开评测语料与设计参考，以及 AI 工具辅助范围与参赛者个人核心原创贡献逐项声明如下。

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
| **`cryptography`** | **V3.4 SessionVault SQLite 静态落盘 AES-256-GCM 认证加密（CWE-312 修复）** | **Apache-2.0 / BSD-3-Clause** | **PyCA (`pyca/cryptography`)** |
| **`defusedxml`** | **V3.4 Office OOXML（`.xlsx`/`.docx`）防 XML 实体膨胀安全解析** | **PSF-2.0** | **Christian Heimes (`tiran/defusedxml`)** |
| python-multipart | FastAPI 文档附件上传流式解析（配合 64KB 分块有界防 OOM 守卫） | Apache-2.0 | Kludex |
| `BAAI/bge-small-zh-v1.5` (Xenova INT8 ONNX) | 本地 22.9 MB 中文语义指纹向量模型 | MIT | BAAI / Xenova |
| React / Vite / Tailwind CSS / TypeScript | 前端控制台工程底座 | MIT | Meta / Evan You / Tailwind Labs |
| Apache ECharts | 实测评测数据可视化图表（`echarts/core` 按需摇树） | Apache-2.0 | Apache Software Foundation |
| Lucide Icons | 控制台线性图标集 | ISC | Lucide Contributors |
| `@fontsource/ibm-plex-sans` & `@fontsource/ibm-plex-mono` | 本地离线打包的无衬线与等宽数字字体 | OFL-1.1 / MIT | IBM / Fontsource |

### 1.2 开发、测试与评测对照依赖（核心网关运行时不强制依赖）

| 组件 / 语料 | 用途 | 许可证 | 来源 |
| :--- | :--- | :--- | :--- |
| `pytest` / `pytest-asyncio` | 98 项后端单元测试、协议集成与对抗安全回归测试 | MIT / Apache-2.0 | pytest-dev |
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
2. **禁止未经核实的 AI 输出**：`README.md`、`docs/PrismGuard_V34_作品说明书.pdf` 与 `benchmarks/report_latest.json` 中披露的每一项延迟、准确率、安全回归与第三方公网评测数字，均由本地自动化测试（`pytest` 98/98）与评测脚本（`benchmarks/run_eval.py`）真实运行生成并可一键复现，**绝不将未经核实的 AI 生成内容当作实测结果**。
3. **过程留痕可核查**：完整测试套件（`backend/tests/`）、逐样本配对预测（`benchmarks/paired_predictions_125.jsonl`）、第三方公网验证留痕（`benchmarks/real_web_thirdparty_eval.json`）及跨代迭代记录（`EVOLUTION_LOG.md`）均随包保留以备复核。

---

## 三、参赛者个人核心原创贡献

1. **双模式分层检测与原型导向长文扫描引擎（`backend/app/engine/`）**：将 Strict 二分类（对齐命题入口阻断评测）与 Smart Cloak 三级处置（Pass / Cloak / Block）统一于纯 CPU `<100ms` 引擎；构建 L0 校验和/高熵硬锁 + 递归编码/密文防偷渡（`smuggling_guard.py`）+ 段落局部防误杀 L1 AC 扫描器（`l1_scanner.py`）+ 基于 `bge-small-zh-v1.5` int8 ONNX 的敏感/公开双库 Margin 与原型导向 BM25 长文预筛（`l2_semantic.py`）+ SQLite WAL 多进程同步持久化词库（`kb_store.py`）+ 单调防降级骨架仲裁（`skeleton_arbiter.py`）。
2. **静态加密会话 Vault 与意图自适应保形/PAPILLON 符号委派（`backend/app/cloak/vault.py`, `scaler.py`）**：设计基于 AES-256-GCM 静态加密的多进程共享 SQLite WAL Vault；按物理非线性（Block）/ 有界比率（免疫）/ 线性财务（Cloak）推导脱敏数学边界，实现 `wide_anonymous`、`same_magnitude`（同量级台阶守护）与语义角色感知的 `tier_symbolic`（零精确金额出境），并在文档中诚实量化跨会话差分攻击与单锚点已知明文威胁模型。
3. **LLM 派生数值 SSE 流式滑动窗口逆运算还原器（`backend/app/cloak/sse_restorer.py`）**：实现跨 Chunk 假名/复合单位尾缓冲、无单位公式运算数联动还原、动态百分比前向舍入精度传播吸附、宏观行业常量与逗号子句级防误除守卫、JSON/数据代码块安全还原与孤立反引号容错。
4. **全协议模块化网关与零依赖安全文档脱敏（`backend/app/routes/`, `proxy/`, `mcp_server.py`, `file_gateway.py`）**：原生兼容 OpenAI `/v1/chat/completions`（含 `tools`/`tool_calls`/真实 `usage`）、Anthropic `/v1/messages`（含 `tools`/`tool_use`/`tool_result`）、MCP 2025-03-26（Streamable HTTP + OS-FD1 隔离 `stdio`）与多格式办公文档脱敏（`.csv/.xlsx/.docx/.json/.txt/.md`，防 Zip Bomb / `defusedxml` / 批量 O(1) 缩放 / 公式字面量与多行表头覆盖），并内置多轮对话指纹自动会话绑定、非回环 Fail-Closed 鉴权、零明文 CLOAK 审计与 Prometheus `/metrics`。
5. **透明多维度评测体系与模块化浅色工作台（`benchmarks/`, `frontend/src/`）**：除自建多基线回归与 29 项安全对抗审计外，独立引入 7 个第三方真实公网数据源（1,043 条语料）并如实公开英文 PII 召回与中文维基误报等真实边界；前端按组件化架构重构，支持完整 Markdown 表格/代码块渲染、三栏实时透视与第三方真实公网评测看板。
