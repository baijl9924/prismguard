# 开源组件许可声明与个人原创贡献界定（NOTICE）

依据「2026 浙商灵珠杯 · 高校 AI 应用创新挑战赛」《大赛参赛说明》第 06 节（AI 工具与第三方素材合规要求），现将本项目引用的全部第三方开源库、模型权重与设计参考，以及参赛者个人核心原创贡献逐项声明如下。

## 一、第三方开源软件与模型许可清单

| 组件 / 模型 | 用途 | 许可证 | 来源 |
| :--- | :--- | :--- | :--- |
| FastAPI / Starlette / Pydantic | 异步 HTTP 与 OpenAI 兼容网关接口 | MIT | Tiangolo / Pydantic |
| Uvicorn / HTTPX | ASGI 服务器与异步流式连接池 | BSD-3-Clause | Encode |
| pyahocorasick | L1 C 扩展微秒级 Aho-Corasick 多模式匹配 | BSD-3-Clause | Wojciech Muła |
| ONNX Runtime | L2 本地 CPU INT8 模型推理引擎 | MIT | Microsoft |
| HuggingFace Tokenizers | L2 Rust 加速中文 Fast Tokenizer | Apache-2.0 | Hugging Face |
| NumPy | L2 内存向量矩阵余弦点积检索 | BSD-3-Clause | NumPy |
| `BAAI/bge-small-zh-v1.5` (Xenova INT8 ONNX) | 本地 22.9MB 中文语义指纹向量模型 | MIT | BAAI / Xenova |
| React / Vite / Tailwind CSS / TypeScript | 前端控制台工程底座 | MIT | Meta / Evan You / Tailwind Labs |
| Apache ECharts | 实测评测数据可视化图表 | Apache-2.0 | Apache Software Foundation |
| Lucide Icons | 控制台线性图标集 | ISC | Lucide Contributors |
| `@fontsource/ibm-plex-sans` & `@fontsource/ibm-plex-mono` | 本地离线打包的工业级无衬线与等宽数字字体 | OFL-1.1 / MIT | IBM / Fontsource |
| Microsoft Presidio Analyzer (`presidio-analyzer==2.2.366`) & spaCy | 评测脚本真实开源 DLP 对照基线（仅开发/评测环境可选依赖，核心交付网关运行时不依赖） | MIT | Microsoft / Explosion AI |
| SSE Tail-Buffer 思路参考 | 借鉴 `zolderio/token-proxy` (Apache-2.0) 与 `larsderidder/context-lens` (MIT) 的跨 Chunk 缓冲设计思想（代码全量重写） | Apache-2.0 / MIT | GitHub Open Source |

> **合规核查声明**：本项目**未拷贝**任何无明确许可证仓库（如 `WangYihang/LLM-Redactor`）的源代码；全部测试数据均为人工构造的**仿真脱敏光伏制造企业样本**，不含任何真实企业机密或个人隐私；所有本地 API Key 均已排除在交付 ZIP 之外。

## 二、参赛者个人核心原创贡献

1. **双模式融合策略架构（`backend/app/engine/decision.py`）**：首创将 Strict 二分类（对齐标准入口阻断评测）与 Smart Cloak 三级处置（Pass / Cloak / Block）统一于同一套 `<100ms` 引擎，并从光伏制造物理非线性（Block）vs 有界比率免疫 vs 线性财务量纲（Cloak）推导出严格数学边界。
2. **L1+L2 敏感/公开双库边距检测与原子热更新（`l1_scanner.py`, `l2_semantic.py`, `kb_store.py`）**：设计基于 `bge-small-zh-v1.5` int8 ONNX 的敏感原型 vs 公开防误杀白名单双矩阵 Margin 算法与 `RLock` 零停机秒级热更新机制。
3. **会话级防差分保形缩放与多副本共享 Vault（`vault.py`, `scaler.py`）**：原创防简单整数倍随机因子生成器、200 次防差分探测香农熵量化验证、中文复合财务单位最长优先解析器、百分比/年份/物理规格缩放免疫机制，以及面向多副本部署的 SQLite WAL 共享会话持久化层。
4. **LLM 派生新数值的 SSE 流式滑动窗口逆运算还原器（`sse_restorer.py`）**：突破现有开源代理仅能还原固定占位符的局限，原创实现跨 Chunk 实体+复合单位状态机、LLM 新算派生值量纲逆运算、无单位公式运算数联动还原、亿元/万元等价还原、`<0.5%` 舍入误差锚点吸附、外部行业常量防误除守卫（`external_unscaled_warning`）以及跨 Chunk 代码块/URL 保护。
5. **生产容错代理、三栏实时透视控制台与多基线同集评测体系（`upstream.py`, `frontend/src/`, `benchmarks/`）**：完整自研上游故障退避重试与降级策略、三栏同步透视交互、还原点悬浮逆运算公式溯源、高拟真本地算术分片 Mock 上游，以及涵盖主集 125 条、红队 30 条、盲测 40 条、60K 临界长文与真实 Microsoft Presidio / 纯云端 LLM 同集对照的自动化评测基准。
