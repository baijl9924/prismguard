# PrismGuard（棱镜护盾）V4.5 架构与运维交接手册

- **版本与验证基线**：V4.5（V4.0.0 契约兼容；**304/304** 后端 pytest、**37/37** 前端 Vitest、**24/24** Playwright E2E、**113/113** 独立 QA 验收矩阵、**3 轮独立对抗审计未闭环项 `21 → 10 → 0`**、全仓 **Ruff 含 `C901 <= 25` 0 忽略项 + 145 文件 Mypy 0 错误**）
- **默认本地地址**：`http://127.0.0.1:8080`（生产环境替换为 `http://<your-server-ip>:8080` 或 HTTPS 反向代理域名）
- **开源许可**：[MIT License](LICENSE)

---

## 1. 模块总览与验收状态

### 1.1 隐私代数与加密密库
- **类 FF1 Prϵϵmpt FPE**（`backend/app/cloak/fpe.py`）：6 轮 HMAC-SHA256 双射，轻量纯 CPU 实现（非 10 轮 NIST AES-FF1）；覆盖手机号、Luhn 银行卡、身份证、企业工单号及显式上下文 10–24 位非 Luhn 对公银行账号；格式保真 `100%`，还原 `100%`，P95 `< 0.08 ms`。
- **RootGuard 量化 HMAC 暴露预算账本**（`backend/app/cloak/privacy_budget.py`）：SQLite WAL 零明文 3 位有效数字相对分桶 HMAC（抗 ±0.01% 微扰；属量化暴露计数账本，非正式 $(\varepsilon,\delta)$-DP）。200 会话测试中 `198/200` 自动切到 PAPILLON，精确数值外发 `0 B`。
- **已知明文公开锚点检测与财务分项单位继承**（`backend/app/cloak/scaler/`）：公开年报与内部预测混输时自动切 `tier_symbolic`（`public_anchor_escalated=True`，`3/3` 用例通过，升档后不再外发精确原值）；`scaler/candidates.py` Pass 2f 识别财务成本拆分句中的裸分项数字并继承主单位同因子缩放（`<0.1` 项自适应保留 5–6 位小数），配合 `sse_restorer/numeric.py` Pass 3b 在两阶段误差界内还原。
- **两阶段误差上界与密库**（`backend/app/cloak/vault/`、`backend/app/cloak/sse_restorer/`）：总误差界 `0.005/k + 0.005`（500 试次 `100%` 包络，`0.0` 违例）；AES-256-GCM v2 AAD 密钥环密库（`BEGIN IMMEDIATE` 原子创建）；`StreamRestorer` 支持 Markdown 表格、LaTeX、JSON、`CNY/W` & `RMB/W`、无单位财务分项和 1 字符流切分，N=200 `< 2 ms`。

### 1.2 检测引擎与 Conformal 校准
- **多会话 ONNX 池、自适应长度微批与预筛**（`backend/app/engine/l2_semantic/`）：按核数配置多会话池、短脉冲 FIFO 合并、无锁预筛与 `partition_adaptive_length_batches` 自适应微批拆分（混合长度 `[12,16,20,150]` P95 降延 `54.1%`：`52.07ms → 23.89ms`，均匀批次未见退化，120/120 光伏盲测决策一致）。4 线程 14K 长文并发与 60K 长文都在 `<100 ms` 内，50 次注点测试均检出，0 丢弃。
- **白化 L2 与 Mondrian Split Conformal**（`backend/app/engine/conformal_calibrator.py`）：All-but-the-Top 去中心白化 BGE L2 + 类别条件全链路 Split Conformal（校准集 n=216，每类 72 条；LOO α=0.05 覆盖 `98.15%`，Round 5 1,000 次 Bootstrap α=0.05 总覆盖 `91.80%` / CLOAK `96.33%`；具体数值以 `benchmarks/release_manifest.json` 为准）。
- **防偷渡、显式上下文银行账号与防误杀**（`backend/app/engine/smuggling_guard/`、`l1_scanner/`、`oss_detectors/`、`public_entities.py`、`rule_packs.py`、`decision/`）：规范化前置，覆盖 `\u200b` 拆键、ROT13 PEM、反转密钥、`\xNN` Hex、空距/数组 Base64、PNG `tEXt`/JPEG EXIF 隐写、跨 3 轮分片拼接与声明式 YAML 行业规则包；`oss_detectors/secrets.py` Step 4A 支持显式上下文对公/银行账号检测（排除 `ORDER_ID`/`INVOICE_ID` 与裸时间戳）；含高密非财务文本防部分脱敏门控、语言无关代码语法与国际标准识别，以及预算感知 Presidio 门控（`<66 ms`）。

### 1.3 代理网关、基础设施与文档脱敏
- **深模块代理管线**（`backend/app/proxy/gateway.py`、`codecs.py`）：`GovernanceGateway` 统一处理入站检测、隐身和审计，`EgressHandle`/`EgressSession` 负责流式还原与 `asyncio.shield` 审计落盘，三个无状态 `ProtocolCodec` 适配 OpenAI Chat、OpenAI `/v1/responses` 和 Anthropic `/v1/messages`，跨协议透出 `X-PrismGuard-Privacy-Budget-Escalated` 与 `X-PrismGuard-Conformal-Abstained`。
- **组合根与共享持久层**（`backend/app/runtime.py`、`backend/app/infra/`、`backend/app/routes/security.py`）：`GatewayRuntime` 显式依赖注入（`create_app(runtime_override=...)`，无反向导入）；统一 `SqliteWalStore` 与 `load_or_create_secret_file`；支持 SQLite WAL 跨 Worker 限流。
- **协议与办公文档**（`backend/app/routes/`、`backend/app/cloak/file_gateway/`）：支持 OpenAI `/v1/responses`（WAL `previous_response_id` 整轮窗口截断 + `zlib` 工具历史压缩，仅 `404/405/501` 降级 Chat，完整透传 `tools[].strict` / `tool_choice` / `text.format`）、Anthropic `thinking`/`redacted_thinking`/`signature` 缓存、MCP 2025-03-26 多 Worker WAL 会话（持久化协商版本并在 `MCP-Protocol-Version` 回显，默认不返回 `restore_token`）、租户隔离 `/api/v1/restore`、`/api/console/stream` 鉴权与多轮 `history`；Office/PDF 网关支持行式 P&L Excel、公式白名单、Word `<w:delText>`/图表、DOCX/PPTX 跨 Run 偏移保留样式、并发冲突全格式重渲染、Excel 批注和 PDF `/Annots`/`/AcroForm`/混合图文拦截；提供 8 项 V4.0 可观测接口和 `/readyz` 数据库探活（策略库故障严格 Fail-Closed 返回 `HTTP 503`）。
- **V4.3–V4.5 多 Worker 强一致与运行态加固**：策略更新统一采用版本条件 CAS（`WHERE id = 1 AND version = ?`）与 `policy_digest` 摘要校验，单次请求原子捕获 `PolicySnapshot` 并回传 `X-PrismGuard-Policy-Version/Digest` 与 `protection_receipt`；同会话多 Worker 并发脱敏采用确定性假名派生 + 首次缩放系数原子认领 + `BEGIN IMMEDIATE` 冲突重映射；`fpe.py` 国际电话无表双射 10 类 × 100 密钥 `1,000/1,000` 往返 0 失败；`app/__init__.py` 运行时 `ctypes` OpenBLAS 线程限制与 `L2SemanticEngine.get_pool_telemetry()` 真实 `dropped_requests` 计数；流式还原支持等值多精度、跨单位与全角金额精确回填。

### 1.4 Web 控制台与自动化测试
- **控制台**（`frontend/src/`）：双域光学棱镜布局（浅色 `#FFFFFF / #F1F5F9` 双域镜像、中轴实时流向桥卡、底置对话栏 + 4 快捷场景 + 常驻示例菜单、顶栏 3 主标签 + 独立「评测报告」入口）与自研响应式 SVG 图表（零 ECharts 依赖），包含 `1,897` 条公网 Round 4/5 切换、光伏独立盲测卡、双厂商云端 Live Proof 对比面板、4 线程长文并发卡、6 向量红队逐层追踪、SHA-256 哈希链验签、Shadow 看板与统一规则词库目录。
- **自动化验证**：全仓 Ruff（含 `C901 <= 25` 0 忽略项）0 违规 + 145 文件 Mypy 0 错误 + 后端 pytest **304/304** + 前端 Vitest **37/37** + Playwright E2E **24/24** + 独立 QA 验收矩阵 **113/113**（隔离夹具见 `backend/tests/conftest.py`，V4.2–V4.5 专项测试见 `test_v42_adaptive_and_context.py`、`test_v43_production_hardening.py`、`test_v44_multiworker_and_protocol.py`、`test_v45_final_hardening.py`）。

### 1.5 评测与交付门禁
- **盲测与回归摘要**：
  - 独立光伏盲测（n=120，SHA-256 冻结）：Smart Cloak F1 `99.17%`（Recall `100.00%`，Benign PASS `98.33%`，3-Class `97.50%`，P95 `28.28 ms`，正则基线 `78.43%`）；
  - 1,897 条公网语料（R1–R5）：Round 4 回归 F1 `98.65%`；未触碰 Round 5 盲测（n=427）Smart/Strict F1 `95.33%`（敏感召回 `95.33%`，无害放行 `88.98%`，Smart 0 误 403 / Strict 14 BLOCK：10 条 FinGPT + 4 条中文维基）；分层公网 n=126 PrismGuard Default F1 `97.44%` vs 纯云端 LLM `95.65%` vs 独立 Presidio `78.20%`；
  - **V4.5 Round 6 全新零重叠公网盲测（n=681，11 源，与历史 2,277 条 0 重叠）vs 阿里云 `deepseek-v4.1-flash-1214`（关闭思考）**：PrismGuard V4.5 总召回 **`95.00%`**（475/500，反超 DeepSeek `94.60%`；Gretel 财务多语 PII `90.0%` vs `81.0%`）、良性误 403 = **`0/181`**、综合 F1 `93.14%`（A 组 `94.91%` / B 组 `90.51%`；DeepSeek `97.23%`；正则 `50.60%`）、P50/P95 **`13.46 / 32.55 ms`**（快 **`23.7×`** vs DeepSeek `538.48 / 770.19 ms`）、云端 Token **`0` vs `172,295`**（降本 **`99.56%`**，`¥0.0023` vs `¥0.5240/1K`，含缓存 `¥0.3194/1K` 仍便宜 `139×`）；存证见 `benchmarks/dataset_round6_fresh_web_blind.jsonl`、`benchmarks/paired_predictions_round6_681.jsonl`、`benchmarks/round6_fresh_web_vs_ds_eval.json`；
  - **单 Worker 真实回环 TCP HTTP/1.1 分离压测（`benchmarks/http_e2e_bench_latest.json`）**：短文本 `/inspect` 4T `130.8 QPS`（P95 `36.87 ms`），中长光伏 `/inspect` 4T `95.6 QPS`（P95 `63.43 ms`），`/v1/chat/completions` 全放行 4T `78.4 QPS`（P95 `83.81 ms`），全脱敏+还原 4T `31.1 QPS`（P95 `167.45 ms`）；
  - 80 条企业零魔法词回归集（已降级为内部多场景回归集）：Strict/Smart `100.00%`（0 误 403，正则 `53.33%`，Higress 模拟 `56.67%`，Presidio `20.00%`）；
  - 50 组静态 `[REDACTED]` 对比：算术/格式保留 `0.0%/0.0%` vs 本方案 `100.0%/100.0%`。
- **并发、负载口径与发布门禁**：
  - **短文本常规吞吐 vs 中长文本并发区分**：`concurrency_stress`（1T `237.2 QPS / P95 11.98ms`、4T `443.7 QPS / P95 24.07ms`、16T 突发 `424.0 QPS / P95 79.96ms`）使用主集 125 条短文本（均长 **47.2 字**，27–70 字）经进程内 Python 引擎多线程直调；光伏盲测集均长 **434.9 字**（48–1,499 字，为主集 9.2 倍），在单进程 Uvicorn + 多客户端 HTTP 高并发下 L2 ONNX 语义计算会成为主要瓶颈（如 8 并发 P95 可超 100 ms），中长文高并发场景按 `PRISM_WORKERS=2~4` 多进程扩容（单进程 RSS 约 `274 MB`，独立单 Worker 约 `346 MB`）；
  - 32K/60K 长文单并发与 4 线程 14K 长文预筛并发（50 注点召回 `50/50`，无害 `5/5`，`<100 ms`，指标见 `benchmarks/release_manifest.json` 与 `docs/BENCHMARKS.md`）；
  - 全窗穷举 Oracle 召回保持率 `100%`，500 试次精度日志见 `benchmarks/numeric_precision_500_trials.jsonl`；
  - 交付封版与校核脚本：`scripts/package_submission_zip.py`、`scripts/verify_clean_zip_repro.py`、`scripts/assert_zero_drift.py`。

---

## 2. 系统架构图

```text
员工 / Cursor / Codex CLI / Claude Code / OpenAI & Anthropic SDK / 办公文档 (.pdf/.pptx/.xlsx/.docx/.csv/.json)
        │  OpenAI /v1/chat/completions, /v1/responses (Codex CLI), /v1/embeddings
        │  Anthropic /v1/messages (+thinking/redacted_thinking/document)
        │  MCP 2025-03-26 /mcp (SQLite WAL 多 Worker + stdio) | File Cloak /api/v1/files/cloak
        ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│             PrismGuard Gateway V4.0 (FastAPI + GovernanceGateway & ProtocolCodec)      │
│                                                                                        │
│  [0. 边界安全层]      单调严格度门控 / BodySizeLimit 413 / DNS 重绑定 403 / SQLite WAL  │
│                      多 Worker IPv6 /64 限流 + Console/Proxy 隔离 + 96-bit HMAC 命名空间│
│  [1. 规范化前置]      normalizer.py 7类 NFKC/BiDi/Tags/同形字 + 紧邻反引号规整         │
│  [2. L0 & 5层偷渡]    PEM/DSN/JWT/sk-live/sk-or-v1/SG./Bearer + ROT13/\xNN/空距数组B64 │
│                      + Pillow 验伪 + PNG tEXt/iTXt & JPEG EXIF 元数据隐写深扫          │
│  [3. 段落级 L1 & NER] 段落级豁免防投毒 + 多行 YAML/JSON 配方聚合 + 单维教材/开发防误杀  │
│                      + 运行时 SQLite WAL 公开实体 Trie + 语境感知 Presidio 门控        │
│  [4. 白化 L2 & 校准]  22.9 MB bge-small-zh int8 (All-but-the-Top 去中心白化) +         │
│                      Split Conformal Risk Control (q_hat(alpha), 预测集 C(x) 弃权路由) │
│  [5. 单调仲裁 & 跨轮] asyncio.to_thread 零真值骨架 + 单调锁 final = max(L0, Arbiter)   │
│                      + 分离 tools 元数据 + 跨轮抽取拼接用户 ASCII/Base64 分片          │
│                                                                                        │
│  三档运行模式（Shadow 影子审计 / Smart Cloak 智能保形 / Strict 严格阻断）：             │
│   ├── SHADOW ─▶ 全量检测落盘 shadow_would_action，/api/audit/shadow-summary 实时统计   │
│   ├── BLOCK  ─▶ 入口 HTTP 403（拦截不外发，SHA-256 哈希链审计 + /api/audit/verify 验签）│
│   ├── PASS   ─▶ 公开科普、开发代码/SQL/UUID、公开名企、arXiv 论文等直接透传            │
│   └── CLOAK  ─▶ V4.0 隐私代数引擎（AES-256-GCM v2 AAD + BEGIN IMMEDIATE 原子密库）：   │
│                 • Prϵϵmpt FPE (类 FF1 6轮 HMAC-SHA256 Feistel): 手机/卡号/身份证/工单号双射   │
│                 • RootGuard Budget (量化分桶 HMAC 账本): 跨会话满 3 次自动升档 PAPILLON  │
│                 • 4位高精度缩放 / 同量级 / PAPILLON（含区间/多币种/简写/负值）         │
│                                      │                                                 │
│                                      ▼ (SSE Token Stream & tool_calls / tool_use JSON) │
│                 [StreamRestorer & JsonToolCallRestorer V4.0 (<2ms O(log K))]           │
│                  • Markdown 表格 + LaTeX 公式 + 跨单位吸附 + 孤立代理对 & 1字符流安全   │
│                  • 每条派生 RestoreTrace 附严格两阶段误差上界 error_bound = 0.005/k+0.005│
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. 核心源码目录

```text
<repo-root>/
├── LICENSE                                     # MIT License (Copyright 2026 PrismGuard Contributors)
├── Dockerfile                                  # Multi-stage Node 22 + Python 3.12-slim 非 root 生产镜像 (支持 PRISM_WORKERS)
├── docker-compose.yml                          # 生产编排（read_only + cap_drop:ALL + 持久化 /app/backend/data 卷）
├── .github/workflows/ci.yml                    # GitHub Actions CI（Ruff 静态门禁 + Python pytest + 前端 Vitest & 构建）
├── .env.example                                # 生产环境变量模板（V4.0）
├── start.sh / start.ps1                        # Linux/macOS & Windows 一键启动
├── verify_all.sh / verify_all.ps1              # 4 阶段离线验收脚本（pytest + Vitest + OOD/V4.0 + 光伏盲测 SHA256 与云端出域报文核验）
├── README.md / HANDOFF.md / EVOLUTION_LOG.md / NOTICE.md
├── backend/
│   ├── pyproject.toml / requirements.lock      # 依赖声明 (version = 4.0.0，含 Ruff 配置) 与离线依赖锁
│   ├── app/
│   │   ├── main.py                             # FastAPI 应用工厂 create_app(runtime_override=...)（BodySizeLimit, lifespan, 路由装配, SPA 托管）
│   │   ├── runtime.py                          # 显式依赖注入组合根（GatewayConfig, GatewayRuntime, require_runtime, get_runtime）
│   │   ├── config.py / schemas.py              # SQLite WAL 持久化策略 (含 conformal_risk_alpha/budget/fpe) 与 Pydantic 契约
│   │   ├── mcp_catalog.py / mcp_server.py      # MCP 2025-03-26 工具目录与服务（默认不回传 restore_token，统一安全错误防预言机）
│   │   ├── infra/
│   │   │   ├── sqlite_wal.py                   # 统一 SQLite WAL 连接、退避重试、权限加固与过期清理
│   │   │   └── atomic_secret.py                # 0o600 原子密钥文件创建/加载器（供 config 与 vault 共用）
│   │   ├── routes/
│   │   │   ├── __init__.py                     # PEP 562 延迟路由导出（避免独立入口触发循环导入）
│   │   │   ├── security.py                     # 单调门控、DNS 重绑定 403、SQLite WAL 多 Worker IPv6 /64 限流、LRU CIDR/Origin 缓存、通道隔离
│   │   │   ├── proxy_helpers/                  # media_guard（PNG/EXIF 隐写 & 扫描 PDF）、message_cloak、session_restore（共享租户命名空间）
│   │   │   ├── openai_proxy.py                 # 薄协议适配层：/v1/models, /v1/chat/completions, /v1/embeddings
│   │   │   ├── responses_proxy.py / responses_helpers.py # V4.0 OpenAI /v1/responses (Codex CLI / Agents SDK + WAL previous_response_id)
│   │   │   ├── anthropic_proxy.py / anthropic_translate.py # 薄协议适配层：/v1/messages (+thinking/redacted_thinking/document)
│   │   │   ├── files_api.py                    # /api/v1/files/cloak, /api/v1/files/cloak-inline
│   │   │   ├── console_api.py                  # /api/console/stream (多轮 history + 鉴权), /api/v1/inspect, /cloak, /restore
│   │   │   ├── admin_api.py                    # /health, /readyz (SQLite 探活), /metrics, /api/policy/export|import, /api/audit/verify|shadow-summary, /api/public-entities, /api/privacy-budget/status, /api/conformal/calibration
│   │   │   └── mcp_http.py                     # /mcp GET/POST/DELETE (基于 SqliteWalStore 的多 Worker 会话表)
│   │   ├── engine/
│   │   │   ├── normalizer.py                   # 7 类 Unicode NFKC/BiDi/Tags/同形字 + 紧邻反引号规整
│   │   │   ├── public_entities.py              # SQLite WAL 线程安全运行时可增删公开实体 Trie
│   │   │   ├── rule_packs.py / packs/          # 声明式 YAML 行业规则包加载器与 Overlay 热重载（pv_semiconductor.yaml）
│   │   │   ├── conformal_calibrator.py         # V4.0 Mondrian 类条件全链路 Split Conformal 校准器 (n=216)
│   │   │   ├── kb_store.py                     # SQLite WAL 持久化知识库 + 原子版本号同步
│   │   │   ├── l1_scanner/                     # patterns, text_ops, scanner：段落级豁免、多行配方聚合、单维教科书区分
│   │   │   ├── oss_detectors/                  # code_guard, en_ner, secrets (含显式上下文对公银行账号), zero_shot, engine
│   │   │   ├── l2_semantic/                    # segments, prefilter, engine：白化 BGE L2 ONNX + V4.2 自适应微批拆分 + 语言感知滑窗
│   │   │   ├── smuggling_guard/                # 规范化前置 5 层解包 + ROT13/Hex/PNG tEXt/JPEG EXIF 隐写
│   │   │   ├── skeleton_arbiter.py             # O(M log M) 零真值骨架 + 异步单调仲裁锁
│   │   │   └── decision/                       # signals, stitcher, fusion, engine：Shadow/Strict/Smart + 跨轮拼接 + Conformal 弃权路由
│   │   ├── cloak/
│   │   │   ├── fpe.py                          # 类 FF1 Prϵϵmpt 6 轮 HMAC-SHA256 Feistel（含 10–24 位非 Luhn 对公银行账号）
│   │   │   ├── privacy_budget.py               # RootGuard 零明文量化分桶 HMAC SQLite WAL 跨会话预算账本
│   │   │   ├── vault/                          # scales (total_restoration_error_bound), session, crypto (AES-GCM v2), manager
│   │   │   ├── scaler/                         # units, candidates (含 Pass 2f 财务分项单位继承), papillon, core
│   │   │   ├── sse_restorer/                   # patterns, surface, numeric (表格/LaTeX/JSON/Pass 3b 裸分项还原), stream, json_tool
│   │   │   └── file_gateway/                   # 行式 P&L Excel、公式白名单、Word <w:delText>、PDF /Annots 与混合图文检测
│   │   └── proxy/
│   │       ├── gateway.py                      # GovernanceGateway + 受控单次 EgressHandle/EgressSession (asyncio.shield 审计落盘)
│   │       ├── codecs.py                       # 无状态协议适配器（OpenAIChatCodec / OpenAIResponsesCodec / AnthropicMessagesCodec）
│   │       ├── upstream/                       # protocol, mock_simulator, client (含公开 build_headers，零 ReadTimeout 重复计费重试)
│   │       └── audit.py                        # SQLite WAL 单调 Counter + SHA-256 哈希链 (含 upstream_mode)
│   └── tests/                                  # 304 项自动化 pytest（含 conftest.py 隔离夹具、test_engineering_hardening 与 test_v42_adaptive_and_context）
├── frontend/
│   ├── src/                                    # 双域光学棱镜控制台（多轮 Console、红队逐层追踪、哈希链验签、评测报告）
│   ├── src/__tests__/                          # 5 套件 37 项 Vitest 契约与组件测试
│   └── dist/                                   # Vite 生产构建产物（BenchmarkPage 120.2 kB，零 ECharts）
├── models/bge-small-zh-v1.5-int8/              # 离线 int8 ONNX 模型 (22.90 MB, MIT)
├── benchmarks/                                 # 120 条光伏盲测 + 681 条 Round 6 零重叠公网盲集及 DeepSeek 配对预测 + 80 条零魔法词回归集 + http_e2e_bench_latest.json + report_latest.json + real_web_thirdparty_eval.json + release_manifest.json
├── docs/PrismGuard_V40_作品说明书.pdf           # V4.5（V4.0 契约兼容）8 页 16:9 竞赛作品说明书 PDF
├── docs/BENCHMARKS.md                          # 全量评测报表、Round 6 vs DeepSeek 账本与测试负载口径
├── docs/assets/                                # 控制台截图 + 2x Retina Round 6 对比图 & 演进延迟曲线图
├── demo/PrismGuard_V40_Demo.mp4                # 1080p@30fps V4.0 实拍功能演示片（附字幕脚本）
├── scripts/                                    # sync_readme_metrics.py, generate_release_manifest.py, verify_clean_zip_repro.py, build_competition_pdf.py, package_submission_zip.py
```

---

## 4. 评测体系与数据划分

### 4.1 独立光伏场景零调参盲测（n=120）与真实云端抓包（Live Proof）
- **光伏独立盲测**（`benchmarks/dataset_pv_independent_blind.jsonl`，SHA-256 `4b31eefefe9c0c3421e87d8fba75d45220c111502d37b10771c6808359016286`，接口 `GET /api/benchmark/pv-blind`）：与 R1–R5 无重叠，包含 40 篇实时抓取的 arXiv 光伏论文和中文维基光伏词条，以及 80 条隔离外部模型盲写的光伏工艺卡、MES 凭证、报价底价、双语 PII 和公开问答。评测后未调参，实测 PrismGuard Smart Cloak F1 **`99.17%`**（关键字正则基线 `78.43%`，高 `+20.74 pp`）、敏感召回 **`100.00%`**（60/60，工艺卡 15/15 = 100% BLOCK）、无害放行 **`98.33%`**（59/60，arXiv 20/20 + 维基 20/20）、三分类准确率 **`97.50%`**（117/120）、P95 **`28.28 ms`**。全部 3 条误差案例（`FP=1, FN=0, 3CLASS_ACTION_SHIFT=2`）记录在 `benchmarks/pv_independent_blind_eval.json`；引入 V4.2 自适应 ONNX 微批拆分后 120/120 样本零决策漂移。
- **真实云端联调抓包**（`benchmarks/live_llm_conformal_proof.json`，接口 `GET /api/benchmark/live-proof`）：由 `scripts/capture_live_llm_proof.py` 直连 `deepseek-v4.1-flash` 和 `kimi-k3.1-pro` 完成 5 组抓包——财务报价算毛利、元/W+亿元多量纲敏感性、隆基绿能公开年报防反推切 PAPILLON（14/14 锚点回填）、TOPCon 工艺卡 0.73ms 入口拦截，以及 Kimi 跨厂商未入库客户 `奥斯陆极光能源有限公司`（30.00/22.50/1.50亿 还原为 `24.0000亿 / 6.0000亿 / 20.00%`）。所测 5 组出域报文中均未出现真实客户名与原始金额。
- **启动预热、内存与 CI 环境**：`backend/pyproject.toml`、`.github/workflows/ci.yml`（Node 24 `actions/*@v7`，锁定 `tokenizers<1.0.0`）、`Dockerfile`、`start.sh`、`start.ps1` 均包含 `presidio-analyzer`、`spacy`、`en_core_web_sm` 及导入自检。启动默认仅预热轻量英文 `spaCy tok2vec+ner`，首条英文延迟从 `3,772.4 ms` 降到 `17.1 ms`，单 Worker RSS 从 `675.8 MB` 降到 `345.8 MB`；`PRISM_WORKERS>=2` 自动切 `1 ONNX Session/Worker`，4 Worker 单进程 RSS 约 `274.2 MB`。并发能力按负载区分：短文本主集（均长 47 字）单进程引擎多线程 1–4 线程 P95 `<35 ms`，16 线程属于超核突发压测；中长文（均长 ~435 字）高并发 HTTP 压测瓶颈在 L2 语义计算，生产按 `PRISM_WORKERS=2~4` 多进程扩容。

### 4.2 独立第三方真实公网五轮验证（1,897 条）
数据源：`benchmarks/real_web_thirdparty_eval.json`（接口 `GET /api/benchmark/thirdparty`），逐样本预测见 `benchmarks/thirdparty_predictions_r3_r4_r5.jsonl`，Round 5 冻结清单见 `benchmarks/round5_blind_split_manifest.json`。

| 真实公网数据集（来源） | 指标 | Round 4 回归集<br>（n=427，Gen 12 复测） | **Round 5 未触碰盲测 Smart / Strict（n=427）** | Round 5 Presidio 插件 | Round 5 Builtin / 插件 P95 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`wan9yu/pii-bench-zh`**（中文 PII，600 条） | 敏感召回率 | `100.0%` (100/100) | **`100.0%`** (100/100) / **`100.0%`** | **`100.0%`** (100/100) | `5.80` / `7.75 ms` |
| **`ai4privacy/pii-masking-200k`**（英文 PII，400 条） | 英文 PII 召回 | `96.0%` (96/100) | **`89.0%`** (89/100) / **`89.0%`** | **`89.0%`** (89/100) | `15.40` / `18.52 ms` |
| **`nvidia/Nemotron-PII`**（英文企业 PII，400 条） | 英文 PII 召回 | `96.0%` (96/100) | **`97.0%`** (97/100) / **`97.0%`** | **`97.0%`** (97/100) | `33.60` / `55.12 ms` |
| **`suolyer/webqa`**（中文公开问答，200 条） | 无害直接放行 | `100.0%` (50/50) | **`100.0%`** (50/50) / **`100.0%`** | — | `2.74 ms` / — |
| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答，200 条） | 无害直接放行 | `100.0%` (50/50) | **`80.0%`** (40/50，Smart 0 误 403) / **`80.0%`** (Strict 10 BLOCK) | **`80.0%`** (40/50) | `7.84` / `8.72 ms` |
| **`zh.wikipedia.org`**（中文科技/企业词条，37 篇） | 公开百科放行 | `100.0%` (12/12) | **`66.7%`** (8/12，Smart 0 误 403) / **`66.7%`** (Strict 4 BLOCK) | — | `30.07 ms` / — |
| **`arXiv.org`** 光伏/钙钛矿/EUV 论文（60 篇） | 公开论文放行 | `100.0%` (15/15) | **`100.0%`** (15/15) / **`100.0%`** | **`100.0%`** (15/15) | `16.74` / `19.98 ms` |

- **Round 5 汇总与 Mondrian 共形**：Smart/Strict 综合 F1 均为 **`95.33%`**（敏感召回 `95.33%`，无害放行 `88.98%`，P95 `24.17 ms` / `24.19 ms`）。Smart Cloak 模式 0 误 403（14 条软脱敏）；Strict 二分类模式对 10 条 FinGPT + 4 条中文维基样本给出 14 条 BLOCK。R5 Mondrian 全链路共形（1,000 次 Bootstrap 95% CI，α=0.05）：总覆盖 **`91.80%`** `[88.8%, 94.2%]`，CLOAK 类覆盖 `96.33%`，PASS 类覆盖 `81.10%`，仲裁后最终 FN `4.67%`，P95 `23.92 ms`。
- **分层公网 n=126 纯云端 LLM 对照**（`benchmarks/paired_predictions_real_web_126.jsonl`）：PrismGuard V4.0 Default F1 **`97.44%`**（P95 `20.53 ms`，`$0.0002/1K`），纯云端 LLM（`deepseek-v4.1-flash`）F1 `95.65%`（P95 `5,505.1 ms`，`$0.0718/1K`），独立 Presidio v2.2.366 F1 `78.20%`（P95 `40.52 ms`）。

### 4.3 企业零魔法词回归集（n=80）与内部回归集
- **80 条企业零魔法词回归集**（`benchmarks/dataset_ood_v40_zero_tuning.jsonl`，SHA-256 `2660cc0256b3...`，逐样本存证 `benchmarks/paired_predictions_ood80.jsonl`）：40 条无害开发、公开企业和教材样本经断言验证不含豁免提示词。因该集在 V4.0 开发周期中参与了防误杀验证，已归为内部多场景回归集（已移除特定框架白名单，改用语言无关代码语法与国际标准门控）。实测 Strict F1 `100.00%`（0 误报 / 0 漏检）、Smart `100.00%`（正则 `53.33%`，Higress 本地规则模拟 `56.67%`，Presidio v2.2.366 `20.00%`；纯云端 LLM F1 `100.00%`，但 P95 `5,937.6 ms`、成本 `$0.0872/1K` 且原文需发往第三方）。
- **内部回归集**：`dataset_sim_jinko.jsonl` (125)、`dataset_redteam_frozen.jsonl` (30)、`dataset_blind_generalization.jsonl` (40)、`dataset_cross_industry_frozen.jsonl` (48) 均为 Gen 3–9 迭代回归集。
- **跨 OS 与冻结 ZIP 隔离复跑**：`http_ingress_latency_audit` 为进程内 ASGI `TestClient` 延迟；独立 4-vCPU Linux 真实 TCP 套接字 `POST /api/v1/inspect` P95 留存基线为 **`21.26 ms`**（V3.5.0，见 `benchmarks/cross_os_linux_repro.json`）。候选交付 ZIP 通过 `scripts/verify_clean_zip_repro.py` 在隔离临时目录解包复跑，审计 JSON 写于包外以保证 SHA-256 一致，并由 `scripts/assert_zero_drift.py` 校验跨文档口径。

---

## 5. 运维与开发命令

### 5.1 Docker / Docker Compose 部署
```bash
cp .env.example .env
# 在 .env 中设置 PRISM_ADMIN_TOKEN、PRISM_VAULT_KEY 与可选 PRISM_WORKERS=2
docker compose up -d --build

# 探活、SQLite 就绪检查、SHA-256 哈希链校验与 Prometheus 指标
curl -fsS http://127.0.0.1:8080/api/v1/health
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/api/audit/verify
curl -fsS http://127.0.0.1:8080/metrics | head -n 20
```

### 5.2 本地开发、测试与发布流程
```bash
# 1. 一键离线启动（Linux / macOS / Windows）
./start.sh   # 或 .\start.ps1

# 2. 后端 Ruff 静态门禁（含 C901 <= 25 零忽略项）、Mypy（145 文件）与全量 pytest（304/304 全绿）
ruff check --config backend/pyproject.toml backend/app
mypy --config-file backend/pyproject.toml backend/app
.venv/bin/python -m pytest -v backend/tests

# 3. 复跑全量基准、1,897 条公网实测（含全新未触碰 Round 5 与 R5 Mondrian 共形）、生成唯一清单、自动同步文档与生成 8 页 PDF
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
PYTHONUTF8=1 .venv/bin/python benchmarks/run_thirdparty_web_eval.py
.venv/bin/python scripts/generate_release_manifest.py --pytest-passed 304 --vitest-passed 37 --vitest-total 37 --sync-docs
.venv/bin/python scripts/sync_readme_metrics.py
.venv/bin/python scripts/build_competition_pdf.py --pytest-summary "304/304" --vitest-summary "37/37" --playwright-summary "24/24"

# 4. 前端类型检查、Vitest 37/37 契约测试与生产构建
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build

# 5. 构建单一冻结竞赛交付 ZIP、执行包外隔离目录同 SHA256 清洁复跑验证并运行自动化零漂移门禁
.venv/bin/python scripts/package_submission_zip.py
.venv/bin/python scripts/verify_clean_zip_repro.py --zip ../PrismGuard_LingzhuCup2026_Final.zip
.venv/bin/python scripts/assert_zero_drift.py
```

---

## 6. 安全边界与运维注意项

1. **跨会话静态数值重复查询**：开启 `cross_session_budget_limit=3` 后，同一静态金额（含 ±0.01% 微扰，按 3 位有效数字相对分桶折叠）在第 3 次跨会话暴露时自动切到 PAPILLON（`198/200` 会话 0 精确数值外发），阻断均值/极值统计恢复。
2. **已知明文公开锚点**：混合公开年报/招股书披露锚点与内部预测时，`auto_intent` 会自动切 `tier_symbolic`（`public_anchor_escalated=True`，`3/3` 通过，0 精确数值外发）。对未带披露线索的隐式外部已知锚点，高敏账目仍建议显式设为 `tier_symbolic` 或 `strict`。
3. **两阶段量化误差界**：500 次随机因子试次均满足 `abs_err_yi <= 0.005/k + 0.005`（500/500 落入上界，最大越界 `0.000000`）。对要求精确回填无舍入误差的账目，请使用 PAPILLON 符号模式（按本地缓存回填，避免浮点缩放舍入）。
4. **公网鉴权与图像门控**：公网部署必须配置强随机 `PRISM_ADMIN_TOKEN` 与 32 字节 `PRISM_VAULT_KEY`，不要开启 `PRISM_ALLOW_INSECURE_PUBLIC_ADMIN=true`；高保密租户将 `PRISM_MULTIMODAL_IMAGE_GUARD` 设为 `block`。
