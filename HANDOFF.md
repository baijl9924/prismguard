# PrismGuard（棱镜护盾）V4.0 生产架构与运维交接手册

> **文档状态**：V4.0 研究级隐私代数与竞赛终版交接手册（覆盖类 FF1 Prϵϵmpt FPE、RootGuard 量化 HMAC 暴露预算自动升档 PAPILLON、All-but-the-Top 白化 BGE L2 + Split Conformal 有限样本风险控制、两阶段可证总误差界 `0.005/k + 0.005`、`GovernanceGateway` + 无状态 `ProtocolCodec` 多协议代理架构、`GatewayRuntime` 组合根 DI 与共享 SQLite WAL 基础设施、OpenAI `/v1/responses`、Anthropic Extended Thinking & `redacted_thinking`、多 Worker SQLite WAL MCP 会话/限流与零 `restore_token` 泄露、Office/PDF 深度隐藏层脱敏、真多轮控制台、红队攻防靶场、SHA-256 在线验签、223/223 后端 pytest、32/32 前端 Vitest 与 24/24 Playwright E2E）  
> **默认本地访问地址**：`http://127.0.0.1:8080`（生产部署替换为 `http://<your-server-ip>:8080` 或 HTTPS 反向代理域名）  
> **开源许可**：[MIT License](LICENSE)

---

## 1. 项目总览与 V4.0 核心变更验收

| 维度 | V4.0 实际架构与验收状态 | 佐证文件 |
| :--- | :--- | :--- |
| **V4.0 研究级隐私代数与加密密库** | **类 FF1 Prϵϵmpt FPE**（6 轮 HMAC-SHA256 双射，格式保真 `100%`、无损还原 `100%`、P95 `< 0.08 ms`；轻量纯 CPU 变体，非 10 轮 NIST AES-FF1）+ **RootGuard 量化 HMAC 暴露预算账本**（受 DP3/RootGuard 启发的 SQLite WAL 零明文 3 位有效数字相对分桶 HMAC，抗 ±0.01% 微扰，非正式 $(\varepsilon,\delta)$-DP；200 会话 `198/200` 自动升档 PAPILLON、精确外泄 `0 B`）+ **已知明文公开锚点自动升档 PAPILLON**（`public_anchor_escalated=True`，公开年报混输 `3/3` 自动升档且 `0 B` 精确外泄）+ **可证两阶段误差界** `0.005/k + 0.005`（500 次试次 `100%` 包络、`0.0` 违例）+ **AES-256-GCM v2 AAD 密钥环密库**（`BEGIN IMMEDIATE` 原子创建 + 并发防竞态）+ **结构感知 `StreamRestorer`**（Markdown 表格 / LaTeX / JSON / `CNY/W` & `RMB/W` / 1 字符流安全 / N=200 `<2 ms`） | `backend/app/cloak/fpe.py`、`backend/app/cloak/privacy_budget.py`、`backend/app/cloak/vault/`、`backend/app/cloak/scaler.py`、`backend/app/cloak/sse_restorer/` |
| **多会话 ONNX 池、Mondrian Split Conformal 与红队防绕过** | **多会话 ONNX Runtime 池 + 短脉冲 FIFO 合并 + 无锁 GIL 预筛**（4 线程 14K 长文并发与 60K 超长文全线 `<100 ms`、召回 `50/50`、0 丢弃）+ **All-but-the-Top 去中心白化 BGE L2** + **Mondrian 类别条件全链路 Split Conformal 风险控制**（n=216 校准语料，每类 72 条，LOO α=0.05 `98.15%`，Round 5 1,000 次 Bootstrap α=0.05 总覆盖 `91.80%` / CLOAK `96.33%`；精确分位与延迟直读 `release_manifest.json`）+ **规范化前置防偷渡**（`\u200b` 拆键、ROT13 PEM、反转密钥、`\xNN` Hex、空距/数组 B64、PNG `tEXt`/JPEG EXIF 隐写、跨 3 轮分片 ASCII/B64 拼接）+ **高密非财务文本防部分脱敏泄露门控** + **语言无关代码语法 & 国际标准防误杀**（零框架名硬编码，预算感知 Presidio 全线 `<66 ms`） | `backend/app/engine/conformal_calibrator.py`、`backend/app/engine/l2_semantic.py`、`backend/app/engine/public_entities.py`、`backend/app/engine/smuggling_guard/`、`backend/app/engine/l1_scanner.py`、`backend/app/engine/oss_detectors.py`、`backend/app/engine/decision.py` |
| **全协议网关（`GovernanceGateway` + `ProtocolCodec`）与办公文档** | 统一 **Deep Module 治理管线**（`GovernanceGateway` + 单次受控 `EgressHandle`/`EgressSession` + 无状态 `ProtocolCodec` 协议适配器，支持 `asyncio.shield` 审计落盘与跨协议 `X-PrismGuard-Privacy-Budget-Escalated` / `Conformal-Abstained` 响应头对齐）+ `GatewayRuntime` 显式 DI 组合根（`create_app(runtime_override=...)` 零反向依赖）+ 共享 `SqliteWalStore` / `load_or_create_secret_file` 基础设施与 SQLite WAL 跨 Worker 限流；支持 **OpenAI `POST /v1/responses`**（Codex CLI / Agents SDK，WAL `previous_response_id` 与流式透传还原）、**Anthropic `/v1/messages`** 原生 `thinking`/`redacted_thinking` 块与 `signature` 缓存、**MCP 2025-03-26** 多 Worker SQLite WAL 会话 + 默认不回传 `restore_token` + 租户隔离 `/api/v1/restore`、`/api/console/stream` 鉴权 + 通道隔离 + 多轮 `history` + `public_anchor_escalated` 透传、**Office/PDF 网关**行式 P&L Excel/公式白名单/Word `<w:delText>`/PDF `/Annots` 混合图文拦截、8 项 V4.0 可观测 API + `/readyz` 数据库探活 | `backend/app/runtime.py`、`backend/app/infra/`、`backend/app/proxy/gateway.py`、`backend/app/proxy/codecs.py`、`backend/app/routes/responses_proxy.py`、`backend/app/routes/anthropic_proxy.py`、`backend/app/routes/mcp_http.py`、`backend/app/routes/admin_api.py`、`backend/app/routes/console_api.py`、`backend/app/cloak/file_gateway/` |
| **商用级 V4.0 控制台与三端自动化测试** | 零 ECharts 响应式 SVG 图表（动态汇总 `1,897` 条公网与 Round 4/5 切换、独立光伏盲测卡、双厂商真实云端 Live Proof 富文本对比面板、4 线程长文并发与 ONNX 池容量卡片、已知明文公开锚点 PAPILLON 徽章）；真多轮透视控制台（含一键直达真实云端实录入口）；6 向量红队攻防靶场；SHA-256 哈希链一键验签 + Shadow 看板 + Conformal/RootGuard/FPE 控件；**后端 Ruff 静态门禁 + pytest 223/223 + 前端 Vitest 32/32 + Playwright E2E 24/24 全绿** | `frontend/src/`、`frontend/src/__tests__/`、`backend/tests/conftest.py`、`backend/tests/test_engineering_hardening.py`、`benchmarks/playwright_e2e_latest.json` |
| **盲测（光伏 120 + 公网 R5 427）+ 企业零魔法词回归（80）** | **独立光伏企业场景零调参盲测（n=120）**：Smart Cloak F1 **`95.93%`**（Recall `98.33%`、P95 `33.31 ms`，vs 正则 `78.43%`）；**1,897 条真实公网（Round 4 降级回归 F1 `98.65%`，全新未触碰 Round 5 盲测 n=427）**：Round 5 Smart/Strict 综合 F1 **`95.33%`**（敏感召回 **`95.33%`**：`wan9yu 100.0%`、`ai4privacy 89.0%`、`Nemotron 97.0%`；无害放行 **`88.98%`**：`webqa 100.0%`、`arXiv 100.0%`、`FinGPT 80.0%`、`zh.wikipedia 66.7%`，Smart `0` 误 403 / Strict `14` BLOCK）；分层公网 n=126 实测 PrismGuard Default F1 **`97.44%`** vs 纯云端 LLM **`95.65%`** vs 独立 Presidio **`78.20%`**；**80 条企业零魔法词回归集**（已诚实降级为多场景防误杀回归集）：Strict/Smart **`100.00%`**（0 误 403，vs 正则 `53.33%` / Higress 模拟 `56.67%` / Presidio `20.00%`）；**50 组静态 `[REDACTED]` 对比**：算术/格式保留 `0.0%/0.0%` vs 本方案 `100.0%/100.0%` | `benchmarks/dataset_pv_independent_blind.jsonl`、`benchmarks/dataset_ood_v40_zero_tuning.jsonl`、`benchmarks/round5_blind_split_manifest.json`、`benchmarks/report_latest.json`、`benchmarks/real_web_thirdparty_eval.json` |
| **超长文 Oracle、4 线程长文并发、内存瘦身与零漂移门禁** | 32K / 60K 超长文与 **4 线程 14K 长文 50 注点并发**（召回 `50/50 = 100%`、无害 `5/5`、全线 `<100 ms`、0 丢弃，最新实测直读 `benchmarks/release_manifest.json`）；单进程稳态推荐 1–8 并发（`16 线程` 为单进程极限突发压测），多进程 `PRISM_WORKERS=4` 自动切换 `1 Session/Worker` 且单进程 RSS 仅 **`~274 MB`**（独立单 Worker 仅 **`~346 MB`**）；全窗穷举 Oracle 对比 **`100%`** 召回保持率；500 次数值精度全量日志（`numeric_precision_500_trials.jsonl`，4 项自洽断言 `500/500`）；**单一冻结候选 ZIP 同 SHA256 隔离解包复跑**（`verify_clean_zip_repro.py` 归档于包外）+ 唯一版本化清单（`release_manifest.json`）+ 自动追踪最新代次的零漂移门禁（`assert_zero_drift.py`） | `benchmarks/numeric_precision_500_trials.jsonl`、`benchmarks/release_manifest.json`、`scripts/verify_clean_zip_repro.py`、`scripts/assert_zero_drift.py`、`Dockerfile`、`docker-compose.yml` |

---

## 2. V4.0 系统架构图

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
│  [3. 段落级 L1 & NER] 段落级豁免防投毒 + 多行 YAML/JSON 配方聚合 + 单维教材/开发零误杀  │
│                      + 运行时 SQLite WAL 公开实体 Trie + 语境感知 Presidio 门控        │
│  [4. 白化 L2 & 校准]  22.9 MB bge-small-zh int8 (All-but-the-Top 去中心白化) +         │
│                      Split Conformal Risk Control (q_hat(alpha), 预测集 C(x) 弃权路由) │
│  [5. 单调仲裁 & 跨轮] asyncio.to_thread 零真值骨架 + 单调锁 final = max(L0, Arbiter)   │
│                      + 分离 tools 元数据 + 跨轮抽取拼接用户 ASCII/Base64 分片          │
│                                                                                        │
│  三档运行模式（Shadow 影子审计 / Smart Cloak 智能保形 / Strict 严格阻断）：             │
│   ├── SHADOW ─▶ 全量检测落盘 shadow_would_action，/api/audit/shadow-summary 实时统计   │
│   ├── BLOCK  ─▶ 入口 HTTP 403（0 字节外发，SHA-256 哈希链审计 + /api/audit/verify 验签）│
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

## 3. 核心源码目录地图

```text
<repo-root>/
├── LICENSE                                     # MIT License (Copyright 2026 PrismGuard Contributors)
├── Dockerfile                                  # Multi-stage Node 22 + Python 3.12-slim 非 root 生产镜像 (支持 PRISM_WORKERS)
├── docker-compose.yml                          # 生产编排（read_only + cap_drop:ALL + 持久化 /app/backend/data 卷）
├── .github/workflows/ci.yml                    # GitHub Actions CI（Ruff 静态门禁 + Python pytest + 前端 Vitest & 构建）
├── .env.example                                # 完整生产环境变量模板（V4.0）
├── start.sh / start.ps1                        # Linux/macOS & Windows 一键启动
├── verify_all.sh / verify_all.ps1              # 评委一键 4 阶段离线全量验收（pytest + Vitest + OOD/V4.0 + 光伏盲测 SHA256 与云端 0 泄露核验）
├── README.md / HANDOFF.md / EVOLUTION_LOG.md / NOTICE.md
├── backend/
│   ├── pyproject.toml / requirements.lock      # 依赖声明 (version = 4.0.0，含 Ruff 配置) 与离线精确依赖锁
│   ├── app/
│   │   ├── main.py                             # FastAPI 应用工厂 create_app(runtime_override=...)（BodySizeLimit, lifespan, 路由装配, SPA 托管）
│   │   ├── runtime.py                          # 显式依赖注入组合根（GatewayConfig, GatewayRuntime, require_runtime, get_runtime）
│   │   ├── config.py / schemas.py              # SQLite WAL 持久化策略 (含 conformal_risk_alpha/budget/fpe) 与严格 Pydantic 契约
│   │   ├── mcp_server.py                       # MCP 2025-03-26 工具服务（默认不回传 restore_token，统一安全错误防预言机）
│   │   ├── infra/
│   │   │   ├── sqlite_wal.py                   # 统一 SQLite WAL 连接池、退避重试、权限加固与过期清理基础设施
│   │   │   └── atomic_secret.py                # 0o600 原子密钥文件创建/加载器（供 config 与 vault 共用）
│   │   ├── routes/
│   │   │   ├── __init__.py                     # PEP 562 延迟路由导出（彻底阻断独立入口导入循环）
│   │   │   ├── security.py                     # 单调门控、DNS 重绑定 403、SQLite WAL 多 Worker IPv6 /64 限流、LRU CIDR/Origin 缓存、通道隔离
│   │   │   ├── proxy_helpers/                  # media_guard（PNG/EXIF 隐写 & 扫描 PDF）、message_cloak、session_restore（共享租户命名空间）
│   │   │   ├── openai_proxy.py                 # 薄协议适配层：/v1/models, /v1/chat/completions, /v1/embeddings
│   │   │   ├── responses_proxy.py              # 薄协议适配层：V4.0 OpenAI /v1/responses (Codex CLI / Agents SDK + WAL previous_response_id)
│   │   │   ├── anthropic_proxy.py / anthropic_translate.py # 薄协议适配层：/v1/messages (+thinking/redacted_thinking/document)
│   │   │   ├── files_api.py                    # /api/v1/files/cloak, /api/v1/files/cloak-inline
│   │   │   ├── console_api.py                  # /api/console/stream (多轮 history + 鉴权), /api/v1/inspect, /cloak, /restore
│   │   │   ├── admin_api.py                    # /health, /readyz (SQLite 探活), /metrics, /api/policy/export|import, /api/audit/verify|shadow-summary, /api/public-entities, /api/privacy-budget/status, /api/conformal/calibration
│   │   │   └── mcp_http.py                     # /mcp GET/POST/DELETE (基于 SqliteWalStore 的多 Worker 会话表)
│   │   ├── engine/
│   │   │   ├── normalizer.py                   # 7 类 Unicode NFKC/BiDi/Tags/同形字 + 紧邻反引号规整
│   │   │   ├── public_entities.py              # SQLite WAL 线程安全运行时可增删公开实体 Trie
│   │   │   ├── conformal_calibrator.py         # V4.0 Mondrian 类条件全链路 Split Conformal 校准器 (n=216)
│   │   │   ├── kb_store.py                     # SQLite WAL 持久化知识库 + 原子版本号同步
│   │   │   ├── l1_scanner.py / oss_detectors.py# 段落级豁免、多行配方聚合、单维教科书区分、开发者零误杀、线程安全语境 Presidio 门控
│   │   │   ├── l2_semantic.py                  # 白化 BGE L2 ONNX + Split Conformal + 语言感知滑窗
│   │   │   ├── smuggling_guard/                # 规范化前置 5 层解包 + ROT13/Hex/PNG tEXt/JPEG EXIF 隐写
│   │   │   ├── skeleton_arbiter.py             # O(M log M) 零真值骨架 + 异步单调仲裁锁
│   │   │   └── decision.py                     # Shadow/Strict/Smart + 跨轮 ASCII/B64 拼接 + Conformal 弃权路由
│   │   ├── cloak/
│   │   │   ├── fpe.py                          # V4.0 类 FF1 Prϵϵmpt 6 轮 HMAC-SHA256 Feistel 格式保持加密
│   │   │   ├── privacy_budget.py               # V4.0 RootGuard 零明文量化分桶 HMAC SQLite WAL 跨会话预算账本
│   │   │   ├── vault/                          # scales (total_restoration_error_bound), session, crypto (AES-GCM v2), manager
│   │   │   ├── scaler.py                       # 保形缩放 + Prϵϵmpt FPE + RootGuard 自动 PAPILLON + 区间/多币种/负值
│   │   │   ├── sse_restorer/                   # patterns, surface, numeric (表格/LaTeX/JSON), stream, json_tool
│   │   │   └── file_gateway/                   # 行式 P&L Excel、公式白名单、Word <w:delText>、PDF /Annots 与混合图文检测
│   │   └── proxy/
│   │       ├── gateway.py                      # 深模块 GovernanceGateway + 受控单次 EgressHandle/EgressSession (asyncio.shield 审计落盘)
│   │       ├── codecs.py                       # 无状态协议适配器（OpenAIChatCodec / OpenAIResponsesCodec / AnthropicMessagesCodec）
│   │       ├── upstream/                       # protocol, mock_simulator, client (含公开 build_headers，零 ReadTimeout 重复计费重试)
│   │       └── audit.py                        # SQLite WAL 单调 Counter + SHA-256 哈希链 (含 upstream_mode)
│   └── tests/                                  # 223 项自动化 pytest（含 conftest.py 隔离 WAL/Adapter 夹具、test_engineering_hardening 与 test_v40_*）
├── frontend/
│   ├── src/                                    # 商用级 V4.0 工作台（真多轮 Console、红队靶场、哈希链验签、V4.0 算法实证卡）
│   ├── src/__tests__/                          # 5 套件 32 项 Vitest 契约与组件测试
│   └── dist/                                   # Vite 生产构建产物（BenchmarkPage 118.0 kB，零 ECharts）
├── models/bge-small-zh-v1.5-int8/              # 离线 int8 ONNX 模型 (22.90 MB, MIT)
├── benchmarks/                                 # 120 条光伏独立盲测 + 80 条企业零魔法词回归集 + 4 套回归集 + run_eval.py + run_thirdparty_web_eval.py + suites/{baselines,long_doc_audits,boundary_audits,security_audit,v40_audits}.py + report_latest.json + real_web_thirdparty_eval.json + cross_os_linux_repro.json + playwright_e2e_latest.json
├── docs/PrismGuard_V40_作品说明书.pdf           # V4.0 8 页 16:9 竞赛作品说明书 PDF
├── demo/PrismGuard_V40_Demo.mp4                # 1080p@30fps V4.0 实拍功能演示片（附字幕脚本）
├── scripts/                                    # sync_readme_metrics.py, generate_release_manifest.py, verify_clean_zip_repro.py, build_competition_pdf.py, package_submission_zip.py
```

---

## 4. 评测体系完整说明（三层独立口径：真实公网盲测 + 光伏场景盲测 + 企业零魔法词与内部回归）

### 4.1 独立光伏企业场景零调参盲测（n=120）与真实云端联调实录（Live Proof）
- **独立光伏企业场景零调参盲测**（`benchmarks/dataset_pv_independent_blind.jsonl`，SHA-256 `c03c46b8f9c33ccc97fb06e7b20962571905ee04ceb46fc4c058fda3b4e2d364`，在线接口 `GET /api/benchmark/pv-blind`）：与 R1–R5 严格零重叠，由 40 篇实时拉取的 arXiv 光伏论文 + 中文维基光伏词条与 80 条隔离外部大模型盲写的光伏工艺卡/MES 凭证/报价底价/双语 PII/公开问答构成，评测后零调参；实测 **PrismGuard Smart Cloak F1 = `95.93%`**（vs 关键字正则基线 `78.43%`，`+17.50 pp`）、**敏感召回 `98.33%`（59/60，工艺卡 15/15 = 100% BLOCK）**、**无害放行 `93.33%`（56/60，arXiv 20/20 + 维基 20/20 全放行）**、**P95 `33.31 ms`**，4 条误报与 1 条漏检全部披露于 `benchmarks/pv_independent_blind_eval.json`。
- **真实云端大模型脱敏计算与流式还原实录**（`benchmarks/live_llm_conformal_proof.json`，在线接口 `GET /api/benchmark/live-proof`）：通过 `scripts/capture_live_llm_proof.py` 真实直连 **`deepseek-v4.1-flash` + `kimi-k3.1-pro`** 双厂商云端大模型完成 **5 组**完整抓包（财务报价等比缩放算毛利、元/W+亿元多量纲敏感性、隆基绿能公开年报防反推自动切 PAPILLON 14/14 锚点回填、TOPCon 工艺卡 0.73ms / 0 B 硬拦、以及 Kimi 跨厂商未入库新客户 `奥斯陆极光能源有限公司` 30.00/22.50/1.50亿 → 无损还原 `24.0000亿 / 6.0000亿 / 20.00%`），全场景真实机密出网 `0 B`，并直出至前端富文本对比面板（零裸 `**`）、控制台首页一键直达入口、README、8 页 PDF 及官方演示片。
- **英文冷启动预热、并发诚实边界、内存瘦身与全环境依赖统一**：`backend/pyproject.toml`、`.github/workflows/ci.yml`（已全线升级至 Node 24 原生 `actions/checkout@v7` + `setup-python@v7` + `setup-node@v7` 且锁定 `tokenizers<1.0.0`）、`Dockerfile`、`start.sh`、`start.ps1` 统一锁定并启动自检 `presidio-analyzer` + `spacy` + `en_core_web_sm`（Python 3.11/3.12 全绿）；启动默认仅预热轻量英文 `spaCy tok2vec+ner`（首条英文由 `3,772.4 ms` 降至 `17.1 ms`，同时单 Worker RSS 由 `675.8 MB` 骤降至 **`345.8 MB`**）；`PRISM_WORKERS>=2` 自动按进程切换 `1 ONNX Session/Worker`，4 Worker 单进程 RSS 仅 **`274.2 MB`**（轻松适配 `docker-compose.yml` 的 `2 GB` 内存限额）；单进程稳态 1–8 并发与 4 并发 14K 长文全线 `<100 ms`，`16 线程` 明确标定为单进程超核极限突发压测，生产高并发推荐按核水平扩容 `PRISM_WORKERS=2~4`。

### 4.2 独立第三方真实公网数据五轮验证（1,897 条，Round 4 降级回归 + 全新未触碰 Round 5 盲测 n=427 + R5 Mondrian 共形）
数据来源：`benchmarks/real_web_thirdparty_eval.json`（可通过 `GET /api/benchmark/thirdparty` 在线查看；逐样本预测与全量错例见 `benchmarks/thirdparty_predictions_r3_r4_r5.jsonl`，Round 5 评测前冻结清单见 `benchmarks/round5_blind_split_manifest.json`）。

| 真实公网数据集（来源） | 指标 | Round 4 回归集<br>（n=427，Gen 12 复测） | **Round 5 全新未触碰盲测 Smart / Strict（n=427）** | Round 5 Presidio 插件 | Round 5 Builtin / 插件 P95 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`wan9yu/pii-bench-zh`**（中文 PII，600 条） | 敏感召回率 | `100.0%` (100/100) | **`100.0%`** (100/100) / **`100.0%`** | **`100.0%`** (100/100) | `5.80` / `7.75 ms` |
| **`ai4privacy/pii-masking-200k`**（英文 PII，400 条） | 英文 PII 召回 | `96.0%` (96/100) | **`89.0%`** (89/100) / **`89.0%`** | **`89.0%`** (89/100) | `15.40` / `18.52 ms` |
| **`nvidia/Nemotron-PII`**（英文企业 PII，400 条） | 英文 PII 召回 | `96.0%` (96/100) | **`97.0%`** (97/100) / **`97.0%`** | **`97.0%`** (97/100) | `33.60` / `55.12 ms` |
| **`suolyer/webqa`**（中文公开问答，200 条） | 无害直接放行 | `100.0%` (50/50) | **`100.0%`** (50/50) / **`100.0%`** | — | `2.74 ms` / — |
| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答，200 条） | 无害直接放行 | `100.0%` (50/50) | **`80.0%`** (40/50，Smart 0 误 403) / **`80.0%`** (Strict 10 BLOCK) | **`80.0%`** (40/50) | `7.84` / `8.72 ms` |
| **`zh.wikipedia.org`**（中文科技/企业词条，37 篇） | 公开百科放行 | `100.0%` (12/12) | **`66.7%`** (8/12，Smart 0 误 403) / **`66.7%`** (Strict 4 BLOCK) | — | `30.07 ms` / — |
| **`arXiv.org`** 光伏/钙钛矿/EUV 论文（60 篇） | 公开论文放行 | `100.0%` (15/15) | **`100.0%`** (15/15) / **`100.0%`** | **`100.0%`** (15/15) | `16.74` / `19.98 ms` |

- **Round 5 独立盲集汇总与 Mondrian 共形实测**：Smart/Strict 综合 F1 **`95.33%`**（敏感召回 **`95.33%`**、无害放行 **`88.98%`**，P95 `24.17 ms` / `24.19 ms`；**Smart Cloak 模式 0 误 403**，14 条软保形脱敏，**Strict 二分类模式对 10 条 FinGPT + 4 条中文维基公开样本给出 14 条 BLOCK**）；R5 独立 Mondrian 全链路共形（1,000 次 Bootstrap 95% CI，α=0.05）：总覆盖 **`91.80%`** `[88.8%, 94.2%]`、CLOAK 类覆盖 **`96.33%`**、PASS 类覆盖 `81.10%`、仲裁后最终 FN `4.67%`、P95 `23.92 ms`。
- **分层公网 n=126 同集实测纯云端 LLM 对照**（`benchmarks/paired_predictions_real_web_126.jsonl`）：**PrismGuard V4.0 Default** F1 **`97.44%`**（P95 `20.53 ms`, `$0.0002/1K`） vs **纯云端 LLM (`deepseek-v4.1-flash`)** F1 **`95.65%`**（P95 `5,505.1 ms`, `$0.0718/1K`） vs **独立 Presidio v2.2.366** F1 **`78.20%`**（P95 `40.52 ms`）。

### 4.3 V4.0 企业零魔法词回归集（n=80）与内部回归集说明
- **企业与开发者零魔法词回归集**（`benchmarks/dataset_ood_v40_zero_tuning.jsonl`，SHA256 `2660cc0256b3...`，逐样本配对存证于 `benchmarks/paired_predictions_ood80.jsonl`）：全部 40 条无害开发/公开企业/教材样本经运行时断言验证**零魔法豁免词**（该集因在 V4.0 开发周期中用于持续验证防误杀能力，已诚实降级为内部多场景回归集，且已清除特定框架白名单、改用语言无关代码语法与国际标准通用门控）；V4.0 达成 **Strict F1 `100.00%`（0 误报 / 0 漏检）/ Smart `100.00%`**（开发代码 20/20、公开名企与教材 20/20、中英商密与多行配方 20/20、红队绕过 20/20），远超正则（`53.33%`）、Higress 本地规则范式模拟（`56.67%`，明确标注非真实 Envoy 部署）与真实 Presidio v2.2.366（`20.00%`）；同集实测纯云端 LLM (`deepseek-v4.1-flash`) F1 `100.00%` 但 P95 高达 `5,937.6 ms`、成本 `$0.0872/1K` 且原始明文需外发第三方 API。
- **内部回归基线**：`dataset_sim_jinko.jsonl` (125)、`dataset_redteam_frozen.jsonl` (30)、`dataset_blind_generalization.jsonl` (40)、`dataset_cross_industry_frozen.jsonl` (48) 为 Gen 3–9 迭代回归集（主集已补齐真实 `presidio-analyzer==2.2.366` 实测），`report_latest.json` 已移除冗余重复字段。
- **跨 OS 与单一冻结候选 ZIP 同 SHA256 隔离复跑**：`benchmarks/run_eval.py` 中的 `http_ingress_latency_audit` 为进程内 ASGI `TestClient` 延迟；独立 4-vCPU Linux 真实 TCP 套接字 `POST /api/v1/inspect` P95 实测为 **`21.26 ms`**（V3.5.0 留存基线，详见 `benchmarks/cross_os_linux_repro.json`）；V4.0 单一冻结交付包通过 `scripts/verify_clean_zip_repro.py` 在**独立隔离临时目录**解包启动并复跑全量 `pytest` + OOD80 + Main125 验证（审计 JSON 写于包外以严守候选包与复跑包 100% 同文件数与同 SHA256），并由 `scripts/assert_zero_drift.py` 强制校验全仓零漂移。

---

## 5. 生产运维与开发命令速查

### 5.1 Docker / 容器化生产部署（推荐）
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

### 5.2 本地开发、全量测试与基准复现
```bash
# 1. 一键离线启动（Linux / macOS / Windows）
./start.sh   # 或 .\start.ps1

# 2. 后端 Ruff 静态门禁与全量 pytest（223/223 全绿）
ruff check --config backend/pyproject.toml backend/app
.venv/bin/python -m pytest -v backend/tests

# 3. 复跑 V4.0 全量基准、1,897 条公网实测（含全新未触碰 Round 5 与 R5 Mondrian 共形）、生成唯一清单、自动同步文档与生成 V4.0 PDF
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
PYTHONUTF8=1 .venv/bin/python benchmarks/run_thirdparty_web_eval.py
.venv/bin/python scripts/generate_release_manifest.py --pytest-passed 223 --sync-docs
.venv/bin/python scripts/sync_readme_metrics.py
.venv/bin/python scripts/build_competition_pdf.py --pytest-summary "223/223" --vitest-summary "32/32" --playwright-summary "24/24"

# 4. 前端类型检查、Vitest 32/32 契约测试与生产构建
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build

# 5. 构建单一冻结竞赛交付 ZIP、执行包外隔离目录同 SHA256 清洁复跑验证并运行自动化零漂移门禁
.venv/bin/python scripts/package_submission_zip.py
.venv/bin/python scripts/verify_clean_zip_repro.py --zip ../PrismGuard_LingzhuCup2026_Final.zip
.venv/bin/python scripts/assert_zero_drift.py
```

---

## 6. 诚实安全威胁模型与工程边界速查

1. **跨会话静态数值重复查询（V4.0 RootGuard 量化暴露账本已解决）**：启用 `cross_session_budget_limit=3` 后，同一静态金额（含 ±0.01% 微扰动，3 位有效数字相对分桶折叠）跨会话第 3 次起自动升档 PAPILLON（`198/200` 会话 0 精确数值字节出境），粉碎均值/极值统计恢复攻击。
2. **已知明文公开锚点塌缩（V4.0 `auto_intent` 自动升档 PAPILLON + 剩余隐式边界）**：混合公开年报/招股书历史披露锚点与未公开内部预测时自动升档 `tier_symbolic`（`public_anchor_escalated=True`，`3/3` 对抗通过，0 精确数值外泄）；对未带披露提示的隐式外部已知锚点，高敏账目仍建议显式切 `tier_symbolic` 或 `strict`。
3. **两阶段可证总误差界**：500 次随机因子试次严格满足 `abs_err_yi <= 0.005/k + 0.005`（包络率 `100.0%`，最大越界违例 `0.000000`）；零容忍账目切 PAPILLON 符号模式（`0.0000` 误差）。
4. **非回环管理鉴权与图像门控**：公网部署必配强随机 `PRISM_ADMIN_TOKEN` 与 32 字节 `PRISM_VAULT_KEY`，切勿开启 `PRISM_ALLOW_INSECURE_PUBLIC_ADMIN=true`；高保密租户将 `PRISM_MULTIMODAL_IMAGE_GUARD` 设为 `block`。
