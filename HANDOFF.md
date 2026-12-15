# PrismGuard（棱镜护盾）V4.0 生产架构与运维交接手册

> **文档状态**：V4.0 研究级隐私代数与竞赛终版交接手册（覆盖 Prϵϵmpt FF1-Feistel FPE、RootGuard 跨会话隐私预算自动升档 PAPILLON、All-but-the-Top 白化 BGE L2 + Split Conformal 有限样本风险控制、两阶段可证总误差界 `0.005/k + 0.005`、OpenAI `/v1/responses`、Anthropic Extended Thinking & `redacted_thinking`、多 Worker SQLite WAL MCP 会话与零 `restore_token` 泄露、Office/PDF 深度隐藏层脱敏、真多轮控制台、红队攻防靶场、SHA-256 在线验签、190/190 后端 pytest、28/28 前端 Vitest 与 20/20 Playwright E2E）  
> **默认本地访问地址**：`http://127.0.0.1:8080`（生产部署替换为 `http://<your-server-ip>:8080` 或 HTTPS 反向代理域名）  
> **开源许可**：[MIT License](LICENSE)

---

## 1. 项目总览与 V4.0 核心变更验收

| 维度 | V4.0 实际架构与验收状态 | 佐证文件 |
| :--- | :--- | :--- |
| **V4.0 研究级隐私代数与加密密库** | **Prϵϵmpt FF1-Feistel FPE**（6 轮 HMAC-SHA256 双射，格式保真 `100%`、无损还原 `100%`、P95 `0.046 ms`）+ **RootGuard 跨会话隐私预算账本**（SQLite WAL 零明文 HMAC，200 会话中 `198/200` 自动升档 PAPILLON、后续精确外泄 `0 B`）+ **可证两阶段误差界** `0.005/k + 0.005`（500 次试次 `100%` 包络、`0.0` 违例）+ **AES-256-GCM v2 AAD 密钥环密库**（`BEGIN IMMEDIATE` 原子创建 + 并发防竞态）+ **结构感知 `StreamRestorer`**（Markdown 表格 / LaTeX / JSON / 1 字符流安全 / N=200 `<2 ms`） | `backend/app/cloak/fpe.py`、`backend/app/cloak/privacy_budget.py`、`backend/app/cloak/vault/`、`backend/app/cloak/scaler.py`、`backend/app/cloak/sse_restorer/` |
| **白化语义、Split Conformal 与红队防绕过** | **All-but-the-Top 去中心白化 BGE L2** + **Split Conformal 有限样本风险控制**（n=105 LOO 覆盖 α=0.05 `96.19%` / α=0.01 `99.05%`，弃权自动路由单调骨架仲裁）+ **规范化前置防偷渡**（`\u200b` 拆键、ROT13 PEM、`\xNN` Hex、空距/数组 B64、PNG `tEXt`/JPEG EXIF 隐写、跨 3 轮分片 ASCII/B64 拼接）+ **开发者/名企零误杀**（SQL/UUID/localhost 0 误 403、运行时公开实体白名单 CRUD、单维教科书 vs 多维配方区分、语境感知 Presidio 门控） | `backend/app/engine/conformal_calibrator.py`、`backend/app/engine/l2_semantic.py`、`backend/app/engine/public_entities.py`、`backend/app/engine/smuggling_guard/`、`backend/app/engine/l1_scanner.py`、`backend/app/engine/oss_detectors.py`、`backend/app/engine/decision.py` |
| **全协议网关（含 `/v1/responses`）与办公文档** | 新增 **OpenAI `POST /v1/responses`**（Codex CLI / Agents SDK，WAL `previous_response_id` 与流式透传还原）；**Anthropic `/v1/messages`** 原生 `thinking`/`redacted_thinking` 块与 `signature` 缓存；**MCP 2025-03-26** 多 Worker SQLite WAL 会话 + 默认不回传 `restore_token` + 租户隔离 `/api/v1/restore`；`/api/console/stream` 鉴权 + 通道隔离 + 多轮 `history`；**Office/PDF 网关**支持行式 P&L Excel、公式白名单、Word `<w:delText>`/图表、Excel 批注、PDF `/Annots`/`/AcroForm`/混合图文拦截；7 项 V4.0 可观测 API（`/api/audit/verify`、`/shadow-summary`、`/public-entities`、`/privacy-budget/status`、`/conformal/calibration`、`/policy/export|import`）+ `/readyz` 数据库探活 | `backend/app/routes/responses_proxy.py`、`backend/app/routes/anthropic_proxy.py`、`backend/app/routes/mcp_http.py`、`backend/app/routes/admin_api.py`、`backend/app/routes/console_api.py`、`backend/app/cloak/file_gateway/` |
| **商用级 V4.0 控制台与三端自动化测试** | 零 ECharts 响应式 SVG 图表（`BenchmarkPage` `88.5 kB`，零悬浮位移）；真多轮透视控制台（4 位小数因子、跨 3 轮分片与 RootGuard 升档一键演练）；6 向量红队攻防靶场 + 纯前端 `.pdf`/`.pptx`/`.docx` 演示文件；SHA-256 哈希链一键验签 + Shadow 看板 + Conformal/RootGuard/FPE 控件 + Policy-as-Code 导入导出 + 公开实体管理；**后端 pytest 190/190 + 前端 Vitest 28/28 + Playwright E2E 20/20 全绿** | `frontend/src/`、`frontend/src/__tests__/`、`benchmarks/playwright_e2e_latest.json` |
| **零调参 OOD（80 条）+ 真实公网（1,043 条）** | **零调参 80 条 OOD 集**（40 条无害样本 0 魔法词）：Strict F1 **`98.77%`**（40/40 敏感 100% 召回，开发代码 20/20 放行，仅 1 例 CVD 教材 L2 误判）、Smart **`98.75%`**（对比 Regex `53.33%`、真实 Presidio `20.00%`）；**1,043 条真实公网未见留出集**：`wan9yu` **`100.0%`**、`arXiv` Builtin **`100.0%`** & Presidio **`100.0%`**（+93.3pp）、`webqa` **`100.0%`**、`FinGPT` Builtin **`100.0%`** & Presidio **`92.0%`**（+42pp）、`zh.wikipedia` **`50.0%`**（Dev `71.4%`，0 误 403）、`Nemotron` `57%/94%`、`ai4privacy` `27%/79%` | `benchmarks/dataset_ood_v40_zero_tuning.jsonl`、`benchmarks/report_latest.json`、`benchmarks/real_web_thirdparty_eval.json` |
| **超长文 Oracle 对比、高并发与容器运维** | 32K P99 **`48.90 ms`**、60K P99 **`68.33 ms`**、16 并发 1,000 req **`581.3 QPS / P95 71.15 ms / P99 84.47 ms`**；全窗穷举 Oracle 对比实现 **`100%`** 召回保持率与 **`15.60×`** P95 提速（`52.88 ms` vs `825.02 ms`）；非 root 只读容器基线 + `PRISM_WORKERS` 多进程支持 + 4-vCPU Linux 真实 TCP 复跑（`21.26 ms`） | `benchmarks/suites/v40_audits.py`、`benchmarks/cross_os_linux_repro.json`、`Dockerfile`、`docker-compose.yml` |

---

## 2. V4.0 系统架构图

```text
员工 / Cursor / Codex CLI / Claude Code / OpenAI & Anthropic SDK / 办公文档 (.pdf/.pptx/.xlsx/.docx/.csv/.json)
        │  OpenAI /v1/chat/completions, /v1/responses (Codex CLI), /v1/embeddings
        │  Anthropic /v1/messages (+thinking/redacted_thinking/document)
        │  MCP 2025-03-26 /mcp (SQLite WAL 多 Worker + stdio) | File Cloak /api/v1/files/cloak
        ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                     PrismGuard Gateway V4.0 (FastAPI Modular Routes)                   │
│                                                                                        │
│  [0. 边界安全层]      单调严格度门控 / BodySizeLimit 413 / DNS 重绑定 403 / IPv6 限流  │
│                      + Console/Proxy 通道隔离 + 96-bit HMAC 多租户会话命名空间         │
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
│                 • Prϵϵmpt FPE (6轮 HMAC-SHA256 Feistel): 手机/卡号/身份证/工单号双射   │
│                 • RootGuard Budget (零明文 HMAC 账本): 跨会话满 3 次自动升档 PAPILLON  │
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
├── .github/workflows/ci.yml                    # GitHub Actions CI（Python pytest + 前端 Vitest & 构建）
├── .env.example                                # 完整生产环境变量模板
├── start.sh / start.ps1                        # Linux/macOS & Windows 一键启动
├── README.md / HANDOFF.md / EVOLUTION_LOG.md / NOTICE.md
├── backend/
│   ├── pyproject.toml                          # 依赖声明 (version = 4.0.0)
│   ├── app/
│   │   ├── main.py                             # FastAPI 入口（BodySizeLimitMiddleware, lifespan, 路由装配, SPA 托管）
│   │   ├── config.py / schemas.py              # SQLite WAL 持久化策略 (含 conformal_risk_alpha/budget/fpe) 与 Pydantic 契约
│   │   ├── mcp_server.py                       # MCP 2025-03-26 工具服务（默认不回传 restore_token，统一安全错误防预言机）
│   │   ├── routes/
│   │   │   ├── security.py                     # 单调门控、DNS 重绑定 403、IPv6 /64 LRU 限流、通道隔离与多租户命名空间
│   │   │   ├── proxy_helpers/                  # media_guard（PNG/EXIF 隐写 & 扫描 PDF）、message_cloak、session_restore
│   │   │   ├── openai_proxy.py                 # /v1/models, /v1/chat/completions, /v1/embeddings
│   │   │   ├── responses_proxy.py              # V4.0 OpenAI /v1/responses (Codex CLI / Agents SDK + WAL previous_response_id)
│   │   │   ├── anthropic_proxy.py / anthropic_translate.py # /v1/messages (+thinking/redacted_thinking/document)
│   │   │   ├── files_api.py                    # /api/v1/files/cloak, /api/v1/files/cloak-inline
│   │   │   ├── console_api.py                  # /api/console/stream (多轮 history + 鉴权), /api/v1/inspect, /cloak, /restore
│   │   │   ├── admin_api.py                    # /health, /readyz (SQLite 探活), /metrics, /api/policy/export|import, /api/audit/verify|shadow-summary, /api/public-entities, /api/privacy-budget/status, /api/conformal/calibration
│   │   │   └── mcp_http.py                     # /mcp GET/POST/DELETE (SQLite WAL 多 Worker 会话表)
│   │   ├── engine/
│   │   │   ├── normalizer.py                   # 7 类 Unicode NFKC/BiDi/Tags/同形字 + 紧邻反引号规整
│   │   │   ├── public_entities.py              # SQLite WAL 线程安全运行时可增删公开实体 Trie
│   │   │   ├── conformal_calibrator.py         # V4.0 分布无关 Split Conformal Prediction 校准器 (n=105)
│   │   │   ├── kb_store.py                     # SQLite WAL 持久化知识库 + 原子版本号同步
│   │   │   ├── l1_scanner.py / oss_detectors.py# 段落级豁免、多行配方聚合、单维教科书区分、开发者零误杀、语境 Presidio 门控
│   │   │   ├── l2_semantic.py                  # 白化 BGE L2 ONNX + Split Conformal + 语言感知滑窗
│   │   │   ├── smuggling_guard/                # 规范化前置 5 层解包 + ROT13/Hex/PNG tEXt/JPEG EXIF 隐写
│   │   │   ├── skeleton_arbiter.py             # O(M log M) 零真值骨架 + 异步单调仲裁锁
│   │   │   └── decision.py                     # Shadow/Strict/Smart + 跨轮 ASCII/B64 拼接 + Conformal 弃权路由
│   │   ├── cloak/
│   │   │   ├── fpe.py                          # V4.0 Prϵϵmpt 6 轮 HMAC-SHA256 FF1 Feistel 格式保持加密
│   │   │   ├── privacy_budget.py               # V4.0 RootGuard 零明文 HMAC SQLite WAL 跨会话预算账本
│   │   │   ├── vault/                          # scales (total_restoration_error_bound), session, crypto (AES-GCM v2), manager
│   │   │   ├── scaler.py                       # 保形缩放 + Prϵϵmpt FPE + RootGuard 自动 PAPILLON + 区间/多币种/负值
│   │   │   ├── sse_restorer/                   # patterns, surface, numeric (表格/LaTeX/JSON), stream, json_tool
│   │   │   └── file_gateway/                   # 行式 P&L Excel、公式白名单、Word <w:delText>、PDF /Annots 与混合图文检测
│   │   └── proxy/
│   │       ├── upstream/                       # protocol, mock_simulator, client (零 ReadTimeout 重复计费重试)
│   │       └── audit.py                        # SQLite WAL 单调 Counter + SHA-256 哈希链 (含 upstream_mode)
│   └── tests/                                  # 190 项自动化 pytest（含 test_v40_engine / test_v40_cloak / test_v40_gateway）
├── frontend/
│   ├── src/                                    # 商用级 V4.0 工作台（真多轮 Console、红队靶场、哈希链验签、V4.0 算法实证卡）
│   ├── src/__tests__/                          # 5 套件 28 项 Vitest 契约与组件测试
│   └── dist/                                   # Vite 生产构建产物（BenchmarkPage 88.5 kB，零 ECharts）
├── models/bge-small-zh-v1.5-int8/              # 离线 int8 ONNX 模型 (22.90 MB, MIT)
├── benchmarks/                                 # 80 条零调参 OOD + 4 套回归集 + run_eval.py + run_thirdparty_web_eval.py + suites/{baselines,long_doc_audits,boundary_audits,security_audit,v40_audits}.py + report_latest.json + real_web_thirdparty_eval.json + cross_os_linux_repro.json + playwright_e2e_latest.json
├── docs/PrismGuard_V40_作品说明书.pdf           # V4.0 8 页 16:9 竞赛作品说明书 PDF
├── demo/PrismGuard_V35_Demo.mp4                # 99s 1080p@30fps 实拍功能演示片（附字幕脚本）
└── scripts/                                    # sync_readme_metrics.py, build_competition_pdf.py, package_submission_zip.py
```

---

## 4. 评测体系完整说明（三层独立口径：真实公网 + 零调参 OOD + 内部回归）

### 4.1 独立第三方真实公网数据三轮验证（1,043 条，V4.0.0 实测未见留出集）
数据来源：`benchmarks/real_web_thirdparty_eval.json`（可通过 `GET /api/benchmark/thirdparty` 在线查看）。

| 真实公网数据集（来源） | 指标 | Round 1 零调参<br>（V3.3 Dev） | Round 2<br>（V4.0 Dev） | **Round 3 严格未见留出集（V4.0）**<br>（Builtin / Presidio 插件） | 延迟 P95 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`wan9yu/pii-bench-zh`**（中文 PII，400 条） | 敏感召回率 | `87.5%` (175/200) | `98.5%` (197/200) | **`100.0%`** (200/200) / **`100.0%`** (200/200) | `5.46` / `12.23 ms` |
| **`arXiv.org`** 光伏/钙钛矿/EUV 论文（30 篇） | 公开论文无害放行 | `46.7%` (7/15) | `100.0%` (15/15) | **`100.0%`** (15/15，0 误 403) / **`100.0%`** (15/15) | `50.62` / `110.13 ms` |
| **`suolyer/webqa`**（中文公开问答，100 条） | 无害直接放行 | `96.0%` (48/50) | `100.0%` (50/50) | **`100.0%`** (50/50，0 误 403) / — | `3.02 ms` |
| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答，100 条） | 无害直接放行 | `92.0%` (46/50) | `96.0%` (48/50) | **`100.0%`** (50/50，0 误 403) / **`92.0%`** (46/50) | `3.26` / `10.67 ms` |
| **`zh.wikipedia.org`**（中文科技/企业词条，13 篇） | 直接放行（0 误 403） | `14.3%` (1/7，1 误 403) | `71.4%` (5/7，0 误 403) | **`50.0%`** (3/6 PASS，3 软脱敏，0 误 403) / — | `74.77 ms` |
| **`nvidia/Nemotron-PII`**（英文企业 PII，200 条） | 英文 PII 召回率 | `32.0%` / `92.0%` | `54.0%` / `95.0%` | **`57.0%`** / **`94.0%`** | `43.08` / `98.95 ms` |
| **`ai4privacy/pii-masking-200k`**（英文 PII，200 条） | 英文 PII 召回率 | `9.0%` / `70.0%` | `26.0%` / `71.0%` | **`27.0%`** / **`79.0%`** | `26.99` / `42.69 ms` |

### 4.2 V4.0 零调参 OOD 集（n=80）与内部回归集说明
- **零调参 OOD 企业与开发者评测集**（`benchmarks/dataset_ood_v40_zero_tuning.jsonl`，SHA256 `2660cc0256b3...`）：全部 40 条无害开发/公开企业/教材样本经运行时断言验证**零魔法豁免词**；V4.0 达成 **Strict F1 `98.77%` / Smart `98.75%`**（开发代码 20/20、中英商密与多行配方 20/20、红队绕过 20/20，仅 1 例 CVD 教材因 L2 语义贴近工艺原型误判），远超正则（`53.33%`）与真实 Presidio v2.2.366（`20.00%`）。
- **内部回归基线**：`dataset_sim_jinko.jsonl` (125)、`dataset_redteam_frozen.jsonl` (30)、`dataset_blind_generalization.jsonl` (40)、`dataset_cross_industry_frozen.jsonl` (48) 为 Gen 3–9 迭代回归集（主集已补齐真实 `presidio-analyzer==2.2.366` 实测），`report_latest.json` 已移除 600 行重复的 `v34_security_regression_audit` 冗余字段。
- **跨 OS 真实 TCP 延迟**：`benchmarks/run_eval.py` 中的 `http_ingress_latency_audit` 为进程内 ASGI `TestClient` 延迟；独立 4-vCPU Linux 宿主机真实 TCP 套接字 `POST /api/v1/inspect` P95 实测为 **`21.26 ms`**（详见 `benchmarks/cross_os_linux_repro.json`）。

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

# 2. 全量后端 pytest（190/190 全绿）
.venv/bin/python -m pytest -v backend/tests

# 3. 复跑 V4.0 全量基准、1,043 条公网实测、自动同步 README 与生成 V4.0 PDF
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
PYTHONUTF8=1 .venv/bin/python benchmarks/run_thirdparty_web_eval.py
.venv/bin/python scripts/sync_readme_metrics.py
.venv/bin/python scripts/build_competition_pdf.py --pytest-summary "190/190" --vitest-summary "28/28"

# 4. 前端类型检查、Vitest 28/28 契约测试与生产构建
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build

# 5. 构建并审计竞赛交付 ZIP（强制零密钥/零个人路径/零死链/<100MB）
.venv/bin/python scripts/package_submission_zip.py
```

---

## 6. 诚实安全威胁模型与工程边界速查

1. **跨会话静态数值重复查询（V4.0 RootGuard 已解决）**：启用 `cross_session_budget_limit=3` 后，同一静态金额跨会话第 3 次起自动升档 PAPILLON（`198/200` 会话 0 精确数值字节出境），粉碎均值/极值统计恢复攻击。
2. **已知明文锚点塌缩（单会话边界）**：若同会话混入任意外部已知明文锚点，仍可由 $k = y_1/x_1$ 解出因子——此类高敏账目应直接切 `tier_symbolic` 或 `strict`。
3. **两阶段可证总误差界**：500 次随机因子试次严格满足 `abs_err_yi <= 0.005/k + 0.005`（包络率 `100.0%`，最大越界违例 `0.000000`）；零容忍账目切 PAPILLON 符号模式（`0.0000` 误差）。
4. **非回环管理鉴权与图像门控**：公网部署必配强随机 `PRISM_ADMIN_TOKEN` 与 32 字节 `PRISM_VAULT_KEY`，切勿开启 `PRISM_ALLOW_INSECURE_PUBLIC_ADMIN=true`；高保密租户将 `PRISM_MULTIMODAL_IMAGE_GUARD` 设为 `block`。
