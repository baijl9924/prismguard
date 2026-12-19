# PrismGuard（棱镜护盾）V4.5 企业部署与架构交接手册

- **交付基线**：V4.5（V4.0.0 契约兼容；后端 pytest **`304/304`**、前端 Vitest **`37/37`**、Playwright E2E **`24/24`**、独立 QA 验收 **`113/113`**、3 轮安全对抗审计已记录项 `21 → 10 → 0`、全仓 Ruff `C901 <= 25` 0 违规 + 145 文件 Mypy 0 错误）
- **默认监听地址**：`http://127.0.0.1:8080`（生产环境前置 HTTPS 反向代理，映射为内网网关域名）
- **适用场景**：面向光伏/半导体等高端制造企业的大模型出口防护——兼顾研发工艺拦截、财务报价保形算账、办公文档脱敏与研发工具一行接入
- **开源许可**：[MIT License](LICENSE)

---

## 1. 快速上线、关键配置与容量规划

### 1.1 Docker Compose 生产部署与探活

```bash
cp .env.example .env
# 在 .env 中配置 UPSTREAM_*、PRISM_ADMIN_TOKEN、PRISM_CLIENT_KEYS、PRISM_VAULT_KEY 与 PRISM_WORKERS
docker compose up -d --build

# 上线检查：健康状态、SQLite 写入探活、审计哈希链验签、Prometheus 指标
curl -fsS http://127.0.0.1:8080/api/v1/health
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/api/audit/verify
curl -fsS http://127.0.0.1:8080/metrics | head -n 20
```

> 容器默认启用 `read_only: true`、`cap_drop: [ALL]`、`no-new-privileges: true` 及非 root 用户运行，数据卷持久化挂载在 `/app/backend/data`。未配置 `UPSTREAM_API_KEY` 时自动进入本地离线验证通道。

### 1.2 生产必配环境变量清单

| 环境变量 | 推荐值 / 含义 | 说明 |
| :--- | :--- | :--- |
| `PRISM_ADMIN_TOKEN` | 强随机密钥 | 非本机部署必配，保护策略修改、词库热更新、日志导出等管理接口 |
| `PRISM_CLIENT_KEYS` | 逗号分隔租户 Key | 启用 `/v1/*`、`/mcp`、`/api/v1/*` 租户级鉴权与会话命名空间隔离 |
| `PRISM_VAULT_KEY` / `PRISM_VAULT_KEYS_JSON` | 32 字节 hex/base64 | 密库 AES-256-GCM 主密钥（支持多版本密钥环轮换） |
| `PRISM_WORKERS` | `2`–`4`（按宿主机核数） | 多进程水平扩容；`>=2` 时自动切换 `1 ONNX Session/Worker` 控制内存 |
| `PRISM_DEFAULT_MODE` | 灰度期 `shadow` → 稳定期 `smart_cloak` → 高密网段 `strict` | 留空则以管理 API 持久化策略为准（重启不丢） |
| `PRISM_RULE_PACKS` | 可选自定义 YAML/JSON 路径 | 在内置 `pv_semiconductor.yaml` 基础上叠加企业自有词库与规则（`extend`/`replace`） |
| `PRISM_MULTIMODAL_IMAGE_GUARD` | 常规 `audit` / 高保密 `block` | 未内置重型本地 OCR，高保密租户建议设为 `block` 阻止截图外发 |
| `PRISM_TRUSTED_PROXIES` / `PRISM_ALLOWED_ORIGINS` | 内网反代 CIDR / 控制台域名 | 防止 `X-Forwarded-For` 伪造与跨站 CSRF |

### 1.3 内存占用与多进程扩容口径

- **内存预算**：启动默认仅预热轻量英文 `spaCy tok2vec+ner`（首条英文延迟由 `3,772.4 ms` 降至 `17.1 ms`），单 Worker RSS 约 **`345.8 MB`**；开启 `PRISM_WORKERS=4` 时单进程约 **`274.2 MB`**，4 副本合计约 `1.10 GB`，可在 `2 GB` 容器限额内稳定运行。
- **短文本 vs 中长文本并发差异**：短文本主集（均长 `47.2` 字）单进程引擎直调 4 线程可达 `443.7 QPS`（P95 `24.07 ms`）；中长文本（如光伏盲测集均长 `434.9` 字）经单进程 HTTP 高并发压测时，L2 语义计算会成为主要瓶颈（如 8 并发 P95 可超 100 ms），因此中长文本高并发生产环境按宿主机核数开启 `PRISM_WORKERS=2~4` 或容器多副本扩容。
- **单 Worker 真实回环 TCP HTTP/1.1 分离压测与 `<100 ms` 边界**（`benchmarks/http_e2e_bench_latest.json`，本地零延迟模拟上游）：**`<100 ms` 目标限定于入口检测、全放行代理与单并发脱敏场景**——4 并发短文本 `/api/v1/inspect` P95 **`36.87 ms`**（`130.8 QPS`），中长光伏 `/api/v1/inspect` 4 并发 P95 **`63.43 ms`**（`95.6 QPS`），`/v1/chat/completions` 全放行 4 并发 P95 **`83.81 ms`**（`78.4 QPS`），全脱敏+还原单并发 P95 **`78.15 ms`**；**单 Worker 4 并发完整脱敏+加密密库落盘+还原聊天代理 P95 为 `167.45 ms`**（`31.1 QPS`，混合 403/200 为 `158.75 ms`），高并发完整脱敏聊天代理需开启 `PRISM_WORKERS=2~4` 多进程扩容。

---

## 2. 核心能力与模块映射

### 2.1 多协议网关、边界安全与办公文档
- **统一代理管线**（`backend/app/proxy/gateway.py`、`codecs.py`、`runtime.py`）：`GovernanceGateway` 统一执行入站检测、脱敏与审计，`EgressHandle`/`EgressSession` 负责流式还原与 `asyncio.shield` 审计落盘，三个无状态 `ProtocolCodec` 适配 OpenAI `/v1/chat/completions`、OpenAI `/v1/responses`（支持 `previous_response_id` 整轮窗口截断与 `zlib` 工具历史压缩，仅 `404/405/501` 降级 Chat，完整透传 `tools[].strict`/`tool_choice`/`text.format`）和 Anthropic `/v1/messages`（含 `thinking`/`redacted_thinking`/`signature` 缓存）。
- **边界安全与多 Worker 强一致**（`backend/app/routes/security.py`、`config.py`、`infra/`）：单调严格度门控（非管理员不可降级全局 `strict` 或图像守卫）、纯 ASGI Body 大小上限 `413`、DNS 重绑定 `403`、SQLite WAL 跨 Worker 限流（IPv6 `/64` 分桶）；策略更新采用版本条件 CAS（`WHERE id = 1 AND version = ?`）与 `policy_digest` 摘要校验，策略库异常时严格 Fail-Closed 返回 `HTTP 503`。
- **MCP 与办公文档**（`backend/app/mcp_server.py`、`routes/mcp_http.py`、`cloak/file_gateway/`）：支持 MCP 2025-03-26 Streamable HTTP（多 Worker WAL 会话表，默认不回传 `restore_token`）与 `stdio`；办公文档支持行式 P&L Excel（含公式白名单与批注）、Word（含 `<w:delText>`/图表与跨 Run 样式保留）、PPTX 重建，以及 PDF 文本脱敏、`/Annots`/`/AcroForm`/XMP 深度提取与加密/扫描件拦截；并发冲突时触发全格式重渲染。

### 2.2 分层检测、行业规则包与防绕过
- **规范化与 5 层反偷渡**（`backend/app/engine/normalizer.py`、`smuggling_guard/`）：7 类 Unicode NFKC/BiDi/同形字与反引号清洗，覆盖零宽拆键、ROT13 PEM、反转密钥、`\xNN` Hex、空距/数组 Base64、PNG `tEXt`/JPEG EXIF 隐写与跨 3 轮分片拼接。
- **L1 硬锁、行业词库与防误杀**（`backend/app/engine/l1_scanner/`、`rule_packs.py`、`packs/pv_semiconductor.yaml`、`public_entities.py`、`oss_detectors/`）：声明式 YAML 光伏/半导体规则包支持热重载；段落级公开豁免防止“前半段科普 + 后半段机密”跨段投毒；多行 YAML/JSON 配方聚合、语言无关代码语法防误杀、运行时 SQLite WAL 公开实体白名单、显式上下文 10–24 位对公银行账号检测（排除工单/发票号与裸时间戳），以及预算感知 Presidio 门控（`<66 ms`）。
- **L2 纯 CPU 轻量语义引擎与单调仲裁**（`backend/app/engine/l2_semantic/`、`conformal_calibrator.py`、`skeleton_arbiter.py`、`decision/`）：22.9 MB `bge-small-zh-v1.5` int8 ONNX 多会话池 + 短脉冲合批 + 自适应长度微批拆分（混合长度 `[12,16,20,150]` P95 降延 `54.1%`：`52.07ms → 23.89ms`，120/120 光伏盲测决策一致）；长文走无锁 NumPy BM25/Self-IDF Top-5 预筛（60K 长文与 4 线程 14K 并发均 `<100 ms`）；通过去中心向量边距与类别条件 Split Conformal 校准（校准集 n=216）识别歧义样本，并路由至单调防降级骨架仲裁器（保证任何外部/局部判断无法把已检出高危请求降级放行）。

### 2.3 保形脱敏、防反推保护与加密密库
- **等比保形缩放与单位继承**（`backend/app/cloak/scaler/`、`vault/`）：支持 4 位高精度缩放、同量级档位、财务成本拆分句裸分项单位继承（`<0.1` 项自适应保留 5–6 位小数），500 次随机因子试次两阶段误差上界 `0.005/k + 0.005` 包络率 `100%`（最大越界 `0.0`）；同会话多 Worker 并发采用确定性假名派生 + 首次因子原子认领 + `BEGIN IMMEDIATE` 冲突重映射。
- **格式保持加密（FPE）**（`backend/app/cloak/fpe.py`）：6 轮 HMAC-SHA256 类 FF1 Feistel 双射（轻量纯 CPU 实现，非 10 轮 NIST AES-FF1），覆盖手机号、国际 E.164 号码、Luhn 银行卡、身份证、对公银行账号及企业工单号；格式保真 `100%`、还原 `100%`（10 类 × 100 密钥 `1,000/1,000` 往返 0 失败，P95 `< 0.08 ms`）。
- **防跨会话反推与公开锚点升级**（`backend/app/cloak/privacy_budget.py`、`scaler/papillon.py`）：针对线性缩放的统计反推风险，用 SQLite WAL 零明文 3 位有效数字量化分桶 HMAC 计数（抗 ±0.01% 微扰；属工程量化暴露计数账本，非正式 $(\varepsilon,\delta)$-DP），200 次重复探测模拟中 `198/200` 自动切入零精确数符号模式（PAPILLON `tier_symbolic`）；公开年报与内部预测混输时同样自动升档符号模式（`3/3` 通过）。
- **加密密库与流式逆还原**（`backend/app/cloak/vault/crypto.py`、`sse_restorer/`、`proxy/audit.py`）：AES-256-GCM v2 AAD 密钥环密库；`StreamRestorer` 支持 Markdown 表格、LaTeX、JSON、`CNY/W` & `RMB/W`、等值多精度与 1 字符流切分（N=200 `< 2 ms`）；审计库提供单调计数器、脱敏防落盘预览与 SHA-256 哈希链校验。

### 2.4 Web 控制台与自动化测试基线
- **控制台**（`frontend/src/`）：浅色双域光学棱镜工作台（左侧内网明文与流式还原、中轴实时桥卡、右侧公网出域抓包与映射表），自研响应式 SVG 图表（零 ECharts 依赖），内置统一规则词库与 YAML 工作室、6 向量红队调试台、哈希链验签、Shadow 看板与全量评测页。
- **自动化验收**：全仓 Ruff（`C901 <= 25` 0 忽略项）0 违规 + 145 文件 Mypy 0 错误 + 后端 pytest **`304/304`** + 前端 Vitest **`37/37`** + Playwright E2E **`24/24`** + 独立 QA 验收矩阵 **`113/113`**。

---

## 3. 系统架构与源码目录

```text
员工 / Cursor / Codex CLI / Claude Code / OpenAI & Anthropic SDK / 办公文档 (.xlsx/.docx/.pptx/.pdf/.csv/.json)
        │  OpenAI /v1/chat/completions, /v1/responses, /v1/embeddings
        │  Anthropic /v1/messages (+thinking/redacted_thinking/document)
        │  MCP 2025-03-26 /mcp (WAL 多 Worker + stdio) | File Cloak /api/v1/files/cloak
        ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│             PrismGuard Gateway (FastAPI + GovernanceGateway & ProtocolCodec)           │
│                                                                                        │
│  [0. 边界安全层]      单调模式门控 / BodySizeLimit 413 / DNS 重绑定 403 / WAL 跨进程限流│
│                      租户鉴权与 96-bit HMAC 会话命名空间隔离 / 策略 CAS 版本快照        │
│  [1. L0 反绕过]       NFKC/BiDi/同形字清洗 + 5层编码解包(Base64/ROT13/Hex/Gzip)        │
│                      + Pillow 图像验伪 + PNG tEXt/iTXt & JPEG EXIF 元数据深扫          │
│  [2. L1 规则与词库]   YAML 行业规则包(pv_semiconductor.yaml) 热重载 + 段落级公开豁免    │
│                      + 多行 YAML/JSON 配方聚合 + 代码语法防误杀 + 公开实体白名单 Trie   │
│  [3. L2 轻量语义]     22.9MB bge-small-zh int8 ONNX 多会话池 + 自适应微批 + BM25 预筛   │
│                      + 去中心向量边距 + Split Conformal 歧义校准 + 单调防降级仲裁      │
│                                                                                        │
│  四档业务处置：                                                                         │
│   ├── SHADOW ─▶ 全量检测统计 shadow_would_action，放行不中断业务                       │
│   ├── BLOCK  ─▶ 入口 HTTP 403（0 字节外发 + 脱敏 SHA-256 哈希链审计）                   │
│   ├── PASS   ─▶ 研发代码/SQL/UUID、公开年报、arXiv 论文等直接透传                      │
│   └── CLOAK  ─▶ 保形脱敏引擎（AES-256-GCM v2 密库 + 原子并发合并）：                    │
│                 • 等比保形缩放（4位高精度 / 同量级 / 成本拆分单位继承）                 │
│                 • 格式保持加密 FPE（6轮 Feistel：手机/卡号/身份证/对公账号/工单双射）   │
│                 • 防反推自动升档（跨会话重复探测 / 混入公开年报 → 零精确数符号模式）    │
│                                      │                                                 │
│                                      ▼ (SSE Token Stream & tool_calls / tool_use JSON) │
│                 [StreamRestorer & JsonToolCallRestorer (<2ms)]                         │
│                  • Markdown 表格 / LaTeX / JSON / 1 字符流安全还原与残余完整性校验      │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

```text
<repo-root>/
├── LICENSE                                     # MIT License
├── Dockerfile / docker-compose.yml             # 非 root 只读容器镜像与多 Worker 编排
├── .github/workflows/ci.yml                    # GitHub Actions CI（Ruff + Mypy + pytest + Vitest + Vite Build）
├── .env.example                                # 生产环境变量模板
├── start.sh / start.ps1                        # Linux/macOS & Windows 一键离线启动
├── verify_all.sh / verify_all.ps1              # 4 阶段离线验收脚本
├── README.md / HANDOFF.md / EVOLUTION_LOG.md / NOTICE.md
├── backend/
│   ├── pyproject.toml / requirements.lock      # 依赖声明、Ruff/Mypy 配置与锁文件
│   ├── app/
│   │   ├── main.py / runtime.py                # FastAPI 工厂、纯 ASGI 限体中间件与显式依赖注入组合根
│   │   ├── config.py / schemas.py              # SQLite WAL 持久化策略（CAS/Fail-Closed）与数据契约
│   │   ├── mcp_catalog.py / mcp_server.py      # MCP 2025-03-26 工具目录与服务端
│   │   ├── infra/                              # sqlite_wal.py（统一 WAL 重试/权限）、atomic_secret.py
│   │   ├── routes/                             # security.py、openai/responses/anthropic/files/console/admin/mcp 路由
│   │   ├── engine/                             # normalizer、smuggling_guard、l1_scanner、packs/、oss_detectors、l2_semantic、conformal_calibrator、skeleton_arbiter、decision
│   │   ├── cloak/                              # fpe.py、privacy_budget.py、vault/、scaler/、sse_restorer/、file_gateway/
│   │   └── proxy/                              # gateway.py、codecs.py、upstream/、audit.py
│   └── tests/                                  # 304 项自动化 pytest（含隔离夹具与 V4.2–V4.5 专项测试）
├── frontend/                                   # React + Vite + TS 双域控制台（37 项 Vitest 测试 + 生产 dist）
├── models/bge-small-zh-v1.5-int8/              # 离线 int8 ONNX 模型（22.90 MB，MIT）
├── benchmarks/                                 # 光伏盲测、Round 5/6 公网盲集、配对预测、压测与 release_manifest.json
├── docs/                                       # BENCHMARKS.md、作品说明书 PDF、控制台与实测对比图
├── demo/                                       # 实拍功能演示片与字幕脚本
└── scripts/                                    # sync_readme_metrics.py、assert_zero_drift.py、verify_clean_zip_repro.py 等
```

---

## 4. 实测验证与数据口径汇总

### 4.1 独立光伏场景盲测（n=120）与真实云端联调抓包
- **光伏独立盲测**（`benchmarks/dataset_pv_independent_blind.jsonl`，SHA-256 `4b31eefefe9c0c3421e87d8fba75d45220c111502d37b10771c6808359016286`，接口 `GET /api/benchmark/pv-blind`）：包含 40 篇实时抓取的 arXiv 光伏论文与中文维基光伏词条，以及 80 条隔离编写的光伏工艺卡、MES 凭据、客户报价底价、双语 PII 与公开问答。评测前冻结且零调参，PrismGuard Smart Cloak F1 **`99.17%`**（关键字正则基线 `78.43%`，高 `+20.74 pp`）、敏感召回 **`100.00%`**（60/60，工艺卡 15/15 全拦截）、良性放行 **`98.33%`**（59/60，arXiv 20/20 + 维基 20/20）、三分类准确率 **`97.50%`**（117/120）、P95 **`28.28 ms`**。全部 3 条偏差样本（`FP=1, FN=0, 3CLASS_ACTION_SHIFT=2`）存证于 `benchmarks/pv_independent_blind_eval.json`。
- **真实云端联调抓包**（`benchmarks/live_llm_conformal_proof.json`，接口 `GET /api/benchmark/live-proof`）：直连 `deepseek-v4.1-flash` 与 `kimi-k3.1-pro` 完成 5 组端到端联调（财务毛利测算、`元/W`+`亿元` 多量纲敏感性、隆基绿能公开年报防反推切符号模式 14/14 回填、TOPCon 工艺卡 `0.73 ms` 拦截、Kimi 跨厂商客户算账还原），所测 5 组出域报文均不含真实客户名与原始金额。

### 4.2 第三方公网多轮盲测（R1–R5 共 1,897 条 + V4.5 Round 6 681 条）
数据源：`benchmarks/real_web_thirdparty_eval.json`、`benchmarks/thirdparty_predictions_r3_r4_r5.jsonl`、`benchmarks/round5_blind_split_manifest.json`。

| 真实公网数据集（来源） | 指标 | Round 4 回归集<br>（n=427） | **Round 5 未触碰盲测 Smart / Strict（n=427）** | Round 5 Presidio 插件 | Round 5 Builtin / 插件 P95 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`wan9yu/pii-bench-zh`**（中文 PII，600 条） | 敏感召回率 | `100.0%` (100/100) | **`100.0%`** (100/100) / **`100.0%`** | **`100.0%`** (100/100) | `5.80` / `7.75 ms` |
| **`ai4privacy/pii-masking-200k`**（英文 PII，400 条） | 英文 PII 召回 | `96.0%` (96/100) | **`89.0%`** (89/100) / **`89.0%`** | **`89.0%`** (89/100) | `15.40` / `18.52 ms` |
| **`nvidia/Nemotron-PII`**（英文企业 PII，400 条） | 英文 PII 召回 | `96.0%` (96/100) | **`97.0%`** (97/100) / **`97.0%`** | **`97.0%`** (97/100) | `33.60` / `55.12 ms` |
| **`suolyer/webqa`**（中文公开问答，200 条） | 无害直接放行 | `100.0%` (50/50) | **`100.0%`** (50/50) / **`100.0%`** | — | `2.74 ms` / — |
| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答，200 条） | 无害直接放行 | `100.0%` (50/50) | **`80.0%`** (40/50，Smart 0 误 403) / **`80.0%`** (Strict 10 BLOCK) | **`80.0%`** (40/50) | `7.84` / `8.72 ms` |
| **`zh.wikipedia.org`**（中文科技/企业词条，37 篇） | 公开百科放行 | `100.0%` (12/12) | **`66.7%`** (8/12，Smart 0 误 403) / **`66.7%`** (Strict 4 BLOCK) | — | `30.07 ms` / — |
| **`arXiv.org`** 光伏/钙钛矿/EUV 论文（60 篇） | 公开论文放行 | `100.0%` (15/15) | **`100.0%`** (15/15) / **`100.0%`** | **`100.0%`** (15/15) | `16.74` / `19.98 ms` |

- **Round 5 汇总**：Smart/Strict 综合 F1 均为 **`95.33%`**（敏感召回 `95.33%`，无害放行 `88.98%`，P95 `24.17 ms` / `24.19 ms`）。Smart 模式 **0 误 403**（14 条软脱敏）；Strict 模式对 `10` 条 FinGPT + `4` 条中文维基给出 `14` 条 BLOCK。R5 置信度校准（Mondrian，1,000 次 Bootstrap，$\alpha=0.05$）：总覆盖 `91.80%`（CLOAK 覆盖 `96.33%`，仲裁后最终 FN `4.67%`）。
- **分层公网 n=126 同集对比**（`benchmarks/paired_predictions_real_web_126.jsonl`）：PrismGuard 默认 F1 **`97.44%`**（P95 `20.53 ms`，`$0.0002/1K`）vs 纯云端 LLM（`deepseek-v4.1-flash`）`95.65%`（P95 `5,505.1 ms`，`$0.0718/1K`）vs 独立 Presidio v2.2.366 `78.20%`（P95 `40.52 ms`）。
- **V4.5 Round 6 全新未重叠公网盲测（n=681，11 源）vs 阿里云 `deepseek-v4.1-flash-1214`（关闭思考）及开源竞品**：总召回 **`95.00%`**（475/500 vs DeepSeek `94.60%`；Gretel 财务多语 PII `90.0%` vs `81.0%`）、良性误 403 = **`0/181`**、综合 F1 `93.14%`（DeepSeek `97.23%`，Presidio v2.2.366 `84.44%`，Higress 本地规则范式 `53.86%`，正则 `50.60%`）、P50/P95 **`13.46 / 32.55 ms`**（快 **`23.7×`** vs `538.48 / 770.19 ms`，快 Presidio `69.94 ms` `2.1×`）、云端 Token **`0` vs `172,295`**（降本 **`99.56%`**，`¥0.0023` vs `¥0.5240/1K`，含缓存 `¥0.3194/1K` 仍便宜 `139×`）；云端配对存证见 `benchmarks/round6_fresh_web_vs_ds_eval.json`，三大盲测集开源竞品（Presidio / Higress）汇总与逐条预测存证见 `benchmarks/opensource_peer_blind_eval.json`、`benchmarks/paired_predictions_round6_peers_681.jsonl`、`benchmarks/paired_predictions_round5_peers_427.jsonl` 与 `benchmarks/paired_predictions_pv_peers_120.jsonl`。

### 4.3 内部回归集、长文压测与跨 OS 基线
- **企业无豁免词回归集（n=80）**（`benchmarks/dataset_ood_v40_zero_tuning.jsonl`）：Strict/Smart **`100.00%`**（0 误报，正则 `53.33%`，Higress 本地规则模拟 `56.67%`，Presidio v2.2.366 `20.00%`；纯云端 LLM `100.00%` 但 P95 `5,937.6 ms`、`$0.0872/1K`）。其余 `dataset_sim_jinko.jsonl` (125)、`dataset_redteam_frozen.jsonl` (30)、`dataset_blind_generalization.jsonl` (40)、`dataset_cross_industry_frozen.jsonl` (48) 均归类为内部迭代回归集。
- **长文与静态打码对照**：60K 长文位置扫描 P99 `48.65 ms`、4 线程 14K 长文并发 P95 `68.39 ms`（50/50 检出，0 丢弃）；50 组静态 `[REDACTED]` 对比中，算术/格式保留 `0% / 0%` vs 本方案 `100% / 100%`；4-vCPU Linux 真实 TCP `/api/v1/inspect` 留存基线 P95 为 **`21.26 ms`**（`benchmarks/cross_os_linux_repro.json`）。

---

## 5. 本地开发、测试与交付校验命令

```bash
# 1. 一键离线启动（Linux / macOS / Windows）
./start.sh   # 或 .\start.ps1

# 2. 后端静态检查与全量单测（Ruff 0 · Mypy 0 · pytest 304/304）
ruff check --config backend/pyproject.toml backend/app
mypy --config-file backend/pyproject.toml backend/app
.venv/bin/python -m pytest -v backend/tests

# 3. 复跑基准并同步文档与清单
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
PYTHONUTF8=1 .venv/bin/python benchmarks/run_thirdparty_web_eval.py
.venv/bin/python scripts/generate_release_manifest.py --pytest-passed 304 --vitest-passed 37 --vitest-total 37 --sync-docs
.venv/bin/python scripts/sync_readme_metrics.py

# 4. 前端类型检查、Vitest（37/37）与生产构建
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build

# 5. 交付封包、清洁目录复跑与零漂移校验
.venv/bin/python scripts/package_submission_zip.py
.venv/bin/python scripts/verify_clean_zip_repro.py --zip ../PrismGuard_LingzhuCup2026_Final.zip
.venv/bin/python scripts/assert_zero_drift.py
```

---

## 6. 生产安全边界与运维注意项

1. **公网/内网鉴权与密钥**：非本机部署必须设置强随机 `PRISM_ADMIN_TOKEN` 与 32 字节 `PRISM_VAULT_KEY`，生产禁止开启 `PRISM_ALLOW_INSECURE_PUBLIC_ADMIN=true`；启用多租户时配置 `PRISM_CLIENT_KEYS` 并在反向代理侧终结 TLS。
2. **高敏静态账目防反推**：默认 `cross_session_budget_limit=3` 会在同一金额第 3 次跨会话暴露时切到零精确数符号模式（`198/200` 会话 0 精确数值外发）；若企业对单次精确数值极其敏感，或文档包含复杂阶梯门槛/非线性财务公式，建议直接将该租户或场景设为 `tier_symbolic` 或 `strict`。
3. **混入公开年报场景**：显式含公开年报/披露线索的对比提问会自动升级为 `tier_symbolic`（`3/3` 通过）；若员工未写明出处直接贴入公开数字，可结合业务策略直接配置为 `tier_symbolic`。
4. **图像与跨语种边界**：未内置重型本地 OCR，对截图外发敏感的部门请将 `PRISM_MULTIMODAL_IMAGE_GUARD` 设为 `block`；英文公开百科/跨领域论文若触发可还原软脱敏，可通过控制台「公开实体白名单」热更新放行，无需重启服务。
