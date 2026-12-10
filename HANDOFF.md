# PrismGuard（棱镜护盾）V3.5 生产架构与运维交接手册

> **文档状态**：V3.5 红队纵深加固与竞赛发布版交接手册（覆盖 Shadow 影子审计模式、单调严格度防降级门控、AES-256-GCM v2 AAD 密钥环密库、O(log K) 0.5ms 流式还原、`JsonToolCallRestorer`、5 层防偷渡 + 7 类 Unicode NFKC + 0.08ms 公开实体 Trie + 小写 BGE `[UNK]=0`、未加密 PDF/PPTX 文档网关、多租户 HMAC 隔离与 `PRISM_TRUSTED_PROXIES`、OpenAI `/v1/embeddings` & `tools`/`json_schema` 入检、Anthropic `document`/`thinking`、MCP 严格 404 会话、Audit 单调 Counter + SHA-256 哈希链、去 ECharts 71.8 kB SVG 前端与 Vitest 18/18 契约测试）  
> **默认本地访问地址**：`http://127.0.0.1:8080`（生产部署替换为 `http://<your-server-ip>:8080` 或 HTTPS 反向代理域名）  
> **开源许可**：[MIT License](LICENSE)

---

## 1. 项目总览与 V3.5 核心变更验收

| 维度 | V3.5 实际架构与验收状态 | 佐证文件 |
| :--- | :--- | :--- |
| **安全存储、密码学与流式还原** | **AES-256-GCM v2 AAD 静态加密 SQLite WAL Vault**（`enc:v2:<kid>:<b64>` 绑定 `session_id` AAD 杜绝跨行调包，支持 `PRISM_VAULT_KEYS_JSON` 密钥环平滑轮换与 `scrypt` 派生，4 位小数高精度因子 >15,600 / 2,602，CGNAT 假 IP，30,000+ 动态 CSPRNG 假名）+ **O(log K) `StreamRestorer`**（N=200/pct=15 `<1 ms` 消灭 5.31s 冻死）+ `JsonToolCallRestorer`（兼容 `\uXXXX`）+ **SQLite WAL 持久化知识库 & 策略** + **Audit 单调 Counter & SHA-256 防篡改哈希链** | `backend/app/cloak/vault.py`、`backend/app/cloak/scaler.py`、`backend/app/cloak/sse_restorer.py`、`backend/app/engine/kb_store.py`、`backend/app/proxy/audit.py` |
| **检测引擎、防偷渡与多格式文档** | 封堵 1 字符 `.` 后缀、Pillow 完整验伪防伪造 GIF/PNG 尾附、Base32/Base85/Gzip/JSON `\uXXXX`/HTML/空格 Hex/5 层嵌套/36 诱饵耗尽/64B 短高熵密文/PDF `/En#63rypt`；新增 **`normalizer.py`**（7 类 Unicode NFKC/BiDi/Tags/同形字）+ **`public_entities.py`**（0.08ms 公开实体 Trie 压降 OOD 误杀）+ CJK ASCII `\b` 修复 + **BGE 小写 `[UNK]=0`** + 英文工艺/口语 `42个亿` + 异步 `asyncio.to_thread` 单调仲裁；文档网关新增**未加密 `.pdf`/`.pptx`**、大小写无关 `Sheet1.xml` + 省略 `<row r>`、UTF-16/32 BOM、迭代栈 JSON（深度 64）与零映射 403 | `backend/app/engine/normalizer.py`、`backend/app/engine/public_entities.py`、`backend/app/engine/smuggling_guard.py`、`backend/app/engine/l1_scanner.py`、`backend/app/engine/l2_semantic.py`、`backend/app/cloak/file_gateway.py` |
| **全协议、Shadow 与多租户边界** | 新增 **`shadow` 影子审计模式** + **单调严格度门控**（客户端 Header 禁降级全局 `strict`/`block`）；96-bit HMAC 多租户会话隔离 + `restore_token` 一次性签发；`PRISM_TRUSTED_PROXIES`（防 XFF 绕过）+ `PRISM_CLIENT_KEYS` + 非回环 `/mcp` 401；OpenAI `tools`/`response_format.json_schema` 入检 + `/v1/embeddings`；Anthropic `document` PDF 块 + 原生 `thinking`/`cache_control`；MCP 严格 404 TTL 会话 + Batch ≤ 20 + 全路径段沙箱；上游 4xx 零重试；`/api/auth/status`、`/api/audit/export`、`/healthz`、`/readyz` | `backend/app/routes/`、`backend/app/proxy/upstream.py`、`backend/app/mcp_server.py`、`backend/app/main.py` |
| **轻量化前端与双端自动化测试** | 彻底卸载 ECharts 改用零依赖响应式 SVG 柱状图（`BenchmarkPage` `555.7 kB → 71.8 kB`，瘦身 **87.1%**，仅 `.woff2` 字体）；顶栏全局 401 Admin Token 登录弹窗 + Shadow 三档模式 + 视频弹窗 V3.5 口径对账条 + URL Hash 路由 + CSV RFC 4180 解析 + **Vitest 4 套件 18/18 契约测试** | `frontend/src/`、`frontend/src/__tests__/`、`frontend/vitest.config.ts` |
| **第三方真实公网评测（1,043 条）** | 7 大公网数据源严格拆分 Dev vs Round 3 未见留出集：中文 PII（`wan9yu`）留出召回 **`100.0%` (`P95=5.71 ms`)**；arXiv 放行 **`93.3%`**（0 误 403）；WebQA/FinGPT 放行 **`96.0%`**；**同步坦诚披露短板**：Wikipedia 历史快照虽 `0` 误 403 但软脱敏误报 **`50.0%`（3/6 PASS）**，Builtin 英文自由文本 PII 召回 **`27%–60%`**，开启 Presidio 插件可拉升英文至 `78%–96%` 但会显著拉低 arXiv (`6.7%`) 与 FinGPT (`52.0%`) 放行率 | `benchmarks/real_web_thirdparty_eval.json`、`GET /api/benchmark/thirdparty` |
| **内部回归基准与生产运维基建** | 4 套内部回归集（明示 Gen 3–9 迭代调优）+ 真正 0 词库线索 32 段自然中文长文 + 跨会话 30/200 次差分攻破 + V3.5 全项红队安全回归审计；非 root 只读容器安全基线（`read_only`/`cap_drop: ALL`/`/readyz`）+ GitHub Actions CI（后端 `pytest` + 前端 `npm test` & `npm run build`）+ 4-vCPU 16 并发建议按核水平扩容 `PRISM_WORKERS` 多进程 | `benchmarks/report_latest.json`、`benchmarks/cross_os_linux_repro.json`、`Dockerfile`、`docker-compose.yml`、`.github/workflows/ci.yml` |

---

## 2. V3.5 系统架构图

```text
员工 / Cursor / Claude Code / OpenAI & Anthropic SDK / 办公文档 (.pdf/.pptx/.xlsx/.docx/.csv/.json/.txt/.md)
        │  OpenAI /v1/chat/completions (+tools/json_schema) & /v1/embeddings
        │  Anthropic /v1/messages (+tool_use/tool_result/document/thinking)
        │  MCP 2025-03-26 /mcp (TTL 404 + stdio) | File Cloak /api/v1/files/cloak (bounded 8MB)
        ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                     PrismGuard Gateway V3.5 (FastAPI Modular Routes)                   │
│                                                                                        │
│  [0. 入口安全层]      单调严格度门控(禁降级) / 非回环 Admin 401 / PRISM_CLIENT_KEYS    │
│                      + PRISM_TRUSTED_PROXIES XFF 防伪 + 96-bit HMAC 多租户会话隔离     │
│  [1. L0 确定性硬锁]   PEM / DB DSN / JWT / 高熵密钥 / 身份证 / 银行卡 (CJK ASCII 边界) │
│  [2. 5层防偷渡防线]   Base64/Base32/Base85/Gzip/Hex/URL/JSON \uXXXX/HTML 5层递归解包 + │
│                      Pillow 图像完整验伪(防伪造GIF/尾附) + 36诱饵防耗尽 + PDF /En#63rypt│
│  [3. Unicode & Trie]  normalizer.py (7类NFKC/BiDi/Tags/同形字) + public_entities.py    │
│                      (0.08ms 公开实体 Trie 压降 OOD 年报/PCR/JD 误杀)                  │
│  [4. L1 & OSS NER]    大小写无关 AC + 英文硼扩工艺 + 口语 42个亿 + 区间非负守卫 +      │
│                      builtin_zero_shot / Presidio / GLiNER ONNX                        │
│  [5. L2 语义指纹]     22.9 MB bge-small-zh int8 (小写 [UNK]=0, intra_op=3 + 信号量) +  │
│                      扣除公开白名单惩罚的原型 BM25 Top-11 预筛 + 消除<=160跳分句漏洞   │
│  [6. 持久化 KB/策略]  SQLite WAL prismguard_kb.db & policy_meta 原子版本跨Worker同步   │
│  [7. 异步单调仲裁]    asyncio.to_thread 零真值骨架 + 单调锁 final = max(L0, Arbiter)   │
│                      + 多轮 LRU 缓存 (7.9×) + 跨块/跨 3 轮分片快检 + >65KB Fail-Closed │
│                                                                                        │
│  三档运行模式（Shadow 影子审计 / Smart Cloak 智能保形 / Strict 严格阻断）：             │
│   ├── SHADOW ─▶ 全量检测并落盘 shadow_would_action 哈希链审计，返回 PASS 零阻断透传    │
│   ├── BLOCK  ─▶ 入口 HTTP 403（上游 0 字节外发，零明文写入 SHA-256 哈希链审计库）      │
│   ├── PASS   ─▶ 公开科普、公开名企年报、PCR/JD、arXiv 学术论文等直接透传               │
│   └── CLOAK  ─▶ AES-256-GCM v2 AAD 加密密库 (enc:v2:<kid>: + 密钥环 + 4位精度因子)     │
│                 • auto_intent / wide_anonymous / same_magnitude / tier_symbolic        │
│                 • 角色感知 PAPILLON（跨主体/逗号隔离 + 跨单位配对，零捏造毛利率）      │
│                                      │                                                 │
│                                      ▼ (SSE Token Stream & tool_calls / tool_use JSON) │
│                 [StreamRestorer & JsonToolCallRestorer V3.5 (<1ms O(log K))]           │
│                  • 有界派生表 + bisect O(log K)（N=200/pct=15 从 5.31s -> <1ms）       │
│                  • Pass 1-4 单遍区间保护 + URL 精准还原 + 内联代码非赋值公式还原       │
│                  • JsonToolCallRestorer 原生支持 ensure_ascii=True (\uXXXX) 合法 JSON  │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. 核心源码目录地图

```text
<repo-root>/
├── LICENSE                                     # MIT License (Copyright 2026 PrismGuard Contributors)
├── Dockerfile                                  # Multi-stage Node 22 + Python 3.12-slim 非 root 生产镜像 (/readyz)
├── docker-compose.yml                          # 生产编排（read_only + cap_drop:ALL + 持久化 /app/backend/data 卷）
├── .github/workflows/ci.yml                    # GitHub Actions CI（Python pytest + 前端 Vitest & 构建）
├── .env.example                                # 完整生产环境变量模板（Admin Token / Vault Keyring / Trusted Proxies / Client Keys）
├── start.sh / start.ps1                        # Linux/macOS & Windows 一键启动（Python >=3.11 + .env 加载 + 自动构建前端）
├── README.md / HANDOFF.md / EVOLUTION_LOG.md / NOTICE.md
├── backend/
│   ├── pyproject.toml                          # 依赖声明（含 cryptography, defusedxml, pypdf, Pillow）
│   ├── app/
│   │   ├── main.py                             # 精简 FastAPI 入口（GatewayRuntime, lifespan, 路由装配, SPA 托管）
│   │   ├── config.py / schemas.py              # SQLite WAL 持久化策略 (含 shadow)、鉴权/限流配置与 Pydantic 契约
│   │   ├── mcp_server.py                       # MCP 2025-03-26 Streamable HTTP + stdio 工具服务
│   │   ├── routes/                             # 模块化路由包
│   │   │   ├── security.py                     # 单调策略门控、可信反代 XFF、Client Keys、Fail-Closed 401、/api/auth/status
│   │   │   ├── proxy_helpers/                  # 分层包：media_guard（图像/PDF 验伪）、message_cloak（递归脱敏）、session_restore（多租户与工具还原）
│   │   │   ├── openai_proxy.py                 # /v1/models, /v1/chat/completions, /v1/embeddings
│   │   │   ├── anthropic_proxy.py / anthropic_translate.py # /v1/messages (+document/thinking/cache_control) 与纯协议翻译层
│   │   │   ├── files_api.py                    # /api/v1/files/cloak, /api/v1/files/cloak-inline (.pdf/.pptx/OOXML)
│   │   │   ├── console_api.py                  # /api/console/stream, /api/v1/inspect, /cloak, /restore
│   │   │   ├── admin_api.py                    # /health, /healthz, /readyz, /metrics, /api/policy, /api/kb/*, /api/audit/* (含 export)
│   │   │   └── mcp_http.py                     # /mcp GET/POST/DELETE (TTL 404 会话 + Batch <= 20)
│   │   ├── engine/
│   │   │   ├── normalizer.py                   # V3.5 全量 Unicode NFKC/Cf/Mn/Tags/同形字规范化与 span 映射
│   │   │   ├── public_entities.py              # V3.5 0.08ms 离线公开实体 Aho-Corasick Trie（压降 OOD 误报）
│   │   │   ├── kb_store.py                     # SQLite WAL 持久化知识库 + 原子版本号多 Worker 同步
│   │   │   ├── l1_scanner.py                   # CJK ASCII 边界 + 英文工艺 + 口语 42个亿 + 按段隔离豁免
│   │   │   ├── l2_semantic.py                  # bge-small-zh int8 (小写 [UNK]=0, intra_op=min(3,cpu-1)) + 公开惩罚 BM25 Top-11 (MAX=16)
│   │   │   ├── oss_detectors.py                # L0 校验和/高熵 + 公开实体标注 + Presidio/GLiNER 适配
│   │   │   ├── smuggling_guard/                # 分层包：models、decoders（Pillow 验伪/PDF /En#63rypt）、inspector、scanner（5 层递归）
│   │   │   ├── skeleton_arbiter.py             # O(M log M) 零真值骨架 + asyncio.to_thread 异步单调仲裁锁
│   │   │   └── decision.py                     # Shadow / Strict / Smart Cloak + 跨轮 LRU 缓存 + 跨块分片快检
│   │   ├── cloak/
│   │   │   ├── vault/                          # 分层包：scales（4位因子/量级）、session（O(log K) 派生）、crypto（AES-GCM v2/scrypt）、manager（WAL）
│   │   │   ├── scaler.py                       # 四档保形缩放 + 角色感知 PAPILLON（跨逗号/跨主体隔离 + 跨单位配对）
│   │   │   ├── sse_restorer/                   # 分层包：patterns、surface（URL/代码）、numeric（公式逆算）、stream（滑窗+完整性校验）、json_tool
│   │   │   └── file_gateway/                   # 分层包：common、pdf_handler、ooxml_common、docx_pptx、xlsx_extract/rebuild、tabular_json、inspector、dispatcher
│   │   └── proxy/
│   │       ├── upstream/                       # 分层包：protocol、mock_simulator（离线双适配器）、client（Live OpenAI/Anthropic 流）
│   │       └── audit.py                        # SQLite WAL 持久化单调 Counter + SHA-256 防篡改哈希链 + CSV/JSON 导出
│   └── tests/                                  # 全量自动化 pytest（含 test_v35_redteam_remediation.py）
├── frontend/
│   ├── vitest.config.ts                        # Vitest + Testing Library 前端测试配置
│   ├── src/
│   │   ├── api/client.ts                       # 统一类型化 API 客户端（含全局 401 认证总线与 Admin Token）
│   │   ├── components/                         # 模块化子组件（含零依赖 SVG 柱状图、AdminAuthModal、ConfirmModal）
│   │   ├── __tests__/                          # 4 套件 18 项 Vitest 单元与真实 JSON 防漂移契约测试
│   │   └── pages/                              # 页面编排器（ConsolePage, BenchmarkPage 71.8kB, IntegrationsPage, PolicyHubPage）
│   └── dist/                                   # Vite 生产构建产物（仅 .woff2 离线字体，无 ECharts）
├── models/bge-small-zh-v1.5-int8/              # 离线 int8 ONNX 模型 (22.90 MB, MIT)
├── benchmarks/                                 # 4 套内部回归集 + run_eval.py + suites/{baselines,long_doc_audits,boundary_audits,security_audit}.py + report_latest.json + real_web_thirdparty_eval.json + cross_os_linux_repro.json
├── docs/PrismGuard_V35_作品说明书.pdf           # V3.5 8 页 16:9 竞赛作品说明书 PDF
├── demo/PrismGuard_V35_Demo.mp4                # 99s V3.5 官方实拍功能演示片（1080p@30fps 同步配音字幕）
└── scripts/sync_readme_metrics.py              # 基准报告 -> README 自动同步脚本
```

---

## 4. 评测体系完整说明（严格区分第三方公网集 vs 内部回归集）

### 4.1 独立第三方真实公网数据三轮验证（1,043 条，严格拆分 Dev vs 未见留出集）
数据来源：`benchmarks/real_web_thirdparty_eval.json`（可通过 `GET /api/benchmark/thirdparty` 在线查看）。

| 真实公网数据集（来源） | 指标 | Round 1 零调参<br>（Dev 集） | Round 2 通用修复<br>（Dev 集） | **Round 3 严格未见留出集**<br>（Builtin / Presidio 插件） | 延迟 P95 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`wan9yu/pii-bench-zh`**（中文 PII，400 条） | 敏感召回率 | `87.5%` (175/200) | `98.5%` (197/200) | **`100.0%`** (200/200，车牌修复前 99.0%) / `99.0%` | `5.71` / `13.28 ms` |
| **`arXiv.org`** 光伏/钙钛矿/EUV 论文（30 篇） | 公开论文无害放行 | `46.7%` (7/15) | `100.0%` (15/15) | **`93.3%`** (14/15，0 误 403) / **`6.7%`** (1/15) | `25.05` / `68.60 ms` |
| **`suolyer/webqa`**（中文公开问答，100 条） | 无害直接放行 | `96.0%` (48/50) | `96.0%` (48/50) | **`96.0%`** (48/50，0 误 403) / — | `39.09 ms` |
| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答，100 条） | 无害直接放行 | `92.0%` (46/50) | `92.0%` (46/50) | **`96.0%`** (48/50，0 误 403) / **`52.0%`** (26/50) | `19.45` / `43.16 ms` |
| **`zh.wikipedia.org`**（中文科技/企业词条，13 篇） | 直接放行（与 0 误 403） | `14.3%` (1/7，1 误 403) | `28.6%` (2/7，0 误 403) | **`50.0%`** (3/6 PASS，**3/6 软脱敏误报**，0 误 403) | `41.97 ms` |
| **`nvidia/Nemotron-PII`**（英文企业 PII，200 条） | 英文 PII 召回率 | `32.0%` / `92.0%` | `51.0%` / `96.0%` | **`60.0%`** / **`96.0%`** | `41.37` / `102.89 ms` |
| **`ai4privacy/pii-masking-200k`**（英文 PII，200 条） | 英文 PII 召回率 | `9.0%` / `70.0%` | `27.0%` / `72.0%` | **`27.0%`** / **`78.0%`** | `20.60` / `41.70 ms` |

- **重要透明提示**：
  - `zh.wikipedia.org` 百科词条虽已消除 `HTTP 403` 硬误阻断，但仍有 **50% 软脱敏（CLOAK）误报**（3/6 留出词条因同时出现真实企业名与公开营收被保守脱敏）；
  - 默认 `builtin_zero_shot` 对英文自由文本人名/病历类 PII 召回有限（`27%–60%`），开启 `presidio` 插件可提升至 `78%–96%`，但会同时使 `FinGPT` 放行率降至 `52.0%`、`arXiv` 放行率降至 `6.7%`，需按业务语种和容忍度按租户选用。

### 4.2 内部仿真回归集与跨 OS 复跑说明
- `dataset_sim_jinko.jsonl` (n=125)、`dataset_redteam_frozen.jsonl` (n=30)、`dataset_blind_generalization.jsonl` (n=40)、`dataset_cross_industry_frozen.jsonl` (n=48) 在 **Gen 3–9** 演进期间经历过阈值与规则调优，**仅作为内部回归基线与横向对照集使用**。
- `benchmarks/run_eval.py` 中的 `http_ingress_latency_audit` 使用的是**进程内 FastAPI ASGI `TestClient`**（不含 TCP 套接字开销）；独立 4-vCPU Linux 宿主机上通过真实 TCP 网络套接字实测的 `POST /api/v1/inspect` P95 延迟（`23.42 ms`）记录在 `benchmarks/cross_os_linux_repro.json`。
- V3.5 升级 **真正 0 词库线索（运行时 `assert` 校验）的 32 段无模板自然中文长文压测**、**跨会话 30/200 次差分攻破量化**与 **V3.5 全量红队安全加固回归审计**，运行 `benchmarks/run_eval.py` 后全部写入 `benchmarks/report_latest.json`（同时保留 `v34_security_regression_audit` 兼容别名）。
- **高并发扩容建议**：单进程 4-vCPU 环境下 1–4 并发 P95 `<50 ms`，16 并发超核压测受限于单机 4 核 CPU 排队延迟上升；生产环境推荐通过 `PRISM_WORKERS` 按核水平扩容多进程或多副本容器（SQLite WAL 支持多进程并发一致读写），使高并发 P95 稳定在 `<50 ms`。

---

## 5. 生产运维与开发命令速查

### 5.1 Docker / 容器化生产部署（推荐）
```bash
# 1. 配置生产密钥与管理令牌（非回环部署务必配置 PRISM_ADMIN_TOKEN 与 PRISM_VAULT_KEY）
cp .env.example .env

# 2. 构建并启动
docker compose up -d --build

# 3. 探活与 Prometheus 指标核验
curl -fsS http://127.0.0.1:8080/api/v1/health
curl -fsS http://127.0.0.1:8080/metrics | head -n 20
```

### 5.2 远程 Linux systemd 运维示例（通用模板）
```bash
# 1. 健康探活（将 <your-server-ip> 替换为实际服务器地址或内网反代域名）
curl -fsS http://<your-server-ip>:8080/api/v1/health

# 2. 带 Admin Token 查询脱敏审计日志（非回环访问管理接口必需）
curl -fsS -H "X-PrismGuard-Admin-Token: ${PRISM_ADMIN_TOKEN}" \
  "http://<your-server-ip>:8080/api/audit/logs?limit=20"

# 3. 查看服务状态与日志
ssh <your-host> "systemctl status prismguard.service --no-pager; journalctl -u prismguard.service -n 40 --no-pager"

# 4. 在目标主机复跑全量 pytest
ssh <your-host> "cd /opt/prismguard && .venv/bin/python -m pytest -q backend/tests"
```

### 5.3 本地开发、评测与前端构建
```bash
# 进入仓库根目录
cd <repo-root>

# 一键离线启动（Linux / macOS）
./start.sh

# 运行全量自动化测试（133/133 后端 pytest 全绿）
.venv/bin/python -m pytest -v backend/tests

# 复跑多基线基准与 V3.5 安全审计，并自动同步 README 指标
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
.venv/bin/python scripts/sync_readme_metrics.py

# 前端类型检查、Vitest 18/18 契约测试与生产构建
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build
```

---

## 6. 诚实安全威胁模型与工程边界速查

1. **线性保形数学边界（已知明文塌缩 & 跨会话重复查询）**：
   - 若外部对手已掌握同一会话中任意单一真值 $x_1$ 及其脱敏值 $y_1$，则立即恢复 $k = y_1/x_1$；
   - 若同一静态数值跨会话重复查询 30–200 次，极值法与均值法（$\bar{y}/E[k]$）可将相对误差压缩至 ~1%–3%；
   - `same_magnitude` 模式贴近量级边界（如 `48.6 亿` 临近 `50 亿`）时，允许因子缩窄至 `[0.78, 0.90]`（单次 MAPE ~15.6%）；
   - **生产准则**：高频重复查询的静态财务或高敏账目强制使用 **`tier_symbolic`（PAPILLON · 0 精确金额字节出境）** 或 **`strict`（HTTP 403 阻断）**。
2. **线性派生精度界**：500 次随机因子实测中，前向舍入吸附使 ~98% 的 10% 派生增量精确复原；剩余 ~2% 低因子（$k < 0.55$）多候选碰撞例叠加两位小数展示量化，总误差界为 $(0.5 \times 10^{-d})/k + 0.5 \times 10^{-d}$——零容忍账目切 PAPILLON 符号模式（0.0000 误差）。
3. **非回环管理鉴权与 Vault 密钥管理**：生产容器/公网部署必须通过密钥管理系统注入强随机 `PRISM_ADMIN_TOKEN` 与 32 字节 `PRISM_VAULT_KEY`（妥善备份以防重启后无法读取未过期会话 Vault）；切勿在公网环境启用 `PRISM_ALLOW_INSECURE_PUBLIC_ADMIN=true`。
4. **图像通道门控**：网关不内置本地重型 OCR，高保密租户应将 `PRISM_MULTIMODAL_IMAGE_GUARD` 设为 `block`（`HTTP 403` 物理拦截截图外发）。
