# PrismGuard（棱镜护盾）V3.4 生产架构与运维交接手册

> **文档状态**：V3.4 生产加固与开源交付版交接手册（覆盖 AES-256-GCM 静态加密 Vault、SQLite WAL 持久化 KB、零明文审计日志、OpenAI/Anthropic `tools` 与 `tool_calls`/`tool_use` 协议合规、自动多轮会话绑定、8 类编码/密文/PDF 防偷渡、硬化办公文档网关、诚实基准与安全威胁模型、Docker/CI/MIT 开源基建）  
> **默认本地访问地址**：`http://127.0.0.1:8080`（生产部署替换为 `http://<your-server-ip>:8080` 或 HTTPS 反向代理域名）  
> **开源许可**：[MIT License](LICENSE)

---

## 1. 项目总览与 V3.4 核心变更验收

| 维度 | V3.4 实际架构与验收状态 | 佐证文件 |
| :--- | :--- | :--- |
| **安全存储与持久化** | **AES-256-GCM 静态加密 SQLite WAL Vault**（`enc:v1:`，`PRISM_VAULT_KEY` 或 `0o600` 自动密钥文件，磁盘零明文）+ **SQLite WAL 持久化知识库**（`prismguard_kb.db` + 原子版本跨 Worker 自动同步）+ **零明文 `CLOAK` 审计库**（精确全局 `COUNT(*)` + 50K 滞留清理） | `backend/app/cloak/vault.py`、`backend/app/engine/kb_store.py`、`backend/app/proxy/audit.py` |
| **编码/密文/文档安全加固** | 封堵全部 **8 类编码/密文偷渡绕过**（前缀定界符、伪造 `data:image` URI、3 层递归解包、16 字符分块/短 Base64、小写 PGP、空格交错 URL 编码、加密 PDF `/Encrypt`）；文档网关升级 `defusedxml` + Zip Bomb 防护 + JSON 键/值、CSV Row 0、XLSX Rows 1–10 表头与公式字面量脱敏 + **100 行 CSV `<100ms` 批量缩放** | `backend/app/engine/smuggling_guard.py`、`backend/app/cloak/file_gateway.py` |
| **全协议与多轮会话合规** | OpenAI `/v1/chat/completions` 与 Anthropic `/v1/messages` 原生支持 `tools`、`tool_choice`、`response_format`、`tool_calls` / `tool_use` / `tool_result` 与工具参数自动逆还原；自动对话指纹多轮 Vault 绑定；非回环管理路由 Fail-Closed `HTTP 401` 鉴权；流式分块限容 `HTTP 413`；Prometheus `GET /metrics` | `backend/app/routes/`、`backend/app/proxy/upstream.py`、`backend/app/main.py` |
| **第三方真实公网评测（1,043 条）** | 7 大公网数据源严格拆分 Dev vs Round 3 未见留出集：中文 PII（`wan9yu`）留出召回 **`100.0%` (`P95=5.71 ms`)**；arXiv 放行 **`93.3%`**（0 误 403）；WebQA/FinGPT 放行 **`96.0%`**；**同步坦诚披露短板**：Wikipedia 虽 `0` 误 403 但软脱敏误报 **`50.0%`（3/6 PASS）**，Builtin 英文自由文本 PII 召回 **`27%–60%`**，开启 Presidio 插件可拉升英文至 `78%–96%` 但会显著拉低 arXiv (`6.7%`) 与 FinGPT (`52.0%`) 放行率 | `benchmarks/real_web_thirdparty_eval.json`、`GET /api/benchmark/thirdparty` |
| **内部回归基准与跨 OS 复证** | 4 套仿真回归集（明确标注为 Gen 3–9 迭代调优回归集）+ 真正无模板 32 段自然中文长文压测 + 跨会话 30/200 次差分攻破实测 + V3.4 安全回归审计 + 独立 4-vCPU Linux 真实 TCP HTTP 延迟复跑 | `benchmarks/report_latest.json`、`benchmarks/cross_os_linux_repro.json` |
| **生产开源基础设施** | 标准 `MIT License`、多阶段非 root `Dockerfile`（Node 22 + Python 3.12-slim + `/health` 探针）、`docker-compose.yml`、GitHub Actions CI（Python 3.11/3.12 `pytest` + 前端 `npm run build`）、去硬编码跨版本 `start.sh`/`start.ps1` | `LICENSE`、`Dockerfile`、`docker-compose.yml`、`.github/workflows/ci.yml` |

---

## 2. V3.4 系统架构图

```text
员工 / Cursor / Claude Code / OpenAI & Anthropic SDK / 办公文档 (.csv/.xlsx/.docx/.txt/.md/.json)
        │  OpenAI /v1/chat/completions (+tools/tool_calls) | Anthropic /v1/messages (+tool_use/tool_result)
        │  MCP 2025-03-26 /mcp (+stdio)                    | File Cloak /api/v1/files/cloak (bounded 8MB)
        ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                     PrismGuard Gateway V3.4 (FastAPI Modular Routes)                   │
│                                                                                        │
│  [0. 入口安全层]      非回环 Admin Token Fail-Closed (401) / CSRF Origin / 流式限容 (413)│
│                      + 自动多轮会话指纹绑定 + 可选令牌桶限流 + Prometheus /metrics       │
│  [1. L0 确定性硬锁]   PEM 多行私钥 / 高熵密钥(Shannon) / 身份证 MOD11-2 / Luhn 银行卡    │
│  [2. 递归防偷渡防线]  最高 3 层递归 Base64/Hex/URL 解包 + 伪造 data:image 魔数校验 +     │
│                      OpenSSL Salted__/PGP(不区分大小写)/加密 PDF(/Encrypt)/加密 Office  │
│  [3. 多模态图像守卫]  OpenAI image_url & Anthropic image (audit / block 403 / allow)   │
│  [4. L1 规范化与量纲] 零宽/BiDi 清洗 + 大小写无关 AC 自动机 + Markdown/插空次级规范化    │
│                      + 按段隔离公开光学波长豁免 + 跨行业物理制造量纲 Fail-Closed         │
│  [5. 可插拔 OSS NER]  builtin_zero_shot (AC 后缀锚定 + 中英结构化 PII) / Presidio /     │
│                      GLiNER ONNX                                                       │
│  [6. L2 语义指纹]     22.9 MB bge-small-zh-v1.5 int8 ONNX + 原型引导二元组预筛 +         │
│                      Self-IDF 联合 24 窗批量推理 + 短秘密(<16字)与 M&A 机密增强          │
│  [7. 持久化词库 KB]   SQLite WAL prismguard_kb.db + 原子版本号递增 + 多 Worker 自动同步 │
│  [8. 单调骨架仲裁]    零真值骨架 [LOCKED_*]/[GRAY_*] + 单调锁 final = max(L0, Arbiter) │
│                      （未骨架化长文本禁止裸发云端）                                     │
│                                                                                        │
│  三级处置引擎（Strict 二分类 / Smart Cloak 三级策略）：                                 │
│   ├── BLOCK ──▶ 入口 HTTP 403（上游 0 字节外发，零明文写入 SQLite WAL 审计库）          │
│   ├── PASS  ──▶ 公开科普、已公告年报、arXiv 学术论文等直接透传                          │
│   └── CLOAK ──▶ AES-256-GCM 静态加密 SQLite WAL Vault (enc:v1:) + 四档策略：            │
│                 • auto_intent / wide_anonymous / same_magnitude / tier_symbolic        │
│                 • 角色感知 PAPILLON（区分营收/成本/同类指标，动态提取用户百分比）        │
│                                      │                                                 │
│                                      ▼ (SSE Token Stream & tool_calls / tool_use JSON) │
│                 [StreamRestorer V3.4 流式逆运算状态机]                                  │
│                  • 精确输入锚点 -> 比较价差联动 -> 外部宏观/行业基准防误除               │
│                  • 同句内部分句主语恢复 + 前向舍入精度传播吸附                           │
│                  • JSON/数据内联代码还原（保留编程语言字面量豁免）+ 反引号换行复位        │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. 核心源码目录地图

```text
<repo-root>/
├── LICENSE                                     # MIT License (Copyright 2026 PrismGuard Contributors)
├── Dockerfile                                  # Multi-stage Node 22 + Python 3.12-slim 非 root 生产镜像
├── docker-compose.yml                          # 生产编排（持久化 /app/backend/data 卷 + 健康探针）
├── .github/workflows/ci.yml                    # GitHub Actions CI（Python 3.11/3.12 pytest + 前端构建）
├── .env.example                                # 完整生产环境变量模板（Admin Token / Vault Key 等）
├── start.sh / start.ps1                        # Linux/macOS & Windows 一键启动（Python >=3.11 + 自动构建前端）
├── README.md / HANDOFF.md / EVOLUTION_LOG.md / NOTICE.md
├── backend/
│   ├── pyproject.toml                          # V3.4.0 依赖声明（含 cryptography, defusedxml）
│   ├── app/
│   │   ├── main.py                             # 精简 FastAPI 入口（GatewayRuntime, lifespan, 路由装配, SPA 托管）
│   │   ├── config.py / schemas.py              # 运行时策略、鉴权/限流配置与 Pydantic 契约
│   │   ├── mcp_server.py                       # MCP 2025-03-26 Streamable HTTP + stdio 工具服务 (v3.4.0)
│   │   ├── routes/                             # V3.4 模块化路由包
│   │   │   ├── security.py                     # Fail-Closed 非回环 Admin 鉴权、CSRF/Host、流式限容、限流器
│   │   │   ├── proxy_helpers.py                # 递归消息提取/保形、自动对话指纹会话绑定、多模态计数
│   │   │   ├── openai_proxy.py                 # /v1/models, /v1/chat/completions (tools & tool_calls)
│   │   │   ├── anthropic_proxy.py              # /v1/messages, /v1/messages/count_tokens (tool_use & tool_result)
│   │   │   ├── files_api.py                    # /api/v1/files/cloak, /api/v1/files/cloak-inline
│   │   │   ├── console_api.py                  # /api/console/stream, /api/v1/inspect, /cloak, /restore
│   │   │   ├── admin_api.py                    # /health, /metrics, /api/policy, /api/kb/*, /api/audit/*, /api/benchmark/*
│   │   │   └── mcp_http.py                     # /mcp GET/POST/DELETE
│   │   ├── engine/
│   │   │   ├── kb_store.py                     # SQLite WAL 持久化知识库 + 原子版本号多 Worker 同步
│   │   │   ├── l1_scanner.py                   # 零宽/BiDi 清洗 + 大小写无关 AC + 按段隔离量纲/波长豁免
│   │   │   ├── l2_semantic.py                  # bge-small-zh-v1.5 int8 ONNX + 原型引导二元组 + Self-IDF Top-12/20 窗
│   │   │   ├── oss_detectors.py                # L0 校验和/高熵 + AC 后缀锚定零样本 NER + Presidio/GLiNER 适配
│   │   │   ├── smuggling_guard.py              # 3 层递归 Base64/Hex/URL 解包 + 强密文/加密 PDF/Office 403
│   │   │   ├── skeleton_arbiter.py             # 零真值骨架 + 单调防幻觉仲裁锁
│   │   │   └── decision.py                     # Strict / Smart Cloak 分层决策状态机
│   │   ├── cloak/
│   │   │   ├── vault.py                        # AES-256-GCM 静态加密 SQLite WAL Vault + 动态百分比提示
│   │   │   ├── scaler.py                       # 四档保形缩放 + 角色感知 PAPILLON 符号委派
│   │   │   ├── sse_restorer.py                 # 流式状态机逆还原（外部宏观守卫 + JSON 内联代码 + 换行复位）
│   │   │   └── file_gateway.py                 # defusedxml + Zip Bomb 防护 + 全格式/公式/O(1) 批量表格脱敏
│   │   └── proxy/
│   │       ├── upstream.py                     # 复连池 httpx + 完整 OpenAI 参数透传 + 结构化 tool_calls 流
│   │       └── audit.py                        # SQLite WAL 零明文审计库（精确全局 COUNT + 50K 清理）
│   └── tests/                                  # 全量自动化 pytest（含 test_v34_hardening_and_protocols.py）
├── frontend/
│   ├── src/
│   │   ├── api/client.ts                       # 统一类型化 API 客户端（含 X-PrismGuard-Admin-Token 支持）
│   │   ├── components/                         # 模块化子组件（RichTraceMarkdown, console/, benchmark/, integrations/, policy/）
│   │   └── pages/                              # 精简页面编排器（ConsolePage, BenchmarkPage, IntegrationsPage, PolicyHubPage）
│   └── dist/                                   # Vite 生产构建产物
├── models/bge-small-zh-v1.5-int8/              # 离线 int8 ONNX 模型 (22.90 MB, MIT)
├── benchmarks/                                 # 4 套内部回归集 + run_eval.py + report_latest.json + real_web_thirdparty_eval.json + cross_os_linux_repro.json
├── docs/PrismGuard_V34_作品说明书.pdf           # V3.4 架构与竞赛作品说明书 PDF
├── demo/PrismGuard_V33_Demo.mp4                # 91s 官方功能演示片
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
- V3.4 新增 **32 段真正无模板自然中文长文压测**、**跨会话 30/200 次差分攻破量化**与 **V3.4 安全加固回归审计**，运行 `benchmarks/run_eval.py` 后全部写入 `benchmarks/report_latest.json`。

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

# 运行全量自动化测试
.venv/bin/python -m pytest -v backend/tests

# 复跑多基线基准与 V3.4 安全审计，并自动同步 README 指标
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
.venv/bin/python scripts/sync_readme_metrics.py

# 前端类型检查与生产构建
cd frontend && npm ci && npm run build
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
