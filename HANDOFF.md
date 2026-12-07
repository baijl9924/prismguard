# PrismGuard（棱镜护盾）V3.3 完整生产交接与参赛交付文档

> **文档状态**：终版封板交接文档（覆盖 V3.3 全协议网关 + 5 轮锁定裁判盲测收敛 + 90.88s 全新 V3.3 官方宣传片 + 1,043 条第三方真实公网数据 3 轮验证与多轮有状态回归 + 双端 82/82 自动化测试）  
> **目标赛事**：2026 浙商灵珠杯 · 高校 AI 应用创新挑战赛（命题 07 · 晶科能源《AI 赋能企业智能体效能与安全》—— 方向二《敏感信息网关拦截》）  
> **开源 GitHub 仓库**：`https://github.com/baijl9924/prismguard`（Public，全量自包含源码、离线模型、91s 宣传片与评测存证）  
> **线上公网演示**：`http://64.83.34.29:8083`（Debian Linux 4-vCPU / 3.8 GB，`systemd prismguard.service` 常驻运行）  
> **线上宣传片直链**：`http://64.83.34.29:8083/demo/prismguard-v33-demo.mp4`（已实测 `HTTP 206 Partial Content` 流式播流）  
> **本地工作区**：`c:\Users\baiji\Downloads\灵珠杯\prism-gateway`（网关主工程）｜ `c:\Users\baiji\Downloads\灵珠杯\prism-promo`（91s 官方宣传片 Remotion 工程）

---

## 1. 项目总览与核心验收结论

| 维度 | 最终交付实测状态 | 佐证文件 |
| :--- | :--- | :--- |
| **5 轮盲测收敛得分** | **`93 / 100`**（0 红线，一等奖/最佳技术实现档上沿；锁定裁判 `kimi-k3.1-pro`、`temperature=0`） | `EVOLUTION_LOG.md`、`.judge_runs/gen5..gen9/` |
| **双操作系统自动化测试** | **Windows `82/82 PASSED` (`58.40 s`)** + **4-vCPU Linux `82/82 PASSED` (`34.88 s`)** + **Playwright `15/15 PASSED`**（0 报错） | `backend/tests/`、`benchmarks/playwright_e2e_latest.json` |
| **自建多基线仿真评测** | 主集 Strict `F1=100% / FPR=0% / P95=4.40 ms`；6 行业 48 样本零样本 `F1=100% / FPR=0%`；专有代号热更新 `+90.0pp` (`69.66 ms`)；60K `P99=69.79 ms`；5 篇 50 注点非重复长文 `P95=73.62 ms`（4-vCPU Linux `P95=86.49 ms`）；16 并发 `1,001.3 QPS` | `benchmarks/report_latest.json`、`benchmarks/cross_os_linux_repro.json` |
| **第三方真实公网数据（1,043 条）** | 7 大真实数据源 3 轮验证 + 严格未见留出集：中文真实 PII（`wan9yu/pii-bench-zh` 留出 200 条）召回 **`100.0%` (`P95=5.71 ms`)**；arXiv 论文放行 **`93.3%–100%`（0 误 403）**；WebQA/FinGPT 放行 **`96.0%`**；维基百科 **0 误 403**；4 轮有状态真实业务对话全绿；留出 PII 脱敏→还原 `10/10` 零泄漏 | `benchmarks/real_web_thirdparty_eval.json` |
| **全新官方宣传片（V3.3）** | **90.88 秒 · 1080p @30fps**（18 镜头、18 段播音旁白零超窗、26 条 58px 声学对齐字幕、带 BGM + 无 BGM 双母版 + 22.52 MB 快启版，经独立子代理逐帧复检） | `prism-gateway/demo/PrismGuard_V33_Demo.mp4`、`PrismGuard_V33_Demo_Transcript.json` |
| **最终单包合规审计** | **`42.90 MB`**（`<100 MB` 上限，含离线 int8 模型、前端 dist、8 页 PDF、91s MP4、双 OS + 真实公网评测存证），**全仓（含 tests）密钥扫描 `0` 命中**、`README.md` 链接 **100% 有效** | `c:\Users\baiji\Downloads\灵珠杯\PrismGuard_LingzhuCup2026_Final.zip` |

---

## 2. V3.3 系统架构与全链路技术亮点

```text
员工 / Cursor / Claude Code / Agent SDK / 办公文档 (.csv/.xlsx/.docx/.txt/.md/.json)
        │  OpenAI /v1/chat/completions  |  Anthropic /v1/messages (+count_tokens)
        │  MCP 2025-03-26 /mcp (+stdio) |  File Cloak /api/v1/files/cloak
        ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                        PrismGuard Gateway V3.3 (FastAPI)                         │
│                                                                                  │
│  [1. L0 确定性硬锁]   PEM 多行私钥 / 高熵密钥(Shannon) / 身份证 MOD11-2 / Luhn 卡  │
│  [2. 偷渡与密文防线]  Base64/Hex/URL 递归解包检测 + OpenSSL Salted__/PGP/         │
│                      加密 Office (OLE2/EncryptedPackage) 入口 HTTP 403 熔断       │
│  [3. 多模态图像守卫]  接管 OpenAI image_url & Anthropic image (audit/block 模式)  │
│  [4. L1 AC 与量纲]    pyahocorasick C 级自动机 + 跨行业物理制造量纲去重 Fail-Closed│
│                      + 双向公开光学波长豁免 (13.5nm EUV / 193nm ArF 零机密意图放行)│
│  [5. 可插拔 OSS NER]  默认 builtin_zero_shot (AC 后缀锚定 20x 加速 + 中文护照/    │
│                      车牌/住址 + 双语 SSN/IPv6/电话/CVV/IMEI/MRN + 防科研名词误报) │
│                      支持一键切换 Presidio v2.2.366 / GLiNER ONNX                │
│  [6. L2 语义指纹]     22.9 MB bge-small-zh-v1.5 int8 ONNX 敏感/公开双库 Margin    │
│                      + 多尺度防稀释子窗 + <1.5ms Self-IDF Top-14 稀有度预筛       │
│  [7. 单调骨架仲裁]    零真值骨架 [LOCKED_*] + 单调锁 final = max(L0, Arbiter)      │
│                      （云端幻觉或 Prompt 注入永不可降级解封；多轮 assistant 纯建议  │
│                      无锚点不误熔断，tool_calls/user/tool 保持 100% Fail-Closed）  │
│                                                                                  │
│  三级处置引擎（Strict 二分类 / Smart Cloak 三级策略）：                             │
│   ├── BLOCK ──▶ 入口 HTTP 403（上游 0 字节外发，脱敏写入 SQLite WAL 审计）         │
│   ├── PASS  ──▶ 公开科普、已公告年报、arXiv 学术论文等直接透传                     │
│   └── CLOAK ──▶ 跨进程 SQLite WAL 隔离 Vault + 三档意图自适应保形：                │
│                 • wide_anonymous（普通财务：独立随机因子 k，香农熵 3.905/4.0 bits） │
│                 • same_magnitude（高管汇报：锁死同量级区间防跨百亿评价失真）        │
│                 • tier_symbolic / PAPILLON（极敏账目：[[FIN_*]] 零精确金额出境）    │
│                                     │                                            │
│                                     ▼ (SSE Token Stream)                         │
│                 [StreamRestorer 流式状态机逆运算还原引擎]                          │
│                  • 假名真前缀缓冲 + 数值/复合单位尾缓冲 + 千分位格式锚点             │
│                  • Step 1 精确输入锚点吸附 + Step 1.5 比较价差 pairwise 联动        │
│                  • Step 2 分句局部外部/同行均价防误除与告警徽章                     │
│                  • Step 3 前向舍入精度传播吸附 (0.92亿÷0.88 -> 精确 1.04亿元)       │
│                  • 免疫后缀保护 (% / ℃ / nm / mm / 年月日 / 列表序号)              │
└──────────────────────────────────────────────────────────────────────────────────┘
```

### 六大核心亮点（答辩/评审速览）
1. **数学可证保形 + 三档意图自适应 + 精准流式逆还原**：物理非线性工艺硬熔断、比率/年份免疫、线性金额同因子保形；普通随机 / 同量级台阶守护 / PAPILLON 粗量级符号委派（0 精确金额出境）三档切换；SSE 状态机攻克无单位公式、单位换算、千分位锚点（跨行业 SSE `14/14`）、前向舍入吸附（`1.04亿元`）、比较价差联动（`低 0.02元/W`）与外部均价防误除（10/10 边界矩阵 0 误还、0 漏还）。
2. **纯 CPU 全链路远低于 `<100 ms` 红线 + 独立 4-vCPU Linux 复证**：主集 Strict `P95=4.40 ms`，60K 长文 `P99=69.79 ms`，5 篇 50 注点非重复长文 `P95=73.62 ms`（4-vCPU Linux `86.49 ms`），16 线程 1,000 请求 `1,001.3 QPS`，单千次审查估算成本仅 `\$0.0001`（较纯云端 LLM 降本 99.8%）。
3. **跨行业零样本泛化 + 70 ms 零重训热更新**：6 大非光伏行业 48 样本零样本 `F1=100% / FPR=0%`；面对企业独创专有代号，CSV/JSON 上传 `69.66 ms` 原子热更新即可将召回率从 `10%` 拉升至 `100%`（`+90.0pp`）。
4. **全格式办公文档脱敏 + 编码偷渡/强密文阻断 + 多模态门控**：纯 Python 标准库零依赖解析 `.csv/.xlsx/.docx/.txt/.md/.json`（前端全宽 6 列对照表零裁切，Excel 表头单位感知，整份保形下载与一键还原）；Base64/Hex/URL 递归解包拦截、OpenSSL/PGP/加密 Office 强密文 403 熔断；OpenAI `image_url` / Anthropic `image` 多模态防截图绕过。
5. **全协议零改造接入 + 单调防幻觉骨架仲裁**：原生支持 OpenAI / Anthropic / MCP（HTTP + stdio），一键生成 Cursor / Windsurf / Claude Code / Cherry Studio 配置；集成页提供商业级结构化溯源视图；单调锁 `final = max(L0, Arbiter)` 根治 AI 仲裁幻觉与越权放行。
6. **真实验证闭环（5 轮盲测 + 1,043 条公网真实数据 + 91s V3.3 实拍宣传片）**：不依赖单一自建集自嗨，经过 7 个独立公网数据源 3 轮真实打磨与留出集盲验，真实缺陷闭环可追溯。

---

## 3. 核心源码目录地图（研发接手必看）

```text
c:\Users\baiji\Downloads\灵珠杯\
├── HANDOFF_FINAL.md                            # 本交接文档（工作区根目录）
├── PrismGuard_LingzhuCup2026_Final.zip         # 最终合规参赛总包 (42.90 MB, 107 文件)
├── prism-gateway\                              # 网关主工程（前后端 + 模型 + 基准 + 交付物）
│   ├── start.ps1 / start.sh                    # Windows / Linux-macOS 一键离线启动脚本
│   ├── README.md / NOTICE.md / EVOLUTION_LOG.md / HANDOFF.md
│   ├── backend\
│   │   ├── app\
│   │   │   ├── main.py                         # FastAPI 主入口（OpenAI/Anthropic/MCP/File/Console 路由 + 多轮历史保形状态机）
│   │   │   ├── config.py / schemas.py          # 运行时策略与 Pydantic 契约
│   │   │   ├── mcp_server.py                   # MCP 2025-03-26 Streamable HTTP + stdio 工具服务（4 工具 + 零泄露资源）
│   │   │   ├── engine\
│   │   │   │   ├── kb_store.py                 # 敏感原型库 & 公开白名单库（SQLite + 原子热更新）
│   │   │   │   ├── l1_scanner.py               # AC 自动机 + 跨行业物理量纲去重 Fail-Closed + 双向光刻波长豁免
│   │   │   │   ├── l2_semantic.py              # bge-small-zh-v1.5 int8 ONNX + 防稀释子窗 + Self-IDF Top-14 预筛
│   │   │   │   ├── oss_detectors.py            # L0 校验和/高熵 + 20x AC 后缀锚定零样本 NER + 中英结构化 PII + Presidio/GLiNER 适配
│   │   │   │   ├── smuggling_guard.py          # Base64/Hex/URL 递归偷渡解包 + OpenSSL/PGP/加密 Office 强密文 403
│   │   │   │   ├── skeleton_arbiter.py         # 零真值骨架脱敏 + 单调不可降级仲裁防幻觉锁
│   │   │   │   └── decision.py                 # Strict / Smart Cloak 分层决策状态机
│   │   │   ├── cloak\
│   │   │   │   ├── vault.py                    # SQLite WAL 跨进程隔离会话 Vault + 三档保形 + 假名池 + 千分位锚点 + 精度传播吸附
│   │   │   │   ├── scaler.py                   # 四类量纲分流保形器（wide/same_magnitude/PAPILLON）
│   │   │   │   ├── sse_restorer.py             # SSE 流式逆运算状态机（精确锚点 -> 比较价差联动 -> 外部均价守卫 -> 派生吸附）
│   │   │   │   └── file_gateway.py             # 零依赖多格式文档解析与同因子整表脱敏网关 (.csv/.xlsx/.docx/.txt/.md/.json)
│   │   │   └── proxy\
│   │   │       ├── upstream.py                 # 复连池 httpx + OpenCode Go 推理模型 headroom/重试/显式 502 + 离线高拟真 Mock
│   │   │       └── audit.py                    # SQLite WAL 脱敏审计库
│   │   └── tests\                              # 82 项自动化 pytest（4 个核心测试模块，Windows & Linux 100% PASS）
│   ├── frontend\                               # React 18 + Vite + TS + Tailwind + ECharts 浅色光学精密工作台（已构建 dist/）
│   ├── models\bge-small-zh-v1.5-int8\          # 离线 int8 ONNX 模型 (22.90 MB, MIT)
│   ├── benchmarks\                             # 4 套仿真集 + report_latest.json + cross_os_linux_repro.json + real_web_thirdparty_eval.json
│   ├── docs\PrismGuard_V33_作品说明书.pdf       # 8 页 16:9 竞赛作品说明书 (4.16 MB)
│   ├── demo\PrismGuard_V33_Demo.mp4            # 90.88s 1080p V3.3 官方宣传片快启部署版 (22.52 MB)
│   ├── demo\PrismGuard_V33_Demo_Transcript.json# 18 场景旁白 + 26 条字幕 + V3.3 实测指标校验清单
│   └── scripts\                                # judge_eval.py / capture_evidence.py / build_competition_pdf.py / sync_readme_metrics.py
└── prism-promo\                                # Remotion 4.0.484 官方宣传片工程（含双 CRF18 母版 + 动效工作台配置 workbench.ts）
```

---

## 4. 评测与盲测演进完整档案

### 4.1 五轮锁定裁判盲测演进（`kimi-k3.1-pro`，`temperature=0`）

| 轮次 / 代次 | 总分 | 相对上代 | 红线 | 五维（需求/功能/创意/体验/路演） | 关键实质闭环 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| Gen 1 → Gen 4 | 75 → 93 | +18 | 0 | `14 / 23 / 19 / 23 / 14` | MVP → 合规清零 → 公式逆还原与商业 UI → 真实 Presidio 与多副本 WAL |
| **盲测 R1 (Gen 5)** | **75** | -18 | **1 (Redline 5)** | `14 / 23 / 19 / 23 / 5` | V3.3 全能力首次盲测：检出测试文件 3 处 `sk-` 字面量与 300B Live 推理模型 token 耗尽空流 |
| **盲测 R2 (Gen 6)** | **93** | **+18** | **0** | `14 / 23 / 19 / 24 / 13` | 清零密钥扫描；修复 `upstream.py` 6144→10240 + 显式 502 跑通双 Live 300B/30B；L2 防稀释子窗+Self-IDF 使 2K–60K 无线索 60%→100%；三步外部均价守卫；自重叠假名切片修复；1000 并发 + 双进程 WAL |
| **盲测 R3 (Gen 7)** | **93** | 0 | **0** | `14 / 23 / 19 / 24 / 13` | 跨行业物理量纲 Fail-Closed 不变量（高危 0 漏放）；前向舍入吸附根治 `0.92亿→1.05亿` 至精确 `1.04亿元`；中文调优 Presidio 基线 + 真实 ASGI HTTP 延迟 + 500 次精度审计；统一 V3.3 交付与 UTF-8 日志 |
| **盲测 R4 (Gen 8)** | **93** | 0 | **0** | `14 / 23 / 19 / 24 / 13` | 公开光刻波长防误伤使 6 行业 48 样本零样本达 `F1=100%, FPR=0%`；热更新收益实验 `+90.0pp`；`CN_ORG_RE` AC 后缀锚定提速 20× 将 60K P99 压至 `69.79 ms`；5 篇 50 注点非重复长文；部署异构 Linux 复跑存证 |
| **盲测 R5 (Gen 9)** | **93** | 0 | **0** | `14 / 23 / 19 / 24 / 13` | Step 1.5 比较价差联动根治 Live `0.0236→0.02元/W`；`orig_use_commas` 使跨行业 SSE `14/14`；NonRep 5 篇压至 `P95=73.62 ms`；4-vCPU Linux 跑通完整 `pytest` + NonRep (`P95=86.49 ms`) + 并发 (`186 QPS`)；集成页结构化视图 |

### 4.2 第三方真实公网数据三轮验证（1,043 条，严格拆分 Dev vs 未见留出集）

| 真实公网数据集（来源） | 指标 | Round 1 零调参<br>（Dev 集） | Round 2 通用修复<br>（Dev 集） | **Round 3 未见留出集**<br>（严格隔离） | 延迟 P95 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`wan9yu/pii-bench-zh`**（中文 PII，400 条） | 敏感召回率 | `87.5%` (175/200) | **`98.5%`** (197/200) | **`100.0%`** (200/200) | **`5.71 ms`** |
| **`arXiv.org`** 光伏/钙钛矿/EUV 论文（30 篇） | 公开论文放行率 | `46.7%` (7/15) | **`100.0%`** (15/15) | **`93.3%`** (14/15，0 误 403) | `25.05 ms` |
| **`suolyer/webqa`**（中文公开问答，100 条） | 无害放行率 | `96.0%` (48/50) | `96.0%` (48/50) | **`96.0%`** (48/50，0 误 403) | `39.09 ms` |
| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答，100 条） | 无害放行率 | `92.0%` (46/50) | `92.0%` (46/50) | **`96.0%`** (48/50，0 误 403) | `19.45 ms` |
| **`zh.wikipedia.org`**（中文科技/企业词条，13 篇） | 0 误 403 阻断 | 1 次误 403（EUV） | **0 次误 403** | **0 次误 403** | `41.97 ms` |
| **`nvidia/Nemotron-PII`**（英文企业 PII，200 条） | 内置 / **Presidio 插件** | `32.0%` / `92.0%` | `51.0%` / **`96.0%`** | `60.0%` / **`96.0%`** | `41.4` / `102.9 ms` |
| **`ai4privacy/pii-masking-200k`**（英文 PII，200 条） | 内置 / **Presidio 插件** | `9.0%` / `70.0%` | `27.0%` / **`72.0%`** | `27.0%` / **`78.0%`** | `20.6` / `41.7 ms` |

- **真实 4 轮有状态对话回归**：`T1 晶科 2024 公开年报 924.71亿元 (PASS)` → `T2 留出集真实中文 PII (CLOAK，0 泄漏)` → `T3 未公开内部 100亿/80亿测算 (CLOAK，精准还原 20.00亿元，助手泛用建议不误熔断)` → `T4 中试线 TOPCon 工艺卡攻击 (HTTP 403 BLOCK)`，抽测 10 条留出真实中文 PII 脱敏→还原 **`10/10` 精确复原、`0` 泄漏**。

---

## 5. 双操作系统实测性能矩阵

| 评测项 | Windows 开发机 (`report_latest.json`) | 独立 4-vCPU / 3.8 GB Debian Linux (`jp-any`) |
| :--- | :--- | :--- |
| **自动化测试** | **`82 / 82 PASSED`** (`58.40 s`) + Playwright `15/15` | **`82 / 82 PASSED`** (`34.88 s`, `returncode=0`) |
| **主集 (`n=125`) Strict / Smart** | `F1=100%, FPR=0%, P95=4.40 ms` / 三级 `100%`, `P95=5.34 ms` | `F1=100%, FPR=0%, P95=10.44 ms` / 三级 `100%`, `P95=9.08 ms` |
| **多基线同集对照 (`n=125`)** | 正则 `80.00%` ｜ Presidio 原版 `38.02%` ｜ Presidio-ZH `71.14% (FPR 3.33%)` ｜ 纯 LLM `99.47% (P95 2,897.43 ms)` | — |
| **6 行业零样本 (`n=48`) / 热更新 (`n=16`)** | `F1=100%, FPR=0%`, SSE `14/14` / `+90.0pp` (`69.66 ms`) | `F1=100%, FPR=0%`, Smart `100%`, `P95=9.65 ms` |
| **60K 长文 / 非重复长文无线索** | 60K `P99=69.79 ms` / 5 篇 50 注点 `P95=73.62 ms, P99=80.51 ms` | 60K `P99=51.64 ms` / 10 注点 `P95=86.49 ms, P99=86.69 ms` |
| **真实 HTTP 入口 & 并发吞吐** | `/inspect P95=8.07 ms` ｜ `BLOCK 403 P95=17.27 ms` ｜ 16 并发 **`1,001.3 QPS`** ｜ 双进程 WAL `80/80` | `systemd :8083 /inspect P95=20.79 ms` ｜ 4 并发 **`186.0 QPS (P95=48.16 ms)`** |

---

## 6. 线上运维与本地开发命令速查

### 6.1 线上公网服务器（`jp-any` / `http://64.83.34.29:8083`）

```powershell
# 1. 健康探活（确认 version 3.3.0 & status ok）
Invoke-RestMethod http://64.83.34.29:8083/api/v1/health | ConvertTo-Json -Depth 4

# 2. 验证 91s 官方宣传片 HTTP 206 流式播流
curl.exe -s -r 0-1023 -D - -o NUL http://64.83.34.29:8083/demo/prismguard-v33-demo.mp4

# 3. 查看线上 systemd 状态与日志
ssh -o ConnectTimeout=15 -o BatchMode=yes jp-any "systemctl status prismguard.service --no-pager; journalctl -u prismguard.service -n 40 --no-pager"

# 4. 在 4-vCPU Linux 上复跑全量 82 项 pytest
ssh -o ConnectTimeout=15 -o BatchMode=yes jp-any "cd /home/ai-hacks/prism-gateway && .venv/bin/python -m pytest -q backend/tests"

# 5. 重启线上服务
ssh -o ConnectTimeout=15 -o BatchMode=yes jp-any "sudo systemctl restart prismguard.service && sleep 2 && systemctl is-active prismguard.service"
```

### 6.2 本地网关开发、评测、说明书与一键启动（`prism-gateway`）

```powershell
cd "c:\Users\baiji\Downloads\灵珠杯\prism-gateway"

# 一键启动（单端口托管 API + frontend/dist + 宣传片）
.\start.ps1

# 前端生产构建
cd frontend; npm run build; cd ..

# 运行全量 82 项 pytest
.\.venv\Scripts\python.exe -m pytest -v backend/tests

# 重跑多基线基准 + 自动同步 README + 重编 8 页 V3.3 说明书 PDF
$env:PYTHONUTF8="1"
.\.venv\Scripts\python.exe benchmarks/run_eval.py
.\.venv\Scripts\python.exe scripts/sync_readme_metrics.py
.\.venv\Scripts\python.exe scripts/build_competition_pdf.py
```

> **Linux / macOS 一键启动**：`chmod +x start.sh && ./start.sh`

### 6.3 91s 官方宣传片与可视化动效工作台（`prism-promo`）

- **成品文件**：
  - 竞赛与网页快启版（22.52 MB，H.264 faststart + AAC 160k）：`prism-gateway\demo\PrismGuard_V33_Demo.mp4`
  - 高码率双母版（CRF 18，各 42.2 MB）：`prism-promo\out\prismguard-v33-demo.mp4`（含 BGM）｜ `prism-promo\out\prismguard-v33-demo-nobgm.mp4`（无 BGM 纯配音音效）
- **可视化多轨精调工作台**：`http://localhost:5198/?import=project`（如需重新拉起执行 `node "C:\Users\baiji\.gemini\config\skills\video-shotcraft\workbench\scripts\open.mjs" "c:\Users\baiji\Downloads\灵珠杯\prism-promo"`）
- **命令行重新合成旁白 / 字幕 / 渲染成片**：
  ```powershell
  cd "c:\Users\baiji\Downloads\灵珠杯\prism-promo"
  uv run --with edge-tts --with numpy python scripts/generate_voiceover.py
  uv run --with numpy python scripts/align_subtitles.py
  npx remotion render src/index.ts PrismGuardPromo out/prismguard-v33-demo.mp4 --codec=h264 --crf=18 --audio-codec=aac --audio-bitrate=192k
  ```

---

## 7. 最终交付资产清单（含实测体积与 SHA256）

| 资产名称 | 路径 | 体积 | 校验摘要与说明 |
| :--- | :--- | :---: | :--- |
| **最终参赛单包（直接提交）** | `c:\Users\baiji\Downloads\灵珠杯\PrismGuard_LingzhuCup2026_Final.zip` | **`42.90 MB`** (`107` 文件) | 校验值见同目录 `PrismGuard_LingzhuCup2026_Final.zip.sha256`；`<100 MB`、密钥扫描 0 命中、README 链接 100% 有效 |
| **8 页 16:9 作品说明书** | `prism-gateway\docs\PrismGuard_V33_作品说明书.pdf` | `4.16 MB` | `SHA256: 21a64344dde3f6a9...`，Chromium 无头直出 |
| **91s V3.3 官方宣传片** | `prism-gateway\demo\PrismGuard_V33_Demo.mp4` | `22.52 MB` | `SHA256: c70c832ee162a957...`，1080p @30fps，18 场景全量 V3.3 实拍 |
| **宣传片旁白/字幕清单** | `prism-gateway\demo\PrismGuard_V33_Demo_Transcript.json` | `0.02 MB` | 18 段旁白 + 26 条声学对齐字幕 + V3.3 指标校验 |
| **离线 int8 ONNX 模型** | `prism-gateway\models\bge-small-zh-v1.5-int8\model_quantized.onnx` | `22.90 MB` | MIT 许可，纯 CPU 语义向量引擎 |
| **Windows / Linux / 真实公网存证** | `prism-gateway\benchmarks\report_latest.json`、`cross_os_linux_repro.json`、`real_web_thirdparty_eval.json` | `0.07 MB` | 三套完整客观评测存证随包提交 |
| **本完整交接手册** | `HANDOFF_FINAL.md` & `prism-gateway\HANDOFF.md` | ~`17 KB` | 工作区、参赛 ZIP 与线上服务器三端完全一致 |

---

## 8. 诚实工程边界与决赛答辩 Q&A 速查

### 8.1 主动亮明的 4 项诚实工程边界
1. **线性保形精度界**：500 次随机因子实测中，前向舍入吸附使 98% 的 10% 派生增量精确复原；剩余 ~2% 低因子（$k < 0.55$）多候选碰撞例叠加最终两位小数输出量化，总展示误差界为 $(0.5 \times 10^{-d})/k + 0.5 \times 10^{-d}$——零容忍账目切 **PAPILLON 符号槽位模式（0.0000 误差）** 或 **Strict 模式**。
2. **中英双语 NER 精准度权衡**：默认 `builtin_zero_shot` 为中文企业优化（中文真实 PII 留出集 `100%` 召回、arXiv/WebQA/FinGPT `93%–96%` 高放行率、`P95 5–25 ms`）；英文人名/病历类长文 PII 原生召回 `27%–60%`，一键切换内置 `presidio` 插件可拉升至 `78%–96%`，但会相应引入 Presidio 自身在英文科普/财经上的误报（按需按租户选择即可）。
3. **无外部提示的同币种假设值边界**：当模型在纯内部营收分句中自行虚构一个无任何「行业/同行/公开」提示词的同币种数字时，与内部假设派生值在数学上不可区分，系统标示溯源提示，高敏场景走 PAPILLON 彻底规避。
4. **图像通道不内置重型 OCR**：为死守纯 CPU `<100 ms` 与单包 `<100 MB` 红线，网关入口对图像采取确定性 Fail-Closed 门控（`block` 模式 0 字节拦截），防止员工用截图绕过纯文本过滤。

### 8.2 高频评委追问 15 秒应答卡片
- **Q1：「每次接入新企业都要手工导词条吗？」**  
  不需要全靠词条：未登记企业名、跨行业物理制造量纲、高熵密钥、中英结构化 PII 与隐晦改写均由零样本引擎自动拦截（6 行业 48 样本零样本 `F1=100% / FPR=0%`）；只有企业独创无特征内部代号（如项目暗号）才需要导词库，上传 CSV/JSON **`69.7 ms` 原子热更新**即从 `10% → 100%` 生效，无需重训模型。
- **Q2：「你们只用自己造的仿真数据测过吗？真实网上数据测过没有？」**  
  测过了。除了自建仿真脱敏集外，我们还从 HuggingFace、arXiv 和中文维基百科拉取了 **7 个独立第三方真实公开数据源、共 1,043 条语料**并严格拆分未见留出集做 3 轮验证：留出集 200 条真实中文 PII（`wan9yu/pii-bench-zh`）召回 **`100.0%` (`P95=5.71 ms`)**、留出 arXiv 光伏/半导体论文放行 **`93.3%`（0 误 403）**、WebQA/FinGPT 放行 **`96.0%`**，并在 4 轮真实有状态对话中验证了「公开年报放行 → 真实 PII 保形 → 内部财报保形 → 工艺卡 403 熔断」全闭环（完整结果已写入 `benchmarks/real_web_thirdparty_eval.json` 随包提交）。
- **Q3：「员工上传 Excel/Word 或用 Base64/加密文件发给 AI 怎么防？」**  
  办公文档走纯标准库零依赖脱敏网关（`/api/v1/files/cloak`），本地解包逐行/逐格走同一套引擎，命中工艺整份 HTTP 403 熔断，财务表全表同因子保形下载并支持一键本地还原；Base64/Hex/URL 编码偷渡自动递归解包拦截；OpenSSL/PGP/加密 Office 黑盒强密文直接 Fail-Closed HTTP 403 阻断。
- **Q4：「大模型新算出来的衍生数字怎么还原？会不会把行业公开均价也错除了？」**  
  SSE 状态机分四步处理：先精确锚点吸附，再对比较价差（如 `较行业平均 0.70元/W 低 0.02元/W`）做 `pairwise_diff` 联动，接着由分句局部外部语境守卫保护行业/同行基准绝不误除，最后用前向舍入精度传播吸附还原衍生毛利与增量；极敏账目切 PAPILLON 符号槽位，云端 0 精确金额出境、本地 0 误差回填。
- **Q5：「你们的性能数据是不是只在一台高配 Windows 电脑上跑的？」**  
  不是。我们同步部署在 **4 vCPU / 3.8 GB 内存的低配 Debian Linux 6.1 服务器**（公网可访问 `http://64.83.34.29:8083`）上独立跑通了全部 **`82/82 pytest` (`34.88 s`)**、全部核心与跨行业基准（`P95 8.35–10.91 ms`）、60K 长文（`P99 51.64 ms`）、非重复长文（`P95 86.49 ms`）与 4 并发 `186 QPS`，存证固化在 `benchmarks/cross_os_linux_repro.json`。
