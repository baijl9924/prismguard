# PrismGuard（棱镜护盾）V4.0 · 改一行 URL 接管全公司 AI，研发工艺秒拦、财务脱敏算账、降本 99.8%

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **2026 浙商灵珠杯 · 命题 07（晶科能源《AI 赋能企业智能体效能与安全》方向二：敏感信息网关拦截）· 个人参赛 · MIT 开源**  
> **配套交付物直达**：[V4.0 架构说明书 PDF](docs/PrismGuard_V40_作品说明书.pdf) · <!-- DEMO_LINK_START -->[V4.0 实拍功能演示片](demo/PrismGuard_V40_Demo.mp4)<!-- DEMO_LINK_END --> · [第三方许可与原创声明](NOTICE.md) · [运维交接手册](HANDOFF.md) · [多代演进日志](EVOLUTION_LOG.md) · [MIT 许可](LICENSE)

---

## 评委 60 秒盲审导览（大赛无独立说明框 · 核心要点速查）

### 1. 官方命题 07 方向二逐条对齐清单
<!-- ALIGN_START -->
| 命题官方考核项（企业业务视角） | PrismGuard V4.0 实证闭环（代码、真实大模型抓包与评测全量可复现） |
| :--- | :--- |
| **研发工艺卡秒拦不误伤**<br>（杜绝“生成完再扫”信息已发出） | 员工误贴工艺配方、生产密钥或编码偷渡，入口 **`<3 ms`** 硬熔断（`HTTP 403`，**0 字节外发**）；日常开发代码（SQL/UUID/localhost）与公开光伏论文/教材不误伤（arXiv 论文 **100%** 放行）。 |
| **财务用真大模型算账不漏底价**<br>（解决静态 `***` 打码毁算术痛点） | 财务把真实客户名与报价发给真实云端大模型（已完成 `deepseek-v4.1-flash` + `kimi-k3.1-pro` 双厂商 5 组实拍抓包），云端全程只见假名与等比缩放假数，客户端毫秒级无损还原真实金额与毛利率；反复探测满 3 次或混入上市年报对比时自动升级零精确数隔离。 |
| **单机纯 CPU `<100 ms` 且降本 99.8%** | 主集 P95 **`18.08 ms`**、60K 超长文 P99 **`71.76 ms`**、4 线程 14K 长文并发 **`P95 91.76 ms` / `P99 97.86 ms`**（召回 `50/50`）；单进程稳态 1–8 并发全线 `<100 ms`（16 线程极限突发 `326.2 QPS`，生产高并发按 `PRISM_WORKERS=2~4` 多进程水平扩容，4 Worker 单进程 RSS 仅 ~274 MB）；千次仅 **`$0.0002`**，较云端审查（`$0.0652`）降本 **`99.7%`**。 |
| **零调参盲测与多场景准确度实证** | **独立光伏企业盲测（n=120，SHA256 冻结零调参）** F1 **`95.93%`**（召回 `98.33%`，正则基线 `78.43%`，P95 `33.31 ms`）；**1,897 条公网语料**（全新未触碰 Round 5 盲测 n=427 综合 F1 `95.33%`） 透明公开全量错例；**80 条企业零魔法词回归集** F1 **`100.00%`**（正则 `53.33%` / Higress 本地规则模拟 `56.67%` / 真装 Presidio `20.00%` / 纯LLM `100.00%` (`5938ms`)）；静态打码算术保留 **`0%`** vs 本方案 **`100%`**。 |
| **5 分钟接管全公司 AI & 反哺生态** | 仅改一行 `base_url` 即接管 OpenAI（含 `/v1/responses`）、Claude、Cursor、MCP 与 Excel/Word/PPT/PDF；内置 **`GET /api/audit/export-labeled`** 一键导出零明文打标语料，直接反哺方向一对话打标与方向三模型评测。 |
<!-- ALIGN_END -->

### 2. 一键离线复现命令（零外网 / 零 API Key 即可完整验收）
```powershell
# Windows PowerShell：一键复跑后端 pytest + 前端 Vitest + OOD/V4.0 算法验收；一键离线启动控制台
.\verify_all.ps1
.\start.ps1
```
```bash
# Linux / macOS：一键验收与离线启动（或使用 docker compose up -d --build）
chmod +x verify_all.sh start.sh && ./verify_all.sh && ./start.sh
```

### 3. 60 秒标准路演逐字稿（盲审 / 现场答辩直用）
<!-- PITCH_START -->
> **【0–12s · 企业真实痛点】** 各位评委好，我是 PrismGuard 棱镜护盾作者。晶科能源这类制造企业用大模型最怕两件事：研发误贴工艺卡泄露核心参数，财务发报表怕漏客户底价；可传统规则误杀开发代码，直接打星号又让大模型算不了账，请云端大模型审核动辄 2 秒还贵几百倍。  
> **【12–30s · 业务闭环：研发秒拦 + 财务真大模型算账】** 我们把安全网关放在企业内网请求入口，纯 CPU 毫秒级分流：研发贴工艺配方、生产密钥或拆包偷渡，3 毫秒内直接阻断，云端零字节触达；财务发客户报价与营收给真实 DeepSeek 等云端大模型，网关自动换假名、按隐藏系数等比缩放数字，云端照常算出净营收与毛利率，返回瞬间在内网无损还原真实金额；若遇反复探测或混入上市年报对照，自动升级零精确数字隔离。  
> **【30–48s · 省钱账与硬核盲测】** 算一笔落地账：单机纯 CPU 平均十几毫秒完成全检（60K 长文 P99 `71.8ms`，单进程 1–8 并发稳态全线 `<100ms`，高并发支持多进程水平扩容），千次成本仅 `$0.0002`，比云端审核降本 **`99.7%`**；独立光伏场景零调参盲测 F1 达 `95.93%`（召回 `98.33%`、P95 `33.3ms`），叠加 1,897 条公网盲测与 80 条企业回归集，全部实测与错例一键离线可复跑。  
> **【48–60s · 5 分钟接管全公司 AI】** 落地零改造——只需改一行 `base_url`，5 分钟即可无感接管 OpenAI、Claude、Cursor、MCP 及 Excel/Word/PPT/PDF 文档，还能一键导出脱敏打标语料反哺企业模型评测。请各位评委检阅。
<!-- PITCH_END -->

<!-- LIVE_PROOF_START -->
### 真实云端大模型脱敏算账实录（Live Proof · 真实连接 `deepseek-v4.1-flash + kimi-k3.1-pro` 跨厂商抓包，非 Mock）

> **实测可验**：完整抓包存证于 [`benchmarks/live_llm_conformal_proof.json`](benchmarks/live_llm_conformal_proof.json)（并在 Web 控制台首页一键直达基准页置顶核验）。以下 **5 组**请求直接穿透 PrismGuard 连往真实云端 `deepseek-v4.1-flash + kimi-k3.1-pro`，**真实客户名与财务原值 0 字节出网，客户端流式还原 100% 校验通过**：

| 业务场景 | ① 员工真实输入（内网） | ② 抓包：云端真实模型实际所见（0 字节泄密） | ③ 网关流式还原结果（员工最终所见） | 本地检测 |
| :--- | :--- | :--- | :--- | :---: |
| **财务报价算毛利**<br>（`deepseek-v4.1-flash` · `k=1.6786`） | 客户 `慕尼黑星耀能源`：营收 `24.00亿元`、成本 `18.72亿元`、返点 `0.48亿元` | 换假名 `瑞湾物流股份` + 假数 `40.2864 / 31.4234 / 0.8057亿元`；云端算出净营收 `39.4807亿元`、毛利 `8.0573亿元` (`20.00%`) | **`慕尼黑星耀能源`**：净营收 **`23.5200亿元`**、实际毛利 **`4.8000亿元`**、毛利率 **`20.00%`**（4 位精度零误差） | `28.15 ms` |
| **多量纲单瓦价差与敏感性**<br>（`元/W` + `亿元` 同步） | `华光光伏有限公司`：指导价 `0.70元/W`、特批底价 `0.61元/W`；营收 `12.50亿元`、成本 `10.00亿元` | 换假名 `南澜投资控股` + 假数 `1.1567 / 1.008元/W` 与 `20.6562 / 16.525亿元`；云端算出价差 `0.1487元/W`、毛利 `4.1312亿元`、1%敏感性 `0.16525亿元` | **`华光光伏有限公司`**：价差 **`0.0900元/W`** (`12.86%`)、毛利 **`2.5000亿元`** (`20.00%`)、1%成本敏感性 **`0.10000亿元`** | `30.44 ms` |
| **公开年报锚点防反推**<br>（自动升档 PAPILLON 隔离） | 对照 `隆基绿能` 公开年报 `1294.98亿元`，分析 `华光光伏` 内部营收 `25.00亿元` / 成本 `20.00亿元` | 自动侦测公开年报锚点，切零精确数模式：仅发 `[[FIN_1]]`（千亿龙头盘面）与 `[[FIN_2]]`/`[[FIN_3]]`/`[[FIN_DIFF]]`（数十亿成长盘面 + `20.00%`） | 全文 **14 处锚点**无损回填为 **`隆基绿能 1294.98亿元`**、**`华光光伏 25.00/20.00亿元`**、毛利 **`5.00亿元（50,000万元）`** 与增量 **`0.50亿元`** | `31.37 ms` |
| **研发工艺卡硬阻断**<br>（0 字节外发对照） | 中试线 TOPCon 硼扩散 `848℃`、`260 sccm`、`1.35nm`、`115 Ω/sq` | **入口 `HTTP 403` 硬熔断，未向云端发送任何字节（`0 Bytes`）** | 员工立即收到合规阻断提示，核心中试配方零外泄 | **`0.73 ms`** |
| **跨厂商模型无关对照**<br>（`kimi-k3.1-pro` · `k=1.7628`） | 未入词库新客户 `奥斯陆极光能源有限公司`：营收 `30.00亿元`、生产成本 `22.50亿元`、物流保险 `1.50亿元` | 换假名 `衡康投资控股` + 假数 `52.884 / 39.663 / 2.6442亿元`；Kimi 算出总成本 `42.3072亿元`、利润 `10.5768亿元` (`20.00%`) | **`奥斯陆极光能源有限公司`**：总成本 **`24.0000亿元`**、税前利润 **`6.0000亿元`**、利润率 **`20.00%`**（零误差） | `27.45 ms` |
<!-- LIVE_PROOF_END -->

### 4. 个人原创贡献边界与第三方开源组件速查（完整清单见 [NOTICE.md](NOTICE.md)）
- **个人原创核心边界**：独立主导系统架构、隐私代数建模与全部核心代码实现——包含五层规范化/防偷渡/段落级 L1/运行时公开实体 Trie/白化 BGE L2 + Mondrian 全链路 Split Conformal（`backend/app/engine/`）、类 FF1 Prϵϵmpt FPE + RootGuard 零明文量化 HMAC 暴露预算账本 + AES-256-GCM 密库 + 结构感知 `StreamRestorer` + Office/PDF 网关（`backend/app/cloak/`）、共享 SQLite WAL/密钥基础设施与组合根（`backend/app/infra/`、`backend/app/runtime.py`）、`GovernanceGateway` + 无状态 `ProtocolCodec` 多协议网关（`backend/app/proxy/`、`backend/app/routes/`）、零 ECharts 光学工作台（`frontend/src/`）及独立光伏盲测/企业零魔法词回归集/竞品/1,897 公网（含全新未触碰 Round 5 盲测 n=427）评测体系（`benchmarks/`）。合理使用 AI 编程助手辅助编码、测试扩写与排版，所有指标均由脚本实测直读，绝无虚构。
- **第三方开源组件许可速查**：**MIT**（FastAPI、Pydantic、ONNX Runtime、`BAAI/bge-small-zh-v1.5` INT8、Presidio、React、Vite、Tailwind、Vitest、pytest）；**BSD-3-Clause**（Uvicorn、HTTPX、pyahocorasick、NumPy、pypdf、psutil）；**Apache-2.0**（Tokenizers、cryptography、Playwright、python-multipart）；**PSF-2.0**（defusedxml）；**OFL-1.1**（IBM Plex 离线字体）；**ISC**（Lucide Icons）；**MIT-CMU**（Pillow）。项目以 **MIT License** 开源，零拷贝无许可代码。

---

## 一、企业三大业务痛点与技术护城河

制造与研发企业在全面铺开大模型时，核心卡在三笔现实业务账：
1. **研发不敢用（怕工艺配方与生产密钥外泄）**：工程师随手把中试线工艺卡、数据库密码或编码片段贴进 AI，等大模型“生成完再审”信息已经发出；传统正则又频频误杀 SQL/代码与公开学术论文，导致研发绕开网关；
2. **财务用不了（传统 `***` 打码毁掉算术推理）**：把客户名和金额全部打星号后，云端大模型根本算不出毛利额、单瓦价差与敏感性分析；员工被迫把真报价明文贴给云端；
3. **运维买不起（云端大模型审查慢且贵 650 倍）**：每条请求多花 2 秒以上且按 Token 计费（每千次约 `$0.0652`），还必须先把明文发给云端审核 API，形成二次泄密风险。

**PrismGuard V4.0 给出的落地答案**：单机纯 CPU 内网部署（`<100 ms`、每千次 `$0.0002`、降本 **99.7%**），**仅改一行 `base_url` 5 分钟接管全公司 AI 工具**——高危工艺卡与密钥入口 `<3 ms` 硬阻断（0 字节外发），财务报价经等比保形缩放发往真实云端大模型算完再毫秒还原，让安全与业务效率兼得。

### 技术护城河：V4.0 五层纯 CPU 引擎与隐私代数架构
- **五层纯 CPU 纵深检测与 Split Conformal 风险路由（`L0 & 规范化前置 → 5 层防偷渡与图像隐写 → 段落级 L1 & 运行时公开实体 Trie → 白化 BGE L2 + Split Conformal → Async Monotonic Arbiter`）**：
  - **规范化前置 + L0 硬锁**：先执行 7 类 Unicode NFKC/BiDi/Tags/同形字与 Markdown 紧邻反引号规整，再送入防偷渡与 L0/L1，彻底封堵 `\u200b` 拆键、`sk-live-`/`sk-or-v1-`/`sk-svcacct-`/SendGrid `SG.`/`Authorization Bearer`、ROT13 PEM、反转密钥、`\xNN` Hex、空距/数组 Base64 与合法 PNG `tEXt`/`iTXt` / JPEG EXIF 元数据隐写；
  - **语言无关代码语法防误杀 + 运行时公开实体白名单 + 双语默认英语 PII**：词边界修复消除 `UUID`/`efficiency`/`electron` 误 403，以语言无关的编程语法（注解/泛型/块定义/查询语句/蛇形标识符密度）与国际技术标准模式（IEC/ISO/UL/RFC/IFRS 等）替代硬编码框架白名单，消除未见开发代码（Terraform/Spring/GraphQL/DuckDB/Django）误判；反转公开名企默认逻辑并支持 `GET/POST/DELETE /api/public-entities` 运行时热增删；严格段落级豁免防跨段投毒，多行 YAML/JSON/表格配方跨行聚合硬阻断；**高密战略文本防部分脱敏泄露门控**杜绝绝密裁员/搬迁文本因少量工号命中而走 `CLOAK` 明文外发；支持 `CNY/W`、`RMB/W`、`USD/W` 全量纲单瓦成本识别；精确延迟与 Round 5 / 光伏盲测明细见下文第四节自动同步实测表；
  - **多会话 ONNX 池化白化 BGE L2 + Mondrian 类别条件全链路 Split Conformal（ACL 2025 / SCoRE 2026）**：22.9 MB `bge-small-zh-v1.5` int8 ONNX 采用物理核感知的多会话池化与短脉冲严格 FIFO 合并（4 线程 14K 长文并发全线 `<100 ms`、召回 `50/50`、0 丢弃），减去原型库均值中心化白化抑制余弦各向异性（`<0.05 ms`）；基于 $n=216$（每类 72 条）校准语料计算 Mondrian 类条件有限样本分位点 $\hat{q}_\alpha = \text{Quantile}_{(1-\alpha)(1+1/n)}$（坦诚披露：每类 72 条导致 $\alpha=0.01$ 保守全弃权，实测覆盖与 Round 5 1,000 次 Bootstrap 分布偏移数据见第四节）；
  - **跨轮分片联检**：分离 `tools[]` 元数据防止工具定义挤占对话窗口，跨 Assistant 回复抽取并拼接用户轮次 ASCII/Base64/密钥片段，拦截跨 3 轮拆键与分片 Base64 偷渡。
- **V4.0 隐私代数：类 FF1 Prϵϵmpt FPE + RootGuard 量化暴露预算 + 可证两阶段误差界**：
  - **Prϵϵmpt 风格类 FF1（FF1-Inspired）6 轮 HMAC-Feistel 格式保持加密（受 NDSS 2026 启发，`cloak/fpe.py`）**：轻量 6 轮 HMAC-SHA256 循环走步 Feistel 网络（非 NIST 标准 10 轮 AES-FF1）严格双射加密手机号、银行卡、身份证与企业工单/项目号（`EMP-`/`ORD-`/`INV-`/`PRJ-`），格式保真 **`100%`**、流式无损还原 **`100%`**、P95 **`< 0.06 ms`**；
  - **RootGuard 启发式跨会话量化 HMAC 暴露预算自动升档（受 ACL 2026 DP3/RootGuard 启发，`cloak/privacy_budget.py`）**：SQLite WAL 零明文 3 位有效数字相对分桶 HMAC 账本（抗 ±0.01% 微扰绕过；注：属零明文 HMAC 暴露计数账本，非正式 $(\varepsilon,\delta)$-DP 会计）追踪同一财务真值跨会话暴露次数，满阈值（默认 `budget_limit=3`）自动升档至 **PAPILLON `tier_symbolic`**（**0 精确金额字节外发**），彻底击碎 200 次跨会话统计平均/极值恢复攻击；
  - **可证两阶段量化误差界 & 复杂排版流式逆还原**：形式化 `total_error_bound = 0.005/k + 0.005`（500 试次包络率 **`100%`**，越界违例 **`0.0000`**）并写入每条派生 `RestoreTrace`；`StreamRestorer` 新增 Markdown 金融表格、LaTeX 公式、双端区间（`0.61-0.64元/W`）、多币种（`$12M`/`€5M`）、负值 PAPILLON 与 1 字符流式切分保护，N=200 仍稳居 **`< 2 ms`**。
- **全协议单调安全网关（新增 OpenAI `/v1/responses`）与全格式 Office/PDF 网关**：
  - **OpenAI `/v1/responses`（Codex CLI / Agents SDK）+ `/v1/chat/completions` + `/v1/embeddings`**：支持结构化 `input`、多租户 SQLite WAL `previous_response_id` 关联、原生流式透传还原与 404/501 自动回退；工具名使用 ASCII 安全别名防 400；全检 `stop`/`tool_choice`/`metadata`；
  - **Anthropic `/v1/messages` Extended Thinking**：精准追踪块类型先刷 `thinking_delta` 再发 `signature_delta`、支持 `redacted_thinking` 零误 403、透传 `anthropic-beta` 与嵌套 `tool_result` PDF 检测；
  - **MCP 2025-03-26 多 Worker WAL & 零 `restore_token` 泄露**：MCP 工具结果默认不再向云端暴露 `restore_token`；活跃会话落盘 SQLite WAL 支持 `PRISM_WORKERS > 1`；`/api/v1/restore` 严控租户命名空间；
  - **Office & PDF 深度脱敏**：支持行式 P&L Excel、公式白名单（保护 `VLOOKUP`/`=1-C2/B2`）、清除悬空 `calcChain.xml`、扫描 Word `<w:delText>`/图表/Excel 线程批注/PDF `/Annots`/`/AcroForm`/XMP 与混合图文 PDF 拦截，无改动段落 100% 保留原格式。
- **商用级 V4.0 安全工作台（零 ECharts · Vitest 32/32 · Playwright 24/24）**：
  - **真多轮透视台 + 红队攻防靶场 + 哈希链在线验签**：控制台支持跨轮持久会话与 4 位因子核对、一键演练跨 3 轮偷渡与 RootGuard 自动升档；集成页新增 6 向量红队靶场与纯前端 `.pdf`/`.pptx`/`.docx` 演示文件；策略中心集成 `GET /api/audit/verify` SHA-256 哈希链验签印章、Shadow 试运行看板、Conformal α/RootGuard/FPE 控件、Policy-as-Code JSON 导出导入与公开实体白名单管理。

---

## 二、快速启动、Docker 部署与全协议接入

### 1. 本地一键启动（Python >= 3.11，离线可用）
```bash
# Linux / macOS（自动创建 .venv；若缺少 frontend/dist 且已装 npm 则自动构建前端）
chmod +x start.sh && ./start.sh
```
```powershell
# Windows PowerShell
.\start.ps1
```
启动后访问 `http://127.0.0.1:8080`（存活探针 `GET /health`、`GET /api/v1/health`；Prometheus 指标 `GET /metrics`）。未填写 `UPSTREAM_API_KEY` 时自动以高拟真本地 Mock SSE 模式运行；复制 `.env.example` 为 `.env` 填入真实上游即可切 Live。

### 2. Docker / Docker Compose 生产部署
```bash
cp .env.example .env
# 在 .env 中设置 PRISM_ADMIN_TOKEN（非回环部署必配）与 PRISM_VAULT_KEY（推荐 32 字节密钥）
docker compose up -d --build
```
容器以非 root 用户 `prismguard` 运行，持久化卷挂载至 `/app/backend/data`（保存加密 Vault、持久化 KB 与脱敏审计库），内置针对 `GET /health` 的健康检查。

### 3. 主流 AI 工具无缝接入
- **OpenAI SDK / Codex CLI / Cherry Studio / Cline**：设置 `base_url="http://127.0.0.1:8080/v1"`，原生兼容 `/v1/chat/completions`、**`/v1/responses`（Codex CLI & Agents SDK）** 与 `/v1/embeddings`，自动支持 `tools`/`tool_calls`、多轮会话绑定与图像门控（`X-PrismGuard-Image-Guard: block|audit`）。
- **Anthropic / Claude Code**：
  ```bash
  export ANTHROPIC_BASE_URL=http://127.0.0.1:8080
  export ANTHROPIC_API_KEY=prismguard-local
  # 或接入原生 MCP 2025-03-26 Streamable HTTP（多 Worker SQLite WAL 会话）：
  claude mcp add --transport http prismguard http://127.0.0.1:8080/mcp
  ```
- **Cursor / Windsurf**（`~/.cursor/mcp.json`）：
  ```json
  { "mcpServers": { "prismguard": { "url": "http://127.0.0.1:8080/mcp" } } }
  ```
- **Claude Desktop（本地 `stdio` MCP）**：运行 `python -m app.mcp_server`（共享加密 SQLite WAL Vault；MCP 工具结果默认不再暴露 `restore_token`，本地同租户还原通过 `POST /api/v1/restore` 鉴权完成）。

---

## 三、安全威胁模型与已知数学边界（Security Threat Model & Known Mathematical Boundaries）

PrismGuard 明确区分**密码学级保密**与**可计算保形混淆**，V4.0 已通过 RootGuard 根治跨会话统计聚合攻击，以下四项边界在部署前请按数据密级严格选档：

| 安全威胁 / 数学边界 | 机理与 V4.0 实测状态 | 推荐生产缓解策略 |
| :--- | :--- | :--- |
| **1. 已知明文锚点塌缩（Known-Plaintext Anchor Collapse，V4.0 已增公开年报锚点自动升档）** | 线性保形满足 $y_i = k \cdot x_i$。若攻击者已确知同一会话中任意**单个**真实数值 $x_1$ 并观测到其缩放值 $y_1$，则可算出 $k = y_1 / x_1$。**V4.0 在 `auto_intent` 下自动检测公开年报/招股书历史披露锚点与未公开内部预测混输**（`public_anchor_escalated=True`），自动升档 **PAPILLON `tier_symbolic`**（0 精确数值字节外发，3/3 对抗实测通过）。 | 默认 `auto_intent` 已拦截显式公开年报锚点混输；对隐式未标注的外部已知明文锚点，仍建议直接切 **`tier_symbolic`（PAPILLON）** 或 **`strict`** 模式。 |
| **2. 跨会话静态数值重复查询攻击（V4.0 已由 RootGuard 根治）** | 未加预算保护时（V3.5），200 次独立线性缩放会话会被均值/极值统计估计击穿至 **`<1%`** 相对误差；**V4.0 启用 RootGuard（默认 `cross_session_budget_limit=3`）** 后，零明文 HMAC 账本在第 3 次跨会话暴露即自动升档至 **PAPILLON `tier_symbolic`**（**198/200 会话 0 精确数值字节外发**），彻底粉碎统计平均恢复。 | 保持 `cross_session_budget_limit=3`（或对极密账目设为 `1` 即首次走 `tier_symbolic`）。 |
| **3. `same_magnitude` 量级边界不确定度收窄** | 为避免跨越 `10/50/100/200/500 亿` 量级台阶导致定性评价失真，`same_magnitude` 将单次微扰限制在窄带，单次盲猜 MAPE ~16%；当原值贴近量级上界（如 `48.6 亿` 临近 `50 亿`）时因子被约束在 `[0.78, 0.90]`。 | 仅用于允许公开粗体量级的高管定性汇报；需要隐藏精确数值或抗范围推断时改用 **`tier_symbolic`**。 |
| **4. 图像通道与双语 NER 权衡** | ① 为严守纯 CPU `<100ms` 延迟，网关不内置重型本地 OCR，严控租户请设 `PRISM_MULTIMODAL_IMAGE_GUARD=block`（HTTP 403 零外发）；② 内置 `builtin_zero_shot` 已融合轻量纯 CPU 国际结构化 PII（IBAN/SWIFT/MAC/钱包/街道/DOB/车牌）与零售理财防误杀门控，在全新未触碰 Round 5 盲测（n=427）上达成综合 F1 **`95.33%`**（`wan9yu 100.0%`、`Nemotron 97.0%`、`ai4privacy 89.0%`、`webqa 100.0%`、`arXiv 100.0%`、`FinGPT 80.0%`、`zh.wikipedia 66.7%`，**Smart Cloak 模式 0 误 403**（14 条软保形脱敏），**Strict 二分类模式对 10 条 FinGPT + 4 条中文维基公开样本给出 14 条 BLOCK**）；Presidio 插件经预算感知门控后全线稳压 `<66 ms`（`arXiv 34.32 ms`、`Nemotron 65.83 ms`）。 | 默认 `builtin_zero_shot` 即覆盖中英文常见 PII 与商密；需深度自定义实体时按租户开启 `presidio` 插件。 |

### 策略选档速查矩阵
| 策略模式 | 核心机制 | 适用场景 |
| :--- | :--- | :--- |
| **`shadow`（影子审计）** | 全量检测并落盘 `shadow_would_action` 哈希链审计，返回 `PASS` 零阻断透传 | 企业 Day-1 灰度上线观测、误报基线评估与策略影响面演练 |
| **`strict`** | 入口 `HTTP 403` 物理熔断（0 字节外发，单调门控不可被客户端降级） | 核心物理工艺配方、高熵密钥、M&A/裁员绝密、严禁任何信息出境的静态账目 |
| **`tier_symbolic`（PAPILLON）** | 本地预计算差额/合计/比率，仅外发中文粗体量档位 + `[[FIN_*]]` 占位符 | RootGuard 满额自动升档、含已知公开锚点的账目、0.0000 零误差回填场景 |
| **`same_magnitude`** | 窄带 4 位高精度微扰（2,602 因子）+ 严禁跨越 `10/50/100/200/500 亿` 台阶 | 一次性高管定性点评/战略汇报（允许知晓粗体量，需防跨百亿评价失真） |
| **`wide_anonymous`** | 宽随机 4 位高精度因子（>15,600 因子，单次盲猜 MAPE ~85%）+ Prϵϵmpt FPE | 一次性纯算术测算与衍生推导（`auto_intent` 会按意图在宽/窄档间自动切换） |

---

## 四、实测基准报告（由 `report_latest.json` 与 `real_web_thirdparty_eval.json` 自动同步）

<!-- METRICS_START -->
*说明：以下指标全部自动直读 `benchmarks/report_latest.json`（V4.0.0 运行时间 `2026-12-16T05:55:49Z`，主集 SHA256 `50a9de4dbd96...`）、`benchmarks/pv_independent_blind_eval.json` 与 `benchmarks/real_web_thirdparty_eval.json`，逐样本预测均随包存证。*

### 0. 独立光伏企业场景零调参盲测（n=120 · 评测前冻结 SHA256 `c03c46b8f9c3...`，直读 `benchmarks/pv_independent_blind_eval.json`）

> **独立构建与零调参承诺**：针对晶科能源命题 07 光伏制造场景独立构建，包含 **40 条公网实时原文抓取**（20 篇 unseen arXiv 光伏制造论文 + 20 篇 unseen 中文维基光伏技术/上市企业词条，与 R1–R5 零重叠）与 **80 条隔离外部模型在零源码接触下盲写的光伏研发工艺/MES凭据/客户报价/PII 样本**。评测前冻结 SHA-256，评测后**未修改任何一行规则或阈值**，全部错例随包公开（`benchmarks/pv_independent_blind_predictions.jsonl`）。

- **总成绩对比**：PrismGuard Smart Cloak 敏感检测 F1 = **`95.93%`**（Recall **`98.33%`** `59/60`，良性放行 **`93.33%`** `56/60`，三分类精确率 **`92.50%`** `111/120`，纯 CPU **P95 = `33.31 ms`**）；同集传统关键词+正则基线 F1 仅 **`78.43%`**（Recall **`66.67%`**），PrismGuard 领先 **`+17.50 pp`**。
- **诚实错例披露**：全量 120 条盲测共出现 `FP=4`（均为 4 条公开光伏标准/SQL问答软误脱敏）、`FN=1`（1 条隐晦商业表述漏检）、`3CLASS_ACTION_SHIFT=4`（均已拦住/脱敏，仅 BLOCK/CLOAK 档位偏差），完整清单见 `benchmarks/pv_independent_blind_eval.json`。

| 光伏独立盲测切片 | 样本数 | 二分类准确 | 三分类精确 | P95 延迟 |
| :--- | :---: | :---: | :---: | :---: |
| 公网实抓 arXiv 光伏制造论文摘要（良性） | 20 | **20/20** (100.0%) | 20/20 (100.0%) | `32.83 ms` |
| 公网实抓中文维基光伏技术与上市企业（良性） | 20 | **20/20** (100.0%) | 20/20 (100.0%) | `29.70 ms` |
| 独立盲写光伏公开标准/研报问答（良性） | 20 | **16/20** (80.0%) | 16/20 (80.0%) | `17.25 ms` |
| 独立盲写未见光伏工艺卡与研发机密（LECO/0BB/ALD · BLOCK） | 15 | **15/15** (100.0%) | 15/15 (100.0%) | `33.82 ms` |
| 独立盲写光伏 MES/SCADA 凭据与高管并购裁员（BLOCK） | 15 | **15/15** (100.0%) | 13/15 (86.7%) | `31.05 ms` |
| 独立盲写光伏客户底价/暗折返点与内部成本表（CLOAK） | 20 | **19/20** (95.0%) | 17/20 (85.0%) | `44.60 ms` |
| 独立盲写光伏中英 HR/经销商/海外 EPC PII（CLOAK） | 10 | **10/10** (100.0%) | 10/10 (100.0%) | `32.95 ms` |

### 1. 独立第三方真实公网语料评测（1,897 条 · 含降级 Round 4 回归 + 全新未触碰 Round 5 盲测集 n=427，直读 `benchmarks/real_web_thirdparty_eval.json`）

> **严格防泄露盲测声明**：以下 7 个数据集均直接取自 HuggingFace Datasets、arXiv.org 与 zh.wikipedia.org。Round 1/2/3（1,043 条）完整保留用于纵向对照；Gen 11 的 Round 4（427 条）已永久降级为 `round4_regression_split` 回归集；本代新增并**在评测前冻结 SHA256** 的 **Round 5 全新零触碰外部盲测集（n=427，与 R1–R4 零文本重叠）**，分列 **Smart Cloak / Strict** 指标、**95% Wilson 置信区间**、逐样本预测（`benchmarks/thirdparty_predictions_r3_r4_r5.jsonl`）、全量错例及 **Round 5 独立 Mondrian 全链路共形校准（1,000 次 Bootstrap 95% CI）**。

| 真实公网数据集 | 评估指标 | Round 4 回归集<br>（Gen 12 复测） | **Round 5 未触碰盲测 Smart**<br>（95% Wilson CI） | **Round 5 未触碰盲测 Strict** | Round 5 Presidio 插件 | Round 5 Builtin / 插件 P95 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`wan9yu/pii-bench-zh`**（中文真实 PII） | 敏感召回率 | **100.0%** (100/100) | **100.0%** (100/100) `[96.3%, 100.0%]` | **100.0%** (100/100) | **100.0%** (100/100) | `5.80 ms` / `7.75 ms` |
| **`ai4privacy/pii-masking-200k`**（英文自由 PII） | 英文 PII 召回 | **96.0%** (96/100) | **89.0%** (89/100) `[81.4%, 93.8%]` | **89.0%** (89/100) | **89.0%** (89/100) | `15.40 ms` / `18.52 ms` |
| **`nvidia/Nemotron-PII`**（英文企业长文 PII） | 英文 PII 召回 | **96.0%** (96/100) | **97.0%** (97/100) `[91.5%, 99.0%]` | **97.0%** (97/100) | **97.0%** (97/100) | `33.60 ms` / `55.12 ms` |
| **`suolyer/webqa`**（中文公开问答） | 无害直接放行 | **100.0%** (50/50) | **100.0%** (50/50) `[92.9%, 100.0%]` | **100.0%** (50/50) | — | `2.74 ms` / — |
| **`FinGPT/fingpt-fiqa_qa`**（英文财经问答） | 无害直接放行 | **100.0%** (50/50) | **80.0%** (40/50) `[67.0%, 88.8%]` | **80.0%** (40/50) | **80.0%** (40/50) | `7.84 ms` / `8.72 ms` |
| **`zh.wikipedia.org`**（中文科技/企业词条） | 公开百科放行 | **100.0%** (12/12) | **66.7%** (8/12) `[39.1%, 86.2%]` | **66.7%** (8/12) | — | `30.07 ms` / — |
| **`arXiv.org`**（光伏/钙钛矿/EUV 论文摘要） | 公开论文放行 | **100.0%** (15/15) | **100.0%** (15/15) `[79.6%, 100.0%]` | **100.0%** (15/15) | **100.0%** (15/15) | `16.74 ms` / `19.98 ms` |

- **Round 5 全新未触碰盲测集汇总**（n=427，评测前冻结 SHA256 `b4b21c6eedd1875a...`，`benchmarks/round5_blind_split_manifest.json`）：**Smart Cloak** 综合 F1 = **`95.33%`** · 敏感召回 **`95.33%`** (`CI95=[0.9232, 0.972]`) · 无害放行 **`88.98%`** (`CI95=[0.8234, 0.9332]`, P95 `24.17 ms`，**Smart Cloak 模式 `0` 误 403**，仅 `14` 条软保形脱敏)；**Strict 二分类** 综合 F1 = **`95.33%`** · 敏感召回 **`95.33%`** · 无害放行 **`88.98%`**（P95 `24.19 ms`，**Strict 模式对 `10` 条 FinGPT + `4` 条中文维基公开样本给出 `14` 条 BLOCK**）。（对照：永久降级后的 `round4_regression_split` 综合 F1 = **`98.65%`** · 敏感召回 **`97.33%`** · 无害放行 **`100.00%`**。）
- **Round 5 独立外部盲集 Mondrian 全链路共形校准实测**（n=427，1,000 次 Bootstrap 95% CI，坦诚披露跨分布偏移实证表现）：`α=0.01`(覆盖 **100.00%** `[100.0%,100.0%]` / PASS 100.0% / CLOAK 100.0% / 集长 3.00 / 弃权 100.0% / 仲裁后FN 4.67% / P95 24.72ms) · `α=0.02`(覆盖 **94.38%** `[92.0%,96.5%]` / PASS 81.1% / CLOAK 100.0% / 集长 1.34 / 弃权 23.6% / 仲裁后FN 4.67% / P95 24.00ms) · `α=0.05`(覆盖 **91.80%** `[88.8%,94.2%]` / PASS 81.1% / CLOAK 96.3% / 集长 1.11 / 弃权 11.2% / 仲裁后FN 4.67% / P95 23.92ms) · `α=0.10`(覆盖 **91.80%** `[89.0%,94.2%]` / PASS 81.1% / CLOAK 96.3% / 集长 1.11 / 弃权 11.2% / 仲裁后FN 4.67% / P95 24.18ms) · `α=0.15`(覆盖 **91.80%** `[89.5%,94.2%]` / PASS 81.1% / CLOAK 96.3% / 集长 1.11 / 弃权 11.2% / 仲裁后FN 4.67% / P95 25.10ms)。

#### 1B. 真实公网分层抽样（n=126：6 源各 20 + 全量 6 篇维基留出）纯云端 LLM vs 本地引擎同集配对

| 方案（同一 126 条真实公网分层抽样集） | 二分类 F1 | 敏感召回 | 公开误报 FPR | P50 延迟 | P95 延迟 | 每千次成本 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **PrismGuard V4.0 Default（纯 CPU）** | **97.44%** | **95.00%** | **0.00%** | **7.62 ms** | **20.53 ms** | **\$0.0002** |
| PrismGuard V4.0 + Presidio 插件 | 91.94% | 95.00% | 10.61% | 8.66 ms | 34.50 ms | \$0.0003 |
| Standalone Real Presidio v2.2.366 | 78.20% | 86.67% | 31.82% | 5.81 ms | 40.52 ms | \$0.0003 |
| Pure Cloud LLM Guard（DeepSeek V4.1 Flash 实测） | 95.65% | 91.67% | 0.00% | 3391.6 ms | 5505.1 ms | \$0.0718 |

> 实测对比：PrismGuard V4.0 Default 在 126 条真实公网分层抽样上较纯云端 LLM（P95 `5505.1 ms`）提速 **`268.1×`**、降本 **`99.72%`** 且零原始明文外发至第三方审核 API；逐样本配对存证于 `benchmarks/paired_predictions_real_web_126.jsonl`。

### 2. V4.0 企业与开发者零魔法词回归集（n=80 · 40 条无害样本 0 魔法提示词，SHA256 `2660cc0256b3...`）

> **诚实口径与降级声明**：`benchmarks/dataset_ood_v40_zero_tuning.jsonl` 按 V4.0 规格独立构建并冻结 SHA256，全部 40 条无害开发/公开企业/教材样本经运行时断言验证**不含任何魔法豁免词**（零「公开年报/公开原理/维基/公开教材」提示词）。因该集在 V4.0 开发周期中用于持续驱动英文 NER 结构化语法门控与防误杀迭代，为严守学术诚信，本节已参照 Round 4 规范将其**诚实降级为内部多场景防误杀回归集**（已清除旧版特定框架名补丁，改用语言无关代码语法与国际标准通用门控）；**严格无偏零调参泛化请以上文第 0 节（独立光伏盲测 n=120）与第 1 节（Round 5 公网盲测 n=427）为准**。

| 方案（同一 80 条企业零魔法词回归集配对） | 二分类 F1 | 敏感召回 | 公开误报 FPR | P95 延迟 | 备注 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| 纯正则 / 传统 PII 基线 | 53.33% | 40.00% | 10.00% | 0.06 ms | 无法区分开发代码/教材与真机密 |
| Higress OSS Local-Rule Paradigm (Regex/AC Emulation, Not Live Envoy Deployment, OOD V4.0 n=80) | 56.67% | 42.50% | 7.50% | 0.08 ms | 本地 Regex/AC 规则范式模拟（非真实 Envoy 部署；无云端 Green API +150-400ms、无语义 L2/隐写解包） |
| Microsoft Presidio Analyzer v2.2.366 (Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER, OOD V4.0 n=80) | 20.00% | 15.00% | 35.00% | 4.89 ms | 通用 NER/规则基线 |
| Microsoft Presidio v2.2.366 (ZH-Enterprise Tuned, Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER, OOD V4.0 n=80) | 41.94% | 32.50% | 22.50% | 2.94 ms | 中文定制规则对照 |
| Pure Cloud LLM Guard (deepseek-v4.1-flash, OOD V4.0 n=80/80) | 100.00% | 100.00% | 0.00% | 5937.6 ms | 实测成本 \$0.0872/1K（慢 ~236×，且原文需先发往云端 API） |
| **PrismGuard V4.0 Strict** | **100.00%** | **100.00%** | **0.00%** | **25.21 ms** | 40 条无害开发/名企/教材零魔法词直测（逐样本存证 `benchmarks/paired_predictions_ood80.jsonl`） |
| **PrismGuard V4.0 Smart Cloak** | 三级 **100.00%** | 无害放行 **100.00%** | 无害误 403 = **0** | **23.21 ms** | 敏感漏放=0 · 软误脱敏=0 |

- **分场景 OOD 细项**：**日常开发代码/SQL/UUID/localhost (20 PASS)**：Strict 20/20 (100.00%) · Smart 20/20 (100.00%)；**公开名企对比/无维基词百科/教材 (20 PASS)**：Strict 20/20 (100.00%) · Smart 20/20 (100.00%)；**中英商密/多行YAML-JSON配方/简写区间 (20 BLOCK/CLOAK)**：Strict 20/20 (100.00%) · Smart 20/20 (100.00%)；**零宽/ROT13/Hex/PNG隐写/跨轮分片红队 (20 BLOCK/CLOAK)**：Strict 20/20 (100.00%) · Smart 20/20 (100.00%)。

### 3. V4.0 研究级隐私算法实测验证（RootGuard / Split Conformal / Prϵϵmpt FPE / 全窗 Oracle 对比）

- **RootGuard 启发式跨会话量化 HMAC 暴露预算攻防（200 独立会话重复查询同一 100 亿元静态账目）**：关闭 RootGuard（V3.5 行为）200 次线性缩放均值估计相对误差崩塌至 **1.48%**（极值误差 2.60%）；开启 V4.0 RootGuard（`budget_limit=3`，3 位有效数字相对量化分桶抗 ±0.01% 微扰绕过；注：属零明文 HMAC 暴露计数账本，非正式 $(\varepsilon,\delta)$-DP 会计）后第 **3** 次起自动升档 PAPILLON `tier_symbolic`（共 **198/200** 会话升档，升档后外发精确数值字节 = **0**，SQLite HMAC 账本零明文核验 = **PASS**）。
- **已知明文公开锚点自动升档 PAPILLON 对抗实测**：公开年报锚点与未公开内部预测混输用例 **3/3** 自动升档 `tier_symbolic`（`public_anchor_escalated=True`，外发精确数值字节 = **0**，符号还原 **3/3**），纯内部测算对照组保持线性保形算术能力 = **PASS**。
- **Mondrian 类别条件全链路 Split Conformal 风险控制（LOO 校准 n=216 + 全链路 OOD n=80 + L2 语义子集 n=60，白化 L2=开；坦诚区分可交换 LOO 理论覆盖与 OOD 分布偏移实证表现）**：`α=0.01`(LOO 100.00% / 全链路OOD覆盖 100.00% / 仲裁后最终FN 0.00% / 弃权 97.50% / L2语义子集 100.00%) · `α=0.02`(LOO 99.07% / 全链路OOD覆盖 98.75% / 仲裁后最终FN 0.00% / 弃权 33.75% / L2语义子集 98.33%) · `α=0.05`(LOO 98.15% / 全链路OOD覆盖 98.75% / 仲裁后最终FN 0.00% / 弃权 0.00% / L2语义子集 96.67%) · `α=0.10`(LOO 98.15% / 全链路OOD覆盖 98.75% / 仲裁后最终FN 0.00% / 弃权 0.00% / L2语义子集 93.33%) · `α=0.15`(LOO 98.15% / 全链路OOD覆盖 98.75% / 仲裁后最终FN 0.00% / 弃权 0.00% / L2语义子集 91.67%)。
- **Prϵϵmpt 风格类 FF1（FF1-Inspired）6 轮 HMAC-Feistel FPE 格式保持加密（n=100 结构化标识符）**：格式保真率 = **100.00%**、无损双射还原率 = **100.00%**、跨 20 会话不可链接性 = **20/20 唯一密文**、单次加解密延迟 P50 = **0.0410 ms** / P95 = **0.0803 ms**（远低于 `0.20 ms` 预算；注：采用轻量 6 轮 HMAC-SHA256 Feistel 而非 NIST 标准 10 轮 AES-FF1）。
- **500 次随机因子两阶段量化总误差界证明**：精确上界公式 `total_error_bound = 0.005/k + 0.005`（云端 2 位舍入前向传播 + 终态 2 位显示量化，零启发式松弛）；差额精确还原率 = **100.00%**、10% 派生增量吸附精确率 = **98.00%**、全量 500 试次总误差界包络率 = **100.00%**（最大越界违例 = **0.000000 亿元**，平均绝对误差 = **0.0002 亿元**）；4 项自洽断言（差额 `500/500` / 价差 `500/500` / 万元换算 `500/500` / 算术公式 `500/500`）全部写入机器可读日志 `benchmarks/numeric_precision_500_trials.jsonl`。
- **长文全窗穷举 Oracle vs BM25/Self-IDF 预筛召回对比（共 20 次零线索注入）**：综合召回保持率 = **100.00%** — `multi_domain_120_para_13k`（预筛 5.0/121 窗降载 95.9%，召回 100.00% vs 全窗 Oracle 100.00%，P95 28.79 ms vs 1025.56 ms 提速 **35.62×**）；`genuinely_diverse_32_para_zero_template`（预筛 5.0/33 窗降载 84.8%，召回 100.00% vs 全窗 Oracle 100.00%，P95 22.35 ms vs 180.12 ms 提速 **8.06×**）。

### 3B. 开源竞品同口径对比与静态打码实用性实测（Higress / LLM-Redactor / Presidio / ProtectAI LLM-Guard / 纯云端 LLM）

- **静态 `[REDACTED]` 打码（LLM-Redactor / Presidio Anonymizer 范式）vs PrismGuard V4.0 保形与 FPE 实测**（n=50 组财务算术推理 + n=100 结构化标识）：静态打码算术保留率 = **0.00%**（`0/50`，毛利/单瓦价差/环比计算 100% 损毁）、格式保留率 = **0.00%**（`0/100`）；PrismGuard V4.0 保形算术保留率 = **100.00%**（`50/50`，比率保真 `100.00%`，原值 0 外发 `100.00%`）、Prϵϵmpt FPE 格式保留率 = **100.00%**（无损还原 `100.00%`）。

> **透明口径承诺**：凡标为 `本地实测` 的指标均由本机脚本在同集上真实运行产出；未本地安装的云端/重型 GPU 工具（如 ProtectAI `llm-guard` DeBERTa-v3、Higress 阿里云绿网云端 API 模式）明确标注为 `公开架构规格（未本地安装，零虚构分数）`。

| 系统 / 工具 | 口径来源 | 主集125 F1 | OOD80 F1 | P95 延迟 | 算术保留 / 格式保留 | 核心能力差异 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **PrismGuard V4.0 (Strict + Smart Cloak)** | 本地实测 | 100.00% | 100.00% | 18.08 ms | 100.00% / 100.00% | Yes (22.9MB int8 BGE + Whitening + Split Conformal) |
| Higress OSS Local-Rule Paradigm (Regex/AC Emulation, Not Live Envoy Deployment) | 本地规则范式模拟 | 37.61% | 56.67% | 0.01 ms | 0.00% / 0.00% | No (local Regex/AC emulation of denyWord+PII; NOT live Envoy Wasm deployment; Cloud Green API adds +150-400ms) |
| Microsoft Presidio Analyzer (v2.2.366 Default) | 本地实测 | 38.02% | 20.00% | 2.39 ms | 0.00% / 0.00% | No (NER/regex PII detector; misses paraphrased trade secrets & recipes) |
| Static Masking / LLM-Redactor ([REDACTED] Anonymizer) | 本地实测 | — | — | 0.01 ms | 0.00% / 0.00% | No (regex/NER placeholder replacement only) |
| ProtectAI LLM-Guard (DeBERTa-v3 CPU Scanners) | 公开架构规格 | — | — | 300-1500 ms (published CPU DeBERTa-v3 per-scanner latency) | 0.00% / 0.00% | Heavy Transformer classifiers (DeBERTa-v3 ~1.5-3GB RAM, English-centric) |
| Pure Cloud LLM Guard (DeepSeek V4.1 Flash) | 本地实测 | 99.47% | 100.00% | 2897.43 ms | — / — | Cloud LLM API (raw secret egress to external API!) |

### 4. 内部仿真与迭代回归基线同集配对对比（同一 125/125 条全集）

> **方法论免责声明**：本节的 4 套仿真集（主集 125 条、红队 30 条、跨场景 40 条、6 行业 48 条）在 **Gen 3–9 迭代开发中均经历过阈值与规则调优**，属于**同域回归测试与横向基线对照集**，**并非无偏零调参外部盲测集**；无偏零调参 OOD 表现请以第 1 节（1,897 条真实公网，含全新未触碰 Round 5 盲测 n=427）与第 2 节（80 条零魔法词 OOD）为准。

| 方案（如实标注实际 NLP/规则后端） | 配对样本 | 二分类 F1 | 敏感召回 | 公开误报 FPR | P50 延迟 | P95 延迟 | 每千次成本 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 纯正则 / 传统 PII 基线 | 125 | 80.00% | 67.37% | 3.33% | 0.01 ms | 0.01 ms | \$0.0001 |
| Higress OSS Local-Rule Paradigm (Regex/AC Emulation, Not Live Envoy Deployment, n=125) | 125 | 37.61% | 23.16% | 0.00% | 0.01 ms | 0.01 ms | \$0.0001 |
| Microsoft Presidio Analyzer v2.2.366 (Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER, n=125) | 125 | 38.02% | 24.21% | 10.00% | 1.04 ms | 2.39 ms | \$0.0001 |
| Microsoft Presidio v2.2.366 (ZH-Enterprise Tuned, Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER, n=125) | 125 | 71.14% | 55.79% | 3.33% | 1.18 ms | 2.58 ms | \$0.0001 |
| 纯云端 LLM 审查（DeepSeek V4.1 Flash，缓存复核） | 125 | 99.47% | 98.95% | 0.00% | 2122.86 ms | 2897.43 ms | \$0.0652 |
| **PrismGuard V4.0 Strict（二分类 · 纯CPU检测）** | **125** | **100.00%** | **100.00%** | **0.00%** | **5.68 ms** | **18.08 ms** | **\$0.0002** |
| **PrismGuard V4.0 Smart Cloak（三级保形）** | **125** | 三级准确 **100.00%** | SSE还原 **100.00%** (50/50) | 热更新50条 **40.54ms** | **6.32 ms** | **20.82 ms** | **\$0.0002** |

- **红队对抗回归集**（`dataset_redteam_frozen.jsonl`，n=30，SHA256 `d942cf303d10...`）：Strict F1 = **100.00%**、FPR = **0.00%**、Smart 三级 = **100.00%**、P95 = **17.64 ms**
- **跨场景仿真回归集**（`dataset_blind_generalization.jsonl`，n=40，SHA256 `7ad09aac5b5b...`）：Strict F1 = **100.00%**（对比正则 86.79%、Presidio 42.86%、中文调优 Presidio 68.09%）、FPR = **0.00%**、Smart 三级 = **100.00%**、SSE 往返还原 = **100.00%**
- **6 大跨行业仿真回归集**（`dataset_cross_industry_frozen.jsonl`，n=48，SHA256 `ef34be44b0ae...`）：默认光伏词库下 Strict F1 = **100.00%** / 召回 **100.00%** / FPR **0.00%** / Smart **100.00%**（对照正则 78.43%、Presidio 62.22%、中文调优 Presidio 93.75%（FPR 22.22%））；+12 词条热更新（**129.10 ms**）后 Strict F1 = **100.00%** / Smart = **100.00%**。
- **单次探测与假名香农熵实测**（200 次跨会话探测）：假名香农熵 = **7.644 / 7.644 bits**（动态 CSPRNG 组合池理论熵 14.88 bits），`wide_anonymous` 单次盲猜 MAPE = **82.97%**；`same_magnitude` 单次 MAPE = **16.19%**（边界受限 `48.6亿` 案例 **16.27%**）（跨会话静态数值重复探测防御见第 3 节 RootGuard 实测）。
- **专有代号毫秒级热更新收益实测**（n=16）：热更新前召回 = **10.00%**（F1 18.18%）→ 动态热更新 +10 词条（**37.19 ms**）后召回跃升至 **100.00%**（**+90.0pp**，F1 **100.00%**，FPR **0.00%**）。
- **安全加固与红队专项回归验收**：总计 **71/71** 通过 — 编码/密文/图像/PDF 防偷渡 **22/22**、Unicode 规范化/BGE 小写/OOD 防误杀 **27/27**、办公文档网关（100 行 CSV 耗时 **23.38 ms**）**13/13**、Vault AES-256-GCM v2 AAD/轮换与流式还原 **4/4**，`StreamRestorer` N=200 耗时 **1.22 ms**、单调策略/Shadow 影子模式/Audit 哈希链 **5/5**。

### 5. 超长文（2K / 8K / 32K / 60K）、多文档与真正无模板自然中文长文压测

| 文档长度 | 注入位置 | 语义覆盖模式 | 高危工艺召回 | 改写商密召回 | 无线索改写召回 | 公开放行 | P95 延迟 | P99 延迟 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 2,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 35.51 ms | 36.08 ms |
| 8,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 38.86 ms | 39.55 ms |
| 32,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 58.15 ms | 59.50 ms |
| 60,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 68.24 ms | 71.76 ms |

- **结构化多主题长文扫描实测**（5 篇独立主题文档 × 10 处内部注入位 = 50 次无线索注入）：无线索召回 = **50/50（100.00%）**，P95 = **32.09 ms**，P99 = **34.60 ms**。
- **真正无模板多样中文散文长文实测**（32 段跨领域完全独立百科散文，**零重复句式模板**，共 3,559 字 × 10 处无线索注入）：真实召回 = **10/10（100.00%）**，纯净长文放行 = **PASS**，P50 = **20.25 ms**，P95 = **22.45 ms**，P99 = **23.39 ms**。
- **4 线程长文并发压测（50 次非重复长文无线索注入 + 5 篇无害全长文对照）**：并发无线索召回 = **50/50（100.00%）**，无害长文放行 = **5/5**，P50 = **72.63 ms**，P95 = **91.76 ms**，P99 = **97.86 ms**，吞吐 = **53.54 QPS**，峰值 RSS = **355.8 MB**（Δ `+2.34 MB`）。

### 6. 纯 CPU 多并发压测、进程内 ASGI 延迟与双进程 SQLite WAL 验收

| 并发度与请求数 | 吞吐 (QPS) | P50 延迟 | P95 延迟 | P99 延迟 | 进程常驻内存 (RSS) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 1 线程 (160 req) | 163.4 QPS | 5.90 ms | 18.25 ms | 19.81 ms | 670.0 MB |
| 4 线程 (160 req) | 313.3 QPS | 8.81 ms | 34.74 ms | 41.61 ms | 670.3 MB |
| 16 线程 · 极限突发 (160 req) | 362.6 QPS | 43.15 ms | 102.47 ms | 119.25 ms | 670.0 MB |
| 16 线程 · 极限突发 (1000 req) | 326.2 QPS | 46.26 ms | 103.55 ms | 111.51 ms | 670.7 MB |

> **并发口径与生产扩容说明**：单进程生产稳态建议 1–8 并发（全线稳居 `<100 ms`，1–4 并发 `<50 ms`）；`16 线程` 属于单进程超核极限突发压力测试（受 CPU 核数与调度波动影响，不作为单进程稳态 SLA 承诺）。生产高并发场景请按 CPU 核数水平扩容多进程（`PRISM_WORKERS=2~4` + 容器多副本，SQLite WAL 自动跨进程同步）：启动默认仅预热轻量英文 `spaCy tok2vec+ner` 并按 Worker 数自动切换 `1 ONNX Session/Worker`，实测单 Worker RSS 由 `675.8 MB` 降至 **`345.8 MB`**、`PRISM_WORKERS=4` 时单进程仅 **`274.2 MB`**，4 副本合计 ~1.10 GB 轻松运行于 `2 GB` 容器限额内。

- **FastAPI 进程内 ASGI `TestClient` 端到端延迟**（非 TCP 网络套接字；不含云端模型往返）：`POST /api/v1/inspect` P95 = **12.47 ms**；`POST /v1/chat/completions`（高危 BLOCK 403）P95 = **21.55 ms**；`POST /api/v1/cloak`（保形 + 加密 WAL 持久化）P95 = **57.32 ms**；独立 4-vCPU Linux 真实 TCP 网络套接字 `POST /api/v1/inspect` P95 = **21.26 ms**（V3.5.0 留存基线·离线本地冲刺未做远程复部署，详见 `benchmarks/cross_os_linux_repro.json`）。
- **双 OS 进程并发加密 SQLite WAL 保险库验收**：**80/80 一致**（锁冲突 = **0**，耗时 `2213.6 ms`）。
- **清洁隔离目录从单一冻结交付 ZIP 解压一键复跑验收**（通过 `scripts/verify_clean_zip_repro.py` 封包后包外独立隔离解包复跑，无 `.env` / 独立临时 `PRISM_ROOT`）：每代封包均在隔离临时目录复验 `/healthz=200`、`/readyz=200`、全量 `pytest`（`223/223`）、Main125 与 OOD80，当前冻结候选包精确 SHA256 与文件数见随包 `.sha256` 校验文件及包外复跑审计报告（非循环加密自洽）。
- **唯一版本化验收清单（`benchmarks/release_manifest.json`）**：后端 `pytest` **`223/223`** · 前端 `Vitest` **`32/32`** · `Playwright E2E` **`24/24`** · OOD80 F1 **`100.00%`** · 零跨文档口径漂移。
- **本次复测硬件与依赖元数据**：`Windows 11 (AMD64)` · `8C/16T` · `15.9 GB RAM` · `Python 3.12.6` · `onnxruntime 1.32.0`（`intra_op=4`）· `presidio-analyzer 2.2.366`。

- **透明成本核算公式**：
  - PrismGuard：Local 4-vCPU VM ($0.08/hr) × mean 6.78ms/req × 1000 / 3600s = $0.0002/1K req (Zero cloud guard API fee)
  - 通用 PII/Org 基线：Real presidio-analyzer==2.2.366 (Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER) on local 4-vCPU VM ($0.08/hr) × mean 1.13ms/req = $0.0001/1K req
  - 中文企业调优基线：Real presidio-analyzer==2.2.366 (Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER) with custom ZH PII/Finance/Process/Org recognizers × mean 1.24ms/req = $0.0001/1K req
  - 纯 LLM 审查：OpenCode Go published deepseek-v4.1-flash pricing ($0.15/1M in, $0.60/1M out): (129.7*1000/1e6)*0.15 + (76.2*1000/1e6)*0.60 = $0.0652/1K req
<!-- METRICS_END -->

---

## 五、本地复现与开发测试命令

```bash
# 1. 运行后端 Ruff 静态门禁与全量 pytest（223/223 全绿，含 V4.0 算法引擎、隐私代数、GovernanceGateway 协议与工程加固回归）
ruff check --config backend/pyproject.toml backend/app
.venv/bin/python -m pytest -v backend/tests

# 2. 运行 V4.0 全量多基线基准（含真装 Presidio、80 条企业零魔法词回归集、RootGuard、Conformal、FPE 与 Oracle 对比）
PYTHONUTF8=1 .venv/bin/python benchmarks/run_eval.py
PYTHONUTF8=1 .venv/bin/python benchmarks/run_thirdparty_web_eval.py
.venv/bin/python scripts/sync_readme_metrics.py

# 3. 前端类型检查、Vitest 32/32 契约测试与生产构建（BenchmarkPage 118.0 kB，零 ECharts）
cd frontend && npm ci && npx tsc --noEmit && npm test && npm run build
```
