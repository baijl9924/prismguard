# PrismGuard（棱镜护盾）V3.3 · `<100ms` 全协议企业大模型隐私安全网关

> **2026 浙商灵珠杯 · 高校 AI 应用创新挑战赛**  
> 命题 07：晶科能源《AI 赋能企业智能体效能与安全》—— **方向二：敏感信息网关拦截**（个人参赛）  
> **开源仓库**：https://github.com/baijl9924/prismguard ｜ **线上公网演示**：http://64.83.34.29:8083  
> **随包配套交付**：[91 秒 V3.3 官方宣传片（播音旁白+同步字幕）](demo/PrismGuard_V33_Demo.mp4) · [16:9 完整作品说明书 PDF](docs/PrismGuard_V33_作品说明书.pdf) · [完整交接手册](HANDOFF.md) · 在线控制台内置「▶ 90s 宣传片」一键播放

## 一、企业痛点与核心创新（V3.3 完整能力版）
现有开源 DLP 网关（如正则、Microsoft Presidio、LLM Guard）主要覆盖固定格式 PII，面临五大真实企业瓶颈：
1. **改写中文商密漏报高**：无固定格式的未公开财务预测、内部客户议价、口语化工艺参数难以被纯正则识别；
2. **静态打码毁推理 / 宽因子跨量级评价失真**：传统 `***` 打码毁掉算术推导；而单纯大范围等比缩放（如 `48.6 亿 × 2.33 → 113.2 亿`）会跨过十亿/百亿量级台阶，导致大模型把成长事业部误判为百亿巨头，高管定性评价彻底失真；
3. **纯 LLM 审查既慢又贵、且存在幻觉漏放风险**：入口直调云端大模型审查，实测 P95 延迟超过 `2,897 ms`（超出命题 `100 ms` 红线近 30 倍），且一旦发生 LLM 幻觉或提示注入，高危工艺可能被错误放行；
4. **主流 AI 研发工具碎片化接入难**：Cursor、Claude Code、Claude Desktop、Cherry Studio 等同时混用 MCP、OpenAI 与 Anthropic 协议，员工还会直接上传 Excel/CSV/Word 财报附件、编码密文或截取工艺图绕过纯文本网关。

**PrismGuard（棱镜护盾）V3.3** 以 **主集 Strict 纯 CPU 入口检测 P95 `<5 ms`**（Smart Cloak `~6 ms`、60K 超长文 `<75 ms`、真实 HTTP `/api/v1/inspect` `<10 ms`）一次性打通上述全部痛点：
- **L0 确定性硬锁 + L1/L2 `<100 ms` 语义熔断（Block · 0 字节外发）**：针对物理非线性核心工艺/研发配方（扩散温度 `℃`、氧化层 `nm`、气体流量 `sccm`、光刻 `mJ/cm2`、临床未揭盲/合成路线配比）与高熵凭据（完整多行 PEM 私钥、DB DSN、JWT、Shannon 熵、GB 11643 身份证、Luhn 银行卡），建立不可被公开相似度降级的 Fail-Closed 不变量，入口直接 `HTTP 403` 短路熔断，公网 **0 字节外发**；
- **【核心突破①】意图自适应 · 同量级台阶守护（`auto_intent` / `same_magnitude`）**：自动识别高管汇报/定性评价意图，切换窄带微扰（`±10%–24%`）并施加硬数学边界约束，**严禁跨越 `10 亿 / 50 亿 / 100 亿 / 200 亿 / 500 亿` 量级台阶**；返回端搭载**前向舍入精度传播吸附**，在 `±(0.5×10^-d)/k` 区间内唯一还原派生增量（如 `0.92 亿 → 1.04 亿`），对无法唯一判定的派生值诚实标注误差半宽；
- **【核心突破②】PAPILLON 粗量级符号委派（`tier_symbolic` · 0 精确金额字节出境）**：本地精确预计算差额、毛利率与增量并锁入会话 Vault，仅向云端发送纯中文粗体量档位（如「数百亿巨头盘面」vs「数十亿成长盘面」）与语义占位符 `[[FIN_1]] / [[FIN_DIFF]]`，流式返回毫秒级精确回填——即便同为同比 `+10%`，**300 亿元巨头盘面** 与 **30 亿元成长盘面** 评价依然各归其位、零漂移；
- **【核心突破③】单调安全骨架仲裁（`final = max(L0, Arbiter)`）**：先由确定性代码将高危/敏感项打成零真值暴露骨架 `[LOCKED_*]` / `[GRAY_*]` 再进入仲裁；数学强制单调升级、永不降级解封，从架构上根治 LLM 幻觉漏放与提示注入；
- **【全协议与多格式覆盖（V3.3）】**：
  - 原生 **MCP 2025-03-26**（`Streamable HTTP /mcp` + `UTF-8 OS-FD1 隔离 stdio`）+ **OpenAI `/v1/chat/completions`** + **Anthropic `/v1/messages`** 三合一，零侵入接入 Cursor / Windsurf / Claude Code / Claude Desktop / Cherry Studio；
  - 可插拔开源零样本 NER（内置 `<2 ms` 双语零样本 / 真实 Microsoft Presidio 2.2 / GLiNER ONNX）与 **企业词库毫秒级原子热更新**；
  - **V3.3 多格式办公文档保形网关 & 加密/编码防偷渡守卫**：
    - `POST /api/v1/files/cloak` 纯标准库支持 `.csv / .xlsx / .docx / .txt / .md / .json`，自动识别表头货币单位（如 `预计营收(亿元)`）并对 Excel `<c><v>` / CSV 纯数字列做同会话保形缩放、同时清理 Excel 公式缓存 `<f><v>` 防原总和泄露；
    - **加密/编码偷渡三层防线（`<1 ms`）**：Base64 / Hex / URL 编码自动剥壳解码复检（零误杀正常 Base64 与 SHA256）、OpenSSL `Salted__` / PGP / 高熵不可解码密文块直接 `HTTP 403` 阻断、密码加密 Office（OLE2 `EncryptedPackage`）/ 加密 ZIP / `.gpg` 直接按 `HTTP 403` 物理熔断并入审计；
    - **多模态图像防截图绕过守卫**：OpenAI `image_url` / Anthropic `image` 可配 `audit` 追踪或 Fail-Closed `HTTP 403` 阻断。

### 数值保形与符号委派四档策略矩阵（Safe-Failure Policy）
| 策略档位 / 场景类别 | 数学机制与适用边界 | PrismGuard 处置与安全保障 |
| :--- | :--- | :--- |
| **`auto_intent` 意图自适应（默认）** | 汇报/定性评价自动切 `same_magnitude`；纯算术测算走 `wide_anonymous` | 兼顾抗差分强匿名与高管定性评价不跨量级台阶 |
| **`same_magnitude` 同量级台阶守护** | 窄带随机微扰（`±10%–24%`）+ 强约束不跨 `10/50/100/200/500 亿` 台阶 | `48.6 亿` 锁在十亿至五十亿档，比率 100% 保真、评价零失真 |
| **`tier_symbolic` PAPILLON 符号委派** | 本地预计算精确差额/毛利率，仅外发粗档位 + `[[FIN_*]]` 占位符 | **0 精确金额字节出境**，300 亿巨头与 30 亿成长同为 +10% 评价零漂移 |
| **`wide_anonymous` 宽因子强匿名** | 防差分因子 $k \in [0.35, 0.78] \cup [1.28, 2.65]$（避开简单倍数）+ 外部均价防误除 | 200 次跨会话探测盲猜 MAPE > 80%，SSE 流式精确逆还原派生金额 |
| **物理非线性工艺 / 高熵密钥 / 截图绕过** | 温度 `℃` / 膜厚 `nm` / 流量 `sccm` / PEM / DSN / 严控模式图片块 | **强制 Block（HTTP 403 · 0 字节外发）**，单调锁永不降级解封 |

## 二、一键启动、全协议接入与文档脱敏网关

### 1. 一键启动（单端口同时托管全协议网关、Web 控制台与 80s 演示片）
```powershell
# Windows PowerShell
.\start.ps1

# Linux / macOS
chmod +x start.sh && ./start.sh
```
启动后访问 `http://127.0.0.1:8080`（存活探针 `GET /health` / `GET /api/health` / `GET /api/v1/health`）。未配置 `.env` 时自动以**高拟真本地算术分片 Mock SSE 上游**运行，评委完全离线也可 100% 体验全链路与顶部「▶ 80s 演示片」；填入 `UPSTREAM_API_KEY` 即可直连真实云端模型。

### 2. 主流 AI 工具无缝接入（MCP 2025-03-26 + OpenAI + Anthropic + 文档网关）
- **Cursor / Windsurf**（`~/.cursor/mcp.json`）：
  ```json
  { "mcpServers": { "prismguard": { "url": "http://127.0.0.1:8080/mcp" } } }
  ```
- **Claude Code CLI**：
  ```bash
  claude mcp add --transport http prismguard http://127.0.0.1:8080/mcp
  # 或直接接管 Anthropic 代理：
  export ANTHROPIC_BASE_URL=http://127.0.0.1:8080
  export ANTHROPIC_API_KEY=prismguard-local
  ```
- **Claude Desktop（本地离线 `stdio` MCP）**：`python -m app.mcp_server`（共享 SQLite WAL Vault，默认关闭云端 `prism_restore` 防止秘密回流上下文，本地受信任还原通过 `POST /api/v1/restore` + `restore_token`）。
- **Cherry Studio / Chatbox / Cline / OpenAI SDK**：填入 `base_url="http://127.0.0.1:8080/v1"`，自动开启全历史多轮、`tool_calls/tool_result` 递归保形与多模态图像守卫（`X-PrismGuard-Image-Guard: block|audit`）。
- **企业文档附件脱敏网关**：`POST /api/v1/files/cloak` 支持上传 `.csv / .xlsx / .docx / .txt / .md / .json`，全表共享单会话保形因子输出可下载脱敏副本；命中核心工艺或高熵密钥直接 `HTTP 403` 熔断（0 字节副本生成）。

## 三、实测基准报告（由 `report_latest.json` 自动同步，零人工手改）

<!-- METRICS_START -->
*说明：全部数据自动直读 `benchmarks/report_latest.json`（V3.3 运行时间 `2026-12-07T05:13:01Z`，主集 SHA256 `50a9de4dbd96...`），逐样本原始预测存证于 `benchmarks/paired_predictions_125.jsonl`。*

### 1. 主测试集严格同集配对对比（同一 125/125 条全集，含 95% Wilson 置信区间）

| 方案 | 配对样本 | 二分类 F1 | 敏感召回 | 公开误报 FPR | P50 延迟 | P95 延迟 | 每千次成本 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 纯正则 / 传统 PII 基线 | 125 | 80.00% | 67.37% | 3.33% | 0.01 ms | 0.01 ms | \$0.0001 |
| Microsoft Presidio Analyzer v2.2.366 (Real Deployed, n=125) | 125 | 38.02% | 24.21% | 10.00% | 1.33 ms | 2.95 ms | \$0.0001 |
| Microsoft Presidio v2.2.366 (ZH-Enterprise Tuned, n=125) | 125 | 71.14% | 55.79% | 3.33% | 1.21 ms | 2.70 ms | \$0.0001 |
| 纯云端 LLM 审查（DeepSeek V4.1 Flash） | 125 | 99.47% | 98.95% | 0.00% | 2122.86 ms | 2897.43 ms | \$0.0652 |
| **PrismGuard Strict（二分类 · 纯CPU检测）** | **125** | **100.00%** | **100.00%** | **0.00%** | **3.26 ms** | **4.40 ms** | **\$0.0001** |
| **PrismGuard Smart Cloak（三级保形）** | **125** | 三级准确 **100.00%** | SSE还原 **100.00%** (50/50) | 热更新50条 **63.01ms** | **3.43 ms** | **5.34 ms** | **\$0.0001** |

### 2. 独立冻结对抗集、跨场景与 6 大跨行业冻结盲测集（预冻结 SHA256，零调参直接测）
- **冻结红队对抗集**（`dataset_redteam_frozen.jsonl`，n=30，SHA256 `d942cf303d10...`）：Strict F1 = **100.00%**、FPR = **0.00%**、Smart 三级 = **100.00%**、P95 = **5.80 ms**
- **冻结泛化盲测集**（`dataset_blind_generalization.jsonl`，n=40，SHA256 `7ad09aac5b5b...`）：Strict F1 = **100.00%**（对比正则 86.79%、通用 Presidio 42.86%、中文调优 Presidio 68.09%）、FPR = **0.00%**、Smart 三级 = **100.00%**、SSE 往返还原 = **100.00%**
- **6 大跨行业冻结盲测集**（`dataset_cross_industry_frozen.jsonl`，n=48，覆盖半导体/生物医药/动力电池/云SaaS/航空材料/5G射频，SHA256 `ef34be44b0ae...`）：零样本（仅光伏默认词库）Strict F1 = **100.00%** / 召回 **100.00%** / FPR **0.00%** / Smart **100.00%**（超越纯正则 78.43%、通用 Presidio 62.22%、中文调优 Presidio 93.75%（FPR 22.22%））；+12 词条热更新（**69.88 ms**）后 Strict F1 = **100.00%** / Smart = **100.00%**。
- **防差分探测与假名抗链接量化实测**（200 次跨会话探测）：假名香农熵 = **3.905 / 4.000 bits**，单次盲猜真实金额 MAPE = **81.35%**。
- **500 次随机因子数值精度传播性质测试**：差额精确还原率 = **100.00%**、10% 派生增量前向舍入吸附精确率 = **98.00%**（剩余 10/500 例低因子舍入碰撞最大误差 0.0100 亿元，全部落于误差半宽内）、误差半宽包络率 = **100.00%**、平均绝对误差 = **0.0002 亿元**。
- **专有代号毫秒级热更新收益实测**（n=16，含 10 条无零样本线索企业内部代号 + 6 条公开对照）：热更新前召回 = **10.00%**（F1 18.18%）→ 动态热更新 +10 词条（**69.66 ms**，零重启零重训）后召回跃升至 **100.00%**（**+90.0pp**，F1 **100.00%**，FPR **0.00%**）。

### 3. 超长文（2K / 8K / 32K / 60K）与多文档非重复长文 Self-IDF 扫描实测

| 文档长度 | 注入位置 | 语义覆盖模式 | 高危工艺召回 | 改写商密召回 | 无线索改写召回 | 公开放行 | P95 延迟 | P99 延迟 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 2,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 32.86 ms | 35.05 ms |
| 8,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 35.61 ms | 37.86 ms |
| 32,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 56.50 ms | 80.95 ms |
| 60,000 字 | 0/25/50/75/100% | `full_100pct_windows` | 100.00% | 100.00% | **100.00%** | PASS | 67.07 ms | 69.79 ms |

- **多文档非重复长文 Self-IDF 实测**（5 篇独立长文 × 10 处内部注入位 = 50 次无线索注入）：无线索召回 = **50/50（100.00%）**，P95 = **73.62 ms**，P99 = **80.51 ms**。

### 4. 纯 CPU 多并发压测、真实 HTTP 入口延迟与双进程 SQLite WAL 验收

| 并发度与请求数 | 吞吐 (QPS) | P50 延迟 | P95 延迟 | P99 延迟 | 进程常驻内存 (RSS) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 1 线程 (160 req) | 336.1 QPS | 3.89 ms | 5.05 ms | 5.66 ms | 182.6 MB |
| 4 线程 (160 req) | 662.8 QPS | 6.50 ms | 9.55 ms | 10.60 ms | 182.7 MB |
| 16 线程 (160 req) | 1022.8 QPS | 14.21 ms | 29.14 ms | 33.20 ms | 186.8 MB |
| 16 线程 (1000 req) | 1001.3 QPS | 16.34 ms | 31.75 ms | 39.33 ms | 189.4 MB |

- **真实 FastAPI HTTP 入口端到端延迟**（含 JSON 解析、中间件与审计落盘，不含云端模型往返）：`POST /api/v1/inspect` P95 = **8.07 ms**；`POST /v1/chat/completions`（高危 BLOCK 403）P95 = **17.27 ms**；`POST /api/v1/cloak`（保形 + WAL 持久化）P95 = **37.84 ms**。
- **双 OS 进程并发 SQLite WAL 保险库验收**：**80/80 一致**（锁冲突 = **0**，耗时 `1658.7 ms`）。
- **复测硬件与依赖元数据**：`Windows 11 (AMD64)` · `8C/16T` · `15.9 GB RAM` · `Python 3.12.6` · `onnxruntime 1.32.0`（`intra_op=4`）· `presidio-analyzer 2.2.366`。

- **透明成本核算公式**：
  - PrismGuard：Local 4-vCPU VM ($0.08/hr) × mean 2.82ms/req × 1000 / 3600s = $0.0001/1K req (Zero cloud guard API fee)
  - 真实 Microsoft Presidio：Real presidio-analyzer==2.2.366 on local 4-vCPU VM ($0.08/hr) × mean 2.92ms/req = $0.0001/1K req
  - 中文调优 Microsoft Presidio：Real presidio-analyzer==2.2.366 with custom ZH PII/Finance/Process/Org recognizers × mean 1.42ms/req = $0.0001/1K req
  - 纯 LLM 审查：OpenCode Go published deepseek-v4.1-flash pricing ($0.15/1M in, $0.60/1M out): (129.7*1000/1e6)*0.15 + (76.2*1000/1e6)*0.60 = $0.0652/1K req

## 四、45–60 秒路演与宣传片演示脚本（数值由 `report_latest.json` 自动同步）
1. **0–12s（痛点切入）**：展示员工把未公开客户营收与毛利测算发给云端大模型时的两难——静态打码毁推理、一刀切阻断降效率。
2. **12–32s（核心高光：三栏保形换皮与 PAPILLON 符号委派）**：点击「CLOAK · 客户+财务保形」，左栏真输入 `慕尼黑星耀能源 / 100亿元 / 80亿元`，中栏抓包实时呈现随机商号假名与等比缩放假数（主集纯 CPU 检测 P95 仅 `4.40 ms`）及云端算出的假毛利，左栏流式毫秒级逆还原为精准真毛利 `20.00亿元` 与算术一致公式，并展示外部行业/同行均价防误除与精度传播吸附。
3. **32–45s（硬阻断 + 秒级热更新 + 文档/密文防偷渡）**：点击「BLOCK · 核心工艺配方」展示入口 `<1ms` 四步零外发截断时间线；切到知识库页一键导入仿真新客户表，50 条企业资产 `63.01 ms` 零重训即时生效；切到集成页展示 Excel/CSV 表头感知保形、Base64/密文偷渡 403 与多模态图像门控。
4. **45–60s（实测数据收尾）**：切到评测看板，同集对比纯正则（F1 `80.00%`）、真实 Presidio（F1 `38.02%`）、中文调优 Presidio（F1 `71.14%`）、纯云端 LLM 审查（P95 `2897 ms`）与 PrismGuard，展示主集 Strict F1 `100.00%`、6 大跨行业零样本 F1 `100.00%`、60K 临界长文 `<100ms`、16 并发 1,000 请求 `1001.3 QPS` 与降本 >99% 真实数据。
<!-- METRICS_END -->
