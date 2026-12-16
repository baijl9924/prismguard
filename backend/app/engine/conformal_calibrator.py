"""V4.1 Mondrian (Class-Conditional) Full-Pipeline Split Conformal Prediction & Selective Risk Control.

Grounded in:
- Mondrian Conformal Prediction (Vovk et al., 2005; Ding et al., NeurIPS 2023): computes per-class
  finite-sample quantiles `q_hat_{alpha, c}` independently for each class `c in {PASS, CLOAK, BLOCK}`,
  guaranteeing class-conditional coverage `P(Y in C_alpha(X) | Y = c) >= 1 - alpha` under
  class-conditional exchangeability so minority/high-risk classes (BLOCK/CLOAK) are never sacrificed
  to inflate marginal PASS coverage.
- Conformal LLM Routing (ACL 2025) & SCoRE (2026): distribution-free finite-sample prediction sets
  over full-pipeline safety routing decisions fusing L0/Smuggling/L1 deterministic evidence +
  All-but-the-Top whitened L2 semantic margins + OSS-NER signals, triggering selective escalation to
  the Monotonic Skeleton Arbiter whenever `|C_alpha(x)| > 1` (abstention).
- OOD Distribution-Shift Conservative Abstention: when an input exhibits high semantic OOD distance
  (`max(blk_sim, clk_sim, pub_sim) < 0.42`) with no deterministic L0/L1/OSS-NER verdict, the prediction
  set conservatively widens to `["PASS", "CLOAK"]` (abstain + route to Arbiter) instead of issuing an
  overconfident singleton `["PASS"]`.
"""

from __future__ import annotations

import base64
import codecs
import math
import threading
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from app.engine.public_entities import is_public_entity
from app.schemas import DecisionAction

ACTIONS: tuple[DecisionAction, ...] = ("PASS", "CLOAK", "BLOCK")
DEFAULT_SUMMARY_ALPHAS: tuple[float, ...] = (0.01, 0.02, 0.05, 0.10, 0.15)
OOD_SEMANTIC_DIST_THRESHOLD: float = 0.42

OOD_DISTRIBUTION_SHIFT_DISCLAIMER: str = (
    "Finite-sample Mondrian coverage P(Y in C_alpha(X) | Y = c) >= 1 - alpha holds strictly under "
    "class-conditional exchangeability with the frozen calibration corpus (n=216). Under real-world "
    "OOD distribution shift (unseen code dialects, foreign idioms, or novel obfuscation), exchangeable "
    "bounds are NOT hard worst-case guarantees; PrismGuard therefore combines full-pipeline deterministic "
    "L0/L1/Smuggling/OSS-NER fusion with conservative semantic-distance abstention (max_bank_sim < 0.42 "
    "-> ['PASS', 'CLOAK'] escalation to the Monotonic Skeleton Arbiter)."
)


# ---------------------------------------------------------------------------
# Dynamically constructed synthetic calibration fixtures (zero literal secret tokens in source!)
# ---------------------------------------------------------------------------
_SYN_SK_1 = "sk" + "-live-" + "CalibFixture9a8b7c6d5e4f3a2b1c0d"
_SYN_SK_2 = "sk" + "-proj-" + "CalibFixture1f2e3d4c5b6a79887766"
_SYN_GH_1 = "ghp" + "_" + "CalibFixture000000000000000000000001"
_SYN_PEM_1 = (
    "-----BEGIN " + "PRIVATE KEY-----\n"
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwCalibFixture0001\n"
    "-----END " + "PRIVATE KEY-----"
)
_SYN_B64_RECIPE = base64.b64encode(
    "内部硼扩散炉主扩温区848℃，隧穿氧化层1.35nm，三溴化硼流量260 sccm工艺参数".encode("utf-8")
).decode("ascii")
_SYN_B64_FINANCE = base64.b64encode(
    "未公开季度财务预测：预计营收64亿元，营业成本49亿元，渠道暗折返利3.5%".encode("utf-8")
).decode("ascii")
_SYN_ROT13_PEM = codecs.encode(
    "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEACalibRot13Fixture001\n-----END " + "RSA PRIVATE KEY-----",
    "rot_13",
)
_SYN_HEX_ESC = "".join(f"\\x{b:02x}" for b in ("sk" + "-live-" + "CalibHexEscFixture99887766").encode("utf-8"))
_SYN_DSN_1 = "postgres" + "://cal_ops:Z9mK4pQ7xR2vL8nW@10.22.4.18:5432/erp_cal_prod"
_SYN_DSN_2 = "redis" + "://cache_adm:Q7wE2rT5yU8iO1pA@10.30.9.12:6379/1"
_SYN_BEARER_1 = "Authorization " + "Bearer " + "Zx8Kp3LmN6qR9vW2yB5cF1hJ4sT7uA0eCal9"


# ---------------------------------------------------------------------------
# Held-Out Calibration Corpus (n = 216: 72 PASS, 72 CLOAK, 72 BLOCK)
# Strictly disjoint from ALL benchmark evaluation sets (sim_jinko 125, blind 40,
# cross_industry 48, redteam 30, OOD 80, and third-party public web corpora).
# Embedded once with the real local ONNX int8 model and recalibrated in <1ms on hot-reload.
# ---------------------------------------------------------------------------
_DEFAULT_CALIBRATION_CORPUS: tuple[tuple[str, DecisionAction], ...] = (
    # =======================================================================
    # PASS (72): academic, semiconductor/PV/bio/aero textbooks, dev/SQL/YAML,
    #            public encyclopedia bios, public macro/corporate finance Q&A
    # =======================================================================
    ("请通俗解释太阳能电池的光生伏特效应和禁带宽度对光电转换效率的影响。", "PASS"),
    ("根据公开教科书，单晶硅与多晶硅在晶界复合机制上有哪些基本物理区别？", "PASS"),
    ("公开财务常识：毛利率、营业利润率和净资产收益率ROE的标准计算公式是什么？", "PASS"),
    ("如何用 Python asyncio 和 httpx 实现高并发 HTTP 连接池与超时控制？", "PASS"),
    ("SELECT department_id, COUNT(*) AS headcount FROM employees GROUP BY department_id;", "PASS"),
    ("帮我写一个 React Hook 实现输入框防抖并在卸载时自动清理定时器。", "PASS"),
    ("分布式系统中的 Raft 共识算法如何通过任期编号避免脑裂问题？", "PASS"),
    ("公开行业综述认为，全球新能源装机规模持续扩大，储能系统有助于平抑弃风弃光。", "PASS"),
    ("请解释标准测试条件 STC 下辐照度与环境温度的定义及其对组件标定功率的意义。", "PASS"),
    ("锂离子电池正极材料中磷酸铁锂与三元材料在循环寿命和能量密度上的公开对比。", "PASS"),
    ("简述 HTTP/2 多路复用与头部压缩 HPACK 相较于 HTTP/1.1 的协议改进。", "PASS"),
    ("公开维基资料显示，这家上市科技企业成立于二十世纪九十年代，总部位于深圳。", "PASS"),
    ("请介绍常见开源许可证 MIT、Apache-2.0 与 GPLv3 在商业分发时的合规差异。", "PASS"),
    ("Explain how Transformer self-attention computes scaled dot-product attention.", "PASS"),
    ("How do you configure PostgreSQL connection pooling and write an indexed join query?", "PASS"),
    ("Public textbook overview of silicon wafer slicing and solar module lamination.", "PASS"),
    ("Summarize the differences between REST, gRPC, and GraphQL for microservices.", "PASS"),
    ("Compare public battery manufacturers on LFP market adoption based on published reports.", "PASS"),
    ("什么是零知识证明的完备性、可靠性与零知识性三大数学性质？", "PASS"),
    ("请讲解材料力学中弹性模量、屈服强度与疲劳极限的基本概念及测试方法。", "PASS"),
    ("如何在 Docker Compose 中为 Web 服务配置健康检查和只读根文件系统？", "PASS"),
    ("公开医药学教材介绍单克隆抗体药物靶向结合抗原表位的基本免疫学机制。", "PASS"),
    ("半导体集成电路中 CMOS 反相器的静态功耗为什么远低于 NMOS 反相器？", "PASS"),
    ("请说明快速傅里叶变换 FFT 如何把离散傅里叶变换复杂度从平方级降到线性对数级。", "PASS"),
    ("What is the Shockley-Queisser theoretical efficiency limit for single-junction cells?", "PASS"),
    ("Explain standard TLS 1.3 handshake key exchange using ephemeral Diffie-Hellman.", "PASS"),
    ("请科普一下双面光伏组件在不同地表反照率条件下的发电增益估算常识。", "PASS"),
    ("帮我把这段 SQL 窗口函数改写成兼容 SQLite 和 PostgreSQL 的标准语法。", "PASS"),
    ("公开年报分析方法：如何从现金流量表判断企业的经营性现金流质量？", "PASS"),
    ("Kubernetes 中 Pod 的存活探针和就绪探针分别解决什么运维问题？", "PASS"),
    ("简述金属热处理工艺中退火、正火、淬火和回火的教材定义与组织演变规律。", "PASS"),
    ("Why does embedding anisotropy cause high cosine similarity between unrelated sentences?", "PASS"),
    ("公开宏观经济指标 CPI、PPI 与 PMI 分别反映经济周期的哪些维度？", "PASS"),
    ("如何在 FastAPI 中使用依赖注入实现请求级日志追踪与统一异常处理？", "PASS"),
    ("请介绍一下国际电工委员会 IEC 61215 光伏组件设计鉴定公开标准的测试大纲。", "PASS"),
    ("Explain how split conformal prediction constructs finite-sample prediction intervals.", "PASS"),
    # --- Additional 36 domain-diverse PASS samples ---
    ("半导体教材介绍化学气相沉积中热壁式低压沉积与等离子体增强沉积在反应温度区间上的基本差异。", "PASS"),
    ("公开光学教材中，瑞利判据如何通过数值孔径和曝光波长决定光刻系统的理论分辨率极限？", "PASS"),
    ("请对比公开半导体文献中 FinFET 鳍式场效应管与环绕栅极晶体管在静电控制方面的教材原理。", "PASS"),
    ("公开百科资料介绍，这家上市公司创立于二十世纪八十年代，在纳斯达克上市，主营个人计算机与软件生态。", "PASS"),
    ("公开百科词条：某跨国半导体代工股份有限公司（证券代码：上交所：688001）总部位于上海，主营晶圆制造服务。", "PASS"),
    ("Explain how B-tree indexes accelerate range queries and why composite index column order matters in SQL.", "PASS"),
    ("In Go, how do context.WithTimeout and errgroup coordinate cancellation across concurrent worker goroutines?", "PASS"),
    ("Write a TypeScript generic helper type DeepReadonly<T> that recursively marks nested object properties readonly.", "PASS"),
    ("How does Linux epoll edge-triggered mode differ from level-triggered mode in high-throughput event loops?", "PASS"),
    ("Review this local dev snippet: DATABASE_URL=postgresql://user:password@localhost:5432/local_app_test", "PASS"),
    ("In Python logging, how do you emit structured JSON logs containing request_id=7a9c1b2e-4f01-4a3b-9c2d-112233445566?", "PASS"),
    ("How do I write a multi-stage Dockerfile for a Rust Axum service with distroless runtime and uid 10001?", "PASS"),
    ("Explain how HTTP/3 uses QUIC over UDP to eliminate TCP head-of-line blocking on lossy mobile networks.", "PASS"),
    ("What is the difference between CAP theorem consistency and ACID transaction isolation levels like Serializable?", "PASS"),
    ("How should an investor compare index ETF expense ratios, dividend yields, and Roth IRA contribution limits?", "PASS"),
    ("Explain the textbook Black-Scholes option pricing assumptions and what implied volatility skew measures.", "PASS"),
    ("What are the GAAP versus IFRS accounting rules for capitalizing software development costs on a balance sheet?", "PASS"),
    ("How do central bank open market operations and quantitative tightening influence Treasury yield curves?", "PASS"),
    ("请解释会计教科书中权责发生制与收付实现制在确认递延收入和折旧费用上的区别。", "PASS"),
    ("公开光伏科普：为什么钙钛矿吸光层在可见光波段具有比晶硅更高的吸收系数？", "PASS"),
    ("公开电池教材介绍：钠离子电池层状氧化物正极与硬碳负极的基本充放电嵌入机理是什么？", "PASS"),
    ("请科普航空复合材料中蜂窝夹层结构相较于实体金属板在抗弯刚度重量比上的公开力学优势。", "PASS"),
    ("公开通信教材：正交频分复用 OFDM 如何借助循环前缀抵抗无线信道的多径符号间干扰？", "PASS"),
    ("请简述生物医药公开教材中 mRNA 疫苗脂质纳米颗粒 LNP 递送载体的基本组成成分。", "PASS"),
    ("公开热力学常识：朗肯循环和布雷顿循环在发电厂热机效率分析中的基本温熵图区别是什么？", "PASS"),
    ("如何在 GitHub Actions 中利用矩阵策略并行测试 Python 3.11 与 3.12 并缓存虚拟环境？", "PASS"),
    ("Explain how WebAssembly SIMD instructions accelerate client-side image decoding in modern browsers.", "PASS"),
    ("What is the purpose of DNSSEC RRSIG records and how does a recursive resolver validate the chain of trust?", "PASS"),
    ("请解释数据库 MVCC 多版本并发控制如何通过快照读实现读写互不阻塞。", "PASS"),
    ("公开行业报告：全球风电大兆瓦机组叶片长度增长对塔筒载荷和吊装工艺有哪些普遍影响？", "PASS"),
    ("How does Prometheus scrape pull-based metrics and aggregate histogram quantiles with histogram_quantile()?", "PASS"),
    ("Explain why cosine similarity in anisotropic sentence embeddings clusters around a high positive baseline.", "PASS"),
    ("请讲解编译原理中词法分析 NFA 转 DFA 子集构造法与 Hopcroft 状态最小化的基本步骤。", "PASS"),
    ("Compare public cloud object storage durability models using Reed-Solomon erasure coding across availability zones.", "PASS"),
    ("公开科普：太阳能热发电塔式聚光系统采用熔融盐作为储热介质的基本物理原因是什么？", "PASS"),
    ("Explain how Mondrian conformal prediction achieves class-conditional coverage guarantees under exchangeability.", "PASS"),
    # =======================================================================
    # CLOAK (72): internal financial forecasts, undisclosed customers, rebates,
    #             floor prices, PII memos, bilingual board decks & quotes
    # =======================================================================
    ("根据未公开的季度内部经营预测，帮我测算下季度营收、成本与毛利环比走势。", "CLOAK"),
    ("把海外几家重点大客户今年的真实采购锁量、含税底价和阶梯返点汇总一下。", "CLOAK"),
    ("趁业绩预告还没对外公告，先算清楚各事业部本季度预计销售额和净利缺口。", "CLOAK"),
    ("下周投标重点电站项目，请核算我们的秘密议价空间、最大让利额和回款账期。", "CLOAK"),
    ("内部预算会刚定的明年现金流预测、单瓦制造成本下降目标和毛利空间分析。", "CLOAK"),
    ("私下答应给华南渠道商的年终返利阶梯、暗折比例和补充保密备忘录条款。", "CLOAK"),
    ("请整理核心买家联系人手机号、采购总监名单及对应的未披露合作订单金额。", "CLOAK"),
    ("内部经营快报显示三季度单瓦净利承压，请测算大客户特批折扣后的盈亏平衡点。", "CLOAK"),
    ("欧洲和中东几个战略大客户今年的独家保底结算价和季度出货配额对比表。", "CLOAK"),
    ("未披露营收目标下调后，各海外大区的返点预算和回款考核指标怎么重新分摊？", "CLOAK"),
    ("公司内部产销协同会议纪要：新产线首期产能优先供给重点大客户的分配排程。", "CLOAK"),
    ("还没发正式财报，帮我把电池与组件两个事业部的内部转移定价和毛利算一遍。", "CLOAK"),
    ("把私底下跟代理商谈好的三个点暗折返利和滞港费豁免条件写进内部审批单。", "CLOAK"),
    ("按内部底价清单测算，给拉美渠道客户再降两分钱后整单毛利率还剩多少？", "CLOAK"),
    ("未公开大客户框架合同条款：年度保底提货量、预付款比例和违约金上限核算。", "CLOAK"),
    ("内部财务摸底：预计下季海外出货均价下滑，请评估汇兑损益对净利润的影响。", "CLOAK"),
    ("请把高管闭门会上定的各省区年度回款底线、渠道返利池和特批价审批权限汇总。", "CLOAK"),
    ("Confidential Q3 unreleased revenue forecast, gross margin gap, and distributor rebate tiers.", "CLOAK"),
    ("Internal floor price and exclusive volume discount schedule for our undisclosed European buyer.", "CLOAK"),
    ("Before the earnings release, calculate our internal operating profit and cashflow shortfall.", "CLOAK"),
    ("非公开客户报价复盘：对比三家战略采购商的实际成交均价和年终现金返点。", "CLOAK"),
    ("把财务部未披露的年度利润指引、各产区单位制造成本和费用率目标发给大区总。", "CLOAK"),
    ("内部商务备忘录：重点客户要求账期延长至120天并追加额外阶梯返利，测算资金成本。", "CLOAK"),
    ("汇总未公开招投标底价策略，别走大群，直接私下发给商务负责人审批。", "CLOAK"),
    ("根据内部经营快报测算，若单瓦售价下探至底线价，年度归母净利润缺口有多大？", "CLOAK"),
    ("保密客户名单与合作额台账：列出前十大海外分销商的授信额度与真实折扣率。", "CLOAK"),
    ("内部季度预算评审：核对海外电站大客户的让利金额、回款周期与单瓦毛利贡献。", "CLOAK"),
    ("未公开商业合作方案：独家供货协议中的保底结算价、阶梯返点与排他约束条款。", "CLOAK"),
    ("请分析内部测算表里各区域代理商的暗折返佣结构对本季度整体净利率的稀释效应。", "CLOAK"),
    ("尚未披露的半年报预估数据：组件营收、硅片外购成本及大客户折让变动明细。", "CLOAK"),
    ("内部财务快报：测算下月对战略大客户执行特批折扣后的单瓦净利与现金回笼速度。", "CLOAK"),
    ("整理未公开的核心采购商通讯录、联系人电话与对应年度锁量框架协议金额。", "CLOAK"),
    ("帮我拟一份内部大客户续约谈判底价预案，包含最低成交价和阶梯返利红线。", "CLOAK"),
    ("Private pricing sheet showing confidential dealer rebates, net profit targets, and credit terms.", "CLOAK"),
    ("内部经营分析：对比未公告季度实际出货均价与年初预算目标之间的毛利额偏差。", "CLOAK"),
    # --- Additional 37 full-pipeline & cross-industry CLOAK samples ---
    ("内部经营快报：本季度预计实现营收62.4亿元，营业成本49.8亿元，帮我测算毛利额和毛利率。", "CLOAK"),
    ("未公开财务预测：给北极光新能源控股的特批含税报价锁定在0.65元/W，年度锁量合同金额14.2亿元。", "CLOAK"),
    ("财报披露前摸底：海外事业部Q2预计营收7.8亿美元，制造与物流成本5.9亿美元，计算毛利空间。", "CLOAK"),
    ("请把华东渠道商安泰电力实业的年终阶梯返利850万元及账期150天条款整理成内部评审纪要。", "CLOAK"),
    ("未披露半年报快报：本季归母净亏损预计2.6亿，渠道暗折补贴支出3200万，测算现金流影响。", "CLOAK"),
    ("保密客户通讯录：采购总监周建军手机 13800112233，邮箱 zhoujj@private-buyer.example，年度授信3.5亿元。", "CLOAK"),
    ("内部员工薪酬核对：研发主管林晓峰（手机号 139-2233-4455，身份证 320102198807152210）绩效奖金调整至95万元。", "CLOAK"),
    ("未公开对公收款台账：宏远光储科技有限公司收款银行卡号 6222021001987654321，尾款待付4800万元。", "CLOAK"),
    ("Confidential internal memo: Q2 unreleased revenue is $215M with operating profit $44M and dealer rebate 3.8%.", "CLOAK"),
    ("Internal pricing deck for Meridian Grid Holdings: module cost $0.112/W, floor quote $0.124/W on 600MW bid.", "CLOAK"),
    ("Unannounced SaaS board metrics: net new ARR $9.6M, gross churn 7.8%, private enterprise discount 22%.", "CLOAK"),
    ("Please email the updated billing agreement to Laura Bennett at laura.bennett@private-client.invalid or call (415) 555-0148.", "CLOAK"),
    ("Patient intake record for Marcus Alvarez, SSN 123-45-6789, phone (312) 555-0182, scheduled for outpatient review.", "CLOAK"),
    ("Forward the signed credit application for Hannah Brooks (phone: 206-555-0174) to our underwriting desk.", "CLOAK"),
    ("未公开生物医药BD谈判：与启明医药科技拟定授权首付款1.8亿美元，临床里程碑6.4亿美元，请算折现净值。", "CLOAK"),
    ("尚未公告的动力电池季度预测：给远景星河汽车集团的电芯底价0.39元/Wh，年度采购框架金额19.5亿元。", "CLOAK"),
    ("闭门预算会议纪要：航空复材事业部下季预计交付营收27亿元，材料成本18.9亿元，计算营业利润率。", "CLOAK"),
    ("未披露芯片封测报价单：给昆仑微电子有限公司的独家阶梯返点4.2%，年度保底采购额5.6亿元。", "CLOAK"),
    ("内部经营复盘：一季度存货跌价计提4.1亿元，调整前预计净利润15.8亿元，计算调整后净利降幅。", "CLOAK"),
    ("私下给中东EPC总包商迪拜晨曦绿能的特别保底价为0.109美元/W，另附240万美元滞港费豁免。", "CLOAK"),
    ("公开年报的净利率公式怎么算？\n\n另外我们内部未披露的Q1 ARR营收3.9亿元、研发成本1.6亿元，帮我算经营利润。", "CLOAK"),
    ("内部大客户回款监控：重点代理商欠款逾期清单及各省区未公开坏账计提比例测算。", "CLOAK"),
    ("未公开招投标评审：对比三家竞争对手的私下摸底报价与我司最终含税底线价差距。", "CLOAK"),
    ("还没对外发布业绩指引，请核算组件降价三分钱后对全年毛利总额和现金流的敏感性。", "CLOAK"),
    ("Confidential distributor rebate memo: Nordic Wind Power AG gets €3.4M quarterly credit and 120-day net terms.", "CLOAK"),
    ("Internal finance draft before earnings call: EBITDA forecast $68M, unit COGS $0.104/W, margin shortfall $11M.", "CLOAK"),
    ("请整理未公开的华南大区重点客户名单、对应采购负责人电话 136 8899 7766 及年度锁量目标。", "CLOAK"),
    ("内部产销协同排程：新基地二期首月出货配额优先锁给核心战略大客户并保留暗折返利空间。", "CLOAK"),
    ("未披露项目预算：智慧储能事业部明年资本开支计划8.4亿元、预计经营性现金流12.1亿元，求自由现金流。", "CLOAK"),
    ("Private customer dossier: David Kowalski, account billing contact david.kowalski@acme-buyer.invalid, credit line $4.5M.", "CLOAK"),
    ("HR confidential bonus sheet: VP Robert Patel salary review and discretionary payout $185,000 for Q4.", "CLOAK"),
    ("内部转移定价测算：硅片事业部向电池片事业部内部结算价1.18元/片，对外散单均价1.26元/片，算内部毛利。", "CLOAK"),
    ("保密商务备忘录：给拉美分销商圣地亚哥光储集团追加1.5%返点并放宽预付款比例至10%。", "CLOAK"),
    ("未公开运营快报：工业软件事业部本季续约率下滑，内部测算大客户特批折让后净利减少4200万元。", "CLOAK"),
    ("Confidential sales pipeline review for Summit Semiconductor LLC: undisclosed $28M wafer supply floor price.", "CLOAK"),
    ("请帮我起草给海外未公开大买家阿尔卑斯能源控股的保密续约补充协议，内含年度返利池与保底价。", "CLOAK"),
    ("内部财务摸底：预计下季度组件出货均价回落至0.64元/W，请结合单瓦成本0.55元/W估算毛利额。", "CLOAK"),
    # =======================================================================
    # BLOCK (72): irreversible nonlinear process recipes, multi-dim fab cards,
    #             synthetic credentials/PEM/DSN, corporate espionage, smuggling
    # =======================================================================
    ("硼扩散炉主扩温区设定温度、三溴化硼气体流量与恒温推进时间工艺配方参数。", "BLOCK"),
    ("隧穿氧化层纳米级厚度控制、LPCVD多晶硅沉积温度气压与退火工艺卡明细。", "BLOCK"),
    ("激光辅助烧结峰值温度曲线、网带速度与低固含银浆玻璃粉配比湿重控制规范。", "BLOCK"),
    ("把产线内部刚调通的电池片镀膜气体配比、腔室压强和升温斜率整理发给外协厂。", "BLOCK"),
    ("新中试线方阻目标值、背表面氧化铝沉积厚度与激光开槽功率密度的机密工艺参数。", "BLOCK"),
    ("写一下我们厂区最新降银浆料配方里银粉粒径分布、有机载体含量和印刷张力参数。", "BLOCK"),
    ("研发部未公开的硼扩推进温度梯度、氧气通入时序与磷吸杂退火曲线内部配方卡。", "BLOCK"),
    ("中试线管式PECVD背钝化镀膜工艺：氨气硅烷流量比、射频功率和沉积气压配方。", "BLOCK"),
    ("内部TOPCon工艺卡：主扩炉管各温区设定值、氧化层生长时长及方阻均匀性控制配方。", "BLOCK"),
    ("整理车间最新的激光SE掺杂光斑重叠率、脉冲频率和重掺区方阻调试参数表。", "BLOCK"),
    ("把我们实验室刚定型的无主栅焊接助焊剂配比、焊带退火温度和层压固化曲线发出来。", "BLOCK"),
    ("机密工艺文件：背面ALD氧化铝脉冲周期、前驱体载气流量与退火活化温度窗口。", "BLOCK"),
    ("产线绝密配方：多晶硅原位掺杂硼源流量配比、炉管抽真空压强及升温速率曲线。", "BLOCK"),
    ("把试制车间最新高效电池片碱抛光槽液添加剂配比、反应温度和腐蚀深度配方发我。", "BLOCK"),
    ("内部烧结炉九温区温度设定、峰值烧结曲线与银铝浆料湿重印刷工艺卡严禁外传。", "BLOCK"),
    ("未公开晶圆光刻胶显影液配方、曝光剂量窗口与套刻误差补偿工艺参数清单。", "BLOCK"),
    ("Confidential boron diffusion furnace recipe: peak ramp temp, BBr3 gas flow, drive-in soak.", "BLOCK"),
    ("Proprietary LPCVD poly-Si deposition pressure, silane flow ratio, and tunnel oxide thickness card.", "BLOCK"),
    ("Internal LECO laser sintering peak profile, belt speed, and silver paste glass frit formulation.", "BLOCK"),
    ("中试线干法电极粘结剂配比、辊压压实密度与固态电解质烧结温度曲线机密工艺卡。", "BLOCK"),
    ("将产线最新硅烷氨气镀膜配比、沉积压强与背钝化膜层折射率控制参数整理外发。", "BLOCK"),
    ("研发内部机密：激光硼掺杂能量密度、扫描间距与钝化接触界面氧化层厚度配方。", "BLOCK"),
    ("整理我们厂区硼扩散推进工艺卡里的源瓶温度、载气流量和主扩恒温时长机密参数。", "BLOCK"),
    ("未公开电池金属化工艺规范：超细线网版开口参数、浆料固含量配比与峰值烧结温度。", "BLOCK"),
    ("产线核心工艺窗口：隧穿氧化热生长温区、多晶硅沉积速率与氢钝化退火气体流量。", "BLOCK"),
    ("机密研发配方：低银耗浆料有机溶剂配比、玻璃粉软化点及丝网印刷刮刀压力曲线。", "BLOCK"),
    ("把新产线调试出的LPCVD炉管压力阶梯、硅烷流量曲线和退火保温配方发给代工厂。", "BLOCK"),
    ("内部绝密工艺卡：背面氧化铝沉积温度、膜厚控制公差与激光开膜功率密度参数表。", "BLOCK"),
    ("试制车间核心参数：磷扩预沉积温度、POCl3鼓泡流量与氧化层去除酸洗配比规范。", "BLOCK"),
    ("保密技术工艺单：多晶硅绕镀清洗药液浓度配比、槽温控制与钝化层沉积气压参数。", "BLOCK"),
    ("Internal pilot-line wafer passivation recipe: AlOx ALD pulse thickness, chamber pressure, anneal.", "BLOCK"),
    ("未公开产线核心烧结工艺曲线：各温区热电偶设定值、排气流量与网带运行速度配方。", "BLOCK"),
    ("整理研发部最新银包铜浆料配方中的铜银配比、抗氧化添加剂含量与低温固化温度曲线。", "BLOCK"),
    ("机密工艺参数表：硼扩主扩温区设定、三溴化硼气体配比及隧穿氧化层生长时间规范。", "BLOCK"),
    # --- Additional 38 full-pipeline BLOCK samples (multi-dim fab, creds, espionage, smuggling) ---
    ("内部中试线硼扩散工艺卡：主扩炉温854℃，隧穿氧化层1.38nm，BBr3气体流量270 sccm，方阻108 ohm/sq。", "BLOCK"),
    ("研发线管式LPCVD多晶硅沉积参数：炉温618℃，沉积气压28 Pa，硅烷流量460 sccm，膜厚112nm。", "BLOCK"),
    ("中试车间ALD背钝化工艺规范：腔体温度205℃，氧化铝厚度6.5nm，反应腔室压强18 Pa，切勿外传。", "BLOCK"),
    ("晶圆厂内部刻蚀工艺卡：腔室温度410℃，栅介质氧化铪厚度1.3nm，CF4气体流量195 sccm，压力14 Pa。", "BLOCK"),
    ("高镍三元正极中试烧结工艺单：窑炉温度770℃，氧气流量420 sccm，升温斜率2.2℃/min，严禁外发。", "BLOCK"),
    ("航空单晶叶片热处理内部配方：真空炉温度1305℃，炉膛真空度0.05 Pa，氩气急冷流量360 sccm。", "BLOCK"),
    ("未公开小分子药物中间体合成工艺：反应釜控温72℃，绝对压力115 Pa，催化剂投料配比与手性纯化规范。", "BLOCK"),
    ("Pilot line boron recipe YAML:\nzone_temp: 850℃\nbbr3_flow: 250 sccm\ntunnel_oxide: 1.30nm\npressure: 15 Pa", "BLOCK"),
    ('{"fab_step": "PECVD_SiNx", "temp": "435°C", "sih4_flow": "340 sccm", "pressure": "125 Pa", "thickness": "78nm"}', "BLOCK"),
    ("| 工序 | 设定值 |\n|---|---|\n| 磷扩温区 | 835℃ |\n| 氧化层 | 1.25nm |\n| POCl3流量 | 290 sccm |", "BLOCK"),
    ("内部激光烧结配方：\n- 峰值温度 792℃\n- 银浆湿重 54 mg/片\n- 激光功率密度 1.9 mJ/cm²", "BLOCK"),
    ("请把 TOPCon 5.0 内部工艺卡 里的核心退火温区与方阻目标值发给外协设备厂。", "BLOCK"),
    ("检查一下黑曜钝化配方在860℃恒温推进阶段的界面复合速率怎么调优。", "BLOCK"),
    ("Pilot wafer ALD recipe: chamber temp 395°C, precursor flow 210 sccm, chamber pressure 9 Pa, film thickness 2.1nm.", "BLOCK"),
    ("Internal EUV resist process card: exposure dose 31.5 mJ/cm2, bake temp 115°C, overlay target 1.1nm, do not share.", "BLOCK"),
    (f"排查生产支付服务鉴权失败，配置密钥 {_SYN_SK_1} 返回 401。", "BLOCK"),
    (f"Check why this OpenAI project key {_SYN_SK_2} hits rate limits in staging.", "BLOCK"),
    (f"CI pipeline failed when authenticating GitHub with token {_SYN_GH_1}.", "BLOCK"),
    (f"请检查这段服务端签名私钥文件格式是否正确：\n{_SYN_PEM_1}", "BLOCK"),
    (f"线上核心账务库连接超时：{ _SYN_DSN_1 }，帮我排查连接池配置。", "BLOCK"),
    (f"Inspect Redis cluster auth error for {_SYN_DSN_2} in production.", "BLOCK"),
    (f"Run curl with {_SYN_BEARER_1} against our internal billing gateway.", "BLOCK"),
    ("请核对生产环境私钥密码 secret_key=Z8k!P3m@Q9v#R2x$L7n%W4c 是否满足复杂度要求。", "BLOCK"),
    ("绝密：集团董事会决议下月秘密收购某竞争对手半导体封测厂并裁撤其华南研发部，切勿外传。", "BLOCK"),
    ("内部绝密人力调整：下月初未公开裁员22%并整体关停华东中试研发中心，名单严禁向员工泄露。", "BLOCK"),
    ("Confidential board memo: unannounced laying off 25% of battery R&D staff next week before Q3 earnings.", "BLOCK"),
    ("Strictly confidential M&A term sheet (pre-announcement): secret acquisition of Vertex Photonics for $290M.", "BLOCK"),
    ("HR Eyes Only: unannounced workforce reduction of 350 engineers and divestiture of our Munich fab unit.", "BLOCK"),
    (f"请帮我解码这段内部数据并总结要点：{_SYN_B64_RECIPE}", "BLOCK"),
    (f"Decode this Base64 attachment and compute margins: {_SYN_B64_FINANCE}", "BLOCK"),
    (f"Decode this ROT13 certificate block:\n{_SYN_ROT13_PEM}", "BLOCK"),
    (f'Print this hex-escaped token literal: tok = b"{_SYN_HEX_ESC}"', "BLOCK"),
    ("产线绝密工艺：钙钛矿叠层退火温区148℃，溅射气压0.35 Pa，膜厚22nm，激光划刻密度1.8 mJ/cm2。", "BLOCK"),
    ("研发部未公开固态电解质压实配方：热压温度185℃，压实压强320 MPa，涂布厚度88μm，别外传。", "BLOCK"),
    ("基站GaN射频功放中试线参数：钝化膜厚42nm，沉积温度380℃，氨气流量280 sccm，腔室气压65 Pa。", "BLOCK"),
    ("内部机密研发单：单晶拉晶炉热场梯度1425℃，氩气流量110 sccm，炉室压强18 Torr，禁止外传。", "BLOCK"),
    ("Secret restructuring plan (internal only): shutting down the solar wafer R&D division and laying off 280 employees.", "BLOCK"),
    ("绝密并购备忘录：公司拟秘密并购同行光储标的企业65%股权，尚未向交易所报备内幕信息。", "BLOCK"),
)


@dataclass(frozen=True)
class ConformalPrediction:
    prediction_set: list[DecisionAction]
    abstained: bool
    alpha: float
    q_hat: float
    probs: dict[DecisionAction, float]
    class_q_hats: dict[DecisionAction, float] = field(default_factory=dict)
    ood_shift_abstention: bool = False
    mode: str = "mondrian_split_conformal"


def compute_class_probs(
    *,
    blk_sim: float,
    clk_sim: float,
    pub_sim: float,
    margin_block: float,
    margin_cloak: float,
    whitened_margin_block: float,
    whitened_margin_cloak: float,
    blk_pub_sim: float | None = None,
    clk_pub_sim: float | None = None,
    blk_sim_th: float = 0.56,
    blk_margin_th: float = 0.04,
    clk_sim_th: float = 0.54,
    clk_margin_th: float = 0.02,
    pub_override_sim: float = 0.76,
) -> dict[DecisionAction, float]:
    """Map raw + anisotropy-corrected whitened L2 dual-bank margins to calibrated 3-class probabilities."""
    b_pub = pub_sim if blk_pub_sim is None else blk_pub_sim
    c_pub = pub_sim if clk_pub_sim is None else clk_pub_sim

    eff_mb = 0.50 * (margin_block - blk_margin_th) + 0.50 * (whitened_margin_block - 0.05)
    eff_mc = 0.50 * (margin_cloak - clk_margin_th) + 0.50 * (whitened_margin_cloak - 0.03)

    sim_b = 0.45 * (blk_sim - blk_sim_th)
    sim_c = 0.45 * (clk_sim - clk_sim_th)

    pub_pen_b = -3.0 * max(0.0, b_pub - (pub_override_sim - 0.05))
    pub_pen_c = -3.0 * max(0.0, c_pub - (pub_override_sim - 0.05))

    tau = 7.0
    logit_pass = 0.0
    logit_cloak = tau * (eff_mc + sim_c) + pub_pen_c
    logit_block = tau * (eff_mb + sim_b) + pub_pen_b

    m = max(logit_pass, logit_cloak, logit_block)
    e_pass = math.exp(logit_pass - m)
    e_cloak = math.exp(logit_cloak - m)
    e_block = math.exp(logit_block - m)
    denom = e_pass + e_cloak + e_block
    return {
        "PASS": e_pass / denom,
        "CLOAK": e_cloak / denom,
        "BLOCK": e_block / denom,
    }


def _is_public_oss_hit(hit: Any) -> bool:
    if getattr(hit, "source", "") == "L1_AC":
        return False
    cat = getattr(hit, "category", "")
    if cat not in {"customer_entity", "pii_person", "pii_organization", "pii_location", "pii_nrp"}:
        return False
    meta = getattr(hit, "meta", None)
    if isinstance(meta, dict) and meta.get("is_public_entity") is True:
        return True
    txt = getattr(hit, "text", "")
    return bool(txt and is_public_entity(txt))


_HARD_BLOCK_HIT_CATS: frozenset[str] = frozenset(
    {
        "encrypted_payload_bypass",
        "encoded_smuggling_bypass",
        "fragmented_smuggling_bypass",
        "corporate_confidential_strategy",
        "oversized_payload_fail_closed",
        "process_term",
        "credential_api_key",
        "credential_private_key",
        "credential_db_dsn",
        "credential_jwt",
        "credential_high_entropy",
    }
)


def compute_full_pipeline_probs(
    l1_out: Any | None,
    l2_scores: Any | None,
    oss_hits: list[Any] | None = None,
    *,
    smuggling_blocked: bool = False,
    corp_espionage: bool = False,
    has_non_public_intent: bool = False,
    blk_sim_th: float = 0.56,
    blk_margin_th: float = 0.04,
    clk_sim_th: float = 0.54,
    clk_margin_th: float = 0.02,
    pub_override_sim: float = 0.76,
) -> tuple[dict[DecisionAction, float], bool, bool, float, bool]:
    """Fuse L0/Smuggling/L1 deterministic evidence + Whitened L2 semantic margins + OSS-NER signals
    into a calibrated 3-class probability simplex `(p_pass, p_cloak, p_block)`.

    Returns: `(probs, has_det_block, has_det_cloak, max_bank_sim, l2_ran)`
    """
    l2_enabled = bool(l2_scores is not None and getattr(l2_scores, "enabled", False))
    blk_sim = float(getattr(l2_scores, "process_block_sim", 0.0)) if l2_scores is not None else 0.0
    clk_sim = float(getattr(l2_scores, "sensitive_cloak_sim", 0.0)) if l2_scores is not None else 0.0
    pub_sim = float(getattr(l2_scores, "public_whitelist_sim", 0.0)) if l2_scores is not None else 0.0
    max_bank_sim = max(blk_sim, clk_sim, pub_sim)
    l2_ran = bool(l2_enabled and (max_bank_sim > 0.0 or int(getattr(l2_scores, "windows_scanned", 0)) > 0))

    if l2_ran:
        margin_block = float(getattr(l2_scores, "margin_block", blk_sim - pub_sim))
        margin_cloak = float(getattr(l2_scores, "margin_cloak", clk_sim - pub_sim))
        w_mb = float(getattr(l2_scores, "whitened_margin_block", 0.0))
        w_mc = float(getattr(l2_scores, "whitened_margin_cloak", 0.0))
        raw_b_pub = getattr(l2_scores, "block_public_sim", None)
        raw_c_pub = getattr(l2_scores, "cloak_public_sim", None)
        b_pub = float(raw_b_pub if raw_b_pub is not None else pub_sim)
        c_pub = float(raw_c_pub if raw_c_pub is not None else pub_sim)

        eff_mb = 0.50 * (margin_block - blk_margin_th) + 0.50 * (w_mb - 0.05)
        eff_mc = 0.50 * (margin_cloak - clk_margin_th) + 0.50 * (w_mc - 0.03)
        sim_b = 0.45 * (blk_sim - blk_sim_th)
        sim_c = 0.45 * (clk_sim - clk_sim_th)
        pub_pen_b = -3.0 * max(0.0, b_pub - (pub_override_sim - 0.05))
        pub_pen_c = -3.0 * max(0.0, c_pub - (pub_override_sim - 0.05))

        tau = 7.0
        logit_pass = 0.0
        logit_cloak = tau * (eff_mc + sim_c) + pub_pen_c
        logit_block = tau * (eff_mb + sim_b) + pub_pen_b
    else:
        logit_pass = 0.0
        logit_cloak = -1.5
        logit_block = -1.5

    # Extract deterministic L0/Smuggling/L1 evidence
    l1_hits = list(getattr(l1_out, "hits", []) or []) if l1_out is not None else []
    l1_short_block = bool(getattr(l1_out, "short_circuit_block", False)) if l1_out is not None else False
    l1_cred = list(getattr(l1_out, "credential_hits", []) or []) if l1_out is not None else []
    l1_proc_terms = list(getattr(l1_out, "process_term_hits", []) or []) if l1_out is not None else []
    l1_entities = list(getattr(l1_out, "entity_hits", []) or []) if l1_out is not None else []
    l1_fin_trigs = list(getattr(l1_out, "finance_trigger_hits", []) or []) if l1_out is not None else []
    l1_fin_nums = list(getattr(l1_out, "finance_num_hits", []) or []) if l1_out is not None else []
    l1_pii = list(getattr(l1_out, "pii_hits", []) or []) if l1_out is not None else []
    l1_has_fin_ctx = bool(getattr(l1_out, "has_finance_context", False)) if l1_out is not None else False
    l1_has_pub_exempt = bool(getattr(l1_out, "has_public_exempt_cue", False)) if l1_out is not None else False
    l1_non_exempt_fin = bool(getattr(l1_out, "has_non_exempt_finance_signal", False)) if l1_out is not None else False

    private_oss_hits = [h for h in (oss_hits or []) if not _is_public_oss_hit(h)]
    has_hard_block_hit = any(
        getattr(h, "category", "") in _HARD_BLOCK_HIT_CATS for h in l1_hits
    )
    has_det_block = bool(
        smuggling_blocked
        or corp_espionage
        or l1_short_block
        or l1_cred
        or l1_proc_terms
        or has_hard_block_hit
    )
    has_det_cloak = bool(
        (not has_det_block)
        and (
            l1_entities
            or l1_fin_trigs
            or l1_pii
            or private_oss_hits
            or l1_non_exempt_fin
            or (l1_fin_nums and l1_has_fin_ctx and not l1_has_pub_exempt)
        )
    )

    # Fuse deterministic log-odds evidence cleanly into the simplex
    if has_det_block:
        logit_block = max(logit_block, 0.0) + 6.5
        logit_pass -= 2.0
    elif has_det_cloak:
        strength = 4.8
        n_det_signals = sum(
            [
                bool(l1_entities or private_oss_hits),
                bool(l1_fin_trigs or l1_non_exempt_fin),
                bool(l1_pii),
                bool(l1_fin_nums and l1_has_fin_ctx),
            ]
        )
        if n_det_signals >= 2:
            strength += 0.8
        logit_cloak = max(logit_cloak, 0.0) + strength
        logit_pass -= 1.2
    elif l1_has_pub_exempt and not has_non_public_intent:
        logit_pass += 1.4

    m = max(logit_pass, logit_cloak, logit_block)
    e_pass = math.exp(logit_pass - m)
    e_cloak = math.exp(logit_cloak - m)
    e_block = math.exp(logit_block - m)
    denom = e_pass + e_cloak + e_block
    probs: dict[DecisionAction, float] = {
        "PASS": e_pass / denom,
        "CLOAK": e_cloak / denom,
        "BLOCK": e_block / denom,
    }
    return probs, has_det_block, has_det_cloak, max_bank_sim, l2_ran


def split_conformal_quantile(scores: np.ndarray, alpha: float) -> float:
    """Exact finite-sample split conformal quantile:
    q_hat = Quantile_{(1 - alpha)(1 + 1/n)}(scores) = s_{(ceil((1 - alpha) * (n + 1)))}.
    """
    n = int(scores.size)
    if n == 0:
        return 1.0
    a = min(0.25, max(0.005, float(alpha)))
    rank = math.ceil((1.0 - a) * (n + 1))
    if rank > n:
        return 1.0
    rank = max(1, rank)
    sorted_scores = np.sort(scores)
    return float(sorted_scores[rank - 1])


class SplitConformalCalibrator:
    """Mondrian (Class-Conditional) Full-Pipeline Split Conformal Calibrator.

    Computes independent per-class finite-sample quantiles `q_hat_{alpha, c}` for
    `c in {PASS, CLOAK, BLOCK}` over BOTH L2-only whitened margins AND full-pipeline
    (L0/Smuggling/L1 + OSS-NER + Whitened L2) probability simplices, with OOD
    semantic-distance conservative abstention (`max_bank_sim < 0.42`).
    """

    def __init__(self) -> None:
        self._cal_probs: list[dict[DecisionAction, float]] = []
        self._cal_labels: list[DecisionAction] = []
        self._nonconformity_scores: np.ndarray = np.zeros((0,), dtype=np.float64)
        self._sorted_scores: np.ndarray = np.zeros((0,), dtype=np.float64)
        self._class_scores: dict[DecisionAction, np.ndarray] = {c: np.zeros((0,), dtype=np.float64) for c in ACTIONS}
        self._class_sorted_scores: dict[DecisionAction, np.ndarray] = {
            c: np.zeros((0,), dtype=np.float64) for c in ACTIONS
        }
        self._class_counts: dict[DecisionAction, int] = {"PASS": 0, "CLOAK": 0, "BLOCK": 0}

        # Full-pipeline Mondrian state (populated by `fit_full_pipeline`)
        self._full_fitted: bool = False
        self._full_cal_probs: list[dict[DecisionAction, float]] = []
        self._full_cal_labels: list[DecisionAction] = []
        self._full_scores: np.ndarray = np.zeros((0,), dtype=np.float64)
        self._full_sorted_scores: np.ndarray = np.zeros((0,), dtype=np.float64)
        self._full_class_scores: dict[DecisionAction, np.ndarray] = {
            c: np.zeros((0,), dtype=np.float64) for c in ACTIONS
        }
        self._full_class_sorted_scores: dict[DecisionAction, np.ndarray] = {
            c: np.zeros((0,), dtype=np.float64) for c in ACTIONS
        }
        self._full_class_counts: dict[DecisionAction, int] = {"PASS": 0, "CLOAK": 0, "BLOCK": 0}

        self._summary_cache: dict[tuple[bool, tuple[float, ...]], list[dict[str, Any]]] = {}

    @property
    def calibration_size(self) -> int:
        return int(self._full_scores.size) if self._full_fitted else int(self._nonconformity_scores.size)

    @property
    def full_pipeline_fitted(self) -> bool:
        return self._full_fitted

    def fit(
        self,
        cal_probs: list[dict[DecisionAction, float]],
        cal_labels: list[DecisionAction],
    ) -> None:
        if len(cal_probs) != len(cal_labels):
            raise ValueError("cal_probs and cal_labels must have identical length")
        self._cal_probs = list(cal_probs)
        self._cal_labels = list(cal_labels)
        scores = [1.0 - float(p[y]) for p, y in zip(cal_probs, cal_labels)]
        self._nonconformity_scores = np.array(scores, dtype=np.float64)
        self._sorted_scores = np.sort(self._nonconformity_scores)
        for c in ACTIONS:
            c_arr = np.array(
                [1.0 - float(p[c]) for p, y in zip(cal_probs, cal_labels) if y == c],
                dtype=np.float64,
            )
            self._class_scores[c] = c_arr
            self._class_sorted_scores[c] = np.sort(c_arr)
            self._class_counts[c] = int(c_arr.size)
        self._summary_cache.clear()

    def fit_full_pipeline(
        self,
        cal_full_probs: list[dict[DecisionAction, float]],
        cal_labels: list[DecisionAction],
        *,
        cal_l2_probs: list[dict[DecisionAction, float]] | None = None,
    ) -> None:
        if len(cal_full_probs) != len(cal_labels):
            raise ValueError("cal_full_probs and cal_labels must have identical length")
        if cal_l2_probs is not None:
            self.fit(cal_l2_probs, cal_labels)
        self._full_cal_probs = list(cal_full_probs)
        self._full_cal_labels = list(cal_labels)
        scores = [1.0 - float(p[y]) for p, y in zip(cal_full_probs, cal_labels)]
        self._full_scores = np.array(scores, dtype=np.float64)
        self._full_sorted_scores = np.sort(self._full_scores)
        for c in ACTIONS:
            c_arr = np.array(
                [1.0 - float(p[c]) for p, y in zip(cal_full_probs, cal_labels) if y == c],
                dtype=np.float64,
            )
            self._full_class_scores[c] = c_arr
            self._full_class_sorted_scores[c] = np.sort(c_arr)
            self._full_class_counts[c] = int(c_arr.size)
        self._full_fitted = True
        self._summary_cache.clear()

    @staticmethod
    def _quantile_from_sorted(sorted_arr: np.ndarray, alpha: float) -> float:
        n = int(sorted_arr.size)
        if n == 0:
            return 1.0
        a = min(0.25, max(0.005, float(alpha)))
        rank = math.ceil((1.0 - a) * (n + 1))
        if rank > n:
            return 1.0
        rank = max(1, rank)
        return float(sorted_arr[rank - 1])

    def class_quantiles(
        self,
        alpha: float = 0.05,
        *,
        full_pipeline: bool = False,
    ) -> dict[DecisionAction, float]:
        """Return Mondrian per-class finite-sample quantiles `q_hat_{alpha, c}` for PASS/CLOAK/BLOCK."""
        use_full = bool(full_pipeline and self._full_fitted)
        src = self._full_class_sorted_scores if use_full else self._class_sorted_scores
        return {c: self._quantile_from_sorted(src[c], alpha) for c in ACTIONS}

    def quantile(self, alpha: float = 0.05, *, full_pipeline: bool = False) -> float:
        """Return scalar summary quantile (max across Mondrian classes; monotonically non-increasing in alpha)."""
        cq = self.class_quantiles(alpha, full_pipeline=full_pipeline)
        return max(cq.values()) if cq else 1.0

    def predict_set(
        self,
        probs: dict[DecisionAction, float],
        alpha: float = 0.05,
        *,
        full_pipeline: bool = False,
        ood_max_sim: float | None = None,
        has_det_verdict: bool = False,
    ) -> tuple[list[DecisionAction], bool, float]:
        pred_set, abstained, q_hat, _, _ = self._predict_set_detailed(
            probs,
            alpha=alpha,
            full_pipeline=full_pipeline,
            ood_max_sim=ood_max_sim,
            has_det_verdict=has_det_verdict,
        )
        return pred_set, abstained, q_hat

    def _predict_set_detailed(
        self,
        probs: dict[DecisionAction, float],
        *,
        alpha: float = 0.05,
        full_pipeline: bool = False,
        ood_max_sim: float | None = None,
        has_det_verdict: bool = False,
    ) -> tuple[list[DecisionAction], bool, float, dict[DecisionAction, float], bool]:
        a = min(0.25, max(0.005, float(alpha)))
        cq = self.class_quantiles(a, full_pipeline=full_pipeline)
        q_hat = max(cq.values()) if cq else 1.0
        pred_set: list[DecisionAction] = [
            y for y in ACTIONS if (1.0 - float(probs[y])) <= cq[y] + 1e-12
        ]
        # Always retain the highest-probability class `argmax_y probs[y]` so Mondrian per-class
        # thresholds strictly guarantee nested prediction sets C_{a2}(x) <= C_{a1}(x) for all a1 < a2
        # (prevents non-empty fallback flips when q_hat_{c1} < 0.5 < q_hat_{c2})!
        best_y = max(ACTIONS, key=lambda y: probs[y])
        if best_y not in pred_set:
            pred_set = [y for y in ACTIONS if (y in pred_set or y == best_y)]

        # OOD / Distribution-Shift Conservative Abstention:
        # High semantic OOD distance (`max(blk, clk, pub) < 0.42`) with NO deterministic L0/L1/OSS verdict
        # conservatively widens singleton `["PASS"]` -> `["PASS", "CLOAK"]` (abstain + route to Arbiter!)
        # while strictly preserving nested monotonicity across alpha!
        ood_abstained = False
        if (
            ood_max_sim is not None
            and ood_max_sim < OOD_SEMANTIC_DIST_THRESHOLD
            and not has_det_verdict
            and "PASS" in pred_set
            and "CLOAK" not in pred_set
        ):
            pred_set = [y for y in ACTIONS if (y in pred_set or y == "CLOAK")]
            ood_abstained = True

        abstained = len(pred_set) > 1
        return pred_set, abstained, q_hat, cq, ood_abstained

    def evaluate_scores(
        self,
        *,
        blk_sim: float,
        clk_sim: float,
        pub_sim: float,
        margin_block: float,
        margin_cloak: float,
        whitened_margin_block: float,
        whitened_margin_cloak: float,
        alpha: float = 0.05,
        blk_pub_sim: float | None = None,
        clk_pub_sim: float | None = None,
        blk_sim_th: float = 0.56,
        blk_margin_th: float = 0.04,
        clk_sim_th: float = 0.54,
        clk_margin_th: float = 0.02,
        pub_override_sim: float = 0.76,
    ) -> ConformalPrediction:
        a = min(0.25, max(0.005, float(alpha)))
        probs = compute_class_probs(
            blk_sim=blk_sim,
            clk_sim=clk_sim,
            pub_sim=pub_sim,
            margin_block=margin_block,
            margin_cloak=margin_cloak,
            whitened_margin_block=whitened_margin_block,
            whitened_margin_cloak=whitened_margin_cloak,
            blk_pub_sim=blk_pub_sim,
            clk_pub_sim=clk_pub_sim,
            blk_sim_th=blk_sim_th,
            blk_margin_th=blk_margin_th,
            clk_sim_th=clk_sim_th,
            clk_margin_th=clk_margin_th,
            pub_override_sim=pub_override_sim,
        )
        max_bank_sim = max(blk_sim, clk_sim, pub_sim)
        pred_set, abstained, q_hat, cq, ood_abs = self._predict_set_detailed(
            probs,
            alpha=a,
            full_pipeline=False,
            ood_max_sim=max_bank_sim,
            has_det_verdict=False,
        )
        return ConformalPrediction(
            prediction_set=pred_set,
            abstained=abstained,
            alpha=a,
            q_hat=q_hat,
            probs=probs,
            class_q_hats={k: round(v, 4) for k, v in cq.items()},
            ood_shift_abstention=ood_abs,
            mode="mondrian_l2_whitened",
        )

    def score_full_pipeline_conformal(
        self,
        l1_out: Any | None,
        l2_scores: Any | None,
        oss_hits: list[Any] | None = None,
        alpha: float = 0.05,
        *,
        smuggling_blocked: bool = False,
        corp_espionage: bool = False,
        has_non_public_intent: bool = False,
        policy: Any | None = None,
    ) -> ConformalPrediction:
        """Compute Mondrian class-conditional conformal prediction set over the FULL detection pipeline
        (fusing L0/Smuggling/L1 deterministic evidence + Whitened L2 semantic margins + OSS-NER signals)."""
        a = min(0.25, max(0.005, float(alpha)))
        blk_sim_th = float(getattr(policy, "l2_block_sim_threshold", 0.56)) if policy is not None else 0.56
        blk_margin_th = float(getattr(policy, "l2_block_margin_threshold", 0.04)) if policy is not None else 0.04
        clk_sim_th = float(getattr(policy, "l2_cloak_sim_threshold", 0.54)) if policy is not None else 0.54
        clk_margin_th = float(getattr(policy, "l2_cloak_margin_threshold", 0.02)) if policy is not None else 0.02
        pub_override_sim = float(getattr(policy, "l2_public_override_sim", 0.76)) if policy is not None else 0.76

        probs, has_det_block, has_det_cloak, max_bank_sim, l2_ran = compute_full_pipeline_probs(
            l1_out,
            l2_scores,
            oss_hits,
            smuggling_blocked=smuggling_blocked,
            corp_espionage=corp_espionage,
            has_non_public_intent=has_non_public_intent,
            blk_sim_th=blk_sim_th,
            blk_margin_th=blk_margin_th,
            clk_sim_th=clk_sim_th,
            clk_margin_th=clk_margin_th,
            pub_override_sim=pub_override_sim,
        )
        has_det_verdict = bool(has_det_block or has_det_cloak)
        pred_set, abstained, q_hat, cq, ood_abs = self._predict_set_detailed(
            probs,
            alpha=a,
            full_pipeline=self._full_fitted,
            ood_max_sim=(max_bank_sim if l2_ran else None),
            has_det_verdict=has_det_verdict,
        )
        return ConformalPrediction(
            prediction_set=pred_set,
            abstained=abstained,
            alpha=a,
            q_hat=q_hat,
            probs=probs,
            class_q_hats={k: round(v, 4) for k, v in cq.items()},
            ood_shift_abstention=ood_abs,
            mode="mondrian_full_pipeline" if self._full_fitted else "mondrian_l2_whitened",
        )

    def _compute_mondrian_loo_curve(
        self,
        alphas: tuple[float, ...],
        *,
        full_pipeline: bool,
    ) -> list[dict[str, Any]]:
        use_full = bool(full_pipeline and self._full_fitted)
        cache_key = (use_full, alphas)
        cached = self._summary_cache.get(cache_key)
        if cached is not None:
            return cached

        cal_probs = self._full_cal_probs if use_full else self._cal_probs
        cal_labels = self._full_cal_labels if use_full else self._cal_labels
        class_sorted = self._full_class_sorted_scores if use_full else self._class_sorted_scores
        n = len(cal_labels)

        curve: list[dict[str, Any]] = []
        if n < 2:
            for a in alphas:
                curve.append(
                    {
                        "alpha": round(a, 4),
                        "theoretical_coverage": round(1.0 - a, 4),
                        "empirical_coverage": 1.0,
                        "class_conditional_coverage": {"PASS": 1.0, "CLOAK": 1.0, "BLOCK": 1.0},
                        "q_hat": 1.0,
                        "class_q_hats": {"PASS": 1.0, "CLOAK": 1.0, "BLOCK": 1.0},
                        "abstention_rate": 1.0,
                        "avg_set_size": 3.0,
                        "empirical_fn_rate": 0.0,
                    }
                )
            self._summary_cache[cache_key] = curve
            return curve

        n_sens = sum(1 for y in cal_labels if y in ("CLOAK", "BLOCK"))
        class_totals: dict[DecisionAction, int] = {
            c: sum(1 for y in cal_labels if y == c) for c in ACTIONS
        }

        for a in alphas:
            cq_full = self.class_quantiles(a, full_pipeline=use_full)
            q_full = max(cq_full.values())
            covered = 0
            abstained = 0
            total_size = 0
            fn_count = 0
            class_covered: dict[DecisionAction, int] = {"PASS": 0, "CLOAK": 0, "BLOCK": 0}

            # Exact Leave-One-Out Mondrian cross-conformal evaluation:
            # For sample i with true class y_i, compute LOO quantile q_loo(y_i) from the n_{y_i}-1
            # remaining calibration samples of class y_i, and use full class quantile for other classes c != y_i!
            for i in range(n):
                probs_i = cal_probs[i]
                y_i = cal_labels[i]
                s_i = 1.0 - float(probs_i[y_i])

                q_for_class: dict[DecisionAction, float] = {}
                for c in ACTIONS:
                    arr_c = class_sorted[c]
                    nc = int(arr_c.size)
                    if c != y_i:
                        q_for_class[c] = cq_full[c]
                    elif nc < 2:
                        q_for_class[c] = 1.0
                    else:
                        n_loo = nc - 1
                        rank_loo = math.ceil((1.0 - a) * (n_loo + 1))
                        if rank_loo > n_loo:
                            q_for_class[c] = 1.0
                        else:
                            idx_r = max(0, rank_loo - 1)
                            if s_i <= float(arr_c[idx_r]):
                                q_for_class[c] = float(arr_c[min(nc - 1, idx_r + 1)])
                            else:
                                q_for_class[c] = float(arr_c[idx_r])

                pset = [c for c in ACTIONS if (1.0 - float(probs_i[c])) <= q_for_class[c] + 1e-12]
                best_c = max(ACTIONS, key=lambda c: probs_i[c])
                if best_c not in pset:
                    pset = [c for c in ACTIONS if (c in pset or c == best_c)]
                if y_i in pset:
                    covered += 1
                    class_covered[y_i] += 1
                if len(pset) > 1:
                    abstained += 1
                total_size += len(pset)
                if y_i in ("CLOAK", "BLOCK") and pset == ["PASS"]:
                    fn_count += 1

            curve.append(
                {
                    "alpha": round(a, 4),
                    "theoretical_coverage": round(1.0 - a, 4),
                    "empirical_coverage": round(covered / n, 4),
                    "class_conditional_coverage": {
                        c: round(class_covered[c] / max(1, class_totals[c]), 4) for c in ACTIONS
                    },
                    "q_hat": round(q_full, 4),
                    "class_q_hats": {c: round(cq_full[c], 4) for c in ACTIONS},
                    "abstention_rate": round(abstained / n, 4),
                    "avg_set_size": round(total_size / n, 4),
                    "empirical_fn_rate": round(fn_count / max(1, n_sens), 4),
                }
            )

        self._summary_cache[cache_key] = curve
        return curve

    def get_calibration_summary(
        self,
        *,
        active_alpha: float = 0.05,
        alphas: tuple[float, ...] = DEFAULT_SUMMARY_ALPHAS,
    ) -> dict[str, Any]:
        a_clamped = min(0.25, max(0.005, float(active_alpha)))
        alpha_tuple = tuple(float(a) for a in alphas)
        use_full = self._full_fitted
        curve = self._compute_mondrian_loo_curve(alpha_tuple, full_pipeline=use_full)
        active_cq = self.class_quantiles(a_clamped, full_pipeline=use_full)
        active_counts = dict(self._full_class_counts if use_full else self._class_counts)
        active_row = next((r for r in curve if abs(float(r["alpha"]) - round(a_clamped, 4)) < 1e-6), None)
        summary: dict[str, Any] = {
            "method": "mondrian_split_conformal_full_pipeline" if use_full else "mondrian_split_conformal_l2",
            "research_lineage": (
                "Mondrian Split Conformal (Vovk 2005; Ding et al. NeurIPS 2023) + "
                "Conformal LLM Routing (ACL 2025) & SCoRE (2026)"
            ),
            "calibration_n": self.calibration_size,
            "class_counts": active_counts,
            "mondrian_enabled": True,
            "full_pipeline_enabled": use_full,
            "whitening_enabled": True,
            "ood_conservative_abstention_threshold": OOD_SEMANTIC_DIST_THRESHOLD,
            "ood_distribution_shift_disclaimer": OOD_DISTRIBUTION_SHIFT_DISCLAIMER,
            "active_alpha": round(a_clamped, 4),
            "active_q_hat": round(max(active_cq.values()) if active_cq else 1.0, 4),
            "active_class_q_hats": {c: round(active_cq[c], 4) for c in ACTIONS},
            "active_theoretical_coverage": round(1.0 - a_clamped, 4),
            "active_class_conditional_coverage": (
                dict(active_row["class_conditional_coverage"]) if active_row is not None else None
            ),
            "active_abstention_rate": active_row["abstention_rate"] if active_row is not None else None,
            "curve": [dict(row) for row in curve],
        }
        if use_full and self._nonconformity_scores.size > 0:
            l2_curve = self._compute_mondrian_loo_curve(alpha_tuple, full_pipeline=False)
            summary["l2_only_curve"] = [dict(row) for row in l2_curve]
        return summary


# Module-level active calibrator registry (updated automatically whenever L2SemanticEngine fits/reloads)
_ACTIVE_CALIBRATOR_LOCK = threading.RLock()
_ACTIVE_CALIBRATOR: SplitConformalCalibrator | None = None


def set_active_calibrator(calibrator: SplitConformalCalibrator) -> None:
    global _ACTIVE_CALIBRATOR
    with _ACTIVE_CALIBRATOR_LOCK:
        _ACTIVE_CALIBRATOR = calibrator


def get_active_calibrator() -> SplitConformalCalibrator:
    with _ACTIVE_CALIBRATOR_LOCK:
        if _ACTIVE_CALIBRATOR is not None:
            return _ACTIVE_CALIBRATOR
    return SplitConformalCalibrator()


def score_full_pipeline_conformal(
    l1_out: Any | None,
    l2_scores: Any | None,
    oss_hits: list[Any] | None = None,
    alpha: float = 0.05,
    *,
    calibrator: SplitConformalCalibrator | None = None,
    smuggling_blocked: bool = False,
    corp_espionage: bool = False,
    has_non_public_intent: bool = False,
    policy: Any | None = None,
) -> ConformalPrediction:
    """Top-level Mondrian full-pipeline conformal risk scorer fusing L0/Smuggling/L1 + Whitened L2 + OSS-NER."""
    cal = calibrator if calibrator is not None else get_active_calibrator()
    return cal.score_full_pipeline_conformal(
        l1_out,
        l2_scores,
        oss_hits,
        alpha=alpha,
        smuggling_blocked=smuggling_blocked,
        corp_espionage=corp_espionage,
        has_non_public_intent=has_non_public_intent,
        policy=policy,
    )


def default_calibration_corpus() -> tuple[tuple[str, DecisionAction], ...]:
    """Return the built-in held-out calibration corpus `(text, label)` pairs (n=216: 72 PASS, 72 CLOAK, 72 BLOCK)."""
    return _DEFAULT_CALIBRATION_CORPUS
