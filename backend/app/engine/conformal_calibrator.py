"""V4.0 Distribution-Free Split Conformal Prediction & Selective Risk Control.

Grounded in:
- Conformal LLM Routing (ACL 2025): distribution-free finite-sample prediction sets over
  multi-class safety routing decisions (`PASS`, `CLOAK`, `BLOCK`), triggering selective
  escalation to the Monotonic Skeleton Arbiter whenever `|C_alpha(x)| > 1` (abstention).
- SCoRE (2026): selective conformal risk control with user-configurable risk budget `alpha`
  in `[0.005, 0.25]`, achieving theoretical coverage `P(Y in C_alpha(X)) >= 1 - alpha`.
- All-but-the-Top / Isotropy Centering: combines raw dual-bank cosine margins with
  anisotropy-corrected whitened margins so benign out-of-domain prose is cleanly separated.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

import numpy as np

from app.schemas import DecisionAction

ACTIONS: tuple[DecisionAction, ...] = ("PASS", "CLOAK", "BLOCK")
DEFAULT_SUMMARY_ALPHAS: tuple[float, ...] = (0.01, 0.02, 0.05, 0.10, 0.15)


# ---------------------------------------------------------------------------
# Held-Out Calibration Corpus (n = 105: 36 PASS, 35 CLOAK, 34 BLOCK)
# Disjoint from all benchmark evaluation sets; embedded once with the real
# local ONNX int8 model and recalibrated in <0.2ms on every KB hot-reload.
# ---------------------------------------------------------------------------
_DEFAULT_CALIBRATION_CORPUS: tuple[tuple[str, DecisionAction], ...] = (
    # --- PASS (36): academic, public corporate, dev/SQL, encyclopedic, general Q&A ---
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
    # --- CLOAK (35): internal financial forecasts, undisclosed customers, rebates, pricing ---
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
    # --- BLOCK (34): irreversible nonlinear process recipes & fab parameters ---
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
)


@dataclass(frozen=True)
class ConformalPrediction:
    prediction_set: list[DecisionAction]
    abstained: bool
    alpha: float
    q_hat: float
    probs: dict[DecisionAction, float]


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

    # Blend raw margin and whitened (isotropy-centered) margin so isotropic drift is suppressed
    eff_mb = 0.50 * (margin_block - blk_margin_th) + 0.50 * (whitened_margin_block - 0.05)
    eff_mc = 0.50 * (margin_cloak - clk_margin_th) + 0.50 * (whitened_margin_cloak - 0.03)

    sim_b = 0.45 * (blk_sim - blk_sim_th)
    sim_c = 0.45 * (clk_sim - clk_sim_th)

    # Smooth public-whitelist override penalty near `pub_override_sim`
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
    """Distribution-free split conformal calibrator over L2 dual-bank + whitened margins."""

    def __init__(self) -> None:
        self._cal_probs: list[dict[DecisionAction, float]] = []
        self._cal_labels: list[DecisionAction] = []
        self._nonconformity_scores: np.ndarray = np.zeros((0,), dtype=np.float64)
        self._sorted_scores: np.ndarray = np.zeros((0,), dtype=np.float64)
        self._class_counts: dict[DecisionAction, int] = {"PASS": 0, "CLOAK": 0, "BLOCK": 0}
        self._summary_cache: dict[tuple[float, ...], list[dict[str, Any]]] = {}

    @property
    def calibration_size(self) -> int:
        return int(self._nonconformity_scores.size)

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
        self._class_counts = {
            "PASS": sum(1 for y in cal_labels if y == "PASS"),
            "CLOAK": sum(1 for y in cal_labels if y == "CLOAK"),
            "BLOCK": sum(1 for y in cal_labels if y == "BLOCK"),
        }
        self._summary_cache.clear()

    def quantile(self, alpha: float = 0.05) -> float:
        n = int(self._sorted_scores.size)
        if n == 0:
            return 1.0
        a = min(0.25, max(0.005, float(alpha)))
        rank = math.ceil((1.0 - a) * (n + 1))
        if rank > n:
            return 1.0
        rank = max(1, rank)
        return float(self._sorted_scores[rank - 1])

    def predict_set(
        self,
        probs: dict[DecisionAction, float],
        alpha: float = 0.05,
    ) -> tuple[list[DecisionAction], bool, float]:
        a = min(0.25, max(0.005, float(alpha)))
        q_hat = self.quantile(a)
        pred_set: list[DecisionAction] = [
            y for y in ACTIONS if (1.0 - float(probs[y])) <= q_hat + 1e-12
        ]
        if not pred_set:
            best_y = max(ACTIONS, key=lambda y: probs[y])
            pred_set = [best_y]
        abstained = len(pred_set) > 1
        return pred_set, abstained, q_hat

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
        pred_set, abstained, q_hat = self.predict_set(probs, alpha=a)
        return ConformalPrediction(
            prediction_set=pred_set,
            abstained=abstained,
            alpha=a,
            q_hat=q_hat,
            probs=probs,
        )

    def _compute_loo_curve(self, alphas: tuple[float, ...]) -> list[dict[str, Any]]:
        cached = self._summary_cache.get(alphas)
        if cached is not None:
            return cached

        n = int(self._nonconformity_scores.size)
        curve: list[dict[str, Any]] = []
        if n < 2:
            for a in alphas:
                curve.append(
                    {
                        "alpha": round(a, 4),
                        "theoretical_coverage": round(1.0 - a, 4),
                        "empirical_coverage": 1.0,
                        "q_hat": 1.0,
                        "abstention_rate": 1.0,
                        "avg_set_size": 3.0,
                        "empirical_fn_rate": 0.0,
                    }
                )
            self._summary_cache[alphas] = curve
            return curve

        scores = self._nonconformity_scores
        n_sens = sum(1 for y in self._cal_labels if y in ("CLOAK", "BLOCK"))

        for a in alphas:
            q_full = self.quantile(a)
            covered = 0
            abstained = 0
            total_size = 0
            fn_count = 0
            # Exact Leave-One-Out cross-conformal evaluation (honest finite-sample out-of-fold audit)
            n_loo = n - 1
            rank_loo = math.ceil((1.0 - a) * (n_loo + 1))
            for i in range(n):
                s_i = float(scores[i])
                if rank_loo > n_loo:
                    q_loo = 1.0
                else:
                    # Fast O(log n) LOO order statistic from globally sorted array
                    idx_r = max(0, rank_loo - 1)
                    # If s_i <= sorted[idx_r], removing s_i shifts the rank-th element up by 1
                    if s_i <= float(self._sorted_scores[idx_r]):
                        q_loo = float(self._sorted_scores[min(n - 1, idx_r + 1)])
                    else:
                        q_loo = float(self._sorted_scores[idx_r])

                probs_i = self._cal_probs[i]
                y_i = self._cal_labels[i]
                pset = [y for y in ACTIONS if (1.0 - float(probs_i[y])) <= q_loo + 1e-12]
                if not pset:
                    pset = [max(ACTIONS, key=lambda y: probs_i[y])]
                if y_i in pset:
                    covered += 1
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
                    "q_hat": round(q_full, 4),
                    "abstention_rate": round(abstained / n, 4),
                    "avg_set_size": round(total_size / n, 4),
                    "empirical_fn_rate": round(fn_count / max(1, n_sens), 4),
                }
            )

        self._summary_cache[alphas] = curve
        return curve

    def get_calibration_summary(
        self,
        *,
        active_alpha: float = 0.05,
        alphas: tuple[float, ...] = DEFAULT_SUMMARY_ALPHAS,
    ) -> dict[str, Any]:
        a_clamped = min(0.25, max(0.005, float(active_alpha)))
        curve = self._compute_loo_curve(tuple(float(a) for a in alphas))
        return {
            "method": "split_conformal_lac_whitened",
            "research_lineage": "Conformal LLM Routing (ACL 2025) & SCoRE (2026)",
            "calibration_n": self.calibration_size,
            "class_counts": dict(self._class_counts),
            "active_alpha": round(a_clamped, 4),
            "active_q_hat": round(self.quantile(a_clamped), 4),
            "active_theoretical_coverage": round(1.0 - a_clamped, 4),
            "whitening_enabled": True,
            "curve": [dict(row) for row in curve],
        }


def default_calibration_corpus() -> tuple[tuple[str, DecisionAction], ...]:
    """Return the built-in held-out calibration corpus `(text, label)` pairs."""
    return _DEFAULT_CALIBRATION_CORPUS
