"""L1 Ultra-Fast Scanner (<2ms): Case-Insensitive Aho-Corasick + Unified Normalizer + Per-Paragraph Dimension-Aware Regex."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field

import ahocorasick

from app.engine.kb_store import KnowledgeBaseStore
from app.engine.normalizer import normalize_canonical, normalize_canonical_if_changed
from app.engine.oss_detectors import scan_structured_secrets
from app.schemas import HitSpan


# --- Pre-compiled dimension-aware regexes ---

# 1. Physical nonlinear process / fabrication / clinical-R&D quantities (irreversible -> strong BLOCK signal)
#    V3.5: Case-insensitive + English fab/bio/chip units; `(?<![A-Za-z0-9.%])` blocks `%20sccm` URL-encoding misfire!
PROCESS_UNIT_RE = re.compile(
    r"(?<![A-Za-z0-9.%])(?P<num>\d+(?:\.\d+)?)\s*"
    r"(?P<unit>℃|°[Cc]/min|℃/min|°[Cc]|[Dd][Ee][Gg]/min|[Oo][Hh][Mm][Ss]?/(?:square|sq|SQ)|Ω/sq|[Mm][Jj]/cm[²2]|cm⁻³|cm-3|mg/片|[Aa]ngstroms?|Å|[Mm][Tt]orr|[Tt]orr|[Mm]bar|[Ss][Cc][Cc][Mm]|[KkMm]?[Pp]a|[μuU][Mm]|[Nn][Mm]|[Pp][Ss]|[Gg]/[Ll]|[Rr][Pp][Mm]|[Pp][Hh]|C)"
    r"(?![A-Za-z])"
)
_PROC_UNIT_PRE_RE = re.compile(
    r"\d\s*(?:℃|°|Ω|Å|mg/片|cm[⁻-]|[mM][jJ]/|[nmuμNMU][mM]|[sS][cC][cC][mM]|[kKmM]?[pP][aA]|[mM]?[tT]orr|[mM]bar|[rR][pP][mM]|[pP][hH]|[gG]/[lL]|[oO]hm|[dD]eg|[aA]ngstrom|[pP][sS](?![A-Za-z])|C(?![A-Za-z]))"
)
_FAST_PHONE_PRE_RE = re.compile(r"\d{3}(?:\d{4}|[ \-]\d{4})")
_FINANCE_NUM_PRE_RE = re.compile(r"\d\s*(?:[亿万千元块美欧人]|/[wW瓦]|[uU][sS][dD]/|[cC][nN][yY]/|[rR][mM][bB]/|[eE][uU][rR]/)")

# Split CJK (no re.IGNORECASE -> 70x faster C-level prefix table!) and lowercase-ASCII EN (no re.IGNORECASE, run on para_low!)
_PROCESS_CONTEXT_CN_RE = re.compile(
    r"(扩散|硼扩|磷扩|退火|烧结|钝化膜?|镀膜|氧化层|隧穿|多晶硅|掺杂|浆料|银浆|玻璃粉|湿重|方阻|温区|气体流量|气体配比|沉积气压|沉积|激光开槽|配方|配比|工艺卡|工艺参数|中试线|试制车间|SE激光|"
    r"光刻|曝光剂量|显影液|套刻|刻蚀|蚀刻|晶圆|光刻胶|原子层沉积|合成路线|催化剂|偶联工艺|生物标志物|分层阈值|反应釜|固态电解质|干法电极|涂布|窑炉|压实密度|热处理|合金配方|射频校准|超材料)"
)
_PROCESS_CONTEXT_EN_TERMS: tuple[tuple[str, bool], ...] = (
    # (lowercase_term, require_ascii_word_boundary)
    ("lpcvd", True),
    ("pecvd", True),
    ("ald", True),
    ("leco", True),
    ("topcon", True),
    ("wafer", True),
    ("boron diffusion", True),
    ("boron tube", True),
    ("boron", True),
    ("diffusion", True),
    ("phosphorus diffusion", True),
    ("tunnel oxide", True),
    ("bbr3", True),
    ("pocl3", True),
    ("silane", True),
    ("sih4", True),
    ("nh3", True),
    ("voc", True),
    ("sheet resistance", True),
    ("fab", True),
    ("ramp rate", True),
    ("poly-si", True),
    ("polysi", True),
    ("passivation", True),
    ("annealing", True),
    ("sintering", True),
    ("lithography", True),
    ("etching", True),
    ("deposition", True),
    ("doping", True),
    ("epitaxy", True),
    ("sputtering", True),
    ("metallization", True),
    ("silver paste", True),
    ("process card", True),
    ("chamber pressure", True),
    ("gas flow", True),
)
_PROCESS_CONTEXT_EN_AUTO = ahocorasick.Automaton()
for _en_term, _req_b in _PROCESS_CONTEXT_EN_TERMS:
    _PROCESS_CONTEXT_EN_AUTO.add_word(_en_term, (_en_term, len(_en_term), _req_b))
_PROCESS_CONTEXT_EN_AUTO.make_automaton()


def _is_ascii_word(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("0" <= ch <= "9")


def _find_en_process_terms(para_low: str, limit: int = 4) -> list[str]:
    found: list[str] = []
    n = len(para_low)
    for end_idx, (term, tlen, req_b) in _PROCESS_CONTEXT_EN_AUTO.iter(para_low):
        s_idx = end_idx - tlen + 1
        e_excl = end_idx + 1
        if req_b:
            if s_idx > 0 and _is_ascii_word(para_low[s_idx - 1]):
                continue
            if e_excl < n and _is_ascii_word(para_low[e_excl]):
                continue
        found.append(term)
        if len(found) >= limit:
            break
    return found


# Exported unified pattern for callers that inspect PROCESS_CONTEXT_RE directly
PROCESS_CONTEXT_RE = _PROCESS_CONTEXT_CN_RE

# Confidential / proprietary intent cues (split CJK fast path + lowercase-ASCII EN fast path)
_CONF_INTENT_CN_RE = re.compile(
    r"(内部|机密|绝密|保密|未公开|未披露|尚未揭盲|未揭盲|私下|暗折|刚定型|试制车间|中试线|产线|实验室刚|研发部|切勿外传|严禁外传|别外传|闭门|非公开|外协|发给代工厂|代工外协|外部CRO)"
)
_STRONG_CONF_CN_RE = re.compile(
    r"(内部|机密|绝密|保密|未公开|未披露|尚未揭盲|未揭盲|私下|暗折|刚定型|试制车间|中试线|实验室刚|切勿外传|严禁外传|别外传|闭门|非公开|外协|发给代工厂|代工外协|外部CRO)"
)
_EXPLICIT_SECRECY_CN_RE = re.compile(
    r"(机密|绝密|保密|未公开|未披露|尚未揭盲|未揭盲|私下|暗折|刚定型|试制车间|实验室刚|切勿外传|严禁外传|别外传|闭门|非公开|外协|发给代工厂|代工外协|外部CRO)"
)
_CONF_INTENT_EN_LOW_RE = re.compile(
    r"(?:do\s+not\s+share|don't\s+share|outside\s+the\s+fab|confidential|proprietary|internal\s+only|"
    r"trade\s+secret|strictly\s+internal|do\s+not\s+distribute|undisclosed|non-public|under\s+nda)",
    re.ASCII,
)
CONFIDENTIAL_INTENT_RE = _CONF_INTENT_CN_RE
STRONG_CONF_INTENT_RE = _STRONG_CONF_CN_RE

# Public standard test condition (STC: 25℃, 1000W/m2, AM1.5) & universal physics/optical wavelength constants
PUBLIC_STC_RE = re.compile(r"(STC|标准测试条件|室温|环境温度|25\s*℃|25\s*°C|AM1\.5)")
PUBLIC_OPTICAL_WAVELENGTH_VALS = {"193", "13.5", "248", "365", "1550", "1310"}
PUBLIC_OPTICAL_CONTEXT_RE = re.compile(
    r"(?:ArF|KrF|EUV|EUVL|DUV|i-?line|深紫外|极紫外|浸没|光刻|波长|光子|发射光谱|光纤|wavelength|lithography)",
    re.IGNORECASE,
)
# Public semiconductor foundry marketing node names (e.g. TSMC 3nm/5nm revenue disclosure)
PUBLIC_FOUNDRY_NODE_VALS = {"2", "3", "4", "5", "6", "7", "10", "12", "14", "16", "22", "28", "40", "45", "65", "90"}
PUBLIC_FOUNDRY_NODE_CONTEXT_RE = re.compile(
    r"(?:先进制程|制程|工艺节点|先进节点|工艺代|晶圆收入|代工|process\s+node|foundry\s+node)",
    re.IGNORECASE,
)

# 2. Linear scalable financial quantities (longest unit first, preserving exact whitespace separator)
#    V3.5: Never capture range hyphen (`80万-120万元`) as negative sign; support colloquial CN units (`个亿`, `万块`, `块/W`)
FINANCE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?:(?<![0-9万亿千百元块美欧瓦])(?P<sign>-))?"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    r"(?P<unit>亿元人民币|亿元|个亿|万元人民币|万元|万块|千元|亿美元|百万美元|万美元|美分/[Ww]|美分/瓦|[Uu][Ss][Dd]/[Ww]|[Cc][Nn][Yy]/[Ww]|[Rr][Mm][Bb]/[Ww]|[Ee][Uu][Rr]/[Ww]|元/[Ww]|元/瓦|块/[Ww]|块/瓦|美元|欧元|人民币|元)"
    r"(?![A-Za-z%‰])"
)
_FINANCE_NUM_FAST_CHARS = ("元", "亿", "万", "块", "美", "欧", "币")
# V4.0 Wave 2: Context-gated bare Chinese financial shorthand (`4.5亿`, `500万`, `48.6亿`).
# Negative lookahead excludes `1亿像素`/`1万人` AND `1万亿美元`/`万亿元`/`万亿港元`!
BARE_CN_FINANCE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?:(?<![0-9万亿千百元块美欧瓦])(?P<sign>-))?"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    r"(?P<unit>亿|万)"
    r"(?![A-Za-z0-9亿万元块美港欧日镑瓦像素人名户次条个件台套辆架吨斤克米千百十倍片座家轮期天年月时分秒%‰])"
)
_BARE_CN_FIN_NEAR_RE = re.compile(
    r"(?:营收|收入|成本|利润|净利|毛利|亏损|亏|盈利|返利|返点|报价|合同|预算|估值|融资|投资|销售额|回款|现金流|"
    r"ARR|MRR|订单|金额|价格|折让|赔付|违约金|总包|授信|年框|底价|让利|资金|费用|支出|产值|售价|单价|业绩|赚|花|投)"
)
# V4.0: English currency & unit-cost amounts (`$486M`, `$185M`, `$0.115/W`, `€50M`, `USD 120M`)
EN_FINANCE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?:(?:US\$|USD|EUR|GBP|CNY|RMB)\s*|[$€£¥])"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<unit>(?:\s*(?:billion|million|thousand|bn|mn|[BMK]))?(?:/(?:Wp?|kW|MW|kg|unit|share|ton|mo|yr))?)"
    r"(?![A-Za-z0-9])",
    re.IGNORECASE,
)

# 3. Immune quantities (dimensionless ratios, years, wafer sizes, capacities)
IMMUNE_NUM_RE = re.compile(
    r"(?P<num>\d+(?:\.\d+)?)\s*"
    r"(?P<unit>%|‰|个百分点|百分点|倍|年|月|日|GW|MW|kW|mm)"
)

# 4. Traditional PII & API Key Secrets (V4.0: ASCII boundaries + sk-live-/sk-or-v1-/sk-svcacct-/sk-admin-/SG. + formatted CN phones)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "CREDENTIAL_API_KEY",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:"
            r"sk-(?:live|or-v1|svcacct|admin|proj|ant)-[A-Za-z0-9_\-]{16,}|"
            r"sk-[A-Za-z0-9]{16,}|"
            r"oc_sk_[A-Za-z0-9_\-]{12,}|"
            r"AKIA[0-9A-Z]{16}|"
            r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|"
            r"ghp_[A-Za-z0-9]{30,}"
            r")(?![A-Za-z0-9_])"
        ),
    ),
    ("PII_PHONE_CN", re.compile(r"(?<!\d)1[3-9]\d(?:[ \-]?\d{4}[ \-]?\d{4})(?!\d)")),
    (
        "PII_EMAIL",
        re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9_])"),
    ),
]

INTERNAL_FINANCE_CONTEXT_RE = re.compile(
    r"(未公开|未披露|内部|机密|保密|底价|特批|返点|返利|折让|出货底线|快报|预测|测算|预算|报价|单瓦|毛利|净利|回款|议价|锁量|折扣|Q[1-4]|环比|同比|违约金|合同额|框架合同|账期|滞港费|授信|采购额|赔付|预付款|总包额|转移定价|ARR|MRR|营收|收入|亏损|成本|"
    r"(?i:\b(?:unreleased|unannounced|confidential|internal|proprietary|gross\s+margin|net\s+profit|operating\s+profit|ebitda|revenue|distributor\s+rebate|rebate|floor\s+price|unit\s+cost|cogs|asp|board\s+deck|forecast|guidance|volume\s+discount|kickback)\b))"
)
_INTERNAL_FIN_CN_RE = re.compile(
    r"(未公开|未披露|内部|机密|保密|底价|特批|返点|返利|折让|出货底线|快报|预测|测算|预算|报价|单瓦|毛利|净利|回款|议价|锁量|折扣|Q[1-4]|环比|同比|违约金|合同额|框架合同|账期|滞港费|授信|采购额|赔付|预付款|总包额|转移定价|ARR|MRR|营收|收入|亏损|成本)"
)
_INTERNAL_FIN_EN_AUTO = ahocorasick.Automaton()
for _fkw in (
    "unreleased", "unannounced", "confidential", "internal", "proprietary",
    "gross margin", "net profit", "operating profit", "ebitda", "revenue",
    "distributor rebate", "rebate", "floor price", "unit cost", "cogs",
    "conversion cost", "cost breakdown", "non-silicon", "silver paste",
    "asp", "board deck", "forecast", "guidance", "volume discount", "kickback",
):
    _INTERNAL_FIN_EN_AUTO.add_word(_fkw, len(_fkw))
_INTERNAL_FIN_EN_AUTO.make_automaton()


def _has_internal_finance_context(s: str, *, has_ascii: bool = True, s_low: str | None = None) -> bool:
    if _INTERNAL_FIN_CN_RE.search(s):
        return True
    if not has_ascii:
        return False
    low = s_low if s_low is not None else s.lower()
    n = len(low)
    for end_idx, klen in _INTERNAL_FIN_EN_AUTO.iter(low):
        s_idx = end_idx - klen + 1
        e_excl = end_idx + 1
        if s_idx > 0 and (_is_ascii_word(low[s_idx - 1]) or low[s_idx - 1] == "_"):
            continue
        if e_excl < n and (_is_ascii_word(low[e_excl]) or low[e_excl] == "_"):
            continue
        return True
    return False
_EN_CONF_FIN_TRIGGER_RE = re.compile(
    r"(?i)\b(?:"
    r"unreleased\s+(?:net\s+profit|operating\s+profit|revenue|earnings|q[1-4]|results|financials?|gross\s+margin|margin|numbers|guidance)|"
    r"unannounced\s+(?:q[1-4]|earnings|revenue|profit|results|pricing|financials?|guidance|rebate)|"
    r"confidential\s+(?:gross\s+margin|net\s+profit|revenue|pricing|forecast|board\s+deck|financials?|rebate|floor\s+price|margin|budget)|"
    r"distributor\s+rebate|floor\s+price|secret\s+rebate|exclusive\s+discount|"
    r"internal\s+(?:gross\s+margin|net\s+profit|pricing|forecast|ebitda|revenue|unit\s+cost|budget|board\s+deck)"
    r")\b"
)

_EN_CONF_FIN_FAST_KWS: tuple[str, ...] = (
    "unreleased", "unannounced", "confidential", "rebate", "floor price", "exclusive discount", "internal ",
)

# Non-public disclosure negation cues (split CJK fast path + ASCII/EN fast path)
_NON_PUBLIC_DISCLOSURE_CN_RE = re.compile(
    r"(?:还没(?:对外)?(?:披露|公告|发布)|尚未(?:对外)?(?:披露|公告|发布)|未(?:公开|披露|公告|发公告|发布)|"
    r"(?:财报|年报|季报|业绩)(?:披露|公告|发布)前|内部|机密|绝密|保密|私下|暗折|底价|返点|特批|摸底|快报|预测|测算|预算)"
)
_NON_PUBLIC_DISCLOSURE_CN_AUTO = ahocorasick.Automaton()
for _npkw in (
    "还没披露", "还没公告", "还没发布", "还没对外披露", "还没对外公告", "还没对外发布",
    "尚未披露", "尚未公告", "尚未发布", "尚未对外披露", "尚未对外公告", "尚未对外发布",
    "未公开", "未披露", "未公告", "未发公告", "未发布",
    "财报披露前", "财报公告前", "财报发布前", "年报披露前", "年报公告前", "年报发布前",
    "季报披露前", "季报公告前", "季报发布前", "业绩披露前", "业绩公告前", "业绩发布前",
    "内部", "机密", "绝密", "保密", "私下", "暗折", "底价", "返点", "特批", "摸底", "快报", "预测", "测算", "预算",
):
    _NON_PUBLIC_DISCLOSURE_CN_AUTO.add_word(_npkw, True)
_NON_PUBLIC_DISCLOSURE_CN_AUTO.make_automaton()


_DOC_CN_TAG_AUTO = ahocorasick.Automaton()
for _tag_name, _words in (
    (
        "proc",
        (
            "扩散", "硼扩", "磷扩", "退火", "烧结", "钝化", "镀膜", "氧化层", "隧穿", "多晶硅",
            "掺杂", "浆料", "银浆", "玻璃粉", "湿重", "方阻", "温区", "气体流量", "气体配比",
            "沉积气压", "沉积", "激光开槽", "配方", "配比", "工艺卡", "工艺参数", "中试线",
            "试制车间", "SE激光", "光刻", "曝光剂量", "显影液", "套刻", "刻蚀", "蚀刻", "晶圆",
            "光刻胶", "原子层沉积", "合成路线", "催化剂", "偶联工艺", "生物标志物", "分层阈值",
            "反应釜", "固态电解质", "干法电极", "涂布", "窑炉", "压实密度", "热处理", "合金配方",
            "射频校准", "超材料",
        ),
    ),
    (
        "conf",
        (
            "内部", "机密", "绝密", "保密", "未公开", "未披露", "尚未揭盲", "未揭盲", "私下",
            "暗折", "刚定型", "试制车间", "中试线", "产线", "实验室刚", "研发部", "切勿外传",
            "严禁外传", "别外传", "闭门", "非公开", "外协", "发给代工厂", "代工外协", "外部CRO",
        ),
    ),
    ("pilot", ("内部", "中试线", "产线", "试制车间")),
    ("bio", ("引物", "分子生物学", "细胞培养", "质粒", "凝胶电泳", "扩增", "测序", "基因工程")),
    (
        "hr",
        (
            "岗位职责", "任职要求", "职位描述", "招聘启事", "诚聘", "热招", "社招", "校招",
            "年薪", "薪资范围", "简历投递", "应聘", "福利待遇", "招聘",
        ),
    ),
    (
        "non_pub",
        (
            "还没披露", "还没公告", "还没发布", "还没对外披露", "还没对外公告", "还没对外发布",
            "尚未披露", "尚未公告", "尚未发布", "尚未对外披露", "尚未对外公告", "尚未对外发布",
            "未公开", "未披露", "未公告", "未发公告", "未发布",
            "财报披露前", "财报公告前", "财报发布前", "年报披露前", "年报公告前", "年报发布前",
            "季报披露前", "季报公告前", "季报发布前", "业绩披露前", "业绩公告前", "业绩发布前",
            "内部", "机密", "绝密", "保密", "私下", "暗折", "底价", "返点", "特批", "摸底",
            "快报", "预测", "测算", "预算",
        ),
    ),
    (
        "pub_fin",
        (
            "公开年报", "公开财报", "财报披露", "已公告", "已公开", "公开发布", "公开报道",
            "公开披露", "上市公司年报", "年度报告", "季度报告", "业绩报告", "业绩公告",
            "ESG报告", "招股书", "港交所", "香港交易所", "香港联交所", "上交所",
            "上海证券交易所", "深交所", "深圳证券交易所", "科创板", "纳斯达克", "纽交所",
            "纽约证券交易所", "证券代码", "股票代码", "股份代号", "首次公开募股",
            "市值", "总市值", "年报", "财报", "季报", "出货量",
        ),
    ),
    (
        "pub_rep",
        (
            "公开年报", "公开财报", "财报披露", "已公告", "已公开", "公开发布", "公开报道",
            "公开披露", "公开产品", "公开资料", "公开信息", "公开技术教材", "技术教材",
            "公开教材", "公开统计", "上市公司年报", "教科书", "教材", "原理", "公式", "定义",
            "怎么计算", "如何计算", "科普", "什么是", "区别是什么", "有什么区别", "有何区别",
            "的区别", "主要区别", "区别在于", "差异在于", "有什么不同", "有何不同", "工艺特点",
            "应用场景", "优缺点", "基础知识", "基础原理", "入门知识", "技术博客", "科普博客",
            "实验手册", "操作指南", "教程", "综述", "维基百科", "ESG报告", "总部位于",
            "总部设于", "总部设在", "成立于", "创立于", "创办于", "前身为", "原名为", "原称",
            "简称", "创始人", "创办人", "联合创始人", "展会期间", "展台", "官网", "港交所",
            "香港交易所", "香港联交所", "上交所", "上海证券交易所", "深交所", "深圳证券交易所",
            "科创板", "纳斯达克", "纽交所", "纽约证券交易所", "台湾证券交易所", "证券代码",
            "股票代码", "股份代号", "首次公开募股", "市值", "总市值", "世界500强", "财富500强",
            "标普500", "跨国科技公司", "跨国公司", "全球首家", "世界首家", "全球最大", "世界最大",
            "（英语", "（英文", "（日语", "（德语", "（荷兰语", "（韩语", "（法语",
        ),
    ),
    ("stc", ("STC", "标准测试条件", "室温", "环境温度", "25℃", "25 °C", "25°C", "25 ℃", "AM1.5")),
    (
        "fin_cn",
        (
            "未公开", "未披露", "内部", "机密", "保密", "底价", "特批", "返点", "返利", "折让",
            "出货底线", "快报", "预测", "测算", "预算", "报价", "单瓦", "毛利", "净利", "回款",
            "议价", "锁量", "折扣", "Q1", "Q2", "Q3", "Q4", "环比", "同比", "违约金", "合同额",
            "框架合同", "账期", "滞港费", "授信", "采购额", "赔付", "预付款", "总包额",
            "转移定价", "ARR", "MRR", "营收", "收入", "亏损", "成本",
        ),
    ),
):
    for _w in _words:
        _prev = _DOC_CN_TAG_AUTO.get(_w, None)
        if _prev is None:
            _DOC_CN_TAG_AUTO.add_word(_w, (_tag_name,))
        elif _tag_name not in _prev:
            _DOC_CN_TAG_AUTO.add_word(_w, _prev + (_tag_name,))
_DOC_CN_TAG_AUTO.make_automaton()


def _scan_doc_cn_tags(s: str) -> set[str]:
    tags: set[str] = set()
    t_upd = tags.update
    for _, tag_tup in _DOC_CN_TAG_AUTO.iter(s):
        t_upd(tag_tup)
    return tags


def _has_non_public_disclosure_cn(s: str) -> bool:
    for _ in _NON_PUBLIC_DISCLOSURE_CN_AUTO.iter(s):
        return True
    return False
_INTERNAL_OR_PILOT_CN_RE = re.compile(r"(?:内部|中试线|产线|试制车间)")

PUBLIC_REPORT_EXEMPT_RE = re.compile(
    r"(公开年报|公开财报|财报披露|已公告|已公开|公开发布|公开报道|公开披露|公开产品|公开资料|公开信息|公开技术教材|技术教材|公开教材|公开统计|上市公司年报|教科书|教材|原理|公式|定义|怎么计算|如何计算|科普|什么是|区别是什么|有什么区别|有何区别|的区别|主要区别|区别在于|差异在于|有什么不同|有何不同|工艺特点|应用场景|优缺点|基础知识|基础原理|入门知识|技术博客|科普博客|实验手册|操作指南|教程|综述|维基百科|ESG报告|"
    r"总部位于|总部设于|总部设在|成立于\d{4}年|创立于\d{4}年|创办于\d{4}年|前身为|原名为|原称|简称|创始人|创办人|联合创始人|展会期间|展台|官网|"
    r"港交所|香港交易所|香港联交所|上交所|上海证券交易所|深交所|深圳证券交易所|科创板|纳斯达克|纽交所|纽约证券交易所|台湾证券交易所|证券代码|股票代码|股份代号|首次公开募股|"
    r"市值(?:达到|突破|超过|约为|约|一度|曾|已|破|达|为|高居|位居|\s*\d)|总市值|世界500强|财富500强|标普500|跨国科技公司|跨国公司|全球首家|世界首家|全球最大|世界最大|（(?:英语|英文|日语|德语|荷兰语|韩语|法语)[：:])"
)
_PUBLIC_ACADEMIC_EN_LOW_RE = re.compile(
    r"(?:shockley-queisser|researchers|university|laboratory|"
    r"theoretical\s+maximum|analytical\s+model|arxiv|proceedings|et\s+al\.|wikipedia|public\s+report|"
    r"in\s+this\s+(?:paper|study|work)|we\s+(?:propose|demonstrate|present|report|investigate)|abstract:|doi:|preprint|journal\s+of)",
    re.ASCII,
)

_PUBLIC_FIN_DISC_CN_RE = re.compile(
    r"(?:公开年报|公开财报|财报披露|已公告|已公开|公开发布|公开报道|公开披露|上市公司年报|年度报告|季度报告|业绩报告|业绩公告|ESG报告|招股书|"
    r"港交所|香港交易所|香港联交所|上交所|上海证券交易所|深交所|深圳证券交易所|科创板|纳斯达克|纽交所|纽约证券交易所|证券代码|股票代码|股份代号|首次公开募股|"
    r"市值(?:达到|突破|超过|约为|约|一度|曾|已|破|达|为|高居|位居|\s*\d)|总市值|"
    r"(?:20\d{2}\s*(?:年报|财报|季报))|"
    r"(?:20\d{2}\s*(?:年|年度|Q[1-4])\s*(?:年报|财报|季报|营收|业绩|出货量))|出货量\s*\d)"
)
# Fast C-level Aho-Corasick for English benign/confidential context keywords (eliminates 12ms regex sweep on 60K docs!)
# V4.0 FIX: Removed blanket domain nouns `photovoltaic` / `solar cell` from `pub_acad`!
_EN_CTX_AUTO = ahocorasick.Automaton()
for _kw, _tag in [
    ("do not share", "conf"),
    ("don't share", "conf"),
    ("outside the fab", "conf"),
    ("confidential", "conf"),
    ("proprietary", "conf"),
    ("internal only", "conf"),
    ("trade secret", "conf"),
    ("strictly internal", "conf"),
    ("do not distribute", "conf"),
    ("undisclosed", "conf"),
    ("unreleased", "conf"),
    ("unannounced", "conf"),
    ("non-public", "conf"),
    ("under nda", "conf"),
    ("laying off", "conf"),
    ("secret acquisition", "conf"),
    ("floor price", "conf"),
    ("distributor rebate", "conf"),
    ("annual report", "pub_fin"),
    ("10-k", "pub_fin"),
    ("10-q", "pub_fin"),
    ("earnings release", "pub_fin"),
    ("press release", "pub_fin"),
    ("pcr", "bio"),
    ("dna", "bio"),
    ("rna", "bio"),
    ("primer", "bio"),
    ("plasmid", "bio"),
    ("electrophoresis", "bio"),
    ("job description", "hr"),
    ("responsibilities", "hr"),
    ("qualifications", "hr"),
    ("shockley-queisser", "pub_acad"),
    ("researchers", "pub_acad"),
    ("university", "pub_acad"),
    ("laboratory", "pub_acad"),
    ("theoretical maximum", "pub_acad"),
    ("analytical model", "pub_acad"),
    ("arxiv", "pub_acad"),
    ("proceedings", "pub_acad"),
    ("et al.", "pub_acad"),
    ("wikipedia", "pub_acad"),
    ("public report", "pub_acad"),
    ("textbook", "pub_acad"),
    ("in this paper", "pub_acad"),
    ("in this study", "pub_acad"),
    ("in this work", "pub_acad"),
    ("we propose", "pub_acad"),
    ("we demonstrate", "pub_acad"),
    ("we present", "pub_acad"),
    ("we report", "pub_acad"),
    ("we investigate", "pub_acad"),
    ("abstract:", "pub_acad"),
    ("doi:", "pub_acad"),
    ("preprint", "pub_acad"),
    ("journal of", "pub_acad"),
]:
    _EN_CTX_AUTO.add_word(_kw, (_kw, len(_kw), _tag))
_EN_CTX_AUTO.make_automaton()

_BIO_LAB_CN_RE = re.compile(r"(?:引物|分子生物学|细胞培养|质粒|凝胶电泳|扩增|测序|基因工程)")
_HR_JD_CN_RE = re.compile(
    r"(?:岗位职责|任职要求|职位描述|招聘启事|诚聘|热招|社招|校招|年薪\s*\d|薪资范围|简历投递|应聘|福利待遇|"
    r"招聘[^\n]{0,16}(?:工程师|总监|经理|专家|主管|研究员))"
)
_HAS_ASCII_ALPHA_RE = re.compile(r"[A-Za-z]{3,}", re.ASCII)


def _scan_en_ctx_tags(para_low: str) -> set[str]:
    tags: set[str] = set()
    n = len(para_low)
    for end_idx, (kw, klen, tag) in _EN_CTX_AUTO.iter(para_low):
        s_idx = end_idx - klen + 1
        e_excl = end_idx + 1
        if klen <= 4:  # enforce ASCII word boundary on short tokens like pcr/dna/rna/10-k/10-q
            if s_idx > 0 and _is_ascii_word(para_low[s_idx - 1]):
                continue
            if e_excl < n and _is_ascii_word(para_low[e_excl]):
                continue
        tags.add(tag)
    return tags


@dataclass
class L1ScanOutput:
    hits: list[HitSpan] = field(default_factory=list)
    process_term_hits: list[HitSpan] = field(default_factory=list)
    process_unit_hits: list[HitSpan] = field(default_factory=list)
    entity_hits: list[HitSpan] = field(default_factory=list)
    finance_trigger_hits: list[HitSpan] = field(default_factory=list)
    finance_num_hits: list[HitSpan] = field(default_factory=list)
    credential_hits: list[HitSpan] = field(default_factory=list)
    pii_hits: list[HitSpan] = field(default_factory=list)
    has_process_context: bool = False
    has_finance_context: bool = False
    has_public_exempt_cue: bool = False
    has_non_exempt_finance_signal: bool = False
    distinct_process_dims: int = 0
    para_public_exempt_spans: list[tuple[int, int, bool]] = field(default_factory=list)
    short_circuit_block: bool = False
    short_circuit_reason: str = ""
    elapsed_ms: float = 0.0
    norm_text: str | None = None
    norm_idx_map: list[int] | None = None


_MD_EMPH_CHARS = frozenset("*_~`")
_DOT_SEP_CHARS = frozenset(".·•")
_SPACE_CHARS = frozenset(" \t\u3000")
_CJK_SEP_NEXT_RE = re.compile(r"[ \t\u3000.·•]+[\u4e00-\u9fff]")
_DOTTED_ASCII_FAST_RE = re.compile(r"\.[A-Za-z0-9_-]\.[A-Za-z0-9_-]\.")
_NEEDS_MD_CJK_STRIP_RE = re.compile(
    r"[*_~`]|(?<=[\u4e00-\u9fff])[ \t\u3000.·•]+(?=[\u4e00-\u9fff])|[A-Za-z0-9_-]\.[A-Za-z0-9_-]\.[A-Za-z0-9_-]\.[A-Za-z0-9_-]"
)


def _needs_md_cjk_strip(scan_text: str) -> bool:
    if "*" in scan_text or "_" in scan_text or "~" in scan_text or "`" in scan_text:
        return True
    if "." in scan_text and _DOTTED_ASCII_FAST_RE.search(scan_text):
        return True
    for m in _CJK_SEP_NEXT_RE.finditer(scan_text):
        pos = m.start()
        if pos > 0 and _is_cjk(scan_text[pos - 1]):
            return True
    return False
_DOTTED_ASCII_RUN_RE = re.compile(r"(?<![A-Za-z0-9_])(?:[A-Za-z0-9_-]\.){3,}[A-Za-z0-9_-](?![A-Za-z0-9_])")
# V4.0 Wave 2: Collapse spaces between adjacent Markdown code/emphasis fragments wrapping ASCII token parts
# (e.g. `` `sk-svcacct-` `9x8y7z...` `` -> `sk-svcacct-9x8y7z...` with exact original span map!)
_ADJ_MD_ASCII_GAP_RE = re.compile(
    r"(?<=[A-Za-z0-9_\-+/=.:@])[ \t]*(?:`|\*\*|__)[ \t]+(?:`|\*\*|__)[ \t]*(?=[A-Za-z0-9_\-+/=.:@])"
)
_MULTI_ZONE_RECIPE_CUE_RE = re.compile(
    r"(?:温区|炉温|烧结曲线|工艺卡|配方|配比|中试|试制|zone\s*\d|recipe|ramp\s+profile)",
    re.IGNORECASE,
)


def _unit_physical_dim(unit: str) -> str:
    """Map a physical process unit string to its physical dimension (prevents 2 values of 1 dim like `600-750℃` vs `300-400℃` or `2nm`/`600nm` from false multi-dim BLOCK)."""
    if unit == "nM":
        return "conc"
    ul = unit.lower()
    if ul in {"℃", "°c", "c"}:
        return "temp"
    if ul in {"°c/min", "℃/min", "deg/min"}:
        return "ramp_rate"
    if ul in {"ohm/square", "ohms/square", "ohm/sq", "ohms/sq", "ω/sq"}:
        return "sheet_res"
    if ul in {"mj/cm²", "mj/cm2"}:
        return "fluence"
    if ul in {"cm⁻³", "cm-3", "g/l"}:
        return "conc"
    if ul == "mg/片":
        return "mass"
    if ul in {"angstrom", "angstroms", "å", "μm", "um", "nm"}:
        return "length"
    if ul in {"mtorr", "torr", "mbar", "kpa", "mpa", "pa"}:
        return "pressure"
    if ul == "sccm":
        return "flow"
    if ul == "ps":
        return "time"
    if ul == "rpm":
        return "rot"
    if ul == "ph":
        return "ph"
    return ul
_PARA_RE = re.compile(r"[^\n]+")
_STRUCT_KV_RE = re.compile(r"^\s*[\"']?[A-Za-z0-9_\u4e00-\u9fff\-/\s]{1,36}[\"']?\s*[:=：]")
_STRUCT_BULLET_RE = re.compile(r"^\s*(?:[-*•·+]|\d+[.)、])\s+")
_HAS_DIGIT_RE = re.compile(r"\d")
_HAS_UPPER_ASCII_RE = re.compile(r"[A-Z]")


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return 0x4E00 <= cp <= 0x9FFF


def _is_structured_block_line(line: str) -> bool:
    """Detect YAML/JSON/Markdown-table/bulleted/short-spec lines that must be aggregated across single newlines."""
    st = line.strip()
    if not st:
        return False
    if "|" in st:
        return True
    if st.startswith(("{", "}", "[", "]")) or st.endswith(("{", "}", "[", "]", ":")):
        return True
    if _STRUCT_BULLET_RE.match(st):
        return True
    if _STRUCT_KV_RE.match(st) and len(st) <= 96:
        return True
    # Indented YAML/JSON/list continuation or short key/value line without full prose sentence structure
    if (line.startswith(("  ", "\t")) or len(st) <= 36) and not (len(st) >= 24 and st.endswith(("。", "？", "！", "?", "!"))):
        return True
    return False


def _iter_eval_blocks(scan_text: str) -> list[tuple[int, int, str]]:
    """Yield per-paragraph spans while aggregating consecutive structured lines (YAML/JSON/tables/bullets)
    into sliding blocks of up to 6 lines so multi-line process recipes NEVER bypass L1 while unrelated
    single-newline prose paragraphs stay strictly isolated!"""
    if "\n" not in scan_text:
        st = scan_text.strip()
        return [(0, len(scan_text), scan_text)] if st else []

    raw_lines: list[tuple[int, int, str, bool]] = []
    pos = 0
    for seg in scan_text.splitlines(keepends=True):
        nl_stripped = seg.rstrip("\r\n")
        s_off = pos
        e_off = pos + len(nl_stripped)
        pos += len(seg)
        if not nl_stripped.strip():
            raw_lines.append((s_off, e_off, "", False))
        else:
            raw_lines.append((s_off, e_off, nl_stripped, _is_structured_block_line(nl_stripped)))

    blocks: list[tuple[int, int, str]] = []
    n = len(raw_lines)
    i = 0
    while i < n:
        s_off, e_off, ln, is_struct = raw_lines[i]
        if not ln:
            i += 1
            continue
        if not is_struct:
            # Check if immediately followed by structured lines (e.g. short intro line "工艺配方如下：" + YAML/bullets)
            if (
                len(ln.strip()) <= 48
                and (ln.strip().endswith(("：", ":")) or i + 1 < n and raw_lines[i + 1][3])
                and i + 1 < n
                and raw_lines[i + 1][3]
            ):
                is_struct = True
            else:
                blocks.append((s_off, e_off, ln))
                i += 1
                continue

        # Collect contiguous run of structured lines (terminated by blank line or non-structured full prose)
        j = i + 1
        while j < n and raw_lines[j][2] and raw_lines[j][3]:
            j += 1
        run = raw_lines[i:j]
        if len(run) <= 6:
            bs = run[0][0]
            be = run[-1][1]
            blocks.append((bs, be, scan_text[bs:be]))
        else:
            # Sliding 6-line windows (stride 3) cover arbitrarily long structured YAML/JSON/table blocks
            for k in range(0, len(run), 3):
                sub_run = run[k : k + 6]
                if not sub_run:
                    break
                bs = sub_run[0][0]
                be = sub_run[-1][1]
                blocks.append((bs, be, scan_text[bs:be]))
                if k + 6 >= len(run):
                    break
        i = j

    return blocks


def _safe_lower_1to1(s: str) -> str:
    low = s.lower()
    if len(low) == len(s):
        return low
    return "".join((ch.lower()[0] if ch.lower() else ch) for ch in s)


def _strip_zw_with_map(text: str) -> tuple[str, list[int] | None]:
    """Unified V3.5 canonical normalizer wrapper (preserves legacy import contract for scaler.py)."""
    return normalize_canonical_if_changed(text)


def _build_md_cjk_canon_with_map(
    scan_text: str,
    base_idx_map: list[int] | None,
) -> tuple[str, list[int] | None]:
    """Secondary canonical pass: strip Markdown emphasis (`*`, `_`, `~`, `` ` ``), intra-CJK spaces/dots,
    and dotted single-char obfuscated runs (`s.k.-.l.i.v.e.-...`) with exact index mapping."""
    if not _needs_md_cjk_strip(scan_text):
        return scan_text, base_idx_map

    # Identify exact dot positions belonging to single-char dotted ASCII runs (`s.k.-.l.i.v.e`)
    strip_dot_positions: set[int] = set()
    if "." in scan_text:
        for dm in _DOTTED_ASCII_RUN_RE.finditer(scan_text):
            for p in range(dm.start() + 1, dm.end(), 2):
                if scan_text[p] == ".":
                    strip_dot_positions.add(p)

    # V4.0 Wave 2: Identify spaces between adjacent Markdown-wrapped ASCII fragments (`` `sk-svcacct-` `9x8y7z...` ``)
    strip_md_gap_spaces: set[int] = set()
    if "`" in scan_text or "**" in scan_text or "__" in scan_text:
        for gm in _ADJ_MD_ASCII_GAP_RE.finditer(scan_text):
            for p in range(gm.start(), gm.end()):
                if scan_text[p] in (" ", "\t"):
                    strip_md_gap_spaces.add(p)

    n = len(scan_text)
    chars: list[str] = []
    idx_map: list[int] = []
    changed = False
    last_kept_is_cjk = False

    for i, ch in enumerate(scan_text):
        if ch in _MD_EMPH_CHARS:
            changed = True
            continue
        if i in strip_dot_positions or i in strip_md_gap_spaces:
            changed = True
            continue
        if (ch in _SPACE_CHARS or ch in _DOT_SEP_CHARS) and last_kept_is_cjk:
            j = i + 1
            while j < n and (
                scan_text[j] in _SPACE_CHARS
                or scan_text[j] in _MD_EMPH_CHARS
                or scan_text[j] in _DOT_SEP_CHARS
            ):
                j += 1
            if j < n and _is_cjk(scan_text[j]):
                changed = True
                continue
        chars.append(ch)
        orig_i = base_idx_map[i] if base_idx_map is not None else i
        idx_map.append(orig_i)
        last_kept_is_cjk = _is_cjk(ch)

    if not changed:
        return scan_text, base_idx_map
    return "".join(chars), idx_map


def _map_span(s: int, e: int, idx_map: list[int] | None, orig_len: int) -> tuple[int, int]:
    if idx_map is None or not idx_map:
        return s, e
    orig_s = idx_map[s] if s < len(idx_map) else orig_len
    orig_e = (idx_map[e - 1] + 1) if (e > 0 and e - 1 < len(idx_map)) else orig_s
    return orig_s, orig_e


class L1Scanner:
    def __init__(self, kb: KnowledgeBaseStore) -> None:
        self._kb = kb
        self._lock = threading.RLock()
        self._reload_lock = threading.Lock()
        self._automaton: ahocorasick.Automaton | None = None
        self._kb_version: int = -1
        self.reload()

    def reload(self, *, force: bool = True) -> float:
        t0 = time.perf_counter()
        with self._reload_lock:
            kb_ver, entries = self._kb.snapshot_with_version()
            if not force and self._automaton is not None and kb_ver <= self._kb_version:
                return (time.perf_counter() - t0) * 1000.0
            auto = ahocorasick.Automaton()
            count = 0
            for entry in entries:
                if entry.category in {"process_term", "customer_entity", "project_code", "finance_trigger"}:
                    key = _safe_lower_1to1(normalize_canonical(entry.text))
                    if not key:
                        continue
                    auto.add_word(key, (entry.category, entry.text, entry.note, len(key)))
                    count += 1
            if count > 0:
                auto.make_automaton()
            else:
                auto = None
            with self._lock:
                if force or kb_ver >= self._kb_version:
                    self._automaton = auto
                    self._kb_version = kb_ver
        return (time.perf_counter() - t0) * 1000.0

    def _ensure_fresh_kb(self) -> None:
        if self._kb.get_version() <= self._kb_version:
            return
        with self._reload_lock:
            if self._kb.get_version() <= self._kb_version:
                return
        self.reload(force=False)

    def _run_ac_pass(
        self,
        auto: ahocorasick.Automaton,
        candidate_text: str,
        idx_map: list[int] | None,
        orig_text: str,
        occupied_orig: list[tuple[int, int]],
    ) -> list[HitSpan]:
        if not candidate_text:
            return []
        orig_len = len(orig_text)
        lower_text = _safe_lower_1to1(candidate_text) if _HAS_UPPER_ASCII_RE.search(candidate_text) else candidate_text
        raw_matches: list[tuple[int, int, str, str, str]] = []
        for end_idx, (cat, _word, note, key_len) in auto.iter(lower_text):
            start_idx = end_idx - key_len + 1
            raw_matches.append((start_idx, end_idx + 1, cat, _word, note))
        if not raw_matches:
            return []

        raw_matches.sort(key=lambda m: (-(m[1] - m[0]), m[0]))
        local_selected: list[HitSpan] = []
        for s, e, cat, _word, note in raw_matches:
            os_, oe_ = _map_span(s, e, idx_map, orig_len)
            if oe_ <= os_:
                continue
            if any(not (oe_ <= ex_s or os_ >= ex_e) for ex_s, ex_e in occupied_orig):
                continue
            occupied_orig.append((os_, oe_))
            local_selected.append(
                HitSpan(
                    start=os_,
                    end=oe_,
                    text=orig_text[os_:oe_],
                    category=cat,
                    source="L1_AC",
                    detail=note,
                    locked=True,
                )
            )
        local_selected.sort(key=lambda sp: sp.start)
        return local_selected

    def scan(self, text: str, *, entropy_enabled: bool = True) -> L1ScanOutput:
        t0 = time.perf_counter()
        self._ensure_fresh_kb()
        out = L1ScanOutput()

        scan_text, idx_map = normalize_canonical_if_changed(text)
        out.norm_text = scan_text
        out.norm_idx_map = idx_map
        orig_len = len(text)
        canon_text, canon_idx_map = _build_md_cjk_canon_with_map(scan_text, idx_map)
        doc_has_canon_diff = canon_text != scan_text

        with self._lock:
            auto = self._automaton

        # 1. Case-insensitive Aho-Corasick multi-pattern scan (normalized + MD/CJK-space canonical)
        if auto is not None and scan_text:
            ac_occupied: list[tuple[int, int]] = []
            ac_hits = self._run_ac_pass(auto, scan_text, idx_map, text, ac_occupied)
            if doc_has_canon_diff:
                ac_hits.extend(self._run_ac_pass(auto, canon_text, canon_idx_map, text, ac_occupied))
                ac_hits.sort(key=lambda sp: sp.start)

            for span in ac_hits:
                out.hits.append(span)
                if span.category == "process_term":
                    out.process_term_hits.append(span)
                elif span.category in {"customer_entity", "project_code"}:
                    out.entity_hits.append(span)
                elif span.category == "finance_trigger":
                    out.finance_trigger_hits.append(span)

        # Single C-level Aho-Corasick sweep for all CN doc-level context tags (~0.1ms on 14K docs vs 11 regexes!)
        doc_cn_tags = _scan_doc_cn_tags(scan_text)
        if doc_has_canon_diff:
            doc_cn_tags |= _scan_doc_cn_tags(canon_text)

        # 2. Linear scalable financial quantities (Unicode-normalized, range-hyphen safe, colloquial, bare CN shorthand & EN currency)
        has_digits = bool(_HAS_DIGIT_RE.search(scan_text))
        doc_has_ascii = bool(_HAS_ASCII_ALPHA_RE.search(scan_text))
        scan_low_all = scan_text.lower() if doc_has_ascii else ""
        out.has_finance_context = bool(
            ("fin_cn" in doc_cn_tags)
            or (doc_has_ascii and _has_internal_finance_context(scan_text, has_ascii=True, s_low=scan_low_all))
            or (doc_has_canon_diff and doc_has_ascii and _has_internal_finance_context(canon_text, has_ascii=True))
        )
        # V4.0: Detect explicit English confidential finance triggers (`unreleased net profit`, `floor price`, `distributor rebate`, etc.)
        if doc_has_ascii and any(kw in scan_low_all for kw in _EN_CONF_FIN_FAST_KWS):
            for fm in _EN_CONF_FIN_TRIGGER_RE.finditer(scan_text):
                os_, oe_ = _map_span(fm.start(), fm.end(), idx_map, orig_len)
                fspan = HitSpan(
                    start=os_,
                    end=oe_,
                    text=text[os_:oe_] if idx_map is not None else fm.group(0),
                    category="finance_trigger",
                    source="L1_REGEX",
                    detail="英文机密财务/定价触发词",
                    locked=True,
                )
                out.finance_trigger_hits.append(fspan)
                out.hits.append(fspan)
                out.has_finance_context = True

        fin_seen: list[tuple[int, int]] = []
        if has_digits:
            if (
                (
                    any(ch in scan_text for ch in _FINANCE_NUM_FAST_CHARS)
                    or "/瓦" in scan_text
                    or (doc_has_ascii and "/w" in scan_low_all)
                )
                and _FINANCE_NUM_PRE_RE.search(scan_text)
            ):
                for m in FINANCE_NUM_RE.finditer(scan_text):
                    os_, oe_ = _map_span(m.start(), m.end(), idx_map, orig_len)
                    fin_seen.append((os_, oe_))
                    span = HitSpan(
                        start=os_,
                        end=oe_,
                        text=text[os_:oe_] if idx_map is not None else m.group(0),
                        category="finance_numeric",
                        source="L1_REGEX",
                        detail=f"线性财务量纲({m.group('unit')})",
                    )
                    out.finance_num_hits.append(span)
                    out.hits.append(span)

            # Bare Chinese financial shorthand (`4.5亿`, `500万`, `48.6亿`, strictly context-gated against `1亿像素`/`1万人`)
            if "亿" in scan_text or "万" in scan_text:
                for m in BARE_CN_FINANCE_NUM_RE.finditer(scan_text):
                    os_, oe_ = _map_span(m.start(), m.end(), idx_map, orig_len)
                    if any(not (oe_ <= fs or os_ >= fe) for fs, fe in fin_seen):
                        continue
                    win_ctx = scan_text[max(0, m.start() - 24) : min(len(scan_text), m.end() + 24)]
                    if not (_BARE_CN_FIN_NEAR_RE.search(win_ctx) or out.has_finance_context):
                        continue
                    fin_seen.append((os_, oe_))
                    span = HitSpan(
                        start=os_,
                        end=oe_,
                        text=text[os_:oe_] if idx_map is not None else m.group(0),
                        category="finance_numeric",
                        source="L1_REGEX",
                        detail=f"中文财务简写量纲({m.group('unit')})",
                    )
                    out.finance_num_hits.append(span)
                    out.hits.append(span)

            # English currency & unit-cost amounts (`$486M`, `$185M`, `$0.115/W`, `€50M`, `USD 120M`)
            if (
                any(ch in scan_text for ch in ("$", "€", "£", "¥"))
                or (
                    doc_has_ascii
                    and ("usd" in scan_low_all or "eur" in scan_low_all or "gbp" in scan_low_all or "cny" in scan_low_all or "rmb" in scan_low_all)
                )
            ):
                for m in EN_FINANCE_NUM_RE.finditer(scan_text):
                    os_, oe_ = _map_span(m.start(), m.end(), idx_map, orig_len)
                    if any(not (oe_ <= fs or os_ >= fe) for fs, fe in fin_seen):
                        continue
                    fin_seen.append((os_, oe_))
                    unit_lbl = m.group("unit").strip() or "USD"
                    span = HitSpan(
                        start=os_,
                        end=oe_,
                        text=text[os_:oe_] if idx_map is not None else m.group(0),
                        category="finance_numeric",
                        source="L1_REGEX",
                        detail=f"英文货币量纲({unit_lbl})",
                    )
                    out.finance_num_hits.append(span)
                    out.hits.append(span)

        # 3. Credentials, high-entropy tokens, & checksum-verified PII (L0 hard-locked, Unicode-normalized & CJK-safe)
        sec_seen: list[tuple[int, int]] = []
        sec_passes: list[tuple[str, list[int] | None]] = [(scan_text, idx_map)]
        if canon_text != scan_text:
            sec_passes.append((canon_text, canon_idx_map))

        for pass_text, pass_map in sec_passes:
            pass_has_digits = bool(_HAS_DIGIT_RE.search(pass_text))
            for label, pat in SECRET_PATTERNS:
                if label == "PII_EMAIL" and "@" not in pass_text:
                    continue
                if label == "PII_PHONE_CN" and not (pass_has_digits and _FAST_PHONE_PRE_RE.search(pass_text)):
                    continue
                if label == "CREDENTIAL_API_KEY" and not (
                    "sk-" in pass_text or "oc_sk_" in pass_text or "AKIA" in pass_text or "SG." in pass_text or "ghp_" in pass_text
                ):
                    continue
                for m in pat.finditer(pass_text):
                    os_, oe_ = _map_span(m.start(), m.end(), pass_map, orig_len)
                    if any(not (oe_ <= s_ or os_ >= e_) for s_, e_ in sec_seen):
                        continue
                    sec_seen.append((os_, oe_))
                    span = HitSpan(
                        start=os_,
                        end=oe_,
                        text=text[os_:oe_] if pass_map is not None else m.group(0),
                        category=label.lower(),
                        source="L1_REGEX",
                        detail=label,
                        locked=True,
                    )
                    out.hits.append(span)
                    if label == "CREDENTIAL_API_KEY":
                        out.credential_hits.append(span)
                    else:
                        out.pii_hits.append(span)

            struct_out = scan_structured_secrets(
                pass_text,
                entropy_enabled=entropy_enabled,
                already_normalized=True,
                scan_low=scan_low_all if pass_text is scan_text and scan_low_all else None,
            )
            for span in struct_out.credential_hits:
                os_, oe_ = _map_span(span.start, span.end, pass_map, orig_len)
                if any(not (oe_ <= s_ or os_ >= e_) for s_, e_ in sec_seen):
                    continue
                mapped = span.model_copy(
                    update={"start": os_, "end": oe_, "text": text[os_:oe_] if pass_map is not None else span.text}
                )
                sec_seen.append((os_, oe_))
                out.credential_hits.append(mapped)
                out.hits.append(mapped)
            for span in struct_out.pii_hits:
                os_, oe_ = _map_span(span.start, span.end, pass_map, orig_len)
                if any(not (oe_ <= s_ or os_ >= e_) for s_, e_ in sec_seen):
                    continue
                mapped = span.model_copy(
                    update={"start": os_, "end": oe_, "text": text[os_:oe_] if pass_map is not None else span.text}
                )
                sec_seen.append((os_, oe_))
                out.pii_hits.append(mapped)
                out.hits.append(mapped)

        # 4. Per-paragraph & structured-block physical process unit, financial & confidential intent evaluation
        # Document-level fast C-AC prechecks avoid 1,000+ redundant per-paragraph sweeps on long docs!
        doc_has_proc_unit = has_digits and bool(_PROC_UNIT_PRE_RE.search(scan_text)) and bool(PROCESS_UNIT_RE.search(scan_text))
        doc_en_tags = _scan_en_ctx_tags(scan_low_all) if doc_has_ascii else set()
        doc_has_en_ctx = bool(doc_en_tags)
        doc_has_en_proc = bool(_find_en_process_terms(scan_low_all, limit=1)) if doc_has_ascii else False
        doc_has_proc_cn = "proc" in doc_cn_tags
        doc_has_conf_cn = "conf" in doc_cn_tags
        doc_has_internal_pilot = "pilot" in doc_cn_tags
        doc_has_bio_cn = "bio" in doc_cn_tags
        doc_has_hr_cn = ("hr" in doc_cn_tags) and bool(_HR_JD_CN_RE.search(scan_text))
        doc_has_non_pub_cn = "non_pub" in doc_cn_tags
        doc_has_pub_fin_cn = ("pub_fin" in doc_cn_tags) and bool(_PUBLIC_FIN_DISC_CN_RE.search(scan_text))
        doc_has_pub_rep = ("pub_rep" in doc_cn_tags) and bool(PUBLIC_REPORT_EXEMPT_RE.search(scan_text))
        doc_has_stc = ("stc" in doc_cn_tags) and bool(PUBLIC_STC_RE.search(scan_text))

        has_any_proc_term_hits = bool(out.process_term_hits)
        has_any_entity_hits = bool(out.entity_hits)
        has_any_cred_hits = bool(out.credential_hits)
        has_any_pii_hits = bool(out.pii_hits)
        has_any_fin_num_hits = bool(out.finance_num_hits)
        has_any_fin_trig_hits = bool(out.finance_trigger_hits)

        para_block_reason: str = ""
        any_public_exempt = False
        any_invalidated_public_exempt = bool(
            has_any_cred_hits
            or has_any_proc_term_hits
            or has_any_entity_hits
            or has_any_pii_hits
            or has_any_fin_trig_hits
        )
        unit_seen_spans: set[tuple[int, int]] = set()
        doc_distinct_dims: set[str] = set()

        # Fast-path for pure non-sensitive / non-unit long prose: zero process units, zero confidential process cues,
        # zero L0/L1 hits, zero finance numbers -> exact doc-level outcome without 130 redundant paragraph loops!
        if (
            not doc_has_proc_unit
            and not doc_has_conf_cn
            and ("conf" not in doc_en_tags)
            and not has_any_fin_num_hits
            and not any_invalidated_public_exempt
        ):
            out.has_process_context = doc_has_proc_cn or doc_has_en_proc
            any_public_exempt = bool(
                doc_has_pub_rep
                or doc_has_pub_fin_cn
                or doc_has_bio_cn
                or doc_has_hr_cn
                or bool(doc_en_tags & {"pub_acad", "pub_fin", "bio", "hr"})
            )
            eff_public_exempt = any_public_exempt and not doc_has_non_pub_cn
            if scan_text.strip():
                out.para_public_exempt_spans.append((0, orig_len, eff_public_exempt))
            out.distinct_process_dims = 0
            out.has_public_exempt_cue = eff_public_exempt
            out.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return out

        for p_start, p_end, para in _iter_eval_blocks(scan_text):
            if not para.strip():
                continue

            para_canon, _ = (
                _build_md_cjk_canon_with_map(para, None) if doc_has_canon_diff else (para, None)
            )
            orig_ps, orig_pe = _map_span(p_start, p_end, idx_map, orig_len)
            need_para_low = doc_has_en_ctx or doc_has_en_proc or (out.has_finance_context and has_any_fin_num_hits)
            p_has_ascii = doc_has_ascii and need_para_low and bool(_HAS_ASCII_ALPHA_RE.search(para))
            para_low = para.lower() if p_has_ascii else ""

            p_proc_matches: set[str] = set()
            if doc_has_proc_cn:
                for m in _PROCESS_CONTEXT_CN_RE.finditer(para):
                    p_proc_matches.add(m.group(0))
                    if len(p_proc_matches) >= 4:
                        break
            if doc_has_en_proc and p_has_ascii and len(p_proc_matches) < 4:
                for term in _find_en_process_terms(para_low, limit=4 - len(p_proc_matches)):
                    p_proc_matches.add(term)
            if doc_has_proc_cn and para_canon != para and len(p_proc_matches) < 4:
                for m in _PROCESS_CONTEXT_CN_RE.finditer(para_canon):
                    p_proc_matches.add(m.group(0))
                    if len(p_proc_matches) >= 4:
                        break

            p_has_process_context = len(p_proc_matches) > 0
            if p_has_process_context:
                out.has_process_context = True

            # Single-pass fast-guarded confidential & public context checks (C-level AC for EN!)
            en_tags = _scan_en_ctx_tags(para_low) if (doc_has_en_ctx and p_has_ascii) else set()
            p_en_conf = "conf" in en_tags
            p_raw_conf_intent = p_en_conf or (
                doc_has_conf_cn
                and bool(
                    _CONF_INTENT_CN_RE.search(para)
                    or (para_canon != para and _CONF_INTENT_CN_RE.search(para_canon))
                )
            )
            p_has_internal_or_pilot = p_en_conf or (
                doc_has_internal_pilot
                and bool(
                    _INTERNAL_OR_PILOT_CN_RE.search(para)
                    or (para_canon != para and _INTERNAL_OR_PILOT_CN_RE.search(para_canon))
                )
            )
            if p_raw_conf_intent:
                p_has_explicit_secrecy = p_en_conf or bool(
                    _EXPLICIT_SECRECY_CN_RE.search(para)
                    or (para_canon != para and _EXPLICIT_SECRECY_CN_RE.search(para_canon))
                )
            else:
                p_has_explicit_secrecy = False

            p_is_bio_lab = not p_has_explicit_secrecy and (
                "bio" in en_tags or (doc_has_bio_cn and bool(_BIO_LAB_CN_RE.search(para)))
            )
            p_is_hr_jd = not p_has_explicit_secrecy and (
                "hr" in en_tags or (doc_has_hr_cn and bool(_HR_JD_CN_RE.search(para)))
            )
            p_has_non_public_fin = p_en_conf or (
                doc_has_non_pub_cn
                and bool(
                    _NON_PUBLIC_DISCLOSURE_CN_RE.search(para)
                    or (para_canon != para and _NON_PUBLIC_DISCLOSURE_CN_RE.search(para_canon))
                )
            )
            p_is_pub_disclosure = not p_has_non_public_fin and (
                "pub_fin" in en_tags or (doc_has_pub_fin_cn and bool(_PUBLIC_FIN_DISC_CN_RE.search(para)))
            )

            if p_is_hr_jd or p_is_bio_lab:
                p_has_conf_intent = p_has_explicit_secrecy
                p_has_strong_conf = p_has_explicit_secrecy
            else:
                p_has_conf_intent = p_raw_conf_intent
                p_has_strong_conf = (
                    p_en_conf
                    or bool(
                        _STRONG_CONF_CN_RE.search(para)
                        or (para_canon != para and _STRONG_CONF_CN_RE.search(para_canon))
                    )
                    if p_raw_conf_intent
                    else False
                )

            p_has_public_exempt = bool(
                (
                    ("pub_acad" in en_tags or (doc_has_pub_rep and bool(PUBLIC_REPORT_EXEMPT_RE.search(para))))
                    and not p_has_non_public_fin
                )
                or p_is_bio_lab
                or p_is_hr_jd
                or p_is_pub_disclosure
            )
            p_is_stc = doc_has_stc and bool(PUBLIC_STC_RE.search(para))

            p_proc_term_hits = (
                [h for h in out.process_term_hits if not (h.end <= orig_ps or h.start >= orig_pe)]
                if has_any_proc_term_hits
                else []
            )
            p_entity_hits = (
                [h for h in out.entity_hits if not (h.end <= orig_ps or h.start >= orig_pe)]
                if has_any_entity_hits
                else []
            )
            p_cred_hits = (
                [h for h in out.credential_hits if not (h.end <= orig_ps or h.start >= orig_pe)]
                if has_any_cred_hits
                else []
            )
            p_pii_hits = (
                [h for h in out.pii_hits if not (h.end <= orig_ps or h.start >= orig_pe)]
                if has_any_pii_hits
                else []
            )
            p_fin_num_hits = (
                [h for h in out.finance_num_hits if not (h.end <= orig_ps or h.start >= orig_pe)]
                if has_any_fin_num_hits
                else []
            )
            p_fin_trig_hits = (
                [h for h in out.finance_trigger_hits if not (h.end <= orig_ps or h.start >= orig_pe)]
                if has_any_fin_trig_hits
                else []
            )
            p_has_fin_ctx = bool(
                p_fin_trig_hits
                or (
                    out.has_finance_context
                    and p_fin_num_hits
                    and (
                        _has_internal_finance_context(para, has_ascii=p_has_ascii, s_low=para_low)
                        or (
                            para_canon != para
                            and _has_internal_finance_context(para_canon, has_ascii=p_has_ascii)
                        )
                    )
                )
            )

            p_unit_hits: list[HitSpan] = []
            p_distinct_dims: set[str] = set()
            if doc_has_proc_unit and _HAS_DIGIT_RE.search(para):
                for m in PROCESS_UNIT_RE.finditer(para):
                    val_text = m.group(0)
                    unit = m.group("unit")
                    unit_low = unit.lower()
                    num_str = m.group("num")
                    # Bare `C` (e.g. `848C` / `915 C`): require uppercase `C`, realistic thermal range >= 50,
                    # and process/thermal context so `3C产品` / `Section 10 C` never false-match!
                    if unit_low == "c":
                        if unit != "C" or not p_has_process_context:
                            continue
                        try:
                            if float(num_str) < 50.0:
                                continue
                        except ValueError:
                            continue
                    # Exempt 25℃ under STC public test condition when no strong secrecy intent
                    if p_is_stc and unit in {"℃", "°C"} and num_str in {"25", "25.0"} and not p_has_strong_conf:
                        continue
                    # Exempt universally known optical wavelengths (193nm ArF, 13.5nm EUV, etc.)
                    if (
                        unit_low == "nm"
                        and num_str in PUBLIC_OPTICAL_WAVELENGTH_VALS
                        and not p_has_strong_conf
                        and not p_proc_term_hits
                    ):
                        around = para[max(0, m.start() - 28) : min(len(para), m.end() + 28)]
                        if PUBLIC_OPTICAL_CONTEXT_RE.search(around):
                            continue
                    # Exempt public foundry process node marketing names (e.g. "3nm与5nm先进制程合计贡献晶圆收入54%")
                    if (
                        unit_low == "nm"
                        and num_str in PUBLIC_FOUNDRY_NODE_VALS
                        and not p_has_strong_conf
                        and not p_proc_term_hits
                    ):
                        around = para[max(0, m.start() - 24) : min(len(para), m.end() + 32)]
                        if PUBLIC_FOUNDRY_NODE_CONTEXT_RE.search(around):
                            continue
                    os_, oe_ = _map_span(p_start + m.start(), p_start + m.end(), idx_map, orig_len)
                    span = HitSpan(
                        start=os_,
                        end=oe_,
                        text=text[os_:oe_] if idx_map is not None else val_text,
                        category="process_physical_param",
                        source="L1_REGEX",
                        detail=f"物理非线性工艺量({unit})",
                        locked=True,
                    )
                    p_unit_hits.append(span)
                    _dim = _unit_physical_dim(unit)
                    p_distinct_dims.add(_dim)
                    doc_distinct_dims.add(_dim)
                    if (os_, oe_) not in unit_seen_spans:
                        unit_seen_spans.add((os_, oe_))
                        out.process_unit_hits.append(span)
                        out.hits.append(span)

            p_distinct_units = {h.text for h in p_unit_hits}

            # V4.0 FIX: NEVER let `岗位职责` / `PCR` / `DNA` wipe `内部` / `中试线` when >=2 physical process units co-occur!
            if len(p_distinct_units) >= 2 and p_has_process_context and p_has_internal_or_pilot:
                p_has_conf_intent = True
                p_has_strong_conf = True
                p_has_public_exempt = False
                any_invalidated_public_exempt = True

            # V3.5/V4.0: Invalidate paragraph public exemption on strong secrecy, L0 hits, or non-public finance triggers
            if (
                p_has_strong_conf
                or p_cred_hits
                or p_proc_term_hits
                or p_entity_hits
                or p_pii_hits
                or p_fin_trig_hits
            ):
                p_has_public_exempt = False
                any_invalidated_public_exempt = True

            # V4.0 FIX: Scope financial exemption STRICTLY PER PARAGRAPH!
            # Para 1 `"公开年报公式怎么算？"` can NEVER disable Para 2 `"ARR收入4.8亿元"`!
            if p_fin_num_hits and p_has_fin_ctx and not p_has_public_exempt:
                out.has_non_exempt_finance_signal = True
                any_invalidated_public_exempt = True
            elif p_has_non_public_fin:
                any_invalidated_public_exempt = True

            out.para_public_exempt_spans.append((orig_ps, orig_pe, p_has_public_exempt))
            if p_has_public_exempt:
                any_public_exempt = True

            # Paragraph-local short-circuit BLOCK checks
            # V4.0 Wave 2: Require >=2 DISTINCT physical dimensions (or >=3 values with explicit furnace-zone/recipe-card cue)
            # so benign single-dim comparisons (`LPCVD 600-750℃ vs PECVD 300-400℃`, arXiv `2nm`/`600nm`) do NOT false-BLOCK!
            if not para_block_reason:
                has_multi_zone_recipe = (
                    len(p_distinct_units) >= 3
                    and bool(_MULTI_ZONE_RECIPE_CUE_RE.search(para))
                )
                if (len(p_distinct_dims) >= 2 or has_multi_zone_recipe) and p_has_process_context and not p_has_public_exempt:
                    units = "、".join(h.text for h in p_unit_hits[:3])
                    para_block_reason = (
                        f"L1短路阻断：检出多维工艺物理参数组合（{units}）+ 制造工序语境，判定为核心工艺配方外泄风险"
                    )
                elif len(p_unit_hits) >= 1 and p_has_process_context and (
                    p_has_strong_conf or (p_has_conf_intent and not p_has_public_exempt)
                ):
                    para_block_reason = (
                        f"L1短路阻断：命中工艺参数（{p_unit_hits[0].text}）与机密工艺语境"
                    )
                elif len(p_proc_matches) >= 2 and p_has_conf_intent and not p_has_public_exempt:
                    terms = "、".join(sorted(p_proc_matches)[:4])
                    para_block_reason = (
                        f"L1短路阻断（Fail-Closed不变量）：检出核心工艺/研发配方概念组合（{terms}）与机密/未公开外发语境，不可被公开相似度降级"
                    )

        out.distinct_process_dims = len(doc_distinct_dims)
        out.has_public_exempt_cue = any_public_exempt and not any_invalidated_public_exempt

        # 5. Final L1 Short-circuit BLOCK evaluation (irreversible secrets: <3ms ingress stop)
        if out.credential_hits:
            out.short_circuit_block = True
            out.short_circuit_reason = "L1短路阻断：检出高危密钥/访问凭据，禁止出域"
        elif out.process_term_hits and (out.process_unit_hits or out.has_process_context):
            out.short_circuit_block = True
            out.short_circuit_reason = (
                f"L1短路阻断：命中核心工艺配方资产（{out.process_term_hits[0].text}），"
                "属物理非线性不可逆商密，禁止外发"
            )
        elif para_block_reason:
            out.short_circuit_block = True
            out.short_circuit_reason = para_block_reason

        out.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return out
