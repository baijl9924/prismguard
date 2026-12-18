"""Compiled dimension-aware regexes, Aho-Corasick automatons, and hot-reloadable rule-pack state."""

from __future__ import annotations

import re
import sys

import ahocorasick

from app.engine.l1_scanner.text_ops import _is_ascii_word
from app.engine.rule_packs import DomainRulePack, get_active_rule_pack

_ACTIVE_RULE_PACK = get_active_rule_pack()

# --- Pre-compiled dimension-aware regexes ---

# 1. Physical nonlinear process / fabrication / crystal-growth / clinical-R&D quantities (irreversible -> strong BLOCK signal)
PROCESS_UNIT_RE = re.compile(
    r"(?<![A-Za-z0-9.%])(?P<num>\d+(?:\.\d+)?)\s*"
    r"(?P<unit>"
    r"℃|°[Cc]/min|℃/min|°[Cc]|[Dd][Ee][Gg]/min|"
    r"[Oo][Hh][Mm][Ss]?/(?:square|sq|SQ)|Ω/sq|"
    r"[mM]Ω[·•⋅\-]?cm[²2]|[mM][Oo][Hh][Mm][·•⋅\-]?cm[²2]|Ω[·•⋅\-]?cm|[Oo][Hh][Mm][·•⋅\-]?cm|"
    r"[Mm][Jj]/cm[²2]|cm⁻³|cm-3|mg/片|[Aa]ngstroms?|Å|"
    r"[Mm][Tt]orr|[Tt]orr|[Mm]bar|[Ss][Cc][Cc][Mm]|[Ss][Ll][Mm]|[Ll]/min|"
    r"[Pp][Pp][Mm][AaWw]|"
    r"[Mm][Mm]/(?:[Mm][Ii][Nn]|[Hh])|m/s(?![²2])|N/mm|mT|"
    r"[KkMm]?[Pp]a|[μµuU][Mm]|[Nn][Mm]|[μµ]s|[Pp][Ss]|[Gg]/[Ll]|[Rr][Pp][Mm]|[Pp][Hh]|C"
    r")(?![A-Za-z])"
)
_PROC_UNIT_PRE_RE = re.compile(
    r"\d\s*(?:℃|°|Ω|Å|mg/片|cm[⁻-]|[mM][jJ]/|[nmuμµNMU][mM]|[μµ]s|"
    r"[sS][cC][cC][mM]|[sS][lL][mM]|[Ll]/min|[pP][pP][mM][aAwW]|"
    r"[mM][mM]/|m/s|N/mm|mT(?![A-Za-z])|"
    r"[kKmM]?[pP][aA]|[mM]?[tT]orr|[mM]bar|[rR][pP][mM]|[pP][hH]|[gG]/[lL]|[mM]?[oO]hm|[dD]eg|[aA]ngstrom|[pP][sS](?![A-Za-z])|C(?![A-Za-z]))"
)
_FAST_PHONE_PRE_RE = re.compile(r"\d{3}(?:\d{4}|[ \-]\d{4})")
_FINANCE_NUM_PRE_RE = re.compile(r"\d\s*(?:[亿万千元块美欧人]|/[wW瓦]|[uU][sS][dD]/|[cC][nN][yY]/|[rR][mM][bB]/|[eE][uU][rR]/)")

# Split CJK (no re.IGNORECASE -> 70x faster C-level prefix table!) and lowercase-ASCII EN (loaded from declarative rule pack)
_PROCESS_CONTEXT_CN_RE = re.compile(
    "(" + "|".join(_ACTIVE_RULE_PACK.process_context_cn_regex_terms) + ")"
)
_PROCESS_CONTEXT_EN_TERMS: tuple[tuple[str, bool], ...] = _ACTIVE_RULE_PACK.process_context_en_terms
_PROCESS_CONTEXT_EN_AUTO = ahocorasick.Automaton()
for _en_term, _req_b in _PROCESS_CONTEXT_EN_TERMS:
    _PROCESS_CONTEXT_EN_AUTO.add_word(_en_term, (_en_term, len(_en_term), _req_b))
_PROCESS_CONTEXT_EN_AUTO.make_automaton()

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
PUBLIC_OPTICAL_WAVELENGTH_VALS = set(_ACTIVE_RULE_PACK.public_optical_wavelength_vals)
PUBLIC_OPTICAL_CONTEXT_RE = re.compile(
    r"(?:ArF|KrF|EUV|EUVL|DUV|i-?line|深紫外|极紫外|浸没|光刻|波长|光子|发射光谱|光纤|wavelength|lithography)",
    re.IGNORECASE,
)
# Public semiconductor foundry marketing node names (e.g. TSMC 3nm/5nm revenue disclosure)
PUBLIC_FOUNDRY_NODE_VALS = set(_ACTIVE_RULE_PACK.public_foundry_node_vals)
PUBLIC_FOUNDRY_NODE_CONTEXT_RE = re.compile(
    r"(?:先进制程|制程|工艺节点|先进节点|工艺代|晶圆收入|代工|process\s+node|foundry\s+node)",
    re.IGNORECASE,
)

# 2. Linear scalable financial quantities (longest unit first, preserving exact whitespace separator)
FINANCE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?:(?<![0-9万亿千百元块美欧瓦])(?P<sign>-))?"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    r"(?P<unit>亿元人民币|亿元|个亿|万元人民币|万元|万块|千元|亿美元|百万美元|万美元|美分/[Ww]|美分/瓦|[Uu][Ss][Dd]/[Ww]|[Cc][Nn][Yy]/[Ww]|[Rr][Mm][Bb]/[Ww]|[Ee][Uu][Rr]/[Ww]|元/[Ww]|元/瓦|块/[Ww]|块/瓦|美元|欧元|人民币|元)"
    r"(?![A-Za-z%‰])"
)
_FINANCE_NUM_FAST_CHARS = ("元", "亿", "万", "块", "美", "欧", "币")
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

# 4. Traditional PII & API Key Secrets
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
    (
        "PII_PHONE_CN",
        re.compile(r"(?:(?<![0-9A-Za-z])\+86[ \-]?|(?<!\d)86[ \-]|(?<!\d))1[3-9]\d(?:[ \-]?\d{4}[ \-]?\d{4})(?!\d)"),
    ),
    (
        "PII_EMAIL",
        re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9_])"),
    ),
]

_FIN_CN_TERMS = sorted(
    set(_ACTIVE_RULE_PACK.doc_cn_tags.get("fin_cn", ())),
    key=len,
    reverse=True,
)
_INTERNAL_FIN_CN_RE = re.compile(
    "(" + "|".join([r"Q[1-4]", *(re.escape(t) for t in _FIN_CN_TERMS if t not in {"Q1", "Q2", "Q3", "Q4"})]) + ")"
)
INTERNAL_FINANCE_CONTEXT_RE = re.compile(
    "(?:" + _INTERNAL_FIN_CN_RE.pattern + "|"
    r"(?i:\b(?:" + "|".join(re.escape(t) for t in sorted(_ACTIVE_RULE_PACK.internal_finance_en_terms, key=len, reverse=True)) + r")\b))"
)
_INTERNAL_FIN_EN_AUTO = ahocorasick.Automaton()
for _fkw in _ACTIVE_RULE_PACK.internal_finance_en_terms:
    _INTERNAL_FIN_EN_AUTO.add_word(_fkw, len(_fkw))
_INTERNAL_FIN_EN_AUTO.make_automaton()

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
for _tag_name, _words in _ACTIVE_RULE_PACK.doc_cn_tags.items():
    for _w in _words:
        _prev = _DOC_CN_TAG_AUTO.get(_w, None)
        if _prev is None:
            _DOC_CN_TAG_AUTO.add_word(_w, (_tag_name,))
        elif _tag_name not in _prev:
            _DOC_CN_TAG_AUTO.add_word(_w, _prev + (_tag_name,))
_DOC_CN_TAG_AUTO.make_automaton()

_INTERNAL_OR_PILOT_CN_RE = re.compile(r"(?:内部|中试线|产线|试制车间)")

PUBLIC_REPORT_EXEMPT_RE = re.compile(
    r"(公开年报|公开财报|财报披露|已公告|已公开|公开发布|公开报道|公开披露|公开产品|公开资料|公开信息|公开技术教材|技术教材|公开教材|公开统计|上市公司年报|技术白皮书|白皮书|产品手册|规格书|世界纪录|认证纪录|权威认证|SNEC|ISFH|NREL|教科书|教材|原理|公式|定义|怎么计算|如何计算|科普|什么是|区别是什么|有什么区别|有何区别|的区别|主要区别|区别在于|差异在于|有什么不同|有何不同|工艺特点|应用场景|优缺点|基础知识|基础原理|入门知识|技术博客|科普博客|实验手册|操作指南|教程|综述|维基百科|ESG报告|"
    r"总部位于|总部设于|总部设在|成立于\d{4}年|创立于\d{4}年|创办于\d{4}年|前身为|原名为|原称|简称|创始人|创办人|联合创始人|展会期间|展台|官网|"
    r"港交所|香港交易所|香港联交所|上交所|上海证券交易所|深交所|深圳证券交易所|科创板|纳斯达克|纽交所|纽约证券交易所|台湾证券交易所|证券代码|股票代码|股份代号|首次公开募股|"
    r"市值(?:达到|突破|超过|约为|约|一度|曾|已|破|达|为|高居|位居|\s*\d)|总市值|世界500强|财富500强|标普500|跨国科技公司|跨国公司|全球首家|世界首家|全球最大|世界最大|（(?:英语|英文|日语|德语|荷兰语|韩语|法语)[：:])"
)
_PUBLIC_ACADEMIC_EN_LOW_RE = re.compile(
    r"(?:shockley-queisser|researchers|university|laboratory|"
    r"theoretical\s+maximum|analytical\s+model|arxiv|proceedings|et\s+al\.|wikipedia|public\s+report|"
    r"whitepaper|white\s+paper|datasheet|isfh|nrel|snec|world\s+record|"
    r"in\s+this\s+(?:paper|study|work)|we\s+(?:propose|demonstrate|present|report|investigate)|abstract:|doi:|preprint|journal\s+of)",
    re.ASCII,
)
_PUBLIC_FIN_DISC_CN_RE = re.compile(
    r"(?:公开年报|公开财报|财报披露|已公告|已公开|公开发布|公开报道|公开披露|上市公司年报|年度报告|季度报告|半年报|三季报|一季报|业绩报告|业绩公告|ESG报告|招股书|20-F|"
    r"港交所|香港交易所|香港联交所|上交所|上海证券交易所|深交所|深圳证券交易所|科创板|纳斯达克|纽交所|纽约证券交易所|证券代码|股票代码|股份代号|首次公开募股|"
    r"市值(?:达到|突破|超过|约为|约|一度|曾|已|破|达|为|高居|位居|\s*\d)|总市值|"
    r"(?:20\d{2}\s*(?:年报|财报|季报|半年报))|"
    r"(?:20\d{2}\s*(?:年|年度|Q[1-4])\s*(?:年报|财报|季报|营收|业绩|出货量))|出货量\s*\d)"
)

_EN_CTX_AUTO = ahocorasick.Automaton()
for _kw, _tag in _ACTIVE_RULE_PACK.en_ctx_tags:
    _EN_CTX_AUTO.add_word(_kw, (_kw, len(_kw), _tag))
_EN_CTX_AUTO.make_automaton()

_BIO_LAB_CN_RE = re.compile(r"(?:引物|分子生物学|细胞培养|质粒|凝胶电泳|扩增|测序|基因工程)")
_HR_JD_CN_RE = re.compile(
    r"(?:岗位职责|任职要求|职位描述|招聘启事|诚聘|热招|社招|校招|年薪\s*\d|薪资范围|简历投递|应聘|福利待遇|"
    r"招聘[^\n]{0,16}(?:工程师|总监|经理|专家|主管|研究员))"
)
_HAS_ASCII_ALPHA_RE = re.compile(r"[A-Za-z]{3,}", re.ASCII)
_MULTI_ZONE_RECIPE_CUE_RE = re.compile(
    r"(?:温区|炉温|烧结曲线|层压曲线|工艺卡|配方|配比|中试|试制|拉晶|单晶炉|热场|切片机|制绒|zone\s*\d|recipe|ramp\s+profile|hot\s+zone|cz\s+furnace)",
    re.IGNORECASE,
)
_HAS_DIGIT_RE = re.compile(r"\d")
_HAS_UPPER_ASCII_RE = re.compile(r"[A-Z]")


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


_UNIT_DIM_EXACT: dict[str, str] = {
    "℃": "temp",
    "°c": "temp",
    "c": "temp",
    "°c/min": "ramp_rate",
    "℃/min": "ramp_rate",
    "deg/min": "ramp_rate",
    "ohm/square": "sheet_res",
    "ohms/square": "sheet_res",
    "ohm/sq": "sheet_res",
    "ohms/sq": "sheet_res",
    "ω/sq": "sheet_res",
    "mj/cm²": "fluence",
    "mj/cm2": "fluence",
    "cm⁻³": "conc",
    "cm-3": "conc",
    "g/l": "conc",
    "ppma": "conc",
    "ppmw": "conc",
    "mg/片": "mass",
    "angstrom": "length",
    "angstroms": "length",
    "å": "length",
    "μm": "length",
    "µm": "length",
    "um": "length",
    "nm": "length",
    "mtorr": "pressure",
    "torr": "pressure",
    "mbar": "pressure",
    "kpa": "pressure",
    "mpa": "pressure",
    "pa": "pressure",
    "sccm": "flow",
    "slm": "flow",
    "l/min": "flow",
    "mm/min": "speed",
    "mm/h": "speed",
    "m/s": "speed",
    "ps": "time",
    "μs": "time",
    "µs": "time",
    "n/mm": "force",
    "rpm": "rot",
    "ph": "ph",
}


def _unit_physical_dim(unit: str) -> str:
    """Map a physical process unit string to its physical dimension."""
    if unit == "nM":
        return "conc"
    if unit == "mT":
        return "mag"
    ul = unit.lower()
    mapped = _UNIT_DIM_EXACT.get(ul)
    if mapped is not None:
        return mapped
    if ("ω" in ul or "ohm" in ul) and "cm" in ul:
        return "resistivity"
    return ul


_SYNCED_PACKAGE_ATTRS: tuple[str, ...] = (
    "_ACTIVE_RULE_PACK",
    "_PROCESS_CONTEXT_CN_RE",
    "PROCESS_CONTEXT_RE",
    "_PROCESS_CONTEXT_EN_TERMS",
    "_PROCESS_CONTEXT_EN_AUTO",
    "PUBLIC_OPTICAL_WAVELENGTH_VALS",
    "PUBLIC_FOUNDRY_NODE_VALS",
    "_FIN_CN_TERMS",
    "_INTERNAL_FIN_CN_RE",
    "INTERNAL_FINANCE_CONTEXT_RE",
    "_INTERNAL_FIN_EN_AUTO",
    "_DOC_CN_TAG_AUTO",
    "_EN_CTX_AUTO",
)


def apply_rule_pack(pack: DomainRulePack) -> None:
    """Atomically recompile L1 regexes and Aho-Corasick automatons when YAML rule packs hot-reload."""
    global _ACTIVE_RULE_PACK
    global _PROCESS_CONTEXT_CN_RE, PROCESS_CONTEXT_RE, _PROCESS_CONTEXT_EN_TERMS, _PROCESS_CONTEXT_EN_AUTO
    global PUBLIC_OPTICAL_WAVELENGTH_VALS, PUBLIC_FOUNDRY_NODE_VALS
    global _FIN_CN_TERMS, _INTERNAL_FIN_CN_RE, INTERNAL_FINANCE_CONTEXT_RE, _INTERNAL_FIN_EN_AUTO
    global _DOC_CN_TAG_AUTO, _EN_CTX_AUTO

    _ACTIVE_RULE_PACK = pack
    _PROCESS_CONTEXT_CN_RE = re.compile("(" + "|".join(pack.process_context_cn_regex_terms) + ")")
    PROCESS_CONTEXT_RE = _PROCESS_CONTEXT_CN_RE
    _PROCESS_CONTEXT_EN_TERMS = pack.process_context_en_terms

    en_proc_auto = ahocorasick.Automaton()
    for term, req_b in _PROCESS_CONTEXT_EN_TERMS:
        en_proc_auto.add_word(term, (term, len(term), req_b))
    if _PROCESS_CONTEXT_EN_TERMS:
        en_proc_auto.make_automaton()
    _PROCESS_CONTEXT_EN_AUTO = en_proc_auto

    PUBLIC_OPTICAL_WAVELENGTH_VALS = set(pack.public_optical_wavelength_vals)
    PUBLIC_FOUNDRY_NODE_VALS = set(pack.public_foundry_node_vals)

    _FIN_CN_TERMS = sorted(set(pack.doc_cn_tags.get("fin_cn", ())), key=len, reverse=True)
    _INTERNAL_FIN_CN_RE = re.compile(
        "(" + "|".join([r"Q[1-4]", *(re.escape(t) for t in _FIN_CN_TERMS if t not in {"Q1", "Q2", "Q3", "Q4"})]) + ")"
    )
    INTERNAL_FINANCE_CONTEXT_RE = re.compile(
        "(?:" + _INTERNAL_FIN_CN_RE.pattern + "|"
        r"(?i:\b(?:" + "|".join(re.escape(t) for t in sorted(pack.internal_finance_en_terms, key=len, reverse=True)) + r")\b))"
    )
    fin_en_auto = ahocorasick.Automaton()
    for fkw in pack.internal_finance_en_terms:
        fin_en_auto.add_word(fkw, len(fkw))
    if pack.internal_finance_en_terms:
        fin_en_auto.make_automaton()
    _INTERNAL_FIN_EN_AUTO = fin_en_auto

    doc_cn_auto = ahocorasick.Automaton()
    added_cn = False
    for tag_name, words in pack.doc_cn_tags.items():
        for w in words:
            prev = doc_cn_auto.get(w, None)
            if prev is None:
                doc_cn_auto.add_word(w, (tag_name,))
                added_cn = True
            elif tag_name not in prev:
                doc_cn_auto.add_word(w, prev + (tag_name,))
    if added_cn:
        doc_cn_auto.make_automaton()
    _DOC_CN_TAG_AUTO = doc_cn_auto

    en_ctx_auto = ahocorasick.Automaton()
    for kw, tag in pack.en_ctx_tags:
        en_ctx_auto.add_word(kw, (kw, len(kw), tag))
    if pack.en_ctx_tags:
        en_ctx_auto.make_automaton()
    _EN_CTX_AUTO = en_ctx_auto

    # Atomically mirror recompiled globals onto the public `app.engine.l1_scanner` package namespace
    pkg = sys.modules.get("app.engine.l1_scanner")
    if pkg is not None:
        mod_globals = globals()
        for attr in _SYNCED_PACKAGE_ATTRS:
            setattr(pkg, attr, mod_globals[attr])
