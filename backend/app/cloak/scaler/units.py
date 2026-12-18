"""Financial unit tables, regex matchers, Chinese numeral parsing, and semantic context classifiers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from app.cloak.vault import FX_TO_CNY_APPROX
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


# Unit -> (dimension_family, multiplier_to_base_unit)
UNIT_SPECS: dict[str, tuple[str, float]] = {
    "亿元人民币": ("CNY", 1e8),
    "亿元": ("CNY", 1e8),
    "个亿": ("CNY", 1e8),
    "万元人民币": ("CNY", 1e4),
    "万元": ("CNY", 1e4),
    "万块": ("CNY", 1e4),
    "千元": ("CNY", 1e3),
    "人民币": ("CNY", 1.0),
    "元": ("CNY", 1.0),
    "元/W": ("CNY_PER_W", 1.0),
    "元/w": ("CNY_PER_W", 1.0),
    "元/瓦": ("CNY_PER_W", 1.0),
    "CNY/W": ("CNY_PER_W", 1.0),
    "cny/w": ("CNY_PER_W", 1.0),
    "RMB/W": ("CNY_PER_W", 1.0),
    "rmb/w": ("CNY_PER_W", 1.0),
    "块/W": ("CNY_PER_W", 1.0),
    "块/w": ("CNY_PER_W", 1.0),
    "块/瓦": ("CNY_PER_W", 1.0),
    "分/W": ("CNY_PER_W", 0.01),
    "分/w": ("CNY_PER_W", 0.01),
    "分/瓦": ("CNY_PER_W", 0.01),
    "亿美元": ("USD", 1e8),
    "百万美元": ("USD", 1e6),
    "万美元": ("USD", 1e4),
    "美元": ("USD", 1.0),
    "美金": ("USD", 1.0),
    "USD/W": ("USD_PER_W", 1.0),
    "usd/w": ("USD_PER_W", 1.0),
    "Usd/W": ("USD_PER_W", 1.0),
    "EUR/W": ("EUR", 1.0),
    "eur/w": ("EUR", 1.0),
    "美分/W": ("USD_PER_W", 0.01),
    "美分/w": ("USD_PER_W", 0.01),
    "美分/瓦": ("USD_PER_W", 0.01),
    "亿欧元": ("EUR", 1e8),
    "百万欧元": ("EUR", 1e6),
    "万欧元": ("EUR", 1e4),
    "欧元": ("EUR", 1.0),
    "亿港元": ("HKD", 1e8),
    "亿港币": ("HKD", 1e8),
    "万港元": ("HKD", 1e4),
    "万港币": ("HKD", 1e4),
    "港元": ("HKD", 1.0),
    "港币": ("HKD", 1.0),
}

# Lowercased lookup table for case-insensitive unit matching (e.g. "uSd/W", "元/W")
_UNIT_SPECS_LOWER: dict[str, tuple[str, float]] = {k.lower(): v for k, v in UNIT_SPECS.items()}

# Shorthand units (context-gated in scaler, restorable in StreamRestorer)
SHORTHAND_UNIT_SPECS: dict[str, tuple[str, float]] = {
    "亿": ("CNY", 1e8),
    "万": ("CNY", 1e4),
}

# Prefix currency symbol specs: (symbol_upper) -> (family, unit_price_family)
_PREFIX_SYM_FAMILIES: dict[str, tuple[str, str]] = {
    "USD": ("USD", "USD_PER_W"),
    "GBP": ("GBP", "GBP"),
    "£": ("GBP", "GBP"),
    "HKD": ("HKD", "HKD"),
    "CNY": ("CNY", "CNY_PER_W"),
    "RMB": ("CNY", "CNY_PER_W"),
    "EUR": ("EUR", "EUR"),
    "$": ("USD", "USD_PER_W"),
    "US$": ("USD", "USD_PER_W"),
    "¥": ("CNY", "CNY_PER_W"),
    "￥": ("CNY", "CNY_PER_W"),
    "€": ("EUR", "EUR"),
    "HK$": ("HKD", "HKD"),
}
_PREFIX_SUF_MULT: dict[str, float] = {
    "": 1.0,
    "k": 1e3,
    "thousand": 1e3,
    "m": 1e6,
    "million": 1e6,
    "b": 1e9,
    "billion": 1e9,
    "千": 1e3,
    "万": 1e4,
    "亿": 1e8,
    "/w": 1.0,
}


def lookup_unit_spec(unit: str) -> tuple[str, float] | None:
    """Case-insensitive unit lookup across standard and shorthand unit tables."""
    spec = UNIT_SPECS.get(unit)
    if spec is not None:
        return spec
    spec = _UNIT_SPECS_LOWER.get(unit.lower())
    if spec is not None:
        return spec
    return SHORTHAND_UNIT_SPECS.get(unit)


_SORTED_SCALER_UNITS = sorted(UNIT_SPECS.keys(), key=len, reverse=True)
_UNIT_ALT_CI = "|".join(re.escape(u) for u in _SORTED_SCALER_UNITS)

# Negative lookahead excludes `/` so `50元/kg` NEVER detaches `50元` from `/kg`!
SCALER_FINANCE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    rf"(?P<unit>{_UNIT_ALT_CI})"
    r"(?![A-Za-z%‰/])",
    re.IGNORECASE,
)

# Shared-unit range pattern: `0.61-0.64元/W`, `80-100亿元`, `80万-120万元`, `0.61~0.64元/w`
SCALER_RANGE_FIN_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<lo_sign>-?)"
    r"(?P<lo_num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<lo_unit>亿|万|千)?"
    r"(?P<dash>\s*[-~–—至到]\s*)"
    r"(?P<hi_num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    rf"(?P<unit>{_UNIT_ALT_CI})"
    r"(?![A-Za-z%‰/])",
    re.IGNORECASE,
)

# Shorthand Chinese financial numbers without `元` (context-gated!): `亏损4.5亿`, `返利500万`
SCALER_SHORTHAND_FIN_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    r"(?P<unit>亿|万)"
    r"(?![元块美欧港W瓦A-Za-z%‰/吨斤克米次人名户台件套片张股份条个家倍年月日小时公厘像字])"
)

# Prefix-symbol multi-currency: `$12M`, `$1.5B`, `$0.115/W`, `¥8000万`, `€5M`, `HK$50M`
SCALER_PREFIX_FIN_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?P<sign>-?)"
    r"(?P<sym>HK\$|US\$|USD|EUR|CNY|RMB|GBP|HKD|\$|¥|￥|€|£)"
    r"(?P<sep>\s*)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<suf_sep>\s*)"
    r"(?P<suf>billion|million|thousand|亿|万|千|/W|/w|[BMK])?"
    r"(?![A-Za-z0-9_%‰/])",
    re.IGNORECASE,
)

# Chinese numerals with financial units: `一点二亿元`, `三千万`, `负三点二亿元`, `零点六八元/W`
_CN_NUM_UNIT_RE = re.compile(
    r"(?P<sign>负)?"
    r"(?P<cn>[零〇一二两三四五六七八九十百千点]{1,10}(?:[亿万][零〇一二两三四五六七八九十百千]{1,6})?)"
    r"(?P<unit>亿元人民币|亿元|万元人民币|万元|千元|元/[Ww瓦]|分/[Ww瓦]|亿美元|万美元|美元|亿欧元|万欧元|欧元|亿港元|亿港币|万港元|万港币|港元|港币|元|亿|万)"
    r"(?![元块美欧港W瓦A-Za-z%‰/别不要分致定般起同下个人次家台件套片张股条倍年月日小时])",
    re.IGNORECASE,
)

_SHORTHAND_FIN_CUE_RE = re.compile(
    r"(?:亏损|盈利|返利|返点|折让|营收|收入|成本|利润|毛利|净利|报价|合同|订单|预算|估值|融资|投资|回款|"
    r"现金流|薪资|薪酬|总额|合计|支出|费用|缺口|差额|预付|定金|赔付|售价|采购|销售|投入|收益|盈余|补贴|"
    r"分红|罚款|资产|负债|市值|借款|贷款|授信|余额|增量|底价|价格|金额|资金|净亏|大亏|赚了|亏了|赔了|花掉|"
    r"营收额|成交额|营业额|利润额|毛利额|净利额|营收目标|revenue|profit|cost|loss|rebate|budget|price|sales)",
    re.IGNORECASE,
)

# Preceding character immediately before '-' that indicates a numeric range (e.g. "80万-120万元", "100亿元-137亿元")
_RANGE_HYPHEN_BEFORE_RE = re.compile(r"[\d万亿千元块美欧港W瓦BMK]\s*$")

# Context check right before a number to avoid accidentally scaling list numbers or dates
DATE_OR_VERSION_PREFIX_RE = re.compile(r"(20\d{2}|19\d{2}|v\d+\.|Q[1-4]|第)$")

# Local external-benchmark context cue in user prompt (marks `NumericAnchor.from_external_cue=True`)
_PROMPT_EXTERNAL_CUE_RE = re.compile(
    r"(?:行业平均|行业均价|市场均价|行业参考|公开市场|行业标准|大盘均价|行业水平|公开报价|市场报价|"
    r"行业中位数|业内平均|市场参考|参考区间|同行|友商|竞品|竞争对手|去年披露|公开财报|公开年报|外部披露)"
)

# Known-Plaintext Public-Anchor Auto-Escalation (V4.1):
# Explicit same-entity historical public financial report disclosure cues mixed with unpublished
# internal financial figures trigger automatic escalation to PAPILLON `tier_symbolic` under `auto_intent`
# (closing Known-Plaintext Annual-Report Anchor Collapse while preserving `行业平均 0.70元/W` compatibility).
_PUBLIC_REPORT_ANCHOR_CUE_RE = re.compile(
    r"(?:"
    r"(?:去年|上年|往年|历年|20[12]\d年?(?:度)?)\s*(?:已)?(?:公开|披露|公告|发布)(?:的)?(?:年报|财报|半年报|季报|业绩|营收|营业收入|净利润|净利|利润|毛利)"
    r"|去年公开年报|上年公开年报|20[12]\d年?公开年报|20[12]\d年?公开财报"
    r"|已披露(?:的)?(?:年报|财报|营收|营业收入|净利润|净利)|已公告(?:的)?(?:年报|财报|营收|营业收入|净利润|净利)"
    r"|历史公告(?:营收|营业收入|净利润|净利|财报|年报)?|招股书(?:公开|披露)?(?:营收|营业收入|收入|净利润|净利|数据)?"
    r"|公开年报|公开财报"
    r"|published\s+(?:FY\s*20[12]\d|20[12]\d|annual|historical)?\s*(?:revenue|earnings|net\s+income|profit|financials|results)"
    r"|public\s+(?:annual\s+report|earnings|financial\s+report|10-K|prospectus)"
    r"|(?:disclosed|reported)\s+(?:FY\s*20[12]\d|20[12]\d)\s*(?:revenue|earnings|net\s+income|profit)"
    r"|FY\s*20[12]\d\s+(?:public|published|audited|reported)\s+(?:revenue|earnings|annual\s+report)"
    r")",
    re.IGNORECASE,
)
_PUBLIC_ANCHOR_NEGATION_BEFORE_RE = re.compile(
    r"(?:未|没|没有|尚未|还没|并未|非|不曾|un|not\s+)$",
    re.IGNORECASE,
)
_INTERNAL_UNPUBLISHED_CUE_RE = re.compile(
    r"(?:"
    r"内部未公开|内部未披露|未公开|未披露|尚未公开|尚未披露|未公告|还没(?:对外)?发?公告"
    r"|内部底价|内部测算|内部预测|内部口径|内部快报|内部财务|内部成本|内部营收|内部利润|内部报价|内部预估"
    r"|Q[1-4]\s*内部|本季(?:度)?(?:预计|测算|预测|草稿|内部)|今年(?:预计|测算|预测|内部)"
    r"|预计|预估|草稿|测算|底价"
    r"|unreleased|unpublished|non-?public|internal\s+(?:forecast|draft|estimate|budget|floor|quote|projection|cost|revenue|profit|Q[1-4])"
    r"|Q[1-4]\s+internal|internal\s+Q[1-4]"
    r")",
    re.IGNORECASE,
)
_SENTENCE_SEMI_SEP_RE = re.compile(r"[。！？；;\n]")
_ZW_STRIP_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]")

# Extract user-mentioned percentages (e.g. 7%, 13.5%, 15%, 18％) for dynamic provenance & PAPILLON slots
USER_PCT_RE = re.compile(r"(?<![A-Za-z0-9_.])(?P<val>\d+(?:\.\d+)?)\s*[%％]")
_NON_GROWTH_PCT_BEFORE_RE = re.compile(
    r"(?:效率|良率|转化率|毛利率|净利率|利润率|占比|份额|税率|稼动率|合格率|达标率|成本率|费用率)\s*$"
)
_GROWTH_PCT_CUE_RE = re.compile(
    r"(?:增长|增速|同比|环比|提升|上浮|下浮|降幅|涨幅|增幅|变动|预测|目标|递增|提高|扩张|上调|下调|"
    r"增加|减少|下降|上升|下滑|缩减|萎缩|降低|敏感|折让|返点|返利|波动|增厚|"
    r"growth|increase|decrease|decline|drop|fall|yoy|cagr)",
    re.IGNORECASE,
)
_DECLINE_PCT_CUE_RE = re.compile(
    r"(?:下降|降幅|减少|缩减|下调|下浮|下滑|萎缩|降低|跌|折让|decline|decrease|drop|fall|down|cut|reduc)",
    re.IGNORECASE,
)

# Corporate legal suffixes for deriving shortened mentions within the same text (`华光光伏有限公司` -> `华光光伏`)
_CORP_SHORT_SUFFIXES: tuple[str, ...] = (
    "股份有限公司",
    "有限责任公司",
    "集团有限公司",
    "控股有限公司",
    "有限公司",
    "科技股份",
    "产业集团",
    "实业集团",
    "集团",
    "股份",
    "公司",
)
_GENERIC_SHORT_ENTITY_STOPLIST: frozenset[str] = frozenset(
    {
        "中国", "国际", "科技", "信息", "发展", "投资", "建设", "集团", "控股", "能源", "电子",
        "软件", "网络", "数据", "商业", "贸易", "实业", "制造", "服务", "管理", "金融", "证券",
        "银行", "保险", "医疗", "医药", "教育", "文化", "传媒", "地产", "汽车", "化工", "材料",
        "环保", "物流", "通信", "光伏", "储能", "新能源", "半导体", "人工智能", "供应链", "企业",
    }
)

# Semantic role cues for PAPILLON financial anchors (checked STRICTLY within local clause — NEVER across commas/semicolons!)
_ROLE_PATTERNS: tuple[tuple[Literal["revenue", "cost", "profit", "other"], re.Pattern[str]], ...] = (
    (
        "other",
        re.compile(
            r"(?:预付款|预付|定金|押金|保证金|违约金|罚金|赔付|滞港费|授信|贷款|融资|投资|注册资本|市值|估值|预算|拨款|"
            r"返点|返利|折让|设备采购|采购成本|采购支出|采购额|采购|研发费用|研发成本|营销费用|营销成本|管理费用|管理成本|"
            r"财务费用|财务成本|人力成本|获客成本|运维成本|费用|支出|投入|开支|造价|耗费|"
            r"prepayment|deposit|procurement|capex|opex|expense|spend)",
            re.IGNORECASE,
        ),
    ),
    (
        "profit",
        re.compile(r"(?:毛利|净利|净利润|利润|盈利|收益|盈余|亏损|profit|ebitda)", re.IGNORECASE),
    ),
    (
        "cost",
        re.compile(
            r"(?:营业成本|主营业务成本|主营成本|销售成本|制造成本|生产成本|BOM成本|COGS|"
            r"cost\s+of\s+(?:goods|revenue|sales)|(?<![采购研发营销管理财务人力获客运维])成本)",
            re.IGNORECASE,
        ),
    ),
    (
        "revenue",
        re.compile(
            r"(?:营业收入|主营业务收入|主营收入|销售收入|营收|收入|销售额|营业额|成交额|合同额|订单额|报价|售价|回款|revenue|sales|turnover)",
            re.IGNORECASE,
        ),
    ),
)
_LOCAL_SEP_RE = re.compile(r"[，,、；;。\n]")
_SENTENCE_SEP_RE = re.compile(r"[。！？\n]")
_SUBJECT_CUE_RE = re.compile(
    r"(华东|华南|华北|华中|西南|西北|东北|欧洲|北美|拉美|亚太|中东|非洲|海外|国内|"
    r"[A-Za-z0-9一二三四五甲乙丙丁]{1,3}(?:事业部|大区|片区|工厂|基地|分部|分公司|子公司|产线|项目部))"
)

_CN_DIGIT_MAP: dict[str, int] = {
    "零": 0, "〇": 0, "一": 1, "二": 2, "两": 2, "三": 3, "四": 4,
    "五": 5, "六": 6, "七": 7, "八": 8, "九": 9,
}
_CN_UNIT_MAP: dict[str, int] = {"十": 10, "百": 100, "千": 1000}

# Format-dependent enterprise IDs & context-cued CN IDs for Prϵϵmpt FPE (when L1 didn't already emit a hit)
_FPE_ENTERPRISE_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:EMP|ORD|INV|PRJ|PO|SO|CNT|CUST|STAFF|ACCT)-[A-Z0-9]{2,}(?:-[A-Z0-9]{2,})*(?![A-Za-z0-9_-])"
)
_FPE_CTX_CN_ID_RE = re.compile(
    r"(?:身份证(?:号码|号)?|证件(?:号码|号))\s*[:：]?\s*(?P<id>[1-8]\d{5}(?:19|20)\d{6}\d{3}[0-9Xx])(?![0-9A-Za-z])"
)


@dataclass
class _ReplacementSpan:
    start: int
    end: int
    original: str
    replacement: str
    mapping: CloakMappingItem


@dataclass
class _FinCandidate:
    start: int
    end: int
    sign: str
    raw_num: str
    sep: str
    unit: str
    family: str
    mult: float
    use_commas: bool
    orig_decimals: int
    orig_val: float
    raw_surface: str
    short_tier: str
    full_tier: str
    role: Literal["revenue", "cost", "profit", "other"] = "other"
    subject: str = ""
    scan_start: int = 0
    scan_end: int = 0
    prefix_sym: str = ""
    suffix_sep: str = ""
    from_external_cue: bool = False
    # Non-empty when a bare breakdown sub-item inherited its unit/family from a preceding total anchor
    inherited_unit: str = ""
    # For shared-unit range cloaking (e.g. `0.61-0.64元/W`, `80-100亿元`, `80万-120万元`)
    range_lo_val: float | None = None
    range_lo_decimals: int = 0
    range_lo_commas: bool = False
    range_lo_unit: str = ""
    range_lo_mult: float = 1.0
    range_lo_surface: str = ""
    range_dash: str = ""

    @property
    def base_val(self) -> float:
        return self.orig_val * self.mult

    @property
    def fx_norm_base_val(self) -> float:
        return abs(self.base_val) * FX_TO_CNY_APPROX.get(self.family, 1.0)


def _parse_cn_section(s: str) -> float | None:
    """Parse a Chinese numeral below 10,000, supporting decimals like `一点二` or `四点八六`."""
    if not s:
        return None
    if "点" in s:
        parts = s.split("点")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return None
        int_part = _parse_cn_section(parts[0])
        if int_part is None:
            return None
        frac_digits: list[str] = []
        for ch in parts[1]:
            if ch not in _CN_DIGIT_MAP:
                return None
            frac_digits.append(str(_CN_DIGIT_MAP[ch]))
        return float(f"{int(round(int_part))}.{''.join(frac_digits)}")

    total = 0
    cur_digit = 0
    has_any = False
    for ch in s:
        if ch in _CN_DIGIT_MAP:
            cur_digit = _CN_DIGIT_MAP[ch]
            has_any = True
        elif ch in _CN_UNIT_MAP:
            u = _CN_UNIT_MAP[ch]
            if cur_digit == 0 and (ch == "十" and not has_any):
                cur_digit = 1
            elif cur_digit == 0:
                return None
            total += cur_digit * u
            cur_digit = 0
            has_any = True
        else:
            return None
    total += cur_digit
    return float(total) if has_any else None


def _parse_cn_numeral(cn_str: str) -> tuple[float, int] | None:
    """Parse Chinese numeral (`一点二` -> (1.2, 1), `三千` -> (3000.0, 0), `十二` -> (12.0, 0))."""
    if not cn_str:
        return None
    if "点" in cn_str:
        val = _parse_cn_section(cn_str)
        if val is None:
            return None
        dec = len(cn_str.split("点", 1)[1])
        return val, dec
    if "亿" in cn_str:
        p = cn_str.split("亿", 1)
        a = _parse_cn_section(p[0])
        b = _parse_cn_section(p[1]) if p[1] else 0.0
        if a is None or b is None:
            return None
        return a * 10000.0 + b, 0
    if "万" in cn_str:
        p = cn_str.split("万", 1)
        a = _parse_cn_section(p[0])
        b = _parse_cn_section(p[1]) if p[1] else 0.0
        if a is None or b is None:
            return None
        return a * 10000.0 + b, 0
    val = _parse_cn_section(cn_str)
    if val is None:
        return None
    return val, 0


def _classify_anchor_role(
    scan_text: str, start: int, end: int
) -> Literal["revenue", "cost", "profit", "other"]:
    """Classify a financial anchor's semantic role STRICTLY within its local comma/semicolon-bounded clause."""
    before_win = scan_text[max(0, start - 20) : start]
    before_local = _LOCAL_SEP_RE.split(before_win)[-1]

    best_before: Literal["revenue", "cost", "profit", "other"] | None = None
    best_end = -1
    best_len = -1
    for role, pat in _ROLE_PATTERNS:
        for m in pat.finditer(before_local):
            if m.end() > best_end or (m.end() == best_end and (m.end() - m.start()) > best_len):
                best_end = m.end()
                best_len = m.end() - m.start()
                best_before = role
    if best_before is not None:
        return best_before

    after_win = scan_text[end : min(len(scan_text), end + 12)]
    after_local = _LOCAL_SEP_RE.split(after_win)[0]
    best_role: Literal["revenue", "cost", "profit", "other"] = "other"
    best_start = len(after_local) + 1
    best_len = -1
    for r_name, pat in _ROLE_PATTERNS:
        m_after = pat.search(after_local)
        if m_after and (
            m_after.start() < best_start
            or (m_after.start() == best_start and (m_after.end() - m_after.start()) > best_len)
        ):
            best_start = m_after.start()
            best_len = m_after.end() - m_after.start()
            best_role = r_name
    return best_role


def _extract_local_subject(scan_text: str, start: int) -> str:
    """Extract regional/division subject within the local clause immediately preceding an anchor."""
    before_win = scan_text[max(0, start - 24) : start]
    before_local = _LOCAL_SEP_RE.split(before_win)[-1]
    matches = list(_SUBJECT_CUE_RE.finditer(before_local))
    return matches[-1].group(1) if matches else ""


def _are_compatible_rev_cost_pair(
    rev_c: _FinCandidate, cost_c: _FinCandidate, scan_text: str
) -> bool:
    """Verify a revenue/COGS pair belongs to the same subject and sits in the same or adjacent clause."""
    if rev_c.subject and cost_c.subject and rev_c.subject != cost_c.subject:
        return False
    lo_pos = min(rev_c.scan_end, cost_c.scan_end)
    hi_pos = max(rev_c.scan_start, cost_c.scan_start)
    between = scan_text[lo_pos:hi_pos]
    if len(between) > 80:
        return False
    if len(_SENTENCE_SEP_RE.findall(between)) > 1:
        return False
    return True


def _extract_user_percentages(scan_text: str) -> tuple[list[float], list[float]]:
    """Return `(all_pct_fractions, signed_change_pct_values)` extracted from prompt text.

    Respects `下降|降幅|减少|下调|缩减|decline|decrease` cues by returning `-pct_val`!
    """
    all_fracs: list[float] = []
    growth_pcts: list[float] = []
    for m in USER_PCT_RE.finditer(scan_text):
        try:
            pct_val = float(m.group("val"))
        except ValueError:
            continue
        if not (0.0 < pct_val <= 500.0):
            continue
        frac = round(pct_val / 100.0, 6)
        if all(abs(frac - x) >= 1e-6 for x in all_fracs):
            all_fracs.append(frac)

        before = scan_text[max(0, m.start() - 14) : m.start()]
        after = scan_text[m.end() : min(len(scan_text), m.end() + 10)]
        before_local = _LOCAL_SEP_RE.split(before)[-1]
        after_local = _LOCAL_SEP_RE.split(after)[0]
        if _NON_GROWTH_PCT_BEFORE_RE.search(before_local):
            continue
        if pct_val <= 200.0 and (_GROWTH_PCT_CUE_RE.search(before_local) or _GROWTH_PCT_CUE_RE.search(after_local)):
            signed_val = (
                -pct_val
                if (_DECLINE_PCT_CUE_RE.search(before_local) or _DECLINE_PCT_CUE_RE.search(after_local))
                else pct_val
            )
            if all(abs(signed_val - g) >= 1e-4 for g in growth_pcts):
                growth_pcts.append(signed_val)
    return all_fracs, growth_pcts


def _pct_slot_suffix(pct_val: float) -> str:
    rounded = round(abs(pct_val), 2)
    if abs(rounded - round(rounded)) < 1e-6:
        return str(int(round(rounded)))
    return f"{rounded:g}".replace(".", "_")


def _pct_display(pct_val: float) -> str:
    rounded = round(abs(pct_val), 2)
    if abs(rounded - round(rounded)) < 1e-6:
        return f"{int(round(rounded))}%"
    return f"{rounded:g}%"


def format_scaled_number(val: float, orig_decimals: int, use_commas: bool) -> str:
    # Keep 4 decimals by default; extend to 5-6 decimals for small sub-0.1 values
    # (e.g. unit-cost breakdowns like 0.021元/W * k) so inverse scaling stays within 0.05% error.
    abs_val = abs(val)
    if 0.0 < abs_val < 0.01:
        max_dec = max(6, orig_decimals + 2)
    elif 0.0 < abs_val < 0.1:
        max_dec = max(5, orig_decimals + 1)
    else:
        max_dec = max(4, orig_decimals)
    max_dec = min(max_dec, 6)
    rounded = round(val, max_dec)
    raw = f"{rounded:.{max_dec}f}"
    if "." in raw:
        int_part, frac_part = raw.split(".")
        frac_trimmed = frac_part.rstrip("0")
        min_keep = (
            0
            if (orig_decimals == 0 and abs(rounded) >= 100 and frac_trimmed == "")
            else max(2, orig_decimals)
        )
        if len(frac_trimmed) < min_keep:
            frac_trimmed = frac_part[:min_keep]
        if use_commas:
            int_val = int(int_part)
            sign_prefix = "-" if int_part.startswith("-") and int_val == 0 else ""
            int_part = f"{sign_prefix}{int_val:,}"
        return f"{int_part}.{frac_trimmed}" if frac_trimmed else int_part
    return f"{int(raw):,}" if use_commas else raw


def _has_local_external_cue(scan_text: str, pos: int) -> bool:
    before = scan_text[max(0, pos - 24) : pos]
    local = _LOCAL_SEP_RE.split(before)[-1]
    return bool(_PROMPT_EXTERNAL_CUE_RE.search(local))


def _has_unnegated_public_report_cue(segment: str) -> bool:
    """Return True if `segment` contains an unnegated historical public financial report anchor cue."""
    if not segment:
        return False
    clean = _ZW_STRIP_RE.sub("", segment)
    for m in _PUBLIC_REPORT_ANCHOR_CUE_RE.finditer(clean):
        prefix = clean[max(0, m.start() - 6) : m.start()]
        if _PUBLIC_ANCHOR_NEGATION_BEFORE_RE.search(prefix):
            continue
        return True
    return False


def _has_internal_unpublished_cue(segment: str) -> bool:
    """Return True if `segment` carries an unpublished/internal financial figure cue."""
    if not segment:
        return False
    clean = _ZW_STRIP_RE.sub("", segment)
    return bool(_INTERNAL_UNPUBLISHED_CUE_RE.search(clean))


def _classify_public_anchor_contamination(
    text: str,
    numeric_cands: list[_FinCandidate],
) -> tuple[bool, set[int], set[int]]:
    """Classify financial candidates into public-report anchors vs unpublished internal figures.

    Returns `(is_contaminated, public_indices, internal_indices)` where `is_contaminated` is True
    ONLY when `>= 2` financial anchors exist and at least one distinct candidate is anchored to an
    explicit same-entity historical public financial report disclosure while another distinct
    candidate carries an unpublished internal financial cue (blocking Known-Plaintext Anchor Collapse
    via `k = y_pub / x_pub`).
    """
    if not text or len(numeric_cands) < 2:
        return False, set(), set()

    text_len = len(text)
    spans: list[tuple[int, int]] = []
    for c in numeric_cands:
        if c.scan_end > c.scan_start and c.scan_end <= text_len:
            spans.append((c.scan_start, c.scan_end))
        else:
            spans.append((max(0, c.start), min(text_len, c.end)))

    public_indices: set[int] = set()
    internal_indices: set[int] = set()

    for idx, (s, e) in enumerate(spans):
        prev_end = spans[idx - 1][1] if idx > 0 else 0
        next_start = spans[idx + 1][0] if idx + 1 < len(spans) else text_len

        left_bound = max(prev_end, s - 56)
        right_bound = min(next_start, e + 28)

        raw_before = text[left_bound:s]
        raw_after = text[e:right_bound]

        local_before = _LOCAL_SEP_RE.split(raw_before)[-1]
        sent_before = _SENTENCE_SEMI_SEP_RE.split(raw_before)[-1]
        local_after = _LOCAL_SEP_RE.split(raw_after)[0]

        is_local_internal = _has_internal_unpublished_cue(local_before) or _has_internal_unpublished_cue(local_after)
        is_sent_internal = is_local_internal or _has_internal_unpublished_cue(sent_before)

        is_local_public = _has_unnegated_public_report_cue(local_before) or _has_unnegated_public_report_cue(local_after)
        # Allow inheriting a same-sentence public-report lead-in (e.g. "根据2024年公开年报，去年营收924.71亿元")
        # ONLY when the candidate's immediate comma-clause is NOT itself marked internal/unpublished!
        is_sent_public = is_local_public or ((not is_local_internal) and _has_unnegated_public_report_cue(sent_before))

        if is_sent_public and not is_local_internal:
            public_indices.add(idx)
        if is_sent_internal and not is_local_public:
            internal_indices.add(idx)

    contaminated = any(p != q for p in public_indices for q in internal_indices)
    return contaminated, public_indices, internal_indices


def _detect_mixed_public_anchor_contamination(
    text: str,
    numeric_cands: list[_FinCandidate],
) -> bool:
    """Detect Known-Plaintext Public-Anchor Contamination (mixed public report anchor + internal figure)."""
    contaminated, _pub, _priv = _classify_public_anchor_contamination(text, numeric_cands)
    return contaminated


def _has_shorthand_fin_context(scan_text: str, start: int, end: int, l1_out: L1ScanOutput) -> bool:
    win = scan_text[max(0, start - 24) : min(len(scan_text), end + 16)]
    local_before = _SENTENCE_SEP_RE.split(scan_text[max(0, start - 28) : start])[-1]
    if _SHORTHAND_FIN_CUE_RE.search(local_before) or _SHORTHAND_FIN_CUE_RE.search(win):
        return True
    if l1_out.has_finance_context or bool(l1_out.finance_trigger_hits):
        return True
    return False
