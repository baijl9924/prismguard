"""Dimension-Aware Conformal Numeric, FPE & Entity Scaler (V4.0 Research-Grade Privacy Algebra).

Supports 4 numeric cloaking profiles + V4.0 Privacy Algebra:
- `auto_intent`: Intent-adaptive (executive reporting/commentary -> `same_magnitude`; pure math -> `wide_anonymous`)
- `wide_anonymous`: Classic wide anti-differential factor k in [0.35, 0.78] U [1.28, 2.65] (4-decimal precision)
- `same_magnitude`: Tier-guarded narrow-band perturbation (+-10%..24%, 4-decimal) that NEVER crosses business scale tiers
- `tier_symbolic`: PAPILLON-inspired coarse-tier symbolic delegation (0 exact amounts egress + local exact arithmetic)
- Prϵϵmpt-style 6-round Feistel FPE for format-dependent enterprise identifiers (cards, phones, CN IDs, SSNs, alnum IDs)
- RootGuard / DP3 Cross-Session Privacy Budget auto-escalation to `tier_symbolic` once exposures >= budget_limit

V4.0 fixes:
- Shorthand CNY (`亏损4.5亿`, `返利500万`), PV `分/W`/`分/瓦`, multi-currency (`$12M`, `$1.5B`, `¥8000万`, `€5M`, `万欧元`, `港币`),
  case-insensitive `元/w`/`usd/w`/`美分/w`, and Chinese numerals (`一点二亿元`, `三千万`).
- Negative lookahead excludes `/` so `50元/kg` and `0.63元/w` never detach `50元` from `/kg` or `/w`.
- Range cloaking (`0.61-0.64元/W`, `80-100亿元`, `80万-120万元`, `100亿元-137亿元`) cloaks BOTH bounds with identical `k`.
- Overlapping span tie-breaker `(start, -(end - start))` + automatic shortened company name cloaking (`华光光伏有限公司` -> `华光光伏`).
- Negative sign preservation in `tier_symbolic` (`-3.2亿元` -> `-[[FIN_1]]（亏损/负值数亿级盘面）`), signed `下降|降幅|减少` pct slots,
  monotonic `tier_symbolic` upgrade across turns, no bogus `FIN_SUM` for `revenue + cost + other`, EUR/HKD tiers, and FX-normalized primary anchor.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Literal

from app.cloak.fpe import is_fpe_eligible
from app.cloak.vault import (
    FX_TO_CNY_APPROX,
    UNIT_PRICE_FAMILIES,
    SessionVault,
    classify_magnitude_tier,
    detect_reporting_intent,
    generate_same_magnitude_scale_factor,
)
from app.engine.l1_scanner import L1ScanOutput, _map_span, _strip_zw_with_map
from app.schemas import CloakMappingItem, CloakResult, NumericCloakProfile, PapillonRatioMode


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
    r"(?P<sym>HK\$|US\$|\$|¥|￥|€)"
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

    # Reject single bare "一" / "二" without decimal or unit unless unambiguous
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
    # Handle compound like `一亿两千` (before `万`)
    if "亿" in cn_str:
        p = cn_str.split("亿", 1)
        a = _parse_cn_section(p[0])
        b = _parse_cn_section(p[1]) if p[1] else 0.0
        if a is None or b is None:
            return None
        # `一亿两千` + `万` -> 12000万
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

    def _pick_closest_before(ctx: str) -> Literal["revenue", "cost", "profit", "other"] | None:
        best_role: Literal["revenue", "cost", "profit", "other"] | None = None
        best_end = -1
        best_len = -1
        for role, pat in _ROLE_PATTERNS:
            for m in pat.finditer(ctx):
                if m.end() > best_end or (m.end() == best_end and (m.end() - m.start()) > best_len):
                    best_end = m.end()
                    best_len = m.end() - m.start()
                    best_role = role
        return best_role

    before_hit = _pick_closest_before(before_local)
    if before_hit is not None:
        return before_hit

    after_win = scan_text[end : min(len(scan_text), end + 12)]
    after_local = _LOCAL_SEP_RE.split(after_win)[0]
    best_role: Literal["revenue", "cost", "profit", "other"] = "other"
    best_start = len(after_local) + 1
    best_len = -1
    for r_name, pat in _ROLE_PATTERNS:
        m = pat.search(after_local)
        if m and (
            m.start() < best_start
            or (m.start() == best_start and (m.end() - m.start()) > best_len)
        ):
            best_start = m.start()
            best_len = m.end() - m.start()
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
            signed_val = -pct_val if (_DECLINE_PCT_CUE_RE.search(before_local) or _DECLINE_PCT_CUE_RE.search(after_local)) else pct_val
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


def format_scaled_number(val: float, orig_decimals: int, use_commas: bool) -> str:
    # Keep up to 4 decimals so 4-decimal scale factors preserve exact arithmetic without truncation drift
    max_dec = 4
    rounded = round(val, max_dec)
    raw = f"{rounded:.{max_dec}f}"
    if "." in raw:
        int_part, frac_part = raw.split(".")
        frac_trimmed = frac_part.rstrip("0")
        min_keep = 0 if (orig_decimals == 0 and abs(rounded) >= 100 and frac_trimmed == "") else max(2, orig_decimals)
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


# Format-dependent enterprise IDs & context-cued CN IDs for Prϵϵmpt FPE (when L1 didn't already emit a hit)
_FPE_ENTERPRISE_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:EMP|ORD|INV|PRJ|PO|SO|CNT|CUST|STAFF|ACCT)-[A-Z0-9]{2,}(?:-[A-Z0-9]{2,})*(?![A-Za-z0-9_-])"
)
_FPE_CTX_CN_ID_RE = re.compile(
    r"(?:身份证(?:号码|号)?|证件(?:号码|号))\s*[:：]?\s*(?P<id>[1-8]\d{5}(?:19|20)\d{6}\d{3}[0-9Xx])(?![0-9A-Za-z])"
)


def _format_coarse_ratio_band(pct: float) -> str:
    """Map an exact percentage to a coarse 10-point business band so exact margins never leak upstream."""
    if pct < 0.0:
        return "负值/亏损区间"
    if pct < 5.0:
        return "0%–5% 极低区间"
    if pct >= 100.0:
        return "100% 以上区间"
    if pct >= 95.0:
        return "95%–100% 区间"
    # Half-offset 10%-wide bands: [5,15), [15,25), [25,35), ..., [85,95) so round values like 20%/80% sit mid-band
    lo = int((pct - 5.0) // 10.0) * 10 + 5
    hi = lo + 10
    return f"{lo}%–{hi}% 区间"


class ConformalScaler:
    def cloak_text(
        self,
        text: str,
        l1_out: L1ScanOutput,
        vault: SessionVault,
        *,
        numeric_profile: NumericCloakProfile = "wide_anonymous",
        papillon_ratio_mode: PapillonRatioMode | None = None,
        append_delegation_brief: bool = True,
        policy: Any = None,
        fpe_enabled: bool | None = None,
        cross_session_budget_limit: int | None = None,
        budget_accountant: Any = None,
    ) -> CloakResult:
        t0 = time.perf_counter()
        spans: list[_ReplacementSpan] = []

        # Resolve V4.0 Prϵϵmpt FPE setting
        if fpe_enabled is not None:
            use_fpe = bool(fpe_enabled)
        elif policy is not None:
            use_fpe = bool(getattr(policy, "fpe_enabled", True))
        else:
            try:
                from app.config import settings

                use_fpe = bool(getattr(settings.policy, "fpe_enabled", True))
            except Exception:
                use_fpe = True

        # Resolve V4.1 PAPILLON ratio disclosure mode (`exact` | `band`)
        if papillon_ratio_mode == "band":
            eff_ratio_mode: PapillonRatioMode = "band"
        elif papillon_ratio_mode == "exact":
            eff_ratio_mode = "exact"
        elif policy is not None and getattr(policy, "papillon_ratio_mode", None) == "band":
            eff_ratio_mode = "band"
        elif policy is not None and getattr(policy, "papillon_ratio_mode", None) == "exact":
            eff_ratio_mode = "exact"
        else:
            try:
                from app.config import settings

                raw_rm = getattr(settings.policy, "papillon_ratio_mode", "exact")
                eff_ratio_mode = "band" if raw_rm == "band" else "exact"
            except Exception:
                eff_ratio_mode = "exact"

        # 1. Entity, PII (with Prϵϵmpt FPE) & locked finance triggers — longest span wins on overlap!
        raw_hits = list(l1_out.entity_hits) + list(l1_out.pii_hits) + list(l1_out.finance_trigger_hits)
        raw_hits.sort(key=lambda h: (h.start, -(h.end - h.start)))

        fpe_token_count = 0
        cloaked_corp_stems: list[tuple[str, str, str]] = []  # (short_orig, short_alias, category)
        accepted_ranges: list[tuple[int, int]] = []

        for hit in raw_hits:
            if any(not (hit.end <= rs or hit.start >= re_) for rs, re_ in accepted_ranges):
                continue
            accepted_ranges.append((hit.start, hit.end))

            used_fpe = False
            if use_fpe and is_fpe_eligible(hit.text, hit.category):
                alias, used_fpe = vault.get_or_create_fpe_alias(hit.text, hit.category)
            else:
                alias = vault.get_or_create_alias(hit.text, hit.category)

            if used_fpe:
                fpe_token_count += 1
                map_kind: Literal["entity", "numeric", "symbolic", "fpe"] = "fpe"
            else:
                map_kind = "entity"

            spans.append(
                _ReplacementSpan(
                    start=hit.start,
                    end=hit.end,
                    original=hit.text,
                    replacement=alias,
                    mapping=CloakMappingItem(
                        kind=map_kind,
                        original=hit.text,
                        cloaked=alias,
                        category=hit.category,
                    ),
                )
            )

            # Derive shortened company mention within the same text (`华光光伏有限公司` -> `华光光伏`)
            if (
                not used_fpe
                and not hit.category.startswith("pii_")
                and hit.category != "finance_trigger"
                and len(hit.text) >= 5
            ):
                for suf in _CORP_SHORT_SUFFIXES:
                    if hit.text.endswith(suf):
                        stem = hit.text[: -len(suf)].strip()
                        if len(stem) >= 2 and stem not in _GENERIC_SHORT_ENTITY_STOPLIST and stem != hit.text:
                            pref_short = alias[:4] if (len(alias) >= 5 and all("\u4e00" <= c <= "\u9fff" for c in alias[:4])) else alias
                            cloaked_corp_stems.append((stem, pref_short, hit.category))
                        break

        # 1b. Supplement uncovered format-dependent enterprise IDs (EMP-/ORD-/INV-/PRJ-) & context-cued CN IDs under FPE
        if use_fpe:
            extra_fpe_hits: list[tuple[int, int, str, str]] = []
            for m_eid in _FPE_ENTERPRISE_ID_RE.finditer(text):
                tok = m_eid.group(0)
                if sum(1 for c in tok if c.isdigit()) >= 3:
                    extra_fpe_hits.append((m_eid.start(), m_eid.end(), tok, "pii_sensitive_id"))
            for m_cid in _FPE_CTX_CN_ID_RE.finditer(text):
                extra_fpe_hits.append((m_cid.start("id"), m_cid.end("id"), m_cid.group("id"), "pii_id_cn"))
            extra_fpe_hits.sort(key=lambda item: (item[0], -(item[1] - item[0])))
            for es, ee, etok, ecat in extra_fpe_hits:
                if any(not (ee <= rs or es >= re_) for rs, re_ in accepted_ranges):
                    continue
                if not is_fpe_eligible(etok, ecat):
                    continue
                accepted_ranges.append((es, ee))
                alias, used_fpe = vault.get_or_create_fpe_alias(etok, ecat)
                if used_fpe:
                    fpe_token_count += 1
                    map_kind_e: Literal["entity", "numeric", "symbolic", "fpe"] = "fpe"
                else:
                    map_kind_e = "entity"
                spans.append(
                    _ReplacementSpan(
                        start=es,
                        end=ee,
                        original=etok,
                        replacement=alias,
                        mapping=CloakMappingItem(
                            kind=map_kind_e,
                            original=etok,
                            cloaked=alias,
                            category=ecat,
                        ),
                    )
                )

        # Cloak uncovered shortened mentions of already-cloaked company names in this same text
        if cloaked_corp_stems:
            # Prefer longer stems first
            cloaked_corp_stems.sort(key=lambda x: len(x[0]), reverse=True)
            seen_stems: set[str] = set()
            for stem, pref_short, cat in cloaked_corp_stems:
                if stem in seen_stems:
                    continue
                seen_stems.add(stem)
                for m_st in re.finditer(re.escape(stem), text):
                    ms, me = m_st.start(), m_st.end()
                    if any(not (me <= rs or ms >= re_) for rs, re_ in accepted_ranges):
                        continue
                    accepted_ranges.append((ms, me))
                    short_alias = vault.register_derived_short_alias(stem, pref_short, cat)
                    spans.append(
                        _ReplacementSpan(
                            start=ms,
                            end=me,
                            original=stem,
                            replacement=short_alias,
                            mapping=CloakMappingItem(
                                kind="entity",
                                original=stem,
                                cloaked=short_alias,
                                category=cat,
                            ),
                        )
                    )

        # 2. Pre-collect user percentage hints & financial candidates (zero-width smuggling immune)
        scan_text, idx_map = _strip_zw_with_map(text)
        all_pct_fracs, growth_pcts = _extract_user_percentages(scan_text)
        for pct_frac in all_pct_fracs:
            vault.record_pct_hint(pct_frac)

        orig_len = len(text)
        fin_candidates: list[_FinCandidate] = []
        claimed_fin_ranges: list[tuple[int, int]] = []

        def _overlaps_any(s: int, e: int) -> bool:
            if any(not (e <= rs or s >= re_) for rs, re_ in accepted_ranges):
                return True
            if any(not (e <= fs or s >= fe) for fs, fe in claimed_fin_ranges):
                return True
            return False

        # 2a. Shared-unit ranges FIRST (`0.61-0.64元/W`, `80-100亿元`, `80万-120万元`)
        for rm in SCALER_RANGE_FIN_RE.finditer(scan_text):
            m_start = rm.start()
            m_end = rm.end()
            lo_sign = rm.group("lo_sign") or ""
            if lo_sign == "-" and _RANGE_HYPHEN_BEFORE_RE.search(scan_text[max(0, m_start - 4) : m_start]):
                lo_sign = ""
                m_start = rm.start("lo_num")

            s, e = _map_span(m_start, m_end, idx_map, orig_len)
            if _overlaps_any(s, e):
                continue

            prefix_slice = scan_text[max(0, m_start - 6) : m_start]
            if DATE_OR_VERSION_PREFIX_RE.search(prefix_slice):
                continue

            unit = rm.group("unit")
            spec = lookup_unit_spec(unit)
            if spec is None:
                continue
            family, mult = spec

            lo_raw = rm.group("lo_num")
            lo_u = rm.group("lo_unit") or ""
            dash = rm.group("dash")
            hi_raw = rm.group("hi_num")
            sep = rm.group("sep") or ""

            lo_clean = lo_raw.replace(",", "")
            hi_clean = hi_raw.replace(",", "")
            lo_val = float(f"{lo_sign}{lo_clean}")
            hi_val = float(hi_clean)

            # Avoid matching arithmetic subtraction formulas like `毛利 = 100 - 80亿元`
            before_clause_local = _LOCAL_SEP_RE.split(scan_text[max(0, m_start - 20) : m_start])[-1]
            if "=" in before_clause_local and "-" in dash and lo_val > hi_val:
                continue

            # Determine lower-bound multiplier when `80万-120万元` or `80万-1.2亿元`
            if lo_u == "万":
                lo_mult = 1e4
            elif lo_u == "亿":
                lo_mult = 1e8
            elif lo_u == "千":
                lo_mult = 1e3
            else:
                lo_mult = mult

            lo_dec = len(lo_clean.split(".")[1]) if "." in lo_clean else 0
            hi_dec = len(hi_clean.split(".")[1]) if "." in hi_clean else 0
            lo_unit_full = f"{lo_u}元" if (lo_u and family == "CNY") else unit
            lo_surf = f"{lo_sign}{lo_raw}{lo_u or unit}" if lo_u else f"{lo_sign}{lo_raw}{sep}{unit}"
            raw_surface = text[s:e]
            _, _, short_tier, full_tier = classify_magnitude_tier(family, max(abs(lo_val * lo_mult), abs(hi_val * mult)))
            role = _classify_anchor_role(scan_text, m_start, m_end)
            subject = _extract_local_subject(scan_text, m_start)
            ext_cue = _has_local_external_cue(scan_text, m_start)

            claimed_fin_ranges.append((s, e))
            fin_candidates.append(
                _FinCandidate(
                    start=s,
                    end=e,
                    sign="",
                    raw_num=hi_raw,
                    sep=sep,
                    unit=unit,
                    family=family,
                    mult=mult,
                    use_commas="," in hi_raw,
                    orig_decimals=hi_dec,
                    orig_val=hi_val,
                    raw_surface=raw_surface,
                    short_tier=short_tier,
                    full_tier=full_tier,
                    role=role,
                    subject=subject,
                    scan_start=m_start,
                    scan_end=m_end,
                    from_external_cue=ext_cue,
                    range_lo_val=lo_val,
                    range_lo_decimals=lo_dec,
                    range_lo_commas="," in lo_raw,
                    range_lo_unit=lo_u,
                    range_lo_mult=lo_mult,
                    range_lo_surface=lo_surf if lo_u != "" else f"{lo_sign}{lo_raw}{sep}{unit}",
                    range_dash=dash,
                )
            )
            _ = lo_unit_full

        # 2b. Prefix-symbol multi-currency (`$12M`, `$1.5B`, `$0.115/W`, `¥8000万`, `€5M`, `HK$50M`)
        for pm in SCALER_PREFIX_FIN_RE.finditer(scan_text):
            m_start = pm.start()
            m_end = pm.end()
            sign = pm.group("sign") or ""
            if sign == "-" and _RANGE_HYPHEN_BEFORE_RE.search(scan_text[max(0, m_start - 4) : m_start]):
                sign = ""
                m_start = pm.start("sym")

            s, e = _map_span(m_start, m_end, idx_map, orig_len)
            if _overlaps_any(s, e):
                continue

            sym = pm.group("sym")
            suf = pm.group("suf") or ""
            suf_l = suf.lower()
            if suf_l not in _PREFIX_SUF_MULT:
                continue
            fam_std, fam_w = _PREFIX_SYM_FAMILIES.get(sym.upper(), ("USD", "USD_PER_W"))
            family = fam_w if suf_l == "/w" else fam_std
            mult = _PREFIX_SUF_MULT[suf_l]

            raw_num = pm.group("num")
            clean_num = raw_num.replace(",", "")
            orig_decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
            orig_val = float(f"{sign}{clean_num}")
            raw_surface = text[s:e]
            _, _, short_tier, full_tier = classify_magnitude_tier(family, orig_val * mult)
            role = _classify_anchor_role(scan_text, m_start, m_end)
            subject = _extract_local_subject(scan_text, m_start)
            ext_cue = _has_local_external_cue(scan_text, m_start)

            claimed_fin_ranges.append((s, e))
            fin_candidates.append(
                _FinCandidate(
                    start=s,
                    end=e,
                    sign=sign,
                    raw_num=raw_num,
                    sep=pm.group("sep") or "",
                    unit=suf,
                    family=family,
                    mult=mult,
                    use_commas="," in raw_num,
                    orig_decimals=orig_decimals,
                    orig_val=orig_val,
                    raw_surface=raw_surface,
                    short_tier=short_tier,
                    full_tier=full_tier,
                    role=role,
                    subject=subject,
                    scan_start=m_start,
                    scan_end=m_end,
                    prefix_sym=sym,
                    suffix_sep=pm.group("suf_sep") or "",
                    from_external_cue=ext_cue,
                )
            )

        # 2c. Standard suffix-unit financial numbers (case-insensitive `元/w`, `分/W`, `usd/w`, `万欧元`, `港币`, etc.)
        for m in SCALER_FINANCE_NUM_RE.finditer(scan_text):
            m_start = m.start()
            m_end = m.end()
            sign = m.group("sign") or ""
            if sign == "-" and _RANGE_HYPHEN_BEFORE_RE.search(scan_text[max(0, m_start - 4) : m_start]):
                sign = ""
                m_start = m.start("num")

            s, e = _map_span(m_start, m_end, idx_map, orig_len)
            if _overlaps_any(s, e):
                continue

            prefix_slice = scan_text[max(0, m_start - 6) : m_start]
            if DATE_OR_VERSION_PREFIX_RE.search(prefix_slice):
                continue

            raw_num = m.group("num")
            sep = m.group("sep") or ""
            unit = m.group("unit")
            spec = lookup_unit_spec(unit)
            if spec is None:
                continue

            family, mult = spec
            use_commas = "," in raw_num
            clean_num = raw_num.replace(",", "")
            orig_decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
            orig_val = float(f"{sign}{clean_num}")
            raw_surface = text[s:e]
            _, _, short_tier, full_tier = classify_magnitude_tier(family, orig_val * mult)
            role = _classify_anchor_role(scan_text, m_start, m_end)
            subject = _extract_local_subject(scan_text, m_start)
            ext_cue = _has_local_external_cue(scan_text, m_start)

            claimed_fin_ranges.append((s, e))
            fin_candidates.append(
                _FinCandidate(
                    start=s,
                    end=e,
                    sign=sign,
                    raw_num=raw_num,
                    sep=sep,
                    unit=unit,
                    family=family,
                    mult=mult,
                    use_commas=use_commas,
                    orig_decimals=orig_decimals,
                    orig_val=orig_val,
                    raw_surface=raw_surface,
                    short_tier=short_tier,
                    full_tier=full_tier,
                    role=role,
                    subject=subject,
                    scan_start=m_start,
                    scan_end=m_end,
                    from_external_cue=ext_cue,
                )
            )

        # 2d. Shorthand financial numbers (`亏损4.5亿`, `返利500万` — strictly financial-context gated)
        for sm in SCALER_SHORTHAND_FIN_RE.finditer(scan_text):
            m_start = sm.start()
            m_end = sm.end()
            sign = sm.group("sign") or ""
            if sign == "-" and _RANGE_HYPHEN_BEFORE_RE.search(scan_text[max(0, m_start - 4) : m_start]):
                sign = ""
                m_start = sm.start("num")

            s, e = _map_span(m_start, m_end, idx_map, orig_len)
            if _overlaps_any(s, e):
                continue

            prefix_slice = scan_text[max(0, m_start - 6) : m_start]
            if DATE_OR_VERSION_PREFIX_RE.search(prefix_slice):
                continue
            if not _has_shorthand_fin_context(scan_text, m_start, m_end, l1_out):
                continue

            unit = sm.group("unit")
            family, mult = SHORTHAND_UNIT_SPECS[unit]
            raw_num = sm.group("num")
            sep = sm.group("sep") or ""
            clean_num = raw_num.replace(",", "")
            orig_decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
            orig_val = float(f"{sign}{clean_num}")
            raw_surface = text[s:e]
            _, _, short_tier, full_tier = classify_magnitude_tier(family, orig_val * mult)
            role = _classify_anchor_role(scan_text, m_start, m_end)
            subject = _extract_local_subject(scan_text, m_start)
            ext_cue = _has_local_external_cue(scan_text, m_start)

            claimed_fin_ranges.append((s, e))
            fin_candidates.append(
                _FinCandidate(
                    start=s,
                    end=e,
                    sign=sign,
                    raw_num=raw_num,
                    sep=sep,
                    unit=unit,
                    family=family,
                    mult=mult,
                    use_commas="," in raw_num,
                    orig_decimals=orig_decimals,
                    orig_val=orig_val,
                    raw_surface=raw_surface,
                    short_tier=short_tier,
                    full_tier=full_tier,
                    role=role,
                    subject=subject,
                    scan_start=m_start,
                    scan_end=m_end,
                    from_external_cue=ext_cue,
                )
            )

        # 2e. Chinese numerals (`一点二亿元`, `三千万`, `负三点二亿元`, `零点六八元/W`)
        for cm in _CN_NUM_UNIT_RE.finditer(scan_text):
            m_start = cm.start()
            m_end = cm.end()
            s, e = _map_span(m_start, m_end, idx_map, orig_len)
            if _overlaps_any(s, e):
                continue

            cn_str = cm.group("cn")
            unit = cm.group("unit")
            # For bare shorthand `亿`/`万` without `元`, require financial context and >=2 Chinese numeral chars
            if unit in SHORTHAND_UNIT_SPECS:
                if len(cn_str) < 2 and cn_str not in {"一", "二", "两", "三", "四", "五", "六", "七", "八", "九"}:
                    continue
                if not _has_shorthand_fin_context(scan_text, m_start, m_end, l1_out):
                    continue
                if cn_str in {"千", "一"} and unit == "万":
                    # Avoid idiom `一万` / `千万` without preceding digit
                    continue

            parsed = _parse_cn_numeral(cn_str)
            if parsed is None:
                continue
            mag_val, orig_decimals = parsed
            if mag_val == 0.0:
                continue
            sign = "-" if cm.group("sign") else ""
            orig_val = -mag_val if sign == "-" else mag_val

            spec = lookup_unit_spec(unit)
            if spec is None:
                continue
            family, mult = spec
            raw_surface = text[s:e]
            _, _, short_tier, full_tier = classify_magnitude_tier(family, orig_val * mult)
            role = _classify_anchor_role(scan_text, m_start, m_end)
            subject = _extract_local_subject(scan_text, m_start)
            ext_cue = _has_local_external_cue(scan_text, m_start)

            claimed_fin_ranges.append((s, e))
            fin_candidates.append(
                _FinCandidate(
                    start=s,
                    end=e,
                    sign=sign,
                    raw_num=f"{mag_val:g}",
                    sep="",
                    unit=unit,
                    family=family,
                    mult=mult,
                    use_commas=False,
                    orig_decimals=orig_decimals,
                    orig_val=orig_val,
                    raw_surface=raw_surface,
                    short_tier=short_tier,
                    full_tier=full_tier,
                    role=role,
                    subject=subject,
                    scan_start=m_start,
                    scan_end=m_end,
                    from_external_cue=ext_cue,
                )
            )

        fin_candidates.sort(key=lambda c: c.start)

        # 3. Resolve effective numeric profile (monotonic: NEVER downgrade tier_symbolic; allow UPGRADE!)
        reporting_intent, _ = detect_reporting_intent(text)
        effective_profile: Literal["wide_anonymous", "same_magnitude", "tier_symbolic"]
        if vault.numeric_profile == "tier_symbolic" or numeric_profile == "tier_symbolic":
            effective_profile = "tier_symbolic"
        elif vault.factor_locked and vault.numeric_profile in {"wide_anonymous", "same_magnitude"}:
            effective_profile = vault.numeric_profile  # type: ignore[assignment]
        elif numeric_profile == "auto_intent":
            effective_profile = "same_magnitude" if (reporting_intent and fin_candidates) else "wide_anonymous"
        else:
            effective_profile = numeric_profile

        # 3.4 V4.1 Known-Plaintext Public-Anchor Auto-Escalation to PAPILLON (`tier_symbolic`)
        # Triggers automatically in `auto_intent` when an explicit historical public financial report
        # anchor is mixed with an unpublished internal financial figure (closing k = y_pub / x_pub collapse).
        public_anchor_escalated = False
        public_anchor_indices: set[int] = set()
        if len(fin_candidates) >= 2:
            is_pub_contaminated, pub_idxs, _priv_idxs = _classify_public_anchor_contamination(
                scan_text, fin_candidates
            )
            if is_pub_contaminated:
                public_anchor_indices = pub_idxs
                if numeric_profile == "auto_intent":
                    effective_profile = "tier_symbolic"
                    public_anchor_escalated = True

        # 3.5 V4.0 RootGuard / DP3 Cross-Session Privacy Budget Accounting
        privacy_budget_escalated = False
        privacy_budget_max_exposures = 0
        budget_active = (
            cross_session_budget_limit is not None
            or policy is not None
            or budget_accountant is not None
            or bool(getattr(vault, "_privacy_budget_active", False))
        )
        eff_budget_limit = 3
        if cross_session_budget_limit is not None:
            eff_budget_limit = max(0, int(cross_session_budget_limit))
        elif policy is not None:
            eff_budget_limit = max(0, int(getattr(policy, "cross_session_budget_limit", 3)))
        else:
            try:
                from app.config import settings

                eff_budget_limit = max(0, int(getattr(settings.policy, "cross_session_budget_limit", 3)))
            except Exception:
                eff_budget_limit = 3

        acct = budget_accountant if budget_accountant is not None else getattr(vault, "_budget_accountant", None)
        if fin_candidates and effective_profile != "tier_symbolic" and budget_active and acct is not None and eff_budget_limit > 0:
            budget_anchors: list[tuple[str, float]] = []
            for cand in fin_candidates:
                budget_anchors.append((cand.family, cand.base_val))
                if cand.range_lo_val is not None:
                    budget_anchors.append((cand.family, cand.range_lo_val * cand.range_lo_mult))
            b_dec = acct.check_and_record_exposures(
                session_id=vault.session_id,
                anchors=budget_anchors,
                budget_limit=eff_budget_limit,
            )
            privacy_budget_max_exposures = b_dec.max_exposures
            eff_budget_limit = b_dec.budget_limit
            if b_dec.escalate_to_papillon:
                effective_profile = "tier_symbolic"
                privacy_budget_escalated = True

        # Pick FX-normalized primary anchor for magnitude tier labeling
        primary_cand: _FinCandidate | None = None
        if fin_candidates:
            macro_cands = [c for c in fin_candidates if c.family not in UNIT_PRICE_FAMILIES]
            primary_cand = (
                max(macro_cands, key=lambda c: c.fx_norm_base_val)
                if macro_cands
                else fin_candidates[0]
            )
            if not vault.magnitude_tier:
                vault.magnitude_tier = primary_cand.full_tier

        active_currency_scaled = False
        delegation_footer = ""
        scale_factor_out: float | None = None

        if fin_candidates and effective_profile == "tier_symbolic":
            # PAPILLON-inspired Coarse-Tier Symbolic Delegation (0 exact amounts leave intranet)
            vault.numeric_profile = "tier_symbolic"
            vault.factor_locked = True
            vault._dirty = True
            allocated_slots: list[tuple[_FinCandidate, str]] = []
            for cand in fin_candidates:
                if cand.range_lo_val is not None:
                    lo_is_neg = cand.range_lo_val < 0
                    lo_slot_text = cand.range_lo_surface.lstrip("-").strip()
                    hi_slot_text = f"{cand.raw_num}{cand.sep}{cand.unit}"
                    slot_lo = vault.allocate_symbolic_slot(lo_slot_text)
                    slot_hi = vault.allocate_symbolic_slot(hi_slot_text)
                    allocated_slots.append((cand, slot_hi))
                    lo_prefix = "-" if lo_is_neg else ""
                    replacement = f"{lo_prefix}{slot_lo}{cand.range_dash}{slot_hi}（{cand.short_tier}）"
                    spans.append(
                        _ReplacementSpan(
                            start=cand.start,
                            end=cand.end,
                            original=cand.raw_surface,
                            replacement=replacement,
                            mapping=CloakMappingItem(
                                kind="symbolic",
                                original=cand.raw_surface,
                                cloaked=f"{lo_prefix}{slot_lo}{cand.range_dash}{slot_hi}",
                                unit=cand.unit,
                                factor=None,
                                category=cand.family,
                                tier_label=cand.short_tier,
                            ),
                        )
                    )
                elif cand.orig_val < 0:
                    # Preserve negative sign in tier_symbolic: `-3.2亿元` -> `-[[FIN_1]]（亏损/负值数亿级盘面）`
                    pos_surf = cand.raw_surface.lstrip("-负").strip()
                    slot = vault.allocate_symbolic_slot(pos_surf)
                    allocated_slots.append((cand, f"-{slot}"))
                    neg_tier = f"亏损/负值{cand.short_tier}"
                    replacement = f"-{slot}（{neg_tier}）"
                    spans.append(
                        _ReplacementSpan(
                            start=cand.start,
                            end=cand.end,
                            original=cand.raw_surface,
                            replacement=replacement,
                            mapping=CloakMappingItem(
                                kind="symbolic",
                                original=cand.raw_surface,
                                cloaked=f"-{slot}",
                                unit=cand.unit,
                                factor=None,
                                category=cand.family,
                                tier_label=neg_tier,
                            ),
                        )
                    )
                else:
                    slot = vault.allocate_symbolic_slot(cand.raw_surface)
                    allocated_slots.append((cand, slot))
                    replacement = f"{slot}（{cand.short_tier}）"
                    spans.append(
                        _ReplacementSpan(
                            start=cand.start,
                            end=cand.end,
                            original=cand.raw_surface,
                            replacement=replacement,
                            mapping=CloakMappingItem(
                                kind="symbolic",
                                original=cand.raw_surface,
                                cloaked=slot,
                                unit=cand.unit,
                                factor=None,
                                category=cand.family,
                                tier_label=cand.short_tier,
                            ),
                        )
                    )

            if append_delegation_brief and len(text.strip()) >= 12 and primary_cand is not None:
                delegation_footer = self._build_papillon_brief(
                    allocated_slots=allocated_slots,
                    primary_cand=primary_cand,
                    vault=vault,
                    scan_text=scan_text,
                    growth_pcts=growth_pcts,
                    public_anchor_escalated=public_anchor_escalated,
                    public_anchor_indices=public_anchor_indices,
                    papillon_ratio_mode=eff_ratio_mode,
                )
        else:
            # Linear Conformal Scaling (wide_anonymous or same_magnitude with tier boundary guard)
            if fin_candidates and not vault.factor_locked:
                if effective_profile == "same_magnitude":
                    all_fv: list[tuple[str, float]] = []
                    for c in fin_candidates:
                        all_fv.append((c.family, c.base_val))
                        if c.range_lo_val is not None:
                            all_fv.append((c.family, c.range_lo_val * c.range_lo_mult))
                    vault.scale_factor = generate_same_magnitude_scale_factor(all_fv)
                vault.numeric_profile = effective_profile
                vault.factor_locked = True
                vault._dirty = True

            k = vault.scale_factor
            scale_factor_out = k if fin_candidates else vault.scale_factor
            for cand in fin_candidates:
                if cand.range_lo_val is not None:
                    # Cloak BOTH lower and upper range bounds with the EXACT SAME factor k!
                    scaled_lo = cand.range_lo_val * k
                    scaled_hi = cand.orig_val * k
                    lo_str = format_scaled_number(scaled_lo, cand.range_lo_decimals, cand.range_lo_commas)
                    hi_str = format_scaled_number(scaled_hi, cand.orig_decimals, cand.use_commas)
                    replacement = f"{lo_str}{cand.range_lo_unit}{cand.range_dash}{hi_str}{cand.sep}{cand.unit}"

                    lo_unit_key = cand.range_lo_unit if cand.range_lo_unit else cand.unit
                    vault.record_numeric_anchor(
                        family=cand.family,
                        orig_base=cand.range_lo_val * cand.range_lo_mult,
                        scaled_base=scaled_lo * cand.range_lo_mult,
                        orig_decimals=cand.range_lo_decimals,
                        orig_text=cand.range_lo_surface,
                        orig_display=cand.range_lo_val,
                        scaled_display=scaled_lo,
                        unit=lo_unit_key,
                        from_external_cue=cand.from_external_cue,
                    )
                    vault.record_numeric_anchor(
                        family=cand.family,
                        orig_base=cand.base_val,
                        scaled_base=scaled_hi * cand.mult,
                        orig_decimals=cand.orig_decimals,
                        orig_text=f"{cand.raw_num}{cand.sep}{cand.unit}",
                        orig_display=cand.orig_val,
                        scaled_display=scaled_hi,
                        unit=cand.unit,
                        from_external_cue=cand.from_external_cue,
                    )
                    active_currency_scaled = True
                    spans.append(
                        _ReplacementSpan(
                            start=cand.start,
                            end=cand.end,
                            original=cand.raw_surface,
                            replacement=replacement,
                            mapping=CloakMappingItem(
                                kind="numeric",
                                original=cand.raw_surface,
                                cloaked=replacement,
                                unit=cand.unit,
                                factor=k,
                                category=cand.family,
                                tier_label=cand.short_tier if effective_profile == "same_magnitude" else "",
                            ),
                        )
                    )
                else:
                    scaled_val = cand.orig_val * k
                    if cand.prefix_sym:
                        neg_p = "-" if scaled_val < 0 else ""
                        mag_str = format_scaled_number(abs(scaled_val), cand.orig_decimals, cand.use_commas)
                        replacement = f"{neg_p}{cand.prefix_sym}{cand.sep}{mag_str}{cand.suffix_sep}{cand.unit}"
                        anchor_unit = f"{cand.prefix_sym}{cand.unit}"
                    else:
                        scaled_num_str = format_scaled_number(scaled_val, cand.orig_decimals, cand.use_commas)
                        replacement = f"{scaled_num_str}{cand.sep}{cand.unit}"
                        anchor_unit = cand.unit

                    vault.record_numeric_anchor(
                        family=cand.family,
                        orig_base=cand.base_val,
                        scaled_base=scaled_val * cand.mult,
                        orig_decimals=cand.orig_decimals,
                        orig_text=cand.raw_surface,
                        orig_display=cand.orig_val,
                        scaled_display=scaled_val,
                        unit=anchor_unit,
                        from_external_cue=cand.from_external_cue,
                    )
                    active_currency_scaled = True

                    spans.append(
                        _ReplacementSpan(
                            start=cand.start,
                            end=cand.end,
                            original=cand.raw_surface,
                            replacement=replacement,
                            mapping=CloakMappingItem(
                                kind="numeric",
                                original=cand.raw_surface,
                                cloaked=replacement,
                                unit=anchor_unit,
                                factor=k,
                                category=cand.family,
                                tier_label=cand.short_tier if effective_profile == "same_magnitude" else "",
                            ),
                        )
                    )

        # Sort spans by (start, -length) so longer spans always beat shorter prefixes!
        spans.sort(key=lambda sp: (sp.start, -(sp.end - sp.start)))
        out_parts: list[str] = []
        cursor = 0
        mappings: list[CloakMappingItem] = []
        for sp in spans:
            if sp.start < cursor:
                continue
            out_parts.append(text[cursor : sp.start])
            out_parts.append(sp.replacement)
            cursor = sp.end
            mappings.append(sp.mapping)
        out_parts.append(text[cursor:])
        if delegation_footer:
            out_parts.append(delegation_footer)

        cloaked_text = "".join(out_parts)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return CloakResult(
            session_id=vault.session_id,
            scale_factor=scale_factor_out,
            cloaked_text=cloaked_text,
            mappings=mappings,
            active_currency_scaled=active_currency_scaled,
            numeric_profile=numeric_profile,
            effective_profile=effective_profile,
            magnitude_tier=vault.magnitude_tier,
            reporting_intent=reporting_intent,
            privacy_budget_escalated=privacy_budget_escalated,
            privacy_budget_max_exposures=privacy_budget_max_exposures,
            privacy_budget_limit=eff_budget_limit,
            public_anchor_escalated=public_anchor_escalated,
            fpe_token_count=fpe_token_count,
            cloak_ms=elapsed_ms,
        )

    def _build_papillon_brief(
        self,
        *,
        allocated_slots: list[tuple[_FinCandidate, str]],
        primary_cand: _FinCandidate,
        vault: SessionVault,
        scan_text: str,
        growth_pcts: list[float] | None = None,
        public_anchor_escalated: bool = False,
        public_anchor_indices: set[int] | None = None,
        papillon_ratio_mode: PapillonRatioMode = "exact",
    ) -> str:
        """Build a zero-exact-number PAPILLON delegation brief containing ONLY coarse magnitude
        tiers, semantically verified base-unit ratios (exact or coarse 10%-width bands), and
        locally pre-computed symbolic slots."""
        use_band = papillon_ratio_mode == "band"
        pub_idxs = public_anchor_indices or set()
        escalation_line = (
            "- 防护升级：触发已知明文公开锚点防护：自动升档 PAPILLON 零精确数值出境"
            "（阻断公开年报/历史披露锚点与内部未公开数值共享线性因子 k 或暴露跨口径精确比值）\n"
            if (public_anchor_escalated and not use_band)
            else ""
        )
        grouped: dict[str, list[_FinCandidate]] = {}
        private_cands: list[_FinCandidate] = []
        for idx, (cand, _) in enumerate(allocated_slots):
            if idx in pub_idxs:
                continue
            private_cands.append(cand)
            if cand.family not in UNIT_PRICE_FAMILIES:
                grouped.setdefault(cand.family, []).append(cand)

        eff_primary = primary_cand
        if pub_idxs and private_cands:
            priv_macro = [c for c in private_cands if c.family not in UNIT_PRICE_FAMILIES]
            eff_primary = (
                max(priv_macro, key=lambda c: c.fx_norm_base_val)
                if priv_macro
                else private_cands[0]
            )

        primary_group: list[_FinCandidate] | None = None
        if eff_primary.family in grouped and len(grouped[eff_primary.family]) >= 2:
            primary_group = grouped[eff_primary.family]
        else:
            for group in grouped.values():
                if len(group) >= 2:
                    primary_group = group
                    break

        input_slots = [slot for _, slot in allocated_slots]
        extra_pcts = [p for p in (growth_pcts or []) if abs(p - 10.0) > 1e-4][:2]

        def _fmt_slot_val(v: float, sep: str, unit: str, prefix_sym: str = "") -> str:
            if prefix_sym:
                neg_s = "-" if v < 0 else ""
                return f"{neg_s}{prefix_sym}{abs(v):.2f}{unit}"
            return f"{v:.2f}{sep}{unit}"

        def _register_extra_pct_slots(
            base_val: float,
            inc_base_val: float,
            disp_mult: float,
            sep: str,
            unit: str,
            derived_slots: list[str],
            prefix_sym: str = "",
        ) -> str:
            clauses: list[str] = []
            for p in extra_pcts:
                suf = _pct_slot_suffix(p)
                inc_v = (inc_base_val * (p / 100.0)) / disp_mult
                proj_v = (base_val * (1.0 + p / 100.0)) / disp_mult
                if p < 0:
                    s_dec = vault.register_symbolic_slot(f"FIN_DEC{suf}", _fmt_slot_val(inc_v, sep, unit, prefix_sym))
                    s_proj = vault.register_symbolic_slot(f"FIN_PROJ_DEC{suf}", _fmt_slot_val(proj_v, sep, unit, prefix_sym))
                    derived_slots.extend([s_dec, s_proj])
                    clauses.append(
                        f"按 {_pct_display(p)} 降幅折算变动占位符为 {s_dec}、目标规模占位符为 {s_proj}"
                    )
                else:
                    s_inc = vault.register_symbolic_slot(f"FIN_INC{suf}", _fmt_slot_val(inc_v, sep, unit, prefix_sym))
                    s_proj = vault.register_symbolic_slot(f"FIN_PROJ{suf}", _fmt_slot_val(proj_v, sep, unit, prefix_sym))
                    derived_slots.extend([s_inc, s_proj])
                    clauses.append(
                        f"按 {_pct_display(p)} 增长折算增量占位符为 {s_inc}、目标规模占位符为 {s_proj}"
                    )
            return ("；" + "；".join(clauses)) if clauses else ""

        if primary_group is not None:
            anchor_ref = max(primary_group, key=lambda c: abs(c.base_val))
            sep = anchor_ref.sep
            unit = anchor_ref.unit
            disp_mult = anchor_ref.mult
            pref_sym = anchor_ref.prefix_sym

            rev_cands = [c for c in primary_group if c.role == "revenue"]
            cost_cands = [c for c in primary_group if c.role == "cost"]
            has_profit = any(c.role == "profit" for c in primary_group)
            has_rev_and_cost = bool(rev_cands) and bool(cost_cands)

            is_rev_cost_pair = (
                len(rev_cands) == 1
                and len(cost_cands) == 1
                and (
                    len(primary_group) == 2
                    or all(c.role in {"revenue", "cost", "profit"} for c in primary_group)
                )
                and _are_compatible_rev_cost_pair(rev_cands[0], cost_cands[0], scan_text)
            )

            derived_slots: list[str] = []

            if is_rev_cost_pair:
                rev_c = rev_cands[0]
                cost_c = cost_cands[0]
                rev_base = rev_c.base_val
                cost_base = cost_c.base_val
                diff_base = rev_base - cost_base
                margin_pct = (diff_base / rev_base * 100.0) if abs(rev_base) > 1e-12 else 0.0
                cost_pct = (cost_base / rev_base * 100.0) if abs(rev_base) > 1e-12 else 0.0
                inc10_base = diff_base * 0.10

                out_unit = rev_c.unit
                out_sep = rev_c.sep
                out_mult = rev_c.mult
                out_pref = rev_c.prefix_sym
                diff_disp = diff_base / out_mult
                inc10_disp = inc10_base / out_mult

                slot_diff = vault.register_symbolic_slot("FIN_DIFF", _fmt_slot_val(diff_disp, out_sep, out_unit, out_pref))
                slot_inc10 = vault.register_symbolic_slot("FIN_INC10", _fmt_slot_val(inc10_disp, out_sep, out_unit, out_pref))
                derived_slots.append(slot_diff)
                wan_clause = ""
                if rev_c.family == "CNY" and out_unit in {"亿元", "亿元人民币", "个亿", "亿"}:
                    slot_diff_wan = vault.register_symbolic_slot(
                        "FIN_DIFF_WAN", f"{diff_base / 1e4:,.0f}万元"
                    )
                    derived_slots.append(slot_diff_wan)
                    wan_clause = f"（折合万元占位符 {slot_diff_wan}）"
                derived_slots.append(slot_inc10)
                extra_pct_clause = _register_extra_pct_slots(
                    rev_base, diff_base, out_mult, out_sep, out_unit, derived_slots, out_pref
                )

                if use_band:
                    slot_margin_pct = vault.register_symbolic_slot("FIN_MARGIN_PCT", f"{margin_pct:.2f}%")
                    slot_cost_pct = vault.register_symbolic_slot("FIN_COST_PCT", f"{cost_pct:.2f}%")
                    derived_slots.extend([slot_margin_pct, slot_cost_pct])
                    m_band = _format_coarse_ratio_band(margin_pct)
                    c_band = _format_coarse_ratio_band(cost_pct)
                    all_slots_text = "、".join(input_slots + derived_slots)
                    return (
                        "\n\n【占位符格式要求】\n"
                        f"- 业务体量档位：{eff_primary.full_tier}\n"
                        f"- 预置占位符：核心差额/毛利 {slot_diff}{wan_clause}，"
                        f"毛利率 {slot_margin_pct}（{m_band}），成本占比 {slot_cost_pct}（{c_band}），"
                        f"10% 规模增量 {slot_inc10}{extra_pct_clause}。\n"
                        f"- 输出约束：请基于“{eff_primary.short_tier}”及毛利率处于“{m_band}”撰写分析与建议，"
                        f"引用具体金额或比率时原样保留占位符 {all_slots_text}，切勿编造具体数字。"
                    )

                all_slots_text = "、".join(input_slots + derived_slots)
                return (
                    "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
                    f"{escalation_line}"
                    f"- 主体体量档位：{eff_primary.full_tier}\n"
                    f"- 本地精确预计算：核心差额/毛利占位符为 {slot_diff}{wan_clause}，"
                    f"对应差额比率/毛利率为 {margin_pct:.2f}%（成本占比 {cost_pct:.2f}%）；"
                    f"若规模提升 10%，增量贡献占位符为 {slot_inc10}{extra_pct_clause}。\n"
                    f"- 回复要求：请严格立足“{eff_primary.short_tier}”体量与精确比率（{margin_pct:.2f}%）"
                    f"撰写管理层评价与建议，凡提及具体金额处请原样保留占位符 {all_slots_text}，"
                    "切勿自行编造数字，内网网关将在流式返回时无损回填真实精确值。"
                )

            # NEVER fabricate an additive [[FIN_SUM]] across incompatible P&L lines (e.g. revenue + cost + R&D expense,
            # or any multi-anchor group containing a profit anchor)!
            if has_profit or has_rev_and_cost:
                ref_base = rev_cands[0].base_val if len(rev_cands) == 1 else anchor_ref.base_val
                ratio_vals = [
                    (c.base_val / ref_base * 100.0) if abs(ref_base) > 1e-12 else 0.0
                    for c in primary_group
                ]
                ratios_txt = " / ".join(f"{rv:.2f}%" for rv in ratio_vals)
                margin_note = ""
                margin_band_note = ""
                if (
                    len(rev_cands) == 1
                    and len(cost_cands) == 1
                    and _are_compatible_rev_cost_pair(rev_cands[0], cost_cands[0], scan_text)
                ):
                    diff_b = rev_cands[0].base_val - cost_cands[0].base_val
                    m_pct = (diff_b / rev_cands[0].base_val * 100.0) if abs(rev_cands[0].base_val) > 1e-12 else 0.0
                    slot_diff = vault.register_symbolic_slot(
                        "FIN_DIFF", _fmt_slot_val(diff_b / disp_mult, sep, unit, pref_sym)
                    )
                    derived_slots.append(slot_diff)
                    margin_note = f"，毛利占位符 {slot_diff}（毛利率 {m_pct:.2f}%）"
                    if use_band:
                        slot_mp = vault.register_symbolic_slot("FIN_MARGIN_PCT", f"{m_pct:.2f}%")
                        derived_slots.append(slot_mp)
                        margin_band_note = f"，毛利 {slot_diff}（毛利率 {slot_mp}，{_format_coarse_ratio_band(m_pct)}）"
                inc10_disp = (ref_base * 0.10) / disp_mult
                proj10_disp = (ref_base * 1.10) / disp_mult
                slot_inc10 = vault.register_symbolic_slot("FIN_INC10", _fmt_slot_val(inc10_disp, sep, unit, pref_sym))
                slot_proj10 = vault.register_symbolic_slot("FIN_PROJ10", _fmt_slot_val(proj10_disp, sep, unit, pref_sym))
                derived_slots.extend([slot_inc10, slot_proj10])
                extra_pct_clause = _register_extra_pct_slots(
                    ref_base, ref_base, disp_mult, sep, unit, derived_slots, pref_sym
                )
                if use_band:
                    band_items: list[str] = []
                    for r_idx, rv in enumerate(ratio_vals, start=1):
                        r_slot = vault.register_symbolic_slot(f"FIN_RATIO_{r_idx}_PCT", f"{rv:.2f}%")
                        derived_slots.append(r_slot)
                        band_items.append(f"{r_slot}（{_format_coarse_ratio_band(rv)}）")
                    bands_txt = " / ".join(band_items)
                    all_slots_text = "、".join(input_slots + derived_slots)
                    return (
                        "\n\n【占位符格式要求】\n"
                        f"- 业务体量档位：{eff_primary.full_tier}\n"
                        f"- 预置占位符：共 {len(primary_group)} 项损益关联指标，相对主项比率区间为 {bands_txt}{margin_band_note}；"
                        f"主项 10% 增长增量 {slot_inc10}、目标主项 {slot_proj10}{extra_pct_clause}。\n"
                        f"- 输出约束：请基于“{eff_primary.short_tier}”与上述比率区间撰写分析，"
                        f"引用具体金额或比率时原样保留占位符 {all_slots_text}，切勿跨口径相加或编造具体数字。"
                    )
                all_slots_text = "、".join(input_slots + derived_slots)
                return (
                    "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
                    f"{escalation_line}"
                    f"- 主体体量档位：{eff_primary.full_tier}\n"
                    f"- 本地精确预计算：共 {len(primary_group)} 项损益关联指标，相对主项的比例分别为 {ratios_txt}{margin_note}；"
                    f"按主项 10% 增长折算增量占位符为 {slot_inc10}、目标主项占位符为 {slot_proj10}{extra_pct_clause}。\n"
                    f"- 回复要求：请严格立足“{eff_primary.short_tier}”体量与各项相对比例（{ratios_txt}）"
                    f"撰写经营分析与管理层建议，凡提及具体金额处请原样保留占位符 {all_slots_text}，"
                    "切勿将营收/成本/费用/利润跨口径相加或自行编造数字，内网网关将在流式返回时无损回填真实精确值。"
                )

            # Same-role or non-rev/cost multi-anchor comparison in unified base units
            base_vals = [c.base_val for c in primary_group]
            total_sum_base = sum(base_vals)
            slot_sum = vault.register_symbolic_slot(
                "FIN_SUM", _fmt_slot_val(total_sum_base / disp_mult, sep, unit, pref_sym)
            )
            derived_slots.append(slot_sum)

            if len(primary_group) == 2:
                a_base, b_base = base_vals[0], base_vals[1]
                diff_base = abs(a_base - b_base)
                slot_diff = vault.register_symbolic_slot(
                    "FIN_DIFF", _fmt_slot_val(diff_base / disp_mult, sep, unit, pref_sym)
                )
                derived_slots.append(slot_diff)
                share_a = (a_base / total_sum_base * 100.0) if abs(total_sum_base) > 1e-12 else 0.0
                share_b = (b_base / total_sum_base * 100.0) if abs(total_sum_base) > 1e-12 else 0.0
                ratio_ab = (a_base / b_base) if abs(b_base) > 1e-12 else 0.0
                inc10_disp = (total_sum_base * 0.10) / disp_mult
                proj10_disp = (total_sum_base * 1.10) / disp_mult
                slot_inc10 = vault.register_symbolic_slot("FIN_INC10", _fmt_slot_val(inc10_disp, sep, unit, pref_sym))
                slot_proj10 = vault.register_symbolic_slot("FIN_PROJ10", _fmt_slot_val(proj10_disp, sep, unit, pref_sym))
                derived_slots.extend([slot_inc10, slot_proj10])
                extra_pct_clause = _register_extra_pct_slots(
                    total_sum_base, total_sum_base, disp_mult, sep, unit, derived_slots, pref_sym
                )
                if use_band:
                    sa_slot = vault.register_symbolic_slot("FIN_SHARE_A_PCT", f"{share_a:.2f}%")
                    sb_slot = vault.register_symbolic_slot("FIN_SHARE_B_PCT", f"{share_b:.2f}%")
                    derived_slots.extend([sa_slot, sb_slot])
                    sa_band = _format_coarse_ratio_band(share_a)
                    sb_band = _format_coarse_ratio_band(share_b)
                    all_slots_text = "、".join(input_slots + derived_slots)
                    return (
                        "\n\n【占位符格式要求】\n"
                        f"- 业务体量档位：{eff_primary.full_tier}\n"
                        f"- 预置占位符：合计 {slot_sum}，差值 {slot_diff}，"
                        f"两项占比分别为 {sa_slot}（{sa_band}）与 {sb_slot}（{sb_band}）；"
                        f"10% 合计增量 {slot_inc10}、目标合计 {slot_proj10}{extra_pct_clause}。\n"
                        f"- 输出约束：请基于“{eff_primary.short_tier}”与上述占比区间撰写对比分析，"
                        f"引用具体金额或比率时原样保留占位符 {all_slots_text}，切勿编造具体数字。"
                    )
                all_slots_text = "、".join(input_slots + derived_slots)
                return (
                    "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
                    f"{escalation_line}"
                    f"- 主体体量档位：{eff_primary.full_tier}\n"
                    f"- 本地精确预计算：两项合计占位符为 {slot_sum}，两项差值占位符为 {slot_diff}，"
                    f"两项比值为 {ratio_ab:.2f}（占比分别为 {share_a:.2f}% 与 {share_b:.2f}%）；"
                    f"按 10% 增长折算合计增量占位符为 {slot_inc10}、目标合计占位符为 {slot_proj10}{extra_pct_clause}。\n"
                    f"- 回复要求：请严格立足“{eff_primary.short_tier}”体量与精确占比（{share_a:.2f}% / {share_b:.2f}%）"
                    f"撰写对比分析与管理层建议，凡提及具体金额处请原样保留占位符 {all_slots_text}，"
                    "切勿自行编造数字或臆测收支差额，内网网关将在流式返回时无损回填真实精确值。"
                )

            diff_base = max(base_vals) - min(base_vals)
            slot_diff = vault.register_symbolic_slot(
                "FIN_DIFF", _fmt_slot_val(diff_base / disp_mult, sep, unit, pref_sym)
            )
            derived_slots.append(slot_diff)
            share_vals = [
                (v / total_sum_base * 100.0) if abs(total_sum_base) > 1e-12 else 0.0
                for v in base_vals
            ]
            shares_txt = " / ".join(f"{sv:.2f}%" for sv in share_vals)
            inc10_disp = (total_sum_base * 0.10) / disp_mult
            proj10_disp = (total_sum_base * 1.10) / disp_mult
            slot_inc10 = vault.register_symbolic_slot("FIN_INC10", _fmt_slot_val(inc10_disp, sep, unit, pref_sym))
            slot_proj10 = vault.register_symbolic_slot("FIN_PROJ10", _fmt_slot_val(proj10_disp, sep, unit, pref_sym))
            derived_slots.extend([slot_inc10, slot_proj10])
            extra_pct_clause = _register_extra_pct_slots(
                total_sum_base, total_sum_base, disp_mult, sep, unit, derived_slots, pref_sym
            )
            if use_band:
                s_items: list[str] = []
                for s_idx, sv in enumerate(share_vals, start=1):
                    s_slot = vault.register_symbolic_slot(f"FIN_SHARE_{s_idx}_PCT", f"{sv:.2f}%")
                    derived_slots.append(s_slot)
                    s_items.append(f"{s_slot}（{_format_coarse_ratio_band(sv)}）")
                s_bands_txt = " / ".join(s_items)
                all_slots_text = "、".join(input_slots + derived_slots)
                return (
                    "\n\n【占位符格式要求】\n"
                    f"- 业务体量档位：{eff_primary.full_tier}\n"
                    f"- 预置占位符：共 {len(primary_group)} 项指标，合计 {slot_sum}，极差 {slot_diff}，"
                    f"占比区间分别为 {s_bands_txt}；10% 合计增量 {slot_inc10}、目标合计 {slot_proj10}{extra_pct_clause}。\n"
                    f"- 输出约束：请基于“{eff_primary.short_tier}”与上述结构占比区间撰写分析，"
                    f"引用具体金额或比率时原样保留占位符 {all_slots_text}，切勿编造具体数字。"
                )
            all_slots_text = "、".join(input_slots + derived_slots)
            return (
                "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
                f"{escalation_line}"
                f"- 主体体量档位：{eff_primary.full_tier}\n"
                f"- 本地精确预计算：共 {len(primary_group)} 项同量纲指标，合计占位符为 {slot_sum}，"
                f"极差占位符为 {slot_diff}，各项占比分别为 {shares_txt}；"
                f"按 10% 增长折算合计增量占位符为 {slot_inc10}、目标合计占位符为 {slot_proj10}{extra_pct_clause}。\n"
                f"- 回复要求：请严格立足“{eff_primary.short_tier}”体量与各项结构占比（{shares_txt}）"
                f"撰写对比分析与管理层建议，凡提及具体金额处请原样保留占位符 {all_slots_text}，"
                "切勿自行编造数字，内网网关将在流式返回时无损回填真实精确值。"
            )

        # Single-amount delegation (also used when public-anchor guard isolates a single private anchor)
        qtr_val = eff_primary.orig_val / 4.0
        inc10_val = eff_primary.orig_val * 0.10
        proj10_val = eff_primary.orig_val * 1.10
        slot_qtr = vault.register_symbolic_slot(
            "FIN_QTR", _fmt_slot_val(qtr_val, eff_primary.sep, eff_primary.unit, eff_primary.prefix_sym)
        )
        slot_inc10 = vault.register_symbolic_slot(
            "FIN_INC10", _fmt_slot_val(inc10_val, eff_primary.sep, eff_primary.unit, eff_primary.prefix_sym)
        )
        slot_proj10 = vault.register_symbolic_slot(
            "FIN_PROJ10", _fmt_slot_val(proj10_val, eff_primary.sep, eff_primary.unit, eff_primary.prefix_sym)
        )
        derived_slots = [slot_qtr, slot_inc10, slot_proj10]
        extra_pct_clause = _register_extra_pct_slots(
            eff_primary.base_val,
            eff_primary.base_val,
            eff_primary.mult,
            eff_primary.sep,
            eff_primary.unit,
            derived_slots,
            eff_primary.prefix_sym,
        )
        all_slots_text = "、".join(input_slots + derived_slots)
        if use_band:
            return (
                "\n\n【占位符格式要求】\n"
                f"- 业务体量档位：{eff_primary.full_tier}\n"
                f"- 预置占位符：单季均摊 {slot_qtr}，10% 增长增量 {slot_inc10}、"
                f"目标总规模 {slot_proj10}{extra_pct_clause}。\n"
                f"- 输出约束：请结合“{eff_primary.short_tier}”体量撰写评价与建议，"
                f"引用具体金额时原样保留占位符 {all_slots_text}，切勿编造具体数字。"
            )
        return (
            "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
            f"{escalation_line}"
            f"- 主体体量档位：{eff_primary.full_tier}\n"
            f"- 本地精确预计算：单季均摊占位符为 {slot_qtr}，按 10% 增长折算增量占位符为 {slot_inc10}、"
            f"目标总规模占位符为 {slot_proj10}{extra_pct_clause}。\n"
            f"- 回复要求：请严格结合“{eff_primary.short_tier}”的盘面体量撰写管理层定性评价与战略建议，"
            f"凡涉及具体金额处请原样保留占位符 {all_slots_text}，切勿自行编造数字，内网网关将在返回时无损回填真实精确值。"
        )
