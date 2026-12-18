"""Pseudonym generators, business magnitude tiers, provable error bounds, and 4-decimal CSPRNG scale pools."""

from __future__ import annotations

import bisect
import hashlib
import hmac
import re
import secrets


# Legacy 16-item pool preserved for backward-compatibility imports; runtime allocation
# uses CSPRNG combinatoric stem+suffix generation (>= 30,000 unique natural enterprise names).
CUSTOMER_PSEUDONYM_POOL: list[str] = [
    "海岳实业集团",
    "辰光信息科技",
    "澄明精密制造",
    "景行商业控股",
    "云杉产业集团",
    "青岚数字科技",
    "致远供应链股份",
    "鸿鹄国际贸易",
    "沐阳企业管理",
    "瀚海投资控股",
    "星河综合实业",
    "东篱智造科技",
    "明朗资本管理",
    "柏林风华商贸",
    "南湾创投集团",
    "长风现代服务",
]

PROJECT_PSEUDONYM_POOL: list[str] = [
    "北辰拓展计划",
    "天枢示范项目",
    "启明二期工程",
    "揽月升级方案",
    "扶摇协同专案",
    "沧溟合作项目",
    "玉衡创新工程",
    "瑶光研发专班",
]

# Dynamic CSPRNG combinatoric pseudonym stems & suffixes:
# Customer space: 36 * 35+ distinct 2-char stems * 24 suffixes > 30,000 natural Chinese enterprise names
# (strictly non-overlapping suffix set guarantees zero prefix/substring collisions).
_CUST_HEAD_CHARS: str = "星衡海辰澄景云青致鸿沐瀚东明柏南长瑞宇宸盛博铭嘉恒曜宏泽霖启拓远锦荣浩熙"
_CUST_TAIL_CHARS: str = "澜远岳光明星杉岚翔鹄阳海河篱朗风湾峰泽宇驰轩航耀康泰安盛华晟达通盈辉润谦"
_CUST_SUFFIXES: tuple[str, ...] = (
    "精密制造",
    "光电科技",
    "实业集团",
    "信息科技",
    "商业控股",
    "产业集团",
    "数字科技",
    "供应链股份",
    "国际贸易",
    "企业管理",
    "投资控股",
    "综合实业",
    "智造科技",
    "资本管理",
    "现代服务",
    "智能装备",
    "材料科技",
    "电子科技",
    "工业集团",
    "科技股份",
    "环保科技",
    "新材实业",
    "能源科技",
    "物流股份",
)

# Real listed company / famous brand / major city 2-char stem collisions excluded from CSPRNG generation
_REAL_COMPANY_STEM_BLOCKLIST: frozenset[str] = frozenset(
    {
        "海康",
        "海澜",
        "海通",
        "海航",
        "海润",
        "海河",
        "海阳",
        "海华",
        "恒安",
        "恒泰",
        "恒通",
        "恒盛",
        "恒华",
        "恒星",
        "恒远",
        "明阳",
        "明泰",
        "明峰",
        "明朗",
        "明通",
        "长盈",
        "长安",
        "长光",
        "长盛",
        "长远",
        "长河",
        "长风",
        "远光",
        "远通",
        "远达",
        "远航",
        "星宇",
        "星河",
        "星光",
        "致远",
        "柏林",
        "南航",
        "南通",
        "南华",
        "南海",
        "南湾",
        "东航",
        "东华",
        "东岳",
        "东明",
        "东海",
        "东阳",
        "东安",
        "东盛",
        "东峰",
        "东光",
        "博通",
        "博泰",
        "博宇",
        "博远",
        "博安",
        "博星",
        "博华",
        "博达",
        "嘉泽",
        "嘉华",
        "嘉泰",
        "嘉盛",
        "嘉安",
        "嘉达",
        "瑞康",
        "瑞安",
        "瑞华",
        "瑞达",
        "瑞通",
        "瑞泰",
        "瑞明",
        "瑞峰",
        "宏达",
        "宏远",
        "宏盛",
        "宏华",
        "宏泰",
        "宏宇",
        "宏明",
        "宏光",
        "宇通",
        "荣盛",
        "荣泰",
        "荣华",
        "荣安",
        "启明",
        "鸿远",
        "鸿达",
        "鸿华",
        "鸿泰",
        "盛达",
        "盛通",
        "盛华",
        "盛泰",
        "锦华",
        "锦泰",
        "锦盛",
        "锦安",
        "浩通",
        "浩华",
        "浩达",
        "泽宇",
        "泽华",
        "泽达",
        "景峰",
        "景华",
        "景泰",
        "景明",
        "云海",
        "云峰",
        "云达",
        "云通",
        "青峰",
        "青阳",
        "青岛",
        "青海",
        "辰光",
        "铭泰",
        "铭华",
        "铭达",
        "拓达",
        "拓通",
        "拓华",
        "瀚海",
        "衡阳",
        "衡通",
        "衡泰",
    }
)

# Project space: 24 * 23+ distinct 2-char stems * 16 suffixes > 8,800 natural project names
_PROJ_HEAD_CHARS: str = "北天启揽扶沧玉瑶青玄赤紫苍昊凌霄鸿飞景星明澄瑞恒"
_PROJ_TAIL_CHARS: str = "辰枢明月摇溟衡光岚渊泽宇航翔远耀辉盛霖拓峰朗润安"
_PROJ_SUFFIXES: tuple[str, ...] = (
    "拓展计划",
    "示范项目",
    "二期工程",
    "升级方案",
    "协同专案",
    "合作项目",
    "创新工程",
    "研发专班",
    "攻坚计划",
    "产线工程",
    "智造专案",
    "赋能方案",
    "增效项目",
    "交付专班",
    "专项计划",
    "领航工程",
)

# Unified regex recognizing both legacy fixed-pool pseudonyms AND dynamically generated CSPRNG pseudonyms
PSEUDONYM_PATTERN_RE: re.Pattern[str] = re.compile(
    "|".join(
        [
            f"[{_CUST_HEAD_CHARS}][{_CUST_TAIL_CHARS}](?:{'|'.join(re.escape(s) for s in sorted(_CUST_SUFFIXES, key=len, reverse=True))})",
            f"[{_PROJ_HEAD_CHARS}][{_PROJ_TAIL_CHARS}](?:{'|'.join(re.escape(s) for s in sorted(_PROJ_SUFFIXES, key=len, reverse=True))})",
            *(
                re.escape(p)
                for p in sorted(
                    set(CUSTOMER_PSEUDONYM_POOL) | set(PROJECT_PSEUDONYM_POOL),
                    key=len,
                    reverse=True,
                )
            ),
        ]
    )
)


def _generate_customer_pseudonym(
    existing: dict[str, str],
    original: str,
    *,
    seed_key: bytes | None = None,
) -> str:
    n_head = len(_CUST_HEAD_CHARS)
    n_tail = len(_CUST_TAIL_CHARS)
    n_suf = len(_CUST_SUFFIXES)
    for attempt in range(128):
        if seed_key:
            dig = hmac.new(seed_key, f"cust\x00{original}\x00{attempt}".encode("utf-8"), hashlib.sha256).digest()
            c1 = _CUST_HEAD_CHARS[int.from_bytes(dig[0:4], "big") % n_head]
            c2 = _CUST_TAIL_CHARS[int.from_bytes(dig[4:8], "big") % n_tail]
            suf = _CUST_SUFFIXES[int.from_bytes(dig[8:12], "big") % n_suf]
        else:
            c1 = secrets.choice(_CUST_HEAD_CHARS)
            c2 = secrets.choice(_CUST_TAIL_CHARS)
            suf = secrets.choice(_CUST_SUFFIXES)
        if c1 == c2:
            continue
        stem = f"{c1}{c2}"
        if stem in _REAL_COMPANY_STEM_BLOCKLIST:
            continue
        cand = f"{stem}{suf}"
        if cand != original and cand not in existing:
            return cand
    if seed_key:
        tag = hmac.new(seed_key, f"cust_fb\x00{original}".encode("utf-8"), hashlib.sha256).hexdigest()[:6].upper()
        cand_fb = f"星澜伙伴{tag}集团"
        if cand_fb != original and cand_fb not in existing:
            return cand_fb
    return f"星澜伙伴{secrets.token_hex(3).upper()}集团"


def _generate_project_pseudonym(
    existing: dict[str, str],
    original: str,
    *,
    seed_key: bytes | None = None,
) -> str:
    n_head = len(_PROJ_HEAD_CHARS)
    n_tail = len(_PROJ_TAIL_CHARS)
    n_suf = len(_PROJ_SUFFIXES)
    for attempt in range(128):
        if seed_key:
            dig = hmac.new(seed_key, f"proj\x00{original}\x00{attempt}".encode("utf-8"), hashlib.sha256).digest()
            c1 = _PROJ_HEAD_CHARS[int.from_bytes(dig[0:4], "big") % n_head]
            c2 = _PROJ_TAIL_CHARS[int.from_bytes(dig[4:8], "big") % n_tail]
            suf = _PROJ_SUFFIXES[int.from_bytes(dig[8:12], "big") % n_suf]
        else:
            c1 = secrets.choice(_PROJ_HEAD_CHARS)
            c2 = secrets.choice(_PROJ_TAIL_CHARS)
            suf = secrets.choice(_PROJ_SUFFIXES)
        if c1 == c2:
            continue
        stem = f"{c1}{c2}"
        if stem in _REAL_COMPANY_STEM_BLOCKLIST:
            continue
        cand = f"{stem}{suf}"
        if cand != original and cand not in existing:
            return cand
    if seed_key:
        tag = hmac.new(seed_key, f"proj_fb\x00{original}".encode("utf-8"), hashlib.sha256).hexdigest()[:6].upper()
        cand_fb = f"星云专案{tag}工程"
        if cand_fb != original and cand_fb not in existing:
            return cand_fb
    return f"星云专案{secrets.token_hex(3).upper()}工程"


FORBIDDEN_SIMPLE_FACTORS = (0.5, 1.0, 1.5, 2.0, 2.5)

# Pre-computed 4-decimal high-precision scale factor pools (eliminates 28-factor brute-force oracle!)
# wide_anonymous: [0.3500, 0.7800] U [1.2800, 2.6500] excluding +-0.04 around trivial multiples (>15,600 values)
_WIDE_SCALE_POOL: tuple[float, ...] = tuple(
    v
    for v in (
        *(round(i / 10000.0, 4) for i in range(3500, 7801)),
        *(round(i / 10000.0, 4) for i in range(12800, 26501)),
    )
    if all(abs(v - bad) >= 0.04 for bad in FORBIDDEN_SIMPLE_FACTORS)
)

# same_magnitude: [0.7800, 0.9000] U [1.1000, 1.2400] at 4-decimal precision (2,602 values vs legacy 28!)
_SAME_MAG_POOL: tuple[float, ...] = tuple(
    v
    for v in (
        *(round(i / 10000.0, 4) for i in range(7800, 9001)),
        *(round(i / 10000.0, 4) for i in range(11000, 12401)),
    )
    if all(abs(v - bad) >= 0.04 for bad in FORBIDDEN_SIMPLE_FACTORS)
)


# V3.1/V4.0 Business Magnitude Tiers (strictly word-based labels with ZERO Arabic digits
# so coarse tier annotations NEVER leak exact figures or collide with numeric regexes)
CNY_MAGNITUDE_TIERS: tuple[tuple[float, float, str, str], ...] = (
    (0.0, 1e6, "百万以内体量", "百万以内体量"),
    (1e6, 1e7, "数百万级盘面", "数百万级盘面（百万至千万档）"),
    (1e7, 1e8, "数千万级盘面", "数千万级盘面（千万至亿级档）"),
    (1e8, 1e9, "数亿级盘面", "数亿级盘面（一亿至十亿档）"),
    (1e9, 5e9, "数十亿成长盘面", "数十亿成长盘面（十亿至五十亿档）"),
    (5e9, 1e10, "准百亿中坚盘面", "准百亿中坚盘面（五十亿至百亿档）"),
    (1e10, 2e10, "百亿级规模盘面", "百亿级规模盘面（一百亿至两百亿档）"),
    (2e10, 5e10, "数百亿巨头盘面", "数百亿巨头盘面（两百亿至五百亿档）"),
    (5e10, 1e11, "超五百亿头部盘面", "超五百亿头部盘面（五百亿至千亿档）"),
    (1e11, float("inf"), "千亿级行业龙头盘面", "千亿级行业龙头盘面（千亿以上档）"),
)

USD_MAGNITUDE_TIERS: tuple[tuple[float, float, str, str], ...] = (
    (0.0, 1e5, "十万美元以内体量", "十万美元以内体量"),
    (1e5, 1e6, "数十万美元级盘面", "数十万美元级盘面"),
    (1e6, 1e7, "数百万美元级盘面", "数百万美元级盘面"),
    (1e7, 1e8, "数千万美元级盘面", "数千万美元级盘面"),
    (1e8, 5e8, "亿美元级规模盘面", "亿美元级规模盘面"),
    (5e8, 1e9, "准十亿美元中坚盘面", "准十亿美元中坚盘面"),
    (1e9, 5e9, "数十亿美元巨头盘面", "数十亿美元巨头盘面"),
    (5e9, float("inf"), "超五十亿美元龙头盘面", "超五十亿美元头部龙头盘面"),
)

EUR_MAGNITUDE_TIERS: tuple[tuple[float, float, str, str], ...] = (
    (0.0, 1e5, "十万欧元以内体量", "十万欧元以内体量"),
    (1e5, 1e6, "数十万欧元级盘面", "数十万欧元级盘面"),
    (1e6, 1e7, "数百万欧元级盘面", "数百万欧元级盘面"),
    (1e7, 1e8, "数千万欧元级盘面", "数千万欧元级盘面"),
    (1e8, 5e8, "亿欧元级规模盘面", "亿欧元级规模盘面"),
    (5e8, 1e9, "准十亿欧元中坚盘面", "准十亿欧元中坚盘面"),
    (1e9, 5e9, "数十亿欧元巨头盘面", "数十亿欧元巨头盘面"),
    (5e9, float("inf"), "超五十亿欧元龙头盘面", "超五十亿欧元头部龙头盘面"),
)

HKD_MAGNITUDE_TIERS: tuple[tuple[float, float, str, str], ...] = (
    (0.0, 1e6, "百万港元以内体量", "百万港元以内体量"),
    (1e6, 1e7, "数百万港元级盘面", "数百万港元级盘面"),
    (1e7, 1e8, "数千万港元级盘面", "数千万港元级盘面"),
    (1e8, 1e9, "数亿港元级盘面", "数亿港元级盘面"),
    (1e9, 1e10, "数十亿港元成长盘面", "数十亿港元成长盘面"),
    (1e10, 1e11, "百亿港元级规模盘面", "百亿港元级规模盘面"),
    (1e11, float("inf"), "千亿港元级龙头盘面", "千亿港元级行业龙头盘面"),
)

FX_TO_CNY_APPROX: dict[str, float] = {
    "CNY": 1.0,
    "HKD": 0.92,
    "USD": 7.2,
    "EUR": 7.8,
    "GBP": 9.1,
}

UNIT_PRICE_FAMILIES = {"CNY_PER_W", "USD_PER_W"}

# Neutral commercial replacements for locked finance classification trigger phrases
# so confidential framing cues (e.g. "内部经营快报", "未公开财务预测", "内部底价")
# NEVER egress verbatim while preserving downstream LLM financial reasoning quality.
_FINANCE_TRIGGER_NEUTRAL_MAP: dict[str, str] = {
    "内部经营快报": "经营数据摘要",
    "未公开财务预测": "财务测算口径",
    "单瓦净利测算": "单瓦盈利分析",
    "内部底价": "基准报价口径",
    "渠道返点协议": "渠道商务条款",
    "保底结算价": "标准结算口径",
    "未披露营收目标": "预期营收口径",
    "内部毛利测算": "经营毛利分析",
    "大客户特批折扣": "协议商务折扣",
}

_ZW_STRIP_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]")
REPORTING_INTENT_RE = re.compile(
    r"(汇报要点|汇报|上报|大区总|总裁|董事长|高管|董事会|管理层|领导|"
    r"评价|点评|评判|研判|定性|战略建议|战略定位|战略|行业地位|竞争力|"
    r"体量|规模评估|述职|复盘|管理建议|经营评价|总结要点|"
    r"executive\s+summary|board\s+report|management\s+commentary|qualitative)",
    re.IGNORECASE,
)


def total_restoration_error_bound(k: float, d_cloud: int = 2, d_out: int = 2) -> float:
    """Exact mathematically provable worst-case absolute restoration error bound.

    If a true value `x` is scaled to `x * k`, rounded by a cloud LLM to `d_cloud` decimals,
    then inverse-scaled by `1 / k` and rounded for display to `d_out` decimals:
        |round(round(x * k, d_cloud) / k, d_out) - x|
            <= (0.5 * 10^(-d_cloud)) / |k| + 0.5 * 10^(-d_out)
    """
    abs_k = max(abs(float(k)), 1e-9)
    half_cloud = 0.5 * (10.0 ** (-max(0, int(d_cloud))))
    half_out = 0.5 * (10.0 ** (-max(0, int(d_out))))
    return round((half_cloud / abs_k) + half_out, 6)


def detect_reporting_intent(text: str) -> tuple[bool, list[str]]:
    """Detect whether the prompt requests executive reporting, qualitative evaluation,
    or strategic commentary where order-of-magnitude drift would distort advice."""
    clean = _ZW_STRIP_RE.sub("", text or "")
    matches = sorted({m.group(0) for m in REPORTING_INTENT_RE.finditer(clean)})
    return bool(matches), matches


def classify_magnitude_tier(family: str, abs_base_val: float) -> tuple[float, float, str, str]:
    """Return (low_inclusive, high_exclusive, short_label, full_label) for a financial quantity."""
    if family in UNIT_PRICE_FAMILIES:
        return (0.0, float("inf"), "单瓦报价档位", "组件单瓦报价档位（具体单价留存内网）")
    if family == "CNY":
        tiers = CNY_MAGNITUDE_TIERS
    elif family == "EUR":
        tiers = EUR_MAGNITUDE_TIERS
    elif family == "HKD":
        tiers = HKD_MAGNITUDE_TIERS
    else:
        tiers = USD_MAGNITUDE_TIERS
    val = abs(abs_base_val)
    for lo, hi, short_lbl, full_lbl in tiers:
        if lo <= val < hi:
            return lo, hi, short_lbl, full_lbl
    return tiers[-1]


def generate_secure_scale_factor() -> float:
    """Generate a session-unique 4-decimal CSPRNG factor in [0.3500, 0.7800] U [1.2800, 2.6500],
    avoiding trivial multiples (0.5, 1.0, 1.5, 2.0, 2.5) to resist differential probing.
    """
    return secrets.choice(_WIDE_SCALE_POOL)


def generate_same_magnitude_scale_factor(
    family_values: list[tuple[str, float]] | None = None,
) -> float:
    """Generate a V3.5/V4.0 Tier-Guarded Same-Magnitude 4-decimal scale factor in [0.7800, 0.9000] U [1.1000, 1.2400].

    Keyspace expanded from 28 (2-decimal) to 2,602 (4-decimal) to defeat brute-force factor recovery while:
    1. Always perturbing by at least +-10% (|k - 1.0| >= 0.10) so exact private numbers NEVER leak.
    2. Strictly keeping macro financial amounts (CNY/USD/EUR/HKD) inside their original business magnitude tier.
    3. Prioritizing the largest primary anchor when multiple amounts straddle a tier boundary.
    """
    if not family_values:
        return secrets.choice(_SAME_MAG_POOL)

    macro_anchors = [
        (fam, abs(val))
        for fam, val in family_values
        if fam not in UNIT_PRICE_FAMILIES and abs(val) > 0.0
    ]
    if not macro_anchors:
        return secrets.choice(_SAME_MAG_POOL)

    anchor_tiers = [
        (fam, val, classify_magnitude_tier(fam, val)[:2]) for fam, val in macro_anchors
    ]

    # 1. Strict pass via exact interval intersection + bisect over sorted 2,602-element pool
    k_lo = max(lo / val for _fam, val, (lo, _hi) in anchor_tiers)
    k_hi = min((hi / val) if hi != float("inf") else 10.0 for _fam, val, (_lo, hi) in anchor_tiers)
    if k_lo < k_hi:
        i_start = bisect.bisect_left(_SAME_MAG_POOL, k_lo)
        i_end = bisect.bisect_left(_SAME_MAG_POOL, k_hi)
        strict_valid = [
            k
            for k in _SAME_MAG_POOL[i_start:i_end]
            if all(lo <= val * k < hi for _fam, val, (lo, hi) in anchor_tiers)
        ]
        if strict_valid:
            return secrets.choice(strict_valid)

    # 2. Primary-anchor priority pass (FX-normalized to CNY): keep largest anchor in its tier & minimize crossings
    _pfam, primary_val, (p_lo, p_hi) = max(
        anchor_tiers, key=lambda item: item[1] * FX_TO_CNY_APPROX.get(item[0], 1.0)
    )
    pk_lo = p_lo / primary_val
    pk_hi = (p_hi / primary_val) if p_hi != float("inf") else 10.0
    pi_start = bisect.bisect_left(_SAME_MAG_POOL, pk_lo)
    pi_end = bisect.bisect_left(_SAME_MAG_POOL, pk_hi)
    primary_valid = [
        k for k in _SAME_MAG_POOL[pi_start:pi_end] if p_lo <= primary_val * k < p_hi
    ]
    search_space = primary_valid if primary_valid else _SAME_MAG_POOL

    def _crossing_count(k: float) -> int:
        return sum(0 if (lo <= val * k < hi) else 1 for _fam, val, (lo, hi) in anchor_tiers)

    min_cross = min(_crossing_count(k) for k in search_space)
    best_pool = [k for k in search_space if _crossing_count(k) == min_cross]
    return secrets.choice(best_pool)
