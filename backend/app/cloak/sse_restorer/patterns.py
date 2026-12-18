"""Compiled patterns, unit tables, guarded substitution, JSON/table helpers, and abbreviation stems."""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Callable

from app.cloak.scaler import (
    SHORTHAND_UNIT_SPECS,
    UNIT_SPECS,
    _PREFIX_SUF_MULT,
    _PREFIX_SYM_FAMILIES,
    lookup_unit_spec,
)
from app.cloak.vault import NumericAnchor, SessionVault, total_restoration_error_bound
from app.schemas import RestoreTrace


SORTED_UNITS = sorted(UNIT_SPECS.keys(), key=len, reverse=True)
UNIT_ALT = "|".join(re.escape(u) for u in SORTED_UNITS)

# Negative lookahead excludes `/` so `50元/kg` never detaches `50元` from `/kg`
RESTORE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    rf"(?P<unit>{UNIT_ALT})"
    r"(?![A-Za-z%‰/])",
    re.IGNORECASE,
)

# Shared-unit range pattern: `0.9943-1.0432元/W`, `130.40-163.00亿元`, `130.40万-195.60万元`
RESTORE_RANGE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<lo_sign>-?)"
    r"(?P<lo_num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<lo_unit>亿|万|千)?"
    r"(?P<dash>\s*[-~–—至到]\s*)"
    r"(?P<hi_num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    rf"(?P<unit>{UNIT_ALT})"
    r"(?![A-Za-z%‰/])",
    re.IGNORECASE,
)

# Prefix-symbol multi-currency: `$19.56M`, `$2.445B`, `¥13040万`, `€8.15M`, `$0.1875/W`, `HK$81.5M`
RESTORE_PREFIX_NUM_RE = re.compile(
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

# LaTeX unit wrapper: `32.60\text{亿元}`, `32.60\,\mathrm{亿元}`
RESTORE_LATEX_UNIT_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<lwrap>\s*(?:\\,|\\;|\\:|\\quad)?\s*\\(?:text|mathrm|operatorname)\s*\{)"
    rf"(?P<unit>{UNIT_ALT}|亿|万)"
    r"(?P<rwrap>\})",
    re.IGNORECASE,
)

# Shorthand Chinese financial numbers: `7.335亿`, `815万`
RESTORE_SHORTHAND_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    r"(?P<unit>亿|万)"
    r"(?![元块美欧港W瓦A-Za-z%‰/吨斤克米次人名户台件套片张股份条个家倍年月日小时公厘像字])"
)

# Range-hyphen predecessor guard (e.g. `100亿元-223.31亿元` -> `-` is range dash, NOT negative sign!)
RANGE_HYPHEN_BEFORE_RE = re.compile(r"[\d万亿千元块美欧港W瓦BMK]\s*$")

# Bare (unit-less) number matcher used inside arithmetic / LaTeX formula contexts
BARE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?![A-Za-z0-9_.%‰亿万元块美欧港千百倍年月日℃°nm])"
)

# Arithmetic operators (standard + LaTeX math)
MATH_OP_RE = re.compile(r"(?:[=≈+\-−×*÷/]|\\(?:frac|times|div|cdot|approx|pm)\b)")
LATEX_MATH_CUE_RE = re.compile(r"(?:\\(?:frac|times|div|cdot|text|mathrm|left|right)\b|\$\$|\\\[)")
DATE_TOKEN_RE = re.compile(r"(?:19|20)\d{2}-(?:0?[1-9]|1[0-2])(?:-(?:0?[1-9]|[12]\d|3[01]))?\b")

IMMUNE_AFTER_RE = re.compile(
    r"^\s*(?:\\?%|‰|个百分点|百分点|倍|年|月|日|Q[1-4]|mm|cm|m\b|℃|°C|nm|μm|um|sccm|Pa|GW|MW|kW|W\b)"
)

# Constants that are standard unit conversion, percentage, or calendar/temporal multipliers
CONVERSION_CONSTANTS = {10.0, 100.0, 1000.0, 10000.0, 1e6, 1e8}
TEMPORAL_MULTIPLIERS = {2.0, 3.0, 4.0, 6.0, 7.0, 12.0, 24.0, 30.0, 52.0, 60.0, 360.0, 365.0}
DIMENSIONLESS_MULT_CONSTANTS = CONVERSION_CONSTANTS | TEMPORAL_MULTIPLIERS
_TEMPORAL_CUE_RE = re.compile(r"(月|季|年|日|天|周|小时|分钟|年化|季度|月度|月均|日均|季均|平均|均摊)")
_FORMULA_FIN_CUE_RE = re.compile(r"(?:毛利率|净利率|利润率|成本率|占比|同比|环比|公式|算式|计算|\\frac)")

# External market / industry / peer / regulatory benchmark cues:
# NOTE: Excludes self-referential "作为行业龙头企业" / "作为头部企业" so user's own company profit is NEVER poisoned!
EXTERNAL_BENCHMARK_CUE_RE = re.compile(
    r"(行业平均|行业均价|市场均价|行业参考|公开市场|行业标准|大盘均价|普遍在|通常在|行业水平|公开报价|市场报价|"
    r"行业中位数|业内平均|市场参考|参考区间|同行|友商|竞品|竞争对手|其他企业|某企业|某公司|某厂商|"
    r"其他头部企业|外部头部企业|其他龙头企业|外部龙头企业|头部企业平均|龙头企业平均|"
    r"去年披露|公开财报|公开年报|历史同期|公开报道|行业报告|权威机构|研报显示|据公开|外部披露|"
    r"监管规定|行业门槛|准入门槛|政策补贴|国家标准|注册资本|起征点|单厂平均|全国平均|"
    r"行业整体|全行业|全国市场|全球市场|市场规模|行业规模|市场总量|行业产值|世界500强|国家电网|宏观|全市场|行业总规模)"
)
EXTERNAL_AFTER_CUE_RE = re.compile(r"^\s*[（(][^）)\n]{0,20}(?:行业|同行|公开|市场|均值|平均|参考|竞品|友商|宏观|全球|全国)")
CLAUSE_BOUNDARY_RE = re.compile(r"[。！？；\n]")
SUBCLAUSE_COMMA_RE = re.compile(r"[，]|,(?!\d{3})")

INTERNAL_SUBJECT_RE = re.compile(
    r"(贵司|本公司|我司|(?<![某他友外邻行商竞品])公司|当期|本季度|本季|本项目|该客户|自身|本单|贵方|我方)"
)
SPREAD_DELTA_CUE_RE = re.compile(
    r"(?:低|高|差|差额|价差|高于|低于|多出?|少|便宜|贵|折让|溢价|让利|净差|便宜约|低约|高约)\s*[*_`~]*\s*$"
)
INTERNAL_DERIVATION_CUE_RE = re.compile(
    r"(毛利|净利|利润|差额|缺口|营收|收入|成本|费用|增量|新增|均摊|单季|折合|合计|总额|预计|测算|目标|预算|"
    r"报价|底价|返利|返点|折让|回款|现金流|盈余|亏损|单瓦|降本|提效|对应|约为|达到|可达|共计|剩余|余额|"
    r"分摊|订单|合同|金额|规模|本季|本年|当期|下季|下年|盈利|支出|投入|销售|采购|单价|营业利润)"
)

# Programming languages whose fenced code blocks preserve code string literals (while STILL restoring aliases & symbolic slots)
PROG_FENCE_LANGS = {
    "python", "py", "javascript", "js", "typescript", "ts", "jsx", "tsx",
    "java", "go", "golang", "rust", "rs", "c", "cpp", "c++", "csharp", "cs",
    "php", "ruby", "rb", "swift", "kotlin", "kt", "scala", "bash", "sh",
    "zsh", "shell", "powershell", "ps1", "sql", "r", "perl", "lua",
    "dockerfile", "makefile",
}
JSON_FENCE_LANGS = {"json", "jsonc", "json5"}

_INLINE_PROG_ASSIGN_RE = re.compile(
    r"^\s*(?:(?:const|let|var|final|val)\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=\s*['\"][^'\"]*['\"]\s*;?\s*$"
)
_MAX_INLINE_CODE_HOLD = 512
_MAX_FENCE_LINES = 120
_MAX_FENCE_LINE_HOLD = 512
_MAX_URL_HOLD = 4096

_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")
_CODE_LINE_START_RE = re.compile(
    r"^\s*(?://|/\*|\*|def\s+|class\s+|import\s+|from\s+|const\s+|let\s+|var\s+|function\s+|return\b|print\s*\(|"
    r"if\s+|for\s+|while\s+|try\s*:|except\b|elif\s+|else\s*:|async\s+def\s+|#\s*(?![#]))"
)
_CODE_ASSIGN_START_RE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_.]*\s*=")

UNIT_PREFIXES: set[str] = set()
for _u in SORTED_UNITS + list(SHORTHAND_UNIT_SPECS.keys()) + list(_PREFIX_SUF_MULT):
    for _i in range(1, len(_u) + 1):
        UNIT_PREFIXES.add(_u[:_i])
        UNIT_PREFIXES.add(_u[:_i].lower())
        UNIT_PREFIXES.add(_u[:_i].upper())

# Greedy atomic number + optional unit-prefix tail holder (\Z = strict end-of-string)
NUM_TAIL_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<tail>-?(?:HK\$|US\$|USD|EUR|CNY|RMB|GBP|HKD|\$|¥|￥|€|£)?\s*(?:\d{1,3}(?:,\d{3})+|\d+)(?:,\d{0,3})*(?:\.\d*)?\s*(?P<suffix>[A-Za-z/\u4e00-\u9fff]{0,8}))\Z", re.IGNORECASE,
)

# Hold trailing `（`/`(` up to 24 chars right after a numeric+unit match so 1-char SSE chunks NEVER break EXTERNAL_AFTER_CUE_RE!
AFTER_CUE_TAIL_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<tail>-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*"
    rf"(?:{UNIT_ALT}|亿|万)"
    r"\s*(?:[（(][^）)\n]{0,24})?)\Z",
    re.IGNORECASE,
)

# Hold an in-progress arithmetic/LaTeX formula clause (up to 160 chars) until clause/sentence end (\Z!)
FORMULA_TAIL_RE = re.compile(r"(?P<ftail>[^\n。！？；，]{1,160})\Z")
# Hold an incomplete Markdown table row (starting with `|`) until newline (up to 240 chars)
MD_TABLE_TAIL_RE = re.compile(r"(?:^|\n)(?P<ttail>[ \t]*\|[^\n]{0,240})\Z")

URL_PREFIXES = ("h", "ht", "htt", "http", "https", "http:", "https:", "http:/", "https:/")
URL_END_CHARS = set(" \t\r\n)]}>，。；！？、：\"'")

# Markdown table financial column/row header inference (reuses the same vocabulary as file_gateway)
_MD_IMMUNE_HDR_HINTS = (
    "%", "％", "率", "同比", "环比", "增速", "占比", "年份", "年度", "效率", "良率",
    "尺寸", "mm", "gw", "mw", "编号", "序号", "id", "季度", "期间", "日期",
)
_MD_FIN_HDR_UNITS: tuple[tuple[str, str], ...] = (
    ("亿美元", "亿美元"),
    ("万美元", "万美元"),
    ("亿元", "亿元"),
    ("万元", "万元"),
    ("元/w", "元/W"),
    ("元/瓦", "元/W"),
    ("cny/w", "CNY/W"),
    ("rmb/w", "RMB/W"),
    ("分/w", "分/W"),
    ("单瓦", "元/W"),
    ("usd/w", "USD/W"),
    ("美元", "美元"),
    ("usd", "美元"),
    ("亿欧元", "亿欧元"),
    ("万欧元", "万欧元"),
    ("欧元", "欧元"),
    ("eur", "欧元"),
    ("港币", "港币"),
    ("港元", "港元"),
    ("亿", "亿元"),
    ("万", "万元"),
    ("营收", "亿元"),
    ("营业收入", "亿元"),
    ("收入", "亿元"),
    ("销售额", "亿元"),
    ("营业成本", "亿元"),
    ("成本", "亿元"),
    ("毛利", "亿元"),
    ("净利", "亿元"),
    ("利润", "亿元"),
    ("现金流", "亿元"),
    ("报价", "元/W"),
    ("底价", "元/W"),
    ("单价", "元/W"),
    ("金额", "亿元"),
    ("总额", "亿元"),
    ("合计", "亿元"),
    ("增量", "亿元"),
    ("预算", "万元"),
    ("费用", "亿元"),
    ("revenue", "亿元"),
    ("cost", "亿元"),
    ("profit", "亿元"),
    ("price", "元/W"),
    ("amount", "亿元"),
)

# JSON numeric value restoration key classifiers
JSON_FIN_KEY_RE = re.compile(
    r"(revenue|cost|profit|price|budget|amount|salary|sales|income|expense|spend|ebitda|turnover|"
    r"rebate|payment|capex|opex|cashflow|cash_flow|valuation|margin_amount|gross_profit|net_profit|"
    r"operating_profit|total_amount|subtotal|diff|delta|increment|yi|wan|cny|usd|eur|hkd|"
    r"营收|收入|成本|利润|毛利|净利|报价|底价|金额|预算|合同额|薪资|薪酬|回款|返利|返点|折让|单价|支出|费用|销售额|差额|增量|合计|总额|亏损)",
    re.IGNORECASE,
)
JSON_IMMUNE_KEY_RE = re.compile(
    r"(?:^|_|-)(rate|ratio|percent|pct|margin|growth|yoy|qoq|count|cnt|qty|quantity|year|month|day|"
    r"quarter|version|port|status|code|id|index|idx|flag|enabled|page|limit|offset|size|efficiency|"
    r"yield|width|height|temp|temperature|gw|mw|kw|mm|nm)(?:$|_|-)"
    r"|(率|占比|%|％|年份|年度|数量|个数|编号|序号|效率|良率|尺寸|温度)",
    re.IGNORECASE,
)


def infer_md_table_unit(header: str) -> tuple[str | None, bool]:
    """Return `(unit, is_immune)` for a Markdown table header or row metric label."""
    h = re.sub(r"[*_`~]", "", header).strip().lower()
    if not h:
        return None, False
    if any(imm in h for imm in _MD_IMMUNE_HDR_HINTS):
        return None, True
    for kw, unit in _MD_FIN_HDR_UNITS:
        if kw in h:
            return unit, False
    return None, False


def _decimals_for_snapped_unit(
    snapped_in_unit: float,
    anchor: NumericAnchor,
    out_unit: str,
    llm_decimals: int,
) -> int:
    """Compute exact decimals required to display `snapped_in_unit` in `out_unit` without losing precision.

    Fixes the V3.5 algebraic tautology bug where `5000万元` expressed as `0.815亿元` rounded to `0亿元`
    instead of `0.5亿元`!
    """
    if (
        anchor.unit
        and out_unit.lower() == anchor.unit.lower()
        and abs(abs(snapped_in_unit) - abs(anchor.orig_display)) < 1e-6
    ):
        return anchor.orig_decimals
    # Unit conversion (e.g. 5000万元 -> 0.5亿元, 2500万元 -> 0.25亿元, 100亿元 -> 1,000,000万元):
    # find minimum decimals in 0..6 that represents snapped_in_unit accurately!
    tol = max(1e-9, abs(snapped_in_unit) * 1e-6)
    for d in range(0, 7):
        if abs(round(snapped_in_unit, d) - snapped_in_unit) <= tol:
            return d
    return max(2, min(4, llm_decimals))


def _format_restored(val: float, decimals: int, use_commas: bool) -> str:
    rounded = round(val, decimals)
    if abs(rounded) < 1e-12:
        rounded = 0.0
    if use_commas:
        return f"{rounded:,.{decimals}f}"
    return f"{rounded:.{decimals}f}"


def _format_clean(val: float, preferred_decimals: int, use_commas: bool) -> str:
    if abs(val - round(val)) < 1e-6 and preferred_decimals == 0:
        return f"{round(val):,}" if use_commas else str(round(val))
    return _format_restored(val, preferred_decimals, use_commas)


def _format_json_number(val: float, preferred_decimals: int) -> str:
    """Format a restored number as a clean JSON numeric literal (no commas, no trailing .0 noise if integer)."""
    rounded = round(val, max(0, preferred_decimals))
    if abs(rounded) < 1e-12:
        rounded = 0.0
    if preferred_decimals == 0 and abs(rounded - round(rounded)) < 1e-6:
        return str(int(round(rounded)))
    raw = f"{rounded:.{max(1, preferred_decimals)}f}"
    if "." in raw:
        trimmed = raw.rstrip("0").rstrip(".")
        if preferred_decimals > 0 and "." not in trimmed and abs(val - round(val)) < 1e-6:
            return trimmed
        return trimmed if trimmed else "0"
    return raw


def infer_json_family_unit(key_hint: str) -> tuple[str | None, str | None, float]:
    """Infer `(family, unit, mult)` from a JSON key hint when financial; returns `(None, None, 1.0)` if generic."""
    kl = (key_hint or "").strip().lower()
    if not kl:
        return None, None, 1.0
    if "亿美元" in kl or "usd_b" in kl or "billion" in kl:
        return "USD", "亿美元", 1e8
    if "万美元" in kl or "usd_w" in kl:
        return "USD", "万美元", 1e4
    if "usd/w" in kl or "usd_per_w" in kl:
        return "USD_PER_W", "USD/W", 1.0
    if "cny/w" in kl or "rmb/w" in kl:
        return "CNY_PER_W", "CNY/W" if "cny/w" in kl else "RMB/W", 1.0
    if "元/w" in kl or "元/瓦" in kl or "单瓦" in kl or "per_w" in kl or "price" in kl or "报价" in kl or "底价" in kl:
        return "CNY_PER_W", "元/W", 1.0
    if "亿元" in kl or re.search(r"(?:^|_)yi(?:$|_)", kl) or kl.endswith("yi"):
        return "CNY", "亿元", 1e8
    if "万元" in kl or re.search(r"(?:^|_)wan(?:$|_)", kl) or kl.endswith("wan"):
        return "CNY", "万元", 1e4
    if "usd" in kl or "美元" in kl:
        return "USD", "美元", 1.0
    if "eur" in kl or "欧元" in kl:
        return "EUR", "欧元", 1.0
    if "hkd" in kl or "港币" in kl or "港元" in kl:
        return "HKD", "港币", 1.0
    return None, None, 1.0


def restore_json_bare_number(
    num_str: str,
    key_hint: str,
    vault: SessionVault,
    traces: list[RestoreTrace],
) -> tuple[str, bool]:
    """Restore an unquoted JSON numeric literal when matched against active vault anchors or financial key hints.

    Strictly immune to percentages, counts, years (1900..2100), ports, IDs, and non-financial keys!
    """
    if not vault.active_families or not num_str:
        return num_str, False
    k_clean = (key_hint or "").strip()
    if k_clean and JSON_IMMUNE_KEY_RE.search(k_clean):
        return num_str, False

    try:
        val = float(num_str)
    except ValueError:
        return num_str, False
    if val == 0.0:
        return num_str, False
    # Never touch 4-digit calendar years (1900..2100)
    if "." not in num_str and "e" not in num_str.lower() and 1900 <= val <= 2100:
        return num_str, False

    is_fin_key = bool(k_clean and JSON_FIN_KEY_RE.search(k_clean))
    if not is_fin_key:
        return num_str, False

    k = vault.scale_factor
    decimals = len(num_str.split(".")[1]) if ("." in num_str and "e" not in num_str.lower()) else 0
    inferred_fam, inferred_unit, inferred_mult = infer_json_family_unit(k_clean)

    # 1. Exact scaled input anchor match (prefer inferred family, then any active family)
    anc: NumericAnchor | None = None
    if inferred_fam and inferred_fam in vault.active_families:
        anc = vault.match_scaled_surface(val, tolerance=0.005, family=inferred_fam)
    if anc is None:
        anc = vault.match_scaled_surface(val, tolerance=0.005)
    if anc is not None:
        restored_v = math.copysign(abs(anc.orig_display), val)
        restored_s = _format_json_number(restored_v, anc.orig_decimals)
        traces.append(
            RestoreTrace(
                kind="exact_anchor",
                cloaked_text=num_str,
                restored_text=restored_s,
                factor=k,
                formula=f"JSON数值字段[{k_clean}] {num_str} ÷ {k:.4g} → 锚点吸附 {restored_s}",
            )
        )
        return restored_s, True

    # 2. Precision-propagated derived provenance or arithmetic verification under financial key
    cand_fams = (
        [inferred_fam]
        if (inferred_fam and inferred_fam in vault.active_families)
        else sorted(vault.active_families)
    )
    for fam in cand_fams:
        # Infer unit multiplier from matching anchors in this family if key didn't specify one
        mult = inferred_mult
        if inferred_unit is None:
            for a in vault.numeric_anchors:
                if a.family == fam and abs(a.orig_display) > 1e-12:
                    mult = abs(a.orig_base / a.orig_display)
                    break
        snapped_base, snap_label, prop_err = vault.snap_derived_provenance(fam, val, k, decimals, mult)
        if snapped_base is not None:
            final_v = snapped_base / mult
            out_dec = decimals if decimals > 0 else (2 if abs(final_v - round(final_v)) >= 1e-4 else 0)
            restored_s = _format_json_number(final_v, out_dec)
            eb = total_restoration_error_bound(k, decimals, out_dec)
            traces.append(
                RestoreTrace(
                    kind="derived_numeric",
                    cloaked_text=num_str,
                    restored_text=restored_s,
                    factor=k,
                    formula=f"JSON派生字段[{k_clean}] {num_str} ÷ {k:.4g} → 精度传播吸附[{snap_label}] → {restored_s}",
                    error_bound=eb,
                )
            )
            return restored_s, True

        real_v = val / k
        prov_ok, prov_label = vault.verify_arithmetic_provenance(fam, real_v * mult)
        if prov_ok:
            out_dec = decimals if decimals > 0 else (2 if abs(real_v) < 100 else 1)
            if abs(real_v - round(real_v)) < 1e-4 and decimals == 0:
                out_dec = 0
            restored_s = _format_json_number(real_v, out_dec)
            eb = total_restoration_error_bound(k, decimals, out_dec)
            traces.append(
                RestoreTrace(
                    kind="derived_numeric",
                    cloaked_text=num_str,
                    restored_text=restored_s,
                    factor=k,
                    formula=f"JSON派生字段[{k_clean}] {num_str} ÷ {k:.4g} → {restored_s} [算术溯源:{prov_label}]",
                    error_bound=eb,
                )
            )
            return restored_s, True

    return num_str, False


def _is_chinese_prose_line(line: str) -> bool:
    """Return True when a line following double blank lines inside an unclosed code fence is clearly natural Chinese prose."""
    stripped = line.strip()
    if not stripped:
        return False
    if len(_CJK_CHAR_RE.findall(stripped)) < 3:
        return False
    if _CODE_LINE_START_RE.match(stripped) or _CODE_ASSIGN_START_RE.match(stripped):
        return False
    return True


def _is_ip_literal(host: str) -> bool:
    raw = host.strip("[]")
    if not raw:
        return False
    try:
        ipaddress.ip_address(raw)
        return True
    except ValueError:
        return False


def _sub_guarded(
    text: str,
    pattern: re.Pattern[str],
    repl_fn: Callable[[re.Match[str]], tuple[str, bool]],
    protected: list[tuple[int, int]],
) -> tuple[str, list[tuple[int, int]]]:
    """Regex substitution that strictly skips matches overlapping `protected` spans,
    propagates shifted coordinates of existing protected spans, and appends newly marked spans."""
    out_parts: list[str] = []
    new_protected: list[tuple[int, int]] = []
    cursor = 0
    out_len = 0
    p_idx = 0
    p_len = len(protected)

    for m in pattern.finditer(text):
        ms, me = m.start(), m.end()
        while p_idx < p_len and protected[p_idx][1] <= ms:
            ps, pe = protected[p_idx]
            shift = out_len - cursor
            new_protected.append((ps + shift, pe + shift))
            p_idx += 1
        if p_idx < p_len and protected[p_idx][0] < me:
            continue

        rep, mark_protected = repl_fn(m)
        if ms > cursor:
            out_parts.append(text[cursor:ms])
            out_len += ms - cursor
            cursor = ms
        rep_start = out_len
        out_parts.append(rep)
        out_len += len(rep)
        cursor = me
        if mark_protected and len(rep) > 0:
            new_protected.append((rep_start, out_len))

    shift = out_len - cursor
    while p_idx < p_len:
        ps, pe = protected[p_idx]
        new_protected.append((ps + shift, pe + shift))
        p_idx += 1
    if cursor < len(text):
        out_parts.append(text[cursor:])
    new_protected.sort()
    return "".join(out_parts), new_protected


_ALIAS_ABBREV_SUFFIXES: tuple[str, ...] = (
    "股份有限公司",
    "有限公司",
    "供应链股份",
    "股份",
    "集团",
    "控股",
    "科技",
    "实业",
    "制造",
    "贸易",
    "管理",
    "服务",
    "装备",
    "工程",
    "项目",
    "计划",
    "方案",
    "专案",
    "专班",
    "公司",
)
_ALL_CJK_RE = re.compile(r"^[\u4e00-\u9fff]+$")
_COMMON_2CHAR_WORDS: frozenset[str] = frozenset(
    {
        "经营", "财务", "基准", "渠道", "标准", "预期", "协议", "业务", "单瓦", "客户",
        "公司", "集团", "科技", "信息", "数字", "实业", "制造", "国际", "管理", "服务",
        "数据", "报告", "市场", "行业", "企业", "项目", "方案", "计划", "工程", "产品",
        "光伏", "能源", "储能", "材料", "电子", "环保", "物流", "投资", "资本", "商业",
    }
)

# Context gates for 2-char LLM-abbreviated pseudonym stems (`东澜` -> `宏远` / full name):
# Triggers on realistic LLM prose/tables/markdown while NEVER breaking abrupt partial-prefix flushes like `尾句测试：海岳 数值163`.
HEAD2_AFTER_CONTEXT_RE = re.compile(
    r"^(?:[*_`~”」）\)\]]*\s*(?:[，。、；！？：|]|"
    r"的|在|将|已|与|和|及|对|为|向|于|从|占|较|比|是|有|无|可|应|需|拟|系|等|之|方|方面|"
    r"公司|集团|科技|实业|股份|业务|营收|收入|成本|毛利|净利|利润|报价|单价|出货|订单|合同|"
    r"客户|项目|产品|组件|电池|财报|业绩|产能|预计|计划|实现|同比|环比|增长|下降|亏损|盈利|"
    r"表现|优势|策略|风险|建议|前景|估值|现金流|研发|营销|管理|市场|渠道|回款|返利|折扣|底价|"
    r"本季|本期|本年|当期|今年|明年|去年|Q[1-4]|20\d{2}|[1-9]\d{2}mm|\*\*))"
)
HEAD2_BEFORE_CONTEXT_RE = re.compile(
    r"(?:针对|关于|对于|结合|评估|分析|对比|优于|低于|高于|授予|交付|服务|支持|帮助|协助|预测|测算|面向|代表|作为|其中|\*\*|\|\s*|“|「|（)\s*$"
)


def _derive_alias_abbreviations(
    alias_to_entity: dict[str, str], entity_to_alias: dict[str, str]
) -> dict[str, str]:
    """Derive collision-free >=4-char Chinese corporate/project abbreviation stems for pseudonyms
    (e.g. '宇星物流股份' -> '宇星物流', '宇星公司')."""
    candidates: dict[str, list[str]] = {}
    forbidden = set(alias_to_entity.keys()) | set(entity_to_alias.keys())
    for alias, real in alias_to_entity.items():
        if not alias or alias == real or len(alias) < 5 or not _ALL_CJK_RE.match(alias):
            continue
        derived: set[str] = set()
        matched_suffix = False
        for suf in _ALIAS_ABBREV_SUFFIXES:
            if alias.endswith(suf) and len(alias) - len(suf) >= 4:
                derived.add(alias[: -len(suf)])
                matched_suffix = True
        if matched_suffix and len(alias) >= 6:
            head2 = alias[:2]
            derived.add(f"{head2}公司")
            derived.add(f"{head2}集团")
        for stem in derived:
            if stem and stem not in forbidden and stem != real:
                candidates.setdefault(stem, []).append(real)
    # Keep only unambiguous stems (or stems whose targets share one prefix root, e.g. full + short company name)
    out: dict[str, str] = {}
    for stem, reals in candidates.items():
        uniq = sorted(set(reals), key=len)
        if len(uniq) == 1:
            out[stem] = uniq[0]
        elif all(r.startswith(uniq[0]) for r in uniq[1:]):
            out[stem] = uniq[-1]
    return out


def _derive_head2_aliases(
    alias_to_entity: dict[str, str], entity_to_alias: dict[str, str]
) -> dict[str, str]:
    """Derive unambiguous 2-char corporate pseudonym head stems (e.g. `东澜光电科技` -> `东澜` -> `宏远` / full name).

    Used with context gating in Pass 1b so LLM-abbreviated 2-char names restore cleanly without corrupting
    abrupt partial-prefix flushes.
    """
    candidates: dict[str, list[str]] = {}
    forbidden = set(alias_to_entity.keys()) | set(entity_to_alias.keys()) | _COMMON_2CHAR_WORDS
    for alias, real in alias_to_entity.items():
        if not alias or alias == real or len(alias) < 5 or not _ALL_CJK_RE.match(alias):
            continue
        # Only derive 2-char head from genuine corporate/project pseudonyms (ending in known corp/proj suffix)
        if not any(alias.endswith(suf) for suf in _ALIAS_ABBREV_SUFFIXES):
            continue
        head2 = alias[:2]
        if head2 in forbidden or head2 == real:
            continue
        candidates.setdefault(head2, []).append(real)

    out: dict[str, str] = {}
    for head2, reals in candidates.items():
        uniq = sorted(set(reals), key=len)
        if len(uniq) == 1:
            out[head2] = uniq[0]
        elif all(r.startswith(uniq[0]) for r in uniq[1:]):
            # Both full name (`华光光伏有限公司`) and short name (`华光光伏`) share one company root!
            out[head2] = uniq[0]
    return out


__all__ = [
    "AFTER_CUE_TAIL_RE",
    "BARE_NUM_RE",
    "CLAUSE_BOUNDARY_RE",
    "CONVERSION_CONSTANTS",
    "DATE_TOKEN_RE",
    "DIMENSIONLESS_MULT_CONSTANTS",
    "EXTERNAL_AFTER_CUE_RE",
    "EXTERNAL_BENCHMARK_CUE_RE",
    "FORMULA_TAIL_RE",
    "HEAD2_AFTER_CONTEXT_RE",
    "HEAD2_BEFORE_CONTEXT_RE",
    "IMMUNE_AFTER_RE",
    "INTERNAL_DERIVATION_CUE_RE",
    "INTERNAL_SUBJECT_RE",
    "JSON_FENCE_LANGS",
    "JSON_FIN_KEY_RE",
    "JSON_IMMUNE_KEY_RE",
    "LATEX_MATH_CUE_RE",
    "MATH_OP_RE",
    "MD_TABLE_TAIL_RE",
    "NUM_TAIL_RE",
    "PROG_FENCE_LANGS",
    "RANGE_HYPHEN_BEFORE_RE",
    "RESTORE_LATEX_UNIT_RE",
    "RESTORE_NUM_RE",
    "RESTORE_PREFIX_NUM_RE",
    "RESTORE_RANGE_NUM_RE",
    "RESTORE_SHORTHAND_NUM_RE",
    "SORTED_UNITS",
    "SPREAD_DELTA_CUE_RE",
    "SUBCLAUSE_COMMA_RE",
    "TEMPORAL_MULTIPLIERS",
    "UNIT_ALT",
    "UNIT_PREFIXES",
    "URL_END_CHARS",
    "URL_PREFIXES",
    "_FORMULA_FIN_CUE_RE",
    "_INLINE_PROG_ASSIGN_RE",
    "_MAX_FENCE_LINES",
    "_MAX_FENCE_LINE_HOLD",
    "_MAX_INLINE_CODE_HOLD",
    "_MAX_URL_HOLD",
    "_PREFIX_SUF_MULT",
    "_PREFIX_SYM_FAMILIES",
    "_TEMPORAL_CUE_RE",
    "_decimals_for_snapped_unit",
    "_derive_alias_abbreviations",
    "_derive_head2_aliases",
    "_format_clean",
    "_format_json_number",
    "_format_restored",
    "_is_chinese_prose_line",
    "_is_ip_literal",
    "_sub_guarded",
    "infer_md_table_unit",
    "lookup_unit_spec",
    "restore_json_bare_number",
    "total_restoration_error_bound",
]
