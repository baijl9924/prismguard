"""Compiled patterns, unit tables, guarded substitution, and pseudonym abbreviation helpers."""

from __future__ import annotations

import ipaddress
import re
from typing import Callable

from app.cloak.scaler import UNIT_SPECS


SORTED_UNITS = sorted(UNIT_SPECS.keys(), key=len, reverse=True)
UNIT_ALT = "|".join(re.escape(u) for u in SORTED_UNITS)

RESTORE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    rf"(?P<unit>{UNIT_ALT})"
    r"(?![A-Za-z%‰])"
)

# Bare (unit-less) number matcher used exclusively inside arithmetic formula contexts
BARE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?![A-Za-z0-9_.%‰亿万元块美欧千百倍年月日℃°nm])"
)

# Arithmetic operators that indicate an equation / derivation expression
MATH_OP_RE = re.compile(r"[=≈+\-−×*÷/]")
IMMUNE_AFTER_RE = re.compile(r"^\s*(?:%|‰|个百分点|百分点|倍|年|月|日|Q[1-4]|mm|cm|m\b|℃|°C|nm|μm|um|sccm|Pa|GW|MW|kW|W\b)")

# Constants that are standard unit conversion, percentage, or calendar/temporal multipliers
CONVERSION_CONSTANTS = {10.0, 100.0, 1000.0, 10000.0, 1e6, 1e8}
TEMPORAL_MULTIPLIERS = {2.0, 3.0, 4.0, 6.0, 7.0, 12.0, 24.0, 30.0, 52.0, 60.0, 360.0, 365.0}
DIMENSIONLESS_MULT_CONSTANTS = CONVERSION_CONSTANTS | TEMPORAL_MULTIPLIERS
_TEMPORAL_CUE_RE = re.compile(r"(月|季|年|日|天|周|小时|分钟|年化|季度|月度|月均|日均|季均|平均|均摊)")
_FORMULA_FIN_CUE_RE = re.compile(r"(?:毛利率|净利率|利润率|成本率|占比|同比|环比|公式|算式|计算)")

# External market / industry / peer / regulatory benchmark cues: protect real-world constants introduced by LLM from blind /k
EXTERNAL_BENCHMARK_CUE_RE = re.compile(
    r"(行业平均|行业均价|市场均价|行业参考|公开市场|行业标准|大盘均价|普遍在|通常在|行业水平|公开报价|市场报价|"
    r"行业中位数|业内平均|市场参考|参考区间|同行|友商|竞品|竞争对手|其他企业|某企业|某公司|某厂商|头部企业|龙头企业|"
    r"去年披露|公开财报|公开年报|历史同期|公开报道|行业报告|权威机构|研报显示|据公开|外部披露|"
    r"监管规定|行业门槛|准入门槛|政策补贴|国家标准|注册资本|起征点|单厂平均|全国平均|"
    r"行业整体|全行业|全国市场|全球市场|市场规模|行业规模|市场总量|行业产值|世界500强|国家电网|宏观|全市场|行业总规模)"
)
EXTERNAL_AFTER_CUE_RE = re.compile(r"^\s*[（(][^）)\n]{0,18}(?:行业|同行|公开|市场|均值|参考|竞品|友商|宏观|全球|全国)")
CLAUSE_BOUNDARY_RE = re.compile(r"[。！？；\n]")
SUBCLAUSE_COMMA_RE = re.compile(r"[，]|,(?!\d{3})")
# Strong internal subject cues that override an earlier comma-separated external framing clause
INTERNAL_SUBJECT_RE = re.compile(
    r"(贵司|本公司|我司|(?<![某他友外邻行商竞品])公司|当期|本季度|本季|本项目|该客户|自身|本单|贵方|我方)"
)
# Immediate difference/spread cues right before a derived comparison delta
SPREAD_DELTA_CUE_RE = re.compile(r"(?:低|高|差|差额|价差|高于|低于|多出?|少|便宜|贵|折让|溢价|让利|净差|便宜约|低约|高约)\s*[*_`~]*\s*$")
# Internal financial derivation cues (indicates number is computed/discussed from user's own anchors)
INTERNAL_DERIVATION_CUE_RE = re.compile(
    r"(毛利|净利|利润|差额|缺口|营收|收入|成本|费用|增量|均摊|单季|折合|合计|总额|预计|测算|目标|预算|"
    r"报价|底价|返利|返点|折让|回款|现金流|盈余|亏损|单瓦|降本|提效|对应|约为|达到|可达|共计|剩余|余额|"
    r"分摊|订单|合同|金额|规模|本季|本年|当期|下季|下年|盈利|支出|投入|销售|采购|单价)"
)

# Programming languages whose fenced code blocks preserve code string literals (while STILL restoring aliases & symbolic slots)
PROG_FENCE_LANGS = {
    "python", "py", "javascript", "js", "typescript", "ts", "jsx", "tsx",
    "java", "go", "golang", "rust", "rs", "c", "cpp", "c++", "csharp", "cs",
    "php", "ruby", "rb", "swift", "kotlin", "kt", "scala", "bash", "sh",
    "zsh", "shell", "powershell", "ps1", "sql", "r", "perl", "lua",
    "dockerfile", "makefile",
}
# Inline programming variable assignment literal (e.g. `price = '163亿元'`): keep numeric literal exempt, restore aliases/slots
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
for _u in SORTED_UNITS:
    for _i in range(1, len(_u) + 1):
        UNIT_PREFIXES.add(_u[:_i])

# Greedy atomic number + optional unit-prefix tail holder (\Z = strict end-of-string, never before trailing \n!)
NUM_TAIL_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<tail>-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:,\d{0,3})*(?:\.\d*)?\s*(?P<suffix>[A-Za-z/\u4e00-\u9fff]{0,6}))\Z"
)

# Hold an in-progress arithmetic formula clause (up to 160 chars) until clause/sentence end (\Z!)
FORMULA_TAIL_RE = re.compile(r"(?P<ftail>[^\n。！？；，]{1,160})\Z")

URL_PREFIXES = ("h", "ht", "htt", "http", "https", "http:", "https:", "http:/", "https:/")
URL_END_CHARS = set(" \t\r\n)]}>，。；！？、：\"'")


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
        # Skip if match overlaps any existing protected interval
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


def _derive_alias_abbreviations(
    alias_to_entity: dict[str, str], entity_to_alias: dict[str, str]
) -> dict[str, str]:
    """Derive collision-free Chinese corporate/project abbreviation stems for pseudonyms
    (e.g. '宇星物流股份' -> '宇星物流', '宇星公司') so when an upstream LLM naturally shortens
    a cloaked enterprise pseudonym in its summary, StreamRestorer still restores it cleanly and
    verify_restoration_integrity catches any leaked stem."""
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
    # Keep only unambiguous stems (mapped uniquely to one real entity)
    return {stem: reals[0] for stem, reals in candidates.items() if len(set(reals)) == 1}

