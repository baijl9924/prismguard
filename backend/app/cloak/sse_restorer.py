"""Production-Grade SSE Streaming Sliding-Window Restorer (V3.5 Hardened) & JSON-Aware Tool Call Restorer.

Handles 12 critical streaming restoration boundaries:
1. Cross-chunk entity pseudonym splits (prefix-set tail holding)
2. Cross-chunk numeric / decimal / comma / composite-unit splits (e.g. "32.", "60亿", "元")
3. Inverse scaling of NEW LLM-derived unit-bearing numbers (e.g. "51.20 亿元" -> "20.00 亿元")
4. Unit-less arithmetic formula operand restoration with STRICT family & context guards
   (restores "256 − 204.80 = 51.20 亿元" -> "100 − 80 = 20.00 亿元" while NEVER corrupting
   bare constants like "月均值 × 12" or "50 + 12 = 62")
5. Single-Pass Protected Span Guard: Pass 1 (aliases) & Pass 4 (symbolic slots) record protected spans
   so Pass 2/3 NEVER double-divide numeric text inside restored entity/project names (e.g. "百亿100亿元产业基金")
6. Precision URL restoration: exempts scheme/domain/port (except exact fake IP hosts), restores aliases,
   fake IPs & symbolic slots inside URL paths & query params while keeping raw numeric path segments exempt
7. Inline-code formula consistency (`256 - 204.80 = 51.20亿元` -> `100 - 80 = 20.00亿元`) & unclosed
   fenced-code circuit breaker (auto-resets on double blank line + Chinese prose OR >= 120 lines)
8. Unit conversion consistency (亿元 <-> 万元 under same factor k)
9. Rounding-drift snapping (<0.5% relative error snaps to exact original input anchor)
10. Immune suffix protection (%, ‰, 倍, 年, 月, 日, Q1-Q4, mm, ℃, nm, GW untouched)
11. Zero-drop flush() at stream end + structured RestoreTrace emission for UI tooltips
12. JsonToolCallRestorer: JSON-string-literal streaming state machine decoding \\uXXXX (ensure_ascii=True)
    and escaping restored output via json.dumps()[1:-1] for 100% valid streaming tool_calls JSON
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Callable

from app.cloak.scaler import UNIT_SPECS
from app.cloak.vault import NumericAnchor, SessionVault
from app.schemas import RestoreTrace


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


class StreamRestorer:
    def __init__(self, vault: SessionVault) -> None:
        self.vault = vault
        self._buf = ""
        self._in_fenced_code = False
        self._fence_lang_pending = False
        self._fence_is_prog_lang = False
        self._fence_lines_seen = 0
        self._fence_blank_run = 0
        self._in_inline_code = False
        self._in_url = False
        self._url_buf = ""

        # Live discovered derived surface anchors: list of (scaled_val, real_val, decimals, family)
        self._derived_surface_anchors: list[tuple[float, float, int, str]] = []
        # Rolling emitted-text tail (64 chars) so cross-chunk external-benchmark cues stay visible
        self._recent_context: str = ""

        self._abbrev_aliases: dict[str, str] = _derive_alias_abbreviations(
            vault.alias_to_entity, vault.entity_to_alias
        )
        self._alias_lookup: dict[str, str] = {
            **self._abbrev_aliases,
            **vault.alias_to_entity,
        }
        self._aliases: list[str] = sorted(
            self._alias_lookup.keys(), key=len, reverse=True
        )
        self._alias_prefixes: set[str] = set()
        self._max_alias_len = 0
        for alias in self._aliases:
            self._max_alias_len = max(self._max_alias_len, len(alias))
            for i in range(1, len(alias)):
                self._alias_prefixes.add(alias[:i])

        if self._aliases:
            self._alias_re: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(a) for a in self._aliases)
            )
        else:
            self._alias_re = None

        # V3.1 PAPILLON symbolic slots (e.g. [[FIN_1]], [[FIN_DIFF]], [[FIN_DIFF_WAN]])
        self._sym_keys: list[str] = sorted(
            vault.symbolic_slots.keys(), key=len, reverse=True
        )
        self._sym_prefixes: set[str] = set()
        self._max_sym_len = 0
        for sk in self._sym_keys:
            self._max_sym_len = max(self._max_sym_len, len(sk))
            for i in range(1, len(sk)):
                self._sym_prefixes.add(sk[:i])
        if self._sym_keys:
            self._sym_re: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(sk) for sk in self._sym_keys)
            )
        else:
            self._sym_re = None

    def _record_derived_surface(
        self, scaled_val: float, real_val: float, decimals: int, family: str = ""
    ) -> None:
        if abs(scaled_val) < 1e-9:
            return
        for sv, _, _, fam in self._derived_surface_anchors:
            if fam == family and abs(sv - scaled_val) / max(abs(sv), 1e-9) < 0.002:
                return
        self._derived_surface_anchors.append((scaled_val, real_val, decimals, family))

    def _match_derived_surface(
        self,
        val: float,
        tolerance: float = 0.005,
        allowed_families: set[str] | None = None,
    ) -> tuple[float, int, str] | None:
        best: tuple[float, int, str] | None = None
        best_rel = tolerance
        for sv, rv, dec, fam in self._derived_surface_anchors:
            if allowed_families is not None and fam and fam not in allowed_families:
                continue
            rel = abs(val - sv) / max(abs(sv), 1e-9)
            if rel < best_rel:
                best_rel = rel
                best = (rv, dec, fam)
        return best

    def _match_anchor_in_families(
        self,
        val: float,
        allowed_families: set[str] | None,
        tolerance: float = 0.005,
    ) -> NumericAnchor | None:
        if allowed_families is None:
            return self.vault.match_scaled_surface(val, tolerance=tolerance)
        best: NumericAnchor | None = None
        best_rel = tolerance
        for fam in allowed_families:
            anc = self.vault.match_scaled_surface(val, tolerance=best_rel, family=fam)
            if anc is not None:
                denom = max(abs(anc.scaled_display), 1e-9)
                rel = abs(val - anc.scaled_display) / denom
                if rel < best_rel:
                    best_rel = rel
                    best = anc
        return best

    def _holdback_length(self, text: str) -> int:
        if not text:
            return 0
        hold = 0

        # 1. Partial pseudonym prefix (NEVER chop a complete alias whose tail overlaps a prefix)
        if self._max_alias_len > 1:
            complete_end = max((len(a) for a in self._aliases if text.endswith(a)), default=0)
            max_check = min(len(text), self._max_alias_len - 1)
            for L in range(max_check, 0, -1):
                if text[-L:] in self._alias_prefixes:
                    if complete_end > L:
                        if text[-complete_end:] in self._alias_prefixes:
                            hold = max(hold, complete_end)
                        break
                    hold = max(hold, L)
                    break

        # 1.5. Partial PAPILLON symbolic slot prefix (e.g. "[[FIN_D")
        if self._max_sym_len > 1:
            max_check = min(len(text), self._max_sym_len - 1)
            for L in range(max_check, 0, -1):
                if text[-L:] in self._sym_prefixes:
                    hold = max(hold, L)
                    break

        # 2. Partial number or number + unit prefix (always hold whole number atomically)
        if self.vault.active_families:
            m = NUM_TAIL_RE.search(text)
            if m:
                tail = m.group("tail")
                suffix = m.group("suffix")
                if suffix == "" or suffix in UNIT_PREFIXES:
                    hold = max(hold, len(tail))

            # 3. Hold active incomplete arithmetic formula clause (e.g., "256 − 204.80 = 51.")
            fm = FORMULA_TAIL_RE.search(text)
            if fm:
                ftail = fm.group("ftail")
                if MATH_OP_RE.search(ftail) and re.search(r"\d", ftail):
                    if len(ftail) >= 160 and len(text) > len(ftail):
                        safe_cut = re.search(r"[）) \t]", ftail)
                        if safe_cut:
                            hold = max(hold, len(ftail) - safe_cut.end())
                        else:
                            hold = max(hold, len(ftail))
                    else:
                        hold = max(hold, len(ftail))

        # 4. Partial URL prefix
        for pref in URL_PREFIXES:
            if text.endswith(pref):
                hold = max(hold, len(pref))

        # 5. Partial backtick fence
        if text.endswith("``"):
            hold = max(hold, 2)
        elif text.endswith("`"):
            hold = max(hold, 1)

        return hold

    def _code_holdback_length(self, text: str, *, allow_numeric: bool) -> int:
        """Holdback tail inside fenced/long code blocks so split aliases, symbolic slots,
        unit-bearing scaled numbers, or closing fences never tear across chunks."""
        if not text:
            return 0
        hold = 0
        if self._max_alias_len > 1:
            complete_end = max((len(a) for a in self._aliases if text.endswith(a)), default=0)
            max_check = min(len(text), self._max_alias_len - 1)
            for L in range(max_check, 0, -1):
                if text[-L:] in self._alias_prefixes:
                    if complete_end > L:
                        if text[-complete_end:] in self._alias_prefixes:
                            hold = max(hold, complete_end)
                        break
                    hold = max(hold, L)
                    break
        if self._max_sym_len > 1:
            max_check = min(len(text), self._max_sym_len - 1)
            for L in range(max_check, 0, -1):
                if text[-L:] in self._sym_prefixes:
                    hold = max(hold, L)
                    break
        if allow_numeric and self.vault.active_families:
            m = NUM_TAIL_RE.search(text)
            if m:
                tail = m.group("tail")
                suffix = m.group("suffix")
                if suffix == "" or suffix in UNIT_PREFIXES:
                    hold = max(hold, len(tail))
        if text.endswith("``"):
            hold = max(hold, 2)
        elif text.endswith("`"):
            hold = max(hold, 1)
        return hold

    def _restore_url(self, url: str) -> tuple[str, list[RestoreTrace]]:
        """Precision URL restorer:
        - Exempts protocol, normal domain names, ports, and raw numeric URL segments (e.g. /163元).
        - Restores exact fake IP hosts (e.g. http://100.64.0.1:8080/...) back to real internal IPs.
        - Restores aliases, fake IPs, and PAPILLON symbolic slots inside URL path & query parameters.
        """
        traces: list[RestoreTrace] = []
        if not url:
            return "", traces

        scheme_sep = url.find("://")
        if scheme_sep == -1:
            return url, traces

        auth_start = scheme_sep + 3
        split_idx = len(url)
        for ch in ("/", "?", "#"):
            pos = url.find(ch, auth_start)
            if pos != -1 and pos < split_idx:
                split_idx = pos

        scheme = url[:auth_start]
        authority = url[auth_start:split_idx]
        rest = url[split_idx:]

        # Restore authority host ONLY if host itself is a registered IP alias (never touch normal domains or ports)
        restored_authority = authority
        if authority and self.vault.alias_to_entity:
            userinfo = ""
            hostport = authority
            if "@" in authority:
                userinfo, hostport = authority.rsplit("@", 1)
                userinfo += "@"
            host = hostport
            port_part = ""
            if hostport.startswith("["):
                rb = hostport.find("]")
                if rb != -1:
                    host = hostport[1:rb]
                    port_part = hostport[rb + 1 :]
            elif ":" in hostport:
                host, p = hostport.rsplit(":", 1)
                port_part = f":{p}"
            if _is_ip_literal(host) and host in self.vault.alias_to_entity:
                real_ip = self.vault.alias_to_entity[host]
                traces.append(
                    RestoreTrace(
                        kind="entity",
                        cloaked_text=host,
                        restored_text=real_ip,
                        factor=None,
                        formula=f"URL主机假IP回填 {host} → {real_ip}",
                    )
                )
                wrapped = f"[{real_ip}]" if ":" in real_ip else real_ip
                restored_authority = f"{userinfo}{wrapped}{port_part}"

        # Restore aliases (names/IPs/emails/phones) & symbolic slots inside URL path + query (NO numeric /k!)
        restored_rest = rest
        protected: list[tuple[int, int]] = []
        if rest and self._alias_re is not None:
            def _rep_url_alias(match: re.Match[str]) -> tuple[str, bool]:
                alias = match.group(0)
                real = self._alias_lookup[alias]
                traces.append(
                    RestoreTrace(
                        kind="entity",
                        cloaked_text=alias,
                        restored_text=real,
                        factor=None,
                        formula=f"URL路径/参数假名回填 {alias} → {real}",
                    )
                )
                return real, True

            restored_rest, protected = _sub_guarded(restored_rest, self._alias_re, _rep_url_alias, protected)

        if restored_rest and self._sym_re is not None:
            def _rep_url_sym(match: re.Match[str]) -> tuple[str, bool]:
                slot = match.group(0)
                real_val = self.vault.symbolic_slots[slot]
                traces.append(
                    RestoreTrace(
                        kind="symbolic_slot",
                        cloaked_text=slot,
                        restored_text=real_val,
                        factor=None,
                        formula=f"URL路径/参数符号槽位回填 {slot} → {real_val}",
                    )
                )
                return real_val, True

            restored_rest, protected = _sub_guarded(restored_rest, self._sym_re, _rep_url_sym, protected)

        return f"{scheme}{restored_authority}{restored_rest}", traces

    def _restore_code_segment(
        self,
        segment: str,
        *,
        allow_numeric: bool = True,
        allow_formula: bool = False,
    ) -> tuple[str, list[RestoreTrace]]:
        """Restore exact entity pseudonyms, PAPILLON symbolic slots, and (when allow_numeric)
        exact anchor / arithmetic-provenance unit-bearing financial figures inside code blocks/spans
        with single-pass protected span guards."""
        traces: list[RestoreTrace] = []
        if not segment:
            return "", traces

        result = segment
        protected: list[tuple[int, int]] = []

        # 1. Exact entity pseudonyms (always restored inside code; spans protected from Pass 2/3)
        if self._alias_re is not None:
            def _rep_alias(match: re.Match[str]) -> tuple[str, bool]:
                alias = match.group(0)
                real = self._alias_lookup[alias]
                traces.append(
                    RestoreTrace(
                        kind="entity",
                        cloaked_text=alias,
                        restored_text=real,
                        factor=None,
                        formula=f"会话双射假名(代码内回填) {alias} → {real}",
                    )
                )
                return real, True

            result, protected = _sub_guarded(result, self._alias_re, _rep_alias, protected)

        # 2. Exact anchor or derived-provenance unit-bearing scaled numbers (strictly unit-bearing ONLY)
        if allow_numeric and self.vault.active_families:
            k = self.vault.scale_factor

            def _rep_code_num(match: re.Match[str]) -> tuple[str, bool]:
                sign = match.group("sign") or ""
                raw_num = match.group("num")
                sep = match.group("sep") or ""
                unit = match.group("unit")
                spec = UNIT_SPECS.get(unit)
                if not spec:
                    return match.group(0), False
                family, mult = spec
                if family not in self.vault.active_families:
                    return match.group(0), False

                use_commas = "," in raw_num
                clean_num = raw_num.replace(",", "")
                decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
                llm_val = float(f"{sign}{clean_num}")
                real_val = llm_val / k
                real_base = real_val * mult

                # Exact input anchor snap
                anchor = self.vault.snap_to_anchor(family, real_base, tolerance=0.005)
                if anchor is not None:
                    snapped_in_unit = anchor.orig_base / mult
                    out_dec = (
                        anchor.orig_decimals
                        if abs(snapped_in_unit * mult - anchor.orig_base) < 1e-6
                        else decimals
                    )
                    out_commas = use_commas or (anchor.orig_use_commas and abs(snapped_in_unit) >= 1000.0)
                    formatted_num = _format_clean(snapped_in_unit, out_dec, out_commas)
                    restored = f"{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, snapped_in_unit, out_dec, family)
                    traces.append(
                        RestoreTrace(
                            kind="exact_anchor",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"代码内云端值 {match.group(0)} ÷ {k:.4g} → 锚点吸附 {restored}",
                        )
                    )
                    return restored, True

                # Exact derived arithmetic provenance snap
                snapped_base, snap_label, prop_err = self.vault.snap_derived_provenance(
                    family, llm_val, k, decimals, mult
                )
                if snapped_base is not None:
                    final_val = snapped_base / mult
                    out_dec = (
                        decimals
                        if decimals > 0
                        else (2 if abs(final_val) < 100 and abs(final_val - round(final_val)) >= 1e-4 else 0)
                    )
                    formatted_num = _format_clean(final_val, out_dec, use_commas)
                    restored = f"{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, round(final_val, out_dec), out_dec, family)
                    traces.append(
                        RestoreTrace(
                            kind="derived_numeric",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=(
                                f"代码内派生值 {match.group(0)} ÷ {k:.4g} → 精度传播吸附[{snap_label}, "
                                f"舍入半宽±{prop_err:.4f}] → {restored}"
                            ),
                        )
                    )
                    return restored, True

                prov_ok, prov_label = self.vault.verify_arithmetic_provenance(family, real_base)
                if prov_ok:
                    out_dec = decimals if decimals > 0 else (2 if abs(real_val) < 100 else 1)
                    if abs(real_val - round(real_val)) < 1e-4 and decimals == 0:
                        out_dec = 0
                    formatted_num = _format_restored(real_val, out_dec, use_commas)
                    restored = f"{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, round(real_val, out_dec), out_dec, family)
                    traces.append(
                        RestoreTrace(
                            kind="derived_numeric",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"代码内派生值 {match.group(0)} ÷ {k:.4g} → {restored} [算术溯源:{prov_label}]",
                        )
                    )
                    return restored, True

                return match.group(0), False

            result, protected = _sub_guarded(result, RESTORE_NUM_RE, _rep_code_num, protected)

            # 2.5 Inline code formula consistency: run guarded Pass 3 for non-assignment inline formulas
            if allow_formula:
                result, protected = self._restore_formula_unitless(result, traces, protected)

        # 3. PAPILLON symbolic slots (always restored inside code, skipping protected alias spans)
        if self._sym_re is not None:
            def _rep_sym(match: re.Match[str]) -> tuple[str, bool]:
                slot = match.group(0)
                real_val = self.vault.symbolic_slots[slot]
                traces.append(
                    RestoreTrace(
                        kind="symbolic_slot",
                        cloaked_text=slot,
                        restored_text=real_val,
                        factor=None,
                        formula=f"PAPILLON 本地预计算回填(代码内) {slot} → {real_val}",
                    )
                )
                return real_val, True

            result, protected = _sub_guarded(result, self._sym_re, _rep_sym, protected)

        return result, traces

    def _restore_formula_unitless(
        self,
        text: str,
        traces: list[RestoreTrace],
        protected: list[tuple[int, int]] | None = None,
    ) -> tuple[str, list[tuple[int, int]]]:
        """Pass 3: Restore unit-less scaled operands inside arithmetic expressions with STRICT
        family, context, and protected-span guards (never corrupts `月均值 × 12` or `50 + 12 = 62`)."""
        prot = list(protected or [])
        if not self.vault.active_families or not MATH_OP_RE.search(text):
            return text, prot

        k = self.vault.scale_factor
        lines = text.splitlines(keepends=True)
        out_lines: list[str] = []
        updated_protected: list[tuple[int, int]] = []
        orig_line_offset = 0
        out_line_offset = 0

        for line in lines:
            line_len = len(line)
            line_end = orig_line_offset + line_len
            line_prot = [
                (max(0, ps - orig_line_offset), min(line_len, pe - orig_line_offset))
                for ps, pe in prot
                if pe > orig_line_offset and ps < line_end
            ]

            if not MATH_OP_RE.search(line):
                out_lines.append(line)
                for ps, pe in line_prot:
                    updated_protected.append((out_line_offset + ps, out_line_offset + pe))
                orig_line_offset = line_end
                out_line_offset += line_len
                continue

            # Determine active dimension families explicitly present on this line
            line_fams = {
                UNIT_SPECS[m.group("unit")][0]
                for m in RESTORE_NUM_RE.finditer(line)
                if m.group("unit") in UNIT_SPECS
            }
            if line_fams:
                allowed_fams = line_fams & self.vault.active_families
                if not allowed_fams:
                    out_lines.append(line)
                    for ps, pe in line_prot:
                        updated_protected.append((out_line_offset + ps, out_line_offset + pe))
                    orig_line_offset = line_end
                    out_line_offset += line_len
                    continue
            else:
                allowed_fams = set(self.vault.active_families)

            has_fin_unit = bool(line_fams & self.vault.active_families)
            has_fin_cue = bool(
                INTERNAL_DERIVATION_CUE_RE.search(line) or _FORMULA_FIN_CUE_RE.search(line)
            )
            has_temporal_cue = bool(_TEMPORAL_CUE_RE.search(line))

            # Pre-check line-level anchor evidence so bare unrelated math (`50 + 12 = 62`, `月均值 × 12`) is NEVER touched!
            # For exact input anchors, allow same-currency linked families (e.g., `cny` <-> `cny_per_watt` in `195.064 ÷ 147.064 ≈ 0.544元/W`).
            currency_roots = {f.split("_", 1)[0] for f in allowed_fams}
            exact_anchor_fams = {
                f for f in self.vault.active_families if f.split("_", 1)[0] in currency_roots
            } or set(allowed_fams)

            matched_by_fam: dict[str, int] = {}
            total_matched_operands = 0
            for bm in BARE_NUM_RE.finditer(line):
                bs, be = bm.start(), bm.end()
                if any(not (be <= ps or bs >= pe) for ps, pe in line_prot):
                    continue
                b_before = line[max(0, bs - 10) : bs]
                b_after = line[be : min(line_len, be + 12)]
                if IMMUNE_AFTER_RE.match(b_after):
                    continue
                if not (
                    re.search(r"[=≈+\-−×*÷/(（]\s*$", b_before)
                    or re.search(r"^\s*[=≈+\-−×*÷/)）]", b_after)
                ):
                    continue
                bval = float(f"{bm.group('sign') or ''}{bm.group('num').replace(',', '')}")
                if re.search(r"[×*]\s*$", b_before) and abs(bval) in DIMENSIONLESS_MULT_CONSTANTS:
                    continue
                if (
                    re.search(r"[÷/]\s*$", b_before)
                    and abs(bval) in DIMENSIONLESS_MULT_CONSTANTS
                    and has_temporal_cue
                ):
                    continue
                anc_probe = self._match_anchor_in_families(bval, exact_anchor_fams, tolerance=0.005)
                if anc_probe is not None:
                    matched_by_fam[anc_probe.family] = matched_by_fam.get(anc_probe.family, 0) + 1
                    total_matched_operands += 1
                    continue
                drv_probe = self._match_derived_surface(bval, tolerance=0.005, allowed_families=allowed_fams)
                if drv_probe is not None:
                    dfam = drv_probe[2] or next(iter(allowed_fams))
                    matched_by_fam[dfam] = matched_by_fam.get(dfam, 0) + 1
                    total_matched_operands += 1

            has_same_fam_pair = any(cnt >= 2 for cnt in matched_by_fam.values())
            if not (has_fin_unit or (has_fin_cue and total_matched_operands >= 1) or has_same_fam_pair):
                out_lines.append(line)
                for ps, pe in line_prot:
                    updated_protected.append((out_line_offset + ps, out_line_offset + pe))
                orig_line_offset = line_end
                out_line_offset += line_len
                continue

            # If a single family dominates matched operands and no unit explicitly overrode it, lock to that family
            if not line_fams and len(matched_by_fam) == 1:
                allowed_fams = set(matched_by_fam.keys())

            def _rep_bare(match: re.Match[str]) -> tuple[str, bool]:
                s_idx, e_idx = match.start(), match.end()
                before = line[max(0, s_idx - 10) : s_idx]
                after = line[e_idx : min(len(line), e_idx + 12)]

                # Never touch immune suffixes (%, 年, mm, etc.)
                if IMMUNE_AFTER_RE.match(after):
                    return match.group(0), False

                # Never touch markdown list numbers at line start ("1. ", "2. ")
                if re.match(r"^\s*$", line[:s_idx]) and after.startswith((".", "、", ")")):
                    return match.group(0), False

                # Require genuine arithmetic operator adjacency before OR after the number
                has_op_before = bool(re.search(r"[=≈+\-−×*÷/(（]\s*$", before))
                has_op_after = bool(re.search(r"^\s*[=≈+\-−×*÷/)）]", after))
                if not (has_op_before or has_op_after):
                    return match.group(0), False

                sign = match.group("sign") or ""
                raw_num = match.group("num")
                use_commas = "," in raw_num
                clean_num = raw_num.replace(",", "")
                decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
                val = float(f"{sign}{clean_num}")

                # Never touch explicit unit conversion or calendar multipliers right after × or * (e.g. "× 10,000", "× 12")
                if re.search(r"[×*]\s*$", before) and abs(val) in DIMENSIONLESS_MULT_CONSTANTS:
                    return match.group(0), False
                # Never touch calendar divisors right after ÷ or / in temporal averaging (e.g. "÷ 12")
                if (
                    re.search(r"[÷/]\s*$", before)
                    and abs(val) in DIMENSIONLESS_MULT_CONSTANTS
                    and has_temporal_cue
                ):
                    return match.group(0), False

                # 1. Exact match against input scaled surface anchors in same-currency families
                anc = self._match_anchor_in_families(val, exact_anchor_fams, tolerance=0.005)
                if anc is not None:
                    restored = _format_clean(anc.orig_display, anc.orig_decimals, use_commas)
                    traces.append(
                        RestoreTrace(
                            kind="exact_anchor",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"公式锚点 {match.group(0)} ÷ {k:.4g} → {restored}",
                        )
                    )
                    return restored, True

                # 2. Exact match against live discovered derived scaled values in allowed_fams
                drv = self._match_derived_surface(val, tolerance=0.005, allowed_families=allowed_fams)
                if drv is not None:
                    real_v, dec, _fam = drv
                    if decimals == 0 and abs(real_v - round(real_v)) < 1e-4:
                        out_dec = 0
                    else:
                        out_dec = decimals if decimals > 0 else dec
                    restored = _format_clean(real_v, out_dec, use_commas)
                    traces.append(
                        RestoreTrace(
                            kind="derived_numeric",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"公式派生项 {match.group(0)} ÷ {k:.4g} → {restored}",
                        )
                    )
                    return restored, True

                # 3. Ratio/Difference fallback: paired with a known same-family scaled anchor via ÷ / − / +
                if re.search(r"^\s*[÷/+\-−]", after):
                    rm = re.search(r"^\s*[÷/+\-−]\s*(-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)", after)
                    if rm:
                        rhs_val = float(rm.group(1).replace(",", ""))
                        rhs_anc = self._match_anchor_in_families(rhs_val, allowed_fams, tolerance=0.005)
                        if rhs_anc is not None:
                            real_v = val / k
                            out_dec = decimals if decimals > 0 else 2
                            restored = _format_clean(real_v, out_dec, use_commas)
                            self._record_derived_surface(val, real_v, out_dec, rhs_anc.family)
                            traces.append(
                                RestoreTrace(
                                    kind="derived_numeric",
                                    cloaked_text=match.group(0),
                                    restored_text=restored,
                                    factor=k,
                                    formula=f"公式联动推导 {match.group(0)} ÷ {k:.4g} → {restored}",
                                )
                            )
                            return restored, True

                return match.group(0), False

            new_line, new_line_prot = _sub_guarded(line, BARE_NUM_RE, _rep_bare, line_prot)
            out_lines.append(new_line)
            for ps, pe in new_line_prot:
                updated_protected.append((out_line_offset + ps, out_line_offset + pe))
            orig_line_offset = line_end
            out_line_offset += len(new_line)

        return "".join(out_lines), updated_protected

    def _restore_plain_segment(self, segment: str) -> tuple[str, list[RestoreTrace]]:
        traces: list[RestoreTrace] = []
        if not segment:
            return "", traces

        result = segment
        protected: list[tuple[int, int]] = []

        # Pass 1: Entity pseudonyms -> real enterprise entities (spans locked in `protected`!)
        if self._alias_re is not None:
            def _rep_alias(match: re.Match[str]) -> tuple[str, bool]:
                alias = match.group(0)
                real = self._alias_lookup[alias]
                traces.append(
                    RestoreTrace(
                        kind="entity",
                        cloaked_text=alias,
                        restored_text=real,
                        factor=None,
                        formula=f"会话双射假名 {alias} → {real}",
                    )
                )
                return real, True

            result, protected = _sub_guarded(result, self._alias_re, _rep_alias, protected)

        if self.vault.active_families:
            k = self.vault.scale_factor
            # Keep snapshot of result before Pass 2 for accurate clause-local context lookup
            pass2_src = result

            # Pass 2: Unit-bearing scaled values (strictly skipping `protected` alias spans!)
            def _rep_num(match: re.Match[str]) -> tuple[str, bool]:
                sign = match.group("sign") or ""
                raw_num = match.group("num")
                sep = match.group("sep") or ""
                unit = match.group("unit")
                spec = UNIT_SPECS.get(unit)
                if not spec:
                    return match.group(0), False
                family, mult = spec
                if family not in self.vault.active_families:
                    return match.group(0), False

                use_commas = "," in raw_num
                clean_num = raw_num.replace(",", "")
                decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
                llm_val = float(f"{sign}{clean_num}")
                real_val = llm_val / k
                real_base = real_val * mult

                # Step 1: Exact input anchor snap (<0.5% drift snaps to exact user anchor FIRST)
                anchor = self.vault.snap_to_anchor(family, real_base, tolerance=0.005)
                if anchor is not None:
                    snapped_in_unit = anchor.orig_base / mult
                    out_dec = (
                        anchor.orig_decimals
                        if abs(snapped_in_unit * mult - anchor.orig_base) < 1e-6
                        else decimals
                    )
                    out_commas = use_commas or (anchor.orig_use_commas and abs(snapped_in_unit) >= 1000.0)
                    formatted_num = _format_clean(snapped_in_unit, out_dec, out_commas)
                    restored = f"{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, snapped_in_unit, out_dec, family)
                    traces.append(
                        RestoreTrace(
                            kind="exact_anchor",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"云端值 {match.group(0)} ÷ {k:.4g} → 锚点吸附 {restored}",
                        )
                    )
                    return restored, True

                # Clause-local context before & immediately after match (reset at sentence/semicolon boundaries!)
                before_raw = (self._recent_context + pass2_src[: match.start()])[-64:]
                before_clause = CLAUSE_BOUNDARY_RE.split(before_raw)[-1]
                after_clause = CLAUSE_BOUNDARY_RE.split(pass2_src[match.end() : match.end() + 24])[0]

                # Step 1.5: Precision-propagated derived spread/difference linkage BEFORE external-cue suppression
                snapped_base, snap_label, prop_err = self.vault.snap_derived_provenance(
                    family, llm_val, k, decimals, mult
                )
                is_spread_delta_derived = (
                    snapped_base is not None
                    and snap_label in {"pairwise_diff", "pairwise_sum"}
                    and bool(SPREAD_DELTA_CUE_RE.search(before_clause[-16:]))
                )

                # Step 2: Explicit external / peer / industry / macro attribution guard
                sub_before = SUBCLAUSE_COMMA_RE.split(before_clause)[-1]
                ext_in_before_clause = bool(EXTERNAL_BENCHMARK_CUE_RE.search(before_clause))
                ext_in_sub_before = bool(EXTERNAL_BENCHMARK_CUE_RE.search(sub_before))
                internal_subj_in_sub = bool(INTERNAL_SUBJECT_RE.search(sub_before))
                if ext_in_before_clause and (not ext_in_sub_before) and internal_subj_in_sub:
                    is_external_before = False
                else:
                    is_external_before = ext_in_before_clause

                if (not is_spread_delta_derived) and (
                    is_external_before
                    or EXTERNAL_AFTER_CUE_RE.search(after_clause)
                ):
                    traces.append(
                        RestoreTrace(
                            kind="external_unscaled_warning",
                            cloaked_text=match.group(0),
                            restored_text=match.group(0),
                            factor=None,
                            formula=f"外部行业/同行/宏观公开基准 {match.group(0)}，保留原值不逆除 k={k:.4g}",
                        )
                    )
                    return match.group(0), False

                # Step 3: Precision-propagated forward-rounding snapping, arithmetic provenance & magnitude guard
                prov_ok = snapped_base is not None
                prov_label = snap_label
                if not prov_ok:
                    prov_ok, prov_label = self.vault.verify_arithmetic_provenance(family, real_base)

                clause_has_math = bool(MATH_OP_RE.search(before_clause[-24:]) or MATH_OP_RE.search(after_clause[:12]))
                clause_has_internal = bool(
                    INTERNAL_DERIVATION_CUE_RE.search(before_clause)
                    or SPREAD_DELTA_CUE_RE.search(before_clause[-16:])
                )

                family_max_anchor = max(
                    (abs(anc.orig_base) for anc in self.vault.numeric_anchors if anc.family == family),
                    default=0.0,
                )
                if (
                    (not prov_ok)
                    and (not clause_has_math)
                    and family_max_anchor > 0.0
                    and abs(real_base) > family_max_anchor * 10.0
                ):
                    traces.append(
                        RestoreTrace(
                            kind="external_unscaled_warning",
                            cloaked_text=match.group(0),
                            restored_text=match.group(0),
                            factor=None,
                            formula=f"宏观量级保护(>10x输入锚点且无算术溯源)，保守保留原值 {match.group(0)} 不逆除 k={k:.4g}",
                        )
                    )
                    return match.group(0), False

                if not prov_ok and not clause_has_math and not clause_has_internal:
                    traces.append(
                        RestoreTrace(
                            kind="external_unscaled_warning",
                            cloaked_text=match.group(0),
                            restored_text=match.group(0),
                            factor=None,
                            formula=f"未检出算术溯源或内部核算语境，保守保留原值 {match.group(0)} 不逆除 k={k:.4g}",
                        )
                    )
                    return match.group(0), False

                if snapped_base is not None:
                    final_val = snapped_base / mult
                    if decimals > 0:
                        min_dec = 2 if abs(final_val * 100 - round(final_val * 100)) < 1e-4 else decimals
                        out_dec = min(decimals, min_dec) if is_spread_delta_derived else decimals
                    else:
                        out_dec = 2 if abs(final_val) < 100 and abs(final_val - round(final_val)) >= 1e-4 else 0
                    formatted_num = _format_clean(final_val, out_dec, use_commas)
                    restored = f"{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, round(final_val, out_dec), out_dec, family)
                    traces.append(
                        RestoreTrace(
                            kind="derived_numeric",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=(
                                f"LLM派生值 {match.group(0)} ÷ {k:.4g} → 精度传播吸附[{snap_label}, "
                                f"舍入半宽±{prop_err:.4f}] → {restored}"
                            ),
                        )
                    )
                    return restored, True

                out_dec = decimals if decimals > 0 else (2 if abs(real_val) < 100 else 1)
                if abs(real_val - round(real_val)) < 1e-4 and decimals == 0:
                    out_dec = 0
                formatted_num = _format_restored(real_val, out_dec, use_commas)
                restored = f"{formatted_num}{sep}{unit}"
                self._record_derived_surface(llm_val, round(real_val, out_dec), out_dec, family)
                prov_tag = (
                    f" [算术溯源:{prov_label}, 近似逆缩放±{prop_err:.4f}{unit}]"
                    if prov_ok
                    else (
                        f" [公式推导, 近似逆缩放±{prop_err:.4f}{unit}]"
                        if clause_has_math
                        else f" [内部核算语境, 近似逆缩放±{prop_err:.4f}{unit}]"
                    )
                )
                traces.append(
                    RestoreTrace(
                        kind="derived_numeric",
                        cloaked_text=match.group(0),
                        restored_text=restored,
                        factor=k,
                        formula=f"LLM派生值 {match.group(0)} ÷ {k:.4g} → {restored}{prov_tag}",
                    )
                )
                return restored, True

            result, protected = _sub_guarded(result, RESTORE_NUM_RE, _rep_num, protected)

            # Pass 3: Unit-less operands inside arithmetic formulas (respecting `protected` spans!)
            result, protected = self._restore_formula_unitless(result, traces, protected)

        # Pass 4 (V3.1): PAPILLON Symbolic Slots (run AFTER linear passes, skipping `protected` alias spans!)
        if self._sym_re is not None:
            def _rep_sym(match: re.Match[str]) -> tuple[str, bool]:
                slot = match.group(0)
                real_val = self.vault.symbolic_slots[slot]
                traces.append(
                    RestoreTrace(
                        kind="symbolic_slot",
                        cloaked_text=slot,
                        restored_text=real_val,
                        factor=None,
                        formula=f"PAPILLON 本地预计算回填 {slot} → {real_val}（零精确金额出境）",
                    )
                )
                return real_val, True

            result, protected = _sub_guarded(result, self._sym_re, _rep_sym, protected)

        self._recent_context = (self._recent_context + result)[-64:]
        return result, traces

    def _reset_fence_state(self) -> None:
        self._in_fenced_code = False
        self._fence_lang_pending = False
        self._fence_is_prog_lang = False
        self._fence_lines_seen = 0
        self._fence_blank_run = 0

    def _process_stateful(self, final: bool = False) -> tuple[str, list[RestoreTrace]]:
        out: list[str] = []
        traces: list[RestoreTrace] = []
        i = 0
        s = self._buf
        n = len(s)
        plain_start = 0

        def _flush_plain(end_idx: int) -> None:
            nonlocal plain_start
            if end_idx > plain_start:
                seg = s[plain_start:end_idx]
                restored, tr = self._restore_plain_segment(seg)
                out.append(restored)
                traces.extend(tr)
            plain_start = end_idx

        while i < n:
            if self._in_fenced_code:
                if self._fence_lang_pending:
                    nl = s.find("\n", i)
                    close_f = s.find("```", i)
                    if close_f != -1 and (nl == -1 or close_f < nl):
                        lang_body = s[i:close_f]
                        restored, tr = self._restore_code_segment(lang_body, allow_numeric=True)
                        out.append(restored)
                        out.append("```")
                        traces.extend(tr)
                        self._reset_fence_state()
                        i = close_f + 3
                        plain_start = i
                        continue
                    if nl == -1:
                        if not final and (n - i) < 32:
                            self._buf = s[i:]
                            return "".join(out), traces
                        self._fence_lang_pending = False
                        self._fence_is_prog_lang = False
                    else:
                        lang_line = s[i:nl].strip().lower()
                        lang_tok = lang_line.split()[0] if lang_line else ""
                        self._fence_is_prog_lang = lang_tok in PROG_FENCE_LANGS
                        out.append(s[i : nl + 1])
                        self._fence_lang_pending = False
                        self._fence_lines_seen = 0
                        self._fence_blank_run = 0
                        i = nl + 1
                        plain_start = i
                        continue

                allow_num = not self._fence_is_prog_lang
                close_idx = s.find("```", i)
                nl_idx = s.find("\n", i)

                # Case 1: Closing fence appears on the current line (before any newline)
                if close_idx != -1 and (nl_idx == -1 or close_idx < nl_idx):
                    restored, tr = self._restore_code_segment(s[i:close_idx], allow_numeric=allow_num)
                    out.append(restored)
                    out.append("```")
                    traces.extend(tr)
                    self._recent_context = (self._recent_context + restored + "```")[-64:]
                    self._reset_fence_state()
                    i = close_idx + 3
                    plain_start = i
                    continue

                # Case 2: Complete line inside fenced code block
                if nl_idx != -1:
                    line_seg = s[i : nl_idx + 1]
                    # Unclosed-fence circuit breaker: double blank line followed by natural Chinese prose
                    if self._fence_blank_run >= 2 and _is_chinese_prose_line(line_seg):
                        self._reset_fence_state()
                        plain_start = i
                        continue

                    restored, tr = self._restore_code_segment(line_seg, allow_numeric=allow_num)
                    out.append(restored)
                    traces.extend(tr)
                    self._fence_lines_seen += 1
                    if line_seg.strip() == "":
                        self._fence_blank_run += 1
                    else:
                        self._fence_blank_run = 0
                    i = nl_idx + 1
                    plain_start = i
                    # Unclosed-fence line-count circuit breaker (> 120 lines)
                    if self._fence_lines_seen >= _MAX_FENCE_LINES:
                        self._reset_fence_state()
                    continue

                # Case 3: Incomplete trailing line inside fenced code block
                rem_code = s[i:]
                if final:
                    if self._fence_blank_run >= 2 and _is_chinese_prose_line(rem_code):
                        self._reset_fence_state()
                        restored, tr = self._restore_plain_segment(rem_code)
                    else:
                        restored, tr = self._restore_code_segment(rem_code, allow_numeric=allow_num)
                    out.append(restored)
                    traces.extend(tr)
                    self._buf = ""
                    return "".join(out), traces

                if len(rem_code) <= _MAX_FENCE_LINE_HOLD:
                    # Wait for newline or closing fence so blank-run / prose detection works at any chunk size
                    self._buf = rem_code
                    return "".join(out), traces

                hold = self._code_holdback_length(rem_code, allow_numeric=allow_num)
                cut = n - hold
                if cut > i:
                    restored, tr = self._restore_code_segment(s[i:cut], allow_numeric=allow_num)
                    out.append(restored)
                    traces.extend(tr)
                self._buf = s[cut:]
                return "".join(out), traces

            if self._in_inline_code:
                bt_idx = s.find("`", i)
                nl_idx = s.find("\n", i)
                # Terminate inline code span on newline so an unpaired backtick NEVER poisons subsequent lines!
                if nl_idx != -1 and (bt_idx == -1 or nl_idx < bt_idx):
                    restored, tr = self._restore_plain_segment(s[i : nl_idx + 1])
                    out.append(restored)
                    traces.extend(tr)
                    self._in_inline_code = False
                    i = nl_idx + 1
                    plain_start = i
                    continue
                if bt_idx != -1:
                    inner = s[i:bt_idx]
                    is_prog_assign = bool(_INLINE_PROG_ASSIGN_RE.match(inner))
                    restored, tr = self._restore_code_segment(
                        inner,
                        allow_numeric=not is_prog_assign,
                        allow_formula=not is_prog_assign,
                    )
                    out.append(restored)
                    out.append("`")
                    traces.extend(tr)
                    self._recent_context = (self._recent_context + restored + "`")[-64:]
                    self._in_inline_code = False
                    i = bt_idx + 1
                    plain_start = i
                    continue
                if final:
                    # Unpaired backtick reaching end of stream: treat tail as plain text so nothing is lost
                    restored, tr = self._restore_plain_segment(s[i:])
                    out.append(restored)
                    traces.extend(tr)
                    self._in_inline_code = False
                    self._buf = ""
                    return "".join(out), traces
                if (n - i) > _MAX_INLINE_CODE_HOLD:
                    hold = self._code_holdback_length(s[i:], allow_numeric=True)
                    cut = n - hold
                    if cut > i:
                        restored, tr = self._restore_code_segment(s[i:cut], allow_numeric=True)
                        out.append(restored)
                        traces.extend(tr)
                    self._buf = s[cut:]
                    return "".join(out), traces
                self._buf = s[i:]
                return "".join(out), traces

            if self._in_url:
                j = i
                while j < n:
                    ch = s[j]
                    if ch in URL_END_CHARS:
                        if ch == "]":
                            so_far = self._url_buf + s[i:j]
                            if so_far.rfind("[[") > so_far.rfind("]]"):
                                j += 1
                                continue
                        break
                    j += 1
                self._url_buf += s[i:j]
                if j < n or final:
                    restored_url, url_tr = self._restore_url(self._url_buf)
                    out.append(restored_url)
                    traces.extend(url_tr)
                    self._recent_context = (self._recent_context + restored_url)[-64:]
                    self._url_buf = ""
                    self._in_url = False
                    if j < n:
                        i = j
                        plain_start = i
                        continue
                    self._buf = ""
                    return "".join(out), traces
                # Safety cap against unbounded URL buffering without delimiters
                if len(self._url_buf) > _MAX_URL_HOLD:
                    restored_url, url_tr = self._restore_url(self._url_buf)
                    out.append(restored_url)
                    traces.extend(url_tr)
                    self._url_buf = ""
                    self._in_url = False
                self._buf = ""
                return "".join(out), traces

            if s.startswith("```", i):
                _flush_plain(i)
                out.append("```")
                self._in_fenced_code = True
                self._fence_lang_pending = True
                self._fence_is_prog_lang = False
                self._fence_lines_seen = 0
                self._fence_blank_run = 0
                i += 3
                plain_start = i
                continue

            if s[i] == "`":
                if not final and (n - i) < 3 and s[i:] == "`" * (n - i):
                    break
                _flush_plain(i)
                out.append("`")
                self._in_inline_code = True
                i += 1
                plain_start = i
                continue

            if s.startswith("http://", i) or s.startswith("https://", i):
                _flush_plain(i)
                self._in_url = True
                self._url_buf = ""
                continue

            i += 1

        rem = s[plain_start:]
        if final:
            restored, tr = self._restore_plain_segment(rem)
            out.append(restored)
            traces.extend(tr)
            self._buf = ""
        else:
            hold = self._holdback_length(rem)
            safe_len = len(rem) - hold
            if safe_len > 0:
                restored, tr = self._restore_plain_segment(rem[:safe_len])
                out.append(restored)
                traces.extend(tr)
            self._buf = rem[safe_len:]

        return "".join(out), traces

    def feed(self, chunk: str) -> tuple[str, list[RestoreTrace]]:
        if not chunk:
            return "", []
        self._buf += chunk
        return self._process_stateful(final=False)

    def flush(self) -> tuple[str, list[RestoreTrace]]:
        if not self._buf and not self._url_buf:
            return "", []
        return self._process_stateful(final=True)

    def verify_restoration_integrity(self, restored_text: str) -> dict[str, Any]:
        """Post-stream integrity verifier: ensures zero cloaked entity aliases, symbolic slots,
        or distinct scaled input anchors remain un-restored in the final output."""
        residual: list[str] = []
        checked = 0
        if not restored_text:
            return {"verified": True, "residual_tokens": [], "checked_anchors": 0}

        # 1. Entity aliases AND unambiguous LLM abbreviation stems must never linger in restored text
        for alias, real in self._alias_lookup.items():
            if not alias or alias == real:
                continue
            checked += 1
            if alias in restored_text and alias not in residual:
                residual.append(alias)

        # 2. Symbolic slots must never linger in restored text
        for slot in self.vault.symbolic_slots:
            checked += 1
            if slot in restored_text:
                residual.append(slot)

        # 3. Distinct scaled numeric anchors (both full surface with unit AND bare high-precision decimal)
        seen_surfaces: set[str] = set()
        for anc in self.vault.numeric_anchors:
            sd = anc.scaled_display
            if abs(sd - anc.orig_display) < 1e-4:
                continue
            cand_nums = []
            for fmt in (f"{sd:.4f}".rstrip("0").rstrip("."), f"{sd:.3f}".rstrip("0").rstrip("."), f"{sd:.2f}"):
                if fmt and fmt not in cand_nums:
                    cand_nums.append(fmt)
            primary_surf = f"{cand_nums[0]}{anc.unit}"
            if primary_surf in seen_surfaces:
                continue
            seen_surfaces.add(primary_surf)
            checked += 1
            hit_tok: str | None = None
            for num_s in cand_nums:
                if anc.unit and f"{num_s}{anc.unit}" in restored_text:
                    hit_tok = f"{num_s}{anc.unit}"
                    break
                if "." in num_s and len(num_s) >= 4:
                    orig_s = f"{anc.orig_display:.{anc.orig_decimals}f}"
                    if num_s != orig_s and re.search(rf"(?<![0-9.]){re.escape(num_s)}(?![0-9.])", restored_text):
                        hit_tok = num_s
                        break
            if hit_tok is not None:
                residual.append(hit_tok)

        return {
            "verified": len(residual) == 0,
            "residual_tokens": residual[:10],
            "checked_anchors": checked,
        }


_JSON_SIMPLE_ESCAPES: dict[str, str] = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


class JsonToolCallRestorer:
    """JSON-Aware Streaming Restorer for OpenAI/Anthropic `tool_calls` JSON arguments.

    Tracks JSON string literal boundaries across arbitrary chunk splits, decodes JSON escape
    sequences (including `\\uXXXX` and UTF-16 surrogate pairs emitted under `ensure_ascii=True`)
    before running `StreamRestorer`, and safely re-escapes restored fragments via
    `json.dumps(val)[1:-1]` so restored arguments remain 100% valid JSON even when real entity
    names contain quotes, backslashes, or newlines.
    """

    def __init__(self, vault: SessionVault, *, ensure_ascii: bool = False) -> None:
        self.vault = vault
        self.ensure_ascii = ensure_ascii
        self.restore_count: int = 0
        self._in_string = False
        self._str_restorer: StreamRestorer | None = None
        self._esc_active = False
        self._unicode_buf: str | None = None
        self._pending_high_surrogate: int | None = None

    def _encode_json_fragment(self, text: str) -> str:
        if not text:
            return ""
        return json.dumps(text, ensure_ascii=self.ensure_ascii)[1:-1]

    def _feed_decoded(
        self,
        decoded: str,
        out: list[str],
        traces_out: list[RestoreTrace],
    ) -> None:
        if not decoded or self._str_restorer is None:
            return
        restored, tr = self._str_restorer.feed(decoded)
        if tr:
            self.restore_count += len(tr)
            traces_out.extend(tr)
        if restored:
            out.append(self._encode_json_fragment(restored))

    def _flush_pending_surrogate(self, out: list[str], traces_out: list[RestoreTrace]) -> None:
        if self._pending_high_surrogate is not None:
            cp = self._pending_high_surrogate
            self._pending_high_surrogate = None
            self._feed_decoded(chr(cp), out, traces_out)

    def feed_with_traces(self, chunk: str) -> tuple[str, list[RestoreTrace]]:
        if not chunk:
            return "", []

        out: list[str] = []
        traces: list[RestoreTrace] = []
        plain_acc: list[str] = []

        def _commit_plain() -> None:
            if plain_acc:
                self._feed_decoded("".join(plain_acc), out, traces)
                plain_acc.clear()

        for ch in chunk:
            if not self._in_string:
                out.append(ch)
                if ch == '"':
                    self._in_string = True
                    self._str_restorer = StreamRestorer(self.vault)
                    self._esc_active = False
                    self._unicode_buf = None
                    self._pending_high_surrogate = None
                continue

            # Inside a JSON string literal
            if self._unicode_buf is not None:
                if ch in _HEX_DIGITS:
                    self._unicode_buf += ch
                    if len(self._unicode_buf) == 4:
                        code = int(self._unicode_buf, 16)
                        self._unicode_buf = None
                        if self._pending_high_surrogate is not None:
                            if 0xDC00 <= code <= 0xDFFF:
                                combined = (
                                    0x10000
                                    + ((self._pending_high_surrogate - 0xD800) << 10)
                                    + (code - 0xDC00)
                                )
                                self._pending_high_surrogate = None
                                plain_acc.append(chr(combined))
                            else:
                                _commit_plain()
                                self._flush_pending_surrogate(out, traces)
                                if 0xD800 <= code <= 0xDBFF:
                                    self._pending_high_surrogate = code
                                else:
                                    plain_acc.append(chr(code))
                        elif 0xD800 <= code <= 0xDBFF:
                            self._pending_high_surrogate = code
                        else:
                            plain_acc.append(chr(code))
                else:
                    # Malformed \u escape: preserve raw safely and reprocess `ch`
                    _commit_plain()
                    self._flush_pending_surrogate(out, traces)
                    bad_seq = "\\u" + self._unicode_buf
                    self._unicode_buf = None
                    plain_acc.append(bad_seq)
                    if ch == '"':
                        _commit_plain()
                        if self._str_restorer is not None:
                            rem, tr = self._str_restorer.flush()
                            if tr:
                                self.restore_count += len(tr)
                                traces.extend(tr)
                            if rem:
                                out.append(self._encode_json_fragment(rem))
                        out.append('"')
                        self._in_string = False
                        self._str_restorer = None
                    elif ch == "\\":
                        self._esc_active = True
                    else:
                        plain_acc.append(ch)
                continue

            if self._esc_active:
                self._esc_active = False
                if ch == "u":
                    self._unicode_buf = ""
                    continue
                if self._pending_high_surrogate is not None:
                    _commit_plain()
                    self._flush_pending_surrogate(out, traces)
                if ch in _JSON_SIMPLE_ESCAPES:
                    plain_acc.append(_JSON_SIMPLE_ESCAPES[ch])
                else:
                    plain_acc.append("\\" + ch)
                continue

            if ch == "\\":
                self._esc_active = True
                continue

            if self._pending_high_surrogate is not None:
                _commit_plain()
                self._flush_pending_surrogate(out, traces)

            if ch == '"':
                _commit_plain()
                if self._str_restorer is not None:
                    rem, tr = self._str_restorer.flush()
                    if tr:
                        self.restore_count += len(tr)
                        traces.extend(tr)
                    if rem:
                        out.append(self._encode_json_fragment(rem))
                out.append('"')
                self._in_string = False
                self._str_restorer = None
                continue

            plain_acc.append(ch)

        _commit_plain()
        return "".join(out), traces

    def flush_with_traces(self) -> tuple[str, list[RestoreTrace]]:
        if not self._in_string:
            return "", []
        out: list[str] = []
        traces: list[RestoreTrace] = []
        self._flush_pending_surrogate(out, traces)
        if self._unicode_buf is not None:
            self._feed_decoded("\\u" + self._unicode_buf, out, traces)
            self._unicode_buf = None
        if self._esc_active:
            self._feed_decoded("\\", out, traces)
            self._esc_active = False
        if self._str_restorer is not None:
            rem, tr = self._str_restorer.flush()
            if tr:
                self.restore_count += len(tr)
                traces.extend(tr)
            if rem:
                out.append(self._encode_json_fragment(rem))
            self._str_restorer = None
        self._in_string = False
        return "".join(out), traces

    def feed(self, chunk: str) -> str:
        text, _ = self.feed_with_traces(chunk)
        return text

    def flush(self) -> str:
        text, _ = self.flush_with_traces()
        return text
