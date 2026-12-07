"""Production-Grade SSE Streaming Sliding-Window Restorer (Gen 3).

Handles 10 critical streaming restoration boundaries:
1. Cross-chunk entity pseudonym splits (prefix-set tail holding)
2. Cross-chunk numeric / decimal / comma / composite-unit splits (e.g. "32.", "60亿", "元")
3. Inverse scaling of NEW LLM-derived unit-bearing numbers (e.g. "51.20 亿元" -> "20.00 亿元")
4. Unit-less arithmetic formula operand restoration (e.g. "256 − 204.80 = 51.20 亿元" ->
   "100 − 80 = 20.00 亿元" AND "51.20 ÷ 256 × 100% = 20.00%" -> "20.00 ÷ 100 × 100% = 20.00%")
   while NEVER touching conversion constants (× 10,000, × 100%), years, percentages, or list indices
5. Unit conversion consistency (亿元 <-> 万元 under same factor k)
6. Rounding-drift snapping (<0.5% relative error snaps to exact original input anchor)
7. Immune suffix protection (%, ‰, 倍, 年, 月, 日, Q1-Q4, mm, ℃, nm, GW untouched)
8. Cross-chunk fenced code, inline code, URL, and line-start numbered-list exemption
9. Cross-sentence derived-anchor memory (live discovered scaled values restored even without unit later)
10. Zero-drop flush() at stream end + structured RestoreTrace emission for UI tooltips
"""

from __future__ import annotations

import re

from app.cloak.scaler import UNIT_SPECS
from app.cloak.vault import SessionVault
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
    r"(?![A-Za-z0-9_.%‰亿万元美欧千百倍年月日℃°nm])"
)

# Arithmetic operators that indicate an equation / derivation expression
MATH_OP_RE = re.compile(r"[=+\-−×*÷/]")
IMMUNE_AFTER_RE = re.compile(r"^\s*(?:%|‰|个百分点|百分点|倍|年|月|日|Q[1-4]|mm|cm|m\b|℃|°C|nm|μm|um|sccm|Pa|GW|MW|kW|W\b)")

# Constants that are standard unit conversion or percentage multipliers (never scale if right after × or *)
CONVERSION_CONSTANTS = {10.0, 100.0, 1000.0, 10000.0, 1e6, 1e8}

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
# (e.g. "参考行业平均水平，贵司本季度预计毛利为 40.00 亿元") without matching "某公司/同行公司/友商公司"
INTERNAL_SUBJECT_RE = re.compile(
    r"(贵司|本公司|我司|(?<![某他友外邻行商竞品])公司|当期|本季度|本季|本项目|该客户|自身|本单|贵方|我方)"
)
# Immediate difference/spread cues right before a derived comparison delta (e.g. "较行业平均 0.826元/W 低 0.0236元/W")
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
# Note: uses Chinese full-width comma '，' (not ASCII ',' used in 10,000) as a clause boundary so
# chained equations like "毛利 = 160 − 128 = 32.00 亿元（...），毛利率 = 32.00 ÷ 160 × 100% = 20.00%。"
# flush cleanly clause-by-clause without ever slicing mid-number or mid-equation!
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


class StreamRestorer:
    def __init__(self, vault: SessionVault) -> None:
        self.vault = vault
        self._buf = ""
        self._in_fenced_code = False
        self._fence_lang_pending = False
        self._fence_is_prog_lang = False
        self._in_inline_code = False
        self._in_url = False

        # Live discovered derived surface anchors: list of (scaled_val, real_val, decimals)
        self._derived_surface_anchors: list[tuple[float, float, int]] = []
        # Rolling emitted-text tail (64 chars) so cross-chunk external-benchmark cues stay visible
        self._recent_context: str = ""

        self._aliases: list[str] = sorted(
            vault.alias_to_entity.keys(), key=len, reverse=True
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

    def _record_derived_surface(self, scaled_val: float, real_val: float, decimals: int) -> None:
        if abs(scaled_val) < 1e-9:
            return
        for sv, _, _ in self._derived_surface_anchors:
            if abs(sv - scaled_val) / max(abs(sv), 1e-9) < 0.002:
                return
        self._derived_surface_anchors.append((scaled_val, real_val, decimals))

    def _match_derived_surface(self, val: float, tolerance: float = 0.005) -> tuple[float, int] | None:
        best: tuple[float, int] | None = None
        best_rel = tolerance
        for sv, rv, dec in self._derived_surface_anchors:
            rel = abs(val - sv) / max(abs(sv), 1e-9)
            if rel < best_rel:
                best_rel = rel
                best = (rv, dec)
        return best

    def _holdback_length(self, text: str) -> int:
        if not text:
            return 0
        hold = 0

        # 1. Partial pseudonym prefix (NEVER chop a complete alias whose tail overlaps a prefix, e.g. "13800006871" ending in "1")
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
            # so unit-less operands and RHS unit are evaluated together without splitting equations!
            fm = FORMULA_TAIL_RE.search(text)
            if fm:
                ftail = fm.group("ftail")
                if MATH_OP_RE.search(ftail) and re.search(r"\d", ftail):
                    # If the clause hit the 160-char safety cap, never slice mid-number/mid-operator:
                    # shrink holdback to the nearest safe delimiter inside ftail so safe_prefix ends cleanly.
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

    def _restore_code_segment(
        self, segment: str, *, allow_numeric: bool = True
    ) -> tuple[str, list[RestoreTrace]]:
        """Restore exact entity pseudonyms, PAPILLON symbolic slots, and (when allow_numeric)
        exact anchor / arithmetic-provenance unit-bearing financial figures inside code blocks/spans.
        NEVER touches bare unitless code numbers, ports, IDs, or non-provenanced constants."""
        traces: list[RestoreTrace] = []
        if not segment:
            return "", traces

        result = segment
        # 1. Exact entity pseudonyms (always restored inside code)
        if self._alias_re is not None:
            def _rep_alias(match: re.Match[str]) -> str:
                alias = match.group(0)
                real = self.vault.alias_to_entity[alias]
                traces.append(
                    RestoreTrace(
                        kind="entity",
                        cloaked_text=alias,
                        restored_text=real,
                        factor=None,
                        formula=f"会话双射假名(代码内回填) {alias} → {real}",
                    )
                )
                return real

            result = self._alias_re.sub(_rep_alias, result)

        # 2. Exact anchor or derived-provenance unit-bearing scaled numbers (strictly unit-bearing ONLY)
        if allow_numeric and self.vault.active_families:
            k = self.vault.scale_factor

            def _rep_code_num(match: re.Match[str]) -> str:
                sign = match.group("sign") or ""
                raw_num = match.group("num")
                sep = match.group("sep") or ""
                unit = match.group("unit")
                spec = UNIT_SPECS.get(unit)
                if not spec:
                    return match.group(0)
                family, mult = spec
                if family not in self.vault.active_families:
                    return match.group(0)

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
                    self._record_derived_surface(llm_val, snapped_in_unit, out_dec)
                    traces.append(
                        RestoreTrace(
                            kind="exact_anchor",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"代码内云端值 {match.group(0)} ÷ {k:.2f} → 锚点吸附 {restored}",
                        )
                    )
                    return restored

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
                    self._record_derived_surface(llm_val, round(final_val, out_dec), out_dec)
                    traces.append(
                        RestoreTrace(
                            kind="derived_numeric",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=(
                                f"代码内派生值 {match.group(0)} ÷ {k:.2f} → 精度传播吸附[{snap_label}, "
                                f"舍入半宽±{prop_err:.4f}] → {restored}"
                            ),
                        )
                    )
                    return restored

                prov_ok, prov_label = self.vault.verify_arithmetic_provenance(family, real_base)
                if prov_ok:
                    out_dec = decimals if decimals > 0 else (2 if abs(real_val) < 100 else 1)
                    if abs(real_val - round(real_val)) < 1e-4 and decimals == 0:
                        out_dec = 0
                    formatted_num = _format_restored(real_val, out_dec, use_commas)
                    restored = f"{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, round(real_val, out_dec), out_dec)
                    traces.append(
                        RestoreTrace(
                            kind="derived_numeric",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"代码内派生值 {match.group(0)} ÷ {k:.2f} → {restored} [算术溯源:{prov_label}]",
                        )
                    )
                    return restored

                return match.group(0)

            result = RESTORE_NUM_RE.sub(_rep_code_num, result)

        # 3. PAPILLON symbolic slots (always restored inside code)
        if self._sym_re is not None:
            def _rep_sym(match: re.Match[str]) -> str:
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
                return real_val

            result = self._sym_re.sub(_rep_sym, result)

        return result, traces

    def _restore_formula_unitless(self, text: str, traces: list[RestoreTrace]) -> str:
        """Pass 3: Restore unit-less scaled operands inside arithmetic expressions
        (e.g. '256 − 204.80 = 20.00 亿元' -> '100 − 80 = 20.00 亿元',
         '51.20 ÷ 256 × 100% = 20.00%' -> '20.00 ÷ 100 × 100% = 20.00%').
        """
        if not self.vault.active_families or not MATH_OP_RE.search(text):
            return text

        k = self.vault.scale_factor
        lines = text.splitlines(keepends=True)
        out_lines: list[str] = []

        for line in lines:
            if not MATH_OP_RE.search(line):
                out_lines.append(line)
                continue

            # Replace bare numbers that sit in an arithmetic context AND match an input/derived scaled anchor
            def _rep_bare(match: re.Match[str]) -> str:
                s_idx, e_idx = match.start(), match.end()
                before = line[max(0, s_idx - 10) : s_idx]
                after = line[e_idx : min(len(line), e_idx + 12)]

                # Never touch immune suffixes (%, 年, mm, etc.)
                if IMMUNE_AFTER_RE.match(after):
                    return match.group(0)

                # Never touch markdown list numbers at line start ("1. ", "2. ")
                if re.match(r"^\s*$", line[:s_idx]) and after.startswith((".", "、", ")")):
                    return match.group(0)

                # Require genuine arithmetic operator adjacency before OR after the number
                has_op_before = bool(re.search(r"[=+\-−×*÷/(（]\s*$", before))
                has_op_after = bool(re.search(r"^\s*[=+\-−×*÷/)）]", after))
                if not (has_op_before or has_op_after):
                    return match.group(0)

                sign = match.group("sign") or ""
                raw_num = match.group("num")
                use_commas = "," in raw_num
                clean_num = raw_num.replace(",", "")
                decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
                val = float(f"{sign}{clean_num}")

                # Never touch explicit unit conversion multipliers right after × or * (e.g. "× 10,000", "× 100")
                if re.search(r"[×*]\s*$", before) and abs(val) in CONVERSION_CONSTANTS:
                    return match.group(0)

                # 1. Exact match against input scaled surface anchors (e.g. 256 -> 100, 204.80 -> 80)
                anc = self.vault.match_scaled_surface(val, tolerance=0.005)
                if anc is not None:
                    restored = _format_clean(anc.orig_display, anc.orig_decimals, use_commas)
                    traces.append(
                        RestoreTrace(
                            kind="exact_anchor",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"公式锚点 {match.group(0)} ÷ {k:.2f} → {restored}",
                        )
                    )
                    return restored

                # 2. Exact match against live discovered derived scaled values (e.g. 51.20 -> 20.00)
                drv = self._match_derived_surface(val, tolerance=0.005)
                if drv is not None:
                    real_v, dec = drv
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
                            formula=f"公式派生项 {match.group(0)} ÷ {k:.2f} → {restored}",
                        )
                    )
                    return restored

                # 3. Ratio/Difference fallback: if paired with a known scaled anchor via ÷ / − / +
                # (e.g. "51.20 ÷ 256" appearing before "51.20亿元" was ever seen)
                if re.search(r"^\s*[÷/+\-−]", after):
                    # Check if right-hand operand matches a known scaled anchor (require at least one digit!)
                    rm = re.search(r"^\s*[÷/+\-−]\s*(-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)", after)
                    if rm:
                        rhs_val = float(rm.group(1).replace(",", ""))
                        if self.vault.match_scaled_surface(rhs_val, tolerance=0.005) is not None:
                            real_v = val / k
                            out_dec = decimals if decimals > 0 else 2
                            restored = _format_clean(real_v, out_dec, use_commas)
                            self._record_derived_surface(val, real_v, out_dec)
                            traces.append(
                                RestoreTrace(
                                    kind="derived_numeric",
                                    cloaked_text=match.group(0),
                                    restored_text=restored,
                                    factor=k,
                                    formula=f"公式联动推导 {match.group(0)} ÷ {k:.2f} → {restored}",
                                )
                            )
                            return restored

                return match.group(0)

            out_lines.append(BARE_NUM_RE.sub(_rep_bare, line))

        return "".join(out_lines)

    def _restore_plain_segment(self, segment: str) -> tuple[str, list[RestoreTrace]]:
        traces: list[RestoreTrace] = []
        if not segment:
            return "", traces

        # Pass 1: Entity pseudonyms -> real enterprise entities
        result = segment
        if self._alias_re is not None:
            def _rep_alias(match: re.Match[str]) -> str:
                alias = match.group(0)
                real = self.vault.alias_to_entity[alias]
                traces.append(
                    RestoreTrace(
                        kind="entity",
                        cloaked_text=alias,
                        restored_text=real,
                        factor=None,
                        formula=f"会话双射假名 {alias} → {real}",
                    )
                )
                return real

            result = self._alias_re.sub(_rep_alias, result)

        if self.vault.active_families:
            k = self.vault.scale_factor

            # Pass 2: Unit-bearing scaled values (both exact anchors and LLM-derived values)
            def _rep_num(match: re.Match[str]) -> str:
                sign = match.group("sign") or ""
                raw_num = match.group("num")
                sep = match.group("sep") or ""
                unit = match.group("unit")
                spec = UNIT_SPECS.get(unit)
                if not spec:
                    return match.group(0)
                family, mult = spec
                if family not in self.vault.active_families:
                    return match.group(0)

                use_commas = "," in raw_num
                clean_num = raw_num.replace(",", "")
                decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
                llm_val = float(f"{sign}{clean_num}")
                real_val = llm_val / k
                real_base = real_val * mult

                # Step 1: Exact input anchor snap (<0.5% drift snaps to exact user anchor FIRST,
                # preserving original comma formatting like '1,850万元' when scaled display dropped commas!)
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
                    self._record_derived_surface(llm_val, snapped_in_unit, out_dec)
                    traces.append(
                        RestoreTrace(
                            kind="exact_anchor",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"云端值 {match.group(0)} ÷ {k:.2f} → 锚点吸附 {restored}",
                        )
                    )
                    return restored

                # Clause-local context before & immediately after match (reset at sentence/semicolon boundaries!)
                before_raw = (self._recent_context + result[: match.start()])[-64:]
                before_clause = CLAUSE_BOUNDARY_RE.split(before_raw)[-1]
                after_clause = CLAUSE_BOUNDARY_RE.split(result[match.end() : match.end() + 24])[0]

                # Step 1.5 (Gen 9): Precision-propagated derived spread/difference linkage BEFORE external-cue suppression!
                # Fixes comparative clauses like "较行业平均 0.826元/W 低 0.0236元/W" where 0.0236 = (0.70 - 0.68) * 1.18
                # MUST be linked and restored to 0.02元/W rather than wrongly suppressed by "行业平均" earlier in the clause!
                snapped_base, snap_label, prop_err = self.vault.snap_derived_provenance(
                    family, llm_val, k, decimals, mult
                )
                is_spread_delta_derived = (
                    snapped_base is not None
                    and snap_label in {"pairwise_diff", "pairwise_sum"}
                    and bool(SPREAD_DELTA_CUE_RE.search(before_clause[-16:]))
                )

                # Step 2: Explicit external / peer / industry / macro attribution guard
                # Split comma sub-clause when an explicit internal subject (贵司/本公司/我司/当期/本季度...)
                # appears AFTER an earlier external framing clause (e.g. "参考行业平均水平，贵司本季度预计毛利为 40.00 亿元")!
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
                            formula=f"外部行业/同行/宏观公开基准 {match.group(0)}，保留原值不逆除 k={k:.2f}",
                        )
                    )
                    return match.group(0)

                # Step 3: Precision-propagated forward-rounding snapping, arithmetic provenance & magnitude guard
                prov_ok = snapped_base is not None
                prov_label = snap_label
                if not prov_ok:
                    prov_ok, prov_label = self.vault.verify_arithmetic_provenance(family, real_base)

                clause_has_math = bool(MATH_OP_RE.search(before_clause[-24:]) or MATH_OP_RE.search(after_clause[:12]))
                clause_has_internal = bool(INTERNAL_DERIVATION_CUE_RE.search(before_clause) or SPREAD_DELTA_CUE_RE.search(before_clause[-16:]))

                # Sanity magnitude guard: if a number has NO arithmetic provenance AND NO math formula adjacency
                # AND abs(real_base) > 10x the largest input anchor in this family (e.g. 5000亿 vs user's 100亿),
                # preserve conservatively rather than corrupting an external macro figure by dividing by k!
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
                            formula=f"宏观量级保护(>10x输入锚点且无算术溯源)，保守保留原值 {match.group(0)} 不逆除 k={k:.2f}",
                        )
                    )
                    return match.group(0)

                if not prov_ok and not clause_has_math and not clause_has_internal:
                    traces.append(
                        RestoreTrace(
                            kind="external_unscaled_warning",
                            cloaked_text=match.group(0),
                            restored_text=match.group(0),
                            factor=None,
                            formula=f"未检出算术溯源或内部核算语境，保守保留原值 {match.group(0)} 不逆除 k={k:.2f}",
                        )
                    )
                    return match.group(0)

                if snapped_base is not None:
                    final_val = snapped_base / mult
                    if decimals > 0:
                        # Clean trailing zeros when exact snapped value needs fewer decimals (e.g. 0.0236 -> 0.02)
                        min_dec = 2 if abs(final_val * 100 - round(final_val * 100)) < 1e-4 else decimals
                        out_dec = min(decimals, min_dec) if is_spread_delta_derived else decimals
                    else:
                        out_dec = 2 if abs(final_val) < 100 and abs(final_val - round(final_val)) >= 1e-4 else 0
                    formatted_num = _format_clean(final_val, out_dec, use_commas)
                    restored = f"{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, round(final_val, out_dec), out_dec)
                    traces.append(
                        RestoreTrace(
                            kind="derived_numeric",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=(
                                f"LLM派生值 {match.group(0)} ÷ {k:.2f} → 精度传播吸附[{snap_label}, "
                                f"舍入半宽±{prop_err:.4f}] → {restored}"
                            ),
                        )
                    )
                    return restored

                out_dec = decimals if decimals > 0 else (2 if abs(real_val) < 100 else 1)
                if abs(real_val - round(real_val)) < 1e-4 and decimals == 0:
                    out_dec = 0
                formatted_num = _format_restored(real_val, out_dec, use_commas)
                restored = f"{formatted_num}{sep}{unit}"
                self._record_derived_surface(llm_val, round(real_val, out_dec), out_dec)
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
                        formula=f"LLM派生值 {match.group(0)} ÷ {k:.2f} → {restored}{prov_tag}",
                    )
                )
                return restored

            result = RESTORE_NUM_RE.sub(_rep_num, result)

            # Pass 3: Unit-less operands inside arithmetic formulas (e.g. "256 - 204.80 = 20.00亿元")
            result = self._restore_formula_unitless(result, traces)

        # Pass 4 (V3.1): PAPILLON Symbolic Slots (run AFTER linear passes so real filled values are never re-divided!)
        if self._sym_re is not None:
            def _rep_sym(match: re.Match[str]) -> str:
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
                return real_val

            result = self._sym_re.sub(_rep_sym, result)

        self._recent_context = (self._recent_context + result)[-64:]
        return result, traces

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
                        self._in_fenced_code = False
                        self._fence_lang_pending = False
                        self._fence_is_prog_lang = False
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
                        i = nl + 1
                        plain_start = i
                        continue

                allow_num = not self._fence_is_prog_lang
                idx = s.find("```", i)
                if idx == -1:
                    if final:
                        restored, tr = self._restore_code_segment(s[i:], allow_numeric=allow_num)
                        out.append(restored)
                        traces.extend(tr)
                        self._buf = ""
                        return "".join(out), traces
                    hold = self._code_holdback_length(s[i:], allow_numeric=allow_num)
                    cut = n - hold
                    if cut > i:
                        restored, tr = self._restore_code_segment(s[i:cut], allow_numeric=allow_num)
                        out.append(restored)
                        traces.extend(tr)
                    self._buf = s[cut:]
                    return "".join(out), traces
                restored, tr = self._restore_code_segment(s[i:idx], allow_numeric=allow_num)
                out.append(restored)
                out.append("```")
                traces.extend(tr)
                self._recent_context = (self._recent_context + restored + "```")[-64:]
                self._in_fenced_code = False
                self._fence_is_prog_lang = False
                i = idx + 3
                plain_start = i
                continue

            if self._in_inline_code:
                bt_idx = s.find("`", i)
                nl_idx = s.find("\n", i)
                # Bug 4: Terminate inline code span on newline so an unpaired backtick NEVER poisons subsequent lines!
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
                    allow_num = not bool(_INLINE_PROG_ASSIGN_RE.match(inner))
                    restored, tr = self._restore_code_segment(inner, allow_numeric=allow_num)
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
                    # Safety cap: flush safe prefix rather than buffering unbounded single-line text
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
                while j < n and s[j] not in URL_END_CHARS:
                    j += 1
                out.append(s[i:j])
                if j < n:
                    self._in_url = False
                    i = j
                    plain_start = i
                    continue
                self._buf = ""
                return "".join(out), traces

            if s.startswith("```", i):
                _flush_plain(i)
                out.append("```")
                self._in_fenced_code = True
                self._fence_lang_pending = True
                self._fence_is_prog_lang = False
                i += 3
                plain_start = i
                continue

            if s[i] == "`":
                if not final and i >= n - 2:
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
        if not self._buf:
            return "", []
        return self._process_stateful(final=True)
