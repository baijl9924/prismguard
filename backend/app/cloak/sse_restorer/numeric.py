"""Conformal numeric inverse-scaling, Markdown table, LaTeX, and arithmetic formula restoration."""

from __future__ import annotations

import math
import re

from app.cloak.scaler import SHORTHAND_UNIT_SPECS, lookup_unit_spec
from app.cloak.sse_restorer.patterns import (
    BARE_NUM_RE,
    CLAUSE_BOUNDARY_RE,
    CONVERSION_CONSTANTS,
    DATE_TOKEN_RE,
    DIMENSIONLESS_MULT_CONSTANTS,
    EXTERNAL_AFTER_CUE_RE,
    EXTERNAL_BENCHMARK_CUE_RE,
    HEAD2_AFTER_CONTEXT_RE,
    HEAD2_BEFORE_CONTEXT_RE,
    IMMUNE_AFTER_RE,
    INTERNAL_DERIVATION_CUE_RE,
    INTERNAL_SUBJECT_RE,
    LATEX_MATH_CUE_RE,
    MATH_OP_RE,
    RANGE_HYPHEN_BEFORE_RE,
    RESTORE_LATEX_UNIT_RE,
    RESTORE_NUM_RE,
    RESTORE_PREFIX_NUM_RE,
    RESTORE_RANGE_NUM_RE,
    RESTORE_SHORTHAND_NUM_RE,
    SPREAD_DELTA_CUE_RE,
    SUBCLAUSE_COMMA_RE,
    _FORMULA_FIN_CUE_RE,
    _PREFIX_SUF_MULT,
    _PREFIX_SYM_FAMILIES,
    _TEMPORAL_CUE_RE,
    _decimals_for_snapped_unit,
    _format_clean,
    _format_restored,
    _sub_guarded,
    infer_md_table_unit,
    total_restoration_error_bound,
)
from app.cloak.vault import UNIT_PRICE_FAMILIES, NumericAnchor, SessionVault
from app.schemas import RestoreTrace


_MD_SEP_CELL_RE = re.compile(r"^:?-{2,}:?$")
_MD_PURE_NUM_CELL_RE = re.compile(
    r"^(?P<lpad>\s*(?:[*_`~]{1,3})?\s*)(?P<sign>-?)(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)(?P<rpad>\s*(?:[*_`~]{1,3})?\s*)$"
)
_DIV_LINE_RE = re.compile(r"(?:[÷/]|\\(?:div|frac)\b)")
_LATEX_OP_BEFORE_RE = re.compile(r"(?:[=≈+\-−×*÷/(（{]\s*$|\\(?:times|div|cdot|frac)\s*$)")
_PLAIN_OP_BEFORE_RE = re.compile(r"[=≈+\-−×*÷/(（]\s*$")
_LATEX_OP_AFTER_RE = re.compile(r"^(?:\s*[=≈+\-−×*÷/)）}]|\s*\\(?:times|div|cdot)\b)")
_PLAIN_OP_AFTER_RE = re.compile(r"^\s*[=≈+\-−×*÷/)）]")
_MUL_BEFORE_RE = re.compile(r"(?:[×*]|\\times|\\cdot)\s*$")
_MUL_AFTER_RE = re.compile(r"^\s*(?:[×*]|\\times\b|\\cdot\b)")
_DIV_BEFORE_RE = re.compile(r"(?:[÷/]|\\div)\s*$")
_LHS_MUL_NUM_RE = re.compile(r"(-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)\s*(?:[×*]|\\times|\\cdot)\s*$")
_AFTER_PAIR_OP_RE = re.compile(r"^\s*(?:[÷/+\-−]|\\div\b)")
_AFTER_DIV_OP_RE = re.compile(r"^\s*(?:[÷/]|\\div\b)")
_AFTER_PAIR_RHS_RE = re.compile(r"^\s*(?:[÷/+\-−]|\\div\b)\s*(-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)")
_ONLY_WS_RE = re.compile(r"^\s*$")
_BREAKDOWN_RESTORE_BEFORE_OK_RE = re.compile(
    r"(?:[\u4e00-\u9fffA-Za-z][：:=\s为约达\*_`~]{0,4}|[、，,:：]\s*)$"
)
_BREAKDOWN_RESTORE_BEFORE_DENY_RE = re.compile(
    r"(?:第|共|占比|比例|约占|同比|环比|增长|下降|提升|编号|版本|型号|批次|(?i:\bv\b|\bq\b))[：:=\s为约\*_`~]{0,4}$"
)
_BREAKDOWN_RESTORE_AFTER_UNIT_RE = re.compile(
    r"^\s*(?:[%％‰/]|个百分点|百分点|倍|亿元|万元|千元|美元|欧元|港元|人民币|元|块|亿|万|年|月|日|人|台|件|套|个|项|次|片)"
)
_BREAKDOWN_BARE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?![A-Za-z0-9_%‰亿万元块美欧港千百倍年月日℃°nm]|\.\d)"
)


def _append_shifted_protected(
    line_prot: list[tuple[int, int]],
    out_offset: int,
    updated_protected: list[tuple[int, int]],
) -> None:
    for ps, pe in line_prot:
        updated_protected.append((out_offset + ps, out_offset + pe))


def _extract_line_families(line: str) -> set[str]:
    line_fams: set[str] = set()
    for m in RESTORE_NUM_RE.finditer(line):
        sp = lookup_unit_spec(m.group("unit"))
        if sp:
            line_fams.add(sp[0])
    for m in RESTORE_LATEX_UNIT_RE.finditer(line):
        sp = lookup_unit_spec(m.group("unit"))
        if sp:
            line_fams.add(sp[0])
    return line_fams


class _NumericRestorationMixin:
    vault: SessionVault
    _derived_surface_anchors: list[tuple[float, float, int, str]]
    _recent_context: str
    _md_table_active: bool
    _md_table_col_units: dict[int, str]
    _md_table_immune_cols: set[int]
    _alias_re: re.Pattern[str] | None
    _alias_lookup: dict[str, str]
    _seen_full_aliases: set[str]
    _head2_re: re.Pattern[str] | None
    _head2_lookup: dict[str, str]
    _sym_re: re.Pattern[str] | None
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
                rel = min(
                    abs(val - anc.scaled_display) / denom,
                    abs(abs(val) - abs(anc.scaled_display)) / denom,
                )
                if rel < best_rel:
                    best_rel = rel
                    best = anc
        return best

    def _is_external_context(
        self,
        before_clause: str,
        after_clause: str,
    ) -> bool:
        """Determine whether the clause immediately around a number attributes it to an external benchmark.

        Fixes subclause poisoning so `"比行业平均0.70元/W更具优势，预计若营收增长10%将新增7.76亿元"`
        protects `0.70元/W` while STILL restoring `7.76亿元`!
        """
        if EXTERNAL_AFTER_CUE_RE.search(after_clause):
            return True
        ext_in_before = bool(EXTERNAL_BENCHMARK_CUE_RE.search(before_clause))
        if not ext_in_before:
            return False
        sub_before = SUBCLAUSE_COMMA_RE.split(before_clause)[-1]
        ext_in_sub = bool(EXTERNAL_BENCHMARK_CUE_RE.search(sub_before))
        if ext_in_sub:
            return True
        # Earlier comma-separated subclause had an external cue, NOT this subclause:
        # release poisoning if this subclause has an internal subject OR internal derivation cue!
        if INTERNAL_SUBJECT_RE.search(sub_before) or INTERNAL_DERIVATION_CUE_RE.search(sub_before):
            return False
        return True

    def _restore_single_amount(
        self,
        *,
        full_match_str: str,
        sign: str,
        raw_num: str,
        sep: str,
        unit: str,
        family: str,
        mult: float,
        before_raw: str,
        after_raw: str,
        traces: list[RestoreTrace],
        prefix_sym: str = "",
        suffix_sep: str = "",
        lwrap: str = "",
        rwrap: str = "",
        allow_unprovenanced_internal: bool = True,
    ) -> tuple[str, bool]:
        """Core single-number restoration helper shared by standard, range, prefix-symbol, LaTeX, and shorthand passes."""
        if family not in self.vault.active_families:
            return full_match_str, False

        k = self.vault.scale_factor
        # Range-hyphen guard (`100亿元-223.31亿元` -> keep literal `-` outside and restore positive 223.31!)
        range_hyphen_prefix = ""
        if sign == "-" and RANGE_HYPHEN_BEFORE_RE.search(before_raw[-12:]):
            range_hyphen_prefix = "-"
            sign = ""

        use_commas = "," in raw_num
        clean_num = raw_num.replace(",", "")
        decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
        llm_val = float(f"{sign}{clean_num}")
        real_val = llm_val / k
        real_base = real_val * mult

        before_clause = CLAUSE_BOUNDARY_RE.split(before_raw)[-1]
        after_clause = CLAUSE_BOUNDARY_RE.split(after_raw)[0]

        def _format_out(val_num: float, out_dec: int, out_commas: bool) -> str:
            if prefix_sym:
                neg_s = "-" if val_num < 0 else ""
                num_s = _format_clean(abs(val_num), out_dec, out_commas)
                return f"{range_hyphen_prefix}{neg_s}{prefix_sym}{sep}{num_s}{suffix_sep}{unit}"
            num_s = _format_clean(val_num, out_dec, out_commas)
            if lwrap:
                return f"{range_hyphen_prefix}{num_s}{lwrap}{unit}{rwrap}"
            return f"{range_hyphen_prefix}{num_s}{sep}{unit}"

        def _format_out_fixed(val_num: float, out_dec: int, out_commas: bool) -> str:
            if prefix_sym:
                neg_s = "-" if val_num < 0 else ""
                num_s = _format_restored(abs(val_num), out_dec, out_commas)
                return f"{range_hyphen_prefix}{neg_s}{prefix_sym}{sep}{num_s}{suffix_sep}{unit}"
            num_s = _format_restored(val_num, out_dec, out_commas)
            if lwrap:
                return f"{range_hyphen_prefix}{num_s}{lwrap}{unit}{rwrap}"
            return f"{range_hyphen_prefix}{num_s}{sep}{unit}"

        # Step 0: Check external benchmark cue BEFORE exact anchor snap!
        # Exception: if the matched anchor ITSELF originated from an external benchmark in the user's prompt
        # (anchor.from_external_cue=True, e.g. `较行业平均 0.826元/W`), restore it cleanly back to `0.70元/W`!
        surface = self.vault.surface_anchor(family, full_match_str)
        anchor = surface or self.vault.snap_to_anchor(
            family, real_base, tolerance=0.005, preferred_unit=prefix_sym + unit,
        )
        snapped_base, snap_label, prop_err = self.vault.snap_derived_provenance(
            family, llm_val, k, decimals, mult
        )
        is_spread_delta_derived = (
            snapped_base is not None
            and snap_label in {"pairwise_diff", "pairwise_sum"}
            and bool(SPREAD_DELTA_CUE_RE.search(before_clause[-16:]))
        )
        is_external = self._is_external_context(before_clause, after_clause)

        if is_external and (not is_spread_delta_derived):
            if anchor is not None and anchor.from_external_cue:
                pass  # Prompt itself scaled this external benchmark; allow exact anchor snap below!
            else:
                traces.append(
                    RestoreTrace(
                        kind="external_unscaled_warning",
                        cloaked_text=full_match_str,
                        restored_text=full_match_str,
                        factor=None,
                        formula=f"外部行业/同行/宏观公开基准 {full_match_str}，保留原值不逆除 k={k:.4g}",
                    )
                )
                return full_match_str, False

        # Step 1: Exact input anchor snap (<0.5% drift snaps to exact user anchor)
        if anchor is not None:
            snapped_in_unit = math.copysign(abs(anchor.orig_base) / mult, llm_val) if llm_val != 0 else 0.0
            out_unit_key = f"{prefix_sym}{unit}" if prefix_sym else unit
            out_dec = _decimals_for_snapped_unit(snapped_in_unit, anchor, out_unit_key, decimals)
            out_commas = use_commas or (anchor.orig_use_commas and abs(snapped_in_unit) >= 1000.0)
            restored = surface.orig_text if surface else _format_out(snapped_in_unit, out_dec, out_commas)
            self._record_derived_surface(llm_val, snapped_in_unit, out_dec, family)
            traces.append(
                RestoreTrace(
                    kind="exact_anchor",
                    cloaked_text=full_match_str,
                    restored_text=restored,
                    factor=k,
                    formula=f"云端值 {full_match_str} ÷ {k:.4g} → 锚点吸附 {restored}",
                )
            )
            return restored, True

        # Step 2: Precision-propagated forward-rounding snapping, arithmetic provenance & magnitude guard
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
                    cloaked_text=full_match_str,
                    restored_text=full_match_str,
                    factor=None,
                    formula=f"宏观量级保护(>10x输入锚点且无算术溯源)，保守保留原值 {full_match_str} 不逆除 k={k:.4g}",
                )
            )
            return full_match_str, False

        if not prov_ok and not clause_has_math and not (allow_unprovenanced_internal and clause_has_internal):
            traces.append(
                RestoreTrace(
                    kind="external_unscaled_warning",
                    cloaked_text=full_match_str,
                    restored_text=full_match_str,
                    factor=None,
                    formula=f"未检出算术溯源或内部核算语境，保守保留原值 {full_match_str} 不逆除 k={k:.4g}",
                )
            )
            return full_match_str, False

        if snapped_base is not None:
            final_val = snapped_base / mult
            if decimals > 0:
                min_dec = 2 if abs(final_val * 100 - round(final_val * 100)) < 1e-4 else decimals
                out_dec = min(decimals, min_dec) if is_spread_delta_derived else decimals
            else:
                out_dec = 2 if abs(final_val) < 100 and abs(final_val - round(final_val)) >= 1e-4 else 0
            restored = _format_out(final_val, out_dec, use_commas)
            self._record_derived_surface(llm_val, round(final_val, out_dec), out_dec, family)
            eb = total_restoration_error_bound(k, decimals, out_dec)
            traces.append(
                RestoreTrace(
                    kind="derived_numeric",
                    cloaked_text=full_match_str,
                    restored_text=restored,
                    factor=k,
                    formula=(
                        f"LLM派生值 {full_match_str} ÷ {k:.4g} → 精度传播吸附[{snap_label}, "
                        f"舍入半宽±{prop_err:.4f}, 总界±{eb:.4f}] → {restored}"
                    ),
                    error_bound=eb,
                )
            )
            return restored, True

        out_dec = decimals if decimals > 0 else (2 if abs(real_val) < 100 else 1)
        if abs(real_val - round(real_val)) < 1e-4 and decimals == 0:
            out_dec = 0
        restored = _format_out_fixed(real_val, out_dec, use_commas)
        self._record_derived_surface(llm_val, round(real_val, out_dec), out_dec, family)
        eb = total_restoration_error_bound(k, decimals, out_dec)
        prov_tag = (
            f" [算术溯源:{prov_label}, 近似逆缩放±{eb:.4f}{unit}]"
            if prov_ok
            else (
                f" [公式推导, 近似逆缩放±{eb:.4f}{unit}]"
                if clause_has_math
                else f" [内部核算语境, 近似逆缩放±{eb:.4f}{unit}]"
            )
        )
        traces.append(
            RestoreTrace(
                kind="derived_numeric",
                cloaked_text=full_match_str,
                restored_text=restored,
                factor=k,
                formula=f"LLM派生值 {full_match_str} ÷ {k:.4g} → {restored}{prov_tag}",
                error_bound=eb,
            )
        )
        return restored, True

    def _reset_md_table_state(self) -> None:
        self._md_table_active = False
        self._md_table_col_units = {}
        self._md_table_immune_cols = set()

    def _update_md_table_headers(self, raw_cells: list[str]) -> None:
        col_units: dict[int, str] = {}
        immune_cols: set[int] = set()
        for col_i, cell in enumerate(raw_cells):
            u, is_imm = infer_md_table_unit(cell)
            if is_imm:
                immune_cols.add(col_i)
            elif u:
                col_units[col_i] = u
        self._md_table_col_units = col_units
        self._md_table_immune_cols = immune_cols

    def _restore_md_table_cell(
        self,
        cell_str: str,
        eff_unit: str,
        k: float,
        traces: list[RestoreTrace],
    ) -> tuple[str, bool]:
        spec = lookup_unit_spec(eff_unit)
        if spec is None or spec[0] not in self.vault.active_families:
            return cell_str, False
        fam, mult = spec
        cm = _MD_PURE_NUM_CELL_RE.match(cell_str)
        if not cm:
            return cell_str, False

        sign = cm.group("sign") or ""
        raw_num = cm.group("num")
        use_commas = "," in raw_num
        clean_num = raw_num.replace(",", "")
        decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
        llm_val = float(f"{sign}{clean_num}")
        if llm_val == 0.0:
            return cell_str, False

        real_val = llm_val / k
        real_base = real_val * mult
        lpad, rpad = cm.group("lpad"), cm.group("rpad")

        anchor = self.vault.snap_to_anchor(fam, real_base, tolerance=0.005)
        if anchor is not None:
            snapped_in_u = math.copysign(abs(anchor.orig_base) / mult, llm_val)
            out_dec = _decimals_for_snapped_unit(snapped_in_u, anchor, eff_unit, decimals)
            out_commas = use_commas or (anchor.orig_use_commas and abs(snapped_in_u) >= 1000.0)
            fmt_num = _format_clean(snapped_in_u, out_dec, out_commas)
            self._record_derived_surface(llm_val, snapped_in_u, out_dec, fam)
            traces.append(
                RestoreTrace(
                    kind="exact_anchor",
                    cloaked_text=f"{sign}{raw_num}",
                    restored_text=fmt_num,
                    factor=k,
                    formula=f"Markdown表格列[{eff_unit}] {sign}{raw_num} ÷ {k:.4g} → 锚点吸附 {fmt_num}",
                )
            )
            return f"{lpad}{fmt_num}{rpad}", True

        snapped_b, snap_lbl, _prop_err = self.vault.snap_derived_provenance(fam, llm_val, k, decimals, mult)
        if snapped_b is not None:
            final_v = snapped_b / mult
            out_dec = decimals if decimals > 0 else (2 if abs(final_v - round(final_v)) >= 1e-4 else 0)
            fmt_num = _format_clean(final_v, out_dec, use_commas)
            eb = total_restoration_error_bound(k, decimals, out_dec)
            self._record_derived_surface(llm_val, round(final_v, out_dec), out_dec, fam)
            traces.append(
                RestoreTrace(
                    kind="derived_numeric",
                    cloaked_text=f"{sign}{raw_num}",
                    restored_text=fmt_num,
                    factor=k,
                    formula=f"Markdown表格派生[{eff_unit}] {sign}{raw_num} ÷ {k:.4g} → 精度传播吸附[{snap_lbl}] → {fmt_num}",
                    error_bound=eb,
                )
            )
            return f"{lpad}{fmt_num}{rpad}", True

        out_dec = decimals if decimals > 0 else (2 if abs(real_val) < 100 else 1)
        if abs(real_val - round(real_val)) < 1e-4 and decimals == 0:
            out_dec = 0
        fmt_num = _format_restored(real_val, out_dec, use_commas)
        eb = total_restoration_error_bound(k, decimals, out_dec)
        self._record_derived_surface(llm_val, round(real_val, out_dec), out_dec, fam)
        traces.append(
            RestoreTrace(
                kind="derived_numeric",
                cloaked_text=f"{sign}{raw_num}",
                restored_text=fmt_num,
                factor=k,
                formula=f"Markdown表格逆缩放[{eff_unit}] {sign}{raw_num} ÷ {k:.4g} → {fmt_num} (±{eb:.4f})",
                error_bound=eb,
            )
        )
        return f"{lpad}{fmt_num}{rpad}", True

    def _restore_md_table_data_row(
        self,
        parts: list[str],
        cell_indices: list[int],
        raw_cells: list[str],
        k: float,
        traces: list[RestoreTrace],
    ) -> tuple[list[str], list[tuple[int, int]], bool]:
        row_unit, row_immune = infer_md_table_unit(raw_cells[0]) if raw_cells else (None, False)
        changed_line = False
        new_parts = list(parts)
        cell_prot_ranges: list[tuple[int, int]] = []
        cur_pos = len(parts[0]) + 1 if cell_indices and cell_indices[0] == 1 else 0

        for col_i, part_idx in enumerate(cell_indices):
            cell_str = parts[part_idx]
            eff_unit: str | None = None
            if not row_immune and col_i not in self._md_table_immune_cols:
                if col_i in self._md_table_col_units:
                    eff_unit = self._md_table_col_units[col_i]
                elif col_i > 0 and row_unit is not None:
                    eff_unit = row_unit

            new_cell = cell_str
            cell_changed = False
            if eff_unit is not None:
                new_cell, cell_changed = self._restore_md_table_cell(cell_str, eff_unit, k, traces)

            new_parts[part_idx] = new_cell
            if cell_changed:
                changed_line = True
                cell_prot_ranges.append((cur_pos, cur_pos + len(new_cell)))
            cur_pos += len(new_cell) + 1

        return new_parts, cell_prot_ranges, changed_line

    def _restore_markdown_table_lines(
        self,
        text: str,
        traces: list[RestoreTrace],
        protected: list[tuple[int, int]],
    ) -> tuple[str, list[tuple[int, int]]]:
        """Pass 2.5: Restore bare scaled numbers inside Markdown financial tables (column-wise & row-wise)."""
        if not self.vault.active_families or "|" not in text:
            if text.strip() and not text.lstrip().startswith("|"):
                self._reset_md_table_state()
            return text, protected

        k = self.vault.scale_factor
        lines = text.splitlines(keepends=True)
        out_lines: list[str] = []
        updated_protected: list[tuple[int, int]] = []
        orig_offset = 0
        out_offset = 0

        for line in lines:
            line_len = len(line)
            line_end = orig_offset + line_len
            line_prot = [
                (max(0, ps - orig_offset), min(line_len, pe - orig_offset))
                for ps, pe in protected
                if pe > orig_offset and ps < line_end
            ]

            stripped = line.strip()
            if not stripped or not (stripped.startswith("|") and stripped.count("|") >= 2):
                if stripped:
                    self._reset_md_table_state()
                out_lines.append(line)
                _append_shifted_protected(line_prot, out_offset, updated_protected)
                orig_offset = line_end
                out_offset += line_len
                continue

            nl_suffix = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
            body = line[: len(line) - len(nl_suffix)]
            parts = body.split("|")
            cell_indices = list(range(1, len(parts) - 1)) if len(parts) >= 3 else list(range(len(parts)))
            raw_cells = [parts[ci] for ci in cell_indices]

            # Separator row `|---|---|` activates table data mode
            if raw_cells and all(_MD_SEP_CELL_RE.match(c.strip()) for c in raw_cells if c.strip()):
                self._md_table_active = True
                out_lines.append(line)
                _append_shifted_protected(line_prot, out_offset, updated_protected)
                orig_offset = line_end
                out_offset += line_len
                continue

            # Header row detection (before separator)
            if not self._md_table_active:
                self._update_md_table_headers(raw_cells)
                out_lines.append(line)
                _append_shifted_protected(line_prot, out_offset, updated_protected)
                orig_offset = line_end
                out_offset += line_len
                continue

            new_parts, cell_prot_ranges, changed_line = self._restore_md_table_data_row(
                parts, cell_indices, raw_cells, k, traces
            )
            if changed_line:
                new_line = "|".join(new_parts) + nl_suffix
                out_lines.append(new_line)
                _append_shifted_protected(cell_prot_ranges, out_offset, updated_protected)
                out_offset += len(new_line)
            else:
                out_lines.append(line)
                _append_shifted_protected(line_prot, out_offset, updated_protected)
                out_offset += line_len
            orig_offset = line_end

        updated_protected.sort()
        return "".join(out_lines), updated_protected

    def _build_formula_line_context(self, line: str, line_idx: int) -> str:
        """On line 0 of a streamed chunk, include same-line, same-clause rolling context."""
        if line_idx == 0 and self._recent_context:
            tail_ctx = self._recent_context.rsplit("\n", 1)[-1][-32:]
            tail_clause = CLAUSE_BOUNDARY_RE.split(tail_ctx)[-1]
            if tail_clause:
                return tail_clause + line
        return line

    def _expand_division_anchor_families(self, allowed_fams: set[str], line_has_div: bool) -> set[str]:
        """ONLY allow parent macro currency (`CNY`) on a `CNY_PER_W` division line."""
        exact_anchor_fams = set(allowed_fams)
        if line_has_div and (allowed_fams & UNIT_PRICE_FAMILIES):
            for uf in allowed_fams & UNIT_PRICE_FAMILIES:
                root_curr = uf.split("_", 1)[0]
                if root_curr in self.vault.active_families:
                    exact_anchor_fams.add(root_curr)
        return exact_anchor_fams

    def _probe_formula_operands(
        self,
        line: str,
        line_prot: list[tuple[int, int]],
        op_before_re: re.Pattern[str],
        op_after_re: re.Pattern[str],
        exact_anchor_fams: set[str],
        allowed_fams: set[str],
        has_temporal_cue: bool,
    ) -> tuple[dict[str, int], int]:
        line_len = len(line)
        matched_by_fam: dict[str, int] = {}
        total_matched = 0
        for bm in BARE_NUM_RE.finditer(line):
            bs, be = bm.start(), bm.end()
            if any(not (be <= ps or bs >= pe) for ps, pe in line_prot):
                continue
            b_before = line[max(0, bs - 14) : bs]
            b_after = line[be : min(line_len, be + 14)]
            if IMMUNE_AFTER_RE.match(b_after):
                continue
            if not (op_before_re.search(b_before) or op_after_re.search(b_after)):
                continue
            bval = float(f"{bm.group('sign') or ''}{bm.group('num').replace(',', '')}")
            if _MUL_BEFORE_RE.search(b_before) and (abs(bval) in DIMENSIONLESS_MULT_CONSTANTS or abs(bval) <= 2.0):
                continue
            if _MUL_AFTER_RE.match(b_after) and abs(bval) in DIMENSIONLESS_MULT_CONSTANTS:
                continue
            if _DIV_BEFORE_RE.search(b_before) and abs(bval) in DIMENSIONLESS_MULT_CONSTANTS and has_temporal_cue:
                continue
            anc_probe = self._match_anchor_in_families(bval, exact_anchor_fams, tolerance=0.005)
            if anc_probe is not None:
                matched_by_fam[anc_probe.family] = matched_by_fam.get(anc_probe.family, 0) + 1
                total_matched += 1
                continue
            drv_probe = self._match_derived_surface(bval, tolerance=0.005, allowed_families=allowed_fams)
            if drv_probe is not None:
                dfam = drv_probe[2] or next(iter(allowed_fams))
                matched_by_fam[dfam] = matched_by_fam.get(dfam, 0) + 1
                total_matched += 1
        return matched_by_fam, total_matched

    def _is_protected_formula_operand(
        self,
        val: float,
        before: str,
        after: str,
        line_prefix: str,
        *,
        is_rhs_of_mul: bool,
        exact_anchor_fams: set[str],
        allowed_fams: set[str],
        has_temporal_cue: bool,
    ) -> bool:
        """Protect dimensionless multipliers (`× 10,000`, `× 0.85`, `12 × ...`) and calendar divisors (`÷ 12`)."""
        if is_rhs_of_mul:
            if abs(val) in DIMENSIONLESS_MULT_CONSTANTS:
                return True
            lhs_m = _LHS_MUL_NUM_RE.search(line_prefix)
            if lhs_m:
                lhs_v = float(lhs_m.group(1).replace(",", ""))
                if (
                    self._match_anchor_in_families(lhs_v, exact_anchor_fams, tolerance=0.005) is not None
                    or self._match_derived_surface(lhs_v, tolerance=0.005, allowed_families=allowed_fams) is not None
                    or abs(val) <= 2.0
                ):
                    return True
        if _MUL_AFTER_RE.match(after) and abs(val) in DIMENSIONLESS_MULT_CONSTANTS:
            return True
        if _DIV_BEFORE_RE.search(before) and abs(val) in DIMENSIONLESS_MULT_CONSTANTS and has_temporal_cue:
            return True
        return False

    def _try_restore_paired_formula_operand(
        self,
        match_text: str,
        val: float,
        decimals: int,
        use_commas: bool,
        after: str,
        allowed_fams: set[str],
        k: float,
        traces: list[RestoreTrace],
    ) -> tuple[str, bool]:
        """Ratio/Difference fallback: paired with a known same-family scaled anchor via ÷ / − / +."""
        if not _AFTER_PAIR_OP_RE.search(after):
            return match_text, False
        if _AFTER_DIV_OP_RE.match(after) and (abs(val) == 1.0 or abs(val) in CONVERSION_CONSTANTS):
            return match_text, False
        rm = _AFTER_PAIR_RHS_RE.search(after)
        if not rm:
            return match_text, False
        rhs_val = float(rm.group(1).replace(",", ""))
        rhs_anc = self._match_anchor_in_families(rhs_val, allowed_fams, tolerance=0.005)
        if rhs_anc is None:
            return match_text, False
        real_v = val / k
        out_dec = decimals if decimals > 0 else 2
        restored = _format_clean(real_v, out_dec, use_commas)
        eb = total_restoration_error_bound(k, decimals, out_dec)
        self._record_derived_surface(val, real_v, out_dec, rhs_anc.family)
        traces.append(
            RestoreTrace(
                kind="derived_numeric",
                cloaked_text=match_text,
                restored_text=restored,
                factor=k,
                formula=f"公式联动推导 {match_text} ÷ {k:.4g} → {restored}",
                error_bound=eb,
            )
        )
        return restored, True

    def _restore_bare_formula_operand(
        self,
        match: re.Match[str],
        line: str,
        *,
        k: float,
        op_before_re: re.Pattern[str],
        op_after_re: re.Pattern[str],
        exact_anchor_fams: set[str],
        allowed_fams: set[str],
        has_temporal_cue: bool,
        traces: list[RestoreTrace],
    ) -> tuple[str, bool]:
        s_idx, e_idx = match.start(), match.end()
        before = line[max(0, s_idx - 14) : s_idx]
        after = line[e_idx : min(len(line), e_idx + 14)]

        if IMMUNE_AFTER_RE.match(after):
            return match.group(0), False
        if _ONLY_WS_RE.match(line[:s_idx]) and after.startswith((".", "、", ")")):
            return match.group(0), False
        if not (op_before_re.search(before) or op_after_re.search(after)):
            return match.group(0), False

        sign = match.group("sign") or ""
        raw_num = match.group("num")
        use_commas = "," in raw_num
        clean_num = raw_num.replace(",", "")
        decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
        val = float(f"{sign}{clean_num}")

        is_rhs_of_mul = bool(_MUL_BEFORE_RE.search(before))
        if self._is_protected_formula_operand(
            val,
            before,
            after,
            line[:s_idx],
            is_rhs_of_mul=is_rhs_of_mul,
            exact_anchor_fams=exact_anchor_fams,
            allowed_fams=allowed_fams,
            has_temporal_cue=has_temporal_cue,
        ):
            return match.group(0), False

        # 1. Exact match against input scaled surface anchors in allowed families
        anc = self._match_anchor_in_families(val, exact_anchor_fams, tolerance=0.005)
        if anc is not None and not (
            is_rhs_of_mul and anc.family in UNIT_PRICE_FAMILIES and anc.family not in allowed_fams
        ):
            orig_disp_signed = math.copysign(abs(anc.orig_display), val) if val != 0 else 0.0
            restored = _format_clean(orig_disp_signed, anc.orig_decimals, use_commas)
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
            out_dec = (
                0
                if (decimals == 0 and abs(real_v - round(real_v)) < 1e-4)
                else (decimals if decimals > 0 else dec)
            )
            restored = _format_clean(real_v, out_dec, use_commas)
            eb = total_restoration_error_bound(k, decimals, out_dec)
            traces.append(
                RestoreTrace(
                    kind="derived_numeric",
                    cloaked_text=match.group(0),
                    restored_text=restored,
                    factor=k,
                    formula=f"公式派生项 {match.group(0)} ÷ {k:.4g} → {restored}",
                    error_bound=eb,
                )
            )
            return restored, True

        # 3. Ratio/Difference fallback
        return self._try_restore_paired_formula_operand(
            match.group(0), val, decimals, use_commas, after, allowed_fams, k, traces
        )

    def _restore_formula_line(
        self,
        line: str,
        line_idx: int,
        line_prot: list[tuple[int, int]],
        k: float,
        traces: list[RestoreTrace],
    ) -> tuple[str, list[tuple[int, int]]]:
        date_spans = [(dm.start(), dm.end()) for dm in DATE_TOKEN_RE.finditer(line)]
        line_for_math_check = DATE_TOKEN_RE.sub("DATE", line) if date_spans else line
        if not MATH_OP_RE.search(line_for_math_check):
            return line, line_prot

        if date_spans:
            line_prot = sorted(line_prot + date_spans)

        line_fams = _extract_line_families(line)
        if line_fams:
            allowed_fams = line_fams & self.vault.active_families
            if not allowed_fams:
                return line, line_prot
        else:
            allowed_fams = set(self.vault.active_families)

        is_latex_line = bool(LATEX_MATH_CUE_RE.search(line))
        line_has_div = bool(_DIV_LINE_RE.search(line_for_math_check))
        ctx_line = self._build_formula_line_context(line, line_idx)
        has_fin_unit = bool(line_fams & self.vault.active_families)
        has_fin_cue = bool(
            INTERNAL_DERIVATION_CUE_RE.search(ctx_line) or _FORMULA_FIN_CUE_RE.search(ctx_line)
        )
        has_temporal_cue = bool(_TEMPORAL_CUE_RE.search(ctx_line))

        exact_anchor_fams = self._expand_division_anchor_families(allowed_fams, line_has_div)
        op_before_re = _LATEX_OP_BEFORE_RE if is_latex_line else _PLAIN_OP_BEFORE_RE
        op_after_re = _LATEX_OP_AFTER_RE if is_latex_line else _PLAIN_OP_AFTER_RE

        matched_by_fam, total_matched = self._probe_formula_operands(
            line, line_prot, op_before_re, op_after_re, exact_anchor_fams, allowed_fams, has_temporal_cue
        )
        has_same_fam_pair = any(cnt >= 2 for cnt in matched_by_fam.values())
        if not (has_fin_unit or (has_fin_cue and total_matched >= 1) or has_same_fam_pair):
            return line, line_prot

        if not line_fams and len(matched_by_fam) == 1:
            allowed_fams = set(matched_by_fam.keys())
            exact_anchor_fams = set(allowed_fams)

        def _rep_bare(match: re.Match[str]) -> tuple[str, bool]:
            return self._restore_bare_formula_operand(
                match,
                line,
                k=k,
                op_before_re=op_before_re,
                op_after_re=op_after_re,
                exact_anchor_fams=exact_anchor_fams,
                allowed_fams=allowed_fams,
                has_temporal_cue=has_temporal_cue,
                traces=traces,
            )

        return _sub_guarded(line, BARE_NUM_RE, _rep_bare, line_prot)

    def _restore_formula_unitless(
        self,
        text: str,
        traces: list[RestoreTrace],
        protected: list[tuple[int, int]] | None = None,
    ) -> tuple[str, list[tuple[int, int]]]:
        """Pass 3: Restore unit-less scaled operands inside arithmetic & LaTeX expressions with STRICT
        date, dimensional-family, reciprocal, left-multiplier, and protected-span guards."""
        prot = list(protected or [])
        if not self.vault.active_families or not MATH_OP_RE.search(text):
            return text, prot

        k = self.vault.scale_factor
        lines = text.splitlines(keepends=True)
        out_lines: list[str] = []
        updated_protected: list[tuple[int, int]] = []
        orig_line_offset = 0
        out_line_offset = 0

        for line_idx, line in enumerate(lines):
            line_len = len(line)
            line_end = orig_line_offset + line_len
            line_prot = [
                (max(0, ps - orig_line_offset), min(line_len, pe - orig_line_offset))
                for ps, pe in prot
                if pe > orig_line_offset and ps < line_end
            ]
            new_line, new_line_prot = self._restore_formula_line(line, line_idx, line_prot, k, traces)
            out_lines.append(new_line)
            _append_shifted_protected(new_line_prot, out_line_offset, updated_protected)
            orig_line_offset = line_end
            out_line_offset += len(new_line)

        return "".join(out_lines), updated_protected

    def _restore_single_breakdown_bare(
        self,
        match: re.Match[str],
        src: str,
        k: float,
        traces: list[RestoreTrace],
    ) -> tuple[str, bool]:
        s_idx, e_idx = match.start(), match.end()
        after = src[e_idx : min(len(src), e_idx + 16)]
        if IMMUNE_AFTER_RE.match(after) or _BREAKDOWN_RESTORE_AFTER_UNIT_RE.match(after):
            return match.group(0), False

        before_full = (self._recent_context + src[:s_idx])[-48:]
        line_prefix_full = before_full[before_full.rfind("\n") + 1 :]
        raw_num = match.group("num")
        clean_num = raw_num.replace(",", "")
        decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
        if decimals == 0 and _ONLY_WS_RE.match(line_prefix_full) and after.startswith((".", "、", ")", "）")):
            return match.group(0), False
        if _BREAKDOWN_RESTORE_BEFORE_DENY_RE.search(before_full) or not _BREAKDOWN_RESTORE_BEFORE_OK_RE.search(
            before_full
        ):
            return match.group(0), False

        sign = match.group("sign") or ""
        try:
            val = float(f"{sign}{clean_num}")
        except ValueError:
            return match.group(0), False

        anc = self.vault.match_scaled_surface(val, tolerance=0.005, inherited_only=True)
        if anc is None or (decimals == 0 and anc.orig_decimals > 0 and abs(val) <= 10.0):
            return match.group(0), False

        orig_disp_signed = math.copysign(abs(anc.orig_display), val) if val != 0 else 0.0
        use_commas = ("," in raw_num) or (anc.orig_use_commas and abs(orig_disp_signed) >= 1000.0)
        restored = _format_clean(orig_disp_signed, anc.orig_decimals, use_commas)
        traces.append(
            RestoreTrace(
                kind="exact_anchor",
                cloaked_text=match.group(0),
                restored_text=restored,
                factor=k,
                formula=f"分项单位继承回填({anc.unit}) {match.group(0)} ÷ {k:.4g} → {restored}",
            )
        )
        return restored, True

    def _restore_breakdown_unitless(
        self,
        text: str,
        traces: list[RestoreTrace],
        protected: list[tuple[int, int]],
    ) -> tuple[str, list[tuple[int, int]]]:
        """Pass 3b: restore bare unit-inherited breakdown numbers echoed without a unit."""
        if not any(anc.unit_inherited for anc in self.vault.numeric_anchors):
            return text, protected

        k = self.vault.scale_factor
        src = text
        return _sub_guarded(
            text,
            _BREAKDOWN_BARE_NUM_RE,
            lambda m: self._restore_single_breakdown_bare(m, src, k, traces),
            protected,
        )

    def _restore_plain_segment(self, segment: str) -> tuple[str, list[RestoreTrace]]:
        traces: list[RestoreTrace] = []
        if not segment:
            return "", traces

        result = segment
        protected: list[tuple[int, int]] = []

        # Pass 1a: Full entity pseudonyms, FPE tokens & >=4-char abbreviations (locked in `protected`)
        if self._alias_re is not None:
            def _rep_alias(match: re.Match[str]) -> tuple[str, bool]:
                alias = match.group(0)
                real = self._alias_lookup[alias]
                if len(alias) >= 4:
                    self._seen_full_aliases.add(alias[:2])
                is_fpe = alias in self.vault.fpe_aliases
                traces.append(
                    RestoreTrace(
                        kind="fpe" if is_fpe else "entity",
                        cloaked_text=alias,
                        restored_text=real,
                        factor=None,
                        formula=(
                            f"Prϵϵmpt FPE 6-Round Feistel 逆解密 {alias} → {real}"
                            if is_fpe
                            else f"会话双射假名 {alias} → {real}"
                        ),
                    )
                )
                return real, True

            result, protected = _sub_guarded(result, self._alias_re, _rep_alias, protected)

        # Pass 1b: Context-gated unambiguous 2-char LLM-abbreviated pseudonym stems (`东澜` -> `宏远` / full name)
        if self._head2_re is not None:
            pass1b_src = result

            def _rep_head2(match: re.Match[str]) -> tuple[str, bool]:
                stem2 = match.group(0)
                before_s = (self._recent_context + pass1b_src[: match.start()])[-24:]
                after_s = pass1b_src[match.end() : match.end() + 20]
                allowed = (
                    (stem2 in self._seen_full_aliases)
                    or bool(HEAD2_AFTER_CONTEXT_RE.match(after_s))
                    or (bool(HEAD2_BEFORE_CONTEXT_RE.search(before_s)) and not re.match(r"^\s+数值\d", after_s))
                )
                if not allowed:
                    return stem2, False
                real = self._head2_lookup[stem2]
                traces.append(
                    RestoreTrace(
                        kind="entity",
                        cloaked_text=stem2,
                        restored_text=real,
                        factor=None,
                        formula=f"会话简称假名回填 {stem2} → {real}",
                    )
                )
                return real, True

            result, protected = _sub_guarded(result, self._head2_re, _rep_head2, protected)

        if self.vault.active_families:
            # Pass 2a: Shared-unit ranges (`0.9943-1.0432元/W` -> `0.61-0.64元/W`, `130.40万-195.60万元` -> `80万-120万元`)
            pass2a_src = result

            def _rep_range(match: re.Match[str]) -> tuple[str, bool]:
                unit = match.group("unit")
                spec = lookup_unit_spec(unit)
                if spec is None or spec[0] not in self.vault.active_families:
                    return match.group(0), False
                family, mult = spec
                lo_sign = match.group("lo_sign") or ""
                lo_num = match.group("lo_num")
                lo_u = match.group("lo_unit") or ""
                dash = match.group("dash")
                hi_num = match.group("hi_num")
                sep = match.group("sep") or ""

                lo_val = float(f"{lo_sign}{lo_num.replace(',', '')}")
                hi_val = float(hi_num.replace(",", ""))
                before_raw = (self._recent_context + pass2a_src[: match.start()])[-64:]
                after_raw = pass2a_src[match.end() : match.end() + 28]
                before_clause = CLAUSE_BOUNDARY_RE.split(before_raw)[-1]

                # Do NOT mistake arithmetic subtraction formula `= 256 - 204.80亿元` for a range!
                if "=" in before_clause[-24:] and "-" in dash and lo_val > hi_val:
                    return match.group(0), False

                lo_mult = 1e4 if lo_u == "万" else (1e8 if lo_u == "亿" else (1e3 if lo_u == "千" else mult))
                lo_unit_str = lo_u if lo_u else unit
                restored_lo_with_u, ok_lo = self._restore_single_amount(
                    full_match_str=f"{lo_sign}{lo_num}{lo_unit_str}",
                    sign=lo_sign,
                    raw_num=lo_num,
                    sep="",
                    unit=lo_unit_str,
                    family=family,
                    mult=lo_mult,
                    before_raw=before_raw,
                    after_raw=after_raw,
                    traces=traces,
                )
                restored_hi, ok_hi = self._restore_single_amount(
                    full_match_str=f"{hi_num}{sep}{unit}",
                    sign="",
                    raw_num=hi_num,
                    sep=sep,
                    unit=unit,
                    family=family,
                    mult=mult,
                    before_raw=before_raw,
                    after_raw=after_raw,
                    traces=traces,
                )
                if not (ok_lo or ok_hi):
                    return match.group(0), False
                # Strip synthetic inherited unit from lo if original had no lo_unit (`80-100亿元`, `0.61-0.64元/W`)
                if not lo_u and restored_lo_with_u.endswith(unit):
                    restored_lo_part = restored_lo_with_u[: -len(unit)]
                else:
                    restored_lo_part = restored_lo_with_u
                return f"{restored_lo_part}{dash}{restored_hi}", True

            result, protected = _sub_guarded(result, RESTORE_RANGE_NUM_RE, _rep_range, protected)

            # Pass 2b: Prefix-symbol multi-currency (`$19.56M`, `¥13040万`, `€8.15M`, `$0.1875/W`)
            pass2b_src = result

            def _rep_prefix_num(match: re.Match[str]) -> tuple[str, bool]:
                sym = match.group("sym")
                suf = match.group("suf") or ""
                suf_l = suf.lower()
                if suf_l not in _PREFIX_SUF_MULT:
                    return match.group(0), False
                fam_std, fam_w = _PREFIX_SYM_FAMILIES.get(sym.upper(), ("USD", "USD_PER_W"))
                family = fam_w if suf_l == "/w" else fam_std
                mult = _PREFIX_SUF_MULT[suf_l]
                before_raw = (self._recent_context + pass2b_src[: match.start()])[-64:]
                after_raw = pass2b_src[match.end() : match.end() + 28]
                return self._restore_single_amount(
                    full_match_str=match.group(0),
                    sign=match.group("sign") or "",
                    raw_num=match.group("num"),
                    sep=match.group("sep") or "",
                    unit=suf,
                    family=family,
                    mult=mult,
                    before_raw=before_raw,
                    after_raw=after_raw,
                    traces=traces,
                    prefix_sym=sym,
                    suffix_sep=match.group("suf_sep") or "",
                )

            result, protected = _sub_guarded(result, RESTORE_PREFIX_NUM_RE, _rep_prefix_num, protected)

            # Pass 2c: LaTeX wrapped units (`32.60\text{亿元}` -> `20.00\text{亿元}`)
            if "\\text" in result or "\\mathrm" in result or "\\operatorname" in result:
                pass2c_src = result

                def _rep_latex_unit(match: re.Match[str]) -> tuple[str, bool]:
                    unit = match.group("unit")
                    spec = lookup_unit_spec(unit)
                    if spec is None:
                        return match.group(0), False
                    family, mult = spec
                    before_raw = (self._recent_context + pass2c_src[: match.start()])[-64:]
                    after_raw = pass2c_src[match.end() : match.end() + 28]
                    return self._restore_single_amount(
                        full_match_str=match.group(0),
                        sign=match.group("sign") or "",
                        raw_num=match.group("num"),
                        sep="",
                        unit=unit,
                        family=family,
                        mult=mult,
                        before_raw=before_raw,
                        after_raw=after_raw,
                        traces=traces,
                        lwrap=match.group("lwrap"),
                        rwrap=match.group("rwrap"),
                    )

                result, protected = _sub_guarded(result, RESTORE_LATEX_UNIT_RE, _rep_latex_unit, protected)

            # Pass 2d: Standard unit-bearing scaled values
            pass2d_src = result

            def _rep_num(match: re.Match[str]) -> tuple[str, bool]:
                unit = match.group("unit")
                spec = lookup_unit_spec(unit)
                if spec is None:
                    return match.group(0), False
                family, mult = spec
                before_raw = (self._recent_context + pass2d_src[: match.start()])[-64:]
                after_raw = pass2d_src[match.end() : match.end() + 28]
                return self._restore_single_amount(
                    full_match_str=match.group(0),
                    sign=match.group("sign") or "",
                    raw_num=match.group("num"),
                    sep=match.group("sep") or "",
                    unit=unit,
                    family=family,
                    mult=mult,
                    before_raw=before_raw,
                    after_raw=after_raw,
                    traces=traces,
                )

            result, protected = _sub_guarded(result, RESTORE_NUM_RE, _rep_num, protected)

            # Pass 2e: Shorthand Chinese units (`7.335亿` -> `4.5亿`, `815万` -> `500万`)
            if "CNY" in self.vault.active_families and ("亿" in result or "万" in result):
                pass2e_src = result

                def _rep_shorthand(match: re.Match[str]) -> tuple[str, bool]:
                    unit = match.group("unit")
                    family, mult = SHORTHAND_UNIT_SPECS[unit]
                    before_raw = (self._recent_context + pass2e_src[: match.start()])[-64:]
                    after_raw = pass2e_src[match.end() : match.end() + 28]
                    return self._restore_single_amount(
                        full_match_str=match.group(0),
                        sign=match.group("sign") or "",
                        raw_num=match.group("num"),
                        sep=match.group("sep") or "",
                        unit=unit,
                        family=family,
                        mult=mult,
                        before_raw=before_raw,
                        after_raw=after_raw,
                        traces=traces,
                    )

                result, protected = _sub_guarded(result, RESTORE_SHORTHAND_NUM_RE, _rep_shorthand, protected)

            # Pass 2.5: Markdown financial tables (`| 指标 | 金额（亿元） |` & row-wise P&L tables)
            result, protected = self._restore_markdown_table_lines(result, traces, protected)

            # Pass 3: Unit-less operands inside arithmetic & LaTeX formulas
            result, protected = self._restore_formula_unitless(result, traces, protected)

            # Pass 3b: Unit-less breakdown sub-items with inherited financial units
            result, protected = self._restore_breakdown_unitless(result, traces, protected)

        # Pass 4 (V3.1/V4.0): PAPILLON Symbolic Slots (run AFTER linear passes, skipping protected alias spans)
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
