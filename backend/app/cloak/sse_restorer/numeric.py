"""Conformal numeric inverse-scaling and arithmetic formula restoration for StreamRestorer."""

from __future__ import annotations

import re

from app.cloak.scaler import UNIT_SPECS
from app.cloak.sse_restorer.patterns import (
    BARE_NUM_RE,
    CLAUSE_BOUNDARY_RE,
    DIMENSIONLESS_MULT_CONSTANTS,
    EXTERNAL_AFTER_CUE_RE,
    EXTERNAL_BENCHMARK_CUE_RE,
    IMMUNE_AFTER_RE,
    INTERNAL_DERIVATION_CUE_RE,
    INTERNAL_SUBJECT_RE,
    MATH_OP_RE,
    RESTORE_NUM_RE,
    SPREAD_DELTA_CUE_RE,
    SUBCLAUSE_COMMA_RE,
    TEMPORAL_MULTIPLIERS,
    _FORMULA_FIN_CUE_RE,
    _TEMPORAL_CUE_RE,
    _format_clean,
    _format_restored,
    _sub_guarded,
)
from app.cloak.vault import NumericAnchor
from app.schemas import RestoreTrace


class _NumericRestorationMixin:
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

