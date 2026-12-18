"""PAPILLON coarse-tier symbolic slot allocation, ratio band formatting, and delegation brief builder."""

from __future__ import annotations

from app.cloak.scaler.units import (
    _are_compatible_rev_cost_pair,
    _FinCandidate,
    _pct_display,
    _pct_slot_suffix,
    _ReplacementSpan,
)
from app.cloak.vault import UNIT_PRICE_FAMILIES, SessionVault
from app.schemas import CloakMappingItem, PapillonRatioMode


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


def _fmt_slot_val(v: float, sep: str, unit: str, prefix_sym: str = "") -> str:
    if prefix_sym:
        neg_s = "-" if v < 0 else ""
        return f"{neg_s}{prefix_sym}{abs(v):.2f}{unit}"
    return f"{v:.2f}{sep}{unit}"


def allocate_papillon_slots(
    fin_candidates: list[_FinCandidate],
    vault: SessionVault,
) -> tuple[list[_ReplacementSpan], list[tuple[_FinCandidate, str]]]:
    """Allocate zero-exact-amount PAPILLON symbolic slots for all financial candidates."""
    vault.numeric_profile = "tier_symbolic"
    vault.factor_locked = True
    vault._dirty = True

    spans: list[_ReplacementSpan] = []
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
            cloaked_tok = f"{lo_prefix}{slot_lo}{cand.range_dash}{slot_hi}"
            replacement = f"{cloaked_tok}（{cand.short_tier}）"
            tier_label = cand.short_tier
        elif cand.orig_val < 0:
            # Preserve negative sign in tier_symbolic: `-3.2亿元` -> `-[[FIN_1]]（亏损/负值数亿级盘面）`
            pos_surf = cand.raw_surface.lstrip("-负").strip()
            slot = vault.allocate_symbolic_slot(pos_surf)
            cloaked_tok = f"-{slot}"
            allocated_slots.append((cand, cloaked_tok))
            tier_label = f"亏损/负值{cand.short_tier}"
            replacement = cloaked_tok if cand.inherited_unit else f"{cloaked_tok}（{tier_label}）"
        else:
            slot = vault.allocate_symbolic_slot(cand.raw_surface)
            cloaked_tok = slot
            allocated_slots.append((cand, slot))
            tier_label = cand.short_tier
            replacement = slot if cand.inherited_unit else f"{slot}（{tier_label}）"

        spans.append(
            _ReplacementSpan(
                start=cand.start,
                end=cand.end,
                original=cand.raw_surface,
                replacement=replacement,
                mapping=CloakMappingItem(
                    kind="symbolic",
                    original=cand.raw_surface,
                    cloaked=cloaked_tok,
                    unit=cand.inherited_unit or cand.unit,
                    factor=None,
                    category=cand.family,
                    tier_label=tier_label,
                ),
            )
        )

    return spans, allocated_slots


def _register_extra_pct_slots(
    vault: SessionVault,
    extra_pcts: list[float],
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


def _select_papillon_group(
    allocated_slots: list[tuple[_FinCandidate, str]],
    primary_cand: _FinCandidate,
    pub_idxs: set[int],
) -> tuple[_FinCandidate, list[_FinCandidate] | None]:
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

    if eff_primary.family in grouped and len(grouped[eff_primary.family]) >= 2:
        return eff_primary, grouped[eff_primary.family]
    for group in grouped.values():
        if len(group) >= 2:
            return eff_primary, group
    return eff_primary, None


def _build_rev_cost_brief(
    *,
    rev_c: _FinCandidate,
    cost_c: _FinCandidate,
    eff_primary: _FinCandidate,
    vault: SessionVault,
    input_slots: list[str],
    extra_pcts: list[float],
    use_band: bool,
    escalation_line: str,
) -> str:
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

    derived_slots: list[str] = []
    slot_diff = vault.register_symbolic_slot("FIN_DIFF", _fmt_slot_val(diff_disp, out_sep, out_unit, out_pref))
    slot_inc10 = vault.register_symbolic_slot("FIN_INC10", _fmt_slot_val(inc10_disp, out_sep, out_unit, out_pref))
    derived_slots.append(slot_diff)
    wan_clause = ""
    if rev_c.family == "CNY" and out_unit in {"亿元", "亿元人民币", "个亿", "亿"}:
        slot_diff_wan = vault.register_symbolic_slot("FIN_DIFF_WAN", f"{diff_base / 1e4:,.0f}万元")
        derived_slots.append(slot_diff_wan)
        wan_clause = f"（折合万元占位符 {slot_diff_wan}）"
    derived_slots.append(slot_inc10)
    extra_pct_clause = _register_extra_pct_slots(
        vault, extra_pcts, rev_base, diff_base, out_mult, out_sep, out_unit, derived_slots, out_pref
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


def _build_pnl_multi_brief(
    *,
    primary_group: list[_FinCandidate],
    anchor_ref: _FinCandidate,
    rev_cands: list[_FinCandidate],
    cost_cands: list[_FinCandidate],
    eff_primary: _FinCandidate,
    vault: SessionVault,
    scan_text: str,
    input_slots: list[str],
    extra_pcts: list[float],
    use_band: bool,
    escalation_line: str,
) -> str:
    sep = anchor_ref.sep
    unit = anchor_ref.unit
    disp_mult = anchor_ref.mult
    pref_sym = anchor_ref.prefix_sym
    derived_slots: list[str] = []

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

    slot_inc10 = vault.register_symbolic_slot("FIN_INC10", _fmt_slot_val((ref_base * 0.10) / disp_mult, sep, unit, pref_sym))
    slot_proj10 = vault.register_symbolic_slot("FIN_PROJ10", _fmt_slot_val((ref_base * 1.10) / disp_mult, sep, unit, pref_sym))
    derived_slots.extend([slot_inc10, slot_proj10])
    extra_pct_clause = _register_extra_pct_slots(
        vault, extra_pcts, ref_base, ref_base, disp_mult, sep, unit, derived_slots, pref_sym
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


def _build_two_anchor_comparison_brief(
    *,
    base_vals: list[float],
    total_sum_base: float,
    anchor_ref: _FinCandidate,
    eff_primary: _FinCandidate,
    vault: SessionVault,
    input_slots: list[str],
    derived_slots: list[str],
    slot_sum: str,
    extra_pcts: list[float],
    use_band: bool,
    escalation_line: str,
) -> str:
    sep = anchor_ref.sep
    unit = anchor_ref.unit
    disp_mult = anchor_ref.mult
    pref_sym = anchor_ref.prefix_sym

    a_base, b_base = base_vals[0], base_vals[1]
    diff_base = abs(a_base - b_base)
    slot_diff = vault.register_symbolic_slot(
        "FIN_DIFF", _fmt_slot_val(diff_base / disp_mult, sep, unit, pref_sym)
    )
    derived_slots.append(slot_diff)
    share_a = (a_base / total_sum_base * 100.0) if abs(total_sum_base) > 1e-12 else 0.0
    share_b = (b_base / total_sum_base * 100.0) if abs(total_sum_base) > 1e-12 else 0.0
    ratio_ab = (a_base / b_base) if abs(b_base) > 1e-12 else 0.0
    slot_inc10 = vault.register_symbolic_slot(
        "FIN_INC10", _fmt_slot_val((total_sum_base * 0.10) / disp_mult, sep, unit, pref_sym)
    )
    slot_proj10 = vault.register_symbolic_slot(
        "FIN_PROJ10", _fmt_slot_val((total_sum_base * 1.10) / disp_mult, sep, unit, pref_sym)
    )
    derived_slots.extend([slot_inc10, slot_proj10])
    extra_pct_clause = _register_extra_pct_slots(
        vault, extra_pcts, total_sum_base, total_sum_base, disp_mult, sep, unit, derived_slots, pref_sym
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


def _build_multi_anchor_comparison_brief(
    *,
    primary_group: list[_FinCandidate],
    base_vals: list[float],
    total_sum_base: float,
    anchor_ref: _FinCandidate,
    eff_primary: _FinCandidate,
    vault: SessionVault,
    input_slots: list[str],
    derived_slots: list[str],
    slot_sum: str,
    extra_pcts: list[float],
    use_band: bool,
    escalation_line: str,
) -> str:
    sep = anchor_ref.sep
    unit = anchor_ref.unit
    disp_mult = anchor_ref.mult
    pref_sym = anchor_ref.prefix_sym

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
    slot_inc10 = vault.register_symbolic_slot(
        "FIN_INC10", _fmt_slot_val((total_sum_base * 0.10) / disp_mult, sep, unit, pref_sym)
    )
    slot_proj10 = vault.register_symbolic_slot(
        "FIN_PROJ10", _fmt_slot_val((total_sum_base * 1.10) / disp_mult, sep, unit, pref_sym)
    )
    derived_slots.extend([slot_inc10, slot_proj10])
    extra_pct_clause = _register_extra_pct_slots(
        vault, extra_pcts, total_sum_base, total_sum_base, disp_mult, sep, unit, derived_slots, pref_sym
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


def _build_single_anchor_brief(
    *,
    eff_primary: _FinCandidate,
    vault: SessionVault,
    input_slots: list[str],
    extra_pcts: list[float],
    use_band: bool,
    escalation_line: str,
) -> str:
    slot_qtr = vault.register_symbolic_slot(
        "FIN_QTR",
        _fmt_slot_val(eff_primary.orig_val / 4.0, eff_primary.sep, eff_primary.unit, eff_primary.prefix_sym),
    )
    slot_inc10 = vault.register_symbolic_slot(
        "FIN_INC10",
        _fmt_slot_val(eff_primary.orig_val * 0.10, eff_primary.sep, eff_primary.unit, eff_primary.prefix_sym),
    )
    slot_proj10 = vault.register_symbolic_slot(
        "FIN_PROJ10",
        _fmt_slot_val(eff_primary.orig_val * 1.10, eff_primary.sep, eff_primary.unit, eff_primary.prefix_sym),
    )
    derived_slots = [slot_qtr, slot_inc10, slot_proj10]
    extra_pct_clause = _register_extra_pct_slots(
        vault,
        extra_pcts,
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


def build_papillon_brief(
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

    eff_primary, primary_group = _select_papillon_group(allocated_slots, primary_cand, pub_idxs)
    input_slots = [slot for _, slot in allocated_slots]
    extra_pcts = [p for p in (growth_pcts or []) if abs(p - 10.0) > 1e-4][:2]

    if primary_group is None:
        return _build_single_anchor_brief(
            eff_primary=eff_primary,
            vault=vault,
            input_slots=input_slots,
            extra_pcts=extra_pcts,
            use_band=use_band,
            escalation_line=escalation_line,
        )

    anchor_ref = max(primary_group, key=lambda c: abs(c.base_val))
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
    if is_rev_cost_pair:
        return _build_rev_cost_brief(
            rev_c=rev_cands[0],
            cost_c=cost_cands[0],
            eff_primary=eff_primary,
            vault=vault,
            input_slots=input_slots,
            extra_pcts=extra_pcts,
            use_band=use_band,
            escalation_line=escalation_line,
        )

    # NEVER fabricate an additive [[FIN_SUM]] across incompatible P&L lines (e.g. revenue + cost + R&D expense,
    # any multi-anchor group containing a profit anchor, or a parent total mixed with its own breakdown items)!
    has_parent_and_breakdown = any(c.inherited_unit for c in primary_group) and any(
        not c.inherited_unit for c in primary_group
    )
    if has_profit or has_rev_and_cost or has_parent_and_breakdown:
        return _build_pnl_multi_brief(
            primary_group=primary_group,
            anchor_ref=anchor_ref,
            rev_cands=rev_cands,
            cost_cands=cost_cands,
            eff_primary=eff_primary,
            vault=vault,
            scan_text=scan_text,
            input_slots=input_slots,
            extra_pcts=extra_pcts,
            use_band=use_band,
            escalation_line=escalation_line,
        )

    # Same-role or non-rev/cost multi-anchor comparison in unified base units
    base_vals = [c.base_val for c in primary_group]
    total_sum_base = sum(base_vals)
    slot_sum = vault.register_symbolic_slot(
        "FIN_SUM",
        _fmt_slot_val(total_sum_base / anchor_ref.mult, anchor_ref.sep, anchor_ref.unit, anchor_ref.prefix_sym),
    )
    derived_slots = [slot_sum]

    if len(primary_group) == 2:
        return _build_two_anchor_comparison_brief(
            base_vals=base_vals,
            total_sum_base=total_sum_base,
            anchor_ref=anchor_ref,
            eff_primary=eff_primary,
            vault=vault,
            input_slots=input_slots,
            derived_slots=derived_slots,
            slot_sum=slot_sum,
            extra_pcts=extra_pcts,
            use_band=use_band,
            escalation_line=escalation_line,
        )

    return _build_multi_anchor_comparison_brief(
        primary_group=primary_group,
        base_vals=base_vals,
        total_sum_base=total_sum_base,
        anchor_ref=anchor_ref,
        eff_primary=eff_primary,
        vault=vault,
        input_slots=input_slots,
        derived_slots=derived_slots,
        slot_sum=slot_sum,
        extra_pcts=extra_pcts,
        use_band=use_band,
        escalation_line=escalation_line,
    )
