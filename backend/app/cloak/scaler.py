"""Dimension-Aware Conformal Numeric & Entity Scaler (V3.1 Semantic-Preserving Edition).

Supports 4 numeric cloaking profiles:
- `auto_intent`: Intent-adaptive (executive reporting/commentary -> `same_magnitude`; pure math -> `wide_anonymous`)
- `wide_anonymous`: Classic wide anti-differential factor k in [0.35, 0.78] U [1.28, 2.65]
- `same_magnitude`: Tier-guarded narrow-band perturbation (+-10%..24%) that NEVER crosses business scale tiers
- `tier_symbolic`: PAPILLON-inspired coarse-tier symbolic delegation (0 exact amounts egress + local exact arithmetic)

Always preserves mathematical invariants (ratios, growth rates, gross margin, break-even)
while keeping bounded percentages, years, dates, and standard physical specs immune.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Literal

from app.cloak.vault import (
    UNIT_PRICE_FAMILIES,
    SessionVault,
    classify_magnitude_tier,
    detect_reporting_intent,
    generate_same_magnitude_scale_factor,
)
from app.engine.l1_scanner import FINANCE_NUM_RE, L1ScanOutput, _map_span, _strip_zw_with_map
from app.schemas import CloakMappingItem, CloakResult, NumericCloakProfile


# Unit -> (dimension_family, multiplier_to_base_unit)
UNIT_SPECS: dict[str, tuple[str, float]] = {
    "亿元人民币": ("CNY", 1e8),
    "亿元": ("CNY", 1e8),
    "万元人民币": ("CNY", 1e4),
    "万元": ("CNY", 1e4),
    "千元": ("CNY", 1e3),
    "人民币": ("CNY", 1.0),
    "元": ("CNY", 1.0),
    "元/W": ("CNY_PER_W", 1.0),
    "元/瓦": ("CNY_PER_W", 1.0),
    "亿美元": ("USD", 1e8),
    "百万美元": ("USD", 1e6),
    "万美元": ("USD", 1e4),
    "美元": ("USD", 1.0),
    "USD/W": ("USD_PER_W", 1.0),
    "美分/W": ("USD_PER_W", 0.01),
    "美分/瓦": ("USD_PER_W", 0.01),
    "欧元": ("EUR", 1.0),
}

# Context check right before a number to avoid accidentally scaling list numbers or dates
DATE_OR_VERSION_PREFIX_RE = re.compile(r"(20\d{2}|19\d{2}|v\d+\.|Q[1-4]|第)$")

# Extract user-mentioned percentages (e.g. 7%, 13.5%, 15%, 18％) for dynamic provenance & PAPILLON slots
USER_PCT_RE = re.compile(r"(?<![A-Za-z0-9_.])(?P<val>\d+(?:\.\d+)?)\s*[%％]")
_NON_GROWTH_PCT_BEFORE_RE = re.compile(
    r"(?:效率|良率|转化率|毛利率|净利率|利润率|占比|份额|税率|稼动率|合格率|达标率|成本率|费用率)\s*$"
)
_GROWTH_PCT_CUE_RE = re.compile(
    r"(?:增长|增速|同比|环比|提升|上浮|下浮|降幅|涨幅|增幅|变动|预测|目标|递增|提高|扩张|上调|下调|"
    r"增加|减少|下降|上升|敏感|折让|返点|返利|波动|增厚|缩减|growth|increase|yoy|cagr)",
    re.IGNORECASE,
)

# Semantic role cues for PAPILLON financial anchors (checked within local 12-char context)
_ROLE_PATTERNS: tuple[tuple[Literal["revenue", "cost", "profit"], re.Pattern[str]], ...] = (
    (
        "profit",
        re.compile(r"(?:毛利|净利|净利润|利润|盈利|收益|盈余|亏损|profit|ebitda)", re.IGNORECASE),
    ),
    (
        "cost",
        re.compile(r"(?:营业成本|采购成本|成本|支出|费用|投入|采购|开支|造价|耗费|cost|expense|spend)", re.IGNORECASE),
    ),
    (
        "revenue",
        re.compile(r"(?:营业收入|销售收入|营收|收入|销售额|合同额|报价|售价|营业额|成交额|订单额|回款|revenue|sales|price)", re.IGNORECASE),
    ),
)
_LOCAL_SEP_RE = re.compile(r"[，,、；;。\n]")


def _classify_anchor_role(
    scan_text: str, start: int, end: int
) -> Literal["revenue", "cost", "profit", "other"]:
    """Classify a financial anchor's semantic role from its closest 12-char surrounding context."""
    before_win = scan_text[max(0, start - 12) : start]
    before_local = _LOCAL_SEP_RE.split(before_win)[-1]

    def _pick_closest_before(ctx: str) -> Literal["revenue", "cost", "profit", "other"]:
        best_role: Literal["revenue", "cost", "profit", "other"] = "other"
        best_end = -1
        for role, pat in _ROLE_PATTERNS:
            for m in pat.finditer(ctx):
                if m.end() > best_end:
                    best_end = m.end()
                    best_role = role
        return best_role

    role = _pick_closest_before(before_local)
    if role != "other":
        return role
    role = _pick_closest_before(before_win)
    if role != "other":
        return role

    after_win = scan_text[end : min(len(scan_text), end + 12)]
    after_local = _LOCAL_SEP_RE.split(after_win)[0]
    best_role: Literal["revenue", "cost", "profit", "other"] = "other"
    best_start = len(after_local) + 1
    for r_name, pat in _ROLE_PATTERNS:
        m = pat.search(after_local)
        if m and m.start() < best_start:
            best_start = m.start()
            best_role = r_name
    return best_role


def _extract_user_percentages(scan_text: str) -> tuple[list[float], list[float]]:
    """Return (all_pct_fractions, growth_change_pct_values) extracted from prompt text."""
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
        if _NON_GROWTH_PCT_BEFORE_RE.search(before):
            continue
        if pct_val <= 200.0 and (_GROWTH_PCT_CUE_RE.search(before) or _GROWTH_PCT_CUE_RE.search(after)):
            if all(abs(pct_val - g) >= 1e-4 for g in growth_pcts):
                growth_pcts.append(pct_val)
    return all_fracs, growth_pcts


def _pct_slot_suffix(pct_val: float) -> str:
    rounded = round(pct_val, 2)
    if abs(rounded - round(rounded)) < 1e-6:
        return str(int(round(rounded)))
    return f"{rounded:g}".replace(".", "_")


def _pct_display(pct_val: float) -> str:
    rounded = round(pct_val, 2)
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


def format_scaled_number(val: float, orig_decimals: int, use_commas: bool) -> str:
    # Keep exact precision up to orig_decimals + 2 (max 4) so derived arithmetic has zero rounding loss
    max_dec = min(4, max(2, orig_decimals + 2))
    rounded = round(val, max_dec)
    raw = f"{rounded:.{max_dec}f}"
    # Trim redundant trailing zeros past at least 2 decimals (or 0 if exact integer >= 100)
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


class ConformalScaler:
    def cloak_text(
        self,
        text: str,
        l1_out: L1ScanOutput,
        vault: SessionVault,
        *,
        numeric_profile: NumericCloakProfile = "wide_anonymous",
        append_delegation_brief: bool = True,
    ) -> CloakResult:
        t0 = time.perf_counter()
        spans: list[_ReplacementSpan] = []

        # 1. Entity & PII spans (natural commercial pseudonyms)
        for hit in l1_out.entity_hits + l1_out.pii_hits:
            alias = vault.get_or_create_alias(hit.text, hit.category)
            spans.append(
                _ReplacementSpan(
                    start=hit.start,
                    end=hit.end,
                    original=hit.text,
                    replacement=alias,
                    mapping=CloakMappingItem(
                        kind="entity",
                        original=hit.text,
                        cloaked=alias,
                        category=hit.category,
                    ),
                )
            )

        # 2. Pre-collect user percentage hints & linear financial candidates (zero-width smuggling immune)
        scan_text, idx_map = _strip_zw_with_map(text)
        all_pct_fracs, growth_pcts = _extract_user_percentages(scan_text)
        for pct_frac in all_pct_fracs:
            vault.record_pct_hint(pct_frac)

        orig_len = len(text)
        fin_candidates: list[_FinCandidate] = []
        for m in FINANCE_NUM_RE.finditer(scan_text):
            s, e = _map_span(m.start(), m.end(), idx_map, orig_len)
            if any(not (e <= sp.start or s >= sp.end) for sp in spans):
                continue

            prefix_slice = scan_text[max(0, m.start() - 6) : m.start()]
            if DATE_OR_VERSION_PREFIX_RE.search(prefix_slice):
                continue

            sign = m.group("sign") or ""
            raw_num = m.group("num")
            sep = m.group("sep") or ""
            unit = m.group("unit")
            if unit not in UNIT_SPECS:
                continue

            family, mult = UNIT_SPECS[unit]
            use_commas = "," in raw_num
            clean_num = raw_num.replace(",", "")
            orig_decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
            orig_val = float(f"{sign}{clean_num}")
            raw_surface = text[s:e]
            _, _, short_tier, full_tier = classify_magnitude_tier(family, orig_val * mult)
            role = _classify_anchor_role(scan_text, m.start(), m.end())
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
                )
            )

        # 3. Resolve effective V3.1 numeric profile & primary magnitude tier
        reporting_intent, _ = detect_reporting_intent(text)
        effective_profile: Literal["wide_anonymous", "same_magnitude", "tier_symbolic"]
        if vault.factor_locked and vault.numeric_profile in {"wide_anonymous", "same_magnitude", "tier_symbolic"}:
            effective_profile = vault.numeric_profile  # type: ignore[assignment]
        elif numeric_profile == "auto_intent":
            effective_profile = "same_magnitude" if (reporting_intent and fin_candidates) else "wide_anonymous"
        else:
            effective_profile = numeric_profile

        primary_cand: _FinCandidate | None = None
        if fin_candidates:
            macro_cands = [c for c in fin_candidates if c.family not in UNIT_PRICE_FAMILIES]
            primary_cand = (
                max(macro_cands, key=lambda c: abs(c.orig_val * c.mult))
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
            allocated_slots: list[tuple[_FinCandidate, str]] = []
            for cand in fin_candidates:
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
                    growth_pcts=growth_pcts,
                )
        else:
            # Linear Conformal Scaling (wide_anonymous or same_magnitude with tier boundary guard)
            if fin_candidates and not vault.factor_locked:
                if effective_profile == "same_magnitude":
                    vault.scale_factor = generate_same_magnitude_scale_factor(
                        [(c.family, c.orig_val * c.mult) for c in fin_candidates]
                    )
                vault.numeric_profile = effective_profile
                vault.factor_locked = True

            k = vault.scale_factor
            scale_factor_out = k if fin_candidates else vault.scale_factor
            for cand in fin_candidates:
                scaled_val = cand.orig_val * k
                scaled_num_str = format_scaled_number(scaled_val, cand.orig_decimals, cand.use_commas)
                replacement = f"{scaled_num_str}{cand.sep}{cand.unit}"

                vault.record_numeric_anchor(
                    family=cand.family,
                    orig_base=cand.orig_val * cand.mult,
                    scaled_base=scaled_val * cand.mult,
                    orig_decimals=cand.orig_decimals,
                    orig_text=cand.raw_surface,
                    orig_display=cand.orig_val,
                    scaled_display=scaled_val,
                    unit=cand.unit,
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

        # Sort spans and apply non-overlapping replacement
        spans.sort(key=lambda sp: sp.start)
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
            cloak_ms=elapsed_ms,
        )

    def _build_papillon_brief(
        self,
        *,
        allocated_slots: list[tuple[_FinCandidate, str]],
        primary_cand: _FinCandidate,
        vault: SessionVault,
        growth_pcts: list[float] | None = None,
    ) -> str:
        """Build a zero-exact-number PAPILLON delegation brief containing ONLY coarse magnitude
        tiers, semantically verified ratios, and locally pre-computed symbolic slots."""
        grouped: dict[tuple[str, str], list[_FinCandidate]] = {}
        for cand, _ in allocated_slots:
            if cand.family not in UNIT_PRICE_FAMILIES:
                grouped.setdefault((cand.family, cand.unit), []).append(cand)

        primary_group: list[_FinCandidate] | None = None
        if (primary_cand.family, primary_cand.unit) in grouped and len(
            grouped[(primary_cand.family, primary_cand.unit)]
        ) >= 2:
            primary_group = grouped[(primary_cand.family, primary_cand.unit)]
        else:
            for group in grouped.values():
                if len(group) >= 2:
                    primary_group = group
                    break

        input_slots = [slot for _, slot in allocated_slots]
        extra_pcts = [p for p in (growth_pcts or []) if abs(p - 10.0) > 1e-4][:2]

        def _register_extra_pct_slots(
            base_val: float,
            inc_base_val: float,
            sep: str,
            unit: str,
            derived_slots: list[str],
        ) -> str:
            clauses: list[str] = []
            for p in extra_pcts:
                suf = _pct_slot_suffix(p)
                inc_v = inc_base_val * (p / 100.0)
                proj_v = base_val * (1.0 + p / 100.0)
                s_inc = vault.register_symbolic_slot(f"FIN_INC{suf}", f"{inc_v:.2f}{sep}{unit}")
                s_proj = vault.register_symbolic_slot(f"FIN_PROJ{suf}", f"{proj_v:.2f}{sep}{unit}")
                derived_slots.extend([s_inc, s_proj])
                clauses.append(
                    f"按 {_pct_display(p)} 增长折算增量占位符为 {s_inc}、目标规模占位符为 {s_proj}"
                )
            return ("；" + "；".join(clauses)) if clauses else ""

        if primary_group is not None:
            sep = primary_group[0].sep
            unit = primary_group[0].unit
            rev_cands = [c for c in primary_group if c.role == "revenue"]
            cost_cands = [c for c in primary_group if c.role == "cost"]
            is_rev_cost_pair = (len(rev_cands) == 1 and len(cost_cands) == 1) and (
                len(primary_group) == 2 or all(c.role in {"revenue", "cost", "profit"} for c in primary_group)
            )

            derived_slots: list[str] = []
            sum_clause = ""
            if len(primary_group) >= 3:
                total_all = sum(c.orig_val for c in primary_group)
                slot_sum = vault.register_symbolic_slot("FIN_SUM", f"{total_all:.2f}{sep}{unit}")
                derived_slots.append(slot_sum)
                sum_clause = f"全部 {len(primary_group)} 项合计占位符为 {slot_sum}；"

            if is_rev_cost_pair:
                rev_c = rev_cands[0]
                cost_c = cost_cands[0]
                diff = rev_c.orig_val - cost_c.orig_val
                margin_pct = (diff / rev_c.orig_val * 100.0) if abs(rev_c.orig_val) > 1e-12 else 0.0
                cost_pct = (cost_c.orig_val / rev_c.orig_val * 100.0) if abs(rev_c.orig_val) > 1e-12 else 0.0
                inc10 = diff * 0.10

                slot_diff = vault.register_symbolic_slot("FIN_DIFF", f"{diff:.2f}{rev_c.sep}{rev_c.unit}")
                slot_inc10 = vault.register_symbolic_slot("FIN_INC10", f"{inc10:.2f}{rev_c.sep}{rev_c.unit}")
                derived_slots.append(slot_diff)
                wan_clause = ""
                if rev_c.unit == "亿元":
                    slot_diff_wan = vault.register_symbolic_slot(
                        "FIN_DIFF_WAN", f"{diff * 10000.0:,.0f}万元"
                    )
                    derived_slots.append(slot_diff_wan)
                    wan_clause = f"（折合万元占位符 {slot_diff_wan}）"
                derived_slots.append(slot_inc10)
                extra_pct_clause = _register_extra_pct_slots(
                    rev_c.orig_val, diff, rev_c.sep, rev_c.unit, derived_slots
                )

                all_slots_text = "、".join(input_slots + derived_slots)
                return (
                    "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
                    f"- 主体体量档位：{primary_cand.full_tier}\n"
                    f"- 本地精确预计算：{sum_clause}核心差额/毛利占位符为 {slot_diff}{wan_clause}，"
                    f"对应差额比率/毛利率为 {margin_pct:.2f}%（成本占比 {cost_pct:.2f}%）；"
                    f"若规模提升 10%，增量贡献占位符为 {slot_inc10}{extra_pct_clause}。\n"
                    f"- 回复要求：请严格立足“{primary_cand.short_tier}”体量与精确比率（{margin_pct:.2f}%）"
                    f"撰写管理层评价与建议，凡提及具体金额处请原样保留占位符 {all_slots_text}，"
                    "切勿自行编造数字，内网网关将在流式返回时无损回填真实精确值。"
                )

            # Same-role or non-rev/cost multi-anchor comparison: NEVER fabricate 成本占比 / 毛利率!
            total_sum = sum(c.orig_val for c in primary_group)
            slot_sum = vault.register_symbolic_slot("FIN_SUM", f"{total_sum:.2f}{sep}{unit}")
            if slot_sum not in derived_slots:
                derived_slots.append(slot_sum)

            if len(primary_group) == 2:
                a, b = primary_group[0], primary_group[1]
                diff = abs(a.orig_val - b.orig_val)
                slot_diff = vault.register_symbolic_slot("FIN_DIFF", f"{diff:.2f}{sep}{unit}")
                derived_slots.append(slot_diff)
                share_a = (a.orig_val / total_sum * 100.0) if abs(total_sum) > 1e-12 else 0.0
                share_b = (b.orig_val / total_sum * 100.0) if abs(total_sum) > 1e-12 else 0.0
                ratio_ab = (a.orig_val / b.orig_val) if abs(b.orig_val) > 1e-12 else 0.0
                inc10 = total_sum * 0.10
                proj10 = total_sum * 1.10
                slot_inc10 = vault.register_symbolic_slot("FIN_INC10", f"{inc10:.2f}{sep}{unit}")
                slot_proj10 = vault.register_symbolic_slot("FIN_PROJ10", f"{proj10:.2f}{sep}{unit}")
                derived_slots.extend([slot_inc10, slot_proj10])
                extra_pct_clause = _register_extra_pct_slots(
                    total_sum, total_sum, sep, unit, derived_slots
                )
                all_slots_text = "、".join(input_slots + derived_slots)
                return (
                    "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
                    f"- 主体体量档位：{primary_cand.full_tier}\n"
                    f"- 本地精确预计算：两项合计占位符为 {slot_sum}，两项差值占位符为 {slot_diff}，"
                    f"两项比值为 {ratio_ab:.2f}（占比分别为 {share_a:.2f}% 与 {share_b:.2f}%）；"
                    f"按 10% 增长折算合计增量占位符为 {slot_inc10}、目标合计占位符为 {slot_proj10}{extra_pct_clause}。\n"
                    f"- 回复要求：请严格立足“{primary_cand.short_tier}”体量与精确占比（{share_a:.2f}% / {share_b:.2f}%）"
                    f"撰写对比分析与管理层建议，凡提及具体金额处请原样保留占位符 {all_slots_text}，"
                    "切勿自行编造数字或臆测收支差额，内网网关将在流式返回时无损回填真实精确值。"
                )

            # >= 3 same-unit macro anchors (non-rev/cost pair)
            vals = [c.orig_val for c in primary_group]
            diff = max(vals) - min(vals)
            slot_diff = vault.register_symbolic_slot("FIN_DIFF", f"{diff:.2f}{sep}{unit}")
            derived_slots.append(slot_diff)
            shares_txt = " / ".join(
                f"{(v / total_sum * 100.0) if abs(total_sum) > 1e-12 else 0.0:.2f}%"
                for v in vals
            )
            inc10 = total_sum * 0.10
            proj10 = total_sum * 1.10
            slot_inc10 = vault.register_symbolic_slot("FIN_INC10", f"{inc10:.2f}{sep}{unit}")
            slot_proj10 = vault.register_symbolic_slot("FIN_PROJ10", f"{proj10:.2f}{sep}{unit}")
            derived_slots.extend([slot_inc10, slot_proj10])
            extra_pct_clause = _register_extra_pct_slots(
                total_sum, total_sum, sep, unit, derived_slots
            )
            all_slots_text = "、".join(input_slots + derived_slots)
            return (
                "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
                f"- 主体体量档位：{primary_cand.full_tier}\n"
                f"- 本地精确预计算：共 {len(primary_group)} 项同量纲指标，合计占位符为 {slot_sum}，"
                f"极差占位符为 {slot_diff}，各项占比分别为 {shares_txt}；"
                f"按 10% 增长折算合计增量占位符为 {slot_inc10}、目标合计占位符为 {slot_proj10}{extra_pct_clause}。\n"
                f"- 回复要求：请严格立足“{primary_cand.short_tier}”体量与各项结构占比（{shares_txt}）"
                f"撰写对比分析与管理层建议，凡提及具体金额处请原样保留占位符 {all_slots_text}，"
                "切勿自行编造数字，内网网关将在流式返回时无损回填真实精确值。"
            )

        # Single-amount or mixed-unit delegation (e.g. "300亿元同比增长10%" vs "30亿元同比增长10%")
        qtr_val = primary_cand.orig_val / 4.0
        inc10_val = primary_cand.orig_val * 0.10
        proj10_val = primary_cand.orig_val * 1.10
        slot_qtr = vault.register_symbolic_slot("FIN_QTR", f"{qtr_val:.2f}{primary_cand.sep}{primary_cand.unit}")
        slot_inc10 = vault.register_symbolic_slot("FIN_INC10", f"{inc10_val:.2f}{primary_cand.sep}{primary_cand.unit}")
        slot_proj10 = vault.register_symbolic_slot("FIN_PROJ10", f"{proj10_val:.2f}{primary_cand.sep}{primary_cand.unit}")
        derived_slots = [slot_qtr, slot_inc10, slot_proj10]
        extra_pct_clause = _register_extra_pct_slots(
            primary_cand.orig_val, primary_cand.orig_val, primary_cand.sep, primary_cand.unit, derived_slots
        )
        all_slots_text = "、".join(input_slots + derived_slots)
        return (
            "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
            f"- 主体体量档位：{primary_cand.full_tier}\n"
            f"- 本地精确预计算：单季均摊占位符为 {slot_qtr}，按 10% 增长折算增量占位符为 {slot_inc10}、"
            f"目标总规模占位符为 {slot_proj10}{extra_pct_clause}。\n"
            f"- 回复要求：请严格结合“{primary_cand.short_tier}”的盘面体量撰写管理层定性评价与战略建议，"
            f"凡涉及具体金额处请原样保留占位符 {all_slots_text}，切勿自行编造数字，内网网关将在返回时无损回填真实精确值。"
        )
