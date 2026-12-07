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

        # 2. Pre-collect linear financial candidates (zero-width smuggling immune)
        scan_text, idx_map = _strip_zw_with_map(text)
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
    ) -> str:
        """Build a zero-exact-number PAPILLON delegation brief containing ONLY coarse magnitude
        tiers, exact dimensionless ratios, and locally pre-computed symbolic slots."""
        # Group macro amounts by (family, unit) to locally pre-compute exact difference & margin
        same_unit_pair: tuple[_FinCandidate, _FinCandidate] | None = None
        grouped: dict[tuple[str, str], list[_FinCandidate]] = {}
        for cand, _ in allocated_slots:
            if cand.family not in UNIT_PRICE_FAMILIES:
                grouped.setdefault((cand.family, cand.unit), []).append(cand)
        for group in grouped.values():
            if len(group) >= 2:
                same_unit_pair = (group[0], group[1])
                break

        input_slots = [slot for _, slot in allocated_slots]

        if same_unit_pair is not None:
            a, b = same_unit_pair
            hi, lo = (a, b) if a.orig_val >= b.orig_val else (b, a)
            diff = hi.orig_val - lo.orig_val
            margin_pct = (diff / hi.orig_val * 100.0) if hi.orig_val > 0 else 0.0
            cost_pct = (lo.orig_val / hi.orig_val * 100.0) if hi.orig_val > 0 else 0.0
            inc10 = diff * 0.10

            slot_diff = vault.register_symbolic_slot("FIN_DIFF", f"{diff:.2f}{hi.sep}{hi.unit}")
            slot_inc10 = vault.register_symbolic_slot("FIN_INC10", f"{inc10:.2f}{hi.sep}{hi.unit}")
            derived_slots = [slot_diff]
            wan_clause = ""
            if hi.unit == "亿元":
                slot_diff_wan = vault.register_symbolic_slot(
                    "FIN_DIFF_WAN", f"{diff * 10000.0:,.0f}万元"
                )
                derived_slots.append(slot_diff_wan)
                wan_clause = f"（折合万元占位符 {slot_diff_wan}）"
            derived_slots.append(slot_inc10)

            all_slots_text = "、".join(input_slots + derived_slots)
            return (
                "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
                f"- 主体体量档位：{primary_cand.full_tier}\n"
                f"- 本地精确预计算：核心差额/毛利占位符为 {slot_diff}{wan_clause}，"
                f"对应差额比率/毛利率为 {margin_pct:.2f}%（成本占比 {cost_pct:.2f}%）；"
                f"若规模提升 10%，增量贡献占位符为 {slot_inc10}。\n"
                f"- 回复要求：请严格立足“{primary_cand.short_tier}”体量与精确比率（{margin_pct:.2f}%）"
                f"撰写管理层评价与建议，凡提及具体金额处请原样保留占位符 {all_slots_text}，"
                "切勿自行编造数字，内网网关将在流式返回时无损回填真实精确值。"
            )

        # Single-amount or mixed-unit delegation (e.g. "300亿元同比增长10%" vs "30亿元同比增长10%")
        qtr_val = primary_cand.orig_val / 4.0
        inc10_val = primary_cand.orig_val * 0.10
        proj10_val = primary_cand.orig_val * 1.10
        slot_qtr = vault.register_symbolic_slot("FIN_QTR", f"{qtr_val:.2f}{primary_cand.sep}{primary_cand.unit}")
        slot_inc10 = vault.register_symbolic_slot("FIN_INC10", f"{inc10_val:.2f}{primary_cand.sep}{primary_cand.unit}")
        slot_proj10 = vault.register_symbolic_slot("FIN_PROJ10", f"{proj10_val:.2f}{primary_cand.sep}{primary_cand.unit}")
        all_slots_text = "、".join(input_slots + [slot_qtr, slot_inc10, slot_proj10])
        return (
            "\n\n【本地安全委派说明｜PAPILLON 粗量级符号模式·零精确金额出境】\n"
            f"- 主体体量档位：{primary_cand.full_tier}\n"
            f"- 本地精确预计算：单季均摊占位符为 {slot_qtr}，按 10% 增长折算增量占位符为 {slot_inc10}、"
            f"目标总规模占位符为 {slot_proj10}。\n"
            f"- 回复要求：请严格结合“{primary_cand.short_tier}”的盘面体量撰写管理层定性评价与战略建议，"
            f"凡涉及具体金额处请原样保留占位符 {all_slots_text}，切勿自行编造数字，内网网关将在返回时无损回填真实精确值。"
        )
