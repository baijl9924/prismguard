"""Dimension-Aware Conformal Numeric, FPE & Entity Scaler package (V4.0 Research-Grade Privacy Algebra).

Supports 4 numeric cloaking profiles + V4.0 Privacy Algebra:
- `auto_intent`: Intent-adaptive (executive reporting/commentary -> `same_magnitude`; pure math -> `wide_anonymous`)
- `wide_anonymous`: Classic wide anti-differential factor k in [0.35, 0.78] U [1.28, 2.65] (4-decimal precision)
- `same_magnitude`: Tier-guarded narrow-band perturbation (+-10%..24%, 4-decimal) that NEVER crosses business scale tiers
- `tier_symbolic`: PAPILLON-inspired coarse-tier symbolic delegation (0 exact amounts egress + local exact arithmetic)
- Prϵϵmpt-style 6-round Feistel FPE for format-dependent enterprise identifiers (cards, phones, CN IDs, SSNs, alnum IDs)
- RootGuard / DP3 Cross-Session Privacy Budget auto-escalation to `tier_symbolic` once exposures >= budget_limit
"""

from __future__ import annotations

from app.cloak.scaler.core import ConformalScaler
from app.cloak.scaler.papillon import _format_coarse_ratio_band as _format_coarse_ratio_band
from app.cloak.scaler.units import (
    DATE_OR_VERSION_PREFIX_RE,
    SCALER_FINANCE_NUM_RE,
    SCALER_PREFIX_FIN_RE,
    SCALER_RANGE_FIN_RE,
    SCALER_SHORTHAND_FIN_RE,
    SHORTHAND_UNIT_SPECS,
    UNIT_SPECS,
    USER_PCT_RE,
    _are_compatible_rev_cost_pair as _are_compatible_rev_cost_pair,
    _classify_anchor_role as _classify_anchor_role,
    _classify_public_anchor_contamination as _classify_public_anchor_contamination,
    _detect_mixed_public_anchor_contamination as _detect_mixed_public_anchor_contamination,
    _extract_local_subject as _extract_local_subject,
    _extract_user_percentages as _extract_user_percentages,
    _FinCandidate as _FinCandidate,
    _parse_cn_numeral as _parse_cn_numeral,
    _parse_cn_section as _parse_cn_section,
    _PREFIX_SUF_MULT as _PREFIX_SUF_MULT,
    _PREFIX_SYM_FAMILIES as _PREFIX_SYM_FAMILIES,
    _ReplacementSpan as _ReplacementSpan,
    _UNIT_SPECS_LOWER as _UNIT_SPECS_LOWER,
    format_scaled_number,
    lookup_unit_spec,
)


__all__ = [
    "ConformalScaler",
    "DATE_OR_VERSION_PREFIX_RE",
    "SCALER_FINANCE_NUM_RE",
    "SCALER_PREFIX_FIN_RE",
    "SCALER_RANGE_FIN_RE",
    "SCALER_SHORTHAND_FIN_RE",
    "SHORTHAND_UNIT_SPECS",
    "UNIT_SPECS",
    "USER_PCT_RE",
    "format_scaled_number",
    "lookup_unit_spec",
]
