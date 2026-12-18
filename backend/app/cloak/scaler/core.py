"""ConformalScaler orchestration: entity/FPE cloaking, profile & escalation guards, and numeric scaling."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Literal

from app.cloak.fpe import is_fpe_eligible
from app.cloak.scaler.candidates import harvest_financial_candidates
from app.cloak.scaler.papillon import allocate_papillon_slots, build_papillon_brief
from app.cloak.scaler.units import (
    _CORP_SHORT_SUFFIXES,
    _FPE_CTX_CN_ID_RE,
    _FPE_ENTERPRISE_ID_RE,
    _GENERIC_SHORT_ENTITY_STOPLIST,
    _classify_public_anchor_contamination,
    _extract_user_percentages,
    _FinCandidate,
    _ReplacementSpan,
    format_scaled_number,
)
from app.cloak.vault import (
    UNIT_PRICE_FAMILIES,
    SessionVault,
    detect_reporting_intent,
    generate_same_magnitude_scale_factor,
)
from app.engine.l1_scanner import L1ScanOutput, _strip_zw_with_map
from app.schemas import CloakMappingItem, CloakResult, NumericCloakProfile, PapillonRatioMode


EffectiveProfile = Literal["wide_anonymous", "same_magnitude", "tier_symbolic"]


@dataclass
class _EscalationOutcome:
    effective_profile: EffectiveProfile
    public_anchor_escalated: bool = False
    public_anchor_indices: set[int] = field(default_factory=set)
    privacy_budget_escalated: bool = False
    privacy_budget_max_exposures: int = 0
    eff_budget_limit: int = 3


def _resolve_fpe_enabled(fpe_enabled: bool | None, policy: Any) -> bool:
    if fpe_enabled is not None:
        return bool(fpe_enabled)
    if policy is not None:
        return bool(getattr(policy, "fpe_enabled", True))
    try:
        from app.config import settings

        return bool(getattr(settings.policy, "fpe_enabled", True))
    except Exception:
        return True


def _resolve_papillon_ratio_mode(
    papillon_ratio_mode: PapillonRatioMode | None,
    policy: Any,
) -> PapillonRatioMode:
    if papillon_ratio_mode in ("band", "exact"):
        return papillon_ratio_mode
    if policy is not None:
        pol_mode = getattr(policy, "papillon_ratio_mode", None)
        if pol_mode in ("band", "exact"):
            return pol_mode
    try:
        from app.config import settings

        raw_rm = getattr(settings.policy, "papillon_ratio_mode", "exact")
        return "band" if raw_rm == "band" else "exact"
    except Exception:
        return "exact"


def _resolve_budget_limit(cross_session_budget_limit: int | None, policy: Any) -> int:
    if cross_session_budget_limit is not None:
        return max(0, int(cross_session_budget_limit))
    if policy is not None:
        return max(0, int(getattr(policy, "cross_session_budget_limit", 3)))
    try:
        from app.config import settings

        return max(0, int(getattr(settings.policy, "cross_session_budget_limit", 3)))
    except Exception:
        return 3


def _collect_corp_short_stem(
    original: str,
    alias: str,
    category: str,
    used_fpe: bool,
) -> tuple[str, str, str] | None:
    """Derive a shortened corporate stem `(stem, preferred_short_alias, category)` when eligible."""
    if used_fpe or category.startswith("pii_") or category == "finance_trigger" or len(original) < 5:
        return None
    for suf in _CORP_SHORT_SUFFIXES:
        if original.endswith(suf):
            stem = original[: -len(suf)].strip()
            if len(stem) >= 2 and stem not in _GENERIC_SHORT_ENTITY_STOPLIST and stem != original:
                pref_short = (
                    alias[:4]
                    if (len(alias) >= 5 and all("\u4e00" <= c <= "\u9fff" for c in alias[:4]))
                    else alias
                )
                return (stem, pref_short, category)
            return None
    return None


def _supplement_fpe_hits(
    text: str,
    vault: SessionVault,
    accepted_ranges: list[tuple[int, int]],
    spans: list[_ReplacementSpan],
) -> int:
    """Supplement uncovered format-dependent enterprise IDs & context-cued CN IDs under FPE."""
    extra_fpe_hits: list[tuple[int, int, str, str]] = []
    for m_eid in _FPE_ENTERPRISE_ID_RE.finditer(text):
        tok = m_eid.group(0)
        if sum(1 for c in tok if c.isdigit()) >= 3:
            extra_fpe_hits.append((m_eid.start(), m_eid.end(), tok, "pii_sensitive_id"))
    for m_cid in _FPE_CTX_CN_ID_RE.finditer(text):
        extra_fpe_hits.append((m_cid.start("id"), m_cid.end("id"), m_cid.group("id"), "pii_id_cn"))
    extra_fpe_hits.sort(key=lambda item: (item[0], -(item[1] - item[0])))

    added_fpe = 0
    for es, ee, etok, ecat in extra_fpe_hits:
        if any(not (ee <= rs or es >= re_) for rs, re_ in accepted_ranges):
            continue
        if not is_fpe_eligible(etok, ecat):
            continue
        accepted_ranges.append((es, ee))
        alias, used_fpe = vault.get_or_create_fpe_alias(etok, ecat)
        if used_fpe:
            added_fpe += 1
            map_kind: Literal["entity", "numeric", "symbolic", "fpe"] = "fpe"
        else:
            map_kind = "entity"
        spans.append(
            _ReplacementSpan(
                start=es,
                end=ee,
                original=etok,
                replacement=alias,
                mapping=CloakMappingItem(
                    kind=map_kind,
                    original=etok,
                    cloaked=alias,
                    category=ecat,
                ),
            )
        )
    return added_fpe


def _cloak_short_corp_mentions(
    text: str,
    vault: SessionVault,
    cloaked_corp_stems: list[tuple[str, str, str]],
    accepted_ranges: list[tuple[int, int]],
    spans: list[_ReplacementSpan],
) -> None:
    """Cloak uncovered shortened mentions of already-cloaked company names in the same text."""
    cloaked_corp_stems.sort(key=lambda x: len(x[0]), reverse=True)
    seen_stems: set[str] = set()
    for stem, pref_short, cat in cloaked_corp_stems:
        if stem in seen_stems:
            continue
        seen_stems.add(stem)
        for m_st in re.finditer(re.escape(stem), text):
            ms, me = m_st.start(), m_st.end()
            if any(not (me <= rs or ms >= re_) for rs, re_ in accepted_ranges):
                continue
            accepted_ranges.append((ms, me))
            short_alias = vault.register_derived_short_alias(stem, pref_short, cat)
            spans.append(
                _ReplacementSpan(
                    start=ms,
                    end=me,
                    original=stem,
                    replacement=short_alias,
                    mapping=CloakMappingItem(
                        kind="entity",
                        original=stem,
                        cloaked=short_alias,
                        category=cat,
                    ),
                )
            )


def _cloak_entities_and_fpe(
    text: str,
    l1_out: L1ScanOutput,
    vault: SessionVault,
    *,
    use_fpe: bool,
) -> tuple[list[_ReplacementSpan], list[tuple[int, int]], int]:
    """Stage 1: Cloak entities, PII (with Prϵϵmpt FPE), finance triggers, and shortened company stems."""
    raw_hits = list(l1_out.entity_hits) + list(l1_out.pii_hits) + list(l1_out.finance_trigger_hits)
    raw_hits.sort(key=lambda h: (h.start, -(h.end - h.start)))

    spans: list[_ReplacementSpan] = []
    accepted_ranges: list[tuple[int, int]] = []
    cloaked_corp_stems: list[tuple[str, str, str]] = []
    fpe_token_count = 0

    for hit in raw_hits:
        if any(not (hit.end <= rs or hit.start >= re_) for rs, re_ in accepted_ranges):
            continue
        accepted_ranges.append((hit.start, hit.end))

        used_fpe = False
        if use_fpe and is_fpe_eligible(hit.text, hit.category):
            alias, used_fpe = vault.get_or_create_fpe_alias(hit.text, hit.category)
        else:
            alias = vault.get_or_create_alias(hit.text, hit.category)

        if used_fpe:
            fpe_token_count += 1
            map_kind: Literal["entity", "numeric", "symbolic", "fpe"] = "fpe"
        else:
            map_kind = "entity"

        spans.append(
            _ReplacementSpan(
                start=hit.start,
                end=hit.end,
                original=hit.text,
                replacement=alias,
                mapping=CloakMappingItem(
                    kind=map_kind,
                    original=hit.text,
                    cloaked=alias,
                    category=hit.category,
                ),
            )
        )

        stem_entry = _collect_corp_short_stem(hit.text, alias, hit.category, used_fpe)
        if stem_entry is not None:
            cloaked_corp_stems.append(stem_entry)

    if use_fpe:
        fpe_token_count += _supplement_fpe_hits(text, vault, accepted_ranges, spans)

    if cloaked_corp_stems:
        _cloak_short_corp_mentions(text, vault, cloaked_corp_stems, accepted_ranges, spans)

    return spans, accepted_ranges, fpe_token_count


def _resolve_effective_profile(
    text: str,
    numeric_profile: NumericCloakProfile,
    vault: SessionVault,
    fin_candidates: list[_FinCandidate],
) -> tuple[EffectiveProfile, bool]:
    """Resolve effective numeric profile monotonically (never downgrade tier_symbolic; allow upgrade)."""
    reporting_intent, _ = detect_reporting_intent(text)
    if vault.numeric_profile == "tier_symbolic" or numeric_profile == "tier_symbolic":
        return "tier_symbolic", reporting_intent
    if vault.factor_locked and vault.numeric_profile in {"wide_anonymous", "same_magnitude"}:
        return vault.numeric_profile, reporting_intent  # type: ignore[return-value]
    if numeric_profile == "auto_intent":
        return ("same_magnitude" if (reporting_intent and fin_candidates) else "wide_anonymous"), reporting_intent
    return numeric_profile, reporting_intent


def _apply_escalations(
    *,
    scan_text: str,
    numeric_profile: NumericCloakProfile,
    effective_profile: EffectiveProfile,
    fin_candidates: list[_FinCandidate],
    vault: SessionVault,
    policy: Any,
    cross_session_budget_limit: int | None,
    budget_accountant: Any,
) -> _EscalationOutcome:
    """Apply V4.1 public-anchor contamination & V4.0 RootGuard cross-session privacy budget escalations."""
    eff_budget_limit = _resolve_budget_limit(cross_session_budget_limit, policy)
    outcome = _EscalationOutcome(
        effective_profile=effective_profile,
        eff_budget_limit=eff_budget_limit,
    )

    # 3.4 V4.1 Known-Plaintext Public-Anchor Auto-Escalation to PAPILLON (`tier_symbolic`)
    if len(fin_candidates) >= 2:
        is_pub_contaminated, pub_idxs, _priv_idxs = _classify_public_anchor_contamination(
            scan_text, fin_candidates
        )
        if is_pub_contaminated:
            outcome.public_anchor_indices = pub_idxs
            if numeric_profile == "auto_intent":
                outcome.effective_profile = "tier_symbolic"
                outcome.public_anchor_escalated = True

    # 3.5 V4.0 RootGuard / DP3 Cross-Session Privacy Budget Accounting
    budget_active = (
        cross_session_budget_limit is not None
        or policy is not None
        or budget_accountant is not None
        or bool(getattr(vault, "_privacy_budget_active", False))
    )
    acct = budget_accountant if budget_accountant is not None else getattr(vault, "_budget_accountant", None)
    if (
        fin_candidates
        and outcome.effective_profile != "tier_symbolic"
        and budget_active
        and acct is not None
        and eff_budget_limit > 0
    ):
        budget_anchors: list[tuple[str, float]] = []
        for cand in fin_candidates:
            budget_anchors.append((cand.family, cand.base_val))
            if cand.range_lo_val is not None:
                budget_anchors.append((cand.family, cand.range_lo_val * cand.range_lo_mult))
        b_dec = acct.check_and_record_exposures(
            session_id=vault.session_id,
            anchors=budget_anchors,
            budget_limit=eff_budget_limit,
        )
        outcome.privacy_budget_max_exposures = b_dec.max_exposures
        outcome.eff_budget_limit = b_dec.budget_limit
        if b_dec.escalate_to_papillon:
            outcome.effective_profile = "tier_symbolic"
            outcome.privacy_budget_escalated = True

    return outcome


def _select_primary_candidate(
    fin_candidates: list[_FinCandidate],
    vault: SessionVault,
) -> _FinCandidate | None:
    if not fin_candidates:
        return None
    macro_cands = [c for c in fin_candidates if c.family not in UNIT_PRICE_FAMILIES]
    primary_cand = (
        max(macro_cands, key=lambda c: c.fx_norm_base_val)
        if macro_cands
        else fin_candidates[0]
    )
    if not vault.magnitude_tier:
        vault.magnitude_tier = primary_cand.full_tier
    return primary_cand


def _scale_range_candidate(
    cand: _FinCandidate,
    k: float,
    vault: SessionVault,
    effective_profile: EffectiveProfile,
) -> _ReplacementSpan:
    assert cand.range_lo_val is not None
    scaled_lo = cand.range_lo_val * k
    scaled_hi = cand.orig_val * k
    lo_str = format_scaled_number(scaled_lo, cand.range_lo_decimals, cand.range_lo_commas)
    hi_str = format_scaled_number(scaled_hi, cand.orig_decimals, cand.use_commas)
    replacement = f"{lo_str}{cand.range_lo_unit}{cand.range_dash}{hi_str}{cand.sep}{cand.unit}"

    lo_unit_key = cand.range_lo_unit if cand.range_lo_unit else cand.unit
    vault.record_numeric_anchor(
        family=cand.family,
        orig_base=cand.range_lo_val * cand.range_lo_mult,
        scaled_base=scaled_lo * cand.range_lo_mult,
        orig_decimals=cand.range_lo_decimals,
        orig_text=cand.range_lo_surface,
        orig_display=cand.range_lo_val,
        scaled_display=scaled_lo,
        unit=lo_unit_key,
        from_external_cue=cand.from_external_cue,
    )
    vault.record_numeric_anchor(
        family=cand.family,
        orig_base=cand.base_val,
        scaled_base=scaled_hi * cand.mult,
        orig_decimals=cand.orig_decimals,
        orig_text=f"{cand.raw_num}{cand.sep}{cand.unit}",
        orig_display=cand.orig_val,
        scaled_display=scaled_hi,
        unit=cand.unit,
        from_external_cue=cand.from_external_cue,
    )
    return _ReplacementSpan(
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


def _scale_single_candidate(
    cand: _FinCandidate,
    k: float,
    vault: SessionVault,
    effective_profile: EffectiveProfile,
) -> _ReplacementSpan:
    scaled_val = cand.orig_val * k
    if cand.prefix_sym:
        prefix = ("-" if scaled_val < 0 else "") + cand.prefix_sym + cand.sep
        number = format_scaled_number(abs(scaled_val), cand.orig_decimals, cand.use_commas)
        suffix = cand.suffix_sep + cand.unit
        anchor_unit = cand.prefix_sym + cand.unit
    else:
        prefix = ""
        number = format_scaled_number(scaled_val, cand.orig_decimals, cand.use_commas)
        suffix = cand.sep + cand.unit
        anchor_unit = cand.inherited_unit or cand.unit

    # Same value, different source spellings: preserve the numeric value and make
    # the rendered surfaces distinct with trailing fractional zeros.
    replacement = prefix + number + suffix
    while (owner := vault.surface_anchor(cand.family, replacement)) and owner.orig_text != cand.raw_surface:
        number += "0" if "." in number else ".0"
        replacement = prefix + number + suffix
    vault.record_numeric_anchor(
        scaled_text=replacement,
        family=cand.family,
        orig_base=cand.base_val,
        scaled_base=scaled_val * cand.mult,
        orig_decimals=cand.orig_decimals,
        orig_text=cand.raw_surface,
        orig_display=cand.orig_val,
        scaled_display=scaled_val,
        unit=anchor_unit,
        from_external_cue=cand.from_external_cue,
        unit_inherited=bool(cand.inherited_unit),
    )
    return _ReplacementSpan(
        start=cand.start,
        end=cand.end,
        original=cand.raw_surface,
        replacement=replacement,
        mapping=CloakMappingItem(
            kind="numeric",
            original=cand.raw_surface,
            cloaked=replacement,
            unit=anchor_unit,
            factor=k,
            category=cand.family,
            tier_label=cand.short_tier if effective_profile == "same_magnitude" else "",
        ),
    )


def _apply_linear_scaling(
    fin_candidates: list[_FinCandidate],
    vault: SessionVault,
    effective_profile: EffectiveProfile,
) -> tuple[list[_ReplacementSpan], float, bool]:
    """Apply linear conformal scaling (`wide_anonymous` or tier-guarded `same_magnitude`)."""
    if fin_candidates and not vault.factor_locked:
        proposed = vault.scale_factor
        if effective_profile == "same_magnitude":
            all_fv: list[tuple[str, float]] = []
            for c in fin_candidates:
                all_fv.append((c.family, c.base_val))
                if c.range_lo_val is not None:
                    all_fv.append((c.family, c.range_lo_val * c.range_lo_mult))
            proposed = generate_same_magnitude_scale_factor(all_fv)
        vault.claim_factor(proposed, effective_profile)

    k = vault.scale_factor
    numeric_spans: list[_ReplacementSpan] = []
    for cand in fin_candidates:
        if cand.range_lo_val is not None:
            numeric_spans.append(_scale_range_candidate(cand, k, vault, effective_profile))
        else:
            with vault._lock:
                numeric_spans.append(_scale_single_candidate(cand, k, vault, effective_profile))
    return numeric_spans, k, bool(fin_candidates)


def _assemble_cloaked_text(
    text: str,
    spans: list[_ReplacementSpan],
    delegation_footer: str,
) -> tuple[str, list[CloakMappingItem]]:
    """Sort spans by `(start, -length)` so longer spans win, and stitch the final cloaked text."""
    spans.sort(key=lambda sp: (sp.start, -(sp.end - sp.start)))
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
    return "".join(out_parts), mappings


class ConformalScaler:
    def cloak_text(
        self,
        text: str,
        l1_out: L1ScanOutput,
        vault: SessionVault,
        *,
        numeric_profile: NumericCloakProfile = "wide_anonymous",
        papillon_ratio_mode: PapillonRatioMode | None = None,
        append_delegation_brief: bool = True,
        policy: Any = None,
        fpe_enabled: bool | None = None,
        cross_session_budget_limit: int | None = None,
        budget_accountant: Any = None,
    ) -> CloakResult:
        t0 = time.perf_counter()
        use_fpe = _resolve_fpe_enabled(fpe_enabled, policy)
        eff_ratio_mode = _resolve_papillon_ratio_mode(papillon_ratio_mode, policy)

        # 1. Entity, PII (with Prϵϵmpt FPE), finance triggers, and shortened company mentions
        spans, accepted_ranges, fpe_token_count = _cloak_entities_and_fpe(
            text, l1_out, vault, use_fpe=use_fpe
        )

        # 2. Pre-collect user percentage hints & harvest financial candidates (zero-width immune)
        scan_text, idx_map = _strip_zw_with_map(text)
        all_pct_fracs, growth_pcts = _extract_user_percentages(scan_text)
        for pct_frac in all_pct_fracs:
            vault.record_pct_hint(pct_frac)

        fin_candidates = harvest_financial_candidates(
            text, scan_text, idx_map, l1_out, accepted_ranges
        )

        # 3. Resolve effective numeric profile & apply public-anchor / RootGuard escalations
        base_profile, reporting_intent = _resolve_effective_profile(
            text, numeric_profile, vault, fin_candidates
        )
        esc = _apply_escalations(
            scan_text=scan_text,
            numeric_profile=numeric_profile,
            effective_profile=base_profile,
            fin_candidates=fin_candidates,
            vault=vault,
            policy=policy,
            cross_session_budget_limit=cross_session_budget_limit,
            budget_accountant=budget_accountant,
        )
        primary_cand = _select_primary_candidate(fin_candidates, vault)

        # 4. Execute either PAPILLON symbolic delegation or linear conformal scaling
        active_currency_scaled = False
        delegation_footer = ""
        scale_factor_out: float | None = None

        if fin_candidates and esc.effective_profile == "tier_symbolic":
            sym_spans, allocated_slots = allocate_papillon_slots(fin_candidates, vault)
            spans.extend(sym_spans)
            if append_delegation_brief and len(text.strip()) >= 12 and primary_cand is not None:
                delegation_footer = self._build_papillon_brief(
                    allocated_slots=allocated_slots,
                    primary_cand=primary_cand,
                    vault=vault,
                    scan_text=scan_text,
                    growth_pcts=growth_pcts,
                    public_anchor_escalated=esc.public_anchor_escalated,
                    public_anchor_indices=esc.public_anchor_indices,
                    papillon_ratio_mode=eff_ratio_mode,
                )
        else:
            num_spans, scale_factor_out, active_currency_scaled = _apply_linear_scaling(
                fin_candidates, vault, esc.effective_profile
            )
            spans.extend(num_spans)

        # 5. Stitch final cloaked text & collect mapping audit records
        cloaked_text, mappings = _assemble_cloaked_text(text, spans, delegation_footer)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return CloakResult(
            session_id=vault.session_id,
            scale_factor=scale_factor_out,
            cloaked_text=cloaked_text,
            mappings=mappings,
            active_currency_scaled=active_currency_scaled,
            numeric_profile=numeric_profile,
            effective_profile=esc.effective_profile,
            magnitude_tier=vault.magnitude_tier,
            reporting_intent=reporting_intent,
            privacy_budget_escalated=esc.privacy_budget_escalated,
            privacy_budget_max_exposures=esc.privacy_budget_max_exposures,
            privacy_budget_limit=esc.eff_budget_limit,
            public_anchor_escalated=esc.public_anchor_escalated,
            fpe_token_count=fpe_token_count,
            cloak_ms=elapsed_ms,
        )

    def _build_papillon_brief(
        self,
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
        """Delegate PAPILLON brief synthesis to `app.cloak.scaler.papillon.build_papillon_brief`."""
        return build_papillon_brief(
            allocated_slots=allocated_slots,
            primary_cand=primary_cand,
            vault=vault,
            scan_text=scan_text,
            growth_pcts=growth_pcts,
            public_anchor_escalated=public_anchor_escalated,
            public_anchor_indices=public_anchor_indices,
            papillon_ratio_mode=papillon_ratio_mode,
        )
