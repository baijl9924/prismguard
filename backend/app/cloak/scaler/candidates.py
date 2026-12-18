"""Financial candidate extraction & non-overlapping span harvesting for ConformalScaler."""

from __future__ import annotations

from app.cloak.scaler.units import (
    DATE_OR_VERSION_PREFIX_RE,
    SCALER_FINANCE_NUM_RE,
    SCALER_PREFIX_FIN_RE,
    SCALER_RANGE_FIN_RE,
    SCALER_SHORTHAND_FIN_RE,
    SHORTHAND_UNIT_SPECS,
    _CN_NUM_UNIT_RE,
    _LOCAL_SEP_RE,
    _PREFIX_SUF_MULT,
    _PREFIX_SYM_FAMILIES,
    _RANGE_HYPHEN_BEFORE_RE,
    _classify_anchor_role,
    _extract_local_subject,
    _FinCandidate,
    _has_local_external_cue,
    _has_shorthand_fin_context,
    _parse_cn_numeral,
    lookup_unit_spec,
)
from app.cloak.vault import classify_magnitude_tier
from app.engine.l1_scanner import L1ScanOutput, _map_span


_CN_SINGLE_DIGITS: frozenset[str] = frozenset({"一", "二", "两", "三", "四", "五", "六", "七", "八", "九"})


def _overlaps_any(
    s: int,
    e: int,
    accepted_ranges: list[tuple[int, int]],
    claimed_fin_ranges: list[tuple[int, int]],
) -> bool:
    if any(not (e <= rs or s >= re_) for rs, re_ in accepted_ranges):
        return True
    return any(not (e <= fs or s >= fe) for fs, fe in claimed_fin_ranges)


def _strip_range_hyphen(scan_text: str, m_start: int, sign: str, num_start: int) -> tuple[str, int]:
    """Strip a leading `-` when preceded by a numeric/unit token (range dash, not minus sign)."""
    if sign == "-" and _RANGE_HYPHEN_BEFORE_RE.search(scan_text[max(0, m_start - 4) : m_start]):
        return "", num_start
    return sign, m_start


def _build_standard_candidate(
    *,
    text: str,
    scan_text: str,
    s: int,
    e: int,
    m_start: int,
    m_end: int,
    sign: str,
    raw_num: str,
    sep: str,
    unit: str,
    family: str,
    mult: float,
    orig_val: float,
    orig_decimals: int,
    use_commas: bool,
    prefix_sym: str = "",
    suffix_sep: str = "",
) -> _FinCandidate:
    _, _, short_tier, full_tier = classify_magnitude_tier(family, orig_val * mult)
    return _FinCandidate(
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
        raw_surface=text[s:e],
        short_tier=short_tier,
        full_tier=full_tier,
        role=_classify_anchor_role(scan_text, m_start, m_end),
        subject=_extract_local_subject(scan_text, m_start),
        scan_start=m_start,
        scan_end=m_end,
        prefix_sym=prefix_sym,
        suffix_sep=suffix_sep,
        from_external_cue=_has_local_external_cue(scan_text, m_start),
    )


def _extract_range_candidates(
    text: str,
    scan_text: str,
    idx_map: list[int] | None,
    accepted_ranges: list[tuple[int, int]],
    claimed_fin_ranges: list[tuple[int, int]],
    fin_candidates: list[_FinCandidate],
) -> None:
    """Pass 2a: Shared-unit ranges (`0.61-0.64元/W`, `80-100亿元`, `80万-120万元`)."""
    orig_len = len(text)
    for rm in SCALER_RANGE_FIN_RE.finditer(scan_text):
        m_end = rm.end()
        lo_sign, m_start = _strip_range_hyphen(
            scan_text, rm.start(), rm.group("lo_sign") or "", rm.start("lo_num")
        )
        s, e = _map_span(m_start, m_end, idx_map, orig_len)
        if _overlaps_any(s, e, accepted_ranges, claimed_fin_ranges):
            continue
        if DATE_OR_VERSION_PREFIX_RE.search(scan_text[max(0, m_start - 6) : m_start]):
            continue

        unit = rm.group("unit")
        spec = lookup_unit_spec(unit)
        if spec is None:
            continue
        family, mult = spec

        lo_raw = rm.group("lo_num")
        lo_u = rm.group("lo_unit") or ""
        dash = rm.group("dash")
        hi_raw = rm.group("hi_num")
        sep = rm.group("sep") or ""

        lo_clean = lo_raw.replace(",", "")
        hi_clean = hi_raw.replace(",", "")
        lo_val = float(f"{lo_sign}{lo_clean}")
        hi_val = float(hi_clean)

        # Avoid matching arithmetic subtraction formulas like `毛利 = 100 - 80亿元`
        before_clause_local = _LOCAL_SEP_RE.split(scan_text[max(0, m_start - 20) : m_start])[-1]
        if "=" in before_clause_local and "-" in dash and lo_val > hi_val:
            continue

        lo_mult = {"万": 1e4, "亿": 1e8, "千": 1e3}.get(lo_u, mult)
        lo_dec = len(lo_clean.split(".")[1]) if "." in lo_clean else 0
        hi_dec = len(hi_clean.split(".")[1]) if "." in hi_clean else 0
        lo_surf = f"{lo_sign}{lo_raw}{lo_u}" if lo_u else f"{lo_sign}{lo_raw}{sep}{unit}"
        _, _, short_tier, full_tier = classify_magnitude_tier(
            family, max(abs(lo_val * lo_mult), abs(hi_val * mult))
        )

        claimed_fin_ranges.append((s, e))
        fin_candidates.append(
            _FinCandidate(
                start=s,
                end=e,
                sign="",
                raw_num=hi_raw,
                sep=sep,
                unit=unit,
                family=family,
                mult=mult,
                use_commas="," in hi_raw,
                orig_decimals=hi_dec,
                orig_val=hi_val,
                raw_surface=text[s:e],
                short_tier=short_tier,
                full_tier=full_tier,
                role=_classify_anchor_role(scan_text, m_start, m_end),
                subject=_extract_local_subject(scan_text, m_start),
                scan_start=m_start,
                scan_end=m_end,
                from_external_cue=_has_local_external_cue(scan_text, m_start),
                range_lo_val=lo_val,
                range_lo_decimals=lo_dec,
                range_lo_commas="," in lo_raw,
                range_lo_unit=lo_u,
                range_lo_mult=lo_mult,
                range_lo_surface=lo_surf,
                range_dash=dash,
            )
        )


def _extract_prefix_candidates(
    text: str,
    scan_text: str,
    idx_map: list[int] | None,
    accepted_ranges: list[tuple[int, int]],
    claimed_fin_ranges: list[tuple[int, int]],
    fin_candidates: list[_FinCandidate],
) -> None:
    """Pass 2b: Prefix-symbol multi-currency (`$12M`, `$1.5B`, `$0.115/W`, `¥8000万`, `€5M`, `HK$50M`)."""
    orig_len = len(text)
    for pm in SCALER_PREFIX_FIN_RE.finditer(scan_text):
        m_end = pm.end()
        sign, m_start = _strip_range_hyphen(
            scan_text, pm.start(), pm.group("sign") or "", pm.start("sym")
        )
        s, e = _map_span(m_start, m_end, idx_map, orig_len)
        if _overlaps_any(s, e, accepted_ranges, claimed_fin_ranges):
            continue

        sym = pm.group("sym")
        suf = pm.group("suf") or ""
        suf_l = suf.lower()
        if suf_l not in _PREFIX_SUF_MULT:
            continue
        fam_std, fam_w = _PREFIX_SYM_FAMILIES.get(sym.upper(), ("USD", "USD_PER_W"))
        family = fam_w if suf_l == "/w" else fam_std
        mult = _PREFIX_SUF_MULT[suf_l]

        raw_num = pm.group("num")
        clean_num = raw_num.replace(",", "")
        orig_decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
        orig_val = float(f"{sign}{clean_num}")

        claimed_fin_ranges.append((s, e))
        fin_candidates.append(
            _build_standard_candidate(
                text=text,
                scan_text=scan_text,
                s=s,
                e=e,
                m_start=m_start,
                m_end=m_end,
                sign=sign,
                raw_num=raw_num,
                sep=pm.group("sep") or "",
                unit=suf,
                family=family,
                mult=mult,
                orig_val=orig_val,
                orig_decimals=orig_decimals,
                use_commas="," in raw_num,
                prefix_sym=sym,
                suffix_sep=pm.group("suf_sep") or "",
            )
        )


def _extract_standard_candidates(
    text: str,
    scan_text: str,
    idx_map: list[int] | None,
    accepted_ranges: list[tuple[int, int]],
    claimed_fin_ranges: list[tuple[int, int]],
    fin_candidates: list[_FinCandidate],
) -> None:
    """Pass 2c: Standard suffix-unit financial numbers (`元/w`, `分/W`, `usd/w`, `万欧元`, `港币`, etc.)."""
    orig_len = len(text)
    for m in SCALER_FINANCE_NUM_RE.finditer(scan_text):
        m_end = m.end()
        sign, m_start = _strip_range_hyphen(
            scan_text, m.start(), m.group("sign") or "", m.start("num")
        )
        s, e = _map_span(m_start, m_end, idx_map, orig_len)
        if _overlaps_any(s, e, accepted_ranges, claimed_fin_ranges):
            continue
        if DATE_OR_VERSION_PREFIX_RE.search(scan_text[max(0, m_start - 6) : m_start]):
            continue

        unit = m.group("unit")
        spec = lookup_unit_spec(unit)
        if spec is None:
            continue
        family, mult = spec

        raw_num = m.group("num")
        clean_num = raw_num.replace(",", "")
        orig_decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
        orig_val = float(f"{sign}{clean_num}")

        claimed_fin_ranges.append((s, e))
        fin_candidates.append(
            _build_standard_candidate(
                text=text,
                scan_text=scan_text,
                s=s,
                e=e,
                m_start=m_start,
                m_end=m_end,
                sign=sign,
                raw_num=raw_num,
                sep=m.group("sep") or "",
                unit=unit,
                family=family,
                mult=mult,
                orig_val=orig_val,
                orig_decimals=orig_decimals,
                use_commas="," in raw_num,
            )
        )


def _extract_shorthand_candidates(
    text: str,
    scan_text: str,
    idx_map: list[int] | None,
    l1_out: L1ScanOutput,
    accepted_ranges: list[tuple[int, int]],
    claimed_fin_ranges: list[tuple[int, int]],
    fin_candidates: list[_FinCandidate],
) -> None:
    """Pass 2d: Shorthand financial numbers (`亏损4.5亿`, `返利500万` — strictly financial-context gated)."""
    orig_len = len(text)
    for sm in SCALER_SHORTHAND_FIN_RE.finditer(scan_text):
        m_end = sm.end()
        sign, m_start = _strip_range_hyphen(
            scan_text, sm.start(), sm.group("sign") or "", sm.start("num")
        )
        s, e = _map_span(m_start, m_end, idx_map, orig_len)
        if _overlaps_any(s, e, accepted_ranges, claimed_fin_ranges):
            continue
        if DATE_OR_VERSION_PREFIX_RE.search(scan_text[max(0, m_start - 6) : m_start]):
            continue
        if not _has_shorthand_fin_context(scan_text, m_start, m_end, l1_out):
            continue

        unit = sm.group("unit")
        family, mult = SHORTHAND_UNIT_SPECS[unit]
        raw_num = sm.group("num")
        clean_num = raw_num.replace(",", "")
        orig_decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
        orig_val = float(f"{sign}{clean_num}")

        claimed_fin_ranges.append((s, e))
        fin_candidates.append(
            _build_standard_candidate(
                text=text,
                scan_text=scan_text,
                s=s,
                e=e,
                m_start=m_start,
                m_end=m_end,
                sign=sign,
                raw_num=raw_num,
                sep=sm.group("sep") or "",
                unit=unit,
                family=family,
                mult=mult,
                orig_val=orig_val,
                orig_decimals=orig_decimals,
                use_commas="," in raw_num,
            )
        )


def _extract_cn_numeral_candidates(
    text: str,
    scan_text: str,
    idx_map: list[int] | None,
    l1_out: L1ScanOutput,
    accepted_ranges: list[tuple[int, int]],
    claimed_fin_ranges: list[tuple[int, int]],
    fin_candidates: list[_FinCandidate],
) -> None:
    """Pass 2e: Chinese numerals (`一点二亿元`, `三千万`, `负三点二亿元`, `零点六八元/W`)."""
    orig_len = len(text)
    for cm in _CN_NUM_UNIT_RE.finditer(scan_text):
        m_start = cm.start()
        m_end = cm.end()
        s, e = _map_span(m_start, m_end, idx_map, orig_len)
        if _overlaps_any(s, e, accepted_ranges, claimed_fin_ranges):
            continue

        cn_str = cm.group("cn")
        unit = cm.group("unit")
        if unit in SHORTHAND_UNIT_SPECS:
            if len(cn_str) < 2 and cn_str not in _CN_SINGLE_DIGITS:
                continue
            if not _has_shorthand_fin_context(scan_text, m_start, m_end, l1_out):
                continue
            if cn_str in {"千", "一"} and unit == "万":
                continue

        parsed = _parse_cn_numeral(cn_str)
        if parsed is None:
            continue
        mag_val, orig_decimals = parsed
        if mag_val == 0.0:
            continue
        sign = "-" if cm.group("sign") else ""
        orig_val = -mag_val if sign == "-" else mag_val

        spec = lookup_unit_spec(unit)
        if spec is None:
            continue
        family, mult = spec

        claimed_fin_ranges.append((s, e))
        fin_candidates.append(
            _build_standard_candidate(
                text=text,
                scan_text=scan_text,
                s=s,
                e=e,
                m_start=m_start,
                m_end=m_end,
                sign=sign,
                raw_num=f"{mag_val:g}",
                sep="",
                unit=unit,
                family=family,
                mult=mult,
                orig_val=orig_val,
                orig_decimals=orig_decimals,
                use_commas=False,
            )
        )


def harvest_financial_candidates(
    text: str,
    scan_text: str,
    idx_map: list[int] | None,
    l1_out: L1ScanOutput,
    accepted_ranges: list[tuple[int, int]],
) -> list[_FinCandidate]:
    """Harvest non-overlapping financial candidates across all 5 syntactic forms in priority order."""
    fin_candidates: list[_FinCandidate] = []
    claimed_fin_ranges: list[tuple[int, int]] = []

    _extract_range_candidates(text, scan_text, idx_map, accepted_ranges, claimed_fin_ranges, fin_candidates)
    _extract_prefix_candidates(text, scan_text, idx_map, accepted_ranges, claimed_fin_ranges, fin_candidates)
    _extract_standard_candidates(text, scan_text, idx_map, accepted_ranges, claimed_fin_ranges, fin_candidates)
    _extract_shorthand_candidates(
        text, scan_text, idx_map, l1_out, accepted_ranges, claimed_fin_ranges, fin_candidates
    )
    _extract_cn_numeral_candidates(
        text, scan_text, idx_map, l1_out, accepted_ranges, claimed_fin_ranges, fin_candidates
    )

    fin_candidates.sort(key=lambda c: c.start)
    return fin_candidates
