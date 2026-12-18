"""Financial candidate extraction & non-overlapping span harvesting for ConformalScaler."""

from __future__ import annotations

import re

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

# Financial breakdown unit-inheritance patterns (Pass 2f)
_BREAKDOWN_CUE_RE = re.compile(
    r"(?:其中|包括|包含|明细(?:如下|为|包括)?|构成(?:如下|为)?|拆分为|拆分如下|拆解为|"
    r"分别为|分为|细项(?:如下|为)?|分项(?:如下|为)?|具体为|具体包括|"
    r"(?i:\b(?:including|comprising|consisting\s+of|broken\s+down\s+into|breakdown)\b))"
    r"[：:\s]*"
)
_BREAKDOWN_SENT_END_RE = re.compile(r"[。！？\n;；]")
_BREAKDOWN_CLOSE_PAREN_RE = re.compile(r"[）)]")
_BREAKDOWN_TOPIC_BREAK_RE = re.compile(
    r"(?:[。！？\n;；]|(?:^|[，,])\s*(?:目标|预计|另有|相比|较|同比|环比|对应|请|需要|用于|若|如果|假设|建议|总结))"
)
_BREAKDOWN_ITEM_RE = re.compile(
    r"(?P<sep_before>^|[，,、；;（(\s]|(?:和|及|与|以及|(?i:\band\b)))"
    r"\s*"
    r"(?P<label>[\u4e00-\u9fffA-Za-z][\u4e00-\u9fffA-Za-z0-9/\-]{0,14}?(?:\s+[A-Za-z][A-Za-z0-9/\-]{0,14})?)"
    r"\s*(?:[：:=为约达]|(?i:\bis\b))?\s*"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?![A-Za-z0-9_]|\.\d)"
)
_BREAKDOWN_UNIT_OR_IMMUNE_AFTER_RE = re.compile(
    r"^\s*(?:"
    r"[%％‰/]|个百分点|百分点|倍|"
    r"亿元|万元|千元|美元|欧元|港元|港币|人民币|元|块|亿|万|"
    r"USD|CNY|RMB|EUR|GBP|HKD|million|billion|thousand|"
    r"年|月|日|天|周|小时|分钟|秒|季度|"
    r"人|名|家|户|台|套|件|个|条|项|次|片|根|座|批|轮|期|"
    r"GW|MW|kW|Wp|W\b|mm|cm|nm|μm|um|℃|°C|kg|吨|斤|克|sccm|Pa|mbar|Torr"
    r")",
    re.IGNORECASE,
)
_BREAKDOWN_NON_FIN_LABEL_RE = re.compile(
    r"(?:占比|比例|份额|权重|约占|占$|人数|员工|团队|工龄|年限|周期|天数|月数|工期|"
    r"产能|产量|功率|效率|良率|温度|厚度|尺寸|面积|重量|容量|速率|频率|"
    r"年份|季度|第|共|增长|增幅|下降|降幅|提升|同比|环比|毛利率|净利率|利润率|税率|折扣|折率|利率|"
    r"数量|台数|件数|片数|批次|编号|型号|版本|行数|列数|页数|"
    r"(?i:\b(?:ratio|share|percent|pct|rate|margin|headcount|staff|year|quarter|month|day|count|qty|version|batch)\b))"
)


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
    if fin_candidates:
        _extract_inherited_breakdown_candidates(
            text=text,
            scan_text=scan_text,
            idx_map=idx_map,
            accepted_ranges=accepted_ranges,
            claimed_fin_ranges=claimed_fin_ranges,
            fin_candidates=fin_candidates,
        )
    return fin_candidates


def _find_breakdown_body_slice(
    scan_text: str,
    anchor: _FinCandidate,
    anchor_unit: str,
    following_candidates: list[_FinCandidate],
) -> tuple[int, int, int, float] | None:
    """Locate the breakdown body slice after `anchor` and count same-family explicit siblings."""
    text_len = len(scan_text)
    cue_limit = min(text_len, anchor.scan_end + 40)
    sent_end_m = _BREAKDOWN_SENT_END_RE.search(scan_text, anchor.scan_end, cue_limit)
    if sent_end_m is not None:
        cue_limit = sent_end_m.start()
    if following_candidates and following_candidates[0].scan_start < cue_limit:
        cue_limit = following_candidates[0].scan_start
    if cue_limit <= anchor.scan_end:
        return None

    cue_m = _BREAKDOWN_CUE_RE.search(scan_text, anchor.scan_end, cue_limit)
    if cue_m is None:
        return None

    body_start = cue_m.end()
    body_end = min(text_len, body_start + 240)
    between = scan_text[anchor.scan_end : cue_m.start()]
    if ("（" in between and "）" not in between) or ("(" in between and ")" not in between):
        close_m = _BREAKDOWN_CLOSE_PAREN_RE.search(scan_text, body_start, body_end)
        if close_m is not None:
            body_end = close_m.start()

    topic_m = _BREAKDOWN_TOPIC_BREAK_RE.search(scan_text, body_start, body_end)
    if topic_m is not None:
        body_end = topic_m.start()

    same_family_siblings = 0
    same_family_sum = 0.0
    for nxt_c in following_candidates:
        if nxt_c.scan_start >= body_end:
            break
        nxt_unit = f"{nxt_c.prefix_sym}{nxt_c.unit}" if nxt_c.prefix_sym else nxt_c.unit
        if nxt_c.family == anchor.family and nxt_unit == anchor_unit:
            same_family_siblings += 1
            same_family_sum += abs(nxt_c.orig_val)
        else:
            body_end = nxt_c.scan_start
            break

    if body_end <= body_start:
        return None
    return body_start, body_end, same_family_siblings, same_family_sum


def _collect_breakdown_items(
    *,
    scan_text: str,
    idx_map: list[int] | None,
    orig_len: int,
    body_start: int,
    body_end: int,
    total_mag: float,
    accepted_ranges: list[tuple[int, int]],
    claimed_fin_ranges: list[tuple[int, int]],
) -> list[tuple[int, int, int, int, str, str, float, int, bool]]:
    """Extract plausible unitless financial breakdown items within `scan_text[body_start:body_end]`."""
    text_len = len(scan_text)
    staged: list[tuple[int, int, int, int, str, str, float, int, bool]] = []
    for bm in _BREAKDOWN_ITEM_RE.finditer(scan_text[body_start:body_end]):
        label = bm.group("label").strip()
        if not label or _BREAKDOWN_NON_FIN_LABEL_RE.search(label):
            continue
        after_end = body_start + bm.end("num")
        if _BREAKDOWN_UNIT_OR_IMMUNE_AFTER_RE.match(scan_text[after_end : min(text_len, after_end + 16)]):
            continue

        sign = bm.group("sign") or ""
        raw_num = bm.group("num")
        clean_num = raw_num.replace(",", "")
        try:
            val = float(f"{sign}{clean_num}")
        except ValueError:
            continue
        orig_decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
        if val == 0.0 or abs(val) > total_mag * 1.25:
            continue
        if orig_decimals == 0 and 1990.0 <= abs(val) <= 2099.0 and total_mag < 3000.0:
            continue

        num_scan_start = body_start + (bm.start("sign") if sign else bm.start("num"))
        num_scan_end = after_end
        s, e = _map_span(num_scan_start, num_scan_end, idx_map, orig_len)
        if _overlaps_any(s, e, accepted_ranges, claimed_fin_ranges):
            continue
        staged.append(
            (s, e, num_scan_start, num_scan_end, sign, raw_num, val, orig_decimals, "," in raw_num)
        )
    return staged


def _extract_inherited_breakdown_candidates(
    *,
    text: str,
    scan_text: str,
    idx_map: list[int] | None,
    accepted_ranges: list[tuple[int, int]],
    claimed_fin_ranges: list[tuple[int, int]],
    fin_candidates: list[_FinCandidate],
) -> None:
    """Pass 2f: inherit unit/family from a preceding total anchor to unitless breakdown items."""
    existing = list(fin_candidates)
    orig_len = len(text)
    added = False

    for idx, anchor in enumerate(existing):
        if anchor.range_lo_val is not None or anchor.inherited_unit:
            continue
        total_mag = abs(anchor.orig_val)
        anchor_unit = f"{anchor.prefix_sym}{anchor.unit}" if anchor.prefix_sym else anchor.unit
        if total_mag <= 1e-12 or not anchor_unit:
            continue

        located = _find_breakdown_body_slice(scan_text, anchor, anchor_unit, existing[idx + 1 :])
        if located is None:
            continue
        body_start, body_end, same_family_siblings, same_family_sum = located
        staged = _collect_breakdown_items(
            scan_text=scan_text,
            idx_map=idx_map,
            orig_len=orig_len,
            body_start=body_start,
            body_end=body_end,
            total_mag=total_mag,
            accepted_ranges=accepted_ranges,
            claimed_fin_ranges=claimed_fin_ranges,
        )
        if not staged or (len(staged) + same_family_siblings) < 2:
            continue
        if (sum(abs(it[6]) for it in staged) + same_family_sum) > total_mag * 1.65:
            continue

        for s, e, num_s, num_e, sign, raw_num, val, orig_dec, use_commas in staged:
            if _overlaps_any(s, e, accepted_ranges, claimed_fin_ranges):
                continue
            claimed_fin_ranges.append((s, e))
            _, _, short_tier, full_tier = classify_magnitude_tier(anchor.family, abs(val * anchor.mult))
            fin_candidates.append(
                _FinCandidate(
                    start=s,
                    end=e,
                    sign=sign,
                    raw_num=raw_num,
                    sep="",
                    unit="",
                    family=anchor.family,
                    mult=anchor.mult,
                    use_commas=use_commas,
                    orig_decimals=orig_dec,
                    orig_val=val,
                    raw_surface=text[s:e],
                    short_tier=short_tier,
                    full_tier=full_tier,
                    role=anchor.role,
                    subject=anchor.subject,
                    scan_start=num_s,
                    scan_end=num_e,
                    from_external_cue=anchor.from_external_cue,
                    inherited_unit=anchor_unit,
                )
            )
            added = True

    if added:
        fin_candidates.sort(key=lambda c: c.start)
