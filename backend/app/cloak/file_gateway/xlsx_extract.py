"""Excel (.xlsx) header detection, formula literal scaling, and OOXML segment extraction."""

from __future__ import annotations

import io
import re
import zipfile

import defusedxml.ElementTree as ET

from app.cloak.file_gateway.common import (
    MAX_VAULT_SHEET_ANCHORS,
    MAX_ZIP_UNCOMPRESSED_BYTES,
    _COL_REF_RE,
    _CORE_PROP_TAGS,
    _EXCEL_FORMULA_NUM_RE,
    _EXCEL_FORMULA_STR_RE,
    _OoxmlPackageMeta,
    _PURE_NUMBER_RE,
    _XlsxInfo,
    _col_index_to_letter,
    _col_letter_to_index,
    _fast_l1_oss_scan,
    _format_like,
    _has_explicit_unit,
    _infer_header_unit,
)
from app.cloak.file_gateway.ooxml_common import (
    _extract_custom_props,
    _extract_drawing_or_chart_texts,
    _extract_rels_external_targets,
    _safe_zip_read,
    _scan_ooxml_package_meta,
    _validate_zip_archive,
)
from app.cloak.scaler import UNIT_SPECS, ConformalScaler
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


# ---------------------------------------------------------------------------

def _detect_header_row_xlsx(rows_data: list[tuple[int, list[tuple[str, str]]]]) -> tuple[int | None, dict[str, str]]:
    """Detect the true spreadsheet header row across Rows 1-10 (handles Row-1 title + Row-2 headers)."""
    best_score: tuple[int, int, int, int] | None = None
    best_row: int | None = None
    best_units: dict[str, str] = {}

    for r_num, cells in rows_data:
        if not (1 <= r_num <= 10):
            continue
        non_empty = [(col, txt) for col, txt in cells if txt.strip()]
        if not non_empty:
            continue
        cand_units: dict[str, str] = {}
        explicit_cnt = 0
        for col, txt in non_empty:
            if not col or _PURE_NUMBER_RE.match(txt):
                continue
            u = _infer_header_unit(txt)
            if u:
                cand_units[col] = u
                if _has_explicit_unit(txt):
                    explicit_cnt += 1
        if not cand_units:
            continue
        score = (len(cand_units), 1 if len(non_empty) >= 2 else 0, explicit_cnt, -r_num)
        if best_score is None or score > best_score:
            best_score = score
            best_row = r_num
            best_units = cand_units

    return best_row, best_units


def _extract_formula_numeric_literals(formula: str) -> list[tuple[int, int, str]]:
    """Find hardcoded additive/standalone numeric literals in an Excel formula."""
    masked_chars = list(formula)
    for sm in _EXCEL_FORMULA_STR_RE.finditer(formula):
        for pos in range(sm.start(), sm.end()):
            masked_chars[pos] = " "
    masked = "".join(masked_chars)

    hits: list[tuple[int, int, str]] = []
    for m in _EXCEL_FORMULA_NUM_RE.finditer(masked):
        s, e = m.start(1), m.end(1)
        num_str = m.group(1)
        try:
            val = float(num_str)
        except ValueError:
            continue
        if val == 0.0:
            continue
        before = masked[:s].rstrip()
        if before.endswith(("*", "/", "^")):
            continue
        if before.endswith(",") and re.search(
            r"\b(?:ROUND|ROUNDUP|ROUNDDOWN|MROUND|FIXED|TRUNC|LEFT|RIGHT|MID|LARGE|SMALL)\s*\([^()]*,\s*$",
            masked[:s],
            re.IGNORECASE,
        ):
            continue
        hits.append((s, e, num_str))
    return hits


def _cloak_excel_formula(
    formula: str,
    col_unit: str | None,
    sheet_default_unit: str | None,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    tier_label: str,
    scan_cache: dict[str, L1ScanOutput],
) -> tuple[str, list[CloakMappingItem], bool]:
    """Inspect and cloak BOTH quoted string literals AND hardcoded financial numeric literals in an Excel <f> formula."""
    mappings: list[CloakMappingItem] = []
    changed = False
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    def _rep_str(m: re.Match[str]) -> str:
        nonlocal changed
        raw_inner = m.group(1).replace('""', '"')
        if not raw_inner.strip():
            return m.group(0)
        s_l1 = _fast_l1_oss_scan(raw_inner, decision_engine, policy, scan_cache)
        cr = scaler.cloak_text(raw_inner, s_l1, vault, numeric_profile=cell_prof)
        if cr.cloaked_text != raw_inner:
            changed = True
            mappings.extend(cr.mappings)
            escaped = cr.cloaked_text.replace('"', '""')
            return f'"{escaped}"'
        return m.group(0)

    out_formula = _EXCEL_FORMULA_STR_RE.sub(_rep_str, formula)

    unit = col_unit or sheet_default_unit
    if unit:
        num_hits = _extract_formula_numeric_literals(out_formula)
        if num_hits:
            k = vault.scale_factor
            family, mult = UNIT_SPECS.get(unit, ("CNY", 1.0))
            vault.active_families.add(family)
            parts: list[str] = []
            cursor = 0
            for s, e, num_str in num_hits:
                orig_val = float(num_str)
                scaled_val = orig_val * k
                formatted = _format_like(num_str, scaled_val).replace(",", "")
                parts.append(out_formula[cursor:s])
                parts.append(formatted)
                cursor = e
                changed = True
                orig_dec = len(num_str.split(".")[1]) if "." in num_str else 0
                if len(vault.numeric_anchors) < MAX_VAULT_SHEET_ANCHORS:
                    vault.record_numeric_anchor(
                        family=family,
                        orig_base=orig_val * mult,
                        scaled_base=scaled_val * mult,
                        orig_decimals=orig_dec,
                        orig_text=f"{num_str}{unit}",
                        orig_display=orig_val,
                        scaled_display=scaled_val,
                        unit=unit,
                    )
                mappings.append(
                    CloakMappingItem(
                        kind="numeric",
                        original=f"={num_str} ({unit})",
                        cloaked=f"={formatted} ({unit})",
                        unit=unit,
                        factor=round(k, 4),
                        category="spreadsheet_formula_literal",
                        tier_label=tier_label,
                    )
                )
            parts.append(out_formula[cursor:])
            out_formula = "".join(parts)

    return out_formula, mappings, changed


def _extract_xlsx_info(raw: bytes) -> tuple[_XlsxInfo, _OoxmlPackageMeta]:
    """Case-insensitive extraction of all XLSX parts including Sheet1.xml, omitted r attrs, drawings, charts & pivotCache."""
    info = _XlsxInfo()
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        _validate_zip_archive(zf)
        meta = _scan_ooxml_package_meta(zf, budget)
        info.content_types_part = meta.content_types_part
        info.core_props_part = meta.core_props_part
        info.custom_props_part = meta.custom_props_part
        info.rels_parts = list(meta.rels_parts)
        info.embedding_parts = list(meta.embedding_parts)
        info.media_parts = list(meta.media_parts)

        # Case-insensitive + ContentType-aware discovery of every XLSX XML part
        for norm, actual in sorted(meta.norm_to_actual.items()):
            ct = meta.content_types.get(norm, "")
            if norm == "xl/sharedstrings.xml" or "spreadsheetml.sharedstrings+xml" in ct:
                info.shared_strings_part = actual
            elif norm == "xl/workbook.xml" or "spreadsheetml.sheet.main+xml" in ct:
                info.workbook_part = actual
            elif norm == "xl/calcchain.xml" or "spreadsheetml.calcchain+xml" in ct:
                info.calc_chain_part = actual
            elif (
                (norm.startswith("xl/worksheets/") and norm.endswith(".xml") and "/_rels/" not in norm)
                or "spreadsheetml.worksheet+xml" in ct
            ):
                info.worksheet_parts.append(actual)
            elif (norm.startswith("xl/comments") and norm.endswith(".xml")) or "spreadsheetml.comments+xml" in ct:
                info.comment_parts.append(actual)
            elif (norm.startswith("xl/drawings/") and norm.endswith(".xml") and "/_rels/" not in norm) or "drawing+xml" in ct:
                info.drawing_parts.append(actual)
            elif (norm.startswith("xl/charts/") and norm.endswith(".xml") and "/_rels/" not in norm) or "drawingml.chart+xml" in ct:
                info.chart_parts.append(actual)
            elif (
                (norm.startswith("xl/pivotcache/pivotcachedefinition") and norm.endswith(".xml"))
                or "spreadsheetml.pivotcachedefinition+xml" in ct
            ):
                info.pivot_def_parts.append(actual)
            elif (
                (norm.startswith("xl/pivotcache/pivotcacherecords") and norm.endswith(".xml"))
                or "spreadsheetml.pivotcacherecords+xml" in ct
            ):
                info.pivot_rec_parts.append(actual)

        if info.shared_strings_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, info.shared_strings_part, budget))
            for si in root:
                if si.tag.endswith("}si"):
                    text = "".join(t.text for t in si.iter() if t.tag.endswith("}t") and t.text)
                    info.shared_strings.append(text)
                    if text.strip():
                        info.inspect_segs.append(text)

        if info.workbook_part is not None:
            wb_root = ET.fromstring(_safe_zip_read(zf, info.workbook_part, budget))
            for el in wb_root.iter():
                local_tag = el.tag.rsplit("}", 1)[-1]
                if local_tag == "sheet":
                    sname = el.attrib.get("name", "")
                    if sname.strip():
                        info.inspect_segs.append(sname)
                elif local_tag == "definedName" and el.text and el.text.strip():
                    info.inspect_segs.append(el.text)

        for cname in info.comment_parts:
            c_root = ET.fromstring(_safe_zip_read(zf, cname, budget))
            for el in c_root.iter():
                if el.tag.endswith("}comment"):
                    txt = "".join(t.text for t in el.iter() if t.tag.endswith("}t") and t.text)
                    if txt.strip():
                        info.inspect_segs.append(txt)

        if info.core_props_part is not None:
            core_root = ET.fromstring(_safe_zip_read(zf, info.core_props_part, budget))
            for el in core_root.iter():
                if el.tag.rsplit("}", 1)[-1] in _CORE_PROP_TAGS and el.text and el.text.strip():
                    info.inspect_segs.append(el.text)

        if info.custom_props_part is not None:
            custom_root = ET.fromstring(_safe_zip_read(zf, info.custom_props_part, budget))
            info.inspect_segs.extend(_extract_custom_props(custom_root))

        for dp in info.drawing_parts:
            d_root = ET.fromstring(_safe_zip_read(zf, dp, budget))
            info.inspect_segs.extend(_extract_drawing_or_chart_texts(d_root))

        for chp in info.chart_parts:
            ch_root = ET.fromstring(_safe_zip_read(zf, chp, budget))
            info.inspect_segs.extend(_extract_drawing_or_chart_texts(ch_root))

        for pdp in info.pivot_def_parts:
            p_root = ET.fromstring(_safe_zip_read(zf, pdp, budget))
            for el in p_root.iter():
                local = el.tag.rsplit("}", 1)[-1]
                if local == "cacheField":
                    fname = el.attrib.get("name", "").strip()
                    if fname:
                        info.inspect_segs.append(fname)
                    f_unit = _infer_header_unit(fname)
                    for sub in el.iter():
                        sloc = sub.tag.rsplit("}", 1)[-1]
                        sv = sub.attrib.get("v", "").strip()
                        if sloc == "s" and sv:
                            info.inspect_segs.append(sv)
                        elif sloc == "n" and sv and f_unit and _PURE_NUMBER_RE.match(sv):
                            info.inspect_segs.append(f"透视表缓存 {fname}: {sv}{f_unit}")
                            fam, mult = UNIT_SPECS.get(f_unit, ("CNY", 1.0))
                            try:
                                info.all_family_values.append((fam, abs(float(sv.replace(",", ""))) * mult))
                            except ValueError:
                                pass

        for prp in info.pivot_rec_parts:
            pr_root = ET.fromstring(_safe_zip_read(zf, prp, budget))
            for el in pr_root.iter():
                if el.tag.rsplit("}", 1)[-1] == "s":
                    sv = el.attrib.get("v", "").strip()
                    if sv:
                        info.inspect_segs.append(sv)

        for rp in info.rels_parts:
            r_root = ET.fromstring(_safe_zip_read(zf, rp, budget))
            info.inspect_segs.extend(_extract_rels_external_targets(r_root))

        # Inspect worksheets with omitted <row r> / <c r> auto-incrementing counters!
        for name in info.worksheet_parts:
            root = ET.fromstring(_safe_zip_read(zf, name, budget))
            parsed_rows: list[tuple[int, list[tuple[str, str, str | None]]]] = []
            header_scan_rows: list[tuple[int, list[tuple[str, str]]]] = []

            last_row_num = 0
            for row_el in root.iter():
                if not row_el.tag.endswith("}row"):
                    continue
                r_attr = row_el.attrib.get("r", "").strip()
                if r_attr.isdigit() and int(r_attr) > 0:
                    r_num = int(r_attr)
                else:
                    r_num = last_row_num + 1
                last_row_num = r_num

                row_cells: list[tuple[str, str, str | None]] = []
                hdr_cells: list[tuple[str, str]] = []
                last_col_idx = 0
                for c_el in row_el:
                    if not c_el.tag.endswith("}c"):
                        continue
                    ref = c_el.attrib.get("r", "").strip()
                    m_ref = _COL_REF_RE.match(ref)
                    if m_ref:
                        col_let = m_ref.group(1).upper()
                        last_col_idx = _col_letter_to_index(col_let)
                    else:
                        last_col_idx += 1
                        col_let = _col_index_to_letter(last_col_idx)

                    ctype = c_el.attrib.get("t", "")
                    f_el = next((ch for ch in c_el if ch.tag.endswith("}f")), None)
                    v_el = next((ch for ch in c_el if ch.tag.endswith("}v")), None)
                    f_text = f_el.text.strip() if (f_el is not None and f_el.text) else None

                    val_str = ""
                    if ctype == "s":
                        if v_el is not None and v_el.text and v_el.text.isdigit():
                            si_idx = int(v_el.text)
                            if 0 <= si_idx < len(info.shared_strings):
                                val_str = info.shared_strings[si_idx]
                    elif ctype == "inlineStr":
                        val_str = "".join(t.text for t in c_el.iter() if t.tag.endswith("}t") and t.text)
                        if val_str.strip():
                            info.inspect_segs.append(val_str)
                    elif v_el is not None and v_el.text:
                        val_str = v_el.text.strip()

                    row_cells.append((col_let, val_str, f_text))
                    if r_num <= 10:
                        hdr_cells.append((col_let, val_str))
                parsed_rows.append((r_num, row_cells))
                if r_num <= 10:
                    header_scan_rows.append((r_num, hdr_cells))

            hdr_row, col_units = _detect_header_row_xlsx(header_scan_rows)
            if hdr_row is not None:
                info.sheet_header_rows[name] = hdr_row
            info.sheet_col_units[name] = col_units
            default_unit = next(iter(col_units.values()), None)

            for r_num, row_cells in parsed_rows:
                row_vals: list[str] = []
                annotated_vals: list[str] = []
                for col_let, val_str, f_text in row_cells:
                    if val_str:
                        row_vals.append(val_str)
                    if f_text:
                        for sm in _EXCEL_FORMULA_STR_RE.finditer(f_text):
                            inner_s = sm.group(1).replace('""', '"')
                            if inner_s.strip():
                                info.inspect_segs.append(inner_s)
                        num_lits = _extract_formula_numeric_literals(f_text)
                        f_unit = col_units.get(col_let) or default_unit
                        if num_lits and f_unit:
                            lit_desc = ", ".join(f"{num_s}{f_unit}" for _, _, num_s in num_lits)
                            info.inspect_segs.append(f"内部财务公式: {lit_desc}")
                            fam, mult = UNIT_SPECS.get(f_unit, ("CNY", 1.0))
                            for _, _, num_s in num_lits:
                                try:
                                    info.all_family_values.append((fam, abs(float(num_s)) * mult))
                                except ValueError:
                                    pass
                        elif any(ord(ch) > 127 for ch in f_text):
                            info.inspect_segs.append(f_text)
                    if hdr_row is not None and r_num > hdr_row and col_let in col_units and _PURE_NUMBER_RE.match(val_str):
                        u = col_units[col_let]
                        annotated_vals.append(f"{val_str}{u}")
                        fam, mult = UNIT_SPECS.get(u, ("CNY", 1.0))
                        try:
                            info.all_family_values.append((fam, abs(float(val_str.replace(",", ""))) * mult))
                        except ValueError:
                            pass
                    elif val_str:
                        annotated_vals.append(val_str)

                if row_vals:
                    info.preview_rows.append(", ".join(row_vals))
                    if hdr_row is not None and r_num > hdr_row and col_units:
                        info.inspect_segs.append(f"内部财务表格行: {', '.join(annotated_vals)}")

    return info, meta

