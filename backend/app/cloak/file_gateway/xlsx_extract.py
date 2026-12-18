"""Excel (.xlsx) header & row-wise P&L detection, safe formula literal scaling, and OOXML extraction."""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any

import defusedxml.ElementTree as ET

from app.cloak.file_gateway.common import (
    HEADER_SCAN_MAX_ROWS,
    MAX_VAULT_SHEET_ANCHORS,
    MAX_ZIP_UNCOMPRESSED_BYTES,
    _COL_REF_RE,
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
    _infer_banner_unit,
    _infer_header_unit,
    _is_immune_header,
)
from app.cloak.file_gateway.ooxml_common import (
    _extract_app_props,
    _extract_core_props,
    _extract_custom_props,
    _extract_drawing_or_chart_texts,
    _extract_rels_external_targets,
    _safe_zip_read,
    _scan_ooxml_package_meta,
    _validate_zip_archive,
)
from app.cloak.scaler import UNIT_SPECS, ConformalScaler, lookup_unit_spec
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


# Excel functions whose numeric arguments are structural indices, dates, flags, or rounding digits (NEVER scale!)
_NON_SCALABLE_EXCEL_FUNCS: frozenset[str] = frozenset(
    {
        "VLOOKUP", "HLOOKUP", "XLOOKUP", "LOOKUP", "INDEX", "MATCH", "OFFSET", "INDIRECT", "CHOOSE",
        "DATE", "TIME", "DATEVALUE", "TIMEVALUE", "YEAR", "MONTH", "DAY", "EDATE", "EOMONTH", "DATEDIF",
        "WEEKDAY", "WEEKNUM", "NETWORKDAYS", "WORKDAY",
        "ROUND", "ROUNDUP", "ROUNDDOWN", "MROUND", "FIXED", "TRUNC", "CEILING", "FLOOR", "INT", "MOD",
        "IF", "IFS", "IFERROR", "IFNA", "SWITCH", "AND", "OR", "NOT",
        "LEFT", "RIGHT", "MID", "FIND", "SEARCH", "LEN", "REPT", "REPLACE", "SUBSTITUTE",
        "LARGE", "SMALL", "RANK", "PERCENTILE", "QUARTILE", "POWER", "LOG", "LOG10", "SQRT", "EXP",
        "NPER", "RATE", "ROW", "COLUMN", "ROWS", "COLUMNS", "ADDRESS", "AREAS",
    }
)
_CELL_RATIO_EXPR_RE = re.compile(
    r"(?:\$?[A-Z]{1,3}\$?\d+|\))\s*/\s*(?:\$?[A-Z]{1,3}\$?\d+|\()",
    re.IGNORECASE,
)
_DIMLESS_FORMULA_CONSTS = {1.0, 2.0, 4.0, 10.0, 12.0, 100.0, 1000.0, 10000.0, 365.0}


def _detect_header_row_xlsx(
    rows_data: list[tuple[int, list[tuple[str, str]]]]
) -> tuple[int | None, dict[str, str], set[str]]:
    """Detect the true spreadsheet header row across Rows 1..30 (also tracking immune %/rate/ID columns)."""
    best_score: tuple[int, int, int, int] | None = None
    best_row: int | None = None
    best_units: dict[str, str] = {}
    best_immune: set[str] = set()

    for r_num, cells in rows_data:
        if not (1 <= r_num <= HEADER_SCAN_MAX_ROWS):
            continue
        non_empty = [(col, txt) for col, txt in cells if txt.strip()]
        if not non_empty:
            continue
        cand_units: dict[str, str] = {}
        cand_immune: set[str] = set()
        explicit_cnt = 0
        for col, txt in non_empty:
            if not col or _PURE_NUMBER_RE.match(txt):
                continue
            if _is_immune_header(txt):
                cand_immune.add(col)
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
            best_immune = cand_immune

    return best_row, best_units, best_immune


def _detect_row_wise_pnl_xlsx(
    parsed_rows: list[tuple[int, list[tuple[str, str, str | None]]]],
    col_units: dict[str, str],
) -> tuple[dict[int, str], str, set[str]]:
    """Detect row-wise corporate P&L sheets (e.g. Column A = `营业收入`/`净利润`/`成本`/`现金流`,
    Row 1 = `2024年`/`2025年`/`Q1`/`Q2`). Returns `(row_units, label_col, extra_immune_cols)`."""
    if len(col_units) >= 2:
        # Clearly a standard column-wise financial sheet
        return {}, "", set()

    # Check banner unit across first 5 rows (e.g. `单位：亿元` or `指标(亿元)`)
    banner_unit: str | None = None
    extra_immune_cols: set[str] = set()
    for r_num, row_cells in parsed_rows[:5]:
        for col_let, val_str, _ in row_cells:
            if not val_str:
                continue
            if banner_unit is None:
                bu = _infer_banner_unit(val_str)
                if bu:
                    banner_unit = bu
            if r_num <= 2 and _is_immune_header(val_str):
                extra_immune_cols.add(col_let)

    # Try Column A (or B if Col A is empty/numbering) as metric label column
    best_label_col = ""
    best_row_units: dict[int, str] = {}
    for cand_col in ("A", "B"):
        row_u: dict[int, str] = {}
        for r_num, row_cells in parsed_rows:
            cell_map = {c: v for c, v, _ in row_cells}
            label = cell_map.get(cand_col, "").strip()
            if not label or _PURE_NUMBER_RE.match(label) or _is_immune_header(label):
                continue
            # Require at least one pure numeric value in columns to the right of cand_col
            has_num_right = any(
                _col_letter_to_index(c) > _col_letter_to_index(cand_col) and _PURE_NUMBER_RE.match(v)
                for c, v, _ in row_cells
            )
            if not has_num_right:
                continue
            inferred = _infer_header_unit(label)
            if inferred is not None:
                if _has_explicit_unit(label):
                    row_u[r_num] = inferred
                else:
                    row_u[r_num] = banner_unit or inferred
        if len(row_u) > len(best_row_units):
            best_row_units = row_u
            best_label_col = cand_col

    return best_row_units, best_label_col, extra_immune_cols


def _enclosing_excel_funcs(masked: str, pos: int) -> set[str]:
    """Return all Excel function names whose argument parentheses currently enclose `pos`."""
    stack: list[str] = []
    i = 0
    while i < pos:
        ch = masked[i]
        if ch == "(":
            # Look backward for function identifier immediately preceding '('
            j = i - 1
            while j >= 0 and masked[j].isspace():
                j -= 1
            k = j
            while k >= 0 and (masked[k].isalnum() or masked[k] in "._"):
                k -= 1
            fname = masked[k + 1 : j + 1].upper()
            stack.append(fname)
        elif ch == ")":
            if stack:
                stack.pop()
        i += 1
    return {fn for fn in stack if fn}


def _extract_formula_numeric_literals(formula: str) -> list[tuple[int, int, str]]:
    """Find hardcoded additive/standalone financial numeric literals in an Excel formula.

    NEVER scales:
    - Arguments inside structural/date/logic/rounding functions (`VLOOKUP`, `HLOOKUP`, `INDEX`, `MATCH`,
      `OFFSET`, `DATE`, `TIME`, `ROUND`, `IF`, `MOD`, etc.)
    - Dimensionless ratio constants (`=1-C2/B2`, `=100*(B2-C2)/B2`, `=C2/B2-1`)
    - Multiplicative/exponential scalars (`*`, `/`, `^`)
    """
    masked_chars = list(formula)
    for sm in _EXCEL_FORMULA_STR_RE.finditer(formula):
        for pos in range(sm.start(), sm.end()):
            masked_chars[pos] = " "
    masked = "".join(masked_chars)

    has_cell_ratio = bool(_CELL_RATIO_EXPR_RE.search(masked))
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

        # 1. Never scale inside non-scalable Excel functions (VLOOKUP/INDEX/MATCH/OFFSET/DATE/ROUND/IF/MOD...)
        enclosing = _enclosing_excel_funcs(masked, s)
        if enclosing & _NON_SCALABLE_EXCEL_FUNCS:
            continue

        before = masked[:s].rstrip()
        after = masked[e:].lstrip()

        # 2. Never scale right after *, /, ^
        if before.endswith(("*", "/", "^")):
            continue

        # 3. Never scale dimensionless multiplier/factor right before *, /, ^ (e.g., `=100*(B2-C2)/B2`, `=12*B2`)
        if after.startswith(("*", "/", "^")) and abs(val) in _DIMLESS_FORMULA_CONSTS:
            continue

        # 4. Never scale dimensionless ratio constants `1` or `100` in cell-ratio formulas (`=1-C2/B2`, `=100*(...)`)
        if has_cell_ratio and abs(val) in {1.0, 100.0}:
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
    """Inspect and cloak quoted string literals and safe hardcoded financial numeric literals in an Excel formula."""
    mappings: list[CloakMappingItem] = []
    changed = False
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    def _rep_str(m: re.Match[str]) -> str:
        nonlocal changed
        raw_inner = m.group(1).replace('""', '"')
        if not raw_inner.strip():
            return m.group(0)
        s_l1 = _fast_l1_oss_scan(raw_inner, decision_engine, policy, scan_cache)
        cr = scaler.cloak_text(
            raw_inner,
            s_l1,
            vault,
            numeric_profile=cell_prof,
            append_delegation_brief=False,
            policy=policy,
            cross_session_budget_limit=0,
        )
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
            family, mult = lookup_unit_spec(unit) or UNIT_SPECS.get(unit, ("CNY", 1.0))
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


_XLSX_SINGLE_PART_RULES: tuple[tuple[str, str, str | None], ...] = (
    ("shared_strings_part", "xl/sharedstrings.xml", "spreadsheetml.sharedstrings+xml"),
    ("workbook_part", "xl/workbook.xml", "spreadsheetml.sheet.main+xml"),
    ("workbook_rels_part", "xl/_rels/workbook.xml.rels", None),
    ("calc_chain_part", "xl/calcchain.xml", "spreadsheetml.calcchain+xml"),
)
_XLSX_LIST_PART_RULES: tuple[tuple[str, str, bool, str], ...] = (
    ("worksheet_parts", "xl/worksheets/", True, "spreadsheetml.worksheet+xml"),
    ("comment_parts", "xl/comments", False, "spreadsheetml.comments+xml"),
    ("threaded_comment_parts", "xl/threadedcomments/", False, "spreadsheetml.threadedcomments+xml"),
    ("person_parts", "xl/persons/", False, "spreadsheetml.person+xml"),
    ("drawing_parts", "xl/drawings/", True, "drawing+xml"),
    ("chart_parts", "xl/charts/", True, "drawingml.chart+xml"),
    ("pivot_def_parts", "xl/pivotcache/pivotcachedefinition", False, "spreadsheetml.pivotcachedefinition+xml"),
    ("pivot_rec_parts", "xl/pivotcache/pivotcacherecords", False, "spreadsheetml.pivotcacherecords+xml"),
)


def _resolve_xlsx_cell_unit(
    r_num: int,
    col_let: str,
    hdr_row: int | None,
    col_units: dict[str, str],
    row_units: dict[int, str],
    immune_cols: set[str],
    label_col_idx: int,
) -> str | None:
    """Resolve the active financial unit for an XLSX cell across column-wise and row-wise P&L layouts."""
    if col_let in immune_cols:
        return None
    if hdr_row is not None and r_num > hdr_row and col_let in col_units:
        return col_units[col_let]
    if r_num in row_units and _col_letter_to_index(col_let) > label_col_idx:
        return row_units[r_num]
    return None


def _record_xlsx_family_value(
    all_family_values: list[tuple[str, float]],
    unit: str,
    num_str: str,
) -> None:
    fam, mult = lookup_unit_spec(unit) or UNIT_SPECS.get(unit, ("CNY", 1.0))
    try:
        all_family_values.append((fam, abs(float(num_str.replace(",", ""))) * mult))
    except ValueError:
        pass


def _match_xlsx_part(norm: str, ct: str) -> tuple[str, bool] | None:
    for attr_name, exact_path, ct_sub in _XLSX_SINGLE_PART_RULES:
        if norm == exact_path or (ct_sub is not None and ct_sub in ct):
            return attr_name, False
    for attr_name, prefix, exclude_rels, ct_sub in _XLSX_LIST_PART_RULES:
        path_match = norm.startswith(prefix) and norm.endswith(".xml") and (not exclude_rels or "/_rels/" not in norm)
        if path_match or ct_sub in ct:
            return attr_name, True
    return None


def _classify_xlsx_parts(meta: _OoxmlPackageMeta, info: _XlsxInfo) -> None:
    """Populate `_XlsxInfo` part inventories from case-normalized OOXML package metadata."""
    info.content_types_part = meta.content_types_part
    info.core_props_part = meta.core_props_part
    info.custom_props_part = meta.custom_props_part
    info.app_props_part = meta.app_props_part
    info.rels_parts = list(meta.rels_parts)
    info.embedding_parts = list(meta.embedding_parts)
    info.media_parts = list(meta.media_parts)

    list_buckets: dict[str, list[str]] = {
        "worksheet_parts": info.worksheet_parts,
        "comment_parts": info.comment_parts,
        "threaded_comment_parts": info.threaded_comment_parts,
        "person_parts": info.person_parts,
        "drawing_parts": info.drawing_parts,
        "chart_parts": info.chart_parts,
        "pivot_def_parts": info.pivot_def_parts,
        "pivot_rec_parts": info.pivot_rec_parts,
    }
    for norm, actual in sorted(meta.norm_to_actual.items()):
        matched = _match_xlsx_part(norm, meta.content_types.get(norm, ""))
        if matched is None:
            continue
        attr_name, is_list = matched
        if is_list:
            list_buckets[attr_name].append(actual)
        else:
            setattr(info, attr_name, actual)


def _extract_xlsx_shared_strings_and_workbook(
    zf: zipfile.ZipFile,
    info: _XlsxInfo,
    budget: list[int],
) -> None:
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


def _extract_xlsx_comments_and_persons(
    zf: zipfile.ZipFile,
    info: _XlsxInfo,
    budget: list[int],
) -> None:
    for cname in info.comment_parts:
        c_root = ET.fromstring(_safe_zip_read(zf, cname, budget))
        for el in c_root.iter():
            if el.tag.endswith("}comment"):
                txt = "".join(t.text for t in el.iter() if t.tag.endswith("}t") and t.text)
                if txt.strip():
                    info.inspect_segs.append(txt)

    for tcname in info.threaded_comment_parts:
        tc_root = ET.fromstring(_safe_zip_read(zf, tcname, budget))
        for el in tc_root.iter():
            if el.tag.rsplit("}", 1)[-1] == "text" and el.text and el.text.strip():
                info.inspect_segs.append(el.text.strip())

    for pname in info.person_parts:
        p_root = ET.fromstring(_safe_zip_read(zf, pname, budget))
        for el in p_root.iter():
            if el.tag.rsplit("}", 1)[-1] != "person":
                continue
            for attr in ("displayName", "userId"):
                val = el.attrib.get(attr, "").strip()
                if val:
                    info.inspect_segs.append(val)


def _extract_xlsx_props_and_visuals(
    zf: zipfile.ZipFile,
    info: _XlsxInfo,
    budget: list[int],
) -> None:
    for part_name, extractor in (
        (info.core_props_part, _extract_core_props),
        (info.custom_props_part, _extract_custom_props),
        (info.app_props_part, _extract_app_props),
    ):
        if part_name is not None:
            info.inspect_segs.extend(extractor(ET.fromstring(_safe_zip_read(zf, part_name, budget))))

    for visual_part in (*info.drawing_parts, *info.chart_parts):
        info.inspect_segs.extend(
            _extract_drawing_or_chart_texts(ET.fromstring(_safe_zip_read(zf, visual_part, budget)))
        )


def _extract_xlsx_pivot_caches(
    zf: zipfile.ZipFile,
    info: _XlsxInfo,
    budget: list[int],
) -> None:
    for pdp in info.pivot_def_parts:
        p_root = ET.fromstring(_safe_zip_read(zf, pdp, budget))
        for el in p_root.iter():
            if el.tag.rsplit("}", 1)[-1] != "cacheField":
                continue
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
                    _record_xlsx_family_value(info.all_family_values, f_unit, sv)

    for prp in info.pivot_rec_parts:
        pr_root = ET.fromstring(_safe_zip_read(zf, prp, budget))
        for el in pr_root.iter():
            if el.tag.rsplit("}", 1)[-1] == "s":
                sv = el.attrib.get("v", "").strip()
                if sv:
                    info.inspect_segs.append(sv)


def _parse_xlsx_cell(
    c_el: Any,
    last_col_idx: int,
    shared_strings: list[str],
    inspect_segs: list[str],
) -> tuple[str, int, str, str | None]:
    ref = c_el.attrib.get("r", "").strip()
    m_ref = _COL_REF_RE.match(ref)
    if m_ref:
        col_let = m_ref.group(1).upper()
        next_col_idx = _col_letter_to_index(col_let)
    else:
        next_col_idx = last_col_idx + 1
        col_let = _col_index_to_letter(next_col_idx)

    ctype = c_el.attrib.get("t", "")
    f_el = next((ch for ch in c_el if ch.tag.endswith("}f")), None)
    v_el = next((ch for ch in c_el if ch.tag.endswith("}v")), None)
    f_text = f_el.text.strip() if (f_el is not None and f_el.text) else None

    val_str = ""
    if ctype == "s":
        if v_el is not None and v_el.text and v_el.text.isdigit():
            si_idx = int(v_el.text)
            if 0 <= si_idx < len(shared_strings):
                val_str = shared_strings[si_idx]
    elif ctype == "inlineStr":
        val_str = "".join(t.text for t in c_el.iter() if t.tag.endswith("}t") and t.text)
        if val_str.strip():
            inspect_segs.append(val_str)
    elif v_el is not None and v_el.text:
        val_str = v_el.text.strip()

    return col_let, next_col_idx, val_str, f_text


def _parse_xlsx_worksheet_rows(
    root: Any,
    shared_strings: list[str],
    inspect_segs: list[str],
) -> tuple[list[tuple[int, list[tuple[str, str, str | None]]]], list[tuple[int, list[tuple[str, str]]]]]:
    """Extract `<headerFooter>` text and parse every `<row>`/`<c>` (handling omitted `r` coordinates)."""
    for hf in root.iter():
        if hf.tag.rsplit("}", 1)[-1] == "headerFooter":
            for sub in hf:
                if sub.text and sub.text.strip():
                    inspect_segs.append(sub.text.strip())

    parsed_rows: list[tuple[int, list[tuple[str, str, str | None]]]] = []
    header_scan_rows: list[tuple[int, list[tuple[str, str]]]] = []
    last_row_num = 0

    for row_el in root.iter():
        if not row_el.tag.endswith("}row"):
            continue
        r_attr = row_el.attrib.get("r", "").strip()
        r_num = int(r_attr) if (r_attr.isdigit() and int(r_attr) > 0) else last_row_num + 1
        last_row_num = r_num

        row_cells: list[tuple[str, str, str | None]] = []
        hdr_cells: list[tuple[str, str]] = []
        last_col_idx = 0
        for c_el in row_el:
            if not c_el.tag.endswith("}c"):
                continue
            col_let, last_col_idx, val_str, f_text = _parse_xlsx_cell(
                c_el, last_col_idx, shared_strings, inspect_segs
            )
            row_cells.append((col_let, val_str, f_text))
            if r_num <= HEADER_SCAN_MAX_ROWS:
                hdr_cells.append((col_let, val_str))
        parsed_rows.append((r_num, row_cells))
        if r_num <= HEADER_SCAN_MAX_ROWS:
            header_scan_rows.append((r_num, hdr_cells))

    return parsed_rows, header_scan_rows


def _inspect_xlsx_formula_cell(f_text: str, f_unit: str | None, info: _XlsxInfo) -> None:
    for sm in _EXCEL_FORMULA_STR_RE.finditer(f_text):
        inner_s = sm.group(1).replace('""', '"')
        if inner_s.strip():
            info.inspect_segs.append(inner_s)
    num_lits = _extract_formula_numeric_literals(f_text)
    if num_lits and f_unit:
        lit_desc = ", ".join(f"{num_s}{f_unit}" for _, _, num_s in num_lits)
        info.inspect_segs.append(f"内部财务公式: {lit_desc}")
        for _, _, num_s in num_lits:
            _record_xlsx_family_value(info.all_family_values, f_unit, num_s)
    elif any(ord(ch) > 127 for ch in f_text):
        info.inspect_segs.append(f_text)


def _extract_xlsx_worksheet(
    zf: zipfile.ZipFile,
    name: str,
    info: _XlsxInfo,
    budget: list[int],
) -> None:
    root = ET.fromstring(_safe_zip_read(zf, name, budget))
    parsed_rows, header_scan_rows = _parse_xlsx_worksheet_rows(root, info.shared_strings, info.inspect_segs)

    hdr_row, col_units, immune_cols = _detect_header_row_xlsx(header_scan_rows)
    row_units, row_label_col, extra_immune = _detect_row_wise_pnl_xlsx(parsed_rows, col_units)
    all_immune = immune_cols | extra_immune
    if hdr_row is not None:
        info.sheet_header_rows[name] = hdr_row
    info.sheet_col_units[name] = col_units
    info.sheet_row_units[name] = row_units
    info.sheet_row_label_col[name] = row_label_col
    info.sheet_immune_cols[name] = all_immune

    default_unit = next(iter(col_units.values()), None) or next(iter(row_units.values()), None)
    label_col_idx = _col_letter_to_index(row_label_col) if row_label_col else 0

    for r_num, row_cells in parsed_rows:
        row_vals: list[str] = []
        annotated_vals: list[str] = []
        has_fin_cell_in_row = False
        for col_let, val_str, f_text in row_cells:
            if val_str:
                row_vals.append(val_str)
            cell_unit = _resolve_xlsx_cell_unit(
                r_num, col_let, hdr_row, col_units, row_units, all_immune, label_col_idx
            )
            if f_text:
                f_unit = cell_unit or col_units.get(col_let) or row_units.get(r_num) or default_unit
                _inspect_xlsx_formula_cell(f_text, f_unit, info)
            if cell_unit is not None and _PURE_NUMBER_RE.match(val_str):
                has_fin_cell_in_row = True
                annotated_vals.append(f"{val_str}{cell_unit}")
                _record_xlsx_family_value(info.all_family_values, cell_unit, val_str)
            elif val_str:
                annotated_vals.append(val_str)

        if row_vals:
            info.preview_rows.append(", ".join(row_vals))
            if has_fin_cell_in_row:
                info.inspect_segs.append(f"内部财务表格行: {', '.join(annotated_vals)}")


def _extract_xlsx_info(raw: bytes) -> tuple[_XlsxInfo, _OoxmlPackageMeta]:
    """Case-insensitive extraction of all XLSX parts including Row-Wise P&L, appProps, threadedComments,
    persons, worksheet headerFooter, drawings, charts, and pivotCache."""
    info = _XlsxInfo()
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        _validate_zip_archive(zf)
        meta = _scan_ooxml_package_meta(zf, budget)
        _classify_xlsx_parts(meta, info)
        _extract_xlsx_shared_strings_and_workbook(zf, info, budget)
        _extract_xlsx_comments_and_persons(zf, info, budget)
        _extract_xlsx_props_and_visuals(zf, info, budget)
        _extract_xlsx_pivot_caches(zf, info, budget)

        for rp in info.rels_parts:
            r_root = ET.fromstring(_safe_zip_read(zf, rp, budget))
            info.inspect_segs.extend(_extract_rels_external_targets(r_root))

        for name in info.worksheet_parts:
            _extract_xlsx_worksheet(zf, name, info, budget)

    return info, meta
