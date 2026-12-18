"""Excel (.xlsx) structure-preserving cloaked workbook rebuilder (V4.0 OOXML-hygienic)."""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass, field
from typing import Any

import defusedxml.ElementTree as ET

from app.cloak.file_gateway.common import (
    MAX_ZIP_UNCOMPRESSED_BYTES,
    _COL_REF_RE,
    _EXCEL_SHEET_BAD_CHARS_RE,
    _PURE_NUMBER_RE,
    _XML_SPACE_ATTR,
    _XlsxInfo,
    _col_index_to_letter,
    _col_letter_to_index,
    _fast_l1_oss_scan,
    _infer_header_unit,
    _norm_zip_path,
    _scale_pure_numeric_cell_fast,
    _serialize_ooxml,
)
from app.cloak.file_gateway.ooxml_common import (
    _cloak_app_props,
    _cloak_core_props,
    _cloak_custom_props,
    _cloak_drawing_or_chart_xml,
    _cloak_rels_external_targets,
    _rewrite_sheet_refs,
    _safe_zip_read,
    _validate_zip_archive,
    _write_rebuilt_zip,
)
from app.cloak.file_gateway.xlsx_extract import _cloak_excel_formula, _resolve_xlsx_cell_unit
from app.cloak.scaler import ConformalScaler
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


@dataclass
class _XlsxRebuildContext:
    xlsx_info: _XlsxInfo
    vault: SessionVault
    scaler: ConformalScaler
    decision_engine: PolicyDecisionEngine
    policy: RuntimePolicy
    eff_profile: NumericCloakProfile
    cell_prof: NumericCloakProfile
    tier_label: str
    scan_cache: dict[str, L1ScanOutput]
    budget: list[int]
    processed: dict[str, bytes]
    extra_mappings: list[CloakMappingItem] = field(default_factory=list)
    renamed_sheets: dict[str, str] = field(default_factory=dict)
    drop_calc_chain: bool = False
    global_default_unit: str | None = None

    def cloak_scalar(self, text: str) -> tuple[str, list[CloakMappingItem]]:
        l1 = _fast_l1_oss_scan(text, self.decision_engine, self.policy, self.scan_cache)
        cr = self.scaler.cloak_text(
            text,
            l1,
            self.vault,
            numeric_profile=self.cell_prof,
            append_delegation_brief=False,
            policy=self.policy,
            cross_session_budget_limit=0,
        )
        return cr.cloaked_text, cr.mappings


@dataclass
class _SheetRebuildParams:
    col_units: dict[str, str]
    row_units: dict[int, str]
    immune_cols: set[str]
    label_col_idx: int
    hdr_row: int | None
    default_unit: str | None


def _resolve_global_default_unit(xlsx_info: _XlsxInfo) -> str | None:
    for cu in xlsx_info.sheet_col_units.values():
        if cu:
            return next(iter(cu.values()))
    for ru in xlsx_info.sheet_row_units.values():
        if ru:
            return next(iter(ru.values()))
    return None


def _replace_text_runs(t_nodes: list[Any], new_text: str) -> None:
    t_nodes[0].text = new_text
    t_nodes[0].set(_XML_SPACE_ATTR, "preserve")
    for extra in t_nodes[1:]:
        extra.text = ""


def _rebuild_shared_strings_part(
    zin: zipfile.ZipFile,
    ctx: _XlsxRebuildContext,
    shared_strings_cloaked: list[str],
) -> None:
    part = ctx.xlsx_info.shared_strings_part
    if part is None:
        return
    root = ET.fromstring(_safe_zip_read(zin, part, ctx.budget))
    si_idx = 0
    for si in root:
        if not si.tag.endswith("}si"):
            continue
        t_nodes = [t for t in si.iter() if t.tag.endswith("}t")]
        if si_idx < len(shared_strings_cloaked) and t_nodes:
            orig_si = "".join(t.text or "" for t in t_nodes)
            new_si = shared_strings_cloaked[si_idx]
            if new_si != orig_si:
                _replace_text_runs(t_nodes, new_si)
        si_idx += 1
    ctx.processed[part] = _serialize_ooxml(root)


def _make_unique_sheet_name(raw_cloaked: str, used_sheet_names: set[str]) -> str:
    safe_name = _EXCEL_SHEET_BAD_CHARS_RE.sub("_", raw_cloaked)[:31].strip() or "Sheet"
    base_sn = safe_name
    suffix_i = 2
    while safe_name in used_sheet_names:
        safe_name = f"{base_sn[:28]}_{suffix_i}"
        suffix_i += 1
    return safe_name


def _rebuild_workbook_part(zin: zipfile.ZipFile, ctx: _XlsxRebuildContext) -> None:
    part = ctx.xlsx_info.workbook_part
    if part is None:
        return
    wb_root = ET.fromstring(_safe_zip_read(zin, part, ctx.budget))
    wb_changed = False
    used_sheet_names: set[str] = set()

    for el in wb_root.iter():
        if el.tag.rsplit("}", 1)[-1] != "sheet":
            continue
        sname = el.attrib.get("name", "")
        if sname.strip():
            cloaked, s_maps = ctx.cloak_scalar(sname)
            if cloaked != sname:
                safe_name = _make_unique_sheet_name(cloaked, used_sheet_names)
                el.attrib["name"] = safe_name
                ctx.renamed_sheets[sname] = safe_name
                ctx.extra_mappings.extend(s_maps)
                wb_changed = True
        used_sheet_names.add(el.attrib.get("name", ""))

    # Second pass for <definedName> so renamed sheets update cleanly inside defined names too
    for el in wb_root.iter():
        if el.tag.rsplit("}", 1)[-1] == "definedName" and el.text and el.text.strip():
            orig_dn = el.text
            dn_rewritten = _rewrite_sheet_refs(orig_dn, ctx.renamed_sheets)
            cloaked_dn, dn_maps = ctx.cloak_scalar(dn_rewritten)
            if cloaked_dn != orig_dn:
                el.text = cloaked_dn
                ctx.extra_mappings.extend(dn_maps)
                wb_changed = True

    if wb_changed:
        ctx.processed[part] = _serialize_ooxml(wb_root)


def _rebuild_comment_parts(zin: zipfile.ZipFile, ctx: _XlsxRebuildContext) -> None:
    for cname in ctx.xlsx_info.comment_parts:
        c_root = ET.fromstring(_safe_zip_read(zin, cname, ctx.budget))
        c_changed = False
        for el in c_root.iter():
            if not el.tag.endswith("}comment"):
                continue
            t_nodes = [t for t in el.iter() if t.tag.endswith("}t")]
            orig_c = "".join(t.text or "" for t in t_nodes)
            if orig_c.strip() and t_nodes:
                cloaked, c_maps = ctx.cloak_scalar(orig_c)
                if cloaked != orig_c:
                    _replace_text_runs(t_nodes, cloaked)
                    ctx.extra_mappings.extend(c_maps)
                    c_changed = True
        if c_changed:
            ctx.processed[cname] = _serialize_ooxml(c_root)


def _rebuild_threaded_comment_parts(zin: zipfile.ZipFile, ctx: _XlsxRebuildContext) -> None:
    for tcname in ctx.xlsx_info.threaded_comment_parts:
        tc_root = ET.fromstring(_safe_zip_read(zin, tcname, ctx.budget))
        tc_changed = False
        for el in tc_root.iter():
            if el.tag.rsplit("}", 1)[-1] == "text" and el.text and el.text.strip():
                orig_tc = el.text
                cloaked, tc_maps = ctx.cloak_scalar(orig_tc)
                if cloaked != orig_tc:
                    el.text = cloaked
                    ctx.extra_mappings.extend(tc_maps)
                    tc_changed = True
        if tc_changed:
            ctx.processed[tcname] = _serialize_ooxml(tc_root)


def _rebuild_person_parts(zin: zipfile.ZipFile, ctx: _XlsxRebuildContext) -> None:
    for pname in ctx.xlsx_info.person_parts:
        p_root = ET.fromstring(_safe_zip_read(zin, pname, ctx.budget))
        p_changed = False
        for el in p_root.iter():
            if el.tag.rsplit("}", 1)[-1] != "person":
                continue
            for attr in ("displayName", "userId"):
                orig_val = el.attrib.get(attr, "")
                if orig_val.strip():
                    cloaked, p_maps = ctx.cloak_scalar(orig_val)
                    if cloaked != orig_val:
                        el.attrib[attr] = cloaked
                        ctx.extra_mappings.extend(p_maps)
                        p_changed = True
        if p_changed:
            ctx.processed[pname] = _serialize_ooxml(p_root)


def _rebuild_package_props_and_visuals(zin: zipfile.ZipFile, ctx: _XlsxRebuildContext) -> None:
    info = ctx.xlsx_info
    if info.core_props_part is not None:
        core_root = ET.fromstring(_safe_zip_read(zin, info.core_props_part, ctx.budget))
        changed, maps = _cloak_core_props(
            core_root, ctx.vault, ctx.scaler, ctx.decision_engine, ctx.policy, ctx.cell_prof, ctx.scan_cache
        )
        if changed:
            ctx.extra_mappings.extend(maps)
            ctx.processed[info.core_props_part] = _serialize_ooxml(core_root)

    if info.custom_props_part is not None:
        custom_root = ET.fromstring(_safe_zip_read(zin, info.custom_props_part, ctx.budget))
        changed, maps = _cloak_custom_props(
            custom_root, ctx.vault, ctx.scaler, ctx.decision_engine, ctx.policy, ctx.cell_prof, ctx.scan_cache
        )
        if changed:
            ctx.extra_mappings.extend(maps)
            ctx.processed[info.custom_props_part] = _serialize_ooxml(custom_root)

    if info.app_props_part is not None:
        app_root = ET.fromstring(_safe_zip_read(zin, info.app_props_part, ctx.budget))
        changed, maps = _cloak_app_props(
            app_root,
            ctx.vault,
            ctx.scaler,
            ctx.decision_engine,
            ctx.policy,
            ctx.cell_prof,
            ctx.scan_cache,
            renamed_sheets=ctx.renamed_sheets,
        )
        if changed:
            ctx.extra_mappings.extend(maps)
            ctx.processed[info.app_props_part] = _serialize_ooxml(app_root)

    for dp in info.drawing_parts:
        d_root = ET.fromstring(_safe_zip_read(zin, dp, ctx.budget))
        changed, maps = _cloak_drawing_or_chart_xml(
            d_root,
            ctx.vault,
            ctx.scaler,
            ctx.decision_engine,
            ctx.policy,
            ctx.cell_prof,
            ctx.tier_label,
            ctx.scan_cache,
            renamed_sheets=ctx.renamed_sheets,
        )
        if changed:
            ctx.extra_mappings.extend(maps)
            ctx.processed[dp] = _serialize_ooxml(d_root)

    for chp in info.chart_parts:
        ch_root = ET.fromstring(_safe_zip_read(zin, chp, ctx.budget))
        changed, maps = _cloak_drawing_or_chart_xml(
            ch_root,
            ctx.vault,
            ctx.scaler,
            ctx.decision_engine,
            ctx.policy,
            ctx.cell_prof,
            ctx.tier_label,
            ctx.scan_cache,
            default_chart_unit=ctx.global_default_unit or "亿元",
            renamed_sheets=ctx.renamed_sheets,
        )
        if changed:
            ctx.extra_mappings.extend(maps)
            ctx.processed[chp] = _serialize_ooxml(ch_root)


def _scale_pivot_attr_numeric(el: Any, attr: str, f_unit: str, ctx: _XlsxRebuildContext) -> bool:
    raw_val = el.attrib.get(attr, "")
    if not _PURE_NUMBER_RE.match(raw_val):
        return False
    sc_s, sc_m = _scale_pure_numeric_cell_fast(raw_val, f_unit, ctx.vault, ctx.tier_label)
    if not sc_m:
        return False
    el.attrib[attr] = sc_s.replace(",", "")
    ctx.extra_mappings.extend(sc_m)
    return True


def _cloak_pivot_cache_field(el: Any, ctx: _XlsxRebuildContext) -> tuple[str | None, bool]:
    changed = False
    fname = el.attrib.get("name", "")
    f_unit = _infer_header_unit(fname)
    if fname.strip():
        cloaked_f, f_maps = ctx.cloak_scalar(fname)
        if cloaked_f != fname:
            el.attrib["name"] = cloaked_f
            ctx.extra_mappings.extend(f_maps)
            changed = True

    for sub in el.iter():
        sloc = sub.tag.rsplit("}", 1)[-1]
        if sloc == "sharedItems" and f_unit:
            for attr in ("minValue", "maxValue"):
                if attr in sub.attrib and _scale_pivot_attr_numeric(sub, attr, f_unit, ctx):
                    changed = True
        elif sloc == "s":
            sv = sub.attrib.get("v", "")
            if sv.strip():
                cloaked_s, s_maps = ctx.cloak_scalar(sv)
                if cloaked_s != sv:
                    sub.attrib["v"] = cloaked_s
                    ctx.extra_mappings.extend(s_maps)
                    changed = True
        elif sloc == "n" and f_unit and _scale_pivot_attr_numeric(sub, "v", f_unit, ctx):
            changed = True

    return f_unit, changed


def _rebuild_pivot_cache_defs(zin: zipfile.ZipFile, ctx: _XlsxRebuildContext) -> list[str | None]:
    pivot_field_units: list[str | None] = []
    for pdp in ctx.xlsx_info.pivot_def_parts:
        p_root = ET.fromstring(_safe_zip_read(zin, pdp, ctx.budget))
        p_changed = False
        field_units_local: list[str | None] = []
        for el in p_root.iter():
            if el.tag.rsplit("}", 1)[-1] != "cacheField":
                continue
            f_unit, field_changed = _cloak_pivot_cache_field(el, ctx)
            field_units_local.append(f_unit)
            if field_changed:
                p_changed = True
        if not pivot_field_units:
            pivot_field_units = field_units_local
        if p_changed:
            ctx.processed[pdp] = _serialize_ooxml(p_root)
    return pivot_field_units


def _rebuild_pivot_cache_records(
    zin: zipfile.ZipFile,
    ctx: _XlsxRebuildContext,
    pivot_field_units: list[str | None],
) -> None:
    for prp in ctx.xlsx_info.pivot_rec_parts:
        pr_root = ET.fromstring(_safe_zip_read(zin, prp, ctx.budget))
        pr_changed = False
        for r_el in pr_root.iter():
            if r_el.tag.rsplit("}", 1)[-1] != "r":
                continue
            for col_i, child in enumerate(list(r_el)):
                cloc = child.tag.rsplit("}", 1)[-1]
                if cloc == "s":
                    sv = child.attrib.get("v", "")
                    if sv.strip():
                        cloaked_s, s_maps = ctx.cloak_scalar(sv)
                        if cloaked_s != sv:
                            child.attrib["v"] = cloaked_s
                            ctx.extra_mappings.extend(s_maps)
                            pr_changed = True
                elif cloc == "n":
                    f_unit = pivot_field_units[col_i] if col_i < len(pivot_field_units) else ctx.global_default_unit
                    if f_unit and _scale_pivot_attr_numeric(child, "v", f_unit, ctx):
                        pr_changed = True
        if pr_changed:
            ctx.processed[prp] = _serialize_ooxml(pr_root)


def _cloak_worksheet_header_footer(root: Any, ctx: _XlsxRebuildContext) -> None:
    for hf in root.iter():
        if hf.tag.rsplit("}", 1)[-1] != "headerFooter":
            continue
        for sub in hf:
            if sub.text and sub.text.strip():
                orig_hf = sub.text
                cloaked_hf, hf_maps = ctx.cloak_scalar(orig_hf)
                if cloaked_hf != orig_hf:
                    sub.text = cloaked_hf
                    ctx.extra_mappings.extend(hf_maps)


def _cloak_inline_str_cell(c_el: Any, ctx: _XlsxRebuildContext, row_preview: list[str]) -> None:
    t_nodes = [t for t in c_el.iter() if t.tag.endswith("}t")]
    orig_is = "".join(t.text or "" for t in t_nodes)
    if not orig_is.strip():
        return
    cloaked_is, is_maps = ctx.cloak_scalar(orig_is)
    if cloaked_is != orig_is and t_nodes:
        _replace_text_runs(t_nodes, cloaked_is)
    row_preview.append(cloaked_is)
    ctx.extra_mappings.extend(is_maps)


def _cloak_formula_cell(
    c_el: Any,
    f_el: Any,
    v_el: Any,
    r_num: int,
    col_let: str,
    cell_unit: str | None,
    sheet: _SheetRebuildParams,
    ctx: _XlsxRebuildContext,
    row_preview: list[str],
) -> None:
    if v_el is not None:
        c_el.remove(v_el)
        ctx.drop_calc_chain = True
    if f_el.text and f_el.text.strip():
        base_f = _rewrite_sheet_refs(f_el.text, ctx.renamed_sheets)
        ref_changed = base_f != f_el.text
        new_f, f_maps, f_changed = _cloak_excel_formula(
            base_f,
            cell_unit or sheet.col_units.get(col_let) or sheet.row_units.get(r_num),
            sheet.default_unit,
            ctx.vault,
            ctx.scaler,
            ctx.decision_engine,
            ctx.policy,
            ctx.eff_profile,
            ctx.tier_label,
            ctx.scan_cache,
        )
        if f_changed or ref_changed:
            f_el.text = new_f
            ctx.extra_mappings.extend(f_maps)
            ctx.drop_calc_chain = True
    row_preview.append(f"={f_el.text or 'FORMULA'} [已清缓存防泄露]")


def _rebuild_worksheet_cell(
    c_el: Any,
    r_num: int,
    last_col_idx: int,
    sheet: _SheetRebuildParams,
    ctx: _XlsxRebuildContext,
    shared_strings_cloaked: list[str],
    row_preview: list[str],
) -> int:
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
    cell_unit = _resolve_xlsx_cell_unit(
        r_num, col_let, sheet.hdr_row, sheet.col_units, sheet.row_units, sheet.immune_cols, sheet.label_col_idx
    )

    if ctype == "s" and v_el is not None and v_el.text and v_el.text.isdigit():
        idx_s = int(v_el.text)
        if 0 <= idx_s < len(shared_strings_cloaked):
            row_preview.append(shared_strings_cloaked[idx_s])
    elif ctype == "inlineStr":
        _cloak_inline_str_cell(c_el, ctx, row_preview)
    elif f_el is not None:
        _cloak_formula_cell(c_el, f_el, v_el, r_num, col_let, cell_unit, sheet, ctx, row_preview)
    elif cell_unit is not None and v_el is not None and v_el.text:
        scaled_str, maps = _scale_pure_numeric_cell_fast(v_el.text, cell_unit, ctx.vault, ctx.tier_label)
        v_el.text = scaled_str.replace(",", "")
        row_preview.append(v_el.text)
        ctx.extra_mappings.extend(maps)
    elif v_el is not None and v_el.text:
        row_preview.append(v_el.text)

    return next_col_idx


def _rebuild_worksheet_part(
    zin: zipfile.ZipFile,
    sname: str,
    ctx: _XlsxRebuildContext,
    shared_strings_cloaked: list[str],
    cloaked_preview_rows: list[str],
) -> None:
    root = ET.fromstring(_safe_zip_read(zin, sname, ctx.budget))
    col_units = ctx.xlsx_info.sheet_col_units.get(sname, {})
    row_units = ctx.xlsx_info.sheet_row_units.get(sname, {})
    label_col = ctx.xlsx_info.sheet_row_label_col.get(sname, "")
    sheet = _SheetRebuildParams(
        col_units=col_units,
        row_units=row_units,
        immune_cols=ctx.xlsx_info.sheet_immune_cols.get(sname, set()),
        label_col_idx=_col_letter_to_index(label_col) if label_col else 0,
        hdr_row=ctx.xlsx_info.sheet_header_rows.get(sname),
        default_unit=next(iter(col_units.values()), None) or next(iter(row_units.values()), None),
    )

    _cloak_worksheet_header_footer(root, ctx)

    last_row_num = 0
    for row_el in root.iter():
        if not row_el.tag.endswith("}row"):
            continue
        r_attr = row_el.attrib.get("r", "").strip()
        r_num = int(r_attr) if (r_attr.isdigit() and int(r_attr) > 0) else last_row_num + 1
        last_row_num = r_num

        row_preview: list[str] = []
        last_col_idx = 0
        for c_el in row_el:
            if c_el.tag.endswith("}c"):
                last_col_idx = _rebuild_worksheet_cell(
                    c_el, r_num, last_col_idx, sheet, ctx, shared_strings_cloaked, row_preview
                )
        if row_preview:
            cloaked_preview_rows.append(", ".join(row_preview))

    ctx.processed[sname] = _serialize_ooxml(root)


def _rebuild_rels_and_content_types(zin: zipfile.ZipFile, ctx: _XlsxRebuildContext) -> None:
    """Cloak external targets in `.rels` and strip dangling `calcChain.xml` refs when formulas were rewritten."""
    for rp in ctx.xlsx_info.rels_parts:
        r_root = ET.fromstring(_safe_zip_read(zin, rp, ctx.budget))
        r_changed, r_maps = _cloak_rels_external_targets(
            r_root, ctx.vault, ctx.scaler, ctx.decision_engine, ctx.policy, ctx.cell_prof, ctx.scan_cache
        )
        if r_changed:
            ctx.extra_mappings.extend(r_maps)
        if ctx.drop_calc_chain and _norm_zip_path(rp) == "xl/_rels/workbook.xml.rels":
            for child in list(r_root):
                if child.tag.rsplit("}", 1)[-1] == "Relationship":
                    tgt = child.attrib.get("Target", "").replace("\\", "/").lower()
                    if tgt.endswith("calcchain.xml"):
                        r_root.remove(child)
                        r_changed = True
        if r_changed:
            ctx.processed[rp] = _serialize_ooxml(r_root)

    ct_part = ctx.xlsx_info.content_types_part
    if ctx.drop_calc_chain and ct_part is not None:
        ct_root = ET.fromstring(_safe_zip_read(zin, ct_part, ctx.budget))
        ct_changed = False
        for child in list(ct_root):
            if child.attrib.get("PartName", "").lower().endswith("/calcchain.xml"):
                ct_root.remove(child)
                ct_changed = True
        if ct_changed:
            ctx.processed[ct_part] = _serialize_ooxml(ct_root)


def _rebuild_xlsx(
    raw: bytes,
    shared_strings_cloaked: list[str],
    xlsx_info: _XlsxInfo,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    tier_label: str,
    scan_cache: dict[str, L1ScanOutput],
    rebuilt_embeddings: dict[str, bytes],
) -> tuple[bytes, list[CloakMappingItem], list[str]]:
    cloaked_preview_rows: list[str] = []
    out_buf = io.BytesIO()
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    ctx = _XlsxRebuildContext(
        xlsx_info=xlsx_info,
        vault=vault,
        scaler=scaler,
        decision_engine=decision_engine,
        policy=policy,
        eff_profile=eff_profile,
        cell_prof=cell_prof,
        tier_label=tier_label,
        scan_cache=scan_cache,
        budget=[MAX_ZIP_UNCOMPRESSED_BYTES],
        processed=dict(rebuilt_embeddings),
        global_default_unit=_resolve_global_default_unit(xlsx_info),
    )

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        _validate_zip_archive(zin)
        _rebuild_shared_strings_part(zin, ctx, shared_strings_cloaked)
        _rebuild_workbook_part(zin, ctx)
        _rebuild_comment_parts(zin, ctx)
        _rebuild_threaded_comment_parts(zin, ctx)
        _rebuild_person_parts(zin, ctx)
        _rebuild_package_props_and_visuals(zin, ctx)
        pivot_field_units = _rebuild_pivot_cache_defs(zin, ctx)
        _rebuild_pivot_cache_records(zin, ctx, pivot_field_units)

        for sname in xlsx_info.worksheet_parts:
            _rebuild_worksheet_part(zin, sname, ctx, shared_strings_cloaked, cloaked_preview_rows)

        _rebuild_rels_and_content_types(zin, ctx)
        skip_paths = frozenset({"xl/calcchain.xml"}) if ctx.drop_calc_chain else frozenset()
        _write_rebuilt_zip(zin, zout, ctx.processed, ctx.budget, skip_norm_paths=skip_paths)

    return out_buf.getvalue(), ctx.extra_mappings, cloaked_preview_rows
