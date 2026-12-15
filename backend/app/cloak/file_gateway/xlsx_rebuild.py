"""Excel (.xlsx) structure-preserving cloaked workbook rebuilder (V4.0 OOXML-hygienic)."""

from __future__ import annotations

import io
import zipfile

import defusedxml.ElementTree as ET

from app.cloak.file_gateway.common import (
    MAX_ZIP_UNCOMPRESSED_BYTES,
    _COL_REF_RE,
    _CORE_PROP_TAGS,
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
    _cloak_custom_props,
    _cloak_drawing_or_chart_xml,
    _cloak_rels_external_targets,
    _rewrite_sheet_refs,
    _safe_zip_read,
    _validate_zip_archive,
)
from app.cloak.file_gateway.xlsx_extract import _cloak_excel_formula
from app.cloak.scaler import ConformalScaler
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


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
    extra_mappings: list[CloakMappingItem] = []
    cloaked_preview_rows: list[str] = []
    out_buf = io.BytesIO()
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]
    drop_calc_chain = False
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    global_default_unit: str | None = None
    for cu in xlsx_info.sheet_col_units.values():
        if cu:
            global_default_unit = next(iter(cu.values()))
            break
    if global_default_unit is None:
        for ru in xlsx_info.sheet_row_units.values():
            if ru:
                global_default_unit = next(iter(ru.values()))
                break

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        _validate_zip_archive(zin)
        processed: dict[str, bytes] = dict(rebuilt_embeddings)
        renamed_sheets: dict[str, str] = {}

        if xlsx_info.shared_strings_part is not None:
            root = ET.fromstring(_safe_zip_read(zin, xlsx_info.shared_strings_part, budget))
            si_idx = 0
            for si in root:
                if si.tag.endswith("}si"):
                    t_nodes = [t for t in si.iter() if t.tag.endswith("}t")]
                    if si_idx < len(shared_strings_cloaked) and t_nodes:
                        orig_si = "".join(t.text or "" for t in t_nodes)
                        new_si = shared_strings_cloaked[si_idx]
                        if new_si != orig_si:
                            t_nodes[0].text = new_si
                            t_nodes[0].set(_XML_SPACE_ATTR, "preserve")
                            for extra in t_nodes[1:]:
                                extra.text = ""
                    si_idx += 1
            processed[xlsx_info.shared_strings_part] = _serialize_ooxml(root)

        if xlsx_info.workbook_part is not None:
            wb_root = ET.fromstring(_safe_zip_read(zin, xlsx_info.workbook_part, budget))
            wb_changed = False
            used_sheet_names: set[str] = set()
            for el in wb_root.iter():
                if el.tag.rsplit("}", 1)[-1] == "sheet":
                    sname = el.attrib.get("name", "")
                    if sname.strip():
                        s_l1 = _fast_l1_oss_scan(sname, decision_engine, policy, scan_cache)
                        cr = scaler.cloak_text(
                            sname,
                            s_l1,
                            vault,
                            numeric_profile=cell_prof,
                            append_delegation_brief=False,
                            policy=policy,
                            cross_session_budget_limit=0,
                        )
                        if cr.cloaked_text != sname:
                            safe_name = _EXCEL_SHEET_BAD_CHARS_RE.sub("_", cr.cloaked_text)[:31].strip() or "Sheet"
                            base_sn = safe_name
                            suffix_i = 2
                            while safe_name in used_sheet_names:
                                safe_name = f"{base_sn[:28]}_{suffix_i}"
                                suffix_i += 1
                            el.attrib["name"] = safe_name
                            renamed_sheets[sname] = safe_name
                            extra_mappings.extend(cr.mappings)
                            wb_changed = True
                        used_sheet_names.add(el.attrib.get("name", ""))
            # Second pass for <definedName> so renamed sheets update cleanly inside defined names too
            for el in wb_root.iter():
                if el.tag.rsplit("}", 1)[-1] == "definedName" and el.text and el.text.strip():
                    orig_dn = el.text
                    dn_rewritten = _rewrite_sheet_refs(orig_dn, renamed_sheets)
                    dn_l1 = _fast_l1_oss_scan(dn_rewritten, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(
                        dn_rewritten,
                        dn_l1,
                        vault,
                        numeric_profile=cell_prof,
                        append_delegation_brief=False,
                        policy=policy,
                        cross_session_budget_limit=0,
                    )
                    if cr.cloaked_text != orig_dn:
                        el.text = cr.cloaked_text
                        extra_mappings.extend(cr.mappings)
                        wb_changed = True
            if wb_changed:
                processed[xlsx_info.workbook_part] = _serialize_ooxml(wb_root)

        for cname in xlsx_info.comment_parts:
            c_root = ET.fromstring(_safe_zip_read(zin, cname, budget))
            c_changed = False
            for el in c_root.iter():
                if el.tag.endswith("}comment"):
                    t_nodes = [t for t in el.iter() if t.tag.endswith("}t")]
                    orig_c = "".join(t.text or "" for t in t_nodes)
                    if orig_c.strip():
                        c_l1 = _fast_l1_oss_scan(orig_c, decision_engine, policy, scan_cache)
                        cr = scaler.cloak_text(
                            orig_c,
                            c_l1,
                            vault,
                            numeric_profile=cell_prof,
                            append_delegation_brief=False,
                            policy=policy,
                            cross_session_budget_limit=0,
                        )
                        if cr.cloaked_text != orig_c and t_nodes:
                            t_nodes[0].text = cr.cloaked_text
                            t_nodes[0].set(_XML_SPACE_ATTR, "preserve")
                            for extra in t_nodes[1:]:
                                extra.text = ""
                            extra_mappings.extend(cr.mappings)
                            c_changed = True
            if c_changed:
                processed[cname] = _serialize_ooxml(c_root)

        # Cloak modern Excel threaded comments (`xl/threadedComments/*.xml`)
        for tcname in xlsx_info.threaded_comment_parts:
            tc_root = ET.fromstring(_safe_zip_read(zin, tcname, budget))
            tc_changed = False
            for el in tc_root.iter():
                if el.tag.rsplit("}", 1)[-1] == "text" and el.text and el.text.strip():
                    orig_tc = el.text
                    tc_l1 = _fast_l1_oss_scan(orig_tc, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(
                        orig_tc,
                        tc_l1,
                        vault,
                        numeric_profile=cell_prof,
                        append_delegation_brief=False,
                        policy=policy,
                        cross_session_budget_limit=0,
                    )
                    if cr.cloaked_text != orig_tc:
                        el.text = cr.cloaked_text
                        extra_mappings.extend(cr.mappings)
                        tc_changed = True
            if tc_changed:
                processed[tcname] = _serialize_ooxml(tc_root)

        # Cloak Excel person directory (`xl/persons/*.xml` leaking author names & emails)
        for pname in xlsx_info.person_parts:
            p_root = ET.fromstring(_safe_zip_read(zin, pname, budget))
            p_changed = False
            for el in p_root.iter():
                if el.tag.rsplit("}", 1)[-1] == "person":
                    for attr in ("displayName", "userId"):
                        orig_val = el.attrib.get(attr, "")
                        if orig_val.strip():
                            p_l1 = _fast_l1_oss_scan(orig_val, decision_engine, policy, scan_cache)
                            cr = scaler.cloak_text(
                                orig_val,
                                p_l1,
                                vault,
                                numeric_profile=cell_prof,
                                append_delegation_brief=False,
                                policy=policy,
                                cross_session_budget_limit=0,
                            )
                            if cr.cloaked_text != orig_val:
                                el.attrib[attr] = cr.cloaked_text
                                extra_mappings.extend(cr.mappings)
                                p_changed = True
            if p_changed:
                processed[pname] = _serialize_ooxml(p_root)

        if xlsx_info.core_props_part is not None:
            core_root = ET.fromstring(_safe_zip_read(zin, xlsx_info.core_props_part, budget))
            core_changed = False
            for el in core_root.iter():
                if el.tag.rsplit("}", 1)[-1] in _CORE_PROP_TAGS and el.text and el.text.strip():
                    orig_txt = el.text
                    p_l1 = _fast_l1_oss_scan(orig_txt, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(
                        orig_txt,
                        p_l1,
                        vault,
                        numeric_profile=cell_prof,
                        append_delegation_brief=False,
                        policy=policy,
                        cross_session_budget_limit=0,
                    )
                    if cr.cloaked_text != orig_txt:
                        el.text = cr.cloaked_text
                        extra_mappings.extend(cr.mappings)
                        core_changed = True
            if core_changed:
                processed[xlsx_info.core_props_part] = _serialize_ooxml(core_root)

        if xlsx_info.custom_props_part is not None:
            custom_root = ET.fromstring(_safe_zip_read(zin, xlsx_info.custom_props_part, budget))
            c_changed, c_maps = _cloak_custom_props(
                custom_root, vault, scaler, decision_engine, policy, cell_prof, scan_cache
            )
            if c_changed:
                extra_mappings.extend(c_maps)
                processed[xlsx_info.custom_props_part] = _serialize_ooxml(custom_root)

        if xlsx_info.app_props_part is not None:
            app_root = ET.fromstring(_safe_zip_read(zin, xlsx_info.app_props_part, budget))
            a_changed, a_maps = _cloak_app_props(
                app_root,
                vault,
                scaler,
                decision_engine,
                policy,
                cell_prof,
                scan_cache,
                renamed_sheets=renamed_sheets,
            )
            if a_changed:
                extra_mappings.extend(a_maps)
                processed[xlsx_info.app_props_part] = _serialize_ooxml(app_root)

        for dp in xlsx_info.drawing_parts:
            d_root = ET.fromstring(_safe_zip_read(zin, dp, budget))
            d_changed, d_maps = _cloak_drawing_or_chart_xml(
                d_root,
                vault,
                scaler,
                decision_engine,
                policy,
                cell_prof,
                tier_label,
                scan_cache,
                renamed_sheets=renamed_sheets,
            )
            if d_changed:
                extra_mappings.extend(d_maps)
                processed[dp] = _serialize_ooxml(d_root)

        for chp in xlsx_info.chart_parts:
            ch_root = ET.fromstring(_safe_zip_read(zin, chp, budget))
            ch_changed, ch_maps = _cloak_drawing_or_chart_xml(
                ch_root,
                vault,
                scaler,
                decision_engine,
                policy,
                cell_prof,
                tier_label,
                scan_cache,
                default_chart_unit=global_default_unit or "亿元",
                renamed_sheets=renamed_sheets,
            )
            if ch_changed:
                extra_mappings.extend(ch_maps)
                processed[chp] = _serialize_ooxml(ch_root)

        # Cloak xl/pivotCache/pivotCacheDefinition*.xml & pivotCacheRecords*.xml
        pivot_field_units: list[str | None] = []
        for pdp in xlsx_info.pivot_def_parts:
            p_root = ET.fromstring(_safe_zip_read(zin, pdp, budget))
            p_changed = False
            field_units_local: list[str | None] = []
            for el in p_root.iter():
                if el.tag.rsplit("}", 1)[-1] != "cacheField":
                    continue
                fname = el.attrib.get("name", "")
                f_unit = _infer_header_unit(fname)
                field_units_local.append(f_unit)
                if fname.strip():
                    f_l1 = _fast_l1_oss_scan(fname, decision_engine, policy, scan_cache)
                    cr_f = scaler.cloak_text(
                        fname,
                        f_l1,
                        vault,
                        numeric_profile=cell_prof,
                        append_delegation_brief=False,
                        policy=policy,
                        cross_session_budget_limit=0,
                    )
                    if cr_f.cloaked_text != fname:
                        el.attrib["name"] = cr_f.cloaked_text
                        extra_mappings.extend(cr_f.mappings)
                        p_changed = True
                for sub in el.iter():
                    sloc = sub.tag.rsplit("}", 1)[-1]
                    if sloc == "sharedItems" and f_unit:
                        for attr in ("minValue", "maxValue"):
                            if attr in sub.attrib and _PURE_NUMBER_RE.match(sub.attrib[attr]):
                                sc_s, sc_m = _scale_pure_numeric_cell_fast(sub.attrib[attr], f_unit, vault, tier_label)
                                if sc_m:
                                    sub.attrib[attr] = sc_s.replace(",", "")
                                    extra_mappings.extend(sc_m)
                                    p_changed = True
                    elif sloc == "s":
                        sv = sub.attrib.get("v", "")
                        if sv.strip():
                            s_l1 = _fast_l1_oss_scan(sv, decision_engine, policy, scan_cache)
                            cr_s = scaler.cloak_text(
                                sv,
                                s_l1,
                                vault,
                                numeric_profile=cell_prof,
                                append_delegation_brief=False,
                                policy=policy,
                                cross_session_budget_limit=0,
                            )
                            if cr_s.cloaked_text != sv:
                                sub.attrib["v"] = cr_s.cloaked_text
                                extra_mappings.extend(cr_s.mappings)
                                p_changed = True
                    elif sloc == "n" and f_unit:
                        nv = sub.attrib.get("v", "")
                        if _PURE_NUMBER_RE.match(nv):
                            sc_s, sc_m = _scale_pure_numeric_cell_fast(nv, f_unit, vault, tier_label)
                            if sc_m:
                                sub.attrib["v"] = sc_s.replace(",", "")
                                extra_mappings.extend(sc_m)
                                p_changed = True
            if not pivot_field_units:
                pivot_field_units = field_units_local
            if p_changed:
                processed[pdp] = _serialize_ooxml(p_root)

        for prp in xlsx_info.pivot_rec_parts:
            pr_root = ET.fromstring(_safe_zip_read(zin, prp, budget))
            pr_changed = False
            for r_el in pr_root.iter():
                if r_el.tag.rsplit("}", 1)[-1] != "r":
                    continue
                for col_i, child in enumerate(list(r_el)):
                    cloc = child.tag.rsplit("}", 1)[-1]
                    if cloc == "s":
                        sv = child.attrib.get("v", "")
                        if sv.strip():
                            s_l1 = _fast_l1_oss_scan(sv, decision_engine, policy, scan_cache)
                            cr_s = scaler.cloak_text(
                                sv,
                                s_l1,
                                vault,
                                numeric_profile=cell_prof,
                                append_delegation_brief=False,
                                policy=policy,
                                cross_session_budget_limit=0,
                            )
                            if cr_s.cloaked_text != sv:
                                child.attrib["v"] = cr_s.cloaked_text
                                extra_mappings.extend(cr_s.mappings)
                                pr_changed = True
                    elif cloc == "n":
                        nv = child.attrib.get("v", "")
                        f_unit = pivot_field_units[col_i] if col_i < len(pivot_field_units) else global_default_unit
                        if f_unit and _PURE_NUMBER_RE.match(nv):
                            sc_s, sc_m = _scale_pure_numeric_cell_fast(nv, f_unit, vault, tier_label)
                            if sc_m:
                                child.attrib["v"] = sc_s.replace(",", "")
                                extra_mappings.extend(sc_m)
                                pr_changed = True
            if pr_changed:
                processed[prp] = _serialize_ooxml(pr_root)

        # Cloak worksheets (column-wise + row-wise P&L + cross-sheet renamed refs + <headerFooter>)
        for sname in xlsx_info.worksheet_parts:
            root = ET.fromstring(_safe_zip_read(zin, sname, budget))
            col_units = xlsx_info.sheet_col_units.get(sname, {})
            row_units = xlsx_info.sheet_row_units.get(sname, {})
            immune_cols = xlsx_info.sheet_immune_cols.get(sname, set())
            label_col = xlsx_info.sheet_row_label_col.get(sname, "")
            label_col_idx = _col_letter_to_index(label_col) if label_col else 0
            hdr_row = xlsx_info.sheet_header_rows.get(sname)
            default_unit = next(iter(col_units.values()), None) or next(iter(row_units.values()), None)

            # Cloak worksheet <headerFooter>
            for hf in root.iter():
                if hf.tag.rsplit("}", 1)[-1] == "headerFooter":
                    for sub in hf:
                        if sub.text and sub.text.strip():
                            orig_hf = sub.text
                            hf_l1 = _fast_l1_oss_scan(orig_hf, decision_engine, policy, scan_cache)
                            cr_hf = scaler.cloak_text(
                                orig_hf,
                                hf_l1,
                                vault,
                                numeric_profile=cell_prof,
                                append_delegation_brief=False,
                                policy=policy,
                                cross_session_budget_limit=0,
                            )
                            if cr_hf.cloaked_text != orig_hf:
                                sub.text = cr_hf.cloaked_text
                                extra_mappings.extend(cr_hf.mappings)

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

                row_preview: list[str] = []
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

                    cell_unit: str | None = None
                    if col_let not in immune_cols:
                        if hdr_row is not None and r_num > hdr_row and col_let in col_units:
                            cell_unit = col_units[col_let]
                        elif r_num in row_units and _col_letter_to_index(col_let) > label_col_idx:
                            cell_unit = row_units[r_num]

                    if ctype == "s" and v_el is not None and v_el.text and v_el.text.isdigit():
                        idx_s = int(v_el.text)
                        if 0 <= idx_s < len(shared_strings_cloaked):
                            row_preview.append(shared_strings_cloaked[idx_s])
                    elif ctype == "inlineStr":
                        t_nodes = [t for t in c_el.iter() if t.tag.endswith("}t")]
                        orig_is = "".join(t.text or "" for t in t_nodes)
                        if orig_is.strip():
                            is_l1 = _fast_l1_oss_scan(orig_is, decision_engine, policy, scan_cache)
                            cr = scaler.cloak_text(
                                orig_is,
                                is_l1,
                                vault,
                                numeric_profile=cell_prof,
                                append_delegation_brief=False,
                                policy=policy,
                                cross_session_budget_limit=0,
                            )
                            if cr.cloaked_text != orig_is and t_nodes:
                                t_nodes[0].text = cr.cloaked_text
                                t_nodes[0].set(_XML_SPACE_ATTR, "preserve")
                                for extra in t_nodes[1:]:
                                    extra.text = ""
                            row_preview.append(cr.cloaked_text)
                            extra_mappings.extend(cr.mappings)
                    elif f_el is not None:
                        if v_el is not None:
                            c_el.remove(v_el)
                            drop_calc_chain = True
                        if f_el.text and f_el.text.strip():
                            base_f = _rewrite_sheet_refs(f_el.text, renamed_sheets)
                            ref_changed = base_f != f_el.text
                            new_f, f_maps, f_changed = _cloak_excel_formula(
                                base_f,
                                cell_unit or col_units.get(col_let) or row_units.get(r_num),
                                default_unit,
                                vault,
                                scaler,
                                decision_engine,
                                policy,
                                eff_profile,
                                tier_label,
                                scan_cache,
                            )
                            if f_changed or ref_changed:
                                f_el.text = new_f
                                extra_mappings.extend(f_maps)
                                drop_calc_chain = True
                        row_preview.append(f"={f_el.text or 'FORMULA'} [已清缓存防泄露]")
                    elif cell_unit is not None and v_el is not None and v_el.text:
                        scaled_str, maps = _scale_pure_numeric_cell_fast(
                            v_el.text,
                            cell_unit,
                            vault,
                            tier_label,
                        )
                        v_el.text = scaled_str.replace(",", "")
                        row_preview.append(v_el.text)
                        extra_mappings.extend(maps)
                    elif v_el is not None and v_el.text:
                        row_preview.append(v_el.text)
                if row_preview:
                    cloaked_preview_rows.append(", ".join(row_preview))
            processed[sname] = _serialize_ooxml(root)

        # Cloak external targets in `.rels` AND remove dangling `calcChain.xml` `<Relationship>` from workbook.xml.rels!
        for rp in xlsx_info.rels_parts:
            r_root = ET.fromstring(_safe_zip_read(zin, rp, budget))
            r_changed, r_maps = _cloak_rels_external_targets(
                r_root, vault, scaler, decision_engine, policy, cell_prof, scan_cache
            )
            if r_changed:
                extra_mappings.extend(r_maps)
            if drop_calc_chain and _norm_zip_path(rp) == "xl/_rels/workbook.xml.rels":
                for child in list(r_root):
                    if child.tag.rsplit("}", 1)[-1] == "Relationship":
                        tgt = child.attrib.get("Target", "").replace("\\", "/").lower()
                        if tgt.endswith("calcchain.xml"):
                            r_root.remove(child)
                            r_changed = True
            if r_changed:
                processed[rp] = _serialize_ooxml(r_root)

        if drop_calc_chain and xlsx_info.content_types_part is not None:
            ct_root = ET.fromstring(_safe_zip_read(zin, xlsx_info.content_types_part, budget))
            ct_changed = False
            for child in list(ct_root):
                if child.attrib.get("PartName", "").lower().endswith("/calcchain.xml"):
                    ct_root.remove(child)
                    ct_changed = True
            if ct_changed:
                processed[xlsx_info.content_types_part] = _serialize_ooxml(ct_root)

        for item in zin.infolist():
            if drop_calc_chain and _norm_zip_path(item.filename) == "xl/calcchain.xml":
                continue
            data = processed.get(item.filename)
            if data is None:
                data = _safe_zip_read(zin, item.filename, budget)
            zout.writestr(item, data)

    return out_buf.getvalue(), extra_mappings, cloaked_preview_rows
