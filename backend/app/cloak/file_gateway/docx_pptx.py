"""Word (.docx) and PowerPoint (.pptx) OOXML part discovery, extraction, and cloaked rebuild."""

from __future__ import annotations

import io
import zipfile

import defusedxml.ElementTree as ET

from app.cloak.file_gateway.common import (
    MAX_ZIP_UNCOMPRESSED_BYTES,
    _CORE_PROP_TAGS,
    _OoxmlPackageMeta,
    _fast_l1_oss_scan,
)
from app.cloak.file_gateway.ooxml_common import (
    _cloak_custom_props,
    _cloak_drawing_or_chart_xml,
    _cloak_rels_external_targets,
    _extract_custom_props,
    _extract_drawing_or_chart_texts,
    _extract_rels_external_targets,
    _safe_zip_read,
    _scan_ooxml_package_meta,
    _validate_zip_archive,
)
from app.cloak.scaler import ConformalScaler
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


# ---------------------------------------------------------------------------

def _docx_discover_parts(zf: zipfile.ZipFile, budget: list[int]) -> tuple[_OoxmlPackageMeta, list[str], list[str]]:
    meta = _scan_ooxml_package_meta(zf, budget)
    text_parts: list[str] = []
    chart_parts: list[str] = []
    for norm, actual in sorted(meta.norm_to_actual.items()):
        ct = meta.content_types.get(norm, "")
        if (
            norm == "word/document.xml"
            or (norm.startswith("word/header") and norm.endswith(".xml"))
            or (norm.startswith("word/footer") and norm.endswith(".xml"))
            or norm in {"word/comments.xml", "word/footnotes.xml", "word/endnotes.xml"}
            or "wordprocessingml.document.main+xml" in ct
            or "wordprocessingml.header+xml" in ct
            or "wordprocessingml.footer+xml" in ct
            or "wordprocessingml.comments+xml" in ct
            or "wordprocessingml.footnotes+xml" in ct
            or "wordprocessingml.endnotes+xml" in ct
        ):
            if actual not in text_parts:
                text_parts.append(actual)
        elif (
            (norm.startswith("word/charts/") and norm.endswith(".xml"))
            or (norm.startswith("word/diagrams/") and norm.endswith(".xml"))
            or "drawingml.chart+xml" in ct
        ):
            if actual not in chart_parts:
                chart_parts.append(actual)
    return meta, text_parts, chart_parts


def _extract_docx_info(raw: bytes) -> tuple[list[str], _OoxmlPackageMeta]:
    segs: list[str] = []
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        _validate_zip_archive(zf)
        meta, text_parts, chart_parts = _docx_discover_parts(zf, budget)

        for name in text_parts:
            root = ET.fromstring(_safe_zip_read(zf, name, budget))
            for p_el in root.iter():
                if p_el.tag.endswith("}p"):
                    text = "".join(t.text for t in p_el.iter() if t.tag.endswith("}t") and t.text)
                    if text.strip():
                        segs.append(text)

        if meta.core_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.core_props_part, budget))
            for el in root.iter():
                local_tag = el.tag.rsplit("}", 1)[-1]
                if local_tag in _CORE_PROP_TAGS and el.text and el.text.strip():
                    segs.append(el.text)

        if meta.custom_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.custom_props_part, budget))
            segs.extend(_extract_custom_props(root))

        for cp in chart_parts:
            root = ET.fromstring(_safe_zip_read(zf, cp, budget))
            segs.extend(_extract_drawing_or_chart_texts(root))

        for rp in meta.rels_parts:
            root = ET.fromstring(_safe_zip_read(zf, rp, budget))
            segs.extend(_extract_rels_external_targets(root))

    return segs, meta


def _rebuild_docx(
    raw: bytes,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
    rebuilt_embeddings: dict[str, bytes],
) -> tuple[bytes, list[CloakMappingItem], list[str], str, float | None, str, bool]:
    out_buf = io.BytesIO()
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]
    mappings: list[CloakMappingItem] = []
    cloaked_preview_segs: list[str] = []
    last_eff_prof = "wide_anonymous"
    last_scale: float | None = None
    last_tier = ""
    any_rep = False
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        _validate_zip_archive(zin)
        meta, text_parts, chart_parts = _docx_discover_parts(zin, budget)
        rebuilt_map: dict[str, bytes] = dict(rebuilt_embeddings)

        for name in text_parts:
            root = ET.fromstring(_safe_zip_read(zin, name, budget))
            for p_el in root.iter():
                if p_el.tag.endswith("}p"):
                    t_nodes = [t for t in p_el.iter() if t.tag.endswith("}t")]
                    orig = "".join(t.text or "" for t in t_nodes)
                    if orig.strip() and t_nodes:
                        l1 = _fast_l1_oss_scan(orig, decision_engine, policy, scan_cache)
                        cr = scaler.cloak_text(orig, l1, vault, numeric_profile=eff_profile)
                        t_nodes[0].text = cr.cloaked_text
                        for extra in t_nodes[1:]:
                            extra.text = ""
                        cloaked_preview_segs.append(cr.cloaked_text)
                        mappings.extend(cr.mappings)
                        last_eff_prof = cr.effective_profile
                        if cr.scale_factor is not None:
                            last_scale = cr.scale_factor
                        if cr.magnitude_tier:
                            last_tier = cr.magnitude_tier
                        if cr.reporting_intent:
                            any_rep = True
            rebuilt_map[name] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        if meta.core_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zin, meta.core_props_part, budget))
            changed = False
            for el in root.iter():
                local_tag = el.tag.rsplit("}", 1)[-1]
                if local_tag in _CORE_PROP_TAGS and el.text and el.text.strip():
                    orig = el.text
                    l1 = _fast_l1_oss_scan(orig, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(orig, l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
                    if cr.cloaked_text != orig:
                        el.text = cr.cloaked_text
                        mappings.extend(cr.mappings)
                        changed = True
            if changed:
                rebuilt_map[meta.core_props_part] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        if meta.custom_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zin, meta.custom_props_part, budget))
            changed, c_maps = _cloak_custom_props(
                root, vault, scaler, decision_engine, policy, cell_prof, scan_cache
            )
            if changed:
                mappings.extend(c_maps)
                rebuilt_map[meta.custom_props_part] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for cp in chart_parts:
            root = ET.fromstring(_safe_zip_read(zin, cp, budget))
            changed, ch_maps = _cloak_drawing_or_chart_xml(
                root, vault, scaler, decision_engine, policy, cell_prof, last_tier, scan_cache
            )
            if changed:
                mappings.extend(ch_maps)
                rebuilt_map[cp] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for rp in meta.rels_parts:
            root = ET.fromstring(_safe_zip_read(zin, rp, budget))
            changed, r_maps = _cloak_rels_external_targets(
                root, vault, scaler, decision_engine, policy, cell_prof, scan_cache
            )
            if changed:
                mappings.extend(r_maps)
                rebuilt_map[rp] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for item in zin.infolist():
            if item.filename in rebuilt_map:
                zout.writestr(item, rebuilt_map[item.filename])
            else:
                zout.writestr(item, _safe_zip_read(zin, item.filename, budget))

    return out_buf.getvalue(), mappings, cloaked_preview_segs, last_eff_prof, last_scale, last_tier, any_rep


# ---------------------------------------------------------------------------
# PPTX Extraction & Rebuild (Slides + Notes + Tables + Charts + Rels + Props)
# ---------------------------------------------------------------------------

def _pptx_discover_parts(
    zf: zipfile.ZipFile, budget: list[int]
) -> tuple[_OoxmlPackageMeta, list[str], list[str], list[str]]:
    meta = _scan_ooxml_package_meta(zf, budget)
    slide_parts: list[str] = []
    comment_parts: list[str] = []
    chart_parts: list[str] = []

    for norm, actual in sorted(meta.norm_to_actual.items()):
        ct = meta.content_types.get(norm, "")
        if (
            (norm.startswith("ppt/slides/slide") and norm.endswith(".xml"))
            or (norm.startswith("ppt/notesslides/notesslide") and norm.endswith(".xml"))
            or (norm.startswith("ppt/diagrams/data") and norm.endswith(".xml"))
            or "presentationml.slide+xml" in ct
            or "presentationml.notesslide+xml" in ct
        ):
            if actual not in slide_parts:
                slide_parts.append(actual)
        elif (norm.startswith("ppt/comments/comment") and norm.endswith(".xml")) or "presentationml.comments+xml" in ct:
            if actual not in comment_parts:
                comment_parts.append(actual)
        elif (norm.startswith("ppt/charts/chart") and norm.endswith(".xml")) or "drawingml.chart+xml" in ct:
            if actual not in chart_parts:
                chart_parts.append(actual)

    return meta, slide_parts, comment_parts, chart_parts


def _extract_pptx_info(raw: bytes) -> tuple[list[str], _OoxmlPackageMeta]:
    segs: list[str] = []
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        _validate_zip_archive(zf)
        meta, slide_parts, comment_parts, chart_parts = _pptx_discover_parts(zf, budget)

        for sp in slide_parts:
            root = ET.fromstring(_safe_zip_read(zf, sp, budget))
            # Covers text boxes, shapes, AND <a:tbl> PPTX tables (all use <a:p><a:r><a:t>)
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1] == "p":
                    txt = "".join(t.text for t in el.iter() if t.tag.rsplit("}", 1)[-1] == "t" and t.text)
                    if txt.strip():
                        segs.append(txt)

        for cp in comment_parts:
            root = ET.fromstring(_safe_zip_read(zf, cp, budget))
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1] == "text" and el.text and el.text.strip():
                    segs.append(el.text)

        for chp in chart_parts:
            root = ET.fromstring(_safe_zip_read(zf, chp, budget))
            segs.extend(_extract_drawing_or_chart_texts(root))

        if meta.core_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.core_props_part, budget))
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1] in _CORE_PROP_TAGS and el.text and el.text.strip():
                    segs.append(el.text)

        if meta.custom_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.custom_props_part, budget))
            segs.extend(_extract_custom_props(root))

        for rp in meta.rels_parts:
            root = ET.fromstring(_safe_zip_read(zf, rp, budget))
            segs.extend(_extract_rels_external_targets(root))

    return segs, meta


def _rebuild_pptx(
    raw: bytes,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
    rebuilt_embeddings: dict[str, bytes],
) -> tuple[bytes, list[CloakMappingItem], list[str], str, float | None, str, bool]:
    out_buf = io.BytesIO()
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]
    mappings: list[CloakMappingItem] = []
    cloaked_preview_segs: list[str] = []
    last_eff_prof = "wide_anonymous"
    last_scale: float | None = None
    last_tier = ""
    any_rep = False
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        _validate_zip_archive(zin)
        meta, slide_parts, comment_parts, chart_parts = _pptx_discover_parts(zin, budget)
        rebuilt_map: dict[str, bytes] = dict(rebuilt_embeddings)

        for sp in slide_parts:
            root = ET.fromstring(_safe_zip_read(zin, sp, budget))
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1] == "p":
                    t_nodes = [t for t in el.iter() if t.tag.rsplit("}", 1)[-1] == "t"]
                    orig = "".join(t.text or "" for t in t_nodes)
                    if orig.strip() and t_nodes:
                        l1 = _fast_l1_oss_scan(orig, decision_engine, policy, scan_cache)
                        cr = scaler.cloak_text(
                            orig, l1, vault, numeric_profile=cell_prof, append_delegation_brief=False
                        )
                        t_nodes[0].text = cr.cloaked_text
                        for extra in t_nodes[1:]:
                            extra.text = ""
                        cloaked_preview_segs.append(cr.cloaked_text)
                        mappings.extend(cr.mappings)
                        last_eff_prof = cr.effective_profile
                        if cr.scale_factor is not None:
                            last_scale = cr.scale_factor
                        if cr.magnitude_tier:
                            last_tier = cr.magnitude_tier
                        if cr.reporting_intent:
                            any_rep = True
            rebuilt_map[sp] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for cp in comment_parts:
            root = ET.fromstring(_safe_zip_read(zin, cp, budget))
            changed = False
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1] == "text" and el.text and el.text.strip():
                    orig = el.text
                    l1 = _fast_l1_oss_scan(orig, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(orig, l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
                    if cr.cloaked_text != orig:
                        el.text = cr.cloaked_text
                        mappings.extend(cr.mappings)
                        changed = True
            if changed:
                rebuilt_map[cp] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for chp in chart_parts:
            root = ET.fromstring(_safe_zip_read(zin, chp, budget))
            changed, ch_maps = _cloak_drawing_or_chart_xml(
                root, vault, scaler, decision_engine, policy, cell_prof, last_tier, scan_cache, default_chart_unit="亿元"
            )
            if changed:
                mappings.extend(ch_maps)
                rebuilt_map[chp] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        if meta.core_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zin, meta.core_props_part, budget))
            changed = False
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1] in _CORE_PROP_TAGS and el.text and el.text.strip():
                    orig = el.text
                    l1 = _fast_l1_oss_scan(orig, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(orig, l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
                    if cr.cloaked_text != orig:
                        el.text = cr.cloaked_text
                        mappings.extend(cr.mappings)
                        changed = True
            if changed:
                rebuilt_map[meta.core_props_part] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        if meta.custom_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zin, meta.custom_props_part, budget))
            changed, c_maps = _cloak_custom_props(
                root, vault, scaler, decision_engine, policy, cell_prof, scan_cache
            )
            if changed:
                mappings.extend(c_maps)
                rebuilt_map[meta.custom_props_part] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for rp in meta.rels_parts:
            root = ET.fromstring(_safe_zip_read(zin, rp, budget))
            changed, r_maps = _cloak_rels_external_targets(
                root, vault, scaler, decision_engine, policy, cell_prof, scan_cache
            )
            if changed:
                mappings.extend(r_maps)
                rebuilt_map[rp] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for item in zin.infolist():
            if item.filename in rebuilt_map:
                zout.writestr(item, rebuilt_map[item.filename])
            else:
                zout.writestr(item, _safe_zip_read(zin, item.filename, budget))

    return out_buf.getvalue(), mappings, cloaked_preview_segs, last_eff_prof, last_scale, last_tier, any_rep


