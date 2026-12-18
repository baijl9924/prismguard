"""Word (.docx) and PowerPoint (.pptx) OOXML part discovery, extraction, and formatting-safe cloaked rebuild."""

from __future__ import annotations

import difflib
import io
import zipfile
from dataclasses import dataclass, field
from typing import Any

import defusedxml.ElementTree as ET

from app.cloak.file_gateway.common import (
    MAX_ZIP_UNCOMPRESSED_BYTES,
    _OoxmlPackageMeta,
    _XML_SPACE_ATTR,
    _fast_l1_oss_scan,
    _serialize_ooxml,
)
from app.cloak.file_gateway.ooxml_common import (
    _cloak_app_props,
    _cloak_core_props,
    _cloak_custom_props,
    _cloak_drawing_or_chart_xml,
    _cloak_rels_external_targets,
    _extract_app_props,
    _extract_core_props,
    _extract_custom_props,
    _extract_drawing_or_chart_texts,
    _extract_rels_external_targets,
    _safe_zip_read,
    _scan_ooxml_package_meta,
    _validate_zip_archive,
    _write_rebuilt_zip,
)
from app.cloak.scaler import ConformalScaler
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


_NESTED_PARA_BOUNDARIES = frozenset({"p", "txbxContent", "drawing", "pict", "AlternateContent"})


def _own_paragraph_text_nodes(p_el: Any, *, target_local: str = "t") -> list[Any]:
    """Collect `<*:t>` (or `<*:delText>`) nodes owned DIRECTLY by `p_el` WITHOUT descending into
    nested `<w:txbxContent>` / `<w:drawing>` / nested `<*:p>` containers (prevents text box duplication!)."""
    out: list[Any] = []
    stack: list[Any] = list(reversed(list(p_el)))
    while stack:
        node = stack.pop()
        loc = node.tag.rsplit("}", 1)[-1]
        if loc in _NESTED_PARA_BOUNDARIES:
            continue
        if loc == target_local:
            out.append(node)
        else:
            children = list(node)
            if children:
                stack.extend(reversed(children))
    return out


@dataclass
class _DocxPptxCloakContext:
    vault: SessionVault
    scaler: ConformalScaler
    decision_engine: PolicyDecisionEngine
    policy: RuntimePolicy
    cell_prof: NumericCloakProfile
    scan_cache: dict[str, L1ScanOutput]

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
class _DocxPptxRebuildState:
    mappings: list[CloakMappingItem] = field(default_factory=list)
    preview_segs: list[str] = field(default_factory=list)
    last_eff_prof: str = "wide_anonymous"
    last_scale: float | None = None
    last_tier: str = ""
    any_rep: bool = False

    def record_cloak_result(self, cr: Any) -> None:
        self.preview_segs.append(cr.cloaked_text)
        self.mappings.extend(cr.mappings)
        self.last_eff_prof = cr.effective_profile
        if cr.scale_factor is not None:
            self.last_scale = cr.scale_factor
        if cr.magnitude_tier:
            self.last_tier = cr.magnitude_tier
        if cr.reporting_intent:
            self.any_rep = True


def _apply_cloaked_text_preserving_runs(t_nodes: list[Any], orig: str, cloaked: str) -> None:
    """Write cloaked paragraph text back across original OOXML `<w:t>`/`<a:t>` runs via offset mapping.

    Preserves bold/italic/color/hyperlink run formatting on all untouched segments before and after
    any replaced entity/number/PII span, while guaranteeing `"".join(t.text) == cloaked`.
    """
    if len(t_nodes) == 1:
        t_nodes[0].text = cloaked
        t_nodes[0].set(_XML_SPACE_ATTR, "preserve")
        return

    bounds: list[tuple[int, int]] = []
    pos = 0
    for node in t_nodes:
        txt = node.text or ""
        bounds.append((pos, pos + len(txt)))
        pos += len(txt)

    parts: list[list[str]] = [[] for _ in t_nodes]

    def _owner_node_for_offset(offset: int) -> int:
        for idx, (s, e) in enumerate(bounds):
            if s <= offset < e:
                return idx
        # Clamp insertion at paragraph end to the last non-empty run (or last run)
        for idx in range(len(bounds) - 1, -1, -1):
            if bounds[idx][1] > bounds[idx][0]:
                return idx
        return 0

    matcher = difflib.SequenceMatcher(None, orig, cloaked, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for idx, (s, e) in enumerate(bounds):
                ov_s = max(i1, s)
                ov_e = min(i2, e)
                if ov_s < ov_e:
                    parts[idx].append(orig[ov_s:ov_e])
        elif tag in {"replace", "insert"}:
            target_idx = _owner_node_for_offset(i1)
            parts[target_idx].append(cloaked[j1:j2])

    for node, chunks in zip(t_nodes, parts):
        new_txt = "".join(chunks)
        node.text = new_txt
        if new_txt and (new_txt[0].isspace() or new_txt[-1].isspace()):
            node.set(_XML_SPACE_ATTR, "preserve")


def _cloak_paragraph_root(
    root: Any,
    ctx: _DocxPptxCloakContext,
    state: _DocxPptxRebuildState,
    *,
    numeric_profile: NumericCloakProfile,
    target_locals: tuple[str, ...],
    require_namespaced_p: bool,
) -> bool:
    """Cloak paragraph text runs in-place while preserving run-level formatting on untouched segments."""
    part_changed = False
    for p_el in root.iter():
        is_para = p_el.tag.endswith("}p") if require_namespaced_p else (p_el.tag.rsplit("}", 1)[-1] == "p")
        if not is_para:
            continue
        for target_local in target_locals:
            t_nodes = _own_paragraph_text_nodes(p_el, target_local=target_local)
            orig = "".join(t.text or "" for t in t_nodes)
            if not (orig.strip() and t_nodes):
                continue
            l1 = _fast_l1_oss_scan(orig, ctx.decision_engine, ctx.policy, ctx.scan_cache)
            cr = ctx.scaler.cloak_text(
                orig,
                l1,
                ctx.vault,
                numeric_profile=numeric_profile,
                append_delegation_brief=False,
                policy=ctx.policy,
            )
            # Formatting preservation: NEVER touch untouched paragraphs; map diffs onto original runs when changed!
            if cr.cloaked_text != orig:
                _apply_cloaked_text_preserving_runs(t_nodes, orig, cr.cloaked_text)
                part_changed = True
            state.record_cloak_result(cr)
    return part_changed


def _cloak_paragraph_parts(
    zin: zipfile.ZipFile,
    part_names: list[str],
    budget: list[int],
    ctx: _DocxPptxCloakContext,
    state: _DocxPptxRebuildState,
    rebuilt_map: dict[str, bytes],
    *,
    numeric_profile: NumericCloakProfile,
    target_locals: tuple[str, ...],
    require_namespaced_p: bool,
) -> None:
    for name in part_names:
        root = ET.fromstring(_safe_zip_read(zin, name, budget))
        if _cloak_paragraph_root(
            root,
            ctx,
            state,
            numeric_profile=numeric_profile,
            target_locals=target_locals,
            require_namespaced_p=require_namespaced_p,
        ):
            rebuilt_map[name] = _serialize_ooxml(root)


def _cloak_common_package_props(
    zin: zipfile.ZipFile,
    meta: _OoxmlPackageMeta,
    budget: list[int],
    ctx: _DocxPptxCloakContext,
    rebuilt_map: dict[str, bytes],
    mappings: list[CloakMappingItem],
) -> None:
    """Cloak OOXML docProps (core.xml, custom.xml, app.xml) shared across DOCX and PPTX."""
    for part_name, cloaker in (
        (meta.core_props_part, _cloak_core_props),
        (meta.custom_props_part, _cloak_custom_props),
        (meta.app_props_part, _cloak_app_props),
    ):
        if part_name is None:
            continue
        root = ET.fromstring(_safe_zip_read(zin, part_name, budget))
        changed, p_maps = cloaker(
            root, ctx.vault, ctx.scaler, ctx.decision_engine, ctx.policy, ctx.cell_prof, ctx.scan_cache
        )
        if changed:
            mappings.extend(p_maps)
            rebuilt_map[part_name] = _serialize_ooxml(root)


def _cloak_chart_parts(
    zin: zipfile.ZipFile,
    chart_parts: list[str],
    budget: list[int],
    ctx: _DocxPptxCloakContext,
    tier_label: str,
    rebuilt_map: dict[str, bytes],
    mappings: list[CloakMappingItem],
) -> None:
    for cp in chart_parts:
        root = ET.fromstring(_safe_zip_read(zin, cp, budget))
        changed, ch_maps = _cloak_drawing_or_chart_xml(
            root,
            ctx.vault,
            ctx.scaler,
            ctx.decision_engine,
            ctx.policy,
            ctx.cell_prof,
            tier_label,
            ctx.scan_cache,
            default_chart_unit="亿元",
        )
        if changed:
            mappings.extend(ch_maps)
            rebuilt_map[cp] = _serialize_ooxml(root)


def _cloak_rels_parts(
    zin: zipfile.ZipFile,
    rels_parts: list[str],
    budget: list[int],
    ctx: _DocxPptxCloakContext,
    rebuilt_map: dict[str, bytes],
    mappings: list[CloakMappingItem],
) -> None:
    for rp in rels_parts:
        root = ET.fromstring(_safe_zip_read(zin, rp, budget))
        changed, r_maps = _cloak_rels_external_targets(
            root, ctx.vault, ctx.scaler, ctx.decision_engine, ctx.policy, ctx.cell_prof, ctx.scan_cache
        )
        if changed:
            mappings.extend(r_maps)
            rebuilt_map[rp] = _serialize_ooxml(root)


# ---------------------------------------------------------------------------
# DOCX Extraction & Rebuild (Body + Headers/Footers + Comments + Track-Changes <w:delText> + Charts + appProps)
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
            (norm.startswith("word/charts/") and norm.endswith(".xml") and "/_rels/" not in norm)
            or (norm.startswith("word/diagrams/") and norm.endswith(".xml") and "/_rels/" not in norm)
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
                    t_nodes = _own_paragraph_text_nodes(p_el, target_local="t")
                    text = "".join(t.text or "" for t in t_nodes)
                    if text.strip():
                        segs.append(text)
                    # Also extract Word Track Changes `<w:delText>` deletions!
                    del_nodes = _own_paragraph_text_nodes(p_el, target_local="delText")
                    del_text = "".join(t.text or "" for t in del_nodes)
                    if del_text.strip():
                        segs.append(del_text)

        if meta.core_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.core_props_part, budget))
            segs.extend(_extract_core_props(root))

        if meta.custom_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.custom_props_part, budget))
            segs.extend(_extract_custom_props(root))

        if meta.app_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.app_props_part, budget))
            segs.extend(_extract_app_props(root))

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
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile
    ctx = _DocxPptxCloakContext(vault, scaler, decision_engine, policy, cell_prof, scan_cache)
    state = _DocxPptxRebuildState()

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        _validate_zip_archive(zin)
        meta, text_parts, chart_parts = _docx_discover_parts(zin, budget)
        rebuilt_map: dict[str, bytes] = dict(rebuilt_embeddings)

        _cloak_paragraph_parts(
            zin,
            text_parts,
            budget,
            ctx,
            state,
            rebuilt_map,
            numeric_profile=eff_profile,
            target_locals=("t", "delText"),
            require_namespaced_p=True,
        )
        _cloak_common_package_props(zin, meta, budget, ctx, rebuilt_map, state.mappings)
        _cloak_chart_parts(zin, chart_parts, budget, ctx, state.last_tier, rebuilt_map, state.mappings)
        _cloak_rels_parts(zin, meta.rels_parts, budget, ctx, rebuilt_map, state.mappings)
        _write_rebuilt_zip(zin, zout, rebuilt_map, budget)

    return (
        out_buf.getvalue(),
        state.mappings,
        state.preview_segs,
        state.last_eff_prof,
        state.last_scale,
        state.last_tier,
        state.any_rep,
    )


# ---------------------------------------------------------------------------
# PPTX Extraction & Rebuild (Slides + Notes + Masters + Layouts + CommentAuthors + Charts + Rels + appProps)
# ---------------------------------------------------------------------------

def _pptx_discover_parts(
    zf: zipfile.ZipFile, budget: list[int]
) -> tuple[_OoxmlPackageMeta, list[str], list[str], list[str], list[str]]:
    meta = _scan_ooxml_package_meta(zf, budget)
    slide_parts: list[str] = []
    comment_parts: list[str] = []
    comment_author_parts: list[str] = []
    chart_parts: list[str] = []

    for norm, actual in sorted(meta.norm_to_actual.items()):
        ct = meta.content_types.get(norm, "")
        if (
            (norm.startswith("ppt/slides/slide") and norm.endswith(".xml") and "/_rels/" not in norm)
            or (norm.startswith("ppt/notesslides/notesslide") and norm.endswith(".xml") and "/_rels/" not in norm)
            or (norm.startswith("ppt/slidemasters/") and norm.endswith(".xml") and "/_rels/" not in norm)
            or (norm.startswith("ppt/slidelayouts/") and norm.endswith(".xml") and "/_rels/" not in norm)
            or (norm.startswith("ppt/diagrams/data") and norm.endswith(".xml"))
            or "presentationml.slide+xml" in ct
            or "presentationml.notesslide+xml" in ct
            or "presentationml.slidemaster+xml" in ct
            or "presentationml.slidelayout+xml" in ct
        ):
            if actual not in slide_parts:
                slide_parts.append(actual)
        elif (norm.startswith("ppt/comments/comment") and norm.endswith(".xml")) or "presentationml.comments+xml" in ct:
            if actual not in comment_parts:
                comment_parts.append(actual)
        elif norm == "ppt/commentauthors.xml" or "presentationml.commentauthors+xml" in ct:
            if actual not in comment_author_parts:
                comment_author_parts.append(actual)
        elif (
            (norm.startswith("ppt/charts/chart") and norm.endswith(".xml") and "/_rels/" not in norm)
            or "drawingml.chart+xml" in ct
        ):
            if actual not in chart_parts:
                chart_parts.append(actual)

    return meta, slide_parts, comment_parts, comment_author_parts, chart_parts


def _extract_pptx_info(raw: bytes) -> tuple[list[str], _OoxmlPackageMeta]:
    segs: list[str] = []
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        _validate_zip_archive(zf)
        meta, slide_parts, comment_parts, comment_author_parts, chart_parts = _pptx_discover_parts(zf, budget)

        for sp in slide_parts:
            root = ET.fromstring(_safe_zip_read(zf, sp, budget))
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1] == "p":
                    t_nodes = _own_paragraph_text_nodes(el, target_local="t")
                    txt = "".join(t.text or "" for t in t_nodes)
                    if txt.strip():
                        segs.append(txt)

        for cp in comment_parts:
            root = ET.fromstring(_safe_zip_read(zf, cp, budget))
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1] == "text" and el.text and el.text.strip():
                    segs.append(el.text)

        for cap in comment_author_parts:
            root = ET.fromstring(_safe_zip_read(zf, cap, budget))
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1] == "cmAuthor":
                    for attr in ("name", "initials"):
                        v = el.attrib.get(attr, "").strip()
                        if v:
                            segs.append(v)

        for chp in chart_parts:
            root = ET.fromstring(_safe_zip_read(zf, chp, budget))
            segs.extend(_extract_drawing_or_chart_texts(root))

        if meta.core_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.core_props_part, budget))
            segs.extend(_extract_core_props(root))

        if meta.custom_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.custom_props_part, budget))
            segs.extend(_extract_custom_props(root))

        if meta.app_props_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, meta.app_props_part, budget))
            segs.extend(_extract_app_props(root))

        for rp in meta.rels_parts:
            root = ET.fromstring(_safe_zip_read(zf, rp, budget))
            segs.extend(_extract_rels_external_targets(root))

    return segs, meta


def _cloak_pptx_comment_parts(
    zin: zipfile.ZipFile,
    comment_parts: list[str],
    budget: list[int],
    ctx: _DocxPptxCloakContext,
    rebuilt_map: dict[str, bytes],
    mappings: list[CloakMappingItem],
) -> None:
    for cp in comment_parts:
        root = ET.fromstring(_safe_zip_read(zin, cp, budget))
        changed = False
        for el in root.iter():
            if el.tag.rsplit("}", 1)[-1] == "text" and el.text and el.text.strip():
                orig = el.text
                cloaked, c_maps = ctx.cloak_scalar(orig)
                if cloaked != orig:
                    el.text = cloaked
                    mappings.extend(c_maps)
                    changed = True
        if changed:
            rebuilt_map[cp] = _serialize_ooxml(root)


def _cloak_pptx_comment_author_parts(
    zin: zipfile.ZipFile,
    comment_author_parts: list[str],
    budget: list[int],
    ctx: _DocxPptxCloakContext,
    rebuilt_map: dict[str, bytes],
    mappings: list[CloakMappingItem],
) -> None:
    for cap in comment_author_parts:
        root = ET.fromstring(_safe_zip_read(zin, cap, budget))
        changed = False
        for el in root.iter():
            if el.tag.rsplit("}", 1)[-1] != "cmAuthor":
                continue
            for attr in ("name", "initials"):
                orig_a = el.attrib.get(attr, "")
                if orig_a.strip():
                    cloaked, a_maps = ctx.cloak_scalar(orig_a)
                    if cloaked != orig_a:
                        el.attrib[attr] = cloaked
                        mappings.extend(a_maps)
                        changed = True
        if changed:
            rebuilt_map[cap] = _serialize_ooxml(root)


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
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile
    ctx = _DocxPptxCloakContext(vault, scaler, decision_engine, policy, cell_prof, scan_cache)
    state = _DocxPptxRebuildState()

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        _validate_zip_archive(zin)
        meta, slide_parts, comment_parts, comment_author_parts, chart_parts = _pptx_discover_parts(zin, budget)
        rebuilt_map: dict[str, bytes] = dict(rebuilt_embeddings)

        _cloak_paragraph_parts(
            zin,
            slide_parts,
            budget,
            ctx,
            state,
            rebuilt_map,
            numeric_profile=cell_prof,
            target_locals=("t",),
            require_namespaced_p=False,
        )
        _cloak_pptx_comment_parts(zin, comment_parts, budget, ctx, rebuilt_map, state.mappings)
        _cloak_pptx_comment_author_parts(zin, comment_author_parts, budget, ctx, rebuilt_map, state.mappings)
        _cloak_chart_parts(zin, chart_parts, budget, ctx, state.last_tier, rebuilt_map, state.mappings)
        _cloak_common_package_props(zin, meta, budget, ctx, rebuilt_map, state.mappings)
        _cloak_rels_parts(zin, meta.rels_parts, budget, ctx, rebuilt_map, state.mappings)
        _write_rebuilt_zip(zin, zout, rebuilt_map, budget)

    return (
        out_buf.getvalue(),
        state.mappings,
        state.preview_segs,
        state.last_eff_prof,
        state.last_scale,
        state.last_tier,
        state.any_rep,
    )
