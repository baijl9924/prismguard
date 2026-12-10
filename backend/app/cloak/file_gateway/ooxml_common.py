"""Shared OOXML ZIP-bomb/XXE guards, metadata traversal, rels/customProps/drawings cloaking."""

from __future__ import annotations

import re
import zipfile
from typing import Any

import defusedxml.ElementTree as ET

from app.cloak.file_gateway.common import (
    MAX_ZIP_MEMBERS,
    MAX_ZIP_RATIO,
    MAX_ZIP_UNCOMPRESSED_BYTES,
    _CORE_PROP_TAGS,
    _OoxmlPackageMeta,
    _PURE_NUMBER_RE,
    _fast_l1_oss_scan,
    _norm_zip_path,
    _scale_pure_numeric_cell_fast,
)
from app.cloak.scaler import ConformalScaler
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


# ---------------------------------------------------------------------------

def _validate_zip_archive(zf: zipfile.ZipFile) -> None:
    """Reject Zip Bombs, absurd member counts, and encrypted ZIP entries BEFORE reading any member."""
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_MEMBERS:
        raise ValueError(f"Zip Bomb 防护拦截：压缩包成员数超限 ({len(infos)} > {MAX_ZIP_MEMBERS})")
    total_uncompressed = 0
    for info in infos:
        if info.flag_bits & 0x1:
            raise ValueError("检测到加密 ZIP 成员，已拒绝解析")
        if info.file_size > MAX_ZIP_UNCOMPRESSED_BYTES:
            raise ValueError(
                f"Zip Bomb 防护拦截：单成员解压体积 {info.file_size} 字节超过 32MB 上限 ({info.filename})"
            )
        total_uncompressed += max(0, info.file_size)
        if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
            raise ValueError(
                f"Zip Bomb 防护拦截：累计解压体积 {total_uncompressed} 字节超过 32MB 上限"
            )
        if info.file_size >= 16384:
            comp = max(1, info.compress_size)
            ratio = info.file_size / comp
            if ratio > MAX_ZIP_RATIO:
                raise ValueError(
                    f"Zip Bomb 防护拦截：成员 {info.filename} 压缩比 {ratio:.1f}x 超过 {MAX_ZIP_RATIO:.0f}x 上限"
                )


def _safe_zip_read(zf: zipfile.ZipFile, name: str, budget: list[int]) -> bytes:
    """Bounded streaming read from a ZIP member (defeats forged ZIP header file_size)."""
    chunks: list[bytes] = []
    read_len = 0
    with zf.open(name, "r") as fp:
        while True:
            blk = fp.read(65536)
            if not blk:
                break
            read_len += len(blk)
            budget[0] -= len(blk)
            if budget[0] < 0 or read_len > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise ValueError(f"Zip Bomb 防护拦截：流式解压 {name} 超过 32MB 安全上限")
            chunks.append(blk)
    return b"".join(chunks)


def _scan_ooxml_package_meta(zf: zipfile.ZipFile, budget: list[int]) -> _OoxmlPackageMeta:
    """Discover all OOXML parts case-insensitively using both ZIP member paths and [Content_Types].xml."""
    meta = _OoxmlPackageMeta()
    for info in zf.infolist():
        if info.is_dir():
            continue
        actual = info.filename
        norm = _norm_zip_path(actual)
        meta.norm_to_actual[norm] = actual

    meta.content_types_part = meta.norm_to_actual.get("[content_types].xml")
    if meta.content_types_part is not None:
        try:
            ct_root = ET.fromstring(_safe_zip_read(zf, meta.content_types_part, budget))
            for child in ct_root.iter():
                local = child.tag.rsplit("}", 1)[-1].lower()
                if local == "override":
                    pn = _norm_zip_path(child.attrib.get("PartName", ""))
                    ct = child.attrib.get("ContentType", "").strip().lower()
                    if pn and ct:
                        meta.content_types[pn] = ct
        except Exception:
            pass

    for norm, actual in sorted(meta.norm_to_actual.items()):
        ct = meta.content_types.get(norm, "")
        if norm == "docprops/core.xml" or "core-properties+xml" in ct:
            meta.core_props_part = actual
        elif norm == "docprops/custom.xml" or "custom-properties+xml" in ct:
            meta.custom_props_part = actual
        elif norm.endswith(".rels"):
            meta.rels_parts.append(actual)
        elif (
            norm.startswith("word/embeddings/")
            or norm.startswith("xl/embeddings/")
            or norm.startswith("ppt/embeddings/")
        ):
            meta.embedding_parts.append(actual)
        elif (
            norm.startswith("word/media/")
            or norm.startswith("xl/media/")
            or norm.startswith("ppt/media/")
        ):
            meta.media_parts.append(actual)

    return meta


def _extract_rels_external_targets(root: Any) -> list[str]:
    targets: list[str] = []
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] != "Relationship":
            continue
        tmode = el.attrib.get("TargetMode", "").strip().lower()
        target = el.attrib.get("Target", "").strip()
        if not target:
            continue
        if tmode == "external" or target.lower().startswith(("http://", "https://", "mailto:", "ftp://")):
            targets.append(target)
    return targets


def _cloak_rels_external_targets(
    root: Any,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cell_prof: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
) -> tuple[bool, list[CloakMappingItem]]:
    changed = False
    maps: list[CloakMappingItem] = []
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] != "Relationship":
            continue
        tmode = el.attrib.get("TargetMode", "").strip().lower()
        target = el.attrib.get("Target", "")
        if not target.strip():
            continue
        if tmode == "external" or target.lower().startswith(("http://", "https://", "mailto:", "ftp://")):
            t_l1 = _fast_l1_oss_scan(target, decision_engine, policy, scan_cache)
            cr = scaler.cloak_text(target, t_l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
            if cr.cloaked_text != target:
                el.attrib["Target"] = cr.cloaked_text
                maps.extend(cr.mappings)
                changed = True
    return changed, maps


def _extract_custom_props(root: Any) -> list[str]:
    segs: list[str] = []
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] == "property":
            pname = el.attrib.get("name", "").strip()
            vals = [ch.text.strip() for ch in el if ch.text and ch.text.strip()]
            if pname and vals:
                segs.append(f"{pname}: {' '.join(vals)}")
            elif vals:
                segs.extend(vals)
            elif pname:
                segs.append(pname)
    return segs


def _cloak_custom_props(
    root: Any,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cell_prof: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
) -> tuple[bool, list[CloakMappingItem]]:
    changed = False
    maps: list[CloakMappingItem] = []
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] == "property":
            pname = el.attrib.get("name", "")
            if pname.strip():
                p_l1 = _fast_l1_oss_scan(pname, decision_engine, policy, scan_cache)
                cr_n = scaler.cloak_text(pname, p_l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
                if cr_n.cloaked_text != pname:
                    el.attrib["name"] = cr_n.cloaked_text
                    maps.extend(cr_n.mappings)
                    changed = True
            for ch in el:
                if ch.text and ch.text.strip():
                    orig_v = ch.text
                    v_l1 = _fast_l1_oss_scan(orig_v, decision_engine, policy, scan_cache)
                    cr_v = scaler.cloak_text(orig_v, v_l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
                    if cr_v.cloaked_text != orig_v:
                        ch.text = cr_v.cloaked_text
                        maps.extend(cr_v.mappings)
                        changed = True
    return changed, maps


def _extract_drawing_or_chart_texts(root: Any) -> list[str]:
    """Extract paragraph text (<a:p><a:r><a:t>) AND chart cached string values (<c:strCache>/<c:strLit> <c:v>)."""
    segs: list[str] = []
    for el in root.iter():
        local = el.tag.rsplit("}", 1)[-1]
        if local == "p":
            txt = "".join(t.text for t in el.iter() if t.tag.rsplit("}", 1)[-1] == "t" and t.text)
            if txt.strip():
                segs.append(txt)
        elif local in {"strCache", "strLit"}:
            for v_el in el.iter():
                if v_el.tag.rsplit("}", 1)[-1] == "v" and v_el.text and v_el.text.strip():
                    segs.append(v_el.text)
    return segs


def _cloak_drawing_or_chart_xml(
    root: Any,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cell_prof: NumericCloakProfile,
    tier_label: str,
    scan_cache: dict[str, L1ScanOutput],
    *,
    default_chart_unit: str | None = None,
) -> tuple[bool, list[CloakMappingItem]]:
    changed = False
    maps: list[CloakMappingItem] = []
    for el in root.iter():
        local = el.tag.rsplit("}", 1)[-1]
        if local == "p":
            t_nodes = [t for t in el.iter() if t.tag.rsplit("}", 1)[-1] == "t"]
            orig = "".join(t.text or "" for t in t_nodes)
            if orig.strip() and t_nodes:
                l1 = _fast_l1_oss_scan(orig, decision_engine, policy, scan_cache)
                cr = scaler.cloak_text(orig, l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
                if cr.cloaked_text != orig:
                    t_nodes[0].text = cr.cloaked_text
                    for extra in t_nodes[1:]:
                        extra.text = ""
                    maps.extend(cr.mappings)
                    changed = True
        elif local in {"strCache", "strLit"}:
            for v_el in el.iter():
                if v_el.tag.rsplit("}", 1)[-1] == "v" and v_el.text and v_el.text.strip():
                    orig = v_el.text
                    l1 = _fast_l1_oss_scan(orig, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(orig, l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
                    if cr.cloaked_text != orig:
                        v_el.text = cr.cloaked_text
                        maps.extend(cr.mappings)
                        changed = True
        elif local in {"numCache", "numLit"} and default_chart_unit and vault.factor_locked:
            for v_el in el.iter():
                if v_el.tag.rsplit("}", 1)[-1] == "v" and v_el.text and _PURE_NUMBER_RE.match(v_el.text):
                    scaled_str, s_maps = _scale_pure_numeric_cell_fast(
                        v_el.text, default_chart_unit, vault, tier_label
                    )
                    if s_maps:
                        v_el.text = scaled_str.replace(",", "")
                        maps.extend(s_maps)
                        changed = True
    return changed, maps

