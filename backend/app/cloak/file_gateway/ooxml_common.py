"""Shared OOXML ZIP-bomb/XXE guards, metadata traversal, appProps/rels/customProps/drawings/charts cloaking."""

from __future__ import annotations

import re
import zipfile
from typing import Any

import defusedxml.ElementTree as ET

from app.cloak.file_gateway.common import (
    MAX_ZIP_MEMBERS,
    MAX_ZIP_RATIO,
    MAX_ZIP_UNCOMPRESSED_BYTES,
    _APP_PROP_TEXT_TAGS,
    _CORE_PROP_TAGS,
    _OoxmlPackageMeta,
    _PURE_NUMBER_RE,
    _XML_SPACE_ATTR,
    _fast_l1_oss_scan,
    _is_immune_header,
    _norm_zip_path,
    _scale_pure_numeric_cell_fast,
)
from app.cloak.scaler import ConformalScaler
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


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
        elif norm == "docprops/app.xml" or "extended-properties+xml" in ct:
            meta.app_props_part = actual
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


def _write_rebuilt_zip(
    zin: zipfile.ZipFile,
    zout: zipfile.ZipFile,
    rebuilt_map: dict[str, bytes],
    budget: list[int],
    *,
    skip_norm_paths: frozenset[str] = frozenset(),
) -> None:
    """Write rebuilt XML parts and stream-copy untouched archive members within the ZIP byte budget."""
    for item in zin.infolist():
        if skip_norm_paths and _norm_zip_path(item.filename) in skip_norm_paths:
            continue
        data = rebuilt_map.get(item.filename)
        if data is None:
            data = _safe_zip_read(zin, item.filename, budget)
        zout.writestr(item, data)


def _extract_core_props(root: Any) -> list[str]:
    """Extract standard Dublin Core / OOXML metadata tags from `docProps/core.xml`."""
    segs: list[str] = []
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] in _CORE_PROP_TAGS and el.text and el.text.strip():
            segs.append(el.text)
    return segs


def _cloak_core_props(
    root: Any,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cell_prof: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
) -> tuple[bool, list[CloakMappingItem]]:
    """Cloak Dublin Core / OOXML metadata tags in `docProps/core.xml`."""
    changed = False
    maps: list[CloakMappingItem] = []
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] in _CORE_PROP_TAGS and el.text and el.text.strip():
            orig = el.text
            p_l1 = _fast_l1_oss_scan(orig, decision_engine, policy, scan_cache)
            cr = scaler.cloak_text(
                orig,
                p_l1,
                vault,
                numeric_profile=cell_prof,
                append_delegation_brief=False,
                policy=policy,
                cross_session_budget_limit=0,
            )
            if cr.cloaked_text != orig:
                el.text = cr.cloaked_text
                maps.extend(cr.mappings)
                changed = True
    return changed, maps


def _extract_app_props(root: Any) -> list[str]:
    """Extract Company, Manager, Template, HyperlinkBase, and TitlesOfParts (`vt:lpstr`) from `docProps/app.xml`."""
    segs: list[str] = []
    for el in root.iter():
        local = el.tag.rsplit("}", 1)[-1]
        if local in _APP_PROP_TEXT_TAGS and el.text and el.text.strip():
            segs.append(el.text.strip())
    return segs


def _cloak_app_props(
    root: Any,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cell_prof: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
    *,
    renamed_sheets: dict[str, str] | None = None,
) -> tuple[bool, list[CloakMappingItem]]:
    changed = False
    maps: list[CloakMappingItem] = []
    sheet_map = renamed_sheets or {}
    for el in root.iter():
        local = el.tag.rsplit("}", 1)[-1]
        if local in _APP_PROP_TEXT_TAGS and el.text and el.text.strip():
            orig = el.text
            if orig in sheet_map and sheet_map[orig] != orig:
                el.text = sheet_map[orig]
                changed = True
                continue
            a_l1 = _fast_l1_oss_scan(orig, decision_engine, policy, scan_cache)
            cr = scaler.cloak_text(
                orig,
                a_l1,
                vault,
                numeric_profile=cell_prof,
                append_delegation_brief=False,
                policy=policy,
                cross_session_budget_limit=0,
            )
            if cr.cloaked_text != orig:
                el.text = cr.cloaked_text
                maps.extend(cr.mappings)
                changed = True
    return changed, maps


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
            cr = scaler.cloak_text(
                target,
                t_l1,
                vault,
                numeric_profile=cell_prof,
                append_delegation_brief=False,
                policy=policy,
                cross_session_budget_limit=0,
            )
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
                cr_n = scaler.cloak_text(
                    pname,
                    p_l1,
                    vault,
                    numeric_profile=cell_prof,
                    append_delegation_brief=False,
                    policy=policy,
                    cross_session_budget_limit=0,
                )
                if cr_n.cloaked_text != pname:
                    el.attrib["name"] = cr_n.cloaked_text
                    maps.extend(cr_n.mappings)
                    changed = True
            for ch in el:
                if ch.text and ch.text.strip():
                    orig_v = ch.text
                    v_l1 = _fast_l1_oss_scan(orig_v, decision_engine, policy, scan_cache)
                    cr_v = scaler.cloak_text(
                        orig_v,
                        v_l1,
                        vault,
                        numeric_profile=cell_prof,
                        append_delegation_brief=False,
                        policy=policy,
                        cross_session_budget_limit=0,
                    )
                    if cr_v.cloaked_text != orig_v:
                        ch.text = cr_v.cloaked_text
                        maps.extend(cr_v.mappings)
                        changed = True
    return changed, maps


def _rewrite_sheet_refs(formula: str, renamed_sheets: dict[str, str]) -> str:
    """Update cross-sheet single-quoted & unquoted references when a worksheet is renamed."""
    if not formula or not renamed_sheets:
        return formula
    out = formula
    for old_name, new_name in sorted(renamed_sheets.items(), key=lambda kv: len(kv[0]), reverse=True):
        if old_name == new_name:
            continue
        old_esc = old_name.replace("'", "''")
        new_esc = new_name.replace("'", "''")
        # 1. Single-quoted sheet references: `'Old Name'!A1` -> `'New Name'!A1`
        out = out.replace(f"'{old_esc}'!", f"'{new_esc}'!")
        # 2. Unquoted sheet references: `OldName!A1` -> `'NewName'!A1` (safe even if new_name has spaces)
        needs_q = bool(re.search(r"[^A-Za-z0-9_\u4e00-\u9fff]", new_name))
        repl_unq = f"'{new_esc}'!" if needs_q else f"{new_name}!"

        def _repl_unquoted(_m: re.Match[str], _r: str = repl_unq) -> str:
            return _r

        out = re.sub(
            rf"(?<![A-Za-z0-9_'\u4e00-\u9fff]){re.escape(old_name)}!",
            _repl_unquoted,
            out,
        )
    return out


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
        elif local == "tx":
            for v_el in el:
                if v_el.tag.rsplit("}", 1)[-1] == "v" and v_el.text and v_el.text.strip():
                    segs.append(v_el.text)
    return segs


def _is_chart_numcache_immune(el: Any, parent_map: dict[Any, Any]) -> bool:
    """Protect X-axis categories (`<c:cat>`, `<c:xVal>`), percentage `<c:formatCode>`, immune series titles,
    and pure 4-digit calendar year sequences in `<c:numCache>` / `<c:numLit>` from scaling!"""
    cur = parent_map.get(el)
    ser_node = None
    while cur is not None:
        loc = cur.tag.rsplit("}", 1)[-1]
        if loc in {"cat", "xVal"}:
            return True
        if loc == "ser" and ser_node is None:
            ser_node = cur
        cur = parent_map.get(cur)

    # Check `<c:formatCode>` inside numCache for percentage formatting (`0%`, `0.00%`)
    for ch in el:
        if ch.tag.rsplit("}", 1)[-1] == "formatCode" and ch.text and "%" in ch.text:
            return True

    # Check parent `<c:ser>` title (`<c:tx>`) for immune metrics (毛利率, 占比, 同比, 良率, etc.)
    if ser_node is not None:
        for ch in ser_node:
            if ch.tag.rsplit("}", 1)[-1] == "tx":
                tx_text = "".join(v.text for v in ch.iter() if v.tag.rsplit("}", 1)[-1] in {"v", "t"} and v.text)
                if tx_text.strip() and _is_immune_header(tx_text):
                    return True

    # Check if all numeric points are 4-digit calendar years (1900..2100)
    vals: list[float] = []
    for v_el in el.iter():
        if v_el.tag.rsplit("}", 1)[-1] == "v" and v_el.text and _PURE_NUMBER_RE.match(v_el.text):
            try:
                vals.append(float(v_el.text.strip().replace(",", "")))
            except ValueError:
                pass
    if vals and all(abs(v - round(v)) < 1e-6 and 1900 <= v <= 2100 for v in vals):
        return True
    return False


def _cloak_ooxml_scalar(
    text: str,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cell_prof: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
) -> tuple[str, list[CloakMappingItem]]:
    l1 = _fast_l1_oss_scan(text, decision_engine, policy, scan_cache)
    cr = scaler.cloak_text(
        text,
        l1,
        vault,
        numeric_profile=cell_prof,
        append_delegation_brief=False,
        policy=policy,
        cross_session_budget_limit=0,
    )
    return cr.cloaked_text, cr.mappings


def _cloak_drawing_paragraph(
    el: Any,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cell_prof: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
    maps: list[CloakMappingItem],
) -> bool:
    t_nodes = [t for t in el.iter() if t.tag.rsplit("}", 1)[-1] == "t"]
    orig = "".join(t.text or "" for t in t_nodes)
    if not (orig.strip() and t_nodes):
        return False
    cloaked, p_maps = _cloak_ooxml_scalar(orig, vault, scaler, decision_engine, policy, cell_prof, scan_cache)
    if cloaked == orig:
        return False
    t_nodes[0].text = cloaked
    t_nodes[0].set(_XML_SPACE_ATTR, "preserve")
    for extra in t_nodes[1:]:
        extra.text = ""
    maps.extend(p_maps)
    return True


def _cloak_value_elements(
    elements: Any,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cell_prof: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
    maps: list[CloakMappingItem],
) -> bool:
    changed = False
    for v_el in elements:
        if v_el.tag.rsplit("}", 1)[-1] == "v" and v_el.text and v_el.text.strip():
            orig = v_el.text
            cloaked, v_maps = _cloak_ooxml_scalar(
                orig, vault, scaler, decision_engine, policy, cell_prof, scan_cache
            )
            if cloaked != orig:
                v_el.text = cloaked
                maps.extend(v_maps)
                changed = True
    return changed


def _cloak_chart_numcache_values(
    el: Any,
    parent_map: dict[Any, Any],
    default_chart_unit: str,
    vault: SessionVault,
    tier_label: str,
    maps: list[CloakMappingItem],
) -> bool:
    if _is_chart_numcache_immune(el, parent_map):
        return False
    changed = False
    for v_el in el.iter():
        if v_el.tag.rsplit("}", 1)[-1] == "v" and v_el.text and _PURE_NUMBER_RE.match(v_el.text):
            scaled_str, s_maps = _scale_pure_numeric_cell_fast(v_el.text, default_chart_unit, vault, tier_label)
            if s_maps:
                v_el.text = scaled_str.replace(",", "")
                maps.extend(s_maps)
                changed = True
    return changed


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
    renamed_sheets: dict[str, str] | None = None,
) -> tuple[bool, list[CloakMappingItem]]:
    changed = False
    maps: list[CloakMappingItem] = []
    parent_map: dict[Any, Any] = {child: parent for parent in root.iter() for child in parent}

    for el in root.iter():
        local = el.tag.rsplit("}", 1)[-1]
        if local == "p":
            if _cloak_drawing_paragraph(el, vault, scaler, decision_engine, policy, cell_prof, scan_cache, maps):
                changed = True
        elif local == "f" and renamed_sheets and el.text:
            rewritten = _rewrite_sheet_refs(el.text, renamed_sheets)
            if rewritten != el.text:
                el.text = rewritten
                changed = True
        elif local in {"strCache", "strLit"}:
            if _cloak_value_elements(el.iter(), vault, scaler, decision_engine, policy, cell_prof, scan_cache, maps):
                changed = True
        elif local == "tx":
            if _cloak_value_elements(el, vault, scaler, decision_engine, policy, cell_prof, scan_cache, maps):
                changed = True
        elif local in {"numCache", "numLit"} and default_chart_unit:
            if _cloak_chart_numcache_values(el, parent_map, default_chart_unit, vault, tier_label, maps):
                changed = True
    return changed, maps
