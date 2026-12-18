"""Top-level multi-format document cloak dispatcher (V4.0: cached vault_getter, row-wise CSV/XLSX, PDF security)."""

from __future__ import annotations

import csv
import io
import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.cloak.file_gateway.common import (
    MAX_JSON_DEPTH,
    MAX_UPLOAD_BYTES,
    SUPPORTED_EXTENSIONS,
    DocumentCloakOutput,
    _EncryptedPDFError,
    _OoxmlPackageMeta,
    _PURE_NUMBER_RE,
    _XlsxInfo,
    _cloaked_name,
    _decode_text_bytes,
    _fast_l1_oss_scan,
    _lock_numeric_scale_factor,
    _make_fail_closed_block,
    _scale_pure_numeric_cell_fast,
)
from app.cloak.file_gateway.docx_pptx import (
    _extract_docx_info,
    _extract_pptx_info,
    _rebuild_docx,
    _rebuild_pptx,
)
from app.cloak.file_gateway.inspector import (
    _inspect_document_segments,
    _process_ooxml_embeddings,
)
from app.cloak.file_gateway.pdf_handler import (
    PdfInspectData,
    _pdf_has_obfuscated_encrypt,
    inspect_pdf_document,
)
from app.cloak.file_gateway.tabular_json import (
    _check_json_nesting_depth,
    _cloak_json_tree,
    _detect_csv_layout,
    _extract_json_segments,
)
from app.cloak.file_gateway.xlsx_extract import _extract_xlsx_info
from app.cloak.file_gateway.xlsx_rebuild import _rebuild_xlsx
from app.cloak.scaler import UNIT_SPECS, ConformalScaler, lookup_unit_spec
from app.cloak.vault import SessionVault, detect_reporting_intent
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.engine.smuggling_guard import detect_encrypted_file
from app.schemas import CloakMappingItem, PolicyMode


def process_document_cloak(
    *,
    filename: str,
    raw_bytes: bytes,
    decision_engine: PolicyDecisionEngine,
    scaler: ConformalScaler,
    vault_getter,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None = None,
    numeric_profile: NumericCloakProfile | None = None,
    session_id: str | None = None,
) -> DocumentCloakOutput:
    """Inspect and conformally cloak an uploaded document or spreadsheet.

    Caches the acquired `SessionVault` across recursive embedded OOXML objects + the outer document
    so `acquire_vault_checked` is invoked AT MOST ONCE per upload (prevents double-acquire HTTP 403!).
    """
    vault_cache: dict[str, SessionVault] = {}

    def _cached_vault_getter(sid: str) -> SessionVault:
        existing = vault_cache.get(sid)
        if existing is not None:
            return existing
        v = vault_getter(sid)
        vault_cache[sid] = v
        return v

    return _process_document_cloak_internal(
        filename=filename,
        raw_bytes=raw_bytes,
        decision_engine=decision_engine,
        scaler=scaler,
        vault_getter=_cached_vault_getter,
        policy=policy,
        mode_override=mode_override,
        numeric_profile=numeric_profile,
        session_id=session_id,
        depth=0,
    )


@dataclass
class _ExtractedDocument:
    content_type: str
    segments: list[str]
    raw_text: str = ""
    ooxml_meta: _OoxmlPackageMeta | None = None
    xlsx_info: _XlsxInfo | None = None
    pdf_info: PdfInspectData | None = None
    csv_rows: list[list[str]] | None = None
    csv_header_row: int = 0
    csv_col_units: dict[int, str] = field(default_factory=dict)
    csv_row_units: dict[int, str] = field(default_factory=dict)
    csv_label_col_idx: int = -1
    csv_immune_cols: set[int] = field(default_factory=set)
    csv_family_values: list[tuple[str, float]] = field(default_factory=list)
    json_obj: Any = None
    json_family_values: list[tuple[str, float]] = field(default_factory=list)


@dataclass
class _CloakRenderResult:
    cloaked_bytes: bytes
    preview_cloaked: str
    mappings: list[CloakMappingItem] = field(default_factory=list)
    effective_profile: str = "wide_anonymous"
    scale_factor: float | None = None
    magnitude_tier: str = ""
    reporting_intent: bool = False
    content_type_override: str | None = None


def _guard_encrypted_upload(
    filename: str,
    ext: str,
    raw_bytes: bytes,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> DocumentCloakOutput | None:
    t_enc = time.perf_counter()
    enc_reason = detect_encrypted_file(filename, raw_bytes)
    if not enc_reason and ext == ".pdf" and _pdf_has_obfuscated_encrypt(raw_bytes):
        enc_reason = "检测到加密/密码保护 PDF（含十六进制混淆 /Encrypt 字典）"
    if not enc_reason:
        return None
    enc_ms = round((time.perf_counter() - t_enc) * 1000.0, 3)
    return _make_fail_closed_block(
        filename=filename,
        ext=ext,
        policy=policy,
        mode_override=mode_override,
        risk_category="encrypted_file_bypass",
        reason=enc_reason,
        preview_orig="[已触发加密文件 Fail-Closed 熔断 · 网关拒绝放行不可审计的加密容器]",
        preview_cloaked="[BLOCKED AT INGRESS — ENCRYPTED FILE — 0 BYTES EGRESS]",
        elapsed_ms=enc_ms,
    )


def _resolve_csv_cell_unit(ri: int, ci: int, doc: _ExtractedDocument) -> str | None:
    if ci in doc.csv_immune_cols:
        return None
    if ri > doc.csv_header_row and ci in doc.csv_col_units:
        return doc.csv_col_units[ci]
    if ri in doc.csv_row_units and ci > doc.csv_label_col_idx:
        return doc.csv_row_units[ri]
    return None


def _extract_pdf_document(
    filename: str,
    ext: str,
    raw_bytes: bytes,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> tuple[_ExtractedDocument | None, DocumentCloakOutput | None]:
    content_type = "application/pdf"
    try:
        pdf_info = inspect_pdf_document(raw_bytes)
    except _EncryptedPDFError as enc_exc:
        return None, _make_fail_closed_block(
            filename=filename,
            ext=ext,
            policy=policy,
            mode_override=mode_override,
            risk_category="encrypted_file_bypass",
            reason=str(enc_exc),
            preview_orig="[已触发加密 PDF Fail-Closed 熔断]",
            preview_cloaked="[BLOCKED AT INGRESS — ENCRYPTED PDF — 0 BYTES EGRESS]",
            content_type=content_type,
        )

    raw_text = pdf_info.full_text
    if pdf_info.has_opaque_embedded_files:
        return None, _make_fail_closed_block(
            filename=filename,
            ext=ext,
            policy=policy,
            mode_override=mode_override,
            risk_category="embedded_object_fail_closed",
            reason="检测到 PDF 内嵌不可审计二进制附件（/EmbeddedFiles），按 Fail-Closed 阻断",
            preview_orig="[PDF 内嵌二进制附件 · Fail-Closed 阻断]",
            preview_cloaked="[BLOCKED AT INGRESS — PDF EMBEDDED FILE — 0 BYTES EGRESS]",
            content_type=content_type,
        )

    # Detect BOTH pure image PDFs AND mixed image + sparse-text PDFs under multimodal_image_guard == "block"!
    if policy.multimodal_image_guard == "block" and (
        pdf_info.has_low_text_image_page
        or (not raw_text.strip() and (pdf_info.image_count > 0 or b"/Image" in raw_bytes))
    ):
        return None, _make_fail_closed_block(
            filename=filename,
            ext=ext,
            policy=policy,
            mode_override=mode_override,
            risk_category="multimodal_image_bypass",
            reason=(
                f"检测到含扫描/内嵌图像页的 PDF（共 {max(1, pdf_info.image_count)} 处 /Image 对象且文本密度偏低）"
                "且多模态图像守卫处于 block 模式，已按 Fail-Closed 拦截"
            ),
            preview_orig="[图像/图文混合 PDF · 多模态守卫 Fail-Closed 阻断]",
            preview_cloaked="[BLOCKED AT INGRESS — IMAGE PDF — 0 BYTES EGRESS]",
            content_type=content_type,
        )

    segments = [ln for ln in raw_text.splitlines() if ln.strip()]
    return _ExtractedDocument(
        content_type=content_type,
        segments=segments,
        raw_text=raw_text,
        pdf_info=pdf_info,
    ), None


def _extract_csv_document(raw_bytes: bytes) -> _ExtractedDocument:
    raw_text = _decode_text_bytes(raw_bytes)
    csv_rows = list(csv.reader(io.StringIO(raw_text)))
    doc = _ExtractedDocument(
        content_type="text/csv; charset=utf-8",
        segments=[],
        raw_text=raw_text,
        csv_rows=csv_rows,
    )
    if csv_rows:
        (
            doc.csv_header_row,
            doc.csv_col_units,
            doc.csv_row_units,
            doc.csv_label_col_idx,
            doc.csv_immune_cols,
        ) = _detect_csv_layout(csv_rows)

    for ri, row in enumerate(csv_rows):
        if not any(c.strip() for c in row):
            continue
        annotated: list[str] = []
        row_has_fin = False
        for ci, cell in enumerate(row):
            eff_u = _resolve_csv_cell_unit(ri, ci, doc)
            if eff_u is not None and _PURE_NUMBER_RE.match(cell):
                row_has_fin = True
                annotated.append(f"{cell.strip()}{eff_u}")
                fam, mult = lookup_unit_spec(eff_u) or UNIT_SPECS.get(eff_u, ("CNY", 1.0))
                try:
                    doc.csv_family_values.append((fam, abs(float(cell.strip().replace(",", ""))) * mult))
                except ValueError:
                    pass
            else:
                annotated.append(cell)
        if row_has_fin:
            doc.segments.append(f"内部财务表格行: {', '.join(annotated)}")
        else:
            doc.segments.append(", ".join(row))
    return doc


def _extract_json_document(raw_bytes: bytes) -> _ExtractedDocument:
    raw_text = _decode_text_bytes(raw_bytes)
    _check_json_nesting_depth(raw_text, max_depth=MAX_JSON_DEPTH)
    try:
        json_obj = json.loads(raw_text)
    except RecursionError as rec_exc:
        raise ValueError(f"JSON 嵌套深度超过安全上限 ({MAX_JSON_DEPTH} 层)，已拒绝解析") from rec_exc
    segments: list[str] = []
    family_values: list[tuple[str, float]] = []
    _extract_json_segments(json_obj, segments, family_values, max_depth=MAX_JSON_DEPTH)
    return _ExtractedDocument(
        content_type="application/json; charset=utf-8",
        segments=segments,
        raw_text=raw_text,
        json_obj=json_obj,
        json_family_values=family_values,
    )


def _extract_document_by_format(
    filename: str,
    ext: str,
    raw_bytes: bytes,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> tuple[_ExtractedDocument | None, DocumentCloakOutput | None]:
    if ext == ".docx":
        segments, ooxml_meta = _extract_docx_info(raw_bytes)
        return _ExtractedDocument(
            content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            segments=segments,
            ooxml_meta=ooxml_meta,
        ), None
    if ext == ".pptx":
        segments, ooxml_meta = _extract_pptx_info(raw_bytes)
        return _ExtractedDocument(
            content_type="application/vnd.openxmlformats-officedocument.presentationml.presentation",
            segments=segments,
            ooxml_meta=ooxml_meta,
        ), None
    if ext == ".xlsx":
        xlsx_info, ooxml_meta = _extract_xlsx_info(raw_bytes)
        return _ExtractedDocument(
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            segments=xlsx_info.inspect_segs,
            ooxml_meta=ooxml_meta,
            xlsx_info=xlsx_info,
        ), None
    if ext == ".pdf":
        return _extract_pdf_document(filename, ext, raw_bytes, policy, mode_override)
    if ext == ".csv":
        return _extract_csv_document(raw_bytes), None
    if ext == ".json":
        return _extract_json_document(raw_bytes), None

    raw_text = _decode_text_bytes(raw_bytes)
    segments = [ln for ln in raw_text.splitlines() if ln.strip()]
    return _ExtractedDocument(
        content_type="text/plain; charset=utf-8",
        segments=segments,
        raw_text=raw_text,
    ), None


def _guard_ooxml_media(
    filename: str,
    ext: str,
    doc: _ExtractedDocument,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> DocumentCloakOutput | None:
    if doc.ooxml_meta is None or not doc.ooxml_meta.media_parts or policy.multimodal_image_guard != "block":
        return None
    media_cnt = len(doc.ooxml_meta.media_parts)
    return _make_fail_closed_block(
        filename=filename,
        ext=ext,
        policy=policy,
        mode_override=mode_override,
        risk_category="multimodal_image_bypass",
        reason=(
            f"多模态图像守卫(block)拦截：文档 {filename} 含 {media_cnt} 个未脱敏内嵌媒体文件"
            "（防止截图/公式图片绕过文本脱敏，0 字节外发）"
        ),
        preview_orig=f"[文档含 {media_cnt} 处内嵌图片媒体 · 多模态守卫 Fail-Closed 阻断]",
        preview_cloaked="[BLOCKED AT INGRESS — DOCUMENT MEDIA GUARD — 0 BYTES EGRESS]",
        content_type=doc.content_type,
        segments_scanned=len(doc.segments),
    )


def _build_original_preview(ext: str, doc: _ExtractedDocument, segments: list[str]) -> str:
    if ext in {".csv", ".json"}:
        return doc.raw_text[:2200]
    if ext == ".xlsx" and doc.xlsx_info is not None and doc.xlsx_info.preview_rows:
        return "\n".join(doc.xlsx_info.preview_rows[:24])[:2200]
    return "\n".join(segments[:24])[:2200]


def _dedupe_mappings(*groups: list[CloakMappingItem]) -> list[CloakMappingItem]:
    all_mappings: list[CloakMappingItem] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for group in groups:
        for item in group:
            key = (item.kind, item.original, item.cloaked)
            if key not in seen_keys:
                seen_keys.add(key)
                all_mappings.append(item)
    return all_mappings


def _cloak_xlsx_document(
    raw_bytes: bytes,
    xlsx_info: _XlsxInfo,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
    rebuilt_embeddings: dict[str, bytes],
) -> _CloakRenderResult:
    has_rep, _ = detect_reporting_intent("\n".join(xlsx_info.shared_strings[:40]))
    any_reporting = has_rep
    last_scale_factor: float | None = None
    last_effective_profile = "wide_anonymous"
    last_tier = ""
    tier_lbl = ""

    if xlsx_info.all_family_values:
        last_scale_factor, last_effective_profile, tier_lbl = _lock_numeric_scale_factor(
            vault, xlsx_info.all_family_values, eff_profile, has_rep
        )
        last_tier = tier_lbl

    mappings: list[CloakMappingItem] = []
    shared_cloaked: list[str] = []
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile
    for s_item in xlsx_info.shared_strings:
        if not s_item.strip():
            shared_cloaked.append(s_item)
            continue
        s_l1 = _fast_l1_oss_scan(s_item, decision_engine, policy, scan_cache)
        cr = scaler.cloak_text(
            s_item,
            s_l1,
            vault,
            numeric_profile=cell_prof,
            append_delegation_brief=False,
            policy=policy,
            cross_session_budget_limit=0,
        )
        shared_cloaked.append(cr.cloaked_text)
        last_effective_profile = cr.effective_profile
        if cr.scale_factor is not None:
            last_scale_factor = cr.scale_factor
        if cr.magnitude_tier:
            last_tier = cr.magnitude_tier
        if cr.reporting_intent:
            any_reporting = True
        mappings.extend(cr.mappings)

    cloaked_bytes, extra_maps, cloaked_preview_rows = _rebuild_xlsx(
        raw_bytes,
        shared_cloaked,
        xlsx_info,
        vault,
        scaler,
        decision_engine,
        policy,
        eff_profile,
        last_tier or tier_lbl,
        scan_cache,
        rebuilt_embeddings,
    )
    mappings.extend(extra_maps)
    if last_scale_factor is None and extra_maps:
        last_scale_factor = extra_maps[0].factor
    preview = (
        "\n".join(cloaked_preview_rows[:24])[:2200]
        if cloaked_preview_rows
        else "\n".join(shared_cloaked[:24])[:2200]
    )
    return _CloakRenderResult(
        cloaked_bytes=cloaked_bytes,
        preview_cloaked=preview,
        mappings=mappings,
        effective_profile=last_effective_profile,
        scale_factor=last_scale_factor,
        magnitude_tier=last_tier,
        reporting_intent=any_reporting,
    )


def _cloak_csv_text_cell(
    cell: str,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cell_prof: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
    cell_cloak_cache: dict[str, tuple[str, list[CloakMappingItem]]],
    state: _CloakRenderResult,
) -> tuple[str, list[CloakMappingItem]]:
    if vault.factor_locked and cell in cell_cloak_cache:
        return cell_cloak_cache[cell]

    cell_l1 = _fast_l1_oss_scan(cell, decision_engine, policy, scan_cache)
    if not (cell_l1.entity_hits or cell_l1.pii_hits or cell_l1.finance_num_hits):
        c_txt, c_maps = cell, []
    else:
        cr = scaler.cloak_text(
            cell,
            cell_l1,
            vault,
            numeric_profile=cell_prof,
            append_delegation_brief=False,
            policy=policy,
            cross_session_budget_limit=0,
        )
        c_txt, c_maps = cr.cloaked_text, cr.mappings
        state.effective_profile = cr.effective_profile
        if cr.scale_factor is not None:
            state.scale_factor = cr.scale_factor
        if cr.magnitude_tier:
            state.magnitude_tier = cr.magnitude_tier
        if cr.reporting_intent:
            state.reporting_intent = True

    if vault.factor_locked and len(cell_cloak_cache) < 2048:
        cell_cloak_cache[cell] = (c_txt, c_maps)
    return c_txt, c_maps


def _cloak_csv_document(
    doc: _ExtractedDocument,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
) -> _CloakRenderResult:
    assert doc.csv_rows is not None
    has_rep, _ = detect_reporting_intent(doc.raw_text[:2000])
    state = _CloakRenderResult(cloaked_bytes=b"", preview_cloaked="", reporting_intent=has_rep)
    tier_lbl = ""
    if doc.csv_family_values:
        state.scale_factor, state.effective_profile, tier_lbl = _lock_numeric_scale_factor(
            vault, doc.csv_family_values, eff_profile, has_rep
        )
        state.magnitude_tier = tier_lbl

    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile
    cell_cloak_cache: dict[str, tuple[str, list[CloakMappingItem]]] = {}
    buf = io.StringIO()
    writer = csv.writer(buf)

    for ri, row in enumerate(doc.csv_rows):
        if not any(c.strip() for c in row):
            writer.writerow(row)
            continue
        cloaked_row: list[str] = []
        for ci, cell in enumerate(row):
            if not cell.strip():
                cloaked_row.append(cell)
                continue
            eff_u = _resolve_csv_cell_unit(ri, ci, doc)
            if eff_u is not None and _PURE_NUMBER_RE.match(cell):
                scaled_str, maps = _scale_pure_numeric_cell_fast(cell, eff_u, vault, state.magnitude_tier or tier_lbl)
                cloaked_row.append(scaled_str)
                state.mappings.extend(maps)
                if maps and maps[0].factor is not None:
                    state.scale_factor = maps[0].factor
            else:
                c_txt, c_maps = _cloak_csv_text_cell(
                    cell, vault, scaler, decision_engine, policy, cell_prof, scan_cache, cell_cloak_cache, state
                )
                cloaked_row.append(c_txt)
                state.mappings.extend(c_maps)
        writer.writerow(cloaked_row)

    cloaked_csv_text = buf.getvalue()
    state.cloaked_bytes = cloaked_csv_text.encode("utf-8-sig")
    state.preview_cloaked = cloaked_csv_text[:2200]
    return state


def _cloak_json_document(
    doc: _ExtractedDocument,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
) -> _CloakRenderResult:
    has_rep, _ = detect_reporting_intent(doc.raw_text[:2000])
    last_scale_factor: float | None = None
    last_effective_profile = "wide_anonymous"
    last_tier = ""
    tier_lbl = ""
    if doc.json_family_values:
        last_scale_factor, last_effective_profile, tier_lbl = _lock_numeric_scale_factor(
            vault, doc.json_family_values, eff_profile, has_rep
        )
        last_tier = tier_lbl

    json_maps: list[CloakMappingItem] = []
    rebuilt = _cloak_json_tree(
        doc.json_obj,
        vault,
        scaler,
        decision_engine,
        policy,
        eff_profile,
        last_tier or tier_lbl,
        json_maps,
        scan_cache,
        max_depth=MAX_JSON_DEPTH,
    )
    if last_scale_factor is None and vault.factor_locked:
        last_scale_factor = vault.scale_factor
        last_effective_profile = vault.numeric_profile
    cloaked_json_text = json.dumps(rebuilt, ensure_ascii=False, indent=2)
    return _CloakRenderResult(
        cloaked_bytes=cloaked_json_text.encode("utf-8"),
        preview_cloaked=cloaked_json_text[:2200],
        mappings=json_maps,
        effective_profile=last_effective_profile,
        scale_factor=last_scale_factor,
        magnitude_tier=last_tier,
        reporting_intent=has_rep,
    )


def _cloak_plain_text_document(
    ext: str,
    raw_text: str,
    segments: list[str],
    seg_l1_list: list[L1ScanOutput],
    vault: SessionVault,
    scaler: ConformalScaler,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
) -> _CloakRenderResult:
    """Cloak .txt, .md, and unencrypted .pdf extracted text cleanly line-by-line (no per-line brief spam)."""
    cloaked_segments: list[str] = []
    mappings: list[CloakMappingItem] = []
    last_effective_profile = "wide_anonymous"
    last_scale_factor: float | None = None
    last_tier = ""
    any_reporting = False

    for seg, seg_l1 in zip(segments, seg_l1_list):
        if not seg.strip():
            cloaked_segments.append(seg)
            continue
        c_res = scaler.cloak_text(
            seg,
            seg_l1,
            vault,
            numeric_profile=eff_profile,
            append_delegation_brief=False,
            policy=policy,
        )
        cloaked_segments.append(c_res.cloaked_text)
        last_effective_profile = c_res.effective_profile
        if c_res.scale_factor is not None:
            last_scale_factor = c_res.scale_factor
        if c_res.magnitude_tier:
            last_tier = c_res.magnitude_tier
        if c_res.reporting_intent:
            any_reporting = True
        mappings.extend(c_res.mappings)

    out_lines: list[str] = []
    si = 0
    for ln in raw_text.splitlines():
        if ln.strip() and si < len(cloaked_segments):
            out_lines.append(cloaked_segments[si])
            si += 1
        else:
            out_lines.append(ln)
    cloaked_txt = "\n".join(out_lines)
    return _CloakRenderResult(
        cloaked_bytes=cloaked_txt.encode("utf-8"),
        preview_cloaked=cloaked_txt[:2200],
        mappings=mappings,
        effective_profile=last_effective_profile,
        scale_factor=last_scale_factor,
        magnitude_tier=last_tier,
        reporting_intent=any_reporting,
        content_type_override="text/plain; charset=utf-8" if ext == ".pdf" else None,
    )


def _dispatch_format_cloak(
    ext: str,
    raw_bytes: bytes,
    doc: _ExtractedDocument,
    segments: list[str],
    seg_l1_list: list[L1ScanOutput],
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    scan_cache: dict[str, L1ScanOutput],
    rebuilt_embeddings: dict[str, bytes],
) -> _CloakRenderResult:
    if ext == ".xlsx" and doc.xlsx_info is not None:
        return _cloak_xlsx_document(
            raw_bytes,
            doc.xlsx_info,
            vault,
            scaler,
            decision_engine,
            policy,
            eff_profile,
            scan_cache,
            rebuilt_embeddings,
        )
    if ext == ".docx":
        c_bytes, maps, prev_segs, eff_p, scale, tier, rep = _rebuild_docx(
            raw_bytes, vault, scaler, decision_engine, policy, eff_profile, scan_cache, rebuilt_embeddings
        )
        return _CloakRenderResult(c_bytes, "\n".join(prev_segs[:24])[:2200], maps, eff_p, scale, tier, rep)
    if ext == ".pptx":
        c_bytes, maps, prev_segs, eff_p, scale, tier, rep = _rebuild_pptx(
            raw_bytes, vault, scaler, decision_engine, policy, eff_profile, scan_cache, rebuilt_embeddings
        )
        return _CloakRenderResult(c_bytes, "\n".join(prev_segs[:24])[:2200], maps, eff_p, scale, tier, rep)
    if ext == ".csv" and doc.csv_rows is not None:
        return _cloak_csv_document(doc, vault, scaler, decision_engine, policy, eff_profile, scan_cache)
    if ext == ".json" and doc.json_obj is not None:
        return _cloak_json_document(doc, vault, scaler, decision_engine, policy, eff_profile, scan_cache)
    return _cloak_plain_text_document(
        ext, doc.raw_text, segments, seg_l1_list, vault, scaler, policy, eff_profile
    )


def _process_document_cloak_internal(
    *,
    filename: str,
    raw_bytes: bytes,
    decision_engine: PolicyDecisionEngine,
    scaler: ConformalScaler,
    vault_getter,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
    numeric_profile: NumericCloakProfile | None,
    session_id: str | None,
    depth: int,
) -> DocumentCloakOutput:
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"文件大小超过上限 ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)")

    ext = Path(filename or "document.txt").suffix.lower() or ".txt"

    # 0. Encrypted / Password-Protected File Container Fail-Closed Guard (HTTP 403 + Audit!)
    enc_block = _guard_encrypted_upload(filename, ext, raw_bytes, policy, mode_override)
    if enc_block is not None:
        return enc_block

    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(f"暂不支持格式 {ext}，支持：{', '.join(sorted(SUPPORTED_EXTENSIONS))}")

    # 1. Extract structured text segments by format
    doc, format_block = _extract_document_by_format(filename, ext, raw_bytes, policy, mode_override)
    if format_block is not None:
        return format_block
    assert doc is not None
    content_type = doc.content_type

    # 1.5 OOXML Multimodal Media Guard (`*/media/*` respects `policy.multimodal_image_guard`)
    media_block = _guard_ooxml_media(filename, ext, doc, policy, mode_override)
    if media_block is not None:
        return media_block

    eff_session_id = session_id or f"doc_{uuid.uuid4().hex[:10]}"
    eff_profile = numeric_profile or policy.numeric_cloak_profile

    # 1.6 Recursive inspection & cloaking of OOXML embeddings (word/xl/ppt embeddings/*)
    rebuilt_embeddings: dict[str, bytes] = {}
    emb_mappings: list[CloakMappingItem] = []
    emb_triggered_cloak = False
    if doc.ooxml_meta is not None and doc.ooxml_meta.embedding_parts:
        emb_block, rebuilt_embeddings, emb_mappings, emb_triggered_cloak = _process_ooxml_embeddings(
            raw_bytes=raw_bytes,
            embedding_parts=doc.ooxml_meta.embedding_parts,
            decision_engine=decision_engine,
            scaler=scaler,
            vault_getter=vault_getter,
            policy=policy,
            mode_override=mode_override,
            numeric_profile=numeric_profile,
            session_id=eff_session_id,
            depth=depth,
            parent_filename=filename,
            parent_ext=ext,
            parent_content_type=content_type,
        )
        if emb_block is not None:
            return emb_block

    segments = doc.segments if doc.segments else [""]

    # 2. Multi-layer inspection across all extracted segments (incl. PDF /Annots, /AcroForm, XMP, /EmbeddedFiles)
    inspect_res, seg_l1_list = _inspect_document_segments(segments, decision_engine, policy, mode_override)

    out_name = _cloaked_name(filename, force_ext=".txt" if ext == ".pdf" else None)
    preview_orig = _build_original_preview(ext, doc, segments)

    # 3. Fail-Closed BLOCK -> 0 bytes output, no secret echo
    if inspect_res.action == "BLOCK":
        return DocumentCloakOutput(
            action="BLOCK",
            filename=filename,
            cloaked_filename=out_name,
            file_format=ext.lstrip("."),
            segments_scanned=len(segments),
            inspect_result=inspect_res,
            preview_original="[已触发 Fail-Closed 入口熔断 · 拒绝输出含核心工艺/高熵密钥/编码偷渡的明文预览]",
            preview_cloaked="[BLOCKED AT INGRESS — 0 BYTES EGRESS]",
            cloaked_bytes=b"",
            content_type=content_type,
        )

    # 4. PASS -> clean passthrough (unless an embedded object required cloaking!)
    if inspect_res.action == "PASS" and not emb_triggered_cloak:
        return DocumentCloakOutput(
            action="PASS",
            filename=filename,
            cloaked_filename=filename,
            file_format=ext.lstrip("."),
            segments_scanned=len(segments),
            inspect_result=inspect_res,
            numeric_profile=eff_profile,
            effective_profile="wide_anonymous",
            preview_original=preview_orig,
            preview_cloaked=preview_orig,
            cloaked_bytes=raw_bytes,
            content_type=content_type,
        )

    # 5. CLOAK -> consistent per-document SessionVault across every row/cell/key/paragraph/slide
    t_cloak = time.perf_counter()
    vault: SessionVault = vault_getter(eff_session_id)
    scan_cache: dict[str, L1ScanOutput] = {}
    render = _dispatch_format_cloak(
        ext,
        raw_bytes,
        doc,
        segments,
        seg_l1_list,
        vault,
        scaler,
        decision_engine,
        policy,
        eff_profile,
        scan_cache,
        rebuilt_embeddings,
    )
    if render.content_type_override is not None:
        content_type = render.content_type_override

    all_mappings = _dedupe_mappings(emb_mappings, render.mappings)
    cloak_ms = round((time.perf_counter() - t_cloak) * 1000.0, 3)

    # Zero-Mapping Fail-Closed Guard
    if len(all_mappings) == 0:
        inspect_res.action = "BLOCK"
        inspect_res.safe_reason = (
            "检出无明确替换锚点的敏感改写文档，按 Zero-Mapping Fail-Closed 升级阻断（外发 0 字节）"
        )
        return DocumentCloakOutput(
            action="BLOCK",
            filename=filename,
            cloaked_filename=out_name,
            file_format=ext.lstrip("."),
            segments_scanned=len(segments),
            inspect_result=inspect_res,
            cloak_ms=cloak_ms,
            mapping_count=0,
            mappings=[],
            preview_original="[已触发零映射 Fail-Closed 入口熔断 · 拒绝明文直出无脱敏锚点的敏感文档]",
            preview_cloaked="[BLOCKED FAIL-CLOSED — 0 MAPPINGS — 0 BYTES EGRESS]",
            cloaked_bytes=b"",
            content_type=content_type,
        )

    return DocumentCloakOutput(
        action="CLOAK",
        filename=filename,
        cloaked_filename=out_name,
        file_format=ext.lstrip("."),
        segments_scanned=len(segments),
        inspect_result=inspect_res,
        session_id=eff_session_id,
        restore_token=vault.restore_token,
        scale_factor=render.scale_factor,
        numeric_profile=eff_profile,
        effective_profile=render.effective_profile,
        magnitude_tier=render.magnitude_tier,
        reporting_intent=render.reporting_intent,
        cloak_ms=cloak_ms,
        mapping_count=len(all_mappings),
        mappings=all_mappings,
        preview_original=preview_orig,
        preview_cloaked=render.preview_cloaked,
        cloaked_bytes=render.cloaked_bytes,
        content_type=content_type,
    )
