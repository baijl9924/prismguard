"""Top-level multi-format document cloak dispatcher (V4.0: cached vault_getter, row-wise CSV/XLSX, PDF security)."""

from __future__ import annotations

import csv
import io
import json
import time
import uuid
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
    t_enc = time.perf_counter()
    enc_reason = detect_encrypted_file(filename, raw_bytes)
    if not enc_reason and ext == ".pdf" and _pdf_has_obfuscated_encrypt(raw_bytes):
        enc_reason = "检测到加密/密码保护 PDF（含十六进制混淆 /Encrypt 字典）"
    if enc_reason:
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

    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"暂不支持格式 {ext}，支持：{', '.join(sorted(SUPPORTED_EXTENSIONS))}"
        )

    # 1. Extract structured text segments by format
    csv_rows: list[list[str]] | None = None
    csv_header_row = 0
    csv_col_units: dict[int, str] = {}
    csv_row_units: dict[int, str] = {}
    csv_label_col_idx = -1
    csv_immune_cols: set[int] = set()
    csv_family_values: list[tuple[str, float]] = []
    json_obj: Any = None
    json_family_values: list[tuple[str, float]] = []
    xlsx_info: _XlsxInfo | None = None
    ooxml_meta: _OoxmlPackageMeta | None = None
    pdf_info: PdfInspectData | None = None
    raw_text = ""

    if ext == ".docx":
        content_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        segments, ooxml_meta = _extract_docx_info(raw_bytes)
    elif ext == ".pptx":
        content_type = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        segments, ooxml_meta = _extract_pptx_info(raw_bytes)
    elif ext == ".xlsx":
        content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        xlsx_info, ooxml_meta = _extract_xlsx_info(raw_bytes)
        segments = xlsx_info.inspect_segs
    elif ext == ".pdf":
        content_type = "application/pdf"
        try:
            pdf_info = inspect_pdf_document(raw_bytes)
            raw_text = pdf_info.full_text
        except _EncryptedPDFError as enc_exc:
            return _make_fail_closed_block(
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
        # Fail-Closed on opaque/binary PDF `/EmbeddedFiles` attachments
        if pdf_info.has_opaque_embedded_files:
            return _make_fail_closed_block(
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
            return _make_fail_closed_block(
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
    elif ext == ".csv":
        raw_text = _decode_text_bytes(raw_bytes)
        csv_rows = list(csv.reader(io.StringIO(raw_text)))
        if csv_rows:
            (
                csv_header_row,
                csv_col_units,
                csv_row_units,
                csv_label_col_idx,
                csv_immune_cols,
            ) = _detect_csv_layout(csv_rows)
        segments = []
        for ri, row in enumerate(csv_rows):
            if not any(c.strip() for c in row):
                continue
            annotated: list[str] = []
            row_has_fin = False
            for ci, cell in enumerate(row):
                eff_u: str | None = None
                if ci not in csv_immune_cols:
                    if ri > csv_header_row and ci in csv_col_units:
                        eff_u = csv_col_units[ci]
                    elif ri in csv_row_units and ci > csv_label_col_idx:
                        eff_u = csv_row_units[ri]
                if eff_u is not None and _PURE_NUMBER_RE.match(cell):
                    row_has_fin = True
                    annotated.append(f"{cell.strip()}{eff_u}")
                    fam, mult = lookup_unit_spec(eff_u) or UNIT_SPECS.get(eff_u, ("CNY", 1.0))
                    try:
                        csv_family_values.append((fam, abs(float(cell.strip().replace(",", ""))) * mult))
                    except ValueError:
                        pass
                else:
                    annotated.append(cell)
            if row_has_fin:
                segments.append(f"内部财务表格行: {', '.join(annotated)}")
            else:
                segments.append(", ".join(row))
        content_type = "text/csv; charset=utf-8"
    elif ext == ".json":
        raw_text = _decode_text_bytes(raw_bytes)
        _check_json_nesting_depth(raw_text, max_depth=MAX_JSON_DEPTH)
        try:
            json_obj = json.loads(raw_text)
        except RecursionError as rec_exc:
            raise ValueError(f"JSON 嵌套深度超过安全上限 ({MAX_JSON_DEPTH} 层)，已拒绝解析") from rec_exc
        segments = []
        _extract_json_segments(json_obj, segments, json_family_values, max_depth=MAX_JSON_DEPTH)
        content_type = "application/json; charset=utf-8"
    else:
        raw_text = _decode_text_bytes(raw_bytes)
        segments = [ln for ln in raw_text.splitlines() if ln.strip()]
        content_type = "text/plain; charset=utf-8"

    # 1.5 OOXML Multimodal Media Guard (`*/media/*` respects `policy.multimodal_image_guard`)
    if ooxml_meta is not None and ooxml_meta.media_parts and policy.multimodal_image_guard == "block":
        return _make_fail_closed_block(
            filename=filename,
            ext=ext,
            policy=policy,
            mode_override=mode_override,
            risk_category="multimodal_image_bypass",
            reason=(
                f"多模态图像守卫(block)拦截：文档 {filename} 含 {len(ooxml_meta.media_parts)} 个未脱敏内嵌媒体文件"
                "（防止截图/公式图片绕过文本脱敏，0 字节外发）"
            ),
            preview_orig=f"[文档含 {len(ooxml_meta.media_parts)} 处内嵌图片媒体 · 多模态守卫 Fail-Closed 阻断]",
            preview_cloaked="[BLOCKED AT INGRESS — DOCUMENT MEDIA GUARD — 0 BYTES EGRESS]",
            content_type=content_type,
            segments_scanned=len(segments),
        )

    eff_session_id = session_id or f"doc_{uuid.uuid4().hex[:10]}"
    eff_profile = numeric_profile or policy.numeric_cloak_profile

    # 1.6 Recursive inspection & cloaking of OOXML embeddings (`word/embeddings/*`, `xl/embeddings/*`, `ppt/embeddings/*`)
    rebuilt_embeddings: dict[str, bytes] = {}
    emb_mappings: list[CloakMappingItem] = []
    emb_triggered_cloak = False
    if ooxml_meta is not None and ooxml_meta.embedding_parts:
        emb_block, rebuilt_embeddings, emb_mappings, emb_triggered_cloak = _process_ooxml_embeddings(
            raw_bytes=raw_bytes,
            embedding_parts=ooxml_meta.embedding_parts,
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

    if not segments:
        segments = [""]

    # 2. Multi-layer security inspection across ALL extracted segments (including PDF /Annots, /AcroForm, XMP, /EmbeddedFiles)
    inspect_res, seg_l1_list = _inspect_document_segments(
        segments, decision_engine, policy, mode_override
    )

    out_name = _cloaked_name(filename, force_ext=".txt" if ext == ".pdf" else None)
    if ext == ".csv":
        preview_orig = raw_text[:2200]
    elif ext == ".xlsx" and xlsx_info is not None and xlsx_info.preview_rows:
        preview_orig = "\n".join(xlsx_info.preview_rows[:24])[:2200]
    elif ext == ".json":
        preview_orig = raw_text[:2200]
    else:
        preview_orig = "\n".join(segments[:24])[:2200]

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

    all_mappings: list[CloakMappingItem] = []
    seen_map_keys: set[tuple[str, str, str]] = set()
    last_effective_profile = "wide_anonymous"
    last_scale_factor: float | None = None
    last_tier = ""
    any_reporting = False
    scan_cache: dict[str, L1ScanOutput] = {}

    def _add_maps(items: list[CloakMappingItem]) -> None:
        for m in items:
            key = (m.kind, m.original, m.cloaked)
            if key not in seen_map_keys:
                seen_map_keys.add(key)
                all_mappings.append(m)

    _add_maps(emb_mappings)

    if ext == ".xlsx" and xlsx_info is not None:
        has_rep, _ = detect_reporting_intent("\n".join(xlsx_info.shared_strings[:40]))
        any_reporting = has_rep
        if xlsx_info.all_family_values:
            k_locked, eff_p, tier_lbl = _lock_numeric_scale_factor(
                vault, xlsx_info.all_family_values, eff_profile, has_rep
            )
            last_scale_factor = k_locked
            last_effective_profile = eff_p
            last_tier = tier_lbl
        else:
            tier_lbl = ""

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
            _add_maps(cr.mappings)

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
        _add_maps(extra_maps)
        if last_scale_factor is None and extra_maps:
            last_scale_factor = extra_maps[0].factor
        preview_cloaked = (
            "\n".join(cloaked_preview_rows[:24])[:2200]
            if cloaked_preview_rows
            else "\n".join(shared_cloaked[:24])[:2200]
        )
    elif ext == ".docx":
        (
            cloaked_bytes,
            doc_maps,
            doc_preview_segs,
            last_effective_profile,
            last_scale_factor,
            last_tier,
            any_reporting,
        ) = _rebuild_docx(
            raw_bytes, vault, scaler, decision_engine, policy, eff_profile, scan_cache, rebuilt_embeddings
        )
        _add_maps(doc_maps)
        preview_cloaked = "\n".join(doc_preview_segs[:24])[:2200]
    elif ext == ".pptx":
        (
            cloaked_bytes,
            ppt_maps,
            ppt_preview_segs,
            last_effective_profile,
            last_scale_factor,
            last_tier,
            any_reporting,
        ) = _rebuild_pptx(
            raw_bytes, vault, scaler, decision_engine, policy, eff_profile, scan_cache, rebuilt_embeddings
        )
        _add_maps(ppt_maps)
        preview_cloaked = "\n".join(ppt_preview_segs[:24])[:2200]
    elif ext == ".csv" and csv_rows is not None:
        has_rep, _ = detect_reporting_intent(raw_text[:2000])
        any_reporting = has_rep
        tier_lbl = ""
        if csv_family_values:
            k_locked, eff_p, tier_lbl = _lock_numeric_scale_factor(
                vault, csv_family_values, eff_profile, has_rep
            )
            last_scale_factor = k_locked
            last_effective_profile = eff_p
            last_tier = tier_lbl

        cell_prof = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile
        cell_cloak_cache: dict[str, tuple[str, list[CloakMappingItem]]] = {}
        buf = io.StringIO()
        writer = csv.writer(buf)
        for ri, row in enumerate(csv_rows):
            if not any(c.strip() for c in row):
                writer.writerow(row)
                continue
            cloaked_row: list[str] = []
            for ci, cell in enumerate(row):
                if not cell.strip():
                    cloaked_row.append(cell)
                    continue
                eff_u: str | None = None
                if ci not in csv_immune_cols:
                    if ri > csv_header_row and ci in csv_col_units:
                        eff_u = csv_col_units[ci]
                    elif ri in csv_row_units and ci > csv_label_col_idx:
                        eff_u = csv_row_units[ri]

                if eff_u is not None and _PURE_NUMBER_RE.match(cell):
                    scaled_str, maps = _scale_pure_numeric_cell_fast(
                        cell,
                        eff_u,
                        vault,
                        last_tier or tier_lbl,
                    )
                    cloaked_row.append(scaled_str)
                    _add_maps(maps)
                    if maps and maps[0].factor is not None:
                        last_scale_factor = maps[0].factor
                else:
                    if vault.factor_locked and cell in cell_cloak_cache:
                        c_txt, c_maps = cell_cloak_cache[cell]
                        cloaked_row.append(c_txt)
                        _add_maps(c_maps)
                    else:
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
                            last_effective_profile = cr.effective_profile
                            if cr.scale_factor is not None:
                                last_scale_factor = cr.scale_factor
                            if cr.magnitude_tier:
                                last_tier = cr.magnitude_tier
                            if cr.reporting_intent:
                                any_reporting = True
                        if vault.factor_locked and len(cell_cloak_cache) < 2048:
                            cell_cloak_cache[cell] = (c_txt, c_maps)
                        cloaked_row.append(c_txt)
                        _add_maps(c_maps)
            writer.writerow(cloaked_row)
        cloaked_csv_text = buf.getvalue()
        cloaked_bytes = cloaked_csv_text.encode("utf-8-sig")
        preview_cloaked = cloaked_csv_text[:2200]
    elif ext == ".json" and json_obj is not None:
        has_rep, _ = detect_reporting_intent(raw_text[:2000])
        any_reporting = has_rep
        tier_lbl = ""
        if json_family_values:
            k_locked, eff_p, tier_lbl = _lock_numeric_scale_factor(
                vault, json_family_values, eff_profile, has_rep
            )
            last_scale_factor = k_locked
            last_effective_profile = eff_p
            last_tier = tier_lbl

        json_maps: list[CloakMappingItem] = []
        rebuilt = _cloak_json_tree(
            json_obj,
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
        _add_maps(json_maps)
        if last_scale_factor is None and vault.factor_locked:
            last_scale_factor = vault.scale_factor
            last_effective_profile = vault.numeric_profile
        cloaked_json_text = json.dumps(rebuilt, ensure_ascii=False, indent=2)
        cloaked_bytes = cloaked_json_text.encode("utf-8")
        preview_cloaked = cloaked_json_text[:2200]
    else:
        # .txt, .md, and unencrypted .pdf (extracted text cloaked cleanly to .txt; NO per-line brief spam!)
        cloaked_segments: list[str] = []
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
            _add_maps(c_res.mappings)

        out_lines: list[str] = []
        si = 0
        for ln in raw_text.splitlines():
            if ln.strip() and si < len(cloaked_segments):
                out_lines.append(cloaked_segments[si])
                si += 1
            else:
                out_lines.append(ln)
        cloaked_txt = "\n".join(out_lines)
        if ext == ".pdf":
            content_type = "text/plain; charset=utf-8"
        cloaked_bytes = cloaked_txt.encode("utf-8")
        preview_cloaked = cloaked_txt[:2200]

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
        scale_factor=last_scale_factor,
        numeric_profile=eff_profile,
        effective_profile=last_effective_profile,
        magnitude_tier=last_tier,
        reporting_intent=any_reporting,
        cloak_ms=cloak_ms,
        mapping_count=len(all_mappings),
        mappings=all_mappings,
        preview_original=preview_orig,
        preview_cloaked=preview_cloaked,
        cloaked_bytes=cloaked_bytes,
        content_type=content_type,
    )
