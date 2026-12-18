"""Document segment batch inspection and recursive OOXML embedded-object security handler."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from app.cloak.file_gateway.common import (
    MAX_EMBEDDING_DEPTH,
    MAX_ZIP_UNCOMPRESSED_BYTES,
    SUPPORTED_EXTENSIONS,
    DocumentCloakOutput,
    _DEDUP_NUM_RE,
    _cloaked_name,
    _fast_l1_oss_scan,
    _make_fail_closed_block,
)
from app.cloak.file_gateway.ooxml_common import _safe_zip_read, _validate_zip_archive
from app.cloak.scaler import ConformalScaler
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.engine.smuggling_guard import detect_encrypted_file, scan_smuggling_and_encryption
from app.schemas import CloakMappingItem, InspectResult, PolicyMode


_ACTION_RANK: dict[str, int] = {"PASS": 0, "CLOAK": 1, "BLOCK": 2}
_SMALL_SEGMENT_BATCH_LIMIT = 12
_DEDUP_CHUNK_MAX_CHARS = 32_000


def _pick_worse_result(current: InspectResult | None, candidate: InspectResult) -> InspectResult:
    if current is None or _ACTION_RANK.get(candidate.action, 0) > _ACTION_RANK.get(current.action, 0):
        return candidate
    return current


def _pad_l1_outputs(l1_list: list[L1ScanOutput], target_len: int) -> list[L1ScanOutput]:
    while len(l1_list) < target_len:
        l1_list.append(L1ScanOutput())
    return l1_list


def _has_cloakable_l1_hits(l1_out: L1ScanOutput) -> bool:
    return bool(
        l1_out.entity_hits
        or l1_out.finance_trigger_hits
        or l1_out.pii_hits
        or (l1_out.finance_num_hits and l1_out.has_finance_context and not l1_out.has_public_exempt_cue)
    )


def _inspect_small_segment_batch(
    segments: list[str],
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> tuple[InspectResult, list[L1ScanOutput]]:
    l1_list: list[L1ScanOutput] = []
    worst: InspectResult | None = None
    for seg in segments:
        res, l1_out = decision_engine.inspect(seg, policy, mode_override)
        l1_list.append(l1_out)
        worst = _pick_worse_result(worst, res)
        if res.action == "BLOCK":
            break
    assert worst is not None
    return worst, _pad_l1_outputs(l1_list, len(segments))


def _scan_large_batch_l1(
    segments: list[str],
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> tuple[InspectResult | None, InspectResult | None, str | None, list[L1ScanOutput]]:
    """Run fast L1/OSS + smuggling pre-scan on every segment; immediately escalate hard blocks."""
    l1_list: list[L1ScanOutput] = []
    worst: InspectResult | None = None
    first_cloak_seg: str | None = None

    for seg in segments:
        if not seg.strip():
            l1_list.append(L1ScanOutput())
            continue
        l1_out = _fast_l1_oss_scan(seg, decision_engine, policy)
        l1_list.append(l1_out)

        smug = scan_smuggling_and_encryption(seg)
        if l1_out.short_circuit_block or smug.direct_encrypted_hits or smug.decoded_payloads:
            res, full_l1 = decision_engine.inspect(seg, policy, mode_override)
            l1_list[-1] = full_l1
            worst = _pick_worse_result(worst, res)
            if res.action == "BLOCK":
                return res, worst, first_cloak_seg, _pad_l1_outputs(l1_list, len(segments))

        if first_cloak_seg is None and _has_cloakable_l1_hits(l1_out):
            first_cloak_seg = seg

    return None, worst, first_cloak_seg, l1_list


def _build_dedup_inspection_chunks(
    segments: list[str],
    max_chunk_chars: int = _DEDUP_CHUNK_MAX_CHARS,
) -> list[list[str]]:
    """Deduplicate structurally identical numeric rows and pack into bounded L2 inspection chunks."""
    dedup_segs: list[str] = []
    seen_templates: set[str] = set()
    for seg in segments:
        st = seg.strip()
        if not st:
            continue
        tpl = _DEDUP_NUM_RE.sub("#", st)
        if tpl not in seen_templates:
            seen_templates.add(tpl)
            dedup_segs.append(st)

    chunks: list[list[str]] = []
    cur_chunk: list[str] = []
    cur_len = 0
    for st in dedup_segs:
        if cur_chunk and cur_len + len(st) + 1 > max_chunk_chars:
            chunks.append(cur_chunk)
            cur_chunk = []
            cur_len = 0
        cur_chunk.append(st)
        cur_len += len(st) + 1
    if cur_chunk:
        chunks.append(cur_chunk)
    return chunks


def _inspect_dedup_chunks(
    chunks: list[list[str]],
    worst: InspectResult | None,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> tuple[InspectResult | None, InspectResult | None]:
    """Run full L2 inspection over deduplicated chunks with single-line confirmation on L1 short-circuits."""
    for ch_lines in chunks:
        c_res, _ = decision_engine.inspect("\n".join(ch_lines), policy, mode_override)
        if c_res.action == "BLOCK":
            if c_res.l1_short_circuit:
                for ln in ch_lines:
                    ln_res, _ = decision_engine.inspect(ln, policy, mode_override)
                    if ln_res.action == "BLOCK":
                        return ln_res, worst
                continue
            return c_res, worst
        worst = _pick_worse_result(worst, c_res)
    return None, worst


def _inspect_document_segments(
    segments: list[str],
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> tuple[InspectResult, list[L1ScanOutput]]:
    """Inspect all document segments with zero missed threats and fast chunked L2 for large tables."""
    if not segments:
        res, _ = decision_engine.inspect("", policy, mode_override)
        return res, []
    if len(segments) <= _SMALL_SEGMENT_BATCH_LIMIT:
        return _inspect_small_segment_batch(segments, decision_engine, policy, mode_override)

    early_block, worst, first_cloak_seg, l1_list = _scan_large_batch_l1(
        segments, decision_engine, policy, mode_override
    )
    if early_block is not None:
        return early_block, l1_list

    chunks = _build_dedup_inspection_chunks(segments)
    chunk_block, worst = _inspect_dedup_chunks(chunks, worst, decision_engine, policy, mode_override)
    if chunk_block is not None:
        return chunk_block, l1_list

    if first_cloak_seg is not None and (worst is None or worst.action == "PASS"):
        clk_res, _ = decision_engine.inspect(first_cloak_seg, policy, mode_override)
        worst = _pick_worse_result(worst, clk_res)

    if worst is None:
        worst, _ = decision_engine.inspect("", policy, mode_override)
    return worst, l1_list



def _process_ooxml_embeddings(
    *,
    raw_bytes: bytes,
    embedding_parts: list[str],
    decision_engine: PolicyDecisionEngine,
    scaler: ConformalScaler,
    vault_getter,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
    numeric_profile: NumericCloakProfile | None,
    session_id: str,
    depth: int,
    parent_filename: str,
    parent_ext: str,
    parent_content_type: str,
) -> tuple[DocumentCloakOutput | None, dict[str, bytes], list[CloakMappingItem], bool]:
    """Recursively inspect & cloak all embedded files in word/xl/ppt embeddings/ (Fail-Closed on encrypted/opaque)."""
    if not embedding_parts:
        return None, {}, [], False
    if depth >= MAX_EMBEDDING_DEPTH:
        return (
            _make_fail_closed_block(
                filename=parent_filename,
                ext=parent_ext,
                policy=policy,
                mode_override=mode_override,
                risk_category="embedded_object_fail_closed",
                reason=f"嵌套嵌入对象深度超过安全上限 ({MAX_EMBEDDING_DEPTH})，按 Fail-Closed 阻断",
                preview_orig="[嵌套嵌入对象超深 · Fail-Closed 入口阻断]",
                preview_cloaked="[BLOCKED AT INGRESS — NESTED EMBEDDINGS — 0 BYTES EGRESS]",
                content_type=parent_content_type,
            ),
            {},
            [],
            False,
        )

    rebuilt_embeddings: dict[str, bytes] = {}
    emb_mappings: list[CloakMappingItem] = []
    any_cloaked = False
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]

    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
        _validate_zip_archive(zf)
        for emb_name in embedding_parts:
            emb_bytes = _safe_zip_read(zf, emb_name, budget)
            enc_reason = detect_encrypted_file(emb_name, emb_bytes)
            if enc_reason:
                return (
                    _make_fail_closed_block(
                        filename=f"{parent_filename}!{emb_name}",
                        ext=parent_ext,
                        policy=policy,
                        mode_override=mode_override,
                        risk_category="encrypted_file_bypass",
                        reason=f"嵌入对象 {emb_name} 检测到加密容器：{enc_reason}",
                        preview_orig="[嵌入加密对象触发 Fail-Closed 熔断]",
                        preview_cloaked="[BLOCKED AT INGRESS — ENCRYPTED EMBEDDING — 0 BYTES EGRESS]",
                        content_type=parent_content_type,
                    ),
                    {},
                    [],
                    False,
                )

            emb_ext = Path(emb_name).suffix.lower()
            if emb_ext not in SUPPORTED_EXTENSIONS:
                return (
                    _make_fail_closed_block(
                        filename=f"{parent_filename}!{emb_name}",
                        ext=parent_ext,
                        policy=policy,
                        mode_override=mode_override,
                        risk_category="embedded_object_fail_closed",
                        reason=f"文档内嵌不可审计二进制对象 {emb_name} ({emb_ext or 'binary'})，按 Fail-Closed 阻断",
                        preview_orig="[文档内嵌不可解析二进制对象 · Fail-Closed 阻断]",
                        preview_cloaked="[BLOCKED AT INGRESS — OPAQUE EMBEDDING — 0 BYTES EGRESS]",
                        content_type=parent_content_type,
                    ),
                    {},
                    [],
                    False,
                )

            try:
                from app.cloak.file_gateway.dispatcher import _process_document_cloak_internal

                child = _process_document_cloak_internal(
                    filename=Path(emb_name).name,
                    raw_bytes=emb_bytes,
                    decision_engine=decision_engine,
                    scaler=scaler,
                    vault_getter=vault_getter,
                    policy=policy,
                    mode_override=mode_override,
                    numeric_profile=numeric_profile,
                    session_id=session_id,
                    depth=depth + 1,
                )
            except Exception as exc:
                return (
                    _make_fail_closed_block(
                        filename=f"{parent_filename}!{emb_name}",
                        ext=parent_ext,
                        policy=policy,
                        mode_override=mode_override,
                        risk_category="embedded_object_fail_closed",
                        reason=f"文档内嵌对象 {emb_name} 解析失败（Fail-Closed）：{exc}",
                        preview_orig="[内嵌对象解析失败 · Fail-Closed 阻断]",
                        preview_cloaked="[BLOCKED AT INGRESS — UNPARSEABLE EMBEDDING — 0 BYTES EGRESS]",
                        content_type=parent_content_type,
                    ),
                    {},
                    [],
                    False,
                )

            if child.action == "BLOCK":
                return (
                    DocumentCloakOutput(
                        action="BLOCK",
                        filename=parent_filename,
                        cloaked_filename=_cloaked_name(parent_filename),
                        file_format=parent_ext.lstrip("."),
                        segments_scanned=child.segments_scanned,
                        inspect_result=child.inspect_result,
                        preview_original="[内嵌对象触发 Fail-Closed 入口熔断 · 拒绝外发]",
                        preview_cloaked="[BLOCKED AT INGRESS — EMBEDDING SECRET — 0 BYTES EGRESS]",
                        cloaked_bytes=b"",
                        content_type=parent_content_type,
                    ),
                    {},
                    [],
                    False,
                )
            if child.action == "CLOAK":
                any_cloaked = True
                rebuilt_embeddings[emb_name] = child.cloaked_bytes
                if child.mappings:
                    emb_mappings.extend(child.mappings)

    return None, rebuilt_embeddings, emb_mappings, any_cloaked

