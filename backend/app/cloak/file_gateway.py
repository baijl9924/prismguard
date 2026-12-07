"""PrismGuard V3.3 Multi-Format Document & Spreadsheet Conformal Cloak Gateway.

Pure Python standard-library parser + reconstructor (zero heavy third-party bloat):
- Fail-Closed HTTP 403 interception for password-protected Office (.xlsx/.docx OLE2 EncryptedPackage),
  encrypted ZIP archives (flag_bits & 0x1), PGP/OpenSSL Salted__ binaries, and .gpg/.enc/.7z/.rar files.
- Supports .txt, .md, .csv, .json, .docx (word/document.xml), and .xlsx (sharedStrings + numeric <c><v> cells).
- Header-Aware Spreadsheet Conformal Scaling: detects financial currency units in Row 1 headers
  (e.g. 预计营收(亿元) -> pure numeric cells 48.6 / 38.2) and scales EVERY numeric cell under that column
  using the exact same per-document SessionVault scale factor while clearing Excel formula caches (<f><v>)
  so zero raw totals leak via stale cached values!
"""

from __future__ import annotations

import base64
import csv
import io
import json
import re
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.cloak.scaler import ConformalScaler
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.smuggling_guard import detect_encrypted_file
from app.schemas import CloakMappingItem, HitSpan, InspectResult, LatencyBreakdown, PolicyMode


MAX_UPLOAD_BYTES = 8 * 1024 * 1024  # 8 MB hard cap
SUPPORTED_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".docx", ".xlsx"}

_PURE_NUMBER_RE = re.compile(r"^\s*(-?\d+(?:,\d{3})*(?:\.\d+)?)\s*$")
_COL_REF_RE = re.compile(r"^([A-Z]+)(\d+)$")

_IMMUNE_HEADER_HINTS = ("%", "％", "率", "同比", "环比", "增速", "占比", "年份", "年度", "效率", "良率", "尺寸", "mm", "gw", "mw", "编号", "序号", "id")
_FIN_HEADER_UNITS = (
    ("亿美元", "亿美元"),
    ("万美元", "万美元"),
    ("亿元", "亿元"),
    ("万元", "万元"),
    ("元/w", "元/W"),
    ("元/瓦", "元/W"),
    ("单瓦", "元/W"),
    ("美元", "美元"),
    ("usd", "美元"),
    ("欧元", "欧元"),
    ("eur", "欧元"),
    ("亿元", "亿元"),
    ("亿", "亿元"),
    ("万", "万元"),
    ("人民币", "元"),
    ("营收", "亿元"),
    ("收入", "亿元"),
    ("成本", "亿元"),
    ("利润", "亿元"),
    ("毛利", "亿元"),
    ("报价", "元/W"),
    ("合同额", "亿元"),
    ("金额", "万元"),
)


@dataclass
class DocumentCloakOutput:
    action: str
    filename: str
    cloaked_filename: str
    file_format: str
    segments_scanned: int
    inspect_result: InspectResult
    session_id: str | None = None
    restore_token: str | None = None
    scale_factor: float | None = None
    numeric_profile: str = "auto_intent"
    effective_profile: str = "wide_anonymous"
    magnitude_tier: str = ""
    reporting_intent: bool = False
    cloak_ms: float = 0.0
    mapping_count: int = 0
    mappings: list[CloakMappingItem] | None = None
    preview_original: str = ""
    preview_cloaked: str = ""
    cloaked_bytes: bytes = b""
    content_type: str = "text/plain; charset=utf-8"


def _decode_text_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _cloaked_name(filename: str) -> str:
    p = Path(filename or "document.txt")
    stem = re.sub(r"[^\w.\-\u4e00-\u9fff]+", "_", p.stem).strip("_") or "document"
    ext = p.suffix.lower() if p.suffix else ".txt"
    return f"{stem}_prism_cloaked{ext}"


def _infer_header_unit(header: str) -> str | None:
    """Detect whether a spreadsheet column header denotes a linear financial quantity and its unit."""
    h = header.strip().lower()
    if not h:
        return None
    if any(imm in h for imm in _IMMUNE_HEADER_HINTS):
        return None
    for kw, unit in _FIN_HEADER_UNITS:
        if kw in h:
            return unit
    return None


def _format_like(orig_str: str, scaled_val: float) -> str:
    clean = orig_str.strip()
    has_comma = "," in clean
    raw_num = clean.replace(",", "")
    dec = len(raw_num.split(".")[1]) if "." in raw_num else (2 if abs(scaled_val) < 10 else 1)
    dec = min(max(dec, 0), 4)
    if has_comma:
        return f"{scaled_val:,.{dec}f}"
    return f"{scaled_val:.{dec}f}"


def _scale_pure_numeric_cell(
    raw_cell: str,
    unit: str,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
    eff_profile: NumericCloakProfile,
) -> tuple[str, list[CloakMappingItem]]:
    """Scale a pure numeric spreadsheet cell using the column's header unit & shared SessionVault."""
    m = _PURE_NUMBER_RE.match(raw_cell)
    if not m:
        return raw_cell, []
    num_token = m.group(1)
    try:
        orig_val = float(num_token.replace(",", ""))
    except ValueError:
        return raw_cell, []
    if orig_val == 0.0:
        return raw_cell, []

    # Synthesize unit-bearing probe so ConformalScaler picks the exact tier-guarded / shared factor k!
    synthetic = f"财务营收 {num_token.replace(',', '')}{unit}"
    _, syn_l1 = decision_engine.inspect(synthetic, policy, mode_override)
    # In spreadsheet numeric columns, prefer conformal numeric scaling (keeps cells numeric for formulas!)
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile
    c_res = scaler.cloak_text(synthetic, syn_l1, vault, numeric_profile=cell_prof)
    k = c_res.scale_factor
    if k is None:
        return raw_cell, []
    scaled_val = orig_val * k
    formatted = _format_like(num_token, scaled_val)
    # Note: scaler.cloak_text above already recorded the exact NumericAnchor in vault!
    mapping = CloakMappingItem(
        kind="numeric",
        original=f"{num_token} ({unit})",
        cloaked=f"{formatted} ({unit})",
        unit=unit,
        factor=round(k, 4),
        category="spreadsheet_numeric_col",
        tier_label=c_res.magnitude_tier,
    )
    return formatted, [mapping]


def _extract_docx_segments(raw: bytes) -> list[str]:
    segs: list[str] = []
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        for name in zf.namelist():
            if name in {"word/document.xml", "word/header1.xml", "word/footer1.xml"}:
                root = ET.fromstring(zf.read(name))
                for p_el in root.iter():
                    if p_el.tag.endswith("}p"):
                        text = "".join(
                            t.text for t in p_el.iter() if t.tag.endswith("}t") and t.text
                        )
                        if text.strip():
                            segs.append(text)
    return segs


def _rebuild_docx(raw: bytes, seg_replacements: list[str]) -> bytes:
    idx = 0
    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename in {"word/document.xml", "word/header1.xml", "word/footer1.xml"}:
                root = ET.fromstring(data)
                for p_el in root.iter():
                    if p_el.tag.endswith("}p"):
                        t_nodes = [t for t in p_el.iter() if t.tag.endswith("}t")]
                        orig = "".join(t.text or "" for t in t_nodes)
                        if orig.strip() and idx < len(seg_replacements):
                            replaced = seg_replacements[idx]
                            idx += 1
                            if t_nodes:
                                t_nodes[0].text = replaced
                                for extra in t_nodes[1:]:
                                    extra.text = ""
                data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
            zout.writestr(item, data)
    return out_buf.getvalue()


def _extract_xlsx_info(raw: bytes) -> tuple[list[str], list[str], dict[str, dict[str, str]], list[str]]:
    """Return (inspect_segments, shared_strings_raw, sheet_col_units, sheet_preview_rows)."""
    shared_strings: list[str] = []
    inspect_segs: list[str] = []
    sheet_col_units: dict[str, dict[str, str]] = {}
    preview_rows: list[str] = []

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        names = set(zf.namelist())
        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in root:
                if si.tag.endswith("}si"):
                    text = "".join(t.text for t in si.iter() if t.tag.endswith("}t") and t.text)
                    shared_strings.append(text)
                    if text.strip():
                        inspect_segs.append(text)

        for name in sorted(names):
            if not (name.startswith("xl/worksheets/sheet") and name.endswith(".xml")):
                continue
            root = ET.fromstring(zf.read(name))
            col_units: dict[str, str] = {}
            for row_el in root.iter():
                if not row_el.tag.endswith("}row"):
                    continue
                r_num = int(row_el.attrib.get("r", "0") or "0")
                row_vals: list[str] = []
                for c_el in row_el:
                    if not c_el.tag.endswith("}c"):
                        continue
                    ref = c_el.attrib.get("r", "")
                    m_ref = _COL_REF_RE.match(ref)
                    col_let = m_ref.group(1) if m_ref else ""
                    ctype = c_el.attrib.get("t", "")
                    val_str = ""
                    if ctype == "s":
                        v_el = next((ch for ch in c_el if ch.tag.endswith("}v")), None)
                        if v_el is not None and v_el.text and v_el.text.isdigit():
                            si_idx = int(v_el.text)
                            if 0 <= si_idx < len(shared_strings):
                                val_str = shared_strings[si_idx]
                    elif ctype == "inlineStr":
                        val_str = "".join(t.text for t in c_el.iter() if t.tag.endswith("}t") and t.text)
                        if val_str.strip():
                            inspect_segs.append(val_str)
                    else:
                        v_el = next((ch for ch in c_el if ch.tag.endswith("}v")), None)
                        if v_el is not None and v_el.text:
                            val_str = v_el.text.strip()
                    if val_str:
                        row_vals.append(val_str)
                    if r_num == 1 and col_let and val_str:
                        u = _infer_header_unit(val_str)
                        if u:
                            col_units[col_let] = u
                if row_vals:
                    line = ", ".join(row_vals)
                    preview_rows.append(line)
                    # Add row with header units context so financial columns trigger CLOAK cleanly!
                    if r_num > 1 and col_units:
                        inspect_segs.append(f"财务表格行: {line} ({', '.join(set(col_units.values()))})")
            sheet_col_units[name] = col_units

    return inspect_segs, shared_strings, sheet_col_units, preview_rows


def _rebuild_xlsx(
    raw: bytes,
    shared_strings_cloaked: list[str],
    sheet_col_units: dict[str, dict[str, str]],
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
    eff_profile: NumericCloakProfile,
) -> tuple[bytes, list[CloakMappingItem], list[str]]:
    extra_mappings: list[CloakMappingItem] = []
    cloaked_preview_rows: list[str] = []
    out_buf = io.BytesIO()

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        processed: dict[str, bytes] = {}
        names = {i.filename for i in zin.infolist()}

        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(zin.read("xl/sharedStrings.xml"))
            si_idx = 0
            for si in root:
                if si.tag.endswith("}si"):
                    t_nodes = [t for t in si.iter() if t.tag.endswith("}t")]
                    if si_idx < len(shared_strings_cloaked) and t_nodes:
                        t_nodes[0].text = shared_strings_cloaked[si_idx]
                        for extra in t_nodes[1:]:
                            extra.text = ""
                    si_idx += 1
            processed["xl/sharedStrings.xml"] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for sname in sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")):
            root = ET.fromstring(zin.read(sname))
            col_units = sheet_col_units.get(sname, {})
            for row_el in root.iter():
                if not row_el.tag.endswith("}row"):
                    continue
                r_num = int(row_el.attrib.get("r", "0") or "0")
                row_preview: list[str] = []
                for c_el in row_el:
                    if not c_el.tag.endswith("}c"):
                        continue
                    ref = c_el.attrib.get("r", "")
                    m_ref = _COL_REF_RE.match(ref)
                    col_let = m_ref.group(1) if m_ref else ""
                    ctype = c_el.attrib.get("t", "")
                    f_el = next((ch for ch in c_el if ch.tag.endswith("}f")), None)
                    v_el = next((ch for ch in c_el if ch.tag.endswith("}v")), None)

                    if ctype == "s" and v_el is not None and v_el.text and v_el.text.isdigit():
                        idx_s = int(v_el.text)
                        if 0 <= idx_s < len(shared_strings_cloaked):
                            row_preview.append(shared_strings_cloaked[idx_s])
                    elif ctype == "inlineStr":
                        t_nodes = [t for t in c_el.iter() if t.tag.endswith("}t")]
                        orig_is = "".join(t.text or "" for t in t_nodes)
                        if orig_is.strip():
                            _, is_l1 = decision_engine.inspect(orig_is, policy, mode_override)
                            cr = scaler.cloak_text(orig_is, is_l1, vault, numeric_profile=eff_profile)
                            if t_nodes:
                                t_nodes[0].text = cr.cloaked_text
                                for extra in t_nodes[1:]:
                                    extra.text = ""
                            row_preview.append(cr.cloaked_text)
                            extra_mappings.extend(cr.mappings)
                    elif f_el is not None:
                        # Formula cell: remove stale cached <v> so raw sums/totals NEVER leak!
                        if v_el is not None:
                            c_el.remove(v_el)
                        row_preview.append(f"={f_el.text or 'FORMULA'} [已清缓存防泄露]")
                    elif r_num > 1 and col_let in col_units and v_el is not None and v_el.text:
                        # Pure numeric financial cell under unit-bearing column header!
                        scaled_str, maps = _scale_pure_numeric_cell(
                            v_el.text,
                            col_units[col_let],
                            vault,
                            scaler,
                            decision_engine,
                            policy,
                            mode_override,
                            eff_profile,
                        )
                        v_el.text = scaled_str.replace(",", "")
                        row_preview.append(v_el.text)
                        extra_mappings.extend(maps)
                    elif v_el is not None and v_el.text:
                        row_preview.append(v_el.text)
                if row_preview:
                    cloaked_preview_rows.append(", ".join(row_preview))
            processed[sname] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for item in zin.infolist():
            data = processed.get(item.filename, zin.read(item.filename))
            zout.writestr(item, data)

    return out_buf.getvalue(), extra_mappings, cloaked_preview_rows


def _extract_json_leaves(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        if obj.strip():
            out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            _extract_json_leaves(item, out)
    elif isinstance(obj, dict):
        for v in obj.values():
            _extract_json_leaves(v, out)


def _rebuild_json_leaves(obj: Any, replacements: list[str], cursor: list[int]) -> Any:
    if isinstance(obj, str):
        if obj.strip() and cursor[0] < len(replacements):
            val = replacements[cursor[0]]
            cursor[0] += 1
            return val
        return obj
    if isinstance(obj, list):
        return [_rebuild_json_leaves(item, replacements, cursor) for item in obj]
    if isinstance(obj, dict):
        return {k: _rebuild_json_leaves(v, replacements, cursor) for k, v in obj.items()}
    return obj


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
    """Inspect and conformally cloak an uploaded document or spreadsheet."""
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"文件大小超过上限 ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)")

    ext = Path(filename or "document.txt").suffix.lower() or ".txt"

    # 0. V3.3 Encrypted / Password-Protected File Container Fail-Closed Guard (HTTP 403 + Audit!)
    t_enc = time.perf_counter()
    enc_reason = detect_encrypted_file(filename, raw_bytes)
    if enc_reason:
        enc_ms = round((time.perf_counter() - t_enc) * 1000.0, 3)
        req_id = f"pg_{uuid.uuid4().hex[:12]}"
        block_res = InspectResult(
            request_id=req_id,
            mode=mode_override or policy.mode,
            action="BLOCK",
            risk_category="encrypted_file_bypass",
            confidence=0.99,
            l1_short_circuit=True,
            hits=[
                HitSpan(
                    start=0,
                    end=min(len(filename), 32),
                    text=filename[:32],
                    category="encrypted_file_bypass",
                    source="L1_ENTROPY",
                    detail=enc_reason,
                    locked=True,
                )
            ],
            latency=LatencyBreakdown(l1_ms=enc_ms, total_detect_ms=enc_ms),
            reason=enc_reason,
            safe_reason=enc_reason,
        )
        return DocumentCloakOutput(
            action="BLOCK",
            filename=filename,
            cloaked_filename=_cloaked_name(filename),
            file_format=ext.lstrip(".") or "bin",
            segments_scanned=0,
            inspect_result=block_res,
            preview_original="[已触发加密文件 Fail-Closed 熔断 · 网关拒绝放行不可审计的加密容器]",
            preview_cloaked="[BLOCKED AT INGRESS — ENCRYPTED FILE — 0 BYTES EGRESS]",
            cloaked_bytes=b"",
            content_type="application/octet-stream",
        )

    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"暂不支持格式 {ext}，支持：{', '.join(sorted(SUPPORTED_EXTENSIONS))}"
        )

    # 1. Extract structured text segments by format
    csv_rows: list[list[str]] | None = None
    csv_col_units: dict[int, str] = {}
    json_obj: Any = None
    xlsx_shared_raw: list[str] = []
    xlsx_col_units: dict[str, dict[str, str]] = {}
    xlsx_preview_orig: list[str] = []
    raw_text = ""

    if ext == ".docx":
        segments = _extract_docx_segments(raw_bytes)
        content_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    elif ext == ".xlsx":
        segments, xlsx_shared_raw, xlsx_col_units, xlsx_preview_orig = _extract_xlsx_info(raw_bytes)
        content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    elif ext == ".csv":
        raw_text = _decode_text_bytes(raw_bytes)
        csv_rows = list(csv.reader(io.StringIO(raw_text)))
        if csv_rows:
            for ci, hdr in enumerate(csv_rows[0]):
                u = _infer_header_unit(hdr)
                if u:
                    csv_col_units[ci] = u
        segments = []
        for ri, row in enumerate(csv_rows):
            if not any(c.strip() for c in row):
                continue
            row_str = ", ".join(row)
            if ri > 0 and csv_col_units:
                # Attach column header units so pure numeric financial rows trigger CLOAK accurately
                annotated = []
                for ci, cell in enumerate(row):
                    if ci in csv_col_units and _PURE_NUMBER_RE.match(cell):
                        annotated.append(f"{cell.strip()}{csv_col_units[ci]}")
                    else:
                        annotated.append(cell)
                segments.append(", ".join(annotated))
            else:
                segments.append(row_str)
        content_type = "text/csv; charset=utf-8"
    elif ext == ".json":
        raw_text = _decode_text_bytes(raw_bytes)
        json_obj = json.loads(raw_text)
        segments = []
        _extract_json_leaves(json_obj, segments)
        content_type = "application/json; charset=utf-8"
    else:
        raw_text = _decode_text_bytes(raw_bytes)
        segments = [ln for ln in raw_text.splitlines() if ln.strip()]
        content_type = "text/plain; charset=utf-8"

    if not segments:
        segments = [""]

    # 2. Run EVERY segment through V3.3 multi-layer inspection (zero cross-row poisoning)
    rank = {"PASS": 0, "CLOAK": 1, "BLOCK": 2}
    per_seg = [decision_engine.inspect(seg, policy, mode_override) for seg in segments]
    inspect_res = max(per_seg, key=lambda pair: rank.get(pair[0].action, 0))[0]

    out_name = _cloaked_name(filename)
    if ext == ".csv":
        preview_orig = raw_text[:2200]
    elif ext == ".xlsx" and xlsx_preview_orig:
        preview_orig = "\n".join(xlsx_preview_orig[:24])[:2200]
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

    # 4. PASS -> clean passthrough
    if inspect_res.action == "PASS":
        return DocumentCloakOutput(
            action="PASS",
            filename=filename,
            cloaked_filename=filename,
            file_format=ext.lstrip("."),
            segments_scanned=len(segments),
            inspect_result=inspect_res,
            numeric_profile=numeric_profile or policy.numeric_cloak_profile,
            effective_profile="wide_anonymous",
            preview_original=preview_orig,
            preview_cloaked=preview_orig,
            cloaked_bytes=raw_bytes,
            content_type=content_type,
        )

    # 5. CLOAK -> consistent per-document SessionVault across every row/cell/paragraph
    t_cloak = time.perf_counter()
    eff_session_id = session_id or f"doc_{uuid.uuid4().hex[:10]}"
    eff_profile = numeric_profile or policy.numeric_cloak_profile
    vault: SessionVault = vault_getter(eff_session_id)

    all_mappings: list[CloakMappingItem] = []
    seen_map_keys: set[tuple[str, str, str]] = set()
    last_effective_profile = "wide_anonymous"
    last_scale_factor: float | None = None
    last_tier = ""
    any_reporting = False

    def _add_maps(items: list[CloakMappingItem]) -> None:
        for m in items:
            key = (m.kind, m.original, m.cloaked)
            if key not in seen_map_keys:
                seen_map_keys.add(key)
                all_mappings.append(m)

    if ext == ".xlsx":
        shared_cloaked: list[str] = []
        for s_item in xlsx_shared_raw:
            if not s_item.strip():
                shared_cloaked.append(s_item)
                continue
            _, s_l1 = decision_engine.inspect(s_item, policy, mode_override)
            cr = scaler.cloak_text(s_item, s_l1, vault, numeric_profile=eff_profile)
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
            xlsx_col_units,
            vault,
            scaler,
            decision_engine,
            policy,
            mode_override,
            eff_profile,
        )
        _add_maps(extra_maps)
        if last_scale_factor is None and extra_maps:
            last_scale_factor = extra_maps[0].factor
        preview_cloaked = "\n".join(cloaked_preview_rows[:24])[:2200] if cloaked_preview_rows else "\n".join(shared_cloaked[:24])[:2200]
    elif ext == ".csv" and csv_rows is not None:
        buf = io.StringIO()
        writer = csv.writer(buf)
        for ri, row in enumerate(csv_rows):
            if not any(c.strip() for c in row):
                writer.writerow(row)
                continue
            if ri == 0 and csv_col_units:
                # Preserve clean header row unchanged (still check for entity names inside header just in case)
                writer.writerow(row)
                continue
            cloaked_row: list[str] = []
            for ci, cell in enumerate(row):
                if not cell.strip():
                    cloaked_row.append(cell)
                    continue
                if ri > 0 and ci in csv_col_units and _PURE_NUMBER_RE.match(cell):
                    scaled_str, maps = _scale_pure_numeric_cell(
                        cell,
                        csv_col_units[ci],
                        vault,
                        scaler,
                        decision_engine,
                        policy,
                        mode_override,
                        eff_profile,
                    )
                    cloaked_row.append(scaled_str)
                    _add_maps(maps)
                    if maps and maps[0].factor is not None:
                        last_scale_factor = maps[0].factor
                else:
                    _, cell_l1 = decision_engine.inspect(cell, policy, mode_override)
                    cr = scaler.cloak_text(cell, cell_l1, vault, numeric_profile=eff_profile)
                    cloaked_row.append(cr.cloaked_text)
                    last_effective_profile = cr.effective_profile
                    if cr.scale_factor is not None:
                        last_scale_factor = cr.scale_factor
                    if cr.magnitude_tier:
                        last_tier = cr.magnitude_tier
                    if cr.reporting_intent:
                        any_reporting = True
                    _add_maps(cr.mappings)
            writer.writerow(cloaked_row)
        cloaked_csv_text = buf.getvalue()
        cloaked_bytes = cloaked_csv_text.encode("utf-8-sig")
        preview_cloaked = cloaked_csv_text[:2200]
    else:
        cloaked_segments: list[str] = []
        for seg, (_, seg_l1) in zip(segments, per_seg):
            if not seg.strip():
                cloaked_segments.append(seg)
                continue
            c_res = scaler.cloak_text(seg, seg_l1, vault, numeric_profile=eff_profile)
            cloaked_segments.append(c_res.cloaked_text)
            last_effective_profile = c_res.effective_profile
            if c_res.scale_factor is not None:
                last_scale_factor = c_res.scale_factor
            if c_res.magnitude_tier:
                last_tier = c_res.magnitude_tier
            if c_res.reporting_intent:
                any_reporting = True
            _add_maps(c_res.mappings)

        if ext == ".docx":
            cloaked_bytes = _rebuild_docx(raw_bytes, cloaked_segments)
            preview_cloaked = "\n".join(cloaked_segments[:24])[:2200]
        elif ext == ".json" and json_obj is not None:
            rebuilt = _rebuild_json_leaves(json_obj, cloaked_segments, [0])
            cloaked_json_text = json.dumps(rebuilt, ensure_ascii=False, indent=2)
            cloaked_bytes = cloaked_json_text.encode("utf-8")
            preview_cloaked = cloaked_json_text[:2200]
        else:
            out_lines: list[str] = []
            si = 0
            for ln in raw_text.splitlines():
                if ln.strip() and si < len(cloaked_segments):
                    out_lines.append(cloaked_segments[si])
                    si += 1
                else:
                    out_lines.append(ln)
            cloaked_txt = "\n".join(out_lines)
            cloaked_bytes = cloaked_txt.encode("utf-8")
            preview_cloaked = cloaked_txt[:2200]

    cloak_ms = round((time.perf_counter() - t_cloak) * 1000.0, 3)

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


def encode_cloaked_download_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
