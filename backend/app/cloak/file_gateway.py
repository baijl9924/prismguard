"""PrismGuard V3.5 Multi-Format Document & Spreadsheet Conformal Cloak Gateway.

Hardened XML/ZIP/PDF security + full multi-format coverage + Zero-Mapping Fail-Closed + O(1) batch scaling:
- Fail-Closed HTTP 403 interception for password-protected Office (.xlsx/.docx/.pptx OLE2 EncryptedPackage),
  encrypted ZIP archives (flag_bits & 0x1), password-encrypted PDFs (including hex-obfuscated /En#63rypt),
  PGP/OpenSSL Salted__ binaries, .gpg/.enc/.7z/.rar files, opaque/unparseable OOXML embeddings,
  and Zero-Mapping Fail-Closed upgrade (CLOAK with 0 mappings -> BLOCK 403, 0 bytes egress).
- Zip Bomb & XXE/Billion-Laughs defense via defusedxml.ElementTree + pre-read ZIP size/ratio guards
  (<= 32 MB cumulative uncompressed, compression ratio <= 100x, bounded streaming reads).
- Supports .txt, .md, .csv, .json, .docx, .xlsx, .pptx, and unencrypted .pdf (pypdf + stdlib zlib FlateDecode fallback).
- Case-insensitive OOXML + [Content_Types].xml + _rels/*.rels graph traversal covering:
  worksheets (Sheet1.xml + omitted <row r>/<c r> auto-counters), sharedStrings, workbook, comments,
  drawings, charts, pivotCache, docProps/core.xml, docProps/custom.xml, external hyperlinks in *.rels,
  recursive embeddings inspection/cloaking, and */media/* multimodal_image_guard enforcement.
- UTF-32 / UTF-16 / UTF-8 BOM decoding + iterative stack JSON traversal capped at max nesting depth 64.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import re
import time
import uuid
import xml.etree.ElementTree as _std_et
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET

try:
    import pypdf
except Exception:  # pragma: no cover - fallback active if pypdf absent
    pypdf = None  # type: ignore[assignment]

from app.cloak.scaler import UNIT_SPECS, ConformalScaler
from app.cloak.vault import (
    UNIT_PRICE_FAMILIES,
    SessionVault,
    classify_magnitude_tier,
    detect_reporting_intent,
    generate_same_magnitude_scale_factor,
)
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.engine.smuggling_guard import detect_encrypted_file, scan_smuggling_and_encryption
from app.schemas import CloakMappingItem, HitSpan, InspectResult, LatencyBreakdown, PolicyMode


# Register standard OOXML namespaces so ET.tostring never corrupts Office files with ns0: prefixes
_OOXML_NAMESPACES: dict[str, str] = {
    "": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "p": "http://schemas.openxmlformats.org/presentationml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "pr": "http://schemas.openxmlformats.org/package/2006/relationships",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "c": "http://schemas.openxmlformats.org/drawingml/2006/chart",
    "dgm": "http://schemas.openxmlformats.org/drawingml/2006/diagram",
    "wp": "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    "xdr": "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing",
    "mc": "http://schemas.openxmlformats.org/markup-compatibility/2006",
    "w14": "http://schemas.microsoft.com/office/word/2010/wordml",
    "w15": "http://schemas.microsoft.com/office/word/2012/wordml",
    "x14ac": "http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac",
    "xr": "http://schemas.microsoft.com/office/spreadsheetml/2014/revision",
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "dcmitype": "http://purl.org/dc/dcmitype/",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
    "ct": "http://schemas.openxmlformats.org/package/2006/content-types",
    "vt": "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes",
}
for _ns_prefix, _ns_uri in _OOXML_NAMESPACES.items():
    _std_et.register_namespace(_ns_prefix, _ns_uri)

MAX_UPLOAD_BYTES = 8 * 1024 * 1024  # 8 MB hard cap
MAX_ZIP_UNCOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MB cumulative uncompressed cap
MAX_ZIP_RATIO = 100.0
MAX_ZIP_MEMBERS = 2000
MAX_VAULT_SHEET_ANCHORS = 256
MAX_JSON_DEPTH = 64
MAX_EMBEDDING_DEPTH = 3
MAX_PDF_PAGES = 500
MAX_PDF_DECOMPRESSED_BYTES = 4 * 1024 * 1024

SUPPORTED_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".docx", ".xlsx", ".pdf", ".pptx"}

_PURE_NUMBER_RE = re.compile(r"^\s*(-?\d+(?:,\d{3})*(?:\.\d+)?)\s*$")
_COL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
_EXCEL_FORMULA_STR_RE = re.compile(r'"((?:[^"]|"")*)"')
_EXCEL_FORMULA_NUM_RE = re.compile(r"(?<![A-Za-z0-9_$!.])(\d+(?:\.\d+)?)(?![A-Za-z0-9_.%!])")
_EXCEL_SHEET_BAD_CHARS_RE = re.compile(r"[:\\/?*\[\]]")
_DEDUP_NUM_RE = re.compile(
    r"(?<![A-Za-z])\d+(?:,\d{3})*(?:\.\d+)?(?=\s*(?:[,，;\s%％亿元万美元欧元]|$))"
)

_CORE_PROP_TAGS = {"title", "subject", "creator", "keywords", "description", "lastModifiedBy"}
_PDF_NAME_HEX_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\n?endstream", re.DOTALL)
_PDF_HEX_STR_RE = re.compile(rb"<([0-9A-Fa-f\s]{2,4096})>")
_WINANSI_MOJIBAKE_RE = re.compile(r"[\u00c0-\u00ff][\u0080-\u00bf\u2018-\u203a\u0152-\u02dc]")

_IMMUNE_HEADER_HINTS = (
    "%",
    "％",
    "率",
    "同比",
    "环比",
    "增速",
    "占比",
    "年份",
    "年度",
    "效率",
    "良率",
    "尺寸",
    "mm",
    "gw",
    "mw",
    "编号",
    "序号",
    "id",
)
_EXPLICIT_UNIT_HINTS = ("亿美元", "万美元", "亿元", "万元", "元/w", "元/瓦", "usd/w", "美元", "欧元", "人民币")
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
    ("预算", "万元"),
    ("revenue", "亿元"),
    ("cost", "亿元"),
    ("profit", "亿元"),
    ("price", "元/W"),
    ("budget", "万元"),
    ("amount", "万元"),
    ("salary", "万元"),
)

_JSON_FIN_KEY_RE = re.compile(
    r"(revenue|cost|profit|price|budget|amount|salary|sales|income|expense|spend|ebitda|turnover|rebate|payment|"
    r"营收|收入|成本|利润|毛利|净利|报价|底价|金额|预算|合同额|薪资|薪酬|工资|回款|返利|返点|折让|单价|支出|费用|销售额)",
    re.IGNORECASE,
)
_JSON_IMMUNE_KEY_RE = re.compile(
    r"(?:^|_|-)(rate|ratio|percent|pct|count|qty|quantity|year|month|day|version|port|status|code|id|index|idx|flag|enabled)(?:$|_|-)"
    r"|(率|占比|%|％|年份|年度|编号|序号)",
    re.IGNORECASE,
)


class _EncryptedPDFError(ValueError):
    """Raised when an encrypted or hex-obfuscated /Encrypt PDF is encountered."""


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


@dataclass
class _XlsxInfo:
    inspect_segs: list[str] = field(default_factory=list)
    shared_strings: list[str] = field(default_factory=list)
    sheet_header_rows: dict[str, int] = field(default_factory=dict)
    sheet_col_units: dict[str, dict[str, str]] = field(default_factory=dict)
    preview_rows: list[str] = field(default_factory=list)
    all_family_values: list[tuple[str, float]] = field(default_factory=list)
    worksheet_parts: list[str] = field(default_factory=list)
    shared_strings_part: str | None = None
    workbook_part: str | None = None
    calc_chain_part: str | None = None
    content_types_part: str | None = None
    comment_parts: list[str] = field(default_factory=list)
    drawing_parts: list[str] = field(default_factory=list)
    chart_parts: list[str] = field(default_factory=list)
    pivot_def_parts: list[str] = field(default_factory=list)
    pivot_rec_parts: list[str] = field(default_factory=list)
    rels_parts: list[str] = field(default_factory=list)
    core_props_part: str | None = None
    custom_props_part: str | None = None
    embedding_parts: list[str] = field(default_factory=list)
    media_parts: list[str] = field(default_factory=list)


@dataclass
class _OoxmlPackageMeta:
    norm_to_actual: dict[str, str] = field(default_factory=dict)
    content_types: dict[str, str] = field(default_factory=dict)
    content_types_part: str | None = None
    embedding_parts: list[str] = field(default_factory=list)
    media_parts: list[str] = field(default_factory=list)
    rels_parts: list[str] = field(default_factory=list)
    core_props_part: str | None = None
    custom_props_part: str | None = None


def _norm_zip_path(name: str) -> str:
    return name.replace("\\", "/").lstrip("/").lower()


def _col_index_to_letter(idx: int) -> str:
    """Convert 1-based Excel column index to column letter (1->'A', 26->'Z', 27->'AA')."""
    if idx <= 0:
        return "A"
    out: list[str] = []
    n = idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out.append(chr(ord("A") + rem))
    return "".join(reversed(out))


def _col_letter_to_index(col: str) -> int:
    """Convert Excel column letter(s) to 1-based index ('A'->1, 'AA'->27)."""
    acc = 0
    for ch in col.upper():
        if "A" <= ch <= "Z":
            acc = acc * 26 + (ord(ch) - ord("A") + 1)
    return acc


def _decode_text_bytes(raw: bytes) -> str:
    """Decode text bytes prioritizing UTF-32/UTF-16/UTF-8 BOMs before UTF-8/GB18030 fallback."""
    if not raw:
        return ""
    # Check UTF-32 BOMs BEFORE UTF-16 BOMs (UTF-32-LE starts with \xff\xfe\x00\x00!)
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        try:
            return raw.decode("utf-32")
        except UnicodeDecodeError:
            pass
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass

    # Heuristic for BOM-less UTF-16LE / UTF-16BE (Excel Unicode exports sometimes omit BOM)
    sample = raw[:256]
    if len(sample) >= 8 and len(raw) % 2 == 0 and b"\x00" in sample:
        even_zeros = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
        odd_zeros = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        half = len(sample) // 2
        if odd_zeros >= max(3, half // 3) and even_zeros < odd_zeros // 2:
            try:
                return raw.decode("utf-16-le")
            except UnicodeDecodeError:
                pass
        if even_zeros >= max(3, half // 3) and odd_zeros < even_zeros // 2:
            try:
                return raw.decode("utf-16-be")
            except UnicodeDecodeError:
                pass

    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _cloaked_name(filename: str, force_ext: str | None = None) -> str:
    p = Path(filename or "document.txt")
    stem = re.sub(r"[^\w.\-\u4e00-\u9fff]+", "_", p.stem).strip("_") or "document"
    ext = force_ext if force_ext is not None else (p.suffix.lower() if p.suffix else ".txt")
    return f"{stem}_prism_cloaked{ext}"


# ---------------------------------------------------------------------------
# PDF Text Extraction (pypdf + pure-stdlib zlib FlateDecode fallback)
# ---------------------------------------------------------------------------

def _pdf_has_obfuscated_encrypt(raw: bytes) -> bool:
    """Detect /Encrypt in PDF trailer/objects even when obfuscated with PDF hex names like /En#63rypt."""
    if not raw or not raw.lstrip()[:16].startswith(b"%PDF-"):
        return False
    # Fast path for standard /Encrypt
    if b"/Encrypt" in raw:
        return True
    # Decode PDF name #XX hex escapes in non-stream header/trailer regions (bounded)
    head_tail = raw[:65536] + b"\n" + raw[-65536:]
    if b"#" not in head_tail:
        return False
    decoded_names = _PDF_NAME_HEX_RE.sub(lambda m: bytes([int(m.group(1), 16)]), head_tail)
    return bool(re.search(rb"/Encrypt(?:\s|\d|<<|\[|/|$)", decoded_names))


def _decode_pdf_literal_bytes(b: bytes) -> str:
    if not b:
        return ""
    if b.startswith(b"\xfe\xff"):
        return b[2:].decode("utf-16-be", errors="ignore")
    if b.startswith(b"\xff\xfe"):
        return b[2:].decode("utf-16-le", errors="ignore")
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return b.decode("gb18030")
    except UnicodeDecodeError:
        return b.decode("latin-1", errors="ignore")


def _extract_pdf_strings_from_content_stream(stream_bytes: bytes) -> list[str]:
    """Extract PDF literal strings (...) and hex strings <...> from a decoded PDF content stream."""
    out: list[str] = []
    n = len(stream_bytes)
    i = 0
    while i < n:
        ch = stream_bytes[i]
        if ch == 40:  # '('
            depth = 1
            i += 1
            buf = bytearray()
            while i < n and depth > 0:
                c = stream_bytes[i]
                if c == 92 and i + 1 < n:  # backslash escape
                    nxt = stream_bytes[i + 1]
                    if nxt == ord("n"):
                        buf.append(10)
                        i += 2
                    elif nxt == ord("r"):
                        buf.append(13)
                        i += 2
                    elif nxt == ord("t"):
                        buf.append(9)
                        i += 2
                    elif nxt == ord("b"):
                        buf.append(8)
                        i += 2
                    elif nxt == ord("f"):
                        buf.append(12)
                        i += 2
                    elif nxt in (40, 41, 92):
                        buf.append(nxt)
                        i += 2
                    elif nxt in (10, 13):
                        i += 2
                        if nxt == 13 and i < n and stream_bytes[i] == 10:
                            i += 1
                    elif 48 <= nxt <= 55:
                        oct_digits = bytes([nxt])
                        i += 2
                        for _ in range(2):
                            if i < n and 48 <= stream_bytes[i] <= 55:
                                oct_digits += bytes([stream_bytes[i]])
                                i += 1
                            else:
                                break
                        buf.append(int(oct_digits, 8) & 0xFF)
                    else:
                        buf.append(nxt)
                        i += 2
                elif c == 40:
                    depth += 1
                    buf.append(c)
                    i += 1
                elif c == 41:
                    depth -= 1
                    if depth > 0:
                        buf.append(c)
                    i += 1
                else:
                    buf.append(c)
                    i += 1
            txt = _decode_pdf_literal_bytes(bytes(buf)).strip()
            if txt:
                out.append(txt)
        else:
            i += 1

    # Also inspect hex strings <...> when followed by Tj/TJ operators
    for hm in _PDF_HEX_STR_RE.finditer(stream_bytes):
        after = stream_bytes[hm.end() : hm.end() + 12]
        if not re.search(rb"Tj|TJ|\]", after):
            continue
        hex_clean = re.sub(rb"\s+", b"", hm.group(1))
        if len(hex_clean) % 2 == 1:
            hex_clean += b"0"
        try:
            raw_h = bytes.fromhex(hex_clean.decode("ascii"))
        except ValueError:
            continue
        if len(raw_h) >= 4 and (raw_h.startswith(b"\xfe\xff") or sum(1 for b in raw_h[::2] if b == 0) >= len(raw_h) // 3):
            decoded = raw_h.decode("utf-16-be", errors="ignore").lstrip("\ufeff").strip()
        else:
            decoded = _decode_pdf_literal_bytes(raw_h).strip()
        if decoded and any(c.isalnum() or "\u4e00" <= c <= "\u9fff" for c in decoded):
            out.append(decoded)

    return out


def _extract_pdf_flatedecode_fallback(raw: bytes, max_chars: int = 120_000) -> str:
    """Pure-stdlib zlib FlateDecode + PDF text-operator fallback for synthetic/non-standard/UTF-8 PDFs."""
    chunks: list[str] = []
    total_chars = 0
    decomp_budget = MAX_PDF_DECOMPRESSED_BYTES
    streams_seen = 0

    for sm in _PDF_STREAM_RE.finditer(raw):
        if streams_seen >= 256 or decomp_budget <= 0 or total_chars >= max_chars:
            break
        streams_seen += 1
        blob = sm.group(1)
        if not blob:
            continue
        decompressed: bytes | None = None
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                dobj = zlib.decompressobj(wbits)
                candidate = dobj.decompress(blob, min(decomp_budget, 1024 * 1024))
                if candidate:
                    decompressed = candidate
                    decomp_budget -= len(candidate)
                    break
            except zlib.error:
                continue
        target_bytes = decompressed if decompressed is not None else blob[: min(len(blob), 262144)]
        extracted = _extract_pdf_strings_from_content_stream(target_bytes)
        for seg in extracted:
            chunks.append(seg)
            total_chars += len(seg) + 1
            if total_chars >= max_chars:
                break

    # Also scan uncompressed PDF literal strings outside streams (e.g. /Title (...), inline BT/ET)
    if total_chars < max_chars:
        for meta_m in re.finditer(rb"/(?:Title|Subject|Author|Keywords|Creator)\s*\(([^)]{1,512})\)", raw[:131072]):
            mt = _decode_pdf_literal_bytes(meta_m.group(1)).strip()
            if mt and mt not in chunks:
                chunks.append(mt)
                total_chars += len(mt) + 1
                if total_chars >= max_chars:
                    break

    return "\n".join(chunks)[:max_chars]


def extract_pdf_text_bytes(raw: bytes, max_chars: int = 120_000) -> str:
    """Extract text from an unencrypted PDF byte payload (reusable by Anthropic proxy document blocks).

    Uses `pypdf.PdfReader` first (metadata + pages), and augments/falls back to pure-stdlib
    `zlib` FlateDecode stream extraction when pypdf fails, returns empty, or encounters WinAnsi
    mojibake on raw UTF-8 PDF content streams. Raises `_EncryptedPDFError` (a `ValueError` subclass)
    on password-protected or hex-obfuscated `/Encrypt` PDFs.
    """
    if not raw:
        return ""
    if _pdf_has_obfuscated_encrypt(raw):
        raise _EncryptedPDFError("检测到加密/密码保护 PDF（含 /Encrypt 字典），已按 Fail-Closed 拒绝解析")

    pypdf_parts: list[str] = []
    pypdf_chars = 0
    pypdf_failed = False

    if pypdf is not None:
        try:
            reader = pypdf.PdfReader(io.BytesIO(raw), strict=False)
            if reader.is_encrypted:
                raise _EncryptedPDFError("检测到加密/密码保护 PDF，已按 Fail-Closed 拒绝解析")
            meta = reader.metadata
            if meta:
                for key in ("/Title", "/Subject", "/Author", "/Keywords", "/Creator"):
                    val = meta.get(key)
                    if isinstance(val, str) and val.strip():
                        pypdf_parts.append(val.strip())
                        pypdf_chars += len(val) + 1
            for page in reader.pages[:MAX_PDF_PAGES]:
                if pypdf_chars >= max_chars:
                    break
                try:
                    txt = page.extract_text() or ""
                except Exception:
                    continue
                if txt.strip():
                    pypdf_parts.append(txt)
                    pypdf_chars += len(txt) + 1
        except _EncryptedPDFError:
            raise
        except Exception:
            pypdf_failed = True
    else:
        pypdf_failed = True

    pypdf_text = "\n".join(pypdf_parts).strip()
    has_mojibake = bool(pypdf_text and _WINANSI_MOJIBAKE_RE.search(pypdf_text))

    if pypdf_failed or not pypdf_text or has_mojibake:
        fallback_text = _extract_pdf_flatedecode_fallback(raw, max_chars=max_chars).strip()
        if fallback_text:
            if not pypdf_text or has_mojibake:
                # If fallback recovered genuine UTF-8 Chinese where pypdf produced WinAnsi mojibake, prefer fallback!
                fb_cjk = sum(1 for ch in fallback_text if "\u4e00" <= ch <= "\u9fff")
                py_cjk = sum(1 for ch in pypdf_text if "\u4e00" <= ch <= "\u9fff")
                if not pypdf_text or fb_cjk > py_cjk:
                    return fallback_text[:max_chars]
            combined = f"{pypdf_text}\n{fallback_text}"
            return combined[:max_chars]

    return pypdf_text[:max_chars]


# ---------------------------------------------------------------------------
# Spreadsheet / JSON Header & Number Helpers
# ---------------------------------------------------------------------------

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


def _has_explicit_unit(header: str) -> bool:
    h = header.strip().lower()
    return any(u in h for u in _EXPLICIT_UNIT_HINTS)


def _infer_json_key_unit(key: str) -> str | None:
    """Infer financial unit for a JSON dict key when it matches financial cues (excluding ratios/IDs)."""
    k = key.strip()
    if not k:
        return None
    if _JSON_IMMUNE_KEY_RE.search(k):
        return None
    if not _JSON_FIN_KEY_RE.search(k):
        return None
    kl = k.lower()
    if "亿美元" in kl or "usd_b" in kl or "billion" in kl:
        return "亿美元"
    if "万美元" in kl or "usd_w" in kl:
        return "万美元"
    if "亿元" in kl or re.search(r"(?:^|_)yi(?:$|_)", kl) or kl.endswith("yi"):
        return "亿元"
    if "万元" in kl or re.search(r"(?:^|_)wan(?:$|_)", kl) or kl.endswith("wan"):
        return "万元"
    if "元/w" in kl or "元/瓦" in kl or "单瓦" in kl or "per_w" in kl:
        return "元/W"
    if "usd" in kl or "美元" in kl:
        return "美元"
    if "eur" in kl or "欧元" in kl:
        return "欧元"
    if any(w in kl for w in ("revenue", "cost", "profit", "营收", "收入", "成本", "利润", "毛利", "净利", "合同额")):
        return "亿元"
    if any(w in kl for w in ("price", "报价", "底价", "单价")):
        return "元/W"
    return "万元"


def _format_like(orig_str: str, scaled_val: float) -> str:
    clean = orig_str.strip()
    has_comma = "," in clean
    raw_num = clean.replace(",", "")
    dec = len(raw_num.split(".")[1]) if "." in raw_num else (2 if abs(scaled_val) < 10 else 1)
    dec = min(max(dec, 0), 4)
    if has_comma:
        return f"{scaled_val:,.{dec}f}"
    return f"{scaled_val:.{dec}f}"


# ---------------------------------------------------------------------------
# ZIP / OOXML Hardening & Case-Insensitive Relationship Discovery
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


def _fast_l1_oss_scan(
    text: str,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cache: dict[str, L1ScanOutput] | None = None,
) -> L1ScanOutput:
    """Fast L1 + OSS NER scan (<0.05ms) for cell/key/metadata cloaking without per-cell ONNX L2."""
    if cache is not None and text in cache:
        return cache[text]
    l1_out = decision_engine.l1.scan(text, entropy_enabled=policy.entropy_secret_guard)
    existing_spans = [(h.start, h.end) for h in l1_out.hits]
    oss_hits, _ = decision_engine.oss_ner.scan(text, policy.oss_ner_backend, existing_spans)
    if oss_hits:
        for oh in oss_hits:
            l1_out.hits.append(oh)
            if oh.category.startswith("pii_"):
                l1_out.pii_hits.append(oh)
            else:
                l1_out.entity_hits.append(oh)
        l1_out.has_public_exempt_cue = False
    if cache is not None and len(cache) < 2048:
        cache[text] = l1_out
    return l1_out


def _lock_numeric_scale_factor(
    vault: SessionVault,
    all_family_values: list[tuple[str, float]],
    eff_profile: NumericCloakProfile,
    has_reporting_intent: bool,
) -> tuple[float, str, str]:
    """Lock SessionVault scale_factor ONCE for an entire spreadsheet/JSON file (O(1) per cell afterwards)."""
    if eff_profile == "tier_symbolic":
        target_prof = "same_magnitude"
    elif eff_profile == "auto_intent":
        target_prof = "same_magnitude" if (has_reporting_intent and all_family_values) else "wide_anonymous"
    else:
        target_prof = eff_profile

    if not vault.factor_locked:
        if target_prof == "same_magnitude" and all_family_values:
            vault.scale_factor = generate_same_magnitude_scale_factor(all_family_values)
        vault.numeric_profile = target_prof
        vault.factor_locked = True

    if all_family_values and not vault.magnitude_tier:
        macro_vals = [(f, abs(v)) for f, v in all_family_values if f not in UNIT_PRICE_FAMILIES]
        pfam, pval = max(macro_vals, key=lambda x: x[1]) if macro_vals else all_family_values[0]
        _, _, _, full_tier = classify_magnitude_tier(pfam, pval)
        vault.magnitude_tier = full_tier

    return vault.scale_factor, vault.numeric_profile, vault.magnitude_tier


def _scale_pure_numeric_cell_fast(
    raw_cell: str,
    unit: str,
    vault: SessionVault,
    tier_label: str,
) -> tuple[str, list[CloakMappingItem]]:
    """Scale a pure numeric spreadsheet cell in O(1) Python math using the locked SessionVault factor."""
    m = _PURE_NUMBER_RE.match(raw_cell)
    if not m:
        return raw_cell, []
    num_token = m.group(1)
    clean_num = num_token.replace(",", "")
    try:
        orig_val = float(clean_num)
    except ValueError:
        return raw_cell, []
    if orig_val == 0.0:
        return raw_cell, []

    k = vault.scale_factor
    scaled_val = orig_val * k
    formatted = _format_like(num_token, scaled_val)
    family, mult = UNIT_SPECS.get(unit, ("CNY", 1.0))
    orig_dec = len(clean_num.split(".")[1]) if "." in clean_num else 0

    vault.active_families.add(family)
    if len(vault.numeric_anchors) < MAX_VAULT_SHEET_ANCHORS:
        vault.record_numeric_anchor(
            family=family,
            orig_base=orig_val * mult,
            scaled_base=scaled_val * mult,
            orig_decimals=orig_dec,
            orig_text=f"{num_token}{unit}",
            orig_display=orig_val,
            scaled_display=scaled_val,
            unit=unit,
        )

    mapping = CloakMappingItem(
        kind="numeric",
        original=f"{num_token} ({unit})",
        cloaked=f"{formatted} ({unit})",
        unit=unit,
        factor=round(k, 4),
        category="spreadsheet_numeric_col",
        tier_label=tier_label,
    )
    return formatted, [mapping]


# ---------------------------------------------------------------------------
# DOCX Extraction & Rebuild (Case-Insensitive + Rels + Custom Props + Charts)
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


# ---------------------------------------------------------------------------
# XLSX Extraction & Rebuild (Case-Insensitive + Omitted r + Drawings/Charts/PivotCache)
# ---------------------------------------------------------------------------

def _detect_header_row_xlsx(rows_data: list[tuple[int, list[tuple[str, str]]]]) -> tuple[int | None, dict[str, str]]:
    """Detect the true spreadsheet header row across Rows 1-10 (handles Row-1 title + Row-2 headers)."""
    best_score: tuple[int, int, int, int] | None = None
    best_row: int | None = None
    best_units: dict[str, str] = {}

    for r_num, cells in rows_data:
        if not (1 <= r_num <= 10):
            continue
        non_empty = [(col, txt) for col, txt in cells if txt.strip()]
        if not non_empty:
            continue
        cand_units: dict[str, str] = {}
        explicit_cnt = 0
        for col, txt in non_empty:
            if not col or _PURE_NUMBER_RE.match(txt):
                continue
            u = _infer_header_unit(txt)
            if u:
                cand_units[col] = u
                if _has_explicit_unit(txt):
                    explicit_cnt += 1
        if not cand_units:
            continue
        score = (len(cand_units), 1 if len(non_empty) >= 2 else 0, explicit_cnt, -r_num)
        if best_score is None or score > best_score:
            best_score = score
            best_row = r_num
            best_units = cand_units

    return best_row, best_units


def _extract_formula_numeric_literals(formula: str) -> list[tuple[int, int, str]]:
    """Find hardcoded additive/standalone numeric literals in an Excel formula."""
    masked_chars = list(formula)
    for sm in _EXCEL_FORMULA_STR_RE.finditer(formula):
        for pos in range(sm.start(), sm.end()):
            masked_chars[pos] = " "
    masked = "".join(masked_chars)

    hits: list[tuple[int, int, str]] = []
    for m in _EXCEL_FORMULA_NUM_RE.finditer(masked):
        s, e = m.start(1), m.end(1)
        num_str = m.group(1)
        try:
            val = float(num_str)
        except ValueError:
            continue
        if val == 0.0:
            continue
        before = masked[:s].rstrip()
        if before.endswith(("*", "/", "^")):
            continue
        if before.endswith(",") and re.search(
            r"\b(?:ROUND|ROUNDUP|ROUNDDOWN|MROUND|FIXED|TRUNC|LEFT|RIGHT|MID|LARGE|SMALL)\s*\([^()]*,\s*$",
            masked[:s],
            re.IGNORECASE,
        ):
            continue
        hits.append((s, e, num_str))
    return hits


def _cloak_excel_formula(
    formula: str,
    col_unit: str | None,
    sheet_default_unit: str | None,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    tier_label: str,
    scan_cache: dict[str, L1ScanOutput],
) -> tuple[str, list[CloakMappingItem], bool]:
    """Inspect and cloak BOTH quoted string literals AND hardcoded financial numeric literals in an Excel <f> formula."""
    mappings: list[CloakMappingItem] = []
    changed = False
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    def _rep_str(m: re.Match[str]) -> str:
        nonlocal changed
        raw_inner = m.group(1).replace('""', '"')
        if not raw_inner.strip():
            return m.group(0)
        s_l1 = _fast_l1_oss_scan(raw_inner, decision_engine, policy, scan_cache)
        cr = scaler.cloak_text(raw_inner, s_l1, vault, numeric_profile=cell_prof)
        if cr.cloaked_text != raw_inner:
            changed = True
            mappings.extend(cr.mappings)
            escaped = cr.cloaked_text.replace('"', '""')
            return f'"{escaped}"'
        return m.group(0)

    out_formula = _EXCEL_FORMULA_STR_RE.sub(_rep_str, formula)

    unit = col_unit or sheet_default_unit
    if unit:
        num_hits = _extract_formula_numeric_literals(out_formula)
        if num_hits:
            k = vault.scale_factor
            family, mult = UNIT_SPECS.get(unit, ("CNY", 1.0))
            vault.active_families.add(family)
            parts: list[str] = []
            cursor = 0
            for s, e, num_str in num_hits:
                orig_val = float(num_str)
                scaled_val = orig_val * k
                formatted = _format_like(num_str, scaled_val).replace(",", "")
                parts.append(out_formula[cursor:s])
                parts.append(formatted)
                cursor = e
                changed = True
                orig_dec = len(num_str.split(".")[1]) if "." in num_str else 0
                if len(vault.numeric_anchors) < MAX_VAULT_SHEET_ANCHORS:
                    vault.record_numeric_anchor(
                        family=family,
                        orig_base=orig_val * mult,
                        scaled_base=scaled_val * mult,
                        orig_decimals=orig_dec,
                        orig_text=f"{num_str}{unit}",
                        orig_display=orig_val,
                        scaled_display=scaled_val,
                        unit=unit,
                    )
                mappings.append(
                    CloakMappingItem(
                        kind="numeric",
                        original=f"={num_str} ({unit})",
                        cloaked=f"={formatted} ({unit})",
                        unit=unit,
                        factor=round(k, 4),
                        category="spreadsheet_formula_literal",
                        tier_label=tier_label,
                    )
                )
            parts.append(out_formula[cursor:])
            out_formula = "".join(parts)

    return out_formula, mappings, changed


def _extract_xlsx_info(raw: bytes) -> tuple[_XlsxInfo, _OoxmlPackageMeta]:
    """Case-insensitive extraction of all XLSX parts including Sheet1.xml, omitted r attrs, drawings, charts & pivotCache."""
    info = _XlsxInfo()
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        _validate_zip_archive(zf)
        meta = _scan_ooxml_package_meta(zf, budget)
        info.content_types_part = meta.content_types_part
        info.core_props_part = meta.core_props_part
        info.custom_props_part = meta.custom_props_part
        info.rels_parts = list(meta.rels_parts)
        info.embedding_parts = list(meta.embedding_parts)
        info.media_parts = list(meta.media_parts)

        # Case-insensitive + ContentType-aware discovery of every XLSX XML part
        for norm, actual in sorted(meta.norm_to_actual.items()):
            ct = meta.content_types.get(norm, "")
            if norm == "xl/sharedstrings.xml" or "spreadsheetml.sharedstrings+xml" in ct:
                info.shared_strings_part = actual
            elif norm == "xl/workbook.xml" or "spreadsheetml.sheet.main+xml" in ct:
                info.workbook_part = actual
            elif norm == "xl/calcchain.xml" or "spreadsheetml.calcchain+xml" in ct:
                info.calc_chain_part = actual
            elif (
                (norm.startswith("xl/worksheets/") and norm.endswith(".xml") and "/_rels/" not in norm)
                or "spreadsheetml.worksheet+xml" in ct
            ):
                info.worksheet_parts.append(actual)
            elif (norm.startswith("xl/comments") and norm.endswith(".xml")) or "spreadsheetml.comments+xml" in ct:
                info.comment_parts.append(actual)
            elif (norm.startswith("xl/drawings/") and norm.endswith(".xml") and "/_rels/" not in norm) or "drawing+xml" in ct:
                info.drawing_parts.append(actual)
            elif (norm.startswith("xl/charts/") and norm.endswith(".xml") and "/_rels/" not in norm) or "drawingml.chart+xml" in ct:
                info.chart_parts.append(actual)
            elif (
                (norm.startswith("xl/pivotcache/pivotcachedefinition") and norm.endswith(".xml"))
                or "spreadsheetml.pivotcachedefinition+xml" in ct
            ):
                info.pivot_def_parts.append(actual)
            elif (
                (norm.startswith("xl/pivotcache/pivotcacherecords") and norm.endswith(".xml"))
                or "spreadsheetml.pivotcacherecords+xml" in ct
            ):
                info.pivot_rec_parts.append(actual)

        if info.shared_strings_part is not None:
            root = ET.fromstring(_safe_zip_read(zf, info.shared_strings_part, budget))
            for si in root:
                if si.tag.endswith("}si"):
                    text = "".join(t.text for t in si.iter() if t.tag.endswith("}t") and t.text)
                    info.shared_strings.append(text)
                    if text.strip():
                        info.inspect_segs.append(text)

        if info.workbook_part is not None:
            wb_root = ET.fromstring(_safe_zip_read(zf, info.workbook_part, budget))
            for el in wb_root.iter():
                local_tag = el.tag.rsplit("}", 1)[-1]
                if local_tag == "sheet":
                    sname = el.attrib.get("name", "")
                    if sname.strip():
                        info.inspect_segs.append(sname)
                elif local_tag == "definedName" and el.text and el.text.strip():
                    info.inspect_segs.append(el.text)

        for cname in info.comment_parts:
            c_root = ET.fromstring(_safe_zip_read(zf, cname, budget))
            for el in c_root.iter():
                if el.tag.endswith("}comment"):
                    txt = "".join(t.text for t in el.iter() if t.tag.endswith("}t") and t.text)
                    if txt.strip():
                        info.inspect_segs.append(txt)

        if info.core_props_part is not None:
            core_root = ET.fromstring(_safe_zip_read(zf, info.core_props_part, budget))
            for el in core_root.iter():
                if el.tag.rsplit("}", 1)[-1] in _CORE_PROP_TAGS and el.text and el.text.strip():
                    info.inspect_segs.append(el.text)

        if info.custom_props_part is not None:
            custom_root = ET.fromstring(_safe_zip_read(zf, info.custom_props_part, budget))
            info.inspect_segs.extend(_extract_custom_props(custom_root))

        for dp in info.drawing_parts:
            d_root = ET.fromstring(_safe_zip_read(zf, dp, budget))
            info.inspect_segs.extend(_extract_drawing_or_chart_texts(d_root))

        for chp in info.chart_parts:
            ch_root = ET.fromstring(_safe_zip_read(zf, chp, budget))
            info.inspect_segs.extend(_extract_drawing_or_chart_texts(ch_root))

        for pdp in info.pivot_def_parts:
            p_root = ET.fromstring(_safe_zip_read(zf, pdp, budget))
            for el in p_root.iter():
                local = el.tag.rsplit("}", 1)[-1]
                if local == "cacheField":
                    fname = el.attrib.get("name", "").strip()
                    if fname:
                        info.inspect_segs.append(fname)
                    f_unit = _infer_header_unit(fname)
                    for sub in el.iter():
                        sloc = sub.tag.rsplit("}", 1)[-1]
                        sv = sub.attrib.get("v", "").strip()
                        if sloc == "s" and sv:
                            info.inspect_segs.append(sv)
                        elif sloc == "n" and sv and f_unit and _PURE_NUMBER_RE.match(sv):
                            info.inspect_segs.append(f"透视表缓存 {fname}: {sv}{f_unit}")
                            fam, mult = UNIT_SPECS.get(f_unit, ("CNY", 1.0))
                            try:
                                info.all_family_values.append((fam, abs(float(sv.replace(",", ""))) * mult))
                            except ValueError:
                                pass

        for prp in info.pivot_rec_parts:
            pr_root = ET.fromstring(_safe_zip_read(zf, prp, budget))
            for el in pr_root.iter():
                if el.tag.rsplit("}", 1)[-1] == "s":
                    sv = el.attrib.get("v", "").strip()
                    if sv:
                        info.inspect_segs.append(sv)

        for rp in info.rels_parts:
            r_root = ET.fromstring(_safe_zip_read(zf, rp, budget))
            info.inspect_segs.extend(_extract_rels_external_targets(r_root))

        # Inspect worksheets with omitted <row r> / <c r> auto-incrementing counters!
        for name in info.worksheet_parts:
            root = ET.fromstring(_safe_zip_read(zf, name, budget))
            parsed_rows: list[tuple[int, list[tuple[str, str, str | None]]]] = []
            header_scan_rows: list[tuple[int, list[tuple[str, str]]]] = []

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

                row_cells: list[tuple[str, str, str | None]] = []
                hdr_cells: list[tuple[str, str]] = []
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
                    f_text = f_el.text.strip() if (f_el is not None and f_el.text) else None

                    val_str = ""
                    if ctype == "s":
                        if v_el is not None and v_el.text and v_el.text.isdigit():
                            si_idx = int(v_el.text)
                            if 0 <= si_idx < len(info.shared_strings):
                                val_str = info.shared_strings[si_idx]
                    elif ctype == "inlineStr":
                        val_str = "".join(t.text for t in c_el.iter() if t.tag.endswith("}t") and t.text)
                        if val_str.strip():
                            info.inspect_segs.append(val_str)
                    elif v_el is not None and v_el.text:
                        val_str = v_el.text.strip()

                    row_cells.append((col_let, val_str, f_text))
                    if r_num <= 10:
                        hdr_cells.append((col_let, val_str))
                parsed_rows.append((r_num, row_cells))
                if r_num <= 10:
                    header_scan_rows.append((r_num, hdr_cells))

            hdr_row, col_units = _detect_header_row_xlsx(header_scan_rows)
            if hdr_row is not None:
                info.sheet_header_rows[name] = hdr_row
            info.sheet_col_units[name] = col_units
            default_unit = next(iter(col_units.values()), None)

            for r_num, row_cells in parsed_rows:
                row_vals: list[str] = []
                annotated_vals: list[str] = []
                for col_let, val_str, f_text in row_cells:
                    if val_str:
                        row_vals.append(val_str)
                    if f_text:
                        for sm in _EXCEL_FORMULA_STR_RE.finditer(f_text):
                            inner_s = sm.group(1).replace('""', '"')
                            if inner_s.strip():
                                info.inspect_segs.append(inner_s)
                        num_lits = _extract_formula_numeric_literals(f_text)
                        f_unit = col_units.get(col_let) or default_unit
                        if num_lits and f_unit:
                            lit_desc = ", ".join(f"{num_s}{f_unit}" for _, _, num_s in num_lits)
                            info.inspect_segs.append(f"内部财务公式: {lit_desc}")
                            fam, mult = UNIT_SPECS.get(f_unit, ("CNY", 1.0))
                            for _, _, num_s in num_lits:
                                try:
                                    info.all_family_values.append((fam, abs(float(num_s)) * mult))
                                except ValueError:
                                    pass
                        elif any(ord(ch) > 127 for ch in f_text):
                            info.inspect_segs.append(f_text)
                    if hdr_row is not None and r_num > hdr_row and col_let in col_units and _PURE_NUMBER_RE.match(val_str):
                        u = col_units[col_let]
                        annotated_vals.append(f"{val_str}{u}")
                        fam, mult = UNIT_SPECS.get(u, ("CNY", 1.0))
                        try:
                            info.all_family_values.append((fam, abs(float(val_str.replace(",", ""))) * mult))
                        except ValueError:
                            pass
                    elif val_str:
                        annotated_vals.append(val_str)

                if row_vals:
                    info.preview_rows.append(", ".join(row_vals))
                    if hdr_row is not None and r_num > hdr_row and col_units:
                        info.inspect_segs.append(f"内部财务表格行: {', '.join(annotated_vals)}")

    return info, meta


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

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        _validate_zip_archive(zin)
        processed: dict[str, bytes] = dict(rebuilt_embeddings)

        if xlsx_info.shared_strings_part is not None:
            root = ET.fromstring(_safe_zip_read(zin, xlsx_info.shared_strings_part, budget))
            si_idx = 0
            for si in root:
                if si.tag.endswith("}si"):
                    t_nodes = [t for t in si.iter() if t.tag.endswith("}t")]
                    if si_idx < len(shared_strings_cloaked) and t_nodes:
                        t_nodes[0].text = shared_strings_cloaked[si_idx]
                        for extra in t_nodes[1:]:
                            extra.text = ""
                    si_idx += 1
            processed[xlsx_info.shared_strings_part] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        if xlsx_info.workbook_part is not None:
            wb_root = ET.fromstring(_safe_zip_read(zin, xlsx_info.workbook_part, budget))
            wb_changed = False
            used_sheet_names: set[str] = set()
            for el in wb_root.iter():
                local_tag = el.tag.rsplit("}", 1)[-1]
                if local_tag == "sheet":
                    sname = el.attrib.get("name", "")
                    if sname.strip():
                        s_l1 = _fast_l1_oss_scan(sname, decision_engine, policy, scan_cache)
                        cr = scaler.cloak_text(sname, s_l1, vault, numeric_profile=cell_prof)
                        if cr.cloaked_text != sname:
                            safe_name = _EXCEL_SHEET_BAD_CHARS_RE.sub("_", cr.cloaked_text)[:31].strip() or "Sheet"
                            base_sn = safe_name
                            suffix_i = 2
                            while safe_name in used_sheet_names:
                                safe_name = f"{base_sn[:28]}_{suffix_i}"
                                suffix_i += 1
                            el.attrib["name"] = safe_name
                            extra_mappings.extend(cr.mappings)
                            wb_changed = True
                        used_sheet_names.add(el.attrib.get("name", ""))
                elif local_tag == "definedName" and el.text and el.text.strip():
                    orig_dn = el.text
                    dn_l1 = _fast_l1_oss_scan(orig_dn, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(orig_dn, dn_l1, vault, numeric_profile=cell_prof)
                    if cr.cloaked_text != orig_dn:
                        el.text = cr.cloaked_text
                        extra_mappings.extend(cr.mappings)
                        wb_changed = True
            if wb_changed:
                processed[xlsx_info.workbook_part] = ET.tostring(wb_root, encoding="utf-8", xml_declaration=True)

        for cname in xlsx_info.comment_parts:
            c_root = ET.fromstring(_safe_zip_read(zin, cname, budget))
            c_changed = False
            for el in c_root.iter():
                if el.tag.endswith("}comment"):
                    t_nodes = [t for t in el.iter() if t.tag.endswith("}t")]
                    orig_c = "".join(t.text or "" for t in t_nodes)
                    if orig_c.strip():
                        c_l1 = _fast_l1_oss_scan(orig_c, decision_engine, policy, scan_cache)
                        cr = scaler.cloak_text(orig_c, c_l1, vault, numeric_profile=cell_prof)
                        if cr.cloaked_text != orig_c and t_nodes:
                            t_nodes[0].text = cr.cloaked_text
                            for extra in t_nodes[1:]:
                                extra.text = ""
                            extra_mappings.extend(cr.mappings)
                            c_changed = True
            if c_changed:
                processed[cname] = ET.tostring(c_root, encoding="utf-8", xml_declaration=True)

        if xlsx_info.core_props_part is not None:
            core_root = ET.fromstring(_safe_zip_read(zin, xlsx_info.core_props_part, budget))
            core_changed = False
            for el in core_root.iter():
                if el.tag.rsplit("}", 1)[-1] in _CORE_PROP_TAGS and el.text and el.text.strip():
                    orig_txt = el.text
                    p_l1 = _fast_l1_oss_scan(orig_txt, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(orig_txt, p_l1, vault, numeric_profile=cell_prof)
                    if cr.cloaked_text != orig_txt:
                        el.text = cr.cloaked_text
                        extra_mappings.extend(cr.mappings)
                        core_changed = True
            if core_changed:
                processed[xlsx_info.core_props_part] = ET.tostring(core_root, encoding="utf-8", xml_declaration=True)

        if xlsx_info.custom_props_part is not None:
            custom_root = ET.fromstring(_safe_zip_read(zin, xlsx_info.custom_props_part, budget))
            c_changed, c_maps = _cloak_custom_props(
                custom_root, vault, scaler, decision_engine, policy, cell_prof, scan_cache
            )
            if c_changed:
                extra_mappings.extend(c_maps)
                processed[xlsx_info.custom_props_part] = ET.tostring(custom_root, encoding="utf-8", xml_declaration=True)

        for dp in xlsx_info.drawing_parts:
            d_root = ET.fromstring(_safe_zip_read(zin, dp, budget))
            d_changed, d_maps = _cloak_drawing_or_chart_xml(
                d_root, vault, scaler, decision_engine, policy, cell_prof, tier_label, scan_cache
            )
            if d_changed:
                extra_mappings.extend(d_maps)
                processed[dp] = ET.tostring(d_root, encoding="utf-8", xml_declaration=True)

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
            )
            if ch_changed:
                extra_mappings.extend(ch_maps)
                processed[chp] = ET.tostring(ch_root, encoding="utf-8", xml_declaration=True)

        # Cloak xl/pivotCache/pivotCacheDefinition*.xml & pivotCacheRecords*.xml (closes PivotTable plaintext cache leak!)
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
                    cr_f = scaler.cloak_text(fname, f_l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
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
                            cr_s = scaler.cloak_text(sv, s_l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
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
                processed[pdp] = ET.tostring(p_root, encoding="utf-8", xml_declaration=True)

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
                            cr_s = scaler.cloak_text(sv, s_l1, vault, numeric_profile=cell_prof, append_delegation_brief=False)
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
                processed[prp] = ET.tostring(pr_root, encoding="utf-8", xml_declaration=True)

        for rp in xlsx_info.rels_parts:
            r_root = ET.fromstring(_safe_zip_read(zin, rp, budget))
            r_changed, r_maps = _cloak_rels_external_targets(
                r_root, vault, scaler, decision_engine, policy, cell_prof, scan_cache
            )
            if r_changed:
                extra_mappings.extend(r_maps)
                processed[rp] = ET.tostring(r_root, encoding="utf-8", xml_declaration=True)

        # Cloak worksheets (case-insensitive paths + omitted <row r>/<c r> auto-counters)
        for sname in xlsx_info.worksheet_parts:
            root = ET.fromstring(_safe_zip_read(zin, sname, budget))
            col_units = xlsx_info.sheet_col_units.get(sname, {})
            hdr_row = xlsx_info.sheet_header_rows.get(sname, 1)
            default_unit = next(iter(col_units.values()), None)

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

                    if ctype == "s" and v_el is not None and v_el.text and v_el.text.isdigit():
                        idx_s = int(v_el.text)
                        if 0 <= idx_s < len(shared_strings_cloaked):
                            row_preview.append(shared_strings_cloaked[idx_s])
                    elif ctype == "inlineStr":
                        t_nodes = [t for t in c_el.iter() if t.tag.endswith("}t")]
                        orig_is = "".join(t.text or "" for t in t_nodes)
                        if orig_is.strip():
                            is_l1 = _fast_l1_oss_scan(orig_is, decision_engine, policy, scan_cache)
                            cr = scaler.cloak_text(orig_is, is_l1, vault, numeric_profile=cell_prof)
                            if t_nodes:
                                t_nodes[0].text = cr.cloaked_text
                                for extra in t_nodes[1:]:
                                    extra.text = ""
                            row_preview.append(cr.cloaked_text)
                            extra_mappings.extend(cr.mappings)
                    elif f_el is not None:
                        if v_el is not None:
                            c_el.remove(v_el)
                            drop_calc_chain = True
                        if f_el.text and f_el.text.strip():
                            new_f, f_maps, f_changed = _cloak_excel_formula(
                                f_el.text,
                                col_units.get(col_let),
                                default_unit,
                                vault,
                                scaler,
                                decision_engine,
                                policy,
                                eff_profile,
                                tier_label,
                                scan_cache,
                            )
                            if f_changed:
                                f_el.text = new_f
                                extra_mappings.extend(f_maps)
                                drop_calc_chain = True
                        row_preview.append(f"={f_el.text or 'FORMULA'} [已清缓存防泄露]")
                    elif col_units and r_num > hdr_row and col_let in col_units and v_el is not None and v_el.text:
                        scaled_str, maps = _scale_pure_numeric_cell_fast(
                            v_el.text,
                            col_units[col_let],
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
            processed[sname] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        if drop_calc_chain and xlsx_info.content_types_part is not None:
            ct_root = ET.fromstring(_safe_zip_read(zin, xlsx_info.content_types_part, budget))
            for child in list(ct_root):
                if child.attrib.get("PartName", "").lower().endswith("/calcchain.xml"):
                    ct_root.remove(child)
            processed[xlsx_info.content_types_part] = ET.tostring(ct_root, encoding="utf-8", xml_declaration=True)

        for item in zin.infolist():
            if drop_calc_chain and _norm_zip_path(item.filename) == "xl/calcchain.xml":
                continue
            data = processed.get(item.filename)
            if data is None:
                data = _safe_zip_read(zin, item.filename, budget)
            zout.writestr(item, data)

    return out_buf.getvalue(), extra_mappings, cloaked_preview_rows


# ---------------------------------------------------------------------------
# Iterative-Stack JSON Depth Guard, Segment Extraction & Tree Cloaking (<= 64)
# ---------------------------------------------------------------------------

def _check_json_nesting_depth(raw_text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """O(N) iterative nesting depth guard executed BEFORE json.loads() to prevent Python RecursionError."""
    depth = 0
    in_str = False
    esc = False
    for ch in raw_text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{" or ch == "[":
                depth += 1
                if depth > max_depth:
                    raise ValueError(f"JSON 嵌套深度超过安全上限 ({max_depth} 层)，已拒绝解析")
            elif ch == "}" or ch == "]":
                depth = max(0, depth - 1)


def _extract_json_segments(
    obj: Any,
    out: list[str],
    family_values: list[tuple[str, float]],
    *,
    max_depth: int = MAX_JSON_DEPTH,
) -> None:
    """Iterative-stack extraction of JSON strings, sensitive keys, and financial-keyed numeric fields."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON 嵌套深度超过安全上限 ({max_depth} 层)，已拒绝解析")
        if isinstance(cur, str):
            if cur.strip():
                out.append(cur)
        elif isinstance(cur, list):
            for item in reversed(cur):
                stack.append((item, depth + 1))
        elif isinstance(cur, dict):
            # Process in original dict order by pushing reversed onto stack for nested values
            children_to_push: list[tuple[Any, int]] = []
            for k, v in cur.items():
                k_str = str(k)
                k_stripped = k_str.strip()
                fin_unit = _infer_json_key_unit(k_stripped)
                has_non_ascii = any(ord(ch) > 127 for ch in k_stripped)

                if k_stripped and (has_non_ascii or len(k_stripped) >= 6):
                    out.append(k_stripped)

                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    if fin_unit is not None and v != 0:
                        out.append(f"内部财务字段 {k_stripped}: {v}{fin_unit}")
                        fam, mult = UNIT_SPECS.get(fin_unit, ("CNY", 1.0))
                        family_values.append((fam, abs(float(v)) * mult))
                    elif has_non_ascii:
                        out.append(f"{k_stripped}: {v}")
                        if isinstance(v, float) and v != 0:
                            family_values.append(("CNY", abs(float(v)) * 1e8))
                else:
                    children_to_push.append((v, depth + 1))
            for child in reversed(children_to_push):
                stack.append(child)


def _cloak_json_tree(
    obj: Any,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    tier_label: str,
    mappings_out: list[CloakMappingItem],
    scan_cache: dict[str, L1ScanOutput],
    *,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Iterative-stack JSON cloaker for strings, sensitive dict keys, and financial/entity-keyed numbers."""
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    def _cloak_scalar_str(s: str) -> str:
        if not s.strip():
            return s
        s_l1 = _fast_l1_oss_scan(s, decision_engine, policy, scan_cache)
        cr = scaler.cloak_text(s, s_l1, vault, numeric_profile=eff_profile)
        mappings_out.extend(cr.mappings)
        return cr.cloaked_text

    def _scale_json_num(k_str: str, new_k: str, v: int | float, use_unit: str) -> Any:
        kf = vault.scale_factor
        orig_f = float(v)
        scaled_f = orig_f * kf
        orig_s = str(v)
        orig_dec = len(orig_s.split(".")[1]) if "." in orig_s else 0
        out_dec = min(4, max(2 if isinstance(v, float) else 1, orig_dec))
        new_v: Any = round(scaled_f, out_dec)
        fam, mult = UNIT_SPECS.get(use_unit, ("CNY", 1.0))
        vault.active_families.add(fam)
        if len(vault.numeric_anchors) < MAX_VAULT_SHEET_ANCHORS:
            vault.record_numeric_anchor(
                family=fam,
                orig_base=orig_f * mult,
                scaled_base=scaled_f * mult,
                orig_decimals=orig_dec,
                orig_text=f"{orig_s}{use_unit}",
                orig_display=orig_f,
                scaled_display=scaled_f,
                unit=use_unit,
            )
        mappings_out.append(
            CloakMappingItem(
                kind="numeric",
                original=f"{k_str}={v}",
                cloaked=f"{new_k}={new_v}",
                unit=use_unit,
                factor=round(kf, 4),
                category="json_numeric_field",
                tier_label=tier_label,
            )
        )
        return new_v

    root_holder: list[Any] = [None]
    # Stack frame: (node, depth, setter_callable)
    stack: list[tuple[Any, int, Any]] = [(obj, 0, lambda val: root_holder.__setitem__(0, val))]

    while stack:
        cur, depth, assign = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON 嵌套深度超过安全上限 ({max_depth} 层)，已拒绝解析")

        if isinstance(cur, str):
            assign(_cloak_scalar_str(cur))
        elif isinstance(cur, list):
            new_list: list[Any] = [None] * len(cur)
            assign(new_list)
            for idx in range(len(cur) - 1, -1, -1):
                stack.append((cur[idx], depth + 1, lambda val, lst=new_list, i=idx: lst.__setitem__(i, val)))
        elif isinstance(cur, dict):
            new_dict: dict[str, Any] = {}
            assign(new_dict)
            pending_children: list[tuple[Any, int, Any]] = []
            for k, v in cur.items():
                k_str = str(k)
                fin_unit = _infer_json_key_unit(k_str)
                new_k = k_str
                key_was_entity = False

                if k_str.strip():
                    k_l1 = _fast_l1_oss_scan(k_str, decision_engine, policy, scan_cache)
                    if k_l1.entity_hits or k_l1.pii_hits or k_l1.finance_num_hits:
                        key_was_entity = bool(k_l1.entity_hits)
                        cr_k = scaler.cloak_text(k_str, k_l1, vault, numeric_profile=cell_prof)
                        new_k = cr_k.cloaked_text
                        mappings_out.extend(cr_k.mappings)

                cand_k = new_k
                dup_i = 2
                while cand_k in new_dict:
                    cand_k = f"{new_k}_{dup_i}"
                    dup_i += 1

                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    should_scale = False
                    use_unit = fin_unit
                    if fin_unit is not None and v != 0:
                        should_scale = True
                    elif key_was_entity and v != 0 and (
                        isinstance(v, float) or (abs(v) >= 10 and not (1990 <= v <= 2099))
                    ):
                        should_scale = True
                        use_unit = "亿元" if abs(v) < 1000 else "万元"

                    if should_scale and use_unit is not None:
                        new_dict[cand_k] = _scale_json_num(k_str, new_k, v, use_unit)
                    else:
                        new_dict[cand_k] = v
                else:
                    new_dict[cand_k] = None
                    pending_children.append(
                        (v, depth + 1, lambda val, d=new_dict, key=cand_k: d.__setitem__(key, val))
                    )
            for frame in reversed(pending_children):
                stack.append(frame)
        else:
            assign(cur)

    return root_holder[0]


def _detect_csv_header_row(csv_rows: list[list[str]]) -> tuple[int, dict[int, str]]:
    """Detect the true CSV header row across Rows 0-9 (handles title rows above headers)."""
    best_score: tuple[int, int, int, int] | None = None
    best_idx = 0
    best_units: dict[int, str] = {}

    for ri, row in enumerate(csv_rows[:10]):
        non_empty = [(ci, c) for ci, c in enumerate(row) if c.strip()]
        if not non_empty:
            continue
        cand_units: dict[int, str] = {}
        explicit_cnt = 0
        for ci, cell in non_empty:
            if _PURE_NUMBER_RE.match(cell):
                continue
            u = _infer_header_unit(cell)
            if u:
                cand_units[ci] = u
                if _has_explicit_unit(cell):
                    explicit_cnt += 1
        if not cand_units:
            continue
        score = (len(cand_units), 1 if len(non_empty) >= 2 else 0, explicit_cnt, -ri)
        if best_score is None or score > best_score:
            best_score = score
            best_idx = ri
            best_units = cand_units

    return best_idx, best_units


def _inspect_document_segments(
    segments: list[str],
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> tuple[InspectResult, list[L1ScanOutput]]:
    """Inspect all document segments with zero missed threats and fast chunked L2 for large tables."""
    rank = {"PASS": 0, "CLOAK": 1, "BLOCK": 2}
    if len(segments) <= 12:
        per_seg: list[tuple[InspectResult, L1ScanOutput]] = []
        worst: InspectResult | None = None
        for seg in segments:
            res, l1_out = decision_engine.inspect(seg, policy, mode_override)
            per_seg.append((res, l1_out))
            if worst is None or rank.get(res.action, 0) > rank.get(worst.action, 0):
                worst = res
            if res.action == "BLOCK":
                break
        assert worst is not None
        l1_list = [p[1] for p in per_seg]
        while len(l1_list) < len(segments):
            l1_list.append(L1ScanOutput())
        return worst, l1_list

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
            if worst is None or rank.get(res.action, 0) > rank.get(worst.action, 0):
                worst = res
            if res.action == "BLOCK":
                while len(l1_list) < len(segments):
                    l1_list.append(L1ScanOutput())
                return res, l1_list

        if first_cloak_seg is None and (
            l1_out.entity_hits
            or l1_out.finance_trigger_hits
            or l1_out.pii_hits
            or (l1_out.finance_num_hits and l1_out.has_finance_context and not l1_out.has_public_exempt_cue)
        ):
            first_cloak_seg = seg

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
        if cur_chunk and cur_len + len(st) + 1 > 32000:
            chunks.append(cur_chunk)
            cur_chunk = []
            cur_len = 0
        cur_chunk.append(st)
        cur_len += len(st) + 1
    if cur_chunk:
        chunks.append(cur_chunk)

    for ch_lines in chunks:
        joined = "\n".join(ch_lines)
        c_res, _ = decision_engine.inspect(joined, policy, mode_override)
        if c_res.action == "BLOCK":
            if c_res.l1_short_circuit:
                for ln in ch_lines:
                    ln_res, _ = decision_engine.inspect(ln, policy, mode_override)
                    if ln_res.action == "BLOCK":
                        return ln_res, l1_list
                continue
            return c_res, l1_list
        if worst is None or rank.get(c_res.action, 0) > rank.get(worst.action, 0):
            worst = c_res

    if first_cloak_seg is not None and (worst is None or worst.action == "PASS"):
        clk_res, _ = decision_engine.inspect(first_cloak_seg, policy, mode_override)
        if worst is None or rank.get(clk_res.action, 0) > rank.get(worst.action, 0):
            worst = clk_res

    if worst is None:
        worst, _ = decision_engine.inspect("", policy, mode_override)
    return worst, l1_list


def _make_fail_closed_block(
    *,
    filename: str,
    ext: str,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
    risk_category: str,
    reason: str,
    preview_orig: str,
    preview_cloaked: str,
    content_type: str = "application/octet-stream",
    segments_scanned: int = 0,
    elapsed_ms: float = 0.1,
) -> DocumentCloakOutput:
    req_id = f"pg_{uuid.uuid4().hex[:12]}"
    block_res = InspectResult(
        request_id=req_id,
        mode=mode_override or policy.mode,
        action="BLOCK",
        risk_category=risk_category,
        confidence=0.99,
        l1_short_circuit=True,
        hits=[
            HitSpan(
                start=0,
                end=min(len(filename), 32),
                text=filename[:32],
                category=risk_category,
                source="L1_ENTROPY",
                detail=reason,
                locked=True,
            )
        ],
        latency=LatencyBreakdown(l1_ms=elapsed_ms, total_detect_ms=elapsed_ms),
        reason=reason,
        safe_reason=reason,
    )
    return DocumentCloakOutput(
        action="BLOCK",
        filename=filename,
        cloaked_filename=_cloaked_name(filename),
        file_format=ext.lstrip(".") or "bin",
        segments_scanned=segments_scanned,
        inspect_result=block_res,
        preview_original=preview_orig,
        preview_cloaked=preview_cloaked,
        cloaked_bytes=b"",
        content_type=content_type,
    )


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
    return _process_document_cloak_internal(
        filename=filename,
        raw_bytes=raw_bytes,
        decision_engine=decision_engine,
        scaler=scaler,
        vault_getter=vault_getter,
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
    csv_family_values: list[tuple[str, float]] = []
    json_obj: Any = None
    json_family_values: list[tuple[str, float]] = []
    xlsx_info: _XlsxInfo | None = None
    ooxml_meta: _OoxmlPackageMeta | None = None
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
            raw_text = extract_pdf_text_bytes(raw_bytes)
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
        if not raw_text.strip() and b"/Image" in raw_bytes and policy.multimodal_image_guard == "block":
            return _make_fail_closed_block(
                filename=filename,
                ext=ext,
                policy=policy,
                mode_override=mode_override,
                risk_category="multimodal_image_bypass",
                reason="检测到纯扫描图像 PDF（无可提取文本层）且多模态图像守卫处于 block 模式，已按 Fail-Closed 拦截",
                preview_orig="[纯图像 PDF · 多模态守卫 Fail-Closed 阻断]",
                preview_cloaked="[BLOCKED AT INGRESS — IMAGE PDF — 0 BYTES EGRESS]",
                content_type=content_type,
            )
        segments = [ln for ln in raw_text.splitlines() if ln.strip()]
    elif ext == ".csv":
        raw_text = _decode_text_bytes(raw_bytes)
        csv_rows = list(csv.reader(io.StringIO(raw_text)))
        if csv_rows:
            csv_header_row, csv_col_units = _detect_csv_header_row(csv_rows)
        segments = []
        for ri, row in enumerate(csv_rows):
            if not any(c.strip() for c in row):
                continue
            if ri > csv_header_row and csv_col_units:
                annotated = []
                for ci, cell in enumerate(row):
                    if ci in csv_col_units and _PURE_NUMBER_RE.match(cell):
                        u = csv_col_units[ci]
                        annotated.append(f"{cell.strip()}{u}")
                        fam, mult = UNIT_SPECS.get(u, ("CNY", 1.0))
                        try:
                            csv_family_values.append((fam, abs(float(cell.strip().replace(",", ""))) * mult))
                        except ValueError:
                            pass
                    else:
                        annotated.append(cell)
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

    # 2. Multi-layer security inspection across ALL extracted segments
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
            cr = scaler.cloak_text(s_item, s_l1, vault, numeric_profile=cell_prof)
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
                if ri > csv_header_row and ci in csv_col_units and _PURE_NUMBER_RE.match(cell):
                    scaled_str, maps = _scale_pure_numeric_cell_fast(
                        cell,
                        csv_col_units[ci],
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
                            cr = scaler.cloak_text(cell, cell_l1, vault, numeric_profile=cell_prof)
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
        # .txt, .md, and unencrypted .pdf (extracted text cloaked cleanly to .txt)
        cloaked_segments: list[str] = []
        for seg, seg_l1 in zip(segments, seg_l1_list):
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

    # Zero-Mapping Fail-Closed Guard: NEVER emit raw uncloaked bytes when action was CLOAK but 0 anchors mapped!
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


def encode_cloaked_download_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
