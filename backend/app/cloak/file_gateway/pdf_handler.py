"""PDF security inspection & text extraction: full-file hex /Encrypt guard, TJ kerning join,
/Annots + /AcroForm + XMP /Metadata + /EmbeddedFiles inspection, and mixed image+text PDF detection."""

from __future__ import annotations

import io
import re
import zlib
from dataclasses import dataclass, field
from typing import Any

try:
    import pypdf
except Exception:  # pragma: no cover - fallback active if pypdf absent
    pypdf = None  # type: ignore[assignment]

from app.cloak.file_gateway.common import (
    MAX_PDF_DECOMPRESSED_BYTES,
    MAX_PDF_PAGES,
    _EncryptedPDFError,
    _PDF_HEX_STR_RE,
    _PDF_NAME_HEX_RE,
    _PDF_STREAM_RE,
    _WINANSI_MOJIBAKE_RE,
)


_PDF_ENCRYPT_DICT_RE = re.compile(rb"/Encrypt\s*(?:\d+\s+\d+\s+R|<<)")
_PDF_IMAGE_SUBTYPE_RE = re.compile(rb"/Subtype\s*/Image(?:\b|/|\s|>>)")
_PDF_ANNOT_KEY_RE = re.compile(rb"/(?:Contents|Subj|TU|URI|V)\s*\(([^)]{1,1024})\)")
_XMP_TAG_TEXT_RE = re.compile(r">([^<]{2,1024})<")
_TJ_ARRAY_RE = re.compile(rb"\[(.*?)\]\s*TJ", re.DOTALL)


@dataclass
class PdfInspectData:
    body_text: str = ""
    non_body_text: str = ""
    full_text: str = ""
    page_count: int = 0
    image_count: int = 0
    has_low_text_image_page: bool = False
    has_embedded_files: bool = False
    has_opaque_embedded_files: bool = False
    embedded_file_names: list[str] = field(default_factory=list)


def _strip_pdf_streams_and_literal_strings(raw: bytes) -> bytes:
    """Strip compressed/binary `stream ... endstream` blocks AND literal `(...)` strings outside streams
    so scanning PDF object/trailer dictionaries across the ENTIRE file NEVER false-positives on literal text."""
    # 1. Remove `stream ... endstream` payloads across the whole PDF
    no_streams = _PDF_STREAM_RE.sub(b" stream endstream ", raw)
    # 2. Strip balanced PDF literal strings `(...)` outside streams so `/Title (about /Encrypt)` never FPs
    out = bytearray()
    n = len(no_streams)
    i = 0
    while i < n:
        c = no_streams[i]
        if c == 40:  # '('
            depth = 1
            i += 1
            while i < n and depth > 0:
                ch = no_streams[i]
                if ch == 92 and i + 1 < n:  # backslash escape
                    i += 2
                elif ch == 40:
                    depth += 1
                    i += 1
                elif ch == 41:
                    depth -= 1
                    i += 1
                else:
                    i += 1
            out.append(32)
        else:
            out.append(c)
            i += 1
    return bytes(out)


def _pdf_has_obfuscated_encrypt(raw: bytes) -> bool:
    """Detect real `/Encrypt` PDF dictionary entries across the ENTIRE file (including hex-obfuscated `/En#63rypt`)
    WITHOUT false-positiving on plain text/titles discussing `/Encrypt`!"""
    if not raw or not raw.lstrip()[:16].startswith(b"%PDF-"):
        return False
    # Strip streams & literal strings across the FULL file (bounded by MAX_UPLOAD_BYTES=8MB)
    structural = _strip_pdf_streams_and_literal_strings(raw)
    if b"#" in structural:
        structural = _PDF_NAME_HEX_RE.sub(lambda m: bytes([int(m.group(1), 16)]), structural)
    return bool(_PDF_ENCRYPT_DICT_RE.search(structural))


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


def _read_pdf_literal_at(data: bytes, start: int) -> tuple[str, int]:
    """Read a balanced PDF literal string starting at `data[start] == '('`. Returns `(decoded_text, next_idx)`."""
    n = len(data)
    depth = 1
    i = start + 1
    buf = bytearray()
    while i < n and depth > 0:
        c = data[i]
        if c == 92 and i + 1 < n:
            nxt = data[i + 1]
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
                if nxt == 13 and i < n and data[i] == 10:
                    i += 1
            elif 48 <= nxt <= 55:
                oct_digits = bytes([nxt])
                i += 2
                for _ in range(2):
                    if i < n and 48 <= data[i] <= 55:
                        oct_digits += bytes([data[i]])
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
    return _decode_pdf_literal_bytes(bytes(buf)), i


def _decode_pdf_hex_string(hex_bytes: bytes) -> str:
    hex_clean = re.sub(rb"\s+", b"", hex_bytes)
    if len(hex_clean) % 2 == 1:
        hex_clean += b"0"
    try:
        raw_h = bytes.fromhex(hex_clean.decode("ascii"))
    except ValueError:
        return ""
    if len(raw_h) >= 4 and (
        raw_h.startswith(b"\xfe\xff") or sum(1 for b in raw_h[::2] if b == 0) >= len(raw_h) // 3
    ):
        return raw_h.decode("utf-16-be", errors="ignore").lstrip("\ufeff")
    return _decode_pdf_literal_bytes(raw_h)


def _extract_tj_array_joined(arr_bytes: bytes) -> str:
    """Join string runs inside a PDF `[ (sk-) -20 (live-) 15 (9988) ] TJ` kerning array into one token
    without splitting across newlines! Inserts a space only for large negative kerning gaps (< -180)."""
    parts: list[str] = []
    n = len(arr_bytes)
    i = 0
    while i < n:
        ch = arr_bytes[i]
        if ch == 40:  # '('
            txt, i = _read_pdf_literal_at(arr_bytes, i)
            if txt:
                parts.append(txt)
        elif ch == 60 and i + 1 < n and arr_bytes[i + 1] != 60:  # '<hex>' (not '<<')
            end_h = arr_bytes.find(b">", i + 1)
            if end_h != -1 and (end_h - i) <= 4096:
                decoded = _decode_pdf_hex_string(arr_bytes[i + 1 : end_h])
                if decoded:
                    parts.append(decoded)
                i = end_h + 1
            else:
                i += 1
        elif ch in b"-0123456789.":
            j = i + 1
            while j < n and arr_bytes[j] in b"0123456789.":
                j += 1
            try:
                kern = float(arr_bytes[i:j].decode("ascii"))
                if kern <= -180.0 and parts and not parts[-1].endswith(" "):
                    parts.append(" ")
            except ValueError:
                pass
            i = j
        else:
            i += 1
    return "".join(parts).strip()


def _extract_pdf_strings_from_content_stream(stream_bytes: bytes) -> list[str]:
    """Extract PDF TJ kerning arrays (joined intact!), literal strings (...), and hex strings <...>."""
    out: list[str] = []
    tj_spans: list[tuple[int, int]] = []

    # 1. Extract & join `[ ... ] TJ` kerning arrays first so split tokens (`sk-` + `live-`) stay unbroken!
    for tjm in _TJ_ARRAY_RE.finditer(stream_bytes):
        tj_spans.append((tjm.start(), tjm.end()))
        joined = _extract_tj_array_joined(tjm.group(1))
        if joined:
            out.append(joined)

    def _in_tj(pos: int) -> bool:
        return any(s <= pos < e for s, e in tj_spans)

    # 2. Extract standalone literal strings `(...)` outside TJ arrays
    n = len(stream_bytes)
    i = 0
    while i < n:
        if stream_bytes[i] == 40 and not _in_tj(i):
            txt, nxt = _read_pdf_literal_at(stream_bytes, i)
            st = txt.strip()
            if st:
                out.append(st)
            i = nxt
        else:
            i += 1

    # 3. Inspect standalone hex strings `<...>` followed by Tj outside TJ arrays
    for hm in _PDF_HEX_STR_RE.finditer(stream_bytes):
        if _in_tj(hm.start()):
            continue
        after = stream_bytes[hm.end() : hm.end() + 12]
        if not re.search(rb"Tj", after):
            continue
        decoded = _decode_pdf_hex_string(hm.group(1)).strip()
        if decoded and any(c.isalnum() or "\u4e00" <= c <= "\u9fff" for c in decoded):
            out.append(decoded)

    return out


def _extract_xmp_text_from_xml(xmp_str: str) -> list[str]:
    out: list[str] = []
    for m in _XMP_TAG_TEXT_RE.finditer(xmp_str):
        val = m.group(1).strip()
        if val and len(val) >= 2 and not val.startswith("http://ns.adobe.com"):
            out.append(val)
    return out


def _extract_pdf_flatedecode_fallback(raw: bytes, max_chars: int = 120_000) -> tuple[str, list[str]]:
    """Pure-stdlib zlib FlateDecode + PDF text-operator + XMP/Annot fallback."""
    body_chunks: list[str] = []
    non_body_chunks: list[str] = []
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

        # Detect XMP metadata stream (`<x:xmpmeta` / `<rdf:RDF`)
        if b"xmpmeta" in target_bytes or b"<rdf:RDF" in target_bytes:
            xmp_s = target_bytes.decode("utf-8", errors="ignore")
            for seg in _extract_xmp_text_from_xml(xmp_s):
                if seg not in non_body_chunks:
                    non_body_chunks.append(seg)
                    total_chars += len(seg) + 1
            continue

        extracted = _extract_pdf_strings_from_content_stream(target_bytes)
        for seg in extracted:
            body_chunks.append(seg)
            total_chars += len(seg) + 1
            if total_chars >= max_chars:
                break

    # Scan uncompressed PDF metadata, annotations & AcroForm values outside streams
    no_streams = _PDF_STREAM_RE.sub(b" ", raw)
    if total_chars < max_chars:
        for meta_m in re.finditer(rb"/(?:Title|Subject|Author|Keywords|Creator)\s*\(([^)]{1,512})\)", no_streams):
            mt = _decode_pdf_literal_bytes(meta_m.group(1)).strip()
            if mt and mt not in non_body_chunks:
                non_body_chunks.append(mt)
                total_chars += len(mt) + 1
        for ann_m in _PDF_ANNOT_KEY_RE.finditer(no_streams):
            at = _decode_pdf_literal_bytes(ann_m.group(1)).strip()
            if at and at not in non_body_chunks and at not in body_chunks:
                non_body_chunks.append(at)
                total_chars += len(at) + 1
                if total_chars >= max_chars:
                    break

    return "\n".join(body_chunks)[:max_chars], non_body_chunks


def _safe_resolve_obj(obj: Any) -> Any:
    try:
        if hasattr(obj, "get_object"):
            return obj.get_object()
    except Exception:
        pass
    return obj


def _extract_pypdf_non_body_and_images(reader: Any, max_chars: int) -> tuple[list[str], int, bool, bool, bool, list[str]]:
    """Inspect `/Annots`, `/AcroForm`, XMP `/Metadata`, `/EmbeddedFiles`, and per-page `/Image` XObjects."""
    non_body: list[str] = []
    nb_chars = 0
    total_images = 0
    has_low_text_image_page = False
    has_embedded_files = False
    has_opaque_embedded_files = False
    embedded_names: list[str] = []

    def _add_nb(val: Any) -> None:
        nonlocal nb_chars
        if nb_chars >= max_chars:
            return
        if isinstance(val, bytes):
            s = _decode_pdf_literal_bytes(val).strip()
        elif isinstance(val, str):
            s = val.strip()
        else:
            s = str(val).strip() if val is not None else ""
        if s and s not in non_body:
            non_body.append(s)
            nb_chars += len(s) + 1

    # 1. Standard Info dictionary metadata
    try:
        meta = reader.metadata
        if meta:
            for key in ("/Title", "/Subject", "/Author", "/Keywords", "/Creator", "/Producer"):
                v = meta.get(key)
                if v:
                    _add_nb(v)
    except Exception:
        pass

    # 2. XMP `/Metadata` stream on catalog root
    try:
        root_obj = _safe_resolve_obj(reader.trailer.get("/Root"))
        if isinstance(root_obj, dict) and "/Metadata" in root_obj:
            meta_stream = _safe_resolve_obj(root_obj.get("/Metadata"))
            if hasattr(meta_stream, "get_data"):
                xmp_raw = meta_stream.get_data()
                if isinstance(xmp_raw, bytes):
                    for seg in _extract_xmp_text_from_xml(xmp_raw.decode("utf-8", errors="ignore")):
                        _add_nb(seg)
    except Exception:
        pass

    # 3. `/AcroForm` fields
    try:
        fields = reader.get_fields() or {}
        for fname, fobj in fields.items():
            if fname:
                _add_nb(fname)
            if isinstance(fobj, dict):
                for fk in ("/V", "/DV", "/TU", "/T"):
                    fv = fobj.get(fk)
                    if fv:
                        _add_nb(fv)
    except Exception:
        pass

    # 4. `/EmbeddedFiles` via `reader.attachments` or Catalog `/Names -> /EmbeddedFiles`
    try:
        attachments = getattr(reader, "attachments", None)
        if attachments:
            for att_name, att_payloads in attachments.items():
                has_embedded_files = True
                embedded_names.append(str(att_name))
                _add_nb(str(att_name))
                items = att_payloads if isinstance(att_payloads, list) else [att_payloads]
                for blob in items:
                    if isinstance(blob, bytes) and blob:
                        try:
                            txt = blob.decode("utf-8")
                            if txt.strip() and sum(1 for c in txt[:512] if ord(c) < 9) == 0:
                                _add_nb(txt[:8192])
                            else:
                                has_opaque_embedded_files = True
                        except UnicodeDecodeError:
                            has_opaque_embedded_files = True
    except Exception:
        pass

    # Also check raw Catalog `/Names -> /EmbeddedFiles` in case pypdf `attachments` missed non-standard trees
    if not has_embedded_files:
        try:
            root_obj = _safe_resolve_obj(reader.trailer.get("/Root"))
            names_obj = _safe_resolve_obj(root_obj.get("/Names")) if isinstance(root_obj, dict) else None
            if isinstance(names_obj, dict) and "/EmbeddedFiles" in names_obj:
                has_embedded_files = True
                ef_tree = _safe_resolve_obj(names_obj.get("/EmbeddedFiles"))
                if isinstance(ef_tree, dict):
                    ef_names = _safe_resolve_obj(ef_tree.get("/Names"))
                    if isinstance(ef_names, list):
                        for idx in range(0, len(ef_names), 2):
                            nm = str(_safe_resolve_obj(ef_names[idx]))
                            embedded_names.append(nm)
                            _add_nb(nm)
                            if idx + 1 < len(ef_names):
                                fspec = _safe_resolve_obj(ef_names[idx + 1])
                                ef_dict = _safe_resolve_obj(fspec.get("/EF")) if isinstance(fspec, dict) else None
                                fstream = _safe_resolve_obj(ef_dict.get("/F")) if isinstance(ef_dict, dict) else None
                                if fstream is not None and hasattr(fstream, "get_data"):
                                    blob = fstream.get_data()
                                    if isinstance(blob, bytes):
                                        try:
                                            txt = blob.decode("utf-8")
                                            if txt.strip():
                                                _add_nb(txt[:8192])
                                            else:
                                                has_opaque_embedded_files = True
                                        except UnicodeDecodeError:
                                            has_opaque_embedded_files = True
        except Exception:
            pass

    # 5. Per-page `/Annots` + `/Image` XObject mixed-PDF density inspection
    try:
        for page in reader.pages[:MAX_PDF_PAGES]:
            page_txt = ""
            try:
                page_txt = (page.extract_text() or "").strip()
            except Exception:
                page_txt = ""

            # Annotations on this page
            try:
                annots = _safe_resolve_obj(page.get("/Annots"))
                if isinstance(annots, list):
                    for a_ref in annots:
                        a_obj = _safe_resolve_obj(a_ref)
                        if not isinstance(a_obj, dict):
                            continue
                        for ak in ("/Contents", "/T", "/Subj", "/RC", "/V", "/TU"):
                            av = _safe_resolve_obj(a_obj.get(ak))
                            if av:
                                _add_nb(av)
                        act = _safe_resolve_obj(a_obj.get("/A"))
                        if isinstance(act, dict) and "/URI" in act:
                            _add_nb(_safe_resolve_obj(act.get("/URI")))
            except Exception:
                pass

            # Count `/Image` XObjects on this page (and detect mixed image + low-text pages!)
            page_imgs = 0
            has_large_img = False
            try:
                res = _safe_resolve_obj(page.get("/Resources"))
                xobjs = _safe_resolve_obj(res.get("/XObject")) if isinstance(res, dict) else None
                if isinstance(xobjs, dict):
                    for _xname, xref in xobjs.items():
                        xobj = _safe_resolve_obj(xref)
                        if isinstance(xobj, dict) and str(xobj.get("/Subtype", "")) == "/Image":
                            page_imgs += 1
                            try:
                                w = int(xobj.get("/Width", 0))
                                h = int(xobj.get("/Height", 0))
                                if w * h >= 40_000:
                                    has_large_img = True
                            except Exception:
                                pass
            except Exception:
                pass

            if page_imgs > 0:
                total_images += page_imgs
                # Mixed image + text bypass check: an image page with sparse text (<120 chars, or large screenshot with <250 chars)
                if len(page_txt) < 120 or (has_large_img and len(page_txt) < 250):
                    has_low_text_image_page = True
    except Exception:
        pass

    return (
        non_body,
        total_images,
        has_low_text_image_page,
        has_embedded_files,
        has_opaque_embedded_files,
        embedded_names,
    )


def inspect_pdf_document(raw: bytes, max_chars: int = 120_000) -> PdfInspectData:
    """Comprehensive PDF extraction + security metadata inspection (`/Annots`, `/AcroForm`, XMP,
    `/EmbeddedFiles`, mixed image+text density, TJ kerning joins, and full-file hex `/Encrypt`)."""
    info = PdfInspectData()
    if not raw:
        return info
    if _pdf_has_obfuscated_encrypt(raw):
        raise _EncryptedPDFError("检测到加密/密码保护 PDF（含 /Encrypt 字典），已按 Fail-Closed 拒绝解析")

    pypdf_body_parts: list[str] = []
    pypdf_chars = 0
    pypdf_failed = False
    nb_parts: list[str] = []

    if pypdf is not None:
        try:
            reader = pypdf.PdfReader(io.BytesIO(raw), strict=False)
            if reader.is_encrypted:
                raise _EncryptedPDFError("检测到加密/密码保护 PDF，已按 Fail-Closed 拒绝解析")
            info.page_count = len(reader.pages)
            for page in reader.pages[:MAX_PDF_PAGES]:
                if pypdf_chars >= max_chars:
                    break
                try:
                    txt = page.extract_text() or ""
                except Exception:
                    continue
                if txt.strip():
                    pypdf_body_parts.append(txt)
                    pypdf_chars += len(txt) + 1
            (
                nb_parts,
                img_cnt,
                low_txt_img,
                has_ef,
                has_opaque_ef,
                ef_names,
            ) = _extract_pypdf_non_body_and_images(reader, max_chars=max_chars)
            info.image_count = img_cnt
            info.has_low_text_image_page = low_txt_img
            info.has_embedded_files = has_ef
            info.has_opaque_embedded_files = has_opaque_ef
            info.embedded_file_names = ef_names
        except _EncryptedPDFError:
            raise
        except Exception:
            pypdf_failed = True
    else:
        pypdf_failed = True

    pypdf_body = "\n".join(pypdf_body_parts).strip()
    has_mojibake = bool(pypdf_body and _WINANSI_MOJIBAKE_RE.search(pypdf_body))

    # Always run lightweight structural checks for raw /Image, /EmbeddedFiles, XMP, /Annots when pypdf missed them
    raw_no_streams = _PDF_STREAM_RE.sub(b" ", raw)
    if info.image_count == 0 and _PDF_IMAGE_SUBTYPE_RE.search(raw_no_streams):
        info.image_count = len(_PDF_IMAGE_SUBTYPE_RE.findall(raw_no_streams))
    if not info.has_embedded_files and b"/EmbeddedFiles" in raw_no_streams:
        info.has_embedded_files = True

    fb_body, fb_nb = _extract_pdf_flatedecode_fallback(raw, max_chars=max_chars)
    for seg in fb_nb:
        if seg not in nb_parts:
            nb_parts.append(seg)

    if pypdf_failed or not pypdf_body or has_mojibake:
        if fb_body:
            if not pypdf_body or has_mojibake:
                fb_cjk = sum(1 for ch in fb_body if "\u4e00" <= ch <= "\u9fff")
                py_cjk = sum(1 for ch in pypdf_body if "\u4e00" <= ch <= "\u9fff")
                if not pypdf_body or fb_cjk > py_cjk:
                    info.body_text = fb_body[:max_chars]
                else:
                    info.body_text = f"{pypdf_body}\n{fb_body}"[:max_chars]
            else:
                info.body_text = f"{pypdf_body}\n{fb_body}"[:max_chars]
        else:
            info.body_text = pypdf_body[:max_chars]
    else:
        info.body_text = pypdf_body[:max_chars]

    # Fallback mixed image+text density check (when raw /Image exists and body text is sparse)
    if info.image_count > 0 and not info.has_low_text_image_page:
        eff_pages = max(1, info.page_count)
        if (len(info.body_text.strip()) / eff_pages) < 120:
            info.has_low_text_image_page = True

    info.non_body_text = "\n".join(nb_parts)[:max_chars]
    combined_parts = [p for p in (info.body_text, info.non_body_text) if p.strip()]
    info.full_text = "\n".join(combined_parts)[:max_chars]
    return info


def extract_pdf_text_bytes(raw: bytes, max_chars: int = 120_000) -> str:
    """Extract text (body + metadata + /Annots + /AcroForm + XMP + text /EmbeddedFiles) from an unencrypted PDF."""
    return inspect_pdf_document(raw, max_chars=max_chars).full_text
