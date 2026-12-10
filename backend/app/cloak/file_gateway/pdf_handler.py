"""PDF text extraction with hex-obfuscated /Encrypt detection and zlib FlateDecode fallback."""

from __future__ import annotations

import io
import re
import zlib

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


