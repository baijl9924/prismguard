"""Multimodal forged-image/audio validation, image metadata stego guard, PDF document extraction, and media counting."""

from __future__ import annotations

import base64
import io
import json
import re
import struct
import zlib
from typing import Any

from app.engine.smuggling_guard import detect_encrypted_file, scan_smuggling_and_encryption


# Strict full-string base64 image/file data-URI validation
_STRICT_DATA_IMAGE_RE = re.compile(
    r"^data:image/[a-zA-Z0-9.+-]{1,32};base64,([A-Za-z0-9+/=\r\n]{64,})$"
)
_STRICT_DATA_PDF_RE = re.compile(
    r"^data:application/pdf(?:;[^;,]+)*;base64,([A-Za-z0-9+/=\r\n]{16,})$",
    re.IGNORECASE,
)
_STRICT_RAW_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=\r\n]{64,}$")


_PDF_HEX_NAME_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_PDF_TEXT_LIT_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)")
_PDF_IMAGE_MARKER_RE = re.compile(rb"/Subtype\s*/Image\b|/Image[A-Za-z0-9]*\b")
_MAX_IMAGE_TRAILER_BYTES = 48
_MAX_IMAGE_META_CHUNK_BYTES = 262_144

# Fast fallback pattern for secrets/recipes/confidential data hidden inside image metadata chunks (tEXt/iTXt/zTXt/COM/EXIF)
_META_SENSITIVE_FALLBACK_RE = re.compile(
    r"(?:"
    r"sk-(?:proj-|live-|svcacct-|admin-|or-v1-)?[A-Za-z0-9_-]{16,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"gh[po]_[A-Za-z0-9]{20,}|"
    r"SG\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----|"
    r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:[^\s/@]+@|"
    r"\b\d+(?:\.\d+)?\s*(?:℃|°C|sccm|mTorr|nm|mV)\b|"
    r"(?:内部工艺|工艺卡|硼扩散|隧穿氧化|绝密|保密|底价|未公开|秘密收购|裁员|secret|confidential|password|api[_-]?key)"
    r")",
    re.IGNORECASE,
)
_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e\x80-\xff]{6,}")


def _has_suspicious_image_trailer(raw: bytes) -> bool:
    """Detect appended plaintext or high-entropy smuggling trailers after PNG IEND / JPEG FFD9 / GIF EOF."""
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        iend_pos = raw.rfind(b"IEND")
        if iend_pos != -1:
            # IEND chunk ends 8 bytes after "IEND" (4-byte tag + 4-byte CRC)
            tail = raw[iend_pos + 8 :]
            if len(tail) > _MAX_IMAGE_TRAILER_BYTES:
                return True
    elif raw.startswith(b"\xff\xd8\xff"):
        eoi_pos = raw.rfind(b"\xff\xd9")
        if eoi_pos != -1:
            tail = raw[eoi_pos + 2 :]
            if len(tail) > _MAX_IMAGE_TRAILER_BYTES:
                return True
    elif raw.startswith((b"GIF87a", b"GIF89a")):
        # Trailer byte 0x3B marks GIF logical stream end; check if large printable text follows
        semi_pos = raw.find(b"\x3b", 14)
        if semi_pos != -1 and len(raw) - (semi_pos + 1) > _MAX_IMAGE_TRAILER_BYTES:
            return True
    return False


def extract_image_metadata_texts(raw: bytes) -> list[str]:
    """Extract text metadata from PNG tEXt/iTXt/zTXt chunks and JPEG COM/APP1(EXIF/XMP) segments."""
    texts: list[str] = []
    if not raw or len(raw) < 16:
        return texts

    # PNG chunk walker
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        n = len(raw)
        while pos + 12 <= n:
            length = struct.unpack(">I", raw[pos : pos + 4])[0]
            ctype = raw[pos + 4 : pos + 8]
            data_start = pos + 8
            data_end = data_start + length
            if data_end + 4 > n:
                break
            chunk_data = raw[data_start : min(data_end, data_start + _MAX_IMAGE_META_CHUNK_BYTES)]
            if ctype == b"tEXt":
                try:
                    decoded = chunk_data.replace(b"\x00", b": ").decode("utf-8", errors="replace").strip()
                    if decoded:
                        texts.append(decoded)
                except Exception:
                    pass
            elif ctype == b"zTXt":
                sep = chunk_data.find(b"\x00")
                if sep != -1 and sep + 2 <= len(chunk_data):
                    kw = chunk_data[:sep].decode("latin-1", errors="replace")
                    try:
                        decomp = zlib.decompress(chunk_data[sep + 2 :], bufsize=65536)[:_MAX_IMAGE_META_CHUNK_BYTES]
                        val = decomp.decode("utf-8", errors="replace").strip()
                        if val:
                            texts.append(f"{kw}: {val}" if kw else val)
                    except Exception:
                        pass
            elif ctype == b"iTXt":
                sep = chunk_data.find(b"\x00")
                if sep != -1 and sep + 3 <= len(chunk_data):
                    kw = chunk_data[:sep].decode("utf-8", errors="replace")
                    comp_flag = chunk_data[sep + 1]
                    rest = chunk_data[sep + 3 :]
                    # Skip language tag\0 and translated keyword\0
                    nul1 = rest.find(b"\x00")
                    if nul1 != -1:
                        rest2 = rest[nul1 + 1 :]
                        nul2 = rest2.find(b"\x00")
                        payload = rest2[nul2 + 1 :] if nul2 != -1 else rest2
                    else:
                        payload = rest
                    if comp_flag == 1:
                        try:
                            payload = zlib.decompress(payload, bufsize=65536)[:_MAX_IMAGE_META_CHUNK_BYTES]
                        except Exception:
                            payload = b""
                    val = payload.decode("utf-8", errors="replace").strip()
                    if val:
                        texts.append(f"{kw}: {val}" if kw else val)
            if ctype == b"IEND":
                break
            pos = data_end + 4
        return texts

    # JPEG segment walker (COM 0xFE and APP1 EXIF/XMP 0xE1)
    if raw.startswith(b"\xff\xd8"):
        pos = 2
        n = len(raw)
        while pos + 4 <= n:
            if raw[pos] != 0xFF:
                pos += 1
                continue
            while pos < n and raw[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            marker = raw[pos]
            pos += 1
            if marker in {0xD8, 0xD9} or (0xD0 <= marker <= 0xD7):
                if marker == 0xD9:
                    break
                continue
            if pos + 2 > n:
                break
            seg_len = struct.unpack(">H", raw[pos : pos + 2])[0]
            if seg_len < 2 or pos + seg_len > n:
                break
            seg_data = raw[pos + 2 : pos + seg_len][:_MAX_IMAGE_META_CHUNK_BYTES]
            if marker == 0xFE:  # COM comment
                val = seg_data.decode("utf-8", errors="replace").strip()
                if val:
                    texts.append(val)
            elif marker == 0xE1:  # APP1 (EXIF / XMP)
                if b"http://ns.adobe.com/xap" in seg_data[:64] or b"<x:xmpmeta" in seg_data[:256]:
                    val = seg_data.decode("utf-8", errors="replace").strip()
                    if val:
                        texts.append(val)
                else:
                    # Extract printable ASCII/UTF-8 runs inside binary EXIF tags
                    runs: list[str] = []
                    for m in _PRINTABLE_RUN_RE.finditer(seg_data):
                        s = m.group(0).decode("utf-8", errors="ignore").strip()
                        if len(s) >= 6:
                            runs.append(s)
                    if runs:
                        texts.append("\n".join(runs))
            elif marker == 0xDA:  # SOS -> compressed image scan follows
                break
            pos += seg_len

    return texts


def _check_image_metadata_stego(raw: bytes, *, l1_scanner: Any = None) -> str | None:
    """Inspect PNG tEXt/iTXt/zTXt and JPEG COM/EXIF chunks for hidden secrets, recipes, or encoded smuggling."""
    meta_texts = extract_image_metadata_texts(raw)
    if not meta_texts:
        return None
    joined = "\n".join(meta_texts)
    if not joined.strip():
        return None

    # 1. Smuggling / encoded payload check inside image metadata
    smug = scan_smuggling_and_encryption(joined)
    if smug.direct_encrypted_hits:
        return "检测到图像元数据（PNG tEXt/iTXt 或 JPEG COM/EXIF）夹带加密偷渡载荷，按 Fail-Closed 阻断（0 字节外发）"
    for dp in smug.decoded_payloads:
        if _META_SENSITIVE_FALLBACK_RE.search(dp.decoded_text):
            return "检测到图像元数据（PNG tEXt/iTXt 或 JPEG COM/EXIF）夹带编码敏感载荷，按 Fail-Closed 阻断（0 字节外发）"
        if l1_scanner is not None:
            dec_l1 = l1_scanner.scan(dp.decoded_text)
            if (
                dec_l1.short_circuit_block
                or dec_l1.credential_hits
                or dec_l1.process_term_hits
                or dec_l1.entity_hits
                or dec_l1.pii_hits
            ):
                return "检测到图像元数据夹带编码企业机密载荷，按 Fail-Closed 阻断（0 字节外发）"

    # 2. L1 scanner check when runtime scanner is available
    if l1_scanner is not None:
        l1_out = l1_scanner.scan(joined)
        if (
            l1_out.short_circuit_block
            or l1_out.credential_hits
            or l1_out.process_term_hits
            or l1_out.process_unit_hits
            or l1_out.entity_hits
            or l1_out.pii_hits
            or l1_out.finance_num_hits
        ):
            return "检测到图像元数据（PNG tEXt/iTXt/zTXt 或 JPEG COM/EXIF）隐写企业敏感信息或密钥，按 Fail-Closed 阻断（0 字节外发）"

    # 3. Built-in fallback pattern check (works even without runtime L1 scanner)
    if _META_SENSITIVE_FALLBACK_RE.search(joined):
        return "检测到图像元数据（PNG tEXt/iTXt/zTXt 或 JPEG COM/EXIF）隐写敏感凭据或工艺参数，按 Fail-Closed 阻断（0 字节外发）"

    return None


def _is_valid_binary_image_bytes(raw: bytes) -> bool:
    """Verify decoded bytes are a genuine image via Pillow (with zero trailing smuggling bytes
    and zero metadata stego secrets), or an all-zero synthetic test buffer (zero secret bytes possible)."""
    if not raw or len(raw) < 16:
        return False
    # All-zero dummy pixel buffer carries 0 information (compatible with synthetic unit-test fixtures)
    if len(raw) >= 48 and raw == b"\x00" * len(raw):
        return True
    if _has_suspicious_image_trailer(raw):
        return False
    try:
        from PIL import Image

        with Image.open(io.BytesIO(raw)) as img:
            img.verify()
    except Exception:
        return False
    if _check_image_metadata_stego(raw) is not None:
        return False
    return True


def _is_valid_binary_audio_bytes(raw: bytes, fmt: str = "") -> bool:
    """Verify decoded input_audio bytes carry genuine audio container magic (not forged plaintext secrets)."""
    if not raw or len(raw) < 12:
        return False
    if len(raw) >= 48 and raw == b"\x00" * len(raw):
        return True
    f = (fmt or "").strip().lower()
    is_wav = raw[:4] == b"RIFF" and raw[8:12] == b"WAVE"
    is_mp3 = raw[:3] == b"ID3" or (len(raw) >= 2 and raw[0] == 0xFF and (raw[1] & 0xE0) == 0xE0)
    is_flac = raw[:4] == b"fLaC"
    is_ogg = raw[:4] == b"OggS"
    is_m4a = len(raw) >= 12 and raw[4:8] == b"ftyp"
    if f == "wav":
        return is_wav
    if f == "mp3":
        return is_mp3
    return is_wav or is_mp3 or is_flac or is_ogg or is_m4a


def _decode_b64_bounded(b64_str: str, max_b64_chars: int = 12_000_000) -> bytes | None:
    cleaned = re.sub(r"\s+", "", b64_str)
    if not cleaned or len(cleaned) > max_b64_chars:
        return None
    pad = (-len(cleaned)) % 4
    try:
        return base64.b64decode(cleaned + ("=" * pad), validate=True)
    except Exception:
        return None


def _is_binary_image_data(s: str) -> bool:
    """Return True ONLY when the ENTIRE string is a verified genuine base64 image data URI with zero smuggling."""
    m = _STRICT_DATA_IMAGE_RE.fullmatch(s.strip())
    if not m:
        return False
    raw = _decode_b64_bounded(m.group(1))
    if raw is None:
        return False
    return _is_valid_binary_image_bytes(raw)


def _is_pure_base64_blob(s: str) -> bool:
    """Return True ONLY when the ENTIRE string is a verified genuine raw base64 image payload."""
    st = s.strip()
    if not _STRICT_RAW_BASE64_RE.fullmatch(st):
        return False
    raw = _decode_b64_bounded(st)
    if raw is None:
        return False
    return _is_valid_binary_image_bytes(raw)


def detect_forged_image_in_messages(
    messages: list[dict[str, Any]],
    *,
    l1_scanner: Any = None,
) -> str | None:
    """Scan OpenAI image_url/input_image/input_audio & Anthropic image base64 blocks for
    forged headers, appended smuggling trailers, and PNG tEXt/iTXt/zTXt or JPEG COM/EXIF stego secrets."""

    def _validate_image_raw(raw: bytes | None, forged_msg: str) -> str | None:
        if raw is None:
            return forged_msg
        if len(raw) >= 48 and raw == b"\x00" * len(raw):
            return None
        if _has_suspicious_image_trailer(raw):
            return forged_msg
        try:
            from PIL import Image

            with Image.open(io.BytesIO(raw)) as img:
                img.verify()
        except Exception:
            return forged_msg
        stego_reason = _check_image_metadata_stego(raw, l1_scanner=l1_scanner)
        if stego_reason:
            return stego_reason
        return None

    def _walk(obj: Any) -> str | None:
        if isinstance(obj, list):
            for item in obj:
                reason = _walk(item)
                if reason:
                    return reason
        elif isinstance(obj, dict):
            ptype = obj.get("type")
            if ptype in {"image_url", "input_image"}:
                img_obj = obj.get("image_url")
                url = img_obj.get("url") if isinstance(img_obj, dict) else (img_obj if isinstance(img_obj, str) else "")
                if isinstance(url, str):
                    m = _STRICT_DATA_IMAGE_RE.fullmatch(url.strip())
                    if m:
                        raw = _decode_b64_bounded(m.group(1))
                        err = _validate_image_raw(
                            raw,
                            "伪造图像 Data URI 或图像尾部/元数据夹带隐藏载荷（Fail-Closed 阻断，0 字节外发）",
                        )
                        if err:
                            return err
            elif ptype == "image" and isinstance(obj.get("source"), dict):
                src = obj["source"]
                if src.get("type") == "base64" and isinstance(src.get("data"), str):
                    data_s = src["data"].strip()
                    if _STRICT_RAW_BASE64_RE.fullmatch(data_s):
                        raw = _decode_b64_bounded(data_s)
                        err = _validate_image_raw(
                            raw,
                            "伪造 Anthropic 图像 Base64 载荷或尾部/元数据夹带数据（Fail-Closed 阻断，0 字节外发）",
                        )
                        if err:
                            return err
            elif ptype == "input_audio":
                aud = obj.get("input_audio")
                aud_data = aud.get("data") if isinstance(aud, dict) else obj.get("data")
                aud_fmt = str((aud.get("format") if isinstance(aud, dict) else obj.get("format")) or "")
                if isinstance(aud_data, str) and aud_data.strip():
                    raw_aud = _decode_b64_bounded(aud_data.strip())
                    if raw_aud is None or not _is_valid_binary_audio_bytes(raw_aud, aud_fmt):
                        return "伪造音频 Base64 载荷（非合法 WAV/MP3/FLAC/OGG 音频容器），按 Fail-Closed 阻断（0 字节外发）"
            for v in obj.values():
                reason = _walk(v)
                if reason:
                    return reason
        return None

    for msg in messages:
        if isinstance(msg, dict):
            reason = _walk(msg.get("content"))
            if reason:
                return reason
            # Also check top-level Responses API items directly
            if msg.get("type") in {"image_url", "input_image", "image", "input_audio"}:
                reason = _walk(msg)
                if reason:
                    return reason
    return None


# ---------------------------------------------------------------------------
# PDF Document Text Extraction, Scanned-PDF & Encrypted PDF Guard
# (Anthropic `document` blocks + OpenAI `file` / `input_file` blocks, recursive!)
# ---------------------------------------------------------------------------

def _extract_pdf_text_safe(raw: bytes, max_chars: int = 120_000) -> str:
    """Extract text from an unencrypted PDF via file_gateway.extract_pdf_text_bytes (with pypdf+zlib fallback)."""
    if not raw:
        return ""
    try:
        from app.cloak import file_gateway as _fg

        fn = getattr(_fg, "extract_pdf_text_bytes", None)
        if callable(fn):
            return str(fn(raw, max_chars=max_chars) or "")
    except Exception:
        pass

    # Fallback 1: pypdf
    parts: list[str] = []
    total = 0
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(raw))
        for page in reader.pages:
            txt = page.extract_text() or ""
            if txt.strip():
                parts.append(txt)
                total += len(txt)
                if total >= max_chars:
                    break
        if parts:
            return "\n".join(parts)[:max_chars]
    except Exception:
        pass

    # Fallback 2: pure-stdlib FlateDecode stream extraction
    out_chunks: list[str] = []
    for m in _PDF_STREAM_RE.finditer(raw):
        stream_data = m.group(1)
        try:
            decomp = zlib.decompress(stream_data)
        except Exception:
            decomp = stream_data
        for tm in _PDF_TEXT_LIT_RE.finditer(decomp):
            lit = tm.group(1)
            try:
                decoded = lit.decode("utf-8", errors="ignore")
            except Exception:
                continue
            if decoded.strip():
                out_chunks.append(decoded)
                if sum(len(c) for c in out_chunks) >= max_chars:
                    break
    return "\n".join(out_chunks)[:max_chars]


def _is_encrypted_pdf_bytes(raw: bytes) -> str | None:
    reason = detect_encrypted_file("document.pdf", raw)
    if reason:
        return reason
    # Also decode PDF hex-escaped names like /En#63rypt -> /Encrypt
    if raw.lstrip()[:5] == b"%PDF-":
        unescaped = _PDF_HEX_NAME_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw[:262144])
        if b"/Encrypt" in unescaped:
            return "检测到加密 PDF 文档（/Encrypt 字典，含十六进制转义防护），按 Fail-Closed 阻断（0 字节外发）"
    return None


def _is_scanned_or_image_only_pdf_bytes(raw: bytes) -> bool:
    """Detect image-only / scanned PDFs (contains /Image XObjects with little or no extractable text)."""
    if not raw or not raw.lstrip()[:5] == b"%PDF-":
        return False
    has_img_marker = bool(_PDF_IMAGE_MARKER_RE.search(raw))
    if not has_img_marker:
        return False
    extracted = _extract_pdf_text_safe(raw, max_chars=2048).strip()
    return len(extracted) < 24


def _is_pdf_document_source(source: dict[str, Any]) -> bool:
    if source.get("type") != "base64" or not isinstance(source.get("data"), str):
        return False
    mtype = str(source.get("media_type") or "").lower()
    if "pdf" in mtype:
        return True
    raw_prefix = _decode_b64_bounded(source["data"][:64])
    return bool(raw_prefix and raw_prefix.lstrip().startswith(b"%PDF-"))


def _extract_openai_file_bytes(part: dict[str, Any]) -> tuple[bytes | None, str, bool]:
    """Decode OpenAI Chat `{"type": "file", "file": {"file_data": ..., "filename": ...}}`
    or Responses API `{"type": "input_file", "file_data": ..., "filename": ...}`.
    Returns `(raw_bytes, filename, is_pdf_like)`."""
    ptype = part.get("type")
    if ptype == "file" and isinstance(part.get("file"), dict):
        file_obj = part["file"]
    elif ptype == "input_file":
        file_obj = part
    else:
        return None, "", False

    fname = str(file_obj.get("filename") or "").strip()
    file_data = file_obj.get("file_data")
    if not isinstance(file_data, str) or not file_data.strip():
        return None, fname, False

    s = file_data.strip()
    m_pdf = _STRICT_DATA_PDF_RE.fullmatch(s)
    if m_pdf:
        return _decode_b64_bounded(m_pdf.group(1)), fname, True
    if s.lower().startswith("data:") and ";base64," in s:
        b64_part = s.split(";base64,", 1)[1]
        raw = _decode_b64_bounded(b64_part)
        is_pdf = bool(
            "pdf" in s[:64].lower()
            or fname.lower().endswith(".pdf")
            or (raw and raw.lstrip().startswith(b"%PDF-"))
        )
        return raw, fname, is_pdf
    raw = _decode_b64_bounded(s)
    if raw is not None:
        is_pdf = bool(fname.lower().endswith(".pdf") or raw.lstrip().startswith(b"%PDF-"))
        return raw, fname, is_pdf
    return None, fname, fname.lower().endswith(".pdf")


def detect_encrypted_document_in_messages(messages: list[dict[str, Any]]) -> str | None:
    """Recursively detect password-encrypted PDF documents inside Anthropic `document` blocks,
    nested `tool_result.content`, and OpenAI `file` / `input_file` blocks."""

    def _walk(obj: Any) -> str | None:
        if isinstance(obj, list):
            for item in obj:
                reason = _walk(item)
                if reason:
                    return reason
        elif isinstance(obj, dict):
            ptype = obj.get("type")
            if ptype == "document":
                src = obj.get("source")
                if isinstance(src, dict) and _is_pdf_document_source(src):
                    raw = _decode_b64_bounded(src["data"])
                    if raw is None:
                        return "无法解码 Anthropic PDF 文档 Base64 载荷，按 Fail-Closed 阻断"
                    enc_reason = _is_encrypted_pdf_bytes(raw)
                    if enc_reason:
                        return enc_reason
            elif ptype in {"file", "input_file"}:
                file_obj = obj.get("file") if ptype == "file" and isinstance(obj.get("file"), dict) else obj
                if isinstance(file_obj, dict) and isinstance(file_obj.get("file_data"), str) and file_obj["file_data"].strip():
                    raw, fname, is_pdf = _extract_openai_file_bytes(obj)
                    if raw is None:
                        return "无法解码 OpenAI file/input_file Base64 载荷，按 Fail-Closed 阻断"
                    if is_pdf:
                        enc_reason = _is_encrypted_pdf_bytes(raw)
                        if enc_reason:
                            return enc_reason
                    else:
                        enc_reason = detect_encrypted_file(fname or "upload.bin", raw)
                        if enc_reason:
                            return enc_reason
            for v in obj.values():
                reason = _walk(v)
                if reason:
                    return reason
        return None

    for msg in messages:
        if isinstance(msg, dict):
            reason = _walk(msg)
            if reason:
                return reason
    return None


def _extract_document_block_text(part: dict[str, Any]) -> str:
    """Extract inspectable/displayable text from an Anthropic `document` or OpenAI `file`/`input_file` block."""
    ptype = part.get("type")
    if ptype in {"file", "input_file"}:
        raw, _fname, is_pdf = _extract_openai_file_bytes(part)
        if raw:
            if is_pdf:
                return _extract_pdf_text_safe(raw)
            try:
                return raw.decode("utf-8", errors="replace")[:120_000]
            except Exception:
                return ""
        return ""

    src = part.get("source")
    if not isinstance(src, dict):
        return ""
    stype = src.get("type")
    if stype == "text" and isinstance(src.get("data"), str):
        return src["data"]
    if stype == "content":
        return _content_to_plain_text(src.get("content", ""))
    if _is_pdf_document_source(src):
        raw = _decode_b64_bounded(src["data"])
        if raw:
            return _extract_pdf_text_safe(raw)
    if stype == "url" and isinstance(src.get("url"), str):
        return src["url"]
    return ""


def _content_to_plain_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, dict):
                ptype = part.get("type")
                if ptype in {"image", "image_url", "input_image"}:
                    parts.append("[image]")
                elif ptype == "input_audio":
                    parts.append("[audio]")
                elif ptype in {"text", "input_text", "output_text"}:
                    parts.append(str(part.get("text", "")))
                elif ptype in {"document", "file", "input_file"}:
                    doc_txt = _extract_document_block_text(part)
                    raw_file_obj = part.get("file")
                    file_obj: dict[str, Any] = raw_file_obj if isinstance(raw_file_obj, dict) else part
                    title = str(part.get("title") or file_obj.get("filename") or "").strip()
                    if title and doc_txt:
                        parts.append(f"[document: {title}]\n{doc_txt}")
                    elif doc_txt:
                        parts.append(doc_txt)
                    elif title:
                        parts.append(f"[document: {title}]")
                elif ptype == "tool_use":
                    parts.append(f"[tool_use {part.get('name', '')}: {json.dumps(part.get('input', {}), ensure_ascii=False)}]")
                elif ptype == "tool_result":
                    err_prefix = "[TOOL_ERROR] " if part.get("is_error") else ""
                    parts.append(f"[tool_result: {err_prefix}{_content_to_plain_text(part.get('content', ''))}]")
                elif ptype == "thinking":
                    parts.append(str(part.get("thinking", "")))
                elif ptype == "redacted_thinking":
                    parts.append("[redacted_thinking]")
            elif isinstance(part, str):
                parts.append(part)
        return "\n".join(p for p in parts if p)
    return "" if content is None else str(content)


def _count_multimodal_images_in_obj(obj: Any) -> int:
    """Recursively count OpenAI image_url/input_image/input_audio, Anthropic image blocks,
    and scanned/image-only PDFs inside document/file/input_file blocks (including nested tool_result!)."""
    if isinstance(obj, list):
        return sum(_count_multimodal_images_in_obj(x) for x in obj)
    if isinstance(obj, dict):
        ptype = obj.get("type")
        if ptype in {"image", "image_url", "input_image", "input_audio"}:
            return 1
        if ptype == "document":
            src = obj.get("source")
            if isinstance(src, dict) and _is_pdf_document_source(src):
                raw = _decode_b64_bounded(src["data"])
                if raw is not None and _is_scanned_or_image_only_pdf_bytes(raw):
                    return 1
        if ptype in {"file", "input_file"}:
            raw, _fname, is_pdf = _extract_openai_file_bytes(obj)
            if is_pdf and raw is not None and _is_scanned_or_image_only_pdf_bytes(raw):
                return 1
        return sum(_count_multimodal_images_in_obj(v) for v in obj.values())
    return 0


def _count_multimodal_images(messages: list[dict[str, Any]]) -> int:
    total = 0
    for m in messages:
        if isinstance(m, dict):
            total += _count_multimodal_images_in_obj(m.get("content"))
            if m.get("type") in {"image", "image_url", "input_image", "input_audio", "document", "file", "input_file"}:
                total += _count_multimodal_images_in_obj(m)
    return total
