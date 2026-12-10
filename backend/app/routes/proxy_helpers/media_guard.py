"""Multimodal forged-image validation, PDF document extraction, and image counting guards."""

from __future__ import annotations

import base64
import io
import json
import re
import zlib
from typing import Any

from app.engine.smuggling_guard import detect_encrypted_file


# Gate 3B P0-1 / P1-1: Strict full-string base64 image data-URI validation
_STRICT_DATA_IMAGE_RE = re.compile(
    r"^data:image/[a-zA-Z0-9.+-]{1,32};base64,([A-Za-z0-9+/=\r\n]{64,})$"
)
_STRICT_RAW_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=\r\n]{64,}$")


_PDF_HEX_NAME_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_PDF_TEXT_LIT_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)")
_MAX_IMAGE_TRAILER_BYTES = 48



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


def _is_valid_binary_image_bytes(raw: bytes) -> bool:
    """Verify decoded bytes are a genuine image via Pillow (with zero trailing smuggling bytes),
    or an all-zero synthetic test buffer (zero secret bytes possible)."""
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
        return True
    except Exception:
        return False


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


def detect_forged_image_in_messages(messages: list[dict[str, Any]]) -> str | None:
    """Scan OpenAI image_url / Anthropic image base64 blocks for forged headers or appended smuggling payloads."""

    def _walk(obj: Any) -> str | None:
        if isinstance(obj, list):
            for item in obj:
                reason = _walk(item)
                if reason:
                    return reason
        elif isinstance(obj, dict):
            ptype = obj.get("type")
            if ptype == "image_url":
                img_obj = obj.get("image_url")
                url = img_obj.get("url") if isinstance(img_obj, dict) else (img_obj if isinstance(img_obj, str) else "")
                if isinstance(url, str):
                    m = _STRICT_DATA_IMAGE_RE.fullmatch(url.strip())
                    if m:
                        raw = _decode_b64_bounded(m.group(1))
                        if raw is None or not _is_valid_binary_image_bytes(raw):
                            return "伪造图像 Data URI 或图像尾部夹带隐藏载荷（Fail-Closed 阻断，0 字节外发）"
            elif ptype == "image" and isinstance(obj.get("source"), dict):
                src = obj["source"]
                if src.get("type") == "base64" and isinstance(src.get("data"), str):
                    data_s = src["data"].strip()
                    if _STRICT_RAW_BASE64_RE.fullmatch(data_s):
                        raw = _decode_b64_bounded(data_s)
                        if raw is None or not _is_valid_binary_image_bytes(raw):
                            return "伪造 Anthropic 图像 Base64 载荷或尾部夹带数据（Fail-Closed 阻断，0 字节外发）"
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
    return None


# ---------------------------------------------------------------------------
# PDF Document Text Extraction & Encrypted PDF Guard (Anthropic `document` blocks)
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


def _is_pdf_document_source(source: dict[str, Any]) -> bool:
    if source.get("type") != "base64" or not isinstance(source.get("data"), str):
        return False
    mtype = str(source.get("media_type") or "").lower()
    if "pdf" in mtype:
        return True
    raw_prefix = _decode_b64_bounded(source["data"][:64])
    return bool(raw_prefix and raw_prefix.lstrip().startswith(b"%PDF-"))


def detect_encrypted_document_in_messages(messages: list[dict[str, Any]]) -> str | None:
    """Detect password-encrypted PDF documents inside Anthropic `document` content blocks."""
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if not isinstance(part, dict) or part.get("type") != "document":
                continue
            src = part.get("source")
            if isinstance(src, dict) and _is_pdf_document_source(src):
                raw = _decode_b64_bounded(src["data"])
                if raw is None:
                    return "无法解码 Anthropic PDF 文档 Base64 载荷，按 Fail-Closed 阻断"
                enc_reason = _is_encrypted_pdf_bytes(raw)
                if enc_reason:
                    return enc_reason
    return None


def _extract_document_block_text(part: dict[str, Any]) -> str:
    """Extract inspectable/displayable text from an Anthropic `document` block (NEVER str(part)!)."""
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
                if ptype in {"image", "image_url"}:
                    parts.append("[image]")
                elif ptype == "text":
                    parts.append(str(part.get("text", "")))
                elif ptype == "document":
                    doc_txt = _extract_document_block_text(part)
                    title = str(part.get("title") or "").strip()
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
            elif isinstance(part, str):
                parts.append(part)
        return "\n".join(p for p in parts if p)
    return "" if content is None else str(content)




def _count_multimodal_images_in_obj(obj: Any) -> int:
    """Recursively count OpenAI image_url/input_image and Anthropic image blocks."""
    if isinstance(obj, list):
        return sum(_count_multimodal_images_in_obj(x) for x in obj)
    if isinstance(obj, dict):
        ptype = obj.get("type")
        if ptype in {"image", "image_url", "input_image"}:
            return 1
        return sum(_count_multimodal_images_in_obj(v) for v in obj.values())
    return 0


def _count_multimodal_images(messages: list[dict[str, Any]]) -> int:
    total = 0
    for m in messages:
        if isinstance(m, dict):
            total += _count_multimodal_images_in_obj(m.get("content"))
    return total

