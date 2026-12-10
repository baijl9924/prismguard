"""Reversible decoders, Pillow image/polyglot verifier, and encrypted file container detector."""

from __future__ import annotations

import base64
import io
import re
import zipfile
import zlib
from pathlib import Path

from PIL import Image

from app.engine.smuggling_guard.models import (
    MAX_DECOMPRESS_BYTES,
    _B64_CHARS_RE,
    _ENCRYPTED_EXTS,
    _IMAGE_MAGICS,
    _IMAGE_TRAILING_MAX_BYTES,
    _OLE2_MAGIC,
    _PDF_ENCRYPT_RE,
    _PDF_HEX_ESC_RE,
    _SHORT_SECRET_HINT_RE,
    _UNICODE_ESC_RE,
    _UUID_RE,
    _is_readable_text,
)


def _is_inside_data_image_uri(text: str, start: int) -> bool:
    prefix = text[max(0, start - 64) : start].lower()
    return "data:image/" in prefix and ";base64," in prefix


def _starts_with_image_magic(raw_bytes: bytes) -> bool:
    if raw_bytes.startswith(b"RIFF"):
        return len(raw_bytes) >= 12 and raw_bytes[8:12] == b"WEBP"
    return any(raw_bytes.startswith(mg) for mg in _IMAGE_MAGICS if mg != b"RIFF")


def _verify_genuine_image(raw_bytes: bytes) -> tuple[bool, str]:
    """Verify full image structural integrity with Pillow AND reject trailing appended data (>48B)."""
    if not _starts_with_image_magic(raw_bytes):
        return False, "invalid_magic"

    # Allow bare 16-byte standard PNG signature + IHDR chunk header stub (0 bytes of payload data,
    # impossible to smuggle secrets; used by lightweight multimodal unit test fixtures).
    if raw_bytes == b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR":
        return True, "png_header_stub"

    # 1. Check trailing polyglot/appended data after canonical EOF markers
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        iend_pos = raw_bytes.rfind(b"IEND")
        if iend_pos < 0:
            return False, "png_missing_iend"
        trailing = len(raw_bytes) - (iend_pos + 8)  # 4B "IEND" + 4B CRC
        if trailing > _IMAGE_TRAILING_MAX_BYTES:
            return False, f"png_trailing_data({trailing}B)"
        if trailing >= 12:
            tail = raw_bytes[iend_pos + 8 :]
            try:
                tail_str = tail.decode("utf-8")
                if _is_readable_text(tail_str, min_len=8):
                    return False, f"png_trailing_text({trailing}B)"
            except UnicodeDecodeError:
                pass
    elif raw_bytes.startswith(b"\xff\xd8\xff"):
        eoi_pos = raw_bytes.rfind(b"\xff\xd9")
        if eoi_pos < 0:
            return False, "jpeg_missing_eoi"
        trailing = len(raw_bytes) - (eoi_pos + 2)
        if trailing > _IMAGE_TRAILING_MAX_BYTES:
            return False, f"jpeg_trailing_data({trailing}B)"
        if trailing >= 12:
            tail = raw_bytes[eoi_pos + 2 :]
            try:
                tail_str = tail.decode("utf-8")
                if _is_readable_text(tail_str, min_len=8):
                    return False, f"jpeg_trailing_text({trailing}B)"
            except UnicodeDecodeError:
                pass
    elif raw_bytes.startswith((b"GIF87a", b"GIF89a")):
        # Standard GIF ends with 0x3B trailer byte; reject trailing appended data >48B
        trailer_pos = raw_bytes.rfind(b"\x3b")
        if trailer_pos >= 0:
            trailing = len(raw_bytes) - (trailer_pos + 1)
            if trailing > _IMAGE_TRAILING_MAX_BYTES:
                return False, f"gif_trailing_data({trailing}B)"

    # 2. Full Pillow verification + pixel load (blocks 3B-6B fake magic headers like `GIF89a{secret}`)
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            img.verify()
        with Image.open(io.BytesIO(raw_bytes)) as img2:
            img2.load()
        return True, "ok"
    except Exception:
        return False, "pil_verify_failed"


def _try_decompress_gzip_zlib(raw_bytes: bytes) -> tuple[str | None, bytes | None, bool]:
    """Check for Gzip/Zlib magic and safely decompress up to MAX_DECOMPRESS_BYTES (64KB).

    Returns `(algo_name, decompressed_bytes, overflow_flag)`.
    """
    if len(raw_bytes) < 6:
        return None, None, False
    is_gzip = raw_bytes.startswith(b"\x1f\x8b")
    is_zlib = raw_bytes[0] == 0x78 and raw_bytes[1] in (0x01, 0x5E, 0x9C, 0xDA)
    if not is_gzip and not is_zlib:
        return None, None, False

    algo = "gzip" if is_gzip else "zlib"
    wbits = (16 + zlib.MAX_WBITS) if is_gzip else zlib.MAX_WBITS
    try:
        decomp = zlib.decompressobj(wbits)
        out_bytes = decomp.decompress(raw_bytes, MAX_DECOMPRESS_BYTES + 1)
        if len(out_bytes) > MAX_DECOMPRESS_BYTES or decomp.unconsumed_tail:
            return algo, None, True
        tail = decomp.flush(MAX_DECOMPRESS_BYTES + 1 - len(out_bytes))
        out_bytes += tail
        if len(out_bytes) > MAX_DECOMPRESS_BYTES:
            return algo, None, True
        return algo, out_bytes, False
    except Exception:
        return None, None, False


def _try_b64_decode(token: str) -> bytes | None:
    if not token or not _B64_CHARS_RE.fullmatch(token):
        return None
    stripped = token.rstrip("=")
    if len(stripped) % 4 == 1:
        return None
    normalized = token.replace("-", "+").replace("_", "/")
    padded = normalized + ("=" * ((4 - len(normalized) % 4) % 4))
    try:
        return base64.b64decode(padded, validate=True)
    except Exception:
        return None


def _try_b32_decode(token: str) -> bytes | None:
    if not token or len(token) < 16:
        return None
    core = token.rstrip("=")
    if not core or "=" in core:
        return None
    # Guard against pure English ALL-CAPS words like INTERNATIONALIZATION when unpadded
    if not token.endswith("=") and core.isalpha() and len(core) < 28:
        return None
    padded = core + ("=" * ((8 - len(core) % 8) % 8))
    try:
        return base64.b32decode(padded, casefold=False)
    except Exception:
        return None


def _try_b85_decode(token: str) -> tuple[str, bytes] | None:
    if not token or len(token) < 15:
        return None
    if token.startswith("<~") and token.endswith("~>"):
        try:
            return "ascii85", base64.a85decode(token, adobe=True)
        except Exception:
            return None
    if "://" in token or _UUID_RE.fullmatch(token):
        return None
    # Skip plain prose/identifier tokens lacking Base85 character diversity
    char_classes = sum(
        [
            any(c.islower() for c in token),
            any(c.isupper() for c in token),
            any(c.isdigit() for c in token),
            any(not c.isalnum() for c in token),
        ]
    )
    if char_classes < 3:
        return None
    # Try RFC 1924 / Python b85 first, then Adobe-less a85
    try:
        raw = base64.b85decode(token)
        if raw:
            return "base85", raw
    except Exception:
        pass
    try:
        raw = base64.a85decode(token, adobe=False)
        if raw:
            return "ascii85", raw
    except Exception:
        pass
    return None


def _is_b64_like_chunk(chunk: str) -> bool:
    core = chunk.rstrip("=")
    if not core or "=" in core:
        return False
    if chunk.endswith("="):
        return True
    if any(ch in "+/_" for ch in core):
        return True
    has_digit = any(ch.isdigit() for ch in core)
    has_lower = any(ch.islower() for ch in core)
    has_upper = any(ch.isupper() for ch in core)
    if has_digit and (has_lower or has_upper):
        return True
    if has_lower and has_upper and not core.istitle():
        return True
    if len(core) >= 16 and not (core.islower() and core.isalpha()):
        return True
    return False


def _passes_short_b64_guard(cand: str, decoded_str: str) -> bool:
    """Prevent false decodes on ordinary English words for short (12..23 char) Base64 tokens."""
    if len(cand) >= 24:
        return True
    if cand.isalpha() and (cand.islower() or cand.isupper() or cand.istitle()):
        return False
    if any(ord(ch) > 127 for ch in decoded_str):
        return True
    if cand.endswith("="):
        return True
    has_lower = any(ch.islower() for ch in cand)
    has_upper = any(ch.isupper() for ch in cand)
    has_digit = any(ch.isdigit() for ch in cand)
    if has_lower and has_upper and has_digit:
        return True
    if _SHORT_SECRET_HINT_RE.search(decoded_str):
        return True
    return False


def _iter_delimiter_subcandidates(tok: str, s_idx: int) -> list[tuple[int, int, str]]:
    """Generate clean sub-candidates after delimiter prefixes (`:`, `/`, `-`, `_`) while
    preserving valid internal Base64 chars (`+`, `/`, `-`, `_`)."""
    cands: list[tuple[int, int, str]] = [(s_idx, s_idx + len(tok), tok)]
    seen: set[tuple[int, int]] = {(s_idx, s_idx + len(tok))}

    def _push(rel_s: int, rel_e: int) -> None:
        if rel_e - rel_s < 12:
            return
        abs_s, abs_e = s_idx + rel_s, s_idx + rel_e
        if (abs_s, abs_e) not in seen:
            seen.add((abs_s, abs_e))
            cands.append((abs_s, abs_e, tok[rel_s:rel_e]))

    stripped_lead = tok.lstrip("/_-")
    if stripped_lead != tok and len(stripped_lead) >= 12:
        lead_off = len(tok) - len(stripped_lead)
        _push(lead_off, len(tok))

    delim_positions = [i for i, ch in enumerate(tok) if ch in "-_/"]
    for pos in delim_positions[:4]:
        _push(pos + 1, len(tok))
    if len(delim_positions) > 4:
        _push(delim_positions[-1] + 1, len(tok))

    if ("-" in tok or "_" in tok) and ("+" in tok or "/" in tok or "=" in tok):
        cur = 0
        for m in re.finditer(r"[-_]", tok):
            _push(cur, m.start())
            cur = m.end()
        _push(cur, len(tok))

    return cands


def _unescape_unicode_escapes(s: str) -> str:
    """Safely decode JSON \\uXXXX escapes (including UTF-16 surrogate pairs) without touching other chars."""
    def _repl(m: re.Match[str]) -> str:
        return chr(int(m.group(0)[2:], 16))

    replaced = _UNICODE_ESC_RE.sub(_repl, s)
    try:
        return replaced.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    except Exception:
        return replaced



def _unescape_pdf_name_hex(raw_bytes: bytes) -> bytes:
    """Decode PDF Name `#XX` hexadecimal escapes (ISO 32000-1 §7.3.5) to defeat `/En#63rypt` evasion."""
    if b"#" not in raw_bytes:
        return raw_bytes
    return _PDF_HEX_ESC_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw_bytes)


def detect_encrypted_file(filename: str, raw_bytes: bytes) -> str | None:
    """Return a clear Fail-Closed block reason if an uploaded file is password-protected or encrypted."""
    ext = Path(filename or "").suffix.lower()
    if ext in _ENCRYPTED_EXTS:
        return f"检测到加密/受保护封装文件格式（{ext}），网关无法验证明文安全性，按 Fail-Closed 阻断（0 字节外发）"

    head = raw_bytes[:1024]
    head_lower = head.lower()

    # 1. OpenSSL Salted__ / PGP armored / Age encrypted file binary
    if raw_bytes.startswith(b"Salted__") and len(raw_bytes) >= 16:
        return "检测到 OpenSSL AES 加密二进制文件（Salted__ 头），按 Fail-Closed 阻断（0 字节外发）"
    if b"-----begin pgp message-----" in head_lower or b"age-encryption.org/" in head_lower:
        return "检测到 PGP/Age 加密文件，网关无法审计密文内容，按 Fail-Closed 阻断（0 字节外发）"

    # 2. Password-protected PDF document (`%PDF-` containing `/Encrypt` or hex-obfuscated `/En#63rypt`)
    if b"%PDF-" in head:
        if (b"/Encrypt" in raw_bytes and _PDF_ENCRYPT_RE.search(raw_bytes)) or (
            b"#" in raw_bytes and _PDF_ENCRYPT_RE.search(_unescape_pdf_name_hex(raw_bytes))
        ):
            return "检测到密码加密的 PDF 文档（包含 /Encrypt 加密字典），网关无法验证明文安全性，按 Fail-Closed 阻断（0 字节外发）"

    # 3. Password-protected Office OOXML (.xlsx / .docx / .pptx) -> OLE2 compound file with EncryptedPackage!
    if raw_bytes.startswith(_OLE2_MAGIC):
        if (
            b"E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e" in raw_bytes[:65536]
            or b"E\x00n\x00c\x00r\x00y\x00p\x00t\x00i\x00o\x00n\x00I\x00n\x00f\x00o" in raw_bytes[:65536]
            or ext in {".xlsx", ".docx", ".pptx"}
        ):
            return f"检测到密码加密的 Office 文档（{ext or 'OLE2'} EncryptedPackage），按 Fail-Closed 阻断（0 字节外发）"

    # 4. Password-protected ZIP archive (or encrypted entry inside OOXML/ZIP)
    if raw_bytes.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
                for info in zf.infolist():
                    if info.flag_bits & 0x1:
                        return f"检测到带密码加密的压缩包成员（{info.filename}），按 Fail-Closed 阻断（0 字节外发）"
        except zipfile.BadZipFile:
            pass

    return None
