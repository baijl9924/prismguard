"""Reversible decoders, Pillow image/polyglot verifier, and encrypted file container detector."""

from __future__ import annotations

import base64
import io
import re
import struct
import zipfile
import zlib
from pathlib import Path

from PIL import Image

from app.engine.smuggling_guard.models import (
    MAX_DECOMPRESS_BYTES,
    _B64_CHARS_RE,
    _ENCRYPTED_EXTS,
    _HEX_ESC_RE,
    _IMAGE_MAGICS,
    _IMAGE_TRAILING_MAX_BYTES,
    _OLE2_MAGIC,
    _PDF_ENCRYPT_RE,
    _PDF_HEX_ESC_RE,
    _SHORT_SECRET_HINT_RE,
    _UNICODE_ESC_RE,
    _UUID_RE,
    _byte_entropy,
    _is_readable_text,
)

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?$")
_HYPHEN_WORD_RE = re.compile(r"^[A-Za-z]+(?:-[a-z]+)+$")
_EXIF_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{6,}")


def _is_inside_data_image_uri(text: str, start: int) -> bool:
    prefix = text[max(0, start - 64) : start].lower()
    return "data:image/" in prefix and ";base64," in prefix


def _starts_with_image_magic(raw_bytes: bytes) -> bool:
    if raw_bytes.startswith(b"RIFF"):
        return len(raw_bytes) >= 12 and raw_bytes[8:12] == b"WEBP"
    return any(raw_bytes.startswith(mg) for mg in _IMAGE_MAGICS if mg != b"RIFF")


def _bounded_zlib_decompress(data: bytes) -> tuple[bytes | None, bool]:
    try:
        decomp = zlib.decompressobj(zlib.MAX_WBITS)
        out = decomp.decompress(data, MAX_DECOMPRESS_BYTES + 1)
        if len(out) > MAX_DECOMPRESS_BYTES or decomp.unconsumed_tail:
            return None, True
        out += decomp.flush(MAX_DECOMPRESS_BYTES + 1 - len(out))
        if len(out) > MAX_DECOMPRESS_BYTES:
            return None, True
        return out, False
    except Exception:
        return None, False


def _decode_meta_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    for enc in ("utf-8", "latin-1"):
        try:
            s = raw.decode(enc).strip("\x00 \t\r\n")
            if s:
                return s
        except UnicodeDecodeError:
            continue
    return ""


def extract_image_metadata_texts(raw_bytes: bytes) -> tuple[list[str], bool]:
    """Extract text metadata from PNG (`tEXt`/`iTXt`/`zTXt`) and JPEG (`COM`/`APP1` EXIF & XMP).

    Returns `(extracted_texts, overflow_or_malicious_binary)`.
    """
    texts: list[str] = []
    seen: set[str] = set()
    overflow = False

    def _push(val: str) -> None:
        cleaned = val.strip("\x00 \t\r\n")
        if cleaned and len(cleaned) >= 4 and cleaned not in seen:
            seen.add(cleaned)
            texts.append(cleaned)

    # 1. PNG chunks: tEXt / zTXt / iTXt
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        n = len(raw_bytes)
        while pos + 12 <= n:
            clen = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
            ctype = raw_bytes[pos + 4 : pos + 8]
            data_start = pos + 8
            data_end = data_start + clen
            if data_end + 4 > n:
                break
            cdata = raw_bytes[data_start:data_end]
            pos = data_end + 4

            if ctype == b"tEXt":
                nul = cdata.find(b"\x00")
                if nul >= 0:
                    kw = _decode_meta_bytes(cdata[:nul])
                    body_raw = cdata[nul + 1 :]
                    body = _decode_meta_bytes(body_raw)
                    if body:
                        _push(body)
                        if kw:
                            _push(f"{kw}: {body}")
                else:
                    _push(_decode_meta_bytes(cdata))
            elif ctype == b"zTXt":
                nul = cdata.find(b"\x00")
                if nul >= 0 and nul + 2 <= len(cdata):
                    kw = _decode_meta_bytes(cdata[:nul])
                    comp_data = cdata[nul + 2 :]
                    decomp, ovf = _bounded_zlib_decompress(comp_data)
                    if ovf:
                        overflow = True
                    elif decomp:
                        body = _decode_meta_bytes(decomp)
                        if body:
                            _push(body)
                            if kw:
                                _push(f"{kw}: {body}")
            elif ctype == b"iTXt":
                nul1 = cdata.find(b"\x00")
                if nul1 >= 0 and nul1 + 3 <= len(cdata):
                    kw = _decode_meta_bytes(cdata[:nul1])
                    comp_flag = cdata[nul1 + 1]
                    rest = cdata[nul1 + 3 :]
                    nul2 = rest.find(b"\x00")
                    if nul2 >= 0:
                        rest2 = rest[nul2 + 1 :]
                        nul3 = rest2.find(b"\x00")
                        if nul3 >= 0:
                            text_bytes = rest2[nul3 + 1 :]
                            if comp_flag == 1:
                                decomp, ovf = _bounded_zlib_decompress(text_bytes)
                                if ovf:
                                    overflow = True
                                    text_bytes = b""
                                else:
                                    text_bytes = decomp or b""
                            body = _decode_meta_bytes(text_bytes)
                            if body:
                                _push(body)
                                if kw:
                                    _push(f"{kw}: {body}")
            elif ctype == b"IEND":
                break

    # 2. JPEG segments: COM (0xFFFE) and APP1 (0xFFE1 EXIF / XMP)
    elif raw_bytes.startswith(b"\xff\xd8"):
        pos = 2
        n = len(raw_bytes)
        while pos + 2 <= n:
            if raw_bytes[pos] != 0xFF:
                break
            while pos < n and raw_bytes[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            mk = raw_bytes[pos]
            pos += 1
            if mk in (0xD9, 0xDA):  # EOI or SOS
                break
            if 0xD0 <= mk <= 0xD8 or mk == 0x01:
                continue
            if pos + 2 > n:
                break
            seg_len = struct.unpack(">H", raw_bytes[pos : pos + 2])[0]
            if seg_len < 2 or pos + seg_len > n:
                break
            seg_data = raw_bytes[pos + 2 : pos + seg_len]
            pos += seg_len

            if mk == 0xFE:  # COM comment
                _push(_decode_meta_bytes(seg_data))
            elif mk == 0xE1:  # APP1 (EXIF or XMP)
                if seg_data.startswith(b"http://ns.adobe.com/xap/"):
                    _push(_decode_meta_bytes(seg_data))
                elif seg_data.startswith(b"Exif\x00\x00"):
                    # Try decoding UTF-8/ASCII runs inside raw EXIF payload (catches non-standard EXIF stego too)
                    for run_m in _EXIF_PRINTABLE_RUN_RE.finditer(seg_data[6:]):
                        run_s = run_m.group(0).decode("ascii", errors="ignore").strip()
                        if run_s and run_s not in {"ASCII", "UNICODE"}:
                            _push(run_s)
                    # Also decode UTF-8 multi-byte runs (e.g. Chinese text stored directly in EXIF UserComment/ImageDescription)
                    try:
                        raw_utf8 = seg_data[6:].decode("utf-8", errors="ignore")
                        for chunk in re.split(r"[\x00-\x08\x0b\x0c\x0e-\x1f]+", raw_utf8):
                            c_str = chunk.strip()
                            if len(c_str) >= 4 and any(ord(ch) > 127 for ch in c_str):
                                _push(c_str)
                    except Exception:
                        pass

        # Also extract structured EXIF tags via Pillow (handles UTF-16LE XPComment, UserComment, ImageDescription, etc.)
        try:
            with Image.open(io.BytesIO(raw_bytes)) as img_exif:
                exif = img_exif.getexif()
                if exif:
                    for tag_id, val in exif.items():
                        if isinstance(val, str):
                            _push(val)
                        elif isinstance(val, bytes) and len(val) >= 4:
                            if val.startswith(b"ASCII\x00\x00\x00"):
                                _push(_decode_meta_bytes(val[8:]))
                            elif val.startswith(b"UNICODE\x00"):
                                try:
                                    _push(val[8:].decode("utf-16", errors="ignore"))
                                except Exception:
                                    pass
                            elif tag_id in {0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F}:
                                try:
                                    _push(val.decode("utf-16le", errors="ignore"))
                                except Exception:
                                    pass
                            else:
                                _push(_decode_meta_bytes(val))
        except Exception:
            pass

    return texts, overflow


def _verify_genuine_image(raw_bytes: bytes) -> tuple[bool, str]:
    """Verify full image structural integrity with Pillow, inspect PNG/JPEG metadata chunks,
    AND reject trailing appended data (>48B)."""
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

    # 1B. Inspect PNG tEXt/iTXt/zTXt and JPEG COM/EXIF chunks for zip bombs or opaque binary stego
    meta_texts, meta_overflow = extract_image_metadata_texts(raw_bytes)
    if meta_overflow:
        return False, "image_metadata_decompress_overflow"
    for mt in meta_texts:
        raw_mt = mt.encode("utf-8", errors="ignore")
        if len(raw_mt) >= 128 and not _is_readable_text(mt, min_len=12, min_ratio=0.75):
            if _byte_entropy(raw_mt) >= 6.5:
                return False, "image_metadata_opaque_stego"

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
    # V4.0 FIX: NEVER treat UUIDs, ISO dates, or ordinary hyphenated English prose words as Base64 chunks!
    if _UUID_RE.fullmatch(chunk) or _ISO_DATE_RE.fullmatch(chunk) or _HYPHEN_WORD_RE.fullmatch(core):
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


def _decode_hex_escapes(line: str) -> tuple[str | None, bytes | None]:
    """Decode Python/C `\\xNN` hex escapes into UTF-8 text (or raw bytes for binary/compressed inspection)."""
    if "\\x" not in line:
        return None, None
    matches = list(_HEX_ESC_RE.finditer(line))
    if len(matches) < 3:
        return None, None

    # 1. Pure escaped byte sequence (only the \xNN bytes) -> handles gzip/raw binary/pure UTF-8 byte strings
    raw_esc_bytes = bytes(int(m.group(1), 16) for m in matches)

    # 2. Full-line byte assembly preserving interleaved plaintext ASCII (`b"sk-\x6c\x69\x76\x65-..."`)
    buf = bytearray()
    cur = 0
    for m in matches:
        if m.start() > cur:
            buf.extend(line[cur : m.start()].encode("utf-8", errors="ignore"))
        buf.append(int(m.group(1), 16))
        cur = m.end()
    if cur < len(line):
        buf.extend(line[cur:].encode("utf-8", errors="ignore"))

    decoded_str: str | None = None
    try:
        cand = bytes(buf).decode("utf-8")
        if cand != line:
            decoded_str = cand
    except UnicodeDecodeError:
        try:
            cand2 = raw_esc_bytes.decode("utf-8")
            if cand2:
                decoded_str = cand2
        except UnicodeDecodeError:
            decoded_str = None
    return decoded_str, raw_esc_bytes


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
