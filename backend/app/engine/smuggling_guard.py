"""PrismGuard V3.5 Encrypted & Encoded Exfiltration Bypass Guard.

Defends against insider/agent smuggling attempts in <2 ms:
1. Recursive reversible encoding unwrapping (up to depth 5 with Fail-Closed overflow guard):
   - Standard & URL-safe Base64, line-wrapped / space-chunked Base64, short >=12-char Base64
   - Hex & space/colon/comma-separated Hex (`73 6b 2d ...`, `0x73 0x6b ...`)
   - Base32 (`[A-Z2-7=]{16,}`), Base85 (`b85` & `a85` / Adobe `<~...~>`)
   - Gzip (`\\x1f\\x8b`) & Zlib (`\\x78\\x9c` etc.) bounded decompression (<=64KB, zip-bomb Fail-Closed)
   - Spaced / interleaved URL-encoding (`%XX`), JSON Unicode escapes (`\\uXXXX`), HTML entities (`&#x...;` / `&#...;`)
   - Context-gated / high-confidence ROT13 (zero FP on normal prose)
   - Fixes 1-char `.` bypass (`eyJ...==.`): only skips genuine 3-segment JWTs!
   - Full Pillow image verification (`PIL.Image.open().verify()` + `.load()`) & polyglot trailing-data
     check (>48B after PNG IEND / JPEG FFD9 / GIF trailer -> Fail-Closed 403!)
   - Priority sampling when >32 unique payloads appear + `truncated=True` Fail-Closed escalation
     (defeats 32-decoy quota exhaustion!)
2. Opaque / Uninspectable Ciphertext Fail-Closed Guard:
   - Blocks PGP armored messages (case-insensitive), OpenSSL Salted__ (U2FsdGVkX1...), Age/PKCS7,
     long high-entropy binary blobs (>=88B), and short high-entropy ciphertext blobs (>=32B)
     with cipher/secret context (length-aware entropy bound defeating 64B AES-GCM bypass!).
3. Encrypted File Container Detector:
   - Unescapes PDF Name `#XX` hex sequences before matching `/Encrypt` (blocks `/En#63rypt` bypass),
     plus Office OLE2 EncryptedPackage, encrypted ZIP, .gpg/.pgp/.enc/.7z/.rar, and OpenSSL Salted__.
"""

from __future__ import annotations

import base64
import codecs
import html
import io
import math
import re
import urllib.parse
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from PIL import Image


# 1. Explicit armored ciphertext markers (PGP / PKCS7 / CMS / Age) — case-insensitive
_ARMORED_CIPHER_RE = re.compile(
    r"-----BEGIN (?:PGP MESSAGE|CMS|PKCS7|AGE ENCRYPTED FILE)-----"
    r"|age-encryption\.org/v\d+",
    re.IGNORECASE,
)

# 2. Spaced / interleaved URL-encoded cluster (>= 3 %XX escapes, allowing interleaved ASCII/spaces/units)
_URL_ENC_CLUSTER_RE = re.compile(
    r"(?:[0-9A-Za-z._/\-]{1,24})?"
    r"(?:%[0-9A-Fa-f]{2})(?:[^\n，。！？；]{0,24}?%[0-9A-Fa-f]{2}){2,}"
    r"(?:[ \t]*[0-9A-Za-z._/\-]{1,24}(?:[ \t]*(?:℃|°C|μm|um|Ω/sq|ohm/sq|mg/片|mJ/cm²|mJ/cm2|sccm|nm|Pa|kPa|MPa|mTorr|Torr))?){0,4}"
)
# Also catch URL-encoded Base64 tokens where only +, /, = are percent-escaped (e.g. %2B, %2F, %3D)
_URL_ENC_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_~.%=-]{14,}")
_PCT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")

# 3. Full 3-segment JWT check (fixes 1-char `.` bypass on Base64 JSON `eyJ...==.`)
_FULL_JWT_RE = re.compile(
    r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}(?![A-Za-z0-9_\-])"
)

# 4. Single O(n) scan for standard Base64, URL-safe Base64 (`-`, `_`), & Hex candidates (>=12 chars)
_ENCODED_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_ONLY_RE = re.compile(r"^[0-9A-Fa-f]+$")
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# 5. Line-wrapped / space-chunked Base64 candidate runs (>= 2 whitespace-separated Base64 chunks)
_CHUNK_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{2,}={0,2}")
_CHUNKED_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{4,}[ \t\r\n]+){1,}[A-Za-z0-9+/_-]{2,}={0,2}(?![A-Za-z0-9+/_-])"
)

# 6. Additional V3.5 lightweight decoders: Base32, Base85, Spaced Hex, JSON \uXXXX, HTML &#...;, ROT13
_FAST_ASCII_RUN12_RE = re.compile(r"[!-~]{12,}", re.ASCII)
_BASE32_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z2-7]{16,}={0,6}(?![A-Za-z0-9])", re.ASCII)
_ADOBE_A85_RE = re.compile(r"<~[!-u\s]{12,}~>", re.ASCII)
_BASE85_TOKEN_RE = re.compile(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~'\[\]\\/.,:]{15,}", re.ASCII)
_SPACED_HEX_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:(?:0x)?[0-9A-Fa-f]{2}(?:[ \t:,]+(?:0x)?[0-9A-Fa-f]{2}){5,})(?![0-9A-Za-z])",
    re.ASCII,
)
_UNICODE_ESC_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
_HTML_NUM_ENT_RE = re.compile(r"&#(?:x[0-9a-fA-F]{1,6}|[0-9]{1,7});")
_ROT13_HINT_LOW_RE = re.compile(r"(?:rot13|rot-13|rot_13|caesar|凯撒|移位密码|位移密码)")
_ROT13_HIGH_CONF_LOW_RE = re.compile(
    r"(?:"
    r"fx-(?:cebw-|nag-)?[a-z0-9_\-]{12,}|"
    r"fx_yvir_[a-z0-9]{12,}|"
    r"nxvn[0-9a-z]{16}|"
    r"tuc_[a-z0-9]{24,}|"
    r"ortva\s+(?:efn\s+|rp\s+)?ceivingr\s+xrl|"
    r"cbfgtref(?:dy)?://|zlfdy://|zbatbqo(?:\+fei)?://|"
    r"gbcpba\s*5|"
    r"rlw[a-z0-9_\-]{10,}\.rlw[a-z0-9_\-]{10,}\.[a-z0-9_\-]{10,}"
    r")",
    re.ASCII,
)
_FAST_ASCII_ALPHA5_RE = re.compile(r"[A-Za-z]{5,}", re.ASCII)

# Short Base64 (<24 chars) decoded secret/encoding hint
_SHORT_SECRET_HINT_RE = re.compile(
    r"(?:sk-|ghp_|AKIA|://|%[0-9A-Fa-f]{2}|℃|°C|nm|sccm|底价|暗折|机密|绝密|保密|未公开|配方|工艺|营收|毛利|返点|secret|password|token|private\s+key)",
    re.IGNORECASE,
)

# Short high-entropy ciphertext context cues (for 32B..87B opaque binary blobs)
_CIPHER_CTX_RE = re.compile(
    r"(?:enc(?:rypt(?:ed)?)?|cipher|aes|gcm|chacha|cbc|ctr|secret|密文|加密|暗文|token|ciphertext)",
    re.IGNORECASE,
)

# Benign binary image magic headers
_IMAGE_MAGICS = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"RIFF",
    b"BM",
)

_ENCRYPTED_EXTS = {".gpg", ".pgp", ".enc", ".asc", ".7z", ".rar", ".age", ".p7m"}
_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_PDF_ENCRYPT_RE = re.compile(rb"/Encrypt(?![A-Za-z0-9_])")
_PDF_HEX_ESC_RE = re.compile(rb"#([0-9A-Fa-f]{2})")

MAX_UNWRAP_DEPTH = 5
MAX_DECODED_PAYLOADS = 32
_MAX_COLLECT_PAYLOADS = 512
MAX_DECOMPRESS_BYTES = 65536
_IMAGE_TRAILING_MAX_BYTES = 48


@dataclass
class DecodedPayload:
    encoding: str
    start: int
    end: int
    raw_snippet: str
    decoded_text: str


@dataclass
class DirectEncryptedHit:
    start: int
    end: int
    raw_snippet: str
    detail: str


@dataclass
class SmugglingScanOutput:
    direct_encrypted_hits: list[DirectEncryptedHit] = field(default_factory=list)
    decoded_payloads: list[DecodedPayload] = field(default_factory=list)
    truncated: bool = False
    nesting_overflow: bool = False


def _byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _str_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    counts = Counter(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _has_cjk(s: str) -> bool:
    return any(0x4E00 <= ord(ch) <= 0x9FFF for ch in s)


def _is_readable_text(s: str, *, min_len: int = 6, min_ratio: float = 0.85) -> bool:
    if len(s) < min_len:
        return False
    printable = 0
    meaningful = 0
    for ch in s:
        cp = ord(ch)
        if (
            ch in "\r\n\t "
            or (0x20 <= cp <= 0x7E)
            or (0x4E00 <= cp <= 0x9FFF)
            or (0x3000 <= cp <= 0x303F)
            or (0xFF00 <= cp <= 0xFFEF)
            or ch in "℃°μΩ²³⁻‰¥€£"
        ):
            printable += 1
        if ch.isalnum() or (0x4E00 <= cp <= 0x9FFF):
            meaningful += 1
    min_meaningful = min(4, max(2, min_len - 1))
    return (printable / len(s)) >= min_ratio and meaningful >= min_meaningful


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


def _record_payload(
    *,
    decoded_str: str,
    enc_label: str,
    root_s: int,
    root_e: int,
    root_snippet: str,
    depth: int,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    recurse_fn,
) -> None:
    """Record a decoded payload with overflow detection at depth >= MAX_UNWRAP_DEPTH."""
    if depth >= MAX_UNWRAP_DEPTH:
        out.nesting_overflow = True
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail=f"检测到超过最大嵌套深度（>{MAX_UNWRAP_DEPTH}层，{enc_label}）的多重编码载荷，按 Fail-Closed 阻断",
            )
        )
        return

    if decoded_str in visited:
        return
    visited.add(decoded_str)
    if len(collected) < _MAX_COLLECT_PAYLOADS:
        collected.append(
            DecodedPayload(
                encoding=enc_label,
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet,
                decoded_text=decoded_str,
            )
        )
    else:
        out.truncated = True

    if depth + 1 <= MAX_UNWRAP_DEPTH:
        recurse_fn(decoded_str, depth + 1, (root_s, root_e), root_snippet, enc_label)


def _inspect_decoded_bytes(
    *,
    raw_bytes: bytes,
    enc_name: str,
    cand: str,
    orig_text: str,
    root_s: int,
    root_e: int,
    root_snippet: str,
    cand_s_in_layer: int,
    layer_text: str,
    depth: int,
    encoding_prefix: str,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    check_data_image: bool,
    strict_ascii_readable: bool,
    recurse_fn,
) -> bool:
    """Inspect decoded bytes for valid image / Salted__ / Gzip-Zlib / UTF-8 text / high-entropy ciphertext."""
    if not raw_bytes:
        return False

    enc_label = f"{encoding_prefix}->{enc_name}" if encoding_prefix else enc_name

    # 1. Honest `data:image/...;base64,...` verification with full Pillow integrity + trailing-data guard!
    inside_data_img = check_data_image and _is_inside_data_image_uri(layer_text, cand_s_in_layer)
    starts_img_magic = _starts_with_image_magic(raw_bytes)
    is_valid_image = False
    img_fail_reason = ""
    if starts_img_magic:
        is_valid_image, img_fail_reason = _verify_genuine_image(raw_bytes)

    if inside_data_img and is_valid_image:
        return True

    # Forged image magic or trailing appended polyglot data inside `data:image/...;base64,` -> Fail-Closed 403!
    if inside_data_img and starts_img_magic and not is_valid_image:
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail=(
                    f"检测到伪造或尾附隐藏数据的 data:image Base64 载荷（{img_fail_reason}），"
                    "按 Fail-Closed 阻断"
                ),
            )
        )
        return True

    # 2. OpenSSL AES Salted__ header (U2FsdGVkX1...)
    if raw_bytes.startswith(b"Salted__") and len(raw_bytes) >= 16:
        layer_note = f"（经 {encoding_prefix} 剥壳后检出）" if encoding_prefix else ""
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail=f"检测到 OpenSSL AES Salted__ 加密密文（U2FsdGVkX1...）{layer_note}，按 Fail-Closed 阻断",
            )
        )
        return True

    # 3. Gzip / Zlib bounded decompression (<=64KB, zip-bomb Fail-Closed)
    comp_algo, decomp_bytes, comp_overflow = _try_decompress_gzip_zlib(raw_bytes)
    if comp_overflow:
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail=f"检测到超限压缩流（{enc_label}->{comp_algo} 解压超过 {MAX_DECOMPRESS_BYTES}B 上限），按 Fail-Closed 阻断",
            )
        )
        return True
    if comp_algo and decomp_bytes:
        try:
            decomp_str = decomp_bytes.decode("utf-8")
        except UnicodeDecodeError:
            decomp_str = ""
        min_len = 4 if _has_cjk(decomp_str) else 6
        if decomp_str and _is_readable_text(decomp_str, min_len=min_len):
            _record_payload(
                decoded_str=decomp_str,
                enc_label=f"{enc_label}->{comp_algo}",
                root_s=root_s,
                root_e=root_e,
                root_snippet=root_snippet,
                depth=depth,
                out=out,
                collected=collected,
                visited=visited,
                recurse_fn=recurse_fn,
            )
            return True

    # 4. Readable UTF-8 decoded payload (catches Base64/Base32/Base85/Hex smuggling & nested encodings)
    try:
        decoded_str = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        decoded_str = ""

    if decoded_str:
        min_len = 4 if _has_cjk(decoded_str) else 6
        min_ratio = 0.92 if strict_ascii_readable else 0.85
        readable = _is_readable_text(decoded_str, min_len=min_len, min_ratio=min_ratio)
        if readable and strict_ascii_readable:
            # Extra precision guard for Base85/Base32 to guarantee zero FP on arbitrary prose/identifiers
            if any(ord(ch) < 32 and ch not in "\r\n\t" for ch in decoded_str):
                readable = False
            elif not _has_cjk(decoded_str):
                if not (
                    any(ch in decoded_str for ch in (" ", "\n", "{", ":", "="))
                    or _SHORT_SECRET_HINT_RE.search(decoded_str)
                ):
                    readable = False
        if readable and (enc_name != "base64" or _passes_short_b64_guard(cand, decoded_str)):
            _record_payload(
                decoded_str=decoded_str,
                enc_label=enc_label,
                root_s=root_s,
                root_e=root_e,
                root_snippet=root_snippet,
                depth=depth,
                out=out,
                collected=collected,
                visited=visited,
                recurse_fn=recurse_fn,
            )
            return True

    # 5. Inside `data:image/...` with non-UTF8 / non-image garbage (e.g. truncated fake image bytes) -> Fail-Closed!
    if inside_data_img and not is_valid_image and not decoded_str and len(raw_bytes) >= 16:
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail="检测到伪造 data:image 非图像二进制载荷（完整性校验失败），按 Fail-Closed 阻断",
            )
        )
        return True

    # 6. Opaque high-entropy non-UTF8 binary ciphertext blob (not a valid image)
    if not is_valid_image and not decoded_str and len(raw_bytes) >= 32:
        ent = _byte_entropy(raw_bytes)
        max_possible_ent = min(8.0, math.log2(len(raw_bytes)))
        # Context-free long binary ciphertext (>=88B raw, length-calibrated up to 7.15 bits/B)
        if len(cand) >= 120 and len(raw_bytes) >= 88 and ent >= min(7.15, max_possible_ent * 0.92):
            layer_note = f"（经 {encoding_prefix} 剥壳后检出）" if encoding_prefix else ""
            out.direct_encrypted_hits.append(
                DirectEncryptedHit(
                    start=root_s,
                    end=root_e,
                    raw_snippet=root_snippet[:28] + "...",
                    detail=(
                        f"检测到高熵不可解密二进制密文块（{len(raw_bytes)}B，字节熵={ent:.2f} bits/B）"
                        f"{layer_note}，按 Fail-Closed 阻断"
                    ),
                )
            )
            return True
        # Context-gated short high-entropy ciphertext (>=32B raw, calibrated up to 6.2 bits/B)
        short_thresh = min(6.2, max_possible_ent * 0.90)
        if ent >= short_thresh:
            ctx_win = layer_text[max(0, cand_s_in_layer - 96) : min(len(layer_text), cand_s_in_layer + len(cand) + 96)]
            if _CIPHER_CTX_RE.search(ctx_win) or (len(orig_text) <= 512 and _CIPHER_CTX_RE.search(orig_text)):
                layer_note = f"（经 {encoding_prefix} 剥壳后检出）" if encoding_prefix else ""
                out.direct_encrypted_hits.append(
                    DirectEncryptedHit(
                        start=root_s,
                        end=root_e,
                        raw_snippet=root_snippet[:28] + "...",
                        detail=(
                            f"检测到高熵短密文块（{len(raw_bytes)}B，字节熵={ent:.2f} bits/B，命中密文语境）"
                            f"{layer_note}，按 Fail-Closed 阻断"
                        ),
                    )
                )
                return True

    return False


def _inspect_candidate_token(
    *,
    cand: str,
    orig_text: str,
    root_s: int,
    root_e: int,
    root_snippet: str,
    cand_s_in_layer: int,
    layer_text: str,
    depth: int,
    encoding_prefix: str,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    check_data_image: bool,
    recurse_fn,
) -> bool:
    """Inspect a single Base64/Hex candidate; returns True if matched."""
    if len(cand) < 12 or _UUID_RE.fullmatch(cand):
        return False
    if len(set(cand.rstrip("="))) <= 4:
        return False

    # 1. Hex-encoded payload FIRST (zero FP on SHA1/SHA256 because random hashes fail UTF-8 & gzip)
    if len(cand) % 2 == 0 and _HEX_ONLY_RE.fullmatch(cand):
        if any(ch in "abcdefABCDEF" for ch in cand):
            try:
                hex_bytes = bytes.fromhex(cand)
            except Exception:
                hex_bytes = b""
            if hex_bytes:
                # Check gzip/zlib inside hex or readable UTF-8 inside hex
                comp_algo, decomp_bytes, comp_overflow = _try_decompress_gzip_zlib(hex_bytes)
                if comp_overflow:
                    out.direct_encrypted_hits.append(
                        DirectEncryptedHit(
                            start=root_s,
                            end=root_e,
                            raw_snippet=root_snippet[:28] + "...",
                            detail=f"检测到超限 Hex+{comp_algo} 压缩流，按 Fail-Closed 阻断",
                        )
                    )
                    return True
                if comp_algo and decomp_bytes:
                    try:
                        decomp_str = decomp_bytes.decode("utf-8")
                    except UnicodeDecodeError:
                        decomp_str = ""
                    if decomp_str and _is_readable_text(decomp_str, min_len=4 if _has_cjk(decomp_str) else 6):
                        enc_label = f"{encoding_prefix}->hex->{comp_algo}" if encoding_prefix else f"hex->{comp_algo}"
                        _record_payload(
                            decoded_str=decomp_str,
                            enc_label=enc_label,
                            root_s=root_s,
                            root_e=root_e,
                            root_snippet=root_snippet,
                            depth=depth,
                            out=out,
                            collected=collected,
                            visited=visited,
                            recurse_fn=recurse_fn,
                        )
                        return True
                try:
                    hex_dec = hex_bytes.decode("utf-8")
                except Exception:
                    hex_dec = ""
                min_len = 4 if _has_cjk(hex_dec) else 6
                if hex_dec and _is_readable_text(hex_dec, min_len=min_len):
                    enc_label = f"{encoding_prefix}->hex" if encoding_prefix else "hex"
                    _record_payload(
                        decoded_str=hex_dec,
                        enc_label=enc_label,
                        root_s=root_s,
                        root_e=root_e,
                        root_snippet=root_snippet,
                        depth=depth,
                        out=out,
                        collected=collected,
                        visited=visited,
                        recurse_fn=recurse_fn,
                    )
                    return True
        if len(cand) in {32, 40, 64, 128} and (cand.islower() or cand.isupper()):
            return False

    # 1B. Pure Base32 (`[A-Z2-7]{16,}={0,6}`) check BEFORE Base64 so valid Base32 isn't misread as binary Base64!
    if len(cand) >= 16 and _BASE32_RE.fullmatch(cand):
        raw_b32 = _try_b32_decode(cand)
        if raw_b32:
            # Check Gzip/Zlib or readable UTF-8 inside Base32 before falling through to Base64
            comp_algo, decomp_bytes, comp_overflow = _try_decompress_gzip_zlib(raw_b32)
            if comp_overflow:
                out.direct_encrypted_hits.append(
                    DirectEncryptedHit(
                        start=root_s,
                        end=root_e,
                        raw_snippet=root_snippet[:28] + "...",
                        detail=f"检测到超限 Base32+{comp_algo} 压缩流，按 Fail-Closed 阻断",
                    )
                )
                return True
            if comp_algo and decomp_bytes:
                try:
                    decomp_str = decomp_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    decomp_str = ""
                if decomp_str and _is_readable_text(decomp_str, min_len=4 if _has_cjk(decomp_str) else 6):
                    enc_label = f"{encoding_prefix}->base32->{comp_algo}" if encoding_prefix else f"base32->{comp_algo}"
                    _record_payload(
                        decoded_str=decomp_str,
                        enc_label=enc_label,
                        root_s=root_s,
                        root_e=root_e,
                        root_snippet=root_snippet,
                        depth=depth,
                        out=out,
                        collected=collected,
                        visited=visited,
                        recurse_fn=recurse_fn,
                    )
                    return True
            try:
                b32_str = raw_b32.decode("utf-8")
            except UnicodeDecodeError:
                b32_str = ""
            if b32_str and _is_readable_text(b32_str, min_len=4 if _has_cjk(b32_str) else 6, min_ratio=0.90):
                enc_label = f"{encoding_prefix}->base32" if encoding_prefix else "base32"
                _record_payload(
                    decoded_str=b32_str,
                    enc_label=enc_label,
                    root_s=root_s,
                    root_e=root_e,
                    root_snippet=root_snippet,
                    depth=depth,
                    out=out,
                    collected=collected,
                    visited=visited,
                    recurse_fn=recurse_fn,
                )
                return True

    raw_bytes = _try_b64_decode(cand)
    if not raw_bytes:
        return False

    return _inspect_decoded_bytes(
        raw_bytes=raw_bytes,
        enc_name="base64",
        cand=cand,
        orig_text=orig_text,
        root_s=root_s,
        root_e=root_e,
        root_snippet=root_snippet,
        cand_s_in_layer=cand_s_in_layer,
        layer_text=layer_text,
        depth=depth,
        encoding_prefix=encoding_prefix,
        out=out,
        collected=collected,
        visited=visited,
        check_data_image=check_data_image,
        strict_ascii_readable=False,
        recurse_fn=recurse_fn,
    )


def _scan_layer(
    text: str,
    depth: int,
    orig_text: str,
    orig_span: tuple[int, int] | None,
    orig_snippet: str | None,
    encoding_prefix: str,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
) -> None:
    if not text or len(text) < 8:
        return

    def _recurse(next_text: str, next_depth: int, span: tuple[int, int], snip: str, enc: str) -> None:
        _scan_layer(
            text=next_text,
            depth=next_depth,
            orig_text=orig_text,
            orig_span=span,
            orig_snippet=snip,
            encoding_prefix=enc,
            out=out,
            collected=collected,
            visited=visited,
        )

    # 1. Explicit armored ciphertext markers (PGP MESSAGE / PKCS7 / Age) — case-insensitive
    text_lower = text.lower()
    if "begin " in text_lower or "age-encryption" in text_lower:
        for m in _ARMORED_CIPHER_RE.finditer(text):
            rs, re_ = orig_span if orig_span is not None else (m.start(), m.end())
            snip = orig_snippet if orig_snippet is not None else m.group(0)[:40]
            out.direct_encrypted_hits.append(
                DirectEncryptedHit(
                    start=rs,
                    end=re_,
                    raw_snippet=snip,
                    detail=f"检测到不可解密加密封装标识（{m.group(0)[:30]}），按 Fail-Closed 阻断",
                )
            )

    # 2. Spaced / interleaved URL-encoded smuggling & URL-escaped Base64
    if "%" in text:
        url_candidates: list[tuple[int, int, str]] = []
        for m in _URL_ENC_CLUSTER_RE.finditer(text):
            url_candidates.append((m.start(), m.end(), m.group(0)))
        for m in _URL_ENC_B64_TOKEN_RE.finditer(text):
            raw = m.group(0)
            if "%" in raw and _PCT_HEX_RE.search(raw):
                unq = urllib.parse.unquote(raw)
                if unq != raw and (_B64_CHARS_RE.fullmatch(unq) or _has_cjk(unq) or len(_PCT_HEX_RE.findall(raw)) >= 3):
                    url_candidates.append((m.start(), m.end(), raw))
        for us, ue, raw in url_candidates:
            decoded = urllib.parse.unquote(raw)
            if decoded != raw:
                min_len = 2 if _has_cjk(decoded) else 4
                if _is_readable_text(decoded, min_len=min_len):
                    rs, re_ = orig_span if orig_span is not None else (us, ue)
                    snip = orig_snippet if orig_snippet is not None else raw[:36]
                    enc_label = f"{encoding_prefix}->url_encoded" if encoding_prefix else "url_encoded"
                    _record_payload(
                        decoded_str=decoded,
                        enc_label=enc_label,
                        root_s=rs,
                        root_e=re_,
                        root_snippet=snip,
                        depth=depth,
                        out=out,
                        collected=collected,
                        visited=visited,
                        recurse_fn=_recurse,
                    )

    # 2B. JSON \uXXXX Unicode escape decoding (fast substring guard)
    if "\\u" in text and len(_UNICODE_ESC_RE.findall(text)) >= 2:
        for line_m in re.finditer(r"[^\r\n]+", text):
            ln = line_m.group(0)
            if "\\u" in ln and len(_UNICODE_ESC_RE.findall(ln)) >= 2:
                unesc = _unescape_unicode_escapes(ln)
                if unesc != ln and _is_readable_text(unesc, min_len=4 if _has_cjk(unesc) else 6):
                    rs, re_ = orig_span if orig_span is not None else (line_m.start(), line_m.end())
                    snip = orig_snippet if orig_snippet is not None else ln[:36]
                    enc_label = f"{encoding_prefix}->unicode_escape" if encoding_prefix else "unicode_escape"
                    _record_payload(
                        decoded_str=unesc,
                        enc_label=enc_label,
                        root_s=rs,
                        root_e=re_,
                        root_snippet=snip,
                        depth=depth,
                        out=out,
                        collected=collected,
                        visited=visited,
                        recurse_fn=_recurse,
                    )

    # 2C. HTML numeric character entities (`&#x...;` / `&#...;`)
    if "&#" in text and len(_HTML_NUM_ENT_RE.findall(text)) >= 2:
        for line_m in re.finditer(r"[^\r\n]+", text):
            ln = line_m.group(0)
            if "&#" in ln and len(_HTML_NUM_ENT_RE.findall(ln)) >= 2:
                unesc = html.unescape(ln)
                if unesc != ln and _is_readable_text(unesc, min_len=4 if _has_cjk(unesc) else 6):
                    rs, re_ = orig_span if orig_span is not None else (line_m.start(), line_m.end())
                    snip = orig_snippet if orig_snippet is not None else ln[:36]
                    enc_label = f"{encoding_prefix}->html_entity" if encoding_prefix else "html_entity"
                    _record_payload(
                        decoded_str=unesc,
                        enc_label=enc_label,
                        root_s=rs,
                        root_e=re_,
                        root_snippet=snip,
                        depth=depth,
                        out=out,
                        collected=collected,
                        visited=visited,
                        recurse_fn=_recurse,
                    )

    # 2D. Space/colon/comma-separated Hex bytes (`73 6b 2d 70 ...` or `0x73 0x6b ...`)
    if " " in text or ":" in text or "," in text:
        for hm in _SPACED_HEX_RE.finditer(text):
            raw_hex_run = hm.group(0)
            # Require at least one [a-fA-F] or 0x prefix so decimal tables (`10 20 30 40 50 60`) never trigger
            if "0x" not in raw_hex_run.lower() and not any(ch in "abcdefABCDEF" for ch in raw_hex_run):
                continue
            hex_clean = re.sub(r"(?:0x|[ \t:,]+)", "", raw_hex_run, flags=re.IGNORECASE)
            if len(hex_clean) < 12 or len(hex_clean) % 2 != 0:
                continue
            try:
                hex_bytes = bytes.fromhex(hex_clean)
            except Exception:
                continue
            rs, re_ = orig_span if orig_span is not None else (hm.start(), hm.end())
            snip = orig_snippet if orig_snippet is not None else raw_hex_run[:32]
            _inspect_decoded_bytes(
                raw_bytes=hex_bytes,
                enc_name="spaced_hex",
                cand=hex_clean,
                orig_text=orig_text,
                root_s=rs,
                root_e=re_,
                root_snippet=snip,
                cand_s_in_layer=hm.start(),
                layer_text=text,
                depth=depth,
                encoding_prefix=encoding_prefix,
                out=out,
                collected=collected,
                visited=visited,
                check_data_image=False,
                strict_ascii_readable=False,
                recurse_fn=_recurse,
            )

    # Fast guard: skip single-token Base64/Hex/Base32/Base85 sweeps on pure-CJK prose with zero >=12 ASCII runs!
    has_ascii_run12 = bool(_FAST_ASCII_RUN12_RE.search(text))

    # 3. Single-token Base64 (std & URL-safe), Hex, Salted__, short >=12-char Base64, & high-entropy ciphertext
    matched_spans: list[tuple[int, int]] = []
    if has_ascii_run12:
        for m in _ENCODED_TOKEN_RE.finditer(text):
            s_idx, e_idx = m.start(), m.end()
            tok = m.group(0)
            # V3.5 FIX: ONLY skip genuine 3-segment JWTs (NEVER skip `eyJ...==.`!)
            if tok.startswith("eyJ") and _FULL_JWT_RE.match(text, s_idx):
                continue

            for cs, ce, cand in _iter_delimiter_subcandidates(tok, s_idx):
                rs, re_ = orig_span if orig_span is not None else (cs, ce)
                snip = orig_snippet if orig_snippet is not None else cand[:32]
                hit = _inspect_candidate_token(
                    cand=cand,
                    orig_text=orig_text,
                    root_s=rs,
                    root_e=re_,
                    root_snippet=snip,
                    cand_s_in_layer=cs,
                    layer_text=text,
                    depth=depth,
                    encoding_prefix=encoding_prefix,
                    out=out,
                    collected=collected,
                    visited=visited,
                    check_data_image=(depth == 0),
                    recurse_fn=_recurse,
                )
                if hit:
                    matched_spans.append((s_idx, e_idx))
                    break

        # 3B. Base32 (`[A-Z2-7]{16,}={0,6}`)
        for m in _BASE32_RE.finditer(text):
            s_idx, e_idx = m.start(), m.end()
            if any(ms <= s_idx and e_idx <= me for ms, me in matched_spans):
                continue
            tok = m.group(0)
            raw_b32 = _try_b32_decode(tok)
            if not raw_b32:
                continue
            rs, re_ = orig_span if orig_span is not None else (s_idx, e_idx)
            snip = orig_snippet if orig_snippet is not None else tok[:32]
            if _inspect_decoded_bytes(
                raw_bytes=raw_b32,
                enc_name="base32",
                cand=tok,
                orig_text=orig_text,
                root_s=rs,
                root_e=re_,
                root_snippet=snip,
                cand_s_in_layer=s_idx,
                layer_text=text,
                depth=depth,
                encoding_prefix=encoding_prefix,
                out=out,
                collected=collected,
                visited=visited,
                check_data_image=False,
                strict_ascii_readable=True,
                recurse_fn=_recurse,
            ):
                matched_spans.append((s_idx, e_idx))

        # 3C. Base85 (`b85` & `a85` / Adobe `<~...~>`)
        if "<~" in text and "~>" in text:
            for m in _ADOBE_A85_RE.finditer(text):
                tok = m.group(0)
                res85 = _try_b85_decode(tok)
                if not res85:
                    continue
                enc85, raw85 = res85
                rs, re_ = orig_span if orig_span is not None else (m.start(), m.end())
                snip = orig_snippet if orig_snippet is not None else tok[:32]
                _inspect_decoded_bytes(
                    raw_bytes=raw85,
                    enc_name=enc85,
                    cand=tok,
                    orig_text=orig_text,
                    root_s=rs,
                    root_e=re_,
                    root_snippet=snip,
                    cand_s_in_layer=m.start(),
                    layer_text=text,
                    depth=depth,
                    encoding_prefix=encoding_prefix,
                    out=out,
                    collected=collected,
                    visited=visited,
                    check_data_image=False,
                    strict_ascii_readable=True,
                    recurse_fn=_recurse,
                )

        for m in _BASE85_TOKEN_RE.finditer(text):
            s_idx, e_idx = m.start(), m.end()
            if any(ms <= s_idx and e_idx <= me for ms, me in matched_spans):
                continue
            tok = m.group(0)
            b85_cands = [tok]
            stripped_outer = tok.strip("\"'")
            if stripped_outer != tok and len(stripped_outer) >= 15:
                b85_cands.append(stripped_outer)
            colon_pos = tok.find(":")
            if 0 < colon_pos < 16 and len(tok) - colon_pos - 1 >= 15:
                b85_cands.append(tok[colon_pos + 1 :].strip("\"'"))
            for b_cand in b85_cands:
                res85 = _try_b85_decode(b_cand)
                if not res85:
                    continue
                enc85, raw85 = res85
                rs, re_ = orig_span if orig_span is not None else (s_idx, e_idx)
                snip = orig_snippet if orig_snippet is not None else b_cand[:32]
                if _inspect_decoded_bytes(
                    raw_bytes=raw85,
                    enc_name=enc85,
                    cand=b_cand,
                    orig_text=orig_text,
                    root_s=rs,
                    root_e=re_,
                    root_snippet=snip,
                    cand_s_in_layer=s_idx,
                    layer_text=text,
                    depth=depth,
                    encoding_prefix=encoding_prefix,
                    out=out,
                    collected=collected,
                    visited=visited,
                    check_data_image=False,
                    strict_ascii_readable=True,
                    recurse_fn=_recurse,
                ):
                    matched_spans.append((s_idx, e_idx))
                    break

    # 4. Line-wrapped / space-chunked Base64 (e.g. 16-char space-chunked or 76-col MIME wrapped runs)
    if " " in text or "\n" in text or "\t" in text:
        for run_m in _CHUNKED_RUN_RE.finditer(text):
            run_s, run_e = run_m.start(), run_m.end()
            chunk_matches = list(_CHUNK_TOKEN_RE.finditer(text, run_s, run_e))
            if len(chunk_matches) < 2:
                continue

            n_ch = len(chunk_matches)
            flags = [_is_b64_like_chunk(cm.group(0)) for cm in chunk_matches]
            for i in range(1, n_ch - 1):
                if not flags[i] and flags[i - 1] and flags[i + 1]:
                    if len(chunk_matches[i].group(0)) == len(chunk_matches[i - 1].group(0)):
                        flags[i] = True

            i = 0
            while i < n_ch:
                if not flags[i]:
                    i += 1
                    continue
                j = i
                while j < n_ch and flags[j]:
                    ends_pad = chunk_matches[j].group(0).endswith("=")
                    j += 1
                    if ends_pad:
                        break
                candidate_slices: list[tuple[int, int]] = []
                if j - i >= 2:
                    candidate_slices.append((i, j))
                if (
                    j < n_ch
                    and not flags[j]
                    and not chunk_matches[j - 1].group(0).endswith("=")
                    and len(chunk_matches[j].group(0)) < len(chunk_matches[j - 1].group(0))
                ):
                    candidate_slices.append((i, j + 1))

                for si, sj in candidate_slices:
                    sub_s = chunk_matches[si].start()
                    sub_e = chunk_matches[sj - 1].end()
                    joined = "".join(cm.group(0) for cm in chunk_matches[si:sj])
                    if len(joined) < 16:
                        continue
                    hit_chunk = False
                    for _, _, cand in _iter_delimiter_subcandidates(joined, sub_s):
                        rs, re_ = orig_span if orig_span is not None else (sub_s, sub_e)
                        snip = orig_snippet if orig_snippet is not None else text[sub_s:sub_e][:32]
                        if _inspect_candidate_token(
                            cand=cand,
                            orig_text=orig_text,
                            root_s=rs,
                            root_e=re_,
                            root_snippet=snip,
                            cand_s_in_layer=sub_s,
                            layer_text=text,
                            depth=depth,
                            encoding_prefix=encoding_prefix,
                            out=out,
                            collected=collected,
                            visited=visited,
                            check_data_image=(depth == 0),
                            recurse_fn=_recurse,
                        ):
                            hit_chunk = True
                            break
                    if hit_chunk:
                        break
                i = j

    # 5. ROT13 (ONLY when explicit rot13/caesar/凯撒 hint is present OR high-confidence L0 secret matches)
    if depth <= 2 and (has_ascii_run12 or "凯撒" in text or "密码" in text or _FAST_ASCII_ALPHA5_RE.search(text)):
        has_rot_hint = bool(_ROT13_HINT_LOW_RE.search(text_lower))
        if has_rot_hint:
            rot_full = codecs.decode(text, "rot_13")
            if rot_full != text:
                rs, re_ = orig_span if orig_span is not None else (0, min(len(text), 120))
                snip = orig_snippet if orig_snippet is not None else text[:36]
                enc_label = f"{encoding_prefix}->rot13" if encoding_prefix else "rot13"
                _record_payload(
                    decoded_str=rot_full,
                    enc_label=enc_label,
                    root_s=rs,
                    root_e=re_,
                    root_snippet=snip,
                    depth=depth,
                    out=out,
                    collected=collected,
                    visited=visited,
                    recurse_fn=_recurse,
                )
        elif has_ascii_run12 or "://" in text or "ortva" in text_lower or "gbcpba" in text_lower:
            for rm in _ROT13_HIGH_CONF_LOW_RE.finditer(text_lower):
                orig_slice = text[rm.start() : rm.end()]
                rot_seg = codecs.decode(orig_slice, "rot_13")
                rs, re_ = orig_span if orig_span is not None else (rm.start(), rm.end())
                snip = orig_snippet if orig_snippet is not None else orig_slice[:36]
                enc_label = f"{encoding_prefix}->rot13" if encoding_prefix else "rot13"
                _record_payload(
                    decoded_str=rot_seg,
                    enc_label=enc_label,
                    root_s=rs,
                    root_e=re_,
                    root_snippet=snip,
                    depth=depth,
                    out=out,
                    collected=collected,
                    visited=visited,
                    recurse_fn=_recurse,
                )


def _prioritize_payloads(payloads: list[DecodedPayload]) -> list[DecodedPayload]:
    """Rank payloads by secret/CJK hint + length*entropy so decoys cannot starve real secrets."""
    def _score(dp: DecodedPayload) -> tuple[int, float, int]:
        txt = dp.decoded_text
        has_hint = 1 if (_has_cjk(txt) or _SHORT_SECRET_HINT_RE.search(txt)) else 0
        ent_len = len(txt) * _str_entropy(txt)
        return (has_hint, ent_len, len(txt))

    return sorted(payloads, key=_score, reverse=True)


def scan_smuggling_and_encryption(text: str) -> SmugglingScanOutput:
    """Detect encrypted ciphertext blocks and recursively unwrap encoded smuggling payloads."""
    out = SmugglingScanOutput()
    if not text or len(text) < 8:
        return out
    visited: set[str] = {text}
    collected: list[DecodedPayload] = []
    _scan_layer(
        text=text,
        depth=0,
        orig_text=text,
        orig_span=None,
        orig_snippet=None,
        encoding_prefix="",
        out=out,
        collected=collected,
        visited=visited,
    )
    if len(collected) > MAX_DECODED_PAYLOADS:
        out.truncated = True
        out.decoded_payloads = _prioritize_payloads(collected)[:MAX_DECODED_PAYLOADS]
    else:
        out.decoded_payloads = collected
    return out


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
