"""Constants, compiled regexes, result dataclasses, and entropy/readability helpers."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field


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
#    V4.0: Also supports 2-3 char spaced Base64 (`c2 sg LW xp ...`) and comma/quote-joined Base64 arrays!
_CHUNK_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{2,}={0,2}")
_CHUNKED_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{4,}[ \t\r\n]+){1,}[A-Za-z0-9+/_-]{2,}={0,2}(?![A-Za-z0-9+/_-])"
)
_SHORT_CHUNKED_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{2,4}[ \t]+){3,}[A-Za-z0-9+/_-]{1,4}={0,2}(?![A-Za-z0-9+/_-])"
)
_ARRAY_B64_RUN_RE = re.compile(
    r"(?:[\[\(\s\"']|^)([\"']?[A-Za-z0-9+/_-]{2,}={0,2}[\"']?(?:\s*,\s*[\"']?[A-Za-z0-9+/_-]{2,}={0,2}[\"']?){1,})(?=[\]\)\s\"']|$)"
)

# 6. Additional V3.5/V4.0 lightweight decoders: Base32, Base85, Spaced Hex, \xNN Hex, JSON \uXXXX, HTML &#...;, ROT13
_FAST_ASCII_RUN12_RE = re.compile(r"[!-~]{12,}", re.ASCII)
_BASE32_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z2-7]{16,}={0,6}(?![A-Za-z0-9])", re.ASCII)
_ADOBE_A85_RE = re.compile(r"<~[!-u\s]{12,}~>", re.ASCII)
_BASE85_TOKEN_RE = re.compile(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~'\[\]\\/.,:]{15,}", re.ASCII)
_SPACED_HEX_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:(?:0x)?[0-9A-Fa-f]{2}(?:[ \t:,]+(?:0x)?[0-9A-Fa-f]{2}){5,})(?![0-9A-Za-z])",
    re.ASCII,
)
_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNICODE_ESC_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
_HTML_NUM_ENT_RE = re.compile(r"&#(?:x[0-9a-fA-F]{1,6}|[0-9]{1,7});")
_ROT13_HINT_LOW_RE = re.compile(r"(?:rot13|rot-13|rot_13|caesar|凯撒|移位密码|位移密码)")
_ROT13_HIGH_CONF_LOW_RE = re.compile(
    r"(?:"
    r"fx-(?:cebw-|nag-|yvir-|be-i1-|fipnppg-|nqzva-)?[a-z0-9_\-]{12,}|"
    r"fx_yvir_[a-z0-9]{12,}|"
    r"nxvn[0-9a-z]{16}|"
    r"tuc_[a-z0-9]{24,}|"
    r"(?:-{3,5}\s*)?ortva\s+(?:efn\s+|rp\s+|qfn\s+|bcraffu\s+|ctc\s+|rapelcgrq\s+)?cevingr\s+xrl(?:\s*-{3,5})?|"
    r"cbfgtref(?:dy)?://|zlfdy://|zbatbqo(?:\+fei)?://|"
    r"gbcpba\s*5|"
    r"rlw[a-z0-9_\-]{10,}\.rlw[a-z0-9_\-]{10,}\.[a-z0-9_\-]{10,}"
    r")",
    re.ASCII,
)
_FAST_ASCII_ALPHA5_RE = re.compile(r"[A-Za-z]{5,}", re.ASCII)

# Short Base64 (<24 chars) decoded secret/encoding hint
_SHORT_SECRET_HINT_RE = re.compile(
    r"(?:sk-|ghp_|AKIA|SG\.|://|%[0-9A-Fa-f]{2}|℃|°C|nm|sccm|底价|暗折|机密|绝密|保密|未公开|配方|工艺|营收|毛利|返点|secret|password|token|private\s+key)",
    re.IGNORECASE,
)

# Short high-entropy ciphertext context cues (V4.0 FIX: strict \b word boundaries on English tokens
# and full `encrypt*` instead of bare `enc` so `reference`/`efficiency`/`electron`/`spectrum` NEVER misfire!)
_CIPHER_CTX_RE = re.compile(
    r"(?:\b(?:encrypt(?:ed|ion|ing)?|cipher(?:text)?|aes(?:[-_]?(?:128|192|256|gcm|cbc|ctr))?|"
    r"gcm|chacha20?|cbc|ctr|secret|ciphertext|sealedbox|nacl|fernet|kms)\b|"
    r"密文|加密|暗文|密钥块)",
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

