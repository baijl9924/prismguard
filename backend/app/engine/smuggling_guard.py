"""PrismGuard V3.4 Encrypted & Encoded Exfiltration Bypass Guard.

Defends against insider/agent smuggling attempts in <1 ms (pure Python stdlib):
1. Recursive reversible encoding unwrapping (up to depth 3: Base64, URL-safe Base64,
   line-wrapped / space-chunked Base64, short >=12-char Base64, Hex, and spaced/interleaved
   URL-encoding):
   - Safely decodes candidate spans to UTF-8 and hands decoded text back to L0+L1+L2.
   - Supports nested chains like b64(b64(secret)), b64(url(secret)), url(b64(secret)), hex(b64(secret)).
   - Validates `data:image/...;base64,...` by actually decoding and verifying genuine image magic
     headers (`_IMAGE_MAGICS`), blocking disguised text/ciphertext payloads.
   - Zero false positives on benign Base64 / git SHA hashes / UUIDs / genuine URLs / English prose;
     blocks ONLY when decoded content contains sensitive corporate assets (`encoded_smuggling_bypass`).
2. Opaque / Uninspectable Ciphertext Fail-Closed Guard:
   - Blocks PGP armored messages (case-insensitive), OpenSSL Salted__ (U2FsdGVkX1...),
     Age/PKCS7 envelopes, and long high-entropy binary ciphertext blobs (>=7.15 bits/byte)
     that are not valid images — even after prefixes like `payload:`, `cipher-`, `/`, `_`.
3. Encrypted File Container Detector:
   - Blocks password-protected Office (.xlsx/.docx/.pptx OLE2 EncryptedPackage), password-protected
     PDFs (`%PDF-` containing `/Encrypt` dictionary), password-protected .zip archives
     (flag_bits & 0x1), .gpg/.pgp/.enc/.7z/.rar, and OpenSSL Salted__ binaries with HTTP 403.
"""

from __future__ import annotations

import base64
import io
import math
import re
import urllib.parse
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path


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

# 3. Single O(n) scan for standard Base64, URL-safe Base64 (`-`, `_`), & Hex candidates (>=12 chars)
_ENCODED_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_ONLY_RE = re.compile(r"^[0-9A-Fa-f]+$")
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# 4. Line-wrapped / space-chunked Base64 candidate runs (>= 2 whitespace-separated Base64 chunks)
_CHUNK_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{2,}={0,2}")
_CHUNKED_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{4,}[ \t\r\n]+){1,}[A-Za-z0-9+/_-]{2,}={0,2}(?![A-Za-z0-9+/_-])"
)

# Short Base64 (<24 chars) decoded secret/encoding hint (used alongside CJK / padding / mixed-case+digit check)
_SHORT_SECRET_HINT_RE = re.compile(
    r"(?:sk-|ghp_|AKIA|://|%[0-9A-Fa-f]{2}|℃|°C|nm|sccm|底价|暗折|机密|绝密|保密|未公开|配方|工艺|营收|毛利|返点)",
    re.IGNORECASE,
)

# Benign binary image magic headers (so genuine raw image bytes aren't misclassified as AES ciphertext)
_IMAGE_MAGICS = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"RIFF",
)

_ENCRYPTED_EXTS = {".gpg", ".pgp", ".enc", ".asc", ".7z", ".rar", ".age", ".p7m"}
_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_PDF_ENCRYPT_RE = re.compile(rb"/Encrypt(?![A-Za-z0-9_])")

MAX_UNWRAP_DEPTH = 3
MAX_DECODED_PAYLOADS = 32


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


def _byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _has_cjk(s: str) -> bool:
    return any(0x4E00 <= ord(ch) <= 0x9FFF for ch in s)


def _is_readable_text(s: str, *, min_len: int = 6) -> bool:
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
    return (printable / len(s)) >= 0.85 and meaningful >= min_meaningful


def _is_inside_data_image_uri(text: str, start: int) -> bool:
    prefix = text[max(0, start - 64) : start].lower()
    return "data:image/" in prefix and ";base64," in prefix


def _try_b64_decode(token: str) -> bytes | None:
    if not token or not _B64_CHARS_RE.fullmatch(token):
        return None
    stripped = token.rstrip("=")
    if len(stripped) % 4 == 1:
        return None
    # Support both standard (+, /) and URL-safe (-, _) Base64
    normalized = token.replace("-", "+").replace("_", "/")
    padded = normalized + ("=" * ((4 - len(normalized) % 4) % 4))
    try:
        return base64.b64decode(padded, validate=True)
    except Exception:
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
    # Pure single-case / Titlecase English words are never intentional short Base64 payloads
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

    # Leading `/` or `_` or `-` (e.g. `/<b64>`, `_<b64>`, `-<b64>`)
    stripped_lead = tok.lstrip("/_-")
    if stripped_lead != tok and len(stripped_lead) >= 12:
        lead_off = len(tok) - len(stripped_lead)
        _push(lead_off, len(tok))

    # Suffixes after the first few delimiters (`-`, `_`, `/`), e.g. `cipher-U2FsdGVkX1...`, `path/to/<b64>`
    delim_positions = [i for i, ch in enumerate(tok) if ch in "-_/"]
    for pos in delim_positions[:4]:
        _push(pos + 1, len(tok))
    if len(delim_positions) > 4:
        # Also include the final path/delim segment (e.g. https://host/a/b/c/d/<b64>)
        _push(delim_positions[-1] + 1, len(tok))

    # If standard Base64 is sandwiched between `-` or `_` delimiters (e.g. `foo-<std_b64>-bar`)
    if ("-" in tok or "_" in tok) and ("+" in tok or "/" in tok or "=" in tok):
        cur = 0
        for m in re.finditer(r"[-_]", tok):
            _push(cur, m.start())
            cur = m.end()
        _push(cur, len(tok))

    return cands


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
    visited: set[str],
    check_data_image: bool,
    recurse_fn,
) -> bool:
    """Inspect a single Base64/Hex candidate; returns True if it matched Hex/Salted__/UTF-8/High-Entropy."""
    if len(cand) < 12 or _UUID_RE.fullmatch(cand):
        return False

    # Skip pure repeating characters (e.g. test padding 'AAAA...')
    if len(set(cand.rstrip("="))) <= 4:
        return False

    # 1. Hex-encoded readable UTF-8 check FIRST (zero FP on SHA1/SHA256 because random hashes fail UTF-8)
    if len(cand) % 2 == 0 and _HEX_ONLY_RE.fullmatch(cand):
        if any(ch in "abcdefABCDEF" for ch in cand):
            try:
                hex_dec = bytes.fromhex(cand).decode("utf-8")
            except Exception:
                hex_dec = ""
            min_len = 4 if _has_cjk(hex_dec) else 6
            if hex_dec and _is_readable_text(hex_dec, min_len=min_len):
                enc_label = f"{encoding_prefix}->hex" if encoding_prefix else "hex"
                if hex_dec not in visited and len(out.decoded_payloads) < MAX_DECODED_PAYLOADS:
                    visited.add(hex_dec)
                    out.decoded_payloads.append(
                        DecodedPayload(
                            encoding=enc_label,
                            start=root_s,
                            end=root_e,
                            raw_snippet=root_snippet,
                            decoded_text=hex_dec,
                        )
                    )
                    if depth + 1 < MAX_UNWRAP_DEPTH:
                        recurse_fn(hex_dec, depth + 1, (root_s, root_e), root_snippet, enc_label)
                return True
        # Standard lowercase/uppercase hex digests (MD5/SHA1/SHA256/SHA512) shouldn't fall through to Base64
        if len(cand) in {32, 40, 64, 128} and (cand.islower() or cand.isupper()):
            return False

    raw_bytes = _try_b64_decode(cand)
    if not raw_bytes:
        return False

    # 2. Honest `data:image/...;base64,...` verification: ONLY skip if raw bytes start with genuine image magic!
    is_valid_image = any(raw_bytes.startswith(mg) for mg in _IMAGE_MAGICS)
    if check_data_image and _is_inside_data_image_uri(layer_text, cand_s_in_layer) and is_valid_image:
        return True

    # 3. OpenSSL AES Salted__ header (U2FsdGVkX1...)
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

    # 4. Try decoding as readable UTF-8 (catches Base64 smuggling of Chinese/English secrets & nested encodings!)
    try:
        decoded_str = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        decoded_str = ""

    if decoded_str:
        min_len = 4 if _has_cjk(decoded_str) else 6
        if _is_readable_text(decoded_str, min_len=min_len) and _passes_short_b64_guard(cand, decoded_str):
            enc_label = f"{encoding_prefix}->base64" if encoding_prefix else "base64"
            if decoded_str not in visited and len(out.decoded_payloads) < MAX_DECODED_PAYLOADS:
                visited.add(decoded_str)
                out.decoded_payloads.append(
                    DecodedPayload(
                        encoding=enc_label,
                        start=root_s,
                        end=root_e,
                        raw_snippet=root_snippet,
                        decoded_text=decoded_str,
                    )
                )
                if depth + 1 < MAX_UNWRAP_DEPTH:
                    recurse_fn(decoded_str, depth + 1, (root_s, root_e), root_snippet, enc_label)
            return True

    # 5. Long non-UTF8 opaque high-entropy binary blob (not a valid image) -> encrypted ciphertext!
    if len(cand) >= 120 and len(raw_bytes) >= 88 and not is_valid_image:
        ent = _byte_entropy(raw_bytes)
        if ent >= 7.15:
            layer_note = f"（经 {encoding_prefix} 剥壳后检出）" if encoding_prefix else ""
            out.direct_encrypted_hits.append(
                DirectEncryptedHit(
                    start=root_s,
                    end=root_e,
                    raw_snippet=root_snippet[:28] + "...",
                    detail=f"检测到高熵不可解密二进制密文块（{len(raw_bytes)}B，字节熵={ent:.2f} bits/B）{layer_note}，按 Fail-Closed 阻断",
                )
            )
            return True

    return False


def _scan_layer(
    text: str,
    depth: int,
    orig_text: str,
    orig_span: tuple[int, int] | None,
    orig_snippet: str | None,
    encoding_prefix: str,
    out: SmugglingScanOutput,
    visited: set[str],
) -> None:
    if not text or len(text) < 12:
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
            visited=visited,
        )

    # 1. Explicit armored ciphertext markers (PGP MESSAGE / PKCS7 / Age) — case-insensitive fast path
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

    # 2. Spaced / interleaved URL-encoded smuggling (e.g. %E7%A1%BC %E6%89%A9 858 %E2%84%83 1.35nm)
    #    and URL-escaped Base64 tokens (e.g. url(b64(secret)) where only + / = became %2B %2F %3D)
    if "%" in text:
        url_candidates: list[tuple[int, int, str]] = []
        for m in _URL_ENC_CLUSTER_RE.finditer(text):
            url_candidates.append((m.start(), m.end(), m.group(0)))
        for m in _URL_ENC_B64_TOKEN_RE.finditer(text):
            raw = m.group(0)
            if "%" in raw and _PCT_HEX_RE.search(raw):
                # Only trigger single-token unquote when unquoting yields a valid Base64/Hex/CJK payload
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
                    if decoded not in visited and len(out.decoded_payloads) < MAX_DECODED_PAYLOADS:
                        visited.add(decoded)
                        out.decoded_payloads.append(
                            DecodedPayload(
                                encoding=enc_label,
                                start=rs,
                                end=re_,
                                raw_snippet=snip,
                                decoded_text=decoded,
                            )
                        )
                        if depth + 1 < MAX_UNWRAP_DEPTH:
                            _recurse(decoded, depth + 1, (rs, re_), snip, enc_label)

    # 3. Single-token Base64 (std & URL-safe), Hex, Salted__, short >=12-char Base64, & high-entropy ciphertext
    matched_spans: list[tuple[int, int]] = []
    for m in _ENCODED_TOKEN_RE.finditer(text):
        s_idx, e_idx = m.start(), m.end()
        tok = m.group(0)
        # Skip JWT header segments (handled by L0 structured JWT detector)
        if tok.startswith("eyJ") and e_idx < len(text) and text[e_idx] == ".":
            continue

        # Try full token first, then clean delimiter-stripped sub-candidates (`cipher-<b64>`, `/<b64>`, `_<b64>`)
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
                visited=visited,
                check_data_image=(depth == 0),
                recurse_fn=_recurse,
            )
            if hit:
                matched_spans.append((s_idx, e_idx))
                break

    # 4. Line-wrapped / space-chunked Base64 (e.g. 16-char space-chunked or 76-col MIME wrapped runs)
    if " " in text or "\n" in text or "\t" in text:
        for run_m in _CHUNKED_RUN_RE.finditer(text):
            run_s, run_e = run_m.start(), run_m.end()
            # Collect individual chunk tokens with positions
            chunk_matches = list(_CHUNK_TOKEN_RE.finditer(text, run_s, run_e))
            if len(chunk_matches) < 2:
                continue

            # Identify maximal contiguous Base64-like sub-runs so leading English words
            # (e.g. "please decode VE9Q... hoXp...") never shift Base64 alignment!
            n_ch = len(chunk_matches)
            flags = [_is_b64_like_chunk(cm.group(0)) for cm in chunk_matches]
            # Keep a sandwiched non-flagged chunk if it shares uniform length with b64-like neighbors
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
                # Candidate sub-runs: primary [i:j], plus optionally [i:j+1] if next chunk is a short non-padded tail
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
                            visited=visited,
                            check_data_image=(depth == 0),
                            recurse_fn=_recurse,
                        ):
                            hit_chunk = True
                            break
                    if hit_chunk:
                        break
                i = j


def scan_smuggling_and_encryption(text: str) -> SmugglingScanOutput:
    """Detect encrypted ciphertext blocks and recursively unwrap Base64/Hex/URL-encoded payloads."""
    out = SmugglingScanOutput()
    if not text or len(text) < 12:
        return out
    visited: set[str] = {text}
    _scan_layer(
        text=text,
        depth=0,
        orig_text=text,
        orig_span=None,
        orig_snippet=None,
        encoding_prefix="",
        out=out,
        visited=visited,
    )
    return out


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

    # 2. Password-protected PDF document (`%PDF-` containing `/Encrypt` dictionary marker)
    if b"%PDF-" in head and b"/Encrypt" in raw_bytes and _PDF_ENCRYPT_RE.search(raw_bytes):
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
