"""PrismGuard V3.5 Unified Unicode Canonical Normalizer with Exact Span Index Mapping.

Defends L0/L1/OSS/L2/Arbiter against Unicode obfuscation evasions while maintaining
exact normalized-index -> original-string-index mapping so downstream conformal redaction
never drifts or corrupts replacement spans:
- Strips ALL Unicode Cf (Format: zero-width, BiDi, \\u061c, soft hyphen, Unicode Tags U+E0000-U+E007F)
- Strips ALL Unicode Mn (Combining Nonspacing Marks: \\u034e, \\u034f, variation selectors, etc.)
- Strips Hangul invisible fillers (U+115F, U+1160, U+3164, U+FFA0) and Mongolian vowel separator (U+180E)
- Applies per-character unicodedata.normalize("NFKC") (fixes fullwidth ASCII, mathematical bold/italic,
  Kangxi radicals U+2F00-U+2FD5, superscripts, compatibility forms)
- Maps Cyrillic & Greek Latin-homoglyphs (preserving physical unit symbols μ and Ω) and supplemental
  CJK radical confusables to standard characters.
"""

from __future__ import annotations

import re
import unicodedata

# Fast C-level 1-to-1 translation table for fullwidth ASCII alphanumeric & symbol obfuscation
# (Preserves the 7 standard Chinese fullwidth punctuation marks ，：；（）！？ so normal Chinese
# prose hits the 0.1ms zero-copy identity fast path instead of rewriting every comma/period!)
_PRESERVED_CN_FULLWIDTH = frozenset("\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f")
_FULLWIDTH_ASCII_TRANS: dict[int, int] = {
    cp: cp - 0xFEE0 for cp in range(0xFF01, 0xFF5F) if chr(cp) not in _PRESERVED_CN_FULLWIDTH
}
# Fast check: matches anything OTHER than ASCII, CJK, identity CJK punct, and 1-to-1 fullwidth ASCII
_NEEDS_SLOW_NORM_RE = re.compile(
    r"[^\x00-\x7f\u4e00-\u9fff\u3001\u3002\u2014\u2026\u2018-\u201d\u300a-\u3011\u00b7\uff01-\uff5e]"
)
_HAS_FULLWIDTH_OBFUSC_RE = re.compile(r"[\uff02-\uff07\uff0a-\uff0b\uff0d-\uff19\uff1c-\uff5e]")

# C-level fast scan: matches ONLY characters that might be stripped, NFKC-transformed, or homoglyph-mapped.
# Standard ASCII (\x00-\x7f), CJK Unified Ideographs (\u4e00-\u9fff), and standard Chinese punctuation
# (、。—…‘’“”《》「」『』【】·！（）,：；？) are identity under normalize_canonical!
_MAYBE_SPECIAL_RE = re.compile(
    r"[^\x00-\x7f\u4e00-\u9fff\u3001\u3002\u2014\u2026\u2018-\u201d\u300a-\u3011\u00b7\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f]"
)

# Explicit invisible / filler codepoints stripped even across Unicode version differences
_EXPLICIT_STRIP_CHARS: frozenset[str] = frozenset(
    {
        "\u00ad",  # SOFT HYPHEN
        "\u034f",  # COMBINING GRAPHEME JOINER
        "\u061c",  # ARABIC LETTER MARK
        "\u115f",  # HANGUL CHOSEONG FILLER
        "\u1160",  # HANGUL JUNGSEONG FILLER
        "\u180e",  # MONGOLIAN VOWEL SEPARATOR
        "\u3164",  # HANGUL FILLER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\uffa0",  # HALFWIDTH HANGUL FILLER
        *(chr(c) for c in range(0x200B, 0x2010)),
        *(chr(c) for c in range(0x202A, 0x202F)),
        *(chr(c) for c in range(0x2060, 0x2070)),
        *(chr(c) for c in range(0xFE00, 0xFE10)),
    }
)

# Cyrillic, Greek (excluding μ/Ω used in μm and Ω/sq), hyphen lookalikes, and CJK radical confusables
_CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic uppercase -> Latin uppercase
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0421": "C",  # С
    "\u0415": "E",  # Е
    "\u041d": "H",  # Н
    "\u0406": "I",  # І
    "\u0408": "J",  # Ј
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0405": "S",  # Ѕ
    "\u0422": "T",  # Т
    "\u0425": "X",  # Х
    "\u0423": "Y",  # У
    # Cyrillic lowercase -> Latin lowercase
    "\u0430": "a",  # а
    "\u0432": "b",  # в
    "\u0441": "c",  # с
    "\u0501": "d",  # ԁ
    "\u0435": "e",  # е
    "\u04bb": "h",  # һ
    "\u043d": "h",  # н
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u043a": "k",  # к
    "\u04cf": "l",  # ӏ
    "\u043c": "m",  # м
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u051b": "q",  # ԛ
    "\u0455": "s",  # ѕ
    "\u0442": "t",  # т
    "\u0475": "v",  # ѵ
    "\u051d": "w",  # ԝ
    "\u0445": "x",  # х
    "\u0443": "y",  # у
    # Greek uppercase -> Latin uppercase (keep Ω U+03A9 intact for Ω/sq)
    "\u0391": "A",  # Α
    "\u0392": "B",  # Β
    "\u0395": "E",  # Ε
    "\u0396": "Z",  # Ζ
    "\u0397": "H",  # Η
    "\u0399": "I",  # Ι
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u039d": "N",  # Ν
    "\u039f": "O",  # Ο
    "\u03a1": "P",  # Ρ
    "\u03a4": "T",  # Τ
    "\u03a5": "Y",  # Υ
    "\u03a7": "X",  # Χ
    # Greek lowercase -> Latin lowercase (keep μ U+03BC intact for μm)
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    # Hyphen/minus lookalikes (preserve em-dash — U+2014)
    "\u2010": "-",  # HYPHEN
    "\u2011": "-",  # NON-BREAKING HYPHEN
    "\u2212": "-",  # MINUS SIGN
    # CJK Radicals Supplement (U+2E80-U+2EFF) not normalized by NFKC
    "\u2e9f": "母",
    "\u2ea0": "民",
    "\u2eb1": "虎",
    "\u2ec5": "见",
    "\u2ec9": "贝",
    "\u2ecb": "车",
    "\u2ed0": "金",
    "\u2ed1": "长",
    "\u2ed4": "门",
    "\u2ed9": "韦",
    "\u2eda": "页",
    "\u2edb": "风",
    "\u2edc": "飞",
    "\u2edd": "食",
    "\u2ee2": "马",
    "\u2ee5": "鱼",
    "\u2ee6": "鸟",
    "\u2ef0": "龙",
}

_CHAR_NORM_CACHE: dict[str, str] = {}


def _normalize_single_char(ch: str) -> str:
    """Normalize a single Unicode character to its canonical replacement ('' if stripped)."""
    cached = _CHAR_NORM_CACHE.get(ch)
    if cached is not None:
        return cached

    cp = ord(ch)
    # Fast path for printable/standard ASCII and preserved standard Chinese fullwidth punctuation
    if cp < 0x80 or ch in _PRESERVED_CN_FULLWIDTH:
        _CHAR_NORM_CACHE[ch] = ch
        return ch

    # Strip Unicode Tags (U+E0000-U+E007F), Variation Selectors Supplement (U+E0100-U+E01EF),
    # Hangul fillers, BiDi, zero-width, Cf (Format), and Mn (Combining Nonspacing Marks)
    if (
        (0xE0000 <= cp <= 0xE007F)
        or (0xE0100 <= cp <= 0xE01EF)
        or ch in _EXPLICIT_STRIP_CHARS
        or unicodedata.category(ch) in {"Cf", "Mn"}
    ):
        _CHAR_NORM_CACHE[ch] = ""
        return ""

    # Apply direct confusable map BEFORE NFKC for characters that NFKC preserves
    mapped = _CONFUSABLE_MAP.get(ch)
    if mapped is not None:
        _CHAR_NORM_CACHE[ch] = mapped
        return mapped

    # Per-character NFKC (fullwidth ASCII, math bold/italic, Kangxi radicals U+2F00-U+2FD5, etc.)
    nfkc = unicodedata.normalize("NFKC", ch)
    if len(nfkc) == 1:
        out = _CONFUSABLE_MAP.get(nfkc, nfkc)
        if out and (
            out in _EXPLICIT_STRIP_CHARS or unicodedata.category(out) in {"Cf", "Mn"}
        ):
            out = ""
    else:
        buf: list[str] = []
        for sub in nfkc:
            sub_cp = ord(sub)
            if (
                (0xE0000 <= sub_cp <= 0xE007F)
                or sub in _EXPLICIT_STRIP_CHARS
                or unicodedata.category(sub) in {"Cf", "Mn"}
            ):
                continue
            buf.append(_CONFUSABLE_MAP.get(sub, sub))
        out = "".join(buf)

    if len(_CHAR_NORM_CACHE) < 65536:
        _CHAR_NORM_CACHE[ch] = out
    return out


def normalize_canonical_if_changed(text: str) -> tuple[str, list[int] | None]:
    """Fast canonical normalizer that returns `(text, None)` when zero characters changed.

    Uses a C-level regex scan to skip untouched ASCII/CJK runs in ~0.1ms even on 60KB documents.
    When all replacements are strictly 1-to-1 (length-preserving, e.g. homoglyphs or fullwidth ASCII),
    returns `(norm_text, None)` so callers can index directly without allocating a 60K index map!
    """
    if not text or text.isascii():
        return text, None

    # Ultra-fast C-level path for normal Chinese prose containing only ASCII + CJK + fullwidth ASCII
    if _NEEDS_SLOW_NORM_RE.search(text) is None:
        if _HAS_FULLWIDTH_OBFUSC_RE.search(text) is None:
            return text, None
        return text.translate(_FULLWIDTH_ASCII_TRANS), None

    first_m = _MAYBE_SPECIAL_RE.search(text)
    if first_m is None:
        return text, None

    norm_fn = _normalize_single_char
    parts: list[str] = []
    # Track spans of (orig_start, orig_end, replacement) so we only allocate idx_map if 1-to-1 breaks
    edits: list[tuple[int, int, str]] = []
    last = 0
    changed = False
    one_to_one = True

    for m in _MAYBE_SPECIAL_RE.finditer(text, first_m.start()):
        idx = m.start()
        ch = m.group(0)
        rep = norm_fn(ch)
        if rep != ch:
            changed = True
            if len(rep) != 1:
                one_to_one = False
            if idx > last:
                parts.append(text[last:idx])
            if rep:
                parts.append(rep)
            edits.append((idx, idx + 1, rep))
            last = idx + 1

    if not changed:
        return text, None

    if last < len(text):
        parts.append(text[last:])
    norm_text = "".join(parts)

    if one_to_one:
        return norm_text, None

    # Build exact norm-index -> orig-index map using bulk range slices between edits
    idx_map: list[int] = []
    cur = 0
    for es, ee, rep in edits:
        if es > cur:
            idx_map.extend(range(cur, es))
        if rep:
            idx_map.extend([es] * len(rep))
        cur = ee
    if cur < len(text):
        idx_map.extend(range(cur, len(text)))
    return norm_text, idx_map


def normalize_canonical_with_map(text: str) -> tuple[str, list[int]]:
    """Normalize `text` canonically and always return `(normalized_text, norm_to_orig_index_map)`.

    For every index `k` in `normalized_text`, `idx_map[k]` is the exact index in the original
    `text` from which `normalized_text[k]` originated.
    """
    if not text:
        return "", []
    if text.isascii():
        return text, list(range(len(text)))

    norm, idx_map = normalize_canonical_if_changed(text)
    if idx_map is None:
        return norm, list(range(len(norm)))
    return norm, idx_map


def normalize_canonical(text: str) -> str:
    """Return the canonically normalized string without constructing an index map."""
    if not text or text.isascii():
        return text
    if _MAYBE_SPECIAL_RE.search(text) is None:
        return text
    norm_fn = _normalize_single_char
    return _MAYBE_SPECIAL_RE.sub(lambda m: norm_fn(m.group(0)), text)
