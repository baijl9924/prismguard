"""Text normalization, Markdown/CJK canonicalization, span mapping, and paragraph/block segmentation."""

from __future__ import annotations

import re

from app.engine.normalizer import normalize_canonical_if_changed

_MD_EMPH_CHARS = frozenset("*_~`")
_DOT_SEP_CHARS = frozenset(".·•")
_SPACE_CHARS = frozenset(" \t\u3000")
_CJK_SEP_NEXT_RE = re.compile(r"[ \t\u3000.·•]+[\u4e00-\u9fff]")
_DOTTED_ASCII_FAST_RE = re.compile(r"\.[A-Za-z0-9_-]\.[A-Za-z0-9_-]\.")
_NEEDS_MD_CJK_STRIP_RE = re.compile(
    r"[*_~`]|(?<=[\u4e00-\u9fff])[ \t\u3000.·•]+(?=[\u4e00-\u9fff])|[A-Za-z0-9_-]\.[A-Za-z0-9_-]\.[A-Za-z0-9_-]\.[A-Za-z0-9_-]"
)
_DOTTED_ASCII_RUN_RE = re.compile(r"(?<![A-Za-z0-9_])(?:[A-Za-z0-9_-]\.){3,}[A-Za-z0-9_-](?![A-Za-z0-9_])")
# V4.0 Wave 2: Collapse spaces between adjacent Markdown code/emphasis fragments wrapping ASCII token parts
# (e.g. `` `sk-svcacct-` `9x8y7z...` `` -> `sk-svcacct-9x8y7z...` with exact original span map!)
_ADJ_MD_ASCII_GAP_RE = re.compile(
    r"(?<=[A-Za-z0-9_\-+/=.:@])[ \t]*(?:`|\*\*|__)[ \t]+(?:`|\*\*|__)[ \t]*(?=[A-Za-z0-9_\-+/=.:@])"
)
_PARA_RE = re.compile(r"[^\n]+")
_STRUCT_KV_RE = re.compile(r"^\s*[\"']?[A-Za-z0-9_\u4e00-\u9fff\-/\s]{1,36}[\"']?\s*[:=：]")
_STRUCT_BULLET_RE = re.compile(r"^\s*(?:[-*•·+]|\d+[.)、])\s+")


def _is_ascii_word(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("0" <= ch <= "9")


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return 0x4E00 <= cp <= 0x9FFF


def _safe_lower_1to1(s: str) -> str:
    low = s.lower()
    if len(low) == len(s):
        return low
    return "".join((ch.lower()[0] if ch.lower() else ch) for ch in s)


def _strip_zw_with_map(text: str) -> tuple[str, list[int] | None]:
    """Unified V3.5 canonical normalizer wrapper (preserves legacy import contract for scaler.py)."""
    return normalize_canonical_if_changed(text)


def _needs_md_cjk_strip(scan_text: str) -> bool:
    if "*" in scan_text or "_" in scan_text or "~" in scan_text or "`" in scan_text:
        return True
    if "." in scan_text and _DOTTED_ASCII_FAST_RE.search(scan_text):
        return True
    for m in _CJK_SEP_NEXT_RE.finditer(scan_text):
        pos = m.start()
        if pos > 0 and _is_cjk(scan_text[pos - 1]):
            return True
    return False


def _build_md_cjk_canon_with_map(
    scan_text: str,
    base_idx_map: list[int] | None,
) -> tuple[str, list[int] | None]:
    """Secondary canonical pass: strip Markdown emphasis (`*`, `_`, `~`, `` ` ``), intra-CJK spaces/dots,
    and dotted single-char obfuscated runs (`s.k.-.l.i.v.e.-...`) with exact index mapping."""
    if not _needs_md_cjk_strip(scan_text):
        return scan_text, base_idx_map

    # Identify exact dot positions belonging to single-char dotted ASCII runs (`s.k.-.l.i.v.e`)
    strip_dot_positions: set[int] = set()
    if "." in scan_text:
        for dm in _DOTTED_ASCII_RUN_RE.finditer(scan_text):
            for p in range(dm.start() + 1, dm.end(), 2):
                if scan_text[p] == ".":
                    strip_dot_positions.add(p)

    # V4.0 Wave 2: Identify spaces between adjacent Markdown-wrapped ASCII fragments (`` `sk-svcacct-` `9x8y7z...` ``)
    strip_md_gap_spaces: set[int] = set()
    if "`" in scan_text or "**" in scan_text or "__" in scan_text:
        for gm in _ADJ_MD_ASCII_GAP_RE.finditer(scan_text):
            for p in range(gm.start(), gm.end()):
                if scan_text[p] in (" ", "\t"):
                    strip_md_gap_spaces.add(p)

    n = len(scan_text)
    chars: list[str] = []
    idx_map: list[int] = []
    changed = False
    last_kept_is_cjk = False

    for i, ch in enumerate(scan_text):
        if ch in _MD_EMPH_CHARS:
            changed = True
            continue
        if i in strip_dot_positions or i in strip_md_gap_spaces:
            changed = True
            continue
        if (ch in _SPACE_CHARS or ch in _DOT_SEP_CHARS) and last_kept_is_cjk:
            j = i + 1
            while j < n and (
                scan_text[j] in _SPACE_CHARS
                or scan_text[j] in _MD_EMPH_CHARS
                or scan_text[j] in _DOT_SEP_CHARS
            ):
                j += 1
            if j < n and _is_cjk(scan_text[j]):
                changed = True
                continue
        chars.append(ch)
        orig_i = base_idx_map[i] if base_idx_map is not None else i
        idx_map.append(orig_i)
        last_kept_is_cjk = _is_cjk(ch)

    if not changed:
        return scan_text, base_idx_map
    return "".join(chars), idx_map


def _map_span(s: int, e: int, idx_map: list[int] | None, orig_len: int) -> tuple[int, int]:
    if idx_map is None or not idx_map:
        return s, e
    orig_s = idx_map[s] if s < len(idx_map) else orig_len
    orig_e = (idx_map[e - 1] + 1) if (e > 0 and e - 1 < len(idx_map)) else orig_s
    return orig_s, orig_e


def _is_structured_block_line(line: str) -> bool:
    """Detect YAML/JSON/Markdown-table/bulleted/short-spec lines that must be aggregated across single newlines."""
    st = line.strip()
    if not st:
        return False
    if "|" in st:
        return True
    if st.startswith(("{", "}", "[", "]")) or st.endswith(("{", "}", "[", "]", ":")):
        return True
    if _STRUCT_BULLET_RE.match(st):
        return True
    if _STRUCT_KV_RE.match(st) and len(st) <= 96:
        return True
    # Indented YAML/JSON/list continuation or short key/value line without full prose sentence structure
    if (line.startswith(("  ", "\t")) or len(st) <= 36) and not (len(st) >= 24 and st.endswith(("。", "？", "！", "?", "!"))):
        return True
    return False


def _iter_eval_blocks(scan_text: str) -> list[tuple[int, int, str]]:
    """Yield per-paragraph spans while aggregating consecutive structured lines (YAML/JSON/tables/bullets)
    into sliding blocks of up to 6 lines so multi-line process recipes NEVER bypass L1 while unrelated
    single-newline prose paragraphs stay strictly isolated!"""
    if "\n" not in scan_text:
        st = scan_text.strip()
        return [(0, len(scan_text), scan_text)] if st else []

    raw_lines: list[tuple[int, int, str, bool]] = []
    pos = 0
    for seg in scan_text.splitlines(keepends=True):
        nl_stripped = seg.rstrip("\r\n")
        s_off = pos
        e_off = pos + len(nl_stripped)
        pos += len(seg)
        if not nl_stripped.strip():
            raw_lines.append((s_off, e_off, "", False))
        else:
            raw_lines.append((s_off, e_off, nl_stripped, _is_structured_block_line(nl_stripped)))

    blocks: list[tuple[int, int, str]] = []
    n = len(raw_lines)
    i = 0
    while i < n:
        s_off, e_off, ln, is_struct = raw_lines[i]
        if not ln:
            i += 1
            continue
        if not is_struct:
            # Check if immediately followed by structured lines (e.g. short intro line "工艺配方如下：" + YAML/bullets)
            if (
                len(ln.strip()) <= 48
                and (ln.strip().endswith(("：", ":")) or (i + 1 < n and raw_lines[i + 1][3]))
                and i + 1 < n
                and raw_lines[i + 1][3]
            ):
                is_struct = True
            else:
                blocks.append((s_off, e_off, ln))
                i += 1
                continue

        # Collect contiguous run of structured lines (terminated by blank line or non-structured full prose)
        j = i + 1
        while j < n and raw_lines[j][2] and raw_lines[j][3]:
            j += 1
        run = raw_lines[i:j]
        if len(run) <= 6:
            bs = run[0][0]
            be = run[-1][1]
            blocks.append((bs, be, scan_text[bs:be]))
        else:
            # Sliding 6-line windows (stride 3) cover arbitrarily long structured YAML/JSON/table blocks
            for k in range(0, len(run), 3):
                sub_run = run[k : k + 6]
                if not sub_run:
                    break
                bs = sub_run[0][0]
                be = sub_run[-1][1]
                blocks.append((bs, be, scan_text[bs:be]))
                if k + 6 >= len(run):
                    break
        i = j

    return blocks
