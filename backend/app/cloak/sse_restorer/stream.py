"""Stateful SSE sliding-window StreamRestorer with zero-residual integrity verification."""

from __future__ import annotations

import re
from typing import Any

from app.cloak.sse_restorer.numeric import _NumericRestorationMixin
from app.cloak.sse_restorer.patterns import (
    FORMULA_TAIL_RE,
    MATH_OP_RE,
    NUM_TAIL_RE,
    PROG_FENCE_LANGS,
    UNIT_PREFIXES,
    URL_END_CHARS,
    URL_PREFIXES,
    _INLINE_PROG_ASSIGN_RE,
    _MAX_FENCE_LINE_HOLD,
    _MAX_FENCE_LINES,
    _MAX_INLINE_CODE_HOLD,
    _MAX_URL_HOLD,
    _derive_alias_abbreviations,
    _is_chinese_prose_line,
)
from app.cloak.sse_restorer.surface import _SurfaceRestorationMixin
from app.cloak.vault import SessionVault
from app.schemas import RestoreTrace


class StreamRestorer(_SurfaceRestorationMixin, _NumericRestorationMixin):
    def __init__(self, vault: SessionVault) -> None:
        self.vault = vault
        self._buf = ""
        self._in_fenced_code = False
        self._fence_lang_pending = False
        self._fence_is_prog_lang = False
        self._fence_lines_seen = 0
        self._fence_blank_run = 0
        self._in_inline_code = False
        self._in_url = False
        self._url_buf = ""

        # Live discovered derived surface anchors: list of (scaled_val, real_val, decimals, family)
        self._derived_surface_anchors: list[tuple[float, float, int, str]] = []
        # Rolling emitted-text tail (64 chars) so cross-chunk external-benchmark cues stay visible
        self._recent_context: str = ""

        self._abbrev_aliases: dict[str, str] = _derive_alias_abbreviations(
            vault.alias_to_entity, vault.entity_to_alias
        )
        self._alias_lookup: dict[str, str] = {
            **self._abbrev_aliases,
            **vault.alias_to_entity,
        }
        self._aliases: list[str] = sorted(
            self._alias_lookup.keys(), key=len, reverse=True
        )
        self._alias_prefixes: set[str] = set()
        self._max_alias_len = 0
        for alias in self._aliases:
            self._max_alias_len = max(self._max_alias_len, len(alias))
            for i in range(1, len(alias)):
                self._alias_prefixes.add(alias[:i])

        if self._aliases:
            self._alias_re: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(a) for a in self._aliases)
            )
        else:
            self._alias_re = None

        # V3.1 PAPILLON symbolic slots (e.g. [[FIN_1]], [[FIN_DIFF]], [[FIN_DIFF_WAN]])
        self._sym_keys: list[str] = sorted(
            vault.symbolic_slots.keys(), key=len, reverse=True
        )
        self._sym_prefixes: set[str] = set()
        self._max_sym_len = 0
        for sk in self._sym_keys:
            self._max_sym_len = max(self._max_sym_len, len(sk))
            for i in range(1, len(sk)):
                self._sym_prefixes.add(sk[:i])
        if self._sym_keys:
            self._sym_re: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(sk) for sk in self._sym_keys)
            )
        else:
            self._sym_re = None


    def _holdback_length(self, text: str) -> int:
        if not text:
            return 0
        hold = 0

        # 1. Partial pseudonym prefix (NEVER chop a complete alias whose tail overlaps a prefix)
        if self._max_alias_len > 1:
            complete_end = max((len(a) for a in self._aliases if text.endswith(a)), default=0)
            max_check = min(len(text), self._max_alias_len - 1)
            for L in range(max_check, 0, -1):
                if text[-L:] in self._alias_prefixes:
                    if complete_end > L:
                        if text[-complete_end:] in self._alias_prefixes:
                            hold = max(hold, complete_end)
                        break
                    hold = max(hold, L)
                    break

        # 1.5. Partial PAPILLON symbolic slot prefix (e.g. "[[FIN_D")
        if self._max_sym_len > 1:
            max_check = min(len(text), self._max_sym_len - 1)
            for L in range(max_check, 0, -1):
                if text[-L:] in self._sym_prefixes:
                    hold = max(hold, L)
                    break

        # 2. Partial number or number + unit prefix (always hold whole number atomically)
        if self.vault.active_families:
            m = NUM_TAIL_RE.search(text)
            if m:
                tail = m.group("tail")
                suffix = m.group("suffix")
                if suffix == "" or suffix in UNIT_PREFIXES:
                    hold = max(hold, len(tail))

            # 3. Hold active incomplete arithmetic formula clause (e.g., "256 − 204.80 = 51.")
            fm = FORMULA_TAIL_RE.search(text)
            if fm:
                ftail = fm.group("ftail")
                if MATH_OP_RE.search(ftail) and re.search(r"\d", ftail):
                    if len(ftail) >= 160 and len(text) > len(ftail):
                        safe_cut = re.search(r"[）) \t]", ftail)
                        if safe_cut:
                            hold = max(hold, len(ftail) - safe_cut.end())
                        else:
                            hold = max(hold, len(ftail))
                    else:
                        hold = max(hold, len(ftail))

        # 4. Partial URL prefix
        for pref in URL_PREFIXES:
            if text.endswith(pref):
                hold = max(hold, len(pref))

        # 5. Partial backtick fence
        if text.endswith("``"):
            hold = max(hold, 2)
        elif text.endswith("`"):
            hold = max(hold, 1)

        return hold

    def _code_holdback_length(self, text: str, *, allow_numeric: bool) -> int:
        """Holdback tail inside fenced/long code blocks so split aliases, symbolic slots,
        unit-bearing scaled numbers, or closing fences never tear across chunks."""
        if not text:
            return 0
        hold = 0
        if self._max_alias_len > 1:
            complete_end = max((len(a) for a in self._aliases if text.endswith(a)), default=0)
            max_check = min(len(text), self._max_alias_len - 1)
            for L in range(max_check, 0, -1):
                if text[-L:] in self._alias_prefixes:
                    if complete_end > L:
                        if text[-complete_end:] in self._alias_prefixes:
                            hold = max(hold, complete_end)
                        break
                    hold = max(hold, L)
                    break
        if self._max_sym_len > 1:
            max_check = min(len(text), self._max_sym_len - 1)
            for L in range(max_check, 0, -1):
                if text[-L:] in self._sym_prefixes:
                    hold = max(hold, L)
                    break
        if allow_numeric and self.vault.active_families:
            m = NUM_TAIL_RE.search(text)
            if m:
                tail = m.group("tail")
                suffix = m.group("suffix")
                if suffix == "" or suffix in UNIT_PREFIXES:
                    hold = max(hold, len(tail))
        if text.endswith("``"):
            hold = max(hold, 2)
        elif text.endswith("`"):
            hold = max(hold, 1)
        return hold


    def _reset_fence_state(self) -> None:
        self._in_fenced_code = False
        self._fence_lang_pending = False
        self._fence_is_prog_lang = False
        self._fence_lines_seen = 0
        self._fence_blank_run = 0

    def _process_stateful(self, final: bool = False) -> tuple[str, list[RestoreTrace]]:
        out: list[str] = []
        traces: list[RestoreTrace] = []
        i = 0
        s = self._buf
        n = len(s)
        plain_start = 0

        def _flush_plain(end_idx: int) -> None:
            nonlocal plain_start
            if end_idx > plain_start:
                seg = s[plain_start:end_idx]
                restored, tr = self._restore_plain_segment(seg)
                out.append(restored)
                traces.extend(tr)
            plain_start = end_idx

        while i < n:
            if self._in_fenced_code:
                if self._fence_lang_pending:
                    nl = s.find("\n", i)
                    close_f = s.find("```", i)
                    if close_f != -1 and (nl == -1 or close_f < nl):
                        lang_body = s[i:close_f]
                        restored, tr = self._restore_code_segment(lang_body, allow_numeric=True)
                        out.append(restored)
                        out.append("```")
                        traces.extend(tr)
                        self._reset_fence_state()
                        i = close_f + 3
                        plain_start = i
                        continue
                    if nl == -1:
                        if not final and (n - i) < 32:
                            self._buf = s[i:]
                            return "".join(out), traces
                        self._fence_lang_pending = False
                        self._fence_is_prog_lang = False
                    else:
                        lang_line = s[i:nl].strip().lower()
                        lang_tok = lang_line.split()[0] if lang_line else ""
                        self._fence_is_prog_lang = lang_tok in PROG_FENCE_LANGS
                        out.append(s[i : nl + 1])
                        self._fence_lang_pending = False
                        self._fence_lines_seen = 0
                        self._fence_blank_run = 0
                        i = nl + 1
                        plain_start = i
                        continue

                allow_num = not self._fence_is_prog_lang
                close_idx = s.find("```", i)
                nl_idx = s.find("\n", i)

                # Case 1: Closing fence appears on the current line (before any newline)
                if close_idx != -1 and (nl_idx == -1 or close_idx < nl_idx):
                    restored, tr = self._restore_code_segment(s[i:close_idx], allow_numeric=allow_num)
                    out.append(restored)
                    out.append("```")
                    traces.extend(tr)
                    self._recent_context = (self._recent_context + restored + "```")[-64:]
                    self._reset_fence_state()
                    i = close_idx + 3
                    plain_start = i
                    continue

                # Case 2: Complete line inside fenced code block
                if nl_idx != -1:
                    line_seg = s[i : nl_idx + 1]
                    # Unclosed-fence circuit breaker: double blank line followed by natural Chinese prose
                    if self._fence_blank_run >= 2 and _is_chinese_prose_line(line_seg):
                        self._reset_fence_state()
                        plain_start = i
                        continue

                    restored, tr = self._restore_code_segment(line_seg, allow_numeric=allow_num)
                    out.append(restored)
                    traces.extend(tr)
                    self._fence_lines_seen += 1
                    if line_seg.strip() == "":
                        self._fence_blank_run += 1
                    else:
                        self._fence_blank_run = 0
                    i = nl_idx + 1
                    plain_start = i
                    # Unclosed-fence line-count circuit breaker (> 120 lines)
                    if self._fence_lines_seen >= _MAX_FENCE_LINES:
                        self._reset_fence_state()
                    continue

                # Case 3: Incomplete trailing line inside fenced code block
                rem_code = s[i:]
                if final:
                    if self._fence_blank_run >= 2 and _is_chinese_prose_line(rem_code):
                        self._reset_fence_state()
                        restored, tr = self._restore_plain_segment(rem_code)
                    else:
                        restored, tr = self._restore_code_segment(rem_code, allow_numeric=allow_num)
                    out.append(restored)
                    traces.extend(tr)
                    self._buf = ""
                    return "".join(out), traces

                if len(rem_code) <= _MAX_FENCE_LINE_HOLD:
                    # Wait for newline or closing fence so blank-run / prose detection works at any chunk size
                    self._buf = rem_code
                    return "".join(out), traces

                hold = self._code_holdback_length(rem_code, allow_numeric=allow_num)
                cut = n - hold
                if cut > i:
                    restored, tr = self._restore_code_segment(s[i:cut], allow_numeric=allow_num)
                    out.append(restored)
                    traces.extend(tr)
                self._buf = s[cut:]
                return "".join(out), traces

            if self._in_inline_code:
                bt_idx = s.find("`", i)
                nl_idx = s.find("\n", i)
                # Terminate inline code span on newline so an unpaired backtick NEVER poisons subsequent lines!
                if nl_idx != -1 and (bt_idx == -1 or nl_idx < bt_idx):
                    restored, tr = self._restore_plain_segment(s[i : nl_idx + 1])
                    out.append(restored)
                    traces.extend(tr)
                    self._in_inline_code = False
                    i = nl_idx + 1
                    plain_start = i
                    continue
                if bt_idx != -1:
                    inner = s[i:bt_idx]
                    is_prog_assign = bool(_INLINE_PROG_ASSIGN_RE.match(inner))
                    restored, tr = self._restore_code_segment(
                        inner,
                        allow_numeric=not is_prog_assign,
                        allow_formula=not is_prog_assign,
                    )
                    out.append(restored)
                    out.append("`")
                    traces.extend(tr)
                    self._recent_context = (self._recent_context + restored + "`")[-64:]
                    self._in_inline_code = False
                    i = bt_idx + 1
                    plain_start = i
                    continue
                if final:
                    # Unpaired backtick reaching end of stream: treat tail as plain text so nothing is lost
                    restored, tr = self._restore_plain_segment(s[i:])
                    out.append(restored)
                    traces.extend(tr)
                    self._in_inline_code = False
                    self._buf = ""
                    return "".join(out), traces
                if (n - i) > _MAX_INLINE_CODE_HOLD:
                    hold = self._code_holdback_length(s[i:], allow_numeric=True)
                    cut = n - hold
                    if cut > i:
                        restored, tr = self._restore_code_segment(s[i:cut], allow_numeric=True)
                        out.append(restored)
                        traces.extend(tr)
                    self._buf = s[cut:]
                    return "".join(out), traces
                self._buf = s[i:]
                return "".join(out), traces

            if self._in_url:
                j = i
                while j < n:
                    ch = s[j]
                    if ch in URL_END_CHARS:
                        if ch == "]":
                            so_far = self._url_buf + s[i:j]
                            if so_far.rfind("[[") > so_far.rfind("]]"):
                                j += 1
                                continue
                        break
                    j += 1
                self._url_buf += s[i:j]
                if j < n or final:
                    restored_url, url_tr = self._restore_url(self._url_buf)
                    out.append(restored_url)
                    traces.extend(url_tr)
                    self._recent_context = (self._recent_context + restored_url)[-64:]
                    self._url_buf = ""
                    self._in_url = False
                    if j < n:
                        i = j
                        plain_start = i
                        continue
                    self._buf = ""
                    return "".join(out), traces
                # Safety cap against unbounded URL buffering without delimiters
                if len(self._url_buf) > _MAX_URL_HOLD:
                    restored_url, url_tr = self._restore_url(self._url_buf)
                    out.append(restored_url)
                    traces.extend(url_tr)
                    self._url_buf = ""
                    self._in_url = False
                self._buf = ""
                return "".join(out), traces

            if s.startswith("```", i):
                _flush_plain(i)
                out.append("```")
                self._in_fenced_code = True
                self._fence_lang_pending = True
                self._fence_is_prog_lang = False
                self._fence_lines_seen = 0
                self._fence_blank_run = 0
                i += 3
                plain_start = i
                continue

            if s[i] == "`":
                if not final and (n - i) < 3 and s[i:] == "`" * (n - i):
                    break
                _flush_plain(i)
                out.append("`")
                self._in_inline_code = True
                i += 1
                plain_start = i
                continue

            if s.startswith("http://", i) or s.startswith("https://", i):
                _flush_plain(i)
                self._in_url = True
                self._url_buf = ""
                continue

            i += 1

        rem = s[plain_start:]
        if final:
            restored, tr = self._restore_plain_segment(rem)
            out.append(restored)
            traces.extend(tr)
            self._buf = ""
        else:
            hold = self._holdback_length(rem)
            safe_len = len(rem) - hold
            if safe_len > 0:
                restored, tr = self._restore_plain_segment(rem[:safe_len])
                out.append(restored)
                traces.extend(tr)
            self._buf = rem[safe_len:]

        return "".join(out), traces

    def feed(self, chunk: str) -> tuple[str, list[RestoreTrace]]:
        if not chunk:
            return "", []
        self._buf += chunk
        return self._process_stateful(final=False)

    def flush(self) -> tuple[str, list[RestoreTrace]]:
        if not self._buf and not self._url_buf:
            return "", []
        return self._process_stateful(final=True)

    def verify_restoration_integrity(self, restored_text: str) -> dict[str, Any]:
        """Post-stream integrity verifier: ensures zero cloaked entity aliases, symbolic slots,
        or distinct scaled input anchors remain un-restored in the final output."""
        residual: list[str] = []
        checked = 0
        if not restored_text:
            return {"verified": True, "residual_tokens": [], "checked_anchors": 0}

        # 1. Entity aliases AND unambiguous LLM abbreviation stems must never linger in restored text
        for alias, real in self._alias_lookup.items():
            if not alias or alias == real:
                continue
            checked += 1
            if alias in restored_text and alias not in residual:
                residual.append(alias)

        # 2. Symbolic slots must never linger in restored text
        for slot in self.vault.symbolic_slots:
            checked += 1
            if slot in restored_text:
                residual.append(slot)

        # 3. Distinct scaled numeric anchors (both full surface with unit AND bare high-precision decimal)
        seen_surfaces: set[str] = set()
        for anc in self.vault.numeric_anchors:
            sd = anc.scaled_display
            if abs(sd - anc.orig_display) < 1e-4:
                continue
            cand_nums = []
            for fmt in (f"{sd:.4f}".rstrip("0").rstrip("."), f"{sd:.3f}".rstrip("0").rstrip("."), f"{sd:.2f}"):
                if fmt and fmt not in cand_nums:
                    cand_nums.append(fmt)
            primary_surf = f"{cand_nums[0]}{anc.unit}"
            if primary_surf in seen_surfaces:
                continue
            seen_surfaces.add(primary_surf)
            checked += 1
            hit_tok: str | None = None
            for num_s in cand_nums:
                if anc.unit and f"{num_s}{anc.unit}" in restored_text:
                    hit_tok = f"{num_s}{anc.unit}"
                    break
                if "." in num_s and len(num_s) >= 4:
                    orig_s = f"{anc.orig_display:.{anc.orig_decimals}f}"
                    if num_s != orig_s and re.search(rf"(?<![0-9.]){re.escape(num_s)}(?![0-9.])", restored_text):
                        hit_tok = num_s
                        break
            if hit_tok is not None:
                residual.append(hit_tok)

        return {
            "verified": len(residual) == 0,
            "residual_tokens": residual[:10],
            "checked_anchors": checked,
        }

