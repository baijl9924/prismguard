"""Stateful SSE sliding-window StreamRestorer with 1-char boundary safety & integrity verification."""

from __future__ import annotations

import re
from typing import Any

from app.cloak.sse_restorer.numeric import _NumericRestorationMixin
from app.cloak.sse_restorer.patterns import (
    AFTER_CUE_TAIL_RE,
    FORMULA_TAIL_RE,
    JSON_FENCE_LANGS,
    MATH_OP_RE,
    MD_TABLE_TAIL_RE,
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
    _derive_head2_aliases,
    _is_chinese_prose_line,
)
from app.cloak.sse_restorer.surface import _SurfaceRestorationMixin
from app.cloak.vault import SessionVault
from app.schemas import RestoreTrace


_LATEX_UNIT_TAIL_RE = re.compile(
    r"(?P<ltail>-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*(?:(?:\\[,;:]|\\quad)\s*)*(?:\\(?:[A-Za-z]{0,12}(?:\s*\{[^}\n]{0,12})?)?|\\[,;:]\s*|\\quad\s*))\Z"
)
_VERIFY_IMMUNE_AFTER_RE = r"(?![0-9.]|\s*(?:\\?[%％‰]|个百分点|百分点|倍|mm|cm|GW|MW|kW|℃|°C|nm|μm|um|sccm))"
_SYMBOLIC_SLOT_RE = re.compile(r"\[\[FIN_[A-Z0-9_]+\]\]")
_PRIMARY_SYMBOLIC_SLOT_RE = re.compile(r"^\[\[FIN_\d+\]\]$")


class StreamRestorer(_SurfaceRestorationMixin, _NumericRestorationMixin):
    def __init__(self, vault: SessionVault) -> None:
        self.vault = vault
        self._buf = ""
        self._in_fenced_code = False
        self._fence_lang_pending = False
        self._fence_is_prog_lang = False
        self._fence_is_json_lang = False
        self._fence_lines_seen = 0
        self._fence_blank_run = 0
        self._in_inline_code = False
        self._in_url = False
        self._url_buf = ""

        # Live discovered derived surface anchors: list of (scaled_val, real_val, decimals, family)
        self._derived_surface_anchors: list[tuple[float, float, int, str]] = []
        # Rolling emitted-text tail (64 chars) so cross-chunk external-benchmark & range-hyphen cues stay visible
        self._recent_context: str = ""
        # Tracks 2-char stems whose full pseudonym already appeared in this stream
        self._seen_full_aliases: set[str] = set()
        # Stateful Markdown financial table tracking across streaming chunks/lines
        self._md_table_active: bool = False
        self._md_table_col_units: dict[int, str] = {}
        self._md_table_immune_cols: set[int] = set()
        # Raw upstream chunks observed via feed() for post-stream symbolic slot integrity audit
        self._fed_upstream_parts: list[str] = []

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
        self._head2_lookup: dict[str, str] = _derive_head2_aliases(
            vault.alias_to_entity, vault.entity_to_alias
        )
        self._head2_keys: list[str] = sorted(self._head2_lookup.keys(), key=len, reverse=True)
        self._head2_re: re.Pattern[str] | None = (
            re.compile("|".join(re.escape(h) for h in self._head2_keys))
            if self._head2_keys
            else None
        )

        self._alias_prefixes: set[str] = set()
        self._max_alias_len = 0
        for alias in self._aliases + self._head2_keys:
            self._max_alias_len = max(self._max_alias_len, len(alias))
            for i in range(1, len(alias)):
                self._alias_prefixes.add(alias[:i])

        if self._aliases:
            self._alias_re: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(a) for a in self._aliases)
            )
        else:
            self._alias_re = None

        # V3.1/V4.0 PAPILLON symbolic slots (e.g. [[FIN_1]], [[FIN_DIFF]], [[FIN_DIFF_WAN]])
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

        # 1. Partial pseudonym / FPE / head2 prefix (NEVER chop a complete alias whose tail overlaps a prefix)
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

        # 1.2 Hold a trailing 2-char head stem + up to 1 following char so 1/2-char SSE chunking
        # ALWAYS exposes at least 2 following chars (e.g. `预计`, `公司`, `目前`, `的`) to HEAD2_AFTER_CONTEXT_RE!
        if self._head2_keys and len(text) >= 2:
            if text[-2:] in self._head2_lookup:
                hold = max(hold, 2)
            elif len(text) >= 3 and text[-3:-1] in self._head2_lookup:
                hold = max(hold, 3)

        # 1.5. Partial PAPILLON symbolic slot prefix (e.g. "[[FIN_D")
        if self._max_sym_len > 1:
            max_check = min(len(text), self._max_sym_len - 1)
            for L in range(max_check, 0, -1):
                if text[-L:] in self._sym_prefixes:
                    hold = max(hold, L)
                    break

        # 2. Partial number, minus sign, currency prefix, unit prefix, or trailing `（...` external cue!
        if self.vault.active_families:
            # 2a. Hold bare trailing `-`/`−` or prefix currency symbols (`$`, `¥`, `￥`, `€`, `HK$`, `US$`)
            # so 1-char SSE chunks NEVER split `-` + `5.216亿元` or `$` + `12M`!
            if text.endswith(("HK$", "US$")):
                hold = max(hold, 3)
            elif text.endswith(("-HK$", "-US$")):
                hold = max(hold, 4)
            elif text.endswith(("-$", "-¥", "-￥", "-€")):
                hold = max(hold, 2)
            elif text.endswith(("-", "−", "$", "¥", "￥", "€")):
                hold = max(hold, 1)

            # 2b. Hold trailing numeric+unit + optional unclosed parenthetical `（`/`(` up to 24 chars
            # so 1-char chunking NEVER breaks EXTERNAL_AFTER_CUE_RE (`0.70元/W（行业均值）`)!
            am = AFTER_CUE_TAIL_RE.search(text)
            if am:
                hold = max(hold, len(am.group("tail")))

            # 2c. Hold trailing partial number or number + unit prefix
            m = NUM_TAIL_RE.search(text)
            if m:
                tail = m.group("tail")
                suffix = m.group("suffix")
                if suffix == "" or suffix in UNIT_PREFIXES:
                    hold = max(hold, len(tail))

            # 2d. Hold trailing LaTeX unit wrapper (`32.60\text{亿`)
            if "\\" in text[-32:]:
                lm = _LATEX_UNIT_TAIL_RE.search(text)
                if lm:
                    hold = max(hold, len(lm.group("ltail")))

            # 2e. Hold incomplete Markdown table line (`| 指标 | 163.00`) until `\n`
            tm = MD_TABLE_TAIL_RE.search(text)
            if tm:
                ttail = tm.group("ttail")
                if len(ttail) < 240:
                    hold = max(hold, len(ttail))

            # 3. Hold active incomplete arithmetic/LaTeX formula clause (up to 160 chars)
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
            if text.endswith(("-", "−")):
                hold = max(hold, 1)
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
        self._fence_is_json_lang = False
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
                        self._fence_is_json_lang = False
                    else:
                        lang_line = s[i:nl].strip().lower()
                        lang_tok = lang_line.split()[0] if lang_line else ""
                        self._fence_is_prog_lang = lang_tok in PROG_FENCE_LANGS
                        self._fence_is_json_lang = lang_tok in JSON_FENCE_LANGS
                        out.append(s[i : nl + 1])
                        self._fence_lang_pending = False
                        self._fence_lines_seen = 0
                        self._fence_blank_run = 0
                        i = nl + 1
                        plain_start = i
                        continue

                allow_num = not self._fence_is_prog_lang
                allow_json_bare = self._fence_is_json_lang
                close_idx = s.find("```", i)
                nl_idx = s.find("\n", i)

                # Case 1: Closing fence appears on the current line
                if close_idx != -1 and (nl_idx == -1 or close_idx < nl_idx):
                    restored, tr = self._restore_code_segment(
                        s[i:close_idx],
                        allow_numeric=allow_num,
                        allow_json_bare=allow_json_bare,
                    )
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
                    if self._fence_blank_run >= 2 and _is_chinese_prose_line(line_seg):
                        self._reset_fence_state()
                        plain_start = i
                        continue

                    restored, tr = self._restore_code_segment(
                        line_seg,
                        allow_numeric=allow_num,
                        allow_json_bare=allow_json_bare,
                    )
                    out.append(restored)
                    traces.extend(tr)
                    self._fence_lines_seen += 1
                    if line_seg.strip() == "":
                        self._fence_blank_run += 1
                    else:
                        self._fence_blank_run = 0
                    i = nl_idx + 1
                    plain_start = i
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
                        restored, tr = self._restore_code_segment(
                            rem_code,
                            allow_numeric=allow_num,
                            allow_json_bare=allow_json_bare,
                        )
                    out.append(restored)
                    traces.extend(tr)
                    self._buf = ""
                    return "".join(out), traces

                if len(rem_code) <= _MAX_FENCE_LINE_HOLD:
                    self._buf = rem_code
                    return "".join(out), traces

                hold = self._code_holdback_length(rem_code, allow_numeric=allow_num)
                cut = n - hold
                if cut > i:
                    restored, tr = self._restore_code_segment(
                        s[i:cut],
                        allow_numeric=allow_num,
                        allow_json_bare=allow_json_bare,
                    )
                    out.append(restored)
                    traces.extend(tr)
                self._buf = s[cut:]
                return "".join(out), traces

            if self._in_inline_code:
                bt_idx = s.find("`", i)
                nl_idx = s.find("\n", i)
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
                self._fence_is_json_lang = False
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
        self._fed_upstream_parts.append(chunk)
        self._buf += chunk
        return self._process_stateful(final=False)

    def flush(self) -> tuple[str, list[RestoreTrace]]:
        if not self._buf and not self._url_buf:
            return "", []
        return self._process_stateful(final=True)

    def verify_restoration_integrity(
        self,
        restored_text: str,
        upstream_text: str | None = None,
    ) -> dict[str, Any]:
        """Post-stream integrity verifier: ensures zero cloaked entity aliases, FPE tokens,
        symbolic slots, or distinct scaled input anchors remain un-restored in the final output.

        V4.0+ strict symbolic slot semantics:
        - Clearly separates:
          1. `input_symbolic_slots`: all [[FIN_*]] slots registered in the session vault.
          2. `upstream_referenced_symbolic_slots`: slots actually emitted in `upstream_text`
             (or primary input slots [[FIN_1]], [[FIN_2]], ... if `upstream_text` is empty).
          3. `unrestored_symbolic_slots` (aliased as `symbolic_slots_missing`): ANY raw
             [[FIN_*]] placeholder left in `restored_text`, OR any upstream-referenced slot
             whose restored real value failed to appear in `restored_text`.
          4. `unreferenced_optional_slots`: vault slots never mentioned by upstream (NOT missing).
        - Strict rule: if ANY raw [[FIN_*]] placeholder remains OR any upstream-referenced
          slot's restored real value is missing from `restored_text`, `verified` MUST be False
          with a clear `warning` string.
        - Also checks comma-formatted (`1,630`, `1,630.00`) and 1-decimal unit-bearing roundings
          (`195.1亿元`) while excluding immune suffixes (`%`, `％`, `个百分点`, `倍`, `mm`, `GW`, `℃`, `nm`).
        """
        residual: list[str] = []
        checked = 0

        effective_upstream = (
            "".join(self._fed_upstream_parts) if upstream_text is None else upstream_text
        )

        input_symbolic_slots: list[str] = sorted(self.vault.symbolic_slots.keys())
        if effective_upstream:
            seen_in_upstream = set(_SYMBOLIC_SLOT_RE.findall(effective_upstream))
            for slot in input_symbolic_slots:
                if slot in effective_upstream:
                    seen_in_upstream.add(slot)
            upstream_referenced_symbolic_slots = sorted(seen_in_upstream)
        else:
            upstream_referenced_symbolic_slots = [
                slot for slot in input_symbolic_slots if _PRIMARY_SYMBOLIC_SLOT_RE.match(slot)
            ]
        unreferenced_optional_slots = [
            slot for slot in input_symbolic_slots if slot not in upstream_referenced_symbolic_slots
        ]

        unrestored_symbolic_slots: list[str] = []

        if not restored_text:
            if upstream_referenced_symbolic_slots:
                unrestored_symbolic_slots = list(upstream_referenced_symbolic_slots)
                checked += len(unrestored_symbolic_slots)
                return {
                    "verified": False,
                    "warning": (
                        "Empty restored output missing upstream-referenced symbolic slots: "
                        + ", ".join(unrestored_symbolic_slots)
                    ),
                    "residual_tokens": [],
                    "checked_anchors": checked,
                    "input_symbolic_slots": input_symbolic_slots,
                    "upstream_referenced_symbolic_slots": upstream_referenced_symbolic_slots,
                    "unreferenced_optional_slots": unreferenced_optional_slots,
                    "unrestored_symbolic_slots": unrestored_symbolic_slots,
                    "symbolic_slots_missing": list(unrestored_symbolic_slots),
                }
            return {
                "verified": True,
                "warning": "",
                "residual_tokens": [],
                "checked_anchors": 0,
                "input_symbolic_slots": input_symbolic_slots,
                "upstream_referenced_symbolic_slots": upstream_referenced_symbolic_slots,
                "unreferenced_optional_slots": unreferenced_optional_slots,
                "unrestored_symbolic_slots": [],
                "symbolic_slots_missing": [],
            }

        # 1. Entity aliases, FPE tokens & >=4-char abbreviations must never linger in restored text
        for alias, real in self._alias_lookup.items():
            if not alias or alias == real:
                continue
            checked += 1
            if alias in restored_text and alias not in residual:
                residual.append(alias)

        # 2. Symbolic slots must never linger raw AND every upstream-referenced slot's real value must appear
        raw_remaining_slots = set(_SYMBOLIC_SLOT_RE.findall(restored_text))
        for slot in input_symbolic_slots:
            checked += 1
            if slot in restored_text:
                raw_remaining_slots.add(slot)
        for slot in sorted(raw_remaining_slots):
            if slot not in residual:
                residual.append(slot)
            if slot not in unrestored_symbolic_slots:
                unrestored_symbolic_slots.append(slot)

        for slot in upstream_referenced_symbolic_slots:
            if slot not in self.vault.symbolic_slots:
                checked += 1
            real_val = self.vault.symbolic_slots.get(slot)
            if real_val is None or real_val not in restored_text:
                if slot not in unrestored_symbolic_slots:
                    unrestored_symbolic_slots.append(slot)

        # 3. Distinct scaled numeric anchors (unit-bearing with commas/1-dec + bare high-precision excluding %)
        seen_surfaces: set[str] = set()
        orig_displays_set: set[str] = set()
        for a in self.vault.numeric_anchors:
            orig_displays_set.add(f"{a.orig_display:.{a.orig_decimals}f}")
            orig_displays_set.add(f"{a.orig_display:g}")

        for anc in self.vault.numeric_anchors:
            sd = anc.scaled_display
            if abs(sd - anc.orig_display) < 1e-4:
                continue
            cand_nums: list[str] = []
            for fmt in (
                f"{sd:.4f}".rstrip("0").rstrip("."),
                f"{sd:.3f}".rstrip("0").rstrip("."),
                f"{sd:.2f}",
                f"{sd:.1f}",
            ):
                if fmt and fmt not in cand_nums:
                    cand_nums.append(fmt)
            # Add comma-formatted variants for >= 1,000 values (eliminates comma false negatives!)
            if abs(sd) >= 1000.0:
                for cfmt in (
                    f"{sd:,.2f}",
                    f"{sd:,.1f}",
                    f"{sd:,.0f}" if abs(sd - round(sd)) < 1e-3 else "",
                ):
                    if cfmt and cfmt not in cand_nums:
                        cand_nums.append(cfmt)

            primary_surf = f"{cand_nums[0]}{anc.unit}"
            if primary_surf in seen_surfaces:
                continue
            seen_surfaces.add(primary_surf)
            checked += 1
            hit_tok: str | None = None
            unit_clean = anc.unit.lstrip("$¥￥€HKUS") if anc.unit else ""
            is_prefix_u = bool(anc.unit and anc.unit[0] in "$¥￥€H" and anc.unit != unit_clean)

            for num_s in cand_nums:
                if anc.unit:
                    if is_prefix_u:
                        sym = anc.unit[: len(anc.unit) - len(unit_clean)]
                        surf = f"{sym}{num_s}{unit_clean}"
                        if surf in restored_text:
                            hit_tok = surf
                            break
                    else:
                        # Check both tight (`195.1亿元`) and single-spaced (`195.1 亿元`) unit-bearing surfaces
                        if f"{num_s}{anc.unit}" in restored_text:
                            hit_tok = f"{num_s}{anc.unit}"
                            break
                        if f"{num_s} {anc.unit}" in restored_text:
                            hit_tok = f"{num_s} {anc.unit}"
                            break
                # Bare decimal check (skip 1-decimal short forms and skip immune `%`/`个百分点`/units!)
                raw_no_comma = num_s.replace(",", "")
                if "." in raw_no_comma and len(raw_no_comma) >= 4 and len(raw_no_comma.split(".")[1]) >= 2:
                    if raw_no_comma not in orig_displays_set:
                        if re.search(
                            rf"(?<![0-9.,]){re.escape(num_s)}{_VERIFY_IMMUNE_AFTER_RE}",
                            restored_text,
                        ):
                            hit_tok = num_s
                            break
            if hit_tok is not None:
                residual.append(hit_tok)

        verified = len(residual) == 0 and len(unrestored_symbolic_slots) == 0
        warning_parts: list[str] = []
        if unrestored_symbolic_slots:
            warning_parts.append(
                f"Unrestored or missing upstream-referenced symbolic slots: {', '.join(unrestored_symbolic_slots)}"
            )
        non_slot_residual = [tok for tok in residual if tok not in unrestored_symbolic_slots]
        if non_slot_residual:
            warning_parts.append(
                f"Residual cloaked tokens/anchors remained in restored output: {', '.join(non_slot_residual[:10])}"
            )
        warning = "; ".join(warning_parts)

        return {
            "verified": verified,
            "warning": warning,
            "residual_tokens": residual[:10],
            "checked_anchors": checked,
            "input_symbolic_slots": input_symbolic_slots,
            "upstream_referenced_symbolic_slots": upstream_referenced_symbolic_slots,
            "unreferenced_optional_slots": unreferenced_optional_slots,
            "unrestored_symbolic_slots": unrestored_symbolic_slots,
            "symbolic_slots_missing": list(unrestored_symbolic_slots),
        }


def verify_restoration_integrity(
    restored_text: str,
    vault: SessionVault,
    upstream_text: str = "",
) -> dict[str, Any]:
    """Standalone helper delegating to StreamRestorer.verify_restoration_integrity()."""
    return StreamRestorer(vault).verify_restoration_integrity(
        restored_text,
        upstream_text=upstream_text,
    )
