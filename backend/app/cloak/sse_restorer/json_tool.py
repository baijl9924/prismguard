"""JSON-aware streaming restorer for OpenAI/Anthropic tool_calls arguments (V4.0).

Features:
- Tracks JSON string literal boundaries across arbitrary 1-char / multi-char chunk splits.
- Safely handles UTF-16 surrogate pairs AND unpaired lone surrogates (NEVER crashes UTF-8 encoding!).
- Restores entity pseudonyms, FPE tokens, symbolic slots, and unit-bearing financial figures inside strings.
- Restores unquoted JSON numeric values (e.g. `{"revenue_yi": 163.0, "profit_yi": 32.6}`) when matched
  against active vault anchors & financial key hints while strictly protecting percentages, counts, and years!
"""

from __future__ import annotations

import json

from app.cloak.sse_restorer.patterns import restore_json_bare_number
from app.cloak.sse_restorer.stream import StreamRestorer
from app.cloak.vault import SessionVault
from app.schemas import RestoreTrace


_JSON_SIMPLE_ESCAPES: dict[str, str] = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_JSON_NUM_START = frozenset("-0123456789")
_JSON_NUM_CONT = frozenset("0123456789.eE+-")


def _escape_unpaired_surrogates(text: str) -> str:
    """Ensure a string fragment NEVER contains raw Python surrogate code points (UTF-8 safe)."""
    if not any(0xD800 <= ord(c) <= 0xDFFF for c in text):
        return text
    out: list[str] = []
    for c in text:
        cp = ord(c)
        if 0xD800 <= cp <= 0xDFFF:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(c)
    return "".join(out)


class JsonToolCallRestorer:
    """JSON-Aware Streaming Restorer for OpenAI/Anthropic `tool_calls` JSON arguments."""

    def __init__(self, vault: SessionVault, *, ensure_ascii: bool = False) -> None:
        self.vault = vault
        self.ensure_ascii = ensure_ascii
        self.restore_count: int = 0
        self._in_string = False
        self._str_restorer: StreamRestorer | None = None
        self._esc_active = False
        self._unicode_buf: str | None = None
        self._pending_high_surrogate: int | None = None
        # Track JSON key context & unquoted numeric buffers outside string literals
        self._str_acc_for_key: list[str] = []
        self._last_closed_str: str = ""
        self._current_key: str = ""
        self._expecting_value: bool = False
        self._container_stack: list[tuple[str, str]] = []  # (container_type '{'|'[', active_key)
        self._num_buf: str = ""

    def _encode_json_fragment(self, text: str) -> str:
        if not text:
            return ""
        # Encode safely without ever emitting raw surrogate code points (UTF-8 crash-proof!)
        has_sur = any(0xD800 <= ord(c) <= 0xDFFF for c in text)
        if not has_sur:
            return json.dumps(text, ensure_ascii=self.ensure_ascii)[1:-1]
        parts: list[str] = []
        buf: list[str] = []
        for ch in text:
            cp = ord(ch)
            if 0xD800 <= cp <= 0xDFFF:
                if buf:
                    parts.append(json.dumps("".join(buf), ensure_ascii=self.ensure_ascii)[1:-1])
                    buf.clear()
                parts.append(f"\\u{cp:04x}")
            else:
                buf.append(ch)
        if buf:
            parts.append(json.dumps("".join(buf), ensure_ascii=self.ensure_ascii)[1:-1])
        return "".join(parts)

    def _feed_decoded(
        self,
        decoded: str,
        out: list[str],
        traces_out: list[RestoreTrace],
    ) -> None:
        if not decoded or self._str_restorer is None:
            return
        if len(self._str_acc_for_key) < 128:
            self._str_acc_for_key.append(decoded)
        restored, tr = self._str_restorer.feed(decoded)
        if tr:
            self.restore_count += len(tr)
            traces_out.extend(tr)
        if restored:
            out.append(self._encode_json_fragment(restored))

    def _flush_str_restorer_partial(self, out: list[str], traces_out: list[RestoreTrace]) -> None:
        if self._str_restorer is not None:
            rem, tr = self._str_restorer.flush()
            if tr:
                self.restore_count += len(tr)
                traces_out.extend(tr)
            if rem:
                out.append(self._encode_json_fragment(rem))

    def _emit_lone_surrogate(self, cp: int, out: list[str], traces_out: list[RestoreTrace]) -> None:
        """Emit an unpaired UTF-16 surrogate as safe JSON escape `\\uXXXX` without crashing UTF-8."""
        self._flush_str_restorer_partial(out, traces_out)
        out.append(f"\\u{cp:04x}")

    def _flush_pending_surrogate(self, out: list[str], traces_out: list[RestoreTrace]) -> None:
        if self._pending_high_surrogate is not None:
            cp = self._pending_high_surrogate
            self._pending_high_surrogate = None
            self._emit_lone_surrogate(cp, out, traces_out)

    def _active_key_hint(self) -> str:
        if self._current_key:
            return self._current_key
        for ctype, key in reversed(self._container_stack):
            if ctype == "[" and key:
                return key
        return ""

    def _flush_num_buf(self, out: list[str], traces_out: list[RestoreTrace]) -> None:
        if not self._num_buf:
            return
        raw_num = self._num_buf
        self._num_buf = ""
        key_hint = self._active_key_hint()
        local_tr: list[RestoreTrace] = []
        restored_num, changed = restore_json_bare_number(raw_num, key_hint, self.vault, local_tr)
        if changed and local_tr:
            self.restore_count += len(local_tr)
            traces_out.extend(local_tr)
            out.append(restored_num)
        else:
            out.append(raw_num)

    def _close_string(self, out: list[str], traces_out: list[RestoreTrace]) -> None:
        self._flush_str_restorer_partial(out, traces_out)
        out.append('"')
        self._last_closed_str = "".join(self._str_acc_for_key)[:128]
        self._str_acc_for_key.clear()
        self._in_string = False
        self._str_restorer = None

    def _commit_plain(
        self,
        plain_acc: list[str],
        out: list[str],
        traces: list[RestoreTrace],
    ) -> None:
        if plain_acc:
            self._feed_decoded("".join(plain_acc), out, traces)
            plain_acc.clear()

    def _update_json_container_state(self, ch: str) -> None:
        if ch == ":":
            self._current_key = self._last_closed_str
            self._expecting_value = True
        elif ch == "{":
            self._container_stack.append(("{", self._current_key))
            self._current_key = ""
            self._expecting_value = False
        elif ch == "[":
            self._container_stack.append(("[", self._current_key))
            self._expecting_value = True
        elif ch in ("}", "]"):
            if self._container_stack:
                self._container_stack.pop()
            self._current_key = ""
            self._expecting_value = False
        elif ch == ",":
            if self._container_stack and self._container_stack[-1][0] == "[":
                self._expecting_value = True
            else:
                self._current_key = ""
                self._expecting_value = False

    def _handle_outside_string_char(
        self,
        ch: str,
        out: list[str],
        traces: list[RestoreTrace],
    ) -> None:
        if self._num_buf:
            if ch in _JSON_NUM_CONT:
                self._num_buf += ch
                return
            self._flush_num_buf(out, traces)

        if ch in _JSON_NUM_START and (
            self._expecting_value
            or (self._container_stack and self._container_stack[-1][0] == "[")
        ):
            self._num_buf = ch
            return

        if ch == '"':
            out.append(ch)
            self._in_string = True
            self._str_restorer = StreamRestorer(self.vault)
            self._str_acc_for_key.clear()
            self._esc_active = False
            self._unicode_buf = None
            self._pending_high_surrogate = None
            return

        self._update_json_container_state(ch)
        out.append(_escape_unpaired_surrogates(ch))

    def _commit_unicode_codepoint(
        self,
        code: int,
        plain_acc: list[str],
        out: list[str],
        traces: list[RestoreTrace],
    ) -> None:
        if self._pending_high_surrogate is not None:
            if 0xDC00 <= code <= 0xDFFF:
                combined = (
                    0x10000
                    + ((self._pending_high_surrogate - 0xD800) << 10)
                    + (code - 0xDC00)
                )
                self._pending_high_surrogate = None
                plain_acc.append(chr(combined))
                return
            self._commit_plain(plain_acc, out, traces)
            self._flush_pending_surrogate(out, traces)
            if 0xD800 <= code <= 0xDBFF:
                self._pending_high_surrogate = code
            else:
                plain_acc.append(chr(code))
            return

        if 0xD800 <= code <= 0xDBFF:
            self._pending_high_surrogate = code
        elif 0xDC00 <= code <= 0xDFFF:
            # Unpaired low surrogate: emit safely escaped without crashing UTF-8!
            self._commit_plain(plain_acc, out, traces)
            self._emit_lone_surrogate(code, out, traces)
        else:
            plain_acc.append(chr(code))

    def _handle_unicode_escape_char(
        self,
        ch: str,
        plain_acc: list[str],
        out: list[str],
        traces: list[RestoreTrace],
    ) -> None:
        assert self._unicode_buf is not None
        if ch in _HEX_DIGITS:
            self._unicode_buf += ch
            if len(self._unicode_buf) == 4:
                code = int(self._unicode_buf, 16)
                self._unicode_buf = None
                self._commit_unicode_codepoint(code, plain_acc, out, traces)
            return

        self._commit_plain(plain_acc, out, traces)
        self._flush_pending_surrogate(out, traces)
        bad_seq = "\\u" + self._unicode_buf
        self._unicode_buf = None
        plain_acc.append(bad_seq)
        if ch == '"':
            self._commit_plain(plain_acc, out, traces)
            self._close_string(out, traces)
        elif ch == "\\":
            self._esc_active = True
        elif 0xD800 <= ord(ch) <= 0xDFFF:
            self._commit_plain(plain_acc, out, traces)
            self._emit_lone_surrogate(ord(ch), out, traces)
        else:
            plain_acc.append(ch)

    def _handle_escape_char(
        self,
        ch: str,
        plain_acc: list[str],
        out: list[str],
        traces: list[RestoreTrace],
    ) -> None:
        self._esc_active = False
        if ch == "u":
            self._unicode_buf = ""
            return
        if self._pending_high_surrogate is not None:
            self._commit_plain(plain_acc, out, traces)
            self._flush_pending_surrogate(out, traces)
        if ch in _JSON_SIMPLE_ESCAPES:
            plain_acc.append(_JSON_SIMPLE_ESCAPES[ch])
        elif 0xD800 <= ord(ch) <= 0xDFFF:
            self._commit_plain(plain_acc, out, traces)
            self._emit_lone_surrogate(ord(ch), out, traces)
        else:
            plain_acc.append("\\" + ch)

    def _handle_string_char(
        self,
        ch: str,
        plain_acc: list[str],
        out: list[str],
        traces: list[RestoreTrace],
    ) -> None:
        if ch == "\\":
            self._esc_active = True
            return

        if self._pending_high_surrogate is not None:
            self._commit_plain(plain_acc, out, traces)
            self._flush_pending_surrogate(out, traces)

        if ch == '"':
            self._commit_plain(plain_acc, out, traces)
            self._close_string(out, traces)
            return

        if 0xD800 <= ord(ch) <= 0xDFFF:
            self._commit_plain(plain_acc, out, traces)
            self._emit_lone_surrogate(ord(ch), out, traces)
            return

        plain_acc.append(ch)

    def feed_with_traces(self, chunk: str) -> tuple[str, list[RestoreTrace]]:
        if not chunk:
            return "", []

        out: list[str] = []
        traces: list[RestoreTrace] = []
        plain_acc: list[str] = []

        for ch in chunk:
            if not self._in_string:
                self._handle_outside_string_char(ch, out, traces)
            elif self._unicode_buf is not None:
                self._handle_unicode_escape_char(ch, plain_acc, out, traces)
            elif self._esc_active:
                self._handle_escape_char(ch, plain_acc, out, traces)
            else:
                self._handle_string_char(ch, plain_acc, out, traces)

        self._commit_plain(plain_acc, out, traces)
        return "".join(out), traces

    def flush_with_traces(self) -> tuple[str, list[RestoreTrace]]:
        out: list[str] = []
        traces: list[RestoreTrace] = []
        if not self._in_string:
            if self._num_buf:
                self._flush_num_buf(out, traces)
            return "".join(out), traces
        self._flush_pending_surrogate(out, traces)
        if self._unicode_buf is not None:
            self._feed_decoded("\\u" + self._unicode_buf, out, traces)
            self._unicode_buf = None
        if self._esc_active:
            self._feed_decoded("\\", out, traces)
            self._esc_active = False
        self._flush_str_restorer_partial(out, traces)
        self._str_restorer = None
        self._in_string = False
        return "".join(out), traces

    def feed(self, chunk: str) -> str:
        text, _ = self.feed_with_traces(chunk)
        return text

    def flush(self) -> str:
        text, _ = self.flush_with_traces()
        return text
