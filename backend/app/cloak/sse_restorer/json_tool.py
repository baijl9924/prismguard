"""JSON-aware streaming restorer for OpenAI/Anthropic tool_calls arguments."""

from __future__ import annotations

import json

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


class JsonToolCallRestorer:
    """JSON-Aware Streaming Restorer for OpenAI/Anthropic `tool_calls` JSON arguments.

    Tracks JSON string literal boundaries across arbitrary chunk splits, decodes JSON escape
    sequences (including `\\uXXXX` and UTF-16 surrogate pairs emitted under `ensure_ascii=True`)
    before running `StreamRestorer`, and safely re-escapes restored fragments via
    `json.dumps(val)[1:-1]` so restored arguments remain 100% valid JSON even when real entity
    names contain quotes, backslashes, or newlines.
    """

    def __init__(self, vault: SessionVault, *, ensure_ascii: bool = False) -> None:
        self.vault = vault
        self.ensure_ascii = ensure_ascii
        self.restore_count: int = 0
        self._in_string = False
        self._str_restorer: StreamRestorer | None = None
        self._esc_active = False
        self._unicode_buf: str | None = None
        self._pending_high_surrogate: int | None = None

    def _encode_json_fragment(self, text: str) -> str:
        if not text:
            return ""
        return json.dumps(text, ensure_ascii=self.ensure_ascii)[1:-1]

    def _feed_decoded(
        self,
        decoded: str,
        out: list[str],
        traces_out: list[RestoreTrace],
    ) -> None:
        if not decoded or self._str_restorer is None:
            return
        restored, tr = self._str_restorer.feed(decoded)
        if tr:
            self.restore_count += len(tr)
            traces_out.extend(tr)
        if restored:
            out.append(self._encode_json_fragment(restored))

    def _flush_pending_surrogate(self, out: list[str], traces_out: list[RestoreTrace]) -> None:
        if self._pending_high_surrogate is not None:
            cp = self._pending_high_surrogate
            self._pending_high_surrogate = None
            self._feed_decoded(chr(cp), out, traces_out)

    def feed_with_traces(self, chunk: str) -> tuple[str, list[RestoreTrace]]:
        if not chunk:
            return "", []

        out: list[str] = []
        traces: list[RestoreTrace] = []
        plain_acc: list[str] = []

        def _commit_plain() -> None:
            if plain_acc:
                self._feed_decoded("".join(plain_acc), out, traces)
                plain_acc.clear()

        for ch in chunk:
            if not self._in_string:
                out.append(ch)
                if ch == '"':
                    self._in_string = True
                    self._str_restorer = StreamRestorer(self.vault)
                    self._esc_active = False
                    self._unicode_buf = None
                    self._pending_high_surrogate = None
                continue

            # Inside a JSON string literal
            if self._unicode_buf is not None:
                if ch in _HEX_DIGITS:
                    self._unicode_buf += ch
                    if len(self._unicode_buf) == 4:
                        code = int(self._unicode_buf, 16)
                        self._unicode_buf = None
                        if self._pending_high_surrogate is not None:
                            if 0xDC00 <= code <= 0xDFFF:
                                combined = (
                                    0x10000
                                    + ((self._pending_high_surrogate - 0xD800) << 10)
                                    + (code - 0xDC00)
                                )
                                self._pending_high_surrogate = None
                                plain_acc.append(chr(combined))
                            else:
                                _commit_plain()
                                self._flush_pending_surrogate(out, traces)
                                if 0xD800 <= code <= 0xDBFF:
                                    self._pending_high_surrogate = code
                                else:
                                    plain_acc.append(chr(code))
                        elif 0xD800 <= code <= 0xDBFF:
                            self._pending_high_surrogate = code
                        else:
                            plain_acc.append(chr(code))
                else:
                    # Malformed \u escape: preserve raw safely and reprocess `ch`
                    _commit_plain()
                    self._flush_pending_surrogate(out, traces)
                    bad_seq = "\\u" + self._unicode_buf
                    self._unicode_buf = None
                    plain_acc.append(bad_seq)
                    if ch == '"':
                        _commit_plain()
                        if self._str_restorer is not None:
                            rem, tr = self._str_restorer.flush()
                            if tr:
                                self.restore_count += len(tr)
                                traces.extend(tr)
                            if rem:
                                out.append(self._encode_json_fragment(rem))
                        out.append('"')
                        self._in_string = False
                        self._str_restorer = None
                    elif ch == "\\":
                        self._esc_active = True
                    else:
                        plain_acc.append(ch)
                continue

            if self._esc_active:
                self._esc_active = False
                if ch == "u":
                    self._unicode_buf = ""
                    continue
                if self._pending_high_surrogate is not None:
                    _commit_plain()
                    self._flush_pending_surrogate(out, traces)
                if ch in _JSON_SIMPLE_ESCAPES:
                    plain_acc.append(_JSON_SIMPLE_ESCAPES[ch])
                else:
                    plain_acc.append("\\" + ch)
                continue

            if ch == "\\":
                self._esc_active = True
                continue

            if self._pending_high_surrogate is not None:
                _commit_plain()
                self._flush_pending_surrogate(out, traces)

            if ch == '"':
                _commit_plain()
                if self._str_restorer is not None:
                    rem, tr = self._str_restorer.flush()
                    if tr:
                        self.restore_count += len(tr)
                        traces.extend(tr)
                    if rem:
                        out.append(self._encode_json_fragment(rem))
                out.append('"')
                self._in_string = False
                self._str_restorer = None
                continue

            plain_acc.append(ch)

        _commit_plain()
        return "".join(out), traces

    def flush_with_traces(self) -> tuple[str, list[RestoreTrace]]:
        if not self._in_string:
            return "", []
        out: list[str] = []
        traces: list[RestoreTrace] = []
        self._flush_pending_surrogate(out, traces)
        if self._unicode_buf is not None:
            self._feed_decoded("\\u" + self._unicode_buf, out, traces)
            self._unicode_buf = None
        if self._esc_active:
            self._feed_decoded("\\", out, traces)
            self._esc_active = False
        if self._str_restorer is not None:
            rem, tr = self._str_restorer.flush()
            if tr:
                self.restore_count += len(tr)
                traces.extend(tr)
            if rem:
                out.append(self._encode_json_fragment(rem))
            self._str_restorer = None
        self._in_string = False
        return "".join(out), traces

    def feed(self, chunk: str) -> str:
        text, _ = self.feed_with_traces(chunk)
        return text

    def flush(self) -> str:
        text, _ = self.flush_with_traces()
        return text
