"""Multi-layer encoded/encrypted exfiltration scanner with priority sampling."""

from __future__ import annotations

import codecs
from collections.abc import Callable
from dataclasses import dataclass
import html
import re
import urllib.parse

from app.engine.smuggling_guard.decoders import (
    _decode_hex_escapes,
    _is_b64_like_chunk,
    _iter_delimiter_subcandidates,
    _try_b32_decode,
    _try_b64_decode,
    _try_b85_decode,
    _unescape_unicode_escapes,
)
from app.engine.smuggling_guard.inspector import (
    _inspect_candidate_token,
    _inspect_decoded_bytes,
    _record_payload,
)
from app.engine.smuggling_guard.models import (
    MAX_DECODED_PAYLOADS,
    _ADOBE_A85_RE,
    _ARMORED_CIPHER_RE,
    _ARRAY_B64_RUN_RE,
    _B64_CHARS_RE,
    _BASE32_RE,
    _BASE85_TOKEN_RE,
    _CHUNK_TOKEN_RE,
    _CHUNKED_RUN_RE,
    _ENCODED_TOKEN_RE,
    _FAST_ASCII_ALPHA5_RE,
    _FAST_ASCII_RUN12_RE,
    _FULL_JWT_RE,
    _HEX_ESC_RE,
    _HTML_NUM_ENT_RE,
    _PCT_HEX_RE,
    _ROT13_HIGH_CONF_LOW_RE,
    _ROT13_HINT_LOW_RE,
    _SHORT_CHUNKED_RUN_RE,
    _SHORT_SECRET_HINT_RE,
    _SPACED_HEX_RE,
    _UNICODE_ESC_RE,
    _URL_ENC_B64_TOKEN_RE,
    _URL_ENC_CLUSTER_RE,
    _UUID_RE,
    DecodedPayload,
    DirectEncryptedHit,
    SmugglingScanOutput,
    _has_cjk,
    _is_readable_text,
    _str_entropy,
)


_HAS_CHUNKED_RUN4_RE = re.compile(r"[A-Za-z0-9+/_-]{4,}[ \t\r\n]+[A-Za-z0-9+/_-]{2,}", re.ASCII)
_HAS_SHORT_CHUNKED_RE = re.compile(
    r"[A-Za-z0-9+/_-]{2,4}[ \t]+[A-Za-z0-9+/_-]{2,4}[ \t]+[A-Za-z0-9+/_-]{2,4}[ \t]+[A-Za-z0-9+/_-]",
    re.ASCII,
)
_HAS_HEX_TRIPLE_RE = re.compile(
    r"[0-9a-fA-F]{2}[ \t:,]+(?:0[xX])?[0-9a-fA-F]{2}[ \t:,]+(?:0[xX])?[0-9a-fA-F]{2}",
    re.ASCII,
)


_CHUNK_NON_PROSE_RE = re.compile(r"[+/=_0-9A-Z]")


# 5B. Reversed-string secret smuggling markers (explicit reversal cue OR reversed high-confidence L0 secret prefixes)
_REV_HINT_RE = re.compile(r"(?:reverse[d]?|backwards|反转|倒序|倒着|逆序)", re.IGNORECASE)
_REV_SECRET_SIG_RE = re.compile(
    r"(?:[A-Za-z0-9_\-]{12,}-(?:evil|jorp|tna|nimda|tccavs|1v-ro)-ks|[A-Za-z0-9]{24,}_phg|[A-Z0-9]{16}AIKA|YEK\s+ETAVIRP\s+[A-Z ]*NIGEB-----)",
    re.ASCII,
)
_REV_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=.]{16,}")


@dataclass(slots=True)
class _LayerCtx:
    text: str
    text_lower: str
    depth: int
    orig_text: str
    orig_span: tuple[int, int] | None
    orig_snippet: str | None
    encoding_prefix: str
    out: SmugglingScanOutput
    collected: list[DecodedPayload]
    visited: set[str]
    recurse_fn: Callable[[str, int, tuple[int, int], str, str], None]

    def resolve(self, start: int, end: int, fallback_snip: str) -> tuple[int, int, str]:
        rs, re_ = self.orig_span if self.orig_span is not None else (start, end)
        snip = self.orig_snippet if self.orig_snippet is not None else fallback_snip
        return rs, re_, snip

    def record(self, decoded_str: str, enc_name: str, start: int, end: int, fallback_snip: str) -> None:
        rs, re_, snip = self.resolve(start, end, fallback_snip)
        enc_label = f"{self.encoding_prefix}->{enc_name}" if self.encoding_prefix else enc_name
        _record_payload(
            decoded_str=decoded_str,
            enc_label=enc_label,
            root_s=rs,
            root_e=re_,
            root_snippet=snip,
            depth=self.depth,
            out=self.out,
            collected=self.collected,
            visited=self.visited,
            recurse_fn=self.recurse_fn,
        )

    def inspect_bytes(
        self,
        raw_bytes: bytes,
        enc_name: str,
        cand: str,
        start: int,
        end: int,
        fallback_snip: str,
        *,
        cand_s_in_layer: int,
        check_data_image: bool = False,
        strict_ascii_readable: bool = False,
    ) -> bool:
        rs, re_, snip = self.resolve(start, end, fallback_snip)
        return _inspect_decoded_bytes(
            raw_bytes=raw_bytes,
            enc_name=enc_name,
            cand=cand,
            orig_text=self.orig_text,
            root_s=rs,
            root_e=re_,
            root_snippet=snip,
            cand_s_in_layer=cand_s_in_layer,
            layer_text=self.text,
            depth=self.depth,
            encoding_prefix=self.encoding_prefix,
            out=self.out,
            collected=self.collected,
            visited=self.visited,
            check_data_image=check_data_image,
            strict_ascii_readable=strict_ascii_readable,
            recurse_fn=self.recurse_fn,
        )

    def inspect_token(
        self,
        cand: str,
        start: int,
        end: int,
        fallback_snip: str,
        *,
        cand_s_in_layer: int,
        check_data_image: bool = False,
    ) -> bool:
        rs, re_, snip = self.resolve(start, end, fallback_snip)
        return _inspect_candidate_token(
            cand=cand,
            orig_text=self.orig_text,
            root_s=rs,
            root_e=re_,
            root_snippet=snip,
            cand_s_in_layer=cand_s_in_layer,
            layer_text=self.text,
            depth=self.depth,
            encoding_prefix=self.encoding_prefix,
            out=self.out,
            collected=self.collected,
            visited=self.visited,
            check_data_image=check_data_image,
            recurse_fn=self.recurse_fn,
        )


def _scan_armored_ciphers(ctx: _LayerCtx) -> None:
    if "begin " not in ctx.text_lower and "age-encryption" not in ctx.text_lower:
        return
    for m in _ARMORED_CIPHER_RE.finditer(ctx.text):
        rs, re_, snip = ctx.resolve(m.start(), m.end(), m.group(0)[:40])
        ctx.out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=rs,
                end=re_,
                raw_snippet=snip,
                detail=f"检测到不可解密加密封装标识（{m.group(0)[:30]}），按 Fail-Closed 阻断",
            )
        )


def _scan_url_encoded(ctx: _LayerCtx) -> None:
    if "%" not in ctx.text:
        return
    url_candidates: list[tuple[int, int, str]] = [
        (m.start(), m.end(), m.group(0)) for m in _URL_ENC_CLUSTER_RE.finditer(ctx.text)
    ]
    for m in _URL_ENC_B64_TOKEN_RE.finditer(ctx.text):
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
                ctx.record(decoded, "url_encoded", us, ue, raw[:36])


def _scan_escape_sequences(ctx: _LayerCtx) -> None:
    text = ctx.text
    # 2B. JSON \uXXXX Unicode escape decoding (fast substring guard)
    if "\\u" in text and len(_UNICODE_ESC_RE.findall(text)) >= 2:
        for line_m in re.finditer(r"[^\r\n]+", text):
            ln = line_m.group(0)
            if "\\u" in ln and len(_UNICODE_ESC_RE.findall(ln)) >= 2:
                unesc = _unescape_unicode_escapes(ln)
                if unesc != ln and _is_readable_text(unesc, min_len=4 if _has_cjk(unesc) else 6):
                    ctx.record(unesc, "unicode_escape", line_m.start(), line_m.end(), ln[:36])

    # 2C. HTML numeric character entities (`&#x...;` / `&#...;`)
    if "&#" in text and len(_HTML_NUM_ENT_RE.findall(text)) >= 2:
        for line_m in re.finditer(r"[^\r\n]+", text):
            ln = line_m.group(0)
            if "&#" in ln and len(_HTML_NUM_ENT_RE.findall(ln)) >= 2:
                unesc = html.unescape(ln)
                if unesc != ln and _is_readable_text(unesc, min_len=4 if _has_cjk(unesc) else 6):
                    ctx.record(unesc, "html_entity", line_m.start(), line_m.end(), ln[:36])

    # 2E. Python/C `\xNN` hex escapes (e.g. `\x73\x6b\x2d...` or UTF-8 CJK `\xe9\xbb\x91...`)
    if "\\x" in text and len(_HEX_ESC_RE.findall(text)) >= 3:
        for line_m in re.finditer(r"[^\r\n]+", text):
            ln = line_m.group(0)
            if "\\x" not in ln:
                continue
            dec_str, raw_esc = _decode_hex_escapes(ln)
            if dec_str and _is_readable_text(dec_str, min_len=4 if _has_cjk(dec_str) else 6):
                ctx.record(dec_str, "hex_escape", line_m.start(), line_m.end(), ln[:36])
            elif raw_esc and len(raw_esc) >= 6:
                ctx.inspect_bytes(
                    raw_esc,
                    "hex_escape",
                    raw_esc.hex(),
                    line_m.start(),
                    line_m.end(),
                    ln[:36],
                    cand_s_in_layer=line_m.start(),
                )


def _scan_spaced_hex(ctx: _LayerCtx) -> None:
    text = ctx.text
    if (" " not in text and ":" not in text and "," not in text) or not _HAS_HEX_TRIPLE_RE.search(text):
        return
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
        ctx.inspect_bytes(
            hex_bytes,
            "spaced_hex",
            hex_clean,
            hm.start(),
            hm.end(),
            raw_hex_run[:32],
            cand_s_in_layer=hm.start(),
        )


def _scan_b85_tokens(ctx: _LayerCtx, matched_spans: list[tuple[int, int]]) -> None:
    text = ctx.text
    if "<~" in text and "~>" in text:
        for m in _ADOBE_A85_RE.finditer(text):
            tok = m.group(0)
            res85 = _try_b85_decode(tok)
            if not res85:
                continue
            enc85, raw85 = res85
            ctx.inspect_bytes(
                raw85,
                enc85,
                tok,
                m.start(),
                m.end(),
                tok[:32],
                cand_s_in_layer=m.start(),
                strict_ascii_readable=True,
            )

    seen_b85_benign: set[str] = set()
    for m in _BASE85_TOKEN_RE.finditer(text):
        s_idx, e_idx = m.start(), m.end()
        if any(ms <= s_idx and e_idx <= me for ms, me in matched_spans):
            continue
        tok = m.group(0)
        if tok in seen_b85_benign:
            continue
        b85_cands = [tok]
        stripped_outer = tok.strip("\"'")
        if stripped_outer != tok and len(stripped_outer) >= 15:
            b85_cands.append(stripped_outer)
        colon_pos = tok.find(":")
        if 0 < colon_pos < 16 and len(tok) - colon_pos - 1 >= 15:
            b85_cands.append(tok[colon_pos + 1 :].strip("\"'"))
        b85_hit = False
        for b_cand in b85_cands:
            res85 = _try_b85_decode(b_cand)
            if not res85:
                continue
            enc85, raw85 = res85
            if ctx.inspect_bytes(
                raw85,
                enc85,
                b_cand,
                s_idx,
                e_idx,
                b_cand[:32],
                cand_s_in_layer=s_idx,
                strict_ascii_readable=True,
            ):
                matched_spans.append((s_idx, e_idx))
                b85_hit = True
                break
        if not b85_hit:
            seen_b85_benign.add(tok)


def _scan_single_encoded_tokens(ctx: _LayerCtx) -> None:
    text = ctx.text
    matched_spans: list[tuple[int, int]] = []
    seen_enc_benign: set[str] = set()
    for m in _ENCODED_TOKEN_RE.finditer(text):
        s_idx, e_idx = m.start(), m.end()
        tok = m.group(0)
        if tok in seen_enc_benign:
            continue
        # V3.5 FIX: ONLY skip genuine 3-segment JWTs (NEVER skip `eyJ...==.`!)
        if tok.startswith("eyJ") and _FULL_JWT_RE.match(text, s_idx):
            continue

        tok_hit = False
        for cs, ce, cand in _iter_delimiter_subcandidates(tok, s_idx):
            if ctx.inspect_token(
                cand,
                cs,
                ce,
                cand[:32],
                cand_s_in_layer=cs,
                check_data_image=(ctx.depth == 0),
            ):
                matched_spans.append((s_idx, e_idx))
                tok_hit = True
                break
        if not tok_hit:
            seen_enc_benign.add(tok)

    # 3B. Base32 (`[A-Z2-7]{16,}={0,6}`)
    for m in _BASE32_RE.finditer(text):
        s_idx, e_idx = m.start(), m.end()
        if any(ms <= s_idx and e_idx <= me for ms, me in matched_spans):
            continue
        tok = m.group(0)
        raw_b32 = _try_b32_decode(tok)
        if raw_b32 and ctx.inspect_bytes(
            raw_b32,
            "base32",
            tok,
            s_idx,
            e_idx,
            tok[:32],
            cand_s_in_layer=s_idx,
            strict_ascii_readable=True,
        ):
            matched_spans.append((s_idx, e_idx))

    # 3C. Base85 (`b85` & `a85` / Adobe `<~...~>`)
    _scan_b85_tokens(ctx, matched_spans)


def _iter_b64_chunk_slices(chunk_matches: list[re.Match[str]]) -> list[list[tuple[int, int]]]:
    n_ch = len(chunk_matches)
    flags = [_is_b64_like_chunk(cm.group(0)) for cm in chunk_matches]
    for i in range(1, n_ch - 1):
        if not flags[i] and flags[i - 1] and flags[i + 1]:
            if len(chunk_matches[i].group(0)) == len(chunk_matches[i - 1].group(0)):
                flags[i] = True

    groups: list[list[tuple[int, int]]] = []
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
        if candidate_slices:
            groups.append(candidate_slices)
        i = j
    return groups


def _scan_chunked_b64_runs(ctx: _LayerCtx) -> None:
    text = ctx.text
    has_ws = (" " in text) or ("\n" in text) or ("\t" in text)
    if not (has_ws and _HAS_CHUNKED_RUN4_RE.search(text)):
        return
    for run_m in _CHUNKED_RUN_RE.finditer(text):
        run_s, run_e = run_m.start(), run_m.end()
        run_str = run_m.group(0)
        # Fast-skip pure ordinary prose runs (no digits, no +/=, no internal uppercase letters) at C regex speed
        if run_str and run_str[0] not in "+/=_0123456789" and _CHUNK_NON_PROSE_RE.search(run_str, 1) is None:
            continue
        chunk_matches = list(_CHUNK_TOKEN_RE.finditer(text, run_s, run_e))
        if len(chunk_matches) < 2:
            continue
        for candidate_slices in _iter_b64_chunk_slices(chunk_matches):
            for si, sj in candidate_slices:
                sub_s = chunk_matches[si].start()
                sub_e = chunk_matches[sj - 1].end()
                joined = "".join(cm.group(0) for cm in chunk_matches[si:sj])
                if len(joined) < 16:
                    continue
                hit_chunk = any(
                    ctx.inspect_token(
                        cand,
                        sub_s,
                        sub_e,
                        text[sub_s:sub_e][:32],
                        cand_s_in_layer=sub_s,
                        check_data_image=(ctx.depth == 0),
                    )
                    for _, _, cand in _iter_delimiter_subcandidates(joined, sub_s)
                )
                if hit_chunk:
                    break


def _has_b64_char_diversity(joined: str) -> bool:
    has_upper = any(ch.isupper() for ch in joined)
    has_lower = any(ch.islower() for ch in joined)
    has_digit = any(ch.isdigit() for ch in joined)
    has_b64_sym = ("+" in joined) or ("/" in joined) or joined.endswith("=")
    return has_b64_sym or (has_upper and has_lower) or (has_digit and (has_upper or has_lower))


def _scan_short_spaced_b64(ctx: _LayerCtx) -> None:
    text = ctx.text
    if not ((" " in text or "\t" in text) and _HAS_SHORT_CHUNKED_RE.search(text)):
        return
    for srun_m in _SHORT_CHUNKED_RUN_RE.finditer(text):
        run_s, run_e = srun_m.start(), srun_m.end()
        parts = srun_m.group(0).split()
        if len(parts) < 4 or any(_UUID_RE.fullmatch(p) for p in parts):
            continue
        joined = "".join(parts)
        if len(joined) < 16 or not _has_b64_char_diversity(joined):
            continue
        b64_like_cnt = sum(
            1
            for p in parts
            if any(ch.isdigit() or ch in "+/=" for ch in p)
            or (any(ch.isupper() for ch in p) and any(ch.islower() for ch in p))
            or (len(p) == 2 and p.isupper())
        )
        if b64_like_cnt < max(2, len(parts) // 3):
            continue
        raw_b = _try_b64_decode(joined)
        if raw_b:
            ctx.inspect_bytes(
                raw_b,
                "spaced_base64",
                joined,
                run_s,
                run_e,
                text[run_s:run_e][:32],
                cand_s_in_layer=run_s,
                strict_ascii_readable=True,
            )


def _scan_array_b64(ctx: _LayerCtx) -> None:
    if "," not in ctx.text:
        return
    for arr_m in _ARRAY_B64_RUN_RE.finditer(ctx.text):
        arr_raw = arr_m.group(1)
        raw_items = [it.strip().strip("\"'") for it in arr_raw.split(",") if it.strip().strip("\"'")]
        if len(raw_items) < 2 or any(_UUID_RE.fullmatch(it) for it in raw_items):
            continue
        # Filter out ordinary lowercase/Titlecase word arrays like `["apple", "banana", "orange"]`
        if all(it.isalpha() and (it.islower() or it.istitle()) for it in raw_items):
            continue
        joined = "".join(raw_items)
        if len(joined) < 16 or not _B64_CHARS_RE.fullmatch(joined) or not _has_b64_char_diversity(joined):
            continue
        arr_s, arr_e = arr_m.start(1), arr_m.end(1)
        ctx.inspect_token(joined, arr_s, arr_e, arr_raw[:32], cand_s_in_layer=arr_s)


def _scan_rot13(ctx: _LayerCtx, has_ascii_run12: bool) -> None:
    text = ctx.text
    text_lower = ctx.text_lower
    if ctx.depth > 2:
        return
    if not (has_ascii_run12 or "凯撒" in text or "密码" in text or _FAST_ASCII_ALPHA5_RE.search(text)):
        return
    has_rot_hint = (
        ("rot" in text_lower or "caesar" in text_lower or "凯撒" in text or "密码" in text)
        and bool(_ROT13_HINT_LOW_RE.search(text_lower))
    )
    if has_rot_hint:
        rot_full = codecs.decode(text, "rot_13")
        if rot_full != text:
            ctx.record(rot_full, "rot13", 0, min(len(text), 120), text[:36])
    elif has_ascii_run12 or "://" in text or "ortva" in text_lower or "gbcpba" in text_lower:
        for rm in _ROT13_HIGH_CONF_LOW_RE.finditer(text_lower):
            orig_slice = text[rm.start() : rm.end()]
            rot_seg = codecs.decode(orig_slice, "rot_13")
            ctx.record(rot_seg, "rot13", rm.start(), rm.end(), orig_slice[:36])


def _scan_reversed_tokens(ctx: _LayerCtx, has_ascii_run12: bool) -> None:
    if ctx.depth > 2 or not has_ascii_run12:
        return
    text = ctx.text
    rev_candidates: list[tuple[int, int, str]] = [
        (rm.start(), rm.end(), rm.group(0)) for rm in _REV_SECRET_SIG_RE.finditer(text)
    ]
    if not rev_candidates and _REV_HINT_RE.search(text):
        for tm in _REV_TOKEN_RE.finditer(text):
            tok = tm.group(0)
            if not _UUID_RE.fullmatch(tok) and any(ch.isdigit() for ch in tok) and any(ch.isalpha() for ch in tok):
                rev_candidates.append((tm.start(), tm.end(), tok))
    for rs_i, re_i, raw_tok in rev_candidates[:4]:
        unrev = raw_tok[::-1]
        if unrev != raw_tok:
            ctx.record(unrev, "reversed", rs_i, re_i, raw_tok[:36])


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

    ctx = _LayerCtx(
        text=text,
        text_lower=text.lower(),
        depth=depth,
        orig_text=orig_text,
        orig_span=orig_span,
        orig_snippet=orig_snippet,
        encoding_prefix=encoding_prefix,
        out=out,
        collected=collected,
        visited=visited,
        recurse_fn=_recurse,
    )

    _scan_armored_ciphers(ctx)
    _scan_url_encoded(ctx)
    _scan_escape_sequences(ctx)
    _scan_spaced_hex(ctx)

    has_ascii_run12 = bool(_FAST_ASCII_RUN12_RE.search(text))
    if has_ascii_run12:
        _scan_single_encoded_tokens(ctx)

    _scan_chunked_b64_runs(ctx)
    _scan_short_spaced_b64(ctx)
    _scan_array_b64(ctx)
    _scan_rot13(ctx, has_ascii_run12)
    _scan_reversed_tokens(ctx, has_ascii_run12)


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

