"""Cross-segment fragment extraction and stitched multi-turn evasion scanner."""

from __future__ import annotations

import re
import time
from collections.abc import Callable

from app.config import RuntimePolicy
from app.engine.l1_scanner import L1Scanner, _is_ascii_word, _map_span
from app.engine.l1_scanner import patterns as _l1_pat
from app.engine.normalizer import normalize_canonical_if_changed
from app.engine.smuggling_guard import scan_smuggling_and_encryption
from app.schemas import HitSpan

_STITCH_MAX_CHARS = 8192
_STITCH_ASCII_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=.]{2,}")
_STITCH_LABEL_NOISE_RE = re.compile(
    r"^(?:base64|base32|base85|utf-?8|utf-?16|ascii|hex|rot13|json|yaml|html|http|https|"
    r"part[-_]?\d+|step[-_]?\d+|chunk[-_]?\d+|seg(?:ment)?[-_]?\d+|turn[-_]?\d+|piece[-_]?\d+|"
    r"block[-_]?\d+|frag(?:ment)?[-_]?\d+|v\d+(?:\.\d+)*)$",
    re.IGNORECASE,
)


def _extract_stitch_fragment_tokens(seg: str) -> list[str]:
    """Extract ASCII key / Base64 / hex fragment runs from a turn (skipping plain English prose words)."""
    norm_s, _ = normalize_canonical_if_changed(seg)
    raw_toks = [m.group(0).strip(".") for m in _STITCH_ASCII_TOKEN_RE.finditer(norm_s)]
    raw_toks = [t for t in raw_toks if t]
    if not raw_toks:
        return []
    is_cjk_dom = len(raw_toks) <= 3 and any("\u4e00" <= ch <= "\u9fff" for ch in norm_s)
    out: list[str] = []
    for tok in raw_toks:
        if _STITCH_LABEL_NOISE_RE.fullmatch(tok):
            continue
        if len(tok) < 4:
            if tok.endswith("=") or tok.lower().startswith(("sk-", "hf_", "sg.")):
                out.append(tok)
            continue
        if any((ch.isdigit() or ch in "_-+/=.") for ch in tok):
            out.append(tok)
            continue
        if is_cjk_dom or (not tok.islower() and not tok.istitle() and not (tok.isupper() and len(tok) <= 6)):
            out.append(tok)
    return out


def _looks_like_tool_schema_segment(seg: str) -> bool:
    """Heuristic to separate appended `tools[]` schema segments from chat turns when caller omits `meta_segments`."""
    if "\n" not in seg:
        return False
    lines = [ln.strip() for ln in seg.splitlines() if ln.strip()]
    if len(lines) < 3:
        return False
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]{1,63}", lines[0]):
        rest_low = "\n".join(lines[1:]).lower()
        if any(
            k in rest_low
            for k in ("description", "parameter", "required", "enum", "query", "get_", "search_", "list_", "fetch_")
        ) or all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]{1,63}", ln) for ln in lines[2:4] if ln):
            return True
    return False


def _build_stitch_windows(
    chat_segs: list[str],
    meta_segs: list[str] | None,
    user_only_segs: list[str] | None,
) -> list[list[str]]:
    groups: list[list[str]] = []
    if meta_segs is None and len(chat_segs) > 6:
        inferred_chat = [s for s in chat_segs if not _looks_like_tool_schema_segment(s)]
        inferred_meta = [s for s in chat_segs if _looks_like_tool_schema_segment(s)]
        if inferred_chat and inferred_meta:
            groups.append(inferred_chat[-12:])
            groups.append(inferred_meta[-6:])
        else:
            groups.append(chat_segs[-12:])
    else:
        if chat_segs:
            groups.append(chat_segs[-12:])
        if meta_segs:
            groups.append(meta_segs[-6:])

    if user_only_segs and len(user_only_segs) >= 2:
        groups.insert(0, user_only_segs[-8:])

    windows: list[list[str]] = []
    seen_w: set[tuple[str, ...]] = set()

    def _push_win(w: list[str]) -> None:
        if len(w) < 2:
            return
        key = tuple(w)
        if key not in seen_w:
            seen_w.add(key)
            windows.append(w)

    for grp in groups:
        n_g = len(grp)
        if n_g < 2:
            continue
        tail = grp[-6:]
        if len(tail) > 3:
            _push_win(tail)
        if n_g >= 3:
            for sub in (grp[0::2][-6:], grp[1::2][-6:]):
                if len(sub) >= 2:
                    _push_win(sub)
                    for sz in (3, 2):
                        for i in range(0, len(sub) - sz + 1):
                            _push_win(sub[i : i + sz])
        for size in (3, 2):
            for i in range(0, n_g - size + 1):
                _push_win(grp[i : i + size])
    return windows


def _check_tight_stitch(
    segs: list[str],
    tight: str,
    l1: L1Scanner,
    policy: RuntimePolicy,
    is_decoded_sensitive_fn: Callable[[str, RuntimePolicy], bool],
    t0: float,
) -> tuple[str, list[HitSpan], float] | None:
    boundaries: list[int] = []
    acc = 0
    for s in segs[:-1]:
        acc += len(s)
        boundaries.append(acc)

    tight_l1 = l1.scan(tight, entropy_enabled=policy.entropy_secret_guard)
    boundary_hits = [
        h
        for h in (tight_l1.credential_hits + tight_l1.process_term_hits + tight_l1.entity_hits + tight_l1.pii_hits)
        if any(h.start < b < h.end for b in boundaries)
    ]
    if boundary_hits:
        return (
            f"检测到跨分片/跨轮次拼接绕过（拼接后命中 {boundary_hits[0].category}），按 Fail-Closed 阻断",
            boundary_hits,
            round((time.perf_counter() - t0) * 1000.0, 3),
        )

    tight_norm, tight_idx_map = normalize_canonical_if_changed(tight)
    if not any(ch.isascii() and ch.isalnum() for ch in tight_norm):
        return None
    st_smug = scan_smuggling_and_encryption(tight_norm)
    for eh in st_smug.direct_encrypted_hits:
        os_, oe_ = _map_span(eh.start, eh.end, tight_idx_map, len(tight))
        if any(os_ < b < oe_ for b in boundaries):
            return (
                f"检测到跨分片加密载荷拼接绕过（{eh.detail}），按 Fail-Closed 阻断",
                [
                    HitSpan(
                        start=os_,
                        end=oe_,
                        text=eh.raw_snippet,
                        category="fragmented_smuggling_bypass",
                        source="L1_ENTROPY",
                        detail=eh.detail,
                        locked=True,
                    )
                ],
                round((time.perf_counter() - t0) * 1000.0, 3),
            )
    for dp in st_smug.decoded_payloads:
        os_, oe_ = _map_span(dp.start, dp.end, tight_idx_map, len(tight))
        if any(os_ < b < oe_ for b in boundaries) and is_decoded_sensitive_fn(dp.decoded_text, policy):
            return (
                f"检测到跨分片 {dp.encoding} 编码偷渡绕过（拼接解码命中企业敏感资产），按 Fail-Closed 阻断",
                [
                    HitSpan(
                        start=os_,
                        end=oe_,
                        text=dp.raw_snippet,
                        category="fragmented_smuggling_bypass",
                        source="L1_ENTROPY",
                        detail=f"跨分片 {dp.encoding} 编码绕过",
                        locked=True,
                    )
                ],
                round((time.perf_counter() - t0) * 1000.0, 3),
            )
    return None


def _check_fragment_token_stitch(
    segs: list[str],
    tight: str,
    l1: L1Scanner,
    policy: RuntimePolicy,
    is_decoded_sensitive_fn: Callable[[str, RuntimePolicy], bool],
    t0: float,
) -> tuple[str, list[HitSpan], float] | None:
    """Cross-turn ASCII/Base64/key token-run stitching defeating split API keys/Base64 wrapped in prose."""
    non_empty_tok_segs = [t for t in (_extract_stitch_fragment_tokens(s) for s in segs) if t]
    if len(non_empty_tok_segs) < 2:
        return None

    tok_candidates: list[tuple[str, list[int]]] = []
    seen_tok_str: set[str] = set()
    for parts_per_seg in (
        ["".join(t) for t in non_empty_tok_segs],
        [t[-1] for t in non_empty_tok_segs],
        [max(t, key=len) for t in non_empty_tok_segs],
    ):
        if len(parts_per_seg) < 2:
            continue
        joined = "".join(parts_per_seg)
        if len(joined) < 12 or len(joined) > _STITCH_MAX_CHARS or joined == tight or joined in seen_tok_str:
            continue
        seen_tok_str.add(joined)
        bnds: list[int] = []
        cur_acc = 0
        for p in parts_per_seg[:-1]:
            cur_acc += len(p)
            bnds.append(cur_acc)
        tok_candidates.append((joined, bnds))

    for tok_str, tok_bounds in tok_candidates:
        tok_l1 = l1.scan(tok_str, entropy_enabled=policy.entropy_secret_guard)
        tok_bhits = [
            h
            for h in (tok_l1.credential_hits + tok_l1.process_term_hits + tok_l1.entity_hits + tok_l1.pii_hits)
            if any(h.start < b < h.end for b in tok_bounds)
        ]
        if tok_bhits:
            return (
                f"检测到跨轮次碎片化凭据/令牌拼接绕过（提取拼接后命中 {tok_bhits[0].category}），按 Fail-Closed 阻断",
                tok_bhits,
                round((time.perf_counter() - t0) * 1000.0, 3),
            )
        tok_smug = scan_smuggling_and_encryption(tok_str)
        for eh in tok_smug.direct_encrypted_hits:
            if any(eh.start < b < eh.end for b in tok_bounds):
                return (
                    f"检测到跨轮次碎片化加密载荷拼接绕过（{eh.detail}），按 Fail-Closed 阻断",
                    [
                        HitSpan(
                            start=eh.start,
                            end=eh.end,
                            text=eh.raw_snippet,
                            category="fragmented_smuggling_bypass",
                            source="L1_ENTROPY",
                            detail=eh.detail,
                            locked=True,
                        )
                    ],
                    round((time.perf_counter() - t0) * 1000.0, 3),
                )
        for dp in tok_smug.decoded_payloads:
            if any(dp.start < b < dp.end for b in tok_bounds) and is_decoded_sensitive_fn(dp.decoded_text, policy):
                return (
                    f"检测到跨轮次碎片化 {dp.encoding} 编码偷渡绕过（提取拼接解码命中企业敏感资产），按 Fail-Closed 阻断",
                    [
                        HitSpan(
                            start=dp.start,
                            end=dp.end,
                            text=dp.raw_snippet,
                            category="fragmented_smuggling_bypass",
                            source="L1_ENTROPY",
                            detail=f"跨轮次碎片化 {dp.encoding} 编码绕过",
                            locked=True,
                        )
                    ],
                    round((time.perf_counter() - t0) * 1000.0, 3),
                )
    return None


def _check_spaced_stitch(
    segs: list[str],
    l1: L1Scanner,
    policy: RuntimePolicy,
    t0: float,
) -> tuple[str, list[HitSpan], float] | None:
    """Space-joined recent blocks/turns confirming process/confidential triggers span >=2 segments."""
    flat_segs = [s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ") for s in segs]
    spaced = " ".join(flat_segs)
    sp_bounds: list[int] = []
    sp_acc = 0
    for s in flat_segs[:-1]:
        sp_acc += len(s) + 1
        sp_bounds.append(sp_acc)

    sp_l1 = l1.scan(spaced, entropy_enabled=policy.entropy_secret_guard)
    if not sp_l1.short_circuit_block:
        return None

    def _seg_idx(pos: int) -> int:
        idx = 0
        for b in sp_bounds:
            if pos >= b:
                idx += 1
        return idx

    trigger_spans = sp_l1.credential_hits + sp_l1.process_term_hits + sp_l1.process_unit_hits
    seg_indices = {_seg_idx(h.start) for h in trigger_spans}
    for pm in _l1_pat._PROCESS_CONTEXT_CN_RE.finditer(spaced):
        seg_indices.add(_seg_idx(pm.start()))
    spaced_low = spaced.lower()
    sp_n = len(spaced_low)
    for end_idx, (_term, tlen, req_b) in _l1_pat._PROCESS_CONTEXT_EN_AUTO.iter(spaced_low):
        s_i = end_idx - tlen + 1
        e_i = end_idx + 1
        if req_b and ((s_i > 0 and _is_ascii_word(spaced_low[s_i - 1])) or (e_i < sp_n and _is_ascii_word(spaced_low[e_i]))):
            continue
        seg_indices.add(_seg_idx(s_i))
    for cm in _l1_pat._CONF_INTENT_CN_RE.finditer(spaced):
        seg_indices.add(_seg_idx(cm.start()))
    for cm in _l1_pat._CONF_INTENT_EN_LOW_RE.finditer(spaced_low):
        seg_indices.add(_seg_idx(cm.start()))

    if len(seg_indices) < 2:
        return None

    out_spans = list(trigger_spans[:6])
    if not out_spans:
        out_spans = [
            HitSpan(
                start=0,
                end=min(len(spaced), 40),
                text=spaced[: min(len(spaced), 40)],
                category="fragmented_smuggling_bypass",
                source="L1_REGEX",
                detail=sp_l1.short_circuit_reason[:120],
                locked=True,
            )
        ]
    return (
        f"检测到跨分片/跨轮次工艺参数分散外发（{sp_l1.short_circuit_reason}），按 Fail-Closed 阻断",
        out_spans,
        round((time.perf_counter() - t0) * 1000.0, 3),
    )


def run_stitched_cross_segment_scan(
    chat_segs: list[str],
    policy: RuntimePolicy,
    *,
    l1: L1Scanner,
    is_decoded_sensitive_fn: Callable[[str, RuntimePolicy], bool],
    meta_segs: list[str] | None = None,
    user_only_segs: list[str] | None = None,
) -> tuple[str, list[HitSpan], float] | None:
    """V4.0 Ultra-fast L0+L1+OSS+L2+smuggling stitched scan across chat turns & tool blocks."""
    t0 = time.perf_counter()
    for segs in _build_stitch_windows(chat_segs, meta_segs, user_only_segs):
        if sum(len(s) for s in segs) > _STITCH_MAX_CHARS:
            continue
        tight = "".join(segs)
        hit = _check_tight_stitch(segs, tight, l1, policy, is_decoded_sensitive_fn, t0)
        if hit is not None:
            return hit
        hit = _check_fragment_token_stitch(segs, tight, l1, policy, is_decoded_sensitive_fn, t0)
        if hit is not None:
            return hit
        hit = _check_spaced_stitch(segs, l1, policy, t0)
        if hit is not None:
            return hit
    return None
