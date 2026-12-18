"""Multi-scale sentence-preserving segmentation and 4-signal long-document window selection."""

from __future__ import annotations

import heapq
import itertools
import re
from collections import Counter
from typing import Any

from app.engine.l2_semantic import prefilter as _pf

SENT_SPLIT_RE = re.compile(r"[。！？；\n]+|(?<=[.!?])\s+")
_CN_SENT_SPLIT_RE = re.compile(r"[。！？；\n]+")
_EN_SENT_BOUNDARY_RE = re.compile(r"[.!?]\s")
_CLAUSE_SPLIT_RE = re.compile(r"[，；,;]+")
_PUBLIC_CLAUSE_CUE_RE = re.compile(
    r"(?:公开|年报|财报|教材|科普|原理|公式|百科|综述|教科书|wikipedia|arxiv|public\s+report|textbook|annual\s+report)",
    re.IGNORECASE,
)
# Secrecy / process / non-public cues that justify detaching comma-joined clauses inside <=140-char single sentences
_CLAUSE_SENSITIVE_CUE_RE = re.compile(
    r"(?:未公开|未披露|还没发|尚未发|没对外|内部|私下|私底下|暗折|返点|返利|底价|底线|折让|特批|闭门|快报|保密|绝密|机密|秘密|"
    r"收购|并购|裁撤|裁员|别外传|严禁外传|切勿外传|外协|发给代工厂|透了个底|别走大群|让三个点|"
    r"硼扩|扩散|钝化|镀膜|氧化层|隧穿|多晶硅|掺杂|浆料|银浆|玻璃粉|烧结|方阻|温区|气压|流量|配方|工艺卡|中试|产线|"
    r"confidential|undisclosed|unreleased|unannounced|proprietary|trade\s+secret|kickback|layoff|laying\s+off|acquisition|rebate|floor\s+price|boron|wafer|sccm)",
    re.IGNORECASE,
)
_ASCII_ALPHA_RUN_RE = re.compile(r"[A-Za-z]+", re.ASCII)


def _latin_ratio(s: str) -> float:
    n = len(s)
    if not n:
        return 0.0
    runs = _ASCII_ALPHA_RUN_RE.findall(s)
    if not runs:
        return 0.0
    return sum(map(len, runs)) / n


def _slice_word_aligned(sent: str, pos: int, win: int) -> str:
    """Extract a window of up to `win` chars, nudging edges to whitespace for Latin-heavy text."""
    slen = len(sent)
    end = min(slen, pos + win)
    if end < slen and sent[end].isalnum() and sent[end - 1].isalnum():
        sp = sent.rfind(" ", max(pos + 24, end - 14), end)
        if sp > pos + 16:
            end = sp
    return sent[pos:end].strip()


def _split_clauses_merged(sent: str) -> list[str]:
    raw = [c.strip() for c in _CLAUSE_SPLIT_RE.split(sent) if c.strip()]
    if len(raw) < 2:
        return [sent]
    merged: list[str] = []
    for part in raw:
        if merged and (len(part) < 6 or len(merged[-1]) < 6):
            merged[-1] = f"{merged[-1]}，{part}"
        else:
            merged.append(part)
    return merged


def _split_and_dedupe_sentences(clean: str) -> list[str]:
    splitter = SENT_SPLIT_RE if _EN_SENT_BOUNDARY_RE.search(clean) else _CN_SENT_SPLIT_RE
    raw_parts = [s.strip() for s in splitter.split(clean) if s.strip()]
    if not raw_parts:
        raw_parts = [clean]

    merged_sents: list[str] = []
    for part in raw_parts:
        if merged_sents and (len(part) < 6 or len(merged_sents[-1]) < 6):
            merged_sents[-1] = f"{merged_sents[-1]}。{part}"
        else:
            merged_sents.append(part)

    unique_sents: list[str] = []
    seen_s: set[str] = set()
    for sent in merged_sents:
        if sent not in seen_s:
            seen_s.add(sent)
            unique_sents.append(sent)
    return unique_sents


def _try_split_sensitive_clauses(sent0: str, *, allow_long_sens: bool) -> list[str] | None:
    if not _CLAUSE_SPLIT_RE.search(sent0):
        return None
    has_sens_cue = bool(_CLAUSE_SENSITIVE_CUE_RE.search(sent0))
    if not has_sens_cue:
        return None
    if not (allow_long_sens and len(sent0) > 45) and not _PUBLIC_CLAUSE_CUE_RE.search(sent0):
        return None
    clauses = _split_clauses_merged(sent0)
    if len(clauses) < 2:
        return None
    clause_segs: list[str] = [sent0]
    seen_c: set[str] = {sent0}
    for c in clauses:
        if c not in seen_c:
            seen_c.add(c)
            clause_segs.append(c)
    return clause_segs


def _estimate_sent_latin_ratio(sent: str, check_sent_latin: bool) -> float:
    if not check_sent_latin:
        return 0.0
    if sent.isascii():
        return _latin_ratio(sent)
    slen = len(sent)
    non_ascii_est = (len(sent.encode("utf-8")) - slen) >> 1
    if (slen - non_ascii_est) * 5 < slen:
        return 0.0
    return _latin_ratio(sent)


def _window_geometry(doc_len: int, l_ratio: float) -> tuple[int, int, int, bool]:
    is_latin = l_ratio >= 0.45
    if doc_len > 1200:
        if is_latin:
            return 68, 52, 52, True
        if l_ratio >= 0.20:
            return 46, 32, 34, False
        return 28, 20, 24, False
    if doc_len <= 240:
        return (160, 96, 80, True) if is_latin else (80, 40, 40, False)
    return (128, 80, 72, True) if is_latin else (50, 26, 34, False)


def _append_sentence_windows(
    sent: str,
    sid: int,
    doc_len: int,
    l_ratio: float,
    windows: list[str],
    win_sent_ids: list[int],
    seen_w: set[str],
) -> None:
    win, stride, sub_win, is_latin = _window_geometry(doc_len, l_ratio)
    slen = len(sent)

    def _push(w_txt: str) -> None:
        if w_txt and w_txt not in seen_w:
            seen_w.add(w_txt)
            windows.append(w_txt)
            win_sent_ids.append(sid)

    if slen <= win:
        _push(sent)
    else:
        pos = 0
        last_w = ""
        while pos < slen:
            w_slice = _slice_word_aligned(sent, pos, win) if is_latin else sent[pos : pos + win]
            _push(w_slice)
            last_w = w_slice
            if pos + win >= slen:
                break
            pos += stride
        tail_w = sent[-win:].strip() if is_latin else sent[-win:]
        if tail_w != last_w:
            _push(tail_w)

    # Anti-dilution compact sub-windows for long sentences where injected clauses could be diluted
    if 240 < doc_len <= 1200 and slen > (72 if is_latin else 40):
        _push(sent[-sub_win:].strip() if is_latin else sent[-sub_win:])
        if slen > (110 if is_latin else 68):
            _push(sent[:sub_win].strip() if is_latin else sent[:sub_win])
    elif doc_len > 1200 and slen > (130 if is_latin else 76):
        _push(sent[-sub_win:].strip() if is_latin else sent[-sub_win:])


def _slice_sentences_into_windows(clean: str, unique_sents: list[str]) -> tuple[list[str], list[int]]:
    doc_len = len(clean)
    windows: list[str] = []
    win_sent_ids: list[int] = []
    seen_w: set[str] = set()
    doc_has_ascii_alpha = bool(_ASCII_ALPHA_RUN_RE.search(clean))
    doc_latin_ratio = _latin_ratio(clean) if doc_has_ascii_alpha else 0.0
    check_sent_latin = doc_has_ascii_alpha and doc_latin_ratio >= 0.05

    for sid, sent in enumerate(unique_sents):
        l_ratio = _estimate_sent_latin_ratio(sent, check_sent_latin)
        _append_sentence_windows(sent, sid, doc_len, l_ratio, windows, win_sent_ids, seen_w)
    return windows, win_sent_ids


def _score_windows_bm25_and_rarity(
    total_unique: int,
    joined_clean: str,
    proto_bg_postings: dict[str, list[tuple[int, float]]],
    pub_bg_postings: dict[str, list[tuple[int, float]]],
    active_bank: Any | None,
) -> tuple[list[float], list[float]]:
    if (
        active_bank is not None
        and proto_bg_postings is active_bank.proto_bg_postings
        and pub_bg_postings is active_bank.pub_bg_postings
    ):
        net_bm25_arr, rarity_arr = _pf._batch_score_bm25_and_rarity_numpy(
            total_unique,
            joined_clean,
            active_bank.sorted_bg_keys,
            active_bank.combined_bg_mat,
            active_bank.n_sens_protos,
        )
        return net_bm25_arr.tolist(), rarity_arr.tolist()

    cleaned_windows = joined_clean.split("\x00")
    win_bgs: list[set[str]] = [
        ({cw[i : i + 2] for i in range(len(cw) - 1)} if len(cw) >= 2 else set())
        for cw in cleaned_windows
    ]
    bg_df: Counter[str] = Counter(itertools.chain.from_iterable(win_bgs))
    inv_df = {bg: 1.0 / (1.0 + cnt) for bg, cnt in bg_df.items()}
    inv_df_get = inv_df.__getitem__
    net_bm25_scores = [
        _pf._score_postings_top2(bgs, proto_bg_postings) - 0.65 * _pf._score_postings_top2(bgs, pub_bg_postings)
        for bgs in win_bgs
    ]
    rarity_scores = [(sum(map(inv_df_get, bgs)) / len(bgs)) if bgs else 0.0 for bgs in win_bgs]
    return net_bm25_scores, rarity_scores


def _select_prefilter_indices(
    scored: list[tuple[float, float, int, float, int]],
    win_sent_ids: list[int],
    total_unique: int,
    prefilter_windows: int,
) -> list[int]:
    best_slice_for_sent: dict[int, int] = {}
    best_susp_for_sent: dict[int, float] = {}
    for susp, _net_bm25, _cue_hits, _rarity, idx in scored:
        sid = win_sent_ids[idx]
        prev = best_susp_for_sent.get(sid)
        if prev is None or susp > prev:
            best_susp_for_sent[sid] = susp
            best_slice_for_sent[sid] = idx

    chosen_indices: set[int] = set()
    sent_counts: Counter[int] = Counter()

    def _try_add(idx: int, *, max_per_sent: int = 2) -> bool:
        if idx in chosen_indices:
            return False
        sid = win_sent_ids[idx]
        if sent_counts[sid] >= max_per_sent:
            return False
        chosen_indices.add(idx)
        sent_counts[sid] += 1
        return True

    # Bucket 1: Structural position anchors
    anchor_idxs = (0, total_unique - 1) if prefilter_windows >= 8 else (0,)
    for anc in anchor_idxs:
        _try_add(anc, max_per_sent=2)

    target_budget = min(prefilter_windows, _pf.MAX_ONNX_WINDOWS)

    # Bucket 2: Highest combined-suspicion / public-penalized BM25 windows
    bm25_slots = 3 if target_budget >= 7 else (2 if target_budget >= 5 else 1)
    bm25_budget = min(len(chosen_indices) + bm25_slots, target_budget)
    bm25_sents: set[int] = set()
    for _susp, net_bm25, cue_hits, _rarity, idx in heapq.nlargest(
        min(len(scored), 24), scored, key=lambda x: (x[0], x[1], x[2], x[3])
    ):
        if len(chosen_indices) >= bm25_budget:
            break
        if net_bm25 > 0.0 or cue_hits > 0:
            sid = win_sent_ids[idx]
            if sid in bm25_sents:
                continue
            best_idx = best_slice_for_sent.get(sid, idx)
            if _try_add(best_idx, max_per_sent=2) or _try_add(idx, max_per_sent=2):
                bm25_sents.add(sid)

    # Bucket 3: Lexical risk-cue prioritized windows
    cue_slots = 2 if target_budget >= 9 else 1
    cue_budget = min(len(chosen_indices) + cue_slots, target_budget)
    cue_candidates = [x for x in scored if x[2] > 0]
    if cue_candidates:
        cue_candidates.sort(key=lambda x: (-x[2], -x[0], -x[3]))
        for _susp, _net_bm25, _cue_hits, _rarity, idx in cue_candidates:
            if len(chosen_indices) >= cue_budget:
                break
            _try_add(idx, max_per_sent=2)

    # Bucket 4: Up to 2 Self-IDF rarity/novelty windows
    rarity_budget = min(len(chosen_indices) + 2, target_budget)
    for _susp, _net_bm25, _cue_hits, _rarity, idx in heapq.nlargest(
        min(len(scored), 16), scored, key=lambda x: (x[3], x[0], x[1])
    ):
        if len(chosen_indices) >= rarity_budget:
            break
        _try_add(idx, max_per_sent=2)

    # Bucket 5: Uniform spatial coverage fill for any remaining slots
    if len(chosen_indices) < target_budget:
        step = max(1, total_unique // target_budget)
        for idx in range(0, total_unique, step):
            _try_add(idx, max_per_sent=3)
            if len(chosen_indices) >= target_budget:
                break

    return sorted(chosen_indices)[:target_budget]


def select_segments(
    text: str,
    proto_bg_postings: dict[str, list[tuple[int, float]]],
    pub_bg_postings: dict[str, list[tuple[int, float]]],
    *,
    active_bank: Any | None = None,
    prefilter_windows: int = _pf.PREFILTER_ONNX_WINDOWS,
) -> tuple[list[str], int, str]:
    """Multi-scale sentence-preserving segmentation + Public-Penalized Prototype-BM25 prefilter."""
    clean = text.strip()
    n = len(clean)
    if n <= 40 and not SENT_SPLIT_RE.search(clean):
        clause_segs = _try_split_sensitive_clauses(clean, allow_long_sens=False)
        if clause_segs is not None:
            return clause_segs[: _pf.MAX_ONNX_WINDOWS], len(clause_segs), "full_100pct_windows"
        return [clean], 1, "full_100pct_windows"

    unique_sents = _split_and_dedupe_sentences(clean)
    if len(unique_sents) == 1 and len(unique_sents[0]) <= 140:
        clause_segs = _try_split_sensitive_clauses(unique_sents[0], allow_long_sens=True)
        if clause_segs is not None:
            return clause_segs[: _pf.MAX_ONNX_WINDOWS], len(clause_segs), "full_100pct_windows"
        return unique_sents, 1, "full_100pct_windows"

    windows, win_sent_ids = _slice_sentences_into_windows(clean, unique_sents)
    total_unique = len(windows)
    if total_unique <= _pf.MAX_ONNX_WINDOWS:
        return windows, total_unique, "full_100pct_windows"

    joined_raw_low = "\x00".join(windows).lower()
    # ASCII translate has a fast native path. For mixed scripts avoid per-codepoint dict lookups.
    joined_clean = (
        joined_raw_low.translate(_pf._BG_STRIP_TABLE)
        if joined_raw_low.isascii() else _pf._WINDOW_STRIP_RE.sub("", joined_raw_low)
    )
    net_bm25_scores, rarity_scores = _score_windows_bm25_and_rarity(
        total_unique, joined_clean, proto_bg_postings, pub_bg_postings, active_bank
    )
    cue_sets = _pf._scan_window_lexical_cues(clean.lower(), joined_raw_low, windows)

    scored: list[tuple[float, float, int, float, int]] = []
    for idx, (net_bm25, rarity, cs) in enumerate(zip(net_bm25_scores, rarity_scores, cue_sets)):
        cue_hits = len(cs) if cs is not None else 0
        susp = net_bm25 + 0.85 * cue_hits + 0.45 * rarity
        scored.append((susp, net_bm25, cue_hits, rarity, idx))

    chosen_sorted = _select_prefilter_indices(scored, win_sent_ids, total_unique, prefilter_windows)
    selected = [windows[i] for i in chosen_sorted]
    return selected, total_unique, f"prefilter_proto_bm25_top{len(selected)}_of_{total_unique}_windows"
