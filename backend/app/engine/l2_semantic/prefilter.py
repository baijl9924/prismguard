"""L2 long-document BM25/Self-IDF NumPy prefilter, lexical risk cues, and isotropy mean centering."""

from __future__ import annotations

import itertools
import math
import re
import sys
from collections import Counter

import ahocorasick
import numpy as np

from app.engine.rule_packs import DomainRulePack, get_active_rule_pack

# Lexical risk cues for ultra-fast (<0.3ms) window prioritization on long documents (from declarative rule pack)
LEXICAL_RISK_CUES = get_active_rule_pack().lexical_risk_cues
MAX_DIRECT_SLIDE_CHARS = 3600
MAX_ONNX_WINDOWS = 16
PREFILTER_ONNX_WINDOWS = 5  # 1 head + 2 BM25 + 1 cue + 1-2 Self-IDF rarity: <85ms 4T 14K even under PL1/CI throttling!
MAX_FAIL_CLOSED_CHARS = 65536

_LEXICAL_CUE_AUTO = ahocorasick.Automaton()
for _cue_idx, _cue_word in enumerate(LEXICAL_RISK_CUES):
    _LEXICAL_CUE_AUTO.add_word(_cue_word.lower(), _cue_idx)
_LEXICAL_CUE_AUTO.make_automaton()

_BG_STRIP_TABLE = str.maketrans("", "", " \t\r\n，。、；：！？（）()[]「」『』\"'.,!?;:-—_/\\*`~")
_WINDOW_STRIP_RE = re.compile("[" + re.escape("".join(map(chr, _BG_STRIP_TABLE))) + "]+")
_BG_STRIP_RE = re.compile(r"[\s，。、；：！？（）()\[\]「」『』\"'.,!?;:\-—_/\\*`~]+")


def apply_rule_pack(pack: DomainRulePack) -> None:
    """Atomically rebuild L2 long-document lexical risk cue automaton on YAML rule pack hot-reload."""
    global LEXICAL_RISK_CUES, _LEXICAL_CUE_AUTO
    LEXICAL_RISK_CUES = pack.lexical_risk_cues
    new_auto = ahocorasick.Automaton()
    for idx, word in enumerate(LEXICAL_RISK_CUES):
        new_auto.add_word(word.lower(), idx)
    if LEXICAL_RISK_CUES:
        new_auto.make_automaton()
    _LEXICAL_CUE_AUTO = new_auto

    pkg = sys.modules.get("app.engine.l2_semantic")
    if pkg is not None:
        setattr(pkg, "LEXICAL_RISK_CUES", LEXICAL_RISK_CUES)
        setattr(pkg, "_LEXICAL_CUE_AUTO", _LEXICAL_CUE_AUTO)


def _scan_window_lexical_cues(
    clean_lower: str,
    joined_raw_low: str,
    windows: list[str],
) -> list[set[int] | None]:
    """Single C-level Aho-Corasick pass across all windows for lexical risk cues."""
    total_unique = len(windows)
    cue_sets: list[set[int] | None] = [None] * total_unique
    if not LEXICAL_RISK_CUES or next(_LEXICAL_CUE_AUTO.iter(clean_lower), None) is None:
        return cue_sets

    raw_ends: list[int] = []
    rpos = 0
    for w in windows:
        rpos += len(w)
        raw_ends.append(rpos)
        rpos += 1
    rw_idx = 0
    rw_end = raw_ends[0]
    for end_idx, cid in _LEXICAL_CUE_AUTO.iter(joined_raw_low):
        while end_idx >= rw_end:
            rw_idx += 1
            rw_end = raw_ends[rw_idx]
        cs = cue_sets[rw_idx]
        if cs is None:
            cue_sets[rw_idx] = {cid}
        else:
            cs.add(cid)
    return cue_sets


def _extract_char_bigrams(text: str) -> set[str]:
    clean = _BG_STRIP_RE.sub("", text).lower()
    n = len(clean)
    if n < 2:
        return set()
    return {clean[i : i + 2] for i in range(n - 1)}


def _compile_combined_bm25_index(
    sens_postings: dict[str, list[tuple[int, float]]],
    n_sens: int,
    pub_postings: dict[str, list[tuple[int, float]]],
    n_pub: int,
) -> tuple[np.ndarray, np.ndarray, int]:
    """Compile BOTH sensitive & public bigram postings into ONE sorted uint64 key table
    and ONE compact float32 matrix `(V, n_sens + n_pub)` for GIL-released NumPy scoring."""
    all_bgs = [bg for bg in dict.fromkeys(itertools.chain(sens_postings.keys(), pub_postings.keys())) if len(bg) == 2]
    if not all_bgs or (n_sens + n_pub) <= 0:
        return (
            np.zeros((0,), dtype=np.uint64),
            np.zeros((0, max(0, n_sens + n_pub)), dtype=np.float32),
            n_sens,
        )
    keyed = sorted(((ord(bg[0]) << 32) | ord(bg[1]), bg) for bg in all_bgs)
    sorted_keys = np.array([k for k, _ in keyed], dtype=np.uint64)
    mat = np.zeros((len(keyed), n_sens + n_pub), dtype=np.float32)
    for row_idx, (_, bg) in enumerate(keyed):
        sp = sens_postings.get(bg)
        if sp:
            for p_idx, wgt in sp:
                if 0 <= p_idx < n_sens:
                    mat[row_idx, p_idx] = wgt
        pp = pub_postings.get(bg)
        if pp:
            for p_idx, wgt in pp:
                if 0 <= p_idx < n_pub:
                    mat[row_idx, n_sens + p_idx] = wgt
    return sorted_keys, mat, n_sens


def _batch_score_bm25_and_rarity_numpy(
    n_win: int,
    joined: str,
    sorted_bg_keys: np.ndarray,
    combined_mat: np.ndarray,
    n_sens: int,
) -> tuple[np.ndarray, np.ndarray]:
    """Single GIL-released C/NumPy pass computing BOTH combined net-BM25 AND Self-IDF rarity."""
    zero_f32 = np.zeros((n_win,), dtype=np.float32)
    zero_f64 = np.zeros((n_win,), dtype=np.float64)
    if n_win == 0 or not joined:
        return zero_f32, zero_f64

    codes = np.frombuffer(joined.encode("utf-32-le"), dtype=np.uint32)
    if codes.shape[0] < 2:
        return zero_f32, zero_f64
    is_sep = codes == 0
    win_ids = np.cumsum(is_sep, dtype=np.uint32)
    valid = (~is_sep[:-1]) & (~is_sep[1:])
    if not np.any(valid):
        return zero_f32, zero_f64

    bg_codes = (codes[:-1][valid].astype(np.uint64) << np.uint64(32)) | codes[1:][valid].astype(np.uint64)
    bg_wins = win_ids[:-1][valid].astype(np.int64)

    # 1. Exact vectorized Self-IDF rarity `mean(1/(1+df(bg)))`
    _, bg_inv, bg_counts = np.unique(bg_codes, return_inverse=True, return_counts=True)
    inv_df = 1.0 / (1.0 + bg_counts.astype(np.float64))
    win_sum = np.bincount(bg_wins, weights=inv_df[bg_inv], minlength=n_win)
    win_cnt = np.bincount(bg_wins, minlength=n_win)
    rarity = np.zeros((n_win,), dtype=np.float64)
    nz = win_cnt > 0
    rarity[nz] = win_sum[nz] / win_cnt[nz]

    # 2. Vectorized binary bigram searchsorted + BLAS matmul (ZERO Python loop over bigrams!)
    n_keys = sorted_bg_keys.shape[0]
    if n_keys == 0 or combined_mat.shape[0] == 0:
        return zero_f32, rarity

    pos = np.searchsorted(sorted_bg_keys, bg_codes)
    in_bounds = pos < n_keys
    matched = np.zeros_like(in_bounds)
    matched[in_bounds] = sorted_bg_keys[pos[in_bounds]] == bg_codes[in_bounds]
    if not np.any(matched):
        return zero_f32, rarity

    m_rows = pos[matched]
    m_wins = bg_wins[matched]
    active_rows, local_cols = np.unique(m_rows, return_inverse=True)
    x = np.zeros((n_win, active_rows.shape[0]), dtype=np.float32)
    x[m_wins, local_cols] = 1.0
    all_scores = x @ combined_mat[active_rows]

    def _top2_score(mat_slice: np.ndarray) -> np.ndarray:
        cols = mat_slice.shape[1]
        if cols == 0:
            return zero_f32
        if cols == 1:
            return mat_slice[:, 0]
        top2 = np.partition(mat_slice, -2, axis=1)[:, -2:]
        return np.maximum(top2[:, 0], top2[:, 1]) + 0.25 * np.minimum(top2[:, 0], top2[:, 1])

    net_bm25 = _top2_score(all_scores[:, :n_sens]) - 0.65 * _top2_score(all_scores[:, n_sens:])
    return net_bm25, rarity


def _build_proto_bm25_index(
    sens_texts: list[str],
    public_texts: list[str],
) -> tuple[dict[str, list[tuple[int, float]]], dict[str, list[tuple[int, float]]]]:
    """Precompute BOTH sensitive-prototype and public-whitelist char-bigram BM25 inverted indexes."""
    if not sens_texts and not public_texts:
        return {}, {}

    sens_bg_sets = [_extract_char_bigrams(t) for t in sens_texts]
    pub_bg_sets = [_extract_char_bigrams(t) for t in public_texts]

    sens_df: Counter[str] = Counter(itertools.chain.from_iterable(sens_bg_sets))
    pub_df: Counter[str] = Counter(itertools.chain.from_iterable(pub_bg_sets))

    n_total = len(sens_texts) + len(public_texts)
    avg_sens_len = sum(len(s) for s in sens_bg_sets) / max(1, len(sens_bg_sets))
    avg_pub_len = sum(len(s) for s in pub_bg_sets) / max(1, len(pub_bg_sets))

    sens_postings: dict[str, list[tuple[int, float]]] = {}
    for p_idx, bgs in enumerate(sens_bg_sets):
        if not bgs:
            continue
        len_norm = 1.0 / (0.6 + 0.4 * (len(bgs) / max(1.0, avg_sens_len)))
        for bg in bgs:
            p_df = pub_df.get(bg, 0)
            s_df = sens_df[bg]
            raw_idf = math.log((n_total + 1.0) / (0.5 + s_df + 2.5 * p_df))
            weight = (max(0.35, raw_idf) if p_df == 0 else max(0.05, raw_idf * 0.35)) * len_norm
            sens_postings.setdefault(bg, []).append((p_idx, weight))

    pub_postings: dict[str, list[tuple[int, float]]] = {}
    for p_idx, bgs in enumerate(pub_bg_sets):
        if not bgs:
            continue
        len_norm = 1.0 / (0.6 + 0.4 * (len(bgs) / max(1.0, avg_pub_len)))
        for bg in bgs:
            s_df = sens_df.get(bg, 0)
            p_df = pub_df[bg]
            raw_idf = math.log((n_total + 1.0) / (0.5 + p_df + 2.5 * s_df))
            weight = (max(0.30, raw_idf) if s_df == 0 else max(0.04, raw_idf * 0.25)) * len_norm
            pub_postings.setdefault(bg, []).append((p_idx, weight))

    return sens_postings, pub_postings


def _score_postings_top2(bgs: set[str], postings_map: dict[str, list[tuple[int, float]]]) -> float:
    if not bgs or not postings_map:
        return 0.0
    p_scores: dict[int, float] = {}
    for bg in bgs:
        postings = postings_map.get(bg)
        if postings is not None:
            for p_idx, wgt in postings:
                p_scores[p_idx] = p_scores.get(p_idx, 0.0) + wgt
    if not p_scores:
        return 0.0
    if len(p_scores) == 1:
        return next(iter(p_scores.values()))
    top1 = 0.0
    top2 = 0.0
    for v in p_scores.values():
        if v >= top1:
            top2 = top1
            top1 = v
        elif v > top2:
            top2 = v
    return top1 + 0.25 * top2


def _whiten_vecs(vecs: np.ndarray, bank_mean: np.ndarray) -> np.ndarray:
    """Isotropy Mean Centering: subtract domain bank centroid mean and L2-normalize (<0.05ms)."""
    if vecs.shape[0] == 0:
        return vecs
    centered = vecs - bank_mean
    norms = np.linalg.norm(centered, axis=1, keepdims=True)
    norms = np.maximum(norms, 1e-12)
    return (centered / norms).astype(np.float32)
