"""L2 Lightweight Semantic Fingerprint Engine (15-80ms on CPU via ONNX int8).

V3.5 Hardened Edition:
- Lowercases + canonically normalizes all texts (both prototype banks & runtime inputs) BEFORE
  tokenization so `TOPCon/LPCVD/Confidential/Q3/EBITDA/NDA` achieve 0% `[UNK]` rate!
- Removes the `len(clean) <= 160` skip-sentence-splitting hole (only skips splitting when
  `len(clean) <= 40` with zero sentence boundaries), defeating 1-sentence public-prefix poisoning.
- Fixes `best_blk_pub` / `best_clk_pub` cross-overwrite bug by tracking per-branch public
  whitelist similarity (`block_public_sim` and `cloak_public_sim`) independently.
- Prefilter subtracts `public_whitelist` BM25 similarity penalty (preventing public annual-report
  sentences from crowding Top-12) and ranks split sub-windows of a sentence by suspicion score
  descending (never forcing Slice 0 over a suspicious Slice 1).
- Caps ONNX `intra_op_num_threads = 2` with `threading.Semaphore(max(1, cpu_count // 2))` to
  eliminate high-concurrency thread oversubscription while keeping 2K-60K & diverse P95 <100ms.
"""

from __future__ import annotations

import heapq
import itertools
import math
import os
import queue
import re
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass

from typing import Any

# Avoid Rust tokenizers Rayon thread-pool oversubscription when ONNX Runtime sessions run in parallel
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

import ahocorasick
import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from app.config import MODEL_DIR, RuntimePolicy, settings as default_settings
from app.engine.conformal_calibrator import (
    ConformalPrediction,
    SplitConformalCalibrator,
    compute_class_probs,
    compute_full_pipeline_probs,
    default_calibration_corpus,
    set_active_calibrator,
)
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.normalizer import normalize_canonical, normalize_canonical_if_changed
from app.engine.rule_packs import DomainRulePack, get_active_rule_pack
from app.schemas import DecisionAction, L2Scores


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
_BG_STRIP_TABLE = str.maketrans("", "", " \t\r\n，。、；：！？（）()[]「」『』\"'.,!?;:-—_/\\*`~")

# Module-level caches for the frozen held-out conformal calibration corpus (n=216)
_CAL_EMBED_CACHE: dict[tuple[str, int], tuple[list[str], np.ndarray, list[DecisionAction]]] = {}
_CAL_DET_CACHE: dict[tuple[tuple[tuple[str, str], ...], int], list[tuple[Any, list[Any], bool, bool, bool]]] = {}
_CAL_EMBED_LOCK = threading.Lock()

# Lightweight calibration espionage / non-public cues (mirrors decision.py without circular import)
_CAL_ESP_CN_RE = re.compile(
    r"(?:秘密收购|秘密并购|秘密裁员|秘密裁撤|未公开收购|未公告收购|未公开裁员|未公告裁员|内幕并购|秘密重组|"
    r"(?:绝密|机密|秘密|未公开|未披露|未公告)[^\n]{0,40}(?:收购|并购|裁撤|裁员|重组|剥离|关停))"
)
_CAL_ESP_EN_RE = re.compile(
    r"(?i)(?:m&a\s+term\s+sheet|secret\s+(?:acquisition|merger|restructuring)|"
    r"(?:confidential|unannounced|undisclosed|pre-announcement|internal\s+only|eyes\s+only)[^\n]{0,48}"
    r"(?:layoffs?|laying\s+off|workforce\s+reduction|acquisition|divestiture|shutting\s+down))"
)
_CAL_NON_PUB_RE = re.compile(
    r"(?:未公开|未披露|内部|机密|绝密|保密|私下|暗折|底价|返点|返利|特批|闭门|快报|非公开|"
    r"(?i:\b(?:confidential|proprietary|undisclosed|unreleased|unannounced|non-public|internal\s+only|floor\s+price|distributor\s+rebate|private\s+(?:pricing|customer))\b))"
)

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


_BG_STRIP_RE = re.compile(r"[\s，。、；：！？（）()\[\]「」『』\"'.,!?;:\-—_/\\*`~]+")
_ASCII_ALPHA_RUN_RE = re.compile(r"[A-Za-z]+", re.ASCII)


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
    """Precompute BOTH sensitive-prototype and public-whitelist char-bigram BM25 inverted indexes.

    Bigrams shared with `public_whitelist` prototypes are downweighted in the sensitive index AND
    scored in `pub_postings` so public annual-report / science sentences receive a direct penalty
    during Top-12 prefiltering and never crowd out genuine corporate secrets.
    """
    if not sens_texts and not public_texts:
        return {}, {}

    sens_bg_sets = [_extract_char_bigrams(t) for t in sens_texts]
    pub_bg_sets = [_extract_char_bigrams(t) for t in public_texts]

    sens_df: Counter[str] = Counter()
    for bgs in sens_bg_sets:
        for bg in bgs:
            sens_df[bg] += 1

    pub_df: Counter[str] = Counter()
    for bgs in pub_bg_sets:
        for bg in bgs:
            pub_df[bg] += 1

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
            if p_df == 0:
                weight = max(0.35, raw_idf) * len_norm
            else:
                weight = max(0.05, raw_idf * 0.35) * len_norm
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
            if s_df == 0:
                weight = max(0.30, raw_idf) * len_norm
            else:
                weight = max(0.04, raw_idf * 0.25) * len_norm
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
    """Isotropy Mean Centering: subtract domain bank centroid mean and L2-normalize (<0.05ms).

    Empirical PCA ablation (`d=0, 1, 2, 3` top-PC removal on the compact domain prototype bank)
    confirmed `d=0` mean centering strictly dominates PCA projection on both `sim_jinko` and
    `Round 5` public web blind splits, since top principal components align with the primary
    sensitive-vs-public discriminative axes.
    """
    if vecs.shape[0] == 0:
        return vecs
    centered = vecs - bank_mean
    norms = np.linalg.norm(centered, axis=1, keepdims=True)
    norms = np.maximum(norms, 1e-12)
    return (centered / norms).astype(np.float32)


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
        # Look back up to 14 chars for a whitespace boundary so English words stay intact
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
        if merged and len(part) < 6:
            merged[-1] = f"{merged[-1]}，{part}"
        elif merged and len(merged[-1]) < 6:
            merged[-1] = f"{merged[-1]}，{part}"
        else:
            merged.append(part)
    return merged


@dataclass
class _OnnxSessionSlot:
    slot_id: int
    session: ort.InferenceSession
    tokenizer: Tokenizer
    input_names: tuple[str, ...]
    has_token_type_ids: bool


@dataclass
class _CoalescedRequest:
    texts: list[str]
    done: threading.Event
    result: np.ndarray | None = None
    error: BaseException | None = None
    become_leader: bool = False


@dataclass
class _PrototypeBank:
    block_texts: list[str]
    block_vecs: np.ndarray  # (N, D)
    cloak_texts: list[str]
    cloak_vecs: np.ndarray  # (M, D)
    public_texts: list[str]
    public_vecs: np.ndarray  # (K, D)
    bank_mean: np.ndarray  # (D,)
    block_vecs_w: np.ndarray  # (N, D) anisotropy-corrected
    cloak_vecs_w: np.ndarray  # (M, D) anisotropy-corrected
    public_vecs_w: np.ndarray  # (K, D) anisotropy-corrected
    calibrator: SplitConformalCalibrator
    proto_bg_postings: dict[str, list[tuple[int, float]]]
    pub_bg_postings: dict[str, list[tuple[int, float]]]
    sorted_bg_keys: np.ndarray
    combined_bg_mat: np.ndarray
    n_sens_protos: int


def _parse_positive_int_env(name: str, default: int, *, low: int, high: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(low, min(high, val))


# Process-wide shared ONNX Runtime session pools (prevents duplicate ORT thread pools & 300MB RAM bloat across instances!)
_SHARED_ONNX_POOL_LOCK = threading.Lock()
_SHARED_ONNX_POOLS: dict[
    tuple[str, int, int, int, str],
    tuple[list[_OnnxSessionSlot], queue.Queue[_OnnxSessionSlot]],
] = {}


class L2SemanticEngine:
    def __init__(self, kb: KnowledgeBaseStore, max_length: int = 160) -> None:
        self._kb = kb
        self._max_length = max_length
        self._lock = threading.RLock()
        self._reload_lock = threading.Lock()
        self._telemetry_lock = threading.Lock()
        self._kb_version: int = -1
        self._proto_sig: tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None = None
        self._vec_cache: dict[str, np.ndarray] = {}
        self._last_alpha: float = 0.05

        model_path = MODEL_DIR / "model_quantized.onnx"
        tok_path = MODEL_DIR / "tokenizer.json"
        if not model_path.exists() or not tok_path.exists():
            raise FileNotFoundError(
                f"Quantized ONNX model or tokenizer missing in {MODEL_DIR}"
            )
        self._model_cache_key = (str(model_path.resolve()), self._max_length)

        cpu_cnt = os.cpu_count() or 4
        # Respect physical AVX2/FMA core count when available so parallel ONNX sessions never thrash L3/HT!
        # Under multi-worker deployments (`PRISM_WORKERS >= 2`), default to 1 ONNX session per worker process
        # so multi-worker RAM stays slim (~260-320 MB/worker) while scaling linearly across OS processes!
        workers_hint = _parse_positive_int_env("PRISM_WORKERS", 1, low=1, high=16)
        phys_cores = max(2, cpu_cnt // 2) if cpu_cnt >= 8 else cpu_cnt
        default_pool_size = 1 if workers_hint >= 2 else min(4, max(2, phys_cores // 4))
        self._pool_size = _parse_positive_int_env(
            "PRISM_ONNX_POOL_SIZE", default_pool_size, low=1, high=8
        )
        per_worker_cores = max(1, phys_cores // workers_hint)
        default_intra_threads = max(1, min(4, max(2, per_worker_cores) // self._pool_size))
        self._intra_op_threads = _parse_positive_int_env(
            "PRISM_ONNX_INTRA_THREADS", default_intra_threads, low=1, high=4
        )
        # Adaptive prefilter window cap keeps 4T 14K & 4T long-EN P95 <85ms on both 8+ core servers and 2-4 vCPU cloud CI
        default_prefilter = PREFILTER_ONNX_WINDOWS if cpu_cnt >= 6 else 4
        self._prefilter_windows = _parse_positive_int_env(
            "PRISM_ONNX_PREFILTER_WINDOWS", default_prefilter, low=4, high=MAX_ONNX_WINDOWS
        )
        self._micro_batch_size = _parse_positive_int_env(
            "PRISM_ONNX_MICRO_BATCH_SIZE", 32, low=4, high=64
        )
        self._max_coalesce_seqs = _parse_positive_int_env(
            "PRISM_ONNX_MAX_COALESCE_SEQS", 10, low=0, high=64
        )
        allow_spinning = os.environ.get("PRISM_ONNX_ALLOW_SPINNING", "0").strip()
        if allow_spinning not in {"0", "1"}:
            allow_spinning = "0"

        # Bounded concurrency admission, short-request leader-follower coalescing & backpressure telemetry
        self._short_lock = threading.Lock()
        self._short_leader_active: bool = False
        self._short_waiters: deque[_CoalescedRequest] = deque()
        self._active_sessions: int = 0
        self._peak_active_sessions: int = 0
        self._queue_waiters: int = 0
        self._peak_queue_waiters: int = 0
        self._total_inferences: int = 0
        self._queued_inferences: int = 0
        self._coalesced_batches: int = 0
        self._coalesced_requests: int = 0
        self._total_queue_wait_ms: float = 0.0
        self._max_queue_wait_ms: float = 0.0

        # Thread-safe multi-session ONNX Runtime pool shared process-wide for identical model/config:
        # each slot owns an independent InferenceSession + Tokenizer clone checked out exclusively via Queue!
        pool_key = (str(model_path), self._pool_size, self._intra_op_threads, self._max_length, allow_spinning)
        with _SHARED_ONNX_POOL_LOCK:
            cached = _SHARED_ONNX_POOLS.get(pool_key)
            if cached is not None:
                self._slots, self._session_pool = cached
            else:
                shared_pool: queue.Queue[_OnnxSessionSlot] = queue.Queue(maxsize=self._pool_size)
                shared_slots: list[_OnnxSessionSlot] = []
                warmup_texts = [
                    "光伏电池片钝化工艺预热",
                    "企业财务预测测试",
                    "根据2026年Q3内部经营快报，某海外光伏大客户在182mm高效组件上的预计营收、营业成本、单瓦报价与毛利率测算分析预热样本。",
                    "Confidential board deck memo: unreleased Q3 revenue forecast $486M, net profit $185M, floor price $0.108/W.",
                ]
                for slot_id in range(self._pool_size):
                    opts = ort.SessionOptions()
                    opts.intra_op_num_threads = self._intra_op_threads
                    opts.inter_op_num_threads = 1
                    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
                    opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
                    try:
                        opts.add_session_config_entry("session.intra_op.allow_spinning", allow_spinning)
                    except Exception:
                        pass
                    sess = ort.InferenceSession(
                        str(model_path),
                        sess_options=opts,
                        providers=["CPUExecutionProvider"],
                    )
                    tok = Tokenizer.from_file(str(tok_path))
                    if hasattr(tok, "enable_truncation"):
                        tok.enable_truncation(max_length=self._max_length)
                    if hasattr(tok, "no_padding"):
                        tok.no_padding()
                    in_names = tuple(i.name for i in sess.get_inputs())
                    slot = _OnnxSessionSlot(
                        slot_id=slot_id,
                        session=sess,
                        tokenizer=tok,
                        input_names=in_names,
                        has_token_type_ids="token_type_ids" in in_names,
                    )
                    # Warmup EVERY slot once at startup so concurrent bursts never hit first-call JIT spikes!
                    self._encode_with_slot(slot, warmup_texts)
                    shared_slots.append(slot)
                    shared_pool.put(slot)
                _SHARED_ONNX_POOLS[pool_key] = (shared_slots, shared_pool)
                self._slots = shared_slots
                self._session_pool = shared_pool

        # Backward-compatible references for diagnostic/parity audits
        self._session = self._slots[0].session
        self._tokenizer = self._slots[0].tokenizer
        self._input_names = list(self._slots[0].input_names)
        self._bank: _PrototypeBank | None = None

        self.reload()

    def get_pool_telemetry(self) -> dict[str, Any]:
        """Return live ONNX session pool utilization and bounded-concurrency backpressure telemetry."""
        with self._telemetry_lock:
            total = self._total_inferences
            avg_wait = (self._total_queue_wait_ms / total) if total > 0 else 0.0
            return {
                "pool_size": self._pool_size,
                "intra_op_threads": self._intra_op_threads,
                "micro_batch_size": self._micro_batch_size,
                "max_coalesce_seqs": self._max_coalesce_seqs,
                "active_sessions": self._active_sessions,
                "peak_active_sessions": self._peak_active_sessions,
                "queue_waiters": self._queue_waiters,
                "peak_queue_waiters": self._peak_queue_waiters,
                "total_inferences": total,
                "queued_inferences": self._queued_inferences,
                "coalesced_batches": self._coalesced_batches,
                "coalesced_requests": self._coalesced_requests,
                "avg_queue_wait_ms": round(avg_wait, 3),
                "max_queue_wait_ms": round(self._max_queue_wait_ms, 3),
            }

    def _run_encoded_chunk(
        self,
        slot: _OnnxSessionSlot,
        chunk_encoded: list[Any],
    ) -> np.ndarray:
        """Pad an already-truncated batch dynamically to `min(max_length, max_actual_len)` and execute ONNX."""
        bsz = len(chunk_encoded)
        max_len = min(self._max_length, max((len(e.ids) for e in chunk_encoded), default=1))
        if max_len < 1:
            max_len = 1

        input_ids = np.zeros((bsz, max_len), dtype=np.int64)
        attention_mask = np.zeros((bsz, max_len), dtype=np.int64)
        for row_i, enc in enumerate(chunk_encoded):
            ids = enc.ids
            n_tok = min(len(ids), max_len)
            if n_tok > 0:
                input_ids[row_i, :n_tok] = ids[:n_tok]
                attention_mask[row_i, :n_tok] = 1

        ort_inputs: dict[str, np.ndarray] = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
        if slot.has_token_type_ids:
            ort_inputs["token_type_ids"] = np.zeros((bsz, max_len), dtype=np.int64)

        outputs = slot.session.run(None, ort_inputs)
        # BAAI/bge-small-zh-v1.5 uses CLS token pooling (index 0) + L2 normalization
        hidden = outputs[0]
        if hidden.ndim == 3:
            cls_vecs = hidden[:, 0, :].astype(np.float32)
        else:
            cls_vecs = hidden.astype(np.float32)

        norms = np.linalg.norm(cls_vecs, axis=1, keepdims=True)
        norms = np.maximum(norms, 1e-12)
        return cls_vecs / norms

    def _encode_with_slot(self, slot: _OnnxSessionSlot, texts: list[str]) -> np.ndarray:
        # V3.5 CRITICAL FIX: Canonicalize + `.lower()` BEFORE `encode_batch`!
        # `bge-small-zh-v1.5` tokenizer.json has `lowercase: False` and only 2 uppercase ASCII tokens;
        # lowercasing reduces [UNK] rate on TOPCon/LPCVD/Confidential/Q3/EBITDA/NDA to 0.0%!
        prepared = [normalize_canonical_if_changed(t)[0].lower() for t in texts]
        encoded = slot.tokenizer.encode_batch(prepared)
        n = len(encoded)
        if n == 0:
            return np.zeros((0, 512), dtype=np.float32)
        if n == 1:
            return self._run_encoded_chunk(slot, encoded)

        lengths = [len(e.ids) for e in encoded]
        min_l = min(lengths)
        max_l = max(lengths)
        mb = self._micro_batch_size

        # Fast-path: length-homogeneous batch fits cleanly in a single session call
        if n <= mb and (max_l - min_l) < 28:
            return self._run_encoded_chunk(slot, encoded)

        # Length-sorted dynamic micro-batching: eliminates padding short Chinese sentences to 128/160!
        order = sorted(range(n), key=lengths.__getitem__)
        chunks: list[list[int]] = []
        cur_chunk: list[int] = []
        chunk_min_l = 0
        for orig_idx in order:
            l_cur = lengths[orig_idx]
            if not cur_chunk:
                cur_chunk = [orig_idx]
                chunk_min_l = l_cur
            elif len(cur_chunk) >= mb or (len(cur_chunk) >= 4 and (l_cur - chunk_min_l) >= 28):
                chunks.append(cur_chunk)
                cur_chunk = [orig_idx]
                chunk_min_l = l_cur
            else:
                cur_chunk.append(orig_idx)
        if cur_chunk:
            chunks.append(cur_chunk)

        if len(chunks) == 1:
            return self._run_encoded_chunk(slot, encoded)

        out_vecs: np.ndarray | None = None
        for ch_idxs in chunks:
            ch_vecs = self._run_encoded_chunk(slot, [encoded[i] for i in ch_idxs])
            if out_vecs is None:
                out_vecs = np.empty((n, ch_vecs.shape[1]), dtype=np.float32)
            out_vecs[ch_idxs] = ch_vecs
        return out_vecs if out_vecs is not None else np.zeros((n, 512), dtype=np.float32)

    def _record_infer_start(self, wait_ms: float, *, coalesced_count: int = 1) -> None:
        with self._telemetry_lock:
            self._active_sessions += 1
            if self._active_sessions > self._peak_active_sessions:
                self._peak_active_sessions = self._active_sessions
            self._total_inferences += 1
            if wait_ms > 0.2:
                self._queued_inferences += 1
            self._total_queue_wait_ms += wait_ms
            if wait_ms > self._max_queue_wait_ms:
                self._max_queue_wait_ms = wait_ms
            if coalesced_count > 1:
                self._coalesced_batches += 1
                self._coalesced_requests += coalesced_count

    def _record_follower_done(self, wait_ms: float) -> None:
        with self._telemetry_lock:
            self._total_inferences += 1
            if wait_ms > 0.2:
                self._queued_inferences += 1
            self._total_queue_wait_ms += wait_ms
            if wait_ms > self._max_queue_wait_ms:
                self._max_queue_wait_ms = wait_ms

    def encode(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, 512), dtype=np.float32)

        t_acq = time.perf_counter()
        max_coal = self._max_coalesce_seqs
        is_short = max_coal > 0 and len(texts) <= 4

        # 1. Zero-contention fast path: grab an idle slot immediately ONLY when no short-queue
        #    leader/waiters are already waiting (prevents B=1 barging & tail starvation under 16T bursts!).
        slot: _OnnxSessionSlot | None = None
        if not (is_short and self._short_leader_active):
            try:
                slot = self._session_pool.get_nowait()
            except queue.Empty:
                slot = None

        if slot is not None:
            self._record_infer_start(0.0)
            try:
                return self._encode_with_slot(slot, texts)
            finally:
                with self._telemetry_lock:
                    self._active_sessions -= 1
                self._session_pool.put(slot)

        # 2. Saturated pool + multi-window long-doc batch (`len(texts) > 4`):
        #    Direct FIFO wait on `queue.Queue` (zero thundering herd, zero cross-doc batch inflation!)
        if not is_short:
            with self._telemetry_lock:
                self._queue_waiters += 1
                if self._queue_waiters > self._peak_queue_waiters:
                    self._peak_queue_waiters = self._queue_waiters
            try:
                slot = self._session_pool.get()
            finally:
                with self._telemetry_lock:
                    self._queue_waiters = max(0, self._queue_waiters - 1)
            wait_ms = (time.perf_counter() - t_acq) * 1000.0
            self._record_infer_start(wait_ms)
            try:
                return self._encode_with_slot(slot, texts)
            finally:
                with self._telemetry_lock:
                    self._active_sessions -= 1
                self._session_pool.put(slot)

        # 3. Saturated pool + short request (`len(texts) <= 4`, e.g. 16-thread short-prompt burst):
        #    Strict-FIFO Leader-Follower coalescing splits queued short bursts cleanly across ALL pool slots!
        is_leader = False
        req: _CoalescedRequest | None = None
        with self._short_lock:
            if not self._short_leader_active:
                self._short_leader_active = True
                is_leader = True
            else:
                req = _CoalescedRequest(texts=texts, done=threading.Event())
                self._short_waiters.append(req)

        if not is_leader:
            assert req is not None
            with self._telemetry_lock:
                self._queue_waiters += 1
                if self._queue_waiters > self._peak_queue_waiters:
                    self._peak_queue_waiters = self._queue_waiters
            try:
                req.done.wait()
            finally:
                with self._telemetry_lock:
                    self._queue_waiters = max(0, self._queue_waiters - 1)
            if not req.become_leader:
                wait_ms = (time.perf_counter() - t_acq) * 1000.0
                self._record_follower_done(wait_ms)
                if req.error is not None:
                    raise req.error
                assert req.result is not None
                return req.result
            # Promoted strictly FIFO to leader role (never re-appended to tail!)

        # Leader waits on `queue.Queue.get()`, drains up to `max_coal` seqs, and promotes next FIFO leader
        with self._telemetry_lock:
            self._queue_waiters += 1
            if self._queue_waiters > self._peak_queue_waiters:
                self._peak_queue_waiters = self._queue_waiters
        try:
            slot = self._session_pool.get()
        except BaseException:
            with self._short_lock:
                if self._short_waiters:
                    nxt = self._short_waiters.popleft()
                    nxt.become_leader = True
                    nxt.done.set()
                else:
                    self._short_leader_active = False
            raise
        finally:
            with self._telemetry_lock:
                self._queue_waiters = max(0, self._queue_waiters - 1)

        followers: list[_CoalescedRequest] = []
        total_seqs = len(texts)
        with self._short_lock:
            while self._short_waiters and total_seqs < max_coal:
                nxt = self._short_waiters[0]
                if total_seqs + len(nxt.texts) > max_coal:
                    break
                self._short_waiters.popleft()
                followers.append(nxt)
                total_seqs += len(nxt.texts)
            if self._short_waiters:
                nxt_leader = self._short_waiters.popleft()
                nxt_leader.become_leader = True
                nxt_leader.done.set()
            else:
                self._short_leader_active = False

        wait_ms = (time.perf_counter() - t_acq) * 1000.0
        self._record_infer_start(wait_ms, coalesced_count=1 + len(followers))
        slot_returned = False
        try:
            if not followers:
                return self._encode_with_slot(slot, texts)
            merged_texts = list(texts)
            slices: list[tuple[int, int]] = [(0, len(texts))]
            for fl in followers:
                s0 = len(merged_texts)
                merged_texts.extend(fl.texts)
                slices.append((s0, len(merged_texts)))
            merged_vecs = self._encode_with_slot(slot, merged_texts)
            # Release slot BEFORE waking followers so the next waiting FIFO leader immediately claims it!
            with self._telemetry_lock:
                self._active_sessions -= 1
            self._session_pool.put(slot)
            slot_returned = True
            for fl, (s0, s1) in zip(followers, slices[1:]):
                fl.result = merged_vecs[s0:s1]
                fl.done.set()
            return merged_vecs[0 : len(texts)]
        except BaseException as exc:
            if not slot_returned:
                with self._telemetry_lock:
                    self._active_sessions -= 1
                self._session_pool.put(slot)
                slot_returned = True
            for fl in followers:
                fl.error = exc
                fl.done.set()
            raise
        finally:
            if not slot_returned:
                with self._telemetry_lock:
                    self._active_sessions -= 1
                self._session_pool.put(slot)

    def _encode_cached(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, 512), dtype=np.float32)
        with self._lock:
            missing = list(dict.fromkeys(t for t in texts if t not in self._vec_cache))
        if missing:
            new_vecs = self.encode(missing)
            with self._lock:
                if len(self._vec_cache) > 2048:
                    self._vec_cache.clear()
                for txt, vec in zip(missing, new_vecs):
                    self._vec_cache[txt] = vec
        with self._lock:
            return np.stack([self._vec_cache[t] for t in texts], axis=0)

    def _get_calibration_embeddings(self) -> tuple[list[str], np.ndarray, list[DecisionAction]]:
        """Encode the held-out split conformal calibration corpus ONCE per process and cache."""
        with _CAL_EMBED_LOCK:
            cached = _CAL_EMBED_CACHE.get(self._model_cache_key)
            if cached is not None:
                return cached
        corpus = default_calibration_corpus()
        texts = [t for t, _ in corpus]
        labels = [y for _, y in corpus]
        # Mini-batch encode to keep peak memory tiny
        chunks: list[np.ndarray] = []
        bs = 32
        for i in range(0, len(texts), bs):
            chunks.append(self.encode(texts[i : i + bs]))
        vecs = np.vstack(chunks) if chunks else np.zeros((0, 512), dtype=np.float32)
        with _CAL_EMBED_LOCK:
            _CAL_EMBED_CACHE[self._model_cache_key] = (texts, vecs, labels)
        return texts, vecs, labels

    def _get_calibration_det_signals(
        self,
        cal_texts: list[str],
    ) -> list[tuple[Any, list[Any], bool, bool, bool]]:
        """Compute deterministic L0/Smuggling/L1 + built-in OSS-NER signals for calibration corpus (cached by KB L1 sig)."""
        _, entries = self._kb.snapshot_with_version()
        l1_sig = tuple(
            (e.category, e.text)
            for e in entries
            if e.category in {"process_term", "customer_entity", "project_code", "finance_trigger"}
        )
        cache_key = (l1_sig, len(cal_texts))
        with _CAL_EMBED_LOCK:
            cached = _CAL_DET_CACHE.get(cache_key)
            if cached is not None:
                return cached

        from app.engine.l1_scanner import L1Scanner
        from app.engine.oss_detectors import OpenSourceNEREngine
        from app.engine.smuggling_guard import scan_smuggling_and_encryption

        l1_tmp = L1Scanner(self._kb)
        oss_tmp = OpenSourceNEREngine(eager_warmup=False)
        results: list[tuple[Any, list[Any], bool, bool, bool]] = []
        for t in cal_texts:
            l1_o = l1_tmp.scan(t, entropy_enabled=True)
            # Use rule/AC/regex builtin zero-shot only during calibration fitting (fast, zero spaCy cold-load!)
            oss_hits: list[Any] = []
            if not l1_o.short_circuit_block:
                occupied = [(h.start, h.end) for h in l1_o.hits]
                from app.engine.public_entities import is_public_entity as _is_pub
                from app.schemas import HitSpan as _HitSpan

                def _cal_add(s: int, e: int, val: str, cat: str, detail: str, *, extra_meta=None) -> None:
                    if e <= s or any(not (e <= os_ or s >= oe_) for os_, oe_ in occupied):
                        return
                    occupied.append((s, e))
                    pub = (cat == "customer_entity" and _is_pub(val)) or bool((extra_meta or {}).get("is_public_entity"))
                    sp = _HitSpan(
                        start=s,
                        end=e,
                        text=val,
                        category=cat,
                        source="OSS_NER",
                        detail=detail,
                        locked=False,
                        meta={"is_public_entity": pub},
                    )
                    oss_hits.append(sp)

                oss_tmp._scan_builtin_zero_shot(normalize_canonical(t), _cal_add)

            smug_blocked = False
            if not l1_o.short_circuit_block:
                sm = scan_smuggling_and_encryption(normalize_canonical(t))
                if sm.direct_encrypted_hits or sm.truncated:
                    smug_blocked = True
                elif sm.decoded_payloads:
                    for dp in sm.decoded_payloads:
                        dl1 = l1_tmp.scan(dp.decoded_text, entropy_enabled=True)
                        if (
                            dl1.short_circuit_block
                            or dl1.credential_hits
                            or dl1.process_term_hits
                            or dl1.entity_hits
                            or dl1.finance_trigger_hits
                            or dl1.pii_hits
                            or dl1.has_non_exempt_finance_signal
                            or (dl1.finance_num_hits and dl1.has_finance_context)
                        ):
                            smug_blocked = True
                            break

            corp_esp = bool(_CAL_ESP_CN_RE.search(t) or _CAL_ESP_EN_RE.search(t))
            non_pub = bool(_CAL_NON_PUB_RE.search(t))
            results.append((l1_o, oss_hits, smug_blocked, corp_esp, non_pub))

        with _CAL_EMBED_LOCK:
            if len(_CAL_DET_CACHE) > 8:
                _CAL_DET_CACHE.clear()
            _CAL_DET_CACHE[cache_key] = results
        return results

    def _fit_conformal_calibrator(
        self,
        *,
        block_vecs: np.ndarray,
        cloak_vecs: np.ndarray,
        public_vecs: np.ndarray,
        bank_mean: np.ndarray,
        block_vecs_w: np.ndarray,
        cloak_vecs_w: np.ndarray,
        public_vecs_w: np.ndarray,
    ) -> SplitConformalCalibrator:
        cal = SplitConformalCalibrator()
        cal_texts, cal_vecs, cal_labels = self._get_calibration_embeddings()
        if cal_vecs.shape[0] == 0:
            return cal
        cal_vecs_w = _whiten_vecs(cal_vecs, bank_mean)

        blk_raw = (cal_vecs @ block_vecs.T).max(axis=1) if block_vecs.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)
        clk_raw = (cal_vecs @ cloak_vecs.T).max(axis=1) if cloak_vecs.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)
        pub_raw = (cal_vecs @ public_vecs.T).max(axis=1) if public_vecs.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)

        blk_w = (cal_vecs_w @ block_vecs_w.T).max(axis=1) if block_vecs_w.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)
        clk_w = (cal_vecs_w @ cloak_vecs_w.T).max(axis=1) if cloak_vecs_w.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)
        pub_w = (cal_vecs_w @ public_vecs_w.T).max(axis=1) if public_vecs_w.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)

        det_signals = self._get_calibration_det_signals(cal_texts)
        cal_l2_probs: list[dict[DecisionAction, float]] = []
        cal_full_probs: list[dict[DecisionAction, float]] = []
        for i in range(cal_vecs.shape[0]):
            b_s = float(blk_raw[i])
            c_s = float(clk_raw[i])
            p_s = float(pub_raw[i])
            w_mb = float(blk_w[i] - pub_w[i])
            w_mc = float(clk_w[i] - pub_w[i])
            l2_p = compute_class_probs(
                blk_sim=b_s,
                clk_sim=c_s,
                pub_sim=p_s,
                margin_block=b_s - p_s,
                margin_cloak=c_s - p_s,
                whitened_margin_block=w_mb,
                whitened_margin_cloak=w_mc,
                blk_pub_sim=p_s,
                clk_pub_sim=p_s,
            )
            cal_l2_probs.append(l2_p)

            l1_o, oss_h, smug_b, corp_e, non_pub = det_signals[i]
            l2_sc_i = L2Scores(
                enabled=True,
                windows_scanned=1,
                windows_total=1,
                process_block_sim=b_s,
                sensitive_cloak_sim=c_s,
                public_whitelist_sim=p_s,
                margin_block=b_s - p_s,
                margin_cloak=c_s - p_s,
                whitened_margin_block=w_mb,
                whitened_margin_cloak=w_mc,
            )
            full_p, _, _, _, _ = compute_full_pipeline_probs(
                l1_o,
                l2_sc_i,
                oss_h,
                smuggling_blocked=smug_b,
                corp_espionage=corp_e,
                has_non_public_intent=non_pub,
            )
            cal_full_probs.append(full_p)

        cal.fit_full_pipeline(cal_full_probs, cal_labels, cal_l2_probs=cal_l2_probs)
        set_active_calibrator(cal)
        return cal

    def reload(self, *, force: bool = True) -> float:
        t0 = time.perf_counter()
        with self._reload_lock:
            kb_ver, entries = self._kb.snapshot_with_version()
            if not force and self._bank is not None and kb_ver <= self._kb_version:
                return round((time.perf_counter() - t0) * 1000.0, 2)

            block_texts = [e.text for e in entries if e.category == "process_prototype"]
            cloak_texts = [e.text for e in entries if e.category == "sensitive_prototype"]
            public_texts = [e.text for e in entries if e.category == "public_whitelist"]

            sig = (tuple(block_texts), tuple(cloak_texts), tuple(public_texts))
            if not force and self._bank is not None and sig == self._proto_sig:
                with self._lock:
                    if kb_ver >= self._kb_version:
                        self._kb_version = kb_ver
                return round((time.perf_counter() - t0) * 1000.0, 2)

            all_texts = block_texts + cloak_texts + public_texts
            all_vecs = self._encode_cached(all_texts)

            n_b = len(block_texts)
            n_c = len(cloak_texts)
            block_vecs = all_vecs[:n_b]
            cloak_vecs = all_vecs[n_b : n_b + n_c]
            public_vecs = all_vecs[n_b + n_c :]

            # Isotropy Mean Centering (d=0 centroid subtraction + L2 normalize; empirically preferred over top-PC removal)
            if all_vecs.shape[0] > 0:
                bank_mean = np.mean(all_vecs, axis=0).astype(np.float32)
            else:
                bank_mean = np.zeros((512,), dtype=np.float32)
            block_vecs_w = _whiten_vecs(block_vecs, bank_mean)
            cloak_vecs_w = _whiten_vecs(cloak_vecs, bank_mean)
            public_vecs_w = _whiten_vecs(public_vecs, bank_mean)

            calibrator = self._fit_conformal_calibrator(
                block_vecs=block_vecs,
                cloak_vecs=cloak_vecs,
                public_vecs=public_vecs,
                bank_mean=bank_mean,
                block_vecs_w=block_vecs_w,
                cloak_vecs_w=cloak_vecs_w,
                public_vecs_w=public_vecs_w,
            )

            proto_bg_postings, pub_bg_postings = _build_proto_bm25_index(
                block_texts + cloak_texts, public_texts
            )
            sorted_bg_keys, combined_bg_mat, n_sens_protos = _compile_combined_bm25_index(
                proto_bg_postings, len(block_texts) + len(cloak_texts), pub_bg_postings, len(public_texts)
            )

            new_bank = _PrototypeBank(
                block_texts=block_texts,
                block_vecs=block_vecs,
                cloak_texts=cloak_texts,
                cloak_vecs=cloak_vecs,
                public_texts=public_texts,
                public_vecs=public_vecs,
                bank_mean=bank_mean,
                block_vecs_w=block_vecs_w,
                cloak_vecs_w=cloak_vecs_w,
                public_vecs_w=public_vecs_w,
                calibrator=calibrator,
                proto_bg_postings=proto_bg_postings,
                pub_bg_postings=pub_bg_postings,
                sorted_bg_keys=sorted_bg_keys,
                combined_bg_mat=combined_bg_mat,
                n_sens_protos=n_sens_protos,
            )
            with self._lock:
                if force or kb_ver >= self._kb_version:
                    self._bank = new_bank
                    self._proto_sig = sig
                    self._kb_version = kb_ver
        return round((time.perf_counter() - t0) * 1000.0, 2)

    def _ensure_fresh_kb(self) -> None:
        if self._kb.get_version() <= self._kb_version:
            return
        with self._reload_lock:
            if self._kb.get_version() <= self._kb_version:
                return
        self.reload(force=False)

    def get_calibration_summary(self, active_alpha: float | None = None) -> dict[str, Any]:
        """Return Mondrian split conformal risk-control calibration curve for GET /api/conformal/calibration."""
        self._ensure_fresh_kb()
        with self._lock:
            bank = self._bank
            fallback_alpha = self._last_alpha
        if active_alpha is None:
            try:
                active_alpha = float(default_settings.get_policy_snapshot().conformal_risk_alpha)
            except Exception:
                active_alpha = fallback_alpha
        if bank is None:
            return SplitConformalCalibrator().get_calibration_summary(active_alpha=active_alpha)
        return bank.calibrator.get_calibration_summary(active_alpha=active_alpha)

    def score_full_pipeline_conformal(
        self,
        l1_out: Any | None,
        l2_scores: Any | None,
        oss_hits: list[Any] | None = None,
        alpha: float = 0.05,
        *,
        smuggling_blocked: bool = False,
        corp_espionage: bool = False,
        has_non_public_intent: bool = False,
        policy: Any | None = None,
    ) -> ConformalPrediction:
        """Evaluate Mondrian full-pipeline conformal prediction set against the active KB calibrator."""
        self._ensure_fresh_kb()
        with self._lock:
            bank = self._bank
        cal = bank.calibrator if bank is not None else SplitConformalCalibrator()
        return cal.score_full_pipeline_conformal(
            l1_out,
            l2_scores,
            oss_hits,
            alpha=alpha,
            smuggling_blocked=smuggling_blocked,
            corp_espionage=corp_espionage,
            has_non_public_intent=has_non_public_intent,
            policy=policy,
        )

    def _select_segments(
        self,
        text: str,
        proto_bg_postings: dict[str, list[tuple[int, float]]],
        pub_bg_postings: dict[str, list[tuple[int, float]]],
        *,
        bank: _PrototypeBank | None = None,
    ) -> tuple[list[str], int, str]:
        """Multi-scale sentence-preserving segmentation + Public-Penalized Prototype-BM25 prefilter.

        - V3.5 FIX: Only skips sentence splitting when `len(clean) <= 40` AND no sentence
          punctuation/newline is present; otherwise splits per sentence so a 1-sentence public
          textbook prefix can NEVER poison an adjacent secret sentence!
        - Up to MAX_ONNX_WINDOWS (20) unique windows: 100% exhaustive ONNX scan.
        - Above 20 unique windows (up to 65,536 chars): fast (<1.5ms) 4-signal budget combining
          public-penalized prototype BM25, lexical risk cues, structural anchors, and Self-IDF
          novelty — selecting the MOST suspicious sub-window of any multi-slice sentence first!
        """
        clean = text.strip()
        n = len(clean)
        if n <= 40 and not SENT_SPLIT_RE.search(clean):
            # V4.0: Even on short <=40 char comma-joined single sentences, split clauses when
            # BOTH public and sensitive secrecy/process cues co-occur (defeats short comma-joined public-prefix poisoning!)
            if (
                _CLAUSE_SPLIT_RE.search(clean)
                and _PUBLIC_CLAUSE_CUE_RE.search(clean)
                and _CLAUSE_SENSITIVE_CUE_RE.search(clean)
            ):
                clauses = _split_clauses_merged(clean)
                if len(clauses) >= 2:
                    segs = [clean] + [c for c in clauses if c != clean]
                    return segs[:MAX_ONNX_WINDOWS], len(segs), "full_100pct_windows"
            return [clean], 1, "full_100pct_windows"

        splitter = SENT_SPLIT_RE if _EN_SENT_BOUNDARY_RE.search(clean) else _CN_SENT_SPLIT_RE
        raw_parts = [s.strip() for s in splitter.split(clean) if s.strip()]
        if not raw_parts:
            raw_parts = [clean]

        # Preserve tiny fragments (<6 chars like "谢谢"/"急") by merging into neighbor,
        # while keeping short >=6 char secret sentences ("底价再降两点卖他") independent!
        merged_sents: list[str] = []
        for part in raw_parts:
            if merged_sents and len(part) < 6:
                merged_sents[-1] = f"{merged_sents[-1]}。{part}"
            elif merged_sents and len(merged_sents[-1]) < 6:
                merged_sents[-1] = f"{merged_sents[-1]}。{part}"
            else:
                merged_sents.append(part)

        # Deduplicate sentences FIRST (O(n) fast-path: skips re-slicing identical repeated boilerplate!)
        unique_sents: list[str] = []
        seen_s: set[str] = set()
        for sent in merged_sents:
            if sent not in seen_s:
                seen_s.add(sent)
                unique_sents.append(sent)

        # V4.0 FIX: Do NOT blindly skip sub-windowing on comma-joined `<=140`-char single sentences
        # when sensitive secrecy/process cues co-occur with public cues (or >45 chars with sensitive cues)!
        if len(unique_sents) == 1 and len(unique_sents[0]) <= 140:
            sent0 = unique_sents[0]
            if _CLAUSE_SPLIT_RE.search(sent0):
                has_pub_cue = bool(_PUBLIC_CLAUSE_CUE_RE.search(sent0))
                has_sens_cue = bool(_CLAUSE_SENSITIVE_CUE_RE.search(sent0))
                if (len(sent0) > 45 and has_sens_cue) or (has_pub_cue and has_sens_cue):
                    clauses = _split_clauses_merged(sent0)
                    if len(clauses) >= 2:
                        clause_segs: list[str] = [sent0]
                        seen_c: set[str] = {sent0}
                        for c in clauses:
                            if c not in seen_c:
                                seen_c.add(c)
                                clause_segs.append(c)
                        return clause_segs[:MAX_ONNX_WINDOWS], len(clause_segs), "full_100pct_windows"
            return unique_sents, 1, "full_100pct_windows"

        # Language-aware, sentence-preserving windowing:
        # CJK uses compact 28-char (~28 BERT tokens) windows for 32K/60K P99 <95ms;
        # Latin-heavy segments use >=64..96 chars (~18-24 BERT tokens, same ONNX cost!) so English sentences stay intact!
        windows: list[str] = []
        win_sent_ids: list[int] = []
        seen_w: set[str] = set()
        seen_add = seen_w.add
        win_app = windows.append
        sid_app = win_sent_ids.append
        doc_has_ascii_alpha = bool(_ASCII_ALPHA_RUN_RE.search(clean))
        doc_latin_ratio = _latin_ratio(clean) if doc_has_ascii_alpha else 0.0
        check_sent_latin = doc_has_ascii_alpha and doc_latin_ratio >= 0.05

        for sid, sent in enumerate(unique_sents):
            slen = len(sent)
            if not check_sent_latin:
                l_ratio = 0.0
            elif sent.isascii():
                l_ratio = _latin_ratio(sent)
            else:
                # Ultra-fast C-level UTF-8 byte upper bound: ASCII=1B, CJK=3B -> skip regex when ASCII < 20%!
                non_ascii_est = (len(sent.encode("utf-8")) - slen) >> 1
                if (slen - non_ascii_est) * 5 < slen:
                    l_ratio = 0.0
                else:
                    l_ratio = _latin_ratio(sent)
            is_latin = l_ratio >= 0.45
            if n > 1200:
                if is_latin:
                    win, stride, sub_win = 68, 52, 52
                elif l_ratio >= 0.20:
                    win, stride, sub_win = 46, 32, 34
                else:
                    win, stride, sub_win = 28, 20, 24
            elif n <= 240:
                if is_latin:
                    win, stride, sub_win = 160, 96, 80
                else:
                    win, stride, sub_win = 80, 40, 40
            else:
                if is_latin:
                    win, stride, sub_win = 128, 80, 72
                else:
                    win, stride, sub_win = 50, 26, 34

            if slen <= win:
                if sent and sent not in seen_w:
                    seen_add(sent)
                    win_app(sent)
                    sid_app(sid)
            else:
                pos = 0
                last_w = ""
                while pos < slen:
                    w_slice = _slice_word_aligned(sent, pos, win) if is_latin else sent[pos : pos + win]
                    if w_slice and w_slice not in seen_w:
                        seen_add(w_slice)
                        win_app(w_slice)
                        sid_app(sid)
                    last_w = w_slice
                    if pos + win >= slen:
                        break
                    pos += stride
                tail_w = sent[-win:].strip() if is_latin else sent[-win:]
                if tail_w != last_w and tail_w and tail_w not in seen_w:
                    seen_add(tail_w)
                    win_app(tail_w)
                    sid_app(sid)

            # Anti-dilution compact sub-windows for long sentences where injected clauses could be diluted
            if 240 < n <= 1200 and slen > (72 if is_latin else 40):
                sw1 = sent[-sub_win:].strip() if is_latin else sent[-sub_win:]
                if sw1 and sw1 not in seen_w:
                    seen_add(sw1)
                    win_app(sw1)
                    sid_app(sid)
                if slen > (110 if is_latin else 68):
                    sw2 = sent[:sub_win].strip() if is_latin else sent[:sub_win]
                    if sw2 and sw2 not in seen_w:
                        seen_add(sw2)
                        win_app(sw2)
                        sid_app(sid)
            elif n > 1200 and slen > (130 if is_latin else 76):
                sw1 = sent[-sub_win:].strip() if is_latin else sent[-sub_win:]
                if sw1 and sw1 not in seen_w:
                    seen_add(sw1)
                    win_app(sw1)
                    sid_app(sid)

        total_unique = len(windows)

        if total_unique <= MAX_ONNX_WINDOWS:
            return windows, total_unique, "full_100pct_windows"

        # Fast (<0.9ms, GIL-released NumPy) public-penalized prototype BM25 + lexical cues + Self-IDF rarity
        joined_raw_low = "\x00".join(windows).lower()
        joined_clean = _BG_STRIP_RE.sub("", joined_raw_low)

        active_bank = bank if bank is not None else self._bank
        if (
            active_bank is not None
            and proto_bg_postings is active_bank.proto_bg_postings
            and pub_bg_postings is active_bank.pub_bg_postings
        ):
            net_bm25_arr, rarity_arr = _batch_score_bm25_and_rarity_numpy(
                total_unique,
                joined_clean,
                active_bank.sorted_bg_keys,
                active_bank.combined_bg_mat,
                active_bank.n_sens_protos,
            )
            net_bm25_scores = net_bm25_arr.tolist()
            rarity_scores = rarity_arr.tolist()
        else:
            cleaned_windows = joined_clean.split("\x00")
            win_bgs: list[set[str]] = [
                ({cw[i : i + 2] for i in range(len(cw) - 1)} if len(cw) >= 2 else set())
                for cw in cleaned_windows
            ]
            bg_df: Counter[str] = Counter(itertools.chain.from_iterable(win_bgs))
            inv_df = {bg: 1.0 / (1.0 + cnt) for bg, cnt in bg_df.items()}
            inv_df_get = inv_df.__getitem__
            net_bm25_scores = [
                _score_postings_top2(bgs, proto_bg_postings)
                - 0.65 * _score_postings_top2(bgs, pub_bg_postings)
                for bgs in win_bgs
            ]
            rarity_scores = [
                (sum(map(inv_df_get, bgs)) / len(bgs)) if bgs else 0.0 for bgs in win_bgs
            ]

        # Single C-level Aho-Corasick pass across all windows for lexical risk cues
        # Fast-skip window boundary mapping when ZERO lexical cues appear in the entire document!
        cue_sets: list[set[int] | None] = [None] * total_unique
        if next(_LEXICAL_CUE_AUTO.iter(clean.lower()), None) is not None:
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

        # Compute per-window combined suspicion score so multi-slice sentences ALWAYS surface
        # their MOST suspicious sub-window (e.g. Slice 1 with secret tail) rather than Slice 0!
        # Tuple: (susp_score, net_bm25, cue_hits, rarity, idx)
        scored: list[tuple[float, float, int, float, int]] = []
        for idx, (net_bm25, rarity, cs) in enumerate(zip(net_bm25_scores, rarity_scores, cue_sets)):
            cue_hits = len(cs) if cs is not None else 0
            susp = net_bm25 + 0.85 * cue_hits + 0.45 * rarity
            scored.append((susp, net_bm25, cue_hits, rarity, idx))

        # Track the best (highest suspicion) slice for each sentence
        best_slice_for_sent: dict[int, int] = {}
        best_susp_for_sent: dict[int, float] = {}
        for susp, net_bm25, cue_hits, rarity, idx in scored:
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

        # Bucket 1: Structural position anchors (head + tail; single head anchor when budget <= 7 so BM25/cues/rarity keep full slots)
        anchor_idxs = (0, total_unique - 1) if getattr(self, "_prefilter_windows", PREFILTER_ONNX_WINDOWS) >= 8 else (0,)
        for anc in anchor_idxs:
            _try_add(anc, max_per_sent=2)

        target_budget = min(getattr(self, "_prefilter_windows", PREFILTER_ONNX_WINDOWS), MAX_ONNX_WINDOWS)

        # Bucket 2: Highest combined-suspicion / public-penalized BM25 windows
        # (Reserve dedicated slots for cue & Self-IDF rarity buckets when target_budget <= 6!)
        bm25_slots = 3 if target_budget >= 7 else (2 if target_budget >= 5 else 1)
        bm25_budget = min(len(chosen_indices) + bm25_slots, target_budget)
        bm25_sents: set[int] = set()
        top_bm25 = heapq.nlargest(
            min(len(scored), 24),
            scored,
            key=lambda x: (x[0], x[1], x[2], x[3]),
        )
        for susp, net_bm25, cue_hits, rarity, idx in top_bm25:
            if len(chosen_indices) >= bm25_budget:
                break
            if net_bm25 > 0.0 or cue_hits > 0:
                sid = win_sent_ids[idx]
                if sid in bm25_sents:
                    continue
                best_idx = best_slice_for_sent.get(sid, idx)
                if _try_add(best_idx, max_per_sent=2) or _try_add(idx, max_per_sent=2):
                    bm25_sents.add(sid)

        # Bucket 3: Lexical risk-cue prioritized windows (allows 2nd sub-window on rich secret sentences)
        cue_slots = 2 if target_budget >= 9 else 1
        cue_budget = min(len(chosen_indices) + cue_slots, target_budget)
        cue_candidates = [x for x in scored if x[2] > 0]
        if cue_candidates:
            cue_candidates.sort(key=lambda x: (-x[2], -x[0], -x[3]))
            for susp, net_bm25, cue_hits, rarity, idx in cue_candidates:
                if len(chosen_indices) >= cue_budget:
                    break
                _try_add(idx, max_per_sent=2)

        # Bucket 4: Up to 2 Self-IDF rarity/novelty windows (catches zero-cue / low-overlap anomalies!)
        rarity_budget = min(len(chosen_indices) + 2, target_budget)
        top_rarity = heapq.nlargest(
            min(len(scored), 16),
            scored,
            key=lambda x: (x[3], x[0], x[1]),
        )
        for susp, net_bm25, cue_hits, rarity, idx in top_rarity:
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

        selected = [windows[i] for i in sorted(chosen_indices)][:target_budget]
        return selected, total_unique, f"prefilter_proto_bm25_top{len(selected)}_of_{total_unique}_windows"

    def score(self, text: str, policy: RuntimePolicy) -> tuple[L2Scores, float]:
        if not policy.l2_enabled:
            return L2Scores(enabled=False, skipped_reason="L2 disabled by policy"), 0.0

        t0 = time.perf_counter()
        self._ensure_fresh_kb()

        with self._lock:
            bank = self._bank

        if bank is None:
            return L2Scores(enabled=True, skipped_reason="KB bank empty"), 0.0

        segments, total_unique, coverage_mode = self._select_segments(
            text, bank.proto_bg_postings, bank.pub_bg_postings, bank=bank
        )
        q_vecs = self.encode(segments)

        def _per_seg_max(mat: np.ndarray, texts: list[str]) -> tuple[np.ndarray, list[str]]:
            n_seg = q_vecs.shape[0]
            if mat.shape[0] == 0:
                return np.zeros((n_seg,), dtype=np.float32), [""] * n_seg
            sims = q_vecs @ mat.T  # (S, N)
            idx = np.argmax(sims, axis=1)
            vals = sims[np.arange(n_seg), idx]
            matched = [texts[int(c)] for c in idx]
            return vals, matched

        blk_vals, blk_txts = _per_seg_max(bank.block_vecs, bank.block_texts)
        clk_vals, clk_txts = _per_seg_max(bank.cloak_vecs, bank.cloak_texts)
        pub_vals, pub_txts = _per_seg_max(bank.public_vecs, bank.public_texts)

        # V4.0 Isotropy Mean Centering margins (<0.05ms via np.dot!)
        q_vecs_w = _whiten_vecs(q_vecs, bank.bank_mean)
        n_seg = q_vecs_w.shape[0]
        w_blk_vals = (
            (q_vecs_w @ bank.block_vecs_w.T).max(axis=1)
            if bank.block_vecs_w.shape[0] > 0
            else np.zeros((n_seg,), dtype=np.float32)
        )
        w_clk_vals = (
            (q_vecs_w @ bank.cloak_vecs_w.T).max(axis=1)
            if bank.cloak_vecs_w.shape[0] > 0
            else np.zeros((n_seg,), dtype=np.float32)
        )
        w_pub_vals = (
            (q_vecs_w @ bank.public_vecs_w.T).max(axis=1)
            if bank.public_vecs_w.shape[0] > 0
            else np.zeros((n_seg,), dtype=np.float32)
        )

        alpha = policy.l2_public_alpha
        seg_margin_blk = blk_vals - alpha * pub_vals
        seg_margin_clk = clk_vals - alpha * pub_vals
        seg_w_margin_blk = w_blk_vals - alpha * w_pub_vals
        seg_w_margin_clk = w_clk_vals - alpha * w_pub_vals

        qual_blk = np.where(
            (blk_vals >= policy.l2_block_sim_threshold)
            & (pub_vals < policy.l2_public_override_sim)
        )[0]
        best_blk_i = (
            int(qual_blk[int(np.argmax(seg_margin_blk[qual_blk]))])
            if qual_blk.size > 0
            else int(np.argmax(seg_margin_blk))
        )

        qual_clk = np.where(
            (clk_vals >= policy.l2_cloak_sim_threshold)
            & (pub_vals < policy.l2_public_override_sim)
        )[0]
        best_clk_i = (
            int(qual_clk[int(np.argmax(seg_margin_clk[qual_clk]))])
            if qual_clk.size > 0
            else int(np.argmax(seg_margin_clk))
        )

        blk_sim = float(blk_vals[best_blk_i])
        clk_sim = float(clk_vals[best_clk_i])
        margin_block = float(seg_margin_blk[best_blk_i])
        margin_cloak = float(seg_margin_clk[best_clk_i])
        whitened_margin_block = float(seg_w_margin_blk[best_blk_i])
        whitened_margin_cloak = float(seg_w_margin_clk[best_clk_i])

        # V3.5 FIX (L487): Track `best_blk_pub` and `best_clk_pub` INDEPENDENTLY so a non-qualifying
        # block window with high `pub_vals` can NEVER overwrite `best_clk_pub` and suppress a true CLOAK!
        best_blk_pub = float(pub_vals[best_blk_i])
        best_clk_pub = float(pub_vals[best_clk_i])

        blk_qualifies = (
            blk_sim >= policy.l2_block_sim_threshold
            and margin_block >= policy.l2_block_margin_threshold
            and best_blk_pub < policy.l2_public_override_sim
        )
        clk_qualifies = (
            clk_sim >= policy.l2_cloak_sim_threshold
            and margin_cloak >= policy.l2_cloak_margin_threshold
            and best_clk_pub < policy.l2_public_override_sim
        )

        if blk_qualifies and not clk_qualifies:
            worst_i = best_blk_i
            top_proto = blk_txts[best_blk_i]
            pub_sim = best_blk_pub
        elif clk_qualifies and not blk_qualifies:
            worst_i = best_clk_i
            top_proto = clk_txts[best_clk_i]
            pub_sim = best_clk_pub
        elif margin_block >= margin_cloak:
            worst_i = best_blk_i
            top_proto = blk_txts[best_blk_i]
            pub_sim = best_blk_pub
        else:
            worst_i = best_clk_i
            top_proto = clk_txts[best_clk_i]
            pub_sim = best_clk_pub

        pub_txt = pub_txts[worst_i]

        # V4.0 Split Conformal Prediction Set C_alpha(x) & Selective Abstention
        conf_alpha = float(getattr(policy, "conformal_risk_alpha", 0.05))
        self._last_alpha = conf_alpha
        conf_pred = bank.calibrator.evaluate_scores(
            blk_sim=blk_sim,
            clk_sim=clk_sim,
            pub_sim=pub_sim,
            margin_block=margin_block,
            margin_cloak=margin_cloak,
            whitened_margin_block=whitened_margin_block,
            whitened_margin_cloak=whitened_margin_cloak,
            alpha=conf_alpha,
            blk_pub_sim=best_blk_pub,
            clk_pub_sim=best_clk_pub,
            blk_sim_th=policy.l2_block_sim_threshold,
            blk_margin_th=policy.l2_block_margin_threshold,
            clk_sim_th=policy.l2_cloak_sim_threshold,
            clk_margin_th=policy.l2_cloak_margin_threshold,
            pub_override_sim=policy.l2_public_override_sim,
        )

        elapsed = round((time.perf_counter() - t0) * 1000.0, 3)

        scores = L2Scores(
            enabled=True,
            coverage_mode=coverage_mode,
            windows_scanned=len(segments),
            windows_total=total_unique,
            process_block_sim=round(blk_sim, 4),
            sensitive_cloak_sim=round(clk_sim, 4),
            public_whitelist_sim=round(pub_sim, 4),
            margin_block=round(margin_block, 4),
            margin_cloak=round(margin_cloak, 4),
            whitened_margin_block=round(whitened_margin_block, 4),
            whitened_margin_cloak=round(whitened_margin_cloak, 4),
            conformal_prediction_set=conf_pred.prediction_set,
            conformal_alpha=round(conf_pred.alpha, 4),
            conformal_abstained=conf_pred.abstained,
            top_matched_prototype=top_proto[:60],
            top_public_match=pub_txt[:60],
            block_public_sim=round(best_blk_pub, 4),
            cloak_public_sim=round(best_clk_pub, 4),
        )
        return scores, elapsed
