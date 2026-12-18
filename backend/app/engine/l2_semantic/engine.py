"""L2SemanticEngine: Multi-session ONNX int8 pool, leader-follower coalescing, whitening, and Mondrian calibration."""

from __future__ import annotations

import asyncio
import hashlib
from concurrent.futures import CancelledError
import os
import queue
import re
import secrets
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

# Avoid Rust tokenizers Rayon thread-pool oversubscription when ONNX Runtime sessions run in parallel
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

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
from app.engine.l2_semantic.prefilter import (
    MAX_ONNX_WINDOWS,
    PREFILTER_ONNX_WINDOWS,
    _build_proto_bm25_index,
    _compile_combined_bm25_index,
    _whiten_vecs,
)
from app.engine.l2_semantic.segments import select_segments
from app.engine.normalizer import normalize_canonical, normalize_canonical_if_changed
from app.schemas import DecisionAction, L2Scores

# Module-level caches for the frozen held-out conformal calibration corpus (n=216)
_CAL_EMBED_CACHE: dict[tuple[str, int], tuple[list[str], np.ndarray, list[DecisionAction]]] = {}
_CAL_DET_CACHE: dict[tuple[tuple[tuple[str, str], ...], int], list[tuple[Any, list[Any], bool, bool, bool]]] = {}
_CAL_EMBED_LOCK = threading.Lock()

# Lightweight calibration espionage / non-public cues (mirrors decision package without circular import)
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


# Adaptive ONNX micro-batch split thresholds:
# Even for small batches (n <= micro_batch_size, e.g. [12, 16, 20, 150] or [28, 40, 44, 96]),
# padding short sequences up to a long tail wastes O(B * L^2) self-attention and GEMM compute.
_ADAPTIVE_SPAN_THRESHOLD = 28
_ADAPTIVE_SMALL_STEP_GAP = 32
_ADAPTIVE_MIN_SAVED_PAD_TOKENS = 96


def partition_adaptive_length_batches(
    lengths: Sequence[int],
    micro_batch_size: int = 8,
    *,
    span_threshold: int = _ADAPTIVE_SPAN_THRESHOLD,
    small_step_gap: int = _ADAPTIVE_SMALL_STEP_GAP,
    min_saved_pad_tokens: int = _ADAPTIVE_MIN_SAVED_PAD_TOKENS,
) -> list[list[int]]:
    """Partition encoded sequence indices into length-sorted ONNX micro-batches."""
    n = len(lengths)
    if n == 0:
        return []
    if n == 1:
        return [[0]]

    mb = max(1, int(micro_batch_size))
    if n <= mb and (max(lengths) - min(lengths)) < span_threshold:
        return [list(range(n))]

    order = sorted(range(n), key=lengths.__getitem__)
    chunks: list[list[int]] = []
    cur_chunk: list[int] = []
    chunk_min_l = 0
    prev_l = 0
    for orig_idx in order:
        l_cur = lengths[orig_idx]
        if not cur_chunk:
            cur_chunk = [orig_idx]
            chunk_min_l = l_cur
            prev_l = l_cur
            continue

        step_gap = l_cur - prev_l
        saved_pad_tokens = len(cur_chunk) * step_gap
        should_split = (
            len(cur_chunk) >= mb
            or (len(cur_chunk) >= 4 and (l_cur - chunk_min_l) >= span_threshold)
            or (step_gap >= small_step_gap and saved_pad_tokens >= min_saved_pad_tokens)
        )
        if should_split:
            chunks.append(cur_chunk)
            cur_chunk = [orig_idx]
            chunk_min_l = l_cur
        else:
            cur_chunk.append(orig_idx)
        prev_l = l_cur

    if cur_chunk:
        chunks.append(cur_chunk)
    return chunks


# Process-wide shared ONNX Runtime session pools (prevents duplicate ORT thread pools & 300MB RAM bloat across instances!)
_SHARED_ONNX_POOL_LOCK = threading.Lock()
_SHARED_ONNX_POOLS: dict[
    tuple[str, int, int, int, str],
    tuple[list[_OnnxSessionSlot], queue.Queue[_OnnxSessionSlot]],
] = {}


class _PoolWaitTimeout(TimeoutError):
    """Raised only before an inference slot is assigned."""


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
        # Zero-plaintext salted blake2b LRU vector cache for repeated conversation/template segments (~4MB cap)
        self._seg_cache_salt: bytes = secrets.token_bytes(32)
        self._seg_cache_max: int = _parse_positive_int_env("PRISM_L2_SEG_CACHE_SIZE", 2048, low=0, high=8192)
        self._seg_cache_lock = threading.Lock()
        self._seg_vec_cache: OrderedDict[bytes, np.ndarray] = OrderedDict()
        self._seg_cache_hits: int = 0
        self._seg_cache_misses: int = 0
        self._last_alpha: float = 0.05

        model_path = MODEL_DIR / "model_quantized.onnx"
        tok_path = MODEL_DIR / "tokenizer.json"
        if not model_path.exists() or not tok_path.exists():
            raise FileNotFoundError(f"Quantized ONNX model or tokenizer missing in {MODEL_DIR}")
        self._model_cache_key = (str(model_path.resolve()), self._max_length)

        cpu_cnt = os.cpu_count() or 4
        workers_hint = _parse_positive_int_env("PRISM_WORKERS", 1, low=1, high=16)
        phys_cores = max(2, cpu_cnt // 2) if cpu_cnt >= 8 else cpu_cnt
        default_pool_size = 1 if workers_hint >= 2 else min(4, max(2, phys_cores // 4))
        self._pool_size = _parse_positive_int_env("PRISM_ONNX_POOL_SIZE", default_pool_size, low=1, high=8)
        per_worker_cores = max(1, phys_cores // workers_hint)
        default_intra_threads = max(1, min(4, max(2, per_worker_cores) // self._pool_size))
        self._intra_op_threads = _parse_positive_int_env("PRISM_ONNX_INTRA_THREADS", default_intra_threads, low=1, high=4)
        default_prefilter = PREFILTER_ONNX_WINDOWS if cpu_cnt >= 6 else 4
        self._prefilter_windows = _parse_positive_int_env(
            "PRISM_ONNX_PREFILTER_WINDOWS", default_prefilter, low=4, high=MAX_ONNX_WINDOWS
        )
        self._micro_batch_size = _parse_positive_int_env("PRISM_ONNX_MICRO_BATCH_SIZE", 32, low=4, high=64)
        self._max_coalesce_seqs = _parse_positive_int_env("PRISM_ONNX_MAX_COALESCE_SEQS", 10, low=0, high=64)
        allow_spinning = os.environ.get("PRISM_ONNX_ALLOW_SPINNING", "0").strip()
        if allow_spinning not in {"0", "1"}:
            allow_spinning = "0"

        self._short_lock = threading.Lock()
        self._short_leader_active: bool = False
        self._short_waiters: deque[_CoalescedRequest] = deque()
        self._active_sessions: int = 0
        self._peak_active_sessions: int = 0
        self._queue_waiters: int = 0
        self._peak_queue_waiters: int = 0
        self._total_inferences: int = 0
        self._queued_inferences: int = 0
        # Counts refer to nonempty encode() calls, including individual coalesced followers.
        self._submitted = self._completed = self._rejected = 0
        self._cancelled = self._queue_timeout = self._failed = self._in_flight = 0
        self._admission_limit = _parse_positive_int_env("PRISM_ONNX_MAX_INFLIGHT", 0, low=0, high=100000)
        timeout_ms = _parse_positive_int_env("PRISM_ONNX_QUEUE_TIMEOUT_MS", 0, low=0, high=3600000)
        self._wait_limit = timeout_ms / 1000 if timeout_ms else None
        self._coalesced_batches: int = 0
        self._coalesced_requests: int = 0
        self._adaptive_batch_splits: int = 0
        self._total_queue_wait_ms: float = 0.0
        self._max_queue_wait_ms: float = 0.0

        self._slots, self._session_pool = self._get_or_init_shared_pool(
            str(model_path), str(tok_path), allow_spinning
        )

        # Backward-compatible references for diagnostic/parity audits
        self._session = self._slots[0].session
        self._tokenizer = self._slots[0].tokenizer
        self._input_names = list(self._slots[0].input_names)
        self._bank: _PrototypeBank | None = None

        self.reload()

    def _get_or_init_shared_pool(
        self, model_path: str, tok_path: str, allow_spinning: str
    ) -> tuple[list[_OnnxSessionSlot], queue.Queue[_OnnxSessionSlot]]:
        pool_key = (model_path, self._pool_size, self._intra_op_threads, self._max_length, allow_spinning)
        with _SHARED_ONNX_POOL_LOCK:
            cached = _SHARED_ONNX_POOLS.get(pool_key)
            if cached is not None:
                return cached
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
                sess = ort.InferenceSession(model_path, sess_options=opts, providers=["CPUExecutionProvider"])
                tok = Tokenizer.from_file(tok_path)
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
                self._encode_with_slot(slot, warmup_texts)
                shared_slots.append(slot)
                shared_pool.put(slot)
            _SHARED_ONNX_POOLS[pool_key] = (shared_slots, shared_pool)
            return shared_slots, shared_pool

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
                "submitted": self._submitted,
                "completed": self._completed,
                "rejected": self._rejected,
                "cancelled": self._cancelled,
                "queue_timeout": self._queue_timeout,
                "failed": self._failed,
                "in_flight": self._in_flight,
                "dropped": self._rejected + self._cancelled + self._queue_timeout,
                "dropped_requests": self._rejected + self._cancelled + self._queue_timeout,
                "coalesced_batches": self._coalesced_batches,
                "coalesced_requests": self._coalesced_requests,
                "adaptive_batch_splits": self._adaptive_batch_splits,
                "seg_cache_hits": self._seg_cache_hits,
                "seg_cache_misses": self._seg_cache_misses,
                "seg_cache_entries": len(self._seg_vec_cache),
                "avg_queue_wait_ms": round(avg_wait, 3),
                "max_queue_wait_ms": round(self._max_queue_wait_ms, 3),
            }

    def _run_encoded_chunk(self, slot: _OnnxSessionSlot, chunk_encoded: list[Any]) -> np.ndarray:
        return self._run_id_chunk(slot, [enc.ids for enc in chunk_encoded])

    def _run_id_chunk(self, slot: _OnnxSessionSlot, chunk_encoded: list[list[int]]) -> np.ndarray:
        """Pad an already-truncated batch dynamically to `min(max_length, max_actual_len)` and execute ONNX."""
        bsz = len(chunk_encoded)
        max_len = max(1, min(self._max_length, max(map(len, chunk_encoded), default=1)))

        input_ids = np.zeros((bsz, max_len), dtype=np.int64)
        attention_mask = np.zeros((bsz, max_len), dtype=np.int64)
        for row_i, ids in enumerate(chunk_encoded):
            n_tok = min(len(ids), max_len)
            if n_tok > 0:
                input_ids[row_i, :n_tok] = ids[:n_tok]
                attention_mask[row_i, :n_tok] = 1

        ort_inputs: dict[str, np.ndarray] = {"input_ids": input_ids, "attention_mask": attention_mask}
        if slot.has_token_type_ids:
            ort_inputs["token_type_ids"] = np.zeros((bsz, max_len), dtype=np.int64)

        outputs = slot.session.run(None, ort_inputs)
        hidden = outputs[0]
        cls_vecs = hidden[:, 0, :].astype(np.float32) if hidden.ndim == 3 else hidden.astype(np.float32)
        norms = np.maximum(np.linalg.norm(cls_vecs, axis=1, keepdims=True), 1e-12)
        return cls_vecs / norms

    def _encode_with_slot(self, slot: _OnnxSessionSlot, texts: list[str]) -> np.ndarray:
        prepared = [normalize_canonical_if_changed(t)[0].lower() for t in texts]
        # tokenizers materializes a new Python list on each .ids access.
        encoded = [enc.ids for enc in slot.tokenizer.encode_batch(prepared)]
        n = len(encoded)
        if n == 0:
            return np.zeros((0, 512), dtype=np.float32)
        if n == 1:
            return self._run_id_chunk(slot, encoded)

        lengths = list(map(len, encoded))
        chunks = partition_adaptive_length_batches(lengths, self._micro_batch_size)
        if len(chunks) == 1:
            return self._run_id_chunk(slot, encoded)

        with self._telemetry_lock:
            self._adaptive_batch_splits += 1

        out_vecs: np.ndarray | None = None
        for ch_idxs in chunks:
            ch_vecs = self._run_id_chunk(slot, [encoded[i] for i in ch_idxs])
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

    def _release_slot(self, slot: _OnnxSessionSlot) -> None:
        with self._telemetry_lock:
            self._active_sessions -= 1
        self._session_pool.put(slot)

    def _acquire_slot_blocking(self, started: float) -> _OnnxSessionSlot:
        with self._telemetry_lock:
            self._queue_waiters += 1
            if self._queue_waiters > self._peak_queue_waiters:
                self._peak_queue_waiters = self._queue_waiters
        try:
            timeout = max(0.0, self._wait_limit - (time.perf_counter() - started)) if self._wait_limit else None
            return self._session_pool.get(timeout=timeout)
        except queue.Empty as exc:
            raise _PoolWaitTimeout("ONNX queue deadline exceeded") from exc
        finally:
            with self._telemetry_lock:
                self._queue_waiters = max(0, self._queue_waiters - 1)

    def _promote_short_leader_locked(self) -> None:
        if self._short_waiters:
            nxt = self._short_waiters.popleft()
            nxt.become_leader = True
            nxt.done.set()
        else:
            self._short_leader_active = False

    def _encode_coalesced_short(self, texts: list[str], t_acq: float, max_coal: int) -> np.ndarray:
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
                if not req.done.wait(self._wait_limit):
                    with self._short_lock:
                        # Once dequeued, this request is running in the leader's batch.
                        # Do not time out successful work or strand a promoted leader.
                        if req in self._short_waiters:
                            self._short_waiters.remove(req)
                            raise _PoolWaitTimeout("ONNX batch queue deadline exceeded")
                    req.done.wait()
            finally:
                with self._telemetry_lock:
                    self._queue_waiters = max(0, self._queue_waiters - 1)
            if not req.become_leader:
                self._record_follower_done((time.perf_counter() - t_acq) * 1000.0)
                if req.error is not None:
                    raise req.error
                assert req.result is not None
                return req.result

        try:
            slot = self._acquire_slot_blocking(t_acq)
        except BaseException:
            with self._short_lock:
                self._promote_short_leader_locked()
            raise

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
            self._promote_short_leader_locked()

        self._record_infer_start((time.perf_counter() - t_acq) * 1000.0, coalesced_count=1 + len(followers))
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
            self._release_slot(slot)
            slot_returned = True
            for fl, (s0, s1) in zip(followers, slices[1:]):
                fl.result = merged_vecs[s0:s1]
                fl.done.set()
            return merged_vecs[0 : len(texts)]
        except BaseException as exc:
            if not slot_returned:
                self._release_slot(slot)
                slot_returned = True
            for fl in followers:
                fl.error = exc
                fl.done.set()
            raise
        finally:
            if not slot_returned:
                self._release_slot(slot)

    def encode(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, 512), dtype=np.float32)

        with self._telemetry_lock:
            self._submitted += 1
            if self._admission_limit and self._in_flight >= self._admission_limit:
                self._rejected += 1
                raise RuntimeError("ONNX admission limit reached")
            self._in_flight += 1
        outcome = "failed"
        try:
            result = self._encode_admitted(texts)
            outcome = "completed"
            return result
        except _PoolWaitTimeout:
            outcome = "timeout"
            raise
        except (CancelledError, asyncio.CancelledError):
            outcome = "cancelled"
            raise
        finally:
            with self._telemetry_lock:
                self._in_flight -= 1
                if outcome == "completed":
                    self._completed += 1
                elif outcome == "timeout":
                    self._queue_timeout += 1
                elif outcome == "cancelled":
                    self._cancelled += 1
                else:
                    self._failed += 1

    def _encode_admitted(self, texts: list[str]) -> np.ndarray:
        t_acq = time.perf_counter()
        max_coal = self._max_coalesce_seqs
        is_short = max_coal > 0 and len(texts) <= 4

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
                self._release_slot(slot)

        if not is_short:
            slot = self._acquire_slot_blocking(t_acq)
            self._record_infer_start((time.perf_counter() - t_acq) * 1000.0)
            try:
                return self._encode_with_slot(slot, texts)
            finally:
                self._release_slot(slot)

        return self._encode_coalesced_short(texts, t_acq, max_coal)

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
        chunks: list[np.ndarray] = [self.encode(texts[i : i + 32]) for i in range(0, len(texts), 32)]
        vecs = np.vstack(chunks) if chunks else np.zeros((0, 512), dtype=np.float32)
        with _CAL_EMBED_LOCK:
            _CAL_EMBED_CACHE[self._model_cache_key] = (texts, vecs, labels)
        return texts, vecs, labels

    def _get_calibration_det_signals(
        self,
        cal_texts: list[str],
    ) -> list[tuple[Any, list[Any], bool, bool, bool]]:
        """Compute deterministic L0/Smuggling/L1 + built-in OSS-NER signals for calibration corpus."""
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
        from app.engine.public_entities import is_public_entity as _is_pub
        from app.engine.smuggling_guard import scan_smuggling_and_encryption
        from app.schemas import HitSpan as _HitSpan

        l1_tmp = L1Scanner(self._kb)
        oss_tmp = OpenSourceNEREngine(eager_warmup=False)
        results: list[tuple[Any, list[Any], bool, bool, bool]] = []
        for t in cal_texts:
            l1_o = l1_tmp.scan(t, entropy_enabled=True)
            oss_hits: list[Any] = []
            if not l1_o.short_circuit_block:
                occupied = [(h.start, h.end) for h in l1_o.hits]

                def _cal_add(s: int, e: int, val: str, cat: str, detail: str, *, extra_meta=None) -> None:
                    if e <= s or any(not (e <= os_ or s >= oe_) for os_, oe_ in occupied):
                        return
                    occupied.append((s, e))
                    pub = (cat == "customer_entity" and _is_pub(val)) or bool((extra_meta or {}).get("is_public_entity"))
                    oss_hits.append(
                        _HitSpan(
                            start=s,
                            end=e,
                            text=val,
                            category=cat,
                            source="OSS_NER",
                            detail=detail,
                            locked=False,
                            meta={"is_public_entity": pub},
                        )
                    )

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
            b_s, c_s, p_s = float(blk_raw[i]), float(clk_raw[i]), float(pub_raw[i])
            w_mb, w_mc = float(blk_w[i] - pub_w[i]), float(clk_w[i] - pub_w[i])
            cal_l2_probs.append(
                compute_class_probs(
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
            )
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

            all_vecs = self._encode_cached(block_texts + cloak_texts + public_texts)
            n_b, n_c = len(block_texts), len(cloak_texts)
            block_vecs = all_vecs[:n_b]
            cloak_vecs = all_vecs[n_b : n_b + n_c]
            public_vecs = all_vecs[n_b + n_c :]

            bank_mean = (
                np.mean(all_vecs, axis=0).astype(np.float32)
                if all_vecs.shape[0] > 0
                else np.zeros((512,), dtype=np.float32)
            )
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

            proto_bg_postings, pub_bg_postings = _build_proto_bm25_index(block_texts + cloak_texts, public_texts)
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
        return select_segments(
            text,
            proto_bg_postings,
            pub_bg_postings,
            active_bank=bank if bank is not None else self._bank,
            prefilter_windows=getattr(self, "_prefilter_windows", PREFILTER_ONNX_WINDOWS),
        )

    def _encode_segments_cached(self, segments: list[str]) -> np.ndarray:
        """Encode segments using zero-plaintext salted blake2b LRU cache (prefix/template/multi-turn acceleration)."""
        n = len(segments)
        if n == 0:
            return np.zeros((0, 512), dtype=np.float32)
        cap = self._seg_cache_max
        if cap <= 0:
            return self.encode(segments)

        salt = self._seg_cache_salt
        keys = [hashlib.blake2b(s.encode("utf-8"), digest_size=16, key=salt).digest() for s in segments]
        found: dict[int, np.ndarray] = {}
        miss_order: list[tuple[bytes, str]] = []
        miss_key_to_idx: dict[bytes, int] = {}

        with self._seg_cache_lock:
            for i, (k, seg) in enumerate(zip(keys, segments)):
                vec = self._seg_vec_cache.get(k)
                if vec is not None:
                    self._seg_vec_cache.move_to_end(k)
                    found[i] = vec
                elif k not in miss_key_to_idx:
                    miss_key_to_idx[k] = len(miss_order)
                    miss_order.append((k, seg))

        hits = len(found)
        misses = n - hits
        with self._telemetry_lock:
            self._seg_cache_hits += hits
            self._seg_cache_misses += misses
            if not miss_order:
                self._total_inferences += 1

        if not miss_order:
            return np.stack([found[i] for i in range(n)], axis=0)

        new_vecs = self.encode([seg for _, seg in miss_order])
        with self._seg_cache_lock:
            for (k, _), vec in zip(miss_order, new_vecs):
                self._seg_vec_cache[k] = vec
                self._seg_vec_cache.move_to_end(k)
            while len(self._seg_vec_cache) > cap:
                self._seg_vec_cache.popitem(last=False)

        out = np.empty((n, new_vecs.shape[1]), dtype=np.float32)
        for i, k in enumerate(keys):
            vec = found.get(i)
            out[i] = vec if vec is not None else new_vecs[miss_key_to_idx[k]]
        return out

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
        q_vecs = self._encode_segments_cached(segments)

        def _per_seg_max(mat: np.ndarray, texts: list[str]) -> tuple[np.ndarray, list[str]]:
            n_seg = q_vecs.shape[0]
            if mat.shape[0] == 0:
                return np.zeros((n_seg,), dtype=np.float32), [""] * n_seg
            sims = q_vecs @ mat.T
            idx = np.argmax(sims, axis=1)
            return sims[np.arange(n_seg), idx], [texts[int(c)] for c in idx]

        blk_vals, blk_txts = _per_seg_max(bank.block_vecs, bank.block_texts)
        clk_vals, clk_txts = _per_seg_max(bank.cloak_vecs, bank.cloak_texts)
        pub_vals, pub_txts = _per_seg_max(bank.public_vecs, bank.public_texts)

        q_vecs_w = _whiten_vecs(q_vecs, bank.bank_mean)
        n_seg = q_vecs_w.shape[0]
        w_blk_vals = (q_vecs_w @ bank.block_vecs_w.T).max(axis=1) if bank.block_vecs_w.shape[0] > 0 else np.zeros((n_seg,), dtype=np.float32)
        w_clk_vals = (q_vecs_w @ bank.cloak_vecs_w.T).max(axis=1) if bank.cloak_vecs_w.shape[0] > 0 else np.zeros((n_seg,), dtype=np.float32)
        w_pub_vals = (q_vecs_w @ bank.public_vecs_w.T).max(axis=1) if bank.public_vecs_w.shape[0] > 0 else np.zeros((n_seg,), dtype=np.float32)

        alpha = policy.l2_public_alpha
        seg_margin_blk = blk_vals - alpha * pub_vals
        seg_margin_clk = clk_vals - alpha * pub_vals
        seg_w_margin_blk = w_blk_vals - alpha * w_pub_vals
        seg_w_margin_clk = w_clk_vals - alpha * w_pub_vals

        qual_blk = np.where((blk_vals >= policy.l2_block_sim_threshold) & (pub_vals < policy.l2_public_override_sim))[0]
        best_blk_i = int(qual_blk[int(np.argmax(seg_margin_blk[qual_blk]))]) if qual_blk.size > 0 else int(np.argmax(seg_margin_blk))
        qual_clk = np.where((clk_vals >= policy.l2_cloak_sim_threshold) & (pub_vals < policy.l2_public_override_sim))[0]
        best_clk_i = int(qual_clk[int(np.argmax(seg_margin_clk[qual_clk]))]) if qual_clk.size > 0 else int(np.argmax(seg_margin_clk))

        blk_sim, clk_sim = float(blk_vals[best_blk_i]), float(clk_vals[best_clk_i])
        margin_block, margin_cloak = float(seg_margin_blk[best_blk_i]), float(seg_margin_clk[best_clk_i])
        whitened_margin_block, whitened_margin_cloak = float(seg_w_margin_blk[best_blk_i]), float(seg_w_margin_clk[best_clk_i])
        best_blk_pub, best_clk_pub = float(pub_vals[best_blk_i]), float(pub_vals[best_clk_i])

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

        if (blk_qualifies and not clk_qualifies) or (not (clk_qualifies and not blk_qualifies) and margin_block >= margin_cloak):
            worst_i, top_proto, pub_sim = best_blk_i, blk_txts[best_blk_i], best_blk_pub
        else:
            worst_i, top_proto, pub_sim = best_clk_i, clk_txts[best_clk_i], best_clk_pub

        pub_txt = pub_txts[worst_i]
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
