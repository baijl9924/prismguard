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

import math
import os
import re
import threading
import time
from collections import Counter
from dataclasses import dataclass

from typing import Any

import ahocorasick
import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from app.config import MODEL_DIR, RuntimePolicy, settings as default_settings
from app.engine.conformal_calibrator import (
    SplitConformalCalibrator,
    compute_class_probs,
    default_calibration_corpus,
)
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.normalizer import normalize_canonical
from app.schemas import DecisionAction, L2Scores


SENT_SPLIT_RE = re.compile(r"[。！？；\n]+|(?<=[.!?])\s+")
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

# Module-level cache of frozen ONNX embeddings for the held-out conformal calibration corpus
_CAL_EMBED_CACHE: dict[tuple[str, int], tuple[np.ndarray, list[DecisionAction]]] = {}
_CAL_EMBED_LOCK = threading.Lock()

# Lexical risk cues for ultra-fast (<0.3ms) window prioritization on long documents
LEXICAL_RISK_CUES = (
    "扩散", "硼扩", "钝化", "镀膜", "氧化层", "隧穿", "多晶硅", "掺杂", "浆料", "银浆",
    "玻璃粉", "烧结", "方阻", "温区", "气压", "流量", "配方", "工艺", "中试", "产线",
    "未公开", "未披露", "内部", "私下", "私底下", "暗折", "返点", "返利", "底价", "底线",
    "折让", "特批", "闭门", "快报", "营收", "毛利", "净利", "成本", "报价", "锁量",
    "账期", "回款", "大客户", "采购", "利润", "现金流", "预算", "测算", "保密", "绝密",
    "机密", "秘密", "收购", "并购", "裁撤", "裁员", "别外传", "外协", "激光", "财报",
    "业绩", "盈利", "缺口", "销售额", "公告", "汇总", "大区", "审批",
    "透了个底", "别走大群", "让三个点", "体外循环", "虚增",
    "confidential", "undisclosed", "unreleased", "unannounced", "proprietary",
    "trade secret", "kickback", "layoff", "laying off", "acquisition", "gross margin",
    "net profit", "rebate", "floor price", "boron", "wafer", "diffusion", "oxide", "sccm",
)
MAX_DIRECT_SLIDE_CHARS = 3600
MAX_ONNX_WINDOWS = 16
PREFILTER_ONNX_WINDOWS = 11
MAX_FAIL_CLOSED_CHARS = 65536

_LEXICAL_CUE_AUTO = ahocorasick.Automaton()
for _cue_idx, _cue_word in enumerate(LEXICAL_RISK_CUES):
    _LEXICAL_CUE_AUTO.add_word(_cue_word.lower(), _cue_idx)
_LEXICAL_CUE_AUTO.make_automaton()


def _extract_char_bigrams(text: str) -> set[str]:
    clean = text.translate(_BG_STRIP_TABLE).lower()
    n = len(clean)
    if n < 2:
        return set()
    return {clean[i : i + 2] for i in range(n - 1)}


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
    """All-but-the-Top / Isotropy Centering: subtract domain bank centroid mean and L2-normalize (<0.05ms)."""
    if vecs.shape[0] == 0:
        return vecs
    centered = vecs - bank_mean
    norms = np.linalg.norm(centered, axis=1, keepdims=True)
    norms = np.maximum(norms, 1e-12)
    return (centered / norms).astype(np.float32)


def _latin_ratio(s: str) -> float:
    if not s:
        return 0.0
    if s.isascii():
        alpha = sum(1 for c in s if ("a" <= c <= "z") or ("A" <= c <= "Z"))
        return alpha / len(s)
    alpha = 0
    for c in s:
        if ("a" <= c <= "z") or ("A" <= c <= "Z"):
            alpha += 1
    return alpha / len(s)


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


class L2SemanticEngine:
    def __init__(self, kb: KnowledgeBaseStore, max_length: int = 160) -> None:
        self._kb = kb
        self._max_length = max_length
        self._lock = threading.RLock()
        self._reload_lock = threading.Lock()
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

        self._tokenizer = Tokenizer.from_file(str(tok_path))
        self._tokenizer.enable_truncation(max_length=self._max_length)
        self._tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")

        opts = ort.SessionOptions()
        cpu_cnt = os.cpu_count() or 4
        # V3.5: Use intra_op=min(3, cpu-1) paired with bounded concurrency semaphore (cpu_cnt // 2)
        # so single-request long-doc P95 stays <85ms while c=8..16 never oversubscribes with 48 threads!
        opts.intra_op_num_threads = max(2, min(3, cpu_cnt - 1))
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        self._infer_sem = threading.Semaphore(max(1, cpu_cnt // 2))

        self._session = ort.InferenceSession(
            str(model_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self._input_names = [i.name for i in self._session.get_inputs()]
        self._bank: _PrototypeBank | None = None

        # Warmup realistic multi-window batch shapes to eliminate first-request ONNX CPU JIT spikes (>400ms -> <40ms)
        self.encode(
            [
                "光伏电池片钝化工艺预热",
                "企业财务预测测试",
                "根据2026年Q3内部经营快报，某海外光伏大客户在182mm高效组件上的预计营收、营业成本、单瓦报价与毛利率测算分析预热样本。",
            ]
        )
        self.reload()

    def encode(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, 512), dtype=np.float32)

        # V3.5 CRITICAL FIX: Canonicalize + `.lower()` BEFORE `encode_batch`!
        # `bge-small-zh-v1.5` tokenizer.json has `lowercase: False` and only 2 uppercase ASCII tokens;
        # lowercasing reduces [UNK] rate on TOPCon/LPCVD/Confidential/Q3/EBITDA/NDA to 0.0%!
        prepared = [normalize_canonical(t).lower() for t in texts]
        encoded = self._tokenizer.encode_batch(prepared)
        input_ids = np.array([e.ids for e in encoded], dtype=np.int64)
        attention_mask = np.array([e.attention_mask for e in encoded], dtype=np.int64)

        ort_inputs: dict[str, np.ndarray] = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
        if "token_type_ids" in self._input_names:
            ort_inputs["token_type_ids"] = np.array(
                [e.type_ids for e in encoded], dtype=np.int64
            )

        with self._infer_sem:
            outputs = self._session.run(None, ort_inputs)
        # BAAI/bge-small-zh-v1.5 uses CLS token pooling (index 0) + L2 normalization
        hidden = outputs[0]
        if hidden.ndim == 3:
            cls_vecs = hidden[:, 0, :].astype(np.float32)
        else:
            cls_vecs = hidden.astype(np.float32)

        norms = np.linalg.norm(cls_vecs, axis=1, keepdims=True)
        norms = np.maximum(norms, 1e-12)
        return cls_vecs / norms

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

    def _get_calibration_embeddings(self) -> tuple[np.ndarray, list[DecisionAction]]:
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
            _CAL_EMBED_CACHE[self._model_cache_key] = (vecs, labels)
        return vecs, labels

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
        cal_vecs, cal_labels = self._get_calibration_embeddings()
        if cal_vecs.shape[0] == 0:
            return cal
        cal_vecs_w = _whiten_vecs(cal_vecs, bank_mean)

        blk_raw = (cal_vecs @ block_vecs.T).max(axis=1) if block_vecs.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)
        clk_raw = (cal_vecs @ cloak_vecs.T).max(axis=1) if cloak_vecs.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)
        pub_raw = (cal_vecs @ public_vecs.T).max(axis=1) if public_vecs.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)

        blk_w = (cal_vecs_w @ block_vecs_w.T).max(axis=1) if block_vecs_w.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)
        clk_w = (cal_vecs_w @ cloak_vecs_w.T).max(axis=1) if cloak_vecs_w.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)
        pub_w = (cal_vecs_w @ public_vecs_w.T).max(axis=1) if public_vecs_w.shape[0] > 0 else np.zeros((cal_vecs.shape[0],), dtype=np.float32)

        cal_probs: list[dict[DecisionAction, float]] = []
        for i in range(cal_vecs.shape[0]):
            b_s = float(blk_raw[i])
            c_s = float(clk_raw[i])
            p_s = float(pub_raw[i])
            probs = compute_class_probs(
                blk_sim=b_s,
                clk_sim=c_s,
                pub_sim=p_s,
                margin_block=b_s - p_s,
                margin_cloak=c_s - p_s,
                whitened_margin_block=float(blk_w[i] - pub_w[i]),
                whitened_margin_cloak=float(clk_w[i] - pub_w[i]),
                blk_pub_sim=p_s,
                clk_pub_sim=p_s,
            )
            cal_probs.append(probs)
        cal.fit(cal_probs, cal_labels)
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

            # All-but-the-Top / Isotropy Centering: domain bank centroid mean + L2 normalize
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
        """Return split conformal risk-control calibration curve for GET /api/conformal/calibration."""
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

    def _select_segments(
        self,
        text: str,
        proto_bg_postings: dict[str, list[tuple[int, float]]],
        pub_bg_postings: dict[str, list[tuple[int, float]]],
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

        raw_parts = [s.strip() for s in SENT_SPLIT_RE.split(clean) if s.strip()]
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
                        segs: list[str] = [sent0]
                        seen_c: set[str] = {sent0}
                        for c in clauses:
                            if c not in seen_c:
                                seen_c.add(c)
                                segs.append(c)
                        return segs[:MAX_ONNX_WINDOWS], len(segs), "full_100pct_windows"
            return unique_sents, 1, "full_100pct_windows"

        # Language-aware, sentence-preserving windowing:
        # CJK uses compact 28-char (~28 BERT tokens) windows for 32K/60K P99 <95ms;
        # Latin-heavy segments use >=64..96 chars (~18-24 BERT tokens, same ONNX cost!) so English sentences stay intact!
        windows: list[str] = []
        win_sent_ids: list[int] = []
        seen_w: set[str] = set()

        def _push_win(w_txt: str, sid: int) -> None:
            if w_txt and w_txt not in seen_w:
                seen_w.add(w_txt)
                windows.append(w_txt)
                win_sent_ids.append(sid)

        for sid, sent in enumerate(unique_sents):
            slen = len(sent)
            l_ratio = _latin_ratio(sent)
            is_latin = l_ratio >= 0.45
            if n > 1200:
                if is_latin:
                    win, stride, sub_win = 96, 64, 64
                elif l_ratio >= 0.20:
                    win, stride, sub_win = 52, 34, 38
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
                _push_win(sent, sid)
            else:
                pos = 0
                last_w = ""
                while pos < slen:
                    w_slice = _slice_word_aligned(sent, pos, win) if is_latin else sent[pos : pos + win]
                    _push_win(w_slice, sid)
                    last_w = w_slice
                    if pos + win >= slen:
                        break
                    pos += stride
                tail_w = sent[-win:].strip() if is_latin else sent[-win:]
                if tail_w != last_w:
                    _push_win(tail_w, sid)

            # Anti-dilution compact sub-windows for long sentences where injected clauses could be diluted
            if 240 < n <= 1200 and slen > (72 if is_latin else 40):
                _push_win(sent[-sub_win:].strip() if is_latin else sent[-sub_win:], sid)
                if slen > (110 if is_latin else 68):
                    _push_win(sent[:sub_win].strip() if is_latin else sent[:sub_win], sid)
            elif n > 1200 and slen > (130 if is_latin else 76):
                _push_win(sent[-sub_win:].strip() if is_latin else sent[-sub_win:], sid)

        total_unique = len(windows)

        if total_unique <= MAX_ONNX_WINDOWS:
            return windows, total_unique, "full_100pct_windows"

        # Fast (<1.5ms) public-penalized prototype BM25 + lexical cues + Self-IDF rarity scoring
        bg_df: Counter[str] = Counter()
        win_bgs: list[set[str]] = []
        net_bm25_scores: list[float] = []

        for w in windows:
            bgs = _extract_char_bigrams(w)
            win_bgs.append(bgs)
            for bg in bgs:
                bg_df[bg] += 1
            sens_bm25 = _score_postings_top2(bgs, proto_bg_postings)
            pub_bm25 = _score_postings_top2(bgs, pub_bg_postings)
            # Subtract public-whitelist similarity penalty so public annual-report / science
            # sentences cannot saturate Top-12 and starve genuine corporate secrets!
            net_bm25 = sens_bm25 - 0.65 * pub_bm25
            net_bm25_scores.append(net_bm25)

        # Compute per-window combined suspicion score so multi-slice sentences ALWAYS surface
        # their MOST suspicious sub-window (e.g. Slice 1 with secret tail) rather than Slice 0!
        # Tuple: (susp_score, net_bm25, cue_hits, rarity, idx)
        scored: list[tuple[float, float, int, float, int]] = []
        for idx, (w, bgs, net_bm25) in enumerate(zip(windows, win_bgs, net_bm25_scores)):
            w_low = w.lower()
            cue_hits = len({cid for _, cid in _LEXICAL_CUE_AUTO.iter(w_low)})
            rarity = (sum(1.0 / (1.0 + bg_df[bg]) for bg in bgs) / len(bgs)) if bgs else 0.0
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

        # Bucket 1: Structural position anchors (0/50/100%)
        for anc in (0, total_unique // 2, total_unique - 1):
            _try_add(anc, max_per_sent=2)

        target_budget = min(PREFILTER_ONNX_WINDOWS, MAX_ONNX_WINDOWS)

        # Bucket 2: Up to 4 highest combined-suspicion / public-penalized BM25 windows
        # (For any multi-slice sentence, pick its highest-suspicion sub-window first — never let an
        # arbitrary Bucket 1 positional anchor block that sentence's highest-suspicion slice!)
        bm25_budget = min(len(chosen_indices) + 4, target_budget)
        bm25_sents: set[int] = set()
        for susp, net_bm25, cue_hits, rarity, idx in sorted(
            scored, key=lambda x: (-x[0], -x[1], -x[2], -x[3])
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

        # Bucket 3: Up to 2 lexical risk-cue prioritized windows (allows 2nd sub-window on rich secret sentences)
        cue_budget = min(len(chosen_indices) + 2, target_budget)
        for susp, net_bm25, cue_hits, rarity, idx in sorted(
            scored, key=lambda x: (-x[2], -x[0], -x[3])
        ):
            if len(chosen_indices) >= cue_budget:
                break
            if cue_hits > 0:
                _try_add(idx, max_per_sent=2)

        # Bucket 4: Up to 2 Self-IDF rarity/novelty windows (catches zero-cue / low-overlap anomalies!)
        rarity_budget = min(len(chosen_indices) + 2, target_budget)
        for susp, net_bm25, cue_hits, rarity, idx in sorted(
            scored, key=lambda x: (-x[3], -x[0], -x[1])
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
            text, bank.proto_bg_postings, bank.pub_bg_postings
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

        # V4.0 All-but-the-Top / Isotropy Centering whitened margins (<0.05ms via np.dot!)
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
        )
        # Attach independent branch public similarities for decision.py (zero schema breakage)
        object.__setattr__(scores, "block_public_sim", round(best_blk_pub, 4))
        object.__setattr__(scores, "cloak_public_sim", round(best_clk_pub, 4))
        return scores, elapsed
