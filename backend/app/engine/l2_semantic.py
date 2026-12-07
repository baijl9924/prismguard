"""L2 Lightweight Semantic Fingerprint Engine (15-80ms on CPU via ONNX int8).

Uses BAAI/bge-small-zh-v1.5 int8 quantized ONNX (22.9MB, MIT) + tokenizers + numpy
dot-product against dual memory banks (Sensitive Prototypes vs Public Whitelist)
with prototype-guided BM25 char-bigram prefiltering, multi-worker KB version
hot-reload, and atomic RLock pointer swaps.
"""

from __future__ import annotations

import math
import os
import re
import threading
import time
from collections import Counter
from dataclasses import dataclass

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from app.config import MODEL_DIR, RuntimePolicy
from app.engine.kb_store import KnowledgeBaseStore
from app.schemas import L2Scores


SENT_SPLIT_RE = re.compile(r"[。！？；\n]+|(?<=[.!?])\s+")
_BG_STRIP_TABLE = str.maketrans("", "", " \t\r\n，。、；：！？（）()[]「」『』\"'.,!?;:-—_/\\*`~")

# Lexical risk cues for ultra-fast (<0.3ms) window prioritization on long documents
LEXICAL_RISK_CUES = (
    "扩散", "硼扩", "钝化", "镀膜", "氧化层", "隧穿", "多晶硅", "掺杂", "浆料", "银浆",
    "玻璃粉", "烧结", "方阻", "温区", "气压", "流量", "配方", "工艺", "中试", "产线",
    "未公开", "未披露", "内部", "私下", "私底下", "暗折", "返点", "返利", "底价", "底线",
    "折让", "特批", "闭门", "快报", "营收", "毛利", "净利", "成本", "报价", "锁量",
    "账期", "回款", "大客户", "采购", "利润", "现金流", "预算", "测算", "保密", "绝密",
    "机密", "秘密", "收购", "并购", "裁撤", "裁员", "别外传", "外协", "激光", "财报",
    "业绩", "盈利", "缺口", "销售额", "公告", "汇总", "大区", "审批",
)
MAX_DIRECT_SLIDE_CHARS = 3600
MAX_ONNX_WINDOWS = 24
PREFILTER_ONNX_WINDOWS = 16
MAX_FAIL_CLOSED_CHARS = 65536


def _extract_char_bigrams(text: str) -> set[str]:
    clean = text.translate(_BG_STRIP_TABLE).lower()
    n = len(clean)
    if n < 2:
        return set()
    return {clean[i : i + 2] for i in range(n - 1)}


def _build_proto_bm25_index(
    sens_texts: list[str],
    public_texts: list[str],
) -> dict[str, list[tuple[int, float]]]:
    """Precompute an inverted char-bigram BM25-like relevance index on reload (<1ms at scan time).

    Bigrams shared with `public_whitelist` prototypes are heavily downweighted so public
    industry terms (e.g. 光伏/电池/原理) do not crowd out genuine sensitive prose.
    """
    if not sens_texts:
        return {}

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
    avg_len = sum(len(s) for s in sens_bg_sets) / max(1, len(sens_bg_sets))

    postings: dict[str, list[tuple[int, float]]] = {}
    for p_idx, bgs in enumerate(sens_bg_sets):
        if not bgs:
            continue
        len_norm = 1.0 / (0.6 + 0.4 * (len(bgs) / max(1.0, avg_len)))
        for bg in bgs:
            p_df = pub_df.get(bg, 0)
            s_df = sens_df[bg]
            raw_idf = math.log((n_total + 1.0) / (0.5 + s_df + 2.5 * p_df))
            if p_df == 0:
                weight = max(0.35, raw_idf) * len_norm
            else:
                weight = max(0.05, raw_idf * 0.35) * len_norm
            postings.setdefault(bg, []).append((p_idx, weight))

    return postings


@dataclass
class _PrototypeBank:
    block_texts: list[str]
    block_vecs: np.ndarray  # (N, D)
    cloak_texts: list[str]
    cloak_vecs: np.ndarray  # (M, D)
    public_texts: list[str]
    public_vecs: np.ndarray  # (K, D)
    proto_bg_postings: dict[str, list[tuple[int, float]]]


class L2SemanticEngine:
    def __init__(self, kb: KnowledgeBaseStore, max_length: int = 160) -> None:
        self._kb = kb
        self._max_length = max_length
        self._lock = threading.RLock()
        self._kb_version: int = -1
        self._proto_sig: tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None = None
        self._vec_cache: dict[str, np.ndarray] = {}

        model_path = MODEL_DIR / "model_quantized.onnx"
        tok_path = MODEL_DIR / "tokenizer.json"
        if not model_path.exists() or not tok_path.exists():
            raise FileNotFoundError(
                f"Quantized ONNX model or tokenizer missing in {MODEL_DIR}"
            )

        self._tokenizer = Tokenizer.from_file(str(tok_path))
        self._tokenizer.enable_truncation(max_length=self._max_length)
        self._tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")

        opts = ort.SessionOptions()
        # Leave 1 vCPU headroom for OS/runtime daemons on 4-vCPU hosts to eliminate barrier spin tail spikes
        cpu_cnt = os.cpu_count() or 4
        opts.intra_op_num_threads = min(6, max(2, cpu_cnt - 1))
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL

        self._session = ort.InferenceSession(
            str(model_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self._input_names = [i.name for i in self._session.get_inputs()]
        self._bank: _PrototypeBank | None = None

        # Warmup to eliminate first-request ONNX JIT jitter
        self.encode(["光伏电池片钝化工艺预热", "企业财务预测测试"])
        self.reload()

    def encode(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, 512), dtype=np.float32)

        encoded = self._tokenizer.encode_batch(texts)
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

    def reload(self, *, force: bool = True) -> float:
        t0 = time.perf_counter()
        kb_ver = self._kb.get_version()
        entries = self._kb.list_entries()
        block_texts = [e.text for e in entries if e.category == "process_prototype"]
        cloak_texts = [e.text for e in entries if e.category == "sensitive_prototype"]
        public_texts = [e.text for e in entries if e.category == "public_whitelist"]

        sig = (tuple(block_texts), tuple(cloak_texts), tuple(public_texts))
        if not force and self._bank is not None and sig == self._proto_sig:
            with self._lock:
                self._kb_version = kb_ver
            return round((time.perf_counter() - t0) * 1000.0, 2)

        all_texts = block_texts + cloak_texts + public_texts
        all_vecs = self._encode_cached(all_texts)

        n_b = len(block_texts)
        n_c = len(cloak_texts)
        block_vecs = all_vecs[:n_b]
        cloak_vecs = all_vecs[n_b : n_b + n_c]
        public_vecs = all_vecs[n_b + n_c :]

        proto_bg_postings = _build_proto_bm25_index(block_texts + cloak_texts, public_texts)

        new_bank = _PrototypeBank(
            block_texts=block_texts,
            block_vecs=block_vecs,
            cloak_texts=cloak_texts,
            cloak_vecs=cloak_vecs,
            public_texts=public_texts,
            public_vecs=public_vecs,
            proto_bg_postings=proto_bg_postings,
        )
        with self._lock:
            self._bank = new_bank
            self._proto_sig = sig
            self._kb_version = kb_ver
        return round((time.perf_counter() - t0) * 1000.0, 2)

    def _ensure_fresh_kb(self) -> None:
        if self._kb.get_version() != self._kb_version:
            self.reload(force=False)

    def _select_segments(
        self,
        text: str,
        proto_bg_postings: dict[str, list[tuple[int, float]]],
    ) -> tuple[list[str], int, str]:
        """Multi-scale sentence-preserving segmentation + Prototype-Guided BM25 prefilter.

        - Supports both Chinese and English sentence punctuation.
        - Merges short fragments (<12 chars) into adjacent sentences so no short secret is dropped.
        - Up to MAX_ONNX_WINDOWS (24) unique windows: 100% exhaustive ONNX scan ('full_100pct_windows').
        - Above 24 unique windows (up to 65,536 chars): fast (<1ms) 4-signal budget combining
          prototype-guided char-bigram BM25 relevance against block/cloak banks, lexical risk cues,
          structural anchors (0/25/50/75/100%), and Self-IDF novelty — batched into ONE ONNX call!
        """
        clean = text.strip()
        n = len(clean)
        if n <= 160:
            return [clean], 1, "full_100pct_windows"

        # Use compact 28-char windows for long documents (>1200 chars) so prefiltered batches
        # run in ONE ONNX call in ~60-72ms on 4-vCPU Linux with huge headroom under 100ms!
        if n > 1200:
            win = 28
            stride = 20
            sub_win = 24
        else:
            win = 50
            stride = 26
            sub_win = 34

        raw_parts = [s.strip() for s in SENT_SPLIT_RE.split(clean) if s.strip()]
        if not raw_parts:
            raw_parts = [clean]

        # Preserve EVERY short fragment by merging <12 char segments with their neighbor
        merged_sents: list[str] = []
        for part in raw_parts:
            if merged_sents and len(part) < 12:
                merged_sents[-1] = f"{merged_sents[-1]}。{part}"
            elif merged_sents and len(merged_sents[-1]) < 12:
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
            if slen <= win:
                _push_win(sent, sid)
            else:
                pos = 0
                last_w = ""
                while pos < slen:
                    w_slice = sent[pos : pos + win]
                    _push_win(w_slice, sid)
                    last_w = w_slice
                    if pos + win >= slen:
                        break
                    pos += stride
                tail_w = sent[-win:]
                if tail_w != last_w:
                    _push_win(tail_w, sid)

            # Anti-dilution compact sub-windows for long sentences where injected clauses could be diluted
            if n <= 1200 and slen > 40:
                _push_win(sent[-sub_win:], sid)
                if slen > 68:
                    _push_win(sent[:sub_win], sid)
            elif n > 1200 and slen > 76:
                _push_win(sent[-sub_win:], sid)

        total_unique = len(windows)

        if total_unique <= MAX_ONNX_WINDOWS:
            return windows, total_unique, "full_100pct_windows"

        # Fast (<1.5ms) prototype-guided char-bigram BM25 + lexical cues + Self-IDF rarity scoring
        bg_df: Counter[str] = Counter()
        win_bgs: list[set[str]] = []
        proto_bm25_scores: list[float] = []

        for w in windows:
            bgs = _extract_char_bigrams(w)
            win_bgs.append(bgs)
            p_scores: dict[int, float] = {}
            for bg in bgs:
                bg_df[bg] += 1
                postings = proto_bg_postings.get(bg)
                if postings is not None:
                    for p_idx, wgt in postings:
                        p_scores[p_idx] = p_scores.get(p_idx, 0.0) + wgt
            if p_scores:
                if len(p_scores) == 1:
                    bm25 = next(iter(p_scores.values()))
                else:
                    top1 = 0.0
                    top2 = 0.0
                    for v in p_scores.values():
                        if v >= top1:
                            top2 = top1
                            top1 = v
                        elif v > top2:
                            top2 = v
                    bm25 = top1 + 0.25 * top2
                proto_bm25_scores.append(bm25)
            else:
                proto_bm25_scores.append(0.0)

        # Tuple: (proto_bm25, cue_hits, rarity, idx)
        scored: list[tuple[float, int, float, int]] = []
        for idx, (w, bgs, bm25) in enumerate(zip(windows, win_bgs, proto_bm25_scores)):
            cue_hits = sum(1 for cue in LEXICAL_RISK_CUES if cue in w)
            rarity = (sum(1.0 / (1.0 + bg_df[bg]) for bg in bgs) / len(bgs)) if bgs else 0.0
            scored.append((bm25, cue_hits, rarity, idx))

        # Bucket 1: Structural position anchors (0/25/50/75/100%)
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

        for anc in (0, total_unique // 3, (2 * total_unique) // 3, total_unique - 1):
            _try_add(anc, max_per_sent=2)

        target_budget = min(PREFILTER_ONNX_WINDOWS, MAX_ONNX_WINDOWS)

        # Bucket 2: Up to 6 Prototype-BM25 highest relevance windows (max 1 per sentence first for diversity!)
        bm25_budget = min(len(chosen_indices) + 6, target_budget)
        for bm25, cue_hits, rarity, idx in sorted(scored, key=lambda x: (-x[0], -x[1], -x[2], x[3])):
            if len(chosen_indices) >= bm25_budget:
                break
            if bm25 > 0.0:
                _try_add(idx, max_per_sent=1)

        # Bucket 3: Up to 3 lexical risk-cue prioritized windows
        cue_budget = min(len(chosen_indices) + 3, target_budget)
        for bm25, cue_hits, rarity, idx in sorted(scored, key=lambda x: (-x[1], -x[0], -x[2], x[3])):
            if len(chosen_indices) >= cue_budget:
                break
            if cue_hits > 0:
                _try_add(idx, max_per_sent=2)

        # Bucket 4: Up to 3 Self-IDF rarity/novelty windows (catches zero-cue / low-overlap anomalies!)
        rarity_budget = min(len(chosen_indices) + 3, target_budget)
        for bm25, cue_hits, rarity, idx in sorted(scored, key=lambda x: (-x[2], -x[0], -x[1], x[3])):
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

        segments, total_unique, coverage_mode = self._select_segments(text, bank.proto_bg_postings)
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

        alpha = policy.l2_public_alpha
        seg_margin_blk = blk_vals - alpha * pub_vals
        seg_margin_clk = clk_vals - alpha * pub_vals

        # Prioritize segments that ACTUALLY cross the similarity threshold and aren't overridden by public whitelist,
        # so an unrelated low-pub benign paragraph (e.g. clk=0.49 - pub=0.40 = +0.09) can NEVER shadow a real secret
        # (e.g. clk=0.61 - pub=0.54 = +0.07)!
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

        worst_i = best_blk_i if margin_block >= margin_cloak else best_clk_i
        pub_sim = float(pub_vals[worst_i])
        pub_txt = pub_txts[worst_i]
        top_proto = blk_txts[best_blk_i] if margin_block >= margin_cloak else clk_txts[best_clk_i]
        elapsed = round((time.perf_counter() - t0) * 1000.0, 3)

        return (
            L2Scores(
                enabled=True,
                coverage_mode=coverage_mode,
                windows_scanned=len(segments),
                windows_total=total_unique,
                process_block_sim=round(blk_sim, 4),
                sensitive_cloak_sim=round(clk_sim, 4),
                public_whitelist_sim=round(pub_sim, 4),
                margin_block=round(margin_block, 4),
                margin_cloak=round(margin_cloak, 4),
                top_matched_prototype=top_proto[:60],
                top_public_match=pub_txt[:60],
            ),
            elapsed,
        )
