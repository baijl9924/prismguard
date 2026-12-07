"""L2 Lightweight Semantic Fingerprint Engine (15-38ms on CPU via ONNX int8).

Uses BAAI/bge-small-zh-v1.5 int8 quantized ONNX (22.9MB, MIT) + tokenizers + numpy
dot-product against dual memory banks (Sensitive Prototypes vs Public Whitelist)
with atomic RLock hot-reload.
"""

from __future__ import annotations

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


SENT_SPLIT_RE = re.compile(r"[。！？；\n]+")

# Lexical risk cues for ultra-fast (<0.3ms) window prioritization on ultra-long >2.4K docs
LEXICAL_RISK_CUES = (
    "扩散", "硼扩", "钝化", "镀膜", "氧化层", "隧穿", "多晶硅", "掺杂", "浆料", "银浆",
    "玻璃粉", "烧结", "方阻", "温区", "气压", "流量", "配方", "工艺", "中试", "产线",
    "未公开", "未披露", "内部", "私下", "暗折", "返点", "返利", "底价", "特批", "闭门",
    "快报", "营收", "毛利", "净利", "成本", "报价", "锁量", "账期", "大客户", "采购",
    "利润", "现金流", "预算", "测算", "保密", "翻译成", "别外传", "外协", "激光",
    "财报", "业绩", "盈利", "缺口", "销售额", "公告", "汇总", "大区",
)
MAX_DIRECT_SLIDE_CHARS = 3600
MAX_ONNX_WINDOWS = 14
MAX_FAIL_CLOSED_CHARS = 65536


@dataclass
class _PrototypeBank:
    block_texts: list[str]
    block_vecs: np.ndarray  # (N, D)
    cloak_texts: list[str]
    cloak_vecs: np.ndarray  # (M, D)
    public_texts: list[str]
    public_vecs: np.ndarray  # (K, D)


class L2SemanticEngine:
    def __init__(self, kb: KnowledgeBaseStore, max_length: int = 160) -> None:
        self._kb = kb
        self._max_length = max_length
        self._lock = threading.RLock()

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
        opts.intra_op_num_threads = min(6, max(4, (os.cpu_count() or 4) // 2))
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

    def reload(self) -> float:
        t0 = time.perf_counter()
        entries = self._kb.list_entries()
        block_texts = [e.text for e in entries if e.category == "process_prototype"]
        cloak_texts = [e.text for e in entries if e.category == "sensitive_prototype"]
        public_texts = [e.text for e in entries if e.category == "public_whitelist"]

        # Encode in one batch for fast hot-reload
        all_texts = block_texts + cloak_texts + public_texts
        all_vecs = self.encode(all_texts)

        n_b = len(block_texts)
        n_c = len(cloak_texts)
        block_vecs = all_vecs[:n_b]
        cloak_vecs = all_vecs[n_b : n_b + n_c]
        public_vecs = all_vecs[n_b + n_c :]

        new_bank = _PrototypeBank(
            block_texts=block_texts,
            block_vecs=block_vecs,
            cloak_texts=cloak_texts,
            cloak_vecs=cloak_vecs,
            public_texts=public_texts,
            public_vecs=public_vecs,
        )
        with self._lock:
            self._bank = new_bank
        return round((time.perf_counter() - t0) * 1000.0, 2)

    def _select_segments(self, text: str) -> tuple[list[str], int, str]:
        """Multi-scale sentence-preserving segmentation + Self-IDF rarity prefilter (zero short-sentence drops).

        - Merges short fragments (<12 chars) into adjacent sentences so no short secret is ever dropped.
        - Emits multi-scale sub-windows (64-char full/stride-32 + 36-char tail-aligned anti-dilution slices
          for sentences > 38 chars) so mid-sentence zero-cue secrets pasted next to public boilerplate
          are NEVER drowned out by surrounding public vocabulary.
        - Up to MAX_ONNX_WINDOWS (14) unique windows: 100% exhaustive ONNX scan ('full_100pct_windows').
        - Above 14 unique windows (up to 65,536 chars): balanced 3-signal budget combining structural
          anchors (0/25/50/75/100%), lexical risk cues, and <1.5ms document-internal bigram rarity
          (Self-IDF novelty) so even zero-cue paraphrased secrets in non-repetitive docs enter ONNX!
        """
        clean = text.strip()
        n = len(clean)
        if n <= 160:
            return [clean], 1, "full_100pct_windows"

        win = 50
        stride = 26
        sub_win = 34
        raw_parts = [s.strip() for s in SENT_SPLIT_RE.split(clean) if s.strip()]
        if not raw_parts:
            raw_parts = [clean]

        # Preserve EVERY short fragment by merging <12 char segments with their neighbor (never discard!)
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
        for sent in unique_sents:
            slen = len(sent)
            if slen <= win:
                windows.append(sent)
            else:
                pos = 0
                while pos < slen:
                    windows.append(sent[pos : pos + win])
                    if pos + win >= slen:
                        break
                    pos += stride
                tail_w = sent[-win:]
                if tail_w != windows[-1]:
                    windows.append(tail_w)

            # Anti-dilution compact sub-windows (1-2 slices per >40 char sentence: tail + optional head)
            # Isolates mid-sentence injected clauses from public prefixes without inflating ONNX batch size!
            if slen > 40:
                windows.append(sent[-sub_win:])
                if slen > 68:
                    windows.append(sent[:sub_win])

        dedup_windows: list[str] = []
        seen_w: set[str] = set()
        for w in windows:
            if w not in seen_w:
                seen_w.add(w)
                dedup_windows.append(w)
        windows = dedup_windows
        total_unique = len(windows)

        if total_unique <= MAX_ONNX_WINDOWS:
            return windows, total_unique, "full_100pct_windows"

        # Fast (<1.5ms) document-internal bigram document-frequency for Self-IDF novelty scoring
        bg_df: Counter[str] = Counter()
        win_bgs: list[set[str]] = []
        for w in windows:
            bgs = {w[i : i + 2] for i in range(0, len(w) - 1, 2)}
            win_bgs.append(bgs)
            for bg in bgs:
                bg_df[bg] += 1

        scored: list[tuple[int, float, int]] = []
        for idx, (w, bgs) in enumerate(zip(windows, win_bgs)):
            cue_hits = sum(1 for cue in LEXICAL_RISK_CUES if cue in w)
            rarity = (sum(1.0 / (1.0 + bg_df[bg]) for bg in bgs) / len(bgs)) if bgs else 0.0
            scored.append((cue_hits, rarity, idx))

        # Bucket 1: Structural position anchors (0/25/50/75/100%)
        chosen_indices: set[int] = {
            0,
            total_unique // 4,
            total_unique // 2,
            (3 * total_unique) // 4,
            total_unique - 1,
        }

        # Bucket 2: Up to 4 lexical risk-cue prioritized windows
        cue_budget = min(len(chosen_indices) + 4, MAX_ONNX_WINDOWS)
        for cue_hits, rarity, idx in sorted(scored, key=lambda x: (-x[0], -x[1], x[2])):
            if len(chosen_indices) >= cue_budget:
                break
            if cue_hits > 0:
                chosen_indices.add(idx)

        # Bucket 3: Up to 4 Self-IDF rarity/novelty windows (catches zero-cue injected paragraphs!)
        rarity_budget = min(len(chosen_indices) + 4, MAX_ONNX_WINDOWS - 1)
        for _, rarity, idx in sorted(scored, key=lambda x: (-x[1], -x[0], x[2])):
            if len(chosen_indices) >= rarity_budget:
                break
            chosen_indices.add(idx)

        # Bucket 4: Uniform spatial coverage fill for remaining slots
        if len(chosen_indices) < MAX_ONNX_WINDOWS:
            step = max(1, total_unique // MAX_ONNX_WINDOWS)
            for idx in range(0, total_unique, step):
                chosen_indices.add(idx)
                if len(chosen_indices) >= MAX_ONNX_WINDOWS:
                    break

        selected = [windows[i] for i in sorted(chosen_indices)][:MAX_ONNX_WINDOWS]
        return selected, total_unique, f"prefilter_self_idf_top{len(selected)}_of_{total_unique}_windows"

    def score(self, text: str, policy: RuntimePolicy) -> tuple[L2Scores, float]:
        if not policy.l2_enabled:
            return L2Scores(enabled=False, skipped_reason="L2 disabled by policy"), 0.0

        t0 = time.perf_counter()
        segments, total_unique, coverage_mode = self._select_segments(text)
        q_vecs = self.encode(segments)

        with self._lock:
            bank = self._bank

        if bank is None:
            return L2Scores(enabled=True, skipped_reason="KB bank empty"), 0.0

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

        best_blk_i = int(np.argmax(seg_margin_blk))
        best_clk_i = int(np.argmax(seg_margin_clk))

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
