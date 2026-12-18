"""L2 Lightweight Semantic Fingerprint Engine (15-80ms on CPU via ONNX int8).

Modularized package layout:
- `prefilter.py`: Public-penalized BM25/Self-IDF NumPy prefilter, lexical risk cues, whitening & rule-pack hot-reload.
- `segments.py`: Sentence/clause splitting, multi-scale windowing & 4-signal long-document segment selection.
- `engine.py`: `L2SemanticEngine`, shared multi-session ONNX pool, leader-follower coalescing & conformal calibration.
"""

from __future__ import annotations

from app.engine.l2_semantic.engine import (
    L2SemanticEngine,
    partition_adaptive_length_batches,
)
from app.engine.l2_semantic.engine import _CoalescedRequest as _CoalescedRequest
from app.engine.l2_semantic.engine import _OnnxSessionSlot as _OnnxSessionSlot
from app.engine.l2_semantic.engine import _PrototypeBank as _PrototypeBank
from app.engine.l2_semantic.prefilter import (
    LEXICAL_RISK_CUES,
    MAX_DIRECT_SLIDE_CHARS,
    MAX_FAIL_CLOSED_CHARS,
    MAX_ONNX_WINDOWS,
    PREFILTER_ONNX_WINDOWS,
    apply_rule_pack,
)
from app.engine.l2_semantic.prefilter import _LEXICAL_CUE_AUTO as _LEXICAL_CUE_AUTO
from app.engine.l2_semantic.prefilter import (
    _batch_score_bm25_and_rarity_numpy as _batch_score_bm25_and_rarity_numpy,
)
from app.engine.l2_semantic.prefilter import _build_proto_bm25_index as _build_proto_bm25_index
from app.engine.l2_semantic.prefilter import _compile_combined_bm25_index as _compile_combined_bm25_index
from app.engine.l2_semantic.prefilter import _extract_char_bigrams as _extract_char_bigrams
from app.engine.l2_semantic.prefilter import _score_postings_top2 as _score_postings_top2
from app.engine.l2_semantic.prefilter import _whiten_vecs as _whiten_vecs
from app.engine.l2_semantic.segments import SENT_SPLIT_RE
from app.engine.l2_semantic.segments import _latin_ratio as _latin_ratio
from app.engine.l2_semantic.segments import _slice_word_aligned as _slice_word_aligned
from app.engine.l2_semantic.segments import _split_clauses_merged as _split_clauses_merged

__all__ = [
    "L2SemanticEngine",
    "LEXICAL_RISK_CUES",
    "MAX_DIRECT_SLIDE_CHARS",
    "MAX_FAIL_CLOSED_CHARS",
    "MAX_ONNX_WINDOWS",
    "PREFILTER_ONNX_WINDOWS",
    "SENT_SPLIT_RE",
    "apply_rule_pack",
    "partition_adaptive_length_batches",
]
