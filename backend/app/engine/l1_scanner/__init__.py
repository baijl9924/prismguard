"""L1 Ultra-Fast Scanner (<2ms): Case-Insensitive Aho-Corasick + Unified Normalizer + Per-Paragraph Dimension-Aware Regex.

Modularized package layout:
- `patterns.py`: Pre-compiled dimension-aware regexes, Aho-Corasick automatons & hot-reloadable rule-pack state.
- `text_ops.py`: Canonicalization helpers, Markdown/CJK de-obfuscation, span mapping & structured-block segmentation.
- `scanner.py`: `L1ScanOutput` and `L1Scanner` multi-stage scan orchestrator.
"""

from __future__ import annotations

from app.engine.l1_scanner.patterns import (
    BARE_CN_FINANCE_NUM_RE,
    CONFIDENTIAL_INTENT_RE,
    EN_FINANCE_NUM_RE,
    FINANCE_NUM_RE,
    IMMUNE_NUM_RE,
    INTERNAL_FINANCE_CONTEXT_RE,
    PROCESS_CONTEXT_RE,
    PROCESS_UNIT_RE,
    PUBLIC_FOUNDRY_NODE_CONTEXT_RE,
    PUBLIC_FOUNDRY_NODE_VALS,
    PUBLIC_OPTICAL_CONTEXT_RE,
    PUBLIC_OPTICAL_WAVELENGTH_VALS,
    PUBLIC_REPORT_EXEMPT_RE,
    PUBLIC_STC_RE,
    SECRET_PATTERNS,
    STRONG_CONF_INTENT_RE,
    apply_rule_pack,
)
from app.engine.l1_scanner.patterns import _ACTIVE_RULE_PACK as _ACTIVE_RULE_PACK
from app.engine.l1_scanner.patterns import _CONF_INTENT_CN_RE as _CONF_INTENT_CN_RE
from app.engine.l1_scanner.patterns import _CONF_INTENT_EN_LOW_RE as _CONF_INTENT_EN_LOW_RE
from app.engine.l1_scanner.patterns import _DOC_CN_TAG_AUTO as _DOC_CN_TAG_AUTO
from app.engine.l1_scanner.patterns import _EN_CTX_AUTO as _EN_CTX_AUTO
from app.engine.l1_scanner.patterns import _FIN_CN_TERMS as _FIN_CN_TERMS
from app.engine.l1_scanner.patterns import _INTERNAL_FIN_CN_RE as _INTERNAL_FIN_CN_RE
from app.engine.l1_scanner.patterns import _INTERNAL_FIN_EN_AUTO as _INTERNAL_FIN_EN_AUTO
from app.engine.l1_scanner.patterns import _PROCESS_CONTEXT_CN_RE as _PROCESS_CONTEXT_CN_RE
from app.engine.l1_scanner.patterns import _PROCESS_CONTEXT_EN_AUTO as _PROCESS_CONTEXT_EN_AUTO
from app.engine.l1_scanner.patterns import _PROCESS_CONTEXT_EN_TERMS as _PROCESS_CONTEXT_EN_TERMS
from app.engine.l1_scanner.patterns import _PUBLIC_ACADEMIC_EN_LOW_RE as _PUBLIC_ACADEMIC_EN_LOW_RE
from app.engine.l1_scanner.patterns import _PUBLIC_FIN_DISC_CN_RE as _PUBLIC_FIN_DISC_CN_RE
from app.engine.l1_scanner.patterns import _find_en_process_terms as _find_en_process_terms
from app.engine.l1_scanner.patterns import _has_internal_finance_context as _has_internal_finance_context
from app.engine.l1_scanner.patterns import _has_non_public_disclosure_cn as _has_non_public_disclosure_cn
from app.engine.l1_scanner.patterns import _scan_doc_cn_tags as _scan_doc_cn_tags
from app.engine.l1_scanner.patterns import _scan_en_ctx_tags as _scan_en_ctx_tags
from app.engine.l1_scanner.patterns import _unit_physical_dim as _unit_physical_dim
from app.engine.l1_scanner.scanner import L1Scanner, L1ScanOutput
from app.engine.l1_scanner.text_ops import _build_md_cjk_canon_with_map as _build_md_cjk_canon_with_map
from app.engine.l1_scanner.text_ops import _is_ascii_word as _is_ascii_word
from app.engine.l1_scanner.text_ops import _is_cjk as _is_cjk
from app.engine.l1_scanner.text_ops import _is_structured_block_line as _is_structured_block_line
from app.engine.l1_scanner.text_ops import _iter_eval_blocks as _iter_eval_blocks
from app.engine.l1_scanner.text_ops import _map_span as _map_span
from app.engine.l1_scanner.text_ops import _needs_md_cjk_strip as _needs_md_cjk_strip
from app.engine.l1_scanner.text_ops import _safe_lower_1to1 as _safe_lower_1to1
from app.engine.l1_scanner.text_ops import _strip_zw_with_map as _strip_zw_with_map

__all__ = [
    "BARE_CN_FINANCE_NUM_RE",
    "CONFIDENTIAL_INTENT_RE",
    "EN_FINANCE_NUM_RE",
    "FINANCE_NUM_RE",
    "IMMUNE_NUM_RE",
    "INTERNAL_FINANCE_CONTEXT_RE",
    "L1ScanOutput",
    "L1Scanner",
    "PROCESS_CONTEXT_RE",
    "PROCESS_UNIT_RE",
    "PUBLIC_FOUNDRY_NODE_CONTEXT_RE",
    "PUBLIC_FOUNDRY_NODE_VALS",
    "PUBLIC_OPTICAL_CONTEXT_RE",
    "PUBLIC_OPTICAL_WAVELENGTH_VALS",
    "PUBLIC_REPORT_EXEMPT_RE",
    "PUBLIC_STC_RE",
    "SECRET_PATTERNS",
    "STRONG_CONF_INTENT_RE",
    "apply_rule_pack",
]
