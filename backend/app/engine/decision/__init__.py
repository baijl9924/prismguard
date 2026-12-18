"""L1 + OSS-NER + L2 + Monotonic Skeleton Arbiter Fusion Policy Decision Engine.

Modularized package layout:
- `signals.py`: Confidential intent, corporate espionage, encyclopedia bio, public-entity & result helpers.
- `fusion.py`: OSS_NER public/private decoupling & L1/OSS/L2 policy signal fusion.
- `stitcher.py`: Cross-segment fragment extraction & stitched multi-turn evasion scanning.
- `engine.py`: `PolicyDecisionEngine` fusion orchestrator & multi-segment LRU cache.
"""

from __future__ import annotations

from app.engine.decision.engine import PolicyDecisionEngine
from app.engine.decision.engine import _DETECT_PARALLEL_POOL as _DETECT_PARALLEL_POOL
from app.engine.decision.engine import _MAX_INSPECT_CACHE as _MAX_INSPECT_CACHE
from app.engine.decision.signals import _SHORT_SECRET_CUE_RE as _SHORT_SECRET_CUE_RE
from app.engine.decision.signals import _build_safe_reason as _build_safe_reason
from app.engine.decision.signals import _canonical_text as _canonical_text
from app.engine.decision.signals import _clone_l1_output as _clone_l1_output
from app.engine.decision.signals import _effective_severity_action as _effective_severity_action
from app.engine.decision.signals import _has_corp_espionage_signal as _has_corp_espionage_signal
from app.engine.decision.signals import _has_non_public_intent as _has_non_public_intent
from app.engine.decision.signals import _is_public_en_retail_finance_qa as _is_public_en_retail_finance_qa
from app.engine.decision.signals import _is_public_encyclopedia_bio as _is_public_encyclopedia_bio
from app.engine.decision.signals import _is_public_entity_hit as _is_public_entity_hit
from app.engine.decision.signals import _make_inspect_result as _make_inspect_result
from app.engine.decision.stitcher import (
    _extract_stitch_fragment_tokens as _extract_stitch_fragment_tokens,
)
from app.engine.decision.stitcher import (
    _looks_like_tool_schema_segment as _looks_like_tool_schema_segment,
)
from app.engine.decision.stitcher import (
    run_stitched_cross_segment_scan as run_stitched_cross_segment_scan,
)

__all__ = [
    "PolicyDecisionEngine",
    "run_stitched_cross_segment_scan",
]
