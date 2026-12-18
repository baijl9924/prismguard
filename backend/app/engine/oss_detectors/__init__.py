"""Pluggable Open-Source Detection Stack (Deterministic Checksums + Entropy + Zero-Shot & EN NER).

Modularized subpackage replacing the monolithic `oss_detectors.py`:
- `secrets.py`: PEM/DSN/JWT/API keys, Shannon entropy, Luhn, CN ID, IBAN, SSN & bilingual structured PII.
- `code_guard.py`: Language-agnostic dev/code/standards gating & EN NER noise rejection.
- `zero_shot.py`: Rule-enhanced zero-shot CN/EN enterprise & project-codename extractors.
- `en_ner.py`: Focused EN segment packing, SLA budgets & coalesced spaCy micro-batcher.
- `engine.py`: Unified `OpenSourceNEREngine` facade (Builtin Zero-Shot + spaCy/Presidio + GLiNER ONNX).
"""

from __future__ import annotations

from app.engine.oss_detectors.code_guard import (
    EN_AUTO_ROUTING_LATIN_RATIO,
    is_english_dominant_text,
    latin_non_ws_ratio,
)
from app.engine.oss_detectors.code_guard import (
    _DIRECT_PERSONAL_MSG_RE as _DIRECT_PERSONAL_MSG_RE,
)
from app.engine.oss_detectors.code_guard import (
    _PERSONAL_RECORD_CUE_RE as _PERSONAL_RECORD_CUE_RE,
)
from app.engine.oss_detectors.code_guard import (
    _PRESIDIO_CONFIDENTIAL_INTENT_RE as _PRESIDIO_CONFIDENTIAL_INTENT_RE,
)
from app.engine.oss_detectors.code_guard import (
    _PRESIDIO_PUBLIC_FIN_QA_RE as _PRESIDIO_PUBLIC_FIN_QA_RE,
)
from app.engine.oss_detectors.code_guard import (
    _is_code_or_tech_ner_noise as _is_code_or_tech_ner_noise,
)
from app.engine.oss_detectors.code_guard import (
    _is_generic_en_biz_org as _is_generic_en_biz_org,
)
from app.engine.oss_detectors.code_guard import (
    _is_structural_dev_code_text as _is_structural_dev_code_text,
)
from app.engine.oss_detectors.en_ner import (
    EN_NER_MAX_CHARS,
    EN_NER_MIN_SLA_BUDGET_MS,
    EN_NER_SPACY_FOCUS_MAX_CHARS,
    EN_NER_SPACY_FOCUS_TRIGGER_CHARS,
)
from app.engine.oss_detectors.en_ner import (
    _SpacyBatchCoalescer as _SpacyBatchCoalescer,
)
from app.engine.oss_detectors.en_ner import (
    _focus_en_ner_segments as _focus_en_ner_segments,
)
from app.engine.oss_detectors.engine import OpenSourceNEREngine
from app.engine.oss_detectors.secrets import (
    StructuredScanOutput,
    scan_structured_secrets,
    shannon_entropy,
    verify_cn_resident_id,
    verify_iban,
    verify_luhn,
    verify_us_ssn,
)
from app.engine.oss_detectors.zero_shot import (
    CN_ORG_RE,
    EN_ORG_RE,
    GENERIC_PUBLIC_ORG_WORDS,
    UNSEEN_PROJECT_RE,
    scan_builtin_zero_shot,
)

__all__ = [
    "CN_ORG_RE",
    "EN_AUTO_ROUTING_LATIN_RATIO",
    "EN_NER_MAX_CHARS",
    "EN_NER_MIN_SLA_BUDGET_MS",
    "EN_NER_SPACY_FOCUS_MAX_CHARS",
    "EN_NER_SPACY_FOCUS_TRIGGER_CHARS",
    "EN_ORG_RE",
    "GENERIC_PUBLIC_ORG_WORDS",
    "OpenSourceNEREngine",
    "StructuredScanOutput",
    "UNSEEN_PROJECT_RE",
    "is_english_dominant_text",
    "latin_non_ws_ratio",
    "scan_builtin_zero_shot",
    "scan_structured_secrets",
    "shannon_entropy",
    "verify_cn_resident_id",
    "verify_iban",
    "verify_luhn",
    "verify_us_ssn",
]
