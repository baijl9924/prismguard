"""Unified Pluggable Open-Source Entity NER Engine (Builtin Zero-Shot + Coalesced spaCy/Presidio + GLiNER ONNX)."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import logging
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

from app.config import GLINER_MODEL_DIR, OssNerBackend
from app.engine.normalizer import normalize_canonical_if_changed
from app.engine.oss_detectors.code_guard import (
    _CORP_LEGAL_DESIGNATOR_RE,
    _DIRECT_PERSONAL_MSG_RE,
    _PERSONAL_RECORD_CUE_RE,
    _PRESIDIO_ACADEMIC_CTX_RE,
    _PRESIDIO_CONFIDENTIAL_INTENT_RE,
    _PRESIDIO_CONTACT_PII_TYPES,
    _PRESIDIO_PAPER_ABSTRACT_RE,
    _PRESIDIO_PUBLIC_ACRONYMS,
    _PRESIDIO_PUBLIC_FIN_QA_RE,
    _PRESIDIO_STRICT_ENTITIES,
    _SHORT_ALLCAPS_TECH_ACRONYM_RE,
    _TECH_ENGINEERING_QA_RE,
    _canonical_en_entity_for_public_lookup,
    _is_code_or_tech_ner_noise,
    _is_structural_dev_code_text,
    is_english_dominant_text,
)
from app.engine.oss_detectors.en_ner import (
    EN_NER_MAX_CHARS,
    EN_NER_MIN_SLA_BUDGET_MS,
    _EN_FALLBACK_NON_NAME_WORDS,
    _EN_FALLBACK_RECORD_NAME_RE,
    _EN_FALLBACK_SALUTATION_RE,
    _SpacyBatchCoalescer,
    _focus_en_ner_segments,
    _map_packed_offset,
    _pack_focused_segments,
)
from app.engine.oss_detectors.zero_shot import (
    EN_GENERIC_ORG_STOPLIST,
    _is_chemical_formula,
    _is_generic_en_physics_org,
    scan_builtin_zero_shot,
)
from app.engine.public_entities import is_public_entity
from app.schemas import HitSpan

logger = logging.getLogger("prismguard.oss_detectors")

# Process-wide shared singletons for pre-warmed spaCy / Presidio (eliminates 3.7s cold start across instances!)
_SHARED_NLP_LOCK = threading.RLock()
_SHARED_SPACY_NLP: Any = None
_SHARED_PRESIDIO_ANALYZER: Any = None
_SHARED_PRESIDIO_CONTACT_RECOGNIZERS: list[Any] = []
_SHARED_SPACY_BATCHER = _SpacyBatchCoalescer()
_SHARED_WARMUP_STARTED: bool = False


class OpenSourceNEREngine:
    """Unified adapter over rule-enhanced zero-shot extractor, coalesced fast spaCy / Presidio EN NER, and GLiNER ONNX."""

    def __init__(self, gliner_dir: Path | None = None, *, eager_warmup: bool = False) -> None:
        self._gliner_dir = gliner_dir or GLINER_MODEL_DIR
        self._lock = threading.RLock()
        self._presidio_pkg_cached: bool | None = None
        self._spacy_en_pkg_cached: bool | None = None
        self._presidio_analyzer: Any = _SHARED_PRESIDIO_ANALYZER
        self._presidio_contact_recognizers: list[Any] = list(_SHARED_PRESIDIO_CONTACT_RECOGNIZERS)
        self._fast_spacy_nlp: Any = _SHARED_SPACY_NLP
        self._presidio_last_error: str = ""
        self._presidio_retry_after: float = 0.0
        self._gliner_model: Any = None
        self._gliner_last_error: str = ""
        self._gliner_retry_after: float = 0.0
        self._tls = threading.local()
        if eager_warmup and os.environ.get("PRISM_EAGER_EN_NER", "1").strip() != "0":
            self.warmup_en_ner()

    @property
    def _last_sla_guarded(self) -> bool:
        """Thread-local SLA guard indicator (prevents cross-thread data races on shared singleton)."""
        return bool(getattr(self._tls, "sla_guarded", False))

    @_last_sla_guarded.setter
    def _last_sla_guarded(self, value: bool) -> None:
        self._tls.sla_guarded = bool(value)

    def warmup_en_ner(self, *, load_full_presidio: bool = False) -> dict[str, bool]:
        """Eagerly pre-load lightweight spaCy (`tok2vec+ner`) at startup (0ms cold-start on 1st EN request).

        Full Presidio Analyzer (`phonenumbers` metadata + all regex recognizers) is only pre-loaded
        when explicitly requested (`load_full_presidio=True` or `PRISM_OSS_NER_BACKEND=presidio`),
        keeping single-worker RSS slim for multi-worker (`PRISM_WORKERS=2..4`) container deployments.
        """
        spacy_ok = self._get_fast_spacy_nlp() is not None
        want_presidio = (
            load_full_presidio
            or os.environ.get("PRISM_OSS_NER_BACKEND", "").strip().lower() == "presidio"
        )
        presidio_ok = (self._get_presidio() is not None) if want_presidio else (self._presidio_analyzer is not None)
        return {"spacy_loaded": spacy_ok, "presidio_loaded": presidio_ok}

    def _trigger_bg_warmup_if_needed(self) -> None:
        global _SHARED_WARMUP_STARTED
        with _SHARED_NLP_LOCK:
            if _SHARED_SPACY_NLP is not None or _SHARED_WARMUP_STARTED:
                return
            _SHARED_WARMUP_STARTED = True

        def _bg() -> None:
            try:
                self.warmup_en_ner()
            except Exception:
                pass

        threading.Thread(target=_bg, name="pg_en_ner_warmup", daemon=True).start()

    def _has_presidio_pkg(self) -> bool:
        if self._presidio_pkg_cached is None:
            self._presidio_pkg_cached = importlib.util.find_spec("presidio_analyzer") is not None
        return self._presidio_pkg_cached

    def _has_spacy_en_pkg(self) -> bool:
        if self._spacy_en_pkg_cached is None:
            self._spacy_en_pkg_cached = (
                importlib.util.find_spec("spacy") is not None
                and importlib.util.find_spec("en_core_web_sm") is not None
            )
        return self._spacy_en_pkg_cached

    def _presidio_version(self) -> str | None:
        if not self._has_presidio_pkg():
            return None
        try:
            return importlib.metadata.version("presidio-analyzer")
        except Exception:
            return "installed"

    def _has_gliner_ready(self) -> bool:
        if importlib.util.find_spec("gliner") is None:
            return False
        return self._gliner_dir.exists() and any(self._gliner_dir.iterdir())

    def should_run_en_ner(self, text: str, backend: OssNerBackend) -> bool:
        """Fast (<0.05ms) check for whether spaCy/Presidio EN NER will execute on `text`."""
        if not text:
            return False
        if backend == "presidio":
            return self._has_presidio_pkg() or self._has_spacy_en_pkg()
        if backend == "builtin_zero_shot":
            if len(text) < 8 or len(text) > EN_NER_MAX_CHARS:
                return False
            if not (self._has_presidio_pkg() or self._has_spacy_en_pkg()):
                return False
            return is_english_dominant_text(text)
        return False

    def _get_fast_spacy_nlp(self) -> Any:
        global _SHARED_SPACY_NLP
        if self._fast_spacy_nlp is not None:
            return self._fast_spacy_nlp
        if _SHARED_SPACY_NLP is not None:
            self._fast_spacy_nlp = _SHARED_SPACY_NLP
            return self._fast_spacy_nlp
        with _SHARED_NLP_LOCK:
            if _SHARED_SPACY_NLP is not None:
                self._fast_spacy_nlp = _SHARED_SPACY_NLP
                return self._fast_spacy_nlp
            if not self._has_spacy_en_pkg():
                return None
            try:
                import spacy

                # Keep ONLY `tok2vec` + `ner`: disables `tagger`, `parser`, `attribute_ruler`, `lemmatizer` (~2-4x faster!)
                nlp = spacy.load("en_core_web_sm", disable=["tagger", "parser", "attribute_ruler", "lemmatizer"])
                nlp("Warmup John Smith in Austin.")
                _SHARED_SPACY_NLP = nlp
                self._fast_spacy_nlp = nlp
            except Exception as exc:
                self._presidio_last_error = f"{type(exc).__name__}: {exc}"
                logger.warning("Fast spaCy en_core_web_sm load failed: %s", self._presidio_last_error)
                self._fast_spacy_nlp = None
            return self._fast_spacy_nlp

    def _get_presidio(self) -> Any:
        global _SHARED_PRESIDIO_ANALYZER, _SHARED_PRESIDIO_CONTACT_RECOGNIZERS
        if self._presidio_analyzer is not None:
            return self._presidio_analyzer
        if _SHARED_PRESIDIO_ANALYZER is not None:
            self._presidio_analyzer = _SHARED_PRESIDIO_ANALYZER
            self._presidio_contact_recognizers = list(_SHARED_PRESIDIO_CONTACT_RECOGNIZERS)
            return self._presidio_analyzer
        with _SHARED_NLP_LOCK:
            if _SHARED_PRESIDIO_ANALYZER is not None:
                self._presidio_analyzer = _SHARED_PRESIDIO_ANALYZER
                self._presidio_contact_recognizers = list(_SHARED_PRESIDIO_CONTACT_RECOGNIZERS)
                return self._presidio_analyzer
            if not self._has_presidio_pkg() or time.time() < self._presidio_retry_after:
                return None
            try:
                logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)
                from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
                from presidio_analyzer.nlp_engine import NerModelConfiguration, SpacyNlpEngine

                ner_cfg = NerModelConfiguration(
                    labels_to_ignore=[
                        "CARDINAL", "ORDINAL", "MONEY", "PERCENT", "QUANTITY",
                        "TIME", "WORK_OF_ART", "LAW", "LANGUAGE", "PRODUCT", "EVENT", "DATE",
                    ]
                )
                fast_nlp = self._get_fast_spacy_nlp()
                nlp_engine: Any
                if fast_nlp is not None:
                    class _FastSpacyNlpEngine(SpacyNlpEngine):
                        def load(self_inner) -> None:
                            self_inner.nlp = {"en": fast_nlp}  # type: ignore[assignment]

                    nlp_engine = _FastSpacyNlpEngine(
                        models=[{"lang_code": "en", "model_name": "en_core_web_sm"}],
                        ner_model_configuration=ner_cfg,
                    )
                    nlp_engine.load()
                else:
                    from presidio_analyzer.nlp_engine import NlpEngineProvider

                    provider = NlpEngineProvider(
                        nlp_configuration={
                            "nlp_engine_name": "spacy",
                            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
                        }
                    )
                    nlp_engine = provider.create_engine()

                # Lean RecognizerRegistry: keep ONLY recognizers matching strict PII entities (drops Date/URL/UUID/MAC/NHS/US_BANK!)
                registry = RecognizerRegistry()
                registry.load_predefined_recognizers(languages=["en"], nlp_engine=nlp_engine)
                strict_set = set(_PRESIDIO_STRICT_ENTITIES)
                registry.recognizers = [
                    r for r in registry.recognizers if set(r.supported_entities) & strict_set
                ]
                # Trim PhoneRecognizer regions from 10+ to core enterprise regions (~3x faster, eliminates 34ms P99 spikes!)
                for rec in registry.recognizers:
                    rec_any: Any = rec
                    if rec_any.name == "PhoneRecognizer" and hasattr(rec_any, "supported_regions"):
                        rec_any.supported_regions = ("US", "GB", "CA", "DE")
                contact_recs = [
                    rec
                    for rec in registry.recognizers
                    if getattr(rec, "name", "") != "SpacyRecognizer"
                    and (set(rec.supported_entities) & _PRESIDIO_CONTACT_PII_TYPES)
                ]
                analyzer = AnalyzerEngine(
                    nlp_engine=nlp_engine,
                    registry=registry,
                    supported_languages=["en"],
                )
                # Warmup regexes + phonenumbers metadata + spaCy once at load time (eliminates cold-start spike!)
                analyzer.analyze(
                    text="Warmup John Smith 415-555-0199 john.smith@example-corp.org",
                    language="en",
                    entities=list(_PRESIDIO_STRICT_ENTITIES),
                    score_threshold=0.65,
                )
                _SHARED_PRESIDIO_ANALYZER = analyzer
                _SHARED_PRESIDIO_CONTACT_RECOGNIZERS = contact_recs
                self._presidio_analyzer = analyzer
                self._presidio_contact_recognizers = list(contact_recs)
                self._presidio_last_error = ""
                self._presidio_retry_after = 0.0
            except Exception as exc:
                self._presidio_last_error = f"{type(exc).__name__}: {exc}"
                self._presidio_retry_after = time.time() + 60.0
                logger.warning("Presidio initialization failed (backoff 60s): %s", self._presidio_last_error)
                self._presidio_analyzer = None
                self._presidio_contact_recognizers = []
            return self._presidio_analyzer

    def _get_gliner(self) -> Any:
        with self._lock:
            if self._gliner_model is not None:
                return self._gliner_model
            if not self._has_gliner_ready() or time.time() < self._gliner_retry_after:
                return None
            try:
                from gliner import GLiNER

                has_onnx = any(self._gliner_dir.rglob("*.onnx"))
                self._gliner_model = GLiNER.from_pretrained(
                    str(self._gliner_dir),
                    local_files_only=True,
                    load_onnx_model=has_onnx,
                )
                self._gliner_last_error = ""
                self._gliner_retry_after = 0.0
            except Exception as exc:
                self._gliner_last_error = f"{type(exc).__name__}: {exc}"
                self._gliner_retry_after = time.time() + 60.0
                logger.warning("GLiNER initialization failed (backoff 60s): %s", self._gliner_last_error)
                self._gliner_model = None
            return self._gliner_model

    def status(self, active_backend: OssNerBackend) -> dict[str, Any]:
        """Instant (<0.5ms) non-blocking status probe — never imports heavy NLP engines on GET."""
        presidio_ok = self._has_presidio_pkg()
        gliner_ok = self._has_gliner_ready()
        return {
            "active_backend": active_backend,
            "backends": {
                "builtin_zero_shot": {
                    "available": True,
                    "en_auto_routing_available": presidio_ok or self._has_spacy_en_pkg(),
                    "latency_budget_ms": "0.3–1.5 ms (CN) / 8–45 ms (EN SLA-bounded)",
                    "description": "规则增强双语零样本未登记企业/项目代号识别 + SLA 受控英文 PII 自动路由（与 L0 校验和 + BGE int8 协同）",
                },
                "presidio": {
                    "available": presidio_ok,
                    "version": self._presidio_version(),
                    "loaded": (self._presidio_analyzer is not None) or (self._fast_spacy_nlp is not None),
                    "fast_spacy_loaded": self._fast_spacy_nlp is not None,
                    "full_presidio_loaded": self._presidio_analyzer is not None,
                    "last_error": self._presidio_last_error or None,
                    "sla_max_chars": EN_NER_MAX_CHARS,
                    "sla_min_budget_ms": EN_NER_MIN_SLA_BUDGET_MS,
                    "latency_budget_ms": "8–48 ms (NER-only spaCy + trimmed registry + SLA guard)",
                    "description": "Microsoft Presidio Analyzer 极速 NER-only 实体引擎（支持 PERSON/LOCATION/ORG/PII，内置 <100ms SLA 熔断护栏）",
                },
                "gliner_onnx": {
                    "available": gliner_ok,
                    "model_dir": str(self._gliner_dir),
                    "loaded": self._gliner_model is not None,
                    "last_error": self._gliner_last_error or None,
                    "latency_budget_ms": "20–55 ms",
                    "description": "GLiNER-Multi-PII ONNX 零样本 Span NER（运行 scripts/download_gliner_onnx.py 启用）",
                },
            },
        }

    def _run_contact_only_recognizers(self, text: str, score_threshold: float = 0.65) -> list[Any]:
        """Run Presidio regex/checksum contact-PII recognizers ONLY (~1-2ms, zero spaCy tok2vec+ner cost!)."""
        found: list[Any] = []
        for rec in self._presidio_contact_recognizers:
            ents = [e for e in rec.supported_entities if e in _PRESIDIO_CONTACT_PII_TYPES]
            if not ents:
                continue
            try:
                res = rec.analyze(text=text, entities=ents, nlp_artifacts=None)
            except Exception:
                continue
            for r in res:
                if r.score < score_threshold:
                    continue
                snippet = text[r.start : r.end]
                if _is_code_or_tech_ner_noise(r.entity_type, snippet):
                    continue
                found.append(r)
        return found

    def _scan_en_person_fallback(
        self,
        scan_text: str,
        add_fn,
        *,
        is_dev_code_pre: bool,
        is_paper_abstract_pre: bool,
        source_label: str,
    ) -> None:
        """Ultra-fast (<0.2ms) deterministic English person-name fallback when spaCy is SLA-shed or absent."""
        if is_dev_code_pre or is_paper_abstract_pre:
            return
        for pat in (_EN_FALLBACK_SALUTATION_RE, _EN_FALLBACK_RECORD_NAME_RE):
            for m in pat.finditer(scan_text):
                cand = m.group(1).strip()
                parts = cand.split()
                if len(parts) != 2:
                    continue
                if any(p.lower() in _EN_FALLBACK_NON_NAME_WORDS for p in parts):
                    continue
                if is_public_entity(cand) or _is_code_or_tech_ner_noise("PERSON", cand):
                    continue
                add_fn(
                    m.start(1),
                    m.end(1),
                    cand,
                    "pii_person",
                    f"{source_label}-Fallback(PERSON)",
                )

    def _run_en_ner_pass(
        self,
        scan_text: str,
        add_fn,
        *,
        existing_spans: list[tuple[int, int]],
        has_private_l1_hits: bool | None,
        sla_budget_ms: float | None,
        t0: float,
        source_label: str,
        allow_window_truncate: bool,
        prefer_direct_spacy: bool = False,
    ) -> None:
        has_existing_private = bool(existing_spans) if has_private_l1_hits is None else bool(has_private_l1_hits)
        has_conf_intent = bool(_PRESIDIO_CONFIDENTIAL_INTENT_RE.search(scan_text))
        is_paper_abstract_pre = (not has_existing_private) and (not has_conf_intent) and bool(
            _PRESIDIO_PAPER_ABSTRACT_RE.search(scan_text)
        )
        is_dev_code_pre = (not has_existing_private) and (not has_conf_intent) and _is_structural_dev_code_text(
            scan_text
        )

        # Hard SLA budget guard: skip heavy EN NER cleanly if remaining budget < EN_NER_MIN_SLA_BUDGET_MS
        if sla_budget_ms is not None:
            elapsed_so_far = (time.perf_counter() - t0) * 1000.0
            if (sla_budget_ms - elapsed_so_far) < EN_NER_MIN_SLA_BUDGET_MS:
                self._last_sla_guarded = True
                self._scan_en_person_fallback(
                    scan_text,
                    add_fn,
                    is_dev_code_pre=is_dev_code_pre,
                    is_paper_abstract_pre=is_paper_abstract_pre,
                    source_label=source_label,
                )
                return

        # Enforce hard max_chars cap + proper-noun sentence focusing so long EN docs run in ~10-20ms!
        if len(scan_text) <= EN_NER_MAX_CHARS:
            base_segments: list[tuple[int, str]] = [(0, scan_text)]
        elif allow_window_truncate:
            head_len = 1500
            tail_len = EN_NER_MAX_CHARS - head_len
            tail_start = len(scan_text) - tail_len
            base_segments = [(0, scan_text[:head_len]), (tail_start, scan_text[tail_start:])]
        else:
            return

        deadline_mono = (t0 + sla_budget_ms / 1000.0) if sla_budget_ms is not None else None

        # Never block for a 3.7s cold import inside a latency-budgeted request!
        if sla_budget_ms is not None and _SHARED_SPACY_NLP is None and self._fast_spacy_nlp is None:
            if self._has_spacy_en_pkg() or self._has_presidio_pkg():
                self._trigger_bg_warmup_if_needed()
                self._last_sla_guarded = True
                self._scan_en_person_fallback(
                    scan_text,
                    add_fn,
                    is_dev_code_pre=is_dev_code_pre,
                    is_paper_abstract_pre=is_paper_abstract_pre,
                    source_label=source_label,
                )
                return

        # Direct coalesced fast spaCy NER path (default for `builtin_zero_shot` auto-EN: 2.5x-4x faster!)
        if prefer_direct_spacy:
            nlp = self._get_fast_spacy_nlp()
            if nlp is None:
                self._scan_en_person_fallback(
                    scan_text,
                    add_fn,
                    is_dev_code_pre=is_dev_code_pre,
                    is_paper_abstract_pre=is_paper_abstract_pre,
                    source_label=source_label,
                )
                return
            if is_paper_abstract_pre or is_dev_code_pre:
                if self._presidio_contact_recognizers:
                    contact_found = False
                    for _off, seg_txt in base_segments:
                        if self._run_contact_only_recognizers(seg_txt, score_threshold=0.65):
                            contact_found = True
                            break
                    if not contact_found:
                        return
                else:
                    return

            focused = _focus_en_ner_segments(scan_text) if len(scan_text) <= EN_NER_MAX_CHARS else base_segments
            if not focused:
                return
            packed_text, packed_spans = _pack_focused_segments(focused)
            doc, sla_shed = _SHARED_SPACY_BATCHER.run_one(
                nlp, packed_text, deadline_mono=deadline_mono
            )
            if sla_shed or doc is None:
                self._last_sla_guarded = True
                self._scan_en_person_fallback(
                    scan_text,
                    add_fn,
                    is_dev_code_pre=is_dev_code_pre,
                    is_paper_abstract_pre=is_paper_abstract_pre,
                    source_label=source_label,
                )
                return

            has_personal_record_cue = bool(_PERSONAL_RECORD_CUE_RE.search(scan_text))
            has_direct_personal_msg = bool(_DIRECT_PERSONAL_MSG_RE.search(scan_text))
            no_priv_or_conf = (
                (not has_existing_private)
                and (not has_conf_intent)
                and (not has_personal_record_cue)
                and (not has_direct_personal_msg)
            )
            is_paper_abstract_ctx = no_priv_or_conf and is_paper_abstract_pre
            is_dev_code_ctx = no_priv_or_conf and is_dev_code_pre
            is_tech_qa_ctx = no_priv_or_conf and bool(_TECH_ENGINEERING_QA_RE.search(scan_text))
            is_short_pubfin_qa = (
                no_priv_or_conf
                and (len(scan_text) <= 600 or "?" in scan_text or "press release" in scan_text.lower())
                and bool(_PRESIDIO_PUBLIC_FIN_QA_RE.search(scan_text))
            )
            is_academic_or_pubfin = is_paper_abstract_ctx or is_short_pubfin_qa or is_tech_qa_ctx or (
                no_priv_or_conf and bool(_PRESIDIO_ACADEMIC_CTX_RE.search(scan_text))
            )
            _spacy_map = {
                "PERSON": ("PERSON", "pii_person"),
                "GPE": ("LOCATION", "pii_location"),
                "LOC": ("LOCATION", "pii_location"),
                "FAC": ("LOCATION", "pii_location"),
                "ORG": ("ORGANIZATION", "customer_entity"),
                "NORP": ("NRP", "pii_nrp"),
            }
            for ent in doc.ents:
                mapped = _spacy_map.get(ent.label_)
                if mapped is None:
                    continue
                orig_span = _map_packed_offset(ent.start_char, ent.end_char, packed_spans)
                if orig_span is None:
                    continue
                ent_type, cat = mapped
                s_pos, e_pos = orig_span
                snippet = scan_text[s_pos:e_pos]
                if _is_code_or_tech_ner_noise(
                    ent_type, snippet, full_text=scan_text, start_pos=s_pos
                ):
                    continue
                if is_dev_code_ctx and ent_type in {"PERSON", "LOCATION", "ORGANIZATION", "NRP"}:
                    continue
                snip_low = snippet.strip().lower()
                snip_no_art = re.sub(r"^(?:the|a|an)\s+", "", snip_low)
                snip_parts = [p for p in re.split(r"[\s:/\-]+", snip_no_art) if p]
                all_pub_acronyms = bool(snip_parts) and all(p in _PRESIDIO_PUBLIC_ACRONYMS for p in snip_parts)
                if (
                    snip_low in _PRESIDIO_PUBLIC_ACRONYMS
                    or snip_no_art in _PRESIDIO_PUBLIC_ACRONYMS
                    or all_pub_acronyms
                    or _is_chemical_formula(snippet)
                    or (
                        ent_type in {"ORGANIZATION", "PERSON"}
                        and (
                            snip_low in EN_GENERIC_ORG_STOPLIST
                            or snip_no_art in EN_GENERIC_ORG_STOPLIST
                            or _is_generic_en_physics_org(snip_no_art)
                        )
                    )
                ):
                    continue

                extra_meta: dict[str, Any] | None = None
                if ent_type in {"PERSON", "LOCATION", "NRP"} and is_academic_or_pubfin:
                    extra_meta = {"presidio_bare_person_public_ctx": True, "is_public_entity": True}
                elif ent_type == "ORGANIZATION":
                    first_tok = snip_parts[0] if snip_parts else ""
                    is_pub_product_edition = bool(first_tok) and is_public_entity(first_tok)
                    if (
                        no_priv_or_conf
                        and _SHORT_ALLCAPS_TECH_ACRONYM_RE.fullmatch(snippet.strip())
                        and not _CORP_LEGAL_DESIGNATOR_RE.search(snippet)
                        and (is_academic_or_pubfin or "?" in scan_text)
                    ):
                        continue
                    if (
                        (is_paper_abstract_ctx or is_short_pubfin_qa or is_tech_qa_ctx)
                        and (not _CORP_LEGAL_DESIGNATOR_RE.search(snippet) or is_pub_product_edition)
                    ):
                        extra_meta = {"presidio_academic_noncorp_org": True, "is_public_entity": True}
                add_fn(
                    s_pos,
                    e_pos,
                    snippet,
                    cat,
                    f"{source_label}-spaCy({ent_type})",
                    extra_meta=extra_meta,
                )
            return

        # Explicit Presidio backend path
        segments = base_segments
        analyzer = self._get_presidio()
        if analyzer is not None:
            try:
                # Fast-path on verified scientific paper abstracts (`arXiv`) or verified dev code (`ood_dev_prompts`):
                # Run <2ms contact-PII recognizers ONLY; if ZERO real contact PII found, skip 40ms spaCy tok2vec+ner!
                # If ANY contact PII IS found, immediately fall through to FULL Presidio+spaCy (100% Fail-Closed!).
                if (is_paper_abstract_pre or is_dev_code_pre) and self._presidio_contact_recognizers:
                    contact_hits: list[tuple[int, Any]] = []
                    for seg_off, seg_txt in segments:
                        for cr in self._run_contact_only_recognizers(seg_txt, score_threshold=0.65):
                            contact_hits.append((seg_off, cr))
                    if not contact_hits:
                        return

                all_results: list[tuple[int, Any]] = []
                for seg_off, seg_txt in segments:
                    if sla_budget_ms is not None:
                        elapsed_so_far = (time.perf_counter() - t0) * 1000.0
                        if (sla_budget_ms - elapsed_so_far) < 12.0 and all_results:
                            self._last_sla_guarded = True
                            break
                    seg_res = analyzer.analyze(
                        text=seg_txt,
                        language="en",
                        entities=list(_PRESIDIO_STRICT_ENTITIES),
                        score_threshold=0.65,
                    )
                    for r in seg_res:
                        all_results.append((seg_off, r))

                has_presidio_contact_pii = any(
                    r.entity_type in _PRESIDIO_CONTACT_PII_TYPES
                    and not _is_code_or_tech_ner_noise(
                        r.entity_type,
                        scan_text[off + r.start : off + r.end],
                        full_text=scan_text,
                        start_pos=off + r.start,
                    )
                    for off, r in all_results
                )
                has_personal_record_cue = bool(_PERSONAL_RECORD_CUE_RE.search(scan_text))
                has_direct_personal_msg = bool(_DIRECT_PERSONAL_MSG_RE.search(scan_text))
                no_priv_or_conf = (
                    (not has_presidio_contact_pii)
                    and (not has_existing_private)
                    and (not has_conf_intent)
                    and (not has_personal_record_cue)
                    and (not has_direct_personal_msg)
                )
                is_paper_abstract_ctx = no_priv_or_conf and is_paper_abstract_pre
                is_dev_code_ctx = no_priv_or_conf and is_dev_code_pre
                is_tech_qa_ctx = no_priv_or_conf and bool(_TECH_ENGINEERING_QA_RE.search(scan_text))
                is_short_pubfin_qa = (
                    no_priv_or_conf
                    and (len(scan_text) <= 600 or "?" in scan_text or "press release" in scan_text.lower())
                    and bool(_PRESIDIO_PUBLIC_FIN_QA_RE.search(scan_text))
                )
                is_academic_or_pubfin = is_paper_abstract_ctx or is_short_pubfin_qa or is_tech_qa_ctx or (
                    no_priv_or_conf and bool(_PRESIDIO_ACADEMIC_CTX_RE.search(scan_text))
                )

                for seg_off, r in all_results:
                    s_pos = seg_off + r.start
                    e_pos = seg_off + r.end
                    snippet = scan_text[s_pos:e_pos]
                    if _is_code_or_tech_ner_noise(
                        r.entity_type, snippet, full_text=scan_text, start_pos=s_pos
                    ):
                        continue
                    if is_dev_code_ctx and r.entity_type in {"PERSON", "LOCATION", "ORGANIZATION", "NRP"}:
                        continue
                    snip_low = snippet.strip().lower()
                    snip_no_art = re.sub(r"^(?:the|a|an)\s+", "", snip_low)
                    snip_parts = [p for p in re.split(r"[\s:/\-]+", snip_no_art) if p]
                    all_pub_acronyms = bool(snip_parts) and all(p in _PRESIDIO_PUBLIC_ACRONYMS for p in snip_parts)
                    if r.entity_type in {"ORGANIZATION", "PERSON", "LOCATION", "NRP"} and (
                        snip_low in _PRESIDIO_PUBLIC_ACRONYMS
                        or snip_no_art in _PRESIDIO_PUBLIC_ACRONYMS
                        or all_pub_acronyms
                        or _is_chemical_formula(snippet)
                        or (
                            r.entity_type in {"ORGANIZATION", "PERSON"}
                            and (
                                snip_low in EN_GENERIC_ORG_STOPLIST
                                or snip_no_art in EN_GENERIC_ORG_STOPLIST
                                or _is_generic_en_physics_org(snip_no_art)
                            )
                        )
                    ):
                        continue

                    cat = "customer_entity" if r.entity_type == "ORGANIZATION" else f"pii_{r.entity_type.lower()}"
                    extra_meta = None
                    if r.entity_type in {"PERSON", "LOCATION", "NRP"} and is_academic_or_pubfin:
                        extra_meta = {"presidio_bare_person_public_ctx": True, "is_public_entity": True}
                    elif r.entity_type == "ORGANIZATION":
                        first_tok = snip_parts[0] if snip_parts else ""
                        is_pub_product_edition = bool(first_tok) and is_public_entity(first_tok)
                        if (
                            no_priv_or_conf
                            and _SHORT_ALLCAPS_TECH_ACRONYM_RE.fullmatch(snippet.strip())
                            and not _CORP_LEGAL_DESIGNATOR_RE.search(snippet)
                            and (is_academic_or_pubfin or "?" in scan_text)
                        ):
                            continue
                        if (
                            (is_paper_abstract_ctx or is_short_pubfin_qa or is_tech_qa_ctx)
                            and (not _CORP_LEGAL_DESIGNATOR_RE.search(snippet) or is_pub_product_edition)
                        ):
                            extra_meta = {"presidio_academic_noncorp_org": True, "is_public_entity": True}
                    add_fn(
                        s_pos,
                        e_pos,
                        snippet,
                        cat,
                        f"{source_label}({r.entity_type}, score={r.score:.2f})",
                        extra_meta=extra_meta,
                    )
                return
            except Exception as exc:
                self._presidio_last_error = f"{type(exc).__name__}: {exc}"
                logger.warning("Presidio scan error: %s", self._presidio_last_error)

        # Fallback to direct fast spaCy NER-only pipeline if Presidio package is absent
        nlp = self._get_fast_spacy_nlp()
        if nlp is None:
            self._scan_en_person_fallback(
                scan_text,
                add_fn,
                is_dev_code_pre=is_dev_code_pre,
                is_paper_abstract_pre=is_paper_abstract_pre,
                source_label=source_label,
            )
            return
        if is_paper_abstract_pre or is_dev_code_pre:
            return
        no_priv_or_conf = (not has_existing_private) and (not has_conf_intent)
        is_academic_or_pubfin = no_priv_or_conf and bool(
            _PRESIDIO_PAPER_ABSTRACT_RE.search(scan_text)
            or _PRESIDIO_ACADEMIC_CTX_RE.search(scan_text)
            or _PRESIDIO_PUBLIC_FIN_QA_RE.search(scan_text)
        )
        _spacy_map = {
            "PERSON": ("PERSON", "pii_person"),
            "GPE": ("LOCATION", "pii_location"),
            "LOC": ("LOCATION", "pii_location"),
            "FAC": ("LOCATION", "pii_location"),
            "ORG": ("ORGANIZATION", "customer_entity"),
            "NORP": ("NRP", "pii_nrp"),
        }
        focused_fb = _focus_en_ner_segments(scan_text) if len(scan_text) <= EN_NER_MAX_CHARS else segments
        if not focused_fb:
            return
        packed_fb, packed_fb_spans = _pack_focused_segments(focused_fb)
        doc_fb, shed_fb = _SHARED_SPACY_BATCHER.run_one(nlp, packed_fb, deadline_mono=deadline_mono)
        if shed_fb or doc_fb is None:
            self._last_sla_guarded = True
            self._scan_en_person_fallback(
                scan_text,
                add_fn,
                is_dev_code_pre=is_dev_code_pre,
                is_paper_abstract_pre=is_paper_abstract_pre,
                source_label=source_label,
            )
            return
        for ent in doc_fb.ents:
            mapped = _spacy_map.get(ent.label_)
            if mapped is None:
                continue
            orig_span = _map_packed_offset(ent.start_char, ent.end_char, packed_fb_spans)
            if orig_span is None:
                continue
            ent_type, cat = mapped
            s_pos, e_pos = orig_span
            snippet = scan_text[s_pos:e_pos]
            if _is_code_or_tech_ner_noise(ent_type, snippet):
                continue
            snip_low = snippet.strip().lower()
            if snip_low in _PRESIDIO_PUBLIC_ACRONYMS or _is_chemical_formula(snippet):
                continue
            if ent_type == "ORGANIZATION" and (
                snip_low in EN_GENERIC_ORG_STOPLIST or _is_generic_en_physics_org(snippet)
            ):
                continue
            extra_meta = None
            if ent_type in {"PERSON", "LOCATION", "NRP"} and is_academic_or_pubfin:
                extra_meta = {"presidio_bare_person_public_ctx": True, "is_public_entity": True}
            elif ent_type == "ORGANIZATION" and is_academic_or_pubfin and not _CORP_LEGAL_DESIGNATOR_RE.search(snippet):
                extra_meta = {"presidio_academic_noncorp_org": True, "is_public_entity": True}
            add_fn(
                s_pos,
                e_pos,
                snippet,
                cat,
                f"{source_label}-spaCy({ent_type})",
                extra_meta=extra_meta,
            )

    def scan(
        self,
        text: str,
        backend: OssNerBackend,
        existing_spans: list[tuple[int, int]],
        *,
        has_private_l1_hits: bool | None = None,
        sla_budget_ms: float | None = None,
    ) -> tuple[list[HitSpan], float]:
        t0 = time.perf_counter()
        self._last_sla_guarded = False
        # NEVER bypass entity/PII scanning on a public keyword — Fail-Closed!
        if backend == "off" or not text:
            return [], round((time.perf_counter() - t0) * 1000.0, 3)

        # V3.5: Unified Unicode canonical normalizer (Cf/Mn/Tags/NFKC/homoglyphs) with exact span map
        scan_text, idx_map = normalize_canonical_if_changed(text)
        orig_len = len(text)

        occupied = list(existing_spans)
        hits: list[HitSpan] = []

        def _add(
            s: int,
            e: int,
            val: str,
            cat: str,
            detail: str,
            *,
            extra_meta: dict[str, Any] | None = None,
        ) -> None:
            if idx_map is not None:
                if not idx_map or e <= s:
                    return
                ms = idx_map[s] if s < len(idx_map) else orig_len
                me = (idx_map[e - 1] + 1) if (e - 1 < len(idx_map)) else ms
                mval = text[ms:me]
            else:
                ms, me, mval = s, e, val
            if me <= ms or any(not (me <= os_ or ms >= oe_) for os_, oe_ in occupied):
                return
            occupied.append((ms, me))
            pub_ent = (
                cat in {"customer_entity", "pii_person", "pii_organization", "pii_location", "pii_nrp"}
                and (is_public_entity(mval) or is_public_entity(_canonical_en_entity_for_public_lookup(mval)))
            ) or bool((extra_meta or {}).get("is_public_entity"))
            meta_dict: dict[str, Any] = {"is_public_entity": pub_ent}
            if extra_meta:
                meta_dict.update(extra_meta)
            span = HitSpan(
                start=ms,
                end=me,
                text=mval,
                category=cat,
                source="OSS_NER",
                detail=f"{detail} [public_entity]" if pub_ent else detail,
                locked=False,
                meta=meta_dict,
            )
            hits.append(span)

        if backend in {"builtin_zero_shot", "presidio", "gliner_onnx"}:
            self._scan_builtin_zero_shot(scan_text, _add)

        if backend == "presidio":
            self._run_en_ner_pass(
                scan_text,
                _add,
                existing_spans=existing_spans,
                has_private_l1_hits=has_private_l1_hits,
                sla_budget_ms=sla_budget_ms,
                t0=t0,
                source_label="Presidio",
                allow_window_truncate=True,
            )
        elif backend == "builtin_zero_shot":
            # V4.2 Zero-Cold-Start Coalesced Auto-Language English PII Routing:
            # Uses direct coalesced fast spaCy NER (2.5x-4x faster than Presidio wrapper, zero overhead on CN/CJK)!
            if (
                8 <= len(scan_text) <= EN_NER_MAX_CHARS
                and is_english_dominant_text(scan_text)
            ):
                if self._has_spacy_en_pkg() or self._has_presidio_pkg():
                    self._run_en_ner_pass(
                        scan_text,
                        _add,
                        existing_spans=existing_spans,
                        has_private_l1_hits=has_private_l1_hits,
                        sla_budget_ms=sla_budget_ms,
                        t0=t0,
                        source_label="AutoEN",
                        allow_window_truncate=False,
                        prefer_direct_spacy=True,
                    )
                else:
                    # Minimal offline install without spaCy: still catch salutation/record-cued EN person names!
                    has_priv = bool(existing_spans) if has_private_l1_hits is None else bool(has_private_l1_hits)
                    has_conf = bool(_PRESIDIO_CONFIDENTIAL_INTENT_RE.search(scan_text))
                    self._scan_en_person_fallback(
                        scan_text,
                        _add,
                        is_dev_code_pre=(not has_priv) and (not has_conf) and _is_structural_dev_code_text(scan_text),
                        is_paper_abstract_pre=(not has_priv) and (not has_conf) and bool(_PRESIDIO_PAPER_ABSTRACT_RE.search(scan_text)),
                        source_label="AutoEN",
                    )

        elif backend == "gliner_onnx":
            model = self._get_gliner()
            if model is not None:
                try:
                    labels = ["company", "organization", "project codename", "person", "email", "phone number"]
                    preds = model.predict_entities(scan_text, labels, threshold=0.55)
                    for p in preds:
                        s, e = int(p["start"]), int(p["end"])
                        val = scan_text[s:e]
                        lbl = str(p.get("label", "entity")).lower()
                        if "project" in lbl:
                            cat = "project_code"
                        elif "email" in lbl:
                            cat = "pii_email"
                        elif "phone" in lbl:
                            cat = "pii_phone_cn"
                        elif "person" in lbl:
                            cat = "pii_person"
                        else:
                            cat = "customer_entity"
                        _add(s, e, val, cat, f"GLiNER-ONNX({lbl}, score={p.get('score', 0):.2f})")
                except Exception as exc:
                    self._gliner_last_error = f"{type(exc).__name__}: {exc}"
                    logger.warning("GLiNER scan error: %s", self._gliner_last_error)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return hits, elapsed_ms


    def _scan_builtin_zero_shot(self, text: str, add_fn: Any) -> None:
        scan_builtin_zero_shot(text, add_fn)
