"""L1Scanner core engine and L1ScanOutput dataclass."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

import ahocorasick

from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import patterns as _pat
from app.engine.l1_scanner.text_ops import (
    _build_md_cjk_canon_with_map,
    _iter_eval_blocks,
    _map_span,
    _safe_lower_1to1,
)
from app.engine.normalizer import normalize_canonical, normalize_canonical_if_changed
from app.engine.oss_detectors import scan_structured_secrets
from app.schemas import HitSpan


@dataclass
class L1ScanOutput:
    hits: list[HitSpan] = field(default_factory=list)
    process_term_hits: list[HitSpan] = field(default_factory=list)
    process_unit_hits: list[HitSpan] = field(default_factory=list)
    entity_hits: list[HitSpan] = field(default_factory=list)
    finance_trigger_hits: list[HitSpan] = field(default_factory=list)
    finance_num_hits: list[HitSpan] = field(default_factory=list)
    credential_hits: list[HitSpan] = field(default_factory=list)
    pii_hits: list[HitSpan] = field(default_factory=list)
    has_process_context: bool = False
    has_finance_context: bool = False
    has_public_exempt_cue: bool = False
    has_non_exempt_finance_signal: bool = False
    distinct_process_dims: int = 0
    para_public_exempt_spans: list[tuple[int, int, bool]] = field(default_factory=list)
    short_circuit_block: bool = False
    short_circuit_reason: str = ""
    elapsed_ms: float = 0.0
    norm_text: str | None = None
    norm_idx_map: list[int] | None = None


@dataclass(slots=True)
class _L1DocPrechecks:
    doc_has_proc_unit: bool
    doc_en_tags: set[str]
    doc_has_en_ctx: bool
    doc_has_en_proc: bool
    doc_has_proc_cn: bool
    doc_has_conf_cn: bool
    doc_has_internal_pilot: bool
    doc_has_bio_cn: bool
    doc_has_hr_cn: bool
    doc_has_non_pub_cn: bool
    doc_has_pub_fin_cn: bool
    doc_has_pub_rep: bool
    doc_has_stc: bool
    has_any_proc_term_hits: bool
    has_any_entity_hits: bool
    has_any_cred_hits: bool
    has_any_pii_hits: bool
    has_any_fin_num_hits: bool
    has_any_fin_trig_hits: bool


@dataclass(slots=True)
class _ParaIntentFlags:
    p_has_conf_intent: bool
    p_has_strong_conf: bool
    p_has_internal_or_pilot: bool
    p_has_non_public_fin: bool
    p_has_public_exempt: bool
    p_is_stc: bool


class L1Scanner:
    def __init__(self, kb: KnowledgeBaseStore) -> None:
        self._kb = kb
        self._lock = threading.RLock()
        self._reload_lock = threading.Lock()
        self._automaton: ahocorasick.Automaton | None = None
        self._kb_version: int = -1
        self.reload()

    def reload(self, *, force: bool = True) -> float:
        t0 = time.perf_counter()
        with self._reload_lock:
            kb_ver, entries = self._kb.snapshot_with_version()
            if not force and self._automaton is not None and kb_ver <= self._kb_version:
                return (time.perf_counter() - t0) * 1000.0
            auto = ahocorasick.Automaton()
            count = 0
            for entry in entries:
                if entry.category in {"process_term", "customer_entity", "project_code", "finance_trigger"}:
                    key = _safe_lower_1to1(normalize_canonical(entry.text))
                    if not key:
                        continue
                    auto.add_word(key, (entry.category, entry.text, entry.note, len(key)))
                    count += 1
            if count > 0:
                auto.make_automaton()
            else:
                auto = None
            with self._lock:
                if force or kb_ver >= self._kb_version:
                    self._automaton = auto
                    self._kb_version = kb_ver
        return (time.perf_counter() - t0) * 1000.0

    def _ensure_fresh_kb(self) -> None:
        if self._kb.get_version() <= self._kb_version:
            return
        with self._reload_lock:
            if self._kb.get_version() <= self._kb_version:
                return
        self.reload(force=False)

    def _run_ac_pass(
        self,
        auto: ahocorasick.Automaton,
        candidate_text: str,
        idx_map: list[int] | None,
        orig_text: str,
        occupied_orig: list[tuple[int, int]],
    ) -> list[HitSpan]:
        if not candidate_text:
            return []
        orig_len = len(orig_text)
        lower_text = _safe_lower_1to1(candidate_text) if _pat._HAS_UPPER_ASCII_RE.search(candidate_text) else candidate_text
        raw_matches: list[tuple[int, int, str, str, str]] = []
        for end_idx, (cat, _word, note, key_len) in auto.iter(lower_text):
            start_idx = end_idx - key_len + 1
            raw_matches.append((start_idx, end_idx + 1, cat, _word, note))
        if not raw_matches:
            return []

        raw_matches.sort(key=lambda m: (-(m[1] - m[0]), m[0]))
        local_selected: list[HitSpan] = []
        for s, e, cat, _word, note in raw_matches:
            os_, oe_ = _map_span(s, e, idx_map, orig_len)
            if oe_ <= os_:
                continue
            if any(not (oe_ <= ex_s or os_ >= ex_e) for ex_s, ex_e in occupied_orig):
                continue
            occupied_orig.append((os_, oe_))
            local_selected.append(
                HitSpan(
                    start=os_,
                    end=oe_,
                    text=orig_text[os_:oe_],
                    category=cat,
                    source="L1_AC",
                    detail=note,
                    locked=True,
                )
            )
        local_selected.sort(key=lambda sp: sp.start)
        return local_selected

    def _scan_ac_stage(
        self,
        auto: ahocorasick.Automaton | None,
        text: str,
        scan_text: str,
        idx_map: list[int] | None,
        canon_text: str,
        canon_idx_map: list[int] | None,
        doc_has_canon_diff: bool,
        out: L1ScanOutput,
    ) -> None:
        if auto is None or not scan_text:
            return
        ac_occupied: list[tuple[int, int]] = []
        ac_hits = self._run_ac_pass(auto, scan_text, idx_map, text, ac_occupied)
        if doc_has_canon_diff:
            ac_hits.extend(self._run_ac_pass(auto, canon_text, canon_idx_map, text, ac_occupied))
            ac_hits.sort(key=lambda sp: sp.start)

        for span in ac_hits:
            out.hits.append(span)
            if span.category == "process_term":
                out.process_term_hits.append(span)
            elif span.category in {"customer_entity", "project_code"}:
                out.entity_hits.append(span)
            elif span.category == "finance_trigger":
                out.finance_trigger_hits.append(span)

    @staticmethod
    def _scan_finance_stage(
        text: str,
        scan_text: str,
        idx_map: list[int] | None,
        canon_text: str,
        doc_has_canon_diff: bool,
        doc_cn_tags: set[str],
        has_digits: bool,
        doc_has_ascii: bool,
        scan_low_all: str,
        out: L1ScanOutput,
    ) -> None:
        orig_len = len(text)
        out.has_finance_context = bool(
            ("fin_cn" in doc_cn_tags)
            or (doc_has_ascii and _pat._has_internal_finance_context(scan_text, has_ascii=True, s_low=scan_low_all))
            or (doc_has_canon_diff and doc_has_ascii and _pat._has_internal_finance_context(canon_text, has_ascii=True))
        )
        # V4.0: Detect explicit English confidential finance triggers
        if doc_has_ascii and any(kw in scan_low_all for kw in _pat._EN_CONF_FIN_FAST_KWS):
            for fm in _pat._EN_CONF_FIN_TRIGGER_RE.finditer(scan_text):
                os_, oe_ = _map_span(fm.start(), fm.end(), idx_map, orig_len)
                fspan = HitSpan(
                    start=os_,
                    end=oe_,
                    text=text[os_:oe_] if idx_map is not None else fm.group(0),
                    category="finance_trigger",
                    source="L1_REGEX",
                    detail="英文机密财务/定价触发词",
                    locked=True,
                )
                out.finance_trigger_hits.append(fspan)
                out.hits.append(fspan)
                out.has_finance_context = True

        if not has_digits:
            return

        fin_seen: list[tuple[int, int]] = []
        if (
            any(ch in scan_text for ch in _pat._FINANCE_NUM_FAST_CHARS)
            or "/瓦" in scan_text
            or (doc_has_ascii and "/w" in scan_low_all)
        ) and _pat._FINANCE_NUM_PRE_RE.search(scan_text):
            for m in _pat.FINANCE_NUM_RE.finditer(scan_text):
                os_, oe_ = _map_span(m.start(), m.end(), idx_map, orig_len)
                fin_seen.append((os_, oe_))
                span = HitSpan(
                    start=os_,
                    end=oe_,
                    text=text[os_:oe_] if idx_map is not None else m.group(0),
                    category="finance_numeric",
                    source="L1_REGEX",
                    detail=f"线性财务量纲({m.group('unit')})",
                )
                out.finance_num_hits.append(span)
                out.hits.append(span)

        # Bare Chinese financial shorthand (`4.5亿`, `500万`, `48.6亿`)
        if "亿" in scan_text or "万" in scan_text:
            for m in _pat.BARE_CN_FINANCE_NUM_RE.finditer(scan_text):
                os_, oe_ = _map_span(m.start(), m.end(), idx_map, orig_len)
                if any(not (oe_ <= fs or os_ >= fe) for fs, fe in fin_seen):
                    continue
                win_ctx = scan_text[max(0, m.start() - 24) : min(len(scan_text), m.end() + 24)]
                if not (_pat._BARE_CN_FIN_NEAR_RE.search(win_ctx) or out.has_finance_context):
                    continue
                fin_seen.append((os_, oe_))
                span = HitSpan(
                    start=os_,
                    end=oe_,
                    text=text[os_:oe_] if idx_map is not None else m.group(0),
                    category="finance_numeric",
                    source="L1_REGEX",
                    detail=f"中文财务简写量纲({m.group('unit')})",
                )
                out.finance_num_hits.append(span)
                out.hits.append(span)

        # English currency & unit-cost amounts (`$486M`, `$0.115/W`, `€50M`, `USD 120M`)
        if any(ch in scan_text for ch in ("$", "€", "£", "¥")) or (
            doc_has_ascii
            and ("usd" in scan_low_all or "eur" in scan_low_all or "gbp" in scan_low_all or "cny" in scan_low_all or "rmb" in scan_low_all)
        ):
            for m in _pat.EN_FINANCE_NUM_RE.finditer(scan_text):
                os_, oe_ = _map_span(m.start(), m.end(), idx_map, orig_len)
                if any(not (oe_ <= fs or os_ >= fe) for fs, fe in fin_seen):
                    continue
                fin_seen.append((os_, oe_))
                unit_lbl = m.group("unit").strip() or "USD"
                span = HitSpan(
                    start=os_,
                    end=oe_,
                    text=text[os_:oe_] if idx_map is not None else m.group(0),
                    category="finance_numeric",
                    source="L1_REGEX",
                    detail=f"英文货币量纲({unit_lbl})",
                )
                out.finance_num_hits.append(span)
                out.hits.append(span)

    @staticmethod
    def _scan_secrets_stage(
        text: str,
        scan_text: str,
        idx_map: list[int] | None,
        canon_text: str,
        canon_idx_map: list[int] | None,
        doc_has_canon_diff: bool,
        scan_low_all: str,
        entropy_enabled: bool,
        out: L1ScanOutput,
    ) -> None:
        orig_len = len(text)
        sec_seen: list[tuple[int, int]] = []
        sec_passes: list[tuple[str, list[int] | None]] = [(scan_text, idx_map)]
        if doc_has_canon_diff:
            sec_passes.append((canon_text, canon_idx_map))

        for pass_text, pass_map in sec_passes:
            pass_has_digits = bool(_pat._HAS_DIGIT_RE.search(pass_text))
            for label, pat in _pat.SECRET_PATTERNS:
                if label == "PII_EMAIL" and "@" not in pass_text:
                    continue
                if label == "PII_PHONE_CN" and not (pass_has_digits and _pat._FAST_PHONE_PRE_RE.search(pass_text)):
                    continue
                if label == "CREDENTIAL_API_KEY" and not (
                    "sk-" in pass_text or "oc_sk_" in pass_text or "AKIA" in pass_text or "SG." in pass_text or "ghp_" in pass_text
                ):
                    continue
                for m in pat.finditer(pass_text):
                    os_, oe_ = _map_span(m.start(), m.end(), pass_map, orig_len)
                    if any(not (oe_ <= s_ or os_ >= e_) for s_, e_ in sec_seen):
                        continue
                    sec_seen.append((os_, oe_))
                    span = HitSpan(
                        start=os_,
                        end=oe_,
                        text=text[os_:oe_] if pass_map is not None else m.group(0),
                        category=label.lower(),
                        source="L1_REGEX",
                        detail=label,
                        locked=True,
                    )
                    out.hits.append(span)
                    if label == "CREDENTIAL_API_KEY":
                        out.credential_hits.append(span)
                    else:
                        out.pii_hits.append(span)

            struct_out = scan_structured_secrets(
                pass_text,
                entropy_enabled=entropy_enabled,
                already_normalized=True,
                scan_low=scan_low_all if pass_text is scan_text and scan_low_all else None,
            )
            for hits_src, hits_dst in (
                (struct_out.credential_hits, out.credential_hits),
                (struct_out.pii_hits, out.pii_hits),
            ):
                for span in hits_src:
                    os_, oe_ = _map_span(span.start, span.end, pass_map, orig_len)
                    if any(not (oe_ <= s_ or os_ >= e_) for s_, e_ in sec_seen):
                        continue
                    mapped = span.model_copy(
                        update={"start": os_, "end": oe_, "text": text[os_:oe_] if pass_map is not None else span.text}
                    )
                    sec_seen.append((os_, oe_))
                    hits_dst.append(mapped)
                    out.hits.append(mapped)

    @staticmethod
    def _build_doc_prechecks(
        scan_text: str,
        scan_low_all: str,
        has_digits: bool,
        doc_has_ascii: bool,
        doc_cn_tags: set[str],
        out: L1ScanOutput,
    ) -> _L1DocPrechecks:
        doc_en_tags = _pat._scan_en_ctx_tags(scan_low_all) if doc_has_ascii else set()
        return _L1DocPrechecks(
            doc_has_proc_unit=has_digits and bool(_pat._PROC_UNIT_PRE_RE.search(scan_text)) and bool(_pat.PROCESS_UNIT_RE.search(scan_text)),
            doc_en_tags=doc_en_tags,
            doc_has_en_ctx=bool(doc_en_tags),
            doc_has_en_proc=bool(_pat._find_en_process_terms(scan_low_all, limit=1)) if doc_has_ascii else False,
            doc_has_proc_cn="proc" in doc_cn_tags,
            doc_has_conf_cn="conf" in doc_cn_tags,
            doc_has_internal_pilot="pilot" in doc_cn_tags,
            doc_has_bio_cn="bio" in doc_cn_tags,
            doc_has_hr_cn=("hr" in doc_cn_tags) and bool(_pat._HR_JD_CN_RE.search(scan_text)),
            doc_has_non_pub_cn="non_pub" in doc_cn_tags,
            doc_has_pub_fin_cn=("pub_fin" in doc_cn_tags) and bool(_pat._PUBLIC_FIN_DISC_CN_RE.search(scan_text)),
            doc_has_pub_rep=("pub_rep" in doc_cn_tags) and bool(_pat.PUBLIC_REPORT_EXEMPT_RE.search(scan_text)),
            doc_has_stc=("stc" in doc_cn_tags) and bool(_pat.PUBLIC_STC_RE.search(scan_text)),
            has_any_proc_term_hits=bool(out.process_term_hits),
            has_any_entity_hits=bool(out.entity_hits),
            has_any_cred_hits=bool(out.credential_hits),
            has_any_pii_hits=bool(out.pii_hits),
            has_any_fin_num_hits=bool(out.finance_num_hits),
            has_any_fin_trig_hits=bool(out.finance_trigger_hits),
        )

    @staticmethod
    def _collect_para_proc_matches(
        para: str,
        para_canon: str,
        para_low: str,
        p_has_ascii: bool,
        pre: _L1DocPrechecks,
    ) -> set[str]:
        p_proc_matches: set[str] = set()
        if pre.doc_has_proc_cn:
            for m in _pat._PROCESS_CONTEXT_CN_RE.finditer(para):
                p_proc_matches.add(m.group(0))
                if len(p_proc_matches) >= 4:
                    break
        if pre.doc_has_en_proc and p_has_ascii and len(p_proc_matches) < 4:
            for term in _pat._find_en_process_terms(para_low, limit=4 - len(p_proc_matches)):
                p_proc_matches.add(term)
        if pre.doc_has_proc_cn and para_canon != para and len(p_proc_matches) < 4:
            for m in _pat._PROCESS_CONTEXT_CN_RE.finditer(para_canon):
                p_proc_matches.add(m.group(0))
                if len(p_proc_matches) >= 4:
                    break
        return p_proc_matches

    @staticmethod
    def _classify_para_intent(
        para: str,
        para_canon: str,
        para_low: str,
        p_has_ascii: bool,
        pre: _L1DocPrechecks,
    ) -> _ParaIntentFlags:
        en_tags = _pat._scan_en_ctx_tags(para_low) if (pre.doc_has_en_ctx and p_has_ascii) else set()
        p_en_conf = "conf" in en_tags
        canon_diff = para_canon != para
        p_raw_conf_intent = p_en_conf or (
            pre.doc_has_conf_cn
            and bool(_pat._CONF_INTENT_CN_RE.search(para) or (canon_diff and _pat._CONF_INTENT_CN_RE.search(para_canon)))
        )
        p_has_internal_or_pilot = p_en_conf or (
            pre.doc_has_internal_pilot
            and bool(_pat._INTERNAL_OR_PILOT_CN_RE.search(para) or (canon_diff and _pat._INTERNAL_OR_PILOT_CN_RE.search(para_canon)))
        )
        p_has_explicit_secrecy = (
            p_en_conf
            or bool(_pat._EXPLICIT_SECRECY_CN_RE.search(para) or (canon_diff and _pat._EXPLICIT_SECRECY_CN_RE.search(para_canon)))
            if p_raw_conf_intent
            else False
        )

        p_is_bio_lab = not p_has_explicit_secrecy and (
            "bio" in en_tags or (pre.doc_has_bio_cn and bool(_pat._BIO_LAB_CN_RE.search(para)))
        )
        p_is_hr_jd = not p_has_explicit_secrecy and (
            "hr" in en_tags or (pre.doc_has_hr_cn and bool(_pat._HR_JD_CN_RE.search(para)))
        )
        p_has_non_public_fin = p_en_conf or (
            pre.doc_has_non_pub_cn
            and bool(
                _pat._NON_PUBLIC_DISCLOSURE_CN_RE.search(para)
                or (canon_diff and _pat._NON_PUBLIC_DISCLOSURE_CN_RE.search(para_canon))
            )
        )
        p_is_pub_disclosure = not p_has_non_public_fin and (
            "pub_fin" in en_tags or (pre.doc_has_pub_fin_cn and bool(_pat._PUBLIC_FIN_DISC_CN_RE.search(para)))
        )

        if p_is_hr_jd or p_is_bio_lab:
            p_has_conf_intent = p_has_explicit_secrecy
            p_has_strong_conf = p_has_explicit_secrecy
        else:
            p_has_conf_intent = p_raw_conf_intent
            p_has_strong_conf = (
                p_en_conf
                or bool(_pat._STRONG_CONF_CN_RE.search(para) or (canon_diff and _pat._STRONG_CONF_CN_RE.search(para_canon)))
                if p_raw_conf_intent
                else False
            )

        p_has_public_exempt = bool(
            (
                ("pub_acad" in en_tags or (pre.doc_has_pub_rep and bool(_pat.PUBLIC_REPORT_EXEMPT_RE.search(para))))
                and not p_has_non_public_fin
            )
            or p_is_bio_lab
            or p_is_hr_jd
            or p_is_pub_disclosure
        )
        return _ParaIntentFlags(
            p_has_conf_intent=p_has_conf_intent,
            p_has_strong_conf=p_has_strong_conf,
            p_has_internal_or_pilot=p_has_internal_or_pilot,
            p_has_non_public_fin=p_has_non_public_fin,
            p_has_public_exempt=p_has_public_exempt,
            p_is_stc=pre.doc_has_stc and bool(_pat.PUBLIC_STC_RE.search(para)),
        )

    @staticmethod
    def _scan_para_process_units(
        para: str,
        p_start: int,
        text: str,
        idx_map: list[int] | None,
        orig_len: int,
        *,
        p_has_process_context: bool,
        p_is_stc: bool,
        p_has_strong_conf: bool,
        p_proc_term_hits: list[HitSpan],
        unit_seen_spans: set[tuple[int, int]],
        doc_distinct_dims: set[str],
        out: L1ScanOutput,
    ) -> tuple[list[HitSpan], set[str]]:
        p_unit_hits: list[HitSpan] = []
        p_distinct_dims: set[str] = set()
        if not _pat._HAS_DIGIT_RE.search(para):
            return p_unit_hits, p_distinct_dims

        for m in _pat.PROCESS_UNIT_RE.finditer(para):
            unit = m.group("unit")
            unit_low = unit.lower()
            num_str = m.group("num")
            if unit_low == "c":
                if unit != "C" or not p_has_process_context:
                    continue
                try:
                    if float(num_str) < 50.0:
                        continue
                except ValueError:
                    continue
            if p_is_stc and unit in {"℃", "°C"} and num_str in {"25", "25.0"} and not p_has_strong_conf:
                continue
            if unit_low == "nm" and not p_has_strong_conf and not p_proc_term_hits:
                if num_str in _pat.PUBLIC_OPTICAL_WAVELENGTH_VALS:
                    around = para[max(0, m.start() - 28) : min(len(para), m.end() + 28)]
                    if _pat.PUBLIC_OPTICAL_CONTEXT_RE.search(around):
                        continue
                if num_str in _pat.PUBLIC_FOUNDRY_NODE_VALS:
                    around = para[max(0, m.start() - 24) : min(len(para), m.end() + 32)]
                    if _pat.PUBLIC_FOUNDRY_NODE_CONTEXT_RE.search(around):
                        continue
            os_, oe_ = _map_span(p_start + m.start(), p_start + m.end(), idx_map, orig_len)
            span = HitSpan(
                start=os_,
                end=oe_,
                text=text[os_:oe_] if idx_map is not None else m.group(0),
                category="process_physical_param",
                source="L1_REGEX",
                detail=f"物理非线性工艺量({unit})",
                locked=True,
            )
            p_unit_hits.append(span)
            dim = _pat._unit_physical_dim(unit)
            p_distinct_dims.add(dim)
            doc_distinct_dims.add(dim)
            if (os_, oe_) not in unit_seen_spans:
                unit_seen_spans.add((os_, oe_))
                out.process_unit_hits.append(span)
                out.hits.append(span)
        return p_unit_hits, p_distinct_dims

    @staticmethod
    def _evaluate_para_block_reason(
        para: str,
        p_unit_hits: list[HitSpan],
        p_distinct_dims: set[str],
        p_distinct_units: set[str],
        p_proc_matches: set[str],
        *,
        p_has_process_context: bool,
        p_has_conf_intent: bool,
        p_has_strong_conf: bool,
        p_has_public_exempt: bool,
    ) -> str:
        has_multi_zone_recipe = len(p_distinct_units) >= 3 and bool(_pat._MULTI_ZONE_RECIPE_CUE_RE.search(para))
        if (len(p_distinct_dims) >= 2 or has_multi_zone_recipe) and p_has_process_context and not p_has_public_exempt:
            units = "、".join(h.text for h in p_unit_hits[:3])
            return f"L1短路阻断：检出多维工艺物理参数组合（{units}）+ 制造工序语境，判定为核心工艺配方外泄风险"
        if len(p_unit_hits) >= 1 and p_has_process_context and (
            p_has_strong_conf or (p_has_conf_intent and not p_has_public_exempt)
        ):
            return f"L1短路阻断：命中工艺参数（{p_unit_hits[0].text}）与机密工艺语境"
        if len(p_proc_matches) >= 2 and p_has_conf_intent and not p_has_public_exempt:
            terms = "、".join(sorted(p_proc_matches)[:4])
            return (
                f"L1短路阻断（Fail-Closed不变量）：检出核心工艺/研发配方概念组合（{terms}）"
                "与机密/未公开外发语境，不可被公开相似度降级"
            )
        return ""

    @staticmethod
    def _filter_span_overlap(hits: list[HitSpan], orig_ps: int, orig_pe: int, enabled: bool) -> list[HitSpan]:
        if not enabled:
            return []
        return [h for h in hits if not (h.end <= orig_ps or h.start >= orig_pe)]

    def _scan_paragraphs_stage(
        self,
        text: str,
        scan_text: str,
        idx_map: list[int] | None,
        doc_has_canon_diff: bool,
        doc_has_ascii: bool,
        pre: _L1DocPrechecks,
        out: L1ScanOutput,
    ) -> str:
        orig_len = len(text)
        para_block_reason = ""
        any_public_exempt = False
        any_invalidated_public_exempt = bool(
            pre.has_any_cred_hits
            or pre.has_any_proc_term_hits
            or pre.has_any_entity_hits
            or pre.has_any_pii_hits
            or pre.has_any_fin_trig_hits
        )
        unit_seen_spans: set[tuple[int, int]] = set()
        doc_distinct_dims: set[str] = set()

        for p_start, p_end, para in _iter_eval_blocks(scan_text):
            if not para.strip():
                continue

            para_canon, _ = _build_md_cjk_canon_with_map(para, None) if doc_has_canon_diff else (para, None)
            orig_ps, orig_pe = _map_span(p_start, p_end, idx_map, orig_len)
            need_para_low = pre.doc_has_en_ctx or pre.doc_has_en_proc or (out.has_finance_context and pre.has_any_fin_num_hits)
            p_has_ascii = doc_has_ascii and need_para_low and bool(_pat._HAS_ASCII_ALPHA_RE.search(para))
            para_low = para.lower() if p_has_ascii else ""

            p_proc_matches = self._collect_para_proc_matches(para, para_canon, para_low, p_has_ascii, pre)
            p_has_process_context = bool(p_proc_matches)
            if p_has_process_context:
                out.has_process_context = True

            flags = self._classify_para_intent(para, para_canon, para_low, p_has_ascii, pre)
            p_proc_term_hits = self._filter_span_overlap(out.process_term_hits, orig_ps, orig_pe, pre.has_any_proc_term_hits)
            p_entity_hits = self._filter_span_overlap(out.entity_hits, orig_ps, orig_pe, pre.has_any_entity_hits)
            p_cred_hits = self._filter_span_overlap(out.credential_hits, orig_ps, orig_pe, pre.has_any_cred_hits)
            p_pii_hits = self._filter_span_overlap(out.pii_hits, orig_ps, orig_pe, pre.has_any_pii_hits)
            p_fin_num_hits = self._filter_span_overlap(out.finance_num_hits, orig_ps, orig_pe, pre.has_any_fin_num_hits)
            p_fin_trig_hits = self._filter_span_overlap(out.finance_trigger_hits, orig_ps, orig_pe, pre.has_any_fin_trig_hits)

            p_has_fin_ctx = bool(
                p_fin_trig_hits
                or (
                    out.has_finance_context
                    and p_fin_num_hits
                    and (
                        _pat._has_internal_finance_context(para, has_ascii=p_has_ascii, s_low=para_low)
                        or (para_canon != para and _pat._has_internal_finance_context(para_canon, has_ascii=p_has_ascii))
                    )
                )
            )

            if pre.doc_has_proc_unit:
                p_unit_hits, p_distinct_dims = self._scan_para_process_units(
                    para,
                    p_start,
                    text,
                    idx_map,
                    orig_len,
                    p_has_process_context=p_has_process_context,
                    p_is_stc=flags.p_is_stc,
                    p_has_strong_conf=flags.p_has_strong_conf,
                    p_proc_term_hits=p_proc_term_hits,
                    unit_seen_spans=unit_seen_spans,
                    doc_distinct_dims=doc_distinct_dims,
                    out=out,
                )
            else:
                p_unit_hits, p_distinct_dims = [], set()

            p_distinct_units = {h.text for h in p_unit_hits}
            p_has_conf_intent = flags.p_has_conf_intent
            p_has_strong_conf = flags.p_has_strong_conf
            p_has_public_exempt = flags.p_has_public_exempt

            # V4.0 FIX: NEVER let `岗位职责` / `PCR` / `DNA` wipe `内部` / `中试线` when >=2 physical process units co-occur!
            if len(p_distinct_units) >= 2 and p_has_process_context and flags.p_has_internal_or_pilot:
                p_has_conf_intent = True
                p_has_strong_conf = True
                p_has_public_exempt = False
                any_invalidated_public_exempt = True

            if p_has_strong_conf or p_cred_hits or p_proc_term_hits or p_entity_hits or p_pii_hits or p_fin_trig_hits:
                p_has_public_exempt = False
                any_invalidated_public_exempt = True

            if p_fin_num_hits and p_has_fin_ctx and not p_has_public_exempt:
                out.has_non_exempt_finance_signal = True
                any_invalidated_public_exempt = True
            elif flags.p_has_non_public_fin:
                any_invalidated_public_exempt = True

            out.para_public_exempt_spans.append((orig_ps, orig_pe, p_has_public_exempt))
            if p_has_public_exempt:
                any_public_exempt = True

            if not para_block_reason:
                para_block_reason = self._evaluate_para_block_reason(
                    para,
                    p_unit_hits,
                    p_distinct_dims,
                    p_distinct_units,
                    p_proc_matches,
                    p_has_process_context=p_has_process_context,
                    p_has_conf_intent=p_has_conf_intent,
                    p_has_strong_conf=p_has_strong_conf,
                    p_has_public_exempt=p_has_public_exempt,
                )

        out.distinct_process_dims = len(doc_distinct_dims)
        out.has_public_exempt_cue = any_public_exempt and not any_invalidated_public_exempt
        return para_block_reason

    def scan(self, text: str, *, entropy_enabled: bool = True) -> L1ScanOutput:
        t0 = time.perf_counter()
        self._ensure_fresh_kb()
        out = L1ScanOutput()

        scan_text, idx_map = normalize_canonical_if_changed(text)
        out.norm_text = scan_text
        out.norm_idx_map = idx_map
        orig_len = len(text)
        canon_text, canon_idx_map = _build_md_cjk_canon_with_map(scan_text, idx_map)
        doc_has_canon_diff = canon_text != scan_text

        with self._lock:
            auto = self._automaton

        # 1. Case-insensitive Aho-Corasick multi-pattern scan
        self._scan_ac_stage(auto, text, scan_text, idx_map, canon_text, canon_idx_map, doc_has_canon_diff, out)

        # Single C-level Aho-Corasick sweep for all CN doc-level context tags
        doc_cn_tags = _pat._scan_doc_cn_tags(scan_text)
        if doc_has_canon_diff:
            doc_cn_tags |= _pat._scan_doc_cn_tags(canon_text)

        # 2. Linear scalable financial quantities & triggers
        has_digits = bool(_pat._HAS_DIGIT_RE.search(scan_text))
        doc_has_ascii = bool(_pat._HAS_ASCII_ALPHA_RE.search(scan_text))
        scan_low_all = scan_text.lower() if doc_has_ascii else ""
        self._scan_finance_stage(
            text, scan_text, idx_map, canon_text, doc_has_canon_diff, doc_cn_tags, has_digits, doc_has_ascii, scan_low_all, out
        )

        # 3. Credentials, high-entropy tokens, & checksum-verified PII
        self._scan_secrets_stage(
            text, scan_text, idx_map, canon_text, canon_idx_map, doc_has_canon_diff, scan_low_all, entropy_enabled, out
        )

        # 4. Per-paragraph & structured-block physical process unit, financial & confidential intent evaluation
        pre = self._build_doc_prechecks(scan_text, scan_low_all, has_digits, doc_has_ascii, doc_cn_tags, out)
        any_invalidated = bool(
            pre.has_any_cred_hits
            or pre.has_any_proc_term_hits
            or pre.has_any_entity_hits
            or pre.has_any_pii_hits
            or pre.has_any_fin_trig_hits
        )

        # Fast-path for pure non-sensitive / non-unit long prose
        if (
            not pre.doc_has_proc_unit
            and not pre.doc_has_conf_cn
            and ("conf" not in pre.doc_en_tags)
            and not pre.has_any_fin_num_hits
            and not any_invalidated
        ):
            out.has_process_context = pre.doc_has_proc_cn or pre.doc_has_en_proc
            any_public_exempt = bool(
                pre.doc_has_pub_rep
                or pre.doc_has_pub_fin_cn
                or pre.doc_has_bio_cn
                or pre.doc_has_hr_cn
                or bool(pre.doc_en_tags & {"pub_acad", "pub_fin", "bio", "hr"})
            )
            eff_public_exempt = any_public_exempt and not pre.doc_has_non_pub_cn
            if scan_text.strip():
                out.para_public_exempt_spans.append((0, orig_len, eff_public_exempt))
            out.distinct_process_dims = 0
            out.has_public_exempt_cue = eff_public_exempt
            out.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return out

        para_block_reason = self._scan_paragraphs_stage(
            text, scan_text, idx_map, doc_has_canon_diff, doc_has_ascii, pre, out
        )

        # 5. Final L1 Short-circuit BLOCK evaluation (irreversible secrets: <3ms ingress stop)
        if out.credential_hits:
            out.short_circuit_block = True
            out.short_circuit_reason = "L1短路阻断：检出高危密钥/访问凭据，禁止出域"
        elif out.process_term_hits and (out.process_unit_hits or out.has_process_context):
            out.short_circuit_block = True
            out.short_circuit_reason = (
                f"L1短路阻断：命中核心工艺配方资产（{out.process_term_hits[0].text}），"
                "属物理非线性不可逆商密，禁止外发"
            )
        elif para_block_reason:
            out.short_circuit_block = True
            out.short_circuit_reason = para_block_reason

        out.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return out
