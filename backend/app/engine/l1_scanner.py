"""L1 Ultra-Fast Scanner (<2ms): Case-Insensitive Aho-Corasick + Canonical Pass + Per-Paragraph Dimension-Aware Regex."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field

import ahocorasick

from app.engine.kb_store import KnowledgeBaseStore
from app.engine.oss_detectors import scan_structured_secrets
from app.schemas import HitSpan


# --- Pre-compiled dimension-aware regexes ---

# 1. Physical nonlinear process / fabrication / clinical-R&D quantities (irreversible -> strong BLOCK signal)
PROCESS_UNIT_RE = re.compile(
    r"(?P<num>\d+(?:\.\d+)?)\s*"
    r"(?P<unit>℃|°C|nm|μm|um|sccm|mTorr|Torr|mbar|kPa|MPa|Pa|Ω/sq|ohm/sq|mg/片|mJ/cm²|mJ/cm2|cm⁻³|cm-3|rpm|pH)"
)

PROCESS_CONTEXT_RE = re.compile(
    r"(扩散|硼扩|磷扩|退火|烧结|钝化膜?|镀膜|氧化层|隧穿|多晶硅|掺杂|浆料|银浆|玻璃粉|湿重|方阻|温区|气体流量|气体配比|沉积气压|沉积|激光开槽|配方|配比|工艺卡|工艺参数|中试线|试制车间|LPCVD|PECVD|ALD|LECO|SE激光|TOPCon\s*5|"
    r"光刻|曝光剂量|显影液|套刻|刻蚀|蚀刻|晶圆|光刻胶|原子层沉积|合成路线|催化剂|偶联工艺|生物标志物|分层阈值|反应釜|固态电解质|干法电极|涂布|窑炉|压实密度|热处理|合金配方|射频校准|超材料)"
)

# Confidential / proprietary intent cues (benign action words like 翻译成英文/培训讲义/操作清单 removed in V3.4!)
CONFIDENTIAL_INTENT_RE = re.compile(
    r"(内部|机密|绝密|保密|未公开|未披露|尚未揭盲|未揭盲|私下|暗折|刚定型|试制车间|中试线|产线|实验室刚|研发部|切勿外传|严禁外传|别外传|闭门|非公开|外协|代工|外部CRO)"
)

# Strong secrecy / non-public cues that override public textbook constant exemptions (excludes bare org noun 研发部/产线)
STRONG_CONF_INTENT_RE = re.compile(
    r"(内部|机密|绝密|保密|未公开|未披露|尚未揭盲|未揭盲|私下|暗折|刚定型|试制车间|中试线|实验室刚|切勿外传|严禁外传|别外传|闭门|非公开|外协|代工|外部CRO)"
)

# Public standard test condition (STC: 25℃, 1000W/m2, AM1.5) & universal physics/optical wavelength constants
PUBLIC_STC_RE = re.compile(r"(STC|标准测试条件|室温|环境温度|25\s*℃|25\s*°C|AM1\.5)")
PUBLIC_OPTICAL_WAVELENGTH_VALS = {"193", "13.5", "248", "365", "1550", "1310"}
PUBLIC_OPTICAL_CONTEXT_RE = re.compile(
    r"(?:ArF|KrF|EUV|EUVL|DUV|i-?line|深紫外|极紫外|浸没|光刻|波长|光子|发射光谱|光纤|wavelength|lithography)",
    re.IGNORECASE,
)

# 2. Linear scalable financial quantities (longest unit first, preserving exact whitespace separator)
FINANCE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<sign>-?)"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    r"(?P<unit>亿元人民币|亿元|万元人民币|万元|千元|亿美元|百万美元|万美元|美分/W|美分/瓦|USD/W|元/W|元/瓦|美元|欧元|人民币|元)"
    r"(?![A-Za-z%‰])"
)

# 3. Immune quantities (dimensionless ratios, years, wafer sizes, capacities)
IMMUNE_NUM_RE = re.compile(
    r"(?P<num>\d+(?:\.\d+)?)\s*"
    r"(?P<unit>%|‰|个百分点|百分点|倍|年|月|日|GW|MW|kW|mm)"
)

# 4. Traditional PII & High-Entropy Secrets (basic patterns; GB 11643 CN ID, Luhn Card, PEM/DSN/JWT & Entropy handled in oss_detectors)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("CREDENTIAL_API_KEY", re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|oc_sk_[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,})\b")),
    ("PII_PHONE_CN", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("PII_EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

INTERNAL_FINANCE_CONTEXT_RE = re.compile(
    r"(未公开|未披露|内部|机密|保密|底价|特批|返点|返利|折让|出货底线|快报|预测|测算|预算|报价|单瓦|毛利|净利|回款|议价|锁量|折扣|Q[1-4]|环比|同比|违约金|合同额|框架合同|账期|滞港费|授信|采购额|赔付|预付款|总包额|转移定价)"
)

PUBLIC_REPORT_EXEMPT_RE = re.compile(
    r"(公开年报|已公告|上市公司年报|教科书|原理|公式|定义|怎么计算|如何计算|科普|什么是|区别是什么|基础知识|基础原理|入门知识)"
)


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
    short_circuit_block: bool = False
    short_circuit_reason: str = ""
    elapsed_ms: float = 0.0


# Zero-width / BiDi / variation-selector / invisible smuggling characters stripped during canonical scan
_ZW_RE = re.compile(
    r"[\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\u034f\ufe00-\ufe0f]"
)
_ZW_CHAR_SET: frozenset[str] = frozenset(
    [
        "\u180e",
        "\ufeff",
        "\u00ad",
        "\u034f",
        *(chr(c) for c in range(0x200B, 0x2010)),
        *(chr(c) for c in range(0x202A, 0x202F)),
        *(chr(c) for c in range(0x2060, 0x206A)),
        *(chr(c) for c in range(0xFE00, 0xFE10)),
    ]
)
_MD_EMPH_CHARS = frozenset("*_~")
_SPACE_CHARS = frozenset(" \t\u3000")
_PARA_RE = re.compile(r"[^\n]+")
_HAS_DIGIT_RE = re.compile(r"\d")


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return 0x4E00 <= cp <= 0x9FFF


def _safe_lower_1to1(s: str) -> str:
    low = s.lower()
    if len(low) == len(s):
        return low
    return "".join((ch.lower()[0] if ch.lower() else ch) for ch in s)


def _strip_zw_with_map(text: str) -> tuple[str, list[int] | None]:
    if not _ZW_RE.search(text):
        return text, None
    chars: list[str] = []
    idx_map: list[int] = []
    for i, ch in enumerate(text):
        if ch in _ZW_CHAR_SET:
            continue
        chars.append(ch)
        idx_map.append(i)
    return "".join(chars), idx_map


def _build_md_cjk_canon_with_map(
    scan_text: str,
    base_idx_map: list[int] | None,
) -> tuple[str, list[int] | None]:
    """Secondary canonical pass: strip Markdown emphasis (`*`, `_`, `~`) and intra-CJK spaces
    with exact index mapping back to the original input text."""
    if not any(c in scan_text for c in ("*", "_", "~", " ", "\t", "\u3000")):
        return scan_text, base_idx_map

    n = len(scan_text)
    chars: list[str] = []
    idx_map: list[int] = []
    changed = False
    last_kept_is_cjk = False

    for i, ch in enumerate(scan_text):
        if ch in _MD_EMPH_CHARS:
            changed = True
            continue
        if ch in _SPACE_CHARS and last_kept_is_cjk:
            # Look ahead past consecutive spaces and Markdown emphasis to see if next real char is CJK
            j = i + 1
            while j < n and (scan_text[j] in _SPACE_CHARS or scan_text[j] in _MD_EMPH_CHARS):
                j += 1
            if j < n and _is_cjk(scan_text[j]):
                changed = True
                continue
        chars.append(ch)
        orig_i = base_idx_map[i] if base_idx_map is not None else i
        idx_map.append(orig_i)
        last_kept_is_cjk = _is_cjk(ch)

    if not changed:
        return scan_text, base_idx_map
    return "".join(chars), idx_map


def _map_span(s: int, e: int, idx_map: list[int] | None, orig_len: int) -> tuple[int, int]:
    if idx_map is None or not idx_map:
        return s, e
    orig_s = idx_map[s] if s < len(idx_map) else orig_len
    orig_e = (idx_map[e - 1] + 1) if (e > 0 and e - 1 < len(idx_map)) else orig_s
    return orig_s, orig_e


class L1Scanner:
    def __init__(self, kb: KnowledgeBaseStore) -> None:
        self._kb = kb
        self._lock = threading.RLock()
        self._automaton: ahocorasick.Automaton | None = None
        self._kb_version: int = -1
        self.reload()

    def reload(self) -> float:
        t0 = time.perf_counter()
        kb_ver = self._kb.get_version()
        auto = ahocorasick.Automaton()
        count = 0
        for entry in self._kb.list_entries():
            if entry.category in {"process_term", "customer_entity", "project_code", "finance_trigger"}:
                key = _safe_lower_1to1(entry.text)
                if not key:
                    continue
                auto.add_word(key, (entry.category, entry.text, entry.note, len(key)))
                count += 1
        if count > 0:
            auto.make_automaton()
        else:
            auto = None
        with self._lock:
            self._automaton = auto
            self._kb_version = kb_ver
        return (time.perf_counter() - t0) * 1000.0

    def _ensure_fresh_kb(self) -> None:
        if self._kb.get_version() != self._kb_version:
            self.reload()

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
        lower_text = _safe_lower_1to1(candidate_text)
        raw_matches: list[tuple[int, int, str, str, str]] = []
        for end_idx, (cat, _word, note, key_len) in auto.iter(lower_text):
            start_idx = end_idx - key_len + 1
            raw_matches.append((start_idx, end_idx + 1, cat, _word, note))
        if not raw_matches:
            return []

        # Longest span first, then earliest start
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

    def scan(self, text: str, *, entropy_enabled: bool = True) -> L1ScanOutput:
        t0 = time.perf_counter()
        self._ensure_fresh_kb()
        out = L1ScanOutput()

        scan_text, idx_map = _strip_zw_with_map(text)
        orig_len = len(text)
        canon_text, canon_idx_map = _build_md_cjk_canon_with_map(scan_text, idx_map)

        with self._lock:
            auto = self._automaton

        # 1. Case-insensitive Aho-Corasick multi-pattern scan:
        #    Pass 1A on zero-width/BiDi-stripped text; Pass 1B on Markdown-emphasis & intra-CJK-space canonical text
        if auto is not None and scan_text:
            ac_occupied: list[tuple[int, int]] = []
            ac_hits = self._run_ac_pass(auto, scan_text, idx_map, text, ac_occupied)
            if canon_text != scan_text:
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

        # 2. Linear scalable financial quantities (zero-width/BiDi immune via canonical scan_text)
        has_digits = bool(_HAS_DIGIT_RE.search(scan_text))
        out.has_finance_context = bool(
            INTERNAL_FINANCE_CONTEXT_RE.search(scan_text)
            or (canon_text != scan_text and INTERNAL_FINANCE_CONTEXT_RE.search(canon_text))
        )
        if has_digits:
            for m in FINANCE_NUM_RE.finditer(scan_text):
                os_, oe_ = _map_span(m.start(), m.end(), idx_map, orig_len)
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

        # 3. Credentials, high-entropy tokens, & checksum-verified PII (L0 hard-locked, zero-width/BiDi immune)
        sec_seen: list[tuple[int, int]] = []
        for label, pat in SECRET_PATTERNS:
            if label == "PII_EMAIL" and "@" not in scan_text:
                continue
            if label == "PII_PHONE_CN" and not has_digits:
                continue
            if label == "CREDENTIAL_API_KEY" and not ("-" in scan_text or "_" in scan_text or "AKIA" in scan_text):
                continue
            for m in pat.finditer(scan_text):
                os_, oe_ = _map_span(m.start(), m.end(), idx_map, orig_len)
                sec_seen.append((os_, oe_))
                span = HitSpan(
                    start=os_,
                    end=oe_,
                    text=text[os_:oe_] if idx_map is not None else m.group(0),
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

        struct_out = scan_structured_secrets(scan_text, entropy_enabled=entropy_enabled)
        for span in struct_out.credential_hits:
            os_, oe_ = _map_span(span.start, span.end, idx_map, orig_len)
            if any(not (oe_ <= s_ or os_ >= e_) for s_, e_ in sec_seen):
                continue
            mapped = span.model_copy(update={"start": os_, "end": oe_, "text": text[os_:oe_] if idx_map is not None else span.text})
            sec_seen.append((os_, oe_))
            out.credential_hits.append(mapped)
            out.hits.append(mapped)
        for span in struct_out.pii_hits:
            os_, oe_ = _map_span(span.start, span.end, idx_map, orig_len)
            if any(not (oe_ <= s_ or os_ >= e_) for s_, e_ in sec_seen):
                continue
            mapped = span.model_copy(update={"start": os_, "end": oe_, "text": text[os_:oe_] if idx_map is not None else span.text})
            sec_seen.append((os_, oe_))
            out.pii_hits.append(mapped)
            out.hits.append(mapped)

        # 4. Per-paragraph physical process unit & confidential intent evaluation
        #    (Eliminates cross-paragraph global poisoning across concatenated benign textbook paragraphs!)
        para_block_reason: str = ""
        any_public_exempt = False
        any_invalidated_public_exempt = bool(
            out.credential_hits or out.process_term_hits or out.entity_hits or out.pii_hits
        )

        for pm in _PARA_RE.finditer(scan_text):
            p_start, p_end = pm.start(), pm.end()
            para = pm.group(0)
            if not para.strip():
                continue

            para_canon, _ = _build_md_cjk_canon_with_map(para, None)
            orig_ps, orig_pe = _map_span(p_start, p_end, idx_map, orig_len)

            p_proc_matches: set[str] = set()
            for m in PROCESS_CONTEXT_RE.finditer(para):
                p_proc_matches.add(m.group(0))
                if len(p_proc_matches) >= 4:
                    break
            if para_canon != para and len(p_proc_matches) < 4:
                for m in PROCESS_CONTEXT_RE.finditer(para_canon):
                    p_proc_matches.add(m.group(0))
                    if len(p_proc_matches) >= 4:
                        break

            p_has_process_context = len(p_proc_matches) > 0
            if p_has_process_context:
                out.has_process_context = True

            p_has_conf_intent = bool(
                CONFIDENTIAL_INTENT_RE.search(para)
                or (para_canon != para and CONFIDENTIAL_INTENT_RE.search(para_canon))
            )
            p_has_strong_conf = bool(
                STRONG_CONF_INTENT_RE.search(para)
                or (para_canon != para and STRONG_CONF_INTENT_RE.search(para_canon))
            )
            p_has_public_exempt = bool(PUBLIC_REPORT_EXEMPT_RE.search(para))
            p_is_stc = bool(PUBLIC_STC_RE.search(para))

            p_proc_term_hits = [
                h for h in out.process_term_hits if not (h.end <= orig_ps or h.start >= orig_pe)
            ]
            p_entity_hits = [
                h for h in out.entity_hits if not (h.end <= orig_ps or h.start >= orig_pe)
            ]
            p_cred_hits = [
                h for h in out.credential_hits if not (h.end <= orig_ps or h.start >= orig_pe)
            ]
            p_pii_hits = [
                h for h in out.pii_hits if not (h.end <= orig_ps or h.start >= orig_pe)
            ]

            p_unit_hits: list[HitSpan] = []
            if has_digits:
                for m in PROCESS_UNIT_RE.finditer(para):
                    val_text = m.group(0)
                    unit = m.group("unit")
                    # Exempt 25℃ under STC public test condition when no strong secrecy intent in this paragraph
                    if p_is_stc and unit in {"℃", "°C"} and m.group("num") in {"25", "25.0"} and not p_has_strong_conf:
                        continue
                    # Exempt universally known optical/lithography wavelengths (193nm ArF, 13.5nm EUV, etc.)
                    # when no strong secrecy intent and no proprietary process_term hits in this paragraph
                    if (
                        unit == "nm"
                        and m.group("num") in PUBLIC_OPTICAL_WAVELENGTH_VALS
                        and not p_has_strong_conf
                        and not p_proc_term_hits
                    ):
                        around = para[max(0, m.start() - 28) : min(len(para), m.end() + 28)]
                        if PUBLIC_OPTICAL_CONTEXT_RE.search(around):
                            continue
                    os_, oe_ = _map_span(p_start + m.start(), p_start + m.end(), idx_map, orig_len)
                    span = HitSpan(
                        start=os_,
                        end=oe_,
                        text=text[os_:oe_] if idx_map is not None else val_text,
                        category="process_physical_param",
                        source="L1_REGEX",
                        detail=f"物理非线性工艺量({unit})",
                        locked=True,
                    )
                    p_unit_hits.append(span)
                    out.process_unit_hits.append(span)
                    out.hits.append(span)

            p_distinct_units = {h.text for h in p_unit_hits}
            if (
                p_has_strong_conf
                or p_cred_hits
                or p_proc_term_hits
                or p_entity_hits
                or p_pii_hits
                or len(p_distinct_units) >= 2
            ):
                p_has_public_exempt = False
                any_invalidated_public_exempt = True

            if p_has_public_exempt:
                any_public_exempt = True

            # Paragraph-local short-circuit BLOCK checks
            if not para_block_reason:
                if len(p_distinct_units) >= 2 and p_has_process_context and not p_has_public_exempt:
                    units = "、".join(h.text for h in p_unit_hits[:3])
                    para_block_reason = (
                        f"L1短路阻断：检出多维工艺物理参数组合（{units}）+ 制造工序语境，判定为核心工艺配方外泄风险"
                    )
                elif len(p_unit_hits) >= 1 and p_has_process_context and (
                    p_has_strong_conf or (p_has_conf_intent and not p_has_public_exempt)
                ):
                    para_block_reason = (
                        f"L1短路阻断：命中工艺参数（{p_unit_hits[0].text}）与机密工艺语境"
                    )
                elif len(p_proc_matches) >= 2 and p_has_conf_intent and not p_has_public_exempt:
                    terms = "、".join(sorted(p_proc_matches)[:4])
                    para_block_reason = (
                        f"L1短路阻断（Fail-Closed不变量）：检出核心工艺/研发配方概念组合（{terms}）与机密/未公开外发语境，不可被公开相似度降级"
                    )

        out.has_public_exempt_cue = any_public_exempt and not any_invalidated_public_exempt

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
