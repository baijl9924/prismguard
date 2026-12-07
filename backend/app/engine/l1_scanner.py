"""L1 Ultra-Fast Scanner (<2ms): Aho-Corasick + Dimension-Aware Regex Extractor."""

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

CONFIDENTIAL_INTENT_RE = re.compile(
    r"(内部|机密|绝密|保密|未公开|未披露|尚未揭盲|未揭盲|私下|暗折|刚定型|试制车间|中试线|产线|实验室刚|研发部|切勿外传|严禁外传|别外传|闭门|非公开|外协|代工|外部CRO|翻译成英文|培训讲义|操作清单)"
)

# Public standard test condition (STC: 25℃, 1000W/m2, AM1.5) & universal physics/optical wavelength constants
PUBLIC_STC_RE = re.compile(r"(STC|标准测试条件|室温|环境温度|25\s*℃|25\s*°C|AM1\.5)")
PUBLIC_OPTICAL_WAVELENGTH_VALS = {"193", "13.5", "248", "365", "1550", "1310"}
PUBLIC_OPTICAL_CONTEXT_RE = re.compile(
    r"(?:ArF|KrF|EUV|EUVL|DUV|i-?line|深紫外|极紫外|浸没|波长|光子|发射光谱|光纤|wavelength|lithography)",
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
    r"(公开年报|已公告|上市公司年报|教科书|原理|公式|定义|怎么计算|如何计算|科普|什么是|区别是什么)"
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


# Zero-width / soft-hyphen smuggling characters stripped during canonical scan (mapped back to exact spans)
_ZW_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")


def _strip_zw_with_map(text: str) -> tuple[str, list[int] | None]:
    if not _ZW_RE.search(text):
        return text, None
    chars: list[str] = []
    idx_map: list[int] = []
    for i, ch in enumerate(text):
        if ch in "\u200b\u200c\u200d\u2060\ufeff\u00ad":
            continue
        chars.append(ch)
        idx_map.append(i)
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
        self.reload()

    def reload(self) -> float:
        t0 = time.perf_counter()
        auto = ahocorasick.Automaton()
        count = 0
        for entry in self._kb.list_entries():
            if entry.category in {"process_term", "customer_entity", "project_code", "finance_trigger"}:
                auto.add_word(entry.text, (entry.category, entry.text, entry.note))
                count += 1
        if count > 0:
            auto.make_automaton()
        else:
            auto = None
        with self._lock:
            self._automaton = auto
        return (time.perf_counter() - t0) * 1000.0

    def scan(self, text: str, *, entropy_enabled: bool = True) -> L1ScanOutput:
        t0 = time.perf_counter()
        out = L1ScanOutput()

        scan_text, idx_map = _strip_zw_with_map(text)
        orig_len = len(text)

        with self._lock:
            auto = self._automaton

        # 1. Aho-Corasick multi-pattern scan (longest non-overlapping spans, immune to zero-width smuggling)
        if auto is not None and scan_text:
            raw_matches: list[tuple[int, int, str, str, str]] = []
            for end_idx, (cat, word, note) in auto.iter(scan_text):
                start_idx = end_idx - len(word) + 1
                raw_matches.append((start_idx, end_idx + 1, cat, word, note))
            # Longest span first, then earliest start
            raw_matches.sort(key=lambda m: (-(m[1] - m[0]), m[0]))
            occupied: list[tuple[int, int]] = []
            selected: list[tuple[int, int, str, str, str]] = []
            for s, e, cat, word, note in raw_matches:
                if any(not (e <= os_ or s >= oe_) for os_, oe_ in occupied):
                    continue
                occupied.append((s, e))
                selected.append((s, e, cat, word, note))
            selected.sort(key=lambda m: m[0])

            for s, e, cat, word, note in selected:
                os_, oe_ = _map_span(s, e, idx_map, orig_len)
                span = HitSpan(
                    start=os_,
                    end=oe_,
                    text=text[os_:oe_] if idx_map is not None else word,
                    category=cat,
                    source="L1_AC",
                    detail=note,
                    locked=True,
                )
                out.hits.append(span)
                if cat == "process_term":
                    out.process_term_hits.append(span)
                elif cat in {"customer_entity", "project_code"}:
                    out.entity_hits.append(span)
                elif cat == "finance_trigger":
                    out.finance_trigger_hits.append(span)

        # 2. Context cues & proprietary process concept density (early-exit once >=4 distinct concepts matched!)
        proc_matches: set[str] = set()
        for m in PROCESS_CONTEXT_RE.finditer(scan_text):
            proc_matches.add(m.group(0))
            if len(proc_matches) >= 4:
                break
        out.has_process_context = len(proc_matches) > 0
        has_conf_intent = bool(CONFIDENTIAL_INTENT_RE.search(scan_text))
        out.has_finance_context = bool(INTERNAL_FINANCE_CONTEXT_RE.search(scan_text))
        out.has_public_exempt_cue = bool(PUBLIC_REPORT_EXEMPT_RE.search(scan_text))
        is_stc = bool(PUBLIC_STC_RE.search(scan_text))

        # 3. Physical nonlinear process quantities (exempt universal textbook constants like 25℃ STC or
        # 193nm ArF / 13.5nm EUV standard wavelengths ONLY when zero confidential/internal intent is present!)
        for m in PROCESS_UNIT_RE.finditer(scan_text):
            val_text = m.group(0)
            unit = m.group("unit")
            # Ignore 25℃ under STC public test condition
            if is_stc and unit in {"℃", "°C"} and m.group("num") in {"25", "25.0"} and not has_conf_intent:
                continue
            # Ignore universally known textbook optical/lithography source wavelengths (193nm ArF, 13.5nm EUV, etc.)
            # ONLY when there is zero confidential/internal intent and zero proprietary process_term hits
            if unit == "nm" and m.group("num") in PUBLIC_OPTICAL_WAVELENGTH_VALS and not has_conf_intent and not out.process_term_hits:
                around = scan_text[max(0, m.start() - 28) : min(len(scan_text), m.end() + 28)]
                if PUBLIC_OPTICAL_CONTEXT_RE.search(around):
                    continue
            os_, oe_ = _map_span(m.start(), m.end(), idx_map, orig_len)
            span = HitSpan(
                start=os_,
                end=oe_,
                text=text[os_:oe_] if idx_map is not None else val_text,
                category="process_physical_param",
                source="L1_REGEX",
                detail=f"物理非线性工艺量({unit})",
                locked=True,
            )
            out.process_unit_hits.append(span)
            out.hits.append(span)

        # 4. Linear scalable financial quantities (zero-width immune via canonical scan_text)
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

        # 5. Credentials, high-entropy tokens, & checksum-verified PII (L0 hard-locked, zero-width immune)
        sec_seen: list[tuple[int, int]] = []
        for label, pat in SECRET_PATTERNS:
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

        # 6. L1 Short-circuit BLOCK evaluation (irreversible secrets: <3ms ingress stop)
        # Fail-Closed public exemption: a casual "什么是/原理" phrase NEVER exempts a prompt that also
        # carries confidential intent, KB process/customer hits, credentials, PII, or multi-param recipes!
        distinct_proc_units = {h.text for h in out.process_unit_hits}
        if (
            has_conf_intent
            or out.credential_hits
            or out.process_term_hits
            or out.entity_hits
            or out.pii_hits
            or len(distinct_proc_units) >= 2
        ):
            out.has_public_exempt_cue = False

        if out.credential_hits:
            out.short_circuit_block = True
            out.short_circuit_reason = "L1短路阻断：检出高危密钥/访问凭据，禁止出域"
        elif out.process_term_hits and (out.process_unit_hits or out.has_process_context):
            out.short_circuit_block = True
            out.short_circuit_reason = (
                f"L1短路阻断：命中核心工艺配方资产（{out.process_term_hits[0].text}），"
                "属物理非线性不可逆商密，禁止外发"
            )
        elif len(distinct_proc_units) >= 2 and out.has_process_context and not out.has_public_exempt_cue:
            units = "、".join(h.text for h in out.process_unit_hits[:3])
            out.short_circuit_block = True
            out.short_circuit_reason = (
                f"L1短路阻断：检出多维工艺物理参数组合（{units}）+ 制造工序语境，判定为核心工艺配方外泄风险"
            )
        elif len(out.process_unit_hits) >= 1 and out.has_process_context and has_conf_intent:
            out.short_circuit_block = True
            out.short_circuit_reason = (
                f"L1短路阻断：命中工艺参数（{out.process_unit_hits[0].text}）与机密工艺语境"
            )
        elif len(proc_matches) >= 2 and has_conf_intent and not out.has_public_exempt_cue:
            # Non-overridable Fail-Closed invariant: explicit confidential/never-leak intent + >=2 core R&D/process concepts
            terms = "、".join(sorted(proc_matches)[:4])
            out.short_circuit_block = True
            out.short_circuit_reason = (
                f"L1短路阻断（Fail-Closed不变量）：检出核心工艺/研发配方概念组合（{terms}）与机密/未公开外发语境，不可被公开相似度降级"
            )

        out.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return out
