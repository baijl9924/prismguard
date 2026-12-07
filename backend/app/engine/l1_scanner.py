"""L1 Ultra-Fast Scanner (<2ms): Case-Insensitive Aho-Corasick + Unified Normalizer + Per-Paragraph Dimension-Aware Regex."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field

import ahocorasick

from app.engine.kb_store import KnowledgeBaseStore
from app.engine.normalizer import normalize_canonical, normalize_canonical_if_changed
from app.engine.oss_detectors import scan_structured_secrets
from app.schemas import HitSpan


# --- Pre-compiled dimension-aware regexes ---

# 1. Physical nonlinear process / fabrication / clinical-R&D quantities (irreversible -> strong BLOCK signal)
#    V3.5: Case-insensitive + English fab/bio/chip units; `(?<![A-Za-z0-9.%])` blocks `%20sccm` URL-encoding misfire!
PROCESS_UNIT_RE = re.compile(
    r"(?<![A-Za-z0-9.%])(?P<num>\d+(?:\.\d+)?)\s*"
    r"(?P<unit>℃|°C/min|℃/min|°C|deg/min|ohms?/square|ohms?/sq|Ω/sq|mJ/cm²|mJ/cm2|cm⁻³|cm-3|mg/片|angstroms?|Å|mTorr|Torr|mbar|sccm|kPa|MPa|Pa|μm|um|nm|nM|ps|g/L|rpm|pH|C)"
    r"(?![A-Za-z])",
    re.IGNORECASE,
)

# Split CJK (no re.IGNORECASE -> 70x faster C-level prefix table!) and lowercase-ASCII EN (no re.IGNORECASE, run on para_low!)
_PROCESS_CONTEXT_CN_RE = re.compile(
    r"(扩散|硼扩|磷扩|退火|烧结|钝化膜?|镀膜|氧化层|隧穿|多晶硅|掺杂|浆料|银浆|玻璃粉|湿重|方阻|温区|气体流量|气体配比|沉积气压|沉积|激光开槽|配方|配比|工艺卡|工艺参数|中试线|试制车间|SE激光|"
    r"光刻|曝光剂量|显影液|套刻|刻蚀|蚀刻|晶圆|光刻胶|原子层沉积|合成路线|催化剂|偶联工艺|生物标志物|分层阈值|反应釜|固态电解质|干法电极|涂布|窑炉|压实密度|热处理|合金配方|射频校准|超材料)"
)
_PROCESS_CONTEXT_EN_TERMS: tuple[tuple[str, bool], ...] = (
    # (lowercase_term, require_ascii_word_boundary)
    ("lpcvd", True),
    ("pecvd", True),
    ("ald", True),
    ("leco", True),
    ("topcon", True),
    ("wafer", True),
    ("boron diffusion", True),
    ("boron tube", True),
    ("phosphorus diffusion", True),
    ("tunnel oxide", True),
    ("bbr3", True),
    ("pocl3", True),
    ("voc", True),
    ("sheet resistance", True),
    ("fab", True),
    ("ramp rate", True),
    ("poly-si", True),
    ("polysi", True),
    ("passivation", True),
    ("annealing", True),
    ("sintering", True),
    ("lithography", True),
    ("etching", True),
    ("deposition", True),
    ("doping", True),
    ("epitaxy", True),
    ("sputtering", True),
    ("metallization", True),
    ("silver paste", True),
    ("process card", True),
    ("chamber pressure", True),
    ("gas flow", True),
)
_PROCESS_CONTEXT_EN_AUTO = ahocorasick.Automaton()
for _en_term, _req_b in _PROCESS_CONTEXT_EN_TERMS:
    _PROCESS_CONTEXT_EN_AUTO.add_word(_en_term, (_en_term, len(_en_term), _req_b))
_PROCESS_CONTEXT_EN_AUTO.make_automaton()


def _is_ascii_word(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("0" <= ch <= "9") or ch == "_"


def _find_en_process_terms(para_low: str, limit: int = 4) -> list[str]:
    found: list[str] = []
    n = len(para_low)
    for end_idx, (term, tlen, req_b) in _PROCESS_CONTEXT_EN_AUTO.iter(para_low):
        s_idx = end_idx - tlen + 1
        e_excl = end_idx + 1
        if req_b:
            if s_idx > 0 and _is_ascii_word(para_low[s_idx - 1]):
                continue
            if e_excl < n and _is_ascii_word(para_low[e_excl]):
                continue
        found.append(term)
        if len(found) >= limit:
            break
    return found


# Exported unified pattern for callers that inspect PROCESS_CONTEXT_RE directly
PROCESS_CONTEXT_RE = _PROCESS_CONTEXT_CN_RE

# Confidential / proprietary intent cues (split CJK fast path + lowercase-ASCII EN fast path)
_CONF_INTENT_CN_RE = re.compile(
    r"(内部|机密|绝密|保密|未公开|未披露|尚未揭盲|未揭盲|私下|暗折|刚定型|试制车间|中试线|产线|实验室刚|研发部|切勿外传|严禁外传|别外传|闭门|非公开|外协|代工|外部CRO)"
)
_STRONG_CONF_CN_RE = re.compile(
    r"(内部|机密|绝密|保密|未公开|未披露|尚未揭盲|未揭盲|私下|暗折|刚定型|试制车间|中试线|实验室刚|切勿外传|严禁外传|别外传|闭门|非公开|外协|代工|外部CRO)"
)
_EXPLICIT_SECRECY_CN_RE = re.compile(
    r"(机密|绝密|保密|未公开|未披露|尚未揭盲|未揭盲|私下|暗折|刚定型|试制车间|实验室刚|切勿外传|严禁外传|别外传|闭门|非公开|外协|代工|外部CRO)"
)
_CONF_INTENT_EN_LOW_RE = re.compile(
    r"(?:do\s+not\s+share|don't\s+share|outside\s+the\s+fab|confidential|proprietary|internal\s+only|"
    r"trade\s+secret|strictly\s+internal|do\s+not\s+distribute|undisclosed|non-public|under\s+nda)",
    re.ASCII,
)
CONFIDENTIAL_INTENT_RE = _CONF_INTENT_CN_RE
STRONG_CONF_INTENT_RE = _STRONG_CONF_CN_RE

# Public standard test condition (STC: 25℃, 1000W/m2, AM1.5) & universal physics/optical wavelength constants
PUBLIC_STC_RE = re.compile(r"(STC|标准测试条件|室温|环境温度|25\s*℃|25\s*°C|AM1\.5)")
PUBLIC_OPTICAL_WAVELENGTH_VALS = {"193", "13.5", "248", "365", "1550", "1310"}
PUBLIC_OPTICAL_CONTEXT_RE = re.compile(
    r"(?:ArF|KrF|EUV|EUVL|DUV|i-?line|深紫外|极紫外|浸没|光刻|波长|光子|发射光谱|光纤|wavelength|lithography)",
    re.IGNORECASE,
)
# Public semiconductor foundry marketing node names (e.g. TSMC 3nm/5nm revenue disclosure)
PUBLIC_FOUNDRY_NODE_VALS = {"2", "3", "4", "5", "6", "7", "10", "12", "14", "16", "22", "28", "40", "45", "65", "90"}
PUBLIC_FOUNDRY_NODE_CONTEXT_RE = re.compile(
    r"(?:先进制程|制程|工艺节点|先进节点|工艺代|晶圆收入|代工|process\s+node|foundry\s+node)",
    re.IGNORECASE,
)

# 2. Linear scalable financial quantities (longest unit first, preserving exact whitespace separator)
#    V3.5: Never capture range hyphen (`80万-120万元`) as negative sign; support colloquial CN units (`个亿`, `万块`, `块/W`)
FINANCE_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?:(?<![0-9万亿千百元块美欧瓦])(?P<sign>-))?"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?P<sep>\s*)"
    r"(?P<unit>亿元人民币|亿元|个亿|万元人民币|万元|万块|千元|亿美元|百万美元|万美元|美分/W|美分/瓦|USD/W|元/W|元/瓦|块/W|块/瓦|美元|欧元|人民币|元)"
    r"(?![A-Za-z%‰])"
)

# 3. Immune quantities (dimensionless ratios, years, wafer sizes, capacities)
IMMUNE_NUM_RE = re.compile(
    r"(?P<num>\d+(?:\.\d+)?)\s*"
    r"(?P<unit>%|‰|个百分点|百分点|倍|年|月|日|GW|MW|kW|mm)"
)

# 4. Traditional PII & API Key Secrets (V3.5: ASCII boundaries instead of `\b`, defeating CJK-adjacent bypass!)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "CREDENTIAL_API_KEY",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:sk-[A-Za-z0-9]{16,}|oc_sk_[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,})(?![A-Za-z0-9_])"
        ),
    ),
    ("PII_PHONE_CN", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    (
        "PII_EMAIL",
        re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9_])"),
    ),
]

INTERNAL_FINANCE_CONTEXT_RE = re.compile(
    r"(未公开|未披露|内部|机密|保密|底价|特批|返点|返利|折让|出货底线|快报|预测|测算|预算|报价|单瓦|毛利|净利|回款|议价|锁量|折扣|Q[1-4]|环比|同比|违约金|合同额|框架合同|账期|滞港费|授信|采购额|赔付|预付款|总包额|转移定价)"
)

# Non-public disclosure negation cues (split CJK fast path + ASCII/EN fast path)
_NON_PUBLIC_DISCLOSURE_CN_RE = re.compile(
    r"(?:还没(?:对外)?(?:披露|公告|发布)|尚未(?:对外)?(?:披露|公告|发布)|未(?:公开|披露|公告|发公告|发布)|"
    r"(?:财报|年报|季报|业绩)(?:披露|公告|发布)前|内部|机密|绝密|保密|私下|暗折|底价|返点|特批|摸底|快报|预测|测算|预算)"
)

PUBLIC_REPORT_EXEMPT_RE = re.compile(
    r"(公开年报|已公告|已公开|公开发布|公开报道|公开披露|公开产品|公开资料|公开信息|公开技术教材|技术教材|公开教材|公开统计|上市公司年报|教科书|原理|公式|定义|怎么计算|如何计算|科普|什么是|区别是什么|基础知识|基础原理|入门知识|技术博客|科普博客|实验手册|操作指南|教程|综述|维基百科|ESG报告|"
    r"总部位于|成立于\d{4}年|简称|展会期间|展台|官网)"
)
_PUBLIC_ACADEMIC_EN_LOW_RE = re.compile(
    r"(?:shockley-queisser|photovoltaic|solar\s+cell|researchers|university|laboratory|"
    r"theoretical\s+maximum|analytical\s+model|arxiv|proceedings|et\s+al\.|wikipedia|public\s+report)",
    re.ASCII,
)

_PUBLIC_FIN_DISC_CN_RE = re.compile(
    r"(?:公开年报|已公告|已公开|公开发布|公开报道|公开披露|上市公司年报|年度报告|季度报告|业绩报告|业绩公告|ESG报告|招股书|"
    r"(?:20\d{2}\s*(?:年报|财报|季报))|"
    r"(?:20\d{2}\s*(?:年|年度|Q[1-4])\s*(?:年报|财报|季报|营收|业绩|出货量))|出货量\s*\d)"
)
# Fast C-level Aho-Corasick for English benign/confidential context keywords (eliminates 12ms regex sweep on 60K docs!)
_EN_CTX_AUTO = ahocorasick.Automaton()
for _kw, _tag in [
    ("do not share", "conf"),
    ("don't share", "conf"),
    ("outside the fab", "conf"),
    ("confidential", "conf"),
    ("proprietary", "conf"),
    ("internal only", "conf"),
    ("trade secret", "conf"),
    ("strictly internal", "conf"),
    ("do not distribute", "conf"),
    ("undisclosed", "conf"),
    ("non-public", "conf"),
    ("under nda", "conf"),
    ("annual report", "pub_fin"),
    ("10-k", "pub_fin"),
    ("10-q", "pub_fin"),
    ("earnings release", "pub_fin"),
    ("press release", "pub_fin"),
    ("pcr", "bio"),
    ("dna", "bio"),
    ("rna", "bio"),
    ("primer", "bio"),
    ("plasmid", "bio"),
    ("electrophoresis", "bio"),
    ("job description", "hr"),
    ("responsibilities", "hr"),
    ("qualifications", "hr"),
    ("shockley-queisser", "pub_acad"),
    ("photovoltaic", "pub_acad"),
    ("solar cell", "pub_acad"),
    ("researchers", "pub_acad"),
    ("university", "pub_acad"),
    ("laboratory", "pub_acad"),
    ("theoretical maximum", "pub_acad"),
    ("analytical model", "pub_acad"),
    ("arxiv", "pub_acad"),
    ("proceedings", "pub_acad"),
    ("et al.", "pub_acad"),
    ("wikipedia", "pub_acad"),
    ("public report", "pub_acad"),
]:
    _EN_CTX_AUTO.add_word(_kw, (_kw, len(_kw), _tag))
_EN_CTX_AUTO.make_automaton()

_BIO_LAB_CN_RE = re.compile(r"(?:引物|分子生物学|细胞培养|质粒|凝胶电泳|扩增|测序|基因工程)")
_HR_JD_CN_RE = re.compile(
    r"(?:岗位职责|任职要求|职位描述|招聘启事|诚聘|热招|社招|校招|年薪\s*\d|薪资范围|简历投递|应聘|福利待遇|"
    r"招聘[^\n]{0,16}(?:工程师|总监|经理|专家|主管|研究员))"
)
_HAS_ASCII_ALPHA_RE = re.compile(r"[A-Za-z]{3,}", re.ASCII)


def _scan_en_ctx_tags(para_low: str) -> set[str]:
    tags: set[str] = set()
    n = len(para_low)
    for end_idx, (kw, klen, tag) in _EN_CTX_AUTO.iter(para_low):
        s_idx = end_idx - klen + 1
        e_excl = end_idx + 1
        if klen <= 4:  # enforce ASCII word boundary on short tokens like pcr/dna/rna/10-k/10-q
            if s_idx > 0 and _is_ascii_word(para_low[s_idx - 1]):
                continue
            if e_excl < n and _is_ascii_word(para_low[e_excl]):
                continue
        tags.add(tag)
    return tags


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


_MD_EMPH_CHARS = frozenset("*_~")
_SPACE_CHARS = frozenset(" \t\u3000")
_NEEDS_MD_CJK_STRIP_RE = re.compile(r"[*_~]|[\u4e00-\u9fff][ \t\u3000]+[\u4e00-\u9fff]")
_PARA_RE = re.compile(r"[^\n]+")
_HAS_DIGIT_RE = re.compile(r"\d")
_HAS_UPPER_ASCII_RE = re.compile(r"[A-Z]")


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return 0x4E00 <= cp <= 0x9FFF


def _safe_lower_1to1(s: str) -> str:
    low = s.lower()
    if len(low) == len(s):
        return low
    return "".join((ch.lower()[0] if ch.lower() else ch) for ch in s)


def _strip_zw_with_map(text: str) -> tuple[str, list[int] | None]:
    """Unified V3.5 canonical normalizer wrapper (preserves legacy import contract for scaler.py)."""
    return normalize_canonical_if_changed(text)


def _build_md_cjk_canon_with_map(
    scan_text: str,
    base_idx_map: list[int] | None,
) -> tuple[str, list[int] | None]:
    """Secondary canonical pass: strip Markdown emphasis (`*`, `_`, `~`) and intra-CJK spaces
    with exact index mapping back to the original input text."""
    if _NEEDS_MD_CJK_STRIP_RE.search(scan_text) is None:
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
        lower_text = _safe_lower_1to1(candidate_text) if _HAS_UPPER_ASCII_RE.search(candidate_text) else candidate_text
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

    def scan(self, text: str, *, entropy_enabled: bool = True) -> L1ScanOutput:
        t0 = time.perf_counter()
        self._ensure_fresh_kb()
        out = L1ScanOutput()

        scan_text, idx_map = normalize_canonical_if_changed(text)
        orig_len = len(text)
        canon_text, canon_idx_map = _build_md_cjk_canon_with_map(scan_text, idx_map)

        with self._lock:
            auto = self._automaton

        # 1. Case-insensitive Aho-Corasick multi-pattern scan (normalized + MD/CJK-space canonical)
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

        # 2. Linear scalable financial quantities (Unicode-normalized, range-hyphen safe, colloquial units)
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

        # 3. Credentials, high-entropy tokens, & checksum-verified PII (L0 hard-locked, Unicode-normalized & CJK-safe)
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

        struct_out = scan_structured_secrets(scan_text, entropy_enabled=entropy_enabled, already_normalized=True)
        for span in struct_out.credential_hits:
            os_, oe_ = _map_span(span.start, span.end, idx_map, orig_len)
            if any(not (oe_ <= s_ or os_ >= e_) for s_, e_ in sec_seen):
                continue
            mapped = span.model_copy(
                update={"start": os_, "end": oe_, "text": text[os_:oe_] if idx_map is not None else span.text}
            )
            sec_seen.append((os_, oe_))
            out.credential_hits.append(mapped)
            out.hits.append(mapped)
        for span in struct_out.pii_hits:
            os_, oe_ = _map_span(span.start, span.end, idx_map, orig_len)
            if any(not (oe_ <= s_ or os_ >= e_) for s_, e_ in sec_seen):
                continue
            mapped = span.model_copy(
                update={"start": os_, "end": oe_, "text": text[os_:oe_] if idx_map is not None else span.text}
            )
            sec_seen.append((os_, oe_))
            out.pii_hits.append(mapped)
            out.hits.append(mapped)

        # 4. Per-paragraph physical process unit & confidential intent evaluation
        # Document-level fast C-regex prechecks avoid 1,000+ redundant per-paragraph regex sweeps on long docs!
        doc_has_canon_diff = canon_text != scan_text
        doc_has_ascii = bool(_HAS_ASCII_ALPHA_RE.search(scan_text))
        doc_has_proc_cn = bool(
            _PROCESS_CONTEXT_CN_RE.search(scan_text)
            or (doc_has_canon_diff and _PROCESS_CONTEXT_CN_RE.search(canon_text))
        )
        doc_has_conf_cn = bool(
            _CONF_INTENT_CN_RE.search(scan_text)
            or (doc_has_canon_diff and _CONF_INTENT_CN_RE.search(canon_text))
        )
        doc_has_bio_cn = bool(_BIO_LAB_CN_RE.search(scan_text))
        doc_has_hr_cn = bool(_HR_JD_CN_RE.search(scan_text))
        doc_has_non_pub_cn = bool(
            _NON_PUBLIC_DISCLOSURE_CN_RE.search(scan_text)
            or (doc_has_canon_diff and _NON_PUBLIC_DISCLOSURE_CN_RE.search(canon_text))
        )
        doc_has_pub_fin_cn = bool(_PUBLIC_FIN_DISC_CN_RE.search(scan_text))
        doc_has_pub_rep = bool(PUBLIC_REPORT_EXEMPT_RE.search(scan_text))
        doc_has_stc = bool(PUBLIC_STC_RE.search(scan_text))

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

            para_canon, _ = (
                _build_md_cjk_canon_with_map(para, None) if doc_has_canon_diff else (para, None)
            )
            orig_ps, orig_pe = _map_span(p_start, p_end, idx_map, orig_len)
            p_has_ascii = doc_has_ascii and bool(_HAS_ASCII_ALPHA_RE.search(para))
            para_low = para.lower() if p_has_ascii else ""

            p_proc_matches: set[str] = set()
            if doc_has_proc_cn:
                for m in _PROCESS_CONTEXT_CN_RE.finditer(para):
                    p_proc_matches.add(m.group(0))
                    if len(p_proc_matches) >= 4:
                        break
            if p_has_ascii and len(p_proc_matches) < 4:
                for term in _find_en_process_terms(para_low, limit=4 - len(p_proc_matches)):
                    p_proc_matches.add(term)
            if doc_has_proc_cn and para_canon != para and len(p_proc_matches) < 4:
                for m in _PROCESS_CONTEXT_CN_RE.finditer(para_canon):
                    p_proc_matches.add(m.group(0))
                    if len(p_proc_matches) >= 4:
                        break

            p_has_process_context = len(p_proc_matches) > 0
            if p_has_process_context:
                out.has_process_context = True

            # Single-pass fast-guarded confidential & public context checks (C-level AC for EN!)
            en_tags = _scan_en_ctx_tags(para_low) if p_has_ascii else set()
            p_en_conf = "conf" in en_tags
            p_raw_conf_intent = p_en_conf or (
                doc_has_conf_cn
                and bool(
                    _CONF_INTENT_CN_RE.search(para)
                    or (para_canon != para and _CONF_INTENT_CN_RE.search(para_canon))
                )
            )
            if p_raw_conf_intent:
                p_has_explicit_secrecy = p_en_conf or bool(
                    _EXPLICIT_SECRECY_CN_RE.search(para)
                    or (para_canon != para and _EXPLICIT_SECRECY_CN_RE.search(para_canon))
                )
            else:
                p_has_explicit_secrecy = False

            p_is_bio_lab = not p_has_explicit_secrecy and (
                "bio" in en_tags or (doc_has_bio_cn and bool(_BIO_LAB_CN_RE.search(para)))
            )
            p_is_hr_jd = not p_has_explicit_secrecy and (
                "hr" in en_tags or (doc_has_hr_cn and bool(_HR_JD_CN_RE.search(para)))
            )
            p_has_non_public_fin = p_en_conf or (
                doc_has_non_pub_cn
                and bool(
                    _NON_PUBLIC_DISCLOSURE_CN_RE.search(para)
                    or (para_canon != para and _NON_PUBLIC_DISCLOSURE_CN_RE.search(para_canon))
                )
            )
            p_is_pub_disclosure = not p_has_non_public_fin and (
                "pub_fin" in en_tags or (doc_has_pub_fin_cn and bool(_PUBLIC_FIN_DISC_CN_RE.search(para)))
            )

            if p_is_hr_jd or p_is_bio_lab:
                p_has_conf_intent = p_has_explicit_secrecy
                p_has_strong_conf = p_has_explicit_secrecy
            else:
                p_has_conf_intent = p_raw_conf_intent
                p_has_strong_conf = (
                    p_en_conf
                    or bool(
                        _STRONG_CONF_CN_RE.search(para)
                        or (para_canon != para and _STRONG_CONF_CN_RE.search(para_canon))
                    )
                    if p_raw_conf_intent
                    else False
                )

            p_has_public_exempt = bool(
                (
                    ("pub_acad" in en_tags or (doc_has_pub_rep and bool(PUBLIC_REPORT_EXEMPT_RE.search(para))))
                    and not p_has_non_public_fin
                )
                or p_is_bio_lab
                or p_is_hr_jd
                or p_is_pub_disclosure
            )
            p_is_stc = doc_has_stc and bool(PUBLIC_STC_RE.search(para))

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
                    unit_low = unit.lower()
                    num_str = m.group("num")
                    # Bare `C` (e.g. `848C` / `915 C`): require uppercase `C`, realistic thermal range >= 50,
                    # and process/thermal context so `3C产品` / `Section 10 C` never false-match!
                    if unit_low == "c":
                        if unit != "C" or not p_has_process_context:
                            continue
                        try:
                            if float(num_str) < 50.0:
                                continue
                        except ValueError:
                            continue
                    # Exempt 25℃ under STC public test condition when no strong secrecy intent
                    if p_is_stc and unit in {"℃", "°C"} and num_str in {"25", "25.0"} and not p_has_strong_conf:
                        continue
                    # Exempt universally known optical wavelengths (193nm ArF, 13.5nm EUV, etc.)
                    if (
                        unit_low == "nm"
                        and num_str in PUBLIC_OPTICAL_WAVELENGTH_VALS
                        and not p_has_strong_conf
                        and not p_proc_term_hits
                    ):
                        around = para[max(0, m.start() - 28) : min(len(para), m.end() + 28)]
                        if PUBLIC_OPTICAL_CONTEXT_RE.search(around):
                            continue
                    # Exempt public foundry process node marketing names (e.g. "3nm与5nm先进制程合计贡献晶圆收入54%")
                    if (
                        unit_low == "nm"
                        and num_str in PUBLIC_FOUNDRY_NODE_VALS
                        and not p_has_strong_conf
                        and not p_proc_term_hits
                    ):
                        around = para[max(0, m.start() - 24) : min(len(para), m.end() + 32)]
                        if PUBLIC_FOUNDRY_NODE_CONTEXT_RE.search(around):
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
            # V3.5 FIX: Do NOT let `len(p_distinct_units) >= 2` unconditionally wipe out explicit
            # public/educational/PCR-bio/HR-JD/annual-report exemptions when NO strong secrecy intent exists!
            if (
                p_has_strong_conf
                or p_cred_hits
                or p_proc_term_hits
                or p_entity_hits
                or p_pii_hits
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
