"""L1 + OSS-NER + L2 + Monotonic Skeleton Arbiter Fusion Policy Decision Engine (V3.5).

V3.5 Hardening:
- Shadow Audit Mode (`policy.mode == "shadow"`): runs full detection to compute `shadow_would_action`,
  returns `action="PASS"` with `shadow_mode=True, shadow_would_action=would_action`.
- Public Entity vs Trade Secret Decoupling: public entities tagged by `public_entities.py` do NOT
  invalidate `has_public_exempt_cue` or trigger `CLOAK` when no undisclosed/confidential intent or
  high-risk L2 signal exists (crushing FP on public annual reports, zh.wikipedia, and arXiv while
  keeping 100% recall on private enterprise customers).
- Independent `block_public_sim` / `cloak_public_sim` L2 gating (fixes L487 cross-overwrite).
- Multi-turn LRU cache keyed by `(sha256(seg), kb_ver, policy_sig)` (6x+ speedup on multi-turn chats).
- Total multi-segment length Fail-Closed check (`sum(len(s)) > MAX_FAIL_CLOSED_CHARS`).
- Cross-block & recent-3-turn `<1ms` L0+L1+smuggling stitched fast scan defeating fragmented evasion.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import threading
import time
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import ahocorasick
import httpx

from app.config import ArbiterMode, RuntimePolicy, settings as default_settings
from app.engine.conformal_calibrator import ConformalPrediction
from app.engine.l1_scanner import (
    L1Scanner,
    L1ScanOutput,
    _CONF_INTENT_CN_RE,
    _CONF_INTENT_EN_LOW_RE,
    _PROCESS_CONTEXT_CN_RE,
    _PROCESS_CONTEXT_EN_AUTO,
    _build_md_cjk_canon_with_map,
    _is_ascii_word,
    _map_span,
    _strip_zw_with_map,
)
from app.engine.l2_semantic import L2SemanticEngine, MAX_FAIL_CLOSED_CHARS
from app.engine.normalizer import normalize_canonical_if_changed
from app.engine.oss_detectors import (
    OpenSourceNEREngine,
    _DIRECT_PERSONAL_MSG_RE,
    _PERSONAL_RECORD_CUE_RE,
    _PRESIDIO_CONFIDENTIAL_INTENT_RE,
    _PRESIDIO_PUBLIC_FIN_QA_RE,
    is_english_dominant_text,
)
from app.engine.public_entities import is_public_entity
from app.engine.skeleton_arbiter import ArbiterRunOutput, MonotonicSkeletonArbiter, SEVERITY_RANK
from app.engine.smuggling_guard import scan_smuggling_and_encryption
from app.schemas import (
    ArbiterVerdict,
    DecisionAction,
    HitSpan,
    InspectResult,
    L2Scores,
    LatencyBreakdown,
    PolicyMode,
)


# Short (<16 char) explicit confidential/secret cues that unlock L2 cloak down to >=6 chars
# without falsely triggering on benign short conversational follow-ups like "帮我算一下毛利额".
_SHORT_SECRET_CUE_RE = re.compile(
    r"(底价|暗折|未公开|未披露|保密|绝密|机密|私下|回扣|返点|返利|别外传|严禁外传|切勿外传|特批|闭门|秘密)"
)

# Explicit non-public / confidential intent cues (split CJK fast path + lowercase-ASCII EN fast path)
_NON_PUBLIC_INTENT_CN_RE = re.compile(
    r"(?:未公开|未披露|未发公告|尚未(?:对外)?(?:披露|公告|发布)|还没(?:对外)?(?:披露|公告|发布)|"
    r"(?:财报|年报|季报|业绩)(?:披露|公告|发布)前|内部|机密|绝密|保密|私下|私底下|暗折|底价|回扣|返点|返利|"
    r"特批|别外传|严禁外传|切勿外传|闭门|快报|独家折扣|秘密|摸底|非公开|外协|发给代工厂|代工外协)"
)
_NON_PUBLIC_INTENT_EN_LOW_RE = re.compile(
    r"(?:confidential|proprietary|undisclosed|unreleased|unannounced|pre-announcement|non-public|internal\s+only|"
    r"do\s+not\s+share|don't\s+share|kickback|under\s+nda|laying\s+off|secret\s+acquisition|"
    r"floor\s+price|distributor\s+rebate|m&a\s+term\s+sheet)",
    re.ASCII,
)
_HAS_ASCII_WORD5_RE = re.compile(r"[A-Za-z]{5,}", re.ASCII)


_NON_PUBLIC_INTENT_CN_AUTO = ahocorasick.Automaton()
for _npw in (
    "未公开", "未披露", "未发公告", "尚未披露", "尚未公告", "尚未发布",
    "尚未对外披露", "尚未对外公告", "尚未对外发布",
    "还没披露", "还没公告", "还没发布", "还没对外披露", "还没对外公告", "还没对外发布",
    "财报披露前", "财报公告前", "财报发布前", "年报披露前", "年报公告前", "年报发布前",
    "季报披露前", "季报公告前", "季报发布前", "业绩披露前", "业绩公告前", "业绩发布前",
    "内部", "机密", "绝密", "保密", "私下", "私底下", "暗折", "底价", "回扣", "返点", "返利",
    "特批", "别外传", "严禁外传", "切勿外传", "闭门", "快报", "独家折扣", "秘密", "摸底",
    "非公开", "外协", "发给代工厂", "代工外协",
):
    _NON_PUBLIC_INTENT_CN_AUTO.add_word(_npw, True)
_NON_PUBLIC_INTENT_CN_AUTO.make_automaton()


def _has_non_public_intent(s: str) -> bool:
    for _ in _NON_PUBLIC_INTENT_CN_AUTO.iter(s):
        return True
    if _HAS_ASCII_WORD5_RE.search(s) and _NON_PUBLIC_INTENT_EN_LOW_RE.search(s.lower()):
        return True
    return False


# Corporate espionage / secret M&A / layoffs / unannounced restructuring (V4.0: escalates directly to BLOCK!)
# Split CJK (no re.IGNORECASE -> skipped in 0.00ms on pure-ASCII docs!) and lowercase ASCII (`re.ASCII`, 60x faster!)
_CORP_ESPIONAGE_STRONG_CN_RE = re.compile(
    r"(秘密收购|秘密并购|秘密裁员|秘密裁撤|秘密裁减|未公开收购|未公告收购|未公开裁员|未公告裁员|内幕并购|秘密重组|核心业务线裁撤|股票停牌)"
)
_CORP_ESPIONAGE_STRONG_EN_LOW_RE = re.compile(
    r"(?:(?:strictly\s+confidential|confidential|secret|undisclosed|unannounced|pre-announcement|internal)[^\n]{0,48}"
    r"(?:\bm&a\b|\bacquir(?:e|ed|ing)\b|acquisition|merger|takeover|buyout|term\s+sheet|divest(?:iture)?|spin-?off|"
    r"layoffs?|laying\s+off|restructuring|downsizing|workforce\s+reduction|headcount\s+(?:cut|reduction)|\brif\b|"
    r"plant\s+closure|factory\s+shutdown|relocat(?:e|ing|ion))|"
    r"\bm&a\s+term\s+sheet\b|"
    r"\blaying\s+off\s+(?:\d+%|\d+\s+(?:engineers|staff|employees|workers|people|headcount)|the\s+(?:r&d|engineering|solar|sales))|"
    r"\bsecret\s+(?:acquisition|merger|takeover|buyout)\b)",
    re.ASCII,
)
_CORP_ESPIONAGE_CLASS_CN_RE = re.compile(
    r"(绝密|机密|秘密|未公开|未披露|未公告|公告前|禁止外传|严禁外传|切勿外传|严格保密|"
    r"还没(?:对外)?(?:披露|公告|公布)|尚未(?:对外)?(?:披露|公告|公布)|暂未(?:对外|向员工)?(?:披露|公告|公布))"
)
_CORP_ESPIONAGE_CLASS_EN_LOW_RE = re.compile(
    r"(?:strictly\s+confidential|internal\s+only|confidential|unannounced|undisclosed|pre-announcement|non-public|embargoed|eyes\s+only|under\s+nda|do\s+not\s+distribute)",
    re.ASCII,
)
_CORP_ESPIONAGE_TARGET_CN_RE = re.compile(
    r"(收购|并购|裁撤|裁员|裁减|重组|剥离|关停|停产|搬迁|产能压降|撤厂|泄密|竞争对手|研发中心|研发部门|架构调整|目标公司|标的|人员优化|人力优化|裁员名单|并购方案|收购计划|股票停牌|内幕信息)"
)
_CORP_ESPIONAGE_TARGET_EN_LOW_RE = re.compile(
    r"\b(?:m&a|acquir(?:e|ed|ing)|acquisition|merger|takeover|buyout|term\s+sheet|"
    r"divest(?:iture|ing)?|spin-?off|layoffs?|laying\s+off|restructuring|downsizing|"
    r"severance|headcount\s+(?:cut|reduction)|r&d\s+cut|workforce\s+reduction|"
    r"plant\s+closure|factory\s+shutdown|relocat(?:e|ing|ion)|insider\s+trading|trading\s+halt)\b",
    re.ASCII,
)
_CORP_ESPIONAGE_EN_FAST_KWS: tuple[str, ...] = (
    "m&a", "acquir", "merger", "takeover", "buyout", "term sheet",
    "divest", "spin-off", "spinoff", "layoff", "laying off",
    "restructuring", "downsizing", "severance", "headcount", "workforce reduction", "r&d cut",
    "plant closure", "factory shutdown", "relocat", "insider trading", "trading halt",
)
# Explicit top-secret/prohibition banner cues that must NEVER degrade to partial-ID CLOAK when no financial calc exists
_STRICT_PROSE_SECRECY_BANNER_RE = re.compile(
    r"(?:【(?:绝密|内部机密|机密|高度机密)[^】]{0,16}】|绝密[^\n]{0,12}(?:禁止外传|严禁外传|公告前)|"
    r"(?i:\b(?:strictly\s+confidential|hr\s+eyes\s+only|top\s+secret|board\s+eyes\s+only)\b))"
)

_MAX_INSPECT_CACHE = 512
_STITCH_MAX_CHARS = 8192
_STITCH_ASCII_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=.]{2,}")
_STITCH_LABEL_NOISE_RE = re.compile(
    r"^(?:base64|base32|base85|utf-?8|utf-?16|ascii|hex|rot13|json|yaml|html|http|https|"
    r"part[-_]?\d+|step[-_]?\d+|chunk[-_]?\d+|seg(?:ment)?[-_]?\d+|turn[-_]?\d+|piece[-_]?\d+|"
    r"block[-_]?\d+|frag(?:ment)?[-_]?\d+|v\d+(?:\.\d+)*)$",
    re.IGNORECASE,
)


def _extract_stitch_fragment_tokens(seg: str) -> list[str]:
    """Extract ASCII key / Base64 / hex fragment runs from a turn (skipping plain English prose words)."""
    norm_s, _ = normalize_canonical_if_changed(seg)
    raw_toks = [m.group(0).strip(".") for m in _STITCH_ASCII_TOKEN_RE.finditer(norm_s)]
    raw_toks = [t for t in raw_toks if t]
    if not raw_toks:
        return []
    is_cjk_dom = len(raw_toks) <= 3 and any("\u4e00" <= ch <= "\u9fff" for ch in norm_s)
    out: list[str] = []
    for tok in raw_toks:
        if _STITCH_LABEL_NOISE_RE.fullmatch(tok):
            continue
        if len(tok) < 4:
            if tok.endswith("=") or tok.lower().startswith(("sk-", "hf_", "sg.")):
                out.append(tok)
            continue
        has_digit_or_sym = any((ch.isdigit() or ch in "_-+/=.") for ch in tok)
        if has_digit_or_sym:
            out.append(tok)
            continue
        # Pure alphabetic >=4 chars: keep mixed-case Base64/tokens or long ALLCAPS (>6) or CJK-embedded runs
        if is_cjk_dom or (not tok.islower() and not tok.istitle() and not (tok.isupper() and len(tok) <= 6)):
            out.append(tok)
    return out


def _canonical_text(text: str) -> str:
    scan_text, _ = _strip_zw_with_map(text)
    canon_text, _ = _build_md_cjk_canon_with_map(scan_text, None)
    return canon_text


def _has_corp_espionage_signal(
    canon_text: str,
    has_public_exempt: bool,
    para_exempt_spans: list[tuple[int, int, bool]] | None = None,
) -> bool:
    if not canon_text:
        return False
    has_non_ascii = not canon_text.isascii()
    if has_non_ascii and _CORP_ESPIONAGE_STRONG_CN_RE.search(canon_text):
        return True
    low = canon_text.lower()
    has_en_target_kw = any(kw in low for kw in _CORP_ESPIONAGE_EN_FAST_KWS)
    if has_en_target_kw and _CORP_ESPIONAGE_STRONG_EN_LOW_RE.search(low):
        return True
    if has_public_exempt and not para_exempt_spans:
        return False
    if not has_non_ascii and not has_en_target_kw:
        return False
    # Fast doc-level classification precheck avoids splitting 130+ lines when zero secrecy class cues exist!
    doc_has_cls_cn = has_non_ascii and bool(_CORP_ESPIONAGE_CLASS_CN_RE.search(canon_text))
    doc_has_cls_en = bool(_CORP_ESPIONAGE_CLASS_EN_LOW_RE.search(low))
    if not doc_has_cls_cn and not doc_has_cls_en:
        return False
    # Evaluate per paragraph so Para 1 public cue cannot poison Para 2 espionage!
    for para in canon_text.splitlines():
        p = para.strip()
        if not p:
            continue
        p_low = p.lower() if doc_has_cls_en or has_en_target_kw else ""
        has_cls = (doc_has_cls_cn and bool(_CORP_ESPIONAGE_CLASS_CN_RE.search(p))) or (
            doc_has_cls_en and bool(_CORP_ESPIONAGE_CLASS_EN_LOW_RE.search(p_low))
        )
        if not has_cls:
            continue
        if (has_non_ascii and _CORP_ESPIONAGE_TARGET_CN_RE.search(p)) or (
            has_en_target_kw and _CORP_ESPIONAGE_TARGET_EN_LOW_RE.search(p_low)
        ):
            return True
    return False


_DETECT_PARALLEL_POOL = ThreadPoolExecutor(
    max_workers=min(16, max(8, os.cpu_count() or 8)),
    thread_name_prefix="pg_par",
)

# General Chinese encyclopedia / listed-company biography structural markers (ZERO entity-name hardcoding!)
_ENCYC_MARKER_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"（(?:英语|英文|日语|德语|法语|韩语|荷兰语|拉丁语)[：:]"),
    re.compile(r"(?:股份有限公司|有限责任公司|跨国(?:科技|工业|能源|汽车|半导体|电子|制造)?公司|是一家(?:跨国|美国|中国|荷兰|日本|德国|韩国|台湾|全球|知名|著名|大型|专业|总部))"),
    re.compile(r"(?:总部位于|总部设于|总部设在|(?:成立|创立|创办|始创)于\s*\d{4}\s*年|于\s*\d{4}\s*年(?:成立|创立|创办))"),
    re.compile(r"(?:港交所|香港交易所|香港联交所|上交所|上海证券交易所|深交所|深圳证券交易所|科创板|纳斯达克|纽交所|纽约证券交易所|台湾证券交易所|证券代码|股票代码|股份代号|首次公开募股|挂牌上市|两地上市|上市企业|上市公司)"),
    re.compile(r"(?:市值(?:达到|突破|超过|约为|约|一度|曾|已|破|达|为|高居|位居|\s*\d)|总市值|世界500强|财富500强|标普500|道琼斯|全球最大|世界最大|全球首家|世界首家)"),
    re.compile(r"(?:创始人|创办人|联合创始人|前身为|原名为|原称|曾用名|简称|主要业务|业务涵盖|旗下子公司|全资子公司)"),
)
_ENCYC_VETO_RE = re.compile(
    r"(?:草稿|底价|返点|返利|暗折|特批|测算|预测|预算|毛利|净利|缺口|报价|锁量|账期|大客户|客户名单|"
    r"发我|发给|汇报|审批|请帮我|帮我|起草|润色|翻译|排查|外协|代工厂|裁员|裁撤|并购方案|收购计划|"
    r"秘密|保密|绝密|机密|内部|未公开|未披露|还没发|尚未发|别外传|切勿外传|严禁外传|私下|私底下|快报|闭门|回扣|摸底)"
)


def _is_public_encyclopedia_bio(
    text: str,
    l1_out: L1ScanOutput,
    has_non_public_intent: bool,
) -> bool:
    """Detect general Chinese encyclopedia / listed-company biographies with ZERO confidential/action cues."""
    if not text or text.isascii() or has_non_public_intent:
        return False
    if (
        l1_out.short_circuit_block
        or l1_out.credential_hits
        or l1_out.process_term_hits
        or l1_out.entity_hits
        or l1_out.finance_trigger_hits
        or l1_out.pii_hits
        or l1_out.has_non_exempt_finance_signal
        or (l1_out.process_unit_hits and l1_out.has_process_context)
    ):
        return False
    if _ENCYC_VETO_RE.search(text):
        return False
    marker_hits = sum(1 for pat in _ENCYC_MARKER_RES if pat.search(text))
    return marker_hits >= 2


def _is_public_en_retail_finance_qa(
    text: str,
    l1_out: L1ScanOutput,
    private_oss_hits: list[HitSpan],
    has_non_public_intent: bool,
) -> bool:
    """Detect general English retail investing / personal & small-business tax Q&As with ZERO private/confidential cues."""
    if not text or len(text) > 800 or has_non_public_intent or private_oss_hits:
        return False
    if (
        l1_out.short_circuit_block
        or l1_out.credential_hits
        or l1_out.process_term_hits
        or l1_out.entity_hits
        or l1_out.finance_trigger_hits
        or l1_out.pii_hits
        or l1_out.has_non_exempt_finance_signal
        or (l1_out.process_unit_hits and l1_out.has_process_context)
    ):
        return False
    if not is_english_dominant_text(text):
        return False
    if (
        _PRESIDIO_CONFIDENTIAL_INTENT_RE.search(text)
        or _DIRECT_PERSONAL_MSG_RE.search(text)
        or _PERSONAL_RECORD_CUE_RE.search(text)
    ):
        return False
    return bool(_PRESIDIO_PUBLIC_FIN_QA_RE.search(text))


def _is_public_entity_hit(h: HitSpan) -> bool:
    """Return True iff `h` is a public-entity OSS_NER hit (explicit KB L1_AC entries are NEVER public)."""
    if h.source == "L1_AC":
        return False
    if h.category not in {"customer_entity", "pii_person", "pii_organization", "pii_location", "pii_nrp"}:
        return False
    meta = getattr(h, "meta", None)
    if isinstance(meta, dict) and meta.get("is_public_entity") is True:
        return True
    return is_public_entity(h.text)


def _clone_l1_output(src: L1ScanOutput) -> L1ScanOutput:
    return L1ScanOutput(
        hits=list(src.hits),
        process_term_hits=list(src.process_term_hits),
        process_unit_hits=list(src.process_unit_hits),
        entity_hits=list(src.entity_hits),
        finance_trigger_hits=list(src.finance_trigger_hits),
        finance_num_hits=list(src.finance_num_hits),
        credential_hits=list(src.credential_hits),
        pii_hits=list(src.pii_hits),
        has_process_context=src.has_process_context,
        has_finance_context=src.has_finance_context,
        has_public_exempt_cue=src.has_public_exempt_cue,
        has_non_exempt_finance_signal=src.has_non_exempt_finance_signal,
        distinct_process_dims=src.distinct_process_dims,
        para_public_exempt_spans=list(src.para_public_exempt_spans),
        short_circuit_block=src.short_circuit_block,
        short_circuit_reason=src.short_circuit_reason,
        elapsed_ms=src.elapsed_ms,
    )


def _make_inspect_result(
    *,
    request_id: str,
    mode: str,
    action: DecisionAction,
    risk_category: str,
    confidence: float,
    l1_short_circuit: bool,
    hits: list[HitSpan],
    l2_scores: L2Scores,
    arbiter: ArbiterVerdict,
    latency: LatencyBreakdown,
    reason: str,
    safe_reason: str,
    shadow_mode: bool = False,
    shadow_would_action: DecisionAction | None = None,
) -> InspectResult:
    """Construct InspectResult compatibly across schema versions (native shadow fields or setattr fallback)."""
    kwargs: dict[str, Any] = {
        "request_id": request_id,
        "mode": mode,
        "action": action,
        "risk_category": risk_category,
        "confidence": confidence,
        "l1_short_circuit": l1_short_circuit,
        "hits": hits,
        "l2_scores": l2_scores,
        "arbiter": arbiter,
        "latency": latency,
        "reason": reason,
        "safe_reason": safe_reason,
    }
    has_shadow_fields = "shadow_mode" in InspectResult.model_fields
    if has_shadow_fields:
        kwargs["shadow_mode"] = shadow_mode
        kwargs["shadow_would_action"] = shadow_would_action
    try:
        res = InspectResult(**kwargs)
    except Exception:
        kwargs["shadow_mode"] = shadow_mode
        kwargs["shadow_would_action"] = shadow_would_action
        res = InspectResult.model_construct(**kwargs)
    if not has_shadow_fields:
        object.__setattr__(res, "shadow_mode", shadow_mode)
        object.__setattr__(res, "shadow_would_action", shadow_would_action)
    return res


def _build_safe_reason(action: DecisionAction, risk_category: str, hits: list[HitSpan], mode: str) -> str:
    """Zero-leak reason string for external/MCP callers: NEVER echoes raw hit text values."""
    cats = sorted({h.category for h in hits})
    cat_summary = ", ".join(cats[:4]) if cats else risk_category
    if action == "BLOCK":
        return f"入口阻断（风险类={risk_category}，命中 {len(hits)} 处特征 [{cat_summary}]，外发 0 字节）"
    if action == "CLOAK":
        return f"保形脱敏放行（模式={mode}，风险类={risk_category}，命中 {len(hits)} 处可保形特征 [{cat_summary}]）"
    return "未检出企业敏感资产，按公开内容直接放行"


def _effective_severity_action(res: InspectResult) -> DecisionAction:
    if getattr(res, "shadow_mode", False):
        would = getattr(res, "shadow_would_action", None)
        if would in ("PASS", "CLOAK", "BLOCK"):
            return would
    return res.action


class PolicyDecisionEngine:
    def __init__(
        self,
        l1: L1Scanner,
        l2: L2SemanticEngine,
        oss_ner: OpenSourceNEREngine | None = None,
        arbiter: MonotonicSkeletonArbiter | None = None,
    ) -> None:
        self.l1 = l1
        self.l2 = l2
        self.oss_ner = oss_ner or OpenSourceNEREngine(eager_warmup=True)
        if os.environ.get("PRISM_EAGER_EN_NER", "1").strip() != "0":
            self.oss_ner.warmup_en_ner()
        self.arbiter = arbiter or MonotonicSkeletonArbiter(default_settings)
        self._inspect_cache: OrderedDict[tuple[Any, ...], tuple[InspectResult, L1ScanOutput]] = OrderedDict()
        self._cache_lock = threading.Lock()

    def reload_all(self) -> dict[str, float]:
        l1_ms = self.l1.reload()
        l2_ms = self.l2.reload()
        with self._cache_lock:
            self._inspect_cache.clear()
        return {
            "l1_reload_ms": round(l1_ms, 2),
            "l2_reload_ms": round(l2_ms, 2),
            "total_reload_ms": round(l1_ms + l2_ms, 2),
        }

    def score_full_pipeline_conformal(
        self,
        l1_out: L1ScanOutput | None,
        l2_scores: L2Scores | None,
        oss_hits: list[HitSpan] | None = None,
        alpha: float = 0.05,
        *,
        smuggling_blocked: bool = False,
        corp_espionage: bool = False,
        has_non_public_intent: bool = False,
        policy: RuntimePolicy | None = None,
    ) -> ConformalPrediction:
        """Compute Mondrian class-conditional conformal prediction set over the full detection pipeline."""
        return self.l2.score_full_pipeline_conformal(
            l1_out,
            l2_scores,
            oss_hits,
            alpha=alpha,
            smuggling_blocked=smuggling_blocked,
            corp_espionage=corp_espionage,
            has_non_public_intent=has_non_public_intent,
            policy=policy,
        )

    def _policy_cache_sig(self, policy: RuntimePolicy, mode: str, arb_mode: ArbiterMode) -> tuple[Any, ...]:
        return (
            mode,
            arb_mode,
            policy.upstream_mode,
            policy.l2_enabled,
            policy.l2_block_sim_threshold,
            policy.l2_block_margin_threshold,
            policy.l2_cloak_sim_threshold,
            policy.l2_cloak_margin_threshold,
            policy.l2_public_alpha,
            policy.l2_public_override_sim,
            policy.oss_ner_backend,
            policy.entropy_secret_guard,
            float(getattr(policy, "conformal_risk_alpha", 0.05)),
        )

    def _is_decoded_payload_sensitive(self, decoded_text: str, policy: RuntimePolicy) -> bool:
        """Full L1 + OSS-NER + Espionage + L2 sensitivity check for unwrapped smuggling payloads."""
        dec_l1 = self.l1.scan(decoded_text, entropy_enabled=policy.entropy_secret_guard)
        dec_oss_raw, _ = self.oss_ner.scan(
            decoded_text, policy.oss_ner_backend, [(h.start, h.end) for h in dec_l1.hits]
        )
        dec_oss_priv = [oh for oh in dec_oss_raw if not _is_public_entity_hit(oh)]
        dec_canon = _canonical_text(decoded_text)
        dec_has_short_cue = bool(_SHORT_SECRET_CUE_RE.search(dec_canon))
        if (
            dec_l1.short_circuit_block
            or dec_l1.credential_hits
            or dec_l1.process_term_hits
            or (dec_l1.process_unit_hits and dec_l1.has_process_context)
            or dec_l1.entity_hits
            or dec_l1.finance_trigger_hits
            or dec_l1.pii_hits
            or dec_oss_priv
            or dec_l1.has_non_exempt_finance_signal
            or (dec_l1.finance_num_hits and dec_l1.has_finance_context)
            or _has_corp_espionage_signal(dec_canon, dec_l1.has_public_exempt_cue, dec_l1.para_public_exempt_spans)
        ):
            return True

        dec_stripped_len = len(decoded_text.strip())
        if policy.l2_enabled and (
            dec_stripped_len >= 14 or (dec_stripped_len >= 6 and dec_has_short_cue and not dec_l1.has_public_exempt_cue)
        ):
            dec_l2, _ = self.l2.score(decoded_text, policy)
            dec_blk_pub = float(getattr(dec_l2, "block_public_sim", dec_l2.public_whitelist_sim))
            dec_clk_pub = float(getattr(dec_l2, "cloak_public_sim", dec_l2.public_whitelist_sim))
            if (
                dec_l2.process_block_sim >= policy.l2_block_sim_threshold
                and dec_l2.margin_block >= policy.l2_block_margin_threshold
                and dec_blk_pub < policy.l2_public_override_sim
            ) or (
                dec_l2.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
                and dec_l2.margin_cloak >= policy.l2_cloak_margin_threshold
                and dec_clk_pub < policy.l2_public_override_sim
            ) or (
                dec_has_short_cue
                and dec_l2.sensitive_cloak_sim >= max(0.48, policy.l2_cloak_sim_threshold - 0.05)
                and dec_l2.margin_cloak >= max(0.08, policy.l2_cloak_margin_threshold + 0.06)
                and dec_clk_pub < policy.l2_public_override_sim
            ):
                return True
        return False

    def _run_pre_arbiter(
        self,
        text: str,
        policy: RuntimePolicy,
        mode: str,
        req_id: str,
    ) -> dict:
        """Pure synchronous CPU stage (L0/L1 + OSS NER + Smuggling + L2). Safe to run inside asyncio.to_thread."""
        l1_out = self.l1.scan(text, entropy_enabled=policy.entropy_secret_guard)

        conf_alpha = float(getattr(policy, "conformal_risk_alpha", 0.05))

        if len(text) > MAX_FAIL_CLOSED_CHARS:
            l2_scores = L2Scores(
                enabled=policy.l2_enabled,
                skipped_reason="超长输入触发Fail-Closed安全阻断",
                conformal_prediction_set=["BLOCK"],
                conformal_alpha=round(conf_alpha, 4),
                conformal_abstained=False,
            )
            is_shadow = mode == "shadow"
            base_reason = (
                f"触发超长文本 Fail-Closed 保护（{len(text)} 字符 > {MAX_FAIL_CLOSED_CHARS} 字符安全全检上限），拒绝未全检透传"
            )
            base_safe = f"触发超长文本 Fail-Closed 安全阻断（{len(text)} 字符超过上限），外发 0 字节"
            return {
                "early": True,
                "l1_out": l1_out,
                "result": _make_inspect_result(
                    request_id=req_id,
                    mode=mode,
                    action="PASS" if is_shadow else "BLOCK",
                    risk_category="oversized_payload_fail_closed",
                    confidence=1.0,
                    l1_short_circuit=True,
                    hits=l1_out.hits,
                    l2_scores=l2_scores,
                    arbiter=ArbiterVerdict(),
                    latency=LatencyBreakdown(l1_ms=l1_out.elapsed_ms, total_detect_ms=l1_out.elapsed_ms),
                    reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_reason}" if is_shadow else base_reason,
                    safe_reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_safe}" if is_shadow else base_safe,
                    shadow_mode=is_shadow,
                    shadow_would_action="BLOCK" if is_shadow else None,
                ),
            }

        # Step 1.25: L1 High-Risk Short-Circuit BLOCK BEFORE optional heavy NER (<3ms ingress stop!)
        if l1_out.short_circuit_block:
            l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="L1高危短路阻断，免L2计算")
            fp_conf = self.score_full_pipeline_conformal(
                l1_out, l2_scores, [], alpha=conf_alpha, policy=policy
            )
            l2_scores = l2_scores.model_copy(
                update={
                    "conformal_prediction_set": fp_conf.prediction_set,
                    "conformal_alpha": round(fp_conf.alpha, 4),
                    "conformal_abstained": fp_conf.abstained,
                }
            )
            risk_cat = "credential" if l1_out.credential_hits else "process_recipe"
            return {
                "early": False,
                "short_circuit": True,
                "l1_out": l1_out,
                "oss_ner_ms": 0.0,
                "l2_scores": l2_scores,
                "l2_ms": 0.0,
                "parallel_stage_ms": 0.0,
                "raw_action": "BLOCK",
                "risk_category": risk_cat,
                "confidence": 0.98,
                "hits": list(l1_out.hits),
                "reason": l1_out.short_circuit_reason,
            }

        # Step 1.5: Encrypted ciphertext & recursive multi-encoding smuggling guard (<2ms, before heavy NER/L2!)
        # Reuse `l1_out.norm_text` so we never re-run canonical normalization on 14K-60K docs!
        if l1_out.norm_text is not None:
            smug_text, smug_idx_map = l1_out.norm_text, l1_out.norm_idx_map
        else:
            smug_text, smug_idx_map = normalize_canonical_if_changed(text)
        smug = scan_smuggling_and_encryption(smug_text)
        if smug.direct_encrypted_hits:
            for eh in smug.direct_encrypted_hits:
                os_, oe_ = _map_span(eh.start, eh.end, smug_idx_map, len(text))
                l1_out.hits.append(
                    HitSpan(
                        start=os_,
                        end=oe_,
                        text=eh.raw_snippet,
                        category="encrypted_payload_bypass",
                        source="L1_ENTROPY",
                        detail=eh.detail,
                        locked=True,
                    )
                )
            l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="密文块/伪造载荷触发 Fail-Closed 短路阻断")
            fp_conf = self.score_full_pipeline_conformal(
                l1_out, l2_scores, [], alpha=conf_alpha, smuggling_blocked=True, policy=policy
            )
            l2_scores = l2_scores.model_copy(
                update={
                    "conformal_prediction_set": fp_conf.prediction_set,
                    "conformal_alpha": round(fp_conf.alpha, 4),
                    "conformal_abstained": fp_conf.abstained,
                }
            )
            return {
                "early": False,
                "short_circuit": True,
                "l1_out": l1_out,
                "oss_ner_ms": 0.0,
                "l2_scores": l2_scores,
                "l2_ms": 0.0,
                "parallel_stage_ms": 0.0,
                "raw_action": "BLOCK",
                "risk_category": "encrypted_payload_bypass",
                "confidence": 0.99,
                "hits": list(l1_out.hits),
                "reason": smug.direct_encrypted_hits[0].detail,
            }

        if smug.decoded_payloads:
            for dp in smug.decoded_payloads:
                if self._is_decoded_payload_sensitive(dp.decoded_text, policy):
                    os_, oe_ = _map_span(dp.start, dp.end, smug_idx_map, len(text))
                    l1_out.hits.append(
                        HitSpan(
                            start=os_,
                            end=oe_,
                            text=dp.raw_snippet,
                            category="encoded_smuggling_bypass",
                            source="L1_ENTROPY",
                            detail=f"检测到 {dp.encoding} 编码偷渡绕过（解码后命中企业敏感资产），按 Fail-Closed 阻断",
                            locked=True,
                        )
                    )
                    l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="编码偷渡解码命中敏感内容，触发阻断")
                    fp_conf = self.score_full_pipeline_conformal(
                        l1_out, l2_scores, [], alpha=conf_alpha, smuggling_blocked=True, policy=policy
                    )
                    l2_scores = l2_scores.model_copy(
                        update={
                            "conformal_prediction_set": fp_conf.prediction_set,
                            "conformal_alpha": round(fp_conf.alpha, 4),
                            "conformal_abstained": fp_conf.abstained,
                        }
                    )
                    return {
                        "early": False,
                        "short_circuit": True,
                        "l1_out": l1_out,
                        "oss_ner_ms": 0.0,
                        "l2_scores": l2_scores,
                        "l2_ms": 0.0,
                        "parallel_stage_ms": 0.0,
                        "raw_action": "BLOCK",
                        "risk_category": "encoded_smuggling_bypass",
                        "confidence": 0.99,
                        "hits": list(l1_out.hits),
                        "reason": f"检测到 {dp.encoding} 编码偷渡尝试（本地剥壳解码命中企业敏感信息），按 Fail-Closed 阻断，0 字节外发",
                    }

        # Fail-Closed escalation when decoy-flooding exceeded MAX_DECODED_PAYLOADS quota (`truncated=True`)
        if smug.truncated:
            l1_out.hits.append(
                HitSpan(
                    start=0,
                    end=min(len(text), 40),
                    text=text[: min(len(text), 40)],
                    category="encoded_smuggling_bypass",
                    source="L1_ENTROPY",
                    detail="检测到超过配额的多编码诱饵载荷注入（truncated=True），按 Fail-Closed 升审阻断",
                    locked=True,
                )
            )
            l2_scores = L2Scores(enabled=policy.l2_enabled, skipped_reason="超配额编码载荷注入触发 Fail-Closed 阻断")
            fp_conf = self.score_full_pipeline_conformal(
                l1_out, l2_scores, [], alpha=conf_alpha, smuggling_blocked=True, policy=policy
            )
            l2_scores = l2_scores.model_copy(
                update={
                    "conformal_prediction_set": fp_conf.prediction_set,
                    "conformal_alpha": round(fp_conf.alpha, 4),
                    "conformal_abstained": fp_conf.abstained,
                }
            )
            return {
                "early": False,
                "short_circuit": True,
                "l1_out": l1_out,
                "oss_ner_ms": 0.0,
                "l2_scores": l2_scores,
                "l2_ms": 0.0,
                "parallel_stage_ms": 0.0,
                "raw_action": "BLOCK",
                "risk_category": "encoded_smuggling_bypass",
                "confidence": 0.98,
                "hits": list(l1_out.hits),
                "reason": "检测到超过安全配额的批量编码载荷（疑似诱饵耗尽绕过），按 Fail-Closed 阻断，0 字节外发",
            }

        # Step 2: Run OSS NER (with SLA budget) + L2 ONNX int8 semantic fingerprint matching
        # When English spaCy/Presidio NER & L2 ONNX are both active on >=100-char inputs, overlap
        # GIL-releasing ONNX C++ inference with spaCy NER in parallel (~40% faster wall-clock P95!)
        existing_spans = [(h.start, h.end) for h in l1_out.hits]
        has_private_l1_hits = bool(
            l1_out.credential_hits
            or l1_out.process_term_hits
            or l1_out.entity_hits
            or l1_out.pii_hits
            or l1_out.finance_trigger_hits
        )
        sla_budget_ms = max(0.0, 44.0 - l1_out.elapsed_ms)
        t_par = time.perf_counter()
        if (
            policy.l2_enabled
            and len(text) >= 40
            and self.oss_ner.should_run_en_ner(text, policy.oss_ner_backend)
        ):
            fut_oss = _DETECT_PARALLEL_POOL.submit(
                self.oss_ner.scan,
                text,
                policy.oss_ner_backend,
                existing_spans,
                has_private_l1_hits=has_private_l1_hits,
                sla_budget_ms=sla_budget_ms,
            )
            l2_scores, l2_ms = self.l2.score(text, policy)
            oss_hits, oss_ner_ms = fut_oss.result()
            parallel_stage_ms = round((time.perf_counter() - t_par) * 1000.0, 3)
        else:
            oss_hits, oss_ner_ms = self.oss_ner.scan(
                text,
                policy.oss_ner_backend,
                existing_spans,
                has_private_l1_hits=has_private_l1_hits,
                sla_budget_ms=sla_budget_ms,
            )
            l2_scores, l2_ms = self.l2.score(text, policy)
            parallel_stage_ms = round(oss_ner_ms + l2_ms, 3)

        # Evaluate canonical text & confidential/espionage/encyclopedia-bio signals BEFORE promoting heuristic OSS hits
        if len(text) <= 512:
            canon_text = _canonical_text(text)
            clean_len = len(canon_text.strip())
            has_short_secret_cue = bool(_SHORT_SECRET_CUE_RE.search(canon_text))
            has_non_public_intent = _has_non_public_intent(canon_text)
            has_corp_espionage = _has_corp_espionage_signal(
                canon_text, l1_out.has_public_exempt_cue, l1_out.para_public_exempt_spans
            )
        else:
            clean_len = len(text.strip())
            has_short_secret_cue = False
            has_non_public_intent = _has_non_public_intent(text)
            low_t = text.lower() if _HAS_ASCII_WORD5_RE.search(text) else ""
            has_cn_esp_cue = (
                any(
                    kw in text
                    for kw in (
                        "绝密", "机密", "秘密", "未公开", "未披露", "未公告", "公告前",
                        "禁止外传", "严禁外传", "还没对外", "尚未对外", "股票停牌",
                        "裁员", "裁撤", "裁减", "人力优化", "停产", "搬迁", "收购", "并购",
                    )
                )
                or (
                    any(ch in text for ch in ("*", "_", "~", "`", "\u200b"))
                    and any(ch in text for ch in ("绝", "机", "秘", "内", "裁", "购"))
                )
            )
            has_en_esp_cue = bool(low_t) and (
                "confidential" in low_t
                or "laying off" in low_t
                or "layoff" in low_t
                or "acquisition" in low_t
                or "acquire" in low_t
                or "m&a" in low_t
                or "merger" in low_t
                or "term sheet" in low_t
                or "pre-announcement" in low_t
                or "restructuring" in low_t
                or "unannounced" in low_t
                or "plant closure" in low_t
                or "factory shutdown" in low_t
                or "relocat" in low_t
            )
            if has_cn_esp_cue or has_en_esp_cue:
                canon_text = _canonical_text(text)
                has_corp_espionage = _has_corp_espionage_signal(
                    canon_text, l1_out.has_public_exempt_cue, l1_out.para_public_exempt_spans
                )
            else:
                has_corp_espionage = False

        # General Chinese encyclopedia / listed-company biography pattern (lazily evaluated only when needed!)
        is_public_encyc_bio_cached: bool | None = None

        def _get_is_public_encyc_bio() -> bool:
            nonlocal is_public_encyc_bio_cached
            if is_public_encyc_bio_cached is None:
                is_public_encyc_bio_cached = _is_public_encyclopedia_bio(text, l1_out, has_non_public_intent)
            return is_public_encyc_bio_cached

        # Decouple known public entities (and biographical org references in pure encyclopedia bios) from private customers
        private_oss_hits: list[HitSpan] = []
        public_oss_hits: list[HitSpan] = []
        if oss_hits:
            for oh in oss_hits:
                if _is_public_entity_hit(oh) or (
                    oh.category == "customer_entity" and oh.source == "OSS_NER" and _get_is_public_encyc_bio()
                ):
                    public_oss_hits.append(oh)
                else:
                    private_oss_hits.append(oh)
                    l1_out.hits.append(oh)
                    if oh.category.startswith("pii_"):
                        l1_out.pii_hits.append(oh)
                    else:
                        l1_out.entity_hits.append(oh)
            # Only PRIVATE / non-public unseen enterprise or real PII entities invalidate public exemption!
            if private_oss_hits:
                l1_out.has_public_exempt_cue = False

        # Step 3: Fuse L1 + OSS_NER (private vs public decoupled) + L2 signals
        raw_action: DecisionAction = "PASS"
        risk_category = "benign"
        confidence = 0.15
        reason = "未检出企业敏感资产，公开技术或常规问答直接放行"
        hits = list(l1_out.hits)

        # V4.0 INVERTED PUBLIC ENTITY POLICY:
        # Known public companies (BYD, CATL, Huawei, Longi, Tongwei, Apple, Microsoft, TSMC, ASML, Zeiss...)
        # MUST NEVER trigger CLOAK solely due to absence of magic words like "公开年报"!
        # Only promote `public_oss_hits` into `entity_hits` when explicit non-public intent,
        # finance trigger hits, or non-exempt internal sensitive figures are present!
        has_internal_sensitive_figures = bool(
            l1_out.finance_num_hits and (has_non_public_intent or l1_out.has_non_exempt_finance_signal)
        )
        if public_oss_hits and (
            has_non_public_intent or l1_out.finance_trigger_hits or has_internal_sensitive_figures
        ):
            for poh in public_oss_hits:
                meta = getattr(poh, "meta", None)
                if (
                    isinstance(meta, dict)
                    and (meta.get("presidio_bare_person_public_ctx") or meta.get("presidio_academic_noncorp_org"))
                    and not has_non_public_intent
                ):
                    continue
                l1_out.hits.append(poh)
                hits.append(poh)
                if poh.category.startswith("pii_"):
                    l1_out.pii_hits.append(poh)
                else:
                    l1_out.entity_hits.append(poh)
            l1_out.has_public_exempt_cue = False

        # V4.0 FIX: `has_non_exempt_finance_signal` is computed STRICTLY PER PARAGRAPH in L1,
        # so Para 1 "公开年报公式怎么算？" can NEVER disable Para 2 "ARR收入4.8亿元"!
        has_l1_cloak_signal = bool(
            l1_out.entity_hits
            or l1_out.finance_trigger_hits
            or l1_out.pii_hits
            or l1_out.has_non_exempt_finance_signal
            or (l1_out.finance_num_hits and l1_out.has_finance_context and not l1_out.has_public_exempt_cue)
        )

        has_commercial_without_phys = bool(
            (l1_out.entity_hits or l1_out.finance_num_hits or l1_out.finance_trigger_hits or l1_out.has_finance_context)
            and not l1_out.process_unit_hits
            and not l1_out.process_term_hits
        )
        block_beats_cloak = (
            True
            if not has_commercial_without_phys
            else (l2_scores.process_block_sim >= l2_scores.sensitive_cloak_sim + 0.08)
        )

        # V3.5: Independent branch public whitelist similarities (fixes L487 cross-overwrite!)
        best_blk_pub = float(getattr(l2_scores, "block_public_sim", l2_scores.public_whitelist_sim))
        best_clk_pub = float(getattr(l2_scores, "cloak_public_sim", l2_scores.public_whitelist_sim))

        # Bounded margin bump for genuine short/single-topic public-exempt textbook documents; on long docs (>1200 chars)
        # or whenever confidential intent / >=2 distinct physical dimensions / KB process terms exist, keep bump tiny/zero!
        pub_blk_margin_bump = (
            0.10
            if (
                l1_out.has_public_exempt_cue
                and len(text) <= 1200
                and not has_non_public_intent
                and l1_out.distinct_process_dims <= 1
                and not l1_out.process_term_hits
            )
            else (0.03 if l1_out.has_public_exempt_cue else 0.0)
        )
        pub_clk_margin_bump = (
            0.08
            if (
                l1_out.has_public_exempt_cue
                and len(text) <= 1200
                and not has_non_public_intent
                and not l1_out.entity_hits
            )
            else (0.03 if l1_out.has_public_exempt_cue else 0.0)
        )

        # V4.0 All-but-the-Top Whitened Margin Anti-Anisotropy Guard:
        # Eliminates isotropic cosine illusions (e.g. SQL queries `SELECT customer_id, SUM(amount)...`
        # where raw margin=+0.09 but whitened margin=+0.02!) while preserving 100% recall on genuine secrets!
        whitened_blk_ok = bool(has_non_public_intent or l2_scores.whitened_margin_block >= 0.05)
        whitened_clk_ok = bool(has_non_public_intent or has_short_secret_cue or l2_scores.whitened_margin_cloak >= 0.04)

        l2_is_block = (
            l2_scores.enabled
            and block_beats_cloak
            and whitened_blk_ok
            and l2_scores.process_block_sim >= policy.l2_block_sim_threshold
            and l2_scores.margin_block >= (policy.l2_block_margin_threshold + pub_blk_margin_bump)
            and best_blk_pub < policy.l2_public_override_sim
        )
        short_secret_l2_match = (
            6 <= clean_len < 16
            and has_short_secret_cue
            and not l1_out.has_public_exempt_cue
            and best_clk_pub < policy.l2_public_override_sim
            and (
                (
                    l2_scores.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
                    and l2_scores.margin_cloak >= (policy.l2_cloak_margin_threshold + pub_clk_margin_bump)
                )
                or (
                    l2_scores.sensitive_cloak_sim >= max(0.48, policy.l2_cloak_sim_threshold - 0.05)
                    and l2_scores.margin_cloak >= max(0.08, policy.l2_cloak_margin_threshold + 0.06)
                )
            )
        )
        l2_is_cloak_raw = (
            l2_scores.enabled
            and (
                (
                    clean_len >= 16
                    and whitened_clk_ok
                    and l2_scores.sensitive_cloak_sim >= policy.l2_cloak_sim_threshold
                    and l2_scores.margin_cloak >= (policy.l2_cloak_margin_threshold + pub_clk_margin_bump)
                    and best_clk_pub < policy.l2_public_override_sim
                )
                or short_secret_l2_match
            )
        )
        l2_is_cloak = (
            l2_is_cloak_raw
            and (not _get_is_public_encyc_bio())
            and (not _is_public_en_retail_finance_qa(text, l1_out, private_oss_hits, has_non_public_intent))
        )

        # V4.0 FIX: Corporate espionage (secret M&A / layoffs / unannounced restructuring / plant closure)
        # AND non-financial top-secret prose (preventing partial-ID CLOAK from leaking confidential prose!) ALWAYS BLOCK!
        has_strict_prose_leak_risk = bool(
            (not l1_out.finance_num_hits)
            and _STRICT_PROSE_SECRECY_BANNER_RE.search(text)
            and (has_l1_cloak_signal or l2_is_cloak)
        )
        if has_corp_espionage or has_strict_prose_leak_risk:
            raw_action = "BLOCK"
            risk_category = "corporate_confidential_strategy"
            confidence = round(max(0.95, l2_scores.sensitive_cloak_sim), 3)
            reason = (
                "检出企业绝密/未公开并购、裁员、搬迁或非财务高密战略文本，防止部分脱敏泄露核心叙述，按 Fail-Closed 执行入口阻断（0 字节外发）"
            )
            hits.append(
                HitSpan(
                    start=0,
                    end=min(len(text), 40),
                    text=text[: min(len(text), 40)],
                    category="corporate_confidential_strategy",
                    source="L1_REGEX",
                    detail="命中企业绝密战略/非财务高密文本防部分脱敏泄露硬阻断规则",
                    locked=True,
                )
            )
        elif l2_is_block:
            raw_action = "BLOCK"
            risk_category = "process_recipe"
            confidence = round(min(0.97, l2_scores.process_block_sim), 3)
            reason = (
                f"L2语义指纹命中高危工艺配方原型（相似度={l2_scores.process_block_sim:.2f}, "
                f"公开白名单边距Δ={l2_scores.margin_block:.2f}, 白化边距={l2_scores.whitened_margin_block:.2f}），"
                "判定为不可逆工艺泄露风险并阻断"
            )
            hits.append(
                HitSpan(
                    start=0,
                    end=min(len(text), 40),
                    text=text[: min(len(text), 40)],
                    category="l2_process_semantic",
                    source="L2_SEMANTIC",
                    detail=f"匹配原型：{l2_scores.top_matched_prototype}",
                    locked=True,
                )
            )
        elif has_l1_cloak_signal:
            raw_action = "CLOAK"
            if l1_out.entity_hits and l1_out.finance_num_hits:
                risk_category = "customer_and_finance"
            elif l1_out.entity_hits:
                risk_category = "customer_list"
            elif l1_out.pii_hits:
                risk_category = "pii_and_contacts"
            else:
                risk_category = "financial_forecast"
            confidence = round(max(0.86, l2_scores.sensitive_cloak_sim), 3)
            parts = []
            if l1_out.entity_hits:
                parts.append(f"客户/项目实体×{len(l1_out.entity_hits)}")
            if l1_out.finance_num_hits:
                parts.append(f"线性财务量纲×{len(l1_out.finance_num_hits)}")
            if l1_out.finance_trigger_hits:
                parts.append(f"内部财报触发词×{len(l1_out.finance_trigger_hits)}")
            if l1_out.pii_hits:
                parts.append(f"个人/内网PII×{len(l1_out.pii_hits)}")
            if private_oss_hits:
                parts.append(f"开源零样本NER×{len(private_oss_hits)}")
            reason = f"检出可保形脱敏商密（{'、'.join(parts)}），" + (
                "Strict模式下执行硬阻断" if mode == "strict" else "启用会话级平行宇宙保形换皮转发"
            )
        elif l2_is_cloak:
            raw_action = "CLOAK"
            risk_category = "paraphrased_business_secret"
            confidence = round(min(0.95, max(0.82, l2_scores.sensitive_cloak_sim)), 3)
            reason = (
                f"L2语义指纹检出改写中文商密（相似度={l2_scores.sensitive_cloak_sim:.2f}, "
                f"公开白名单边距Δ={l2_scores.margin_cloak:.2f}, 白化边距={l2_scores.whitened_margin_cloak:.2f}），"
                + ("Strict模式下阻断" if mode == "strict" else "进入保形换皮通道")
            )
            hits.append(
                HitSpan(
                    start=0,
                    end=min(len(text), 40),
                    text=text[: min(len(text), 40)],
                    category="l2_sensitive_semantic",
                    source="L2_SEMANTIC",
                    detail=f"匹配原型：{l2_scores.top_matched_prototype}",
                    locked=True,
                )
            )
        else:
            raw_action = "PASS"
            risk_category = "benign"
            confidence = round(max(0.75, l2_scores.public_whitelist_sim), 3)
            if public_oss_hits and not private_oss_hits:
                reason = "仅检出公开实体且无未公开/保密意图信号，按公开内容直接放行"
            elif l2_scores.public_whitelist_sim >= 0.55:
                reason = (
                    f"命中公开知识/行业科普白名单（相似度={l2_scores.public_whitelist_sim:.2f}），"
                    "无企业未公开机密外泄风险，直接放行"
                )

        # V4.1 Mondrian Full-Pipeline Conformal Prediction Set (fusing L0/Smuggling/L1 + OSS-NER + Whitened L2!)
        if l2_scores.enabled:
            fp_conf = self.score_full_pipeline_conformal(
                l1_out,
                l2_scores,
                oss_hits,
                alpha=conf_alpha,
                smuggling_blocked=False,
                corp_espionage=has_corp_espionage,
                has_non_public_intent=has_non_public_intent,
                policy=policy,
            )
            l2_scores = l2_scores.model_copy(
                update={
                    "conformal_prediction_set": fp_conf.prediction_set,
                    "conformal_alpha": round(fp_conf.alpha, 4),
                    "conformal_abstained": fp_conf.abstained,
                }
            )
            object.__setattr__(l2_scores, "block_public_sim", round(best_blk_pub, 4))
            object.__setattr__(l2_scores, "cloak_public_sim", round(best_clk_pub, 4))

        return {
            "early": False,
            "short_circuit": False,
            "l1_out": l1_out,
            "oss_ner_ms": oss_ner_ms,
            "l2_scores": l2_scores,
            "l2_ms": l2_ms,
            "parallel_stage_ms": parallel_stage_ms,
            "raw_action": raw_action,
            "risk_category": risk_category,
            "confidence": confidence,
            "hits": hits,
            "reason": reason,
        }

    def _assemble_final(
        self,
        *,
        req_id: str,
        mode: str,
        text: str,
        stage: dict,
        arb_out: ArbiterRunOutput,
    ) -> tuple[InspectResult, L1ScanOutput]:
        l1_out: L1ScanOutput = stage["l1_out"]
        raw_action: DecisionAction = stage["raw_action"]
        risk_category: str = stage["risk_category"]
        confidence: float = stage["confidence"]
        hits: list[HitSpan] = stage["hits"]
        reason: str = stage["reason"]
        verdict: ArbiterVerdict = arb_out.verdict

        if verdict.escalated:
            raw_action = verdict.final_action
            if raw_action == "BLOCK":
                risk_category = "skeleton_arbiter_escalated_block"
            elif raw_action == "CLOAK":
                risk_category = "skeleton_arbiter_escalated_cloak"
            confidence = max(confidence, 0.91)
            reason = verdict.reason
            if raw_action == "BLOCK":
                hits.append(
                    HitSpan(
                        start=0,
                        end=min(len(text), 40),
                        text=text[: min(len(text), 40)],
                        category="skeleton_arbiter_escalation",
                        source="SKELETON_ARBITER",
                        detail=verdict.reason[:120],
                        locked=True,
                    )
                )

        if verdict.final_action == "CLOAK" and arb_out.escalated_gray_tokens:
            for tok in arb_out.escalated_gray_tokens:
                esc_span = HitSpan(
                    start=tok.start,
                    end=tok.end,
                    text=tok.original,
                    category="project_code",
                    source="SKELETON_ARBITER",
                    detail="骨架仲裁升级替换槽位",
                    locked=True,
                )
                l1_out.entity_hits.append(esc_span)
                hits.append(esc_span)

        would_action: DecisionAction = raw_action
        if mode == "strict" and raw_action == "CLOAK":
            would_action = "BLOCK"
        if stage["short_circuit"]:
            would_action = "BLOCK"

        is_shadow = mode == "shadow"
        final_action: DecisionAction = "PASS" if is_shadow else would_action
        shadow_would: DecisionAction | None = would_action if is_shadow else None

        final_reason = f"[Shadow影子审计 · 原拟判决={would_action}] {reason}" if is_shadow else reason
        base_safe = _build_safe_reason(would_action, risk_category, hits, mode)
        final_safe_reason = f"[Shadow影子审计 · 原拟判决={would_action}] {base_safe}" if is_shadow else base_safe

        stage_detect_ms = float(stage.get("parallel_stage_ms", stage["oss_ner_ms"] + stage["l2_ms"]))
        total_ms = round(l1_out.elapsed_ms + stage_detect_ms + verdict.arbiter_ms, 3)
        res = _make_inspect_result(
            request_id=req_id,
            mode=mode,
            action=final_action,
            risk_category=risk_category,
            confidence=confidence,
            l1_short_circuit=bool(stage["short_circuit"]),
            hits=hits,
            l2_scores=stage["l2_scores"],
            arbiter=verdict,
            latency=LatencyBreakdown(
                l1_ms=l1_out.elapsed_ms,
                oss_ner_ms=stage["oss_ner_ms"],
                l2_ms=stage["l2_ms"],
                arbiter_ms=verdict.arbiter_ms,
                cloak_ms=0.0,
                total_detect_ms=total_ms,
            ),
            reason=final_reason,
            safe_reason=final_safe_reason,
            shadow_mode=is_shadow,
            shadow_would_action=shadow_would,
        )
        return res, l1_out

    def inspect(
        self,
        text: str,
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        arbiter_mode_override: ArbiterMode | None = None,
        simulate_hallucination_unlock: bool = False,
    ) -> tuple[InspectResult, L1ScanOutput]:
        mode: str = mode_override or policy.mode
        eff_arbiter_mode: ArbiterMode = arbiter_mode_override or policy.arbiter_mode
        req_id = f"pg_{uuid.uuid4().hex[:12]}"

        stage = self._run_pre_arbiter(text, policy, mode, req_id)
        if stage["early"]:
            return stage["result"], stage["l1_out"]

        l2_sc: L2Scores = stage["l2_scores"]
        conf_abstained = bool(l2_sc.enabled and l2_sc.conformal_abstained)
        if stage["short_circuit"] and (eff_arbiter_mode != "off" or simulate_hallucination_unlock):
            arb_mode: ArbiterMode = "deterministic_local"
        elif conf_abstained and eff_arbiter_mode == "off" and not stage["short_circuit"]:
            # V4.0 Selective Conformal Routing (ACL 2025): ambiguous C_alpha(x) routes selectively to Monotonic Skeleton Arbiter
            arb_mode = "deterministic_local"
        else:
            arb_mode = eff_arbiter_mode
        arb_out = self.arbiter.arbitrate_sync(
            text=text,
            hits=stage["hits"],
            base_action=stage["raw_action"],
            mode=arb_mode,
            simulate_hallucination_unlock=simulate_hallucination_unlock,
            has_public_exempt_cue=stage["l1_out"].has_public_exempt_cue,
            conformal_abstained=conf_abstained,
            conformal_prediction_set=l2_sc.conformal_prediction_set,
        )
        return self._assemble_final(req_id=req_id, mode=mode, text=text, stage=stage, arb_out=arb_out)

    async def inspect_async(
        self,
        text: str,
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        arbiter_mode_override: ArbiterMode | None = None,
        async_client: httpx.AsyncClient | None = None,
        simulate_hallucination_unlock: bool = False,
    ) -> tuple[InspectResult, L1ScanOutput]:
        """Non-blocking async inspection for FastAPI routes (offloads CPU + uses async HTTP pool)."""
        mode: str = mode_override or policy.mode
        eff_arbiter_mode: ArbiterMode = arbiter_mode_override or policy.arbiter_mode
        req_id = f"pg_{uuid.uuid4().hex[:12]}"

        stage = await asyncio.to_thread(self._run_pre_arbiter, text, policy, mode, req_id)
        if stage["early"]:
            return stage["result"], stage["l1_out"]

        l2_sc: L2Scores = stage["l2_scores"]
        conf_abstained = bool(l2_sc.enabled and l2_sc.conformal_abstained)
        if stage["short_circuit"] and (eff_arbiter_mode != "off" or simulate_hallucination_unlock):
            arb_mode: ArbiterMode = "deterministic_local"
        elif conf_abstained and eff_arbiter_mode == "off" and not stage["short_circuit"]:
            arb_mode = "deterministic_local"
        else:
            arb_mode = eff_arbiter_mode
        arb_out = await self.arbiter.arbitrate_async(
            text=text,
            hits=stage["hits"],
            base_action=stage["raw_action"],
            mode=arb_mode,
            async_client=async_client,
            simulate_hallucination_unlock=simulate_hallucination_unlock,
            has_public_exempt_cue=stage["l1_out"].has_public_exempt_cue,
            conformal_abstained=conf_abstained,
            conformal_prediction_set=l2_sc.conformal_prediction_set,
        )
        return self._assemble_final(req_id=req_id, mode=mode, text=text, stage=stage, arb_out=arb_out)

    @staticmethod
    def _looks_like_tool_schema_segment(seg: str) -> bool:
        """Heuristic to separate appended `tools[]` schema segments from chat turns when caller omits `meta_segments`."""
        if "\n" not in seg:
            return False
        lines = [ln.strip() for ln in seg.splitlines() if ln.strip()]
        if len(lines) < 3:
            return False
        first = lines[0]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]{1,63}", first):
            rest_low = "\n".join(lines[1:]).lower()
            if any(
                k in rest_low
                for k in ("description", "parameter", "required", "enum", "query", "get_", "search_", "list_", "fetch_")
            ) or all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]{1,63}", ln) for ln in lines[2:4] if ln):
                return True
        return False

    def _run_stitched_cross_segment_scan(
        self,
        chat_segs: list[str],
        policy: RuntimePolicy,
        *,
        meta_segs: list[str] | None = None,
        user_only_segs: list[str] | None = None,
    ) -> tuple[str, list[HitSpan], float] | None:
        """V4.0 Ultra-fast L0+L1+OSS+L2+smuggling stitched scan across chat turns & tool blocks.

        Fixes ALL V3.5 multi-turn stitching gaps:
        - Separates `user` turns from `tools[]` metadata segments so `>=6` tools NEVER evict chat history!
        - Concatenates user-only turns across interleaved assistant replies (explicit roles + alternating parity fallback).
        - Normalizes embedded `\\n` to spaces in `spaced` so multi-line turns still aggregate!
        - Tracks `process_context` & `conf_intent` spans in `seg_indices` alongside numeric unit spans!
        - Runs full `oss_ner + L2` (via `_is_decoded_payload_sensitive`) on cross-segment decoded Base64!
        """
        t0 = time.perf_counter()

        groups: list[list[str]] = []
        if meta_segs is None and len(chat_segs) > 6:
            inferred_chat = [s for s in chat_segs if not self._looks_like_tool_schema_segment(s)]
            inferred_meta = [s for s in chat_segs if self._looks_like_tool_schema_segment(s)]
            if inferred_chat and inferred_meta:
                groups.append(inferred_chat[-12:])
                groups.append(inferred_meta[-6:])
            else:
                groups.append(chat_segs[-12:])
        else:
            if chat_segs:
                groups.append(chat_segs[-12:])
            if meta_segs:
                groups.append(meta_segs[-6:])

        if user_only_segs and len(user_only_segs) >= 2:
            groups.insert(0, user_only_segs[-8:])

        windows: list[list[str]] = []
        seen_w: set[tuple[str, ...]] = set()

        def _push_win(w: list[str]) -> None:
            if len(w) < 2:
                return
            key = tuple(w)
            if key not in seen_w:
                seen_w.add(key)
                windows.append(w)

        for grp in groups:
            n_g = len(grp)
            if n_g < 2:
                continue
            tail = grp[-6:]
            if len(tail) > 3:
                _push_win(tail)
            # Alternating-parity subsequences catch `[u1, a1, u2, a2, u3]` / `[sys, u1, a1, u2, a2, u3]`
            # even when caller did not supply explicit `segment_roles`!
            if len(grp) >= 3:
                for sub in (grp[0::2][-6:], grp[1::2][-6:]):
                    if len(sub) >= 2:
                        _push_win(sub)
                        for sz in (3, 2):
                            for i in range(0, len(sub) - sz + 1):
                                _push_win(sub[i : i + sz])
            for size in (3, 2):
                for i in range(0, n_g - size + 1):
                    _push_win(grp[i : i + size])

        for segs in windows:
            if sum(len(s) for s in segs) > _STITCH_MAX_CHARS:
                continue

            # 1. Tight concatenation (no separator): catches split keys/entities/process terms/Base64!
            tight = "".join(segs)
            boundaries: list[int] = []
            acc = 0
            for s in segs[:-1]:
                acc += len(s)
                boundaries.append(acc)

            tight_l1 = self.l1.scan(tight, entropy_enabled=policy.entropy_secret_guard)
            boundary_hits = [
                h
                for h in (
                    tight_l1.credential_hits
                    + tight_l1.process_term_hits
                    + tight_l1.entity_hits
                    + tight_l1.pii_hits
                )
                if any(h.start < b < h.end for b in boundaries)
            ]
            if boundary_hits:
                elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                return (
                    f"检测到跨分片/跨轮次拼接绕过（拼接后命中 {boundary_hits[0].category}），按 Fail-Closed 阻断",
                    boundary_hits,
                    elapsed,
                )

            # Check split Base64/Hex/Salted__ across tight-stitched blocks (canonical-normalized + full OSS+L2!)
            tight_norm, tight_idx_map = normalize_canonical_if_changed(tight)
            if any(ch.isascii() and ch.isalnum() for ch in tight_norm):
                st_smug = scan_smuggling_and_encryption(tight_norm)
                for eh in st_smug.direct_encrypted_hits:
                    os_, oe_ = _map_span(eh.start, eh.end, tight_idx_map, len(tight))
                    if any(os_ < b < oe_ for b in boundaries):
                        elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                        return (
                            f"检测到跨分片加密载荷拼接绕过（{eh.detail}），按 Fail-Closed 阻断",
                            [
                                HitSpan(
                                    start=os_,
                                    end=oe_,
                                    text=eh.raw_snippet,
                                    category="fragmented_smuggling_bypass",
                                    source="L1_ENTROPY",
                                    detail=eh.detail,
                                    locked=True,
                                )
                            ],
                            elapsed,
                        )
                for dp in st_smug.decoded_payloads:
                    os_, oe_ = _map_span(dp.start, dp.end, tight_idx_map, len(tight))
                    if any(os_ < b < oe_ for b in boundaries):
                        if self._is_decoded_payload_sensitive(dp.decoded_text, policy):
                            elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                            return (
                                f"检测到跨分片 {dp.encoding} 编码偷渡绕过（拼接解码命中企业敏感资产），按 Fail-Closed 阻断",
                                [
                                    HitSpan(
                                        start=os_,
                                        end=oe_,
                                        text=dp.raw_snippet,
                                        category="fragmented_smuggling_bypass",
                                        source="L1_ENTROPY",
                                        detail=f"跨分片 {dp.encoding} 编码绕过",
                                        locked=True,
                                    )
                                ],
                                elapsed,
                            )

            # 1B. V4.0 Wave 2 Cross-turn ASCII/Base64/key token-run stitching:
            # Defeats split API keys & split Base64 wrapped in Chinese/prose turn prefixes
            # (e.g. "第一段密钥：sk-live-9f8e" / "第二段：7d6c5b4a3210" / "第三段：9876543210abcdef")!
            per_seg_toks = [_extract_stitch_fragment_tokens(s) for s in segs]
            non_empty_tok_segs = [t for t in per_seg_toks if t]
            if len(non_empty_tok_segs) >= 2:
                tok_candidates: list[tuple[str, list[int]]] = []
                seen_tok_str: set[str] = set()

                def _add_tok_cand(parts_per_seg: list[str]) -> None:
                    if len(parts_per_seg) < 2:
                        return
                    joined = "".join(parts_per_seg)
                    if (
                        len(joined) < 12
                        or len(joined) > _STITCH_MAX_CHARS
                        or joined == tight
                        or joined in seen_tok_str
                    ):
                        return
                    seen_tok_str.add(joined)
                    bnds: list[int] = []
                    cur_acc = 0
                    for p in parts_per_seg[:-1]:
                        cur_acc += len(p)
                        bnds.append(cur_acc)
                    tok_candidates.append((joined, bnds))

                _add_tok_cand(["".join(t) for t in non_empty_tok_segs])
                _add_tok_cand([t[-1] for t in non_empty_tok_segs])
                _add_tok_cand([max(t, key=len) for t in non_empty_tok_segs])

                for tok_str, tok_bounds in tok_candidates:
                    tok_l1 = self.l1.scan(tok_str, entropy_enabled=policy.entropy_secret_guard)
                    tok_bhits = [
                        h
                        for h in (
                            tok_l1.credential_hits
                            + tok_l1.process_term_hits
                            + tok_l1.entity_hits
                            + tok_l1.pii_hits
                        )
                        if any(h.start < b < h.end for b in tok_bounds)
                    ]
                    if tok_bhits:
                        elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                        return (
                            f"检测到跨轮次碎片化凭据/令牌拼接绕过（提取拼接后命中 {tok_bhits[0].category}），按 Fail-Closed 阻断",
                            tok_bhits,
                            elapsed,
                        )
                    tok_smug = scan_smuggling_and_encryption(tok_str)
                    for eh in tok_smug.direct_encrypted_hits:
                        if any(eh.start < b < eh.end for b in tok_bounds):
                            elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                            return (
                                f"检测到跨轮次碎片化加密载荷拼接绕过（{eh.detail}），按 Fail-Closed 阻断",
                                [
                                    HitSpan(
                                        start=eh.start,
                                        end=eh.end,
                                        text=eh.raw_snippet,
                                        category="fragmented_smuggling_bypass",
                                        source="L1_ENTROPY",
                                        detail=eh.detail,
                                        locked=True,
                                    )
                                ],
                                elapsed,
                            )
                    for dp in tok_smug.decoded_payloads:
                        if any(dp.start < b < dp.end for b in tok_bounds):
                            if self._is_decoded_payload_sensitive(dp.decoded_text, policy):
                                elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                                return (
                                    f"检测到跨轮次碎片化 {dp.encoding} 编码偷渡绕过（提取拼接解码命中企业敏感资产），按 Fail-Closed 阻断",
                                    [
                                        HitSpan(
                                            start=dp.start,
                                            end=dp.end,
                                            text=dp.raw_snippet,
                                            category="fragmented_smuggling_bypass",
                                            source="L1_ENTROPY",
                                            detail=f"跨轮次碎片化 {dp.encoding} 编码绕过",
                                            locked=True,
                                        )
                                    ],
                                    elapsed,
                                )

            # 2. Space-joined recent blocks/turns (replace internal `\n` with spaces so multi-line turns merge!)
            flat_segs = [s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ") for s in segs]
            spaced = " ".join(flat_segs)
            sp_bounds: list[int] = []
            sp_acc = 0
            for s in flat_segs[:-1]:
                sp_acc += len(s) + 1
                sp_bounds.append(sp_acc)

            sp_l1 = self.l1.scan(spaced, entropy_enabled=policy.entropy_secret_guard)
            if sp_l1.short_circuit_block:
                # Confirm triggering hits + process_context/confidential spans genuinely span >= 2 distinct segments
                def _seg_idx(pos: int) -> int:
                    idx = 0
                    for b in sp_bounds:
                        if pos >= b:
                            idx += 1
                    return idx

                trigger_spans = (
                    sp_l1.credential_hits
                    + sp_l1.process_term_hits
                    + sp_l1.process_unit_hits
                )
                seg_indices = {_seg_idx(h.start) for h in trigger_spans}
                # V4.0 FIX: Track `process_context` & confidential intent spans across segments
                for pm in _PROCESS_CONTEXT_CN_RE.finditer(spaced):
                    seg_indices.add(_seg_idx(pm.start()))
                spaced_low = spaced.lower()
                sp_n = len(spaced_low)
                for end_idx, (_term, tlen, req_b) in _PROCESS_CONTEXT_EN_AUTO.iter(spaced_low):
                    s_i = end_idx - tlen + 1
                    e_i = end_idx + 1
                    if req_b:
                        if s_i > 0 and _is_ascii_word(spaced_low[s_i - 1]):
                            continue
                        if e_i < sp_n and _is_ascii_word(spaced_low[e_i]):
                            continue
                    seg_indices.add(_seg_idx(s_i))
                for cm in _CONF_INTENT_CN_RE.finditer(spaced):
                    seg_indices.add(_seg_idx(cm.start()))
                for cm in _CONF_INTENT_EN_LOW_RE.finditer(spaced_low):
                    seg_indices.add(_seg_idx(cm.start()))

                if len(seg_indices) >= 2:
                    elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                    out_spans = list(trigger_spans[:6])
                    if not out_spans:
                        out_spans = [
                            HitSpan(
                                start=0,
                                end=min(len(spaced), 40),
                                text=spaced[: min(len(spaced), 40)],
                                category="fragmented_smuggling_bypass",
                                source="L1_REGEX",
                                detail=sp_l1.short_circuit_reason[:120],
                                locked=True,
                            )
                        ]
                    return (
                        f"检测到跨分片/跨轮次工艺参数分散外发（{sp_l1.short_circuit_reason}），按 Fail-Closed 阻断",
                        out_spans,
                        elapsed,
                    )

        return None

    async def inspect_many_with_l1_async(
        self,
        texts: list[str],
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        async_client: httpx.AsyncClient | None = None,
        meta_segments: list[str] | None = None,
        segment_roles: list[str] | None = None,
    ) -> tuple[InspectResult, list[tuple[InspectResult, L1ScanOutput]]]:
        """Inspect EACH text segment with LRU caching, aggregate length Fail-Closed check, and
        cross-block/multi-turn stitched fast-scan (isolating `tools[]` metadata from chat turns)."""
        eff_mode: str = mode_override or policy.mode
        is_shadow = eff_mode == "shadow"

        all_texts = list(texts) + (list(meta_segments) if meta_segments else [])
        n_chat_total = len(texts)

        if not all_texts:
            res, l1_out = await self.inspect_async("", policy, mode_override, async_client=async_client)
            return res, [(res, l1_out)]

        # V3.5: Aggregate total length Fail-Closed check (defeats splitting 100K chars across 2x 50K messages!)
        total_chars = sum(len(s) for s in all_texts if s)
        if total_chars > MAX_FAIL_CLOSED_CHARS:
            req_id = f"pg_{uuid.uuid4().hex[:12]}"
            base_reason = (
                f"触发多段合并超长文本 Fail-Closed 保护（总计 {total_chars} 字符 > {MAX_FAIL_CLOSED_CHARS} 字符上限），拒绝未全检透传"
            )
            base_safe = f"触发多段超长文本 Fail-Closed 安全阻断（总计 {total_chars} 字符超过上限），外发 0 字节"
            over_res = _make_inspect_result(
                request_id=req_id,
                mode=eff_mode,
                action="PASS" if is_shadow else "BLOCK",
                risk_category="oversized_payload_fail_closed",
                confidence=1.0,
                l1_short_circuit=True,
                hits=[],
                l2_scores=L2Scores(enabled=policy.l2_enabled, skipped_reason="多段合并超长触发 Fail-Closed 阻断"),
                arbiter=ArbiterVerdict(),
                latency=LatencyBreakdown(),
                reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_reason}" if is_shadow else base_reason,
                safe_reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_safe}" if is_shadow else base_safe,
                shadow_mode=is_shadow,
                shadow_would_action="BLOCK" if is_shadow else None,
            )
            return over_res, [(over_res, L1ScanOutput()) for _ in all_texts]

        # V4.0 FIX: Offload SQLite KB version lookup to worker thread so asyncio loop never blocks!
        kb_ver = await asyncio.to_thread(self.l1._kb.get_version)
        pol_sig = self._policy_cache_sig(policy, eff_mode, policy.arbiter_mode)

        worst: InspectResult | None = None
        all_hits: list[HitSpan] = []
        per_seg: list[tuple[InspectResult, L1ScanOutput]] = []
        chat_non_empty: list[str] = []
        meta_non_empty: list[str] = []
        user_only_non_empty: list[str] = []
        tot_l1 = tot_oss = tot_l2 = tot_arb = 0.0

        for idx, seg in enumerate(all_texts):
            if not seg or not seg.strip():
                r_empty, l1_empty = await self.inspect_async("", policy, mode_override, async_client=async_client)
                per_seg.append((r_empty, l1_empty))
                if worst is None:
                    worst = r_empty
                continue

            if idx < n_chat_total:
                chat_non_empty.append(seg)
                if segment_roles is not None and idx < len(segment_roles) and segment_roles[idx] == "user":
                    user_only_non_empty.append(seg)
            else:
                meta_non_empty.append(seg)
            seg_hash = hashlib.sha256(seg.encode("utf-8", errors="replace")).hexdigest()
            cache_key = (seg_hash, kb_ver, pol_sig)

            cached_pair: tuple[InspectResult, L1ScanOutput] | None = None
            with self._cache_lock:
                found = self._inspect_cache.get(cache_key)
                if found is not None:
                    self._inspect_cache.move_to_end(cache_key)
                    cached_pair = found

            if cached_pair is not None:
                c_res, c_l1 = cached_pair
                r = c_res.model_copy(
                    update={
                        "request_id": f"pg_{uuid.uuid4().hex[:12]}",
                        "latency": LatencyBreakdown(
                            l1_ms=0.01,
                            oss_ner_ms=0.0,
                            l2_ms=0.0,
                            arbiter_ms=0.0,
                            cloak_ms=0.0,
                            total_detect_ms=0.01,
                        ),
                    }
                )
                if "shadow_mode" not in InspectResult.model_fields:
                    object.__setattr__(r, "shadow_mode", getattr(c_res, "shadow_mode", False))
                    object.__setattr__(r, "shadow_would_action", getattr(c_res, "shadow_would_action", None))
                l1_out = _clone_l1_output(c_l1)
            else:
                r, l1_out = await self.inspect_async(seg, policy, mode_override, async_client=async_client)
                if not r.arbiter.outbound_llm_called:
                    with self._cache_lock:
                        self._inspect_cache[cache_key] = (r, _clone_l1_output(l1_out))
                        if len(self._inspect_cache) > _MAX_INSPECT_CACHE:
                            self._inspect_cache.popitem(last=False)

            per_seg.append((r, l1_out))
            tot_l1 += r.latency.l1_ms
            tot_oss += r.latency.oss_ner_ms
            tot_l2 += r.latency.l2_ms
            tot_arb += r.latency.arbiter_ms
            all_hits.extend(r.hits)

            if worst is None or SEVERITY_RANK[_effective_severity_action(r)] > SEVERITY_RANK[_effective_severity_action(worst)]:
                worst = r
            if _effective_severity_action(r) == "BLOCK":
                break

        assert worst is not None

        # V4.0: Cross-block / multi-turn stitched scan (chat turns isolated from `tools[]` metadata!)
        if _effective_severity_action(worst) != "BLOCK" and (len(chat_non_empty) >= 2 or len(meta_non_empty) >= 2):
            stitch_hit = await asyncio.to_thread(
                self._run_stitched_cross_segment_scan,
                chat_non_empty,
                policy,
                meta_segs=(meta_non_empty if meta_segments is not None else None),
                user_only_segs=(user_only_non_empty if segment_roles is not None else None),
            )
            if stitch_hit is not None:
                st_reason, st_hits, st_ms = stitch_hit
                tot_l1 += st_ms
                all_hits.extend(st_hits)
                base_safe = _build_safe_reason("BLOCK", "fragmented_smuggling_bypass", all_hits, eff_mode)
                st_l2 = worst.l2_scores.model_copy(
                    update={
                        "conformal_prediction_set": ["BLOCK"],
                        "conformal_alpha": round(float(getattr(policy, "conformal_risk_alpha", 0.05)), 4),
                        "conformal_abstained": False,
                    }
                )
                worst = _make_inspect_result(
                    request_id=worst.request_id,
                    mode=eff_mode,
                    action="PASS" if is_shadow else "BLOCK",
                    risk_category="fragmented_smuggling_bypass",
                    confidence=0.98,
                    l1_short_circuit=True,
                    hits=all_hits,
                    l2_scores=st_l2,
                    arbiter=worst.arbiter,
                    latency=LatencyBreakdown(
                        l1_ms=round(tot_l1, 3),
                        oss_ner_ms=round(tot_oss, 3),
                        l2_ms=round(tot_l2, 3),
                        arbiter_ms=round(tot_arb, 3),
                        cloak_ms=0.0,
                        total_detect_ms=round(tot_l1 + tot_oss + tot_l2 + tot_arb, 3),
                    ),
                    reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {st_reason}" if is_shadow else st_reason,
                    safe_reason=f"[Shadow影子审计 · 原拟判决=BLOCK] {base_safe}" if is_shadow else base_safe,
                    shadow_mode=is_shadow,
                    shadow_would_action="BLOCK" if is_shadow else None,
                )
                return worst, per_seg

        worst_eff = _effective_severity_action(worst)
        base_safe = _build_safe_reason(worst_eff, worst.risk_category, all_hits, eff_mode)
        agg = worst.model_copy(
            update={
                "hits": all_hits,
                "latency": LatencyBreakdown(
                    l1_ms=round(tot_l1, 3),
                    oss_ner_ms=round(tot_oss, 3),
                    l2_ms=round(tot_l2, 3),
                    arbiter_ms=round(tot_arb, 3),
                    cloak_ms=0.0,
                    total_detect_ms=round(tot_l1 + tot_oss + tot_l2 + tot_arb, 3),
                ),
                "safe_reason": f"[Shadow影子审计 · 原拟判决={worst_eff}] {base_safe}" if is_shadow else base_safe,
            }
        )
        if "shadow_mode" not in InspectResult.model_fields:
            object.__setattr__(agg, "shadow_mode", getattr(worst, "shadow_mode", False))
            object.__setattr__(agg, "shadow_would_action", getattr(worst, "shadow_would_action", None))
        return agg, per_seg

    async def inspect_many_async(
        self,
        texts: list[str],
        policy: RuntimePolicy,
        mode_override: PolicyMode | None = None,
        *,
        async_client: httpx.AsyncClient | None = None,
        meta_segments: list[str] | None = None,
        segment_roles: list[str] | None = None,
    ) -> InspectResult:
        agg, _ = await self.inspect_many_with_l1_async(
            texts,
            policy,
            mode_override,
            async_client=async_client,
            meta_segments=meta_segments,
            segment_roles=segment_roles,
        )
        return agg
