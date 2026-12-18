"""Confidential intent, corporate espionage, public-entity decoupling, and InspectResult helpers."""

from __future__ import annotations

import re
from typing import Any

import ahocorasick

from app.engine.l1_scanner import (
    L1ScanOutput,
    _build_md_cjk_canon_with_map,
    _strip_zw_with_map,
)
from app.engine.oss_detectors import (
    _DIRECT_PERSONAL_MSG_RE,
    _PERSONAL_RECORD_CUE_RE,
    _PRESIDIO_CONFIDENTIAL_INTENT_RE,
    _PRESIDIO_PUBLIC_FIN_QA_RE,
    is_english_dominant_text,
)
from app.engine.public_entities import is_public_entity
from app.schemas import (
    ArbiterVerdict,
    DecisionAction,
    HitSpan,
    InspectResult,
    L2Scores,
    LatencyBreakdown,
)

# Short (<16 char) explicit confidential/secret cues that unlock L2 cloak down to >=6 chars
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

# Corporate espionage / secret M&A / layoffs / unannounced restructuring (V4.0: escalates directly to BLOCK!)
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
_LONG_DOC_CN_ESP_FAST_KWS: tuple[str, ...] = (
    "绝密", "机密", "秘密", "未公开", "未披露", "未公告", "公告前",
    "禁止外传", "严禁外传", "还没对外", "尚未对外", "股票停牌",
    "裁员", "裁撤", "裁减", "人力优化", "停产", "搬迁", "收购", "并购",
)
_LONG_DOC_EN_ESP_FAST_KWS: tuple[str, ...] = (
    "confidential", "laying off", "layoff", "acquisition", "acquire",
    "m&a", "merger", "term sheet", "pre-announcement", "restructuring",
    "unannounced", "plant closure", "factory shutdown", "relocat",
)
# Explicit top-secret/prohibition banner cues that must NEVER degrade to partial-ID CLOAK when no financial calc exists
_STRICT_PROSE_SECRECY_BANNER_RE = re.compile(
    r"(?:【(?:绝密|内部机密|机密|高度机密)[^】]{0,16}】|绝密[^\n]{0,12}(?:禁止外传|严禁外传|公告前)|"
    r"(?i:\b(?:strictly\s+confidential|hr\s+eyes\s+only|top\s+secret|board\s+eyes\s+only)\b))"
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


def _has_non_public_intent(s: str) -> bool:
    for _ in _NON_PUBLIC_INTENT_CN_AUTO.iter(s):
        return True
    if _HAS_ASCII_WORD5_RE.search(s) and _NON_PUBLIC_INTENT_EN_LOW_RE.search(s.lower()):
        return True
    return False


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
    doc_has_cls_cn = has_non_ascii and bool(_CORP_ESPIONAGE_CLASS_CN_RE.search(canon_text))
    doc_has_cls_en = bool(_CORP_ESPIONAGE_CLASS_EN_LOW_RE.search(low))
    if not doc_has_cls_cn and not doc_has_cls_en:
        return False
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


def _evaluate_text_signals(text: str, l1_out: L1ScanOutput) -> tuple[int, bool, bool, bool]:
    """Compute `(clean_len, has_short_secret_cue, has_non_public_intent, has_corp_espionage)` with long-doc fast path."""
    if len(text) <= 512:
        canon_text = _canonical_text(text)
        return (
            len(canon_text.strip()),
            bool(_SHORT_SECRET_CUE_RE.search(canon_text)),
            _has_non_public_intent(canon_text),
            _has_corp_espionage_signal(canon_text, l1_out.has_public_exempt_cue, l1_out.para_public_exempt_spans),
        )

    clean_len = len(text.strip())
    has_non_public_intent = _has_non_public_intent(text)
    low_t = text.lower() if _HAS_ASCII_WORD5_RE.search(text) else ""
    has_cn_esp_cue = any(kw in text for kw in _LONG_DOC_CN_ESP_FAST_KWS) or (
        any(ch in text for ch in ("*", "_", "~", "`", "\u200b"))
        and any(ch in text for ch in ("绝", "机", "秘", "内", "裁", "购"))
    )
    has_en_esp_cue = bool(low_t) and any(kw in low_t for kw in _LONG_DOC_EN_ESP_FAST_KWS)
    if has_cn_esp_cue or has_en_esp_cue:
        canon_text = _canonical_text(text)
        has_corp_espionage = _has_corp_espionage_signal(
            canon_text, l1_out.has_public_exempt_cue, l1_out.para_public_exempt_spans
        )
    else:
        has_corp_espionage = False
    return clean_len, False, has_non_public_intent, has_corp_espionage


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
    return sum(1 for pat in _ENCYC_MARKER_RES if pat.search(text)) >= 2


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
    """Construct InspectResult compatibly across schema versions."""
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
        "shadow_mode": shadow_mode,
        "shadow_would_action": shadow_would_action,
    }
    try:
        return InspectResult(**kwargs)
    except Exception:
        return InspectResult.model_construct(**kwargs)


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
