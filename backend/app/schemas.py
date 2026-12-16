"""Shared Pydantic schemas for PrismGuard Gateway."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


DecisionAction = Literal["PASS", "CLOAK", "BLOCK"]
PolicyMode = Literal["shadow", "strict", "smart_cloak"]
OssNerBackend = Literal["off", "builtin_zero_shot", "presidio", "gliner_onnx"]
ArbiterMode = Literal["off", "deterministic_local", "llm_skeleton"]
NumericCloakProfile = Literal["auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"]
PapillonRatioMode = Literal["exact", "band"]
MultimodalImageGuard = Literal["audit", "block", "allow"]
KBCategory = Literal[
    "process_term",
    "customer_entity",
    "project_code",
    "finance_trigger",
    "process_prototype",
    "sensitive_prototype",
    "public_whitelist",
]


class HitSpan(BaseModel):
    start: int
    end: int
    text: str
    category: str
    source: Literal["L1_AC", "L1_REGEX", "L1_ENTROPY", "OSS_NER", "L2_SEMANTIC", "SKELETON_ARBITER"]
    detail: str = ""
    locked: bool = False  # True = L0 hard-locked; NO LLM arbiter may ever unlock or downgrade
    meta: dict[str, Any] = Field(default_factory=dict, exclude=True)


class L2Scores(BaseModel):
    enabled: bool = True
    skipped_reason: str = ""
    coverage_mode: str = "full_windows"
    windows_scanned: int = 0
    windows_total: int = 0
    process_block_sim: float = 0.0
    sensitive_cloak_sim: float = 0.0
    public_whitelist_sim: float = 0.0
    margin_block: float = 0.0
    margin_cloak: float = 0.0
    whitened_margin_block: float = 0.0
    whitened_margin_cloak: float = 0.0
    conformal_prediction_set: list[DecisionAction] = Field(default_factory=list)
    conformal_alpha: float = 0.05
    conformal_abstained: bool = False
    top_matched_prototype: str = ""
    top_public_match: str = ""
    # Independent branch public similarities used by PolicyDecisionEngine/ConformalCalibrator (excluded from external JSON)
    block_public_sim: float | None = Field(default=None, exclude=True)
    cloak_public_sim: float | None = Field(default=None, exclude=True)


class ArbiterVerdict(BaseModel):
    enabled: bool = False
    mode: ArbiterMode = "off"
    skeleton_preview: str = ""
    base_action: DecisionAction = "PASS"
    final_action: DecisionAction = "PASS"
    escalated: bool = False
    locked_token_count: int = 0
    gray_candidate_count: int = 0
    released_gray_tokens: list[str] = Field(default_factory=list)
    hallucination_overrides_blocked: int = 0
    outbound_llm_called: bool = False
    arbiter_ms: float = 0.0
    reason: str = ""


class LatencyBreakdown(BaseModel):
    l1_ms: float = 0.0
    oss_ner_ms: float = 0.0
    l2_ms: float = 0.0
    arbiter_ms: float = 0.0
    cloak_ms: float = 0.0
    total_detect_ms: float = 0.0


class InspectResult(BaseModel):
    request_id: str
    mode: PolicyMode
    action: DecisionAction
    risk_category: str = "benign"
    confidence: float = 0.0
    l1_short_circuit: bool = False
    hits: list[HitSpan] = Field(default_factory=list)
    l2_scores: L2Scores = Field(default_factory=L2Scores)
    arbiter: ArbiterVerdict = Field(default_factory=ArbiterVerdict)
    latency: LatencyBreakdown = Field(default_factory=LatencyBreakdown)
    reason: str = ""
    safe_reason: str = ""  # Zero-leak summary with NO raw secret/parameter values echoed
    shadow_mode: bool = False
    shadow_would_action: DecisionAction | None = None


class CloakMappingItem(BaseModel):
    kind: Literal["entity", "numeric", "symbolic", "fpe"]
    original: str
    cloaked: str
    unit: str = ""
    factor: float | None = None
    category: str = ""
    tier_label: str = ""


class CloakResult(BaseModel):
    session_id: str
    scale_factor: float | None = None
    cloaked_text: str
    mappings: list[CloakMappingItem] = Field(default_factory=list)
    active_currency_scaled: bool = False
    numeric_profile: NumericCloakProfile = "wide_anonymous"
    effective_profile: Literal["wide_anonymous", "same_magnitude", "tier_symbolic"] = "wide_anonymous"
    magnitude_tier: str = ""
    reporting_intent: bool = False
    privacy_budget_escalated: bool = False
    privacy_budget_max_exposures: int = 0
    privacy_budget_limit: int = 3
    public_anchor_escalated: bool = False
    fpe_token_count: int = 0
    cloak_ms: float = 0.0


class RestoreTrace(BaseModel):
    kind: Literal["entity", "exact_anchor", "derived_numeric", "symbolic_slot", "fpe", "external_unscaled_warning"]
    cloaked_text: str
    restored_text: str
    factor: float | None = None
    formula: str = ""
    error_bound: float | None = None


class KBEntry(BaseModel):
    id: str
    category: KBCategory
    text: str
    note: str = ""


class KBCreateRequest(BaseModel):
    category: KBCategory
    text: str
    note: str = ""


class PolicyUpdateRequest(BaseModel):
    mode: PolicyMode | None = None
    upstream_mode: Literal["live", "mock"] | None = None
    upstream_model: str | None = None
    l2_enabled: bool | None = None
    l2_block_sim_threshold: float | None = Field(default=None, ge=0.2, le=0.95)
    l2_block_margin_threshold: float | None = Field(default=None, ge=-0.2, le=0.5)
    l2_cloak_sim_threshold: float | None = Field(default=None, ge=0.2, le=0.95)
    l2_cloak_margin_threshold: float | None = Field(default=None, ge=-0.2, le=0.5)
    l2_public_alpha: float | None = Field(default=None, ge=0.1, le=2.0)
    oss_ner_backend: OssNerBackend | None = None
    entropy_secret_guard: bool | None = None
    arbiter_mode: ArbiterMode | None = None
    numeric_cloak_profile: NumericCloakProfile | None = None
    papillon_ratio_mode: PapillonRatioMode | None = None
    multimodal_image_guard: MultimodalImageGuard | None = None
    conformal_risk_alpha: float | None = Field(default=None, ge=0.005, le=0.25)
    cross_session_budget_limit: int | None = Field(default=None, ge=0, le=50)
    fpe_enabled: bool | None = None


class ConsoleStreamRequest(BaseModel):
    prompt: str
    session_id: str | None = None
    mode: PolicyMode | None = None
    upstream_mode: Literal["live", "mock"] | None = None
    system_prompt: str | None = None
    numeric_profile: NumericCloakProfile | None = None
    history: list[dict[str, str]] = Field(default_factory=list)
    restore_token: str | None = None


class DirectInspectRequest(BaseModel):
    text: str
    mode: PolicyMode | None = None
    arbiter_mode: ArbiterMode | None = None
    simulate_hallucination_unlock: bool = False


class DirectCloakRequest(BaseModel):
    text: str
    session_id: str | None = None
    mode: PolicyMode | None = None
    numeric_profile: NumericCloakProfile | None = None
    restore_token: str | None = None


class DirectRestoreRequest(BaseModel):
    text: str
    session_id: str
    restore_token: str | None = None


class DocumentCloakInlineRequest(BaseModel):
    filename: str = "sample.csv"
    content_text: str
    session_id: str | None = None
    mode: PolicyMode | None = None
    numeric_profile: NumericCloakProfile | None = None
    restore_token: str | None = None


class AuditRecord(BaseModel):
    id: str
    timestamp: str
    session_id: str
    mode: str
    action: str
    risk_category: str
    l1_ms: float
    l2_ms: float
    cloak_ms: float
    total_detect_ms: float
    upstream_mode: str
    prompt_preview: str
    cloaked_preview: str
    hit_count: int
    restore_count: int
    hits_summary: list[dict[str, Any]] = Field(default_factory=list)
    shadow_would_action: str = ""
    prev_hash: str = ""
    row_hash: str = ""
