export type DecisionAction = 'PASS' | 'CLOAK' | 'BLOCK'
export type PolicyMode = 'shadow' | 'smart_cloak' | 'strict'
export type UpstreamMode = 'live' | 'mock'
export type OssNerBackend = 'off' | 'builtin_zero_shot' | 'presidio' | 'gliner_onnx'
export type ArbiterMode = 'off' | 'deterministic_local' | 'llm_skeleton'
export type NumericCloakProfile = 'auto_intent' | 'same_magnitude' | 'tier_symbolic' | 'wide_anonymous'
export type MultimodalImageGuard = 'audit' | 'block' | 'allow'
export type ClientOs = 'macos' | 'windows' | 'linux'

export interface AuthStatusResponse {
  auth_required: boolean
  authenticated: boolean
  client_is_loopback: boolean
}

export interface HitSpan {
  start: number
  end: number
  text: string
  category: string
  source: 'L1_AC' | 'L1_REGEX' | 'L1_ENTROPY' | 'OSS_NER' | 'L2_SEMANTIC' | 'SKELETON_ARBITER'
  detail: string
  locked?: boolean
}

export interface L2Scores {
  enabled: boolean
  skipped_reason: string
  coverage_mode?: string
  windows_scanned?: number
  windows_total?: number
  process_block_sim: number
  sensitive_cloak_sim: number
  public_whitelist_sim: number
  margin_block: number
  margin_cloak: number
  whitened_margin_block?: number
  whitened_margin_cloak?: number
  conformal_prediction_set?: DecisionAction[]
  conformal_alpha?: number
  conformal_abstained?: boolean
  top_matched_prototype: string
  top_public_match: string
}

export interface ArbiterVerdict {
  enabled: boolean
  mode: ArbiterMode
  skeleton_preview: string
  base_action: DecisionAction
  final_action: DecisionAction
  escalated: boolean
  locked_token_count: number
  gray_candidate_count: number
  released_gray_tokens: string[]
  hallucination_overrides_blocked: number
  outbound_llm_called?: boolean
  arbiter_ms: number
  reason: string
}

export interface LatencyBreakdown {
  l1_ms: number
  oss_ner_ms?: number
  l2_ms: number
  arbiter_ms?: number
  cloak_ms: number
  total_detect_ms: number
}

export interface CostComparison {
  gateway_cost_per_1k_usd: number
  llm_guard_cost_per_1k_usd: number
  savings_pct: number
}

export interface InspectResult {
  request_id: string
  mode: PolicyMode
  action: DecisionAction
  risk_category: string
  confidence: number
  l1_short_circuit: boolean
  hits: HitSpan[]
  l2_scores: L2Scores
  arbiter?: ArbiterVerdict
  latency: LatencyBreakdown
  cost_comparison?: CostComparison
  reason: string
  safe_reason?: string
  shadow_mode?: boolean
  shadow_would_action?: DecisionAction | null
}

export interface CloakMappingItem {
  kind: 'entity' | 'numeric' | 'symbolic' | 'fpe'
  original: string
  cloaked: string
  unit: string
  factor: number | null
  category: string
  tier_label?: string
}

export interface CloakedRequestPayload {
  cloaked_text: string
  scale_factor: number | null
  mappings: CloakMappingItem[]
  upstream_mode: string
  numeric_profile?: NumericCloakProfile
  effective_profile?: 'wide_anonymous' | 'same_magnitude' | 'tier_symbolic'
  magnitude_tier?: string
  reporting_intent?: boolean
  privacy_budget_escalated?: boolean
  privacy_budget_max_exposures?: number
  privacy_budget_limit?: number
  public_anchor_escalated?: boolean
  fpe_token_count?: number
}

export interface RestoreTrace {
  kind:
    | 'entity'
    | 'exact_anchor'
    | 'derived_numeric'
    | 'symbolic_slot'
    | 'fpe'
    | 'external_unscaled_warning'
  cloaked_text: string
  restored_text: string
  factor: number | null
  formula: string
  error_bound?: number | null
}

export interface RestoreVerification {
  verified: boolean
  warning?: string
  residual_tokens: string[]
  checked_anchors: number
  input_symbolic_slots?: string[]
  upstream_referenced_symbolic_slots?: string[]
  unreferenced_optional_slots?: string[]
  unrestored_symbolic_slots?: string[]
  symbolic_slots_missing?: string[]
}

export interface ConsoleDonePayload {
  request_id?: string
  restore_count?: number
  unique_restore_count?: number
  restore_verification?: RestoreVerification
  restoration_integrity?: boolean | Record<string, unknown>
  upstream_mode?: string
  upstream_status?: 'ok' | 'error' | 'symbolic_slot_ignored' | string
  upstream_error?: string | null
  upstream_ms?: number
  raw_chars?: number
  restored_chars?: number
  symbolic_slots_expected?: string[]
  input_symbolic_slots?: string[]
  upstream_referenced_symbolic_slots?: string[]
  unreferenced_optional_slots?: string[]
  symbolic_slots_restored?: string[]
  symbolic_slots_missing?: string[]
  conformal_prediction_set?: DecisionAction[]
  conformal_abstained?: boolean
  privacy_budget_escalated?: boolean
  privacy_budget_max_exposures?: number
  public_anchor_escalated?: boolean
  fpe_token_count?: number
}

export interface ConsoleHistoryTurn {
  role: 'user' | 'assistant'
  content: string
}

export interface PolicyConfig {
  mode: PolicyMode
  upstream_mode: UpstreamMode
  upstream_base_url: string
  upstream_model: string
  has_live_api_key: boolean
  l2_enabled: boolean
  l2_block_sim_threshold: number
  l2_block_margin_threshold: number
  l2_cloak_sim_threshold: number
  l2_cloak_margin_threshold: number
  l2_public_alpha: number
  oss_ner_backend?: OssNerBackend
  entropy_secret_guard?: boolean
  arbiter_mode?: ArbiterMode
  numeric_cloak_profile?: NumericCloakProfile
  multimodal_image_guard?: MultimodalImageGuard
  conformal_risk_alpha?: number
  cross_session_budget_limit?: number
  fpe_enabled?: boolean
}

export interface HealthResponse {
  status: string
  kb_entries?: number
  demo_video_available?: boolean
  version?: string
  [key: string]: unknown
}

export interface AuditHitSummaryItem {
  category?: string
  source?: string
  detail?: string
  text?: string
  locked?: boolean
  [key: string]: unknown
}

export interface AuditRecord {
  id: string
  timestamp: string
  session_id: string
  mode: string
  action: DecisionAction
  risk_category: string
  l1_ms: number
  l2_ms: number
  cloak_ms: number
  total_detect_ms: number
  upstream_mode: string
  prompt_preview: string
  cloaked_preview: string
  hit_count: number
  restore_count: number
  hits_summary?: AuditHitSummaryItem[]
  shadow_would_action?: string | null
  prev_hash?: string
  row_hash?: string
}

export interface AuditHashChainVerifyResponse {
  valid: boolean
  total_rows: number
  head_hash: string
  broken_row_id: string | null
  verified_at: string
  detail?: string
}

export interface ShadowSummaryResponse {
  shadow_total: number
  would_block: number
  would_cloak: number
  would_pass: number
  recent_shadow_rate: number
}

export interface PublicEntitiesResponse {
  entities: string[]
  custom_entities?: string[]
  total: number
}

export interface PrivacyBudgetStatusResponse {
  tracked_roots: number
  escalated_roots: number
  budget_limit: number
  auto_papillon_upgrades: number
  zero_plaintext_hmac: boolean
}

export interface ConformalAlphaEntry {
  alpha: number
  target_coverage: number
  quantile: number
  empirical_coverage?: number
  abstention_rate?: number
  avg_set_size?: number
  ood_empirical_coverage?: number
  ood_empirical_fn_rate?: number
  ood_abstention_rate?: number
  full_pipeline_ood_coverage?: number
  full_pipeline_ood_fn_rate?: number
  post_arbiter_fn_rate?: number
  class_conditional_coverage?: Record<string, number>
}

export interface ConformalCalibrationResponse {
  method?: string
  calibration_n?: number
  active_alpha?: number
  mondrian_enabled?: boolean
  class_conditional_coverage?: Record<string, number>
  ood_disclaimer?: string
  points: ConformalAlphaEntry[]
}

export interface AuditLogQuery {
  limit?: number
  action?: string
  q?: string
  risk_category?: string
  offset?: number
}

export interface AuditMetrics {
  total_requests: number
  pass_count: number
  cloak_count: number
  block_count: number
  total_restorations: number
  p50_detect_ms: number
  p95_detect_ms: number
  avg_l1_ms: number
  avg_l2_ms: number
}

export interface KBEntry {
  id: string
  category: string
  text: string
  note: string
}

export interface KBReloadStats {
  l1_reload_ms: number
  l2_reload_ms: number
  total_reload_ms: number
}

export interface RulePackOverlayItem {
  pack_id: string
  filename: string
  mode: 'extend' | 'replace'
  description?: string
  yaml_text: string
  added_at?: string
}

export interface RulePackSnapshotResponse {
  pack_ids: string[]
  default_pack_file: string
  default_yaml_source: string
  active_overlays: RulePackOverlayItem[]
  counts: {
    process_cn: number
    process_en: number
    finance_cn: number
    finance_en: number
    lexical_cues: number
    pub_rep: number
    pub_fin: number
    en_ctx_tags: number
  }
  sections?: {
    process_context_cn_regex_terms: string[]
    process_context_en_terms: [string, boolean][]
    internal_finance_en_terms: string[]
    fin_cn: string[]
    pub_rep: string[]
    pub_fin?: string[]
    lexical_risk_cues: string[]
  }
  sample_overlay_yaml: string
}

export interface RulePackMutationResponse {
  status: string
  reload_ms: number
  overlay?: RulePackOverlayItem
  removed?: string
  snapshot: RulePackSnapshotResponse
}

export interface OssNerBackendInfo {
  available: boolean
  version?: string | null
  loaded?: boolean
  last_error?: string | null
  latency_budget_ms: string
  description: string
}

export interface EnginesStatusResponse {
  l0_deterministic: {
    enabled: boolean
    entropy_secret_guard: boolean
    validators: string[]
  }
  oss_ner: {
    active_backend: OssNerBackend
    backends: Record<string, OssNerBackendInfo>
  }
  l2_semantic: {
    enabled: boolean
    model: string
    block_sim_threshold?: number
    cloak_sim_threshold?: number
  }
  skeleton_arbiter: {
    mode: ArbiterMode
    monotonic_security: boolean
    zero_exposure_skeleton: boolean
    zero_egress_on_block?: boolean
    can_downgrade_l0_lock: boolean
  }
  conformal_cloak?: {
    numeric_cloak_profile: NumericCloakProfile
    supported_profiles: string[]
    tier_guard_enabled: boolean
    papillon_symbolic_delegation: boolean
  }
  mcp: {
    protocol_version: string
    http_endpoint: string
    stdio_command: string
    tools: string[]
    resources?: string[]
    allowed_roots?: string[]
  }
}

export interface ToolSnippet {
  id: string
  name: string
  protocol: string
  config_file: string
  snippet: string
  note: string
}

export interface SnippetsResponse {
  base_url: string
  mcp_http_url: string
  openai_base_url: string
  anthropic_base_url: string
  os?: ClientOs
  tools: ToolSnippet[]
}

export interface DocCloakResponse {
  action?: DecisionAction
  is_error?: boolean
  detail?: string
  filename: string
  cloaked_filename?: string
  file_format?: string
  segments_scanned?: number
  session_id?: string
  restore_token?: string
  scale_factor?: number | null
  effective_profile?: string
  magnitude_tier?: string
  mapping_count?: number
  preview_original?: string
  preview_cloaked?: string
  content_type?: string
  cloaked_base64?: string
  cloak_ms?: number
  reason?: string
  latency?: { total_detect_ms?: number }
  http_status?: number
}
