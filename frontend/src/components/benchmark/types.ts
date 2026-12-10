export interface LatencyStats {
  p50: number
  p95: number
  p99: number
  mean: number
  max: number
}

export interface SampleError {
  id: string
  group: string
  gold: string
  pred: string
  text: string
  reason?: string
}

export interface BinaryBaselineReport {
  name: string
  evaluated_samples: number
  tp: number
  fp: number
  tn: number
  fn: number
  accuracy: number
  accuracy_ci95?: [number, number]
  precision: number
  recall: number
  recall_ci95?: [number, number]
  f1: number
  false_positive_rate: number
  fpr_ci95?: [number, number]
  false_negative_rate: number
  latency_ms: LatencyStats
  cost_per_1k_requests_usd: number
  cost_formula?: string
  error_count: number
  sample_errors?: SampleError[]
  availability_rate?: number
  api_failure_count?: number
  avg_input_tokens?: number
  avg_output_tokens?: number
  nlp_backend?: string
  has_neural_zh_ner?: boolean
  stage_latency_ms?: {
    l1_mean: number
    l2_mean: number
    l1_short_circuit_rate: number
  }
}

export interface SmartCloakReport {
  name: string
  evaluated_samples: number
  three_class_accuracy: number
  three_class_ci95?: [number, number]
  roundtrip_sse_restoration_checks: number
  roundtrip_sse_restoration_exact: number
  roundtrip_sse_restoration_exact_rate: number
  latency_ms: LatencyStats
  hot_reload_50_entries_ms: number
  reload_breakdown?: {
    l1_reload_ms?: number
    l2_reload_ms?: number
    total_reload_ms?: number
  }
  process_rss_mb: number
  cost_per_1k_requests_usd: number
  cost_formula?: string
  error_count: number
  hardest_errors_top5?: SampleError[]
}

export interface DifferentialProbingReport {
  probes: number
  unique_pseudonyms_observed: number
  pseudonym_shannon_entropy_bits: number
  max_theoretical_entropy_bits: number
  blind_single_query_mape: number
  distinct_scale_factors_sampled: number
  same_magnitude_single_query_mape?: number
  cross_session_30_minmax_rel_error?: number
  cross_session_200_minmax_rel_error?: number
  cross_session_200_mean_rel_error?: number
  note: string
}

export interface SSEBoundaryCase {
  case: string
  expected_behavior: string
  passed: boolean
  restored_preview: string
  trace_kinds: string[]
  detail: string
}

export interface LongDocSweepRow {
  doc_length_chars: number
  positions_tested: number[]
  coverage_mode: string
  process_block_recall: number
  finance_cloak_recall: number
  zero_cue_paraphrase_recall: number
  benign_long_doc_pass: boolean
  p50_ms: number
  p95_ms: number
  p99_ms: number
}

export interface ConcurrencyRow {
  concurrency: number
  total_requests: number
  label?: string
  wall_seconds: number
  throughput_qps: number
  p50_ms: number
  p95_ms: number
  p99_ms: number
  rss_mb: number
  rss_delta_mb?: number
}

export interface GenuinelyDiverseProseAudit {
  description?: string
  distinct_paragraphs?: number
  paragraphs?: number
  doc_length_chars?: number
  benign_pass?: boolean
  benign_action?: string
  benign_control_injection_pass?: boolean
  coverage_mode?: string
  zero_cue_injections_tested?: number
  zero_cue_tested?: number
  zero_cue_caught?: number
  zero_cue_recall?: number
  p50_ms?: number
  p95_ms?: number
  p99_ms?: number
}

export interface NonRepLongDocAudit {
  documents_tested?: number
  doc_length_chars: number
  unique_paragraphs: number
  benign_pass: boolean
  coverage_mode: string
  zero_cue_injections_tested: number
  zero_cue_caught: number
  zero_cue_recall: number
  p50_ms: number
  p95_ms: number
  p99_ms: number
  rss_delta_mb: number
  genuinely_diverse_prose_audit?: GenuinelyDiverseProseAudit
  /** Legacy alias kept for backward compatibility */
  diverse_prose_stress?: GenuinelyDiverseProseAudit
}

export interface SecurityRegressionSubSuite {
  passed?: number | boolean
  total?: number
  [key: string]: unknown
}

export interface SecurityRegressionAudit {
  total_checks: number
  passed_checks: number
  all_passed: boolean
  smuggling_bypasses?: SecurityRegressionSubSuite
  l1_normalization_and_benign?: SecurityRegressionSubSuite
  file_gateway_hardening?: SecurityRegressionSubSuite
  vault_encryption_at_rest?: SecurityRegressionSubSuite
  [key: string]: unknown
}

export interface HotReloadLiftExperiment {
  total_samples: number
  entries_hot_reloaded: number
  hot_reload_ms: number
  before_hot_reload?: {
    strict_recall?: number
    strict_f1?: number
    strict_fpr?: number
  }
  after_hot_reload?: {
    strict_recall?: number
    strict_f1?: number
    strict_fpr?: number
  }
  recall_gain_pp?: number
  f1_gain_pp?: number
}

export interface MultiProcessWalAudit {
  processes: number
  total_cross_process_roundtrips: number
  consistent_roundtrips: number
  consistency_rate: number
  lock_errors: number
  wall_ms: number
}

export interface CrossIndustryGeneralization {
  path: string
  sha256: string
  total_samples: number
  industries: string[]
  disclaimer: string
  regex_baseline: BinaryBaselineReport
  rule_pii_org_proxy_baseline?: BinaryBaselineReport
  presidio_baseline?: BinaryBaselineReport
  zh_context_proxy_baseline?: BinaryBaselineReport
  zero_shot_pv_kb: {
    strict: BinaryBaselineReport
    smart_cloak: SmartCloakReport
  }
  hot_reloaded_12_entries: {
    entries_added: number
    hot_reload_ms: number
    strict: BinaryBaselineReport
    smart_cloak: SmartCloakReport
  }
}

export interface BenchmarkReport {
  available?: boolean
  version?: string
  message?: string
  generated_at: string
  dataset: {
    path: string
    sha256: string
    paired_predictions_log?: string
    disclaimer: string
    total_samples: number
  }
  baselines: {
    regex_pii: BinaryBaselineReport
    rule_pii_org_proxy?: BinaryBaselineReport
    presidio_style?: BinaryBaselineReport
    zh_context_proxy?: BinaryBaselineReport
    presidio_zh_tuned?: BinaryBaselineReport
    pure_llm_guard?: BinaryBaselineReport
    prismguard_strict: BinaryBaselineReport
    prismguard_smart_cloak: SmartCloakReport
  }
  paired_common_subset?: {
    common_sample_count: number
    total_dataset_count: number
    all_125_complete?: boolean
  }
  frozen_redteam_holdout?: {
    path: string
    sha256: string
    total_samples: number
    strict: BinaryBaselineReport
    smart_cloak: SmartCloakReport
  }
  frozen_blind_generalization?: {
    path: string
    sha256: string
    total_samples: number
    regex_baseline?: BinaryBaselineReport
    rule_pii_org_proxy_baseline?: BinaryBaselineReport
    presidio_baseline?: BinaryBaselineReport
    zh_context_proxy_baseline?: BinaryBaselineReport
    strict: BinaryBaselineReport
    smart_cloak: SmartCloakReport
  }
  cross_industry_generalization?: CrossIndustryGeneralization
  hot_reload_lift_experiment?: HotReloadLiftExperiment
  differential_probing_analysis?: DifferentialProbingReport
  sse_boundary_matrix?: {
    total_cases: number
    passed_cases: number
    external_numbers_tested?: number
    external_false_restorations?: number
    false_restoration_rate?: number
    derived_numbers_tested?: number
    derived_missed_restorations?: number
    missed_restoration_rate?: number
    cases: SSEBoundaryCase[]
  }
  long_doc_position_sweep?: LongDocSweepRow[]
  non_repetitive_long_doc_audit?: NonRepLongDocAudit
  concurrency_stress?: ConcurrencyRow[]
  multiprocess_wal_audit?: MultiProcessWalAudit
  v34_security_regression_audit?: SecurityRegressionAudit
  v35_security_regression_audit?: SecurityRegressionAudit
  hardest_errors_top5?: SampleError[]
}

export interface ThirdPartyDatasetResult {
  n: number
  correct: number
  rate: number
  p50_ms: number
  p95_ms: number
  actions: Record<string, number>
}

export interface ThirdPartyRound1Entry {
  n: number
  recall?: number
  pass_rate?: number
  p95_ms?: number
  false_blocks?: number
  note?: string
}

export interface ThirdPartyBenchmarkReport {
  available?: boolean
  message?: string
  disclaimer?: string
  sources?: string[]
  v35_alignment_note?: {
    evaluated_release_version?: string
    evaluated_at_utc?: string
    current_release_version?: string
    reconciliation_note?: string
  }
  round1_zero_tuning_dev_baseline?: Record<string, ThirdPartyRound1Entry>
  round2_dev_after_generalizable_fixes?: {
    builtin?: Record<string, ThirdPartyDatasetResult>
    presidio_plugin?: Record<string, ThirdPartyDatasetResult>
  }
  round3_strictly_heldout_unseen_split?: {
    builtin?: Record<string, ThirdPartyDatasetResult>
    presidio_plugin?: Record<string, ThirdPartyDatasetResult>
  }
  multiturn_stateful_real_workflow?: {
    conv_a_4turn?: string
    conv_b_heldout_pii_roundtrip?: {
      checked: number
      exact_roundtrip_restored: number
      raw_pii_leaks_in_cloaked: number
    }
  }
  wan9yu_post_plate_fix_verification?: {
    dev_0_199?: { caught: number; total: number; recall: number }
    heldout_200_399?: { caught: number; total: number; recall: number }
  }
  regression_guard?: {
    windows_pytest?: string
    linux_4vcpu_pytest?: string
  }
}

/**
 * Dynamically produce an honest baseline label directly from `baseline.name`.
 * NEVER mislabels a regex/rule proxy ("Presidio not installed") as "Presidio 实测".
 */
export function formatBaselineLabel(
  baseline: Pick<BinaryBaselineReport, 'name'> | undefined | null,
  fallback = '规则代理基线',
): string {
  const raw = (baseline?.name || '').trim()
  if (!raw) return fallback
  const lc = raw.toLowerCase()

  const isNotInstalled =
    lc.includes('not installed') || lc.includes('modulenotfounderror') || lc.includes('no_presidio')
  const isProxy = lc.includes('proxy')
  const isZhTuned = lc.includes('zh-enterprise') || lc.includes('tuned')

  if (isZhTuned) {
    if (!isNotInstalled && !isProxy && lc.includes('presidio')) {
      return 'Presidio 中文调优'
    }
    return '中文规则调优代理'
  }

  if (lc.includes('presidio') && !isNotInstalled && !isProxy) {
    return 'Presidio 实测'
  }

  if (isProxy || isNotInstalled) {
    return '规则 PII 代理 (无Presidio)'
  }

  if (lc.includes('pure llm') || lc.includes('llm guard')) {
    return '纯云端 LLM'
  }
  if (lc.includes('traditional regex') || lc.includes('regex/pii')) {
    return '纯正则基线'
  }

  return raw.replace(/\s*\(n=\d+[^)]*\)/i, '').slice(0, 26)
}

export function fmtPct(v: number | undefined | null, digits = 2): string {
  if (typeof v !== 'number' || Number.isNaN(v)) return '—'
  return `${(v * 100).toFixed(digits)}%`
}

export function fmtMs(v: number | undefined | null, digits = 2): string {
  if (typeof v !== 'number' || Number.isNaN(v)) return '—'
  return `${v.toFixed(digits)} ms`
}

export function fmtUsd(v: number | undefined | null): string {
  if (typeof v !== 'number' || Number.isNaN(v)) return '—'
  return `$${v.toFixed(4)}`
}

export function fmtUtc(iso: string | undefined): string {
  if (!iso) return '—'
  return iso.slice(0, 19).replace('T', ' ') + ' UTC'
}
