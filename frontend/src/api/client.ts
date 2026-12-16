import {
  ArbiterMode,
  AuditHashChainVerifyResponse,
  AuditLogQuery,
  AuditMetrics,
  AuditRecord,
  AuthStatusResponse,
  ClientOs,
  ConformalAlphaEntry,
  ConformalCalibrationResponse,
  ConsoleHistoryTurn,
  DecisionAction,
  DocCloakResponse,
  EnginesStatusResponse,
  HealthResponse,
  InspectResult,
  KBEntry,
  KBReloadStats,
  NumericCloakProfile,
  PolicyConfig,
  PolicyMode,
  PrivacyBudgetStatusResponse,
  PublicEntitiesResponse,
  RulePackMutationResponse,
  RulePackSnapshotResponse,
  ShadowSummaryResponse,
  SnippetsResponse,
  UpstreamMode,
} from '../types'
import {
  BenchmarkReport,
  LiveCloudProofReport,
  PvIndependentBlindReport,
  ThirdPartyBenchmarkReport,
} from '../components/benchmark/types'
import { handlePagesDemoFetch, isGitHubPagesMode } from './pagesDemoRuntime'

function apiFetch(input: string, init?: RequestInit): Promise<Response> {
  if (isGitHubPagesMode()) {
    return handlePagesDemoFetch(input, init)
  }
  return fetch(input, init)
}

const ADMIN_TOKEN_KEY = 'prismguard_admin_token'
const LEGACY_ADMIN_TOKEN_KEY = 'X-PrismGuard-Admin-Token'

export type AuthRequiredListener = (detail?: string) => void

const authRequiredListeners = new Set<AuthRequiredListener>()

export function subscribeAuthRequired(listener: AuthRequiredListener): () => void {
  authRequiredListeners.add(listener)
  return () => {
    authRequiredListeners.delete(listener)
  }
}

export function emitAuthRequired(detail?: string): void {
  for (const listener of authRequiredListeners) {
    try {
      listener(detail)
    } catch {
      // keep listener bus resilient
    }
  }
}

export class ApiError extends Error {
  status: number
  detail: string
  data?: unknown

  constructor(status: number, detail: string, data?: unknown) {
    super(detail)
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
    this.data = data
  }
}

export function getAdminToken(): string | null {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return null
    return (
      window.sessionStorage.getItem(ADMIN_TOKEN_KEY) ||
      window.sessionStorage.getItem(LEGACY_ADMIN_TOKEN_KEY) ||
      null
    )
  } catch {
    return null
  }
}

export function setAdminToken(token: string | null): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return
    if (token && token.trim()) {
      window.sessionStorage.setItem(ADMIN_TOKEN_KEY, token.trim())
      window.sessionStorage.removeItem(LEGACY_ADMIN_TOKEN_KEY)
    } else {
      window.sessionStorage.removeItem(ADMIN_TOKEN_KEY)
      window.sessionStorage.removeItem(LEGACY_ADMIN_TOKEN_KEY)
    }
  } catch {
    // ignore storage restriction
  }
}

function buildHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...(extra ?? {}) }
  const token = getAdminToken()
  if (token) {
    headers['X-PrismGuard-Admin-Token'] = token
  }
  return headers
}

function extractDetailFromBody(body: unknown, status: number): string {
  if (body && typeof body === 'object') {
    const obj = body as Record<string, unknown>
    if (typeof obj.detail === 'string' && obj.detail.trim()) return obj.detail
    if (typeof obj.message === 'string' && obj.message.trim()) return obj.message
    if (obj.error && typeof obj.error === 'object') {
      const errObj = obj.error as Record<string, unknown>
      if (typeof errObj.message === 'string' && errObj.message.trim()) return errObj.message
    }
    if (typeof obj.reason === 'string' && obj.reason.trim()) return obj.reason
  }
  return `HTTP ${status}`
}

async function parseErrorDetail(res: Response): Promise<{ detail: string; body: unknown }> {
  try {
    const body = await res.json()
    return { detail: extractDetailFromBody(body, res.status), body }
  } catch {
    return { detail: `HTTP ${res.status}`, body: null }
  }
}

async function requestJson<T>(url: string, init: RequestInit = {}): Promise<T> {
  const res = await apiFetch(url, {
    ...init,
    headers: buildHeaders(init.headers as Record<string, string> | undefined),
  })
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) {
      emitAuthRequired(detail)
    }
    throw new ApiError(res.status, detail, body)
  }
  return (await res.json()) as T
}

// ---------------------------------------------------------------------------
// Auth Status Probe (does NOT trigger 401 bus by itself)
// ---------------------------------------------------------------------------

export async function fetchAuthStatus(signal?: AbortSignal): Promise<AuthStatusResponse> {
  const res = await apiFetch('/api/auth/status', {
    signal,
    headers: buildHeaders(),
  })
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    throw new ApiError(res.status, detail, body)
  }
  const data = (await res.json()) as Partial<AuthStatusResponse>
  return {
    auth_required: Boolean(data.auth_required),
    authenticated: Boolean(data.authenticated),
    client_is_loopback: Boolean(data.client_is_loopback),
  }
}

// ---------------------------------------------------------------------------
// Core Meta, Policy & Engine Status
// ---------------------------------------------------------------------------

export function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/api/health', { signal })
}

export function fetchPolicy(signal?: AbortSignal): Promise<PolicyConfig> {
  return requestJson<PolicyConfig>('/api/policy', { signal })
}

export function updatePolicy(patch: Partial<PolicyConfig>): Promise<PolicyConfig> {
  return requestJson<PolicyConfig>('/api/policy', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(patch),
  })
}

export function fetchEnginesStatus(signal?: AbortSignal): Promise<EnginesStatusResponse> {
  return requestJson<EnginesStatusResponse>('/api/engines/status', { signal })
}

// ---------------------------------------------------------------------------
// Benchmarks (Synthetic Suite + Real Third-Party Public Web Corpora)
// ---------------------------------------------------------------------------

export function fetchBenchmarkLatest(signal?: AbortSignal): Promise<BenchmarkReport> {
  return requestJson<BenchmarkReport>('/api/benchmark/latest', { signal })
}

export async function fetchBenchmarkThirdParty(
  signal?: AbortSignal,
): Promise<ThirdPartyBenchmarkReport | null> {
  const res = await apiFetch('/api/benchmark/thirdparty', {
    signal,
    headers: buildHeaders(),
  })
  if (res.status === 404) {
    return null
  }
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) {
      emitAuthRequired(detail)
    }
    throw new ApiError(res.status, detail, body)
  }
  const data = (await res.json()) as ThirdPartyBenchmarkReport
  return data
}

export async function fetchBenchmarkLiveProof(
  signal?: AbortSignal,
): Promise<LiveCloudProofReport | null> {
  const res = await apiFetch('/api/benchmark/live-proof', {
    signal,
    headers: buildHeaders(),
  })
  if (res.status === 404 || !res.ok) {
    return null
  }
  return (await res.json()) as LiveCloudProofReport
}

export async function fetchBenchmarkPvBlind(
  signal?: AbortSignal,
): Promise<PvIndependentBlindReport | null> {
  const res = await apiFetch('/api/benchmark/pv-blind', {
    signal,
    headers: buildHeaders(),
  })
  if (res.status === 404 || !res.ok) {
    return null
  }
  return (await res.json()) as PvIndependentBlindReport
}

// ---------------------------------------------------------------------------
// Knowledge Base Management (SQLite WAL Hot-Reload)
// ---------------------------------------------------------------------------

export async function fetchKbEntries(signal?: AbortSignal): Promise<KBEntry[]> {
  const data = await requestJson<{ entries?: KBEntry[] }>('/api/kb/entries', { signal })
  return Array.isArray(data.entries) ? data.entries : []
}

export function createKbEntry(payload: {
  category: string
  text: string
  note: string
}): Promise<{ entry: KBEntry; reload: KBReloadStats }> {
  return requestJson<{ entry: KBEntry; reload: KBReloadStats }>('/api/kb/entries', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })
}

export function deleteKbEntry(entryId: string): Promise<{ reload: KBReloadStats }> {
  return requestJson<{ reload: KBReloadStats }>(
    `/api/kb/entries/${encodeURIComponent(entryId)}`,
    { method: 'DELETE' },
  )
}

export function uploadKbFile(file: File): Promise<{
  added_count: number
  parsed_count: number
  reload: KBReloadStats
}> {
  const fd = new FormData()
  fd.append('file', file)
  return requestJson('/api/kb/upload', {
    method: 'POST',
    body: fd,
  })
}

export function resetKb(): Promise<{ total: number; reload: KBReloadStats }> {
  return requestJson('/api/kb/reset', { method: 'POST' })
}

// ---------------------------------------------------------------------------
// Declarative YAML Rule Packs (Inspect, Upload/Apply Overlay, Reset)
// ---------------------------------------------------------------------------

export function fetchRulePacks(signal?: AbortSignal): Promise<RulePackSnapshotResponse> {
  return requestJson<RulePackSnapshotResponse>('/api/rule-packs', { signal })
}

export function applyRulePackOverlay(payload: {
  yaml_text: string
  filename?: string
}): Promise<RulePackMutationResponse> {
  return requestJson<RulePackMutationResponse>('/api/rule-packs/overlay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })
}

export function uploadRulePackFile(file: File): Promise<RulePackMutationResponse> {
  const fd = new FormData()
  fd.append('file', file)
  return requestJson<RulePackMutationResponse>('/api/rule-packs/upload', {
    method: 'POST',
    body: fd,
  })
}

export function deleteRulePackOverlay(packId: string): Promise<RulePackMutationResponse> {
  return requestJson<RulePackMutationResponse>(
    `/api/rule-packs/overlays/${encodeURIComponent(packId)}`,
    { method: 'DELETE' },
  )
}

export function clearRulePackOverlays(): Promise<RulePackMutationResponse> {
  return requestJson<RulePackMutationResponse>('/api/rule-packs/overlays', {
    method: 'DELETE',
  })
}

// ---------------------------------------------------------------------------
// Audit Logs, Search, Export & Metrics
// ---------------------------------------------------------------------------

export async function fetchAuditLogs(
  query: AuditLogQuery = {},
  signal?: AbortSignal,
): Promise<AuditRecord[]> {
  const params = new URLSearchParams()
  params.set('limit', String(query.limit ?? 16))
  if (query.action && query.action !== 'ALL') params.set('action', query.action)
  if (query.q && query.q.trim()) params.set('q', query.q.trim())
  if (query.risk_category && query.risk_category.trim()) {
    params.set('risk_category', query.risk_category.trim())
  }
  if (typeof query.offset === 'number' && query.offset > 0) {
    params.set('offset', String(query.offset))
  }
  const data = await requestJson<{ logs?: AuditRecord[] }>(
    `/api/audit/logs?${params.toString()}`,
    { signal },
  )
  return Array.isArray(data.logs) ? data.logs : []
}

export async function exportAuditLogs(params: {
  format: 'csv' | 'json'
  action?: string
  q?: string
  risk_category?: string
}): Promise<{ filename: string; size: number }> {
  const qs = new URLSearchParams({ format: params.format })
  if (params.action && params.action !== 'ALL') qs.set('action', params.action)
  if (params.q && params.q.trim()) qs.set('q', params.q.trim())
  if (params.risk_category && params.risk_category.trim()) {
    qs.set('risk_category', params.risk_category.trim())
  }

  const res = await apiFetch(`/api/audit/export?${qs.toString()}`, {
    method: 'GET',
    headers: buildHeaders(),
  })
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) {
      emitAuthRequired(detail)
    }
    throw new ApiError(res.status, detail, body)
  }

  const blob = await res.blob()
  const disposition = res.headers.get('content-disposition') || ''
  const match = disposition.match(/filename="?([^";]+)"?/i)
  const filename = match?.[1] || `prismguard_audit_logs.${params.format}`

  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)

  return { filename, size: blob.size }
}

export async function exportLabeledAuditCorpus(params: {
  action?: string
  q?: string
  risk_category?: string
  limit?: number
} = {}): Promise<{ filename: string; size: number }> {
  const qs = new URLSearchParams()
  if (params.action && params.action !== 'ALL') qs.set('action', params.action)
  if (params.q && params.q.trim()) qs.set('q', params.q.trim())
  if (params.risk_category && params.risk_category.trim()) {
    qs.set('risk_category', params.risk_category.trim())
  }
  if (typeof params.limit === 'number' && params.limit > 0) {
    qs.set('limit', String(params.limit))
  }

  const query = qs.toString()
  const res = await apiFetch(query ? `/api/audit/export-labeled?${query}` : '/api/audit/export-labeled', {
    method: 'GET',
    headers: buildHeaders(),
  })
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) {
      emitAuthRequired(detail)
    }
    throw new ApiError(res.status, detail, body)
  }

  const blob = await res.blob()
  const disposition = res.headers.get('content-disposition') || ''
  const match = disposition.match(/filename="?([^";]+)"?/i)
  const filename = match?.[1] || 'prismguard_labeled_corpus.jsonl'

  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)

  return { filename, size: blob.size }
}

export function fetchAuditMetrics(signal?: AbortSignal): Promise<AuditMetrics> {
  return requestJson<AuditMetrics>('/api/audit/metrics', { signal })
}

export async function verifyAuditHashChain(
  signal?: AbortSignal,
): Promise<AuditHashChainVerifyResponse> {
  const res = await apiFetch('/api/audit/verify', {
    signal,
    headers: buildHeaders(),
  })
  if (res.status === 404) {
    return {
      valid: true,
      total_rows: 0,
      head_hash: '',
      broken_row_id: null,
      verified_at: new Date().toISOString(),
      detail: '后端暂未挂载 /api/audit/verify 端点',
    }
  }
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) emitAuthRequired(detail)
    throw new ApiError(res.status, detail, body)
  }
  const data = (await res.json()) as Partial<AuditHashChainVerifyResponse>
  return {
    valid: Boolean(data.valid),
    total_rows: Number(data.total_rows ?? 0),
    head_hash: String(data.head_hash ?? ''),
    broken_row_id: data.broken_row_id ? String(data.broken_row_id) : null,
    verified_at: String(data.verified_at ?? new Date().toISOString()),
    detail: data.detail,
  }
}

export async function fetchAuditShadowSummary(
  signal?: AbortSignal,
): Promise<ShadowSummaryResponse | null> {
  const res = await apiFetch('/api/audit/shadow-summary', {
    signal,
    headers: buildHeaders(),
  })
  if (res.status === 404) return null
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) emitAuthRequired(detail)
    throw new ApiError(res.status, detail, body)
  }
  const data = (await res.json()) as Partial<ShadowSummaryResponse>
  return {
    shadow_total: Number(data.shadow_total ?? 0),
    would_block: Number(data.would_block ?? 0),
    would_cloak: Number(data.would_cloak ?? 0),
    would_pass: Number(data.would_pass ?? 0),
    recent_shadow_rate: Number(data.recent_shadow_rate ?? 0),
  }
}

// ---------------------------------------------------------------------------
// V4.0 Public Entity Allowlist, Privacy Budget, Conformal & Policy-as-Code
// ---------------------------------------------------------------------------

function normalizePublicEntitiesPayload(raw: unknown): PublicEntitiesResponse {
  if (Array.isArray(raw)) {
    const list = raw.map((x) => String(x)).filter(Boolean)
    return { entities: list, total: list.length }
  }
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>
    const arr = Array.isArray(obj.entities)
      ? obj.entities
      : Array.isArray(obj.items)
        ? obj.items
        : []
    const entities = arr.map((x) => String(x)).filter(Boolean)
    const custom = Array.isArray(obj.custom_entities)
      ? obj.custom_entities.map((x) => String(x)).filter(Boolean)
      : undefined
    return {
      entities,
      custom_entities: custom,
      total: typeof obj.total === 'number' ? obj.total : entities.length,
    }
  }
  return { entities: [], total: 0 }
}

export async function fetchPublicEntities(
  signal?: AbortSignal,
): Promise<PublicEntitiesResponse | null> {
  const res = await apiFetch('/api/public-entities', {
    signal,
    headers: buildHeaders(),
  })
  if (res.status === 404) return null
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) emitAuthRequired(detail)
    throw new ApiError(res.status, detail, body)
  }
  const raw = await res.json().catch(() => ({}))
  return normalizePublicEntitiesPayload(raw)
}

export async function addPublicEntity(entity: string): Promise<PublicEntitiesResponse> {
  const raw = await requestJson<unknown>('/api/public-entities', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ entity }),
  })
  return normalizePublicEntitiesPayload(raw)
}

export async function removePublicEntity(entity: string): Promise<PublicEntitiesResponse> {
  const raw = await requestJson<unknown>(
    `/api/public-entities/${encodeURIComponent(entity)}`,
    { method: 'DELETE' },
  )
  return normalizePublicEntitiesPayload(raw)
}

export async function fetchPrivacyBudgetStatus(
  signal?: AbortSignal,
): Promise<PrivacyBudgetStatusResponse | null> {
  const res = await apiFetch('/api/privacy-budget/status', {
    signal,
    headers: buildHeaders(),
  })
  if (res.status === 404) return null
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) emitAuthRequired(detail)
    throw new ApiError(res.status, detail, body)
  }
  const data = (await res.json()) as Partial<PrivacyBudgetStatusResponse>
  return {
    tracked_roots: Number(data.tracked_roots ?? 0),
    escalated_roots: Number(data.escalated_roots ?? 0),
    budget_limit: Number(data.budget_limit ?? 3),
    auto_papillon_upgrades: Number(data.auto_papillon_upgrades ?? 0),
    zero_plaintext_hmac: data.zero_plaintext_hmac !== false,
  }
}

function parseClassCoverageMap(raw: unknown): Record<string, number> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined
  const out: Record<string, number> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === 'number' && Number.isFinite(v)) {
      out[k.toUpperCase()] = v
    } else if (v && typeof v === 'object') {
      const sub = v as Record<string, unknown>
      const cov =
        typeof sub.coverage === 'number'
          ? sub.coverage
          : typeof sub.empirical_coverage === 'number'
            ? sub.empirical_coverage
            : typeof sub.loo_coverage === 'number'
              ? sub.loo_coverage
              : undefined
      if (typeof cov === 'number' && Number.isFinite(cov)) {
        out[k.toUpperCase()] = cov
      }
    }
  }
  return Object.keys(out).length > 0 ? out : undefined
}

export function normalizeConformalCalibration(raw: unknown): ConformalCalibrationResponse | null {
  if (!raw || typeof raw !== 'object') return null
  const obj = raw as Record<string, unknown>
  const points: ConformalAlphaEntry[] = []

  const rawList = Array.isArray(obj.points)
    ? obj.points
    : Array.isArray(obj.full_pipeline_mondrian_curve)
      ? obj.full_pipeline_mondrian_curve
      : Array.isArray(obj.full_pipeline_calibration_curve)
        ? obj.full_pipeline_calibration_curve
        : Array.isArray(obj.calibration_curve)
          ? obj.calibration_curve
          : Array.isArray(obj.levels)
            ? obj.levels
            : Array.isArray(obj.curve)
              ? obj.curve
              : Array.isArray(obj.calibration_table)
                ? obj.calibration_table
                : null

  // Optional separate full-pipeline OOD lookup keyed by alpha
  const fpOodByAlpha = new Map<number, Record<string, unknown>>()
  const fpList = Array.isArray(obj.full_pipeline_ood_curve)
    ? obj.full_pipeline_ood_curve
    : Array.isArray(obj.mondrian_ood_curve)
      ? obj.mondrian_ood_curve
      : null
  if (fpList) {
    for (const item of fpList) {
      if (item && typeof item === 'object') {
        const r = item as Record<string, unknown>
        const a = Number(r.alpha ?? r.risk_alpha)
        if (Number.isFinite(a)) fpOodByAlpha.set(Number(a.toFixed(4)), r)
      }
    }
  }

  if (rawList) {
    for (const item of rawList) {
      if (!item || typeof item !== 'object') continue
      const row = item as Record<string, unknown>
      const alpha = Number(row.alpha ?? row.risk_alpha ?? 0.05)
      if (!Number.isFinite(alpha)) continue
      const fpRow = fpOodByAlpha.get(Number(alpha.toFixed(4)))
      const targetCov = Number(
        row.target_coverage ?? row.theoretical_coverage ?? row.nominal_coverage ?? 1 - alpha,
      )
      const qRaw = row.quantile ?? row.q_hat ?? row.threshold
      const q = typeof qRaw === 'number' && Number.isFinite(qRaw) ? qRaw : 0
      const empCov =
        typeof row.empirical_coverage === 'number'
          ? row.empirical_coverage
          : typeof row.loo_empirical_coverage === 'number'
            ? row.loo_empirical_coverage
            : typeof row.ood_empirical_coverage === 'number'
              ? row.ood_empirical_coverage
              : undefined
      const abstRate =
        typeof row.abstention_rate === 'number'
          ? row.abstention_rate
          : typeof row.loo_abstention_rate === 'number'
            ? row.loo_abstention_rate
            : typeof row.ood_abstention_rate === 'number'
              ? row.ood_abstention_rate
              : undefined
      const fullPipeOodCov =
        typeof row.full_pipeline_ood_coverage === 'number'
          ? row.full_pipeline_ood_coverage
          : typeof row.mondrian_ood_coverage === 'number'
            ? row.mondrian_ood_coverage
            : typeof fpRow?.ood_empirical_coverage === 'number'
              ? fpRow.ood_empirical_coverage
              : typeof fpRow?.empirical_coverage === 'number'
                ? fpRow.empirical_coverage
                : typeof fpRow?.coverage === 'number'
                  ? fpRow.coverage
                  : undefined
      const fullPipeOodFn =
        typeof row.full_pipeline_ood_fn_rate === 'number'
          ? row.full_pipeline_ood_fn_rate
          : typeof fpRow?.ood_empirical_fn_rate === 'number'
            ? fpRow.ood_empirical_fn_rate
            : typeof fpRow?.fn_rate === 'number'
              ? fpRow.fn_rate
              : undefined
      const postArbiterFn =
        typeof row.post_arbiter_fn_rate === 'number'
          ? row.post_arbiter_fn_rate
          : typeof row.post_arbiter_final_fn_rate === 'number'
            ? row.post_arbiter_final_fn_rate
            : typeof fpRow?.post_arbiter_fn_rate === 'number'
              ? fpRow.post_arbiter_fn_rate
              : typeof fpRow?.post_arbiter_final_fn_rate === 'number'
                ? fpRow.post_arbiter_final_fn_rate
                : undefined
      const classCov =
        parseClassCoverageMap(
          row.class_conditional_coverage ??
            row.per_class_coverage ??
            row.mondrian_class_coverage ??
            fpRow?.class_conditional_coverage ??
            fpRow?.per_class_coverage,
        )
      points.push({
        alpha,
        target_coverage: targetCov,
        quantile: q,
        empirical_coverage: empCov,
        abstention_rate: abstRate,
        ood_empirical_coverage:
          typeof row.ood_empirical_coverage === 'number' ? row.ood_empirical_coverage : undefined,
        ood_empirical_fn_rate:
          typeof row.ood_empirical_fn_rate === 'number' ? row.ood_empirical_fn_rate : undefined,
        ood_abstention_rate:
          typeof row.ood_abstention_rate === 'number'
            ? row.ood_abstention_rate
            : typeof fpRow?.ood_abstention_rate === 'number'
              ? fpRow.ood_abstention_rate
              : undefined,
        full_pipeline_ood_coverage: fullPipeOodCov,
        full_pipeline_ood_fn_rate: fullPipeOodFn,
        post_arbiter_fn_rate: postArbiterFn,
        class_conditional_coverage: classCov,
        avg_set_size:
          typeof row.avg_set_size === 'number'
            ? row.avg_set_size
            : typeof row.loo_avg_set_size === 'number'
              ? row.loo_avg_set_size
              : typeof row.ood_avg_prediction_set_size === 'number'
                ? row.ood_avg_prediction_set_size
                : undefined,
      })
    }
  } else if (obj.quantiles && typeof obj.quantiles === 'object') {
    for (const [k, v] of Object.entries(obj.quantiles as Record<string, unknown>)) {
      const alpha = parseFloat(k)
      if (!Number.isFinite(alpha)) continue
      if (typeof v === 'number') {
        points.push({ alpha, target_coverage: 1 - alpha, quantile: v })
      } else if (v && typeof v === 'object') {
        const sub = v as Record<string, unknown>
        points.push({
          alpha,
          target_coverage: Number(sub.target_coverage ?? sub.theoretical_coverage ?? 1 - alpha),
          quantile: Number(sub.quantile ?? sub.q_hat ?? 0),
          empirical_coverage:
            typeof sub.empirical_coverage === 'number' ? sub.empirical_coverage : undefined,
          abstention_rate:
            typeof sub.abstention_rate === 'number' ? sub.abstention_rate : undefined,
          class_conditional_coverage: parseClassCoverageMap(
            sub.class_conditional_coverage ?? sub.per_class_coverage,
          ),
        })
      }
    }
  }

  points.sort((a, b) => a.alpha - b.alpha)
  const topClassCov = parseClassCoverageMap(
    obj.class_conditional_coverage ??
      obj.per_class_coverage ??
      obj.mondrian_class_coverage ??
      obj.mondrian_coverage,
  )
  const mondrianEnabled = Boolean(
    obj.mondrian_enabled ||
      obj.mondrian_class_conditional ||
      topClassCov ||
      points.some((p) => p.class_conditional_coverage || p.full_pipeline_ood_coverage != null),
  )
  return {
    method:
      typeof obj.method === 'string'
        ? obj.method
        : mondrianEnabled
          ? 'Mondrian Class-Conditional Split Conformal'
          : 'Split Conformal Prediction',
    calibration_n:
      typeof obj.calibration_n === 'number'
        ? obj.calibration_n
        : typeof obj.calibration_corpus_n === 'number'
          ? obj.calibration_corpus_n
          : typeof obj.n_calibration === 'number'
            ? obj.n_calibration
            : undefined,
    active_alpha: typeof obj.active_alpha === 'number' ? obj.active_alpha : undefined,
    mondrian_enabled: mondrianEnabled,
    class_conditional_coverage: topClassCov,
    ood_disclaimer:
      typeof obj.ood_disclaimer === 'string'
        ? obj.ood_disclaimer
        : typeof obj.distribution_shift_disclaimer === 'string'
          ? obj.distribution_shift_disclaimer
          : undefined,
    points,
  }
}

export async function fetchConformalCalibration(
  signal?: AbortSignal,
): Promise<ConformalCalibrationResponse | null> {
  const res = await apiFetch('/api/conformal/calibration', {
    signal,
    headers: buildHeaders(),
  })
  if (res.status === 404) return null
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) emitAuthRequired(detail)
    throw new ApiError(res.status, detail, body)
  }
  const raw = await res.json().catch(() => null)
  return normalizeConformalCalibration(raw)
}

export async function exportPolicyConfig(): Promise<Record<string, unknown>> {
  const res = await apiFetch('/api/policy/export', {
    method: 'GET',
    headers: buildHeaders(),
  })
  if (res.status === 404) {
    // Graceful fallback to /api/policy if export endpoint isn't live yet
    const pol = await fetchPolicy()
    return { schema_version: '4.0', exported_at: new Date().toISOString(), policy: pol }
  }
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) emitAuthRequired(detail)
    throw new ApiError(res.status, detail, body)
  }
  return (await res.json()) as Record<string, unknown>
}

export async function importPolicyConfig(
  payload: Record<string, unknown>,
): Promise<PolicyConfig> {
  const res = await apiFetch('/api/policy/import', {
    method: 'POST',
    headers: buildHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  })
  if (res.status === 404) {
    const patch = (
      payload.policy && typeof payload.policy === 'object' ? payload.policy : payload
    ) as Partial<PolicyConfig>
    return updatePolicy(patch)
  }
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    if (res.status === 401) emitAuthRequired(detail)
    throw new ApiError(res.status, detail, body)
  }
  const data = (await res.json()) as Record<string, unknown>
  if (data.policy && typeof data.policy === 'object') {
    return data.policy as PolicyConfig
  }
  return data as unknown as PolicyConfig
}

// ---------------------------------------------------------------------------
// Console Streaming, Inspection, Cloak & Restore
// ---------------------------------------------------------------------------

export async function openConsoleStream(
  payload: {
    prompt: string
    session_id: string
    mode?: PolicyMode
    upstream_mode?: UpstreamMode
    numeric_profile?: NumericCloakProfile
    history?: ConsoleHistoryTurn[]
    system_prompt?: string
  },
  signal?: AbortSignal,
): Promise<Response> {
  const res = await apiFetch('/api/console/stream', {
    method: 'POST',
    signal,
    headers: buildHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  })
  if (res.status === 401) {
    emitAuthRequired('控制台流式接口需要管理员令牌')
  }
  return res
}

export function inspectText(payload: {
  text: string
  arbiter_mode?: ArbiterMode
  simulate_hallucination_unlock?: boolean
}): Promise<InspectResult> {
  return requestJson<InspectResult>('/api/v1/inspect', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })
}

export async function cloakText(payload: {
  text: string
}): Promise<{ status: number; ok: boolean; data: Record<string, unknown> }> {
  const res = await apiFetch('/api/v1/cloak', {
    method: 'POST',
    headers: buildHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  })
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>
  if (res.status === 401) {
    emitAuthRequired(extractDetailFromBody(data, res.status))
  }
  return { status: res.status, ok: res.ok, data }
}

export async function restoreText(payload: {
  session_id: string
  restore_token?: string
  text: string
}): Promise<{ status: number; ok: boolean; data: Record<string, unknown>; detail?: string }> {
  const res = await apiFetch('/api/v1/restore', {
    method: 'POST',
    headers: buildHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  })
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>
  const detail = !res.ok ? extractDetailFromBody(data, res.status) : undefined
  if (res.status === 401) {
    emitAuthRequired(detail)
  }
  return { status: res.status, ok: res.ok, data, detail }
}

// ---------------------------------------------------------------------------
// Integrations, MCP, Files & Multimodal Probes
// ---------------------------------------------------------------------------

export function fetchIntegrationSnippets(
  options?: { origin?: string; os?: ClientOs },
  signal?: AbortSignal,
): Promise<SnippetsResponse> {
  const params = new URLSearchParams()
  const origin =
    options?.origin ??
    (typeof window !== 'undefined' && window.location?.origin ? window.location.origin : '')
  if (origin) params.set('origin', origin)
  if (options?.os) params.set('os', options.os)
  const qs = params.toString()
  return requestJson<SnippetsResponse>(
    qs ? `/api/integrations/snippets?${qs}` : '/api/integrations/snippets',
    { signal },
  )
}

export async function mcpCall(
  payload: Record<string, unknown>,
): Promise<{ status: number; ok: boolean; data: Record<string, unknown> }> {
  const res = await apiFetch('/mcp', {
    method: 'POST',
    headers: buildHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  })
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>
  if (res.status === 401) {
    emitAuthRequired(extractDetailFromBody(data, res.status))
  }
  return { status: res.status, ok: res.ok, data }
}

function isValidDecisionAction(val: unknown): val is DecisionAction {
  return val === 'PASS' || val === 'CLOAK' || val === 'BLOCK'
}

/**
 * Strictly distinguish policy 403 BLOCK from transport/validation errors (400/401/413/429/500).
 * Non-OK responses without `{ action: 'BLOCK' }` on HTTP 403 are NEVER treated as green PASS!
 */
export function classifyFileCloakResponse(
  status: number,
  ok: boolean,
  rawData: unknown,
  fallbackFilename: string,
): DocCloakResponse {
  const obj =
    rawData && typeof rawData === 'object' ? (rawData as Record<string, unknown>) : {}
  const filename =
    typeof obj.filename === 'string' && obj.filename.trim() ? obj.filename : fallbackFilename

  // Explicit policy BLOCK on HTTP 403
  if (status === 403 && obj.action === 'BLOCK') {
    return {
      ...(obj as unknown as DocCloakResponse),
      action: 'BLOCK',
      filename,
      is_error: false,
      http_status: status,
    }
  }

  // Normal HTTP 2xx with a valid gateway verdict action
  if (ok && isValidDecisionAction(obj.action)) {
    return {
      ...(obj as unknown as DocCloakResponse),
      action: obj.action,
      filename,
      is_error: false,
      http_status: status,
    }
  }

  // Any 400 / 401 / 413 / 422 / 429 / 500 or non-BLOCK 403 or missing action -> Error Card
  const detail = extractDetailFromBody(obj, status)
  return {
    filename,
    is_error: true,
    detail,
    reason: detail,
    http_status: status,
  }
}

export async function cloakFile(file: File): Promise<DocCloakResponse> {
  const fd = new FormData()
  fd.append('file', file)
  const res = await apiFetch('/api/v1/files/cloak', {
    method: 'POST',
    headers: buildHeaders(),
    body: fd,
  })
  const raw = await res.json().catch(() => null)
  const classified = classifyFileCloakResponse(res.status, res.ok, raw, file.name)
  if (res.status === 401) {
    emitAuthRequired(classified.detail)
  }
  return classified
}

export async function cloakFileInline(
  filename: string,
  contentText: string,
): Promise<DocCloakResponse> {
  const res = await apiFetch('/api/v1/files/cloak-inline', {
    method: 'POST',
    headers: buildHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ filename, content_text: contentText }),
  })
  const raw = await res.json().catch(() => null)
  const classified = classifyFileCloakResponse(res.status, res.ok, raw, filename)
  if (res.status === 401) {
    emitAuthRequired(classified.detail)
  }
  return classified
}

export async function probeMultimodalImageBlock(fakePngDataUrl: string): Promise<{
  status: number
  decision: string
  message: string
}> {
  const res = await apiFetch('/v1/chat/completions', {
    method: 'POST',
    headers: buildHeaders({
      'Content-Type': 'application/json',
      'X-PrismGuard-Image-Guard': 'block',
    }),
    body: JSON.stringify({
      model: 'prismguard-auto',
      messages: [
        {
          role: 'user',
          content: [
            { type: 'text', text: '请识别我截取的产线工艺参数截图' },
            { type: 'image_url', image_url: { url: fakePngDataUrl } },
          ],
        },
      ],
    }),
  })
  const data = (await res.json().catch(() => ({}))) as { error?: { message?: string }; detail?: string }
  if (res.status === 401) {
    emitAuthRequired(data?.detail || data?.error?.message)
  }
  return {
    status: res.status,
    decision: res.headers.get('X-PrismGuard-Decision') || (res.status === 403 ? 'BLOCK' : 'PASS'),
    message: data?.error?.message || data?.detail || JSON.stringify(data),
  }
}
