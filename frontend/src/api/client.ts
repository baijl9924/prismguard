import {
  ArbiterMode,
  AuditLogQuery,
  AuditMetrics,
  AuditRecord,
  AuthStatusResponse,
  ClientOs,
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
  SnippetsResponse,
  UpstreamMode,
} from '../types'
import { BenchmarkReport, ThirdPartyBenchmarkReport } from '../components/benchmark/types'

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
  const res = await fetch(url, {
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
  const res = await fetch('/api/auth/status', {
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
  const res = await fetch('/api/benchmark/thirdparty', {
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

  const res = await fetch(`/api/audit/export?${qs.toString()}`, {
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

export function fetchAuditMetrics(signal?: AbortSignal): Promise<AuditMetrics> {
  return requestJson<AuditMetrics>('/api/audit/metrics', { signal })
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
  },
  signal?: AbortSignal,
): Promise<Response> {
  const res = await fetch('/api/console/stream', {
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
  const res = await fetch('/api/v1/cloak', {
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
  const res = await fetch('/api/v1/restore', {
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
  const res = await fetch('/mcp', {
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
  const res = await fetch('/api/v1/files/cloak', {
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
  const res = await fetch('/api/v1/files/cloak-inline', {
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
  const res = await fetch('/v1/chat/completions', {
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
