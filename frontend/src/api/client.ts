import {
  ArbiterMode,
  AuditMetrics,
  AuditRecord,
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
      window.sessionStorage.getItem('X-PrismGuard-Admin-Token') ||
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
    } else {
      window.sessionStorage.removeItem(ADMIN_TOKEN_KEY)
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

async function parseErrorDetail(res: Response): Promise<{ detail: string; body: unknown }> {
  try {
    const body = await res.json()
    const detail =
      body && typeof body === 'object' && 'detail' in body && body.detail
        ? String((body as { detail: unknown }).detail)
        : `HTTP ${res.status}`
    return { detail, body }
  } catch {
    return { detail: `HTTP ${res.status}`, body: null }
  }
}

async function requestJson<T>(
  url: string,
  init: RequestInit = {},
): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: buildHeaders(init.headers as Record<string, string> | undefined),
  })
  if (!res.ok) {
    const { detail, body } = await parseErrorDetail(res)
    throw new ApiError(res.status, detail, body)
  }
  return (await res.json()) as T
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
    throw new ApiError(res.status, detail, body)
  }
  const data = (await res.json()) as ThirdPartyBenchmarkReport
  if (data && data.available === false) {
    return data
  }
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
// Audit Logs & Metrics
// ---------------------------------------------------------------------------

export async function fetchAuditLogs(
  limit = 16,
  action?: string,
  signal?: AbortSignal,
): Promise<AuditRecord[]> {
  const params = new URLSearchParams({ limit: String(limit) })
  if (action && action !== 'ALL') params.set('action', action)
  const data = await requestJson<{ logs?: AuditRecord[] }>(
    `/api/audit/logs?${params.toString()}`,
    { signal },
  )
  return Array.isArray(data.logs) ? data.logs : []
}

export function fetchAuditMetrics(signal?: AbortSignal): Promise<AuditMetrics> {
  return requestJson<AuditMetrics>('/api/audit/metrics', { signal })
}

// ---------------------------------------------------------------------------
// Console Streaming, Inspection, Cloak & Restore
// ---------------------------------------------------------------------------

export function openConsoleStream(
  payload: {
    prompt: string
    session_id: string
    mode?: PolicyMode
    upstream_mode?: UpstreamMode
    numeric_profile?: NumericCloakProfile
  },
  signal?: AbortSignal,
): Promise<Response> {
  return fetch('/api/console/stream', {
    method: 'POST',
    signal,
    headers: buildHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  })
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
  return { status: res.status, ok: res.ok, data }
}

export async function restoreText(payload: {
  session_id: string
  restore_token?: string
  text: string
}): Promise<{ status: number; ok: boolean; data: Record<string, unknown> }> {
  const res = await fetch('/api/v1/restore', {
    method: 'POST',
    headers: buildHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  })
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>
  return { status: res.status, ok: res.ok, data }
}

// ---------------------------------------------------------------------------
// Integrations, MCP, Files & Multimodal Probes
// ---------------------------------------------------------------------------

export function fetchIntegrationSnippets(signal?: AbortSignal): Promise<SnippetsResponse> {
  return requestJson<SnippetsResponse>('/api/integrations/snippets', { signal })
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
  return { status: res.status, ok: res.ok, data }
}

export async function cloakFile(file: File): Promise<DocCloakResponse> {
  const fd = new FormData()
  fd.append('file', file)
  const res = await fetch('/api/v1/files/cloak', {
    method: 'POST',
    headers: buildHeaders(),
    body: fd,
  })
  const data = (await res.json().catch(() => ({ action: 'BLOCK', filename: file.name }))) as DocCloakResponse
  return { ...data, http_status: res.status }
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
  const data = (await res.json().catch(() => ({ action: 'BLOCK', filename }))) as DocCloakResponse
  return { ...data, http_status: res.status }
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
  const data = (await res.json().catch(() => ({}))) as { error?: { message?: string } }
  return {
    status: res.status,
    decision: res.headers.get('X-PrismGuard-Decision') || (res.status === 403 ? 'BLOCK' : 'PASS'),
    message: data?.error?.message || JSON.stringify(data),
  }
}
