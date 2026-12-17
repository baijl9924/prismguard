/**
 * Session-only Browser BYOK (Bring Your Own Key) Upstream Configuration
 * for the GitHub Pages Static Evaluation Sandbox.
 *
 * Security invariants:
 * - Stored EXCLUSIVELY in `window.sessionStorage` (never `localStorage`, never committed to git).
 * - Cleared automatically when the browser tab closes or when the user clicks "清除密钥".
 * - Prompts are ALWAYS inspected & cloaked/blocked locally BEFORE any request is sent to upstream.
 */

export interface ByokUpstreamConfig {
  enabled: boolean
  providerLabel: string
  baseUrl: string
  apiKey: string
  model: string
}

export interface UpstreamPreset {
  id: string
  label: string
  baseUrl: string
  defaultModel: string
  models: string[]
}

export const BYOK_UPSTREAM_PRESETS: ReadonlyArray<UpstreamPreset> = [
  {
    id: 'bailian',
    label: '阿里云百炼（千问）',
    baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
    defaultModel: 'qwen-plus',
    models: ['qwen-plus', 'qwen-max', 'qwen-turbo', 'deepseek-v3'],
  },
  {
    id: 'deepseek',
    label: 'DeepSeek 官方',
    baseUrl: 'https://api.deepseek.com/v1',
    defaultModel: 'deepseek-chat',
    models: ['deepseek-chat', 'deepseek-reasoner'],
  },
  {
    id: 'openai',
    label: 'OpenAI 兼容',
    baseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4o-mini',
    models: ['gpt-4o-mini', 'gpt-4.1-mini', 'gpt-4.1'],
  },
]

const STORAGE_KEY = 'prismguard_byok_upstream_v1'
export const BYOK_CHANGED_EVENT = 'prismguard:byok-changed'

const DEFAULT_BYOK: ByokUpstreamConfig = {
  enabled: false,
  providerLabel: '阿里云百炼（千问）',
  baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
  apiKey: '',
  model: 'qwen-plus',
}

export function loadByokUpstream(): ByokUpstreamConfig {
  if (typeof window === 'undefined') return { ...DEFAULT_BYOK }
  try {
    const raw = window.sessionStorage.getItem(STORAGE_KEY)
    if (!raw) return { ...DEFAULT_BYOK }
    const parsed = JSON.parse(raw) as Partial<ByokUpstreamConfig>
    const apiKey = typeof parsed.apiKey === 'string' ? parsed.apiKey.trim() : ''
    return {
      enabled: Boolean(parsed.enabled && apiKey),
      providerLabel:
        typeof parsed.providerLabel === 'string' && parsed.providerLabel.trim()
          ? parsed.providerLabel.trim()
          : DEFAULT_BYOK.providerLabel,
      baseUrl:
        typeof parsed.baseUrl === 'string' && parsed.baseUrl.trim()
          ? parsed.baseUrl.trim().replace(/\/+$/, '')
          : DEFAULT_BYOK.baseUrl,
      apiKey,
      model:
        typeof parsed.model === 'string' && parsed.model.trim()
          ? parsed.model.trim()
          : DEFAULT_BYOK.model,
    }
  } catch {
    return { ...DEFAULT_BYOK }
  }
}

export function saveByokUpstream(next: Partial<ByokUpstreamConfig>): ByokUpstreamConfig {
  const cur = loadByokUpstream()
  const merged: ByokUpstreamConfig = {
    enabled: next.enabled !== undefined ? next.enabled : cur.enabled,
    providerLabel: next.providerLabel?.trim() || cur.providerLabel,
    baseUrl: (next.baseUrl?.trim() || cur.baseUrl).replace(/\/+$/, ''),
    apiKey: next.apiKey !== undefined ? next.apiKey.trim() : cur.apiKey,
    model: next.model?.trim() || cur.model,
  }
  merged.enabled = Boolean(merged.enabled && merged.apiKey)
  if (typeof window !== 'undefined') {
    try {
      window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(merged))
    } catch {
      // ignore storage errors
    }
    window.dispatchEvent(new CustomEvent(BYOK_CHANGED_EVENT, { detail: merged }))
  }
  return merged
}

export function clearByokUpstream(): ByokUpstreamConfig {
  if (typeof window !== 'undefined') {
    try {
      window.sessionStorage.removeItem(STORAGE_KEY)
    } catch {
      // ignore storage errors
    }
    window.dispatchEvent(new CustomEvent(BYOK_CHANGED_EVENT, { detail: { ...DEFAULT_BYOK } }))
  }
  return { ...DEFAULT_BYOK }
}
