import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import App from '../App'
import { ConsolePage } from '../pages/ConsolePage'
import { emitAuthRequired, setAdminToken } from '../api/client'
import { PolicyConfig } from '../types'

const SAMPLE_POLICY: PolicyConfig = {
  mode: 'smart_cloak',
  upstream_mode: 'mock',
  upstream_base_url: 'http://localhost:8080',
  upstream_model: 'mock',
  has_live_api_key: true,
  l2_enabled: true,
  l2_block_sim_threshold: 0.56,
  l2_block_margin_threshold: 0.04,
  l2_cloak_sim_threshold: 0.54,
  l2_cloak_margin_threshold: 0.02,
  l2_public_alpha: 1.0,
  numeric_cloak_profile: 'auto_intent',
  multimodal_image_guard: 'audit',
}

describe('App global auth modal, 3-mode selector, V4.0 demo video modal & hash routing', () => {
  const originalFetch = globalThis.fetch

  beforeEach(() => {
    setAdminToken(null)
    window.location.hash = '#/console'
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it('opens AdminAuthModal on 401, verifies token via /api/auth/status, and supports shadow/smart_cloak/strict modes', async () => {
    let authed = false
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const headers = (init?.headers ?? {}) as Record<string, string>
      if (url.startsWith('/api/policy')) {
        if (init?.method === 'PUT') {
          const patch = JSON.parse(String(init.body || '{}')) as Partial<PolicyConfig>
          return Promise.resolve(
            new Response(JSON.stringify({ ...SAMPLE_POLICY, ...patch }), {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            }),
          )
        }
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_POLICY), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        )
      }
      if (url.startsWith('/api/health')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ status: 'ok', version: '4.0.0', kb_entries: 54, demo_video_available: true }),
            {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            },
          ),
        )
      }
      if (url.startsWith('/api/auth/status')) {
        const tok = headers['X-PrismGuard-Admin-Token']
        authed = tok === 'valid-secret-token'
        return Promise.resolve(
          new Response(
            JSON.stringify({
              auth_required: true,
              authenticated: authed,
              client_is_loopback: false,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      if (url.startsWith('/api/audit/logs')) {
        return Promise.resolve(
          new Response(JSON.stringify(authed ? { logs: [] } : { detail: 'Admin token required' }), {
            status: authed ? 200 : 401,
            headers: { 'Content-Type': 'application/json' },
          }),
        )
      }
      return Promise.resolve(
        new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      )
    })

    render(<App />)

    // Version badge V4.0 & 3-mode switch rendered
    expect(screen.getByTestId('app-version-badge')).toHaveTextContent('V4.0')
    await waitFor(() => {
      expect(screen.getByTestId('mode-shadow')).toBeInTheDocument()
    })
    expect(screen.getByTestId('mode-smart')).toBeInTheDocument()
    expect(screen.getByTestId('mode-strict')).toBeInTheDocument()
    expect(screen.getByTestId('upstream-mode-mock')).toBeInTheDocument()
    expect(screen.getByTestId('upstream-mode-live')).toBeInTheDocument()

    // Initial unauthenticated 401 opens AdminAuthModal and sets badge to 需管理令牌
    await waitFor(() => {
      expect(screen.getByTestId('admin-auth-modal')).toBeInTheDocument()
    })
    expect(screen.getByTestId('btn-auth-badge')).toHaveTextContent('需管理令牌')

    // Wrong token shows error
    fireEvent.change(screen.getByTestId('input-admin-token'), { target: { value: 'wrong' } })
    fireEvent.click(screen.getByTestId('btn-admin-submit'))
    await waitFor(() => {
      expect(screen.getByTestId('admin-auth-error')).toBeInTheDocument()
    })

    // Valid token unlocks badge and closes modal
    fireEvent.change(screen.getByTestId('input-admin-token'), {
      target: { value: 'valid-secret-token' },
    })
    fireEvent.click(screen.getByTestId('btn-admin-submit'))
    await waitFor(() => {
      expect(screen.queryByTestId('admin-auth-modal')).not.toBeInTheDocument()
    })
    expect(screen.getByTestId('btn-auth-badge')).toHaveTextContent('已解锁')

    // Open V4.0 demo video modal and verify V4.0 video src, fallback & highlights banner
    fireEvent.click(screen.getByTestId('btn-demo-video'))
    expect(screen.getByTestId('video-v40-highlights-banner')).toHaveTextContent('PrismGuard V4.0 官方实拍演示片')
    expect(screen.getByTestId('video-v40-highlights-banner')).toHaveTextContent('RootGuard')
    const videoEl = screen.getByTestId('demo-video-player') as HTMLVideoElement
    expect(videoEl.getAttribute('src')).toBe('/demo/prismguard-v40-demo.mp4')
    fireEvent.error(videoEl)
    expect(videoEl.getAttribute('src')).toBe('/api/v1/demo-video')

    // Programmatic emitAuthRequired opens modal cleanly
    fireEvent.click(screen.getByTestId('btn-close-demo-modal'))
    act(() => {
      emitAuthRequired('会话过期，请重新验证')
    })
    await waitFor(() => {
      expect(screen.getByTestId('admin-auth-modal')).toHaveTextContent('会话过期，请重新验证')
    })
  })
})

describe('ConsolePage SSE error preservation, upstream_error & symbolic_slot_ignored', () => {
  const originalFetch = globalThis.fetch

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it('preserves user draft on non-OK stream response and renders red error card', async () => {
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.startsWith('/api/audit/logs')) {
        return Promise.resolve(
          new Response(JSON.stringify({ logs: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        )
      }
      return Promise.resolve(
        new Response(JSON.stringify({ detail: 'Rate limit exceeded (429)' }), {
          status: 429,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
    })

    render(<ConsolePage policy={SAMPLE_POLICY} />)
    const textarea = screen.getByPlaceholderText(/输入包含客户名称/)
    fireEvent.change(textarea, { target: { value: '测试用户输入不丢失' } })
    fireEvent.click(screen.getByTestId('btn-send-inspect'))

    await waitFor(() => {
      expect(screen.getByTestId('console-stream-error')).toBeInTheDocument()
    })
    expect(screen.getByTestId('console-stream-error')).toHaveTextContent('Rate limit exceeded')
    expect((textarea as HTMLTextAreaElement).value).toBe('测试用户输入不丢失')
  })

  it('consumes SSE upstream_error and done(symbolic_slot_ignored) events visibly', async () => {
    const encoder = new TextEncoder()
    const ssePayload = [
      `event: inspect\ndata: ${JSON.stringify({
        request_id: 'req_1',
        mode: 'smart_cloak',
        action: 'CLOAK',
        risk_category: 'commercial_secret',
        confidence: 0.92,
        l1_short_circuit: false,
        hits: [],
        l2_scores: {
          enabled: true,
          skipped_reason: '',
          process_block_sim: 0.1,
          sensitive_cloak_sim: 0.85,
          public_whitelist_sim: 0.2,
          margin_block: -0.1,
          margin_cloak: 0.65,
          top_matched_prototype: '',
          top_public_match: '',
        },
        latency: { l1_ms: 0.3, l2_ms: 5.1, cloak_ms: 0.4, total_detect_ms: 5.8 },
        reason: 'CLOAK',
      })}\n\n`,
      `event: upstream_error\ndata: ${JSON.stringify({
        code: 'UPSTREAM_502',
        message: '上游模型超时，请检查 API Key 额度',
      })}\n\n`,
      `event: done\ndata: ${JSON.stringify({
        upstream_status: 'symbolic_slot_ignored',
        symbolic_slots_missing: ['[[FIN_1]]', '[[FIN_DIFF]]'],
        upstream_ms: 120.5,
      })}\n\n`,
    ].join('')

    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.startsWith('/api/audit/logs')) {
        return Promise.resolve(
          new Response(JSON.stringify({ logs: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        )
      }
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode(ssePayload))
          controller.close()
        },
      })
      return Promise.resolve(
        new Response(stream, { status: 200, headers: { 'Content-Type': 'text/event-stream' } }),
      )
    })

    render(<ConsolePage policy={SAMPLE_POLICY} />)
    const textarea = screen.getByPlaceholderText(/输入包含客户名称/)
    fireEvent.change(textarea, { target: { value: '请测算未公告营收300亿元' } })
    fireEvent.click(screen.getByTestId('btn-send-inspect'))

    await waitFor(() => {
      expect(screen.getByTestId('console-upstream-error')).toBeInTheDocument()
    })
    expect(screen.getByTestId('console-upstream-error')).toHaveTextContent('UPSTREAM_502')
    expect(screen.getByTestId('console-upstream-error')).toHaveTextContent('上游模型超时')
    expect(screen.getByTestId('console-symbolic-warning')).toHaveTextContent('[[FIN_1]]')
    expect(screen.getByTestId('console-symbolic-warning')).toHaveTextContent('[[FIN_DIFF]]')
    expect(screen.getByTestId('console-cost-savings-badge')).toHaveTextContent(
      '网关成本 $0.0001/千次 vs 纯LLM $0.0652 · 降本 99.8%',
    )
  })
})
