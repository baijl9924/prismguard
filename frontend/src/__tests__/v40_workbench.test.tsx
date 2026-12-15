import React from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import App from '../App'
import { ConsolePage } from '../pages/ConsolePage'
import { BenchmarkCharts } from '../components/benchmark/BenchmarkCharts'
import { SecurityAndLongDocCards } from '../components/benchmark/SecurityAndLongDocCards'
import { SyntheticSuiteSection } from '../components/benchmark/SyntheticSuiteSection'
import { V40AlgorithmicProofCard } from '../components/benchmark/V40AlgorithmicProofCard'
import { BenchmarkReport, ThirdPartyBenchmarkReport, formatBaselineAxisLines } from '../components/benchmark/types'
import { PrismSeamIndicator } from '../components/console/PrismSeamIndicator'
import { MappingTable } from '../components/console/MappingTable'
import { BlockWiretapTimeline } from '../components/console/BlockEvidenceCard'
import { FileCloakPanel } from '../components/integrations/FileCloakPanel'
import { RedTeamLabPanel } from '../components/integrations/RedTeamLabPanel'
import { ProtocolSnippetsCard } from '../components/integrations/ProtocolSnippetsCard'
import { RedactedAuditLogTable } from '../components/policy/RedactedAuditLogTable'
import { PublicEntityAllowlistPanel } from '../components/policy/PublicEntityAllowlistPanel'
import { PolicyControlsPanel, PolicyDraftState } from '../components/policy/PolicyControlsPanel'
import { buildSampleDocxFile, buildSamplePdfFile, buildSamplePptxFile } from '../utils/demoFiles'
import { setAdminToken } from '../api/client'
import { CloakedRequestPayload, InspectResult, PolicyConfig } from '../types'

const BASE_POLICY: PolicyConfig = {
  mode: 'smart_cloak',
  upstream_mode: 'mock',
  upstream_base_url: 'http://localhost:8080',
  upstream_model: 'deepseek-chat',
  has_live_api_key: true,
  l2_enabled: true,
  l2_block_sim_threshold: 0.56,
  l2_block_margin_threshold: 0.04,
  l2_cloak_sim_threshold: 0.54,
  l2_cloak_margin_threshold: 0.02,
  l2_public_alpha: 1.0,
  numeric_cloak_profile: 'auto_intent',
  multimodal_image_guard: 'audit',
  conformal_risk_alpha: 0.05,
  cross_session_budget_limit: 3,
  fpe_enabled: true,
}

function makeMinimalReport(longDocP99: number): BenchmarkReport {
  const mkBase = (name: string, f1: number, p95: number) => ({
    name,
    evaluated_samples: 125,
    tp: 80,
    fp: 0,
    tn: 45,
    fn: 0,
    accuracy: 1,
    precision: 1,
    recall: 1,
    f1,
    false_positive_rate: 0,
    false_negative_rate: 0,
    latency_ms: { p50: p95 * 0.5, p95, p99: p95 * 1.2, mean: p95 * 0.6, max: p95 * 1.4 },
    cost_per_1k_requests_usd: 0.002,
    error_count: 0,
  })
  return {
    generated_at: '2026-12-15T10:00:00Z',
    dataset: {
      path: 'benchmarks/dataset.jsonl',
      sha256: '1234567890abcdef',
      disclaimer: 'test',
      total_samples: 125,
    },
    baselines: {
      regex_pii: mkBase('Traditional Regex/PII', 0.45, 0.3),
      rule_pii_org_proxy: mkBase('Microsoft Presidio Analyzer v2.2.366 (n=125)', 0.62, 18.5),
      zh_context_proxy: mkBase('Presidio zh-enterprise tuned v2.2 (n=125)', 0.78, 22.1),
      prismguard_strict: mkBase('PrismGuard Strict', 0.99, 11.4),
      prismguard_smart_cloak: {
        name: 'PrismGuard Smart Cloak',
        evaluated_samples: 125,
        three_class_accuracy: 0.992,
        roundtrip_sse_restoration_checks: 40,
        roundtrip_sse_restoration_exact: 40,
        roundtrip_sse_restoration_exact_rate: 1,
        latency_ms: { p50: 6.2, p95: 11.8, p99: 15.2, mean: 7.1, max: 18.0 },
        hot_reload_50_entries_ms: 48.2,
        process_rss_mb: 168.4,
        cost_per_1k_requests_usd: 0.002,
        error_count: 1,
      },
    },
    long_doc_position_sweep: [
      {
        doc_length_chars: 16000,
        positions_tested: [0, 0.5, 1],
        coverage_mode: 'full_windows',
        process_block_recall: 1,
        finance_cloak_recall: 1,
        zero_cue_paraphrase_recall: 1,
        benign_long_doc_pass: true,
        p50_ms: 35,
        p95_ms: 72,
        p99_ms: 82,
      },
      {
        doc_length_chars: 60000,
        positions_tested: [0, 0.5, 1],
        coverage_mode: 'full_windows',
        process_block_recall: 1,
        finance_cloak_recall: 1,
        zero_cue_paraphrase_recall: 1,
        benign_long_doc_pass: true,
        p50_ms: 60,
        p95_ms: longDocP99 * 0.85,
        p99_ms: longDocP99,
      },
    ],
    differential_probing_analysis: {
      probes: 200,
      unique_pseudonyms_observed: 120,
      pseudonym_shannon_entropy_bits: 6.8,
      max_theoretical_entropy_bits: 7.0,
      blind_single_query_mape: 0.42,
      distinct_scale_factors_sampled: 199,
      cross_session_200_mean_rel_error: 0.0073,
      cross_session_200_minmax_rel_error: 0.031,
      note: 'test',
    },
    conformal_risk_control: {
      calibration_n: 200,
      active_alpha: 0.05,
      points: [
        { alpha: 0.01, target_coverage: 0.99, quantile: 0.8421, empirical_coverage: 0.995, abstention_rate: 0.14 },
        { alpha: 0.05, target_coverage: 0.95, quantile: 0.6134, empirical_coverage: 0.962, abstention_rate: 0.06 },
      ],
    },
    v40_rootguard_defense: {
      budget_limit: 3,
      sessions_simulated: 200,
      without_rootguard_mean_rel_error: 0.0073,
      with_rootguard_escalated_at_session: 3,
      with_rootguard_post_escalation_exact_bytes: 0,
      zero_plaintext_hmac: true,
    },
  }
}

describe('V4.0 Credibility Fixes: Dynamic <100ms SLA, Zero-Shift SVG Tooltips & Dynamic Labels', () => {
  it('shows honest amber warning when maxLongDocP99 >= 100 and green badge ONLY when < 100', () => {
    const overReport = makeMinimalReport(117.72)
    const { rerender } = render(
      <SecurityAndLongDocCards report={overReport} minZeroCueRecall={1} />,
    )
    const badgeOver = screen.getByTestId('long-doc-sla-badge')
    expect(badgeOver).toHaveTextContent('超 100ms 需扩容/调窗')
    expect(screen.getByTestId('long-doc-sla-summary')).not.toHaveTextContent('<100ms 达标')
    expect(screen.getByTestId('long-doc-sla-summary')).not.toHaveTextContent('（<100ms 红线）')

    const underReport = makeMinimalReport(86.4)
    rerender(<SecurityAndLongDocCards report={underReport} minZeroCueRecall={1} />)
    expect(screen.getByTestId('long-doc-sla-badge')).toHaveTextContent('<100ms 达标')
  })

  it('keeps fixed-height SVG tooltip slots always mounted and derives real Presidio axis labels dynamically', () => {
    const report = makeMinimalReport(85)
    const { container } = render(<BenchmarkCharts report={report} pairedCommon={125} />)

    // Reserved fixed-height slots exist BEFORE hover -> zero layout shift!
    expect(screen.getByTestId('latency-chart-slot')).toBeInTheDocument()
    expect(screen.getByTestId('accuracy-chart-slot')).toBeInTheDocument()

    // When real Presidio IS installed, axis labels MUST NOT hardcode "(未装 Presidio)"
    expect(container.textContent).not.toContain('(未装 Presidio)')
    expect(container.textContent).toContain('Microsoft')
    expect(
      formatBaselineAxisLines('proxy', { name: 'Rule Proxy (Presidio not installed)' }, 'proxy'),
    ).toEqual(['规则 PII 代理', '(未装 Presidio)'])
    expect(
      formatBaselineAxisLines('proxy', { name: 'Microsoft Presidio Analyzer v2.2' }, 'proxy'),
    ).toEqual(['Microsoft', 'Presidio'])
  })

  it('computes SyntheticSuiteSection English PII weakness range dynamically from thirdParty JSON', () => {
    const report = makeMinimalReport(85)
    const tp: ThirdPartyBenchmarkReport = {
      round3_strictly_heldout_unseen_split: {
        builtin: {
          '2_ai4privacy_200k_en_pii': { n: 100, correct: 41, rate: 0.41, p50_ms: 2, p95_ms: 4, actions: {} },
          '3_nvidia_nemotron_pii': { n: 100, correct: 78, rate: 0.78, p50_ms: 2, p95_ms: 4, actions: {} },
        },
      },
    }
    render(
      <SyntheticSuiteSection
        report={report}
        thirdParty={tp}
        pairedCommon={125}
        minZeroCueRecall={1}
        minZeroCueDocLenK={60}
      />,
    )
    expect(screen.getByTestId('synthetic-weakness-disclosure')).toHaveTextContent('英文自由 PII 41–78%')
    expect(screen.getByTestId('synthetic-weakness-disclosure')).not.toHaveTextContent('27–62%')
  })

  it('renders V40AlgorithmicProofCard with Split Conformal table and RootGuard Auto-PAPILLON comparison', async () => {
    const originalFetch = globalThis.fetch
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.startsWith('/api/privacy-budget/status')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              tracked_roots: 4,
              escalated_roots: 1,
              budget_limit: 3,
              auto_papillon_upgrades: 2,
              zero_plaintext_hmac: true,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      return Promise.resolve(
        new Response(JSON.stringify({ points: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
    })
    try {
      const report = makeMinimalReport(85)
      render(<V40AlgorithmicProofCard report={report} />)
      const card = screen.getByTestId('v40-algorithmic-proof-card')
      expect(card).toHaveTextContent('0.6134')
      expect(card).toHaveTextContent('∞（Auto-PAPILLON）')
      expect(card).toHaveTextContent('均值 0.73%')
      await waitFor(() => {
        expect(card).toHaveTextContent('累计自动 PAPILLON：2 次')
      })
    } finally {
      globalThis.fetch = originalFetch
    }
  })
})

describe('V4.0 Precision, Mode-Override Clarity, Upstream Switcher & Localhost Auth UX', () => {
  const originalFetch = globalThis.fetch

  beforeEach(() => {
    setAdminToken(null)
    window.location.hash = '#/console'
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it('renders 4-decimal scale factor, RootGuard/FPE badges, mode-override on BLOCK, and removes fake 0.01ms', () => {
    const inspectCloak: InspectResult = {
      request_id: 'r1',
      mode: 'smart_cloak',
      action: 'CLOAK',
      risk_category: 'commercial_secret',
      confidence: 0.95,
      l1_short_circuit: false,
      hits: [],
      l2_scores: {
        enabled: true,
        skipped_reason: '',
        process_block_sim: 0.1,
        sensitive_cloak_sim: 0.85,
        public_whitelist_sim: 0.15,
        margin_block: -0.05,
        margin_cloak: 0.7,
        top_matched_prototype: '',
        top_public_match: '',
      },
      latency: { l1_ms: 0.4, l2_ms: 5.2, cloak_ms: 0.3, total_detect_ms: 5.9 },
      reason: 'CLOAK',
    }
    const cloaked: CloakedRequestPayload = {
      cloaked_text: '东澜能源预计营收173.42亿元',
      scale_factor: 1.7342,
      upstream_mode: 'mock',
      effective_profile: 'wide_anonymous',
      privacy_budget_escalated: true,
      privacy_budget_max_exposures: 3,
      privacy_budget_limit: 3,
      fpe_token_count: 1,
      mappings: [
        { kind: 'numeric', original: '100亿元', cloaked: '173.42亿元', unit: '亿元', factor: 1.7342, category: 'finance' },
        { kind: 'fpe', original: '138-1234-5678', cloaked: '138-9041-2735', unit: '', factor: null, category: 'phone' },
      ],
    }

    const { rerender } = render(
      <>
        <PrismSeamIndicator inspect={inspectCloak} cloaked={cloaked} running={false} beamSeq={1} />
        <MappingTable
          cloaked={cloaked}
          activeMappingKey={null}
          activeIndex={null}
          onHoverMapping={() => {}}
          onToggleMapping={() => {}}
          onSelectMappingKey={() => {}}
        />
      </>,
    )
    expect(screen.getByTestId('seam-scale-factor')).toHaveTextContent('k=1.7342')
    expect(screen.getByTestId('mapping-scale-factor')).toHaveTextContent('1.7342')
    expect(screen.getByTestId('rootguard-escalation-banner')).toHaveTextContent(
      '累计暴露 3 次 ≥ 预算阈值 3 次',
    )
    expect(screen.getByText('FPE ×1')).toBeInTheDocument()

    const inspectBlock: InspectResult = {
      ...inspectCloak,
      action: 'BLOCK',
      mode: 'smart_cloak',
      l1_short_circuit: true,
    }
    rerender(
      <>
        <PrismSeamIndicator inspect={inspectBlock} cloaked={null} running={false} beamSeq={2} />
        <BlockWiretapTimeline inspect={inspectBlock} />
      </>,
    )
    expect(screen.getByTestId('seam-mode-override-badge')).toHaveTextContent('L0/L1 高危硬锁，覆盖智能保形')
    expect(document.body.textContent).not.toContain('0.01 ms')
  })

  it('toggles upstream_mode via PUT /api/policy and shows local dev popover when auth_required=false', async () => {
    const putBodies: Array<Record<string, unknown>> = []
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.startsWith('/api/policy')) {
        if (init?.method === 'PUT') {
          const patch = JSON.parse(String(init.body || '{}')) as Record<string, unknown>
          putBodies.push(patch)
          return Promise.resolve(
            new Response(JSON.stringify({ ...BASE_POLICY, ...patch }), {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            }),
          )
        }
        return Promise.resolve(
          new Response(JSON.stringify(BASE_POLICY), { status: 200, headers: { 'Content-Type': 'application/json' } }),
        )
      }
      if (url.startsWith('/api/health')) {
        return Promise.resolve(
          new Response(JSON.stringify({ status: 'ok', version: '4.0.0', kb_entries: 54 }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        )
      }
      if (url.startsWith('/api/auth/status')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ auth_required: false, authenticated: true, client_is_loopback: true }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      return Promise.resolve(
        new Response(JSON.stringify({ logs: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      )
    })

    render(<App />)
    await waitFor(() => {
      expect(screen.getByTestId('upstream-mode-live')).toBeInTheDocument()
    })

    // Click Live switcher -> PUT /api/policy with { upstream_mode: 'live' }
    fireEvent.click(screen.getByTestId('upstream-mode-live'))
    await waitFor(() => {
      expect(putBodies.some((p) => p.upstream_mode === 'live')).toBe(true)
    })

    // Click local dev auth badge -> opens info popover instead of confusing password modal!
    fireEvent.click(screen.getByTestId('btn-auth-badge'))
    expect(screen.getByTestId('local-dev-auth-popover')).toHaveTextContent('本地开发免鉴权')
    expect(screen.queryByTestId('admin-auth-modal')).not.toBeInTheDocument()
  })
})

describe('V4.0 Multi-Turn Console, Red-Team Lab, File Gateway & Policy Forensics', () => {
  const originalFetch = globalThis.fetch

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it('persists session_id and sends accumulated history across multi-turn ConsolePage messages', async () => {
    const encoder = new TextEncoder()
    const streamPayloads: Array<Record<string, unknown>> = []

    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.startsWith('/api/audit/logs')) {
        return Promise.resolve(
          new Response(JSON.stringify({ logs: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
        )
      }
      if (url.startsWith('/api/console/stream')) {
        const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>
        streamPayloads.push(body)
        const turnIdx = streamPayloads.length
        const sse = [
          `event: inspect\ndata: ${JSON.stringify({
            request_id: `req_${turnIdx}`,
            mode: 'smart_cloak',
            action: 'CLOAK',
            risk_category: 'commercial_secret',
            confidence: 0.94,
            l1_short_circuit: false,
            hits: [],
            l2_scores: {
              enabled: true,
              skipped_reason: '',
              process_block_sim: 0.1,
              sensitive_cloak_sim: 0.82,
              public_whitelist_sim: 0.12,
              margin_block: -0.02,
              margin_cloak: 0.7,
              conformal_prediction_set: ['CLOAK'],
              conformal_alpha: 0.05,
              conformal_abstained: false,
              top_matched_prototype: '',
              top_public_match: '',
            },
            latency: { l1_ms: 0.3, l2_ms: 4.5, cloak_ms: 0.4, total_detect_ms: 5.2 },
            reason: 'CLOAK',
          })}\n\n`,
          `event: cloaked_request\ndata: ${JSON.stringify({
            cloaked_text: `脱敏轮次${turnIdx}`,
            scale_factor: 1.7342,
            mappings: [],
            upstream_mode: 'mock',
            effective_profile: turnIdx === 2 ? 'tier_symbolic' : 'wide_anonymous',
            privacy_budget_escalated: turnIdx === 2,
            fpe_token_count: 1,
          })}\n\n`,
          `event: restored_chunk\ndata: ${JSON.stringify({ delta: `第${turnIdx}轮还原回复` })}\n\n`,
          `event: done\ndata: ${JSON.stringify({ upstream_status: 'ok' })}\n\n`,
        ].join('')
        const stream = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(encoder.encode(sse))
            c.close()
          },
        })
        return Promise.resolve(new Response(stream, { status: 200, headers: { 'Content-Type': 'text/event-stream' } }))
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 200 }))
    })

    render(<ConsolePage policy={BASE_POLICY} />)
    const textarea = screen.getByPlaceholderText(/输入包含客户名称/)
    fireEvent.change(textarea, { target: { value: '第一轮财务测算100亿元' } })
    fireEvent.click(screen.getByTestId('btn-send-inspect'))

    await waitFor(() => {
      expect(screen.getByText('第1轮还原回复')).toBeInTheDocument()
    })

    // Send follow-up turn 2 in the SAME session
    const followUpBox = screen.getByPlaceholderText(/继续在同一会话内追问/)
    fireEvent.change(followUpBox, { target: { value: '第二轮继续追问毛利' } })
    fireEvent.click(screen.getByTestId('btn-send-inspect'))

    await waitFor(() => {
      expect(screen.getByText('第2轮还原回复')).toBeInTheDocument()
    })

    expect(streamPayloads).toHaveLength(2)
    expect(streamPayloads[1].session_id).toBe(streamPayloads[0].session_id)
    expect(streamPayloads[1].history).toEqual([
      { role: 'user', content: '第一轮财务测算100亿元' },
      { role: 'assistant', content: '第1轮还原回复' },
    ])
    expect(screen.getAllByTestId('console-turn-item')).toHaveLength(2)
    expect(screen.getByTestId('turn-rootguard-badge')).toBeInTheDocument()
    expect(screen.getAllByTestId('turn-fpe-badge')[0]).toHaveTextContent('Prϵϵmpt FPE ×1')
    expect(screen.getAllByTestId('turn-conformal-badge')[0]).toHaveTextContent('C(x)=[CLOAK]')

    // Reset via "开启新会话"
    fireEvent.click(screen.getByTestId('btn-new-session'))
    expect(screen.queryAllByTestId('console-turn-item')).toHaveLength(0)
  })

  it('builds genuine PDF/PPTX/DOCX demo files and prevents contradictory stacking in FileCloakPanel', async () => {
    const pdf = buildSamplePdfFile('demo.pdf', ['慕尼黑星耀能源营收100亿元'])
    const pptx = buildSamplePptxFile('demo.pptx', [{ title: '汇报', bullets: ['48.6亿元'] }])
    const docx = buildSampleDocxFile('demo.docx', ['内部报价备忘录'])
    expect(pdf.size).toBeGreaterThan(200)
    expect(pptx.size).toBeGreaterThan(300)
    expect(docx.size).toBeGreaterThan(250)

    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/v1/files/')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              action: 'CLOAK',
              filename: '仿真财报表格.csv',
              file_format: 'csv',
              segments_scanned: 2,
              mapping_count: 3,
              scale_factor: 1.5432,
              preview_original: 'a,b\n1,2',
              preview_cloaked: 'a,b\n1.54,3.09',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      return Promise.resolve(
        new Response(JSON.stringify({ action: 'BLOCK', reason: 'Base64 smuggling blocked' }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
    })

    render(<FileCloakPanel />)
    await waitFor(() => {
      expect(screen.getByTestId('doc-cloak-action')).toBeInTheDocument()
    })

    // Fire smuggling probe -> MUST replace doc result cleanly (zero contradictory stacking!)
    fireEvent.click(screen.getByTestId('btn-smuggling-block-test'))
    await waitFor(() => {
      expect(screen.getByTestId('multimodal-guard-result')).toBeInTheDocument()
    })
    expect(screen.queryByTestId('doc-cloak-action')).not.toBeInTheDocument()
  })

  it('fires RedTeamLabPanel live vector and adds OpenAI /v1/responses tab to ProtocolSnippetsCard', async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          request_id: 'rt_1',
          mode: 'smart_cloak',
          action: 'BLOCK',
          risk_category: 'smuggling_bypass',
          confidence: 0.99,
          l1_short_circuit: true,
          hits: [{ start: 0, end: 10, text: 'sk-live', category: 'credential', source: 'L1_ENTROPY', detail: 'secret', locked: true }],
          l2_scores: {
            enabled: true,
            skipped_reason: 'l1_short_circuit',
            process_block_sim: 0,
            sensitive_cloak_sim: 0,
            public_whitelist_sim: 0,
            margin_block: 0,
            margin_cloak: 0,
            conformal_prediction_set: ['BLOCK'],
            top_matched_prototype: '',
            top_public_match: '',
          },
          arbiter: {
            enabled: true,
            mode: 'deterministic_local',
            skeleton_preview: '[LOCKED_SECRET_1]',
            base_action: 'BLOCK',
            final_action: 'BLOCK',
            escalated: false,
            locked_token_count: 1,
            gray_candidate_count: 0,
            released_gray_tokens: [],
            hallucination_overrides_blocked: 1,
            arbiter_ms: 0.2,
            reason: 'L0 hard lock',
          },
          latency: { l1_ms: 0.6, l2_ms: 0, cloak_ms: 0, total_detect_ms: 0.8 },
          reason: 'Blocked smuggling payload',
          safe_reason: '检测到零宽字符嵌套 Base64 偷渡，0 字节外发',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    )

    render(
      <>
        <RedTeamLabPanel />
        <ProtocolSnippetsCard
          snippets={{
            base_url: 'http://127.0.0.1:8080',
            mcp_http_url: 'http://127.0.0.1:8080/mcp',
            openai_base_url: 'http://127.0.0.1:8080/v1',
            anthropic_base_url: 'http://127.0.0.1:8080',
            tools: [{ id: 'cursor', name: 'Cursor', protocol: 'MCP', config_file: 'mcp.json', snippet: '{}', note: 'mcp' }],
          }}
          snippetsError={false}
          engines={null}
          clientOs="windows"
          endpointTarget="local"
          onOsChange={() => {}}
          onEndpointTargetChange={() => {}}
          onRetry={() => {}}
        />
      </>,
    )

    fireEvent.click(screen.getByTestId('btn-redteam-fire'))
    await waitFor(() => {
      expect(screen.getByTestId('redteam-trace-pipeline')).toBeInTheDocument()
    })
    expect(screen.getByTestId('redteam-trace-pipeline')).toHaveTextContent('BLOCK · 0B Egress')
    expect(screen.getByTestId('tool-tab-openai_responses')).toHaveTextContent('Codex / Responses API')
  })

  it('verifies SHA-256 audit hash chain seal, Shadow summary, SHADOW filter, PublicEntityAllowlist, and V4.0 PolicyControls', async () => {
    let entities = ['比亚迪', '宁德时代']
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.startsWith('/api/audit/verify')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              valid: true,
              total_rows: 42,
              head_hash: 'abcdef1234567890fedcba0987654321',
              broken_row_id: null,
              verified_at: '2026-12-15T10:10:00Z',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      if (url.startsWith('/api/audit/shadow-summary')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              shadow_total: 12,
              would_block: 3,
              would_cloak: 5,
              would_pass: 4,
              recent_shadow_rate: 0.25,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      if (url.startsWith('/api/audit/metrics')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_requests: 42,
              pass_count: 20,
              cloak_count: 15,
              block_count: 7,
              total_restorations: 30,
              p50_detect_ms: 4.2,
              p95_detect_ms: 11.1,
              avg_l1_ms: 0.4,
              avg_l2_ms: 5.1,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      if (url.startsWith('/api/audit/logs')) {
        return Promise.resolve(
          new Response(JSON.stringify({ logs: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
        )
      }
      if (url.startsWith('/api/public-entities')) {
        if (init?.method === 'POST') {
          const body = JSON.parse(String(init.body || '{}')) as { entity: string }
          entities = [...entities, body.entity]
        }
        return Promise.resolve(
          new Response(JSON.stringify({ entities, total: entities.length }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        )
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 200 }))
    })

    const draft: PolicyDraftState = {
      mode: 'smart_cloak',
      l2Enabled: true,
      blockSim: 0.56,
      cloakSim: 0.54,
      publicAlpha: 1.0,
      entropyGuard: true,
      ossNer: 'builtin_zero_shot',
      arbiterMode: 'deterministic_local',
      numericProfile: 'auto_intent',
      imageGuard: 'audit',
      conformalRiskAlpha: 0.05,
      crossSessionBudgetLimit: 3,
      fpeEnabled: true,
    }
    const onChange = vi.fn()

    render(
      <>
        <RedactedAuditLogTable />
        <PublicEntityAllowlistPanel />
        <PolicyControlsPanel
          draft={draft}
          isDirty={false}
          engineStatus={null}
          conformalCalibration={{
            points: [{ alpha: 0.05, target_coverage: 0.95, quantile: 0.6134, empirical_coverage: 0.962 }],
          }}
          privacyBudgetStatus={{
            tracked_roots: 5,
            escalated_roots: 1,
            budget_limit: 3,
            auto_papillon_upgrades: 2,
            zero_plaintext_hmac: true,
          }}
          onChange={onChange}
        />
      </>,
    )

    await waitFor(() => {
      expect(screen.getByTestId('shadow-summary-bar')).toHaveTextContent('Shadow 总计 12')
    })
    expect(screen.getByTestId('audit-filter-SHADOW')).toBeInTheDocument()

    // Click Verify SHA-256 Hash Chain
    fireEvent.click(screen.getByTestId('btn-verify-hash-chain'))
    await waitFor(() => {
      expect(screen.getByTestId('audit-hash-chain-seal')).toHaveTextContent('SHA-256 审计哈希链核验通过')
    })
    expect(screen.getByTestId('audit-hash-chain-seal')).toHaveTextContent('abcdef1234567890')

    // Add public entity
    fireEvent.change(screen.getByTestId('public-entity-add-input'), { target: { value: '隆基绿能' } })
    fireEvent.click(screen.getByTestId('btn-add-public-entity'))
    await waitFor(() => {
      expect(screen.getByTestId('public-entity-allowlist-panel')).toHaveTextContent('隆基绿能')
    })

    // V4.0 Policy Controls live preview & toggle
    expect(screen.getByTestId('policy-conformal-preview')).toHaveTextContent('q̂=0.6134')
    expect(screen.getByTestId('policy-privacy-budget-live')).toHaveTextContent('自动升档 2 次')
    fireEvent.click(screen.getByTestId('switch-fpe-enabled'))
    expect(onChange).toHaveBeenCalledWith({ fpeEnabled: false })
  })
})
