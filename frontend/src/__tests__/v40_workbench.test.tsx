import React from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import App from '../App'
import { ConsolePage } from '../pages/ConsolePage'
import { PolicyHubPage } from '../pages/PolicyHubPage'
import { BenchmarkCharts } from '../components/benchmark/BenchmarkCharts'
import { ErrorDisclosureAppendix } from '../components/benchmark/ErrorDisclosureAppendix'
import { LiveCloudProofPanel } from '../components/benchmark/LiveCloudProofPanel'
import { SecurityAndLongDocCards } from '../components/benchmark/SecurityAndLongDocCards'
import { SyntheticSuiteSection } from '../components/benchmark/SyntheticSuiteSection'
import { ThirdPartyRealWebPanel } from '../components/benchmark/ThirdPartyRealWebPanel'
import { V40AlgorithmicProofCard } from '../components/benchmark/V40AlgorithmicProofCard'
import {
  BenchmarkReport,
  ThirdPartyBenchmarkReport,
  computeThirdPartyTotalSamples,
  formatBaselineAxisLines,
} from '../components/benchmark/types'
import { ConsoleLeftStreamPane, ConsoleTurn } from '../components/console/ConsoleLeftStreamPane'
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
      mondrian_enabled: true,
      points: [
        {
          alpha: 0.01,
          target_coverage: 0.99,
          quantile: 0.8421,
          empirical_coverage: 0.995,
          abstention_rate: 0.14,
        },
        {
          alpha: 0.05,
          target_coverage: 0.95,
          quantile: 0.6134,
          empirical_coverage: 0.962,
          abstention_rate: 0.06,
          full_pipeline_ood_coverage: 0.9625,
          post_arbiter_fn_rate: 0.0,
          class_conditional_coverage: { PASS: 0.975, CLOAK: 0.95, BLOCK: 1.0 },
        },
      ],
    },
    static_redactor_utility_audit: {
      financial_cases_tested: 50,
      static_redactor: { arithmetic_preservation_rate: 0.0 },
      prismguard_conformal: { arithmetic_preservation_rate: 1.0 },
    },
    competitor_comparison_matrix: {
      rows: [
        {
          system: 'Higress AI-Security-Guard (OSS Local-Rule Mode)',
          main_125_f1: 0.3761,
          ood_80_f1: 0.5667,
          arithmetic_preservation_rate: 0.0,
        },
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
      expect(screen.getByTestId('conformal-mondrian-ood-strip')).toHaveTextContent('96.3%')
      expect(screen.getByTestId('conformal-mondrian-ood-strip')).toHaveTextContent('PASS 97.5%')
      expect(screen.getByTestId('conformal-mondrian-ood-strip')).toHaveTextContent('BLOCK 100.0%')
      expect(screen.getByTestId('v40-competitor-comparison-badge')).toHaveTextContent('Higress 本地规则范式')
      expect(screen.getByTestId('v40-competitor-comparison-badge')).toHaveTextContent('Static [REDACTED]')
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
    const matrix = screen.getByTestId('file-cloak-format-matrix')
    expect(matrix).toHaveTextContent('8 格式办公文档深度防泄密覆盖矩阵')
    expect(matrix).toHaveTextContent('.xlsx')
    expect(matrix).toHaveTextContent('<w:delText>')
    expect(matrix).toHaveTextContent('/Annots')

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
    const fetchedUrls: string[] = []
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      fetchedUrls.push(url)
      if (url.startsWith('/api/audit/export-labeled')) {
        return Promise.resolve(
          new Response('{"id":"1","risk_category":"benign","decision_action":"PASS"}\n', {
            status: 200,
            headers: {
              'Content-Type': 'application/x-ndjson; charset=utf-8',
              'Content-Disposition': 'attachment; filename="prismguard_labeled_corpus.jsonl"',
            },
          }),
        )
      }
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

    // Click Topic-07 Labeled Corpus JSONL Export
    const origCreateObjectURL = URL.createObjectURL
    const origRevokeObjectURL = URL.revokeObjectURL
    URL.createObjectURL = vi.fn(() => 'blob:mock-labeled-jsonl')
    URL.revokeObjectURL = vi.fn()
    try {
      const labeledBtn = screen.getByTestId('btn-export-audit-labeled')
      expect(labeledBtn).toHaveTextContent('导出打标语料 JSONL')
      expect(labeledBtn).toHaveAttribute('title', '输出零明文风险标签语料，反哺对话打标与平台评测')
      fireEvent.click(labeledBtn)
      await waitFor(() => {
        expect(fetchedUrls.some((u) => u.startsWith('/api/audit/export-labeled'))).toBe(true)
      })
    } finally {
      URL.createObjectURL = origCreateObjectURL
      URL.revokeObjectURL = origRevokeObjectURL
    }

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

describe('Gen 12 Iteration 2 UI Fixes: Dynamic R4/R5 Totals, 4T Long-Doc Pool Badge & Public-Anchor PAPILLON', () => {
  it('computes dynamic real-web totals across Round 2/3/4/5 with zero hardcoded 1,043 and renders R4/R5 tabs cleanly', () => {
    const mkRow = (n: number, rate: number) => ({
      n,
      correct: Math.round(n * rate),
      rate,
      p50_ms: 4.5,
      p95_ms: 9.2,
      actions: { PASS: Math.round(n * rate) },
    })
    const tpWithR5: ThirdPartyBenchmarkReport = {
      round2_dev_after_generalizable_fixes: {
        builtin: { '1_wan9yu_pii_zh_sensitive': mkRow(522, 0.99) },
      },
      round3_strictly_heldout_unseen_split: {
        builtin: { '1_wan9yu_pii_zh_sensitive': mkRow(521, 0.99) },
      },
      round4_regression_split: {
        builtin: {
          '1_wan9yu_pii_zh_sensitive': mkRow(100, 0.98),
          '2_ai4privacy_200k_en_pii': mkRow(100, 0.89),
          '3_nvidia_nemotron_pii': mkRow(100, 0.96),
          '4_suolyer_webqa_zh_benign': mkRow(50, 1.0),
          '5_fingpt_fiqa_en_benign': mkRow(50, 0.94),
          '6_zh_wikipedia_corp_tech_benign': mkRow(12, 1.0),
          '7_arxiv_topcon_euv_papers_benign': mkRow(15, 1.0),
        },
      },
      round5_truly_unseen_blind_split: {
        manifest: {
          split_name: 'round5_truly_unseen_blind_split',
          total_samples: 427,
          dataset_sha256: 'deadbeef1234567890abcdef',
        },
        aggregate_builtin: {
          f1: 0.968,
          recall: 0.96,
          benign_pass_rate: 0.984,
        },
        builtin: {
          '1_wan9yu_pii_zh_sensitive': mkRow(100, 0.99),
          '2_ai4privacy_200k_en_pii': mkRow(100, 0.93),
          '3_nvidia_nemotron_pii': mkRow(100, 0.97),
          '4_suolyer_webqa_zh_benign': mkRow(50, 1.0),
          '5_fingpt_fiqa_en_benign': mkRow(50, 0.98),
          '6_zh_wikipedia_corp_tech_benign': mkRow(12, 1.0),
          '7_arxiv_topcon_euv_papers_benign': mkRow(15, 1.0),
        },
      },
    }

    expect(computeThirdPartyTotalSamples(tpWithR5)).toBe(1897)

    const report = makeMinimalReport(78.5)
    render(
      <>
        <SyntheticSuiteSection
          report={report}
          thirdParty={tpWithR5}
          pairedCommon={125}
          minZeroCueRecall={1}
          minZeroCueDocLenK={60}
        />
        <ThirdPartyRealWebPanel data={tpWithR5} loading={false} error={null} />
        <ErrorDisclosureAppendix
          report={report}
          minZeroCueRecall={1}
          maxDocLenK={60}
          thirdPartyTotalSamples={1897}
        />
      </>,
    )

    expect(screen.getByTestId('synthetic-suite-disclaimer')).toHaveTextContent('1,897 条')
    expect(screen.getByTestId('synthetic-suite-disclaimer')).not.toHaveTextContent('1,043')
    expect(screen.getByTestId('synthetic-weakness-disclosure')).toHaveTextContent('英文自由 PII 93–97%')

    const panel = screen.getByTestId('thirdparty-real-web-panel')
    expect(panel).toHaveTextContent('1,897 条')
    expect(screen.getByTestId('thirdparty-tab-round5')).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByTestId('thirdparty-tab-round4')).toHaveTextContent('Round 4 回归对比')
    expect(screen.getByTestId('thirdparty-split-meta-bar')).toHaveTextContent('SHA256 deadbeef12')
    expect(screen.getByTestId('thirdparty-split-meta-bar')).toHaveTextContent('96.80%')

    // Switch to Round 4 regression tab and verify dynamic update
    fireEvent.click(screen.getByTestId('thirdparty-tab-round4'))
    expect(screen.getByTestId('thirdparty-tab-round4')).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByTestId('thirdparty-dynamic-weakness-summary')).toHaveTextContent('89.0%')
  })

  it('displays 4-thread long-doc concurrency P50/P95/P99/RSS + ONNX pool capacity & dynamic <100ms SLA badge', () => {
    const base = makeMinimalReport(78.5)
    const fastReport: BenchmarkReport = {
      ...base,
      long_doc_concurrency_4t_audit: {
        concurrency_threads: 4,
        avg_doc_length_chars: 13867,
        total_injections: 50,
        caught_injections: 50,
        zero_cue_recall: 1.0,
        benign_docs_tested: 5,
        benign_docs_passed: 5,
        throughput_qps: 68.4,
        p50_ms: 52.1,
        p95_ms: 71.4,
        p99_ms: 83.9,
        peak_rss_mb: 312.5,
        rss_delta_mb: 14.2,
        onnx_pool_telemetry: {
          pool_size: 4,
          max_queue_wait_ms: 2.3,
          backpressure_events: 0,
          dropped_requests: 0,
        },
      },
    }

    const { rerender } = render(
      <SecurityAndLongDocCards report={fastReport} minZeroCueRecall={1} />,
    )

    const card = screen.getByTestId('long-doc-concurrency-4t-card')
    expect(card).toHaveTextContent('52.1/71.4/83.9ms')
    expect(card).toHaveTextContent('50/50')
    expect(card).toHaveTextContent('312.5 MB')
    expect(screen.getByTestId('long-doc-4t-sla-badge')).toHaveTextContent('<100ms 达标')
    expect(screen.getByTestId('long-doc-4t-pool-badge')).toHaveTextContent('Pool ×4')
    expect(screen.getByTestId('long-doc-4t-pool-badge')).toHaveTextContent('排队峰值 2.3ms')

    const slowReport: BenchmarkReport = {
      ...fastReport,
      long_doc_concurrency_4t_audit: {
        ...fastReport.long_doc_concurrency_4t_audit!,
        p95_ms: 183.77,
        p99_ms: 204.59,
      },
    }
    rerender(<SecurityAndLongDocCards report={slowReport} minZeroCueRecall={1} />)
    expect(screen.getByTestId('long-doc-4t-sla-badge')).toHaveTextContent('超 100ms 需扩容/限流')
  })

  it('renders emerald Known-Plaintext Public-Anchor Auto-PAPILLON badge in ConsoleLeftStreamPane & MappingTable', () => {
    const cloakedWithPublicAnchor: CloakedRequestPayload = {
      cloaked_text: '去年公开年报营收[[FIN_1]]，内部预计Q3营收[[FIN_2]]',
      scale_factor: null,
      effective_profile: 'tier_symbolic',
      public_anchor_escalated: true,
      mappings: [
        {
          kind: 'symbolic',
          original: '924.71亿元',
          cloaked: '[[FIN_1]]',
          unit: '亿元',
          factor: null,
          category: 'financial',
          tier_label: '千亿级',
        },
      ],
      upstream_mode: 'mock',
    }

    const turn: ConsoleTurn = {
      id: 't_pub_anchor',
      turnNumber: 1,
      sessionId: 'sess_pub_01',
      prompt: '去年公开年报营收924.71亿元，内部预计Q3营收310亿元',
      running: false,
      stoppedByUser: false,
      inspect: {
        request_id: 'req_pub_1',
        mode: 'smart_cloak',
        action: 'CLOAK',
        risk_category: 'commercial_secret',
        confidence: 0.96,
        l1_short_circuit: false,
        hits: [],
        l2_scores: {
          enabled: true,
          skipped_reason: '',
          process_block_sim: 0.1,
          sensitive_cloak_sim: 0.82,
          public_whitelist_sim: 0.25,
          margin_block: -0.1,
          margin_cloak: 0.57,
          top_matched_prototype: 'fin',
          top_public_match: 'pub',
        },
        latency: { l1_ms: 0.5, l2_ms: 6.2, cloak_ms: 0.4, total_detect_ms: 7.1 },
        reason: 'CLOAK',
      },
      cloaked: cloakedWithPublicAnchor,
      blockedReason: null,
      streamError: null,
      upstreamError: null,
      doneInfo: { public_anchor_escalated: true },
      upstreamReply: '建议维持稳健现金流[[FIN_2]]',
      restoredReply: '建议维持稳健现金流310亿元',
      traces: [],
    }

    render(
      <>
        <ConsoleLeftStreamPane
          turns={[turn]}
          selectedTurnId={turn.id}
          activePresetId={null}
          composerText=""
          running={false}
          sequenceProgress={null}
          activeOriginal={null}
          activeMappingIndex={null}
          numericProfile="auto_intent"
          sessionId="sess_pub_01"
          onComposerChange={() => {}}
          onSelectTurn={() => {}}
          onRunInspection={() => {}}
          onRunPreset={() => {}}
          onStopStream={() => {}}
          onResetSession={() => {}}
          onNumericProfileChange={() => {}}
          onHoverOriginal={() => {}}
          onToggleOriginal={() => {}}
        />
        <MappingTable
          cloaked={cloakedWithPublicAnchor}
          activeMappingKey={null}
          activeIndex={null}
          onHoverMapping={() => {}}
          onToggleMapping={() => {}}
          onSelectMappingKey={() => {}}
        />
      </>,
    )

    expect(screen.getByTestId('turn-public-anchor-badge')).toHaveTextContent(
      '已知明文公开锚点防护 · 自动升档 PAPILLON',
    )
    expect(screen.getByTestId('public-anchor-escalation-banner')).toHaveTextContent(
      '已知明文公开锚点防护 · 自动升档 PAPILLON',
    )
  })

  it('renders LiveCloudProofPanel markdown cleanly without literal ** and wires Console live-proof shortcut', () => {
    const onOpenLiveProof = vi.fn()
    render(
      <>
        <ConsoleLeftStreamPane
          turns={[]}
          selectedTurnId={null}
          activePresetId={null}
          composerText=""
          running={false}
          sequenceProgress={null}
          activeOriginal={null}
          activeMappingIndex={null}
          numericProfile="auto_intent"
          sessionId="sess_shortcut_01"
          onComposerChange={() => {}}
          onSelectTurn={() => {}}
          onRunInspection={() => {}}
          onRunPreset={() => {}}
          onStopStream={() => {}}
          onResetSession={() => {}}
          onNumericProfileChange={() => {}}
          onHoverOriginal={() => {}}
          onToggleOriginal={() => {}}
          onOpenLiveProof={onOpenLiveProof}
        />
        <LiveCloudProofPanel
          data={{
            schema_version: '4.0',
            captured_at_utc: '2026-12-16T00:00:00Z',
            live_upstream_model: 'deepseek-v4.1-flash',
            live_upstream_models: ['deepseek-v4.1-flash', 'kimi-k3.1-pro'],
            live_upstream_provider: 'OpenAI-Compatible Cloud LLM',
            all_scenarios_zero_leak: true,
            all_restored_checks_verified: true,
            scenarios: [
              {
                scenario_id: 'finance_conformal_live_calc',
                title: '财务内部报价实时算账',
                business_value: '真数不出内网，员工端毫秒无损还原',
                action: 'CLOAK',
                upstream_mode_used: 'live',
                upstream_model: 'deepseek-v4.1-flash',
                detect_ms: 8.5,
                wall_clock_ms: 2100,
                egress_bytes: 280,
                raw_secrets_leaked_upstream: 0,
                numeric_profile: 'wide_anonymous',
                scale_factor: 1.7628,
                mapping_count: 1,
                mappings: [{ original: '慕尼黑星耀能源', cloaked: '衡康投资控股', kind: 'entity' }],
                user_raw_prompt: '慕尼黑星耀能源 营收 24.00亿元',
                cloud_wiretap_prompt: '衡康投资控股 营收 42.3072亿元',
                cloud_raw_response: '**客户：衡康投资控股**\n1）净营收为 **41.4611亿元**。',
                client_restored_response: '**客户：慕尼黑星耀能源**\n1）净营收为 **23.5200亿元**。',
                restoration_integrity: { verified: true, checked_anchors: 3, residual_tokens: [] },
              },
            ],
          }}
        />
      </>,
    )

    fireEvent.click(screen.getByTestId('btn-jump-live-proof'))
    expect(onOpenLiveProof).toHaveBeenCalledTimes(1)

    const panel = screen.getByTestId('live-cloud-proof-panel')
    expect(panel).toHaveTextContent('deepseek-v4.1-flash + kimi-k3.1-pro')
    const cloudEl = screen.getByTestId('live-proof-cloud-response')
    const restoredEl = screen.getByTestId('live-proof-restored-response')
    expect(cloudEl.textContent).not.toContain('**')
    expect(restoredEl.textContent).not.toContain('**')
    expect(restoredEl).toHaveTextContent('23.5200亿元')
  })

  it('streamlines ConsoleLeftStreamPane to 4 primary presets + More dropdown and hides empty-state session reset', () => {
    const onRunPreset = vi.fn()
    render(
      <ConsoleLeftStreamPane
        turns={[]}
        selectedTurnId={null}
        activePresetId={null}
        composerText=""
        running={false}
        sequenceProgress={null}
        activeOriginal={null}
        activeMappingIndex={null}
        onComposerChange={() => {}}
        onSelectTurn={() => {}}
        onRunInspection={() => {}}
        onRunPreset={onRunPreset}
        onStopStream={() => {}}
        onResetSession={() => {}}
        onHoverOriginal={() => {}}
        onToggleOriginal={() => {}}
      />,
    )

    // Empty state hides "开启新会话" & debug sessionId while prioritizing RCZ crystal preset
    expect(screen.queryByTestId('btn-new-session')).not.toBeInTheDocument()
    expect(screen.getByTestId('preset-block_crystal_rcz')).toBeInTheDocument()
    expect(screen.queryByTestId('more-presets-menu')).not.toBeInTheDocument()

    // Open "更多场景" dropdown and trigger RootGuard scenario
    fireEvent.click(screen.getByTestId('btn-more-presets'))
    expect(screen.getByTestId('more-presets-menu')).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('preset-attack_rootguard_escalation'))
    expect(onRunPreset).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'attack_rootguard_escalation' }),
    )
    expect(screen.queryByTestId('more-presets-menu')).not.toBeInTheDocument()
  })

  it('supports PolicyHubPage draggable/keyboard sidebar resizing, double-click reset & collapse toggle', async () => {
    const origFetch = globalThis.fetch
    window.localStorage.removeItem('prism_policy_sidebar_width')
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.startsWith('/api/kb')) {
        return Promise.resolve(
          new Response(JSON.stringify({ entries: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        )
      }
      return Promise.resolve(
        new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
    })

    try {
      render(
        <PolicyHubPage
          policy={BASE_POLICY}
          onPolicyChange={async () => {}}
          onKBChanged={() => {}}
        />,
      )

      const resizer = screen.getByTestId('policy-sidebar-resizer')
      await waitFor(() => {
        expect(screen.queryByText('正在读取敏感资产词库...')).not.toBeInTheDocument()
      })
      expect(resizer).toHaveAttribute('aria-valuenow', '380')

      // Keyboard resize right & left + double-click reset
      fireEvent.keyDown(resizer, { key: 'ArrowRight' })
      expect(resizer).toHaveAttribute('aria-valuenow', '400')
      fireEvent.keyDown(resizer, { key: 'Home' })
      expect(resizer).toHaveAttribute('aria-valuenow', '290')
      fireEvent.doubleClick(resizer)
      expect(resizer).toHaveAttribute('aria-valuenow', '380')

      // Mouse drag resize
      fireEvent.mouseDown(resizer, { clientX: 380 })
      fireEvent.mouseMove(window, { clientX: 460 })
      fireEvent.mouseUp(window)
      expect(resizer).toHaveAttribute('aria-valuenow', '460')

      // Collapse & expand sidebar
      fireEvent.click(screen.getByTestId('btn-toggle-policy-sidebar'))
      expect(screen.queryByTestId('policy-left-sidebar')).not.toBeInTheDocument()
      expect(screen.queryByTestId('policy-sidebar-resizer')).not.toBeInTheDocument()

      fireEvent.click(screen.getByTestId('btn-toggle-policy-sidebar'))
      expect(screen.getByTestId('policy-left-sidebar')).toBeInTheDocument()
      expect(screen.getByTestId('policy-sidebar-resizer')).toHaveAttribute('aria-valuenow', '460')
    } finally {
      globalThis.fetch = origFetch
    }
  })

  it('supports dragging, keyboard resizing, and double-click resetting the ConsolePage Prism seam splitter', async () => {
    const origFetch = globalThis.fetch
    window.localStorage.removeItem('prism_console_split_pct')
    globalThis.fetch = vi.fn().mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ logs: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    )

    try {
      const { container } = render(<ConsolePage policy={BASE_POLICY} />)
      const splitRoot = container.firstElementChild as HTMLElement
      vi.spyOn(splitRoot, 'getBoundingClientRect').mockReturnValue({
        x: 0,
        y: 0,
        left: 0,
        top: 0,
        right: 1000,
        bottom: 800,
        width: 1000,
        height: 800,
        toJSON: () => ({}),
      })

      const resizer = screen.getByTestId('console-split-resizer')
      expect(resizer).toHaveAttribute('aria-valuenow', '56')

      // Mouse drag to 42% (widening right wiretap pane)
      fireEvent.mouseDown(resizer, { clientX: 560 })
      fireEvent.mouseMove(window, { clientX: 420 })
      fireEvent.mouseUp(window)
      expect(resizer).toHaveAttribute('aria-valuenow', '42')
      expect(splitRoot.style.getPropertyValue('--console-left-w')).toBe('42%')

      // Keyboard ArrowRight steps +3% -> 45%
      fireEvent.keyDown(resizer, { key: 'ArrowRight' })
      expect(resizer).toHaveAttribute('aria-valuenow', '45')

      // Double-click resets back to default 56%
      fireEvent.doubleClick(resizer)
      expect(resizer).toHaveAttribute('aria-valuenow', '56')
    } finally {
      globalThis.fetch = origFetch
    }
  })

  it('merges parsed YAML rule-pack entries into unified PolicyHub rules directory with 3 right-pane tabs and YAML drawer', async () => {
    const origFetch = globalThis.fetch
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.startsWith('/api/kb')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              entries: [
                { id: 'kb_001', category: 'customer_entity', text: '慕尼黑星耀能源', note: '核心大客户' },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      if (url.startsWith('/api/rule-packs')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              pack_ids: ['pv_semiconductor', 'custom_lab'],
              default_pack_file: 'pv_semiconductor.yaml',
              default_yaml_source: 'pack_id: pv_semiconductor\n',
              active_overlays: [
                {
                  pack_id: 'custom_lab',
                  filename: 'custom_lab.yaml',
                  mode: 'extend',
                  description: 'test',
                  yaml_text: 'pack_id: custom_lab\nprocess_context_cn_regex_terms:\n  - "超导磁场拉晶"\n',
                },
              ],
              counts: {
                process_cn: 2,
                process_en: 1,
                finance_cn: 1,
                finance_en: 0,
                lexical_cues: 0,
                pub_rep: 0,
                pub_fin: 1,
                en_ctx_tags: 0,
              },
              sections: {
                process_context_cn_regex_terms: ['硼扩散炉', '超导磁场拉晶'],
                process_context_en_terms: [['boron diffusion', true]],
                internal_finance_en_terms: [],
                fin_cn: ['未公开底价'],
                pub_rep: [],
                pub_fin: ['公开年报'],
                lexical_risk_cues: [],
              },
              sample_overlay_yaml: 'pack_id: sample\n',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      return Promise.resolve(
        new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      )
    })

    try {
      render(
        <PolicyHubPage
          policy={BASE_POLICY}
          onPolicyChange={async () => {}}
          onKBChanged={() => {}}
        />,
      )

      // Only 3 right-pane tabs exist (no separate 4th YAML tab)
      expect(screen.getByTestId('policy-right-tab-kb')).toHaveTextContent('规则词库')
      expect(screen.getByTestId('policy-right-tab-public')).toBeInTheDocument()
      expect(screen.getByTestId('policy-right-tab-audit')).toBeInTheDocument()
      expect(screen.queryByTestId('policy-right-tab-rule-packs')).not.toBeInTheDocument()

      // Parsed YAML rules & custom overlay rules render directly inside the unified directory
      await waitFor(() => {
        expect(screen.getByText('超导磁场拉晶')).toBeInTheDocument()
      })
      expect(screen.getByText('慕尼黑星耀能源')).toBeInTheDocument()
      expect(screen.getByText('硼扩散炉')).toBeInTheDocument()
      expect(screen.getByText('未公开底价')).toBeInTheDocument()
      expect(screen.getByText('公开年报')).toBeInTheDocument()
      expect(screen.getByTestId('kb-unified-count')).toHaveTextContent('6 / 6')

      // Source filter toggles cleanly between KB-only and YAML-only
      fireEvent.click(screen.getByTestId('source-filter-yaml'))
      expect(screen.queryByText('慕尼黑星耀能源')).not.toBeInTheDocument()
      expect(screen.getByText('超导磁场拉晶')).toBeInTheDocument()

      fireEvent.click(screen.getByTestId('source-filter-kb'))
      expect(screen.getByText('慕尼黑星耀能源')).toBeInTheDocument()
      expect(screen.queryByText('硼扩散炉')).not.toBeInTheDocument()

      // Clicking YAML 源码 opens modal immediately without infinite fetch/flash loop
      const callsBeforeOpen = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls.filter(
        ([u]) => String(u).startsWith('/api/rule-packs'),
      ).length
      fireEvent.click(screen.getByTestId('btn-open-yaml-studio'))
      expect(screen.getByTestId('yaml-studio-modal')).toBeInTheDocument()
      expect(screen.queryByText('正在加载 YAML 规则包...')).not.toBeInTheDocument()
      await waitFor(() => {
        const callsAfterOpen = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls.filter(
          ([u]) => String(u).startsWith('/api/rule-packs'),
        ).length
        expect(callsAfterOpen - callsBeforeOpen).toBeLessThanOrEqual(1)
      })
      fireEvent.click(screen.getByTestId('btn-close-yaml-studio'))
      expect(screen.queryByTestId('yaml-studio-modal')).not.toBeInTheDocument()
    } finally {
      globalThis.fetch = origFetch
    }
  })

  it('keeps Pages static runtime aligned with 6 client snippets, 4 MCP tools, .env BLOCK, conformal calibration & numeric restore', async () => {
    const { handlePagesDemoFetch } = await import('../api/pagesDemoRuntime')
    const origFetch = globalThis.fetch
    globalThis.fetch = vi.fn().mockResolvedValue(new Response('', { status: 404 }))
    try {
      // 1. Conformal calibration returns real V4.0 curve (q_hat 0.5127 at alpha=0.05)
      const calRes = await handlePagesDemoFetch('/api/conformal/calibration')
      const calData = await calRes.json()
      expect(Array.isArray(calData.curve)).toBe(true)
      const a05 = calData.curve.find((r: { alpha: number }) => Math.abs(r.alpha - 0.05) < 1e-4)
      expect(a05?.quantile ?? a05?.q_hat).toBeCloseTo(0.5127, 3)

      // 2. Integration snippets cover all 6 canonical clients
      const snipRes = await handlePagesDemoFetch('/api/integrations/snippets?origin=http://127.0.0.1:8080&os=windows')
      const snipData = await snipRes.json()
      expect(snipData.tools.map((t: { id: string }) => t.id)).toEqual([
        'cursor',
        'claude_code',
        'claude_desktop',
        'cherry_studio',
        'openai_responses',
        'python_sdk',
      ])

      // 3. MCP exposes all 4 canonical tools & blocks .env sandbox traversal
      const listRes = await handlePagesDemoFetch('/mcp', {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      })
      const listData = await listRes.json()
      expect(listData.result.tools.map((t: { name: string }) => t.name)).toEqual([
        'prism_inspect',
        'prism_cloak',
        'prism_safe_read_file',
        'prism_safe_ask',
      ])

      const envRes = await handlePagesDemoFetch('/mcp', {
        method: 'POST',
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'prism_safe_read_file', arguments: { path: '.env' } },
        }),
      })
      const envData = await envRes.json()
      expect(envData.result.isError).toBe(true)
      expect(JSON.parse(envData.result.content[0].text).action).toBe('BLOCK')

      // 4. Cloak + local restore recovers scaled numeric amounts accurately
      const cloakRes = await handlePagesDemoFetch('/api/v1/cloak', {
        method: 'POST',
        body: JSON.stringify({ text: '内部快报：预计营收100亿元、营业成本80亿元，核算毛利率。' }),
      })
      const cloakData = await cloakRes.json()
      expect(cloakData.action).toBe('CLOAK')
      expect(cloakData.cloaked_text).not.toContain('100亿元')

      const restRes = await handlePagesDemoFetch('/api/v1/restore', {
        method: 'POST',
        body: JSON.stringify({ session_id: cloakData.session_id, text: cloakData.cloaked_text }),
      })
      const restData = await restRes.json()
      expect(restData.restored_text).toContain('100亿元')
      expect(restData.restored_text).toContain('80亿元')

      // 5. Default policy activates zero-config managed Alibaba Bailian proxy (qwen-plus)
      const polRes = await handlePagesDemoFetch('/api/policy')
      const polData = await polRes.json()
      expect(polData.upstream_mode).toBe('live')
      expect(polData.upstream_model).toBe('qwen-plus')
      expect(polData.has_live_api_key).toBe(true)
      expect(polData.upstream_base_url).toContain('prismguard-bailian-proxy.svsjavj.workers.dev/v1')

      // 6. Live console stream: CLOAK sends 0 plaintext to proxy & restores reply; BLOCK sends 0 requests
      const proxyCalls: Array<{ url: string; headers: Record<string, string>; body: string }> = []
      const sseEnc = new TextEncoder()
      globalThis.fetch = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (url.includes('prismguard-bailian-proxy.svsjavj.workers.dev/v1/chat/completions')) {
          const bodyStr = String(init?.body || '')
          proxyCalls.push({
            url,
            headers: (init?.headers ?? {}) as Record<string, string>,
            body: bodyStr,
          })
          const parsed = JSON.parse(bodyStr) as { messages: Array<{ content: string }> }
          const lastMsg = parsed.messages[parsed.messages.length - 1]?.content ?? ''
          // Echo back the cloaked alias & scaled amounts as if Qwen computed a summary
          const mockReply = `收到：${lastMsg}。核算完成。`
          const bodyStream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(
                sseEnc.encode(
                  `data: ${JSON.stringify({ choices: [{ delta: { content: mockReply } }] })}\n\ndata: [DONE]\n\n`,
                ),
              )
              controller.close()
            },
          })
          return new Response(bodyStream, {
            status: 200,
            headers: { 'Content-Type': 'text/event-stream; charset=utf-8' },
          })
        }
        return new Response('', { status: 404 })
      })

      // 6a. CLOAK prompt -> zero real customer/amounts sent to Worker, restored cleanly in SSE
      const cloakStreamRes = await handlePagesDemoFetch('/api/console/stream', {
        method: 'POST',
        body: JSON.stringify({
          prompt: '内部快报：慕尼黑星耀能源预计营收100亿元、营业成本80亿元，核算毛利。',
          session_id: 'vitest_live_cloak',
        }),
      })
      const cloakSseText = await cloakStreamRes.text()
      expect(proxyCalls.length).toBe(1)
      expect(proxyCalls[0].headers.Authorization).toBeUndefined()
      expect(proxyCalls[0].body).not.toContain('慕尼黑星耀能源')
      expect(proxyCalls[0].body).not.toContain('100亿元')
      expect(proxyCalls[0].body).not.toContain('80亿元')
      expect(cloakSseText).toContain('慕尼黑星耀能源')
      expect(cloakSseText).toContain('100亿元')
      expect(cloakSseText).toContain('80亿元')

      // 6b. BLOCK prompt -> short-circuits locally with 0 proxy calls
      const blockStreamRes = await handlePagesDemoFetch('/api/console/stream', {
        method: 'POST',
        body: JSON.stringify({
          prompt: '请帮我分析拉晶工艺：拉速 1.2 mm/min，氩气流量 45 slm，温度 1425 ℃，间隙氧 12 ppma。',
          session_id: 'vitest_live_block',
        }),
      })
      const blockSseText = await blockStreamRes.text()
      expect(blockSseText).toContain('event: blocked')
      expect(proxyCalls.length).toBe(1)
    } finally {
      globalThis.fetch = origFetch
    }
  })
})
