import React from 'react'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import {
  BenchmarkReport,
  ThirdPartyBenchmarkReport,
  computeThirdPartyTotalSamples,
  formatBaselineLabel,
} from '../components/benchmark/types'
import { BenchmarkCharts } from '../components/benchmark/BenchmarkCharts'
import { SecurityAndLongDocCards } from '../components/benchmark/SecurityAndLongDocCards'
import { ThirdPartyRealWebPanel } from '../components/benchmark/ThirdPartyRealWebPanel'
import { McpWorkbench, parseMcpDisplayPayload } from '../components/integrations/McpWorkbench'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..')
const REPORT_LATEST_PATH = path.join(REPO_ROOT, 'benchmarks', 'report_latest.json')
const THIRDPARTY_EVAL_PATH = path.join(REPO_ROOT, 'benchmarks', 'real_web_thirdparty_eval.json')

const realReport = JSON.parse(fs.readFileSync(REPORT_LATEST_PATH, 'utf-8')) as BenchmarkReport
const realThirdParty = JSON.parse(
  fs.readFileSync(THIRDPARTY_EVAL_PATH, 'utf-8'),
) as ThirdPartyBenchmarkReport

describe('Real benchmark JSON contract tests (prevent field-name drift forever)', () => {
  it('renders 32-paragraph genuinely_diverse_prose_audit, security regression audit, and zh_context_proxy from real report_latest.json', () => {
    const diverse = realReport.non_repetitive_long_doc_audit?.genuinely_diverse_prose_audit
    expect(diverse).toBeDefined()
    expect(diverse?.distinct_paragraphs).toBe(32)
    expect(diverse?.zero_cue_injections_tested).toBe(10)
    expect(diverse?.zero_cue_caught).toBe(10)

    const secAudit =
      realReport.v35_security_regression_audit ?? realReport.v34_security_regression_audit
    expect(secAudit).toBeDefined()
    expect(secAudit?.passed_checks).toBeGreaterThanOrEqual(29)

    render(React.createElement(SecurityAndLongDocCards, { report: realReport, minZeroCueRecall: 1 }))

    const diverseCard = screen.getByTestId('diverse-prose-audit-card')
    expect(diverseCard).toHaveTextContent('32 段无模板异构长文压测')
    expect(diverseCard).toHaveTextContent('10/10')

    const secCard = screen.getByTestId('security-regression-audit-card')
    expect(secCard).toHaveTextContent(`${secAudit!.passed_checks}/${secAudit!.total_checks} 通过`)

    // Never ship misleading legacy presidio_zh_tuned key in report_latest.json
    expect(realReport.baselines.presidio_zh_tuned).toBeUndefined()
    const zhProxy = realReport.baselines.zh_context_proxy
    if (zhProxy) {
      expect(screen.getByTestId('row-zh-context-proxy')).toBeInTheDocument()
    }
  })

  it('renders zero-dependency SVG charts and labels baselines honestly from baseline.name', () => {
    // Verify honest dynamic labeling helper
    expect(
      formatBaselineLabel({
        name: 'Rule-Based PII+Org Proxy Baseline (Regex/Pattern-Only; Presidio not installed: ModuleNotFoundError, n=125)',
      }),
    ).not.toContain('Presidio 实测')

    expect(
      formatBaselineLabel({
        name: 'Microsoft Presidio Analyzer v2.2 (n=125)',
      }),
    ).toBe('Presidio 实测')

    const { container } = render(
      React.createElement(BenchmarkCharts, {
        report: realReport,
        thirdParty: realThirdParty,
        pairedCommon: realReport.paired_common_subset?.common_sample_count ?? 125,
      }),
    )

    const latSvg = screen.getByTestId('svg-latency-chart')
    const accSvg = screen.getByTestId('svg-accuracy-chart')
    expect(latSvg.tagName.toLowerCase()).toBe('svg')
    expect(accSvg.tagName.toLowerCase()).toBe('svg')
    expect(latSvg).toHaveAttribute('role', 'img')
    expect(accSvg).toHaveAttribute('role', 'img')
    expect(latSvg.textContent).toContain('100 ms 红线')

    // Defaults to external stratified real-web paired comparison (n=126), NOT 100% internal regression
    expect(screen.getByTestId('chart-scope-real-web')).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByTestId('chart-scope-badge')).toHaveTextContent('外部真实公网同集配对')
    expect(accSvg.textContent).toContain('97.4%')
    expect(accSvg.textContent).toContain('95.0%')
    expect(accSvg.textContent).toContain('95.7%')
    expect(accSvg.textContent).not.toContain('PrismGuardStrict')

    // Switching to internal regression explicitly labels it as tuned / non-blind
    fireEvent.click(screen.getByTestId('chart-scope-internal'))
    expect(screen.getByTestId('chart-scope-internal')).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByTestId('chart-scope-badge')).toHaveTextContent('内部开发回归集')
    expect(accSvg.textContent).toContain('PrismGuardStrict')

    // If backend baseline says "Presidio not installed", chart MUST NOT falsely claim "Presidio 实测"
    const proxyName = (realReport.baselines.rule_pii_org_proxy?.name || '').toLowerCase()
    if (proxyName.includes('not installed')) {
      expect(container.textContent).not.toContain('Presidio 实测')
    }
  })

  it('renders ThirdPartyRealWebPanel percentages 100% dynamically from JSON across Round 3/4/5 tabs (zero hardcoded numbers)', () => {
    const mutated: ThirdPartyBenchmarkReport = JSON.parse(JSON.stringify(realThirdParty))
    mutated.round3_strictly_heldout_unseen_split!.builtin!['4_suolyer_webqa_zh_benign'].rate = 0.812
    mutated.round3_strictly_heldout_unseen_split!.builtin![
      '6_zh_wikipedia_corp_tech_benign'
    ].rate = 0.75 // => FPR 25.0%
    mutated.round3_strictly_heldout_unseen_split!.presidio_plugin![
      '7_arxiv_topcon_euv_papers_benign'
    ].rate = 0.222 // => FPR 77.8%

    render(
      React.createElement(ThirdPartyRealWebPanel, {
        data: mutated,
        loading: false,
        error: null,
      }),
    )

    // Header dynamically matches computed total (never hardcoded stale 1,043)
    const expectedTotal = computeThirdPartyTotalSamples(mutated)
    expect(expectedTotal).toBeGreaterThan(1043)
    expect(screen.getByTestId('thirdparty-real-web-panel')).toHaveTextContent(
      expectedTotal.toLocaleString(),
    )

    // Switch to Round 3 tab and verify dynamic summary strip updates verbatim from mutated JSON
    fireEvent.click(screen.getByTestId('thirdparty-tab-round3'))
    expect(screen.getByTestId('thirdparty-dynamic-benign-summary')).toHaveTextContent('81.2%')
    expect(screen.getByTestId('thirdparty-dynamic-weakness-summary')).toHaveTextContent('25.0%')
    expect(screen.getByTestId('thirdparty-dynamic-presidio-summary')).toHaveTextContent('22.2%')
    expect(screen.getByTestId('thirdparty-dynamic-presidio-summary')).toHaveTextContent('77.8%')
  })
})

describe('MCP JSON-RPC 2.0 contract parsing & rendering', () => {
  const originalFetch = globalThis.fetch

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it('reads result.tools on tools/list, effective_numeric_profile on prism_cloak, and renders red card on BLOCK', async () => {
    const toolsListRpc = {
      jsonrpc: '2.0',
      id: 1,
      result: {
        tools: [
          { name: 'prism_cloak', description: '双向保形脱敏' },
          { name: 'prism_safe_read_file', description: '安全读取文件' },
          { name: 'prism_safe_ask', description: '安全问答代理' },
          { name: 'prism_inspect', description: '本地入口检测' },
        ],
      },
    }

    const parsedTools = parseMcpDisplayPayload(toolsListRpc)
    expect(parsedTools.kind).toBe('tools')
    expect(parsedTools.tools).toHaveLength(4)

    const cloakRpc = {
      jsonrpc: '2.0',
      id: 2,
      result: {
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              action: 'CLOAK',
              session_id: 'mcp_sess_01',
              cloaked_text: '北欧极光能源预计营收115亿元',
              effective_numeric_profile: 'same_magnitude',
              magnitude_tier: '百亿级',
              mapping_count: 2,
            }),
          },
        ],
      },
    }
    const parsedCloak = parseMcpDisplayPayload(cloakRpc)
    expect(parsedCloak.kind).toBe('cloak')
    expect(parsedCloak.effectiveProfile).toBe('same_magnitude')
    expect(parsedCloak.magnitudeTier).toBe('百亿级')

    const blockRpc = {
      jsonrpc: '2.0',
      id: 4,
      result: {
        isError: true,
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              action: 'BLOCK',
              risk_category: 'sensitive_file_denied',
              reason: '禁止读取 .env 密钥文件',
            }),
          },
        ],
      },
    }
    const parsedBlock = parseMcpDisplayPayload(blockRpc)
    expect(parsedBlock.kind).toBe('block_or_error')
    expect(parsedBlock.errorMessage).toContain('.env')

    // End-to-end McpWorkbench auto-loads tools/list and activates the 2-column tools grid
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(toolsListRpc), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    render(React.createElement(McpWorkbench, { onMetaChange: () => {} }))
    await waitFor(() => {
      expect(screen.getByTestId('mcp-tools-grid')).toBeInTheDocument()
    })
    expect(screen.getByTestId('mcp-summary-bar')).toHaveTextContent('暴露工具 4 个')
    expect(screen.getByTestId('mcp-tools-grid')).toHaveTextContent('prism_cloak')
    expect(screen.getByTestId('mcp-tools-grid')).toHaveTextContent('prism_safe_read_file')
  })
})
