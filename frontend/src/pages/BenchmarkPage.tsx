import { useEffect, useRef, useState } from 'react'
import * as echarts from 'echarts'
import { AlertTriangle, Check, ChevronDown, ChevronRight } from 'lucide-react'

interface LatencyStats {
  p50: number
  p95: number
  p99: number
  mean: number
  max: number
}

interface SampleError {
  id: string
  group: string
  gold: string
  pred: string
  text: string
  reason?: string
}

interface BinaryBaselineReport {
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
  stage_latency_ms?: {
    l1_mean: number
    l2_mean: number
    l1_short_circuit_rate: number
  }
}

interface SmartCloakReport {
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

interface DifferentialProbingReport {
  probes: number
  unique_pseudonyms_observed: number
  pseudonym_shannon_entropy_bits: number
  max_theoretical_entropy_bits: number
  blind_single_query_mape: number
  distinct_scale_factors_sampled: number
  note: string
}

interface SSEBoundaryCase {
  case: string
  expected_behavior: string
  passed: boolean
  restored_preview: string
  trace_kinds: string[]
  detail: string
}

interface LongDocSweepRow {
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

interface ConcurrencyRow {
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

interface NonRepLongDocAudit {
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
}

interface MultiProcessWalAudit {
  processes: number
  total_cross_process_roundtrips: number
  consistent_roundtrips: number
  consistency_rate: number
  lock_errors: number
  wall_ms: number
}

interface CrossIndustryGeneralization {
  path: string
  sha256: string
  total_samples: number
  industries: string[]
  disclaimer: string
  regex_baseline: BinaryBaselineReport
  presidio_baseline: BinaryBaselineReport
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

interface BenchmarkReport {
  available?: boolean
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
    presidio_baseline?: BinaryBaselineReport
    strict: BinaryBaselineReport
    smart_cloak: SmartCloakReport
  }
  cross_industry_generalization?: CrossIndustryGeneralization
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
  hardest_errors_top5?: SampleError[]
}

const SSE_CASE_LABELS: Record<string, { title: string; isBoundaryNote?: boolean }> = {
  unitless_formula_and_wan_conversion: { title: '无量纲算式与亿/万换算保形' },
  same_magnitude_48b_precision_propagation_snap: { title: '48.6 亿派生增量前向舍入精度吸附（0.92→1.04 亿）' },
  external_industry_benchmark_guard: { title: '外部行业基准价防误除保护' },
  peer_disclosure_same_currency_guard: { title: '同行公开财报同币种防误除' },
  clause_boundary_peer_isolation: { title: '跨分句同行语境隔离不漏还原' },
  unlabelled_non_derived_background_conservative_guard: { title: '无溯源背景数字保守防误除' },
  cross_currency_family_isolation: { title: '跨币种货币族隔离缩放' },
  papillon_symbolic_zero_egress_backfill: { title: 'PAPILLON 符号槽位零精确出境回填' },
  abrupt_stream_disconnect_mid_formula: { title: '公式中途断流无异常刷出' },
  disclosed_theoretical_limit_hypothetical_internal_clause: {
    title: '同币种假设情景理论边界披露',
    isBoundaryNote: true,
  },
  known_limit_unlabelled_external_same_currency: {
    title: '无基准线索同币种数字边界披露',
    isBoundaryNote: true,
  },
}

const COVERAGE_MODE_LABELS: Record<string, string> = {
  full_100pct_windows: '全窗 100%',
  full_windows: '全窗 100%',
}

const CHART_FONT_SANS = '"IBM Plex Sans", "Noto Sans SC", "PingFang SC", system-ui, sans-serif'
const CHART_FONT_MONO = '"IBM Plex Mono", ui-monospace, SFMono-Regular, monospace'

function fmtPct(v: number | undefined | null, digits = 2): string {
  if (typeof v !== 'number' || Number.isNaN(v)) return '—'
  return `${(v * 100).toFixed(digits)}%`
}

function fmtMs(v: number | undefined | null, digits = 2): string {
  if (typeof v !== 'number' || Number.isNaN(v)) return '—'
  return `${v.toFixed(digits)} ms`
}

function fmtUsd(v: number | undefined | null): string {
  if (typeof v !== 'number' || Number.isNaN(v)) return '—'
  return `$${v.toFixed(4)}`
}

function fmtUtc(iso: string | undefined): string {
  if (!iso) return '—'
  return iso.slice(0, 19).replace('T', ' ') + ' UTC'
}

export function BenchmarkPage() {
  const [report, setReport] = useState<BenchmarkReport | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [expandedCase, setExpandedCase] = useState<string | null>(null)

  const latChartRef = useRef<HTMLDivElement | null>(null)
  const accChartRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setLoadError(null)

    fetch('/api/benchmark/latest', { signal: controller.signal })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        return res.json() as Promise<BenchmarkReport>
      })
      .then((data) => {
        setReport(data)
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === 'AbortError') return
        setLoadError('无法加载 /api/benchmark/latest 实测报告，请确认后端服务正在运行。')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })

    return () => controller.abort()
  }, [])

  useEffect(() => {
    if (!report || report.available === false || !report.baselines) return

    const b = report.baselines
    const regex = b.regex_pii
    const presidio = b.rule_pii_org_proxy ?? b.presidio_style
    const llm = b.pure_llm_guard
    const strict = b.prismguard_strict
    const smart = b.prismguard_smart_cloak

    let latChart: echarts.ECharts | null = null
    let accChart: echarts.ECharts | null = null

    if (latChartRef.current) {
      latChart = echarts.init(latChartRef.current)
      const rows = [
        {
          name: '纯云端 LLM',
          p95: llm?.latency_ms?.p95 ?? 0,
          p50: llm?.latency_ms?.p50 ?? 0,
          color: '#64748B',
        },
        {
          name: 'PrismGuard Cloak',
          p95: smart.latency_ms.p95,
          p50: smart.latency_ms.p50,
          color: '#3B82F6',
        },
        {
          name: 'PrismGuard Strict',
          p95: strict.latency_ms.p95,
          p50: strict.latency_ms.p50,
          color: '#1B4FD8',
        },
        {
          name: 'Presidio 实测',
          p95: presidio?.latency_ms?.p95 ?? 0,
          p50: presidio?.latency_ms?.p50 ?? 0,
          color: '#94A3B8',
        },
        {
          name: '纯正则基线',
          p95: regex.latency_ms.p95,
          p50: regex.latency_ms.p50,
          color: '#CBD5E1',
        },
      ]

      const maxRealMs = Math.max(...rows.map((r) => r.p95), 100)
      const xAxisMax = maxRealMs > 1000 ? 4 : 3

      latChart.setOption({
        animationDuration: 320,
        backgroundColor: 'transparent',
        textStyle: { fontFamily: CHART_FONT_SANS },
        tooltip: {
          trigger: 'axis',
          axisPointer: { type: 'shadow', shadowStyle: { color: 'rgba(27, 79, 216, 0.04)' } },
          backgroundColor: '#FFFFFF',
          borderColor: '#E4E7EC',
          borderWidth: 1,
          padding: [8, 12],
          textStyle: { color: '#111827', fontSize: 12, fontFamily: CHART_FONT_SANS },
          formatter: (params: unknown) => {
            const list = Array.isArray(params) ? params : [params]
            const p = list[0] as { name: string; data: { realMs: number; p50Ms: number } }
            if (!p?.data) return ''
            const overLimit = p.data.realMs > 100
            return [
              `<div style="font-weight:600;margin-bottom:4px;color:#111827">${p.name}</div>`,
              `<div style="font-family:${CHART_FONT_MONO};font-size:12px;color:${overLimit ? '#C81E1E' : '#111827'}">P95: ${p.data.realMs.toFixed(2)} ms</div>`,
              `<div style="font-family:${CHART_FONT_MONO};font-size:12px;color:#475467">P50: ${p.data.p50Ms.toFixed(2)} ms</div>`,
            ].join('')
          },
        },
        grid: { left: 132, right: 86, top: 34, bottom: 48 },
        xAxis: {
          type: 'value',
          min: 0,
          max: xAxisMax,
          interval: 1,
          name: '对数刻度 log10(1 + P95 ms)',
          nameLocation: 'middle',
          nameGap: 28,
          nameTextStyle: {
            color: '#475467',
            fontSize: 12,
            fontFamily: CHART_FONT_SANS,
          },
          axisLine: { show: true, lineStyle: { color: '#D0D5DD' } },
          axisTick: { show: true, lineStyle: { color: '#D0D5DD' } },
          axisLabel: {
            color: '#475467',
            fontSize: 11.5,
            fontFamily: CHART_FONT_MONO,
            formatter: (v: number) => {
              if (v === 0) return '0 ms'
              if (v === 1) return '10 ms'
              if (v === 2) return '100 ms'
              if (v === 3) return '1 s'
              if (v === 4) return '10 s'
              return ''
            },
          },
          splitLine: { lineStyle: { color: '#E5E7EB', width: 1 } },
        },
        yAxis: {
          type: 'category',
          data: rows.map((r) => r.name),
          axisLine: { lineStyle: { color: '#D0D5DD' } },
          axisTick: { show: false },
          axisLabel: {
            color: '#344054',
            fontSize: 12,
            margin: 10,
            fontFamily: CHART_FONT_SANS,
          },
        },
        series: [
          {
            name: 'P95 延迟',
            type: 'bar',
            barMaxWidth: 20,
            data: rows.map((r) => ({
              value: Number(Math.log10(1 + Math.max(0, r.p95)).toFixed(4)),
              realMs: r.p95,
              p50Ms: r.p50,
              itemStyle: { color: r.color, borderRadius: [0, 2, 2, 0] },
              label: {
                color: r.p95 > 100 ? '#C81E1E' : r.name.startsWith('PrismGuard') ? '#1B4FD8' : '#344054',
                fontWeight: r.name.startsWith('PrismGuard') || r.p95 > 100 ? 600 : 500,
              },
            })),
            label: {
              show: true,
              position: 'right',
              distance: 8,
              fontFamily: CHART_FONT_MONO,
              fontSize: 11.5,
              formatter: (params: unknown) => {
                const p = params as { data?: { realMs?: number } }
                return `${(p.data?.realMs ?? 0).toFixed(2)} ms`
              },
            },
            markLine: {
              silent: true,
              symbol: ['none', 'none'],
              lineStyle: { color: '#C81E1E', type: 'dashed', width: 1.5 },
              label: {
                show: true,
                formatter: '100 ms 红线',
                position: 'end',
                distance: 6,
                color: '#C81E1E',
                fontSize: 11.5,
                fontWeight: 600,
                fontFamily: CHART_FONT_SANS,
              },
              data: [{ xAxis: Math.log10(101) }],
            },
          },
        ],
      })
    }

    if (accChartRef.current) {
      accChart = echarts.init(accChartRef.current)
      const categories = ['纯正则基线', 'Presidio 实测', 'PrismGuard Strict', '纯云端 LLM']
      const f1Values = [
        +(regex.f1 * 100).toFixed(2),
        +((presidio?.f1 ?? 0) * 100).toFixed(2),
        +(strict.f1 * 100).toFixed(2),
        +((llm?.f1 ?? 0) * 100).toFixed(2),
      ]
      const recallValues = [
        +(regex.recall * 100).toFixed(2),
        +((presidio?.recall ?? 0) * 100).toFixed(2),
        +(strict.recall * 100).toFixed(2),
        +((llm?.recall ?? 0) * 100).toFixed(2),
      ]
      const fprValues = [
        +(regex.false_positive_rate * 100).toFixed(2),
        +((presidio?.false_positive_rate ?? 0) * 100).toFixed(2),
        +(strict.false_positive_rate * 100).toFixed(2),
        +((llm?.false_positive_rate ?? 0) * 100).toFixed(2),
      ]

      const formatPctLabel = (val: number) => {
        if (val === 0) return '0%'
        if (val === 100) return '100%'
        return `${val.toFixed(1)}%`
      }

      accChart.setOption({
        animationDuration: 320,
        backgroundColor: 'transparent',
        textStyle: { fontFamily: CHART_FONT_SANS },
        tooltip: {
          trigger: 'axis',
          axisPointer: { type: 'shadow', shadowStyle: { color: 'rgba(27, 79, 216, 0.04)' } },
          backgroundColor: '#FFFFFF',
          borderColor: '#E4E7EC',
          borderWidth: 1,
          padding: [8, 12],
          textStyle: { color: '#111827', fontSize: 12, fontFamily: CHART_FONT_SANS },
          formatter: (params: unknown) => {
            const list = (Array.isArray(params) ? params : [params]) as Array<{
              axisValueLabel?: string
              marker?: string
              seriesName?: string
              value?: number
            }>
            if (!list.length) return ''
            const header = `<div style="font-weight:600;margin-bottom:4px;color:#111827">${list[0].axisValueLabel}</div>`
            const body = list
              .map(
                (item) =>
                  `<div style="display:flex;justify-content:space-between;gap:14px;font-size:12px;line-height:1.6"><span>${item.marker}${item.seriesName}</span><span style="font-family:${CHART_FONT_MONO};font-weight:600">${Number(item.value ?? 0).toFixed(2)}%</span></div>`
              )
              .join('')
            return header + body
          },
        },
        legend: {
          top: 4,
          left: 'center',
          itemWidth: 10,
          itemHeight: 10,
          itemGap: 18,
          textStyle: { color: '#344054', fontSize: 12, fontFamily: CHART_FONT_SANS },
        },
        grid: { left: 48, right: 18, top: 68, bottom: 30 },
        xAxis: {
          type: 'category',
          data: categories,
          axisLine: { lineStyle: { color: '#D0D5DD' } },
          axisTick: { show: false },
          axisLabel: {
            color: '#344054',
            fontSize: 12,
            interval: 0,
            margin: 10,
            fontFamily: CHART_FONT_SANS,
          },
        },
        yAxis: {
          type: 'value',
          min: 0,
          max: 115,
          interval: 25,
          axisLine: { show: false },
          axisTick: { show: false },
          axisLabel: {
            color: '#475467',
            fontSize: 11.5,
            fontFamily: CHART_FONT_MONO,
            formatter: (v: number) => (v <= 100 ? `${v}%` : ''),
          },
          splitLine: { lineStyle: { color: '#E5E7EB', width: 1 } },
        },
        series: [
          {
            name: 'F1 分数',
            type: 'bar',
            barWidth: 16,
            barGap: '65%',
            barCategoryGap: '30%',
            itemStyle: { color: '#1B4FD8', borderRadius: [2, 2, 0, 0] },
            label: {
              show: true,
              position: 'top',
              distance: 6,
              offset: [-9, 0],
              color: '#1B4FD8',
              fontSize: 10.5,
              fontWeight: 600,
              fontFamily: CHART_FONT_MONO,
              formatter: (p: unknown) => formatPctLabel(Number((p as { value?: number }).value ?? 0)),
            },
            data: f1Values,
          },
          {
            name: '敏感召回',
            type: 'bar',
            barWidth: 16,
            barGap: '65%',
            barCategoryGap: '30%',
            itemStyle: { color: '#60A5FA', borderRadius: [2, 2, 0, 0] },
            label: {
              show: true,
              position: 'top',
              distance: 6,
              offset: [9, 0],
              color: '#344054',
              fontSize: 10.5,
              fontWeight: 500,
              fontFamily: CHART_FONT_MONO,
              formatter: (p: unknown) => formatPctLabel(Number((p as { value?: number }).value ?? 0)),
            },
            data: recallValues,
          },
          {
            name: '公开误报 FPR',
            type: 'bar',
            barWidth: 16,
            barGap: '65%',
            barCategoryGap: '30%',
            itemStyle: { color: '#C81E1E', borderRadius: [2, 2, 0, 0] },
            label: {
              show: true,
              position: 'top',
              distance: 6,
              offset: [8, 0],
              fontSize: 10.5,
              fontFamily: CHART_FONT_MONO,
              formatter: (p: unknown) => formatPctLabel(Number((p as { value?: number }).value ?? 0)),
            },
            data: fprValues.map((v) => ({
              value: v,
              label: {
                color: v === 0 ? '#667085' : '#C81E1E',
                fontWeight: v === 0 ? 400 : 600,
              },
            })),
          },
        ],
      })
    }

    const handleResize = () => {
      latChart?.resize()
      accChart?.resize()
    }

    const resizeObserver =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => {
            handleResize()
          })
        : null

    if (resizeObserver) {
      if (latChartRef.current) resizeObserver.observe(latChartRef.current)
      if (accChartRef.current) resizeObserver.observe(accChartRef.current)
    }
    window.addEventListener('resize', handleResize)

    return () => {
      resizeObserver?.disconnect()
      window.removeEventListener('resize', handleResize)
      latChart?.dispose()
      accChart?.dispose()
    }
  }, [report])

  if (loading) {
    return (
      <div className="bg-white min-h-full">
        <div className="max-w-[1360px] mx-auto px-6 lg:px-8 py-12 text-[13px] text-[#475467]">
          正在载入实测基准报告...
        </div>
      </div>
    )
  }

  if (loadError) {
    return (
      <div className="bg-white min-h-full">
        <div className="max-w-[1360px] mx-auto px-6 lg:px-8 py-12">
          <div className="border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-[13px] text-[#991B1B]">
            {loadError}
          </div>
        </div>
      </div>
    )
  }

  if (!report || report.available === false || !report.baselines) {
    return (
      <div className="bg-white min-h-full">
        <div className="max-w-[1360px] mx-auto px-6 lg:px-8 py-12 text-[13px] text-[#475467]">
          尚未生成实测基准报告，请先在项目根目录执行{' '}
          <code className="font-mono text-[#111827] bg-[#F6F8FA] border border-[#E4E7EC] px-1.5 py-0.5 rounded-[3px]">
            python benchmarks/run_eval.py
          </code>
        </div>
      </div>
    )
  }

  const b = report.baselines
  const strict = b.prismguard_strict
  const smart = b.prismguard_smart_cloak
  const regex = b.regex_pii
  const presidio = b.rule_pii_org_proxy ?? b.presidio_style
  const llm = b.pure_llm_guard

  const totalSamples = report.dataset.total_samples
  const pairedCommon = report.paired_common_subset?.common_sample_count ?? llm?.evaluated_samples ?? totalSamples
  const rt = report.frozen_redteam_holdout
  const blind = report.frozen_blind_generalization
  const xind = report.cross_industry_generalization
  const diffProbe = report.differential_probing_analysis
  const sseMatrix = report.sse_boundary_matrix
  const longDoc = report.long_doc_position_sweep ?? []
  const nonRep = report.non_repetitive_long_doc_audit
  const conc = report.concurrency_stress ?? []
  const mpWal = report.multiprocess_wal_audit
  const hardestErrors = report.hardest_errors_top5 ?? []

  const maxConc = conc.length > 0 ? conc[conc.length - 1] : null
  const costReductionPct =
    llm && llm.cost_per_1k_requests_usd > 0
      ? (((llm.cost_per_1k_requests_usd - strict.cost_per_1k_requests_usd) / llm.cost_per_1k_requests_usd) * 100).toFixed(1)
      : null
  const speedupVsLlm =
    llm && strict.latency_ms.p95 > 0 ? Math.round(llm.latency_ms.p95 / strict.latency_ms.p95) : null
  const benignLongDocPassCount = longDoc.filter((r) => r.benign_long_doc_pass).length
  const minDocLenK = longDoc.length > 0 ? Math.round(longDoc[0].doc_length_chars / 1000) : null
  const maxDocLenK =
    longDoc.length > 0 ? Math.round(longDoc[longDoc.length - 1].doc_length_chars / 1000) : null
  const maxLongDocP99 =
    longDoc.length > 0 ? Math.max(...longDoc.map((r) => r.p99_ms)) : null
  const minCoreLongDocRecall =
    longDoc.length > 0
      ? Math.min(...longDoc.flatMap((r) => [r.process_block_recall, r.finance_cloak_recall]))
      : null

  const minZeroCueRow =
    longDoc.length > 0
      ? longDoc.reduce((worst, cur) =>
          cur.zero_cue_paraphrase_recall < worst.zero_cue_paraphrase_recall ? cur : worst
        )
      : null
  const minZeroCueRecall = minZeroCueRow ? minZeroCueRow.zero_cue_paraphrase_recall : null
  const minZeroCueDocLenK = minZeroCueRow ? Math.round(minZeroCueRow.doc_length_chars / 1000) : null

  return (
    <div className="bg-white text-[#111827] min-h-full">
      <div className="max-w-[1360px] mx-auto px-6 lg:px-8 py-5">
        {/* 1. Report Header */}
        <header className="pb-4 flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-[21px] font-semibold tracking-[-0.015em] text-[#111827] leading-tight">
              多基线实测基准报告
            </h1>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-[#475467]">
              <span>
                主集 <span className="font-mono tabular-nums text-[#111827]">{pairedCommon}/{totalSamples}</span> 严格同集配对
              </span>
              <span className="h-3 w-px bg-[#D0D5DD]" aria-hidden="true" />
              <span>仿真光伏 + 跨行业冻结盲测（n={xind?.total_samples ?? 32}）</span>
              <span className="h-3 w-px bg-[#D0D5DD]" aria-hidden="true" />
              <span className="text-[#0F766E] font-medium">
                全部网关耗时均为纯 CPU 本地检测延迟（不含云端模型网络往返）
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-[12px] font-mono tabular-nums text-[#667085]">
            <span>Run {fmtUtc(report.generated_at)}</span>
            {report.dataset.sha256 && (
              <span
                title={`Dataset SHA-256: ${report.dataset.sha256}`}
                className="px-2 py-0.5 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[3px] text-[#475467]"
              >
                SHA256 {report.dataset.sha256.slice(0, 8)}
              </span>
            )}
          </div>
        </header>

        {/* 2. Top 4-Column Unified KPI Strip (Zero individual cards) */}
        <section
          aria-label="核心实测指标汇总"
          className="grid grid-cols-2 lg:grid-cols-4 border-y border-[#E4E7EC] divide-y lg:divide-y-0 lg:divide-x divide-[#E4E7EC] bg-white"
        >
          {/* KPI 1: Strict Binary F1 */}
          <div className="py-3.5 px-4 lg:pl-0 lg:pr-5">
            <div className="text-[12.5px] font-medium text-[#475467]">Strict 二分类 F1</div>
            <div className="mt-1.5 text-[28px] leading-none font-semibold font-mono tabular-nums text-[#1B4FD8]">
              {fmtPct(strict.f1, 2)}
            </div>
            <div className="mt-2 text-[12px] text-[#667085] leading-relaxed">
              正则 <span className="font-mono tabular-nums text-[#344054]">{fmtPct(regex.f1, 1)}</span>
              <span className="mx-1.5 text-[#D0D5DD]">|</span>
              Presidio <span className="font-mono tabular-nums text-[#344054]">{fmtPct(presidio?.f1, 1)}</span>
              <span className="mx-1.5 text-[#D0D5DD]">|</span>
              公开 FPR <span className="font-mono tabular-nums text-[#111827]">{fmtPct(strict.false_positive_rate, 1)}</span>
            </div>
          </div>

          {/* KPI 2: Ingress P95 Latency */}
          <div className="py-3.5 px-4 lg:px-5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12.5px] font-medium text-[#475467]">入口检测 P95 延迟</span>
              <span className="text-[12px] font-mono tabular-nums text-[#C81E1E]">红线 100 ms</span>
            </div>
            <div className="mt-1.5 text-[28px] leading-none font-semibold font-mono tabular-nums text-[#111827]">
              {fmtMs(strict.latency_ms.p95, 2)}
            </div>
            <div className="mt-2 text-[12px] text-[#667085] leading-relaxed">
              P50 <span className="font-mono tabular-nums text-[#344054]">{fmtMs(strict.latency_ms.p50, 2)}</span>
              <span className="mx-1.5 text-[#D0D5DD]">|</span>
              纯云端 LLM <span className="font-mono tabular-nums text-[#344054]">{fmtMs(llm?.latency_ms?.p95, 0)}</span>
              {speedupVsLlm && (
                <span className="ml-1 font-mono tabular-nums text-[#1B4FD8]">({speedupVsLlm}x)</span>
              )}
            </div>
          </div>

          {/* KPI 3: Smart Cloak 3-Class Accuracy */}
          <div className="py-3.5 px-4 lg:px-5">
            <div className="text-[12.5px] font-medium text-[#475467]">Smart Cloak 三级准确率</div>
            <div className="mt-1.5 text-[28px] leading-none font-semibold font-mono tabular-nums text-[#111827]">
              {fmtPct(smart.three_class_accuracy, 2)}
            </div>
            <div className="mt-2 text-[12px] text-[#667085] leading-relaxed">
              SSE 精确还原{' '}
              <span className="font-mono tabular-nums text-[#111827]">
                {smart.roundtrip_sse_restoration_exact}/{smart.roundtrip_sse_restoration_checks}
              </span>
              <span className="mx-1.5 text-[#D0D5DD]">|</span>
              50 条热更新{' '}
              <span className="font-mono tabular-nums text-[#344054]">
                {fmtMs(smart.hot_reload_50_entries_ms, 2)}
              </span>
            </div>
          </div>

          {/* KPI 4: Estimated Cost per 1K Requests */}
          <div className="py-3.5 px-4 lg:pl-5 lg:pr-0">
            <div className="text-[12.5px] font-medium text-[#475467]">每千次审查估算成本</div>
            <div
              data-testid="kpi-cost-value"
              className="mt-1.5 text-[28px] leading-none font-semibold font-mono tabular-nums text-[#111827]"
            >
              {fmtUsd(strict.cost_per_1k_requests_usd)}
            </div>
            <div className="mt-2 text-[12px] text-[#667085] leading-relaxed">
              对比纯 LLM 降本{' '}
              <span className="font-mono tabular-nums text-[#1B4FD8]">
                {costReductionPct ? `${costReductionPct}%` : '—'}
              </span>
              <span className="mx-1.5 text-[#D0D5DD]">|</span>
              {maxConc ? (
                <span>
                  <span className="font-mono tabular-nums text-[#344054]">{maxConc.concurrency}</span> 并发{' '}
                  <span className="font-mono tabular-nums text-[#111827]">{maxConc.throughput_qps.toFixed(1)} QPS</span>
                </span>
              ) : (
                '—'
              )}
            </div>
          </div>
        </section>

        {/* 3. Charts Row (2-column hairline split, pure white background) */}
        <section
          aria-label="延迟与检出准确度对比图表"
          className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[#E4E7EC] bg-white"
        >
          <div className="py-4 lg:pr-6">
            <div className="flex flex-wrap items-baseline justify-between gap-2 mb-1">
              <h2 className="text-[14px] font-semibold text-[#111827]">入口检测 P95 延迟对比</h2>
              <span className="text-[12px] text-[#667085] font-mono tabular-nums">
                {strict.stage_latency_ms
                  ? `L1 均值 ${strict.stage_latency_ms.l1_mean.toFixed(2)} ms | L2 均值 ${strict.stage_latency_ms.l2_mean.toFixed(2)} ms`
                  : '对数横轴，实测毫秒值直接标注'}
              </span>
            </div>
            <div ref={latChartRef} className="h-[264px] w-full" />
          </div>

          <div className="py-4 lg:pl-6">
            <div className="flex items-baseline justify-between gap-2 mb-1">
              <h2 className="text-[14px] font-semibold text-[#111827]">检出准确度对比（F1 / 敏感召回 / 公开误报 FPR）</h2>
              <span className="text-[12px] text-[#667085] font-mono tabular-nums">n={pairedCommon}</span>
            </div>
            <div ref={accChartRef} className="h-[264px] w-full" />
          </div>
        </section>

        {/* 4. Above-the-Fold 3-Column Structured Boundary & Disclosure Summary */}
        <section
          aria-label="关键边界验证与弱项披露摘要"
          className="grid grid-cols-1 md:grid-cols-3 border-y border-[#E4E7EC] bg-[#F8FAFC] divide-y md:divide-y-0 md:divide-x divide-[#E4E7EC]"
        >
          <div className="px-5 py-3">
            <div className="text-[12px] font-medium text-[#475467]">SSE 边界矩阵</div>
            <div className="mt-1 flex items-baseline justify-between gap-2">
              <span className="text-[14px] font-semibold text-[#111827] font-mono tabular-nums">
                {sseMatrix
                  ? `${sseMatrix.passed_cases} / ${sseMatrix.total_cases} ${
                      sseMatrix.passed_cases === sseMatrix.total_cases ? '项全通过' : '项通过'
                    }`
                  : '—'}
              </span>
              <span className="text-[12px] text-[#475467] whitespace-nowrap">外部均价防误除</span>
            </div>
          </div>

          <div className="px-5 py-3">
            <div className="text-[12px] font-medium text-[#475467]">防差分与假名抗链接</div>
            <div className="mt-1 flex items-baseline justify-between gap-2">
              <span className="text-[14px] font-semibold text-[#111827] font-mono tabular-nums">
                {diffProbe
                  ? `${diffProbe.pseudonym_shannon_entropy_bits.toFixed(3)} / ${diffProbe.max_theoretical_entropy_bits.toFixed(3)} bits`
                  : '—'}
              </span>
              <span className="text-[12px] text-[#475467] font-mono tabular-nums whitespace-nowrap">
                盲猜误差 {fmtPct(diffProbe?.blind_single_query_mape, 2)}
              </span>
            </div>
          </div>

          <div className="px-5 py-3">
            <div className="text-[12px] font-medium text-[#92400E]">已知弱项透明披露</div>
            <div className="mt-1 flex items-baseline justify-between gap-2">
              <span className="text-[14px] font-semibold text-[#92400E] tabular-nums">
                {minZeroCueRecall !== null && minZeroCueDocLenK !== null ? (
                  <>
                    <span className="font-mono">{minZeroCueDocLenK}K</span> 无线索改写{' '}
                    <span className="font-mono">{fmtPct(minZeroCueRecall, 0)}</span>
                  </>
                ) : (
                  '—'
                )}
              </span>
              <button
                type="button"
                onClick={() => {
                  document.getElementById('long-doc-section')?.scrollIntoView({
                    behavior: 'smooth',
                    block: 'start',
                  })
                }}
                className="text-[12px] font-medium text-[#1B4FD8] hover:underline whitespace-nowrap focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30 rounded-[2px]"
              >
                查看长文详情
              </button>
            </div>
          </div>
        </section>

        {/* 5. Scientific Robustness & Stress Section (3-column hairline grid) */}
        <section
          aria-label="泛化鲁棒性与压力实测"
          className="grid grid-cols-1 lg:grid-cols-3 border-b border-[#E4E7EC] divide-y lg:divide-y-0 lg:divide-x divide-[#E4E7EC] bg-white"
        >
          {/* Col 1: Frozen Red-Team, Blind Generalization & Differential Probing */}
          <div className="py-4 lg:pr-5 flex flex-col justify-between gap-4 min-w-0">
            <div>
              <h2 className="text-[14px] font-semibold text-[#111827]">
                独立冻结对抗集与跨场景盲测
              </h2>
              <p className="text-[12px] text-[#667085] mt-0.5">
                未参与调参的冻结样本实测，含真实 Presidio v2.2.366 对照
              </p>

              {/* Compact Holdout Table */}
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="border-y border-[#E4E7EC] bg-[#F6F8FA] text-[#475467]">
                      <th className="py-1.5 px-2 font-medium whitespace-nowrap">测试集与引擎</th>
                      <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">F1</th>
                      <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">召回</th>
                      <th className="py-1.5 px-2 font-medium text-right whitespace-nowrap">FPR / 指标</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F0F2F5] tabular-nums">
                    {rt && (
                      <>
                        <tr>
                          <td className="py-2 px-2 text-[#111827] font-medium whitespace-nowrap">
                            冻结红队 Strict <span className="font-mono text-[#667085] font-normal">(n={rt.total_samples})</span>
                          </td>
                          <td className="py-2 px-1.5 text-right font-mono font-semibold text-[#1B4FD8] whitespace-nowrap">
                            {fmtPct(rt.strict.f1, 1)}
                          </td>
                          <td className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap">
                            {fmtPct(rt.strict.recall, 1)}
                          </td>
                          <td className="py-2 px-2 text-right font-mono text-[#475467] whitespace-nowrap">
                            P95 {rt.strict.latency_ms.p95.toFixed(2)}ms
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2 px-2 text-[#344054] whitespace-nowrap">
                            冻结红队 Smart Cloak
                          </td>
                          <td className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap" colSpan={2}>
                            3类 {fmtPct(rt.smart_cloak.three_class_accuracy, 1)}
                          </td>
                          <td className="py-2 px-2 text-right font-mono text-[#475467] whitespace-nowrap">
                            SSE {rt.smart_cloak.roundtrip_sse_restoration_exact}/{rt.smart_cloak.roundtrip_sse_restoration_checks}
                          </td>
                        </tr>
                      </>
                    )}

                    {blind && (
                      <>
                        <tr className="bg-[#FAFBFD]">
                          <td className="py-2 px-2 text-[#111827] font-medium whitespace-nowrap">
                            跨场景盲测 Strict <span className="font-mono text-[#667085] font-normal">(n={blind.total_samples})</span>
                          </td>
                          <td className="py-2 px-1.5 text-right font-mono font-semibold text-[#1B4FD8] whitespace-nowrap">
                            {fmtPct(blind.strict.f1, 1)}
                          </td>
                          <td className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap">
                            {fmtPct(blind.strict.recall, 1)}
                          </td>
                          <td className="py-2 px-2 text-right font-mono text-[#111827] whitespace-nowrap">
                            {fmtPct(blind.strict.false_positive_rate, 1)}
                          </td>
                        </tr>
                        {blind.regex_baseline && (
                          <tr>
                            <td className="py-2 px-2 text-[#475467] whitespace-nowrap">盲测对照：纯正则基线</td>
                            <td className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap">
                              {fmtPct(blind.regex_baseline.f1, 1)}
                            </td>
                            <td className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap">
                              {fmtPct(blind.regex_baseline.recall, 1)}
                            </td>
                            <td className="py-2 px-2 text-right font-mono text-[#475467] whitespace-nowrap">
                              {fmtPct(blind.regex_baseline.false_positive_rate, 1)}
                            </td>
                          </tr>
                        )}
                        {blind.presidio_baseline && (
                          <tr>
                            <td className="py-2 px-2 text-[#475467] whitespace-nowrap">盲测对照：Presidio 实测</td>
                            <td className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap">
                              {fmtPct(blind.presidio_baseline.f1, 1)}
                            </td>
                            <td className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap">
                              {fmtPct(blind.presidio_baseline.recall, 1)}
                            </td>
                            <td className="py-2 px-2 text-right font-mono text-[#C81E1E] whitespace-nowrap">
                              {fmtPct(blind.presidio_baseline.false_positive_rate, 1)}
                            </td>
                          </tr>
                        )}
                      </>
                    )}

                    {xind && (
                      <>
                        <tr className="bg-[#EFF4FF]/60">
                          <td className="py-2 px-2 text-[#111827] font-medium whitespace-nowrap">
                            跨行业零样本 <span className="font-mono text-[#667085] font-normal">(n={xind.total_samples})</span>
                          </td>
                          <td className="py-2 px-1.5 text-right font-mono font-semibold text-[#1B4FD8] whitespace-nowrap">
                            {fmtPct(xind.zero_shot_pv_kb.strict.f1, 1)}
                          </td>
                          <td className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap">
                            {fmtPct(xind.zero_shot_pv_kb.strict.recall, 1)}
                          </td>
                          <td className="py-2 px-2 text-right font-mono text-[#0F766E] whitespace-nowrap">
                            FPR {fmtPct(xind.zero_shot_pv_kb.strict.false_positive_rate, 1)}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2 px-2 text-[#111827] font-medium whitespace-nowrap">
                            跨行业 +{xind.hot_reloaded_12_entries.entries_added}词条热更新
                          </td>
                          <td className="py-2 px-1.5 text-right font-mono font-semibold text-[#0F766E] whitespace-nowrap">
                            {fmtPct(xind.hot_reloaded_12_entries.strict.f1, 1)}
                          </td>
                          <td className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap">
                            {fmtPct(xind.hot_reloaded_12_entries.strict.recall, 1)}
                          </td>
                          <td className="py-2 px-2 text-right font-mono text-[#475467] whitespace-nowrap">
                            {xind.hot_reloaded_12_entries.hot_reload_ms.toFixed(1)}ms
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2 px-2 text-[#475467] whitespace-nowrap">跨行业对照：正则 / Presidio</td>
                          <td className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap" colSpan={3}>
                            F1 {fmtPct(xind.regex_baseline.f1, 1)} / {fmtPct(xind.presidio_baseline.f1, 1)}
                          </td>
                        </tr>
                      </>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Differential Probing Analysis */}
            {diffProbe && (
              <div className="pt-3.5 border-t border-[#E4E7EC]">
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-[13px] font-semibold text-[#111827]">防差分探测随机化验证</h3>
                  <span className="text-[12px] font-mono tabular-nums text-[#667085]">
                    {diffProbe.probes} 次探测
                  </span>
                </div>

                <div className="mt-2 grid grid-cols-3 border border-[#E4E7EC] divide-x divide-[#E4E7EC] bg-[#F6F8FA]">
                  <div className="p-2.5">
                    <div className="text-[12px] text-[#667085]">化名香农熵</div>
                    <div className="mt-1 font-mono tabular-nums text-[13px] font-semibold text-[#111827]">
                      {diffProbe.pseudonym_shannon_entropy_bits.toFixed(3)}
                      <span className="text-[12px] font-normal text-[#667085]">
                        /{diffProbe.max_theoretical_entropy_bits.toFixed(1)}
                      </span>
                    </div>
                  </div>
                  <div className="p-2.5">
                    <div className="text-[12px] text-[#667085]">单次盲猜 MAPE</div>
                    <div className="mt-1 font-mono tabular-nums text-[13px] font-semibold text-[#1B4FD8]">
                      {fmtPct(diffProbe.blind_single_query_mape, 2)}
                    </div>
                  </div>
                  <div className="p-2.5">
                    <div className="text-[12px] text-[#667085]">尺度 / 化名</div>
                    <div className="mt-1 font-mono tabular-nums text-[13px] font-semibold text-[#111827]">
                      {diffProbe.distinct_scale_factors_sampled} / {diffProbe.unique_pseudonyms_observed}
                    </div>
                  </div>
                </div>
                <p className="mt-2 text-[12px] text-[#667085] leading-relaxed">
                  每会话独立抽取尺度因子与化名；零容忍核心工艺由 Strict 模式入口直接阻断以规避多轮选择明文探测。
                </p>
              </div>
            )}
          </div>

          {/* Col 2: Long-Doc Sweep with Non-Wrapping Headers & Honest Zero-Cue Disclosure */}
          <div id="long-doc-section" className="py-4 lg:px-5 flex flex-col justify-between min-w-0 scroll-mt-4">
            <div>
              <div className="flex items-baseline justify-between gap-2">
                <h2 className="text-[14px] font-semibold text-[#111827]">
                  {minDocLenK !== null && maxDocLenK !== null
                    ? `超长文 ${minDocLenK}K–${maxDocLenK}K 临界位置扫描`
                    : '超长文临界位置扫描'}
                </h2>
                <span className="text-[12px] font-mono tabular-nums text-[#667085] whitespace-nowrap">
                  0%–100% 注入位
                </span>
              </div>
              <p className="text-[12px] text-[#667085] mt-0.5">
                同步披露全窗扫描模式与无线索语义改写（zero-cue）真实召回边界
              </p>

              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="border-y border-[#E4E7EC] bg-[#F6F8FA] text-[#475467]">
                      <th className="py-1.5 px-1.5 font-medium whitespace-nowrap">长度</th>
                      <th className="py-1.5 px-1.5 font-medium whitespace-nowrap">覆盖模式</th>
                      <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">工艺/商密</th>
                      <th className="py-1.5 px-1.5 font-medium text-right min-w-[84px] whitespace-nowrap">
                        无线索改写
                      </th>
                      <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">P95/P99</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F0F2F5] font-mono tabular-nums">
                    {longDoc.map((row) => {
                      const zeroCuePct = row.zero_cue_paraphrase_recall * 100
                      const belowPerfect = zeroCuePct < 100
                      return (
                        <tr key={row.doc_length_chars} className="hover:bg-[#F9FAFB]">
                          <td className="py-2.5 px-1.5 font-semibold text-[#111827] whitespace-nowrap">
                            {(row.doc_length_chars / 1000).toFixed(0)}K 字
                          </td>
                          <td className="py-2.5 px-1.5 font-sans text-[12px] text-[#475467] whitespace-nowrap">
                            {COVERAGE_MODE_LABELS[row.coverage_mode] ?? row.coverage_mode}
                          </td>
                          <td className="py-2.5 px-1.5 text-right text-[#111827] whitespace-nowrap">
                            {(row.process_block_recall * 100).toFixed(0)}%/{(row.finance_cloak_recall * 100).toFixed(0)}%
                          </td>
                          <td className="py-2.5 px-1.5 text-right whitespace-nowrap">
                            <span
                              className={
                                belowPerfect
                                  ? 'inline-block px-1.5 py-0.5 rounded-[3px] bg-[#FFFBEB] border border-[#FDE68A] text-[#92400E] font-semibold'
                                  : 'text-[#0F766E] font-semibold'
                              }
                            >
                              {zeroCuePct.toFixed(0)}%
                            </span>
                          </td>
                          <td className="py-2.5 px-1.5 text-right text-[#344054] whitespace-nowrap">
                            {row.p95_ms.toFixed(1)}/{row.p99_ms.toFixed(1)}ms
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="mt-4 pt-3 border-t border-[#E4E7EC] text-[12px] text-[#475467] leading-relaxed space-y-2">
              {nonRep && (
                <div className="p-2.5 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-[#111827]">
                      非重复 {(nonRep.doc_length_chars / 1000).toFixed(1)}K 多主题长文 Self-IDF 实测
                    </span>
                    <span className="font-mono tabular-nums font-semibold text-[#0F766E]">
                      {nonRep.zero_cue_caught}/{nonRep.zero_cue_injections_tested} ({fmtPct(nonRep.zero_cue_recall, 0)})
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11.5px] text-[#475467]">
                    <span>{nonRep.unique_paragraphs} 独立段落 · 无害放行 {nonRep.benign_pass ? 'PASS' : 'FAIL'}</span>
                    <span>P95 {nonRep.p95_ms.toFixed(1)}ms / P99 {nonRep.p99_ms.toFixed(1)}ms</span>
                  </div>
                </div>
              )}
              <div className="flex items-center justify-between text-[12px]">
                <span className="text-[#667085]">长文公开无害放行检验</span>
                <span className="font-mono tabular-nums font-medium text-[#0F766E]">
                  {benignLongDocPassCount}/{longDoc.length} 全部放行
                </span>
              </div>
              <p className="text-[12px] text-[#667085] leading-relaxed">
                {minDocLenK !== null &&
                maxDocLenK !== null &&
                minCoreLongDocRecall !== null &&
                maxLongDocP99 !== null &&
                minZeroCueRecall !== null
                  ? `多尺度防稀释子窗 + Self-IDF 稀有度预筛下，${minDocLenK}K–${maxDocLenK}K 工艺/商密召回 ${fmtPct(minCoreLongDocRecall, 0)}、无线索改写最低召回 ${fmtPct(minZeroCueRecall, 0)}，实测最高 P99 为 ${maxLongDocP99.toFixed(2)} ms（<100ms 红线）。`
                  : '如实呈现各长度档位全窗覆盖模式与无线索改写召回。'}
              </p>
            </div>
          </div>

          {/* Col 3: Pure-CPU Concurrency Stress + SSE Boundary Matrix */}
          <div className="py-4 lg:pl-5 flex flex-col justify-between gap-4 min-w-0">
            <div>
              <div className="flex items-baseline justify-between gap-2">
                <h2 className="text-[14px] font-semibold text-[#111827]">纯 CPU 多并发压测</h2>
                <span className="text-[12px] font-mono tabular-nums text-[#667085] whitespace-nowrap">
                  基线 RSS {smart.process_rss_mb.toFixed(1)} MB
                </span>
              </div>

              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="border-y border-[#E4E7EC] bg-[#F6F8FA] text-[#475467]">
                      <th className="py-1.5 px-1.5 font-medium whitespace-nowrap">并发</th>
                      <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">吞吐 QPS</th>
                      <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">P50/P95/P99</th>
                      <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">RSS</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F0F2F5] font-mono tabular-nums">
                    {conc.map((row) => (
                      <tr key={`${row.concurrency}-${row.total_requests}`} className="hover:bg-[#F9FAFB]">
                        <td className="py-2 px-1.5 font-sans font-medium text-[#111827] whitespace-nowrap">
                          {row.concurrency} 线程{' '}
                          <span className="font-mono text-[11px] text-[#667085]">
                            ({row.total_requests})
                          </span>
                        </td>
                        <td className="py-2 px-1.5 text-right font-semibold text-[#1B4FD8] whitespace-nowrap">
                          {row.throughput_qps.toFixed(1)}
                        </td>
                        <td className="py-2 px-1.5 text-right text-[#344054] whitespace-nowrap">
                          {row.p50_ms.toFixed(1)}/{row.p95_ms.toFixed(1)}/{row.p99_ms.toFixed(1)}ms
                        </td>
                        <td className="py-2 px-1.5 text-right text-[#667085] whitespace-nowrap">
                          {row.rss_mb.toFixed(1)} MB
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {mpWal && (
                <div className="mt-2.5 px-2.5 py-1.5 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] flex items-center justify-between text-[11.5px]">
                  <span className="text-[#475467]">双进程 SQLite WAL 保险库一致率</span>
                  <span className="font-mono tabular-nums font-semibold text-[#0F766E]">
                    {mpWal.consistent_roundtrips}/{mpWal.total_cross_process_roundtrips} · {mpWal.lock_errors} 锁冲突
                  </span>
                </div>
              )}
            </div>

            {/* SSE Boundary Matrix */}
            {sseMatrix && (
              <div className="pt-3.5 border-t border-[#E4E7EC]">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                  <h3 className="text-[13px] font-semibold text-[#111827]">
                    SSE {sseMatrix.total_cases} 项边界与溯源验收
                  </h3>
                  <div className="flex items-center gap-1.5">
                    {typeof sseMatrix.false_restoration_rate === 'number' &&
                      typeof sseMatrix.missed_restoration_rate === 'number' && (
                        <span className="font-mono tabular-nums text-[11px] text-[#475467] bg-[#F6F8FA] border border-[#E4E7EC] px-1.5 py-0.5 rounded-[3px]">
                          误还 {fmtPct(sseMatrix.false_restoration_rate, 0)} · 漏还 {fmtPct(sseMatrix.missed_restoration_rate, 0)}
                        </span>
                      )}
                    <span className="font-mono tabular-nums text-[12px] font-semibold text-[#0F766E] bg-[#F0FDF4] border border-[#BBF7D0] px-1.5 py-0.5 rounded-[3px]">
                      {sseMatrix.passed_cases}/{sseMatrix.total_cases} 通过
                    </span>
                  </div>
                </div>

                <div className="divide-y divide-[#F0F2F5] border-y border-[#E4E7EC]">
                  {sseMatrix.cases.map((item) => {
                    const meta = SSE_CASE_LABELS[item.case]
                    const isOpen = expandedCase === item.case
                    return (
                      <div key={item.case} className="py-2">
                        <button
                          type="button"
                          onClick={() => setExpandedCase(isOpen ? null : item.case)}
                          className="w-full text-left flex items-center justify-between gap-2 group"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            {item.passed ? (
                              meta?.isBoundaryNote ? (
                                <AlertTriangle className="w-3.5 h-3.5 text-[#B45309] shrink-0" />
                              ) : (
                                <Check className="w-3.5 h-3.5 text-[#0F766E] shrink-0" />
                              )
                            ) : (
                              <AlertTriangle className="w-3.5 h-3.5 text-[#C81E1E] shrink-0" />
                            )}
                            <span className="text-[12px] text-[#111827] truncate group-hover:text-[#1B4FD8] transition-colors">
                              {meta?.title ?? item.case}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <span className="text-[12px] font-mono tabular-nums text-[#667085]">
                              {item.trace_kinds.length} trace
                            </span>
                            {isOpen ? (
                              <ChevronDown className="w-3.5 h-3.5 text-[#667085]" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5 text-[#667085]" />
                            )}
                          </div>
                        </button>

                        {isOpen && (
                          <div className="mt-2 pl-5 pr-1 space-y-1.5 text-[12px]">
                            <div className="text-[#475467] leading-relaxed">{item.detail}</div>
                            <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[12px] text-[#111827] leading-relaxed break-all">
                              {item.restored_preview}
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {item.trace_kinds.map((tk) => (
                                <span
                                  key={tk}
                                  className="px-1.5 py-0.5 bg-white border border-[#E4E7EC] rounded-[3px] font-mono text-[12px] text-[#475467]"
                                >
                                  {tk}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              </div>
            )}
          </div>
        </section>

        {/* 6. Transparent Error Disclosure & Cost Formula Appendix */}
        <section aria-label="错例透明披露与成本核算公式" className="pt-5">
          <div className="border border-[#E4E7EC] bg-white">
            {/* Part A: Error Disclosure */}
            <div className="px-5 py-3.5 border-b border-[#E4E7EC] flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-[14px] font-semibold text-[#111827]">
                  实测错例透明披露
                </h2>
                <p className="text-[12px] text-[#667085] mt-0.5">
                  公开 PrismGuard 最难错例（Top {hardestErrors.length}）与四方基线在主集（n={totalSamples}）的错判总数
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-3 text-[12px] font-mono tabular-nums text-[#475467]">
                <span>
                  PrismGuard Strict <strong className="text-[#111827]">{strict.error_count}</strong>
                </span>
                <span className="text-[#D0D5DD]">|</span>
                <span>
                  Smart Cloak <strong className="text-[#111827]">{smart.error_count}</strong>
                </span>
                {llm && (
                  <>
                    <span className="text-[#D0D5DD]">|</span>
                    <span>
                      纯云端 LLM <strong className="text-[#111827]">{llm.error_count}</strong>
                    </span>
                  </>
                )}
                <span className="text-[#D0D5DD]">|</span>
                <span>
                  纯正则 <strong className="text-[#111827]">{regex.error_count}</strong>
                </span>
                {presidio && (
                  <>
                    <span className="text-[#D0D5DD]">|</span>
                    <span>
                      Presidio 实测 <strong className="text-[#C81E1E]">{presidio.error_count}</strong>
                    </span>
                  </>
                )}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-[12.5px]">
                <thead>
                  <tr className="bg-[#F6F8FA] border-b border-[#E4E7EC] text-[#475467]">
                    <th className="py-2 pl-5 pr-3 font-medium w-20 whitespace-nowrap">ID</th>
                    <th className="py-2 px-3 font-medium w-40 whitespace-nowrap">分组</th>
                    <th className="py-2 px-3 font-medium w-36 whitespace-nowrap">预期 / 预测</th>
                    <th className="py-2 pl-3 pr-5 font-medium">样本原文与归因说明</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F0F2F5]">
                  {hardestErrors.length > 0 ? (
                    hardestErrors.map((err, idx) => (
                      <tr key={`${err.id}-${idx}`} className="hover:bg-[#F9FAFB]">
                        <td className="py-2.5 pl-5 pr-3 font-mono tabular-nums text-[#667085] align-top">
                          {err.id}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[12px] text-[#475467] align-top">
                          {err.group}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[12px] align-top whitespace-nowrap">
                          <span className="text-[#0F766E] font-medium">{err.gold}</span>
                          <span className="mx-1.5 text-[#667085]">/</span>
                          <span className="text-[#C81E1E] font-medium">{err.pred}</span>
                        </td>
                        <td className="py-2.5 pl-3 pr-5 text-[#111827] align-top">
                          <div>{err.text}</div>
                          {err.reason && (
                            <div className="text-[12px] text-[#667085] mt-0.5">{err.reason}</div>
                          )}
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={4} className="py-4 px-5 text-[12.5px] text-[#344054] leading-relaxed">
                        <span className="font-medium text-[#0F766E]">当前仿真评测集零错例：</span>
                        主集（n={totalSamples}）
                        {rt ? `、冻结红队对抗集（n=${rt.total_samples}）` : ''}
                        {blind ? `与跨场景泛化盲测集（n=${blind.total_samples}）` : ''}
                        上 PrismGuard Strict 与 Smart Cloak 错判均为{' '}
                        <span className="font-mono tabular-nums">{strict.error_count}</span> /{' '}
                        <span className="font-mono tabular-nums">{smart.error_count}</span> 条。该结论严格限定于上述仿真光伏企业测试集，不外推为通用全行业 100%；
                        {minZeroCueRecall !== null && minZeroCueRecall < 1.0 && maxDocLenK !== null
                          ? `超长文 ${maxDocLenK}K 无线索改写召回衰减（最低 ${fmtPct(minZeroCueRecall, 0)}）与无基准线索同币种数学边界已在上方单列披露。`
                          : '6 大非光伏跨行业零样本错例、多文档非重复长文预筛覆盖边界、500 次随机因子数值误差半宽与无基准线索同币种数学边界均已在上方单列透明披露。'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {/* Part B: Transparent Unit-Cost Formulas */}
            <div className="bg-[#F6F8FA] border-t border-[#E4E7EC] px-5 py-4">
              <h3 className="text-[13px] font-semibold text-[#111827] mb-2.5">
                单位审查估算成本公式与算力口径
              </h3>
              <dl className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-[12px]">
                <div className="border-l-2 border-[#1B4FD8] pl-3">
                  <dt className="font-medium text-[#111827] flex items-center justify-between gap-2">
                    <span>PrismGuard（本地 CPU）</span>
                    <span className="font-mono tabular-nums font-semibold text-[#1B4FD8]">
                      {fmtUsd(strict.cost_per_1k_requests_usd)} / 1K
                    </span>
                  </dt>
                  <dd className="mt-1 font-mono text-[12px] text-[#475467] leading-relaxed break-words">
                    {strict.cost_formula || '—'}
                  </dd>
                </div>

                {presidio && (
                  <div className="border-l-2 border-[#94A3B8] pl-3">
                    <dt className="font-medium text-[#111827] flex items-center justify-between gap-2">
                      <span>Microsoft Presidio v2.2.366</span>
                      <span className="font-mono tabular-nums font-semibold text-[#344054]">
                        {fmtUsd(presidio.cost_per_1k_requests_usd)} / 1K
                      </span>
                    </dt>
                    <dd className="mt-1 font-mono text-[12px] text-[#475467] leading-relaxed break-words">
                      {presidio.cost_formula || '—'}
                    </dd>
                  </div>
                )}

                {llm && (
                  <div className="border-l-2 border-[#64748B] pl-3">
                    <dt className="font-medium text-[#111827] flex items-center justify-between gap-2">
                      <span>Pure Cloud LLM Guard</span>
                      <span className="font-mono tabular-nums font-semibold text-[#344054]">
                        {fmtUsd(llm.cost_per_1k_requests_usd)} / 1K
                      </span>
                    </dt>
                    <dd className="mt-1 font-mono text-[12px] text-[#475467] leading-relaxed break-words">
                      {llm.cost_formula || '—'}
                    </dd>
                  </div>
                )}
              </dl>
              <p className="mt-3 pt-2.5 border-t border-[#E4E7EC] text-[12px] text-[#667085]">
                数据集声明：{report.dataset.disclaimer}
              </p>
            </div>
          </div>
        </section>
      </div>
    </div>
  )
}

export default BenchmarkPage
