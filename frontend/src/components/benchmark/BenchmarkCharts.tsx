import { useMemo, useState } from 'react'
import { BenchmarkReport, formatBaselineAxisLines, formatBaselineLabel } from './types'

interface Props {
  report: BenchmarkReport
  pairedCommon: number
}

interface LatencyRow {
  id: string
  label: string
  fullName: string
  p95: number
  p50: number
  p99: number
  color: string
  highlight?: boolean
}

interface AccuracyGroup {
  id: string
  label: string
  axisLines: string[]
  fullName: string
  f1: number
  recall: number
  precision: number
  fpr: number
  errorCount: number
}

function fmtShortPct(val: number): string {
  if (val <= 0.01) return '0%'
  if (val >= 99.95) return '100%'
  return `${val.toFixed(1)}%`
}

export function BenchmarkCharts({ report, pairedCommon }: Props) {
  const [activeLatId, setActiveLatId] = useState<string | null>(null)
  const [activeAccId, setActiveAccId] = useState<string | null>(null)

  const { latRows, accGroups, maxLogTick } = useMemo(() => {
    const b = report.baselines
    const regex = b.regex_pii
    const proxy = b.rule_pii_org_proxy ?? b.presidio_style
    const zhTuned = b.zh_context_proxy ?? b.presidio_zh_tuned
    const llm = b.pure_llm_guard
    const strict = b.prismguard_strict
    const smart = b.prismguard_smart_cloak

    const proxyLabel = formatBaselineLabel(proxy, '规则 PII 代理')
    const zhTunedLabel = formatBaselineLabel(zhTuned, '中文规则调优代理')

    const rows: LatencyRow[] = []
    if (llm) {
      rows.push({
        id: 'llm',
        label: '纯云端 LLM',
        fullName: llm.name,
        p95: llm.latency_ms?.p95 ?? 0,
        p50: llm.latency_ms?.p50 ?? 0,
        p99: llm.latency_ms?.p99 ?? 0,
        color: '#64748B',
      })
    }
    rows.push(
      {
        id: 'smart',
        label: 'PrismGuard Cloak',
        fullName: smart.name,
        p95: smart.latency_ms.p95,
        p50: smart.latency_ms.p50,
        p99: smart.latency_ms.p99,
        color: '#3B82F6',
        highlight: true,
      },
      {
        id: 'strict',
        label: 'PrismGuard Strict',
        fullName: strict.name,
        p95: strict.latency_ms.p95,
        p50: strict.latency_ms.p50,
        p99: strict.latency_ms.p99,
        color: '#1B4FD8',
        highlight: true,
      },
    )
    if (zhTuned) {
      rows.push({
        id: 'zh_tuned',
        label: zhTunedLabel,
        fullName: zhTuned.name,
        p95: zhTuned.latency_ms.p95,
        p50: zhTuned.latency_ms.p50,
        p99: zhTuned.latency_ms.p99,
        color: '#0F766E',
      })
    }
    if (proxy) {
      rows.push({
        id: 'proxy',
        label: proxyLabel,
        fullName: proxy.name,
        p95: proxy.latency_ms.p95,
        p50: proxy.latency_ms.p50,
        p99: proxy.latency_ms.p99,
        color: '#94A3B8',
      })
    }
    rows.push({
      id: 'regex',
      label: '纯正则基线',
      fullName: regex.name,
      p95: regex.latency_ms.p95,
      p50: regex.latency_ms.p50,
      p99: regex.latency_ms.p99,
      color: '#CBD5E1',
    })

    const groups: AccuracyGroup[] = [
      {
        id: 'regex',
        label: '纯正则基线',
        axisLines: formatBaselineAxisLines('regex', regex, '纯正则基线'),
        fullName: regex.name,
        f1: +(regex.f1 * 100).toFixed(2),
        recall: +(regex.recall * 100).toFixed(2),
        precision: +(regex.precision * 100).toFixed(2),
        fpr: +(regex.false_positive_rate * 100).toFixed(2),
        errorCount: regex.error_count,
      },
    ]
    if (proxy) {
      groups.push({
        id: 'proxy',
        label: proxyLabel,
        axisLines: formatBaselineAxisLines('proxy', proxy, proxyLabel),
        fullName: proxy.name,
        f1: +(proxy.f1 * 100).toFixed(2),
        recall: +(proxy.recall * 100).toFixed(2),
        precision: +(proxy.precision * 100).toFixed(2),
        fpr: +(proxy.false_positive_rate * 100).toFixed(2),
        errorCount: proxy.error_count,
      })
    }
    if (zhTuned) {
      groups.push({
        id: 'zh_tuned',
        label: zhTunedLabel,
        axisLines: formatBaselineAxisLines('zh_tuned', zhTuned, zhTunedLabel),
        fullName: zhTuned.name,
        f1: +(zhTuned.f1 * 100).toFixed(2),
        recall: +(zhTuned.recall * 100).toFixed(2),
        precision: +(zhTuned.precision * 100).toFixed(2),
        fpr: +(zhTuned.false_positive_rate * 100).toFixed(2),
        errorCount: zhTuned.error_count,
      })
    }
    groups.push({
      id: 'strict',
      label: 'PrismGuard Strict',
      axisLines: formatBaselineAxisLines('strict', strict, 'PrismGuard Strict'),
      fullName: strict.name,
      f1: +(strict.f1 * 100).toFixed(2),
      recall: +(strict.recall * 100).toFixed(2),
      precision: +(strict.precision * 100).toFixed(2),
      fpr: +(strict.false_positive_rate * 100).toFixed(2),
      errorCount: strict.error_count,
    })
    if (llm) {
      groups.push({
        id: 'llm',
        label: '纯云端 LLM',
        axisLines: formatBaselineAxisLines('llm', llm, '纯云端 LLM'),
        fullName: llm.name,
        f1: +(llm.f1 * 100).toFixed(2),
        recall: +(llm.recall * 100).toFixed(2),
        precision: +(llm.precision * 100).toFixed(2),
        fpr: +(llm.false_positive_rate * 100).toFixed(2),
        errorCount: llm.error_count,
      })
    }

    const maxRealMs = Math.max(...rows.map((r) => r.p95), 100)
    const tickMax = maxRealMs > 1000 ? 4 : 3

    return { latRows: rows, accGroups: groups, maxLogTick: tickMax }
  }, [report])

  const strict = report.baselines.prismguard_strict
  const activeLat = latRows.find((r) => r.id === activeLatId) ?? null
  const activeAcc = accGroups.find((g) => g.id === activeAccId) ?? null

  // Chart 1 SVG Geometry (Horizontal Log-Scale Latency)
  const latW = 580
  const latPadLeft = 152
  const latPadRight = 78
  const latPadTop = 28
  const latPadBottom = 40
  const latRowStep = 34
  const latPlotW = latW - latPadLeft - latPadRight
  const latPlotH = latRows.length * latRowStep
  const latH = latPadTop + latPlotH + latPadBottom

  const logScaleX = (ms: number) => {
    const lv = Math.log10(1 + Math.max(0, ms))
    return latPadLeft + (Math.min(lv, maxLogTick) / maxLogTick) * latPlotW
  }
  const redLineX = logScaleX(100)
  const logTicks = Array.from({ length: maxLogTick + 1 }, (_, i) => i)
  const tickLabels: Record<number, string> = {
    0: '<1 ms',
    1: '10 ms',
    2: '100 ms',
    3: '1 s',
    4: '10 s',
  }

  // Chart 2 SVG Geometry (Grouped Vertical Accuracy Bars — wide spacing to guarantee 0 label collisions)
  const accW = 640
  const accPadLeft = 42
  const accPadRight = 16
  const accPadTop = 38
  const accPadBottom = 42
  const accPlotW = accW - accPadLeft - accPadRight
  const accPlotH = 184
  const accH = accPadTop + accPlotH + accPadBottom
  const accGroupW = accPlotW / Math.max(accGroups.length, 1)
  const barW = Math.min(20, Math.max(12, Math.floor((accGroupW - 30) / 3)))
  const barGap = 7

  const pctY = (pct: number) =>
    accPadTop + accPlotH - (Math.max(0, Math.min(100, pct)) / 100) * accPlotH

  return (
    <section
      aria-label="延迟与检出准确度对比图表"
      className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[#E4E7EC] bg-white"
    >
      {/* Left Chart: Horizontal Log-Scale P95 Latency SVG */}
      <div className="py-4 lg:pr-6 relative">
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-1.5">
          <h2 className="text-[14px] font-semibold text-[#111827]">入口检测 P95 延迟对比</h2>
          <span className="text-[12px] text-[#667085] font-mono tabular-nums">
            {strict.stage_latency_ms
              ? `L1 均值 ${strict.stage_latency_ms.l1_mean.toFixed(2)} ms | L2 均值 ${strict.stage_latency_ms.l2_mean.toFixed(2)} ms`
              : '对数横轴，实测毫秒值直接标注'}
          </span>
        </div>

        <div className="relative">
          <svg
            role="img"
            aria-label="入口检测 P95 延迟对数刻度对比柱状图，包含 100ms 入口延迟红线"
            data-testid="svg-latency-chart"
            viewBox={`0 0 ${latW} ${latH}`}
            className="w-full h-auto max-h-[268px] select-none"
          >
            {/* Vertical gridlines & axis tick labels */}
            {logTicks.map((t) => {
              const x = latPadLeft + (t / maxLogTick) * latPlotW
              return (
                <g key={t}>
                  <line
                    x1={x}
                    y1={latPadTop}
                    x2={x}
                    y2={latPadTop + latPlotH}
                    stroke="#E5E7EB"
                    strokeWidth="1"
                  />
                  <text
                    x={x}
                    y={latPadTop + latPlotH + 16}
                    textAnchor="middle"
                    fill="#475467"
                    fontSize="11"
                    fontFamily="IBM Plex Mono, ui-monospace, monospace"
                  >
                    {tickLabels[t] ?? ''}
                  </text>
                </g>
              )
            })}

            {/* Axis baseline */}
            <line
              x1={latPadLeft}
              y1={latPadTop + latPlotH}
              x2={latPadLeft + latPlotW}
              y2={latPadTop + latPlotH}
              stroke="#D0D5DD"
              strokeWidth="1"
            />
            <line
              x1={latPadLeft}
              y1={latPadTop}
              x2={latPadLeft}
              y2={latPadTop + latPlotH}
              stroke="#D0D5DD"
              strokeWidth="1"
            />

            {/* X Axis Caption */}
            <text
              x={latPadLeft + latPlotW / 2}
              y={latH - 4}
              textAnchor="middle"
              fill="#667085"
              fontSize="11"
            >
              对数刻度 log10(1 + P95 ms) · 悬停或 Tab 聚焦查看 P50 / P95 / P99
            </text>

            {/* Bars */}
            {latRows.map((row, idx) => {
              const cy = latPadTop + idx * latRowStep + latRowStep / 2
              const barH = 18
              const xEnd = logScaleX(row.p95)
              const w = Math.max(3, xEnd - latPadLeft)
              const isFocused = activeLatId === row.id
              const overLimit = row.p95 > 100

              return (
                <g
                  key={row.id}
                  tabIndex={0}
                  role="button"
                  aria-label={`${row.label}: P95 ${row.p95.toFixed(2)} ms, P50 ${row.p50.toFixed(2)} ms`}
                  onMouseEnter={() => setActiveLatId(row.id)}
                  onMouseLeave={() => setActiveLatId((cur) => (cur === row.id ? null : cur))}
                  onFocus={() => setActiveLatId(row.id)}
                  onBlur={() => setActiveLatId((cur) => (cur === row.id ? null : cur))}
                  className="cursor-pointer outline-none"
                >
                  <rect
                    x={4}
                    y={cy - latRowStep / 2 + 2}
                    width={latW - 8}
                    height={latRowStep - 4}
                    rx={4}
                    fill={isFocused ? '#EFF4FF' : 'transparent'}
                  />
                  <text
                    x={latPadLeft - 10}
                    y={cy + 4}
                    textAnchor="end"
                    fill={row.highlight ? '#111827' : '#344054'}
                    fontWeight={row.highlight ? 600 : 400}
                    fontSize="11.5"
                  >
                    {row.label}
                  </text>
                  <rect
                    x={latPadLeft}
                    y={cy - barH / 2}
                    width={w}
                    height={barH}
                    rx={2.5}
                    fill={row.color}
                    opacity={activeLatId && !isFocused ? 0.55 : 1}
                  />
                  <text
                    x={latPadLeft + w + 7}
                    y={cy + 4}
                    textAnchor="start"
                    fill={overLimit ? '#C81E1E' : row.highlight ? '#1B4FD8' : '#344054'}
                    fontWeight={overLimit || row.highlight ? 600 : 500}
                    fontSize="11"
                    fontFamily="IBM Plex Mono, ui-monospace, monospace"
                  >
                    {row.p95.toFixed(2)} ms
                  </text>
                </g>
              )
            })}

            {/* 100ms Red Mandate MarkLine */}
            <line
              x1={redLineX}
              y1={latPadTop - 6}
              x2={redLineX}
              y2={latPadTop + latPlotH}
              stroke="#C81E1E"
              strokeWidth="1.5"
              strokeDasharray="4 3"
            />
            <text
              x={redLineX}
              y={latPadTop - 10}
              textAnchor="middle"
              fill="#C81E1E"
              fontSize="11"
              fontWeight="600"
            >
              100 ms 红线
            </text>
          </svg>

          {/* Fixed-Height Reserved Detail Slot (0px layout shift on hover / focus) */}
          <div
            data-testid="latency-chart-slot"
            className="mt-1.5 h-[36px] px-3 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] text-[12px] flex items-center justify-between gap-2 overflow-hidden"
          >
            {activeLat ? (
              <div
                role="tooltip"
                data-testid="latency-chart-tooltip"
                className="w-full flex items-center justify-between gap-2 min-w-0"
              >
                <span className="font-medium text-[#111827] truncate" title={activeLat.fullName}>
                  {activeLat.fullName}
                </span>
                <span className="font-mono tabular-nums text-[#344054] shrink-0">
                  P50 {activeLat.p50.toFixed(2)}ms ·{' '}
                  <strong className={activeLat.p95 > 100 ? 'text-[#C81E1E]' : 'text-[#1B4FD8]'}>
                    P95 {activeLat.p95.toFixed(2)}ms
                  </strong>{' '}
                  · P99 {activeLat.p99.toFixed(2)}ms
                </span>
              </div>
            ) : (
              <span className="text-[#667085] truncate">
                悬停或按 Tab 聚焦任意延迟柱条查看 P50 / P95 / P99 实测分布
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Right Chart: Grouped Vertical Accuracy SVG */}
      <div className="py-4 lg:pl-6 relative">
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-1.5">
          <h2 className="text-[14px] font-semibold text-[#111827]">
            检出准确度对比（F1 / 敏感召回 / 公开误报 FPR）
          </h2>
          <span className="text-[12px] text-[#667085] font-mono tabular-nums">n={pairedCommon}</span>
        </div>

        {/* Crisp HTML Legend */}
        <div className="flex flex-wrap items-center justify-center gap-4 text-[11.5px] text-[#344054] mb-1">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-[2px] bg-[#1B4FD8] inline-block" />
            F1 分数
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-[2px] bg-[#0F766E] inline-block" />
            敏感召回 Recall
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-[2px] bg-[#C81E1E] inline-block" />
            公开误报 FPR
          </span>
        </div>

        <div className="relative">
          <svg
            role="img"
            aria-label="多基线检出准确度对比分组柱状图，包含 F1、敏感召回与公开误报 FPR"
            data-testid="svg-accuracy-chart"
            viewBox={`0 0 ${accW} ${accH}`}
            className="w-full h-auto max-h-[260px] select-none"
          >
            {/* Horizontal percentage gridlines */}
            {[0, 25, 50, 75, 100].map((v) => {
              const y = pctY(v)
              return (
                <g key={v}>
                  <line
                    x1={accPadLeft}
                    y1={y}
                    x2={accPadLeft + accPlotW}
                    y2={y}
                    stroke={v === 0 ? '#D0D5DD' : '#E5E7EB'}
                    strokeWidth="1"
                  />
                  <text
                    x={accPadLeft - 6}
                    y={y + 3.5}
                    textAnchor="end"
                    fill="#475467"
                    fontSize="10.5"
                    fontFamily="IBM Plex Mono, ui-monospace, monospace"
                  >
                    {v}%
                  </text>
                </g>
              )
            })}

            {/* Grouped Bars */}
            {accGroups.map((g, idx) => {
              const groupLeft = accPadLeft + idx * accGroupW
              const centerX = groupLeft + accGroupW / 2
              const totalBarsW = barW * 3 + barGap * 2
              const startX = centerX - totalBarsW / 2
              const isFocused = activeAccId === g.id

              const metrics = [
                { key: 'f1', val: g.f1, fill: '#1B4FD8', textColor: '#1B4FD8' },
                { key: 'recall', val: g.recall, fill: '#0F766E', textColor: '#0F766E' },
                {
                  key: 'fpr',
                  val: g.fpr,
                  fill: '#C81E1E',
                  textColor: g.fpr > 0 ? '#C81E1E' : '#667085',
                },
              ]

              // Dynamically derived 1-2 line axis labels (never hardcodes "(未装 Presidio)")
              const labelLines = g.axisLines

              // Detect adjacent bars with near-identical top heights (e.g. 100% / 100%, 99.5% / 99.0%)
              const f1RecallClose = Math.abs(g.f1 - g.recall) < 8 && g.f1 > 60

              return (
                <g
                  key={g.id}
                  tabIndex={0}
                  role="button"
                  aria-label={`${g.label}: F1 ${g.f1.toFixed(1)}%, 召回 ${g.recall.toFixed(1)}%, FPR ${g.fpr.toFixed(1)}%`}
                  onMouseEnter={() => setActiveAccId(g.id)}
                  onMouseLeave={() => setActiveAccId((cur) => (cur === g.id ? null : cur))}
                  onFocus={() => setActiveAccId(g.id)}
                  onBlur={() => setActiveAccId((cur) => (cur === g.id ? null : cur))}
                  className="cursor-pointer outline-none"
                >
                  <rect
                    x={groupLeft + 3}
                    y={accPadTop - 6}
                    width={accGroupW - 6}
                    height={accPlotH + accPadBottom}
                    rx={4}
                    fill={isFocused ? '#F8FAFC' : 'transparent'}
                  />
                  {metrics.map((m, mIdx) => {
                    const bx = startX + mIdx * (barW + barGap)
                    const by = pctY(m.val)
                    const bh = Math.max(m.val > 0 ? 2 : 0, accPadTop + accPlotH - by)
                    const labelY = f1RecallClose && m.key === 'recall' ? by - 14 : by - 4
                    return (
                      <g key={m.key}>
                        <rect
                          x={bx}
                          y={by}
                          width={barW}
                          height={bh}
                          rx={2}
                          fill={m.fill}
                          opacity={activeAccId && !isFocused ? 0.55 : 1}
                        />
                        <text
                          x={bx + barW / 2}
                          y={labelY}
                          textAnchor="middle"
                          fill={m.textColor}
                          fontSize="9"
                          fontWeight={m.key === 'f1' || (m.key === 'fpr' && m.val > 0) ? 600 : 500}
                          fontFamily="IBM Plex Mono, ui-monospace, monospace"
                        >
                          {fmtShortPct(m.val)}
                        </text>
                      </g>
                    )
                  })}
                  {labelLines.map((ln, lIdx) => (
                    <text
                      key={lIdx}
                      x={centerX}
                      y={accPadTop + accPlotH + 15 + lIdx * 13}
                      textAnchor="middle"
                      fill={g.id === 'strict' ? '#111827' : '#344054'}
                      fontWeight={g.id === 'strict' ? 600 : 400}
                      fontSize="11"
                    >
                      {ln}
                    </text>
                  ))}
                </g>
              )
            })}
          </svg>

          {/* Fixed-Height Reserved Detail Slot (0px layout shift on hover / focus) */}
          <div
            data-testid="accuracy-chart-slot"
            className="mt-1.5 h-[36px] px-3 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] text-[12px] flex items-center justify-between gap-2 overflow-hidden"
          >
            {activeAcc ? (
              <div
                role="tooltip"
                data-testid="accuracy-chart-tooltip"
                className="w-full flex items-center justify-between gap-2 min-w-0"
              >
                <span className="font-medium text-[#111827] truncate" title={activeAcc.fullName}>
                  {activeAcc.fullName}
                </span>
                <span className="font-mono tabular-nums text-[#344054] shrink-0">
                  F1 <strong className="text-[#1B4FD8]">{activeAcc.f1.toFixed(2)}%</strong> · 召回{' '}
                  {activeAcc.recall.toFixed(2)}% · 精确 {activeAcc.precision.toFixed(2)}% · FPR{' '}
                  <strong className={activeAcc.fpr > 0 ? 'text-[#C81E1E]' : 'text-[#0F766E]'}>
                    {activeAcc.fpr.toFixed(2)}%
                  </strong>{' '}
                  · 错判 {activeAcc.errorCount}
                </span>
              </div>
            ) : (
              <span className="text-[#667085] truncate">
                悬停或按 Tab 聚焦任意基线柱组查看 F1 / 召回 / 精确 / FPR 详情
              </span>
            )}
          </div>
        </div>
      </div>
    </section>
  )
}
