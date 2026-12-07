import { useEffect, useRef } from 'react'
import * as echarts from 'echarts/core'
import { BarChart } from 'echarts/charts'
import {
  GridComponent,
  LegendComponent,
  MarkLineComponent,
  TooltipComponent,
} from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { BenchmarkReport } from './types'

echarts.use([
  BarChart,
  GridComponent,
  LegendComponent,
  MarkLineComponent,
  TooltipComponent,
  CanvasRenderer,
])

const CHART_FONT_SANS = '"IBM Plex Sans", "Noto Sans SC", "PingFang SC", system-ui, sans-serif'
const CHART_FONT_MONO = '"IBM Plex Mono", ui-monospace, SFMono-Regular, monospace'

interface Props {
  report: BenchmarkReport
  pairedCommon: number
}

export function BenchmarkCharts({ report, pairedCommon }: Props) {
  const latChartRef = useRef<HTMLDivElement | null>(null)
  const accChartRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!report.baselines) return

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
                color:
                  r.p95 > 100
                    ? '#C81E1E'
                    : r.name.startsWith('PrismGuard')
                      ? '#1B4FD8'
                      : '#344054',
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
                  `<div style="display:flex;justify-content:space-between;gap:14px;font-size:12px;line-height:1.6"><span>${item.marker}${item.seriesName}</span><span style="font-family:${CHART_FONT_MONO};font-weight:600">${Number(item.value ?? 0).toFixed(2)}%</span></div>`,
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

  const strict = report.baselines.prismguard_strict

  return (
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
          <h2 className="text-[14px] font-semibold text-[#111827]">
            检出准确度对比（F1 / 敏感召回 / 公开误报 FPR）
          </h2>
          <span className="text-[12px] text-[#667085] font-mono tabular-nums">n={pairedCommon}</span>
        </div>
        <div ref={accChartRef} className="h-[264px] w-full" />
      </div>
    </section>
  )
}
