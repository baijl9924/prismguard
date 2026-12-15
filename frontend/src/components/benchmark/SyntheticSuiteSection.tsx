import { Info } from 'lucide-react'
import {
  BenchmarkReport,
  ThirdPartyBenchmarkReport,
  fmtMs,
  fmtPct,
  fmtUsd,
  formatBaselineLabel,
} from './types'

interface Props {
  report: BenchmarkReport
  thirdParty?: ThirdPartyBenchmarkReport | null
  pairedCommon: number
  minZeroCueRecall: number | null
  minZeroCueDocLenK: number | null
}

export function SyntheticSuiteSection({
  report,
  thirdParty,
  pairedCommon,
}: Props) {
  const b = report.baselines
  const strict = b.prismguard_strict
  const smart = b.prismguard_smart_cloak
  const regex = b.regex_pii
  const presidio = b.rule_pii_org_proxy ?? b.presidio_style
  const zhProxy = b.zh_context_proxy ?? b.presidio_zh_tuned
  const llm = b.pure_llm_guard
  const diffProbe = report.differential_probing_analysis
  const sseMatrix = report.sse_boundary_matrix
  const conc = report.concurrency_stress ?? []

  const r2Builtin = thirdParty?.round2_dev_after_generalizable_fixes?.builtin ?? {}
  const r3Builtin = thirdParty?.round3_strictly_heldout_unseen_split?.builtin ?? {}
  const thirdPartyTotal =
    Object.values(r2Builtin).reduce((acc, item) => acc + (item?.n ?? 0), 0) +
    Object.values(r3Builtin).reduce((acc, item) => acc + (item?.n ?? 0), 0)

  const enPiiRates = [
    r3Builtin['2_ai4privacy_200k_en_pii']?.rate,
    r3Builtin['3_nvidia_nemotron_pii']?.rate,
  ].filter((v): v is number => typeof v === 'number' && !Number.isNaN(v))
  const enPiiRangeText =
    enPiiRates.length >= 2
      ? `英文自由 PII ${(Math.min(...enPiiRates) * 100).toFixed(0)}–${(Math.max(...enPiiRates) * 100).toFixed(0)}%`
      : enPiiRates.length === 1
        ? `英文自由 PII ${(enPiiRates[0] * 100).toFixed(1)}%`
        : '英文自由 PII 详见下方留出集'

  const maxConc = conc.length > 0 ? conc[conc.length - 1] : null
  const costReductionPct =
    llm && llm.cost_per_1k_requests_usd > 0
      ? (
          ((llm.cost_per_1k_requests_usd - strict.cost_per_1k_requests_usd) /
            llm.cost_per_1k_requests_usd) *
          100
        ).toFixed(1)
      : null
  const speedupVsLlm =
    llm && strict.latency_ms.p95 > 0 ? Math.round(llm.latency_ms.p95 / strict.latency_ms.p95) : null

  return (
    <>
      {/* Honest Methodological Disclaimer Banner for Internal Synthetic Regression Suites */}
      <div
        data-testid="synthetic-suite-disclaimer"
        className="mb-3 px-3.5 py-2.5 rounded-[5px] bg-[#FFFBEB] border border-[#FDE68A] text-[12px] text-[#78350F] flex items-start gap-2.5 leading-relaxed"
      >
        <Info className="w-4 h-4 text-[#B45309] shrink-0 mt-0.5" />
        <div className="min-w-0">
          <span className="font-semibold text-[#92400E]">口径说明（内部仿真回归集）：</span>
          上方主集（n={pairedCommon}）、红队对抗集、跨场景集与跨行业集均属于{' '}
          <strong className="font-semibold text-[#92400E]">
            迭代开发与回归基线，非无偏零调参盲测
          </strong>
          ；下方已完整单列{' '}
          <button
            type="button"
            onClick={() => {
              document.getElementById('thirdparty-real-web-section')?.scrollIntoView({
                behavior: 'smooth',
                block: 'start',
              })
            }}
            className="font-medium text-[#1B4FD8] underline underline-offset-2 hover:text-[#1641B3]"
          >
            {thirdPartyTotal > 0 ? `${thirdPartyTotal.toLocaleString()} 条` : ''}第三方公开真实网页语料评测
          </button>
          ，如实披露未过滤真实场景下的召回率、误报率（FPR）与插件权衡。
        </div>
      </div>

      {/* Top 4-Column Unified KPI Strip */}
      <section
        aria-label="核心实测指标汇总"
        className="grid grid-cols-2 lg:grid-cols-4 border-y border-[#E4E7EC] divide-y lg:divide-y-0 lg:divide-x divide-[#E4E7EC] bg-white"
      >
        {/* KPI 1: Strict Binary F1 */}
        <div className="py-3.5 px-4 lg:pl-0 lg:pr-5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12.5px] font-medium text-[#475467]">
              内部基准 F1（n={pairedCommon}）
            </span>
            <span className="text-[12px] font-medium text-[#92400E] bg-[#FFFBEB] border border-[#FDE68A] px-1.5 py-0.5 rounded">
              同域回归
            </span>
          </div>
          <div className="mt-1.5 text-[28px] leading-none font-semibold font-mono tabular-nums text-[#1B4FD8]">
            {fmtPct(strict.f1, 2)}
          </div>
          <div className="mt-2 text-[12px] text-[#667085] leading-relaxed">
            正则 <span className="font-mono tabular-nums text-[#344054]">{fmtPct(regex.f1, 1)}</span>
            <span className="mx-1.5 text-[#D0D5DD]">|</span>
            <span title={presidio?.name}>{formatBaselineLabel(presidio, '规则代理')}</span>{' '}
            <span className="font-mono tabular-nums text-[#344054]">{fmtPct(presidio?.f1, 1)}</span>
            {zhProxy && (
              <>
                <span className="mx-1.5 text-[#D0D5DD]">|</span>
                <span title={zhProxy.name}>
                  {formatBaselineLabel(zhProxy, '中文调优代理')}
                </span>{' '}
                <span className="font-mono tabular-nums text-[#344054]">
                  {fmtPct(zhProxy.f1, 1)}
                </span>
              </>
            )}
            <span className="mx-1.5 text-[#D0D5DD]">|</span>
            公开 FPR{' '}
            <span className="font-mono tabular-nums text-[#111827]">
              {fmtPct(strict.false_positive_rate, 1)}
            </span>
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
            P50{' '}
            <span className="font-mono tabular-nums text-[#344054]">
              {fmtMs(strict.latency_ms.p50, 2)}
            </span>
            <span className="mx-1.5 text-[#D0D5DD]">|</span>
            纯云端 LLM{' '}
            <span className="font-mono tabular-nums text-[#344054]">
              {fmtMs(llm?.latency_ms?.p95, 0)}
            </span>
            {speedupVsLlm && (
              <span className="ml-1 font-mono tabular-nums text-[#1B4FD8]">({speedupVsLlm}x)</span>
            )}
          </div>
        </div>

        {/* KPI 3: Smart Cloak 3-Class Accuracy */}
        <div className="py-3.5 px-4 lg:px-5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12.5px] font-medium text-[#475467]">
              Smart 三级准确（n={pairedCommon}）
            </span>
            <span className="text-[12px] text-[#667085]">内部回归</span>
          </div>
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
                <span className="font-mono tabular-nums text-[#344054]">{maxConc.concurrency}</span>{' '}
                并发{' '}
                <span className="font-mono tabular-nums text-[#111827]">
                  {maxConc.throughput_qps.toFixed(1)} QPS
                </span>
              </span>
            ) : (
              '—'
            )}
          </div>
        </div>
      </section>

      {/* Above-the-Fold 3-Column Structured Boundary & Disclosure Summary */}
      <section
        aria-label="关键边界验证与弱项披露摘要"
        className="grid grid-cols-1 md:grid-cols-3 border-b border-[#E4E7EC] bg-[#F8FAFC] divide-y md:divide-y-0 md:divide-x divide-[#E4E7EC]"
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
          <div className="text-[12px] font-medium text-[#92400E]">真实边界与弱项透明披露</div>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span
              data-testid="synthetic-weakness-disclosure"
              className="text-[13px] font-semibold text-[#92400E] tabular-nums"
            >
              {enPiiRangeText}
              {maxConc ? ` · ${maxConc.concurrency}并发 P95 ${maxConc.p95_ms.toFixed(0)}ms` : ''}
            </span>
            <button
              type="button"
              onClick={() => {
                document.getElementById('thirdparty-real-web-section')?.scrollIntoView({
                  behavior: 'smooth',
                  block: 'start',
                })
              }}
              className="text-[12px] font-medium text-[#1B4FD8] hover:underline whitespace-nowrap focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30 rounded-[2px]"
            >
              查看留出集详情
            </button>
          </div>
        </div>
      </section>
    </>
  )
}
