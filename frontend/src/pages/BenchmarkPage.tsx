import { useEffect, useState } from 'react'
import {
  fetchBenchmarkLatest,
  fetchBenchmarkLiveProof,
  fetchBenchmarkPvBlind,
  fetchBenchmarkThirdParty,
} from '../api/client'
import { BenchmarkCharts } from '../components/benchmark/BenchmarkCharts'
import { ErrorDisclosureAppendix } from '../components/benchmark/ErrorDisclosureAppendix'
import { LiveCloudProofPanel } from '../components/benchmark/LiveCloudProofPanel'
import { PvIndependentBlindCard } from '../components/benchmark/PvIndependentBlindCard'
import { SecurityAndLongDocCards } from '../components/benchmark/SecurityAndLongDocCards'
import { SyntheticSuiteSection } from '../components/benchmark/SyntheticSuiteSection'
import { ThirdPartyRealWebPanel } from '../components/benchmark/ThirdPartyRealWebPanel'
import { V40AlgorithmicProofCard } from '../components/benchmark/V40AlgorithmicProofCard'
import {
  BenchmarkReport,
  LiveCloudProofReport,
  PvIndependentBlindReport,
  ThirdPartyBenchmarkReport,
  computeThirdPartyTotalSamples,
  fmtUtc,
} from '../components/benchmark/types'

export function BenchmarkPage() {
  const [report, setReport] = useState<BenchmarkReport | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)

  const [thirdParty, setThirdParty] = useState<ThirdPartyBenchmarkReport | null>(null)
  const [thirdPartyLoading, setThirdPartyLoading] = useState(true)
  const [thirdPartyError, setThirdPartyError] = useState<string | null>(null)
  const [liveProof, setLiveProof] = useState<LiveCloudProofReport | null>(null)
  const [pvBlind, setPvBlind] = useState<PvIndependentBlindReport | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setLoadError(null)
    setThirdPartyLoading(true)
    setThirdPartyError(null)

    fetchBenchmarkLatest(controller.signal)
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

    fetchBenchmarkThirdParty(controller.signal)
      .then((data) => {
        setThirdParty(data)
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === 'AbortError') return
        setThirdPartyError(err instanceof Error ? err.message : '加载失败')
      })
      .finally(() => {
        if (!controller.signal.aborted) setThirdPartyLoading(false)
      })

    fetchBenchmarkLiveProof(controller.signal)
      .then((data) => setLiveProof(data))
      .catch(() => {})

    fetchBenchmarkPvBlind(controller.signal)
      .then((data) => setPvBlind(data))
      .catch(() => {})

    return () => controller.abort()
  }, [])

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
        <div className="max-w-[1360px] mx-auto px-6 lg:px-8 py-12 space-y-5">
          <div className="border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-[13px] text-[#991B1B]">
            {loadError}
          </div>
          <ThirdPartyRealWebPanel
            data={thirdParty}
            loading={thirdPartyLoading}
            error={thirdPartyError}
          />
        </div>
      </div>
    )
  }

  if (!report || report.available === false || !report.baselines) {
    return (
      <div className="bg-white min-h-full">
        <div className="max-w-[1360px] mx-auto px-6 lg:px-8 py-12 space-y-5">
          <div className="text-[13px] text-[#475467]">
            尚未生成实测基准报告，请先在项目根目录执行{' '}
            <code className="font-mono text-[#111827] bg-[#F6F8FA] border border-[#E4E7EC] px-1.5 py-0.5 rounded-[3px]">
              python benchmarks/run_eval.py
            </code>
          </div>
          <ThirdPartyRealWebPanel
            data={thirdParty}
            loading={thirdPartyLoading}
            error={thirdPartyError}
          />
        </div>
      </div>
    )
  }

  const totalSamples = report.dataset.total_samples
  const pairedCommon =
    report.paired_common_subset?.common_sample_count ??
    report.baselines.pure_llm_guard?.evaluated_samples ??
    totalSamples
  const xind = report.cross_industry_generalization
  const longDoc = report.long_doc_position_sweep ?? []

  const thirdPartyTotalSamples = computeThirdPartyTotalSamples(thirdParty)

  const maxDocLenK =
    longDoc.length > 0 ? Math.round(longDoc[longDoc.length - 1].doc_length_chars / 1000) : null
  const minZeroCueRow =
    longDoc.length > 0
      ? longDoc.reduce((worst, cur) =>
          cur.zero_cue_paraphrase_recall < worst.zero_cue_paraphrase_recall ? cur : worst,
        )
      : null
  const minZeroCueRecall = minZeroCueRow ? minZeroCueRow.zero_cue_paraphrase_recall : null
  const minZeroCueDocLenK = minZeroCueRow
    ? Math.round(minZeroCueRow.doc_length_chars / 1000)
    : null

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
                内部回归主集{' '}
                <span className="font-mono tabular-nums text-[#111827]">
                  {pairedCommon}/{totalSamples}
                </span>{' '}
                同集配对
              </span>
              <span className="h-3 w-px bg-[#D0D5DD]" aria-hidden="true" />
              <span data-testid="benchmark-header-corpus-counts">
                跨行业集（n={xind?.total_samples ?? '—'}）+ 真实网页第三方集（n=
                {thirdPartyTotalSamples > 0 ? thirdPartyTotalSamples.toLocaleString() : '—'}）
              </span>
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

        {/* 2. Real Live Cloud LLM End-to-End Calculation & Restoration Proof */}
        <LiveCloudProofPanel data={liveProof} />

        {/* 2.5. Independent PV Enterprise Scenario Zero-Tuning Blind Benchmark (n=120) */}
        <PvIndependentBlindCard data={pvBlind} />

        {/* 3. Synthetic Suite Disclaimer + KPI Strip + Boundary Summary */}
        <SyntheticSuiteSection
          report={report}
          thirdParty={thirdParty}
          pairedCommon={pairedCommon}
          minZeroCueRecall={minZeroCueRecall}
          minZeroCueDocLenK={minZeroCueDocLenK}
        />

        {/* 3. Zero-Dependency SVG Latency & Accuracy Comparison */}
        <BenchmarkCharts report={report} pairedCommon={pairedCommon} />

        {/* 3.5. V4.0 Conformal Risk Calibration & RootGuard Attack Defense Card */}
        <V40AlgorithmicProofCard report={report} thirdParty={thirdParty} />

        {/* 4. Honest Dynamic-Sample Third-Party Real Public Web Corpus Evaluation */}
        <ThirdPartyRealWebPanel
          data={thirdParty}
          loading={thirdPartyLoading}
          error={thirdPartyError}
        />

        {/* 5. Scientific Robustness, Long-Doc Sweep & Concurrency Stress */}
        <SecurityAndLongDocCards report={report} minZeroCueRecall={minZeroCueRecall} />

        {/* 6. Transparent Error Disclosure & Cost Formula Appendix */}
        <ErrorDisclosureAppendix
          report={report}
          minZeroCueRecall={minZeroCueRecall}
          maxDocLenK={maxDocLenK}
          thirdPartyTotalSamples={thirdPartyTotalSamples}
        />
      </div>
    </div>
  )
}

export default BenchmarkPage
