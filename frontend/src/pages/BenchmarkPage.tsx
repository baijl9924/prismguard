import { useEffect, useState } from 'react'
import { ChevronRight } from 'lucide-react'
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

const BENCHMARK_SECTIONS = [
  { id: 'bench-live-proof', label: '云端联调' },
  { id: 'bench-pv-blind', label: '独立盲测与多基线' },
  { id: 'bench-third-party', label: '真实公网语料' },
  { id: 'bench-v40-proof', label: '算法证明' },
  { id: 'bench-long-doc', label: '长文并发与回归基线' },
] as const

export function BenchmarkPage() {
  const [activeSection, setActiveSection] = useState<string>(BENCHMARK_SECTIONS[0].id)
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
    <div className="bg-[#F6F8FB] text-[#0B1220] min-h-full">
      <div className="max-w-[1360px] mx-auto px-6 lg:px-8 py-6">
        {/* 1. Report Header */}
        <header className="pb-5 flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-[24px] font-semibold tracking-[-0.025em] text-[#0B1220] leading-tight">
              多基线实测基准报告
            </h1>
            <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-[#425066]">
              <span data-testid="benchmark-header-corpus-counts">
                真实网页第三方集（n=
                {thirdPartyTotalSamples > 0 ? thirdPartyTotalSamples.toLocaleString() : '—'}）+ 跨行业集（n=
                {xind?.total_samples ?? '—'}）
              </span>
              <span className="h-3 w-px bg-[#CBD5E1]" aria-hidden="true" />
              <span>
                内部回归基线{' '}
                <span className="font-mono tabular-nums font-medium text-[#0B1220]">
                  {pairedCommon}/{totalSamples}
                </span>{' '}
                （CI 防退化）
              </span>
              <span className="h-3 w-px bg-[#CBD5E1]" aria-hidden="true" />
              <span className="text-[#0D9488] font-medium">
                全部网关耗时均为纯 CPU 本地检测延迟（不含云端模型网络往返）
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-[12px] font-mono tabular-nums text-[#64748B]">
            <span>Run {fmtUtc(report.generated_at)}</span>
            {report.dataset.sha256 && (
              <span
                title={`Dataset SHA-256: ${report.dataset.sha256}`}
                className="px-2 py-0.5 bg-white border border-[#E2E7EE] rounded-[4px] text-[#425066]"
              >
                SHA256 {report.dataset.sha256.slice(0, 8)}
              </span>
            )}
          </div>
        </header>

        {/* Sticky In-Page Section Anchor Strip */}
        <nav
          aria-label="实测基准章节导航"
          data-testid="benchmark-section-nav"
          className="sticky top-0 z-20 -mx-6 lg:-mx-8 px-6 lg:px-8 mb-6 py-2.5 bg-white border-y border-[#E2E7EE] flex items-center gap-1.5 overflow-x-auto text-[12.5px]"
        >
          {BENCHMARK_SECTIONS.map((sec) => {
            const isActive = activeSection === sec.id
            return (
              <button
                key={sec.id}
                type="button"
                onClick={() => {
                  setActiveSection(sec.id)
                  document.getElementById(sec.id)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
                }}
                className={`px-3 py-1 rounded-[5px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                  isActive
                    ? 'bg-[#0B1220] text-white'
                    : 'text-[#425066] hover:text-[#0B1220] hover:bg-[#EEF2F7]'
                }`}
              >
                {sec.label}
              </button>
            )
          })}
        </nav>

        {/* 2. Real Live Cloud LLM End-to-End Calculation & Restoration Proof */}
        <div id="bench-live-proof" className="scroll-mt-14">
          <LiveCloudProofPanel data={liveProof} />
        </div>

        {/* 2.5. Independent PV Enterprise Scenario Zero-Tuning Blind Benchmark (n=120) */}
        <div id="bench-pv-blind" className="scroll-mt-14">
          <PvIndependentBlindCard data={pvBlind} />
        </div>

        {/* 3. Multi-Baseline Latency & Accuracy Charts (defaults to External Stratified Real-Web n=126) */}
        <div
          id="bench-baselines"
          className="mt-6 scroll-mt-14 bg-white border border-[#E2E7EE] rounded-[8px] p-5 elevation-card"
        >
          <BenchmarkCharts report={report} thirdParty={thirdParty} pairedCommon={pairedCommon} />
        </div>

        {/* 4. Honest Dynamic-Sample Third-Party Real Public Web Corpus Evaluation (n=1,897 / Round 5 n=427) */}
        <div id="bench-third-party" className="scroll-mt-14 cv-auto">
          <ThirdPartyRealWebPanel
            data={thirdParty}
            loading={thirdPartyLoading}
            error={thirdPartyError}
          />
        </div>

        {/* 4.5. V4.0 Conformal Risk Calibration & RootGuard Attack Defense Card */}
        <div id="bench-v40-proof" className="scroll-mt-14 cv-auto">
          <V40AlgorithmicProofCard report={report} thirdParty={thirdParty} />
        </div>

        {/* 5. Scientific Robustness, Long-Doc Sweep & Concurrency Stress */}
        <div id="bench-long-doc" className="scroll-mt-14 cv-auto">
          <SecurityAndLongDocCards report={report} minZeroCueRecall={minZeroCueRecall} />
        </div>

        {/* 5.5. Internal Synthetic Regression Baseline (n=125 — demoted below blind & real-web evidence) */}
        <div
          id="bench-internal-regression"
          className="mt-6 scroll-mt-14 cv-auto bg-white border border-[#E2E7EE] rounded-[8px] p-5 elevation-card"
        >
          <SyntheticSuiteSection
            report={report}
            thirdParty={thirdParty}
            pairedCommon={pairedCommon}
            minZeroCueRecall={minZeroCueRecall}
            minZeroCueDocLenK={minZeroCueDocLenK}
          />
        </div>

        {/* 6. Transparent Error Disclosure & Cost Formula Appendix (collapsed by default) */}
        <details
          id="bench-appendix"
          className="mt-6 scroll-mt-14 cv-auto border border-[#E2E7EE] rounded-[8px] bg-white overflow-hidden elevation-card group"
        >
          <summary className="no-marker cursor-pointer select-none px-5 py-3.5 bg-white hover:bg-[#F6F8FB] transition-colors flex items-center justify-between gap-3 text-[13.5px] font-semibold text-[#0B1220]">
            <span className="inline-flex items-center gap-2">
              <ChevronRight className="w-4 h-4 text-[#64748B] transition-transform duration-150 group-open:rotate-90 shrink-0" />
              <span>附录：已知误差披露、竞品口径与透明成本核算公式</span>
            </span>
            <span className="text-[12px] font-normal text-[#425066]">点击展开明细</span>
          </summary>
          <div className="px-4 pb-4">
            <ErrorDisclosureAppendix
              report={report}
              minZeroCueRecall={minZeroCueRecall}
              maxDocLenK={maxDocLenK}
              thirdPartyTotalSamples={thirdPartyTotalSamples}
            />
          </div>
        </details>
      </div>
    </div>
  )
}

export default BenchmarkPage
