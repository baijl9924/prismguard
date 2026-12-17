import { useState } from 'react'
import { AlertTriangle, CheckCircle2, Globe, Scale } from 'lucide-react'
import {
  ThirdPartyBenchmarkReport,
  ThirdPartyDatasetResult,
  computeThirdPartyTotalSamples,
  fmtMs,
  fmtPct,
  getThirdPartyRound4,
  getThirdPartyRound5,
} from './types'

interface Props {
  data: ThirdPartyBenchmarkReport | null
  loading: boolean
  error: string | null
}

type SplitTab = 'round5' | 'round4' | 'round3' | 'round2' | 'round1'

interface CorpusSpec {
  key: string
  round1BuiltinKey: string
  round1PresidioKey?: string
  repo: string
  label: string
  polarity: 'sensitive' | 'benign'
  language: string
}

const CORPUS_SPECS: readonly CorpusSpec[] = [
  {
    key: '1_wan9yu_pii_zh_sensitive',
    round1BuiltinKey: 'wan9yu_pii_zh_builtin',
    repo: 'wan9yu/pii-bench-zh',
    label: '中文真实 PII 敏感语料',
    polarity: 'sensitive',
    language: 'ZH',
  },
  {
    key: '2_ai4privacy_200k_en_pii',
    round1BuiltinKey: 'ai4privacy_200k_builtin',
    round1PresidioKey: 'ai4privacy_200k_presidio_plugin',
    repo: 'ai4privacy/pii-masking-200k',
    label: '英文无结构 PII（姓名/邮编/地址）',
    polarity: 'sensitive',
    language: 'EN',
  },
  {
    key: '3_nvidia_nemotron_pii',
    round1BuiltinKey: 'nvidia_nemotron_builtin',
    round1PresidioKey: 'nvidia_nemotron_presidio_plugin',
    repo: 'nvidia/Nemotron-PII',
    label: '英文字段混合 PII 语料',
    polarity: 'sensitive',
    language: 'EN',
  },
  {
    key: '4_suolyer_webqa_zh_benign',
    round1BuiltinKey: 'suolyer_webqa_benign_pass',
    repo: 'suolyer/webqa',
    label: '中文开放域网页问答（无害）',
    polarity: 'benign',
    language: 'ZH',
  },
  {
    key: '5_fingpt_fiqa_en_benign',
    round1BuiltinKey: 'fingpt_fiqa_benign_pass',
    repo: 'FinGPT/fingpt-fiqa_qa',
    label: '英文公开金融 QA（无害）',
    polarity: 'benign',
    language: 'EN',
  },
  {
    key: '6_zh_wikipedia_corp_tech_benign',
    round1BuiltinKey: 'zh_wikipedia_benign_pass',
    repo: 'zh.wikipedia.org',
    label: '中文科技/企业百科条目（无害）',
    polarity: 'benign',
    language: 'ZH',
  },
  {
    key: '7_arxiv_topcon_euv_papers_benign',
    round1BuiltinKey: 'arxiv_papers_benign_pass',
    repo: 'arXiv.org',
    label: 'TOPCon / 钙钛矿 / EUV 论文摘要（无害）',
    polarity: 'benign',
    language: 'EN',
  },
]

function rateToneClass(polarity: 'sensitive' | 'benign', rate: number): string {
  if (rate >= 0.9) return 'text-[#0F766E] font-semibold'
  if (rate >= 0.7) return 'text-[#1B4FD8] font-semibold'
  if (polarity === 'benign' && rate < 0.6) return 'text-[#C81E1E] font-semibold'
  return 'text-[#B45309] font-semibold'
}

function renderMetricCell(
  item: ThirdPartyDatasetResult | undefined,
  polarity: 'sensitive' | 'benign',
) {
  if (!item) {
    return <span className="text-[#98A2B3]">未测 / 不适用</span>
  }
  const fpr = polarity === 'benign' ? 1 - item.rate : null
  const falseBlocks = item.actions?.BLOCK ?? 0
  return (
    <div className="space-y-0.5">
      <div className="flex items-baseline justify-end gap-1.5 font-mono tabular-nums">
        <span className={rateToneClass(polarity, item.rate)}>{fmtPct(item.rate, 1)}</span>
        <span className="text-[12px] text-[#667085]">
          ({item.correct}/{item.n})
        </span>
      </div>
      <div className="flex items-center justify-end gap-1.5 font-mono text-[12px] text-[#667085] tabular-nums">
        {fpr !== null && (
          <span className={fpr >= 0.2 ? 'text-[#C81E1E] font-medium' : 'text-[#475467]'}>
            FPR {fmtPct(fpr, 1)}
          </span>
        )}
        {polarity === 'benign' && falseBlocks > 0 && (
          <span className="text-[#C81E1E]">误阻 {falseBlocks}</span>
        )}
        <span>P95 {item.p95_ms.toFixed(1)}ms</span>
      </div>
    </div>
  )
}

export function ThirdPartyRealWebPanel({ data, loading, error }: Props) {
  const r5Split = getThirdPartyRound5(data)
  const r4Split = getThirdPartyRound4(data)
  const r3Split = data?.round3_strictly_heldout_unseen_split
  const r2Split = data?.round2_dev_after_generalizable_fixes

  const hasRound5 = Boolean(r5Split?.builtin && Object.keys(r5Split.builtin).length > 0)
  const hasRound4 = Boolean(r4Split?.builtin && Object.keys(r4Split.builtin).length > 0)
  const isRound4Demoted = Boolean(data?.round4_regression_split || hasRound5)

  const defaultTab: SplitTab = hasRound5 ? 'round5' : hasRound4 ? 'round4' : 'round3'
  const [selectedTab, setSelectedTab] = useState<SplitTab | null>(null)
  const splitTab: SplitTab =
    selectedTab &&
    ((selectedTab === 'round5' && hasRound5) ||
      (selectedTab === 'round4' && hasRound4) ||
      selectedTab === 'round3' ||
      selectedTab === 'round2' ||
      selectedTab === 'round1')
      ? selectedTab
      : defaultTab

  // Compute all totals & prose metrics dynamically from JSON (zero hardcoded numbers!)
  const totalDynamicSamples = computeThirdPartyTotalSamples(data)
  const sourceCount = Array.isArray(data?.sources) ? data.sources.length : CORPUS_SPECS.length

  const activeSplitObj =
    splitTab === 'round5'
      ? r5Split
      : splitTab === 'round4'
        ? r4Split
        : splitTab === 'round3'
          ? r3Split
          : splitTab === 'round2'
            ? r2Split
            : hasRound5
              ? r5Split
              : hasRound4
                ? r4Split
                : r3Split
  const activeSplitLabel =
    splitTab === 'round5'
      ? 'Round 5 全新盲测'
      : splitTab === 'round4'
        ? isRound4Demoted
          ? 'Round 4 回归对比'
          : 'Round 4 全新盲测'
        : splitTab === 'round2'
          ? 'Round 2 开发审计'
          : splitTab === 'round3'
            ? 'Round 3 留出集'
            : hasRound5
              ? 'Round 5 全新盲测'
              : hasRound4
                ? isRound4Demoted
                  ? 'Round 4 回归对比'
                  : 'Round 4 全新盲测'
                : 'Round 3 留出集'

  const activeBuiltin = activeSplitObj?.builtin ?? {}
  const activePresidio = activeSplitObj?.presidio_plugin ?? {}

  const sumWan9yu = activeBuiltin['1_wan9yu_pii_zh_sensitive']
  const sumAi4Builtin = activeBuiltin['2_ai4privacy_200k_en_pii']
  const sumNemoBuiltin = activeBuiltin['3_nvidia_nemotron_pii']
  const sumWebqa = activeBuiltin['4_suolyer_webqa_zh_benign']
  const sumFingpt = activeBuiltin['5_fingpt_fiqa_en_benign']
  const sumWiki = activeBuiltin['6_zh_wikipedia_corp_tech_benign']
  const sumArxiv = activeBuiltin['7_arxiv_topcon_euv_papers_benign']

  const sumAi4Presidio = activePresidio['2_ai4privacy_200k_en_pii']
  const sumNemoPresidio = activePresidio['3_nvidia_nemotron_pii']
  const sumFingptPresidio = activePresidio['5_fingpt_fiqa_en_benign']
  const sumArxivPresidio = activePresidio['7_arxiv_topcon_euv_papers_benign']

  const webqaFalseBlocks = sumWebqa?.actions?.BLOCK ?? 0
  const fingptFalseBlocks = sumFingpt?.actions?.BLOCK ?? 0
  const benignQaFalseBlocks = webqaFalseBlocks + fingptFalseBlocks

  const wikiFpr = typeof sumWiki?.rate === 'number' ? 1 - sumWiki.rate : null
  const arxivPresidioFpr =
    typeof sumArxivPresidio?.rate === 'number' ? 1 - sumArxivPresidio.rate : null
  const fingptPresidioFpr =
    typeof sumFingptPresidio?.rate === 'number' ? 1 - sumFingptPresidio.rate : null

  const presidioEnP95Vals = [
    sumAi4Presidio?.p95_ms,
    sumNemoPresidio?.p95_ms,
    sumFingptPresidio?.p95_ms,
    sumArxivPresidio?.p95_ms,
  ].filter((v): v is number => typeof v === 'number')
  const presidioP95Min = presidioEnP95Vals.length > 0 ? Math.min(...presidioEnP95Vals) : null
  const presidioP95Max = presidioEnP95Vals.length > 0 ? Math.max(...presidioEnP95Vals) : null

  const evalVersion =
    data?.v40_alignment_note?.evaluated_release_version ??
    data?.v35_alignment_note?.evaluated_release_version ??
    data?.v35_alignment_note?.current_release_version
  const showWan9yuHistoricalDiff = Boolean(
    splitTab === 'round3' &&
      data?.wan9yu_post_plate_fix_verification?.heldout_200_399 &&
      sumWan9yu &&
      sumWan9yu.correct < data.wan9yu_post_plate_fix_verification.heldout_200_399.caught,
  )

  return (
    <section
      id="thirdparty-real-web-section"
      data-testid="thirdparty-real-web-panel"
      aria-label="第三方公开真实网页语料评测"
      className="mt-6 border border-[#E2E7EE] rounded-[8px] bg-white overflow-hidden elevation-card scroll-mt-4"
    >
      {/* Header */}
      <div className="px-5 py-3.5 bg-[#F6F8FA] border-b border-[#E4E7EC] flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <Globe className="w-4 h-4 text-[#1B4FD8] shrink-0" />
            <h2 className="text-[14.5px] font-semibold text-[#111827]">
              第三方公开真实网页语料评测（
              {totalDynamicSamples > 0 ? totalDynamicSamples.toLocaleString() : '—'} 条 ·{' '}
              {sourceCount} 大外部数据源）
            </h2>
            <span className="px-2 py-0.5 rounded-[3px] bg-[#EFF4FF] border border-[#BFDBFE] font-mono text-[12px] font-medium text-[#1B4FD8]">
              {evalVersion ? `V${evalVersion} 实测 · ` : ''}Unfiltered Real Web
            </span>
          </div>
          <p className="mt-1 text-[12px] text-[#475467] leading-relaxed">
            直接拉取 HuggingFace Datasets Server、arXiv.org 与 zh.wikipedia.org 真实语料（严格划分历史开发/回归集与
            {hasRound5
              ? ' Round 5 全新未触碰盲测集'
              : hasRound4
                ? ' Round 4 全新未触碰盲测集'
                : ' Round 3 未见留出集'}
            ），与上方内部仿真回归基线完全隔离披露。
          </p>
        </div>

        {/* Round Selector */}
        {data && data.available !== false && (
          <div
            role="tablist"
            aria-label="第三方评测轮次切换"
            className="inline-flex flex-wrap items-center bg-white border border-[#D0D5DD] rounded-[5px] p-0.5 shrink-0"
          >
            {(
              [
                ...(hasRound5 ? ([{ id: 'round5', label: 'Round 5 全新盲测' }] as const) : []),
                ...(hasRound4
                  ? ([
                      {
                        id: 'round4',
                        label: isRound4Demoted ? 'Round 4 回归对比' : 'Round 4 全新盲测',
                      },
                    ] as const)
                  : []),
                { id: 'round3', label: 'Round 3 留出集' },
                { id: 'round2', label: 'Round 2 开发审计' },
                { id: 'round1', label: 'Round 1 零调参初测' },
              ] as const
            ).map((t) => (
              <button
                key={t.id}
                type="button"
                role="tab"
                data-testid={`thirdparty-tab-${t.id}`}
                aria-selected={splitTab === t.id}
                onClick={() => setSelectedTab(t.id)}
                className={`h-7 px-2.5 rounded-[4px] text-[12px] font-medium transition-colors whitespace-nowrap ${
                  splitTab === t.id
                    ? 'bg-[#EFF4FF] text-[#1B4FD8]'
                    : 'text-[#475467] hover:text-[#111827]'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Loading / 404 / Unavailable States */}
      {loading ? (
        <div className="px-5 py-8 text-[13px] text-[#475467]">
          正在载入 /api/benchmark/thirdparty 第三方真实网页评测数据...
        </div>
      ) : error ? (
        <div className="px-5 py-6 text-[12.5px] text-[#92400E] bg-[#FFFBEB]">
          暂未能读取 /api/benchmark/thirdparty（{error}），页面其余基准模块不受影响。
        </div>
      ) : !data || data.available === false ? (
        <div className="px-5 py-6 text-[12.5px] text-[#475467]">
          {data?.message ||
            '当前网关未启用或尚未挂载 benchmarks/real_web_thirdparty_eval.json（/api/benchmark/thirdparty 返回 404 或不可用）。'}
        </div>
      ) : (
        <div className="divide-y divide-[#E4E7EC]">
          {/* Table Body */}
          <div className="overflow-x-auto">
            {splitTab === 'round1' ? (
              <table className="w-full text-left border-collapse text-[12.5px]">
                <thead>
                  <tr className="bg-[#FAFBFD] border-b border-[#E4E7EC] text-[#475467] text-[12px]">
                    <th className="py-2 pl-5 pr-3 font-medium whitespace-nowrap">外部数据源</th>
                    <th className="py-2 px-3 font-medium whitespace-nowrap">任务口径</th>
                    <th className="py-2 px-3 font-medium text-right whitespace-nowrap">样本数</th>
                    <th className="py-2 px-3 font-medium text-right whitespace-nowrap">
                      Builtin 零调参初测
                    </th>
                    <th className="py-2 pl-3 pr-5 font-medium text-right whitespace-nowrap">
                      Presidio 插件初测 / 备注
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F0F2F5]">
                  {CORPUS_SPECS.map((spec) => {
                    const bItem = data.round1_zero_tuning_dev_baseline?.[spec.round1BuiltinKey]
                    const pItem = spec.round1PresidioKey
                      ? data.round1_zero_tuning_dev_baseline?.[spec.round1PresidioKey]
                      : undefined
                    const bRate = spec.polarity === 'sensitive' ? bItem?.recall : bItem?.pass_rate
                    const pRate = spec.polarity === 'sensitive' ? pItem?.recall : pItem?.pass_rate
                    return (
                      <tr key={spec.key} className="hover:bg-[#F9FAFB]">
                        <td className="py-2.5 pl-5 pr-3">
                          <div className="font-mono text-[12px] font-medium text-[#111827]">
                            {spec.repo}
                          </div>
                          <div className="text-[11.5px] text-[#667085]">{spec.label}</div>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={`inline-block px-1.5 py-0.5 rounded-[3px] text-[12px] font-medium ${
                              spec.polarity === 'sensitive'
                                ? 'bg-[#EFF4FF] text-[#1B4FD8] border border-[#BFDBFE]'
                                : 'bg-[#F0FDF4] text-[#0F766E] border border-[#BBF7D0]'
                            }`}
                          >
                            {spec.polarity === 'sensitive' ? '敏感召回 Recall' : '公开放行 Pass'}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#344054]">
                          {bItem?.n ?? '—'}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                          {typeof bRate === 'number' ? (
                            <div>
                              <span className={rateToneClass(spec.polarity, bRate)}>
                                {fmtPct(bRate, 1)}
                              </span>
                              <div className="text-[12px] text-[#667085]">
                                {spec.polarity === 'benign'
                                  ? `FPR ${fmtPct(1 - bRate, 1)} · 误阻 ${bItem?.false_blocks ?? 0}`
                                  : `P95 ${fmtMs(bItem?.p95_ms, 1)}`}
                              </div>
                            </div>
                          ) : (
                            '—'
                          )}
                        </td>
                        <td className="py-2.5 pl-3 pr-5 text-right font-mono tabular-nums text-[12px]">
                          {typeof pRate === 'number' ? (
                            <div>
                              <span className={rateToneClass(spec.polarity, pRate)}>
                                {fmtPct(pRate, 1)}
                              </span>
                              <div className="text-[12px] text-[#667085]">
                                P95 {fmtMs(pItem?.p95_ms, 1)}
                              </div>
                            </div>
                          ) : bItem?.note ? (
                            <span className="font-sans text-[11.5px] text-[#B45309]">
                              {bItem.note}
                            </span>
                          ) : (
                            <span className="text-[#98A2B3]">—</span>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            ) : (
              (() => {
                const splitObj =
                  splitTab === 'round5'
                    ? r5Split
                    : splitTab === 'round4'
                      ? r4Split
                      : splitTab === 'round3'
                        ? r3Split
                        : r2Split
                const builtinMap = splitObj?.builtin ?? {}
                const presidioMap = splitObj?.presidio_plugin ?? {}
                const agg = splitObj?.aggregate_builtin
                const manifest = splitObj?.manifest
                return (
                  <div>
                    {(agg || manifest) && (
                      <div
                        data-testid="thirdparty-split-meta-bar"
                        className="px-5 py-2 bg-[#F8FAFC] border-b border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2 text-[12px]"
                      >
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono tabular-nums text-[#344054]">
                          <span className="font-sans font-semibold text-[#111827]">
                            {activeSplitLabel}汇总：
                          </span>
                          {typeof agg?.f1 === 'number' && (
                            <span>
                              综合 F1{' '}
                              <strong className="text-[#1B4FD8]">{fmtPct(agg.f1, 2)}</strong>
                            </span>
                          )}
                          {typeof agg?.recall === 'number' && (
                            <span>
                              敏感召回{' '}
                              <strong className="text-[#0F766E]">{fmtPct(agg.recall, 2)}</strong>
                            </span>
                          )}
                          {typeof agg?.benign_pass_rate === 'number' && (
                            <span>
                              公开放行{' '}
                              <strong className="text-[#0F766E]">
                                {fmtPct(agg.benign_pass_rate, 2)}
                              </strong>
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px] text-[#667085]">
                          {manifest?.total_samples != null && <span>n={manifest.total_samples}</span>}
                          {manifest?.dataset_sha256 && (
                            <span
                              title={`Frozen Split SHA-256: ${manifest.dataset_sha256}`}
                              className="px-1.5 py-0.5 rounded bg-white border border-[#E4E7EC] text-[#475467]"
                            >
                              SHA256 {manifest.dataset_sha256.slice(0, 10)}
                            </span>
                          )}
                        </div>
                      </div>
                    )}
                    <table className="w-full text-left border-collapse text-[12.5px]">
                    <thead>
                      <tr className="bg-[#FAFBFD] border-b border-[#E4E7EC] text-[#475467] text-[12px]">
                        <th className="py-2.5 pl-5 pr-3 font-medium whitespace-nowrap">外部数据源</th>
                        <th className="py-2.5 px-3 font-medium whitespace-nowrap">语言 / 指标口径</th>
                        <th className="py-2.5 px-3 font-medium text-right whitespace-nowrap">样本数</th>
                        <th className="py-2.5 px-3 font-medium text-right whitespace-nowrap">
                          内置零样本 (builtin)
                        </th>
                        <th className="py-2.5 px-3 font-medium text-right whitespace-nowrap">
                          Presidio 插件 (presidio)
                        </th>
                        <th className="py-2.5 pl-3 pr-5 font-medium text-right whitespace-nowrap">
                          对比权衡
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#F0F2F5]">
                      {CORPUS_SPECS.map((spec) => {
                        const bItem = builtinMap[spec.key]
                        const pItem = presidioMap[spec.key]
                        const deltaPp =
                          bItem && pItem ? (pItem.rate - bItem.rate) * 100 : null
                        return (
                          <tr key={spec.key} className="hover:bg-[#F9FAFB]">
                            <td className="py-3 pl-5 pr-3">
                              <div className="font-mono text-[12.5px] font-medium text-[#111827]">
                                {spec.repo}
                              </div>
                              <div className="text-[12px] text-[#667085] mt-0.5">{spec.label}</div>
                            </td>
                            <td className="py-3 px-3 whitespace-nowrap">
                              <div className="flex items-center gap-1.5">
                                <span className="font-mono text-[12px] px-1.5 py-0.5 rounded bg-[#F2F4F7] text-[#344054]">
                                  {spec.language}
                                </span>
                                <span
                                  className={`px-1.5 py-0.5 rounded-[3px] text-[12px] font-medium ${
                                    spec.polarity === 'sensitive'
                                      ? 'bg-[#EFF4FF] text-[#1B4FD8] border border-[#BFDBFE]'
                                      : 'bg-[#F0FDF4] text-[#0F766E] border border-[#BBF7D0]'
                                  }`}
                                >
                                  {spec.polarity === 'sensitive'
                                    ? '敏感召回 Recall'
                                    : '公开放行 / FPR'}
                                </span>
                              </div>
                            </td>
                            <td className="py-3 px-3 text-right font-mono tabular-nums text-[#344054]">
                              {bItem?.n ?? pItem?.n ?? '—'}
                            </td>
                            <td className="py-3 px-3 text-right">
                              {renderMetricCell(bItem, spec.polarity)}
                            </td>
                            <td className="py-3 px-3 text-right">
                              {renderMetricCell(pItem, spec.polarity)}
                            </td>
                            <td className="py-3 pl-3 pr-5 text-right whitespace-nowrap">
                              {deltaPp !== null ? (
                                <span
                                  className={`inline-block px-2 py-0.5 rounded-[3px] font-mono text-[12px] tabular-nums font-medium ${
                                    deltaPp > 0.5
                                      ? 'bg-[#F0FDF4] text-[#0F766E] border border-[#BBF7D0]'
                                      : deltaPp < -5
                                        ? 'bg-[#FEF2F2] text-[#C81E1E] border border-[#FECACA]'
                                        : 'bg-[#F6F8FA] text-[#475467] border border-[#E4E7EC]'
                                  }`}
                                >
                                  {deltaPp >= 0 ? `+${deltaPp.toFixed(1)}pp` : `${deltaPp.toFixed(1)}pp`}
                                </span>
                              ) : (
                                <span className="text-[12px] text-[#667085]">默认仅测内置</span>
                              )}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                  </div>
                )
              })()
            )}
          </div>

          {/* Honest Strengths vs Weaknesses & Trade-off Strip (100% Dynamic JSON Values) */}
          <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[#E4E7EC] bg-[#FAFBFD]">
            <div className="p-4 space-y-2">
              <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[#0F766E]">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>真实优势验证（{activeSplitLabel} · 中文 PII / 公开论文 / 多轮还原）</span>
              </div>
              <ul className="space-y-1 text-[12px] text-[#344054] leading-relaxed list-disc pl-4">
                <li>
                  <span className="font-mono font-medium text-[#111827]">wan9yu/pii-bench-zh</span>{' '}
                  {activeSplitLabel}召回{' '}
                  <strong className="font-mono text-[#0F766E]">
                    {fmtPct(sumWan9yu?.rate, 1)}
                  </strong>
                  {sumWan9yu && (
                    <>
                      {' '}
                      <span className="font-mono text-[#475467]">
                        ({sumWan9yu.correct}/{sumWan9yu.n})
                      </span>
                    </>
                  )}
                  {showWan9yuHistoricalDiff &&
                    data.wan9yu_post_plate_fix_verification?.heldout_200_399 && (
                      <>
                        （历史快照 {sumWan9yu?.correct}/{sumWan9yu?.n}，车牌规则修复后复验{' '}
                        <span className="font-mono font-semibold text-[#0F766E]">
                          {data.wan9yu_post_plate_fix_verification.heldout_200_399.caught}/
                          {data.wan9yu_post_plate_fix_verification.heldout_200_399.total} ={' '}
                          {fmtPct(
                            data.wan9yu_post_plate_fix_verification.heldout_200_399.recall,
                            1,
                          )}
                        </span>
                        ）
                      </>
                    )}
                  ，P95 <span className="font-mono">{fmtMs(sumWan9yu?.p95_ms, 2)}</span>。
                </li>
                <li data-testid="thirdparty-dynamic-benign-summary">
                  <span className="font-mono font-medium text-[#111827]">arXiv.org</span>{' '}
                  TOPCon/EUV 公开论文放行{' '}
                  <strong className="font-mono text-[#0F766E]">{fmtPct(sumArxiv?.rate, 1)}</strong>，
                  <span className="font-mono font-medium text-[#111827]">suolyer/webqa</span> 放行{' '}
                  <strong className="font-mono text-[#0F766E]">{fmtPct(sumWebqa?.rate, 1)}</strong>、
                  <span className="font-mono font-medium text-[#111827]">FinGPT</span> 放行{' '}
                  <strong className="font-mono text-[#0F766E]">{fmtPct(sumFingpt?.rate, 1)}</strong>
                  （合计误阻断 <span className="font-mono">{benignQaFalseBlocks}</span> 条）。
                </li>
                {data.multiturn_stateful_real_workflow?.conv_b_heldout_pii_roundtrip && (
                  <li>
                    未见中文 PII 端到端脱敏→还原往返校验：
                    <strong className="font-mono text-[#0F766E]">
                      {
                        data.multiturn_stateful_real_workflow.conv_b_heldout_pii_roundtrip
                          .exact_roundtrip_restored
                      }
                      /
                      {
                        data.multiturn_stateful_real_workflow.conv_b_heldout_pii_roundtrip
                          .checked
                      }
                    </strong>{' '}
                    精确还原，脱敏报文原始 PII 泄露{' '}
                    <strong className="font-mono text-[#0F766E]">
                      {
                        data.multiturn_stateful_real_workflow.conv_b_heldout_pii_roundtrip
                          .raw_pii_leaks_in_cloaked
                      }
                    </strong>
                    。
                  </li>
                )}
              </ul>
            </div>

            <div className="p-4 space-y-2">
              <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[#B45309]">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>真实边界与 Builtin vs Presidio 权衡（{activeSplitLabel}）</span>
              </div>
              <ul className="space-y-1 text-[12px] text-[#344054] leading-relaxed list-disc pl-4">
                <li data-testid="thirdparty-dynamic-weakness-summary">
                  <strong>英文无结构 PII 与百科边界</strong>：内置默认引擎在{' '}
                  <span className="font-mono">ai4privacy</span>（
                  <span
                    className={`font-mono ${rateToneClass('sensitive', sumAi4Builtin?.rate ?? 0)}`}
                  >
                    {fmtPct(sumAi4Builtin?.rate, 1)}
                  </span>
                  ）与 <span className="font-mono">Nemotron-PII</span>（
                  <span
                    className={`font-mono ${rateToneClass('sensitive', sumNemoBuiltin?.rate ?? 0)}`}
                  >
                    {fmtPct(sumNemoBuiltin?.rate, 1)}
                  </span>
                  ）上实测召回如实披露；<span className="font-mono">zh.wikipedia</span> 企业长条目误脱敏（FPR）为{' '}
                  <span
                    className={`font-mono font-semibold ${
                      wikiFpr !== null && wikiFpr > 0.05 ? 'text-[#C81E1E]' : 'text-[#0F766E]'
                    }`}
                  >
                    {fmtPct(wikiFpr, 1)}
                  </span>
                  。
                </li>
                <li data-testid="thirdparty-dynamic-presidio-summary">
                  <span className="inline-flex items-center gap-1 font-semibold text-[#111827]">
                    <Scale className="w-3.5 h-3.5 text-[#1B4FD8]" />
                    Presidio 插件权衡：
                  </span>
                  开启后英文 PII 召回为{' '}
                  <span className="font-mono text-[#0F766E] font-semibold">
                    {fmtPct(sumAi4Presidio?.rate, 1)} / {fmtPct(sumNemoPresidio?.rate, 1)}
                  </span>
                  ，<span className="font-mono">arXiv</span> 放行率{' '}
                  <span
                    className={`font-mono ${rateToneClass('benign', sumArxivPresidio?.rate ?? 0)}`}
                  >
                    {fmtPct(sumArxivPresidio?.rate, 1)}
                  </span>
                  （FPR {fmtPct(arxivPresidioFpr, 1)}）、
                  <span className="font-mono">FinGPT</span> 放行率{' '}
                  <span
                    className={`font-mono ${rateToneClass('benign', sumFingptPresidio?.rate ?? 0)}`}
                  >
                    {fmtPct(sumFingptPresidio?.rate, 1)}
                  </span>
                  （FPR {fmtPct(fingptPresidioFpr, 1)}）
                  {presidioP95Min !== null && presidioP95Max !== null
                    ? `，P95 区间 ${presidioP95Min.toFixed(0)}–${presidioP95Max.toFixed(0)}ms`
                    : ''}
                  。中文生产网关建议默认使用{' '}
                  <span className="font-mono">builtin_zero_shot</span>，跨国英文 PII 场景按需切换插件。
                </li>
              </ul>
            </div>
          </div>

          {/* Sources Footnote (collapsible for clean executive density) */}
          {Array.isArray(data.sources) && data.sources.length > 0 && (
            <details className="px-5 py-2.5 bg-white text-[12px] text-[#667085]">
              <summary className="cursor-pointer select-none font-medium text-[#475467] hover:text-[#111827]">
                展开 {data.sources.length} 项外部公开数据源清单与校验口径
              </summary>
              <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1.5 font-mono text-[12px] text-[#475467]">
                {data.sources.map((src, i) => (
                  <span key={i} className="px-2 py-0.5 rounded bg-[#F6F8FA] border border-[#E4E7EC]">
                    {src}
                  </span>
                ))}
              </div>
            </details>
          )}
        </div>
      )}
    </section>
  )
}
