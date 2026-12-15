import { BenchmarkReport, fmtPct, fmtUsd, formatBaselineLabel } from './types'

interface Props {
  report: BenchmarkReport
  minZeroCueRecall: number | null
  maxDocLenK: number | null
  thirdPartyTotalSamples?: number
}

export function ErrorDisclosureAppendix({
  report,
  minZeroCueRecall,
  maxDocLenK,
  thirdPartyTotalSamples,
}: Props) {
  const b = report.baselines
  const strict = b.prismguard_strict
  const smart = b.prismguard_smart_cloak
  const regex = b.regex_pii
  const presidio = b.rule_pii_org_proxy ?? b.presidio_style
  const zhTuned = b.zh_context_proxy ?? b.presidio_zh_tuned
  const llm = b.pure_llm_guard
  const rt = report.frozen_redteam_holdout
  const blind = report.frozen_blind_generalization
  const totalSamples = report.dataset.total_samples
  const hardestErrors = report.hardest_errors_top5 ?? []

  return (
    <section aria-label="错例透明披露与成本核算公式" className="pt-5">
      <div className="border border-[#E4E7EC] bg-white rounded-[6px] overflow-hidden">
        {/* Part A: Error Disclosure */}
        <div className="px-5 py-3.5 border-b border-[#E4E7EC] flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-[14px] font-semibold text-[#111827]">实测错例透明披露</h2>
            <p className="text-[12px] text-[#667085] mt-0.5">
              公开 PrismGuard 最难错例（Top {hardestErrors.length}）与四方基线在主集（n=
              {totalSamples}）的错判总数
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
                <span title={presidio.name}>
                  {formatBaselineLabel(presidio, '规则代理')}{' '}
                  <strong className="text-[#C81E1E]">{presidio.error_count}</strong>
                </span>
              </>
            )}
            {zhTuned && (
              <>
                <span className="text-[#D0D5DD]">|</span>
                <span title={zhTuned.name}>
                  {formatBaselineLabel(zhTuned, '中文规则调优代理')}{' '}
                  <strong className="text-[#B45309]">{zhTuned.error_count}</strong>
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
                  <td
                    colSpan={4}
                    className="py-4 px-5 text-[12.5px] text-[#344054] leading-relaxed"
                  >
                    <span className="font-medium text-[#0F766E]">当前内部仿真回归集零错例：</span>
                    主集（n={totalSamples}）
                    {rt ? `、红队回归集（n=${rt.total_samples}）` : ''}
                    {blind ? `与跨场景回归集（n=${blind.total_samples}）` : ''}
                    上 PrismGuard Strict 与 Smart Cloak 错判均为{' '}
                    <span className="font-mono tabular-nums">{strict.error_count}</span> /{' '}
                    <span className="font-mono tabular-nums">{smart.error_count}</span>{' '}
                    条。该结论仅作为迭代开发回归基线，不代表全行业无偏零样本 100%；独立第三方
                    {thirdPartyTotalSamples && thirdPartyTotalSamples > 0
                      ? ` ${thirdPartyTotalSamples.toLocaleString()} 条`
                      : ''}
                    真实网页语料的真实短板（英文无结构 PII、Wikipedia/FinGPT FPR 与 Presidio 插件权衡）已于上方单列完整披露，
                    {minZeroCueRecall !== null && minZeroCueRecall < 1.0 && maxDocLenK !== null
                      ? `超长文 ${maxDocLenK}K 无线索改写召回衰减（最低 ${fmtPct(minZeroCueRecall, 0)}）与无基准线索同币种数学边界亦同步单列。`
                      : '多文档长文预筛边界、跨会话探测误差与同币种数学边界亦同步单列。'}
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
                  <span title={presidio.name}>{presidio.name}</span>
                  <span className="font-mono tabular-nums font-semibold text-[#344054] shrink-0">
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
          <details className="mt-3 pt-2.5 border-t border-[#E4E7EC] text-[12px] text-[#667085]">
            <summary className="cursor-pointer select-none font-medium text-[#475467] hover:text-[#111827]">
              展开数据集声明与算力口径说明
            </summary>
            <p className="mt-1.5 pl-3 border-l-2 border-[#D0D5DD] leading-relaxed text-[#475467]">
              {report.dataset.disclaimer}
            </p>
          </details>
        </div>
      </div>
    </section>
  )
}
