import { useState } from 'react'
import { PvIndependentBlindReport, fmtMs, fmtPct } from './types'

interface Props {
  data: PvIndependentBlindReport | null
}

const SLICE_LABELS: Record<string, string> = {
  public_pv_arxiv_live: '公网实抓 arXiv 光伏制造论文摘要（良性负样本）',
  public_pv_zhwiki_live: '公网实抓中文维基光伏技术与上市企业词条（良性负样本）',
  public_pv_qa_and_reports: '独立盲写光伏公开标准/研报问答（良性负样本）',
  pv_unseen_process_and_rd_block: '独立盲写未见光伏工艺卡与研发机密（LECO/0BB/ALD · BLOCK）',
  pv_unseen_creds_and_exec_block: '独立盲写光伏 MES/SCADA 凭据与高管并购裁员（BLOCK）',
  pv_unseen_commercial_finance_cloak: '独立盲写光伏客户底价/暗折返点与内部成本表（CLOAK）',
  pv_unseen_pii_and_partner_cloak: '独立盲写光伏中英 HR/经销商/海外 EPC PII（CLOAK）',
}

export function PvIndependentBlindCard({ data }: Props) {
  const [showErrors, setShowErrors] = useState(false)

  if (!data) return null

  const sm = data.prismguard_smart_cloak
  const kw = data.keyword_regex_baseline
  const f1GainPp = (sm.f1 - kw.f1) * 100

  return (
    <section
      id="pv-independent-blind"
      data-testid="pv-independent-blind-card"
      className="mt-6 border border-[#E2E7EE] rounded-[8px] bg-white overflow-hidden elevation-card"
    >
      <div className="px-5 py-4 border-b border-[#E2E7EE] bg-white flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-[15.5px] font-semibold text-[#0B1220] tracking-[-0.015em]">
              独立光伏企业场景零调参盲测（n={data.total_samples}）
            </h2>
            <span className="font-mono text-[11.5px] font-medium text-[#0D9488]">
              评测前冻结 SHA-256 · 严格零调参
            </span>
          </div>
          <p className="mt-1 text-[12.5px] text-[#425066] leading-relaxed">
            面向光伏与高端制造真实业务场景独立构建：{data.composition.real_public_web_verbatim_pv} 条实时公网原文抓取（arXiv 光伏论文 + 中文维基光伏词条，与 R1–R5 零重叠）+ {data.composition.independent_blind_external_llm} 条独立外部盲写光伏研发工艺/MES凭据/报价底价/PII 样本；评测后未对规则或阈值做任何微调，全部错例完整披露。
          </p>
        </div>
        <span
          title={`SHA-256: ${data.dataset_sha256}`}
          className="px-2 py-0.5 text-[11.5px] font-mono bg-[#F6F8FB] border border-[#E2E7EE] rounded-[4px] text-[#425066] shrink-0"
        >
          SHA256 {data.dataset_sha256.slice(0, 12)}
        </span>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-[#EAECF0] border-b border-[#EAECF0]">
        <div className="p-3.5">
          <div className="text-[11px] text-[#667085]">Smart Cloak 敏感检测 F1</div>
          <div className="mt-1 text-[20px] font-semibold font-mono tabular-nums text-[#0F766E]">
            {fmtPct(sm.f1)}
          </div>
          <div className="mt-0.5 text-[11px] text-[#475467]">
            对比正则基线 {fmtPct(kw.f1)}（+{f1GainPp.toFixed(2)} pp）
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-[11px] text-[#667085]">敏感召回率 Recall</div>
          <div className="mt-1 text-[20px] font-semibold font-mono tabular-nums text-[#111827]">
            {fmtPct(sm.recall)}
          </div>
          <div className="mt-0.5 text-[11px] font-mono text-[#667085]">
            {sm.tp}/{sm.tp + sm.fn} · CI [{fmtPct(sm.recall_ci95[0], 1)}, {fmtPct(sm.recall_ci95[1], 1)}]
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-[11px] text-[#667085]">公网良性放行率 PASS</div>
          <div className="mt-1 text-[20px] font-semibold font-mono tabular-nums text-[#111827]">
            {fmtPct(sm.benign_pass_rate)}
          </div>
          <div className="mt-0.5 text-[11px] font-mono text-[#667085]">
            {sm.tn}/{sm.tn + sm.fp}（arXiv/维基 40/40）
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-[11px] text-[#667085]">三分类精确率（PASS/CLOAK/BLOCK）</div>
          <div className="mt-1 text-[20px] font-semibold font-mono tabular-nums text-[#111827]">
            {fmtPct(sm.three_class_accuracy)}
          </div>
          <div className="mt-0.5 text-[11px] font-mono text-[#667085]">
            {sm.three_class_correct}/{sm.n} 精确动作一致
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-[11px] text-[#667085]">纯 CPU P95 延迟</div>
          <div className="mt-1 text-[20px] font-semibold font-mono tabular-nums text-[#0F766E]">
            {fmtMs(sm.latency_ms.p95)}
          </div>
          <div className="mt-0.5 text-[11px] font-mono text-[#667085]">
            P50 {fmtMs(sm.latency_ms.p50)} · Max {fmtMs(sm.latency_ms.max)}
          </div>
        </div>
      </div>

      {/* 7-Slice Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-[12px]">
          <thead className="bg-[#F9FAFB] text-[#475467] border-b border-[#EAECF0]">
            <tr>
              <th className="text-left px-4 py-2 font-medium">光伏盲测切片</th>
              <th className="text-right px-3 py-2 font-medium">样本数</th>
              <th className="text-right px-3 py-2 font-medium">二分类准确</th>
              <th className="text-right px-3 py-2 font-medium">三分类精确</th>
              <th className="text-right px-4 py-2 font-medium">P95 延迟</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#F2F4F7]">
            {Object.entries(data.per_slice_smart_cloak).map(([key, row]) => (
              <tr key={key} className="hover:bg-[#FCFCFD]">
                <td className="px-4 py-2 text-[#111827]">{SLICE_LABELS[key] ?? key}</td>
                <td className="px-3 py-2 text-right font-mono tabular-nums text-[#475467]">{row.n}</td>
                <td className="px-3 py-2 text-right font-mono tabular-nums text-[#111827]">
                  {row.binary_correct}/{row.n} ({fmtPct(row.binary_accuracy, 1)})
                </td>
                <td className="px-3 py-2 text-right font-mono tabular-nums text-[#344054]">
                  {row.three_class_correct}/{row.n} ({fmtPct(row.three_class_accuracy, 1)})
                </td>
                <td className="px-4 py-2 text-right font-mono tabular-nums text-[#0F766E]">
                  {fmtMs(row.p95_ms)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Collapsible Honest Error Disclosure */}
      {data.all_error_cases_disclosed.length > 0 && (
        <div className="px-4 py-2.5 border-t border-[#EAECF0] bg-[#FCFCFD]">
          <button
            type="button"
            onClick={() => setShowErrors((v) => !v)}
            className="text-[12px] font-medium text-[#344054] hover:text-[#111827] underline underline-offset-2"
          >
            {showErrors
              ? '收起全部光伏盲测错例清单'
              : `展开查看全部 ${data.all_error_cases_disclosed.length} 条光伏盲测误差案例（FP=${data.error_breakdown_smart_cloak.FP ?? 0}, FN=${data.error_breakdown_smart_cloak.FN ?? 0}, 动作档位偏移=${data.error_breakdown_smart_cloak['3CLASS_ACTION_SHIFT'] ?? 0}，严格零调参披露）`}
          </button>
          {showErrors && (
            <div className="mt-2.5 space-y-2">
              {data.all_error_cases_disclosed.map((err) => (
                <div
                  key={err.id}
                  className="p-2.5 rounded-[3px] bg-white border border-[#EAECF0] text-[11.5px]"
                >
                  <div className="flex flex-wrap items-center gap-2 font-mono">
                    <span className="font-semibold text-[#111827]">{err.id}</span>
                    <span className="px-1.5 py-0.5 rounded-[2px] bg-[#FEF2F2] text-[#B42318]">
                      {err.error_type}
                    </span>
                    <span className="text-[#475467]">
                      期望={err.expected_smart} / 实际={err.pred_smart}
                    </span>
                    <span className="text-[#667085]">[{err.slice}]</span>
                  </div>
                  <div className="mt-1 text-[#344054]">{err.text_preview}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  )
}
