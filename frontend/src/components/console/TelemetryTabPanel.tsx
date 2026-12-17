import React from 'react'
import { InspectResult } from '../../types'

export const TelemetryTabPanel = React.memo(function TelemetryTabPanel({
  inspect,
}: {
  inspect: InspectResult | null
}) {
  if (!inspect) {
    return (
      <div className="bg-white border border-[#E2E8F0] rounded-[8px] p-5 text-left elevation-card">
        <p className="text-[14px] font-semibold text-[#0F172A]">等待检测遥测数据</p>
        <p className="text-[12.5px] text-[#475569] leading-[1.65] mt-1.5">
          在左侧发起请求后，此处将实时拆解 L0/L1/L2/Cloak 入口延迟、ONNX 语义原型余弦边距、Split Conformal 预测集与命中特征表。
        </p>
      </div>
    )
  }

  const totalMs = inspect.latency.total_detect_ms
  const rawGwPer1k =
    inspect.cost_comparison?.gateway_cost_per_1k_usd ??
    Number(((Math.max(0, totalMs) * 0.08) / 3600).toFixed(6))
  const llmPer1k = inspect.cost_comparison?.llm_guard_cost_per_1k_usd ?? 0.0652
  const savingsPct =
    inspect.cost_comparison?.savings_pct ??
    Number(Math.max(0, (1 - rawGwPer1k / llmPer1k) * 100).toFixed(2))
  const gwCostLabel =
    rawGwPer1k <= 0
      ? '$0.0000'
      : rawGwPer1k < 0.0001
        ? `$${rawGwPer1k.toFixed(5)}`
        : `$${rawGwPer1k.toFixed(4)}`
  const savingsLabel = rawGwPer1k > 0 && savingsPct >= 99.95 ? '99.9%' : `${savingsPct.toFixed(1)}%`
  const ossMs = inspect.latency.oss_ner_ms ?? 0
  const arbMs = inspect.latency.arbiter_ms ?? 0
  const l1Pct = Math.min(100, (inspect.latency.l1_ms / 100) * 100)
  const ossPct = Math.min(100 - l1Pct, (ossMs / 100) * 100)
  const l2Pct = Math.min(100 - l1Pct - ossPct, (inspect.latency.l2_ms / 100) * 100)
  const arbPct = Math.min(100 - l1Pct - ossPct - l2Pct, (arbMs / 100) * 100)
  const cloakPct = Math.min(
    100 - l1Pct - ossPct - l2Pct - arbPct,
    (inspect.latency.cloak_ms / 100) * 100,
  )
  const l2 = inspect.l2_scores

  const scoreRows = [
    { label: '高危工艺原型 (Block)', val: l2.process_block_sim, barCls: 'bg-[#DC2626]' },
    { label: '商业机密原型 (Cloak)', val: l2.sensitive_cloak_sim, barCls: 'bg-[#1D4ED8]' },
    { label: '公开知识白名单 (Pass)', val: l2.public_whitelist_sim, barCls: 'bg-[#0D9488]' },
  ]

  const stageCards = [
    { label: 'L0/L1', color: 'bg-[#0F172A]', val: inspect.latency.l1_ms },
    { label: 'OSS NER', color: 'bg-[#0D9488]', val: ossMs },
    { label: 'L2 ONNX', color: 'bg-[#1D4ED8]', val: inspect.latency.l2_ms },
    { label: '骨架仲裁', color: 'bg-[#D97706]', val: arbMs },
    { label: 'Cloak', color: 'bg-[#60A5FA]', val: inspect.latency.cloak_ms },
  ]

  return (
    <div className="space-y-4">
      {/* 1. Latency Budget against 100ms Hard Line */}
      <div className="bg-white border border-[#E2E8F0] rounded-[8px] p-4 space-y-3 elevation-card">
        <div className="flex items-baseline justify-between gap-2">
          <h2 className="text-[13px] font-semibold text-[#0F172A]">检测延迟预算（红线 100 ms）</h2>
          <span
            className={`font-mono text-[13px] font-semibold tabular-nums ${
              totalMs < 100 ? 'text-[#0D9488]' : 'text-[#DC2626]'
            }`}
          >
            {totalMs.toFixed(2)} ms / 100 ms
          </span>
        </div>

        <div className="h-2 w-full bg-[#E2E8F0] rounded-full overflow-hidden flex">
          <div
            style={{ width: `${Math.max(l1Pct, 1.5)}%` }}
            className="h-full bg-[#0F172A]"
            title={`L0/L1: ${inspect.latency.l1_ms.toFixed(2)} ms`}
          />
          {ossPct > 0 && (
            <div
              style={{ width: `${Math.max(ossPct, 0.8)}%` }}
              className="h-full bg-[#0D9488]"
              title={`OSS NER: ${ossMs.toFixed(2)} ms`}
            />
          )}
          {l2Pct > 0 && (
            <div
              style={{ width: `${l2Pct}%` }}
              className="h-full bg-[#1D4ED8]"
              title={`L2 ONNX: ${inspect.latency.l2_ms.toFixed(2)} ms`}
            />
          )}
          {arbPct > 0 && (
            <div
              style={{ width: `${Math.max(arbPct, 0.8)}%` }}
              className="h-full bg-[#D97706]"
              title={`骨架仲裁: ${arbMs.toFixed(2)} ms`}
            />
          )}
          {cloakPct > 0 && (
            <div
              style={{ width: `${cloakPct}%` }}
              className="h-full bg-[#60A5FA]"
              title={`Cloak: ${inspect.latency.cloak_ms.toFixed(2)} ms`}
            />
          )}
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-2 tabular-nums">
          {stageCards.map((st) => (
            <div
              key={st.label}
              className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-[6px] px-2.5 py-2"
            >
              <div className="text-[11.5px] text-[#475569] flex items-center gap-1.5">
                <span className={`w-1.5 h-1.5 rounded-[2px] ${st.color} shrink-0`} />
                <span>{st.label}</span>
              </div>
              <div className="font-mono text-[12px] text-[#0F172A] font-semibold mt-1">
                {st.val.toFixed(2)} ms
              </div>
            </div>
          ))}
        </div>

        <div
          data-testid="telemetry-cost-comparison"
          className="bg-[#F0FDFA] border border-[#99F6E4] rounded-[6px] px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#115E59]"
        >
          <span className="font-medium">单次请求算力成本折算</span>
          <span className="font-mono font-semibold tabular-nums text-[#0D9488]">
            网关成本 {gwCostLabel}/千次 vs 纯LLM ${llmPer1k.toFixed(4)} · 降本 {savingsLabel}
          </span>
        </div>
      </div>

      {/* 2. L2 ONNX Semantic Scores & Public Whitelist Margin */}
      <div className="bg-white border border-[#E2E8F0] rounded-[8px] p-4 space-y-3.5 elevation-card">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-[13px] font-semibold text-[#0F172A]">L2 ONNX 语义相似度与白名单边距</h2>
          <span className="font-mono text-[11.5px] text-[#64748B] tabular-nums">
            {inspect.l1_short_circuit
              ? 'L1 短路免算'
              : l2.windows_total != null
                ? `${l2.coverage_mode || 'full_windows'} (${l2.windows_scanned ?? 0}/${l2.windows_total})`
                : 'ONNX 已评估'}
          </span>
        </div>

        <div className="space-y-2.5">
          {scoreRows.map((row) => (
            <div key={row.label}>
              <div className="flex items-center justify-between text-[12px] mb-1">
                <span className="text-[#334155]">{row.label}</span>
                <span className="font-mono text-[#0F172A] font-semibold tabular-nums">
                  {row.val.toFixed(3)}
                </span>
              </div>
              <div className="h-1.5 w-full bg-[#E2E8F0] rounded-full overflow-hidden">
                <div
                  style={{ width: `${Math.min(100, Math.max(0, row.val * 100))}%` }}
                  className={`h-full ${row.barCls}`}
                />
              </div>
            </div>
          ))}
        </div>

        <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[12px] tabular-nums">
          <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-[6px] px-3 py-2 flex items-center justify-between">
            <span className="font-sans text-[#475569]">margin_block</span>
            <span className="text-[#0F172A] font-semibold">{l2.margin_block.toFixed(3)}</span>
          </div>
          <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-[6px] px-3 py-2 flex items-center justify-between">
            <span className="font-sans text-[#475569]">margin_cloak</span>
            <span className="text-[#0F172A] font-semibold">{l2.margin_cloak.toFixed(3)}</span>
          </div>
          {typeof l2.whitened_margin_block === 'number' && (
            <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-[6px] px-3 py-2 flex items-center justify-between">
              <span className="font-sans text-[#475569]">白化 margin_block</span>
              <span className="text-[#1D4ED8] font-semibold">
                {l2.whitened_margin_block.toFixed(3)}
              </span>
            </div>
          )}
          {typeof l2.whitened_margin_cloak === 'number' && (
            <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-[6px] px-3 py-2 flex items-center justify-between">
              <span className="font-sans text-[#475569]">白化 margin_cloak</span>
              <span className="text-[#1D4ED8] font-semibold">
                {l2.whitened_margin_cloak.toFixed(3)}
              </span>
            </div>
          )}
        </div>

        {Array.isArray(l2.conformal_prediction_set) && l2.conformal_prediction_set.length > 0 && (
          <div
            data-testid="telemetry-conformal-set"
            className="bg-[#EFF6FF] border border-[#BFDBFE] rounded-[6px] px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[12px]"
          >
            <div className="flex items-center gap-2">
              <span className="font-semibold text-[#0F172A]">Split Conformal 预测集 C(x)</span>
              <span className="font-mono font-semibold text-[#1D4ED8]">
                [{l2.conformal_prediction_set.join(', ')}]
              </span>
            </div>
            <div className="flex items-center gap-2 font-mono text-[#475569] tabular-nums">
              {typeof l2.conformal_alpha === 'number' && (
                <span>α={l2.conformal_alpha.toFixed(3)}</span>
              )}
              {l2.conformal_abstained && (
                <span className="px-1.5 py-0.5 rounded-[4px] bg-[#FFFBEB] border border-[#FDE68A] text-[#92400E] font-sans font-medium">
                  歧义弃权 → 骨架仲裁
                </span>
              )}
            </div>
          </div>
        )}

        {(l2.top_matched_prototype || l2.top_public_match) && (
          <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-[6px] p-3 space-y-1.5 text-[12px]">
            {l2.top_matched_prototype && (
              <div>
                <span className="text-[#64748B]">最近敏感受控原型：</span>
                <span className="text-[#0F172A]">{l2.top_matched_prototype}</span>
              </div>
            )}
            {l2.top_public_match && (
              <div>
                <span className="text-[#64748B]">最近公开知识白名单：</span>
                <span className="text-[#334155]">{l2.top_public_match}</span>
              </div>
            )}
          </div>
        )}

        <p className="text-[12.5px] text-[#475569] leading-[1.6]">{inspect.reason}</p>
      </div>

      {/* 3. Hit Feature Table */}
      <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
        <div className="px-4 py-2.5 bg-[#FAFBFD] border-b border-[#EEF2F6] flex items-center justify-between gap-2">
          <h2 className="text-[13px] font-semibold text-[#0F172A]">命中特征明细</h2>
          <span className="font-mono text-[11.5px] text-[#64748B] tabular-nums">
            {inspect.hits.length} 项
          </span>
        </div>

        {inspect.hits.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[#64748B]">
                  <th className="py-2 px-3 font-medium">文本</th>
                  <th className="py-2 px-2.5 font-medium">分类</th>
                  <th className="py-2 px-2.5 font-medium">引擎来源</th>
                  <th className="py-2 px-2.5 font-medium">规则说明</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EEF2F6]">
                {inspect.hits.map((h, i) => (
                  <tr key={`${h.text}-${h.start}-${i}`} className="hover:bg-[#F8FAFC]">
                    <td className="py-2 px-3 font-mono text-[#0F172A] font-medium whitespace-nowrap">
                      {h.text}
                    </td>
                    <td className="py-2 px-2.5 font-mono text-[#64748B] whitespace-nowrap">
                      {h.category}
                    </td>
                    <td className="py-2 px-2.5 font-mono text-[#1D4ED8] whitespace-nowrap">
                      {h.source}
                    </td>
                    <td className="py-2 px-2.5 text-[#334155]">{h.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="px-4 py-5 text-[12.5px] text-[#64748B] text-center">
            未命中任何敏感规则或高危特征
          </div>
        )}
      </div>
    </div>
  )
})
