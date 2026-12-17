import { useState } from 'react'
import { RichTraceMarkdown } from '../RichTraceMarkdown'
import { LiveCloudProofReport, fmtMs, fmtUtc } from './types'

interface Props {
  data: LiveCloudProofReport | null
}

const SHORT_TAB_LABEL: Record<string, string> = {
  finance_conformal_live_calc: '1. 财务报价实时算账',
  multi_unit_sensitivity_live: '2. 多量纲价差与敏感性',
  public_anchor_papillon_live: '3. 公开锚点防反推隔离',
  rd_process_zero_egress_block: '4. 研发工艺卡 0 字节拦截',
  kimi_cross_vendor_live_calc: '5. Kimi 跨厂商保形对照',
}

export function LiveCloudProofPanel({ data }: Props) {
  const [activeIdx, setActiveIdx] = useState(0)

  if (!data || !Array.isArray(data.scenarios) || data.scenarios.length === 0) {
    return null
  }

  const sc = data.scenarios[Math.min(activeIdx, data.scenarios.length - 1)]
  const isBlock = sc.action === 'BLOCK'
  const distinctModels = Array.from(
    new Set(
      [
        ...(Array.isArray(data.live_upstream_models) ? data.live_upstream_models : []),
        ...data.scenarios.map((item) => item.upstream_model).filter((m): m is string => Boolean(m)),
      ].filter(Boolean),
    ),
  )
  const modelBadgeText =
    distinctModels.length > 0 ? distinctModels.join(' + ') : data.live_upstream_model

  return (
    <section
      id="live-cloud-proof"
      data-testid="live-cloud-proof-panel"
      className="border border-[#E2E7EE] rounded-[8px] bg-white overflow-hidden elevation-card"
    >
      <div className="px-5 py-4 border-b border-[#E2E7EE] bg-white flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-[16px] font-semibold text-[#0B1220] tracking-[-0.015em]">
              真实云端大模型脱敏计算与流式还原实录（Live Proof）
            </h2>
            <span className="font-mono text-[11.5px] font-medium text-[#0D9488]">
              真实云端 · {modelBadgeText}
            </span>
            {data.all_scenarios_zero_leak && (
              <span className="text-[11.5px] font-medium text-[#425066]">
                · 全场景真实机密出网 0 字节
              </span>
            )}
          </div>
          <p className="mt-1 text-[12.5px] text-[#425066] leading-relaxed">
            以下 {data.scenarios.length} 组实录直接通过 PrismGuard 实时连接真实云端大模型抓包生成（非 Mock），可逐字核验「内网真输入 → 公网假数算账 → 员工端无损还原」完整链路。
          </p>
        </div>
        <div className="text-[11.5px] font-mono text-[#64748B] tabular-nums">
          Captured {fmtUtc(data.captured_at_utc)}
        </div>
      </div>

      {/* Scenario selector tabs */}
      <div className="px-5 py-2.5 border-b border-[#EEF2F7] flex flex-wrap gap-1.5 bg-[#FAFBFD]">
        {data.scenarios.map((item, idx) => {
          const active = idx === activeIdx
          return (
            <button
              key={item.scenario_id}
              type="button"
              onClick={() => setActiveIdx(idx)}
              className={`px-3 py-1.5 text-[12px] rounded-[5px] border transition-colors ${
                active
                  ? 'bg-[#0B1220] text-white border-[#0B1220] font-medium'
                  : 'bg-white text-[#425066] border-[#DCE3EC] hover:border-[#94A3B8] hover:text-[#0B1220]'
              }`}
            >
              {SHORT_TAB_LABEL[item.scenario_id] ?? item.title}
            </button>
          )
        })}
      </div>

      {/* Clean Telemetry Summary Ledger */}
      <div className="px-5 py-2.5 bg-white border-b border-[#E2E7EE] flex flex-wrap items-center justify-between gap-3 text-[12.5px]">
        <div className="text-[#425066]">
          <span className="font-semibold text-[#0B1220]">{sc.title}</span>
          <span className="mx-2 text-[#CBD5E1]">|</span>
          <span>{sc.business_value}</span>
        </div>
        <div className="flex flex-wrap items-center gap-3 font-mono text-[11.5px] tabular-nums">
          <span
            className={`font-semibold ${
              isBlock ? 'text-[#DC2626]' : 'text-[#1D4ED8]'
            }`}
          >
            {sc.action}
          </span>
          <span className="text-[#425066]">本地检测 {fmtMs(sc.detect_ms)}</span>
          {sc.scale_factor != null ? (
            <span className="text-[#0D9488] font-medium">保形因子 k={sc.scale_factor}</span>
          ) : !isBlock ? (
            <span className="text-[#0D9488] font-medium">PAPILLON 零精确数出境</span>
          ) : (
            <span className="text-[#DC2626] font-medium">外发 0 Bytes</span>
          )}
          <span className="text-[#0D9488] font-semibold">
            机密泄漏 {sc.raw_secrets_leaked_upstream} 处
          </span>
        </div>
      </div>

      {/* 3-Column Dual-Domain Wiretap Proof (Daylight Intranet | Obsidian Cloud Wiretap | Daylight Restored) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-[#E2E7EE]">
        {/* Col 1: Raw User Input + Mapping (Daylight Intranet) */}
        <div className="p-4 flex flex-col gap-3 bg-white">
          <div className="text-[12.5px] font-semibold text-[#0B1220] flex items-center justify-between">
            <span>① 企业员工真实输入（内网）</span>
            <span className="text-[11.5px] font-normal text-[#64748B]">原始敏感数据</span>
          </div>
          <div className="p-3 rounded-[6px] bg-[#F6F8FB] border border-[#E2E7EE] text-[12.5px] leading-relaxed text-[#0B1220] whitespace-pre-wrap">
            {sc.user_raw_prompt}
          </div>
          {sc.mappings.length > 0 && (
            <div>
              <div className="text-[11.5px] font-medium text-[#526075] mb-1.5">
                本地会话加密映射（仅存内网密库，0 字节出网）
              </div>
              <div className="border border-[#E2E7EE] rounded-[6px] overflow-hidden">
                <table className="w-full text-[11.5px] font-mono">
                  <thead className="bg-[#F6F8FB] text-[#526075] border-b border-[#E2E7EE]">
                    <tr>
                      <th className="text-left px-2.5 py-1.5 font-medium">真实原值</th>
                      <th className="text-left px-2.5 py-1.5 font-medium">出网假值/槽位</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EEF2F7]">
                    {sc.mappings.map((m, i) => (
                      <tr key={i}>
                        <td className="px-2.5 py-1.5 text-[#DC2626]">{m.original}</td>
                        <td className="px-2.5 py-1.5 text-[#0D9488]">{m.cloaked}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        {/* Col 2: Cloud Wiretap (Harmonious Cool-Slate Recessed Wiretap Surface) */}
        <div className="p-4 flex flex-col gap-3 bg-[#F1F5F9]/85 border-t-[2px] lg:border-t-0 border-[#CBD5E1] text-[#0F172A]">
          <div className="text-[12.5px] font-semibold text-[#0F172A] flex items-center justify-between gap-2">
            <span className="truncate">② 云端抓包（{sc.upstream_model ?? '未调用云端'} 实际所见）</span>
            <span className="font-mono text-[11.5px] font-medium text-[#1D4ED8] bg-white border border-[#DBEAFE] px-1.5 py-0.5 rounded-[4px] shrink-0">
              {isBlock ? '0 Bytes' : `${sc.egress_bytes} Bytes`}
            </span>
          </div>
          <div className="p-3 rounded-[6px] bg-white border border-[#DCE3EC] text-[12px] leading-relaxed text-[#334155] whitespace-pre-wrap max-h-[168px] overflow-y-auto">
            {sc.cloud_wiretap_prompt}
          </div>
          <div className="text-[11.5px] font-medium text-[#475569]">
            云端大模型基于脱敏数据算出的原始回复（未还原）
          </div>
          <div
            data-testid="live-proof-cloud-response"
            className="p-3 rounded-[6px] bg-white border border-[#DCE3EC] text-[12px] leading-relaxed text-[#334155] max-h-[250px] overflow-y-auto"
          >
            {isBlock ? (
              <span className="font-mono text-[12px] text-[#DC2626]">
                {sc.cloud_raw_response}
              </span>
            ) : (
              <RichTraceMarkdown text={sc.cloud_raw_response} variant="cloud" theme="light" />
            )}
          </div>
        </div>

        {/* Col 3: Restored Client Answer (Daylight Intranet) */}
        <div className="p-4 flex flex-col gap-3 bg-white">
          <div className="text-[12.5px] font-semibold text-[#0B1220] flex items-center justify-between">
            <span>③ 网关 SSE 实时还原（员工最终所见）</span>
            {sc.restoration_integrity?.verified ? (
              <span className="font-mono text-[11.5px] font-medium text-[#0D9488]">
                校验通过 · {sc.restoration_integrity.checked_anchors ?? 0} 锚点
              </span>
            ) : isBlock ? (
              <span className="font-mono text-[11.5px] font-medium text-[#DC2626]">入口硬熔断</span>
            ) : null}
          </div>
          {isBlock ? (
            <div className="p-3.5 rounded-[6px] bg-[#FEF2F2] border border-[#FECACA] text-[12.5px] text-[#991B1B] leading-relaxed">
              <div className="font-semibold mb-1">高危核心工艺配方已在入口阻断（HTTP 403）</div>
              <div>
                网关在 {fmtMs(sc.detect_ms)} 内识别多维中试工艺参数（温度 / 流量 / 膜厚 / 方阻），直接本地拦截，真实云端大模型全程未收到任何字节。
              </div>
            </div>
          ) : (
            <div
              data-testid="live-proof-restored-response"
              className="p-3.5 rounded-[6px] bg-[#F6F8FB] border border-[#E2E7EE] border-l-[2.5px] border-l-[#0D9488] text-[12.5px] leading-relaxed text-[#0B1220] max-h-[420px] overflow-y-auto"
            >
              <RichTraceMarkdown text={sc.client_restored_response} variant="restored" theme="light" />
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
