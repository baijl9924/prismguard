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
      className="mt-6 border border-[#D0D5DD] rounded-[4px] bg-white overflow-hidden"
    >
      <div className="px-4 py-3 border-b border-[#E4E7EC] bg-[#F8FAFC] flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-[15px] font-semibold text-[#111827]">
              真实云端大模型脱敏计算与流式还原实录（Live Proof）
            </h2>
            <span className="px-2 py-0.5 text-[11px] font-mono bg-[#ECFDF5] text-[#065F46] border border-[#A7F3D0] rounded-[3px]">
              真实云端 · {modelBadgeText}
            </span>
            {data.all_scenarios_zero_leak && (
              <span className="px-2 py-0.5 text-[11px] font-mono bg-[#F0FDFA] text-[#0F766E] border border-[#99F6E4] rounded-[3px]">
                全场景真实机密出网 0 字节
              </span>
            )}
          </div>
          <p className="mt-1 text-[12px] text-[#475467]">
            以下 {data.scenarios.length} 组实录直接通过 PrismGuard 实时连接真实云端大模型抓包生成（非 Mock），离线评审无需配置 API Key 亦可逐字核验「真输入 → 云端假数算账 → 客户端无损还原」完整链路。
          </p>
        </div>
        <div className="text-[11px] font-mono text-[#667085] tabular-nums">
          Captured {fmtUtc(data.captured_at_utc)}
        </div>
      </div>

      {/* Scenario selector tabs */}
      <div className="px-4 pt-3 pb-2 border-b border-[#EAECF0] flex flex-wrap gap-2 bg-white">
        {data.scenarios.map((item, idx) => {
          const active = idx === activeIdx
          return (
            <button
              key={item.scenario_id}
              type="button"
              onClick={() => setActiveIdx(idx)}
              className={`px-3 py-1.5 text-[12px] rounded-[3px] border transition-colors ${
                active
                  ? 'bg-[#111827] text-white border-[#111827] font-medium'
                  : 'bg-white text-[#344054] border-[#D0D5DD] hover:bg-[#F9FAFB]'
              }`}
            >
              {SHORT_TAB_LABEL[item.scenario_id] ?? item.title}
            </button>
          )
        })}
      </div>

      {/* Scenario summary strip */}
      <div className="px-4 py-2.5 bg-[#FCFCFD] border-b border-[#EAECF0] flex flex-wrap items-center justify-between gap-3 text-[12px]">
        <div className="text-[#344054]">
          <span className="font-semibold text-[#111827]">{sc.title}</span>
          <span className="mx-2 text-[#D0D5DD]">|</span>
          <span>{sc.business_value}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums">
          <span
            className={`px-2 py-0.5 rounded-[3px] border font-semibold ${
              isBlock
                ? 'bg-[#FEF2F2] text-[#B42318] border-[#FECACA]'
                : 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]'
            }`}
          >
            {sc.action}
          </span>
          <span className="px-2 py-0.5 rounded-[3px] bg-[#F6F8FA] border border-[#E4E7EC] text-[#344054]">
            本地检测 {fmtMs(sc.detect_ms)}
          </span>
          {sc.scale_factor != null ? (
            <span className="px-2 py-0.5 rounded-[3px] bg-[#F0FDFA] border border-[#99F6E4] text-[#0F766E]">
              保形因子 k={sc.scale_factor}
            </span>
          ) : !isBlock ? (
            <span className="px-2 py-0.5 rounded-[3px] bg-[#EEF2FF] border border-[#C7D2FE] text-[#3730A3]">
              PAPILLON 零精确数出境
            </span>
          ) : (
            <span className="px-2 py-0.5 rounded-[3px] bg-[#FEF2F2] border border-[#FECACA] text-[#B42318]">
              外发 0 Bytes
            </span>
          )}
          <span className="px-2 py-0.5 rounded-[3px] bg-[#ECFDF5] border border-[#A7F3D0] text-[#065F46]">
            机密泄漏 {sc.raw_secrets_leaked_upstream} 处
          </span>
        </div>
      </div>

      {/* 3-Column Wiretap Proof */}
      <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-[#EAECF0]">
        {/* Col 1: Raw User Input + Mapping */}
        <div className="p-4 flex flex-col gap-3">
          <div className="text-[12px] font-semibold text-[#111827] flex items-center justify-between">
            <span>① 企业员工真实输入（内网）</span>
            <span className="font-mono text-[11px] font-normal text-[#667085]">原始敏感数据</span>
          </div>
          <div className="p-3 rounded-[3px] bg-[#F9FAFB] border border-[#E4E7EC] text-[12px] leading-relaxed text-[#1F2937] whitespace-pre-wrap">
            {sc.user_raw_prompt}
          </div>
          {sc.mappings.length > 0 && (
            <div>
              <div className="text-[11px] font-medium text-[#475467] mb-1.5">
                本地会话加密映射（仅存内网内存/WAL，0 字节出网）
              </div>
              <div className="border border-[#EAECF0] rounded-[3px] overflow-hidden">
                <table className="w-full text-[11px] font-mono">
                  <thead className="bg-[#F8FAFC] text-[#667085] border-b border-[#EAECF0]">
                    <tr>
                      <th className="text-left px-2 py-1 font-medium">真实原值</th>
                      <th className="text-left px-2 py-1 font-medium">出网假值/槽位</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F2F4F7]">
                    {sc.mappings.map((m, i) => (
                      <tr key={i}>
                        <td className="px-2 py-1 text-[#B42318]">{m.original}</td>
                        <td className="px-2 py-1 text-[#0F766E]">{m.cloaked}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        {/* Col 2: Cloud Wiretap (Actual Prompt & Raw Model Reply) */}
        <div className="p-4 flex flex-col gap-3 bg-[#FCFCFD]">
          <div className="text-[12px] font-semibold text-[#111827] flex items-center justify-between">
            <span>② 云端抓包（{sc.upstream_model ?? '未调用云端'} 实际所见）</span>
            <span className="font-mono text-[11px] font-normal text-[#0F766E]">
              {isBlock ? '0 Bytes' : `${sc.egress_bytes} Bytes`}
            </span>
          </div>
          <div className="p-3 rounded-[3px] bg-white border border-[#E4E7EC] text-[11.5px] leading-relaxed text-[#344054] whitespace-pre-wrap max-h-[160px] overflow-y-auto">
            {sc.cloud_wiretap_prompt}
          </div>
          <div className="text-[11px] font-medium text-[#475467]">
            云端大模型基于脱敏数据算出的原始回复（未还原）
          </div>
          <div
            data-testid="live-proof-cloud-response"
            className="p-3 rounded-[3px] bg-white border border-[#E4E7EC] text-[12px] leading-relaxed text-[#475467] max-h-[240px] overflow-y-auto"
          >
            {isBlock ? (
              <span className="font-mono text-[11.5px] text-[#667085]">
                {sc.cloud_raw_response}
              </span>
            ) : (
              <RichTraceMarkdown text={sc.cloud_raw_response} variant="cloud" />
            )}
          </div>
        </div>

        {/* Col 3: Restored Client Answer */}
        <div className="p-4 flex flex-col gap-3">
          <div className="text-[12px] font-semibold text-[#111827] flex items-center justify-between">
            <span>③ 网关 SSE 实时还原（员工最终所见）</span>
            {sc.restoration_integrity?.verified ? (
              <span className="font-mono text-[11px] text-[#065F46]">
                校验通过 · {sc.restoration_integrity.checked_anchors ?? 0} 锚点
              </span>
            ) : isBlock ? (
              <span className="font-mono text-[11px] text-[#B42318]">入口硬熔断</span>
            ) : null}
          </div>
          {isBlock ? (
            <div className="p-3.5 rounded-[3px] bg-[#FEF2F2] border border-[#FECACA] text-[12px] text-[#991B1B] leading-relaxed">
              <div className="font-semibold mb-1">高危核心工艺配方已在入口阻断（HTTP 403）</div>
              <div>
                网关在 {fmtMs(sc.detect_ms)} 内识别多维中试工艺参数（温度 / 流量 / 膜厚 / 方阻），直接本地拦截，真实云端大模型全程未收到任何字节。
              </div>
            </div>
          ) : (
            <div
              data-testid="live-proof-restored-response"
              className="p-3 rounded-[3px] bg-[#F0FDFA] border border-[#99F6E4] text-[12px] leading-relaxed text-[#111827] max-h-[410px] overflow-y-auto"
            >
              <RichTraceMarkdown text={sc.client_restored_response} variant="restored" />
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
