import React from 'react'
import { CloakedRequestPayload } from '../../types'
import {
  FACTOR_TOOLTIP,
  getMappingKey,
  IS_NUMERIC_UNIT_RE,
  SAME_MAG_TOOLTIP,
  SYMBOLIC_TOOLTIP,
} from './presets'

export const MappingTable = React.memo(function MappingTable({
  cloaked,
  activeMappingKey,
  activeIndex,
  onHoverMapping,
  onToggleMapping,
  onSelectMappingKey,
}: {
  cloaked: CloakedRequestPayload
  activeMappingKey: string | null
  activeIndex: number | null
  onHoverMapping: (key: string | null) => void
  onToggleMapping: (key: string) => void
  onSelectMappingKey: (key: string | null) => void
}) {
  if (cloaked.mappings.length === 0) return null

  return (
    <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
      <div className="px-4 py-2.5 bg-[#FAFBFD] border-b border-[#EEF2F6] flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <h2 className="text-[13px] font-semibold text-[#0F172A]">会话保形映射表</h2>
          <span
            className={`text-[11.5px] ${
              activeIndex != null ? 'text-[#1D4ED8] font-medium' : 'text-[#64748B]'
            }`}
          >
            {activeIndex != null
              ? `已双向联动 #${activeIndex}（Esc 清除）`
              : '点击或悬停行联动左右高亮'}
          </span>
        </div>
        {cloaked.effective_profile === 'tier_symbolic' ? (
          <span
            title={SYMBOLIC_TOOLTIP}
            className="text-[11.5px] font-medium text-[#0D9488] bg-[#F0FDFA] border border-[#99F6E4] px-2 py-0.5 rounded-[4px] shrink-0"
          >
            PAPILLON 符号委派 · 0精确金额
          </span>
        ) : (
          cloaked.scale_factor != null && (
            <span
              data-testid="mapping-scale-factor"
              title={
                cloaked.effective_profile === 'same_magnitude'
                  ? SAME_MAG_TOOLTIP
                  : FACTOR_TOOLTIP
              }
              className="group/fbadge relative cursor-help text-[11.5px] font-medium text-[#1D4ED8] bg-[#EFF6FF] border border-[#BFDBFE] px-2 py-0.5 rounded-[4px] font-mono tabular-nums shrink-0"
            >
              {cloaked.effective_profile === 'same_magnitude' ? '同量级微扰' : '保形因子'}{' '}
              {cloaked.scale_factor.toFixed(4)}
              <span
                role="tooltip"
                className="pointer-events-none invisible opacity-0 group-hover/fbadge:visible group-hover/fbadge:opacity-100 transition-opacity duration-150 absolute right-0 bottom-full mb-2 z-40 w-[256px] px-3 py-2 rounded-[6px] bg-white border border-[#CBD5E1] elevation-popover text-left font-sans font-normal text-[12px] text-[#334155] leading-[1.55]"
              >
                {cloaked.effective_profile === 'same_magnitude'
                  ? SAME_MAG_TOOLTIP
                  : FACTOR_TOOLTIP}
              </span>
            </span>
          )
        )}
      </div>

      <div className="p-3 space-y-2.5">
        {cloaked.privacy_budget_escalated && (
          <div
            data-testid="rootguard-escalation-banner"
            className="px-3 py-2 rounded-[6px] bg-[#F0FDFA] border border-[#99F6E4] text-[12px] text-[#115E59] leading-snug"
          >
            <strong className="font-semibold text-[#0F766E]">RootGuard 跨会话隐私预算自动升档：</strong>
            相同财务锚点
            <span className="font-mono font-semibold text-[#0F172A] mx-1">
              累计暴露 {cloaked.privacy_budget_max_exposures ?? cloaked.privacy_budget_limit ?? 3} 次 ≥ 预算阈值{' '}
              {cloaked.privacy_budget_limit ?? 3} 次
            </span>
            ，已自动切换至 <strong className="text-[#0F172A]">PAPILLON 符号委派（0 精确金额出境）</strong>。
          </div>
        )}

        {cloaked.public_anchor_escalated && (
          <div
            data-testid="public-anchor-escalation-banner"
            className="px-3 py-2 rounded-[6px] bg-[#F0FDFA] border border-[#99F6E4] text-[12px] text-[#115E59] leading-snug"
          >
            <strong className="font-semibold text-[#0F766E]">已知明文公开锚点防护 · 自动升档 PAPILLON</strong>
            ：检测到公开年报/历史披露锚点与未公开内部财务数值混排，已自动切换至{' '}
            <strong className="text-[#0F172A]">PAPILLON 符号委派（0 精确金额出境）</strong>以阻断已知明文反推比例因子风险。
          </div>
        )}

        {(cloaked.fpe_token_count ?? 0) > 0 && (
          <div className="px-3 py-1.5 rounded-[6px] bg-[#EFF6FF] border border-[#BFDBFE] text-[12px] text-[#1E3A8A] flex items-center justify-between gap-2">
            <span>格式保持加密（FPE）已保护结构化标识符，保持原始格式可无损双射还原</span>
            <span className="font-mono font-semibold text-[#1D4ED8] shrink-0">
              FPE ×{cloaked.fpe_token_count}
            </span>
          </div>
        )}

        {cloaked.magnitude_tier &&
          (cloaked.effective_profile === 'same_magnitude' ||
            cloaked.effective_profile === 'tier_symbolic') && (
            <div className="px-3 py-1.5 rounded-[6px] bg-[#F8FAFC] border border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2 text-[12px]">
              <span className="text-[#475569]">
                量级台阶守护：
                <strong className="font-medium text-[#0F172A]">{cloaked.magnitude_tier}</strong>
              </span>
              {cloaked.reporting_intent && (
                <span className="text-[11.5px] font-medium text-[#1D4ED8] bg-[#EFF6FF] border border-[#BFDBFE] px-1.5 py-0.5 rounded-[4px]">
                  已识别高管汇报意图
                </span>
              )}
            </div>
          )}

        <div
          className="bg-white border border-[#E2E8F0] rounded-[6px] overflow-hidden"
          onKeyDown={(e) => {
            const list = cloaked.mappings
            if (list.length === 0) return
            if (e.key === 'Escape') {
              e.preventDefault()
              onHoverMapping(null)
              onSelectMappingKey(null)
              return
            }
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
              e.preventDefault()
              const curIdx = list.findIndex((item) => getMappingKey(item) === activeMappingKey)
              const nextIdx =
                e.key === 'ArrowDown'
                  ? curIdx < 0
                    ? 0
                    : (curIdx + 1) % list.length
                  : curIdx <= 0
                    ? list.length - 1
                    : curIdx - 1
              onHoverMapping(null)
              onSelectMappingKey(getMappingKey(list[nextIdx]))
            }
          }}
        >
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[11.5px] text-[#64748B]">
                <th className="py-2 px-3 font-medium w-1/2">内网真值（仅本地密库）</th>
                <th className="py-2 px-3 font-medium w-1/2">公网替身（实际出境）</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EEF2F6] text-[12.5px] tabular-nums">
              {cloaked.mappings.map((m, idx) => {
                const key = getMappingKey(m)
                const isActive = activeMappingKey === key
                const rowNum = idx + 1
                const origIsNum = IS_NUMERIC_UNIT_RE.test(m.original)
                const cloakIsNum = IS_NUMERIC_UNIT_RE.test(m.cloaked)
                return (
                  <tr
                    key={`${key}-${idx}`}
                    tabIndex={0}
                    aria-selected={isActive}
                    onMouseEnter={() => onHoverMapping(key)}
                    onMouseLeave={() => onHoverMapping(null)}
                    onClick={() => onToggleMapping(key)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        onToggleMapping(key)
                      }
                    }}
                    className={`cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#1D4ED8] ${
                      isActive
                        ? 'bg-[#EFF6FF] shadow-[inset_2px_0_0_#1D4ED8]'
                        : 'hover:bg-[#F8FAFC]'
                    }`}
                  >
                    <td
                      className={`py-2 px-3 break-all ${
                        isActive ? 'text-[#0F172A] font-semibold' : 'text-[#334155]'
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        <span
                          className={`inline-flex items-center justify-center w-5 h-5 rounded-[4px] text-[11px] font-mono font-semibold shrink-0 tabular-nums transition-colors ${
                            isActive
                              ? 'bg-[#1D4ED8] text-white'
                              : 'bg-[#F1F5F9] text-[#475569] border border-[#E2E8F0]'
                          }`}
                        >
                          {rowNum}
                        </span>
                        <span className={origIsNum ? 'font-mono' : 'font-sans'}>{m.original}</span>
                      </div>
                    </td>
                    <td
                      className={`py-2 px-3 break-all ${
                        m.kind === 'symbolic' || m.kind === 'fpe'
                          ? 'text-[#0D9488] font-medium'
                          : isActive
                            ? 'text-[#1D4ED8] font-semibold'
                            : 'text-[#1D4ED8] font-medium'
                      }`}
                    >
                      <span
                        className={
                          cloakIsNum || m.kind === 'symbolic' || m.kind === 'fpe'
                            ? 'font-mono'
                            : 'font-sans'
                        }
                      >
                        {m.cloaked}
                      </span>
                      {m.kind === 'fpe' && (
                        <span className="ml-1.5 px-1.5 py-0.5 rounded-[4px] bg-[#F0FDFA] border border-[#99F6E4] text-[11px] font-mono font-medium text-[#0D9488]">
                          FPE
                        </span>
                      )}
                      {m.kind === 'symbolic' && m.tier_label && (
                        <span className="ml-1.5 text-[11.5px] font-sans font-normal text-[#64748B]">
                          {m.tier_label}
                        </span>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
})
