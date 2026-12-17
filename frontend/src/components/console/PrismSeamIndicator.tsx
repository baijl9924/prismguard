import React from 'react'
import { CloakedRequestPayload, InspectResult } from '../../types'
import { FACTOR_TOOLTIP, SAME_MAG_TOOLTIP, SYMBOLIC_TOOLTIP } from './presets'

/**
 * Optical Prism Bridge Bar:
 * Renders cleanly as a crisp horizontal refraction strip (inside the right inspector header)
 * OR as a compact card when mounted standalone in tests — never collides with scrollbars or text.
 */
export const PrismSeamIndicator = React.memo(function PrismSeamIndicator({
  inspect,
  cloaked,
  running,
  beamSeq: _beamSeq,
}: {
  inspect: InspectResult | null
  cloaked: CloakedRequestPayload | null
  running: boolean
  beamSeq: number
  resizing?: boolean
  splitPct?: number
  onStartResize?: () => void
  onResetSplit?: () => void
  onStepSplit?: (deltaPct: number) => void
}) {
  const action = inspect?.action ?? null
  const totalMs = inspect?.latency.total_detect_ms ?? 0
  const isModeOverrideBlock = Boolean(
    inspect &&
      inspect.action === 'BLOCK' &&
      (inspect.mode === 'smart_cloak' || inspect.mode === 'shadow'),
  )
  const isBudgetEscalated = Boolean(cloaked?.privacy_budget_escalated)

  const badgeToneCls =
    action === 'CLOAK'
      ? 'bg-[#EFF6FF] border-[#BFDBFE] text-[#1D4ED8]'
      : action === 'BLOCK'
        ? 'bg-[#FEF2F2] border-[#FECACA] text-[#DC2626]'
        : action === 'PASS'
          ? 'bg-[#F0FDFA] border-[#99F6E4] text-[#0D9488]'
          : 'bg-white border-[#E2E8F0] text-[#475569]'

  const dotCls =
    action === 'CLOAK'
      ? 'bg-[#1D4ED8]'
      : action === 'BLOCK'
        ? 'bg-[#DC2626]'
        : action === 'PASS'
          ? 'bg-[#0D9488]'
          : running
            ? 'bg-[#1D4ED8]'
            : 'bg-[#94A3B8]'

  return (
    <div
      data-testid="prism-seam-badge"
      aria-label="棱镜折射边界"
      className="px-5 py-2.5 bg-[#F8FAFC] border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2 text-[12px] shrink-0"
    >
      <div className="flex flex-wrap items-center gap-2 min-w-0">
        {/* Compact Optical Prism Mark */}
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true" className="shrink-0">
          <polygon points="12,3 12,20 3.2,20" fill="#FFFFFF" />
          <polygon points="12,3 20.8,20 12,20" fill="#DBEAFE" />
          <line x1="12" y1="3.4" x2="12" y2="19.6" stroke="#1D4ED8" strokeWidth="1.6" />
          <polygon points="12,3 20.8,20 3.2,20" stroke="#0F172A" strokeWidth="1.5" fill="none" />
        </svg>

        {inspect ? (
          <>
            <span
              className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[4px] border font-mono text-[11.5px] font-semibold leading-none ${badgeToneCls}`}
            >
              <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotCls}`} />
              <span data-testid="decision-action-label">{inspect.action}</span>
            </span>

            <span className="font-mono text-[12px] text-[#475569] tabular-nums">
              {totalMs.toFixed(2)} ms
            </span>

            {inspect.action === 'CLOAK' && (
              <>
                <span className="text-[#CBD5E1]" aria-hidden="true">
                  ·
                </span>
                {cloaked?.effective_profile === 'tier_symbolic' ? (
                  <span
                    title={SYMBOLIC_TOOLTIP}
                    className="group/factor relative inline-block cursor-help font-medium text-[#0D9488] border-b border-dotted border-[#0D9488]/60"
                  >
                    {isBudgetEscalated ? '自动 PAPILLON' : '符号委派'}
                    <span
                      role="tooltip"
                      className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-0 top-full mt-2 z-50 w-[264px] px-3 py-2 rounded-[6px] bg-white border border-[#CBD5E1] elevation-popover text-left font-sans font-normal text-[12px] text-[#334155] leading-[1.55]"
                    >
                      {SYMBOLIC_TOOLTIP}
                    </span>
                  </span>
                ) : (
                  cloaked?.scale_factor != null && (
                    <span
                      data-testid="seam-scale-factor"
                      title={
                        cloaked.effective_profile === 'same_magnitude'
                          ? SAME_MAG_TOOLTIP
                          : FACTOR_TOOLTIP
                      }
                      className="group/factor relative inline-block cursor-help font-mono font-medium text-[#1D4ED8] tabular-nums border-b border-dotted border-[#1D4ED8]/50"
                    >
                      k={cloaked.scale_factor.toFixed(4)}
                      <span
                        role="tooltip"
                        className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-0 top-full mt-2 z-50 w-[264px] px-3 py-2 rounded-[6px] bg-white border border-[#CBD5E1] elevation-popover text-left font-sans font-normal text-[12px] text-[#334155] leading-[1.55]"
                      >
                        {cloaked.effective_profile === 'same_magnitude'
                          ? SAME_MAG_TOOLTIP
                          : FACTOR_TOOLTIP}
                      </span>
                    </span>
                  )
                )}
              </>
            )}

            {inspect.action === 'BLOCK' && (
              <>
                <span className="text-[#CBD5E1]" aria-hidden="true">
                  ·
                </span>
                <span className="font-mono font-semibold text-[#DC2626] tabular-nums">0 B 外发</span>
                {isModeOverrideBlock && (
                  <span
                    data-testid="seam-mode-override-badge"
                    title="当前处于智能保形模式，但命中 L0/L1 不可逆工艺/密钥硬锁，按单调安全策略强制覆盖为 403 硬阻断"
                    className="px-2 py-0.5 rounded-[4px] bg-[#FEF2F2] border border-[#FECACA] text-[11px] font-medium text-[#991B1B]"
                  >
                    L0/L1 高危硬锁，覆盖智能保形
                  </span>
                )}
              </>
            )}

            {inspect.action === 'PASS' && (
              <>
                <span className="text-[#CBD5E1]" aria-hidden="true">
                  ·
                </span>
                <span className="font-medium text-[#0D9488]">
                  {inspect.shadow_mode || inspect.mode === 'shadow' ? '影子旁路透传' : '公开知识透明放行'}
                </span>
              </>
            )}
          </>
        ) : running ? (
          <span className="inline-flex items-center gap-1.5 font-medium text-[#1D4ED8]">
            <span className="w-1.5 h-1.5 rounded-full bg-[#1D4ED8]" />
            <span>棱镜折射检测中...</span>
          </span>
        ) : (
          <span className="inline-flex items-center gap-2 text-[#475569]">
            <span className="font-semibold text-[#0F172A]">棱镜就绪</span>
            <span className="text-[#94A3B8]">·</span>
            <span>左侧输入明文，右侧实时镜像出域报文</span>
          </span>
        )}
      </div>

      {/* Right directional flow hint */}
      {inspect?.action === 'CLOAK' && (
        <div className="flex items-center gap-2 text-[11.5px] font-medium shrink-0">
          <span className="text-[#1D4ED8]">脱敏出域 →</span>
          <span className="text-[#CBD5E1]" aria-hidden="true">
            |
          </span>
          <span className="text-[#0D9488]">← 逆还原回域</span>
        </div>
      )}
    </div>
  )
})
