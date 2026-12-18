import React from 'react'
import { CloakedRequestPayload, InspectResult } from '../../types'
import { FACTOR_TOOLTIP, SAME_MAG_TOOLTIP, SYMBOLIC_TOOLTIP } from './presets'

export const PrismSeamIndicator = React.memo(function PrismSeamIndicator({
  inspect,
  cloaked,
  running,
  beamSeq,
  resizing = false,
  splitPct = 56,
  onStartResize,
  onResetSplit,
  onStepSplit,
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

  const seamLineCls =
    action === 'CLOAK'
      ? 'bg-[#1D4ED8]'
      : action === 'BLOCK'
        ? 'bg-[#DC2626]'
        : action === 'PASS'
          ? 'bg-[#0D9488]'
          : 'bg-[#E2E8F0]'

  const badgeBorderCls =
    action === 'CLOAK'
      ? 'border-[#BFDBFE]'
      : action === 'BLOCK'
        ? 'border-[#FECACA]'
        : action === 'PASS'
          ? 'border-[#99F6E4]'
          : 'border-[#CBD5E1]'

  const dotCls =
    action === 'CLOAK'
      ? 'bg-[#1D4ED8]'
      : action === 'BLOCK'
        ? 'bg-[#DC2626]'
        : action === 'PASS'
          ? 'bg-[#0D9488]'
          : 'bg-[#64748B]'

  const actionTextCls =
    action === 'CLOAK'
      ? 'text-[#1D4ED8]'
      : action === 'BLOCK'
        ? 'text-[#DC2626]'
        : action === 'PASS'
          ? 'text-[#0D9488]'
          : 'text-[#0F172A]'

  const stemStroke =
    action === 'CLOAK'
      ? '#1D4ED8'
      : action === 'BLOCK'
        ? '#DC2626'
        : action === 'PASS'
          ? '#0D9488'
          : '#94A3B8'

  const beamNeedleCls =
    action === 'BLOCK'
      ? 'bg-[#DC2626]/85'
      : action === 'PASS'
        ? 'bg-[#0D9488]/85'
        : 'bg-[#1D4ED8]/85'

  return (
    <div
      className={`relative w-px shrink-0 z-20 transition-colors duration-200 group ${
        resizing ? 'bg-[#1D4ED8]' : seamLineCls
      }`}
      aria-label="棱镜折射边界"
    >
      {/* Full-height draggable splitter hit-rail straddling the 1px optical seam */}
      {onStartResize && (
        <div
          role="separator"
          aria-orientation="vertical"
          aria-label="左右拖动调整内网区与公网抓包区宽度（双击恢复默认比例）"
          aria-valuenow={Math.round(splitPct)}
          aria-valuemin={32}
          aria-valuemax={72}
          tabIndex={0}
          data-testid="console-split-resizer"
          title="左右拖动调整分栏宽度，双击恢复默认比例"
          onMouseDown={(ev) => {
            ev.preventDefault()
            onStartResize()
          }}
          onDoubleClick={() => onResetSplit?.()}
          onKeyDown={(ev) => {
            if (!onStepSplit) return
            if (ev.key === 'ArrowLeft') {
              ev.preventDefault()
              onStepSplit(-3)
            } else if (ev.key === 'ArrowRight') {
              ev.preventDefault()
              onStepSplit(3)
            } else if (ev.key === 'Home') {
              ev.preventDefault()
              onStepSplit(-100)
            } else if (ev.key === 'End') {
              ev.preventDefault()
              onStepSplit(100)
            }
          }}
          className="absolute inset-y-0 -left-[7px] w-[15px] cursor-col-resize select-none flex items-center justify-center focus:outline-none"
        >
          <span
            aria-hidden="true"
            className={`h-full w-[2px] origin-center transition-[transform,background-color] duration-150 ${
              resizing
                ? 'scale-x-100 bg-[#1D4ED8]'
                : 'scale-x-50 bg-transparent group-hover:scale-x-100 group-hover:bg-[#1D4ED8]/70'
            }`}
          />
          <span
            aria-hidden="true"
            className={`absolute top-[56%] h-10 w-[3px] rounded-full transition-colors ${
              resizing ? 'bg-[#1D4ED8]' : 'bg-[#CBD5E1] group-hover:bg-[#1D4ED8]'
            }`}
          />
        </div>
      )}

      {/* 260ms GPU-composited vertical optical scan pulse */}
      {beamSeq > 0 && (
        <div className="pointer-events-none absolute inset-y-0 -left-[1px] w-[3px] overflow-hidden">
          <div
            key={beamSeq}
            className={`w-full h-24 rounded-full animate-prism-beam ${beamNeedleCls}`}
          />
        </div>
      )}

      {/* Crisp Light-Mode Architectural Verdict Bridge straddling the center seam */}
      <div className="absolute left-1/2 -translate-x-1/2 top-[116px] flex items-center select-none">
        {/* Left Incoming Connector Stem */}
        <svg
          width="14"
          height="28"
          viewBox="0 0 14 28"
          fill="none"
          aria-hidden="true"
          className="w-[10px] xl:w-[14px] h-[28px] shrink-0"
        >
          <line x1="0" y1="9" x2="12" y2="9" stroke={stemStroke} strokeWidth="1.25" />
          <polyline
            points="8.5,5.5 12.5,9 8.5,12.5"
            stroke={stemStroke}
            strokeWidth="1.25"
            strokeLinecap="round"
            strokeLinejoin="round"
            fill="none"
          />
          {action === 'CLOAK' && (
            <>
              <line
                x1="2"
                y1="20"
                x2="14"
                y2="20"
                stroke="#1D4ED8"
                strokeOpacity="0.6"
                strokeWidth="1.1"
                strokeDasharray="2.5 2"
              />
              <polyline
                points="5,17 1.5,20 5,23"
                stroke="#1D4ED8"
                strokeOpacity="0.75"
                strokeWidth="1.15"
                strokeLinecap="round"
                strokeLinejoin="round"
                fill="none"
              />
            </>
          )}
        </svg>

        {/* Central White Prism Card */}
        <div
          data-testid="prism-seam-badge"
          title={onStartResize ? '按住左右拖动可调整双栏宽度，双击恢复默认比例' : undefined}
          onMouseDown={
            onStartResize
              ? (ev) => {
                  ev.preventDefault()
                  onStartResize()
                }
              : undefined
          }
          onDoubleClick={onResetSplit}
          className={`w-[136px] bg-white border rounded-[8px] px-2.5 py-2.5 text-center elevation-card transition-colors duration-200 ${
            onStartResize ? 'cursor-col-resize' : ''
          } ${resizing ? 'border-[#1D4ED8]' : badgeBorderCls}`}
        >
          {inspect ? (
            <>
              <div className="flex items-center justify-center gap-1.5">
                <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotCls}`} />
                <span
                  data-testid="decision-action-label"
                  className={`text-[12px] font-semibold tracking-[0.04em] leading-none ${actionTextCls}`}
                >
                  {inspect.action}
                </span>
              </div>

              <div className="mt-1.5 pt-1.5 border-t border-[#EEF2F6] font-mono text-[12px] text-[#475569] tabular-nums leading-none">
                {totalMs.toFixed(2)} ms
              </div>

              {inspect.action === 'CLOAK' && (
                <div className="mt-1.5 space-y-1">
                  {cloaked?.effective_profile === 'tier_symbolic' ? (
                    <div>
                      <span
                        title={SYMBOLIC_TOOLTIP}
                        className="group/factor relative inline-block cursor-help font-sans text-[12px] font-medium text-[#0D9488] leading-none border-b border-dotted border-[#0D9488]/60 pb-0.5"
                      >
                        {isBudgetEscalated ? '自动 PAPILLON' : '符号委派'}
                        <span
                          role="tooltip"
                          className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-1/2 -translate-x-1/2 top-full mt-2 z-50 w-[256px] px-3 py-2 rounded-[6px] bg-white border border-[#CBD5E1] elevation-popover text-left font-sans font-normal text-[12px] text-[#334155] leading-[1.55]"
                        >
                          {SYMBOLIC_TOOLTIP}
                        </span>
                      </span>
                    </div>
                  ) : (
                    cloaked?.scale_factor != null && (
                      <div>
                        <span
                          data-testid="seam-scale-factor"
                          title={
                            cloaked.effective_profile === 'same_magnitude'
                              ? SAME_MAG_TOOLTIP
                              : FACTOR_TOOLTIP
                          }
                          className="group/factor relative inline-block cursor-help font-mono text-[12px] font-medium text-[#1D4ED8] tabular-nums leading-none border-b border-dotted border-[#1D4ED8]/60 pb-0.5"
                        >
                          k={cloaked.scale_factor.toFixed(4)}
                          <span
                            role="tooltip"
                            className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-1/2 -translate-x-1/2 top-full mt-2 z-50 w-[256px] px-3 py-2 rounded-[6px] bg-white border border-[#CBD5E1] elevation-popover text-left font-sans font-normal text-[12px] text-[#334155] leading-[1.55]"
                          >
                            {cloaked.effective_profile === 'same_magnitude'
                              ? SAME_MAG_TOOLTIP
                              : FACTOR_TOOLTIP}
                          </span>
                        </span>
                      </div>
                    )
                  )}
                  <div className="pt-1 border-t border-[#F1F5F9] flex flex-col gap-0.5 text-[11.5px] leading-tight">
                    <span className="text-[#1D4ED8] font-medium">脱敏出域 →</span>
                    <span className="text-[#0D9488] font-medium">← 逆还原回域</span>
                  </div>
                </div>
              )}

              {inspect.action === 'BLOCK' && (
                <div className="mt-1.5 space-y-1">
                  <div className="font-mono text-[12px] font-semibold text-[#DC2626] tabular-nums leading-none">
                    0 B 外发
                  </div>
                  {isModeOverrideBlock && (
                    <div
                      data-testid="seam-mode-override-badge"
                      title="当前处于智能保形模式，但命中 L0/L1 不可逆工艺/密钥硬锁，按单调安全策略强制覆盖为 403 硬阻断"
                      className="px-1.5 py-0.5 rounded-[4px] bg-[#FEF2F2] border border-[#FECACA] text-[11px] font-medium text-[#991B1B] leading-tight"
                    >
                      L0/L1 高危硬锁，覆盖智能保形
                    </div>
                  )}
                </div>
              )}

              {inspect.action === 'PASS' && (
                <div className="mt-1.5 space-y-0.5">
                  <div className="text-[12px] font-medium text-[#0D9488] leading-none">
                    {inspect.shadow_mode || inspect.mode === 'shadow' ? '影子旁路' : '透明放行'}
                  </div>
                  <div className="text-[11.5px] text-[#64748B] leading-tight">直通出域 →</div>
                </div>
              )}
            </>
          ) : running ? (
            <div className="flex flex-col items-center gap-1.5 py-0.5">
              <span className="w-1.5 h-1.5 rounded-full bg-[#1D4ED8]" />
              <span className="text-[12px] font-medium text-[#1D4ED8] leading-none">检测中</span>
            </div>
          ) : (
            <div className="flex flex-col items-center gap-1.5 py-0.5">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                <polygon points="12,3 12,20 3.2,20" fill="#FFFFFF" />
                <polygon points="12,3 20.8,20 12,20" fill="#DBEAFE" />
                <line x1="12" y1="3.4" x2="12" y2="19.6" stroke="#1D4ED8" strokeWidth="1.6" />
                <polygon points="12,3 20.8,20 3.2,20" stroke="#0F172A" strokeWidth="1.6" fill="none" />
              </svg>
              <span className="text-[12px] font-semibold text-[#0F172A] leading-none">棱镜就绪</span>
              <span className="text-[11.5px] text-[#64748B] leading-tight">脱敏出域边界</span>
            </div>
          )}
        </div>

        {/* Right Outbound Connector Stem */}
        <svg
          width="14"
          height="28"
          viewBox="0 0 14 28"
          fill="none"
          aria-hidden="true"
          className="w-[10px] xl:w-[14px] h-[28px] shrink-0"
        >
          {action === 'BLOCK' ? (
            <>
              <line x1="0" y1="9" x2="9" y2="9" stroke="#DC2626" strokeWidth="1.25" />
              <line
                x1="9.5"
                y1="4"
                x2="9.5"
                y2="14"
                stroke="#DC2626"
                strokeWidth="1.8"
                strokeLinecap="round"
              />
            </>
          ) : (
            <>
              <line x1="0" y1="9" x2="12" y2="9" stroke={stemStroke} strokeWidth="1.25" />
              <polyline
                points="8.5,5.5 12.5,9 8.5,12.5"
                stroke={stemStroke}
                strokeWidth="1.25"
                strokeLinecap="round"
                strokeLinejoin="round"
                fill="none"
              />
              {action === 'CLOAK' && (
                <>
                  <line
                    x1="2"
                    y1="20"
                    x2="14"
                    y2="20"
                    stroke="#1D4ED8"
                    strokeOpacity="0.6"
                    strokeWidth="1.1"
                    strokeDasharray="2.5 2"
                  />
                  <polyline
                    points="5,17 1.5,20 5,23"
                    stroke="#1D4ED8"
                    strokeOpacity="0.75"
                    strokeWidth="1.15"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    fill="none"
                  />
                </>
              )}
            </>
          )}
        </svg>
      </div>
    </div>
  )
})
