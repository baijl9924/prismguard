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
      ? 'bg-[#1B4FD8]'
      : action === 'BLOCK'
        ? 'bg-[#C81E1E]'
        : 'bg-[#E4E7EC]'

  const badgeBorderCls =
    action === 'CLOAK'
      ? 'border-[#BFDBFE]'
      : action === 'BLOCK'
        ? 'border-[#FECACA]'
        : 'border-[#D0D5DD]'

  const dotCls =
    action === 'CLOAK'
      ? 'bg-[#1B4FD8]'
      : action === 'BLOCK'
        ? 'bg-[#C81E1E]'
        : action === 'PASS'
          ? 'bg-[#0F766E]'
          : 'bg-[#667085]'

  const actionTextCls =
    action === 'CLOAK'
      ? 'text-[#1B4FD8]'
      : action === 'BLOCK'
        ? 'text-[#C81E1E]'
        : 'text-[#111827]'

  const stemStroke =
    action === 'CLOAK' ? '#1B4FD8' : action === 'BLOCK' ? '#C81E1E' : '#98A2B3'

  const beamGradient =
    action === 'BLOCK'
      ? 'linear-gradient(180deg, rgba(200,30,30,0) 0%, rgba(200,30,30,0.95) 50%, rgba(200,30,30,0) 100%)'
      : 'linear-gradient(180deg, rgba(27,79,216,0) 0%, rgba(27,79,216,0.95) 50%, rgba(27,79,216,0) 100%)'

  return (
    <div
      className={`relative w-px shrink-0 z-20 transition-colors duration-200 group ${
        resizing ? 'bg-[#1B4FD8]' : seamLineCls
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
            className={`h-full transition-colors ${
              resizing
                ? 'w-[2px] bg-[#1B4FD8]'
                : 'w-px bg-transparent group-hover:w-[2px] group-hover:bg-[#1B4FD8]/75'
            }`}
          />
          <span
            aria-hidden="true"
            className={`absolute top-[56%] h-10 w-[3px] rounded-full transition-colors ${
              resizing
                ? 'bg-[#1B4FD8]'
                : 'bg-[#CBD5E1] group-hover:bg-[#1B4FD8]'
            }`}
          />
        </div>
      )}

      {/* 240ms GPU-composited vertical optical scan pulse */}
      {beamSeq > 0 && (
        <div className="pointer-events-none absolute inset-y-0 -left-[1px] w-[3px] overflow-hidden">
          <div
            key={beamSeq}
            className="w-full h-36 animate-prism-beam"
            style={{ background: beamGradient }}
          />
        </div>
      )}

      {/* Architectural Verdict Bridge straddling the hairline with directional connectors */}
      <div className="absolute left-1/2 -translate-x-1/2 top-[112px] flex items-center select-none">
        {/* Left Incoming Connector Stem */}
        <svg
          width="14"
          height="28"
          viewBox="0 0 14 28"
          fill="none"
          aria-hidden="true"
          className="w-[10px] xl:w-[14px] h-[28px] shrink-0"
        >
          <line x1="0" y1="9" x2="12" y2="9" stroke={stemStroke} strokeWidth="1.2" />
          <polyline
            points="8.5,5.5 12.5,9 8.5,12.5"
            stroke={stemStroke}
            strokeWidth="1.2"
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
                stroke="#1B4FD8"
                strokeOpacity="0.65"
                strokeWidth="1"
                strokeDasharray="2.5 2"
              />
              <polyline
                points="5,17 1.5,20 5,23"
                stroke="#1B4FD8"
                strokeOpacity="0.75"
                strokeWidth="1.1"
                strokeLinecap="round"
                strokeLinejoin="round"
                fill="none"
              />
            </>
          )}
        </svg>

        {/* Central Architectural Prism Badge (Widened to 136px for 4-decimal factor & clear directional cues) */}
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
          className={`w-[136px] bg-white border rounded-[4px] px-2.5 py-2.5 text-center transition-colors duration-200 ${
            onStartResize ? 'cursor-col-resize' : ''
          } ${resizing ? 'border-[#1B4FD8]' : badgeBorderCls}`}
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

              <div className="mt-1.5 pt-1.5 border-t border-[#E4E7EC] font-mono text-[12px] text-[#475467] tabular-nums leading-none">
                {totalMs.toFixed(2)} ms
              </div>

              {inspect.action === 'CLOAK' && (
                <div className="mt-1.5 space-y-1">
                  {cloaked?.effective_profile === 'tier_symbolic' ? (
                    <div>
                      <span
                        title={SYMBOLIC_TOOLTIP}
                        className="group/factor relative inline-block cursor-help font-sans text-[12px] font-medium text-[#0F766E] leading-none border-b border-dotted border-[#0F766E]/60 pb-0.5"
                      >
                        {isBudgetEscalated ? '自动 PAPILLON' : '符号委派'}
                        <span
                          role="tooltip"
                          className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-1/2 -translate-x-1/2 top-full mt-2 z-50 w-[256px] px-3 py-2 rounded-md bg-white border border-[#D0D5DD] shadow-lg text-left font-sans font-normal text-[12px] text-[#344054] leading-[1.55]"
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
                          className="group/factor relative inline-block cursor-help font-mono text-[12px] font-medium text-[#1B4FD8] tabular-nums leading-none border-b border-dotted border-[#1B4FD8]/60 pb-0.5"
                        >
                          k={cloaked.scale_factor.toFixed(4)}
                          <span
                            role="tooltip"
                            className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-1/2 -translate-x-1/2 top-full mt-2 z-50 w-[256px] px-3 py-2 rounded-md bg-white border border-[#D0D5DD] shadow-lg text-left font-sans font-normal text-[12px] text-[#344054] leading-[1.55]"
                          >
                            {cloaked.effective_profile === 'same_magnitude'
                              ? SAME_MAG_TOOLTIP
                              : FACTOR_TOOLTIP}
                          </span>
                        </span>
                      </div>
                    )
                  )}
                  <div className="pt-1 border-t border-[#F0F2F5] flex flex-col gap-0.5 text-[12px] leading-tight text-[#475467]">
                    <span className="text-[#1B4FD8]">脱敏出域 →</span>
                    <span className="text-[#0F766E]">← 逆还原回域</span>
                  </div>
                </div>
              )}

              {inspect.action === 'BLOCK' && (
                <div className="mt-1.5 space-y-1">
                  <div className="font-mono text-[12px] font-medium text-[#C81E1E] tabular-nums leading-none">
                    0 B 外发
                  </div>
                  {isModeOverrideBlock && (
                    <div
                      data-testid="seam-mode-override-badge"
                      title="当前处于智能保形模式，但命中 L0/L1 不可逆工艺/密钥硬锁，按单调安全策略强制覆盖为 403 硬阻断"
                      className="px-1.5 py-0.5 rounded bg-[#FEF2F2] border border-[#FECACA] text-[12px] font-medium text-[#991B1B] leading-tight"
                    >
                      L0/L1 高危硬锁，覆盖智能保形
                    </div>
                  )}
                </div>
              )}

              {inspect.action === 'PASS' && (
                <div className="mt-1.5 space-y-0.5">
                  <div className="text-[12px] font-medium text-[#0F766E] leading-none">
                    {inspect.shadow_mode || inspect.mode === 'shadow' ? '影子旁路' : '透明放行'}
                  </div>
                  <div className="text-[12px] text-[#667085] leading-tight">直通出域 →</div>
                </div>
              )}
            </>
          ) : running ? (
            <div className="flex flex-col items-center gap-1.5 py-0.5">
              <span className="w-1.5 h-1.5 rounded-full bg-[#1B4FD8]" />
              <span className="text-[12px] font-medium text-[#1B4FD8] leading-none">检测中</span>
            </div>
          ) : (
            <div className="flex flex-col items-center gap-1.5 py-0.5">
              <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                <polygon
                  points="10,2.5 17.5,16 2.5,16"
                  stroke="#0F172A"
                  strokeWidth="1.5"
                  fill="#FFFFFF"
                />
                <polygon points="10,2.5 17.5,16 10,16" fill="#EFF4FF" />
                <line x1="10" y1="3" x2="10" y2="16" stroke="#1B4FD8" strokeWidth="1.3" />
              </svg>
              <span className="text-[12px] font-semibold text-[#0F172A] leading-none">棱镜就绪</span>
              <span className="text-[11.5px] text-[#667085] leading-tight">脱敏出域边界</span>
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
              <line x1="0" y1="9" x2="9" y2="9" stroke="#C81E1E" strokeWidth="1.2" />
              <line
                x1="9.5"
                y1="4"
                x2="9.5"
                y2="14"
                stroke="#C81E1E"
                strokeWidth="1.8"
                strokeLinecap="round"
              />
            </>
          ) : (
            <>
              <line x1="0" y1="9" x2="12" y2="9" stroke={stemStroke} strokeWidth="1.2" />
              <polyline
                points="8.5,5.5 12.5,9 8.5,12.5"
                stroke={stemStroke}
                strokeWidth="1.2"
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
                    stroke="#1B4FD8"
                    strokeOpacity="0.65"
                    strokeWidth="1"
                    strokeDasharray="2.5 2"
                  />
                  <polyline
                    points="5,17 1.5,20 5,23"
                    stroke="#1B4FD8"
                    strokeOpacity="0.75"
                    strokeWidth="1.1"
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
