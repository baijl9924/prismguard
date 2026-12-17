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

  const axisLineCls =
    action === 'CLOAK'
      ? 'bg-[#38BDF8]/70'
      : action === 'BLOCK'
        ? 'bg-[#F87171]/80'
        : action === 'PASS'
          ? 'bg-[#2DD4BF]/70'
          : 'bg-[#334155]/70'

  const badgeBorderCls =
    action === 'CLOAK'
      ? 'border-[#38BDF8]/55'
      : action === 'BLOCK'
        ? 'border-[#F87171]/60'
        : action === 'PASS'
          ? 'border-[#2DD4BF]/55'
          : 'border-[#314159]'

  const dotCls =
    action === 'CLOAK'
      ? 'bg-[#38BDF8]'
      : action === 'BLOCK'
        ? 'bg-[#F87171]'
        : action === 'PASS'
          ? 'bg-[#2DD4BF]'
          : 'bg-[#64748B]'

  const actionTextCls =
    action === 'CLOAK'
      ? 'text-[#38BDF8]'
      : action === 'BLOCK'
        ? 'text-[#F87171]'
        : action === 'PASS'
          ? 'text-[#2DD4BF]'
          : 'text-[#EDF2FA]'

  const beamNeedleCls =
    action === 'BLOCK'
      ? 'bg-gradient-to-b from-transparent via-[#F87171] to-transparent'
      : action === 'PASS'
        ? 'bg-gradient-to-b from-transparent via-[#2DD4BF] to-transparent'
        : 'bg-gradient-to-b from-transparent via-[#38BDF8] to-transparent'

  const arrowColor =
    action === 'CLOAK'
      ? '#38BDF8'
      : action === 'BLOCK'
        ? '#F87171'
        : action === 'PASS'
          ? '#2DD4BF'
          : '#64748B'

  return (
    <div
      className="relative w-[104px] shrink-0 z-20 select-none prism-seam-bridge flex flex-col items-center group"
      aria-label="棱镜折射边界"
    >
      {/* Central vertical optical axis */}
      <span
        aria-hidden="true"
        className={`pointer-events-none absolute inset-y-0 left-1/2 -translate-x-1/2 w-px transition-colors duration-200 ${
          resizing ? 'bg-[#38BDF8]' : axisLineCls
        }`}
      />

      {/* Full-height draggable splitter hit-rail */}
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
          title="左右拖动调整双栏宽度，双击恢复默认比例"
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
          className="absolute inset-0 cursor-col-resize focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#38BDF8]"
        />
      )}

      {/* 260ms GPU-composited optical refraction scan pulse */}
      {beamSeq > 0 && (
        <div className="pointer-events-none absolute inset-y-0 left-1/2 -translate-x-1/2 w-[3px] overflow-hidden">
          <div key={beamSeq} className={`w-full h-28 animate-prism-beam ${beamNeedleCls}`} />
        </div>
      )}

      {/* Top domain transition header (seamless 50/50 match with left white & right obsidian h-12 headers) */}
      <div className="relative z-10 h-12 w-full prism-seam-header-bridge flex items-center justify-center pointer-events-none">
        <span
          aria-hidden="true"
          className="absolute left-0 right-1/2 bottom-0 h-px bg-[#E2E7EE]"
        />
        <span
          aria-hidden="true"
          className="absolute left-1/2 right-0 bottom-0 h-px bg-[#1E293B]"
        />
        <span className="relative px-2 py-0.5 rounded-[4px] bg-[#0D1320] border border-[#27354C] font-mono text-[10px] tracking-[0.08em] text-[#A7B5CA] shadow-xs">
          PRISM
        </span>
      </div>

      {/* Optical Refraction Core (seated cleanly inside its dedicated 112px chamber — ZERO scrollbar overlap) */}
      <div className="relative z-10 mt-14 w-full px-1.5 flex flex-col items-center">
        {/* Horizontal directional optical ray entering left and exiting right */}
        <svg
          width="100"
          height="16"
          viewBox="0 0 100 16"
          fill="none"
          aria-hidden="true"
          className="mb-1.5 pointer-events-none"
        >
          <line x1="2" y1="8" x2="36" y2="8" stroke="#64748B" strokeWidth="1.2" />
          <polyline
            points="31,4.5 36,8 31,11.5"
            stroke="#64748B"
            strokeWidth="1.2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle cx="50" cy="8" r="2.5" fill={arrowColor} />
          {action === 'BLOCK' ? (
            <>
              <line x1="60" y1="8" x2="80" y2="8" stroke="#F87171" strokeWidth="1.4" />
              <line
                x1="82"
                y1="3"
                x2="82"
                y2="13"
                stroke="#F87171"
                strokeWidth="2"
                strokeLinecap="round"
              />
            </>
          ) : (
            <>
              <line x1="60" y1="8" x2="96" y2="8" stroke={arrowColor} strokeWidth="1.3" />
              <polyline
                points="91,4.5 96,8 91,11.5"
                stroke={arrowColor}
                strokeWidth="1.3"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </>
          )}
        </svg>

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
          className={`w-full bg-[#0E1525] border rounded-[8px] px-2 py-2.5 text-center transition-colors duration-200 shadow-[0_6px_18px_-6px_rgba(10,15,26,0.45)] ${
            onStartResize ? 'cursor-col-resize' : ''
          } ${resizing ? 'border-[#38BDF8]' : badgeBorderCls}`}
        >
          {inspect ? (
            <>
              <div className="flex items-center justify-center gap-1.5">
                <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotCls}`} />
                <span
                  data-testid="decision-action-label"
                  className={`font-mono text-[11.5px] font-semibold tracking-[0.06em] leading-none ${actionTextCls}`}
                >
                  {inspect.action}
                </span>
              </div>

              <div className="mt-2 pt-1.5 border-t border-[#1E293B] font-mono text-[11.5px] text-[#CBD5E1] tabular-nums leading-none">
                {totalMs.toFixed(2)} ms
              </div>

              {inspect.action === 'CLOAK' && (
                <div className="mt-2 space-y-1.5">
                  {cloaked?.effective_profile === 'tier_symbolic' ? (
                    <div>
                      <span
                        title={SYMBOLIC_TOOLTIP}
                        className="group/factor relative inline-block cursor-help font-sans text-[11px] font-medium text-[#2DD4BF] leading-tight border-b border-dotted border-[#2DD4BF]/60 pb-0.5"
                      >
                        {isBudgetEscalated ? '自动 PAPILLON' : '符号委派'}
                        <span
                          role="tooltip"
                          className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-1/2 -translate-x-1/2 top-full mt-2 z-50 w-[256px] px-3 py-2 rounded-[6px] bg-[#0E1525] border border-[#314159] elevation-popover text-left font-sans font-normal text-[12px] text-[#DCE5F2] leading-[1.55]"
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
                          className="group/factor relative inline-block cursor-help font-mono text-[11px] font-medium text-[#7DD3FC] tabular-nums leading-none border-b border-dotted border-[#38BDF8]/60 pb-0.5"
                        >
                          k={cloaked.scale_factor.toFixed(4)}
                          <span
                            role="tooltip"
                            className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-1/2 -translate-x-1/2 top-full mt-2 z-50 w-[256px] px-3 py-2 rounded-[6px] bg-[#0E1525] border border-[#314159] elevation-popover text-left font-sans font-normal text-[12px] text-[#DCE5F2] leading-[1.55]"
                          >
                            {cloaked.effective_profile === 'same_magnitude'
                              ? SAME_MAG_TOOLTIP
                              : FACTOR_TOOLTIP}
                          </span>
                        </span>
                      </div>
                    )
                  )}
                  <div className="pt-1.5 border-t border-[#1E293B] flex flex-col gap-0.5 text-[11px] leading-tight">
                    <span className="text-[#7DD3FC]">脱敏出域 →</span>
                    <span className="text-[#2DD4BF]">← 逆还原回域</span>
                  </div>
                </div>
              )}

              {inspect.action === 'BLOCK' && (
                <div className="mt-2 space-y-1.5">
                  <div className="font-mono text-[11.5px] font-semibold text-[#F87171] tabular-nums leading-none">
                    0 B 外发
                  </div>
                  {isModeOverrideBlock && (
                    <div
                      data-testid="seam-mode-override-badge"
                      title="当前处于智能保形模式，但命中 L0/L1 不可逆工艺/密钥硬锁，按单调安全策略强制覆盖为 403 硬阻断"
                      className="px-1.5 py-1 rounded-[4px] bg-[#450A0A]/70 border border-[#F87171]/40 text-[10.5px] font-medium text-[#FCA5A5] leading-snug"
                    >
                      L0/L1 高危硬锁，覆盖智能保形
                    </div>
                  )}
                </div>
              )}

              {inspect.action === 'PASS' && (
                <div className="mt-2 space-y-0.5">
                  <div className="text-[11.5px] font-medium text-[#2DD4BF] leading-none">
                    {inspect.shadow_mode || inspect.mode === 'shadow' ? '影子旁路' : '透明放行'}
                  </div>
                  <div className="text-[11px] text-[#94A3B8] leading-tight">直通出域 →</div>
                </div>
              )}
            </>
          ) : running ? (
            <div className="flex flex-col items-center gap-1.5 py-1">
              <span className="w-2 h-2 rounded-full bg-[#38BDF8]" />
              <span className="text-[11.5px] font-medium text-[#38BDF8] leading-none">折射检测中</span>
            </div>
          ) : (
            <div className="flex flex-col items-center gap-1.5 py-0.5">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                <polygon points="12,3 12,20 3.5,20" fill="#F6F8FB" />
                <polygon points="12,3 20.5,20 12,20" fill="#172540" />
                <line x1="12" y1="3.4" x2="12" y2="19.6" stroke="#38BDF8" strokeWidth="1.5" />
                <polygon
                  points="12,3 20.5,20 3.5,20"
                  stroke="#94A3B8"
                  strokeWidth="1.3"
                  fill="none"
                />
              </svg>
              <span className="text-[11.5px] font-semibold text-[#EDF2FA] leading-none">棱镜就绪</span>
              <span className="text-[10.5px] text-[#94A3B8] leading-tight">脱敏出域边界</span>
            </div>
          )}
        </div>

        {/* Return optical ray cue for CLOAK */}
        {action === 'CLOAK' && (
          <svg
            width="100"
            height="14"
            viewBox="0 0 100 14"
            fill="none"
            aria-hidden="true"
            className="mt-1.5 pointer-events-none"
          >
            <line
              x1="4"
              y1="7"
              x2="96"
              y2="7"
              stroke="#2DD4BF"
              strokeOpacity="0.8"
              strokeWidth="1.2"
              strokeDasharray="3 2.5"
            />
            <polyline
              points="9,3.5 4,7 9,10.5"
              stroke="#2DD4BF"
              strokeWidth="1.3"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
        )}

        {/* Tactile resize grip ticks */}
        {onStartResize && (
          <div
            aria-hidden="true"
            className="mt-6 flex flex-col items-center gap-1 opacity-55 group-hover:opacity-100 transition-opacity pointer-events-none"
          >
            <span className="w-4 h-[2px] rounded-full bg-[#64748B] group-hover:bg-[#38BDF8] transition-colors" />
            <span className="w-2.5 h-[2px] rounded-full bg-[#64748B] group-hover:bg-[#38BDF8] transition-colors" />
            <span className="w-4 h-[2px] rounded-full bg-[#64748B] group-hover:bg-[#38BDF8] transition-colors" />
          </div>
        )}
      </div>
    </div>
  )
})
