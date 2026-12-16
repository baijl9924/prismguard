import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Eye,
  KeyRound,
  Layers,
  Play,
  RotateCcw,
  Send,
  ShieldCheck,
  Square,
  XCircle,
} from 'lucide-react'
import {
  CloakedRequestPayload,
  ConsoleDonePayload,
  InspectResult,
  NumericCloakProfile,
  RestoreTrace,
} from '../../types'
import { RichTraceMarkdown } from '../RichTraceMarkdown'
import { BlockIncidentCard } from './BlockEvidenceCard'
import { PromptWithInlineHighlights } from './PromptHighlights'
import {
  MORE_PRESET_SCENARIOS,
  PRIMARY_PRESET_SCENARIOS,
  PresetScenario,
} from './presets'

export interface ConsoleTurn {
  id: string
  turnNumber: number
  sessionId: string
  prompt: string
  badge?: string
  running: boolean
  stoppedByUser: boolean
  inspect: InspectResult | null
  cloaked: CloakedRequestPayload | null
  blockedReason: string | null
  streamError: string | null
  upstreamError: { code?: string; message: string } | null
  doneInfo: ConsoleDonePayload | null
  upstreamReply: string
  restoredReply: string
  traces: RestoreTrace[]
}

interface Props {
  turns: ConsoleTurn[]
  selectedTurnId: string | null
  activePresetId: string | null
  composerText: string
  running: boolean
  sequenceProgress: { current: number; total: number; label: string } | null
  activeOriginal: string | null
  activeMappingIndex: number | null
  numericProfile?: NumericCloakProfile
  sessionId?: string
  onComposerChange: (val: string) => void
  onSelectTurn: (turnId: string) => void
  onRunInspection: (overridePrompt?: string, presetId?: string | null) => void
  onRunPreset: (scenario: PresetScenario) => void
  onStopStream: () => void
  onResetSession: () => void
  onNumericProfileChange?: (next: NumericCloakProfile) => void
  onHoverOriginal: (orig: string | null) => void
  onToggleOriginal: (orig: string) => void
  onOpenLiveProof?: () => void
}

function TurnFormulaTable({ traces }: { traces: RestoreTrace[] }) {
  const [expanded, setExpanded] = useState(false)

  const uniqueTraces = useMemo(() => {
    const list: RestoreTrace[] = []
    const seen = new Set<string>()
    for (const t of traces) {
      const k = `${t.cloaked_text}->${t.restored_text}`
      if (!seen.has(k)) {
        seen.add(k)
        list.push(t)
      }
    }
    return list
  }, [traces])

  if (uniqueTraces.length === 0) return null

  return (
    <div className="mt-4 pt-3.5 border-t border-[#E4E7EC]">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className="w-full min-h-[38px] px-3 py-1.5 rounded-md border border-[#E4E7EC] bg-[#F9FAFB] hover:border-[#D0D5DD] hover:bg-white transition-colors flex items-center justify-between gap-3 text-left"
      >
        <div className="flex items-center gap-2 min-w-0">
          <span className="text-[12.5px] font-medium text-[#111827]">
            本轮流式保形逆还原核验（含误差界）
          </span>
          <span className="px-2 py-0.5 rounded bg-white border border-[#E4E7EC] font-mono text-[12px] text-[#1B4FD8] tabular-nums">
            {uniqueTraces.length} 项唯一还原
          </span>
        </div>
        <span className="inline-flex items-center gap-1 text-[12px] font-medium text-[#475467] shrink-0">
          <span>{expanded ? '收起公式明细' : '展开 4 位公式明细'}</span>
          {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
        </span>
      </button>

      {expanded && (
        <div className="mt-2 border border-[#E4E7EC] rounded-md overflow-x-auto bg-white">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#E4E7EC] bg-[#F9FAFB] text-[12px] text-[#475467]">
                <th className="py-2 px-3 font-medium">云端假值</th>
                <th className="py-2 px-3 font-medium">真实还原值</th>
                <th className="py-2 px-3 font-medium">逆运算公式与误差界</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E4E7EC] font-mono text-[12px] tabular-nums">
              {uniqueTraces.map((tr, i) => (
                <tr key={`${tr.cloaked_text}-${tr.restored_text}-${i}`}>
                  <td className="py-2 px-3 text-[#475467] whitespace-nowrap">{tr.cloaked_text}</td>
                  <td className="py-2 px-3 text-[#111827] font-medium whitespace-nowrap">
                    {tr.restored_text}
                  </td>
                  <td className="py-2 px-3 text-[#344054]">
                    <span>
                      {tr.formula ||
                        (tr.factor != null
                          ? `÷ ${tr.factor.toFixed(4)}`
                          : tr.kind === 'fpe'
                            ? 'Prϵϵmpt FPE 双射逆映射'
                            : '会话双射')}
                    </span>
                    {typeof tr.error_bound === 'number' && Number.isFinite(tr.error_bound) && (
                      <span className="ml-2 px-1.5 py-0.5 rounded bg-[#F0FDF4] border border-[#BBF7D0] text-[#0F766E]">
                        误差上界 ≤ ±{tr.error_bound.toFixed(4)}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

export const ConsoleLeftStreamPane = React.memo(function ConsoleLeftStreamPane({
  turns,
  selectedTurnId,
  activePresetId,
  composerText,
  running,
  sequenceProgress,
  activeOriginal,
  activeMappingIndex,
  onComposerChange,
  onSelectTurn,
  onRunInspection,
  onRunPreset,
  onStopStream,
  onResetSession,
  onHoverOriginal,
  onToggleOriginal,
  onOpenLiveProof,
}: Props) {
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const prevTurnCountRef = useRef(0)
  const [moreMenuOpen, setMoreMenuOpen] = useState(false)
  const moreMenuRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (turns.length > prevTurnCountRef.current && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight
    }
    prevTurnCountRef.current = turns.length
  }, [turns.length, selectedTurnId])

  useEffect(() => {
    if (!moreMenuOpen) return
    const handlePointerDown = (ev: MouseEvent) => {
      if (moreMenuRef.current && !moreMenuRef.current.contains(ev.target as Node)) {
        setMoreMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', handlePointerDown)
    return () => document.removeEventListener('mousedown', handlePointerDown)
  }, [moreMenuOpen])

  const activeMoreScenario = MORE_PRESET_SCENARIOS.find((sc) => sc.id === activePresetId)

  return (
    <section
      data-testid="console-left-pane"
      className="w-full lg:w-[var(--console-left-w,56%)] lg:basis-[var(--console-left-w,56%)] lg:grow-0 lg:shrink-0 min-w-0 flex flex-col bg-white min-h-0 flex-1"
    >
      {/* Top Quiet Prompt Example Strip: 4 primary scenarios + collapsible More menu */}
      <div className="h-12 bg-[#F9FAFB] border-b border-[#E4E7EC] px-4 lg:px-5 xl:px-8 flex items-center gap-2 shrink-0">
        <div className="flex items-center gap-2 overflow-x-auto min-w-0">
          {PRIMARY_PRESET_SCENARIOS.map((sc) => {
            const isActive = activePresetId === sc.id
            return (
              <button
                key={sc.id}
                type="button"
                data-testid={`preset-${sc.id}`}
                title={sc.summary}
                onClick={() => onRunPreset(sc)}
                disabled={running}
                className={`h-8 inline-flex items-center gap-1.5 px-2.5 rounded-md border text-[12.5px] font-medium whitespace-nowrap shrink-0 transition-colors disabled:opacity-50 ${
                  isActive
                    ? 'bg-white border-[#1B4FD8] text-[#111827] shadow-xs'
                    : 'bg-white border-[#E4E7EC] text-[#475467] hover:border-[#D0D5DD] hover:text-[#111827]'
                }`}
              >
                <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${sc.dotColor}`} />
                <span>{sc.label}</span>
              </button>
            )
          })}
        </div>

        <div ref={moreMenuRef} className="relative shrink-0">
          <button
            type="button"
            data-testid="btn-more-presets"
            aria-expanded={moreMenuOpen}
            disabled={running}
            onClick={() => setMoreMenuOpen((v) => !v)}
            className={`h-8 inline-flex items-center gap-1 px-2.5 rounded-md border text-[12.5px] font-medium whitespace-nowrap transition-colors disabled:opacity-50 ${
              activeMoreScenario || moreMenuOpen
                ? 'bg-white border-[#1B4FD8] text-[#111827]'
                : 'bg-transparent border-transparent hover:bg-white hover:border-[#E4E7EC] text-[#475467] hover:text-[#111827]'
            }`}
          >
            <span>{activeMoreScenario ? activeMoreScenario.label : '更多场景'}</span>
            <ChevronDown className="w-3.5 h-3.5 text-[#667085]" />
          </button>

          {moreMenuOpen && (
            <div
              data-testid="more-presets-menu"
              role="menu"
              className="absolute right-0 lg:left-0 top-[36px] z-30 w-[260px] bg-white border border-[#D0D5DD] rounded-md shadow-lg py-1"
            >
              {MORE_PRESET_SCENARIOS.map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  role="menuitem"
                  data-testid={`preset-${sc.id}`}
                  disabled={running}
                  onClick={() => {
                    setMoreMenuOpen(false)
                    onRunPreset(sc)
                  }}
                  className="w-full px-3 py-2 text-left hover:bg-[#F6F8FA] transition-colors flex items-start gap-2"
                >
                  <span className={`mt-1.5 w-1.5 h-1.5 rounded-full shrink-0 ${sc.dotColor}`} />
                  <span className="min-w-0">
                    <span className="block text-[12.5px] font-medium text-[#111827]">
                      {sc.label}
                    </span>
                    <span className="block text-[11.5px] text-[#667085] leading-snug mt-0.5 line-clamp-2">
                      {sc.summary}
                    </span>
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Left Domain Subheader */}
      <div className="h-9 bg-white border-b border-[#E4E7EC] px-4 lg:px-5 xl:px-8 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <span className="text-[13px] font-semibold text-[#111827]">内网真实域</span>
          {turns.length > 0 && (
            <span
              data-testid="console-turn-count-badge"
              className="px-1.5 py-0.5 rounded bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[12px] text-[#475467] tabular-nums"
            >
              多轮会话 · {turns.length} 轮
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 min-w-0">
          <span className="text-[12px] text-[#475467] truncate">
            {sequenceProgress
              ? `自动演练进行中：${sequenceProgress.label}（${sequenceProgress.current}/${sequenceProgress.total}）`
              : '员工真实输入与流式逆还原结果（点击任意轮次同步右侧抓包）'}
          </span>
          {onOpenLiveProof && turns.length > 0 && (
            <button
              type="button"
              onClick={onOpenLiveProof}
              className="shrink-0 px-2 py-0.5 rounded-[3px] border border-[#A7F3D0] bg-[#ECFDF5] hover:bg-[#D1FAE5] text-[11.5px] font-medium text-[#065F46] inline-flex items-center gap-1 transition-colors"
            >
              <span>真实云端实录</span>
              <ArrowUpRight className="w-3 h-3" />
            </button>
          )}
        </div>
      </div>

      {/* Center Scrollable Multi-Turn Conversation Canvas */}
      <div
        ref={scrollRef}
        className="flex-1 overflow-y-auto min-h-0 px-4 lg:pl-5 lg:pr-[86px] xl:pl-8 xl:pr-[96px] py-3.5"
      >
        <div className="max-w-[760px]">
          {turns.length === 0 ? (
            <div className="pt-6 pb-8">
              <h1 className="text-[26px] xl:text-[29px] font-semibold text-[#0F172A] tracking-[-0.025em] leading-[1.24]">
                原始敏感数据不出内网，云端大模型照常可用
              </h1>
              <p className="text-[14px] text-[#475467] leading-[1.7] mt-3 max-w-[58ch]">
                员工照常使用 DeepSeek / GPT / Claude，客户名、底价与财务金额自动等比脱敏后直连云端算账并毫秒级无损还原；研发工艺卡与高熵密钥在本地纯 CPU 秒级硬阻断，改一行 Base URL 即可接管全公司 AI 工具。
              </p>

              {/* Architectural 3-Column Hairline Spec Band (replaces generic floating SaaS cards) */}
              <div className="mt-7 border-y border-[#E2E8F0] grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-[#E2E8F0]">
                <div className="py-4 sm:pr-5">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="inline-flex items-center gap-2 text-[13px] font-semibold text-[#0F172A]">
                      <span className="w-1.5 h-1.5 rounded-full bg-[#C81E1E] shrink-0" />
                      <span>入口熔断</span>
                    </span>
                    <span className="font-mono text-[11px] text-[#C81E1E]">BLOCK</span>
                  </div>
                  <p className="mt-2 text-[12.5px] text-[#475467] leading-[1.6]">
                    单晶拉晶与工艺配方、跨 3 轮分片拼接及高熵密钥在入口 HTTP 403 硬阻断，上游 0 字节外发。
                  </p>
                </div>
                <div className="py-4 sm:px-5">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="inline-flex items-center gap-2 text-[13px] font-semibold text-[#0F172A]">
                      <span className="w-1.5 h-1.5 rounded-full bg-[#1B4FD8] shrink-0" />
                      <span>保形脱敏</span>
                    </span>
                    <span className="font-mono text-[11px] text-[#1B4FD8]">CLOAK</span>
                  </div>
                  <p className="mt-2 text-[12.5px] text-[#475467] leading-[1.6]">
                    4 位精度等比缩放与格式保持加密，高频探测自动升档 0 精确金额 PAPILLON，流式无损还原。
                  </p>
                </div>
                <div className="py-4 sm:pl-5">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="inline-flex items-center gap-2 text-[13px] font-semibold text-[#0F172A]">
                      <span className="w-1.5 h-1.5 rounded-full bg-[#0F766E] shrink-0" />
                      <span>公开透传</span>
                    </span>
                    <span className="font-mono text-[11px] text-[#0F766E]">PASS</span>
                  </div>
                  <p className="mt-2 text-[12.5px] text-[#475467] leading-[1.6]">
                    公开名企财报问答、开发者 SQL/Python 代码与学术文献直接放行，杜绝一刀切误杀。
                  </p>
                </div>
              </div>

              {/* Single Primary CTA + Quiet Text Link */}
              <div className="mt-6 flex flex-wrap items-center gap-5">
                <button
                  type="button"
                  data-testid="btn-run-default-demo"
                  onClick={() => onRunPreset(PRIMARY_PRESET_SCENARIOS[0])}
                  className="h-9 px-4 rounded-[5px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[13px] font-medium inline-flex items-center gap-2 transition-colors"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>一键运行单晶拉晶阻断演练</span>
                </button>
                {onOpenLiveProof && (
                  <button
                    type="button"
                    data-testid="btn-jump-live-proof"
                    onClick={onOpenLiveProof}
                    className="h-9 px-1 text-[13px] font-medium text-[#475467] hover:text-[#1B4FD8] inline-flex items-center gap-1 transition-colors"
                  >
                    <span>查看真实云端联调实录</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="space-y-3 pb-3">
              {turns.map((turn) => {
                const isSelected = turn.id === selectedTurnId
                const isCompactPastTurn = turns.length >= 2 && !isSelected
                const isShadowBypass = Boolean(
                  turn.inspect?.shadow_mode || turn.inspect?.mode === 'shadow',
                )
                const userAccentBarCls = isShadowBypass
                  ? 'border-l-[#D97706]'
                  : turn.inspect?.action === 'CLOAK'
                    ? 'border-l-[#1B4FD8]'
                    : turn.inspect?.action === 'BLOCK'
                      ? 'border-l-[#C81E1E]'
                      : 'border-l-[#94A3B8]'

                const symbolicIgnored =
                  turn.doneInfo?.upstream_status === 'symbolic_slot_ignored' ||
                  (Array.isArray(turn.doneInfo?.symbolic_slots_missing) &&
                    turn.doneInfo.symbolic_slots_missing.length > 0)

                const budgetEscalated = Boolean(
                  turn.cloaked?.privacy_budget_escalated || turn.doneInfo?.privacy_budget_escalated,
                )
                const publicAnchorEscalated = Boolean(
                  turn.cloaked?.public_anchor_escalated || turn.doneInfo?.public_anchor_escalated,
                )
                const budgetExposures =
                  turn.cloaked?.privacy_budget_max_exposures ??
                  turn.doneInfo?.privacy_budget_max_exposures
                const budgetLimit = turn.cloaked?.privacy_budget_limit ?? 3
                const fpeCount =
                  turn.cloaked?.fpe_token_count ??
                  turn.doneInfo?.fpe_token_count ??
                  (turn.cloaked?.mappings.filter((m) => m.kind === 'fpe').length || 0)
                const conformalSet =
                  turn.inspect?.l2_scores?.conformal_prediction_set &&
                  turn.inspect.l2_scores.conformal_prediction_set.length > 0
                    ? turn.inspect.l2_scores.conformal_prediction_set
                    : turn.doneInfo?.conformal_prediction_set ?? []

                return (
                  <article
                    key={turn.id}
                    data-testid="console-turn-item"
                    onClick={() => onSelectTurn(turn.id)}
                    className={`rounded-lg border transition-colors ${
                      isSelected
                        ? 'border-[#BFDBFE] bg-white shadow-xs'
                        : 'border-[#E4E7EC] bg-[#FAFBFD]/60 hover:border-[#D0D5DD]'
                    }`}
                  >
                    {/* Per-Turn Status & V4.0 Telemetry Ribbon */}
                    {isCompactPastTurn ? (
                      <div className="px-3 py-2 flex items-center justify-between gap-2 text-[12px] cursor-pointer">
                        <div className="flex items-center gap-1.5 min-w-0 flex-1">
                          <span className="font-mono font-semibold text-[#111827] tabular-nums shrink-0">
                            #{turn.turnNumber}
                          </span>
                          {turn.badge && (
                            <span className="px-1.5 py-0.5 rounded bg-white border border-[#D0D5DD] text-[#344054] font-medium shrink-0">
                              {turn.badge}
                            </span>
                          )}
                          {turn.inspect && (
                            <span
                              className={`px-1.5 py-0.5 rounded font-mono font-semibold border leading-none shrink-0 ${
                                turn.inspect.action === 'BLOCK'
                                  ? 'bg-[#FEF2F2] border-[#FECACA] text-[#C81E1E]'
                                  : turn.inspect.action === 'CLOAK'
                                    ? 'bg-[#EFF4FF] border-[#BFDBFE] text-[#1B4FD8]'
                                    : 'bg-[#F0FDF4] border-[#BBF7D0] text-[#0F766E]'
                              }`}
                            >
                              {turn.inspect.action}
                            </span>
                          )}
                          {publicAnchorEscalated && (
                            <span
                              data-testid="turn-public-anchor-badge"
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#F0FDF4] border border-[#BBF7D0] text-[#065F46] font-medium shrink-0"
                            >
                              <ShieldCheck className="w-3 h-3 text-[#0F766E]" />
                              <span>已知明文公开锚点防护 · 自动升档 PAPILLON</span>
                            </span>
                          )}
                          {fpeCount > 0 && (
                            <span
                              data-testid="turn-fpe-badge"
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#EFF4FF] border border-[#BFDBFE] font-mono text-[#1B4FD8] shrink-0"
                            >
                              <KeyRound className="w-3 h-3" />
                              <span>Prϵϵmpt FPE ×{fpeCount}</span>
                            </span>
                          )}
                          {conformalSet.length > 0 && (
                            <span
                              data-testid="turn-conformal-badge"
                              className="hidden sm:inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-white border border-[#E4E7EC] font-mono text-[#344054] shrink-0"
                            >
                              <Layers className="w-3 h-3 text-[#1B4FD8]" />
                              <span>C(x)=[{conformalSet.join(',')}]</span>
                            </span>
                          )}
                          <span className="truncate text-[#475467] min-w-0">{turn.prompt}</span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          {turn.traces.length > 0 && (
                            <span className="font-mono text-[#1B4FD8] tabular-nums">
                              已还原 {turn.traces.length} 处
                            </span>
                          )}
                          <span className="text-[#667085] hover:text-[#1B4FD8]">展开抓包</span>
                        </div>
                      </div>
                    ) : (
                    <>
                    <div className="px-3.5 py-2 border-b border-[#E4E7EC] bg-[#F8FAFC] rounded-t-lg flex flex-wrap items-center justify-between gap-2 text-[12px]">
                      <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                        <span className="font-mono font-semibold text-[#111827] tabular-nums">
                          #{turn.turnNumber}
                        </span>
                        {turn.badge && (
                          <span className="px-1.5 py-0.5 rounded bg-white border border-[#D0D5DD] text-[#344054] font-medium">
                            {turn.badge}
                          </span>
                        )}
                        {turn.inspect && (
                          <span
                            className={`px-1.5 py-0.5 rounded font-mono font-semibold border leading-none ${
                              turn.inspect.action === 'BLOCK'
                                ? 'bg-[#FEF2F2] border-[#FECACA] text-[#C81E1E]'
                                : turn.inspect.action === 'CLOAK'
                                  ? 'bg-[#EFF4FF] border-[#BFDBFE] text-[#1B4FD8]'
                                  : 'bg-[#F0FDF4] border-[#BBF7D0] text-[#0F766E]'
                            }`}
                          >
                            {turn.inspect.action}
                          </span>
                        )}
                        {turn.cloaked?.scale_factor != null &&
                          turn.cloaked.effective_profile !== 'tier_symbolic' && (
                            <span
                              data-testid="turn-scale-factor"
                              className="px-1.5 py-0.5 rounded bg-white border border-[#BFDBFE] font-mono text-[#1B4FD8] tabular-nums"
                            >
                              k={turn.cloaked.scale_factor.toFixed(4)}
                            </span>
                          )}
                        {budgetEscalated && (
                          <span
                            data-testid="turn-rootguard-badge"
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#F0FDF4] border border-[#BBF7D0] text-[#065F46] font-medium"
                          >
                            <ShieldCheck className="w-3 h-3 text-[#0F766E]" />
                            <span>
                              {typeof budgetExposures === 'number' && budgetExposures > 0
                                ? `RootGuard 自动 PAPILLON（累计暴露 ${budgetExposures} 次 ≥ 预算阈值 ${budgetLimit} 次）`
                                : 'RootGuard 自动 PAPILLON (0精确出境)'}
                            </span>
                          </span>
                        )}
                        {publicAnchorEscalated && (
                          <span
                            data-testid="turn-public-anchor-badge"
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#F0FDF4] border border-[#BBF7D0] text-[#065F46] font-medium"
                          >
                            <ShieldCheck className="w-3 h-3 text-[#0F766E]" />
                            <span>已知明文公开锚点防护 · 自动升档 PAPILLON</span>
                          </span>
                        )}
                        {fpeCount > 0 && (
                          <span
                            data-testid="turn-fpe-badge"
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#EFF4FF] border border-[#BFDBFE] font-mono text-[#1B4FD8]"
                          >
                            <KeyRound className="w-3 h-3" />
                            <span>Prϵϵmpt FPE ×{fpeCount}</span>
                          </span>
                        )}
                        {conformalSet.length > 0 && (
                          <span
                            data-testid="turn-conformal-badge"
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-white border border-[#E4E7EC] font-mono text-[#344054]"
                          >
                            <Layers className="w-3 h-3 text-[#1B4FD8]" />
                            <span>C(x)=[{conformalSet.join(',')}]</span>
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <span className="font-mono text-[#667085] hidden sm:inline">
                          {turn.sessionId}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-[#EFF4FF] text-[#1B4FD8] font-medium">
                          已同步抓包
                        </span>
                      </div>
                    </div>

                    <div className="p-3.5 space-y-2.5">
                      {/* User Prompt Block */}
                      <div
                        className={`bg-[#F8FAFC] border-l-2 rounded-r-md px-3.5 py-2 transition-colors duration-200 ${userAccentBarCls}`}
                      >
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span className="text-[12px] font-medium text-[#475467]">员工原始提问</span>
                          {turn.inspect && turn.inspect.hits.length > 0 && (
                            <span className="text-[12px] font-mono text-[#475467] tabular-nums">
                              命中 {turn.inspect.hits.length} 处特征
                            </span>
                          )}
                        </div>
                        <div className={turn.prompt.split('\n').length > 6 ? 'max-h-[168px] overflow-y-auto pr-1' : ''}>
                          <PromptWithInlineHighlights
                            text={turn.prompt}
                            hits={turn.inspect?.hits || []}
                            mappings={turn.cloaked?.mappings || []}
                            activeOriginal={isSelected ? activeOriginal : null}
                            activeIndex={isSelected ? activeMappingIndex : null}
                            onHoverOriginal={isSelected ? onHoverOriginal : () => {}}
                            onToggleOriginal={isSelected ? onToggleOriginal : () => {}}
                          />
                        </div>
                      </div>

                      {isShadowBypass && turn.inspect && (
                        <div
                          data-testid="shadow-mode-banner"
                          className="px-3.5 py-2.5 rounded-md bg-[#FFFBEB] border border-[#FDE68A] text-[12.5px] text-[#92400E] flex items-start gap-2"
                        >
                          <Eye className="w-4 h-4 text-[#B45309] shrink-0 mt-0.5" />
                          <div className="leading-relaxed">
                            <strong>影子审计模式（Shadow Bypass）：</strong>
                            已完成本地全量检测并写入审计留痕，但本次请求按影子策略 100% 透传未拦截或改写。
                            {turn.inspect.shadow_would_action && (
                              <span className="ml-1.5 font-mono font-semibold text-[#B45309]">
                                [拦截态预计判决：{turn.inspect.shadow_would_action}]
                              </span>
                            )}
                          </div>
                        </div>
                      )}

                      <div data-testid="employee-reply-panel" className="space-y-3">
                        {/* HTTP / Network / Stream-level Error Card */}
                        {turn.streamError && (
                          <div
                            role="alert"
                            data-testid="console-stream-error"
                            className="border border-[#FECACA] rounded-md overflow-hidden bg-white"
                          >
                            <div className="bg-[#FEF2F2] border-b border-[#FECACA] px-4 py-2.5 flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 text-[#991B1B] font-semibold text-[13.5px]">
                                <XCircle className="w-4 h-4 text-[#C81E1E] shrink-0" />
                                <span>网关流式请求失败</span>
                              </div>
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation()
                                  onRunInspection(turn.prompt, null)
                                }}
                                className="h-7 px-2.5 rounded bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[#C81E1E] text-[12px] font-medium"
                              >
                                重新发送
                              </button>
                            </div>
                            <div className="px-4 py-3 text-[13px] text-[#7F1D1D] font-mono break-words">
                              {turn.streamError}
                            </div>
                          </div>
                        )}

                        {turn.blockedReason ? (
                          <BlockIncidentCard
                            activePrompt={turn.prompt}
                            inspect={turn.inspect}
                            blockedReason={turn.blockedReason}
                            onSafeRewrite={(prompt) => onRunInspection(prompt, null)}
                            onLoadDraftToComposer={(draft) => onComposerChange(draft)}
                          />
                        ) : (
                          <>
                            {turn.upstreamError && (
                              <div
                                role="alert"
                                data-testid="console-upstream-error"
                                className="border border-[#FECACA] rounded-md overflow-hidden bg-white"
                              >
                                <div className="bg-[#FEF2F2] border-b border-[#FECACA] px-4 py-2.5 flex items-center justify-between gap-2">
                                  <div className="flex items-center gap-2 text-[#991B1B] font-semibold text-[13.5px]">
                                    <XCircle className="w-4 h-4 text-[#C81E1E] shrink-0" />
                                    <span>上游大模型返回异常（upstream_error）</span>
                                  </div>
                                  {turn.upstreamError.code && (
                                    <span className="font-mono text-[12px] text-[#C81E1E] bg-white border border-[#FECACA] px-2 py-0.5 rounded">
                                      {turn.upstreamError.code}
                                    </span>
                                  )}
                                </div>
                                <div className="px-4 py-3 text-[12.5px] text-[#7F1D1D] leading-relaxed break-words">
                                  {turn.upstreamError.message}
                                </div>
                              </div>
                            )}

                            {symbolicIgnored && (
                              <div
                                role="status"
                                data-testid="console-symbolic-warning"
                                className="px-3.5 py-2.5 rounded-md bg-[#FFFBEB] border border-[#FDE68A] text-[12.5px] text-[#92400E] flex items-start gap-2"
                              >
                                <AlertTriangle className="w-4 h-4 text-[#B45309] shrink-0 mt-0.5" />
                                <div className="leading-relaxed">
                                  <strong>PAPILLON 符号槽位回填告警：</strong>
                                  上游模型未完整保留全部本地符号占位符
                                  {turn.doneInfo?.symbolic_slots_missing &&
                                  turn.doneInfo.symbolic_slots_missing.length > 0 ? (
                                    <>
                                      （缺失：
                                      <span className="font-mono font-semibold">
                                        {turn.doneInfo.symbolic_slots_missing.join(', ')}
                                      </span>
                                      ）
                                    </>
                                  ) : (
                                    '（upstream_status: symbolic_slot_ignored）'
                                  )}
                                  ，请核对上方逆还原结果或改用同量级保形档位。
                                </div>
                              </div>
                            )}

                            {turn.restoredReply ? (
                              <div>
                                <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
                                  <span className="text-[12px] font-medium text-[#475467]">
                                    {turn.inspect?.action === 'CLOAK'
                                      ? '网关逆还原回复'
                                      : isShadowBypass
                                        ? '影子旁路直通回复'
                                        : '云端直通回复'}
                                  </span>
                                  <div className="flex flex-wrap items-center gap-2">
                                    {turn.stoppedByUser && (
                                      <span
                                        data-testid="stream-stopped-badge"
                                        className="text-[12px] font-medium text-[#92400E] bg-[#FFFBEB] border border-[#FDE68A] px-2 py-0.5 rounded"
                                      >
                                        已手动停止生成
                                      </span>
                                    )}
                                    {turn.doneInfo?.upstream_ms != null && !turn.running && (
                                      <span
                                        title="外部云端大模型推理往返耗时（独立于本地 <100 ms 入口检测延迟）"
                                        className="text-[12px] font-mono text-[#667085] tabular-nums"
                                      >
                                        上游生成 {(turn.doneInfo.upstream_ms / 1000).toFixed(1)} s
                                      </span>
                                    )}
                                    {turn.traces.length > 0 && (
                                      <span
                                        data-testid="restore-count-badge"
                                        className="text-[12px] font-mono font-medium text-[#1B4FD8] bg-[#EFF4FF] border border-[#BFDBFE] px-2 py-0.5 rounded tabular-nums"
                                      >
                                        已逆还原 {turn.traces.length} 处
                                      </span>
                                    )}
                                    {!turn.running &&
                                      turn.inspect?.action === 'CLOAK' &&
                                      turn.doneInfo?.restore_verification && (
                                        <span
                                          data-testid="restore-verification-badge"
                                          className={`inline-flex items-center gap-1 text-[12px] font-medium px-2 py-0.5 rounded border ${
                                            turn.doneInfo.restore_verification.verified
                                              ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#0F766E]'
                                              : 'bg-[#FEF2F2] border-[#FECACA] text-[#C81E1E]'
                                          }`}
                                          title={
                                            turn.doneInfo.restore_verification.verified
                                              ? `已核验 ${turn.doneInfo.restore_verification.checked_anchors} 个会话锚点，输出正文 0 残留密值`
                                              : turn.doneInfo.restore_verification.warning ||
                                                `检测到未还原残留：${turn.doneInfo.restore_verification.residual_tokens.join(', ')}`
                                          }
                                        >
                                          {turn.doneInfo.restore_verification.verified ? (
                                            <>
                                              <CheckCircle2 className="w-3 h-3 shrink-0" />
                                              <span>还原校验通过 · 0 残留</span>
                                            </>
                                          ) : (
                                            <>
                                              <AlertTriangle className="w-3 h-3 shrink-0" />
                                              <span>
                                                残留未还原（
                                                {(
                                                  turn.doneInfo.restore_verification
                                                    .unrestored_symbolic_slots?.length
                                                    ? turn.doneInfo.restore_verification
                                                        .unrestored_symbolic_slots
                                                    : turn.doneInfo.restore_verification
                                                        .residual_tokens
                                                )
                                                  .slice(0, 2)
                                                  .join(', ')}
                                                ）
                                              </span>
                                            </>
                                          )}
                                        </span>
                                      )}
                                  </div>
                                </div>

                                <RichTraceMarkdown
                                  text={turn.restoredReply}
                                  traces={turn.traces}
                                  variant="restored"
                                  activeOriginal={isSelected ? activeOriginal : null}
                                  activeIndex={isSelected ? activeMappingIndex : null}
                                />

                                <TurnFormulaTable traces={turn.traces} />
                              </div>
                            ) : turn.running ? (
                              <div className="py-3 flex items-center gap-2 text-[13px] text-[#475467]">
                                <span className="w-1.5 h-1.5 rounded-full bg-[#1B4FD8]" />
                                <span>正在执行本地检测与流式代理...</span>
                              </div>
                            ) : turn.stoppedByUser ? (
                              <div className="py-2 text-[12.5px] text-[#667085]">
                                已手动停止生成，可修改提问后继续追问。
                              </div>
                            ) : null}
                          </>
                        )}
                      </div>
                    </div>
                    </>
                    )}
                  </article>
                )
              })}
            </div>
          )}
        </div>
      </div>

      {/* Bottom Pinned Multi-Turn Composer */}
      <div className="border-t border-[#E4E7EC] bg-white px-4 lg:pl-5 lg:pr-[86px] xl:pl-8 xl:pr-[96px] py-2 shrink-0">
        <div className="max-w-[760px]">
          <div className="border border-[#D0D5DD] focus-within:border-[#1B4FD8] rounded-lg bg-white transition-colors">
            <textarea
              value={composerText}
              onChange={(e) => onComposerChange(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault()
                  if (!running) {
                    onRunInspection()
                  }
                }
              }}
              rows={2}
              placeholder={
                turns.length > 0
                  ? '继续在同一会话内追问（自动携带多轮 history 与持久 4 位缩放因子 k，Enter 发送）'
                  : '输入包含客户名称、财务预测、工艺配方或公开代码/名企知识的提问（Enter 发送，Shift+Enter 换行）'
              }
              className="w-full px-3.5 pt-2.5 pb-1 bg-transparent text-[14px] text-[#111827] placeholder-[#667085] leading-[1.6] focus:outline-none resize-none"
            />
            <div className="px-3 pb-2 pt-1 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                {turns.length > 0 ? (
                  <button
                    type="button"
                    data-testid="btn-new-session"
                    onClick={onResetSession}
                    disabled={running}
                    className="h-8 px-2 -ml-1 rounded inline-flex items-center gap-1.5 text-[12.5px] font-medium text-[#475467] hover:text-[#111827] hover:bg-[#F6F8FA] transition-colors disabled:opacity-40 shrink-0"
                    title="清空当前多轮对话并生成新的独立会话映射因子"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span>开启新会话</span>
                  </button>
                ) : (
                  <span className="text-[12px] text-[#667085] truncate">
                    Enter 发送 · Shift+Enter 换行
                  </span>
                )}
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {running ? (
                  <button
                    type="button"
                    data-testid="btn-stop-stream"
                    onClick={onStopStream}
                    className="h-8 inline-flex items-center gap-1.5 px-3.5 rounded-md bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] text-[#C81E1E] text-[13px] font-medium transition-colors"
                  >
                    <Square className="w-3.5 h-3.5 fill-current" />
                    <span>停止生成</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    data-testid="btn-send-inspect"
                    onClick={() => onRunInspection()}
                    disabled={!composerText.trim()}
                    className="h-8 inline-flex items-center gap-1.5 px-3.5 rounded-md bg-[#1B4FD8] hover:bg-[#1641B3] disabled:bg-[#E4E7EC] disabled:text-[#475467] text-white text-[13px] font-medium transition-colors"
                  >
                    <Send className="w-3.5 h-3.5" />
                    <span>{turns.length > 0 ? '继续追问' : '发送并检测'}</span>
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
})
