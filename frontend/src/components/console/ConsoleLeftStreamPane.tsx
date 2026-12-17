import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Eye,
  KeyRound,
  Layers,
  Plug,
  RotateCcw,
  Send,
  ShieldCheck,
  Square,
  XCircle,
} from 'lucide-react'
import { copyToClipboard } from '../../utils/clipboard'
import {
  AuditMetrics,
  CloakedRequestPayload,
  ConsoleDonePayload,
  InspectResult,
  NumericCloakProfile,
  PolicyConfig,
  RestoreTrace,
} from '../../types'
import { RichTraceMarkdown } from '../RichTraceMarkdown'
import { BlockIncidentCard } from './BlockEvidenceCard'
import { PromptWithInlineHighlights } from './PromptHighlights'
import {
  MORE_PRESET_SCENARIOS,
  PRESET_SCENARIOS,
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
  policy?: PolicyConfig | null
  auditMetrics?: AuditMetrics | null
  activePackLabel?: string
  recentLogCount?: number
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
  onOpenPolicy?: () => void
  onOpenIntegrations?: () => void
  onOpenUpstreamConfig?: () => void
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
          <ChevronRight
            className={`w-4 h-4 transition-transform duration-150 ${expanded ? 'rotate-90' : ''}`}
          />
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
  policy,
  auditMetrics,
  activePackLabel = 'pv_semiconductor',
  recentLogCount = 0,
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
  onOpenPolicy,
  onOpenIntegrations,
  onOpenUpstreamConfig,
}: Props) {
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const prevTurnCountRef = useRef(0)
  const [moreMenuOpen, setMoreMenuOpen] = useState(false)
  const [copiedEndpoint, setCopiedEndpoint] = useState<string | null>(null)
  const moreMenuRef = useRef<HTMLDivElement | null>(null)

  const handleCopyEndpoint = async (path: string) => {
    const ok = await copyToClipboard(path)
    if (ok) {
      setCopiedEndpoint(path)
      window.setTimeout(() => setCopiedEndpoint((prev) => (prev === path ? null : prev)), 1500)
    }
  }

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

  const activeScenario = PRESET_SCENARIOS.find((sc) => sc.id === activePresetId)
  const activeModeLabel =
    policy?.mode === 'strict'
      ? '严格阻断'
      : policy?.mode === 'shadow'
        ? '影子审计'
        : '智能保形'
  const activeModeBadgeCls =
    policy?.mode === 'strict'
      ? 'bg-[#FEF2F2] text-[#C81E1E] border-[#FECACA]'
      : policy?.mode === 'shadow'
        ? 'bg-[#FFFBEB] text-[#92400E] border-[#FDE68A]'
        : 'bg-[#EFF4FF] text-[#1B4FD8] border-[#BFDBFE]'

  const renderComposerCard = (isHero: boolean) => (
    <div
      data-testid={isHero ? 'hero-composer-card' : 'docked-composer-card'}
      className={`rounded-[8px] border-[1.5px] border-[#94A3B8] hover:border-[#64748B] focus-within:border-[#1B4FD8] focus-within:ring-[3px] focus-within:ring-[#1B4FD8]/15 bg-white transition-colors overflow-hidden ${
        isHero ? 'elevation-popover' : ''
      }`}
    >
      {isHero && (
        <div className="px-3.5 py-2 bg-[#F8FAFC] border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2 text-[12px]">
          <div className="flex items-center gap-2 min-w-0">
            <span className="font-semibold text-[#0F172A]">输入待检测与对话内容</span>
            <span
              className={`px-1.5 py-0.5 rounded-[3px] border text-[11px] font-medium leading-none ${activeModeBadgeCls}`}
            >
              {activeModeLabel}
            </span>
          </div>
          {onOpenUpstreamConfig ? (
            <button
              type="button"
              onClick={onOpenUpstreamConfig}
              className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[4px] border text-[11.5px] font-medium transition-colors ${
                policy?.upstream_mode === 'live' && policy.has_live_api_key
                  ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#0F766E] hover:bg-[#DCFCE7]'
                  : 'bg-white border-[#CBD5E1] text-[#344054] hover:border-[#1B4FD8] hover:text-[#1B4FD8]'
              }`}
            >
              {policy?.upstream_mode === 'live' && policy.has_live_api_key ? (
                <>
                  <span className="w-1.5 h-1.5 rounded-full bg-[#0F766E] shrink-0" />
                  <span>实时对话 ·</span>
                  <span className="font-mono">{policy.upstream_model}</span>
                </>
              ) : (
                <>
                  <Plug className="w-3 h-3 text-[#1B4FD8] shrink-0" />
                  <span>切换至实时模型</span>
                </>
              )}
            </button>
          ) : (
            <span className="inline-flex items-center gap-1.5 font-mono text-[11.5px] text-[#475467]">
              <span
                className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                  policy?.upstream_mode === 'live' ? 'bg-[#0F766E]' : 'bg-[#94A3B8]'
                }`}
              />
              <span>
                {policy?.upstream_mode === 'live'
                  ? `生产上游 · ${policy.upstream_model || 'Live'}`
                  : '离线验证通道'}
              </span>
            </span>
          )}
        </div>
      )}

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
        rows={isHero ? 4 : 2}
        placeholder={
          turns.length > 0
            ? '继续在同一会话内追问（自动携带多轮 history 与持久 4 位缩放因子 k，Enter 发送）'
            : '输入包含客户名称、财务预测、工艺配方或公开代码/名企知识的提问，网关将实时执行检测与保形还原（Enter 发送，Shift+Enter 换行）'
        }
        className={`w-full px-3.5 bg-transparent text-[#0F172A] placeholder-[#64748B] leading-[1.65] focus:outline-none resize-none ${
          isHero ? 'pt-3 pb-1.5 text-[14.5px]' : 'pt-2.5 pb-1 text-[14px]'
        }`}
      />

      <div className="px-3.5 pb-2.5 pt-1 flex items-center justify-between gap-2">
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
            <span className="text-[12px] text-[#64748B] truncate">
              Enter 发送 · Shift+Enter 换行 · 敏感原值 0 字节外发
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
              className="h-8 inline-flex items-center gap-1.5 px-4 rounded-md bg-[#1B4FD8] hover:bg-[#1641B3] disabled:bg-[#1B4FD8]/45 disabled:cursor-not-allowed text-white text-[13px] font-medium transition-colors"
            >
              <Send className="w-3.5 h-3.5" />
              <span>{turns.length > 0 ? '继续追问' : '发送并检测'}</span>
            </button>
          )}
        </div>
      </div>
    </div>
  )

  return (
    <section
      data-testid="console-left-pane"
      className="w-full lg:w-[var(--console-left-w,56%)] lg:basis-[var(--console-left-w,56%)] lg:grow-0 lg:shrink-0 min-w-0 flex flex-col bg-white min-h-0 flex-1"
    >
      {/* Unified Left Domain Header (aligned with right h-12 inspector tab bar) */}
      <div className="h-12 bg-white border-b border-[#E4E7EC] px-4 lg:px-5 xl:px-8 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <span className="text-[13.5px] font-semibold text-[#111827] whitespace-nowrap">
            内网业务域
          </span>
          {turns.length > 0 && (
            <span
              data-testid="console-turn-count-badge"
              className="px-1.5 py-0.5 rounded bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[11.5px] text-[#475467] tabular-nums whitespace-nowrap"
            >
              多轮会话 · {turns.length} 轮
            </span>
          )}
          {sequenceProgress && (
            <span className="text-[12px] text-[#1B4FD8] truncate hidden sm:inline">
              执行中：{sequenceProgress.label}（{sequenceProgress.current}/{sequenceProgress.total}）
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {turns.length > 0 && (
            <div ref={moreMenuRef} className="relative shrink-0">
              <button
                type="button"
                data-testid="btn-more-presets"
                aria-expanded={moreMenuOpen}
                disabled={running}
                onClick={() => setMoreMenuOpen((v) => !v)}
                className={`h-8 inline-flex items-center gap-1.5 px-2.5 rounded-md border text-[12.5px] font-medium whitespace-nowrap transition-colors disabled:opacity-50 ${
                  activeScenario || moreMenuOpen
                    ? 'bg-[#F8FAFC] border-[#1B4FD8] text-[#111827]'
                    : 'bg-white border-[#E4E7EC] hover:border-[#D0D5DD] text-[#344054] hover:text-[#111827]'
                }`}
              >
                {activeScenario && (
                  <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${activeScenario.dotColor}`} />
                )}
                <span>{activeScenario ? activeScenario.label : '验证用例'}</span>
                <ChevronDown
                  className={`w-3.5 h-3.5 text-[#667085] transition-transform duration-150 ${
                    moreMenuOpen ? 'rotate-180' : ''
                  }`}
                />
              </button>

              {moreMenuOpen && (
                <div
                  data-testid="more-presets-menu"
                  role="menu"
                  className="absolute right-0 top-[36px] z-30 w-[300px] bg-white border border-[#D0D5DD] rounded-[6px] elevation-popover py-1 animate-surface-in"
                >
                  {PRESET_SCENARIOS.map((sc) => {
                    const tagCls =
                      sc.actionTag === 'BLOCK'
                        ? 'text-[#C81E1E] bg-[#FEF2F2] border-[#FECACA]'
                        : sc.actionTag === 'CLOAK'
                          ? 'text-[#1B4FD8] bg-[#EFF4FF] border-[#BFDBFE]'
                          : 'text-[#0F766E] bg-[#F0FDF4] border-[#BBF7D0]'
                    return (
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
                        <span className="min-w-0 flex-1">
                          <span className="flex items-center justify-between gap-2">
                            <span className="text-[12.5px] font-medium text-[#111827]">
                              {sc.label}
                            </span>
                            <span
                              className={`px-1 py-0.5 rounded-[3px] border font-mono text-[10px] font-semibold leading-none shrink-0 ${tagCls}`}
                            >
                              {sc.actionTag}
                            </span>
                          </span>
                          <span className="block text-[11.5px] text-[#667085] leading-snug mt-0.5 line-clamp-2">
                            {sc.summary}
                          </span>
                        </span>
                      </button>
                    )
                  })}
                </div>
              )}
            </div>
          )}

          {onOpenLiveProof && (
            <button
              type="button"
              data-testid={turns.length === 0 ? 'btn-jump-live-proof' : undefined}
              onClick={onOpenLiveProof}
              className="hidden sm:inline-flex shrink-0 h-8 px-2.5 rounded-md border border-[#E4E7EC] bg-white hover:bg-[#F6F8FA] text-[12px] font-medium text-[#475467] hover:text-[#1B4FD8] items-center gap-1 transition-colors"
            >
              <span>云端抓包基线</span>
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
            <div className="pt-2 xl:pt-3 pb-6 space-y-5">
              {/* Operational Workspace Heading */}
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h1 className="text-[20px] xl:text-[22px] font-semibold text-[#0F172A] tracking-[-0.02em] leading-snug">
                    出域策略验证与流量透视工作台
                  </h1>
                  <span className="inline-flex items-center gap-1.5 text-[11.5px] font-mono text-[#0F766E]">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#0F766E]" />
                    <span>网关运行中 · Fail-Closed</span>
                  </span>
                </div>
                <p className="text-[13px] text-[#475467] leading-[1.6] mt-1">
                  实时校验 L0/L1/L2 判决、保形脱敏映射与流式逆还原链路；支持自定义提问、多轮上下文及跨会话隐私预算核验。
                </p>
              </div>

              {/* HERO CENTERPIECE: Prominent High-Contrast Prompt & Dialog Composer */}
              {renderComposerCard(true)}

              {/* Standardized Policy Regression Verification Suite (2x2 Hairline Grid + 2 Extra Cases) */}
              <div>
                <div className="flex items-center justify-between gap-2 mb-2">
                  <span className="text-[12.5px] font-semibold text-[#0F172A]">
                    标准策略验证用例
                  </span>
                  <div ref={moreMenuRef} className="relative shrink-0">
                    <button
                      type="button"
                      data-testid="btn-more-presets"
                      aria-expanded={moreMenuOpen}
                      disabled={running}
                      onClick={() => setMoreMenuOpen((v) => !v)}
                      className="inline-flex items-center gap-1 text-[12px] font-medium text-[#475467] hover:text-[#1B4FD8] transition-colors disabled:opacity-50"
                    >
                      <span>更多专项用例 ({MORE_PRESET_SCENARIOS.length})</span>
                      <ChevronDown
                        className={`w-3.5 h-3.5 transition-transform duration-150 ${
                          moreMenuOpen ? 'rotate-180' : ''
                        }`}
                      />
                    </button>

                    {moreMenuOpen && (
                      <div
                        data-testid="more-presets-menu"
                        role="menu"
                        className="absolute right-0 top-[26px] z-30 w-[300px] bg-white border border-[#D0D5DD] rounded-[6px] elevation-popover py-1 animate-surface-in"
                      >
                        {MORE_PRESET_SCENARIOS.map((sc) => {
                          const tagCls =
                            sc.actionTag === 'BLOCK'
                              ? 'text-[#C81E1E] bg-[#FEF2F2] border-[#FECACA]'
                              : sc.actionTag === 'CLOAK'
                                ? 'text-[#1B4FD8] bg-[#EFF4FF] border-[#BFDBFE]'
                                : 'text-[#0F766E] bg-[#F0FDF4] border-[#BBF7D0]'
                          return (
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
                              <span className="min-w-0 flex-1">
                                <span className="flex items-center justify-between gap-2">
                                  <span className="text-[12.5px] font-medium text-[#111827]">
                                    {sc.label}
                                  </span>
                                  <span
                                    className={`px-1 py-0.5 rounded-[3px] border font-mono text-[10px] font-semibold leading-none shrink-0 ${tagCls}`}
                                  >
                                    {sc.actionTag}
                                  </span>
                                </span>
                                <span className="block text-[11.5px] text-[#667085] leading-snug mt-0.5 line-clamp-2">
                                  {sc.summary}
                                </span>
                              </span>
                            </button>
                          )
                        })}
                      </div>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {PRIMARY_PRESET_SCENARIOS.map((sc) => {
                    const tagCls =
                      sc.actionTag === 'BLOCK'
                        ? 'text-[#C81E1E] bg-[#FEF2F2] border-[#FECACA]'
                        : sc.actionTag === 'CLOAK'
                          ? 'text-[#1B4FD8] bg-[#EFF4FF] border-[#BFDBFE]'
                          : 'text-[#0F766E] bg-[#F0FDF4] border-[#BBF7D0]'
                    return (
                      <button
                        key={sc.id}
                        type="button"
                        data-testid={`preset-${sc.id}`}
                        disabled={running}
                        onClick={() => onRunPreset(sc)}
                        className="group text-left p-3 rounded-[5px] bg-white hover:bg-[#FAFBFD] border border-[#E2E8F0] hover:border-[#93C5FD] transition-colors disabled:opacity-50"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1 text-[13px] font-semibold text-[#0F172A] group-hover:text-[#1B4FD8] transition-colors">
                            <span>{sc.label}</span>
                            <ArrowUpRight className="w-3.5 h-3.5 opacity-0 group-hover:opacity-100 transition-opacity duration-150 shrink-0" />
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded-[3px] border font-mono text-[10.5px] font-semibold leading-none shrink-0 ${tagCls}`}
                          >
                            {sc.actionTag}
                          </span>
                        </div>
                        <p className="mt-1 text-[12px] text-[#475467] leading-[1.5] line-clamp-2">
                          {sc.summary}
                        </p>
                      </button>
                    )
                  })}
                </div>
              </div>

              {/* Supportive Operational Telemetry: Live Posture Band + Proxy Endpoints */}
              <div className="space-y-2.5 pt-1">
                <div
                  data-testid="console-gateway-posture"
                  className="border-y border-[#E2E8F0] grid grid-cols-2 xl:grid-cols-4"
                >
                  <div className="py-2.5 pr-3 xl:pr-4 border-b xl:border-b-0 border-r border-[#E2E8F0]">
                    <div className="text-[11.5px] text-[#667085]">当前防护策略</div>
                    <div className="mt-0.5 text-[13px] font-semibold text-[#0F172A]">
                      {activeModeLabel}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#475467] truncate" title={activePackLabel}>
                      规则包 {activePackLabel}
                    </div>
                  </div>

                  <div className="py-2.5 pl-3 xl:px-4 border-b xl:border-b-0 xl:border-r border-[#E2E8F0]">
                    <div className="text-[11.5px] text-[#667085]">累计审计流量</div>
                    <div className="mt-0.5 font-mono text-[13px] font-semibold text-[#0F172A] tabular-nums">
                      {auditMetrics
                        ? `${auditMetrics.total_requests} 次`
                        : recentLogCount > 0
                          ? `${recentLogCount} 条近期`
                          : '0 次'}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#475467] tabular-nums whitespace-nowrap">
                      {auditMetrics && auditMetrics.total_requests > 0
                        ? `拦 ${auditMetrics.block_count} · 脱 ${auditMetrics.cloak_count} · 放 ${auditMetrics.pass_count}`
                        : 'SHA-256 审计链就绪'}
                    </div>
                  </div>

                  <div className="py-2.5 pr-3 xl:px-4 border-r border-[#E2E8F0]">
                    <div className="text-[11.5px] text-[#667085]">加密与共形风控</div>
                    <div className="mt-0.5 text-[13px] font-semibold text-[#0F172A] whitespace-nowrap">
                      {policy?.fpe_enabled === false ? 'RootGuard' : 'FPE · RootGuard'}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#475467] tabular-nums whitespace-nowrap">
                      α={(policy?.conformal_risk_alpha ?? 0.05).toFixed(2)} · 预算阈值{' '}
                      {policy?.cross_session_budget_limit ?? 3}
                    </div>
                  </div>

                  <div className="py-2.5 pl-3 xl:pl-4">
                    <div className="text-[11.5px] text-[#667085]">上游推理路由</div>
                    <div className="mt-0.5 text-[13px] font-semibold text-[#0F172A] truncate">
                      {policy?.upstream_mode === 'live'
                        ? policy.upstream_model || '生产上游'
                        : '离线验证通道'}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#475467] tabular-nums whitespace-nowrap">
                      {auditMetrics && auditMetrics.p95_detect_ms > 0
                        ? `P95 ${auditMetrics.p95_detect_ms.toFixed(1)} ms`
                        : '入口 SLO <100 ms'}
                    </div>
                  </div>
                </div>

                {/* Production Protocol Endpoints Quick-Access Bar */}
                <div className="px-3.5 py-2 rounded-[5px] bg-[#F8FAFC] border border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2 text-[12px]">
                  <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1 min-w-0 text-[#475467]">
                    <span className="font-semibold text-[#0F172A] mr-1">代理端点</span>
                    {['/v1/chat/completions', '/v1/responses', '/v1/messages', '/mcp'].map((ep) => {
                      const isCopied = copiedEndpoint === ep
                      return (
                        <button
                          key={ep}
                          type="button"
                          onClick={() => void handleCopyEndpoint(ep)}
                          title={`点击复制 ${ep}`}
                          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[3px] font-mono text-[11.5px] text-[#344054] hover:text-[#1B4FD8] hover:bg-white border border-transparent hover:border-[#E2E8F0] transition-colors"
                        >
                          <span>{ep}</span>
                          {isCopied && <Check className="w-3 h-3 text-[#0F766E] shrink-0" />}
                        </button>
                      )
                    })}
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    {onOpenPolicy && (
                      <button
                        type="button"
                        onClick={onOpenPolicy}
                        className="text-[12px] font-medium text-[#475467] hover:text-[#1B4FD8] inline-flex items-center gap-0.5 transition-colors"
                      >
                        <span>规则与词库</span>
                        <ArrowUpRight className="w-3 h-3" />
                      </button>
                    )}
                    {onOpenIntegrations && (
                      <button
                        type="button"
                        onClick={onOpenIntegrations}
                        className="text-[12px] font-medium text-[#1B4FD8] hover:text-[#1641B3] inline-flex items-center gap-0.5 transition-colors"
                      >
                        <span>接入配置</span>
                        <ArrowUpRight className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                </div>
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
                                  <div className="flex items-center gap-1.5">
                                    <span className="text-[12px] font-medium text-[#475467]">
                                      {turn.inspect?.action === 'CLOAK'
                                        ? '网关逆还原回复'
                                        : isShadowBypass
                                          ? '影子旁路直通回复'
                                          : '云端直通回复'}
                                    </span>
                                    {turn.cloaked?.upstream_mode &&
                                      turn.cloaked.upstream_mode.startsWith('live') && (
                                        <span className="px-1.5 py-0.5 rounded bg-[#F0FDF4] border border-[#BBF7D0] font-mono text-[11px] text-[#0F766E]">
                                          {turn.cloaked.upstream_mode}
                                        </span>
                                      )}
                                  </div>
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

      {/* Bottom Pinned Multi-Turn Composer (shown once conversation starts; homepage renders hero composer inline) */}
      {turns.length > 0 && (
        <div className="border-t border-[#E4E7EC] bg-[#FAFBFD] px-4 lg:pl-5 lg:pr-[86px] xl:pl-8 xl:pr-[96px] py-2.5 shrink-0">
          <div className="max-w-[760px]">{renderComposerCard(false)}</div>
        </div>
      )}
    </section>
  )
})
