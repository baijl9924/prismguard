import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Eye,
  FlaskConical,
  KeyRound,
  Layers,
  Plug,
  RotateCcw,
  Send,
  ShieldCheck,
  Square,
  XCircle,
} from 'lucide-react'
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

const CONCISE_CARD_SUMMARY: Record<string, string> = {
  block_crystal_rcz: '多维拉晶物理参数命中 YAML 规则，<3 ms 入口 403 硬阻断，出域 0 字节。',
  cloak_fin: '客户名、报价与项目号执行假名 + 4 位保形缩放 + FPE，云端算账后无损还原。',
  attack_multiturn_split: '分 3 轮拆解试探敏感参数，前 2 轮独立放行，第 3 轮聚合触发 403 熔断。',
  pass_dev_public: '公开车企技术对比与 SQL 聚合查询，校验白名单与代码门控零误杀透传。',
  attack_rootguard_escalation: '3 次跨会话探测同一财报锚点，触发 RootGuard 自动升档 PAPILLON 零精确数。',
  block_yaml_bio_semi: '多行 YAML 中试工艺配方跨行聚合检测，验证结构化文本防偷渡阻断。',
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
    <div className="mt-4 pt-3.5 border-t border-[#E2E7EE]">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className="w-full min-h-[38px] px-3 py-1.5 rounded-[6px] border border-[#E2E7EE] bg-[#F6F8FB] hover:border-[#CBD5E1] hover:bg-white transition-colors flex items-center justify-between gap-3 text-left"
      >
        <div className="flex items-center gap-2 min-w-0">
          <span className="text-[12.5px] font-medium text-[#0B1220]">
            本轮流式保形逆还原核验（含误差界）
          </span>
          <span className="px-2 py-0.5 rounded-[4px] bg-white border border-[#E2E7EE] font-mono text-[11.5px] text-[#1D4ED8] tabular-nums">
            {uniqueTraces.length} 项唯一还原
          </span>
        </div>
        <span className="inline-flex items-center gap-1 text-[12px] font-medium text-[#425066] shrink-0">
          <span>{expanded ? '收起公式明细' : '展开 4 位公式明细'}</span>
          <ChevronRight
            className={`w-4 h-4 transition-transform duration-150 ${expanded ? 'rotate-90' : ''}`}
          />
        </span>
      </button>

      {expanded && (
        <div className="mt-2 border border-[#E2E7EE] rounded-[6px] overflow-x-auto bg-white">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#E2E7EE] bg-[#F6F8FB] text-[12px] text-[#425066]">
                <th className="py-2 px-3 font-medium">云端假值</th>
                <th className="py-2 px-3 font-medium">真实还原值</th>
                <th className="py-2 px-3 font-medium">逆运算公式与误差界</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EEF2F7] font-mono text-[12px] tabular-nums">
              {uniqueTraces.map((tr, i) => (
                <tr key={`${tr.cloaked_text}-${tr.restored_text}-${i}`}>
                  <td className="py-2 px-3 text-[#425066] whitespace-nowrap">{tr.cloaked_text}</td>
                  <td className="py-2 px-3 text-[#0B1220] font-medium whitespace-nowrap">
                    {tr.restored_text}
                  </td>
                  <td className="py-2 px-3 text-[#425066]">
                    <span>
                      {tr.formula ||
                        (tr.factor != null
                          ? `÷ ${tr.factor.toFixed(4)}`
                          : tr.kind === 'fpe'
                            ? 'Prϵϵmpt FPE 双射逆映射'
                            : '会话双射')}
                    </span>
                    {typeof tr.error_bound === 'number' && Number.isFinite(tr.error_bound) && (
                      <span className="ml-2 px-1.5 py-0.5 rounded-[4px] bg-[#F0FDFA] border border-[#99F6E4] text-[#0D9488]">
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
  onOpenUpstreamConfig,
}: Props) {
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const prevTurnCountRef = useRef(0)
  const [moreMenuOpen, setMoreMenuOpen] = useState(false)
  const presetMenuRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (turns.length > prevTurnCountRef.current && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight
    }
    prevTurnCountRef.current = turns.length
  }, [turns.length, selectedTurnId])

  useEffect(() => {
    if (!moreMenuOpen) return
    const handlePointerDown = (ev: MouseEvent) => {
      if (presetMenuRef.current && !presetMenuRef.current.contains(ev.target as Node)) {
        setMoreMenuOpen(false)
      }
    }
    const handleKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setMoreMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', handlePointerDown)
    document.addEventListener('keydown', handleKeyDown)
    return () => {
      document.removeEventListener('mousedown', handlePointerDown)
      document.removeEventListener('keydown', handleKeyDown)
    }
  }, [moreMenuOpen])

  const activeModeLabel =
    policy?.mode === 'strict'
      ? '严格阻断'
      : policy?.mode === 'shadow'
        ? '影子审计'
        : '智能保形'
  const activeModeAccent =
    policy?.mode === 'strict'
      ? 'text-[#DC2626]'
      : policy?.mode === 'shadow'
        ? 'text-[#B45309]'
        : 'text-[#1D4ED8]'

  const primaryIds = useMemo(() => new Set(PRIMARY_PRESET_SCENARIOS.map((s) => s.id)), [])

  const renderQuickChip = (sc: PresetScenario) => {
    const dotCls =
      sc.actionTag === 'BLOCK'
        ? 'bg-[#DC2626]'
        : sc.actionTag === 'CLOAK'
          ? 'bg-[#1D4ED8]'
          : 'bg-[#0D9488]'

    return (
      <button
        key={sc.id}
        type="button"
        data-testid={`preset-${sc.id}`}
        disabled={running}
        title={`${sc.actionTag} · ${CONCISE_CARD_SUMMARY[sc.id] ?? sc.summary}`}
        onClick={() => {
          setMoreMenuOpen(false)
          onRunPreset(sc)
        }}
        className="group h-8 px-3 rounded-[7px] bg-white hover:bg-[#F8FAFC] border border-[#E2E8F0] hover:border-[#94A3B8] text-[12.5px] font-medium text-[#334155] hover:text-[#0F172A] inline-flex items-center gap-2 transition-colors disabled:opacity-50 shadow-[0_1px_2px_rgba(15,23,42,0.03)]"
      >
        <span aria-hidden="true" className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotCls}`} />
        <span className="whitespace-nowrap">{sc.label}</span>
      </button>
    )
  }

  const renderComposerCard = (isHero: boolean) => (
    <div
      data-testid={isHero ? 'hero-composer-card' : 'docked-composer-card'}
      className="relative rounded-[12px] border border-[#CBD5E1] hover:border-[#94A3B8] focus-within:border-[#1D4ED8] focus-within:ring-[3px] focus-within:ring-[#1D4ED8]/10 bg-white transition-colors elevation-composer"
    >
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
        rows={isHero ? 3 : 2}
        placeholder={
          turns.length > 0
            ? '继续在同一会话内追问（自动携带多轮上下文与持久缩放因子，Enter 发送）'
            : '输入包含客户名称、财务预测、工艺配方或公开知识的提问，网关实时执行检测与保形还原（Enter 发送，Shift+Enter 换行）'
        }
        className="w-full px-4 pt-3 pb-1.5 bg-transparent text-[#0F172A] placeholder-[#64748B] text-[14px] leading-[1.65] focus:outline-none resize-none rounded-t-[12px]"
      />

      <div className="px-3 pb-2.5 pt-2 border-t border-[#F1F5F9] bg-[#FAFBFD]/70 rounded-b-[12px] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0 text-[12px]">
          {/* Permanent Preset Library Popover Trigger (works in both empty & multi-turn states) */}
          <div ref={presetMenuRef} className="relative shrink-0">
            <button
              type="button"
              data-testid="btn-more-presets"
              aria-expanded={moreMenuOpen}
              aria-haspopup="menu"
              disabled={running}
              onClick={() => setMoreMenuOpen((v) => !v)}
              className={`h-7 px-2.5 rounded-[6px] border inline-flex items-center gap-1.5 text-[12px] font-medium whitespace-nowrap transition-colors disabled:opacity-50 ${
                moreMenuOpen
                  ? 'bg-[#EFF6FF] border-[#93C5FD] text-[#1D4ED8]'
                  : 'bg-white border-[#E2E8F0] hover:border-[#CBD5E1] hover:bg-[#F8FAFC] text-[#334155] hover:text-[#0F172A]'
              }`}
            >
              <FlaskConical className="w-3.5 h-3.5 text-[#64748B] shrink-0" />
              <span>{turns.length > 0 ? '切换用例' : '示例用例'}</span>
              <ChevronDown
                className={`w-3.5 h-3.5 text-[#64748B] transition-transform duration-150 ${
                  moreMenuOpen ? 'rotate-180' : ''
                }`}
              />
            </button>

            {moreMenuOpen && (
              <div
                data-testid="more-presets-menu"
                role="menu"
                className="absolute left-0 bottom-[36px] z-30 w-[560px] max-w-[calc(100vw-3rem)] bg-white border border-[#CBD5E1] rounded-[10px] elevation-popover overflow-hidden animate-surface-in"
              >
                <div className="px-3.5 py-2 border-b border-[#F1F5F9] bg-[#F8FAFC] flex items-center justify-between text-[11.5px]">
                  <span className="font-semibold text-[#334155]">
                    测试场景库（{PRESET_SCENARIOS.length}）
                  </span>
                  <span className="text-[#64748B]">点击即触发本地检测</span>
                </div>
                <div className="p-2 grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-[380px] overflow-y-auto">
                  {PRESET_SCENARIOS.map((sc) => {
                    const tagCls =
                      sc.actionTag === 'BLOCK'
                        ? 'text-[#DC2626] bg-[#FEF2F2]'
                        : sc.actionTag === 'CLOAK'
                          ? 'text-[#1D4ED8] bg-[#EFF6FF]'
                          : 'text-[#0D9488] bg-[#F0FDFA]'
                    const itemTestId =
                      turns.length === 0 && primaryIds.has(sc.id)
                        ? `menu-preset-${sc.id}`
                        : `preset-${sc.id}`
                    const isCurrent = activePresetId === sc.id && turns.length > 0
                    return (
                      <button
                        key={sc.id}
                        type="button"
                        role="menuitem"
                        data-testid={itemTestId}
                        disabled={running}
                        onClick={() => {
                          setMoreMenuOpen(false)
                          onRunPreset(sc)
                        }}
                        className={`w-full px-3 py-2 rounded-[7px] border text-left transition-colors flex flex-col gap-1 ${
                          isCurrent
                            ? 'bg-[#EFF6FF]/60 border-[#BFDBFE]'
                            : 'bg-white border-[#F1F5F9] hover:border-[#CBD5E1] hover:bg-[#F8FAFC]'
                        }`}
                      >
                        <span className="flex items-center justify-between gap-2">
                          <span className="text-[12.5px] font-semibold text-[#0F172A] flex items-center gap-1.5 min-w-0 truncate">
                            <span className="truncate">{sc.label}</span>
                            {sc.sequence && (
                              <span className="text-[10.5px] font-normal text-[#64748B] shrink-0">
                                {sc.sequence.turns.length}轮
                              </span>
                            )}
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded-[4px] font-mono text-[10px] font-semibold shrink-0 leading-none ${tagCls}`}
                          >
                            {sc.actionTag}
                          </span>
                        </span>
                        <span className="text-[11.5px] text-[#64748B] leading-[1.45] line-clamp-2">
                          {CONCISE_CARD_SUMMARY[sc.id] ?? sc.summary}
                        </span>
                      </button>
                    )
                  })}
                </div>
              </div>
            )}
          </div>

          {turns.length > 0 ? (
            <button
              type="button"
              data-testid="btn-new-session"
              onClick={onResetSession}
              disabled={running}
              className="h-7 px-2 rounded-[6px] inline-flex items-center gap-1.5 text-[12px] font-medium text-[#475569] hover:text-[#0F172A] hover:bg-[#EEF2F6] transition-colors disabled:opacity-40 shrink-0"
              title="清空当前多轮对话并生成新的独立会话映射因子"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>开启新会话</span>
            </button>
          ) : onOpenUpstreamConfig ? (
            <button
              type="button"
              onClick={onOpenUpstreamConfig}
              className="h-7 px-2 rounded-[6px] inline-flex items-center gap-1.5 text-[#475569] hover:text-[#1D4ED8] hover:bg-[#EEF2F6]/70 transition-colors truncate"
            >
              {policy?.upstream_mode === 'live' && policy.has_live_api_key ? (
                <>
                  <span className="w-1.5 h-1.5 rounded-full bg-[#0D9488] shrink-0" />
                  <span className="font-mono text-[11.5px] text-[#334155] truncate">
                    {policy.upstream_model}
                  </span>
                </>
              ) : (
                <>
                  <Plug className="w-3.5 h-3.5 text-[#1D4ED8] shrink-0" />
                  <span>切换至实时模型</span>
                </>
              )}
            </button>
          ) : null}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {running ? (
            <button
              type="button"
              data-testid="btn-stop-stream"
              onClick={onStopStream}
              className="h-8 inline-flex items-center gap-1.5 px-3.5 rounded-[7px] bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] text-[#DC2626] text-[12.5px] font-medium transition-colors"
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
              className="h-8 inline-flex items-center gap-1.5 px-4 rounded-[7px] bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:bg-[#CBD5E1] disabled:text-white/90 disabled:cursor-not-allowed text-white text-[12.5px] font-medium transition-colors"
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
      {/* Left Intranet Domain Header */}
      <div className="h-12 bg-white border-b border-[#E2E7EE] px-5 xl:px-7 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="text-[13.5px] font-semibold text-[#0B1220] whitespace-nowrap">
            内网可信域
          </span>
          <span className="hidden sm:inline text-[12px] text-[#64748B] whitespace-nowrap">
            员工明文工作台
          </span>
          {turns.length > 0 && (
            <span
              data-testid="console-turn-count-badge"
              className="px-2 py-0.5 rounded-[4px] bg-[#EEF2F7] font-mono text-[11.5px] text-[#425066] tabular-nums whitespace-nowrap"
            >
              多轮会话 · {turns.length} 轮
            </span>
          )}
          {sequenceProgress && (
            <span className="text-[12px] text-[#1D4ED8] font-medium truncate hidden sm:inline">
              执行中：{sequenceProgress.label}（{sequenceProgress.current}/{sequenceProgress.total}）
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {onOpenLiveProof && (
            <button
              type="button"
              data-testid={turns.length === 0 ? 'btn-jump-live-proof' : undefined}
              onClick={onOpenLiveProof}
              className="hidden sm:inline-flex shrink-0 h-8 px-2.5 rounded-[6px] border border-[#E2E7EE] bg-white hover:bg-[#F6F8FB] text-[12px] font-medium text-[#425066] hover:text-[#1D4ED8] items-center gap-1 transition-colors"
            >
              <span>云端抓包基线</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Main Scrollable Intranet Canvas (safe right gutter for centered Prism Bridge Card) */}
      <div
        ref={scrollRef}
        className="flex-1 overflow-y-auto min-h-0 px-5 lg:pl-6 lg:pr-[82px] xl:pl-8 xl:pr-[88px] py-5"
      >
        <div className={`max-w-[740px] mx-auto ${turns.length === 0 ? 'min-h-full flex flex-col justify-center' : ''}`}>
          {turns.length === 0 ? (
            <div className="flex flex-col items-center text-center py-8 px-2">
              <div
                aria-hidden="true"
                className="w-10 h-10 rounded-[10px] border border-[#E2E8F0] bg-[#F8FAFC] flex items-center justify-center mb-4"
              >
                <svg viewBox="0 0 24 24" className="w-5 h-5" fill="none">
                  <path
                    d="M12 3.2L20.4 18.8H3.6L12 3.2Z"
                    stroke="#0F172A"
                    strokeWidth="1.7"
                    strokeLinejoin="round"
                  />
                  <path
                    d="M12 3.2L15.6 18.8H20.4L12 3.2Z"
                    fill="#1D4ED8"
                    fillOpacity="0.18"
                  />
                  <path d="M12 3.2L15.6 18.8" stroke="#1D4ED8" strokeWidth="1.3" />
                </svg>
              </div>
              <h1 className="text-[22px] xl:text-[24px] font-semibold text-[#0F172A] tracking-[-0.025em] leading-[1.3]">
                出域策略验证与安全对话
              </h1>
              <p className="text-[13.5px] text-[#64748B] leading-[1.65] mt-2 max-w-[480px]">
                输入任意业务提问或点选下方快捷场景；敏感内容仅在本地完成 403 阻断或保形脱敏，右侧实时镜像出域报文。
              </p>
            </div>
          ) : (
            <div className="space-y-3.5 pb-4">
              {turns.map((turn) => {
                const isSelected = turn.id === selectedTurnId
                const isCompactPastTurn = turns.length >= 2 && !isSelected
                const isShadowBypass = Boolean(
                  turn.inspect?.shadow_mode || turn.inspect?.mode === 'shadow',
                )
                const userAccentBarCls = isShadowBypass
                  ? 'border-l-[#D97706]'
                  : turn.inspect?.action === 'CLOAK'
                    ? 'border-l-[#1D4ED8]'
                    : turn.inspect?.action === 'BLOCK'
                      ? 'border-l-[#DC2626]'
                      : 'border-l-[#0D9488]'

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
                    className={`rounded-[8px] border transition-colors ${
                      isSelected
                        ? 'border-[#CBD5E1] bg-white elevation-card'
                        : 'border-[#E2E7EE] bg-white/75 hover:bg-white hover:border-[#CBD5E1]'
                    }`}
                  >
                    {isCompactPastTurn ? (
                      <div className="px-3.5 py-2.5 flex items-center justify-between gap-2 text-[12px] cursor-pointer">
                        <div className="flex items-center gap-2 min-w-0 flex-1">
                          <span className="font-mono font-semibold text-[#0B1220] tabular-nums shrink-0">
                            #{turn.turnNumber}
                          </span>
                          {turn.badge && (
                            <span className="px-1.5 py-0.5 rounded-[4px] bg-[#EEF2F7] text-[#425066] font-medium shrink-0">
                              {turn.badge}
                            </span>
                          )}
                          {turn.inspect && (
                            <span
                              className={`font-mono font-semibold text-[11px] shrink-0 ${
                                turn.inspect.action === 'BLOCK'
                                  ? 'text-[#DC2626]'
                                  : turn.inspect.action === 'CLOAK'
                                    ? 'text-[#1D4ED8]'
                                    : 'text-[#0D9488]'
                              }`}
                            >
                              {turn.inspect.action}
                            </span>
                          )}
                          {publicAnchorEscalated && (
                            <span
                              data-testid="turn-public-anchor-badge"
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[4px] bg-[#F0FDFA] border border-[#99F6E4] text-[#0F766E] font-medium shrink-0"
                            >
                              <ShieldCheck className="w-3 h-3 text-[#0D9488]" />
                              <span>已知明文公开锚点防护 · 自动升档 PAPILLON</span>
                            </span>
                          )}
                          {fpeCount > 0 && (
                            <span
                              data-testid="turn-fpe-badge"
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[4px] bg-[#EFF6FF] border border-[#BFDBFE] font-mono text-[#1D4ED8] shrink-0"
                            >
                              <KeyRound className="w-3 h-3" />
                              <span>Prϵϵmpt FPE ×{fpeCount}</span>
                            </span>
                          )}
                          {conformalSet.length > 0 && (
                            <span
                              data-testid="turn-conformal-badge"
                              className="hidden sm:inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[4px] bg-[#F6F8FB] border border-[#E2E7EE] font-mono text-[#425066] shrink-0"
                            >
                              <Layers className="w-3 h-3 text-[#1D4ED8]" />
                              <span>C(x)=[{conformalSet.join(',')}]</span>
                            </span>
                          )}
                          <span className="truncate text-[#425066] min-w-0">{turn.prompt}</span>
                        </div>
                        <div className="flex items-center gap-2.5 shrink-0">
                          {turn.traces.length > 0 && (
                            <span className="font-mono text-[#1D4ED8] tabular-nums">
                              已还原 {turn.traces.length} 处
                            </span>
                          )}
                          <span className="text-[#64748B] hover:text-[#1D4ED8] font-medium">
                            同步抓包
                          </span>
                        </div>
                      </div>
                    ) : (
                      <>
                        <div className="px-4 py-2.5 border-b border-[#EEF2F7] bg-[#FAFBFD] rounded-t-[8px] flex flex-wrap items-center justify-between gap-2 text-[12px]">
                          <div className="flex flex-wrap items-center gap-2 min-w-0">
                            <span className="font-mono font-semibold text-[#0B1220] tabular-nums">
                              #{turn.turnNumber}
                            </span>
                            {turn.badge && (
                              <span className="px-1.5 py-0.5 rounded-[4px] bg-white border border-[#E2E7EE] text-[#425066] font-medium">
                                {turn.badge}
                              </span>
                            )}
                            {turn.inspect && (
                              <span
                                className={`px-1.5 py-0.5 rounded-[4px] font-mono text-[11px] font-semibold leading-none ${
                                  turn.inspect.action === 'BLOCK'
                                    ? 'bg-[#FEF2F2] text-[#DC2626]'
                                    : turn.inspect.action === 'CLOAK'
                                      ? 'bg-[#EFF6FF] text-[#1D4ED8]'
                                      : 'bg-[#F0FDFA] text-[#0D9488]'
                                }`}
                              >
                                {turn.inspect.action}
                              </span>
                            )}
                            {turn.cloaked?.scale_factor != null &&
                              turn.cloaked.effective_profile !== 'tier_symbolic' && (
                                <span
                                  data-testid="turn-scale-factor"
                                  className="font-mono text-[#1D4ED8] font-medium tabular-nums"
                                >
                                  k={turn.cloaked.scale_factor.toFixed(4)}
                                </span>
                              )}
                            {budgetEscalated && (
                              <span
                                data-testid="turn-rootguard-badge"
                                className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[4px] bg-[#F0FDFA] border border-[#99F6E4] text-[#0F766E] font-medium"
                              >
                                <ShieldCheck className="w-3 h-3 text-[#0D9488]" />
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
                                className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[4px] bg-[#F0FDFA] border border-[#99F6E4] text-[#0F766E] font-medium"
                              >
                                <ShieldCheck className="w-3 h-3 text-[#0D9488]" />
                                <span>已知明文公开锚点防护 · 自动升档 PAPILLON</span>
                              </span>
                            )}
                            {fpeCount > 0 && (
                              <span
                                data-testid="turn-fpe-badge"
                                className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[4px] bg-[#EFF6FF] font-mono text-[#1D4ED8]"
                              >
                                <KeyRound className="w-3 h-3" />
                                <span>Prϵϵmpt FPE ×{fpeCount}</span>
                              </span>
                            )}
                            {conformalSet.length > 0 && (
                              <span
                                data-testid="turn-conformal-badge"
                                className="inline-flex items-center gap-1 font-mono text-[11.5px] text-[#526075]"
                              >
                                <Layers className="w-3 h-3 text-[#1D4ED8]" />
                                <span>C(x)=[{conformalSet.join(',')}]</span>
                              </span>
                            )}
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            <span className="font-mono text-[11.5px] text-[#64748B] hidden sm:inline">
                              {turn.sessionId}
                            </span>
                            <span className="text-[11.5px] font-medium text-[#1D4ED8]">
                              右侧同步镜像
                            </span>
                          </div>
                        </div>

                        <div className="p-4 space-y-3.5">
                          {/* User Prompt Block */}
                          <div
                            className={`bg-[#F6F8FB] border-l-[2.5px] rounded-r-[6px] px-3.5 py-2.5 transition-colors duration-200 ${userAccentBarCls}`}
                          >
                            <div className="flex items-center justify-between gap-2 mb-1">
                              <span className="text-[12px] font-medium text-[#526075]">
                                员工原始提问
                              </span>
                              {turn.inspect && turn.inspect.hits.length > 0 && (
                                <span className="text-[12px] font-mono text-[#526075] tabular-nums">
                                  命中 {turn.inspect.hits.length} 处特征
                                </span>
                              )}
                            </div>
                            <div
                              className={
                                turn.prompt.split('\n').length > 6
                                  ? 'max-h-[168px] overflow-y-auto pr-1'
                                  : ''
                              }
                            >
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
                              className="px-3.5 py-2.5 rounded-[6px] bg-[#FFFBEB] border border-[#FDE68A] text-[12.5px] text-[#92400E] flex items-start gap-2"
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
                            {turn.streamError && (
                              <div
                                role="alert"
                                data-testid="console-stream-error"
                                className="border border-[#FECACA] rounded-[6px] overflow-hidden bg-white"
                              >
                                <div className="bg-[#FEF2F2] border-b border-[#FECACA] px-4 py-2.5 flex items-center justify-between gap-2">
                                  <div className="flex items-center gap-2 text-[#991B1B] font-semibold text-[13.5px]">
                                    <XCircle className="w-4 h-4 text-[#DC2626] shrink-0" />
                                    <span>网关流式请求失败</span>
                                  </div>
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation()
                                      onRunInspection(turn.prompt, null)
                                    }}
                                    className="h-7 px-2.5 rounded-[5px] bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[#DC2626] text-[12px] font-medium"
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
                                    className="border border-[#FECACA] rounded-[6px] overflow-hidden bg-white"
                                  >
                                    <div className="bg-[#FEF2F2] border-b border-[#FECACA] px-4 py-2.5 flex items-center justify-between gap-2">
                                      <div className="flex items-center gap-2 text-[#991B1B] font-semibold text-[13.5px]">
                                        <XCircle className="w-4 h-4 text-[#DC2626] shrink-0" />
                                        <span>上游大模型返回异常（upstream_error）</span>
                                      </div>
                                      {turn.upstreamError.code && (
                                        <span className="font-mono text-[12px] text-[#DC2626] bg-white border border-[#FECACA] px-2 py-0.5 rounded-[4px]">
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
                                    className="px-3.5 py-2.5 rounded-[6px] bg-[#FFFBEB] border border-[#FDE68A] text-[12.5px] text-[#92400E] flex items-start gap-2"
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
                                      <span className="text-[12.5px] font-semibold text-[#0B1220]">
                                        {turn.inspect?.action === 'CLOAK'
                                          ? '网关逆还原回复'
                                          : isShadowBypass
                                            ? '影子旁路直通回复'
                                            : '云端直通回复'}
                                      </span>
                                      <div className="flex flex-wrap items-center gap-2 text-[12px]">
                                        {turn.stoppedByUser && (
                                          <span
                                            data-testid="stream-stopped-badge"
                                            className="font-medium text-[#92400E] bg-[#FFFBEB] border border-[#FDE68A] px-2 py-0.5 rounded-[4px]"
                                          >
                                            已手动停止生成
                                          </span>
                                        )}
                                        {turn.doneInfo?.upstream_ms != null && !turn.running && (
                                          <span
                                            title="外部云端大模型推理往返耗时（独立于本地 <100 ms 入口检测延迟）"
                                            className="font-mono text-[#64748B] tabular-nums"
                                          >
                                            上游 {(turn.doneInfo.upstream_ms / 1000).toFixed(1)} s
                                          </span>
                                        )}
                                        {turn.traces.length > 0 && (
                                          <span
                                            data-testid="restore-count-badge"
                                            className="font-mono font-medium text-[#1D4ED8] bg-[#EFF6FF] px-2 py-0.5 rounded-[4px] tabular-nums"
                                          >
                                            已逆还原 {turn.traces.length} 处
                                          </span>
                                        )}
                                        {!turn.running &&
                                          turn.inspect?.action === 'CLOAK' &&
                                          turn.doneInfo?.restore_verification && (
                                            <span
                                              data-testid="restore-verification-badge"
                                              className={`inline-flex items-center gap-1 font-medium px-2 py-0.5 rounded-[4px] ${
                                                turn.doneInfo.restore_verification.verified
                                                  ? 'bg-[#F0FDFA] text-[#0D9488]'
                                                  : 'bg-[#FEF2F2] text-[#DC2626]'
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
                                                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                                                  <span>还原校验通过 · 0 残留</span>
                                                </>
                                              ) : (
                                                <>
                                                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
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
                                      theme="light"
                                      activeOriginal={isSelected ? activeOriginal : null}
                                      activeIndex={isSelected ? activeMappingIndex : null}
                                    />

                                    <TurnFormulaTable traces={turn.traces} />
                                  </div>
                                ) : turn.running ? (
                                  <div className="py-3 flex items-center gap-2 text-[13px] text-[#425066]">
                                    <span className="w-1.5 h-1.5 rounded-full bg-[#1D4ED8]" />
                                    <span>正在执行本地检测与流式代理...</span>
                                  </div>
                                ) : turn.stoppedByUser ? (
                                  <div className="py-2 text-[12.5px] text-[#64748B]">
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

      {/* ALWAYS Bottom-Docked Composer + Empty-State Quick Chips + Whisper Status Line */}
      <div
        className={`px-5 lg:pl-6 lg:pr-[82px] xl:pl-8 xl:pr-[88px] pb-3.5 shrink-0 bg-white ${
          turns.length > 0 ? 'pt-3 border-t border-[#E2E8F0]' : 'pt-1'
        }`}
      >
        <div className="max-w-[740px] mx-auto">
          {turns.length === 0 && (
            <div className="flex flex-wrap items-center justify-center gap-2 mb-3">
              {PRIMARY_PRESET_SCENARIOS.map((sc) => renderQuickChip(sc))}
            </div>
          )}

          {renderComposerCard(turns.length === 0)}

          <div
            data-testid="console-status-line"
            className="mt-2 px-1 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-[11.5px] text-[#64748B]"
          >
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 min-w-0">
              <span className={`font-medium ${activeModeAccent}`}>{activeModeLabel}</span>
              <span aria-hidden="true" className="text-[#CBD5E1]">·</span>
              <span className="font-mono text-[11px] truncate max-w-[160px]" title={activePackLabel}>
                {activePackLabel}
              </span>
              <span aria-hidden="true" className="text-[#CBD5E1]">·</span>
              <span className="font-mono text-[11px] tabular-nums">
                {policy?.fpe_enabled === false ? 'RootGuard' : 'FPE'} · α={(policy?.conformal_risk_alpha ?? 0.05).toFixed(2)}
              </span>
              {auditMetrics && auditMetrics.p95_detect_ms > 0 && (
                <>
                  <span aria-hidden="true" className="text-[#CBD5E1]">·</span>
                  <span className="font-mono text-[11px] text-[#0D9488] tabular-nums">
                    P95 {auditMetrics.p95_detect_ms.toFixed(1)} ms
                  </span>
                </>
              )}
            </div>
            <span className="hidden sm:inline text-[11px] text-[#94A3B8] shrink-0">
              本地检测与脱敏 · 映射密库不离境
            </span>
          </div>
        </div>
      </div>
    </section>
  )
})
