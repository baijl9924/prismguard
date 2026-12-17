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
  const headerMoreMenuRef = useRef<HTMLDivElement | null>(null)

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
    if (!moreMenuOpen || turns.length === 0) return
    const handlePointerDown = (ev: MouseEvent) => {
      if (headerMoreMenuRef.current && !headerMoreMenuRef.current.contains(ev.target as Node)) {
        setMoreMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', handlePointerDown)
    return () => document.removeEventListener('mousedown', handlePointerDown)
  }, [moreMenuOpen, turns.length])

  const activeScenario = PRESET_SCENARIOS.find((sc) => sc.id === activePresetId)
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

  const renderScenarioCard = (sc: PresetScenario, compact = false) => {
    const accentStripe =
      sc.actionTag === 'BLOCK'
        ? 'bg-[#DC2626]'
        : sc.actionTag === 'CLOAK'
          ? 'bg-[#1D4ED8]'
          : 'bg-[#0D9488]'
    const tagText =
      sc.actionTag === 'BLOCK'
        ? 'text-[#DC2626]'
        : sc.actionTag === 'CLOAK'
          ? 'text-[#1D4ED8]'
          : 'text-[#0D9488]'

    return (
      <button
        key={sc.id}
        type="button"
        data-testid={`preset-${sc.id}`}
        disabled={running}
        onClick={() => {
          setMoreMenuOpen(false)
          onRunPreset(sc)
        }}
        className={`group relative text-left bg-white hover:bg-[#FAFBFD] border border-[#E2E7EE] hover:border-[#94A3B8] rounded-[8px] transition-colors disabled:opacity-50 overflow-hidden elevation-card ${
          compact ? 'px-3.5 py-2.5' : 'px-3.5 py-3'
        }`}
      >
        <span
          aria-hidden="true"
          className={`absolute left-0 top-2.5 bottom-2.5 w-[2.5px] rounded-r-full ${accentStripe} opacity-75 group-hover:opacity-100 transition-opacity`}
        />
        <div className="pl-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1 text-[13.5px] font-semibold text-[#0B1220] group-hover:text-[#1D4ED8] transition-colors">
              <span>{sc.label}</span>
              <ArrowUpRight className="w-3.5 h-3.5 opacity-0 group-hover:opacity-100 transition-opacity duration-150 shrink-0" />
            </span>
            <span className={`font-mono text-[11px] font-semibold tracking-[0.04em] shrink-0 ${tagText}`}>
              {sc.actionTag}
            </span>
          </div>
          <p className="mt-1 text-[12px] text-[#425066] leading-[1.5]">
            {CONCISE_CARD_SUMMARY[sc.id] ?? sc.summary}
          </p>
        </div>
      </button>
    )
  }

  const renderComposerCard = (isHero: boolean) => (
    <div
      data-testid={isHero ? 'hero-composer-card' : 'docked-composer-card'}
      className={`rounded-[10px] border border-[#CBD5E1] hover:border-[#94A3B8] focus-within:border-[#1D4ED8] focus-within:ring-[3px] focus-within:ring-[#1D4ED8]/12 bg-white transition-colors overflow-hidden ${
        isHero ? 'elevation-composer' : 'elevation-card'
      }`}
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
            ? '继续在同一会话内追问（自动携带多轮 history 与持久 4 位缩放因子 k，Enter 发送）'
            : '输入包含客户名称、财务预测、工艺配方或公开代码/名企知识的提问，网关将实时执行检测与保形还原（Enter 发送，Shift+Enter 换行）'
        }
        className={`w-full px-4 bg-transparent text-[#0B1220] placeholder-[#64748B] leading-[1.65] focus:outline-none resize-none ${
          isHero ? 'pt-3.5 pb-1.5 text-[14.5px]' : 'pt-2.5 pb-1 text-[14px]'
        }`}
      />

      <div className="px-4 pb-3 pt-1.5 border-t border-[#F1F5F9] bg-[#FAFBFD]/65 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-3 min-w-0 text-[12px]">
          {turns.length > 0 ? (
            <button
              type="button"
              data-testid="btn-new-session"
              onClick={onResetSession}
              disabled={running}
              className="h-7 px-2 -ml-1 rounded-[5px] inline-flex items-center gap-1.5 text-[12px] font-medium text-[#425066] hover:text-[#0B1220] hover:bg-[#EEF2F7] transition-colors disabled:opacity-40 shrink-0"
              title="清空当前多轮对话并生成新的独立会话映射因子"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>开启新会话</span>
            </button>
          ) : (
            <>
              <span className={`font-medium shrink-0 ${activeModeAccent}`}>{activeModeLabel}</span>
              <span className="h-3 w-px bg-[#DCE3EC] shrink-0" aria-hidden="true" />
              {onOpenUpstreamConfig ? (
                <button
                  type="button"
                  onClick={onOpenUpstreamConfig}
                  className="inline-flex items-center gap-1.5 text-[#425066] hover:text-[#1D4ED8] transition-colors truncate"
                >
                  {policy?.upstream_mode === 'live' && policy.has_live_api_key ? (
                    <>
                      <span className="w-1.5 h-1.5 rounded-full bg-[#0D9488] shrink-0" />
                      <span>实时通道</span>
                      <span className="font-mono text-[#0B1220]">{policy.upstream_model}</span>
                    </>
                  ) : (
                    <>
                      <Plug className="w-3.5 h-3.5 text-[#1D4ED8] shrink-0" />
                      <span>切换至实时模型</span>
                    </>
                  )}
                </button>
              ) : (
                <span className="text-[#64748B] truncate">
                  {policy?.upstream_mode === 'live'
                    ? `生产上游 · ${policy.upstream_model || 'Live'}`
                    : '敏感原值 0 字节外发'}
                </span>
              )}
            </>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {running ? (
            <button
              type="button"
              data-testid="btn-stop-stream"
              onClick={onStopStream}
              className="h-8 inline-flex items-center gap-1.5 px-3.5 rounded-[6px] bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] text-[#DC2626] text-[12.5px] font-medium transition-colors"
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
              className="h-8 inline-flex items-center gap-1.5 px-4 rounded-[6px] bg-[#0B1220] hover:bg-[#1D4ED8] disabled:bg-[#94A3B8]/55 disabled:cursor-not-allowed text-white text-[12.5px] font-medium transition-colors"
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
      className="w-full lg:w-[calc(var(--console-left-w,56%)-52px)] lg:basis-[calc(var(--console-left-w,56%)-52px)] lg:grow-0 lg:shrink-0 min-w-0 flex flex-col bg-[#F6F8FB] min-h-0 flex-1"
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
          {turns.length > 0 && (
            <div ref={headerMoreMenuRef} className="relative shrink-0">
              <button
                type="button"
                data-testid="btn-more-presets"
                aria-expanded={moreMenuOpen}
                disabled={running}
                onClick={() => setMoreMenuOpen((v) => !v)}
                className={`h-8 inline-flex items-center gap-1.5 px-2.5 rounded-[6px] border text-[12px] font-medium whitespace-nowrap transition-colors disabled:opacity-50 ${
                  activeScenario || moreMenuOpen
                    ? 'bg-[#F6F8FB] border-[#1D4ED8] text-[#0B1220]'
                    : 'bg-white border-[#E2E7EE] hover:border-[#CBD5E1] text-[#425066] hover:text-[#0B1220]'
                }`}
              >
                <span>{activeScenario ? activeScenario.label : '切换用例'}</span>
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
                  className="absolute right-0 top-[38px] z-30 w-[316px] bg-white border border-[#CBD5E1] rounded-[8px] elevation-popover py-1.5 animate-surface-in"
                >
                  {PRESET_SCENARIOS.map((sc) => {
                    const tagCls =
                      sc.actionTag === 'BLOCK'
                        ? 'text-[#DC2626]'
                        : sc.actionTag === 'CLOAK'
                          ? 'text-[#1D4ED8]'
                          : 'text-[#0D9488]'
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
                        className="w-full px-3.5 py-2 text-left hover:bg-[#F6F8FB] transition-colors flex flex-col gap-0.5"
                      >
                        <span className="flex items-center justify-between gap-2">
                          <span className="text-[12.5px] font-semibold text-[#0B1220]">
                            {sc.label}
                          </span>
                          <span className={`font-mono text-[10.5px] font-semibold shrink-0 ${tagCls}`}>
                            {sc.actionTag}
                          </span>
                        </span>
                        <span className="text-[11.5px] text-[#64748B] leading-snug">
                          {CONCISE_CARD_SUMMARY[sc.id] ?? sc.summary}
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
              className="hidden sm:inline-flex shrink-0 h-8 px-2.5 rounded-[6px] border border-[#E2E7EE] bg-white hover:bg-[#F6F8FB] text-[12px] font-medium text-[#425066] hover:text-[#1D4ED8] items-center gap-1 transition-colors"
            >
              <span>云端抓包基线</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Main Scrollable Intranet Canvas */}
      <div ref={scrollRef} className="flex-1 overflow-y-auto min-h-0 px-5 xl:px-7 py-5">
        <div className="max-w-[740px] mx-auto">
          {turns.length === 0 ? (
            <div className="space-y-5">
              {/* Sharp Operational Heading */}
              <div>
                <h1 className="text-[22px] xl:text-[24px] font-semibold text-[#0B1220] tracking-[-0.025em] leading-[1.25]">
                  出域策略验证与流量透视
                </h1>
                <p className="text-[13px] text-[#425066] leading-[1.6] mt-1.5">
                  左侧输入员工明文提问，经中央棱镜实时执行 L0/L1/L2 判决与保形脱敏，右侧同步镜像公网出域密文。
                </p>
              </div>

              {/* Hero Prompt Composer */}
              {renderComposerCard(true)}

              {/* Standard Policy Verification Suite */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold text-[#0B1220]">
                    一键验证场景
                  </span>
                  <button
                    type="button"
                    data-testid="btn-more-presets"
                    aria-expanded={moreMenuOpen}
                    disabled={running}
                    onClick={() => setMoreMenuOpen((v) => !v)}
                    className="inline-flex items-center gap-1 text-[12px] font-medium text-[#425066] hover:text-[#1D4ED8] transition-colors disabled:opacity-50"
                  >
                    <span>
                      {moreMenuOpen
                        ? '收起专项用例'
                        : `展开更多专项用例 (${MORE_PRESET_SCENARIOS.length})`}
                    </span>
                    <ChevronDown
                      className={`w-3.5 h-3.5 transition-transform duration-150 ${
                        moreMenuOpen ? 'rotate-180' : ''
                      }`}
                    />
                  </button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {PRIMARY_PRESET_SCENARIOS.map((sc) => renderScenarioCard(sc))}
                </div>

                {/* Inline Expandable Extra Scenarios — never obscures primary cards */}
                {moreMenuOpen && (
                  <div
                    data-testid="more-presets-menu"
                    className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-0.5 animate-surface-in"
                  >
                    {MORE_PRESET_SCENARIOS.map((sc) => renderScenarioCard(sc, true))}
                  </div>
                )}
              </div>

              {/* Unified Compact Operational Posture + Proxy Endpoints Card */}
              <div className="bg-white border border-[#E2E7EE] rounded-[8px] overflow-hidden elevation-card">
                <div
                  data-testid="console-gateway-posture"
                  className="grid grid-cols-2 xl:grid-cols-4 divide-y xl:divide-y-0 xl:divide-x divide-[#EEF2F7]"
                >
                  <div className="px-3.5 py-2.5 min-w-0 border-r xl:border-r-0 border-[#EEF2F7]">
                    <div className="text-[11.5px] text-[#64748B]">防护模式</div>
                    <div className="mt-0.5 text-[13px] font-semibold text-[#0B1220]">
                      {activeModeLabel}
                    </div>
                    <div
                      className="mt-0.5 font-mono text-[11px] text-[#526075] truncate"
                      title={activePackLabel}
                    >
                      {activePackLabel}
                    </div>
                  </div>

                  <div className="px-3.5 py-2.5 min-w-0">
                    <div className="text-[11.5px] text-[#64748B]">审计流量</div>
                    <div className="mt-0.5 font-mono text-[13px] font-semibold text-[#0B1220] tabular-nums">
                      {auditMetrics
                        ? `${auditMetrics.total_requests} 次`
                        : recentLogCount > 0
                          ? `${recentLogCount} 条`
                          : '0 次'}
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-[#526075] tabular-nums truncate">
                      {auditMetrics && auditMetrics.total_requests > 0
                        ? `拦 ${auditMetrics.block_count} · 脱 ${auditMetrics.cloak_count} · 放 ${auditMetrics.pass_count}`
                        : 'SHA-256 链就绪'}
                    </div>
                  </div>

                  <div className="px-3.5 py-2.5 min-w-0 border-r xl:border-r-0 border-[#EEF2F7]">
                    <div className="text-[11.5px] text-[#64748B]">共形与预算</div>
                    <div className="mt-0.5 text-[13px] font-semibold text-[#0B1220] truncate">
                      {policy?.fpe_enabled === false ? 'RootGuard' : 'FPE · RootGuard'}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#526075] tabular-nums truncate">
                      α={(policy?.conformal_risk_alpha ?? 0.05).toFixed(2)} · 限{' '}
                      {policy?.cross_session_budget_limit ?? 3}
                    </div>
                  </div>

                  <div className="px-3.5 py-2.5 min-w-0">
                    <div className="text-[11.5px] text-[#64748B]">推理通道</div>
                    <div className="mt-0.5 text-[13px] font-semibold text-[#0B1220] truncate">
                      {policy?.upstream_mode === 'live'
                        ? policy.upstream_model || '生产上游'
                        : '离线验证'}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#0D9488] tabular-nums truncate">
                      {auditMetrics && auditMetrics.p95_detect_ms > 0
                        ? `P95 ${auditMetrics.p95_detect_ms.toFixed(1)} ms`
                        : 'SLO <100 ms'}
                    </div>
                  </div>
                </div>

                {/* Integrated Proxy Endpoints Strip */}
                <div className="px-3.5 py-2 bg-[#FAFBFD] border-t border-[#EEF2F7] flex flex-wrap items-center justify-between gap-2 text-[12px]">
                  <div className="flex flex-wrap items-center gap-1 min-w-0">
                    <span className="text-[#64748B] font-medium mr-1">代理端点</span>
                    {['/v1/chat/completions', '/v1/responses', '/v1/messages', '/mcp'].map((ep) => {
                      const isCopied = copiedEndpoint === ep
                      return (
                        <button
                          key={ep}
                          type="button"
                          onClick={() => void handleCopyEndpoint(ep)}
                          title={`点击复制 ${ep}`}
                          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[4px] font-mono text-[11px] text-[#425066] hover:text-[#1D4ED8] hover:bg-white border border-transparent hover:border-[#E2E7EE] transition-colors"
                        >
                          <span>{ep}</span>
                          {isCopied && <Check className="w-3 h-3 text-[#0D9488] shrink-0" />}
                        </button>
                      )
                    })}
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    {onOpenPolicy && (
                      <button
                        type="button"
                        onClick={onOpenPolicy}
                        className="text-[12px] font-medium text-[#425066] hover:text-[#1D4ED8] inline-flex items-center gap-0.5 transition-colors"
                      >
                        <span>规则词库</span>
                        <ArrowUpRight className="w-3 h-3" />
                      </button>
                    )}
                    {onOpenIntegrations && (
                      <button
                        type="button"
                        onClick={onOpenIntegrations}
                        className="text-[12px] font-medium text-[#1D4ED8] hover:text-[#1E40AF] inline-flex items-center gap-0.5 transition-colors"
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

      {/* Bottom Pinned Multi-Turn Composer */}
      {turns.length > 0 && (
        <div className="border-t border-[#E2E7EE] bg-white px-5 xl:px-7 py-3 shrink-0">
          <div className="max-w-[740px] mx-auto">{renderComposerCard(false)}</div>
        </div>
      )}
    </section>
  )
})
