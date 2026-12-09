import React, { useMemo, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Eye,
  Play,
  RotateCcw,
  Send,
  ShieldAlert,
  Square,
  XCircle,
} from 'lucide-react'
import {
  CloakMappingItem,
  ConsoleDonePayload,
  InspectResult,
  NumericCloakProfile,
  RestoreTrace,
} from '../../types'
import { RichTraceMarkdown } from '../RichTraceMarkdown'
import { BlockIncidentCard } from './BlockEvidenceCard'
import { PromptWithInlineHighlights } from './PromptHighlights'
import { PRESET_SCENARIOS } from './presets'

interface Props {
  activePrompt: string
  activePresetId: string | null
  composerText: string
  running: boolean
  stoppedByUser: boolean
  inspect: InspectResult | null
  mappings: CloakMappingItem[]
  blockedReason: string | null
  streamError: string | null
  upstreamError: { code?: string; message: string } | null
  doneInfo: ConsoleDonePayload | null
  restoredReply: string
  traces: RestoreTrace[]
  activeOriginal: string | null
  activeMappingIndex: number | null
  numericProfile: NumericCloakProfile
  sessionId: string
  onComposerChange: (val: string) => void
  onRunInspection: (overridePrompt?: string, presetId?: string | null) => void
  onStopStream: () => void
  onResetSession: () => void
  onNumericProfileChange: (next: NumericCloakProfile) => void
  onHoverOriginal: (orig: string | null) => void
  onToggleOriginal: (orig: string) => void
}

export const ConsoleLeftStreamPane = React.memo(function ConsoleLeftStreamPane({
  activePrompt,
  activePresetId,
  composerText,
  running,
  stoppedByUser,
  inspect,
  mappings,
  blockedReason,
  streamError,
  upstreamError,
  doneInfo,
  restoredReply,
  traces,
  activeOriginal,
  activeMappingIndex,
  numericProfile,
  sessionId,
  onComposerChange,
  onRunInspection,
  onStopStream,
  onResetSession,
  onNumericProfileChange,
  onHoverOriginal,
  onToggleOriginal,
}: Props) {
  const [proofExpanded, setProofExpanded] = useState(false)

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

  const isShadowBypass = Boolean(inspect?.shadow_mode || inspect?.mode === 'shadow')

  const userAccentBarCls = isShadowBypass
    ? 'border-l-[#D97706]'
    : inspect?.action === 'CLOAK'
      ? 'border-l-[#1B4FD8]'
      : inspect?.action === 'BLOCK'
        ? 'border-l-[#C81E1E]'
        : 'border-l-[#94A3B8]'

  const symbolicIgnored =
    doneInfo?.upstream_status === 'symbolic_slot_ignored' ||
    (Array.isArray(doneInfo?.symbolic_slots_missing) &&
      doneInfo.symbolic_slots_missing.length > 0)

  return (
    <section className="w-full lg:w-[58%] min-w-0 flex flex-col bg-white min-h-0 flex-1 lg:flex-initial">
      {/* Top Quiet Prompt Example Strip */}
      <div className="h-12 bg-[#F9FAFB] border-b border-[#E4E7EC] px-4 lg:px-5 xl:px-8 flex items-center gap-2 shrink-0 overflow-x-auto">
        {PRESET_SCENARIOS.map((sc) => {
          const isActive = activePresetId === sc.id
          return (
            <button
              key={sc.id}
              type="button"
              data-testid={`preset-${sc.id}`}
              onClick={() => {
                setProofExpanded(false)
                onRunInspection(sc.prompt, sc.id)
              }}
              disabled={running}
              className={`h-8 inline-flex items-center gap-1.5 px-2.5 rounded-md border text-[12.5px] xl:text-[13px] font-medium whitespace-nowrap shrink-0 transition-colors disabled:opacity-50 ${
                isActive
                  ? 'bg-white border-[#1B4FD8] text-[#111827]'
                  : 'bg-white border-[#E4E7EC] text-[#475467] hover:border-[#D0D5DD] hover:text-[#111827]'
              }`}
            >
              <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${sc.dotColor}`} />
              <span>{sc.label}</span>
            </button>
          )
        })}
      </div>

      {/* Left Domain Subheader */}
      <div className="h-9 bg-white border-b border-[#E4E7EC] px-4 lg:px-5 xl:px-8 flex items-center justify-between gap-3 shrink-0">
        <span className="text-[13px] font-semibold text-[#111827]">内网真实域</span>
        <span className="text-[12px] text-[#475467] truncate">员工真实输入与逆还原结果</span>
      </div>

      {/* Center Scrollable Conversation Document Canvas */}
      <div className="flex-1 overflow-y-auto min-h-0 px-4 lg:pl-5 lg:pr-[76px] xl:pl-8 xl:pr-[86px] py-5">
        <div className="max-w-[760px]">
          {!activePrompt ? (
            <div className="pt-4 pb-6">
              <h1 className="text-[22px] font-semibold text-[#111827] tracking-[-0.02em] leading-snug">
                原始敏感值不出内网，模型推理直连云端
              </h1>
              <p className="text-[14px] text-[#475467] leading-[1.65] mt-2.5 max-w-[62ch]">
                在 LLM 请求入口执行本地纯 CPU 分层检测（常规 P95 &lt;15 ms，红线 100 ms），按风险自动分流为阻断、保形脱敏或透明放行。
              </p>

              {/* Concise 3-Action Decision Matrix (replaces duplicate preset list) */}
              <div className="mt-6 grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="p-3.5 rounded-md border border-[#FECACA] bg-[#FEF2F2]/60">
                  <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[#C81E1E]">
                    <span className="w-2 h-2 rounded-full bg-[#C81E1E]" />
                    <span>BLOCK · 入口熔断</span>
                  </div>
                  <p className="mt-1.5 text-[12px] text-[#475467] leading-relaxed">
                    工艺配方、物理极限与高熵密钥在入口 HTTP 403 拦截，上游 0 字节外发。
                  </p>
                </div>
                <div className="p-3.5 rounded-md border border-[#BFDBFE] bg-[#EFF4FF]/60">
                  <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[#1B4FD8]">
                    <span className="w-2 h-2 rounded-full bg-[#1B4FD8]" />
                    <span>CLOAK · 保形还原</span>
                  </div>
                  <p className="mt-1.5 text-[12px] text-[#475467] leading-relaxed">
                    客户实体与线性财务值会话级等比缩放或符号委派，流式返回自动逆还原并自检。
                  </p>
                </div>
                <div className="p-3.5 rounded-md border border-[#BBF7D0] bg-[#F0FDF4]/60">
                  <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[#0F766E]">
                    <span className="w-2 h-2 rounded-full bg-[#0F766E]" />
                    <span>PASS · 公开透传</span>
                  </div>
                  <p className="mt-1.5 text-[12px] text-[#475467] leading-relaxed">
                    公开学术论文、行业科普与公开实体白名单直接透传，避免一刀切误杀。
                  </p>
                </div>
              </div>

              {/* Single Unmistakable Primary Action CTA */}
              <div className="mt-6 pt-5 border-t border-[#E4E7EC] flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  data-testid="btn-run-default-demo"
                  onClick={() => {
                    const sc = PRESET_SCENARIOS[0]
                    if (sc) {
                      setProofExpanded(false)
                      onRunInspection(sc.prompt, sc.id)
                    }
                  }}
                  className="h-9 px-4 rounded-md bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[13px] font-medium inline-flex items-center gap-2 transition-colors"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>一键运行典型财务脱敏与还原</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const sc = PRESET_SCENARIOS[1]
                    if (sc) {
                      setProofExpanded(false)
                      onRunInspection(sc.prompt, sc.id)
                    }
                  }}
                  className="h-9 px-3.5 rounded-md bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[#C81E1E] text-[13px] font-medium inline-flex items-center gap-1.5 transition-colors"
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>测试核心工艺 403 熔断</span>
                </button>
                <span className="text-[12px] text-[#667085]">
                  或直接点击上方 5 个场景标签 / 在下方输入任意提示词
                </span>
              </div>
            </div>
          ) : (
            <div className="space-y-5 pb-3">
              <div
                className={`bg-[#F8FAFC] border-l-2 rounded-r-md px-4 py-3.5 transition-colors duration-200 ${userAccentBarCls}`}
              >
                <div className="flex items-center justify-between gap-2 mb-2">
                  <span className="text-[12px] font-medium text-[#475467]">员工原始提问</span>
                  {inspect && inspect.hits.length > 0 && (
                    <span className="text-[12px] font-mono text-[#475467] tabular-nums">
                      命中 {inspect.hits.length} 处特征
                    </span>
                  )}
                </div>
                <PromptWithInlineHighlights
                  text={activePrompt}
                  hits={inspect?.hits || []}
                  mappings={mappings}
                  activeOriginal={activeOriginal}
                  activeIndex={activeMappingIndex}
                  onHoverOriginal={onHoverOriginal}
                  onToggleOriginal={onToggleOriginal}
                />
              </div>

              {isShadowBypass && inspect && (
                <div
                  data-testid="shadow-mode-banner"
                  className="px-3.5 py-2.5 rounded-md bg-[#FFFBEB] border border-[#FDE68A] text-[12.5px] text-[#92400E] flex items-start gap-2"
                >
                  <Eye className="w-4 h-4 text-[#B45309] shrink-0 mt-0.5" />
                  <div className="leading-relaxed">
                    <strong>影子审计模式（Shadow Bypass）：</strong>
                    已完成本地全量检测并写入审计留痕，但本次请求按影子策略 100% 透传未拦截或改写。
                    {inspect.shadow_would_action && (
                      <span className="ml-1.5 font-mono font-semibold text-[#B45309]">
                        [拦截态预计判决：{inspect.shadow_would_action}]
                      </span>
                    )}
                  </div>
                </div>
              )}

              <div data-testid="employee-reply-panel" className="space-y-3">
                {/* HTTP / Network / Stream-level Error Card */}
                {streamError && (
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
                        onClick={() => onRunInspection(activePrompt, activePresetId)}
                        className="h-7 px-2.5 rounded bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[#C81E1E] text-[12px] font-medium"
                      >
                        重新发送
                      </button>
                    </div>
                    <div className="px-4 py-3 text-[13px] text-[#7F1D1D] font-mono break-words">
                      {streamError}
                    </div>
                  </div>
                )}

                {blockedReason ? (
                  <BlockIncidentCard
                    activePrompt={activePrompt}
                    inspect={inspect}
                    blockedReason={blockedReason}
                    onSafeRewrite={(prompt) => {
                      setProofExpanded(false)
                      onRunInspection(prompt, null)
                    }}
                    onLoadDraftToComposer={(draft) => onComposerChange(draft)}
                  />
                ) : (
                  <>
                    {/* Upstream Model Error Card (consumed from SSE `upstream_error` / `done`) */}
                    {upstreamError && (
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
                          {upstreamError.code && (
                            <span className="font-mono text-[11.5px] text-[#C81E1E] bg-white border border-[#FECACA] px-2 py-0.5 rounded">
                              {upstreamError.code}
                            </span>
                          )}
                        </div>
                        <div className="px-4 py-3 text-[12.5px] text-[#7F1D1D] leading-relaxed break-words">
                          {upstreamError.message}
                        </div>
                      </div>
                    )}

                    {/* Symbolic Slot Ignored Warning Banner (consumed from SSE `done`) */}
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
                          {doneInfo?.symbolic_slots_missing &&
                          doneInfo.symbolic_slots_missing.length > 0 ? (
                            <>
                              （缺失：
                              <span className="font-mono font-semibold">
                                {doneInfo.symbolic_slots_missing.join(', ')}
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

                    {restoredReply ? (
                      <div>
                        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                          <span className="text-[12px] font-medium text-[#475467]">
                            {inspect?.action === 'CLOAK'
                              ? '网关逆还原回复'
                              : isShadowBypass
                                ? '影子旁路直通回复'
                                : '云端直通回复'}
                          </span>
                          <div className="flex items-center gap-2">
                            {stoppedByUser && (
                              <span
                                data-testid="stream-stopped-badge"
                                className="text-[11.5px] font-medium text-[#92400E] bg-[#FFFBEB] border border-[#FDE68A] px-2 py-0.5 rounded"
                              >
                                已手动停止生成
                              </span>
                            )}
                            {doneInfo?.upstream_ms != null && !running && (
                              <span
                                title="外部云端大模型推理往返耗时（独立于本地 <100 ms 入口检测延迟）"
                                className="text-[11.5px] font-mono text-[#667085] tabular-nums"
                              >
                                上游生成 {(doneInfo.upstream_ms / 1000).toFixed(1)} s
                              </span>
                            )}
                            {traces.length > 0 && (
                              <span
                                data-testid="restore-count-badge"
                                className="text-[12px] font-mono font-medium text-[#1B4FD8] bg-[#EFF4FF] border border-[#BFDBFE] px-2 py-0.5 rounded tabular-nums"
                              >
                                已逆还原 {traces.length} 处
                              </span>
                            )}
                            {!running &&
                              inspect?.action === 'CLOAK' &&
                              doneInfo?.restore_verification && (
                                <span
                                  data-testid="restore-verification-badge"
                                  className={`inline-flex items-center gap-1 text-[11.5px] font-medium px-2 py-0.5 rounded border ${
                                    doneInfo.restore_verification.verified
                                      ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#0F766E]'
                                      : 'bg-[#FEF2F2] border-[#FECACA] text-[#C81E1E]'
                                  }`}
                                  title={
                                    doneInfo.restore_verification.verified
                                      ? `已核验 ${doneInfo.restore_verification.checked_anchors} 个会话锚点，输出正文 0 残留密值`
                                      : `检测到未还原残留：${doneInfo.restore_verification.residual_tokens.join(', ')}`
                                  }
                                >
                                  {doneInfo.restore_verification.verified ? (
                                    <>
                                      <CheckCircle2 className="w-3 h-3 shrink-0" />
                                      <span>还原校验通过 · 0 残留</span>
                                    </>
                                  ) : (
                                    <>
                                      <AlertTriangle className="w-3 h-3 shrink-0" />
                                      <span>
                                        残留未还原（
                                        {doneInfo.restore_verification.residual_tokens.slice(0, 2).join(', ')}
                                        ）
                                      </span>
                                    </>
                                  )}
                                </span>
                              )}
                          </div>
                        </div>

                        <RichTraceMarkdown
                          text={restoredReply}
                          traces={traces}
                          variant="restored"
                          activeOriginal={activeOriginal}
                          activeIndex={activeMappingIndex}
                        />

                        {uniqueTraces.length > 0 && (
                          <div className="mt-5 pt-4 border-t border-[#E4E7EC]">
                            <button
                              type="button"
                              onClick={() => setProofExpanded((v) => !v)}
                              className="w-full min-h-[40px] px-3.5 py-2 rounded-md border border-[#E4E7EC] bg-[#F9FAFB] hover:border-[#D0D5DD] hover:bg-white transition-colors flex items-center justify-between gap-3 text-left"
                            >
                              <div className="flex items-center gap-2.5 min-w-0">
                                <span className="text-[13px] font-medium text-[#111827]">
                                  本次流式逆还原核验
                                </span>
                                <span className="px-2 py-0.5 rounded bg-white border border-[#E4E7EC] font-mono text-[12px] text-[#1B4FD8] tabular-nums">
                                  {uniqueTraces.length} 项唯一还原
                                </span>
                              </div>
                              <span className="inline-flex items-center gap-1 text-[12px] font-medium text-[#475467] shrink-0">
                                <span>{proofExpanded ? '收起公式明细' : '点击展开公式明细'}</span>
                                {proofExpanded ? (
                                  <ChevronDown className="w-4 h-4" />
                                ) : (
                                  <ChevronRight className="w-4 h-4" />
                                )}
                              </span>
                            </button>

                            {proofExpanded && (
                              <div className="mt-2.5 border border-[#E4E7EC] rounded-md overflow-x-auto bg-white">
                                <table className="w-full text-left border-collapse">
                                  <thead>
                                    <tr className="border-b border-[#E4E7EC] bg-[#F9FAFB] text-[12px] text-[#475467]">
                                      <th className="py-2 px-3 font-medium">云端假值</th>
                                      <th className="py-2 px-3 font-medium">真实还原值</th>
                                      <th className="py-2 px-3 font-medium">逆运算公式</th>
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-[#E4E7EC] font-mono text-[12px] tabular-nums">
                                    {uniqueTraces.map((tr, i) => (
                                      <tr key={`${tr.cloaked_text}-${tr.restored_text}-${i}`}>
                                        <td className="py-2 px-3 text-[#475467] whitespace-nowrap">
                                          {tr.cloaked_text}
                                        </td>
                                        <td className="py-2 px-3 text-[#111827] font-medium whitespace-nowrap">
                                          {tr.restored_text}
                                        </td>
                                        <td className="py-2 px-3 text-[#344054]">
                                          {tr.formula ||
                                            (tr.factor ? `÷ ${tr.factor.toFixed(2)}` : '会话双射')}
                                        </td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    ) : running ? (
                      <div className="py-4 flex items-center gap-2 text-[13px] text-[#475467]">
                        <span className="w-1.5 h-1.5 rounded-full bg-[#1B4FD8] animate-pulse" />
                        <span>正在执行本地检测与流式代理...</span>
                      </div>
                    ) : stoppedByUser ? (
                      <div className="py-3 text-[12.5px] text-[#667085]">
                        已手动停止生成，可修改提问后重新发送。
                      </div>
                    ) : null}
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Pinned Composer */}
      <div className="border-t border-[#E4E7EC] bg-white px-4 lg:pl-5 lg:pr-[76px] xl:pl-8 xl:pr-[86px] py-3 shrink-0">
        <div className="max-w-[760px]">
          <div className="border border-[#D0D5DD] focus-within:border-[#1B4FD8] rounded-lg bg-white transition-colors">
            <textarea
              value={composerText}
              onChange={(e) => onComposerChange(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault()
                  if (!running) {
                    setProofExpanded(false)
                    onRunInspection()
                  }
                }
              }}
              rows={2}
              placeholder="输入包含客户名称、财务预测、工艺配方或公开光伏知识的提问（Enter 发送，Shift+Enter 换行）"
              className="w-full px-3.5 pt-2.5 pb-1 bg-transparent text-[14px] text-[#111827] placeholder-[#667085] leading-[1.6] focus:outline-none resize-none"
            />
            <div className="px-3 pb-2 pt-1 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <button
                  type="button"
                  onClick={() => {
                    setProofExpanded(false)
                    onResetSession()
                  }}
                  disabled={running}
                  className="h-8 px-2 -ml-1 rounded inline-flex items-center gap-1.5 text-[12.5px] font-medium text-[#475467] hover:text-[#111827] hover:bg-[#F6F8FA] transition-colors disabled:opacity-40 shrink-0"
                  title="重置当前会话映射因子并清空对话"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>重置会话</span>
                </button>
                <div className="h-3.5 w-px bg-[#E4E7EC] shrink-0" aria-hidden="true" />
                <label className="inline-flex items-center gap-1.5 text-[12px] text-[#475467] shrink-0">
                  <span className="hidden sm:inline">保形档位</span>
                  <select
                    data-testid="select-console-numeric-profile"
                    aria-label="数值保形档位"
                    disabled={running}
                    value={numericProfile}
                    onChange={(e) =>
                      onNumericProfileChange(e.target.value as NumericCloakProfile)
                    }
                    className="h-7 px-2 rounded bg-[#F6F8FA] hover:bg-white border border-[#E4E7EC] focus:border-[#1B4FD8] text-[12px] font-medium text-[#111827] focus:outline-none transition-colors"
                  >
                    <option value="auto_intent">意图自适应</option>
                    <option value="same_magnitude">同量级守护</option>
                    <option value="tier_symbolic">符号委派(0精确值)</option>
                    <option value="wide_anonymous">宽因子强匿名</option>
                  </select>
                </label>
                <span className="hidden xl:inline font-mono text-[11.5px] text-[#667085] truncate">
                  {sessionId}
                </span>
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
                    onClick={() => {
                      setProofExpanded(false)
                      onRunInspection()
                    }}
                    disabled={!composerText.trim()}
                    className="h-8 inline-flex items-center gap-1.5 px-3.5 rounded-md bg-[#1B4FD8] hover:bg-[#1641B3] disabled:bg-[#E4E7EC] disabled:text-[#475467] text-white text-[13px] font-medium transition-colors"
                  >
                    <Send className="w-3.5 h-3.5" />
                    <span>发送并检测</span>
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
