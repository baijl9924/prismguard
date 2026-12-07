import React, { useMemo, useState } from 'react'
import { ChevronDown, ChevronRight, RotateCcw, Send } from 'lucide-react'
import {
  CloakMappingItem,
  InspectResult,
  NumericCloakProfile,
  RestoreTrace,
} from '../../types'
import { RichTraceMarkdown } from '../RichTraceMarkdown'
import { BlockIncidentCard } from './BlockEvidenceCard'
import { PromptWithInlineHighlights } from './PromptHighlights'
import { EMPTY_STARTERS, PRESET_SCENARIOS } from './presets'

interface Props {
  activePrompt: string
  activePresetId: string | null
  composerText: string
  running: boolean
  inspect: InspectResult | null
  mappings: CloakMappingItem[]
  blockedReason: string | null
  restoredReply: string
  traces: RestoreTrace[]
  activeOriginal: string | null
  activeMappingIndex: number | null
  numericProfile: NumericCloakProfile
  sessionId: string
  onComposerChange: (val: string) => void
  onRunInspection: (overridePrompt?: string, presetId?: string | null) => void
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
  inspect,
  mappings,
  blockedReason,
  restoredReply,
  traces,
  activeOriginal,
  activeMappingIndex,
  numericProfile,
  sessionId,
  onComposerChange,
  onRunInspection,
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

  const userAccentBarCls =
    inspect?.action === 'CLOAK'
      ? 'border-l-[#1B4FD8]'
      : inspect?.action === 'BLOCK'
        ? 'border-l-[#C81E1E]'
        : 'border-l-[#94A3B8]'

  return (
    <section className="w-[58%] min-w-0 flex flex-col bg-white min-h-0">
      {/* Top Quiet Prompt Example Strip */}
      <div className="h-12 bg-[#F9FAFB] border-b border-[#E4E7EC] px-5 xl:px-8 flex items-center gap-2 shrink-0 overflow-x-auto">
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
      <div className="h-9 bg-white border-b border-[#E4E7EC] px-5 xl:px-8 flex items-center justify-between gap-3 shrink-0">
        <span className="text-[13px] font-semibold text-[#111827]">内网真实域</span>
        <span className="text-[12px] text-[#475467] truncate">员工真实输入与逆还原结果</span>
      </div>

      {/* Center Scrollable Conversation Document Canvas */}
      <div className="flex-1 overflow-y-auto min-h-0 pl-5 pr-[76px] xl:pl-8 xl:pr-[86px] py-5">
        <div className="max-w-[760px]">
          {!activePrompt ? (
            <div className="pt-4 pb-6">
              <h1 className="text-[22px] font-semibold text-[#111827] tracking-[-0.02em] leading-snug">
                数据不出内网，推理直连云端
              </h1>
              <p className="text-[14px] text-[#475467] leading-[1.65] mt-2.5 max-w-[62ch]">
                提示词在本地网关 100 毫秒内完成分层检测：公开知识透明放行，商业机密自动等比保形并在流式返回时无损逆还原，核心工艺参数在入口零字节熔断。
              </p>

              <div className="mt-7 border-t border-[#E4E7EC] divide-y divide-[#E4E7EC]">
                {EMPTY_STARTERS.map((sc) => (
                  <button
                    key={sc.id}
                    type="button"
                    onClick={() => {
                      setProofExpanded(false)
                      onRunInspection(sc.prompt, sc.id)
                    }}
                    className="group w-full text-left py-4 px-2.5 -mx-2.5 rounded-md hover:bg-[#F9FAFB] transition-colors flex items-center justify-between gap-4"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${sc.dotColor}`} />
                        <span className="text-[14px] font-medium text-[#111827] group-hover:text-[#1B4FD8] transition-colors">
                          {sc.label}
                        </span>
                      </div>
                      <p className="text-[13px] text-[#475467] leading-[1.6] mt-1 pl-3.5">
                        {sc.summary}
                      </p>
                    </div>
                    <ChevronRight className="w-4 h-4 text-[#667085] group-hover:text-[#1B4FD8] shrink-0 transition-colors" />
                  </button>
                ))}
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

              <div data-testid="employee-reply-panel">
                {blockedReason ? (
                  <BlockIncidentCard
                    inspect={inspect}
                    blockedReason={blockedReason}
                    onSafeRewrite={(prompt) => {
                      setProofExpanded(false)
                      onRunInspection(prompt, null)
                    }}
                  />
                ) : restoredReply ? (
                  <div>
                    <div className="flex items-center justify-between gap-2 mb-3">
                      <span className="text-[12px] font-medium text-[#475467]">
                        {inspect?.action === 'CLOAK' ? '网关逆还原回复' : '云端直通回复'}
                      </span>
                      {traces.length > 0 && (
                        <span
                          data-testid="restore-count-badge"
                          className="text-[12px] font-mono font-medium text-[#1B4FD8] bg-[#EFF4FF] border border-[#BFDBFE] px-2 py-0.5 rounded tabular-nums"
                        >
                          已逆还原 {traces.length} 处
                        </span>
                      )}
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
                    <span className="w-1.5 h-1.5 rounded-full bg-[#1B4FD8]" />
                    <span>正在执行本地检测与流式代理...</span>
                  </div>
                ) : null}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Pinned Composer */}
      <div className="border-t border-[#E4E7EC] bg-white pl-5 pr-[76px] xl:pl-8 xl:pr-[86px] py-3 shrink-0">
        <div className="max-w-[760px]">
          <div className="border border-[#D0D5DD] focus-within:border-[#1B4FD8] rounded-lg bg-white transition-colors">
            <textarea
              value={composerText}
              onChange={(e) => onComposerChange(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault()
                  setProofExpanded(false)
                  onRunInspection()
                }
              }}
              rows={2}
              placeholder="输入包含客户名称、财务预测、工艺配方或公开光伏知识的提问（Enter 发送，Shift+Enter 换行）"
              className="w-full px-3.5 pt-2.5 pb-1 bg-transparent text-[14px] text-[#111827] placeholder-[#667085] leading-[1.6] focus:outline-none resize-none"
            />
            <div className="px-3 pb-2 pt-1 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5 min-w-0">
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
              <button
                type="button"
                data-testid="btn-send-inspect"
                onClick={() => {
                  setProofExpanded(false)
                  onRunInspection()
                }}
                disabled={running || !composerText.trim()}
                className="h-8 inline-flex items-center gap-1.5 px-3.5 rounded-md bg-[#1B4FD8] hover:bg-[#1641B3] disabled:bg-[#E4E7EC] disabled:text-[#475467] text-white text-[13px] font-medium transition-colors shrink-0"
              >
                <Send className="w-3.5 h-3.5" />
                <span>{running ? '检测处理中...' : '发送并检测'}</span>
              </button>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
})
