import React from 'react'
import { AuditRecord, CloakedRequestPayload, InspectResult } from '../../types'
import { RichTraceMarkdown } from '../RichTraceMarkdown'
import { BlockWiretapTimeline } from './BlockEvidenceCard'
import { MappingTable } from './MappingTable'
import { CloakedPayloadText } from './PromptHighlights'
import { formatAuditTime, renderNumericUnitsInline } from './presets'

export const WiretapTabPanel = React.memo(function WiretapTabPanel({
  inspect,
  cloaked,
  blockedReason,
  upstreamReply,
  running,
  recentLogs = [],
  activeMappingKey,
  activeCloaked,
  activeIndex,
  onHoverMapping,
  onToggleMapping,
  onSelectMappingKey,
  onHoverCloaked,
  onToggleCloaked,
  onOpenAuditTab,
  onLoadPromptFromLog,
}: {
  inspect: InspectResult | null
  cloaked: CloakedRequestPayload | null
  blockedReason: string | null
  upstreamReply: string
  running: boolean
  recentLogs?: AuditRecord[]
  activeMappingKey: string | null
  activeCloaked: string | null
  activeIndex: number | null
  onHoverMapping: (key: string | null) => void
  onToggleMapping: (key: string) => void
  onSelectMappingKey: (key: string | null) => void
  onHoverCloaked: (cloaked: string | null) => void
  onToggleCloaked: (cloaked: string) => void
  onOpenAuditTab?: () => void
  onLoadPromptFromLog?: (prompt: string) => void
}) {
  if (!inspect && !running) {
    const latestLogs = recentLogs.slice(0, 5)
    return (
      <div className="space-y-4 text-left">
        {/* Clean Light Wiretap Scope Card */}
        <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
          <div className="px-4 py-3 border-b border-[#EEF2F6] flex items-center justify-between gap-2 bg-[#FAFBFD]">
            <div className="flex items-center gap-2 min-w-0">
              <span className="w-2 h-2 rounded-full bg-[#0D9488] shrink-0" />
              <p className="text-[13.5px] font-semibold text-[#0F172A]">公网出域抓包探针就绪</p>
            </div>
            <span className="px-2 py-0.5 rounded-[4px] bg-[#EEF2F6] font-mono text-[11px] font-medium text-[#475569] tracking-[0.04em]">
              WIRE-MIRROR
            </span>
          </div>

          <div className="p-4 space-y-3.5">
            <p className="text-[12.5px] text-[#475569] leading-[1.65]">
              此视口实时镜像离开企业边界后的<strong className="text-[#0F172A] font-semibold">真实外发报文</strong>与外部大模型原始响应。在左侧发起任意测试后，可逐字段核验明文零出境。
            </p>

            {/* 3-Stage Optical Refraction Signal Pipeline */}
            <div className="space-y-2">
              <div className="text-[11.5px] font-semibold text-[#64748B]">
                入站检测与保形折射流水线
              </div>
              <ol className="space-y-2">
                <li className="px-3 py-2.5 rounded-[6px] bg-[#F8FAFC] border border-[#E2E8F0] flex items-start gap-3">
                  <span className="font-mono text-[11px] font-semibold text-[#1D4ED8] bg-[#EFF6FF] border border-[#BFDBFE] px-1.5 py-0.5 rounded-[4px] shrink-0 mt-0.5">
                    L0/L1
                  </span>
                  <div className="min-w-0">
                    <div className="text-[12.5px] font-semibold text-[#0F172A]">
                      规范化、5 层解码与高熵密钥硬锁
                    </div>
                    <div className="text-[12px] text-[#475569] mt-0.5 leading-snug">
                      NFKC/BiDi 净化 + AC/YAML 行业工艺规则确定性短路（<span className="font-mono text-[#0D9488] font-medium">&lt;3 ms</span>）
                    </div>
                  </div>
                </li>
                <li className="px-3 py-2.5 rounded-[6px] bg-[#F8FAFC] border border-[#E2E8F0] flex items-start gap-3">
                  <span className="font-mono text-[11px] font-semibold text-[#334155] bg-white border border-[#CBD5E1] px-1.5 py-0.5 rounded-[4px] shrink-0 mt-0.5">
                    L2
                  </span>
                  <div className="min-w-0">
                    <div className="text-[12.5px] font-semibold text-[#0F172A]">
                      本地 22.9 MB int8 ONNX 白化语义 + Split Conformal
                    </div>
                    <div className="text-[12px] text-[#475569] mt-0.5 leading-snug">
                      零线索改写语义边距判决 + 有限样本风险校准与公开白名单防误杀
                    </div>
                  </div>
                </li>
                <li className="px-3 py-2.5 rounded-[6px] bg-[#F8FAFC] border border-[#E2E8F0] flex items-start gap-3">
                  <span className="font-mono text-[11px] font-semibold text-[#0D9488] bg-[#F0FDFA] border border-[#99F6E4] px-1.5 py-0.5 rounded-[4px] shrink-0 mt-0.5">
                    SSE
                  </span>
                  <div className="min-w-0">
                    <div className="text-[12.5px] font-semibold text-[#0F172A]">
                      AES-256-GCM 密库保形转发与流式无损还原
                    </div>
                    <div className="text-[12px] text-[#475569] mt-0.5 leading-snug">
                      4 位等比缩放 / Prϵϵmpt FPE / RootGuard 自动 PAPILLON + 0 残留核验
                    </div>
                  </div>
                </li>
              </ol>
            </div>
          </div>

          {/* Security Invariants Ledger Strip */}
          <div className="grid grid-cols-3 divide-x divide-[#E2E8F0] border-t border-[#E2E8F0] bg-[#FAFBFD] text-[11.5px]">
            <div className="px-3.5 py-2.5">
              <div className="text-[#64748B]">高危工艺/密钥</div>
              <div className="mt-0.5 font-mono font-semibold text-[#DC2626]">HTTP 403 · 0 B</div>
            </div>
            <div className="px-3.5 py-2.5">
              <div className="text-[#64748B]">密库与跨进程</div>
              <div className="mt-0.5 font-mono font-semibold text-[#0F172A]">AES-GCM · WAL</div>
            </div>
            <div className="px-3.5 py-2.5">
              <div className="text-[#64748B]">防篡改存证</div>
              <div className="mt-0.5 font-mono font-semibold text-[#0D9488]">SHA-256 Chain</div>
            </div>
          </div>
        </div>

        {/* Recent Outbound Audit Wire Feed */}
        <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
          <div className="px-4 py-2.5 border-b border-[#EEF2F6] bg-[#FAFBFD] flex items-center justify-between gap-2">
            <span className="text-[12.5px] font-semibold text-[#0F172A]">
              {latestLogs.length > 0 ? '近期出域报文审计摘要' : '出域审计通道就绪'}
            </span>
            {latestLogs.length > 0 && onOpenAuditTab ? (
              <button
                type="button"
                onClick={onOpenAuditTab}
                className="text-[12px] font-medium text-[#1D4ED8] hover:text-[#1E40AF] transition-colors"
              >
                查看全部审计
              </button>
            ) : (
              <span className="font-mono text-[11px] text-[#64748B]">SQLite WAL · 零明文落盘</span>
            )}
          </div>

          {latestLogs.length > 0 ? (
            <ul className="divide-y divide-[#EEF2F6]">
              {latestLogs.map((rec) => {
                const actCls =
                  rec.action === 'BLOCK'
                    ? 'text-[#DC2626] bg-[#FEF2F2] border-[#FECACA]'
                    : rec.action === 'CLOAK'
                      ? 'text-[#1D4ED8] bg-[#EFF6FF] border-[#BFDBFE]'
                      : 'text-[#0D9488] bg-[#F0FDFA] border-[#99F6E4]'
                return (
                  <li
                    key={rec.id}
                    className="px-4 py-2.5 flex items-center justify-between gap-3 text-[12px] hover:bg-[#F8FAFC] transition-colors"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="font-mono text-[11px] text-[#64748B] tabular-nums shrink-0">
                        {formatAuditTime(rec.timestamp)}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded-[4px] border font-mono text-[10.5px] font-semibold leading-none shrink-0 ${actCls}`}
                      >
                        {rec.action}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          if (rec.prompt_preview && onLoadPromptFromLog) {
                            onLoadPromptFromLog(rec.prompt_preview)
                          }
                        }}
                        title="点击载入左侧输入框重新验证"
                        className="text-left text-[#334155] hover:text-[#1D4ED8] truncate min-w-0 transition-colors"
                      >
                        {rec.prompt_preview || rec.risk_category}
                      </button>
                    </div>
                    <span className="font-mono text-[11px] text-[#64748B] tabular-nums shrink-0">
                      {rec.total_detect_ms.toFixed(1)} ms
                    </span>
                  </li>
                )
              })}
            </ul>
          ) : (
            <div className="px-4 py-4 text-[12px] text-[#64748B] leading-relaxed">
              每次放行、保形脱敏或 403 硬拦截都将实时写入防篡改 SHA-256 哈希链，敏感原值绝不落盘。
            </div>
          )}
        </div>
      </div>
    )
  }

  if (running && !inspect) {
    return (
      <div className="py-10 text-[13px] text-[#475569] flex items-center gap-2.5">
        <span className="w-2 h-2 rounded-full bg-[#1D4ED8]" />
        <span>正在捕获并镜像网关出域报文...</span>
      </div>
    )
  }

  if (blockedReason || inspect?.action === 'BLOCK') {
    return <BlockWiretapTimeline inspect={inspect} />
  }

  if (inspect?.action === 'PASS') {
    const isShadow = Boolean(inspect.shadow_mode || inspect.mode === 'shadow')
    return (
      <div className="space-y-4">
        <div className="bg-white border border-[#E2E8F0] rounded-[8px] p-4 elevation-card">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${
                  isShadow ? 'bg-[#D97706]' : 'bg-[#0D9488]'
                }`}
              />
              <h2 className="text-[14px] font-semibold text-[#0F172A]">
                {isShadow ? '影子审计透传（Shadow Mode）' : '公开知识透明放行'}
              </h2>
            </div>
            {cloaked?.upstream_mode && (
              <span className="font-mono text-[11.5px] text-[#475569] bg-[#F8FAFC] border border-[#E2E8F0] px-2 py-0.5 rounded-[4px]">
                upstream: {cloaked.upstream_mode}
              </span>
            )}
          </div>
          <p className="text-[12.5px] text-[#475569] leading-[1.65] mt-2">
            {isShadow
              ? `当前处于影子审计模式：检测已完成并记入审计日志${inspect.shadow_would_action ? `（策略态预计判决：${inspect.shadow_would_action}）` : ''}，请求已 100% 原样透传至上游模型。`
              : '请求符合公开知识范围，未命中企业敏感资产或核心工艺配方，已原样透传至上游模型。'}
          </p>
        </div>

        {cloaked && (
          <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
            <div className="px-4 py-2 bg-[#FAFBFD] border-b border-[#EEF2F6] text-[12px] font-semibold text-[#334155]">
              透传发出报文
            </div>
            <div className="p-3.5">
              <p className="font-sans text-[13.5px] leading-[1.7] text-[#334155] whitespace-pre-wrap prose-cjk">
                {renderNumericUnitsInline(cloaked.cloaked_text, 'pass-out')}
              </p>
            </div>
          </div>
        )}

        {upstreamReply && (
          <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
            <div className="px-4 py-2 bg-[#FAFBFD] border-b border-[#EEF2F6] text-[12px] font-semibold text-[#334155]">
              云端模型原始返回
            </div>
            <div className="p-3.5">
              <RichTraceMarkdown text={upstreamReply} variant="cloud" theme="light" />
            </div>
          </div>
        )}
      </div>
    )
  }

  const splitDelegation = (() => {
    const raw = cloaked?.cloaked_text ?? ''
    const marker = '\n\n【本地安全委派说明'
    const idx = raw.indexOf(marker)
    if (idx === -1) return { primary: raw, appendix: '' }
    return {
      primary: raw.slice(0, idx),
      appendix: raw.slice(idx + 2),
    }
  })()

  return (
    <div className="space-y-4">
      {/* 1. Outbound Cloaked Packet */}
      <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
        <div className="px-4 py-2.5 bg-[#FAFBFD] border-b border-[#EEF2F6] flex items-center justify-between gap-2">
          <h2 className="text-[13px] font-semibold text-[#0F172A]">公网实际发出报文</h2>
          {cloaked?.upstream_mode && (
            <span className="font-mono text-[11.5px] text-[#475569] bg-white border border-[#E2E8F0] px-2 py-0.5 rounded-[4px]">
              upstream: {cloaked.upstream_mode}
            </span>
          )}
        </div>
        <div className="p-3.5">
          {cloaked ? (
            <>
              <CloakedPayloadText
                text={splitDelegation.primary}
                mappings={cloaked.mappings}
                activeCloaked={activeCloaked}
                activeIndex={activeIndex}
                onHoverCloaked={onHoverCloaked}
                onToggleCloaked={onToggleCloaked}
                theme="light"
              />
              {splitDelegation.appendix && (
                <details className="mt-3 pt-2.5 border-t border-[#EEF2F6] text-[12px] text-[#475569]">
                  <summary className="cursor-pointer select-none font-medium text-[#0D9488] hover:text-[#0F766E]">
                    展开 PAPILLON 本地安全委派约束指令（0 精确金额出境）
                  </summary>
                  <div className="mt-2 p-3 rounded-[6px] bg-[#F8FAFC] border border-[#E2E8F0]">
                    <CloakedPayloadText
                      text={splitDelegation.appendix}
                      mappings={cloaked.mappings}
                      activeCloaked={activeCloaked}
                      activeIndex={activeIndex}
                      onHoverCloaked={onHoverCloaked}
                      onToggleCloaked={onToggleCloaked}
                      theme="light"
                    />
                  </div>
                </details>
              )}
            </>
          ) : (
            <p className="text-[13px] text-[#64748B]">等待生成保形密文报文...</p>
          )}
        </div>
        {cloaked && (
          <div className="px-4 py-2 border-t border-[#EEF2F6] bg-[#FAFBFD]">
            <details className="text-[11.5px] text-[#64748B]">
              <summary className="cursor-pointer select-none hover:text-[#334155]">
                查看公网替身与无量纲参数保留策略说明
              </summary>
              <p className="mt-1.5 pl-3 border-l-2 border-[#CBD5E1] leading-relaxed text-[#475569]">
                所有锁定命中项（含密级触发词、客户实体与财务量纲）均已替换为公网替身；未命中项（如季度、公开尺寸规格、无量纲比率）按策略保留原语境以保障模型推演准确。
              </p>
            </details>
          </div>
        )}
      </div>

      {/* 2. Session Conformal Mapping Table */}
      {cloaked && (
        <MappingTable
          cloaked={cloaked}
          activeMappingKey={activeMappingKey}
          activeIndex={activeIndex}
          onHoverMapping={onHoverMapping}
          onToggleMapping={onToggleMapping}
          onSelectMappingKey={onSelectMappingKey}
        />
      )}

      {/* 3. Raw Cloud Model Output */}
      <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
        <div className="px-4 py-2.5 bg-[#FAFBFD] border-b border-[#EEF2F6] flex items-center justify-between gap-2">
          <h2 className="text-[13px] font-semibold text-[#0F172A]">云端模型原始返回</h2>
          <span className="text-[11.5px] text-[#64748B]">敏感项全程保持假名/缩放值</span>
        </div>
        <div className="p-3.5">
          {upstreamReply ? (
            <RichTraceMarkdown
              text={upstreamReply}
              variant="cloud"
              theme="light"
              activeCloaked={activeCloaked}
              activeIndex={activeIndex}
            />
          ) : (
            <p className="text-[13px] text-[#64748B]">等待云端流式响应...</p>
          )}
        </div>
      </div>
    </div>
  )
})
