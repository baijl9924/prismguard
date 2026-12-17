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
    const latestLogs = recentLogs.slice(0, 4)
    return (
      <div className="py-2 space-y-3 text-left">
        <div className="bg-white border border-[#E2E8F0] rounded-[5px] divide-y divide-[#E2E8F0]">
          <div className="p-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="w-1.5 h-1.5 rounded-full bg-[#0F766E] shrink-0" />
                <p className="text-[13.5px] font-semibold text-[#0F172A]">出域报文探针就绪</p>
              </div>
              <span className="text-[11.5px] font-mono text-[#0F766E]">WIRE-MIRROR</span>
            </div>
            <p className="text-[12.5px] text-[#475467] leading-[1.6] mt-1.5">
              发起任意业务检测后，此处同步镜像实际出域请求体、会话保形映射表与云端原始流，便于逐字段核验明文零出境。
            </p>
          </div>

          <div className="p-4">
            <div className="text-[12px] font-semibold text-[#344054]">入站检测与逆还原流水线</div>
            <ol className="mt-2.5 space-y-2 text-[12.5px] text-[#475467]">
              <li className="grid grid-cols-[68px_1fr] gap-2 items-baseline">
                <span className="font-mono text-[11.5px] font-semibold text-[#0F172A] whitespace-nowrap">
                  1 · L0/L1
                </span>
                <span className="leading-[1.55]">
                  Unicode 规范化、5 层解码、高熵密钥与 AC/YAML 硬检测（&lt;3 ms）
                </span>
              </li>
              <li className="grid grid-cols-[68px_1fr] gap-2 items-baseline">
                <span className="font-mono text-[11.5px] font-semibold text-[#0F172A] whitespace-nowrap">
                  2 · L2
                </span>
                <span className="leading-[1.55]">
                  本地 22.9 MB int8 ONNX 语义边距判决 + Split Conformal 风险校准与公开白名单
                </span>
              </li>
              <li className="grid grid-cols-[68px_1fr] gap-2 items-baseline">
                <span className="font-mono text-[11.5px] font-semibold text-[#0F172A] whitespace-nowrap">
                  3 · SSE
                </span>
                <span className="leading-[1.55]">
                  AES-256-GCM 密库保形转发，流式逆运算还原并执行 0 残留锚点核验
                </span>
              </li>
            </ol>
          </div>
        </div>

        {/* Recent Gateway Audit Activity or Security Guarantees */}
        <div className="bg-white border border-[#E2E8F0] rounded-[5px] overflow-hidden">
          <div className="px-4 py-2.5 border-b border-[#E2E8F0] bg-[#F8FAFC] flex items-center justify-between gap-2">
            <span className="text-[12px] font-semibold text-[#0F172A]">
              {latestLogs.length > 0 ? '近期出域审计摘要' : '出域安全基线'}
            </span>
            {latestLogs.length > 0 && onOpenAuditTab ? (
              <button
                type="button"
                onClick={onOpenAuditTab}
                className="text-[11.5px] font-medium text-[#1B4FD8] hover:underline"
              >
                查看全部审计
              </button>
            ) : (
              <span className="font-mono text-[11px] text-[#667085]">SQLite WAL · SHA-256</span>
            )}
          </div>

          {latestLogs.length > 0 ? (
            <ul className="divide-y divide-[#EAECF0]">
              {latestLogs.map((rec) => {
                const actCls =
                  rec.action === 'BLOCK'
                    ? 'text-[#C81E1E] bg-[#FEF2F2] border-[#FECACA]'
                    : rec.action === 'CLOAK'
                      ? 'text-[#1B4FD8] bg-[#EFF4FF] border-[#BFDBFE]'
                      : 'text-[#0F766E] bg-[#F0FDF4] border-[#BBF7D0]'
                return (
                  <li key={rec.id} className="px-4 py-2.5 flex items-center justify-between gap-3 text-[12px]">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-mono text-[11px] text-[#667085] tabular-nums shrink-0">
                        {formatAuditTime(rec.timestamp)}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded-[3px] border font-mono text-[10.5px] font-semibold leading-none shrink-0 ${actCls}`}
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
                        title="点击载入输入框重新验证"
                        className="text-left text-[#344054] hover:text-[#1B4FD8] truncate min-w-0"
                      >
                        {rec.prompt_preview || rec.risk_category}
                      </button>
                    </div>
                    <span className="font-mono text-[11px] text-[#667085] tabular-nums shrink-0">
                      {rec.total_detect_ms.toFixed(1)} ms
                    </span>
                  </li>
                )
              })}
            </ul>
          ) : (
            <dl className="divide-y divide-[#EAECF0] text-[12px]">
              <div className="px-4 py-2 flex items-center justify-between gap-3">
                <dt className="text-[#667085]">高危工艺与密钥出站</dt>
                <dd className="font-mono text-[#0F172A]">HTTP 403 · 0 Bytes</dd>
              </div>
              <div className="px-4 py-2 flex items-center justify-between gap-3">
                <dt className="text-[#667085]">密库与跨进程一致性</dt>
                <dd className="font-mono text-[#0F172A]">AES-256-GCM · WAL</dd>
              </div>
              <div className="px-4 py-2 flex items-center justify-between gap-3">
                <dt className="text-[#667085]">审计防篡改校验</dt>
                <dd className="font-mono text-[#0F766E]">SHA-256 Hash Chain</dd>
              </div>
            </dl>
          )}
        </div>
      </div>
    )
  }

  if (running && !inspect) {
    return (
      <div className="py-8 text-[13px] text-[#475467] flex items-center gap-2">
        <span className="w-1.5 h-1.5 rounded-full bg-[#1B4FD8]" />
        <span>正在捕获网关出域报文...</span>
      </div>
    )
  }

  if (blockedReason || inspect?.action === 'BLOCK') {
    return <BlockWiretapTimeline inspect={inspect} />
  }

  if (inspect?.action === 'PASS') {
    const isShadow = Boolean(inspect.shadow_mode || inspect.mode === 'shadow')
    return (
      <div className="divide-y divide-[#E4E7EC]">
        <div className="pb-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span
                className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                  isShadow ? 'bg-[#D97706]' : 'bg-[#0F766E]'
                }`}
              />
              <h2 className="text-[14px] font-semibold text-[#111827]">
                {isShadow ? '影子审计透传（Shadow Mode）' : '公开知识透明放行'}
              </h2>
            </div>
            {cloaked?.upstream_mode && (
              <span className="font-mono text-[12px] text-[#475467] bg-white border border-[#E4E7EC] px-2 py-0.5 rounded">
                upstream: {cloaked.upstream_mode}
              </span>
            )}
          </div>
          <p className="text-[13px] text-[#475467] leading-[1.65] mt-1.5">
            {isShadow
              ? `当前处于影子审计模式：检测已完成并记入审计日志${inspect.shadow_would_action ? `（策略态预计判决：${inspect.shadow_would_action}）` : ''}，请求已 100% 原样透传至上游模型。`
              : '请求符合公开知识范围，未命中企业敏感资产或核心工艺配方，已原样透传至上游模型。'}
          </p>
        </div>

        {cloaked && (
          <div className="py-4">
            <div className="text-[12px] font-medium text-[#475467] mb-2">透传发出报文</div>
            <div className="bg-white border border-[#E4E7EC] rounded-md p-3.5">
              <p className="font-sans text-[13.5px] leading-[1.7] text-[#344054] whitespace-pre-wrap prose-cjk">
                {renderNumericUnitsInline(cloaked.cloaked_text, 'pass-out')}
              </p>
            </div>
          </div>
        )}

        {upstreamReply && (
          <div className="pt-4">
            <div className="text-[12px] font-medium text-[#475467] mb-2">云端模型原始返回</div>
            <div className="bg-white border border-[#E4E7EC] rounded-md p-3.5">
              <RichTraceMarkdown text={upstreamReply} variant="cloud" />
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
    <div className="divide-y divide-[#E4E7EC]">
      {/* 1. Outbound Cloaked Packet */}
      <div className="pb-3.5">
        <div className="flex items-center justify-between gap-2 mb-2">
          <h2 className="text-[13px] font-semibold text-[#111827]">公网实际发出报文</h2>
          {cloaked?.upstream_mode && (
            <span className="font-mono text-[12px] text-[#475467] bg-white border border-[#E4E7EC] px-2 py-0.5 rounded">
              upstream: {cloaked.upstream_mode}
            </span>
          )}
        </div>
        <div className="bg-white border border-[#E4E7EC] rounded-md p-3">
          {cloaked ? (
            <>
              <CloakedPayloadText
                text={splitDelegation.primary}
                mappings={cloaked.mappings}
                activeCloaked={activeCloaked}
                activeIndex={activeIndex}
                onHoverCloaked={onHoverCloaked}
                onToggleCloaked={onToggleCloaked}
              />
              {splitDelegation.appendix && (
                <details className="mt-2.5 pt-2 border-t border-[#F0F2F5] text-[12px] text-[#475467]">
                  <summary className="cursor-pointer select-none font-medium text-[#0F766E] hover:text-[#065F46]">
                    展开 PAPILLON 本地安全委派约束指令（0 精确金额出境）
                  </summary>
                  <div className="mt-2 p-2.5 rounded bg-[#FAFBFD] border border-[#E4E7EC]">
                    <CloakedPayloadText
                      text={splitDelegation.appendix}
                      mappings={cloaked.mappings}
                      activeCloaked={activeCloaked}
                      activeIndex={activeIndex}
                      onHoverCloaked={onHoverCloaked}
                      onToggleCloaked={onToggleCloaked}
                    />
                  </div>
                </details>
              )}
            </>
          ) : (
            <p className="text-[13px] text-[#475467]">等待生成保形密文报文...</p>
          )}
        </div>
        {cloaked && (
          <details className="mt-1.5 text-[12px] text-[#667085]">
            <summary className="cursor-pointer select-none hover:text-[#344054]">
              查看公网替身与无量纲参数保留策略说明
            </summary>
            <p className="mt-1 pl-3 border-l-2 border-[#E4E7EC] leading-relaxed text-[#475467]">
              所有锁定命中项（含密级触发词、客户实体与财务量纲）均已替换为公网替身；未命中项（如季度、公开尺寸规格、无量纲比率）按策略保留原语境以保障模型推演准确。
            </p>
          </details>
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
      <div className="pt-3.5">
        <div className="flex items-center justify-between gap-2 mb-2">
          <h2 className="text-[13px] font-semibold text-[#111827]">云端模型原始返回</h2>
          <span className="text-[12px] text-[#667085]">敏感项已替换为假名/缩放值</span>
        </div>
        <div className="bg-white border border-[#E4E7EC] rounded-md p-3">
          {upstreamReply ? (
            <RichTraceMarkdown
              text={upstreamReply}
              variant="cloud"
              activeCloaked={activeCloaked}
              activeIndex={activeIndex}
            />
          ) : (
            <p className="text-[13px] text-[#475467]">等待云端流式响应...</p>
          )}
        </div>
      </div>
    </div>
  )
})
