import React, { useMemo } from 'react'
import { RestoreTrace } from '../types'

interface Props {
  text: string
  traces?: RestoreTrace[]
  variant?: 'restored' | 'cloud'
  activeOriginal?: string | null
  activeCloaked?: string | null
  activeIndex?: number | null
}

const INLINE_TOKEN_RE = /(\*\*[^*]+\*\*|`[^`]+`)/g
const NUMERIC_UNIT_RE =
  /(\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm|℃|nm|sccm))/g
const IS_NUMERIC_UNIT_RE =
  /^\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm|℃|nm|sccm)$/
const HEADING_RE = /^#{1,4}\s+(.*)$/
const UL_RE = /^\s*[-•*]\s+(.*)$/
const OL_RE = /^\s*(\d+\.)\s+(.*)$/
const HR_RE = /^\s*([-*_])\1{2,}\s*$/
const ESCAPE_RE = /[.*+?^${}()|[\]\\]/g

function getTraceKindLabel(kind: RestoreTrace['kind']): string {
  switch (kind) {
    case 'symbolic_slot':
      return 'PAPILLON 粗量级符号委派回填（0精确金额出境）'
    case 'derived_numeric':
      return '派生数值流式逆还原'
    case 'external_unscaled_warning':
      return '外部基准常量保护（未逆除 k）'
    case 'exact_anchor':
      return '输入锚点精确吸附还原'
    case 'entity':
    default:
      return '会话随机双射假名还原'
  }
}

function renderNumericUnitsNoBreak(text: string, keyPrefix: string): React.ReactNode[] {
  const parts = text.split(NUMERIC_UNIT_RE)
  return parts.map((part, idx) => {
    if (!part) return null
    if (idx % 2 === 1) {
      return (
        <span
          key={`${keyPrefix}-num-${idx}`}
          className="font-mono tabular-nums whitespace-nowrap"
        >
          {part}
        </span>
      )
    }
    return <React.Fragment key={`${keyPrefix}-txt-${idx}`}>{part}</React.Fragment>
  })
}

function renderInlineWithTraces(
  segment: string,
  traceMap: Map<string, RestoreTrace>,
  traceRegex: RegExp | null,
  keyPrefix: string,
  variant: 'restored' | 'cloud',
  activeOriginal: string | null,
  activeCloaked: string | null,
  activeIndex: number | null,
): React.ReactNode[] {
  const cleanSegment = segment.replace(/\*\*/g, '')

  if (variant === 'cloud') {
    if (!activeCloaked) {
      return renderNumericUnitsNoBreak(cleanSegment, `${keyPrefix}-c`)
    }
    const escaped = activeCloaked.replace(ESCAPE_RE, '\\$&')
    const parts = cleanSegment.split(new RegExp(`(${escaped})`, 'g'))
    return parts.map((part, idx) => {
      if (part === activeCloaked) {
        return (
          <span
            key={`${keyPrefix}-cm-${idx}`}
            className="inline-flex items-baseline bg-[#EFF4FF] text-[#111827] border-b-2 border-[#1B4FD8] px-1 rounded-[2px] font-semibold whitespace-nowrap transition-colors"
          >
            <span className={IS_NUMERIC_UNIT_RE.test(part) ? 'font-mono tabular-nums' : ''}>
              {part}
            </span>
            {activeIndex != null && (
              <span
                aria-hidden="true"
                className="ml-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-[3px] bg-[#1B4FD8] text-white font-mono text-[11px] font-semibold leading-none self-center tabular-nums select-none"
              >
                {activeIndex}
              </span>
            )}
          </span>
        )
      }
      return (
        <React.Fragment key={`${keyPrefix}-co-${idx}`}>
          {renderNumericUnitsNoBreak(part, `${keyPrefix}-co-${idx}`)}
        </React.Fragment>
      )
    })
  }

  if (!traceRegex) {
    return renderNumericUnitsNoBreak(cleanSegment, `${keyPrefix}-r`)
  }

  const parts = cleanSegment.split(traceRegex)
  return parts.map((part, idx) => {
    const tr = traceMap.get(part)
    if (!tr) {
      return (
        <React.Fragment key={`${keyPrefix}-${idx}`}>
          {renderNumericUnitsNoBreak(part, `${keyPrefix}-rn-${idx}`)}
        </React.Fragment>
      )
    }

    const isLinked = Boolean(activeOriginal && part === activeOriginal)
    const isWarning = tr.kind === 'external_unscaled_warning'
    const isEntity = tr.kind === 'entity'
    const isSymbolic = tr.kind === 'symbolic_slot'
    const tokenCls = isLinked
      ? 'bg-[#EFF4FF] text-[#111827] border-b-2 border-[#1B4FD8] px-1 rounded-[2px] font-semibold'
      : isWarning
        ? 'border-b-[1.5px] border-[#B45309] bg-[#FFFBEB] text-[#92400E] px-0.5 rounded-[2px] font-medium'
        : isSymbolic
          ? 'border-b-[1.5px] border-[#0F766E] bg-[#F0FDF4]/85 text-[#111827] px-0.5 rounded-[2px] font-medium'
          : isEntity
            ? 'border-b-[1.5px] border-dotted border-[#1B4FD8] text-[#111827] bg-[#EFF4FF]/65 px-0.5 rounded-[2px] font-medium'
            : 'border-b-[1.5px] border-[#1B4FD8] text-[#111827] bg-[#EFF4FF]/65 px-0.5 rounded-[2px] font-medium'

    return (
      <span
        key={`${keyPrefix}-${idx}`}
        className={`group relative inline-flex items-baseline cursor-help tabular-nums whitespace-nowrap transition-colors animate-restore-flash ${tokenCls}`}
      >
        <span>{part}</span>
        {isLinked && activeIndex != null && (
          <span
            aria-hidden="true"
            className="ml-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-[3px] bg-[#1B4FD8] text-white font-mono text-[11px] font-semibold leading-none self-center tabular-nums select-none"
          >
            {activeIndex}
          </span>
        )}
        <span
          role="tooltip"
          className="pointer-events-none invisible opacity-0 group-hover:visible group-hover:opacity-100 transition-opacity duration-150 absolute left-0 bottom-full mb-2 z-40 w-max max-w-[300px] whitespace-normal px-3 py-2 rounded-md bg-white border border-[#D0D5DD] shadow-lg text-left"
        >
          <span className="block text-[12px] font-sans font-normal text-[#475467] leading-snug mb-1">
            {getTraceKindLabel(tr.kind)}
          </span>
          <span className="block font-mono text-[12px] font-medium text-[#111827] leading-snug break-all tabular-nums">
            {tr.formula || `${tr.cloaked_text} → ${tr.restored_text}`}
          </span>
        </span>
      </span>
    )
  })
}

function renderFormattedInline(
  line: string,
  traceMap: Map<string, RestoreTrace>,
  traceRegex: RegExp | null,
  lineIdx: number,
  variant: 'restored' | 'cloud',
  activeOriginal: string | null,
  activeCloaked: string | null,
  activeIndex: number | null,
): React.ReactNode[] {
  const chunks = line.split(INLINE_TOKEN_RE)
  return chunks.map((chunk, idx) => {
    if (chunk.startsWith('**') && chunk.endsWith('**') && chunk.length > 4) {
      const inner = chunk.slice(2, -2)
      return (
        <strong key={`b-${lineIdx}-${idx}`} className="font-semibold text-[#111827]">
          {renderInlineWithTraces(
            inner,
            traceMap,
            traceRegex,
            `bi-${lineIdx}-${idx}`,
            variant,
            activeOriginal,
            activeCloaked,
            activeIndex,
          )}
        </strong>
      )
    }
    if (chunk.startsWith('`') && chunk.endsWith('`') && chunk.length > 2) {
      return (
        <code
          key={`c-${lineIdx}-${idx}`}
          className={
            variant === 'cloud'
              ? 'px-1 py-0.5 mx-0.5 rounded bg-[#F3F4F6] border border-[#E4E7EC] font-mono text-[12px] text-[#111827]'
              : 'px-1.5 py-0.5 mx-0.5 rounded bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[12.5px] text-[#111827]'
          }
        >
          {chunk.slice(1, -1)}
        </code>
      )
    }
    return (
      <React.Fragment key={`t-${lineIdx}-${idx}`}>
        {renderInlineWithTraces(
          chunk,
          traceMap,
          traceRegex,
          `ti-${lineIdx}-${idx}`,
          variant,
          activeOriginal,
          activeCloaked,
          activeIndex,
        )}
      </React.Fragment>
    )
  })
}

export const RichTraceMarkdown = React.memo(function RichTraceMarkdown({
  text,
  traces = [],
  variant = 'restored',
  activeOriginal = null,
  activeCloaked = null,
  activeIndex = null,
}: Props) {
  const { traceMap, traceRegex } = useMemo(() => {
    const map = new Map<string, RestoreTrace>()
    if (variant !== 'restored' || traces.length === 0) {
      return { traceMap: map, traceRegex: null as RegExp | null }
    }
    for (const t of traces) {
      if (t.restored_text && !map.has(t.restored_text)) {
        map.set(t.restored_text, t)
      }
    }
    if (map.size === 0) {
      return { traceMap: map, traceRegex: null as RegExp | null }
    }
    const keys = Array.from(map.keys()).sort((a, b) => b.length - a.length)
    const escaped = keys.map((k) => k.replace(ESCAPE_RE, '\\$&'))
    return { traceMap: map, traceRegex: new RegExp(`(${escaped.join('|')})`, 'g') }
  }, [traces, variant])

  if (!text) return null

  const lines = text.split('\n')
  const baseTextCls =
    variant === 'cloud'
      ? 'font-sans text-[13.5px] leading-[1.7] text-[#344054] prose-cjk'
      : 'font-sans text-[14px] leading-[1.7] text-[#1F2937] prose-cjk'

  return (
    <div className={`space-y-2 ${baseTextCls}`}>
      {lines.map((rawLine, idx) => {
        const line = rawLine.trimEnd()
        if (!line.trim()) return <div key={idx} className="h-1" />

        if (HR_RE.test(line)) {
          return <hr key={idx} className="border-t border-[#E4E7EC] my-2" />
        }

        const hMatch = line.match(HEADING_RE)
        if (hMatch) {
          return (
            <div
              key={idx}
              className={
                variant === 'cloud'
                  ? 'text-[14px] font-semibold text-[#111827] pt-1.5'
                  : 'text-[15px] font-semibold text-[#111827] tracking-[-0.01em] pt-2'
              }
            >
              {renderFormattedInline(
                hMatch[1],
                traceMap,
                traceRegex,
                idx,
                variant,
                activeOriginal,
                activeCloaked,
                activeIndex,
              )}
            </div>
          )
        }

        const ulMatch = line.match(UL_RE)
        if (ulMatch) {
          return (
            <div key={idx} className="flex items-start gap-2.5 pl-1">
              <span className="mt-[10px] w-1.5 h-1.5 rounded-full bg-[#667085] shrink-0" />
              <div className="flex-1 min-w-0">
                {renderFormattedInline(
                  ulMatch[1],
                  traceMap,
                  traceRegex,
                  idx,
                  variant,
                  activeOriginal,
                  activeCloaked,
                  activeIndex,
                )}
              </div>
            </div>
          )
        }

        const olMatch = line.match(OL_RE)
        if (olMatch) {
          return (
            <div key={idx} className="flex items-start gap-2">
              <span className="w-5 text-right font-mono text-[13px] text-[#475467] shrink-0 tabular-nums leading-[1.7]">
                {olMatch[1]}
              </span>
              <div className="flex-1 min-w-0">
                {renderFormattedInline(
                  olMatch[2],
                  traceMap,
                  traceRegex,
                  idx,
                  variant,
                  activeOriginal,
                  activeCloaked,
                  activeIndex,
                )}
              </div>
            </div>
          )
        }

        return (
          <p key={idx}>
            {renderFormattedInline(
              line,
              traceMap,
              traceRegex,
              idx,
              variant,
              activeOriginal,
              activeCloaked,
              activeIndex,
            )}
          </p>
        )
      })}
    </div>
  )
})
