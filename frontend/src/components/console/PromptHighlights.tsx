import React, { useMemo } from 'react'
import { CloakMappingItem, HitSpan } from '../../types'
import { ESCAPE_RE, IS_NUMERIC_UNIT_RE, renderNumericUnitsInline } from './presets'

export const PromptWithInlineHighlights = React.memo(function PromptWithInlineHighlights({
  text,
  hits,
  mappings,
  activeOriginal,
  activeIndex,
  onHoverOriginal,
  onToggleOriginal,
}: {
  text: string
  hits: HitSpan[]
  mappings: CloakMappingItem[]
  activeOriginal: string | null
  activeIndex: number | null
  onHoverOriginal: (orig: string | null) => void
  onToggleOriginal: (orig: string) => void
}) {
  const mappingOriginals = useMemo(
    () => new Set(mappings.map((m) => m.original)),
    [mappings],
  )

  const spans = useMemo(
    () =>
      hits
        .filter((h) => h.source !== 'L2_SEMANTIC' && h.end > h.start && h.end <= text.length)
        .sort((a, b) => a.start - b.start),
    [hits, text.length],
  )

  if (spans.length === 0) {
    return (
      <p className="text-[14px] text-[#0B1220] leading-[1.7] whitespace-pre-wrap prose-cjk">
        {text}
      </p>
    )
  }

  const nodes: React.ReactNode[] = []
  let cursor = 0
  spans.forEach((sp, idx) => {
    if (sp.start < cursor) return
    if (sp.start > cursor) {
      nodes.push(
        <React.Fragment key={`p-${idx}`}>
          {renderNumericUnitsInline(text.slice(cursor, sp.start), `p-${idx}`)}
        </React.Fragment>,
      )
    }
    const slice = text.slice(sp.start, sp.end)
    const isBlockHit =
      Boolean(
        sp.locked &&
          (sp.category.startsWith('credential_') ||
            sp.category.startsWith('process_') ||
            sp.category.startsWith('skeleton_arbiter')),
      ) ||
      sp.category.startsWith('credential_') ||
      sp.category.startsWith('process_') ||
      sp.category.startsWith('skeleton_arbiter') ||
      sp.category === 'l2_process_semantic'
    const isLinked = Boolean(activeOriginal && slice === activeOriginal)
    const isInteractive = mappingOriginals.has(slice)
    const isNumeric = IS_NUMERIC_UNIT_RE.test(slice)

    const cls = isLinked
      ? 'bg-[#DBEAFE] text-[#0B1220] border-b-2 border-[#1D4ED8] px-1 rounded-[3px] font-semibold'
      : isBlockHit
        ? 'border-b-[1.5px] border-[#DC2626] bg-[#FEF2F2] text-[#991B1B] px-0.5 rounded-[2px] font-medium'
        : 'border-b-[1.5px] border-[#1D4ED8] bg-[#EFF6FF] text-[#1E3A8A] px-0.5 rounded-[2px] font-medium'

    nodes.push(
      <span
        key={`h-${idx}`}
        title={`${sp.source} (${sp.category}): ${sp.detail}`}
        tabIndex={isInteractive ? 0 : undefined}
        role={isInteractive ? 'button' : undefined}
        onMouseEnter={isInteractive ? () => onHoverOriginal(slice) : undefined}
        onMouseLeave={isInteractive ? () => onHoverOriginal(null) : undefined}
        onClick={isInteractive ? () => onToggleOriginal(slice) : undefined}
        onKeyDown={
          isInteractive
            ? (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onToggleOriginal(slice)
                }
              }
            : undefined
        }
        className={`inline-flex items-baseline whitespace-nowrap transition-colors ${
          isInteractive ? 'cursor-pointer focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/40' : 'cursor-help'
        } ${cls}`}
      >
        <span className={isNumeric ? 'font-mono tabular-nums' : ''}>{slice}</span>
        {isLinked && activeIndex != null && (
          <span
            aria-hidden="true"
            className="ml-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-[3px] bg-[#1D4ED8] text-white font-mono text-[11px] font-semibold leading-none self-center tabular-nums select-none"
          >
            {activeIndex}
          </span>
        )}
      </span>,
    )
    cursor = sp.end
  })
  if (cursor < text.length) {
    nodes.push(
      <React.Fragment key="tail">
        {renderNumericUnitsInline(text.slice(cursor), 'tail')}
      </React.Fragment>,
    )
  }

  return (
    <p className="text-[14px] text-[#0B1220] leading-[1.7] whitespace-pre-wrap prose-cjk">
      {nodes}
    </p>
  )
})

export const CloakedPayloadText = React.memo(function CloakedPayloadText({
  text,
  mappings,
  activeCloaked,
  activeIndex,
  onHoverCloaked,
  onToggleCloaked,
  theme = 'dark',
}: {
  text: string
  mappings: CloakMappingItem[]
  activeCloaked: string | null
  activeIndex: number | null
  onHoverCloaked: (cloaked: string | null) => void
  onToggleCloaked: (cloaked: string) => void
  theme?: 'light' | 'dark'
}) {
  const isDark = theme === 'dark'
  const { regex, tokenSet } = useMemo(() => {
    const tokens = Array.from(
      new Set(mappings.map((m) => m.cloaked).filter((t) => Boolean(t && t.length > 0))),
    ).sort((a, b) => b.length - a.length)
    if (tokens.length === 0) {
      return { regex: null as RegExp | null, tokenSet: new Set<string>() }
    }
    const escaped = tokens.map((t) => t.replace(ESCAPE_RE, '\\$&'))
    return {
      regex: new RegExp(`(${escaped.join('|')})`, 'g'),
      tokenSet: new Set(tokens),
    }
  }, [mappings])

  const baseTextCls = isDark
    ? 'font-sans text-[13.5px] leading-[1.72] text-[#DCE5F2] whitespace-pre-wrap prose-cjk'
    : 'font-sans text-[13.5px] leading-[1.7] text-[#0B1220] whitespace-pre-wrap prose-cjk'

  if (!regex) {
    return <p className={baseTextCls}>{renderNumericUnitsInline(text, 'clk-raw')}</p>
  }

  const parts = text.split(regex)
  return (
    <p className={baseTextCls}>
      {parts.map((part, idx) => {
        if (!tokenSet.has(part)) {
          return (
            <React.Fragment key={idx}>
              {renderNumericUnitsInline(part, `clk-${idx}`)}
            </React.Fragment>
          )
        }
        const isLinked = Boolean(activeCloaked && part === activeCloaked)
        const isSymbolic = part.startsWith('[[FIN_')
        const isNumeric = IS_NUMERIC_UNIT_RE.test(part) || isSymbolic

        const tokenCls = isDark
          ? isLinked
            ? 'bg-[#38BDF8]/25 text-white border-b-2 border-[#38BDF8] px-1 rounded-[3px] font-semibold'
            : isSymbolic
              ? 'bg-[#0D9488]/20 text-[#5EEAD4] border-b border-[#2DD4BF]/70 px-1 rounded-[2px] font-medium hover:bg-[#0D9488]/30'
              : 'bg-[#1D4ED8]/25 text-[#7DD3FC] border-b border-[#38BDF8]/65 px-1 rounded-[2px] font-medium hover:bg-[#1D4ED8]/35'
          : isLinked
            ? 'bg-[#DBEAFE] text-[#0B1220] border-b-2 border-[#1D4ED8] px-1 rounded-[3px] font-semibold'
            : isSymbolic
              ? 'bg-[#F0FDFA] text-[#0D9488] border-b border-[#5EEAD4] px-0.5 rounded-[2px] font-medium hover:bg-[#CCFBF1]'
              : 'bg-[#EFF6FF] text-[#1D4ED8] border-b border-[#93C5FD] px-0.5 rounded-[2px] font-medium hover:bg-[#DBEAFE]'

        return (
          <span
            key={idx}
            onMouseEnter={() => onHoverCloaked(part)}
            onMouseLeave={() => onHoverCloaked(null)}
            onClick={() => onToggleCloaked(part)}
            className={`inline-flex items-baseline cursor-pointer whitespace-nowrap transition-colors ${tokenCls}`}
          >
            <span className={isNumeric ? 'font-mono tabular-nums' : ''}>{part}</span>
            {isLinked && activeIndex != null && (
              <span
                aria-hidden="true"
                className={`ml-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-[3px] font-mono text-[11px] font-semibold leading-none self-center tabular-nums select-none ${
                  isDark ? 'bg-[#38BDF8] text-[#0A0F1A]' : 'bg-[#1D4ED8] text-white'
                }`}
              >
                {activeIndex}
              </span>
            )}
          </span>
        )
      })}
    </p>
  )
})
