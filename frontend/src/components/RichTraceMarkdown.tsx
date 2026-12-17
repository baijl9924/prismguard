import React, { useCallback, useMemo, useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { RestoreTrace } from '../types'
import { copyToClipboard } from '../utils/clipboard'

interface Props {
  text: string
  traces?: RestoreTrace[]
  variant?: 'restored' | 'cloud'
  theme?: 'light' | 'dark'
  activeOriginal?: string | null
  activeCloaked?: string | null
  activeIndex?: number | null
}

const NUMERIC_UNIT_RE =
  /(\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm|℃|nm|sccm))/g
const IS_NUMERIC_UNIT_RE =
  /^\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm|℃|nm|sccm)$/
const HEADING_RE = /^(#{1,6})\s+(.*)$/
const UL_RE = /^(\s*)[-•*]\s+(.*)$/
const OL_RE = /^(\s*)(\d+\.)\s+(.*)$/
const HR_RE = /^\s*([-*_])\1{2,}\s*$/
const BLOCKQUOTE_RE = /^\s*>\s?(.*)$/
const FENCE_OPEN_RE = /^\s*(`{3,}|~{3,})\s*([a-zA-Z0-9_+#.-]*)\s*$/
const TABLE_SEP_CELL_RE = /^:?-{2,}:?$/
const ESCAPE_RE = /[.*+?^${}()|[\]\\]/g

// Ordered inline tokenizer:
// 1. inline code (`...`)
// 2. link ([text](url)) — supports balanced parentheses in URLs such as Wikipedia links
// 3. bold+italic (***...***)
// 4. bold (**...**)
// 5. strikethrough (~~...~~)
// 6. italic (*...*) — requires non-space edges to avoid matching bare multiplication
const INLINE_MASTER_RE =
  /(`[^`\n]+`|\[[^\]\n]+\]\((?:[^\s()]+|\([^\s()]*\))+\)|(?<![0-9A-Za-z_])\*\*\*[^\s*\n](?:[^*\n]*[^\s*\n])?\*\*\*(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])\*\*[^\s*\n](?:[^*\n]*[^\s*\n])?\*\*(?![0-9A-Za-z_])|~~[^\s~\n](?:[^~\n]*[^\s~\n])?~~|(?<![0-9A-Za-z_])\*[^\s*\n](?:[^*\n]*[^\s*\n])?\*(?![0-9A-Za-z_]))/g

type TableAlign = 'left' | 'center' | 'right'

interface ListItemNode {
  key: number
  indent: number
  marker?: string
  content: string
}

type MarkdownBlock =
  | { type: 'blank'; key: number }
  | { type: 'hr'; key: number }
  | { type: 'heading'; key: number; level: number; content: string }
  | { type: 'ul_group'; key: number; items: ListItemNode[] }
  | { type: 'ol_group'; key: number; items: ListItemNode[] }
  | { type: 'blockquote'; key: number; lines: string[] }
  | { type: 'code'; key: number; lang: string; code: string }
  | { type: 'table'; key: number; headers: string[]; aligns: TableAlign[]; rows: string[][] }
  | { type: 'paragraph'; key: number; content: string }

interface TraceRenderCtx {
  traceMap: Map<string, RestoreTrace>
  traceRegex: RegExp | null
  variant: 'restored' | 'cloud'
  isDark: boolean
  activeOriginal: string | null
  activeCloaked: string | null
  activeIndex: number | null
}

function getTraceKindLabel(kind: RestoreTrace['kind']): string {
  switch (kind) {
    case 'symbolic_slot':
      return 'PAPILLON 粗量级符号委派回填（0精确金额出境）'
    case 'fpe':
      return 'Prϵϵmpt 格式保持加密（FPE）双射还原'
    case 'derived_numeric':
      return '派生数值流式逆还原（含可证误差上界）'
    case 'external_unscaled_warning':
      return '外部基准常量保护（未逆除 k）'
    case 'exact_anchor':
      return '输入锚点精确吸附还原'
    case 'entity':
    default:
      return '会话随机双射假名还原'
  }
}

/** Strictly allow ONLY http:// and https:// URLs; reject javascript:, data:, vbscript:, etc. */
export function getSafeHttpUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim()
  if (!/^https?:\/\//i.test(trimmed)) return null
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.href
    }
    return null
  } catch {
    return null
  }
}

/**
 * Strip only stray unclosed bold markers (`**`) at opening/closing boundaries,
 * while strictly preserving arithmetic exponentiation like `2**10`, `x**2`, `(a+b)**2`, `2 ** 10`.
 */
export function stripStrayBoldMarkers(segment: string): string {
  if (!segment.includes('**')) return segment
  return segment
    .replace(/(^|[\s([{"'（【「])\*\*(?=[^\s*])/g, '$1')
    .replace(/([^\s*])\*\*(?=$|[\s.,;:!?)\]}"'，。；：！？）】」])/g, '$1')
}

function computeIndentLevel(leadingWhitespace: string): number {
  let spaces = 0
  for (const ch of leadingWhitespace) {
    spaces += ch === '\t' ? 2 : 1
  }
  return Math.min(4, Math.floor(spaces / 2))
}

function splitTableRow(line: string): string[] {
  let trimmed = line.trim()
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1)
  if (trimmed.endsWith('|') && !trimmed.endsWith('\\|')) trimmed = trimmed.slice(0, -1)
  const cells: string[] = []
  let current = ''
  for (let i = 0; i < trimmed.length; i += 1) {
    if (trimmed[i] === '\\' && trimmed[i + 1] === '|') {
      current += '|'
      i += 1
    } else if (trimmed[i] === '|') {
      cells.push(current.trim())
      current = ''
    } else {
      current += trimmed[i]
    }
  }
  cells.push(current.trim())
  return cells
}

function parseTableAlignments(sepLine: string): TableAlign[] | null {
  if (!sepLine.includes('|')) return null
  const cells = splitTableRow(sepLine)
  if (cells.length === 0) return null
  const aligns: TableAlign[] = []
  for (const raw of cells) {
    const c = raw.trim()
    if (!TABLE_SEP_CELL_RE.test(c)) return null
    const left = c.startsWith(':')
    const right = c.endsWith(':')
    if (left && right) aligns.push('center')
    else if (right) aligns.push('right')
    else aligns.push('left')
  }
  return aligns
}

function parseMarkdownBlocks(text: string): MarkdownBlock[] {
  const lines = text.split('\n')
  const blocks: MarkdownBlock[] = []
  let i = 0

  while (i < lines.length) {
    const rawLine = lines[i]
    const line = rawLine.trimEnd()
    const trimmed = line.trim()

    if (!trimmed) {
      blocks.push({ type: 'blank', key: i })
      i += 1
      continue
    }

    // 1. Fenced code block (handles unclosed fences during SSE streaming)
    const fenceMatch = line.match(FENCE_OPEN_RE)
    if (fenceMatch) {
      const fenceMarker = fenceMatch[1]
      const fenceChar = fenceMarker[0]
      const fenceLen = fenceMarker.length
      const lang = fenceMatch[2] || ''
      const startKey = i
      const codeLines: string[] = []
      i += 1
      while (i < lines.length) {
        const cand = lines[i].trim()
        if (
          cand.length >= fenceLen &&
          cand[0] === fenceChar &&
          new RegExp(`^\\${fenceChar}{${fenceLen},}$`).test(cand)
        ) {
          i += 1
          break
        }
        codeLines.push(lines[i])
        i += 1
      }
      blocks.push({ type: 'code', key: startKey, lang, code: codeLines.join('\n') })
      continue
    }

    // 2. Markdown table (header row + separator row + 0..N body rows)
    if (line.includes('|') && i + 1 < lines.length) {
      const aligns = parseTableAlignments(lines[i + 1].trimEnd())
      if (aligns) {
        const headers = splitTableRow(line)
        const startKey = i
        const rows: string[][] = []
        i += 2
        while (i < lines.length) {
          const rowLine = lines[i].trimEnd()
          if (!rowLine.trim() || !rowLine.includes('|')) break
          if (FENCE_OPEN_RE.test(rowLine) || HEADING_RE.test(rowLine)) break
          rows.push(splitTableRow(rowLine))
          i += 1
        }
        const colCount = Math.max(headers.length, aligns.length)
        const normHeaders = Array.from({ length: colCount }, (_, idx) => headers[idx] ?? '')
        const normAligns = Array.from({ length: colCount }, (_, idx) => aligns[idx] ?? 'left')
        const normRows = rows.map((r) => Array.from({ length: colCount }, (_, idx) => r[idx] ?? ''))
        blocks.push({
          type: 'table',
          key: startKey,
          headers: normHeaders,
          aligns: normAligns,
          rows: normRows,
        })
        continue
      }
    }

    // 3. Blockquote (group consecutive > lines)
    if (BLOCKQUOTE_RE.test(line)) {
      const startKey = i
      const qLines: string[] = []
      while (i < lines.length) {
        const qm = lines[i].trimEnd().match(BLOCKQUOTE_RE)
        if (!qm) break
        qLines.push(qm[1])
        i += 1
      }
      blocks.push({ type: 'blockquote', key: startKey, lines: qLines })
      continue
    }

    // 4. Horizontal rule
    if (HR_RE.test(line)) {
      blocks.push({ type: 'hr', key: i })
      i += 1
      continue
    }

    // 5. Heading (H1-H6)
    const hMatch = line.match(HEADING_RE)
    if (hMatch) {
      blocks.push({ type: 'heading', key: i, level: hMatch[1].length, content: hMatch[2] })
      i += 1
      continue
    }

    // 6. Unordered list group (semantic <ul> with nested indent levels)
    const ulMatch = line.match(UL_RE)
    if (ulMatch) {
      const startKey = i
      const items: ListItemNode[] = []
      while (i < lines.length) {
        const lm = lines[i].trimEnd().match(UL_RE)
        if (!lm) break
        items.push({
          key: i,
          indent: computeIndentLevel(lm[1]),
          content: lm[2],
        })
        i += 1
      }
      blocks.push({ type: 'ul_group', key: startKey, items })
      continue
    }

    // 7. Ordered list group (semantic <ol> with nested indent levels)
    const olMatch = line.match(OL_RE)
    if (olMatch) {
      const startKey = i
      const items: ListItemNode[] = []
      while (i < lines.length) {
        const lm = lines[i].trimEnd().match(OL_RE)
        if (!lm) break
        items.push({
          key: i,
          indent: computeIndentLevel(lm[1]),
          marker: lm[2],
          content: lm[3],
        })
        i += 1
      }
      blocks.push({ type: 'ol_group', key: startKey, items })
      continue
    }

    // 8. Standard paragraph line
    blocks.push({ type: 'paragraph', key: i, content: line })
    i += 1
  }

  return blocks
}

function renderNumericUnitsNoBreak(
  text: string,
  keyPrefix: string,
  inCode = false,
): React.ReactNode[] {
  if (inCode) {
    return [<React.Fragment key={`${keyPrefix}-code`}>{text}</React.Fragment>]
  }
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
  ctx: TraceRenderCtx,
  keyPrefix: string,
  options?: { stripStrayBold?: boolean; inCode?: boolean },
): React.ReactNode[] {
  const stripStrayBold = options?.stripStrayBold ?? true
  const inCode = options?.inCode ?? false
  const cleanSegment = stripStrayBold ? stripStrayBoldMarkers(segment) : segment

  if (ctx.variant === 'cloud') {
    if (!ctx.activeCloaked) {
      return renderNumericUnitsNoBreak(cleanSegment, `${keyPrefix}-c`, inCode)
    }
    const escaped = ctx.activeCloaked.replace(ESCAPE_RE, '\\$&')
    const parts = cleanSegment.split(new RegExp(`(${escaped})`, 'g'))
    return parts.map((part, idx) => {
      if (part === ctx.activeCloaked) {
        return (
          <span
            key={`${keyPrefix}-cm-${idx}`}
            className={
              ctx.isDark
                ? 'inline-flex items-baseline bg-[#38BDF8]/25 text-white border-b-2 border-[#38BDF8] px-1 rounded-[3px] font-semibold whitespace-nowrap transition-colors'
                : 'inline-flex items-baseline bg-[#DBEAFE] text-[#0B1220] border-b-2 border-[#1D4ED8] px-1 rounded-[3px] font-semibold whitespace-nowrap transition-colors'
            }
          >
            <span className={IS_NUMERIC_UNIT_RE.test(part) ? 'font-mono tabular-nums' : ''}>
              {part}
            </span>
            {ctx.activeIndex != null && (
              <span
                aria-hidden="true"
                className={
                  ctx.isDark
                    ? 'ml-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-[3px] bg-[#38BDF8] text-[#0A0F1A] font-mono text-[11px] font-semibold leading-none self-center tabular-nums select-none'
                    : 'ml-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-[3px] bg-[#1D4ED8] text-white font-mono text-[11px] font-semibold leading-none self-center tabular-nums select-none'
                }
              >
                {ctx.activeIndex}
              </span>
            )}
          </span>
        )
      }
      return (
        <React.Fragment key={`${keyPrefix}-co-${idx}`}>
          {renderNumericUnitsNoBreak(part, `${keyPrefix}-co-${idx}`, inCode)}
        </React.Fragment>
      )
    })
  }

  if (!ctx.traceRegex) {
    return renderNumericUnitsNoBreak(cleanSegment, `${keyPrefix}-r`, inCode)
  }

  const parts = cleanSegment.split(ctx.traceRegex)
  return parts.map((part, idx) => {
    const tr = ctx.traceMap.get(part)
    if (!tr) {
      return (
        <React.Fragment key={`${keyPrefix}-${idx}`}>
          {renderNumericUnitsNoBreak(part, `${keyPrefix}-rn-${idx}`, inCode)}
        </React.Fragment>
      )
    }

    const isLinked = Boolean(ctx.activeOriginal && part === ctx.activeOriginal)
    const isWarning = tr.kind === 'external_unscaled_warning'
    const isEntity = tr.kind === 'entity'
    const isSymbolic = tr.kind === 'symbolic_slot' || tr.kind === 'fpe'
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
        tabIndex={0}
        className={`group relative inline-flex items-baseline cursor-help tabular-nums whitespace-nowrap transition-colors animate-restore-flash focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/40 ${tokenCls}`}
      >
        <span>{part}</span>
        {isLinked && ctx.activeIndex != null && (
          <span
            aria-hidden="true"
            className="ml-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-[3px] bg-[#1B4FD8] text-white font-mono text-[11px] font-semibold leading-none self-center tabular-nums select-none"
          >
            {ctx.activeIndex}
          </span>
        )}
        <span
          role="tooltip"
          className="pointer-events-none invisible opacity-0 group-hover:visible group-hover:opacity-100 group-focus-within:visible group-focus-within:opacity-100 transition-opacity duration-150 absolute left-0 bottom-full mb-2 z-40 w-max max-w-[300px] whitespace-normal px-3 py-2 rounded-[6px] bg-white border border-[#D0D5DD] elevation-popover text-left"
        >
          <span className="block text-[12px] font-sans font-normal text-[#475467] leading-snug mb-1">
            {getTraceKindLabel(tr.kind)}
          </span>
          <span className="block font-mono text-[12px] font-medium text-[#111827] leading-snug break-all tabular-nums">
            {tr.formula || `${tr.cloaked_text} → ${tr.restored_text}`}
          </span>
          {typeof tr.error_bound === 'number' && Number.isFinite(tr.error_bound) && (
            <span className="block font-mono text-[12px] text-[#0F766E] mt-1 tabular-nums">
              可证舍入误差上界 ≤ ±{tr.error_bound.toFixed(4)}
            </span>
          )}
        </span>
      </span>
    )
  })
}

function renderFormattedInline(
  line: string,
  ctx: TraceRenderCtx,
  keyPrefix: string,
): React.ReactNode[] {
  const chunks = line.split(INLINE_MASTER_RE)
  return chunks.map((chunk, idx) => {
    if (!chunk) return null

    // 1. Inline code (`...`) — preserve trace highlighting inside code spans
    if (chunk.startsWith('`') && chunk.endsWith('`') && chunk.length > 2) {
      const inner = chunk.slice(1, -1)
      return (
        <code
          key={`${keyPrefix}-code-${idx}`}
          className={
            ctx.isDark
              ? 'px-1.5 py-0.5 mx-0.5 rounded bg-[#162033] border border-[#27354C] font-mono text-[12px] text-[#7DD3FC]'
              : ctx.variant === 'cloud'
                ? 'px-1 py-0.5 mx-0.5 rounded bg-[#EEF2F7] border border-[#E2E7EE] font-mono text-[12px] text-[#0B1220]'
                : 'px-1.5 py-0.5 mx-0.5 rounded bg-[#EEF2F7] border border-[#E2E7EE] font-mono text-[12.5px] text-[#0B1220]'
          }
        >
          {renderInlineWithTraces(inner, ctx, `${keyPrefix}-ci-${idx}`, {
            stripStrayBold: false,
            inCode: true,
          })}
        </code>
      )
    }

    // 2. Markdown link [label](url) — balanced-paren URLs, strictly allow http:// and https:// only
    if (chunk.startsWith('[') && chunk.includes('](') && chunk.endsWith(')')) {
      const match = chunk.match(/^\[([^\]\n]+)\]\(((?:[^\s()]+|\([^\s()]*\))+)\)$/)
      if (match) {
        const [, label, rawUrl] = match
        const safeUrl = getSafeHttpUrl(rawUrl)
        if (safeUrl) {
          return (
            <a
              key={`${keyPrefix}-a-${idx}`}
              href={safeUrl}
              target="_blank"
              rel="noopener noreferrer"
              className={
                ctx.isDark
                  ? 'text-[#38BDF8] underline decoration-[#38BDF8]/40 hover:decoration-[#38BDF8] underline-offset-2 break-words'
                  : 'text-[#1D4ED8] underline decoration-[#1D4ED8]/40 hover:decoration-[#1D4ED8] underline-offset-2 break-words'
              }
            >
              {renderInlineWithTraces(label, ctx, `${keyPrefix}-ai-${idx}`)}
            </a>
          )
        }
        // Reject unsafe schemes (javascript:, data:, vbscript:, etc.) -> render inert text only
        return (
          <React.Fragment key={`${keyPrefix}-unsafe-${idx}`}>
            {renderInlineWithTraces(label, ctx, `${keyPrefix}-ui-${idx}`)}
          </React.Fragment>
        )
      }
    }

    // 3. Bold + Italic (***...***)
    if (chunk.startsWith('***') && chunk.endsWith('***') && chunk.length > 6) {
      const inner = chunk.slice(3, -3)
      return (
        <strong
          key={`${keyPrefix}-bi-${idx}`}
          className={`font-semibold ${ctx.isDark ? 'text-white' : 'text-[#0B1220]'}`}
        >
          <em className="italic">
            {renderInlineWithTraces(inner, ctx, `${keyPrefix}-bii-${idx}`)}
          </em>
        </strong>
      )
    }

    // 4. Bold (**...**)
    if (chunk.startsWith('**') && chunk.endsWith('**') && chunk.length > 4) {
      const inner = chunk.slice(2, -2)
      return (
        <strong
          key={`${keyPrefix}-b-${idx}`}
          className={`font-semibold ${ctx.isDark ? 'text-white' : 'text-[#0B1220]'}`}
        >
          {renderInlineWithTraces(inner, ctx, `${keyPrefix}-binner-${idx}`)}
        </strong>
      )
    }

    // 5. Strikethrough (~~...~~)
    if (chunk.startsWith('~~') && chunk.endsWith('~~') && chunk.length > 4) {
      const inner = chunk.slice(2, -2)
      return (
        <del
          key={`${keyPrefix}-del-${idx}`}
          className={`line-through ${ctx.isDark ? 'text-[#7B8BA3]' : 'text-[#64748B]'}`}
        >
          {renderInlineWithTraces(inner, ctx, `${keyPrefix}-deli-${idx}`)}
        </del>
      )
    }

    // 6. Italic (*...*)
    if (chunk.startsWith('*') && chunk.endsWith('*') && chunk.length > 2) {
      const inner = chunk.slice(1, -1)
      return (
        <em
          key={`${keyPrefix}-em-${idx}`}
          className={`italic ${ctx.isDark ? 'text-[#CBD5E1]' : 'text-[#1F2937]'}`}
        >
          {renderInlineWithTraces(inner, ctx, `${keyPrefix}-emi-${idx}`)}
        </em>
      )
    }

    return (
      <React.Fragment key={`${keyPrefix}-t-${idx}`}>
        {renderInlineWithTraces(chunk, ctx, `${keyPrefix}-ti-${idx}`)}
      </React.Fragment>
    )
  })
}

const FencedCodeBlock = React.memo(function FencedCodeBlock({
  lang,
  code,
  ctx,
  blockKey,
}: {
  lang: string
  code: string
  ctx: TraceRenderCtx
  blockKey: number
}) {
  const [copied, setCopied] = useState(false)

  const handleCopy = useCallback(async () => {
    const ok = await copyToClipboard(code)
    if (ok) {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1600)
    }
  }, [code])

  const codeLines = code.split('\n')

  return (
    <div
      className={
        ctx.isDark
          ? 'my-2 rounded-[6px] border border-[#27354C] overflow-hidden bg-[#0A0F1A]'
          : 'my-2 rounded-[6px] border border-[#E2E7EE] overflow-hidden bg-[#F6F8FB]'
      }
    >
      <div
        className={
          ctx.isDark
            ? 'h-7 px-3 bg-[#111827] border-b border-[#27354C] flex items-center justify-between gap-2 text-[11.5px]'
            : 'h-7 px-3 bg-[#EEF2F7] border-b border-[#E2E7EE] flex items-center justify-between gap-2 text-[11.5px]'
        }
      >
        <span
          className={`font-mono font-medium uppercase tracking-[0.03em] ${
            ctx.isDark ? 'text-[#94A3B8]' : 'text-[#425066]'
          }`}
        >
          {lang || 'code'}
        </span>
        <button
          type="button"
          onClick={() => void handleCopy()}
          className={
            ctx.isDark
              ? 'h-5 px-2 rounded-[3px] bg-[#162033] hover:bg-[#1E293B] border border-[#314159] text-[#DCE5F2] hover:text-[#38BDF8] text-[11px] font-medium inline-flex items-center gap-1 transition-colors'
              : 'h-5 px-2 rounded-[3px] bg-white hover:bg-[#EFF6FF] border border-[#CBD5E1] hover:border-[#93C5FD] text-[#425066] hover:text-[#1D4ED8] text-[11px] font-medium inline-flex items-center gap-1 transition-colors'
          }
        >
          {copied ? (
            <>
              <Check className={`w-3 h-3 ${ctx.isDark ? 'text-[#2DD4BF]' : 'text-[#0D9488]'}`} />
              <span>已复制</span>
            </>
          ) : (
            <>
              <Copy className="w-3 h-3" />
              <span>复制</span>
            </>
          )}
        </button>
      </div>
      <pre
        className={
          ctx.isDark
            ? 'p-3 overflow-x-auto font-mono text-[12px] leading-[1.65] text-[#EDF2FA] bg-[#0A0F1A]'
            : 'p-3 overflow-x-auto font-mono text-[12px] leading-[1.65] text-[#0B1220] bg-white'
        }
      >
        <code>
          {codeLines.map((ln, idx) => (
            <React.Fragment key={`cb-${blockKey}-${idx}`}>
              {renderInlineWithTraces(ln, ctx, `cb-${blockKey}-${idx}`, {
                stripStrayBold: false,
                inCode: true,
              })}
              {idx < codeLines.length - 1 ? '\n' : null}
            </React.Fragment>
          ))}
        </code>
      </pre>
    </div>
  )
})

function alignClass(align: TableAlign): string {
  if (align === 'right') return 'text-right'
  if (align === 'center') return 'text-center'
  return 'text-left'
}

function renderHeadingElement(
  level: number,
  key: number,
  className: string,
  children: React.ReactNode,
) {
  switch (level) {
    case 1:
      return (
        <h1 key={key} className={className}>
          {children}
        </h1>
      )
    case 2:
      return (
        <h2 key={key} className={className}>
          {children}
        </h2>
      )
    case 3:
      return (
        <h3 key={key} className={className}>
          {children}
        </h3>
      )
    case 4:
      return (
        <h4 key={key} className={className}>
          {children}
        </h4>
      )
    case 5:
      return (
        <h5 key={key} className={className}>
          {children}
        </h5>
      )
    case 6:
    default:
      return (
        <h6 key={key} className={className}>
          {children}
        </h6>
      )
  }
}

export const RichTraceMarkdown = React.memo(function RichTraceMarkdown({
  text,
  traces = [],
  variant = 'restored',
  theme = 'light',
  activeOriginal = null,
  activeCloaked = null,
  activeIndex = null,
}: Props) {
  const isDark = theme === 'dark'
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

  const blocks = useMemo(() => (text ? parseMarkdownBlocks(text) : []), [text])

  if (!text) return null

  const ctx: TraceRenderCtx = {
    traceMap,
    traceRegex,
    variant,
    isDark,
    activeOriginal,
    activeCloaked,
    activeIndex,
  }

  const baseTextCls = isDark
    ? 'font-sans text-[13.5px] leading-[1.72] text-[#DCE5F2] prose-cjk'
    : variant === 'cloud'
      ? 'font-sans text-[13.5px] leading-[1.7] text-[#344054] prose-cjk'
      : 'font-sans text-[14px] leading-[1.72] text-[#1E293B] prose-cjk'

  return (
    <div className={`space-y-2 ${baseTextCls}`}>
      {blocks.map((block) => {
        switch (block.type) {
          case 'blank':
            return <div key={block.key} className="h-1" />

          case 'hr':
            return (
              <hr
                key={block.key}
                className={`border-t my-2 ${isDark ? 'border-[#1E293B]' : 'border-[#E2E7EE]'}`}
              />
            )

          case 'code':
            return (
              <FencedCodeBlock
                key={block.key}
                lang={block.lang}
                code={block.code}
                ctx={ctx}
                blockKey={block.key}
              />
            )

          case 'table':
            return (
              <div
                key={block.key}
                className={
                  isDark
                    ? 'my-2 overflow-x-auto border border-[#27354C] rounded-[6px] bg-[#0D1320]'
                    : 'my-2 overflow-x-auto border border-[#E2E7EE] rounded-[6px] bg-white'
                }
              >
                <table className="w-full border-collapse text-[12.5px] leading-[1.55]">
                  <thead>
                    <tr
                      className={
                        isDark
                          ? 'bg-[#162033] border-b border-[#27354C] text-[#A7B5CA]'
                          : 'bg-[#F6F8FB] border-b border-[#E2E7EE] text-[#425066]'
                      }
                    >
                      {block.headers.map((header, cIdx) => (
                        <th
                          key={`th-${block.key}-${cIdx}`}
                          className={`py-2 px-3 font-medium whitespace-nowrap ${alignClass(block.aligns[cIdx])}`}
                        >
                          {renderFormattedInline(header, ctx, `th-${block.key}-${cIdx}`)}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className={isDark ? 'divide-y divide-[#1E293B]' : 'divide-y divide-[#EEF2F7]'}>
                    {block.rows.map((row, rIdx) => (
                      <tr
                        key={`tr-${block.key}-${rIdx}`}
                        className={isDark ? 'hover:bg-[#141D2E]' : 'hover:bg-[#F8FAFC]'}
                      >
                        {row.map((cell, cIdx) => (
                          <td
                            key={`td-${block.key}-${rIdx}-${cIdx}`}
                            className={`py-2 px-3 align-top ${isDark ? 'text-[#EDF2FA]' : 'text-[#0B1220]'} ${alignClass(block.aligns[cIdx])}`}
                          >
                            {renderFormattedInline(cell, ctx, `td-${block.key}-${rIdx}-${cIdx}`)}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )

          case 'blockquote':
            return (
              <blockquote
                key={block.key}
                className={
                  isDark
                    ? 'border-l-2 border-[#38BDF8]/60 bg-[#141D2E] pl-3.5 pr-3 py-2 my-2 rounded-r-[4px] text-[#CBD5E1] space-y-1'
                    : 'border-l-2 border-[#1D4ED8]/45 bg-[#F6F8FB] pl-3.5 pr-3 py-2 my-2 rounded-r-[4px] text-[#344054] space-y-1'
                }
              >
                {block.lines.map((qLine, qIdx) =>
                  qLine.trim() ? (
                    <p key={`bq-${block.key}-${qIdx}`}>
                      {renderFormattedInline(qLine, ctx, `bq-${block.key}-${qIdx}`)}
                    </p>
                  ) : (
                    <div key={`bq-${block.key}-${qIdx}`} className="h-1" />
                  ),
                )}
              </blockquote>
            )

          case 'heading': {
            const hCls = isDark
              ? 'text-[14px] font-semibold text-white pt-1.5'
              : variant === 'cloud'
                ? 'text-[14px] font-semibold text-[#0B1220] pt-1.5'
                : block.level <= 2
                  ? 'text-[15.5px] font-semibold text-[#0B1220] tracking-[-0.01em] pt-2'
                  : block.level <= 4
                    ? 'text-[14.5px] font-semibold text-[#0B1220] tracking-[-0.01em] pt-1.5'
                    : 'text-[13.5px] font-semibold text-[#425066] pt-1'
            return renderHeadingElement(
              block.level,
              block.key,
              hCls,
              renderFormattedInline(block.content, ctx, `h-${block.key}`),
            )
          }

          case 'ul_group':
            return (
              <ul key={block.key} className="space-y-1 list-none pl-1">
                {block.items.map((item) => (
                  <li
                    key={item.key}
                    style={item.indent > 0 ? { paddingLeft: `${item.indent * 16}px` } : undefined}
                    className="flex items-start gap-2.5"
                  >
                    <span
                      aria-hidden="true"
                      className={`mt-[10px] w-1.5 h-1.5 shrink-0 ${
                        item.indent > 0
                          ? isDark
                            ? 'rounded-full border border-[#7B8BA3] bg-transparent'
                            : 'rounded-full border border-[#64748B] bg-white'
                          : isDark
                            ? 'rounded-full bg-[#38BDF8]'
                            : 'rounded-full bg-[#64748B]'
                      }`}
                    />
                    <div className="flex-1 min-w-0">
                      {renderFormattedInline(item.content, ctx, `ul-${item.key}`)}
                    </div>
                  </li>
                ))}
              </ul>
            )

          case 'ol_group':
            return (
              <ol key={block.key} className="space-y-1 list-none">
                {block.items.map((item) => (
                  <li
                    key={item.key}
                    style={item.indent > 0 ? { paddingLeft: `${item.indent * 16}px` } : undefined}
                    className="flex items-start gap-2"
                  >
                    <span
                      className={`w-5 text-right font-mono text-[13px] shrink-0 tabular-nums leading-[1.7] ${
                        isDark ? 'text-[#7B8BA3]' : 'text-[#425066]'
                      }`}
                    >
                      {item.marker}
                    </span>
                    <div className="flex-1 min-w-0">
                      {renderFormattedInline(item.content, ctx, `ol-${item.key}`)}
                    </div>
                  </li>
                ))}
              </ol>
            )

          case 'paragraph':
          default:
            return (
              <p key={block.key}>
                {renderFormattedInline(block.content, ctx, `p-${block.key}`)}
              </p>
            )
        }
      })}
    </div>
  )
})
