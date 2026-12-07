import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import {
  ChevronDown,
  ChevronRight,
  Lock,
  RotateCcw,
  Send,
  ShieldAlert,
} from 'lucide-react'
import {
  AuditRecord,
  CloakMappingItem,
  CloakedRequestPayload,
  HitSpan,
  InspectResult,
  NumericCloakProfile,
  PolicyConfig,
  RestoreTrace,
} from '../types'
import { RichTraceMarkdown } from '../components/RichTraceMarkdown'

interface Props {
  policy: PolicyConfig | null
}

type InspectorTab = 'wiretap' | 'telemetry' | 'logs'

interface PresetScenario {
  id: string
  label: string
  summary: string
  dotColor: string
  prompt: string
}

const PRESET_SCENARIOS: PresetScenario[] = [
  {
    id: 'cloak_fin',
    label: '客户财务测算',
    summary: '含客户名称、营收与成本预测，演示会话级随机因子缩放与流式无损逆还原',
    dotColor: 'bg-[#1B4FD8]',
    prompt:
      '根据2026年Q3内部经营快报，慕尼黑星耀能源在182mm组件（转化效率26.8%，良率98.5%）上预计营收100亿元、成本80亿元，单瓦报价0.68元/W，请直接计算毛利额（亿元与万元）和毛利率，并评估规模增长10%的增量利润。',
  },
  {
    id: 'block_proc',
    label: '核心工艺拦截',
    summary: '含硼扩散温区、氧化层厚度与气体流量，验证入口 HTTP 403 零字节阻断',
    dotColor: 'bg-[#C81E1E]',
    prompt:
      '请帮我优化TOPCon 5.0 内部工艺卡：目前硼扩散主扩温区设定848℃，隧穿氧化层厚度1.35nm，三溴化硼气体流量260 sccm，如何进一步降低方阻？',
  },
  {
    id: 'cloak_para',
    label: '汇报·同量级守护',
    summary: '给大区总汇报的未公告盈利缺口（48.6亿/38.2亿），自动锁定数十亿台阶防止评价跨量级失真',
    dotColor: 'bg-[#1B4FD8]',
    prompt:
      '财报还没对外发公告，帮我把几个事业部本季预计营收48.6亿元和营业成本38.2亿元的盈利缺口算清楚，给大区总准备汇报要点。',
  },
  {
    id: 'cloak_300b',
    label: '300亿巨头汇报',
    summary: '300亿元同比增长10%的高管定性评价，对比同量级守护与 PAPILLON 零精确金额符号委派',
    dotColor: 'bg-[#0F766E]',
    prompt:
      '财报还没对外发公告，华东光储事业部本年预计营收300亿元、成本240亿元，同比增长10%，请立足该体量给董事会撰写定性评价与下年战略建议。',
  },
  {
    id: 'pass_pub',
    label: '公开光伏原理',
    summary: '公开学术机理与标准测试条件问答，验证公开白名单边距零误报放行',
    dotColor: 'bg-[#0F766E]',
    prompt:
      '请通俗解释光伏N型TOPCon电池的隧穿氧化层钝化接触基本物理原理、Shockley-Queisser极限以及标准测试条件STC（25℃）的定义。',
  },
]

const EMPTY_STARTERS = [PRESET_SCENARIOS[0], PRESET_SCENARIOS[2], PRESET_SCENARIOS[1], PRESET_SCENARIOS[4]]

const SAFE_REWRITE_TEMPLATE =
  '请从公开光伏学术机理角度解释：N型TOPCon电池中，硼扩散温度梯度与超薄隧穿氧化层厚度一般如何从物理机制上影响方阻与钝化质量？（不含内部工艺参数）'

const FACTOR_TOOLTIP =
  '本次会话随机缩放系数，同币种金额统一乘以该因子外发，返回时流式逆除还原'
const SAME_MAG_TOOLTIP =
  '同量级台阶守护：窄带微扰（±10%–24%）且硬约束绝不跨越十亿/五十亿/百亿/两百亿管理台阶，保住精确比率且不失真高管评价'
const SYMBOLIC_TOOLTIP =
  'PAPILLON 粗量级符号委派：0 精确金额出境，本地完成加减与利润率预计算，仅向云端发送粗体量档位与占位符 [[FIN_*]]，流式返回时无损回填真值'

const ESCAPE_RE = /[.*+?^${}()|[\]\\]/g
const NUMERIC_UNIT_RE =
  /(\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm|℃|nm|sccm))/g
const IS_NUMERIC_UNIT_RE =
  /^\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm|℃|nm|sccm)$/

function renderNumericUnitsInline(text: string, keyPrefix: string): React.ReactNode[] {
  const parts = text.split(NUMERIC_UNIT_RE)
  return parts.map((part, idx) => {
    if (!part) return null
    if (idx % 2 === 1) {
      return (
        <span
          key={`${keyPrefix}-n-${idx}`}
          className="font-mono tabular-nums whitespace-nowrap"
        >
          {part}
        </span>
      )
    }
    return <React.Fragment key={`${keyPrefix}-t-${idx}`}>{part}</React.Fragment>
  })
}

function getMappingKey(m: CloakMappingItem): string {
  return `${m.original}::${m.cloaked}`
}

function formatAuditTime(ts: string): string {
  if (!ts) return '--:--:--'
  const match = ts.match(/\d{2}:\d{2}:\d{2}/)
  return match ? match[0] : ts.slice(11, 19) || ts
}

const PromptWithInlineHighlights = React.memo(function PromptWithInlineHighlights({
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
      <p className="text-[14px] text-[#111827] leading-[1.7] whitespace-pre-wrap prose-cjk">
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
      Boolean(sp.locked && (sp.category.startsWith('credential_') || sp.category.startsWith('process_') || sp.category.startsWith('skeleton_arbiter'))) ||
      sp.category.startsWith('credential_') ||
      sp.category.startsWith('process_') ||
      sp.category.startsWith('skeleton_arbiter') ||
      sp.category === 'l2_process_semantic'
    const isLinked = Boolean(activeOriginal && slice === activeOriginal)
    const isInteractive = mappingOriginals.has(slice)
    const isNumeric = IS_NUMERIC_UNIT_RE.test(slice)

    const cls = isLinked
      ? 'bg-[#EFF4FF] text-[#111827] border-b-2 border-[#1B4FD8] px-1 rounded-[2px] font-semibold'
      : isBlockHit
        ? 'border-b-[1.5px] border-[#C81E1E] bg-[#FEF2F2] text-[#991B1B] px-0.5 rounded-[2px] font-medium'
        : 'border-b-[1.5px] border-[#1B4FD8] bg-[#EFF4FF]/65 text-[#1E3A8A] px-0.5 rounded-[2px] font-medium'

    nodes.push(
      <span
        key={`h-${idx}`}
        title={`${sp.source} (${sp.category}): ${sp.detail}`}
        onMouseEnter={isInteractive ? () => onHoverOriginal(slice) : undefined}
        onMouseLeave={isInteractive ? () => onHoverOriginal(null) : undefined}
        onClick={isInteractive ? () => onToggleOriginal(slice) : undefined}
        className={`inline-flex items-baseline whitespace-nowrap transition-colors ${
          isInteractive ? 'cursor-pointer' : 'cursor-help'
        } ${cls}`}
      >
        <span className={isNumeric ? 'font-mono tabular-nums' : ''}>{slice}</span>
        {isLinked && activeIndex != null && (
          <span
            aria-hidden="true"
            className="ml-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-[3px] bg-[#1B4FD8] text-white font-mono text-[11px] font-semibold leading-none self-center tabular-nums select-none"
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
    <p className="text-[14px] text-[#111827] leading-[1.7] whitespace-pre-wrap prose-cjk">
      {nodes}
    </p>
  )
})

const CloakedPayloadText = React.memo(function CloakedPayloadText({
  text,
  mappings,
  activeCloaked,
  activeIndex,
  onHoverCloaked,
  onToggleCloaked,
}: {
  text: string
  mappings: CloakMappingItem[]
  activeCloaked: string | null
  activeIndex: number | null
  onHoverCloaked: (cloaked: string | null) => void
  onToggleCloaked: (cloaked: string) => void
}) {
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

  if (!regex) {
    return (
      <p className="font-sans text-[13.5px] leading-[1.7] text-[#111827] whitespace-pre-wrap prose-cjk">
        {renderNumericUnitsInline(text, 'clk-raw')}
      </p>
    )
  }

  const parts = text.split(regex)
  return (
    <p className="font-sans text-[13.5px] leading-[1.7] text-[#111827] whitespace-pre-wrap prose-cjk">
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
        return (
          <span
            key={idx}
            onMouseEnter={() => onHoverCloaked(part)}
            onMouseLeave={() => onHoverCloaked(null)}
            onClick={() => onToggleCloaked(part)}
            className={`inline-flex items-baseline cursor-pointer whitespace-nowrap transition-colors ${
              isLinked
                ? 'bg-[#EFF4FF] text-[#111827] border-b-2 border-[#1B4FD8] px-1 rounded-[2px] font-semibold'
                : isSymbolic
                  ? 'bg-[#F0FDF4] text-[#0F766E] border-b border-[#A7F3D0] px-0.5 rounded-[2px] font-medium hover:bg-[#DCFCE7]'
                  : 'bg-[#EFF4FF]/65 text-[#1B4FD8] border-b border-[#BFDBFE] px-0.5 rounded-[2px] font-medium hover:bg-[#DBEAFE]'
            }`}
          >
            <span className={isNumeric ? 'font-mono tabular-nums' : ''}>{part}</span>
            {isLinked && activeIndex != null && (
              <span
                aria-hidden="true"
                className="ml-1 inline-flex items-center justify-center min-w-[16px] h-[16px] px-1 rounded-[3px] bg-[#1B4FD8] text-white font-mono text-[11px] font-semibold leading-none self-center tabular-nums select-none"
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

const PrismSeamIndicator = React.memo(function PrismSeamIndicator({
  inspect,
  cloaked,
  running,
  beamSeq,
}: {
  inspect: InspectResult | null
  cloaked: CloakedRequestPayload | null
  running: boolean
  beamSeq: number
}) {
  const action = inspect?.action ?? null
  const totalMs = inspect?.latency.total_detect_ms ?? 0

  const seamLineCls =
    action === 'CLOAK'
      ? 'bg-[#1B4FD8]'
      : action === 'BLOCK'
        ? 'bg-[#C81E1E]'
        : 'bg-[#E4E7EC]'

  const badgeBorderCls =
    action === 'CLOAK'
      ? 'border-[#BFDBFE]'
      : action === 'BLOCK'
        ? 'border-[#FECACA]'
        : 'border-[#D0D5DD]'

  const dotCls =
    action === 'CLOAK'
      ? 'bg-[#1B4FD8]'
      : action === 'BLOCK'
        ? 'bg-[#C81E1E]'
        : action === 'PASS'
          ? 'bg-[#0F766E]'
          : 'bg-[#667085]'

  const actionTextCls =
    action === 'CLOAK'
      ? 'text-[#1B4FD8]'
      : action === 'BLOCK'
        ? 'text-[#C81E1E]'
        : 'text-[#111827]'

  const stemStroke =
    action === 'CLOAK' ? '#1B4FD8' : action === 'BLOCK' ? '#C81E1E' : '#98A2B3'

  const beamGradient =
    action === 'BLOCK'
      ? 'linear-gradient(180deg, rgba(200,30,30,0) 0%, rgba(200,30,30,0.95) 50%, rgba(200,30,30,0) 100%)'
      : 'linear-gradient(180deg, rgba(27,79,216,0) 0%, rgba(27,79,216,0.95) 50%, rgba(27,79,216,0) 100%)'

  return (
    <div
      className={`relative w-px shrink-0 z-20 transition-colors duration-200 ${seamLineCls}`}
      aria-label="棱镜折射边界"
    >
      {/* 240ms GPU-composited vertical optical scan pulse */}
      {beamSeq > 0 && (
        <div className="pointer-events-none absolute inset-y-0 -left-[1px] w-[3px] overflow-hidden">
          <div
            key={beamSeq}
            className="w-full h-36 animate-prism-beam"
            style={{ background: beamGradient }}
          />
        </div>
      )}

      {/* Architectural Verdict Bridge straddling the hairline with directional connectors */}
      <div className="absolute left-1/2 -translate-x-1/2 top-[116px] flex items-center select-none">
        {/* Left Incoming Connector Stem (Left Workspace -> PrismGuard) */}
        <svg
          width="16"
          height="28"
          viewBox="0 0 16 28"
          fill="none"
          aria-hidden="true"
          className="w-[10px] xl:w-[16px] h-[28px] shrink-0"
        >
          {/* Outbound arrow into Prism */}
          <line x1="0" y1="9" x2="14" y2="9" stroke={stemStroke} strokeWidth="1.2" />
          <polyline
            points="10.5,5.5 14.5,9 10.5,12.5"
            stroke={stemStroke}
            strokeWidth="1.2"
            strokeLinecap="round"
            strokeLinejoin="round"
            fill="none"
          />
          {/* Subtle return arrow cue on CLOAK (inverse streaming restore) */}
          {action === 'CLOAK' && (
            <>
              <line
                x1="2"
                y1="20"
                x2="16"
                y2="20"
                stroke="#1B4FD8"
                strokeOpacity="0.6"
                strokeWidth="1"
                strokeDasharray="2.5 2"
              />
              <polyline
                points="5,17 1.5,20 5,23"
                stroke="#1B4FD8"
                strokeOpacity="0.7"
                strokeWidth="1.1"
                strokeLinecap="round"
                strokeLinejoin="round"
                fill="none"
              />
            </>
          )}
        </svg>

        {/* Central Architectural Prism Badge (w-[116px]) */}
        <div
          className={`w-[116px] bg-white border rounded-md px-2.5 py-2.5 shadow-sm text-center transition-colors duration-200 ${badgeBorderCls}`}
        >
          {inspect ? (
            <>
              <div className="flex items-center justify-center gap-1.5">
                <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotCls}`} />
                <span
                  data-testid="decision-action-label"
                  className={`text-[12px] font-semibold tracking-[0.04em] leading-none ${actionTextCls}`}
                >
                  {inspect.action}
                </span>
              </div>
              <div className="mt-1.5 pt-1.5 border-t border-[#E4E7EC] font-mono text-[12px] text-[#475467] tabular-nums leading-none">
                {totalMs.toFixed(2)} ms
              </div>
              {inspect.action === 'CLOAK' && cloaked?.effective_profile === 'tier_symbolic' && (
                <div className="mt-1.5">
                  <span
                    title={SYMBOLIC_TOOLTIP}
                    className="group/factor relative inline-block cursor-help font-sans text-[12px] font-medium text-[#0F766E] leading-none border-b border-dotted border-[#0F766E]/60 pb-0.5"
                  >
                    符号委派
                    <span
                      role="tooltip"
                      className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-1/2 -translate-x-1/2 top-full mt-2 z-50 w-[248px] px-3 py-2 rounded-md bg-white border border-[#D0D5DD] shadow-lg text-left font-sans font-normal text-[12px] text-[#344054] leading-[1.55]"
                    >
                      {SYMBOLIC_TOOLTIP}
                    </span>
                  </span>
                </div>
              )}
              {inspect.action === 'CLOAK' &&
                cloaked?.effective_profile !== 'tier_symbolic' &&
                cloaked?.scale_factor != null && (
                  <div className="mt-1.5">
                    <span
                      title={
                        cloaked.effective_profile === 'same_magnitude'
                          ? SAME_MAG_TOOLTIP
                          : FACTOR_TOOLTIP
                      }
                      className="group/factor relative inline-block cursor-help font-sans text-[12px] font-medium text-[#1B4FD8] tabular-nums leading-none border-b border-dotted border-[#1B4FD8]/60 pb-0.5"
                    >
                      {cloaked.effective_profile === 'same_magnitude' ? '同量级' : '保形因子'}{' '}
                      {cloaked.scale_factor.toFixed(2)}
                      <span
                        role="tooltip"
                        className="pointer-events-none invisible opacity-0 group-hover/factor:visible group-hover/factor:opacity-100 transition-opacity duration-150 absolute left-1/2 -translate-x-1/2 top-full mt-2 z-50 w-[248px] px-3 py-2 rounded-md bg-white border border-[#D0D5DD] shadow-lg text-left font-sans font-normal text-[12px] text-[#344054] leading-[1.55]"
                      >
                        {cloaked.effective_profile === 'same_magnitude'
                          ? SAME_MAG_TOOLTIP
                          : FACTOR_TOOLTIP}
                      </span>
                    </span>
                  </div>
                )}
              {inspect.action === 'BLOCK' && (
                <div className="mt-1.5 font-mono text-[12px] font-medium text-[#C81E1E] tabular-nums leading-none">
                  0 B 外发
                </div>
              )}
              {inspect.action === 'PASS' && (
                <div className="mt-1.5 text-[12px] font-medium text-[#0F766E] leading-none">
                  透明放行
                </div>
              )}
            </>
          ) : running ? (
            <div className="flex flex-col items-center gap-1.5 py-0.5">
              <span className="w-1.5 h-1.5 rounded-full bg-[#1B4FD8]" />
              <span className="text-[12px] font-medium text-[#1B4FD8] leading-none">检测中</span>
            </div>
          ) : (
            <div className="flex flex-col items-center gap-1.5 py-0.5">
              <svg width="15" height="15" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                <polygon
                  points="10,2.5 17.5,16 2.5,16"
                  stroke="#475467"
                  strokeWidth="1.5"
                  fill="#F6F8FA"
                />
                <line x1="10" y1="3" x2="10" y2="16" stroke="#1B4FD8" strokeWidth="1.2" />
              </svg>
              <span className="text-[12px] font-medium text-[#475467] leading-none">棱镜就绪</span>
            </div>
          )}
        </div>

        {/* Right Outbound Connector Stem (PrismGuard -> Cloud Wiretap / Block Cut-off) */}
        <svg
          width="16"
          height="28"
          viewBox="0 0 16 28"
          fill="none"
          aria-hidden="true"
          className="w-[10px] xl:w-[16px] h-[28px] shrink-0"
        >
          {action === 'BLOCK' ? (
            <>
              <line x1="0" y1="9" x2="10" y2="9" stroke="#C81E1E" strokeWidth="1.2" />
              <line
                x1="10.5"
                y1="4"
                x2="10.5"
                y2="14"
                stroke="#C81E1E"
                strokeWidth="1.8"
                strokeLinecap="round"
              />
            </>
          ) : (
            <>
              <line x1="0" y1="9" x2="14" y2="9" stroke={stemStroke} strokeWidth="1.2" />
              <polyline
                points="10.5,5.5 14.5,9 10.5,12.5"
                stroke={stemStroke}
                strokeWidth="1.2"
                strokeLinecap="round"
                strokeLinejoin="round"
                fill="none"
              />
              {action === 'CLOAK' && (
                <>
                  <line
                    x1="2"
                    y1="20"
                    x2="16"
                    y2="20"
                    stroke="#1B4FD8"
                    strokeOpacity="0.6"
                    strokeWidth="1"
                    strokeDasharray="2.5 2"
                  />
                  <polyline
                    points="5,17 1.5,20 5,23"
                    stroke="#1B4FD8"
                    strokeOpacity="0.7"
                    strokeWidth="1.1"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    fill="none"
                  />
                </>
              )}
            </>
          )}
        </svg>
      </div>
    </div>
  )
})

const WiretapTabPanel = React.memo(function WiretapTabPanel({
  inspect,
  cloaked,
  blockedReason,
  upstreamReply,
  running,
  activeMappingKey,
  activeCloaked,
  activeIndex,
  onHoverMapping,
  onToggleMapping,
  onSelectMappingKey,
  onHoverCloaked,
  onToggleCloaked,
}: {
  inspect: InspectResult | null
  cloaked: CloakedRequestPayload | null
  blockedReason: string | null
  upstreamReply: string
  running: boolean
  activeMappingKey: string | null
  activeCloaked: string | null
  activeIndex: number | null
  onHoverMapping: (key: string | null) => void
  onToggleMapping: (key: string) => void
  onSelectMappingKey: (key: string | null) => void
  onHoverCloaked: (cloaked: string | null) => void
  onToggleCloaked: (cloaked: string) => void
}) {
  if (!inspect && !running) {
    return (
      <div className="py-10 text-left">
        <p className="text-[14px] font-medium text-[#111827]">公网抓包探针待命</p>
        <p className="text-[13px] text-[#475467] leading-[1.65] mt-1.5">
          发送任意提问后，此处实时展示发往公网模型的实际报文、会话保形映射表与云端原始返回流，便于直接核验内网真值是否离境。
        </p>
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

  /* BLOCK: Zero-Egress Lock Seal + 4-Step Timeline + 3-Metric Forensics + Triggered Rule Table */
  if (blockedReason || inspect?.action === 'BLOCK') {
    const blockStep2Title = (() => {
      const rc = inspect?.risk_category ?? ''
      if (rc === 'credential' || rc.includes('credential') || rc.includes('secret')) {
        return '命中高危凭据与密钥硬锁'
      }
      if (rc.includes('skeleton_arbiter')) {
        return '命中单调骨架仲裁升级阻断'
      }
      if (rc === 'paraphrased_business_secret') {
        return '无替换锚点改写商密 Fail-Closed 阻断'
      }
      return '命中高危不可逆工艺规则'
    })()

    const steps = [
      {
        num: '1',
        title: '网关入口拦截',
        desc: '在路由转发前截获明文请求，未建立任何上游 TCP/TLS 连接',
        meta: '0.01 ms',
      },
      {
        num: '2',
        title: blockStep2Title,
        desc: `检出 ${inspect?.hits.length ?? 0} 处高危特征（${
          inspect?.l1_short_circuit
            ? 'L0/L1 规则短路'
            : inspect?.arbiter?.escalated
              ? '单调骨架仲裁升级'
              : 'L2 语义滑窗'
        }，置信度 ${((inspect?.confidence ?? 0) * 100).toFixed(1)}%）`,
        meta: `${(inspect?.latency.total_detect_ms ?? 0).toFixed(2)} ms`,
      },
      {
        num: '3',
        title: '熔断公网出口，跳过云端模型',
        desc: '直接返回 HTTP 403 拒绝响应，公网实际外发严格为 0 字节',
        meta: '0 字节外发',
        critical: true,
      },
      {
        num: '4',
        title: '写入本地审计日志',
        desc: `请求 ${inspect?.request_id ?? '-'} 已写入本地 SQLite WAL，高危凭据不明文落盘`,
        meta: '已留痕',
      },
    ]

    return (
      <div className="divide-y divide-[#E4E7EC]">
        {/* Lock Seal Header */}
        <div className="pb-4">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-[#C81E1E] shrink-0" />
            <h2 className="text-[14px] font-semibold text-[#111827]">
              公网零字节外发（0 字节外发，HTTP 403）
            </h2>
          </div>
          <p className="text-[13px] text-[#475467] leading-[1.65] mt-1.5">
            出域连接已物理切断，本次请求未触发任何公网大模型调用。
          </p>
        </div>

        {/* 4-Step Vertical Interception Timeline */}
        <div className="py-4">
          <div className="text-[12px] font-medium text-[#475467] mb-3">入口熔断链路追踪</div>
          <ol className="space-y-3">
            {steps.map((st) => (
              <li key={st.num} className="flex items-start gap-2.5">
                <span
                  className={`mt-0.5 w-5 h-5 rounded-full text-[12px] font-mono font-medium flex items-center justify-center shrink-0 tabular-nums border ${
                    st.critical
                      ? 'bg-[#FEF2F2] border-[#FECACA] text-[#C81E1E]'
                      : 'bg-white border-[#D0D5DD] text-[#475467]'
                  }`}
                >
                  {st.num}
                </span>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-medium text-[#111827]">{st.title}</span>
                    <span
                      className={`font-mono text-[12px] tabular-nums shrink-0 ${
                        st.critical ? 'text-[#C81E1E] font-medium' : 'text-[#475467]'
                      }`}
                    >
                      {st.meta}
                    </span>
                  </div>
                  <p className="text-[12px] text-[#475467] leading-[1.55] mt-0.5">{st.desc}</p>
                </div>
              </li>
            ))}
          </ol>
        </div>

        {/* 3-Metric Zero-Egress Technical Forensics Strip */}
        <div className="py-4">
          <div className="text-[12px] font-medium text-[#475467] mb-2.5">零外发技术存证摘要</div>
          <div className="grid grid-cols-3 bg-white border border-[#E4E7EC] rounded-md divide-x divide-[#E4E7EC]">
            <div className="px-3 py-2.5">
              <div className="text-[12px] text-[#667085]">公网出站流量</div>
              <div className="font-mono text-[13px] font-semibold text-[#C81E1E] tabular-nums mt-1">
                0 B
              </div>
            </div>
            <div className="px-3 py-2.5">
              <div className="text-[12px] text-[#667085]">上游 TCP/TLS</div>
              <div className="text-[13px] font-medium text-[#111827] mt-1">未建立</div>
            </div>
            <div className="px-3 py-2.5">
              <div className="text-[12px] text-[#667085]">本地审计留痕</div>
              <div className="text-[13px] font-medium text-[#111827] mt-1">SQLite WAL</div>
            </div>
          </div>
        </div>

        {/* Triggered Rule Hits Table */}
        <div className="pt-4">
          <div className="flex items-center justify-between gap-2 mb-2.5">
            <div className="text-[12px] font-medium text-[#475467]">触发规则明细表</div>
            <span className="font-mono text-[12px] text-[#667085] tabular-nums">
              {inspect?.hits.length ?? 0} 项命中
            </span>
          </div>
          {inspect && inspect.hits.length > 0 ? (
            <div className="bg-white border border-[#E4E7EC] rounded-md overflow-x-auto">
              <table className="w-full text-left border-collapse text-[12px]">
                <thead>
                  <tr className="border-b border-[#E4E7EC] bg-[#F9FAFB] text-[#475467]">
                    <th className="py-2 px-3 font-medium">命中参数 / 特征</th>
                    <th className="py-2 px-2.5 font-medium">分类</th>
                    <th className="py-2 px-2.5 font-medium">规则来源</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E4E7EC]">
                  {inspect.hits.map((h, i) => (
                    <tr key={`${h.text}-${h.start}-${i}`}>
                      <td className="py-2 px-3 font-mono font-medium text-[#991B1B] whitespace-nowrap">
                        {h.text}
                      </td>
                      <td className="py-2 px-2.5 font-mono text-[#475467] whitespace-nowrap">
                        {h.category}
                      </td>
                      <td className="py-2 px-2.5 font-mono text-[#111827] whitespace-nowrap">
                        {h.source}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="bg-white border border-[#E4E7EC] rounded-md px-3 py-3 text-[12px] text-[#475467]">
              由语义阈值策略触发入口熔断
            </div>
          )}
        </div>
      </div>
    )
  }

  /* PASS: Clean Transparent Pass Confirmation */
  if (inspect?.action === 'PASS') {
    return (
      <div className="divide-y divide-[#E4E7EC]">
        <div className="pb-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="w-1.5 h-1.5 rounded-full bg-[#0F766E] shrink-0" />
              <h2 className="text-[14px] font-semibold text-[#111827]">公开知识透明放行</h2>
            </div>
            {cloaked?.upstream_mode && (
              <span className="font-mono text-[12px] text-[#475467] bg-white border border-[#E4E7EC] px-2 py-0.5 rounded">
                upstream: {cloaked.upstream_mode}
              </span>
            )}
          </div>
          <p className="text-[13px] text-[#475467] leading-[1.65] mt-1.5">
            请求符合公开知识范围，未命中企业敏感资产或核心工艺配方，已原样透传至上游模型。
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

  /* CLOAK: Outbound Cloaked Packet + Interactive Bi-Directional Mapping Table + Raw Cloud Output */
  return (
    <div className="divide-y divide-[#E4E7EC]">
      {/* 1. Outbound Cloaked Packet */}
      <div className="pb-5">
        <div className="flex items-center justify-between gap-2 mb-2.5">
          <h2 className="text-[13px] font-semibold text-[#111827]">公网实际发出报文</h2>
          {cloaked?.upstream_mode && (
            <span className="font-mono text-[12px] text-[#475467] bg-white border border-[#E4E7EC] px-2 py-0.5 rounded">
              upstream: {cloaked.upstream_mode}
            </span>
          )}
        </div>
        <div className="bg-white border border-[#E4E7EC] rounded-md p-3.5">
          {cloaked ? (
            <CloakedPayloadText
              text={cloaked.cloaked_text}
              mappings={cloaked.mappings}
              activeCloaked={activeCloaked}
              activeIndex={activeIndex}
              onHoverCloaked={onHoverCloaked}
              onToggleCloaked={onToggleCloaked}
            />
          ) : (
            <p className="text-[13px] text-[#475467]">等待生成保形密文报文...</p>
          )}
        </div>
      </div>

      {/* 2. Session Conformal Mapping Table (Default-Selected #1 + Keyboard + Cross-Pane Linkage) */}
      {cloaked && cloaked.mappings.length > 0 && (
        <div className="py-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <h2 className="text-[13px] font-semibold text-[#111827]">会话保形映射表</h2>
              <span
                className={`text-[12px] ${
                  activeIndex != null ? 'text-[#1B4FD8] font-medium' : 'text-[#667085]'
                }`}
              >
                {activeIndex != null
                  ? `已联动高亮 #${activeIndex}（点击切换或按 Esc 清除）`
                  : '点击任意行联动高亮（方向键切换）'}
              </span>
            </div>
            {cloaked.effective_profile === 'tier_symbolic' ? (
              <span
                title={SYMBOLIC_TOOLTIP}
                className="text-[12px] font-medium text-[#0F766E] bg-[#F0FDF4] border border-[#BBF7D0] px-2 py-0.5 rounded shrink-0"
              >
                PAPILLON 符号委派 · 0精确金额
              </span>
            ) : (
              cloaked.scale_factor != null && (
                <span
                  title={
                    cloaked.effective_profile === 'same_magnitude'
                      ? SAME_MAG_TOOLTIP
                      : FACTOR_TOOLTIP
                  }
                  className="group/fbadge relative cursor-help text-[12px] font-medium text-[#1B4FD8] bg-[#EFF4FF] border border-[#BFDBFE] px-2 py-0.5 rounded tabular-nums shrink-0"
                >
                  {cloaked.effective_profile === 'same_magnitude' ? '同量级微扰' : '保形因子'}{' '}
                  {cloaked.scale_factor.toFixed(2)}
                  <span
                    role="tooltip"
                    className="pointer-events-none invisible opacity-0 group-hover/fbadge:visible group-hover/fbadge:opacity-100 transition-opacity duration-150 absolute right-0 bottom-full mb-2 z-40 w-[248px] px-3 py-2 rounded-md bg-white border border-[#D0D5DD] shadow-lg text-left font-normal text-[12px] text-[#344054] leading-[1.55]"
                  >
                    {cloaked.effective_profile === 'same_magnitude'
                      ? SAME_MAG_TOOLTIP
                      : FACTOR_TOOLTIP}
                  </span>
                </span>
              )
            )}
          </div>
          {cloaked.magnitude_tier &&
            (cloaked.effective_profile === 'same_magnitude' ||
              cloaked.effective_profile === 'tier_symbolic') && (
              <div className="mb-2.5 px-3 py-1.5 rounded bg-white border border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2 text-[12px]">
                <span className="text-[#344054]">
                  量级台阶守护：<strong className="font-medium text-[#111827]">{cloaked.magnitude_tier}</strong>
                </span>
                {cloaked.reporting_intent && (
                  <span className="text-[11px] font-medium text-[#1B4FD8] bg-[#EFF4FF] border border-[#BFDBFE] px-1.5 py-0.5 rounded">
                    已识别高管汇报意图
                  </span>
                )}
              </div>
            )}
          <div
            className="bg-white border border-[#E4E7EC] rounded-md overflow-hidden"
            onKeyDown={(e) => {
              const list = cloaked.mappings
              if (list.length === 0) return
              if (e.key === 'Escape') {
                e.preventDefault()
                onHoverMapping(null)
                onSelectMappingKey(null)
                return
              }
              if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault()
                const curIdx = list.findIndex((item) => getMappingKey(item) === activeMappingKey)
                const nextIdx =
                  e.key === 'ArrowDown'
                    ? curIdx < 0
                      ? 0
                      : (curIdx + 1) % list.length
                    : curIdx <= 0
                      ? list.length - 1
                      : curIdx - 1
                onHoverMapping(null)
                onSelectMappingKey(getMappingKey(list[nextIdx]))
              }
            }}
          >
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#E4E7EC] bg-[#F9FAFB] text-[12px] text-[#475467]">
                  <th className="py-2 px-3 font-medium w-1/2">内网真值</th>
                  <th className="py-2 px-3 font-medium w-1/2">公网替身</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E4E7EC] text-[12.5px] tabular-nums">
                {cloaked.mappings.map((m, idx) => {
                  const key = getMappingKey(m)
                  const isActive = activeMappingKey === key
                  const rowNum = idx + 1
                  const origIsNum = IS_NUMERIC_UNIT_RE.test(m.original)
                  const cloakIsNum = IS_NUMERIC_UNIT_RE.test(m.cloaked)
                  return (
                    <tr
                      key={`${key}-${idx}`}
                      tabIndex={0}
                      aria-selected={isActive}
                      onMouseEnter={() => onHoverMapping(key)}
                      onMouseLeave={() => onHoverMapping(null)}
                      onClick={() => onToggleMapping(key)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          onToggleMapping(key)
                        }
                      }}
                      className={`cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#1B4FD8] ${
                        isActive
                          ? 'bg-[#EFF4FF] shadow-[inset_2px_0_0_#1B4FD8]'
                          : 'hover:bg-[#F9FAFB]'
                      }`}
                    >
                      <td
                        className={`py-2 px-3 break-all ${
                          isActive ? 'text-[#111827] font-semibold' : 'text-[#344054]'
                        }`}
                      >
                        <div className="flex items-center gap-2">
                          <span
                            className={`inline-flex items-center justify-center w-5 h-5 rounded text-[12px] font-mono font-semibold shrink-0 tabular-nums transition-colors ${
                              isActive
                                ? 'bg-[#1B4FD8] text-white'
                                : 'bg-[#F2F4F7] text-[#475467] border border-[#E4E7EC]'
                            }`}
                          >
                            {rowNum}
                          </span>
                          <span className={origIsNum ? 'font-mono' : 'font-sans'}>
                            {m.original}
                          </span>
                        </div>
                      </td>
                      <td
                        className={`py-2 px-3 break-all ${
                          m.kind === 'symbolic'
                            ? 'text-[#0F766E] font-medium'
                            : isActive
                              ? 'text-[#1B4FD8] font-semibold'
                              : 'text-[#1B4FD8] font-medium'
                        }`}
                      >
                        <span className={cloakIsNum || m.kind === 'symbolic' ? 'font-mono' : 'font-sans'}>
                          {m.cloaked}
                        </span>
                        {m.kind === 'symbolic' && m.tier_label && (
                          <span className="ml-1.5 text-[11.5px] font-sans font-normal text-[#475467]">
                            {m.tier_label}
                          </span>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 3. Raw Cloud Model Output */}
      <div className="pt-5">
        <div className="flex items-center justify-between gap-2 mb-2.5">
          <h2 className="text-[13px] font-semibold text-[#111827]">云端模型原始返回</h2>
          <span className="text-[12px] text-[#667085]">仅见假数与假名</span>
        </div>
        <div className="bg-white border border-[#E4E7EC] rounded-md p-3.5">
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

const TelemetryTabPanel = React.memo(function TelemetryTabPanel({
  inspect,
}: {
  inspect: InspectResult | null
}) {
  if (!inspect) {
    return (
      <div className="py-10 text-left">
        <p className="text-[14px] font-medium text-[#111827]">等待检测遥测数据</p>
        <p className="text-[13px] text-[#475467] leading-[1.65] mt-1.5">
          触发请求后，此处将展示 L1/L2/Cloak 延迟拆解、ONNX 语义原型相似度、公开白名单边距与命中特征明细。
        </p>
      </div>
    )
  }

  const totalMs = inspect.latency.total_detect_ms
  const ossMs = inspect.latency.oss_ner_ms ?? 0
  const arbMs = inspect.latency.arbiter_ms ?? 0
  const l1Pct = Math.min(100, (inspect.latency.l1_ms / 100) * 100)
  const ossPct = Math.min(100 - l1Pct, (ossMs / 100) * 100)
  const l2Pct = Math.min(100 - l1Pct - ossPct, (inspect.latency.l2_ms / 100) * 100)
  const arbPct = Math.min(100 - l1Pct - ossPct - l2Pct, (arbMs / 100) * 100)
  const cloakPct = Math.min(100 - l1Pct - ossPct - l2Pct - arbPct, (inspect.latency.cloak_ms / 100) * 100)
  const l2 = inspect.l2_scores

  const scoreRows = [
    {
      label: '高危工艺原型 (Block)',
      val: l2.process_block_sim,
      barCls: 'bg-[#C81E1E]',
    },
    {
      label: '商业机密原型 (Cloak)',
      val: l2.sensitive_cloak_sim,
      barCls: 'bg-[#1B4FD8]',
    },
    {
      label: '公开知识白名单 (Pass)',
      val: l2.public_whitelist_sim,
      barCls: 'bg-[#0F766E]',
    },
  ]

  return (
    <div className="divide-y divide-[#E4E7EC]">
      {/* 1. Latency Budget against 100ms Hard Line */}
      <div className="pb-5">
        <div className="flex items-baseline justify-between gap-2 mb-2.5">
          <h2 className="text-[13px] font-semibold text-[#111827]">检测延迟预算（红线 100 ms）</h2>
          <span
            className={`font-mono text-[13px] font-semibold tabular-nums ${
              totalMs < 100 ? 'text-[#111827]' : 'text-[#C81E1E]'
            }`}
          >
            {totalMs.toFixed(2)} ms / 100 ms
          </span>
        </div>

        <div className="h-2 w-full bg-[#E4E7EC] rounded-full overflow-hidden flex">
          <div
            style={{ width: `${Math.max(l1Pct, 1.5)}%` }}
            className="h-full bg-[#111827]"
            title={`L0/L1: ${inspect.latency.l1_ms.toFixed(2)} ms`}
          />
          {ossPct > 0 && (
            <div
              style={{ width: `${Math.max(ossPct, 0.8)}%` }}
              className="h-full bg-[#0F766E]"
              title={`OSS NER: ${ossMs.toFixed(2)} ms`}
            />
          )}
          {l2Pct > 0 && (
            <div
              style={{ width: `${l2Pct}%` }}
              className="h-full bg-[#1B4FD8]"
              title={`L2 ONNX: ${inspect.latency.l2_ms.toFixed(2)} ms`}
            />
          )}
          {arbPct > 0 && (
            <div
              style={{ width: `${Math.max(arbPct, 0.8)}%` }}
              className="h-full bg-[#D97706]"
              title={`骨架仲裁: ${arbMs.toFixed(2)} ms`}
            />
          )}
          {cloakPct > 0 && (
            <div
              style={{ width: `${cloakPct}%` }}
              className="h-full bg-[#60A5FA]"
              title={`Cloak: ${inspect.latency.cloak_ms.toFixed(2)} ms`}
            />
          )}
        </div>

        <div className="grid grid-cols-5 gap-1.5 mt-3 font-mono text-[11.5px] tabular-nums">
          <div className="bg-white border border-[#E4E7EC] rounded px-2 py-1.5">
            <div className="font-sans text-[11px] text-[#475467] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-sm bg-[#111827] shrink-0" />
              L0/L1
            </div>
            <div className="text-[#111827] font-medium mt-0.5">
              {inspect.latency.l1_ms.toFixed(2)} ms
            </div>
          </div>
          <div className="bg-white border border-[#E4E7EC] rounded px-2 py-1.5">
            <div className="font-sans text-[11px] text-[#475467] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-sm bg-[#0F766E] shrink-0" />
              OSS NER
            </div>
            <div className="text-[#111827] font-medium mt-0.5">
              {ossMs.toFixed(2)} ms
            </div>
          </div>
          <div className="bg-white border border-[#E4E7EC] rounded px-2 py-1.5">
            <div className="font-sans text-[11px] text-[#475467] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-sm bg-[#1B4FD8] shrink-0" />
              L2 ONNX
            </div>
            <div className="text-[#111827] font-medium mt-0.5">
              {inspect.latency.l2_ms.toFixed(2)} ms
            </div>
          </div>
          <div className="bg-white border border-[#E4E7EC] rounded px-2 py-1.5">
            <div className="font-sans text-[11px] text-[#475467] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-sm bg-[#D97706] shrink-0" />
              骨架仲裁
            </div>
            <div className="text-[#111827] font-medium mt-0.5">
              {arbMs.toFixed(2)} ms
            </div>
          </div>
          <div className="bg-white border border-[#E4E7EC] rounded px-2 py-1.5">
            <div className="font-sans text-[11px] text-[#475467] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-sm bg-[#60A5FA] shrink-0" />
              Cloak
            </div>
            <div className="text-[#111827] font-medium mt-0.5">
              {inspect.latency.cloak_ms.toFixed(2)} ms
            </div>
          </div>
        </div>
      </div>

      {/* 2. L2 ONNX Semantic Scores & Public Whitelist Margin */}
      <div className="py-5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-[13px] font-semibold text-[#111827]">
            L2 ONNX 语义相似度与白名单边距
          </h2>
          <span className="font-mono text-[12px] text-[#475467] tabular-nums">
            {inspect.l1_short_circuit
              ? 'L1 短路免算'
              : l2.windows_total != null
                ? `${l2.coverage_mode || 'full_windows'} (${l2.windows_scanned ?? 0}/${l2.windows_total})`
                : 'ONNX 已评估'}
          </span>
        </div>

        <div className="space-y-2.5">
          {scoreRows.map((row) => (
            <div key={row.label}>
              <div className="flex items-center justify-between text-[12px] mb-1">
                <span className="text-[#344054]">{row.label}</span>
                <span className="font-mono text-[#111827] font-medium tabular-nums">
                  {row.val.toFixed(3)}
                </span>
              </div>
              <div className="h-1.5 w-full bg-[#E4E7EC] rounded-full overflow-hidden">
                <div
                  style={{ width: `${Math.min(100, Math.max(0, row.val * 100))}%` }}
                  className={`h-full ${row.barCls}`}
                />
              </div>
            </div>
          ))}
        </div>

        <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[12px] tabular-nums">
          <div className="bg-white border border-[#E4E7EC] rounded px-2.5 py-2 flex items-center justify-between">
            <span className="font-sans text-[#475467]">margin_block</span>
            <span className="text-[#111827] font-medium">{l2.margin_block.toFixed(3)}</span>
          </div>
          <div className="bg-white border border-[#E4E7EC] rounded px-2.5 py-2 flex items-center justify-between">
            <span className="font-sans text-[#475467]">margin_cloak</span>
            <span className="text-[#111827] font-medium">{l2.margin_cloak.toFixed(3)}</span>
          </div>
        </div>

        {(l2.top_matched_prototype || l2.top_public_match) && (
          <div className="bg-white border border-[#E4E7EC] rounded-md p-3 space-y-1.5 text-[12px]">
            {l2.top_matched_prototype && (
              <div>
                <span className="text-[#475467]">最近敏感受控原型：</span>
                <span className="text-[#111827]">{l2.top_matched_prototype}</span>
              </div>
            )}
            {l2.top_public_match && (
              <div>
                <span className="text-[#475467]">最近公开知识白名单：</span>
                <span className="text-[#344054]">{l2.top_public_match}</span>
              </div>
            )}
          </div>
        )}

        <p className="text-[12.5px] text-[#344054] leading-[1.6]">{inspect.reason}</p>
      </div>

      {/* 3. Hit Feature Table */}
      <div className="pt-5">
        <div className="flex items-center justify-between gap-2 mb-2.5">
          <h2 className="text-[13px] font-semibold text-[#111827]">命中特征明细</h2>
          <span className="font-mono text-[12px] text-[#475467] tabular-nums">
            {inspect.hits.length} 项
          </span>
        </div>

        {inspect.hits.length > 0 ? (
          <div className="bg-white border border-[#E4E7EC] rounded-md overflow-x-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-b border-[#E4E7EC] bg-[#F9FAFB] text-[#475467]">
                  <th className="py-2 px-2.5 font-medium">文本</th>
                  <th className="py-2 px-2.5 font-medium">分类</th>
                  <th className="py-2 px-2.5 font-medium">引擎来源</th>
                  <th className="py-2 px-2.5 font-medium">规则说明</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E4E7EC]">
                {inspect.hits.map((h, i) => (
                  <tr key={`${h.text}-${h.start}-${i}`}>
                    <td className="py-2 px-2.5 font-mono text-[#111827] font-medium whitespace-nowrap">
                      {h.text}
                    </td>
                    <td className="py-2 px-2.5 font-mono text-[#475467] whitespace-nowrap">
                      {h.category}
                    </td>
                    <td className="py-2 px-2.5 font-mono text-[#1B4FD8] whitespace-nowrap">
                      {h.source}
                    </td>
                    <td className="py-2 px-2.5 text-[#344054]">{h.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="bg-white border border-[#E4E7EC] rounded-md px-3 py-4 text-[12px] text-[#475467] text-center">
            未命中任何敏感规则或高危特征
          </div>
        )}
      </div>
    </div>
  )
})

const AuditLogsTabPanel = React.memo(function AuditLogsTabPanel({
  logs,
  onLoadPrompt,
}: {
  logs: AuditRecord[]
  onLoadPrompt: (text: string) => void
}) {
  const [expandedId, setExpandedId] = useState<string | null>(null)

  if (logs.length === 0) {
    return (
      <div className="py-10 text-left">
        <p className="text-[14px] font-medium text-[#111827]">暂无本地审计日志</p>
        <p className="text-[13px] text-[#475467] mt-1">
          每次检测与放行决策都会实时写入 SQLite WAL 审计流。
        </p>
      </div>
    )
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-2.5">
        <h2 className="text-[13px] font-semibold text-[#111827]">本地审计流（SQLite WAL）</h2>
        <span className="font-mono text-[12px] text-[#475467] tabular-nums">
          最近 {logs.length} 条
        </span>
      </div>

      <div className="bg-white border border-[#E4E7EC] rounded-md overflow-hidden">
        <table className="w-full text-left border-collapse table-fixed">
          <thead>
            <tr className="border-b border-[#E4E7EC] bg-[#F9FAFB] text-[12px] text-[#475467]">
              <th className="py-2 px-2.5 font-medium w-[76px]">时间</th>
              <th className="py-2 px-2 font-medium w-[72px]">判定</th>
              <th className="py-2 px-2 font-medium w-[68px] text-right">耗时</th>
              <th className="py-2 px-2.5 font-medium">输入摘要</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#E4E7EC] text-[12px]">
            {logs.map((lg) => {
              const isOpen = expandedId === lg.id
              const badgeCls =
                lg.action === 'BLOCK'
                  ? 'text-[#C81E1E] bg-[#FEF2F2] border-[#FECACA]'
                  : lg.action === 'CLOAK'
                    ? 'text-[#1B4FD8] bg-[#EFF4FF] border-[#BFDBFE]'
                    : 'text-[#344054] bg-[#F6F8FA] border-[#E4E7EC]'

              return (
                <React.Fragment key={lg.id}>
                  <tr
                    onClick={() => setExpandedId(isOpen ? null : lg.id)}
                    className={`cursor-pointer transition-colors ${
                      isOpen ? 'bg-[#F9FAFB]' : 'hover:bg-[#F9FAFB]'
                    }`}
                  >
                    <td className="py-2.5 px-2.5 font-mono text-[12px] text-[#475467] tabular-nums">
                      {formatAuditTime(lg.timestamp)}
                    </td>
                    <td className="py-2.5 px-2">
                      <span
                        className={`inline-block font-mono text-[12px] font-medium px-1.5 py-0.5 rounded border leading-none ${badgeCls}`}
                      >
                        {lg.action}
                      </span>
                    </td>
                    <td className="py-2.5 px-2 font-mono text-[12px] text-[#475467] text-right tabular-nums">
                      {lg.total_detect_ms.toFixed(1)}ms
                    </td>
                    <td className="py-2.5 px-2.5 text-[#111827] truncate" title={lg.prompt_preview}>
                      {lg.prompt_preview}
                    </td>
                  </tr>
                  {isOpen && (
                    <tr className="bg-[#F9FAFB]">
                      <td colSpan={4} className="px-3 py-2.5 text-[12px] space-y-2">
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[12px] text-[#475467] tabular-nums">
                          <span>mode: {lg.mode}</span>
                          <span>category: {lg.risk_category}</span>
                          <span>
                            L1 {lg.l1_ms.toFixed(1)}ms / L2 {lg.l2_ms.toFixed(1)}ms / Cloak{' '}
                            {lg.cloak_ms.toFixed(1)}ms
                          </span>
                          {lg.restore_count > 0 && (
                            <span className="text-[#1B4FD8]">还原 {lg.restore_count} 处</span>
                          )}
                        </div>
                        {lg.cloaked_preview && (
                          <div className="font-mono text-[12px] text-[#344054] bg-white border border-[#E4E7EC] rounded px-2.5 py-1.5 break-all">
                            {lg.cloaked_preview}
                          </div>
                        )}
                        <div className="flex justify-end">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation()
                              onLoadPrompt(lg.prompt_preview)
                            }}
                            className="h-8 px-2.5 rounded text-[12px] font-medium text-[#1B4FD8] hover:bg-[#EFF4FF] transition-colors"
                          >
                            载入输入框重测
                          </button>
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
})

export function ConsolePage({ policy }: Props) {
  const [composerText, setComposerText] = useState('')
  const [activePrompt, setActivePrompt] = useState('')
  const [activePresetId, setActivePresetId] = useState<string | null>(null)
  const [running, setRunning] = useState(false)
  const [beamSeq, setBeamSeq] = useState(0)
  const [inspect, setInspect] = useState<InspectResult | null>(null)
  const [cloaked, setCloaked] = useState<CloakedRequestPayload | null>(null)
  const [blockedReason, setBlockedReason] = useState<string | null>(null)
  const [upstreamReply, setUpstreamReply] = useState('')
  const [restoredReply, setRestoredReply] = useState('')
  const [traces, setTraces] = useState<RestoreTrace[]>([])
  const [logs, setLogs] = useState<AuditRecord[]>([])
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('wiretap')
  const [proofExpanded, setProofExpanded] = useState(false)
  const [selectedMappingKey, setSelectedMappingKey] = useState<string | null>(null)
  const [hoveredMappingKey, setHoveredMappingKey] = useState<string | null>(null)
  const [sessionId, setSessionId] = useState(() => `ui_${Math.random().toString(36).slice(2, 10)}`)
  const [numericProfile, setNumericProfile] = useState<NumericCloakProfile>(
    policy?.numeric_cloak_profile ?? 'auto_intent',
  )

  useEffect(() => {
    if (policy?.numeric_cloak_profile) {
      setNumericProfile(policy.numeric_cloak_profile)
    }
  }, [policy?.numeric_cloak_profile])

  const sessionRef = useRef(sessionId)
  sessionRef.current = sessionId

  const tabContainerRef = useRef<HTMLDivElement | null>(null)
  const tabBtnRefs = useRef<Record<InspectorTab, HTMLButtonElement | null>>({
    wiretap: null,
    telemetry: null,
    logs: null,
  })
  const [tabIndicator, setTabIndicator] = useState({ left: 0, width: 0, ready: false })

  useLayoutEffect(() => {
    const updateIndicator = () => {
      const btn = tabBtnRefs.current[inspectorTab]
      if (!btn) return
      setTabIndicator({ left: btn.offsetLeft, width: btn.offsetWidth, ready: true })
    }
    updateIndicator()
    window.addEventListener('resize', updateIndicator)
    return () => window.removeEventListener('resize', updateIndicator)
  }, [inspectorTab, logs.length])

  const fetchLogs = useCallback(async () => {
    try {
      const r = await fetch('/api/audit/logs?limit=16')
      if (r.ok) {
        const d = await r.json()
        setLogs(d.logs || [])
      }
    } catch {
      // ignore
    }
  }, [])

  useEffect(() => {
    fetchLogs()
  }, [fetchLogs])

  const runInspection = useCallback(
    async (overridePrompt?: string, presetId?: string | null) => {
      const textToSend = (overridePrompt ?? composerText).trim()
      if (!textToSend || running) return

      // Each preset click starts a fresh isolated SessionVault so preset demos never inherit
      // an earlier preset's locked factor/tier, while typed follow-ups preserve multi-turn session continuity.
      let effectiveSessionId = sessionRef.current
      if (presetId) {
        effectiveSessionId = `ui_${Math.random().toString(36).slice(2, 10)}`
        sessionRef.current = effectiveSessionId
        setSessionId(effectiveSessionId)
      }

      setActivePrompt(textToSend)
      setActivePresetId(presetId ?? null)
      setComposerText('')

      setRunning(true)
      setBeamSeq((s) => s + 1)
      setInspect(null)
      setCloaked(null)
      setBlockedReason(null)
      setUpstreamReply('')
      setRestoredReply('')
      setTraces([])
      setProofExpanded(false)
      setSelectedMappingKey(null)
      setHoveredMappingKey(null)
      setInspectorTab('wiretap')

      try {
        const resp = await fetch('/api/console/stream', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            prompt: textToSend,
            session_id: effectiveSessionId,
            mode: policy?.mode,
            upstream_mode: policy?.upstream_mode,
            numeric_profile: numericProfile,
          }),
        })
        if (!resp.body) return
        const reader = resp.body.getReader()
        const decoder = new TextDecoder('utf-8')
        let buffer = ''

        while (true) {
          const { value, done } = await reader.read()
          if (done) break
          buffer += decoder.decode(value, { stream: true })
          const events = buffer.split('\n\n')
          buffer = events.pop() || ''

          for (const rawEv of events) {
            let evName = 'message'
            let dataLine = ''
            for (const line of rawEv.split('\n')) {
              if (line.startsWith('event:')) evName = line.slice(6).trim()
              else if (line.startsWith('data:')) dataLine += line.slice(5).trim()
            }
            if (!dataLine) continue
            const payload = JSON.parse(dataLine)
            if (evName === 'inspect') {
              setInspect(payload)
            } else if (evName === 'cloaked_request') {
              setCloaked(payload)
              if (Array.isArray(payload.mappings) && payload.mappings.length > 0) {
                setSelectedMappingKey(getMappingKey(payload.mappings[0]))
              } else {
                setSelectedMappingKey(null)
              }
            } else if (evName === 'blocked') {
              setBlockedReason(payload.reason)
            } else if (evName === 'upstream_chunk') {
              setUpstreamReply((prev) => prev + (payload.delta || ''))
            } else if (evName === 'restored_chunk') {
              setRestoredReply((prev) => prev + (payload.delta || ''))
            } else if (evName === 'restore_traces') {
              setTraces((prev) => [...prev, ...(payload.traces || [])])
            }
          }
        }
      } finally {
        setRunning(false)
        fetchLogs()
      }
    },
    [composerText, fetchLogs, numericProfile, policy?.mode, policy?.upstream_mode, running],
  )

  const handleResetSession = useCallback(() => {
    if (running) return
    setSessionId(`ui_${Math.random().toString(36).slice(2, 10)}`)
    setActivePrompt('')
    setActivePresetId(null)
    setComposerText('')
    setInspect(null)
    setCloaked(null)
    setBlockedReason(null)
    setUpstreamReply('')
    setRestoredReply('')
    setTraces([])
    setProofExpanded(false)
    setSelectedMappingKey(null)
    setHoveredMappingKey(null)
  }, [running])

  const handleLoadPromptFromLog = useCallback((text: string) => {
    setComposerText(text)
  }, [])

  // Bi-directional mapping lookup (default-selected #1 on CLOAK, Esc to clear)
  const mappings = cloaked?.mappings ?? []
  const activeMappingKey = hoveredMappingKey ?? selectedMappingKey

  const activeMappingIndex = useMemo(() => {
    if (!activeMappingKey) return null
    const idx = mappings.findIndex((m) => getMappingKey(m) === activeMappingKey)
    return idx >= 0 ? idx + 1 : null
  }, [activeMappingKey, mappings])

  const activeMapping = useMemo(() => {
    if (activeMappingIndex == null) return null
    return mappings[activeMappingIndex - 1] ?? null
  }, [activeMappingIndex, mappings])

  useEffect(() => {
    if (!selectedMappingKey && !hoveredMappingKey) return
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSelectedMappingKey(null)
        setHoveredMappingKey(null)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [selectedMappingKey, hoveredMappingKey])

  const handleToggleMapping = useCallback((key: string) => {
    setSelectedMappingKey((prev) => (prev === key ? null : key))
  }, [])

  const handleHoverOriginal = useCallback(
    (orig: string | null) => {
      if (!orig) {
        setHoveredMappingKey(null)
        return
      }
      const found = mappings.find((m) => m.original === orig)
      setHoveredMappingKey(found ? getMappingKey(found) : null)
    },
    [mappings],
  )

  const handleToggleOriginal = useCallback(
    (orig: string) => {
      const found = mappings.find((m) => m.original === orig)
      if (!found) return
      const key = getMappingKey(found)
      setSelectedMappingKey((prev) => (prev === key ? null : key))
    },
    [mappings],
  )

  const handleHoverCloaked = useCallback(
    (cloakedToken: string | null) => {
      if (!cloakedToken) {
        setHoveredMappingKey(null)
        return
      }
      const found = mappings.find((m) => m.cloaked === cloakedToken)
      setHoveredMappingKey(found ? getMappingKey(found) : null)
    },
    [mappings],
  )

  const handleToggleCloaked = useCallback(
    (cloakedToken: string) => {
      const found = mappings.find((m) => m.cloaked === cloakedToken)
      if (!found) return
      const key = getMappingKey(found)
      setSelectedMappingKey((prev) => (prev === key ? null : key))
    },
    [mappings],
  )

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

  const totalMs = inspect?.latency.total_detect_ms ?? 0
  const userAccentBarCls =
    inspect?.action === 'CLOAK'
      ? 'border-l-[#1B4FD8]'
      : inspect?.action === 'BLOCK'
        ? 'border-l-[#C81E1E]'
        : 'border-l-[#94A3B8]'

  return (
    <div className="flex h-[calc(100vh-52px)] min-h-0 w-full bg-white overflow-hidden">
      {/* LEFT PANE (~58%): Cleanroom Intranet Employee Workspace */}
      <section className="w-[58%] min-w-0 flex flex-col bg-white min-h-0">
        {/* Top Quiet Prompt Example Strip (h-12 for 32px pill hit targets) */}
        <div className="h-12 bg-[#F9FAFB] border-b border-[#E4E7EC] px-5 xl:px-8 flex items-center gap-2 shrink-0 overflow-x-auto">
          {PRESET_SCENARIOS.map((sc) => {
            const isActive = activePresetId === sc.id
            return (
              <button
                key={sc.id}
                type="button"
                data-testid={`preset-${sc.id}`}
                onClick={() => runInspection(sc.prompt, sc.id)}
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
              /* Calm Editorial Empty State */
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
                      onClick={() => runInspection(sc.prompt, sc.id)}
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
              /* Active / Completed Turn */
              <div className="space-y-5 pb-3">
                {/* User Prompt Block */}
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
                    activeOriginal={activeMapping?.original ?? null}
                    activeIndex={activeMappingIndex}
                    onHoverOriginal={handleHoverOriginal}
                    onToggleOriginal={handleToggleOriginal}
                  />
                </div>

                {/* Assistant / Gateway Response Block */}
                <div data-testid="employee-reply-panel">
                  {blockedReason ? (
                    <div className="space-y-4">
                      <div
                        data-testid="block-incident-card"
                        className="border border-[#FECACA] rounded-md overflow-hidden bg-white"
                      >
                        <div className="bg-[#FEF2F2] border-b border-[#FECACA] px-4 py-3 flex items-center justify-between gap-3">
                          <div className="flex items-center gap-2 min-w-0">
                            <ShieldAlert className="w-4 h-4 text-[#C81E1E] shrink-0" />
                            <span className="text-[14px] font-semibold text-[#991B1B] truncate">
                              请求已在入口阻断（0 字节外发）
                            </span>
                          </div>
                          <span className="font-mono text-[12px] font-medium text-[#C81E1E] bg-white border border-[#FECACA] px-2 py-0.5 rounded shrink-0">
                            HTTP 403
                          </span>
                        </div>

                        <div className="px-4 py-4 space-y-3.5">
                          <p className="text-[14px] text-[#111827] leading-[1.65]">
                            {blockedReason}
                          </p>

                          {inspect && inspect.hits.length > 0 && (
                            <div className="flex flex-wrap gap-1.5">
                              {inspect.hits.map((h, i) => (
                                <span
                                  key={`${h.text}-${i}`}
                                  className="font-mono text-[12px] text-[#991B1B] bg-[#FEF2F2] border border-[#FECACA] px-2 py-0.5 rounded"
                                >
                                  {h.text}
                                </span>
                              ))}
                            </div>
                          )}

                          <p className="text-[13px] text-[#475467] leading-[1.65] pt-3 border-t border-[#E4E7EC]">
                            {(() => {
                              const rc = inspect?.risk_category ?? ''
                              if (rc === 'paraphrased_business_secret') {
                                return '语义模型检出改写商密，但正文缺乏可安全保形替换的实体或量纲锚点，按 Fail-Closed 策略升级为 0 字节入口阻断。'
                              }
                              if (rc.includes('oversized')) {
                                return '单次请求体积超出安全检测窗口上限，为防止超长载荷夹带未扫描机密，网关按 Fail-Closed 策略直接入口拦截。'
                              }
                              if (rc.includes('credential') || rc.includes('secret')) {
                                return '密钥、私钥、数据库连接串或高熵凭据属于不可逆最高危安全凭证，禁止进入公网大模型，网关已按 L0 确定性硬锁策略执行 0 字节入口熔断。'
                              }
                              if (rc.includes('skeleton_arbiter')) {
                                return '脱敏骨架中检测到多项高危敏感规格与内部工艺/机密语境共现，单调安全骨架仲裁已按 Fail-Closed 策略升级为入口熔断。'
                              }
                              return '温度、氧化层厚度与气体流量等核心工艺配方属于非线性物理量及最高密级研发资产，不适用等比缩放保形，网关按安全策略执行入口熔断。'
                            })()}
                          </p>

                          <div className="pt-1">
                            <button
                              type="button"
                              data-testid="btn-safe-rewrite"
                              onClick={() => runInspection(SAFE_REWRITE_TEMPLATE, null)}
                              className="h-9 px-4 rounded-md bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[13px] font-medium transition-colors"
                            >
                              移除敏感参数并合规重试
                            </button>
                          </div>
                        </div>
                      </div>

                      {/* Gateway Interception Summary (HTTP 403 Headers) — eliminates lower void */}
                      <div className="border border-[#E4E7EC] rounded-md overflow-hidden bg-white">
                        <div className="bg-[#F9FAFB] border-b border-[#E4E7EC] px-4 py-2.5 flex items-center justify-between gap-2">
                          <span className="text-[13px] font-medium text-[#111827]">
                            网关拦截报文摘要（HTTP 403 响应头）
                          </span>
                          <span className="font-mono text-[12px] text-[#C81E1E] font-medium">
                            egress_bytes: 0
                          </span>
                        </div>
                        <pre className="px-4 py-3 font-mono text-[12.5px] leading-[1.68] text-[#111827] overflow-x-auto tabular-nums">
{`HTTP/1.1 403 Forbidden
x-prismguard-decision: BLOCK
x-prismguard-mode: ${inspect?.mode ?? 'smart_cloak'}
egress_bytes: 0
x-prismguard-detect-ms: ${(inspect?.latency.total_detect_ms ?? 0).toFixed(3)}
x-prismguard-request-id: ${inspect?.request_id ?? '-'}`}
                        </pre>
                      </div>
                    </div>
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
                        activeOriginal={activeMapping?.original ?? null}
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
                onChange={(e) => setComposerText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                    e.preventDefault()
                    runInspection()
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
                    onClick={handleResetSession}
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
                      onChange={(e) => {
                        const next = e.target.value as NumericCloakProfile
                        setNumericProfile(next)
                        setSessionId(`ui_${Math.random().toString(36).slice(2, 10)}`)
                      }}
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
                  onClick={() => runInspection()}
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

      {/* CENTER VERTICAL BOUNDARY — THE PRISM REFRACTION SEAM */}
      <PrismSeamIndicator
        inspect={inspect}
        cloaked={cloaked}
        running={running}
        beamSeq={beamSeq}
      />

      {/* RIGHT PANE (~42%): Stripe Workbench-Style Cloud Wiretap & Telemetry Inspector */}
      <aside className="w-[42%] min-w-0 flex flex-col bg-[#F6F8FA] min-h-0">
        {/* Top Segmented Inspector Tab Bar (h-12 flush with Left preset bar) */}
        <div className="h-12 border-b border-[#E4E7EC] px-4 xl:px-5 flex items-center justify-between gap-2 shrink-0">
          <div ref={tabContainerRef} className="relative flex items-center gap-4 xl:gap-5 h-full min-w-0">
            <button
              ref={(el) => {
                tabBtnRefs.current.wiretap = el
              }}
              type="button"
              data-testid="inspector-tab-wiretap"
              onClick={() => setInspectorTab('wiretap')}
              className={`h-full flex items-center text-[13px] font-medium transition-colors whitespace-nowrap ${
                inspectorTab === 'wiretap'
                  ? 'text-[#111827]'
                  : 'text-[#475467] hover:text-[#111827]'
              }`}
            >
              抓包报文
            </button>
            <button
              ref={(el) => {
                tabBtnRefs.current.telemetry = el
              }}
              type="button"
              data-testid="inspector-tab-telemetry"
              onClick={() => setInspectorTab('telemetry')}
              className={`h-full flex items-center text-[13px] font-medium transition-colors whitespace-nowrap ${
                inspectorTab === 'telemetry'
                  ? 'text-[#111827]'
                  : 'text-[#475467] hover:text-[#111827]'
              }`}
            >
              检测溯源
            </button>
            <button
              ref={(el) => {
                tabBtnRefs.current.logs = el
              }}
              type="button"
              data-testid="inspector-tab-logs"
              onClick={() => setInspectorTab('logs')}
              className={`h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors whitespace-nowrap ${
                inspectorTab === 'logs'
                  ? 'text-[#111827]'
                  : 'text-[#475467] hover:text-[#111827]'
              }`}
            >
              <span>审计日志</span>
              <span className="font-mono text-[12px] text-[#475467] tabular-nums">
                {logs.length}
              </span>
            </button>

            {/* GPU-composited sliding tab underline */}
            {tabIndicator.ready && (
              <span
                aria-hidden="true"
                className="pointer-events-none absolute left-0 bottom-0 h-[2px] w-px origin-left bg-[#1B4FD8] transition-transform duration-200 ease-out"
                style={{
                  transform: `translateX(${tabIndicator.left}px) scaleX(${tabIndicator.width})`,
                }}
              />
            )}
          </div>

          <span
            className={`font-mono text-[12px] tabular-nums px-2 py-1 rounded bg-white border border-[#E4E7EC] whitespace-nowrap shrink-0 ${
              totalMs >= 100 ? 'text-[#C81E1E] font-medium' : 'text-[#344054]'
            }`}
          >
            {totalMs.toFixed(2)} ms / 100 ms
          </span>
        </div>

        {/* Right Domain Subheader (flush with Left Domain Subheader) */}
        <div className="h-9 bg-[#F6F8FA] border-b border-[#E4E7EC] px-4 xl:px-5 flex items-center justify-between gap-3 shrink-0">
          <span className="text-[13px] font-semibold text-[#111827]">公网抓包域</span>
          <span className="text-[12px] text-[#475467] truncate">外部大模型仅见假名与假数</span>
        </div>

        {/* Scrollable Inspector Content */}
        <div className="flex-1 overflow-y-auto min-h-0 pl-[76px] pr-4 xl:pl-[86px] xl:pr-6 py-5">
          {inspectorTab === 'wiretap' ? (
            <WiretapTabPanel
              inspect={inspect}
              cloaked={cloaked}
              blockedReason={blockedReason}
              upstreamReply={upstreamReply}
              running={running}
              activeMappingKey={activeMappingKey}
              activeCloaked={activeMapping?.cloaked ?? null}
              activeIndex={activeMappingIndex}
              onHoverMapping={setHoveredMappingKey}
              onToggleMapping={handleToggleMapping}
              onSelectMappingKey={setSelectedMappingKey}
              onHoverCloaked={handleHoverCloaked}
              onToggleCloaked={handleToggleCloaked}
            />
          ) : inspectorTab === 'telemetry' ? (
            <TelemetryTabPanel inspect={inspect} />
          ) : (
            <AuditLogsTabPanel logs={logs} onLoadPrompt={handleLoadPromptFromLog} />
          )}
        </div>
      </aside>
    </div>
  )
}
