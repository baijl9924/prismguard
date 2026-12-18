import React from 'react'
import { Lock, ShieldAlert } from 'lucide-react'
import { HitSpan, InspectResult } from '../../types'

function placeholderForCategory(category: string): string {
  const lc = (category || '').toLowerCase()
  if (lc.includes('credential') || lc.includes('secret') || lc.includes('token') || lc.includes('key')) {
    return '[已移除凭据]'
  }
  if (lc.includes('process') || lc.includes('recipe')) {
    return '[已移除工艺参数]'
  }
  if (lc.includes('finance') || lc.includes('amount') || lc.includes('price')) {
    return '[已移除敏感金额]'
  }
  if (lc.includes('customer') || lc.includes('org') || lc.includes('entity') || lc.includes('pii')) {
    return '[已移除敏感实体]'
  }
  return '[已移除敏感参数]'
}

/**
 * Dynamically generate a domain-agnostic compliant rewrite draft by stripping
 * all matched sensitive spans from the user's original prompt.
 */
export function buildSafeRewriteDraft(originalPrompt: string, hits: HitSpan[]): string {
  const source = (originalPrompt || '').trim()
  if (!source) {
    return '请从公开通用技术原理与行业标准角度解答我的问题（不包含任何内部敏感参数、凭据或未公开数据）。'
  }

  // 1. Collect valid non-overlapping index spans first
  const indexedSpans = hits
    .filter(
      (h) =>
        h.source !== 'L2_SEMANTIC' &&
        typeof h.start === 'number' &&
        typeof h.end === 'number' &&
        h.start >= 0 &&
        h.end > h.start &&
        h.end <= source.length,
    )
    .sort((a, b) => a.start - b.start || b.end - a.end)

  let sanitized = ''
  if (indexedSpans.length > 0) {
    let cursor = 0
    for (const sp of indexedSpans) {
      if (sp.start < cursor) continue
      sanitized += source.slice(cursor, sp.start)
      sanitized += placeholderForCategory(sp.category)
      cursor = sp.end
    }
    sanitized += source.slice(cursor)
  } else {
    sanitized = source
  }

  // 2. Also strip any remaining literal hit texts whose offsets were unavailable or shifted
  const uniqueTexts = Array.from(
    new Set(
      hits
        .filter((h) => h.source !== 'L2_SEMANTIC' && h.text && h.text.trim().length >= 2)
        .map((h) => ({ text: h.text, cat: h.category })),
    ),
  ).sort((a, b) => b.text.length - a.text.length)

  for (const item of uniqueTexts) {
    if (sanitized.includes(item.text)) {
      sanitized = sanitized.split(item.text).join(placeholderForCategory(item.cat))
    }
  }

  // Collapse repeated adjacent identical placeholders
  sanitized = sanitized
    .replace(/(\[已移除[^\]]+\])(?:\s*[,，、；;：:]?\s*\1)+/g, '$1')
    .replace(/\s{2,}/g, ' ')
    .trim()

  const complianceSuffix = '（以上敏感参数/凭据已移除，请仅基于公开通用原理与行业标准作答。）'
  if (sanitized === source) {
    return `请仅从公开通用原理与行业最佳实践角度解释以下主题（勿涉及内部机密数据）：${source.slice(0, 80)}${source.length > 80 ? '…' : ''}`
  }
  return `${sanitized} ${complianceSuffix}`
}

function getBlockPolicyExplanation(riskCategory: string): string {
  if (riskCategory === 'paraphrased_business_secret') {
    return '语义模型检出改写商密，但正文缺乏可安全保形替换的实体或量纲锚点，按 Fail-Closed 策略升级为 0 字节入口阻断。'
  }
  if (riskCategory.includes('oversized')) {
    return '单次请求体积超出安全检测窗口上限，为防止超长载荷夹带未扫描机密，网关按 Fail-Closed 策略直接入口拦截。'
  }
  if (riskCategory.includes('credential') || riskCategory.includes('secret')) {
    return '密钥、私钥、数据库连接串或高熵凭据属于不可逆最高危安全凭证，禁止进入公网大模型，网关已按 L0 确定性硬锁策略执行 0 字节入口熔断。'
  }
  if (riskCategory.includes('smuggling') || riskCategory.includes('encoded')) {
    return '检测到编码混淆、嵌套密文或伪造载荷偷渡特征，网关已按 Fail-Closed 策略在入口零字节熔断。'
  }
  if (riskCategory.includes('skeleton_arbiter')) {
    return '脱敏骨架中检测到多项高危敏感规格与内部工艺/机密语境共现，单调安全骨架仲裁已按 Fail-Closed 策略升级为入口熔断。'
  }
  return '温度、氧化层厚度、气体流量等核心工艺配方或高危受控资产不适用等比缩放保形，网关按安全策略执行入口熔断。'
}

export const BlockIncidentCard = React.memo(function BlockIncidentCard({
  activePrompt,
  inspect,
  blockedReason,
  onSafeRewrite,
  onLoadDraftToComposer,
}: {
  activePrompt?: string
  inspect: InspectResult | null
  blockedReason: string
  onSafeRewrite: (prompt: string) => void
  onLoadDraftToComposer?: (draft: string) => void
}) {
  const safeDraft = buildSafeRewriteDraft(activePrompt ?? '', inspect?.hits ?? [])

  return (
    <div className="space-y-3">
      <div
        data-testid="block-incident-card"
        className="border border-[#FECACA] rounded-md overflow-hidden bg-white"
      >
        <div className="bg-[#FEF2F2] border-b border-[#FECACA] px-4 py-2.5 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <ShieldAlert className="w-4 h-4 text-[#C81E1E] shrink-0" />
            <span className="text-[13.5px] font-semibold text-[#991B1B] truncate">
              请求已在入口阻断（0 字节外发）
            </span>
          </div>
          <span className="font-mono text-[12px] font-medium text-[#C81E1E] bg-white border border-[#FECACA] px-2 py-0.5 rounded shrink-0">
            HTTP 403
          </span>
        </div>

        <div className="px-4 py-2.5 space-y-2">
          <p className="text-[13px] text-[#111827] leading-snug">{blockedReason}</p>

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

          <p className="text-[12px] text-[#475467] leading-snug pt-1.5 border-t border-[#E4E7EC]">
            {getBlockPolicyExplanation(inspect?.risk_category ?? '')}
          </p>

          {/* Auto-generated domain-agnostic compliant rewrite draft */}
          <div className="p-2 rounded-[5px] bg-[#F8FAFC] border border-[#E4E7EC] space-y-0.5">
            <div className="text-[11.5px] font-medium text-[#475467]">
              已自动剥离命中敏感片段，生成通用合规改写草稿：
            </div>
            <div
              data-testid="safe-rewrite-preview"
              className="text-[12px] text-[#111827] leading-snug break-words line-clamp-2"
            >
              {safeDraft}
            </div>
          </div>

          <div className="pt-0.5 flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="btn-safe-rewrite"
              onClick={() => onSafeRewrite(safeDraft)}
              className="h-8 px-3.5 rounded-md bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12.5px] font-medium transition-colors"
            >
              移除敏感参数并合规重试
            </button>
            {onLoadDraftToComposer && (
              <button
                type="button"
                data-testid="btn-load-safe-draft"
                onClick={() => onLoadDraftToComposer(safeDraft)}
                className="h-8 px-3 rounded-md bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[#344054] text-[12.5px] font-medium transition-colors"
              >
                填入输入框编辑
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Gateway Interception Summary (HTTP 403 Headers, collapsible for single-screen fit) */}
      <details className="border border-[#E4E7EC] rounded-md overflow-hidden bg-white">
        <summary className="bg-[#F9FAFB] px-4 py-2 flex items-center justify-between gap-2 cursor-pointer select-none hover:bg-[#F3F4F6]">
          <span className="text-[12.5px] font-medium text-[#111827]">
            展开网关拦截报文摘要（HTTP 403 响应头）
          </span>
          <span className="font-mono text-[12px] text-[#C81E1E] font-medium">egress_bytes: 0</span>
        </summary>
        <pre className="px-4 py-2.5 border-t border-[#E4E7EC] font-mono text-[12px] leading-[1.6] text-[#111827] overflow-x-auto tabular-nums">
{`HTTP/1.1 403 Forbidden
x-prismguard-decision: BLOCK
x-prismguard-mode: ${inspect?.mode ?? 'smart_cloak'}
egress_bytes: 0
x-prismguard-detect-ms: ${(inspect?.latency.total_detect_ms ?? 0).toFixed(3)}
x-prismguard-request-id: ${inspect?.request_id ?? '-'}`}
        </pre>
      </details>
    </div>
  )
})

export const BlockWiretapTimeline = React.memo(function BlockWiretapTimeline({
  inspect,
}: {
  inspect: InspectResult | null
}) {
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
      meta: '路由前截获',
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
    <div className="space-y-4">
      {/* Zero-Egress Lock Seal Card */}
      <div className="bg-white border border-[#FECACA] rounded-[8px] p-4 elevation-card">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <Lock className="w-4 h-4 text-[#DC2626] shrink-0" />
            <h2 className="text-[14px] font-semibold text-[#0F172A] truncate">
              公网零字节外发（0 字节外发，HTTP 403）
            </h2>
          </div>
          <span className="px-2 py-0.5 rounded-[4px] bg-[#FEF2F2] border border-[#FECACA] font-mono text-[11px] font-semibold text-[#DC2626] shrink-0">
            EGRESS: 0 B
          </span>
        </div>
        <p className="text-[12.5px] text-[#475569] leading-[1.65] mt-1.5">
          出域连接已物理切断，本次请求未触发任何公网大模型调用。
        </p>
      </div>

      {/* 3-Metric Zero-Egress Technical Forensics Strip */}
      <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
        <div className="px-4 py-2 bg-[#FAFBFD] border-b border-[#EEF2F6] text-[12px] font-semibold text-[#334155]">
          零外发技术存证摘要
        </div>
        <div className="grid grid-cols-3 divide-x divide-[#EEF2F6]">
          <div className="px-3.5 py-2.5">
            <div className="text-[11.5px] text-[#64748B]">公网出站流量</div>
            <div className="font-mono text-[13.5px] font-semibold text-[#DC2626] tabular-nums mt-1">
              0 B
            </div>
          </div>
          <div className="px-3.5 py-2.5">
            <div className="text-[11.5px] text-[#64748B]">上游 TCP/TLS</div>
            <div className="text-[13px] font-semibold text-[#0F172A] mt-1">未建立</div>
          </div>
          <div className="px-3.5 py-2.5">
            <div className="text-[11.5px] text-[#64748B]">本地审计留痕</div>
            <div className="text-[13px] font-semibold text-[#0D9488] mt-1">SQLite WAL</div>
          </div>
        </div>
      </div>

      {/* 4-Step Vertical Interception Timeline */}
      <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
        <div className="px-4 py-2.5 bg-[#FAFBFD] border-b border-[#EEF2F6] flex items-center justify-between gap-2 text-[12px]">
          <span className="font-semibold text-[#0F172A]">入口熔断链路追踪</span>
          <span className="font-mono text-[11px] text-[#64748B] tabular-nums">
            实测 {(inspect?.latency.total_detect_ms ?? 0).toFixed(2)} ms
          </span>
        </div>
        <div className="h-[2px] w-full bg-[#FEE2E2] overflow-hidden">
          <div
            key={`block-rail-${inspect?.request_id ?? 'idle'}`}
            className="h-full w-full bg-[#DC2626] animate-trace-rail"
          />
        </div>
        <ol className="p-4 space-y-3">
          {steps.map((st, idx) => (
            <li
              key={`${inspect?.request_id ?? 'blk'}-${st.num}`}
              style={
                import.meta.env.MODE === 'test' ? undefined : { animationDelay: `${idx * 95}ms` }
              }
              className="flex items-start gap-2.5 animate-stage-enter"
            >
              <span
                className={`mt-0.5 w-5 h-5 rounded-[4px] text-[11.5px] font-mono font-semibold flex items-center justify-center shrink-0 tabular-nums border ${
                  st.critical
                    ? 'bg-[#FEF2F2] border-[#FECACA] text-[#DC2626]'
                    : 'bg-[#F8FAFC] border-[#CBD5E1] text-[#475569]'
                }`}
              >
                {st.num}
              </span>
              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold text-[#0F172A]">{st.title}</span>
                  <span
                    className={`font-mono text-[11.5px] tabular-nums shrink-0 ${
                      st.critical ? 'text-[#DC2626] font-semibold' : 'text-[#64748B]'
                    }`}
                  >
                    {st.meta}
                  </span>
                </div>
                <p className="text-[12px] text-[#475569] leading-[1.55] mt-0.5">{st.desc}</p>
              </div>
            </li>
          ))}
        </ol>
      </div>

      {/* Triggered Rule Hits Table */}
      <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
        <div className="px-4 py-2.5 bg-[#FAFBFD] border-b border-[#EEF2F6] flex items-center justify-between gap-2">
          <div className="text-[12px] font-semibold text-[#0F172A]">触发规则明细表</div>
          <span className="font-mono text-[11.5px] text-[#64748B] tabular-nums">
            {inspect?.hits.length ?? 0} 项命中
          </span>
        </div>
        {inspect && inspect.hits.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[#64748B]">
                  <th className="py-2 px-3 font-medium">命中参数 / 特征</th>
                  <th className="py-2 px-2.5 font-medium">分类</th>
                  <th className="py-2 px-2.5 font-medium">规则来源</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EEF2F6]">
                {inspect.hits.map((h, i) => (
                  <tr key={`${h.text}-${h.start}-${i}`} className="hover:bg-[#F8FAFC]">
                    <td className="py-2 px-3 font-mono font-medium text-[#DC2626] whitespace-nowrap">
                      {h.text}
                    </td>
                    <td className="py-2 px-2.5 font-mono text-[#64748B] whitespace-nowrap">
                      {h.category}
                    </td>
                    <td className="py-2 px-2.5 font-mono text-[#0F172A] whitespace-nowrap">
                      {h.source}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="px-4 py-3 text-[12px] text-[#64748B]">
            由语义阈值策略触发入口熔断
          </div>
        )}
      </div>
    </div>
  )
})
