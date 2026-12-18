import { useCallback, useEffect, useState } from 'react'
import { AlertCircle, Play, ShieldAlert } from 'lucide-react'
import { mcpCall, restoreText } from '../../api/client'

const IS_TEST_ENV = import.meta.env.MODE === 'test'

function formatClockMs(d = new Date()): string {
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}.${String(d.getMilliseconds()).padStart(3, '0')}`
}

interface McpWireTraceEntry {
  seq: number
  clock: string
  action: string
  status: number
  ms: number
  isError: boolean
}

export interface McpCallMeta {
  action: string
  status: number
  ms: number
  isError?: boolean
}

export interface McpToolSpec {
  name: string
  description?: string
  inputSchema?: Record<string, unknown>
}

export interface ParsedMcpDisplay {
  kind: 'tools' | 'cloak' | 'restore' | 'block_or_error' | 'raw'
  tools?: McpToolSpec[]
  action?: string
  cloakedText?: string
  restoredText?: string
  traces?: Array<Record<string, unknown>>
  restoreCount?: number
  sessionId?: string
  restoreToken?: string
  effectiveProfile?: string
  scaleFactor?: number | null
  magnitudeTier?: string
  mappingCount?: number
  errorCode?: string | number
  errorTitle?: string
  errorMessage?: string
  riskCategory?: string
  prettyJson: string
}

/**
 * Pure contract parser for MCP JSON-RPC 2.0 responses (tools/list, tools/call, local restore).
 * Correctly reads `result.tools ?? tools`, `effective_numeric_profile ?? effective_profile`,
 * and structures BLOCK / JSON-RPC / HTTP error responses into red error cards.
 */
export function parseMcpDisplayPayload(rawData: unknown): ParsedMcpDisplay {
  const prettyRaw =
    typeof rawData === 'string' ? rawData : JSON.stringify(rawData ?? {}, null, 2)

  if (!rawData || typeof rawData !== 'object') {
    return { kind: 'raw', prettyJson: prettyRaw }
  }

  const envelope = rawData as Record<string, unknown>
  const resultObj =
    envelope.result && typeof envelope.result === 'object'
      ? (envelope.result as Record<string, unknown>)
      : null

  // 1. JSON-RPC top-level error or HTTP FastAPI { detail } error
  if (envelope.error && typeof envelope.error === 'object') {
    const errObj = envelope.error as Record<string, unknown>
    return {
      kind: 'block_or_error',
      action: 'ERROR',
      errorCode:
        typeof errObj.code === 'number' || typeof errObj.code === 'string'
          ? errObj.code
          : undefined,
      errorTitle: 'JSON-RPC 调用错误',
      errorMessage: String(errObj.message || JSON.stringify(errObj)),
      prettyJson: prettyRaw,
    }
  }

  if (typeof envelope.detail === 'string' && !envelope.action && !envelope.restored_text) {
    return {
      kind: 'block_or_error',
      action: 'ERROR',
      errorTitle: '请求被网关拒绝',
      errorMessage: envelope.detail,
      prettyJson: prettyRaw,
    }
  }

  // 2. tools/list: support BOTH JSON-RPC `result.tools` AND unwrapped `tools`
  const toolsList = Array.isArray(resultObj?.tools)
    ? (resultObj.tools as McpToolSpec[])
    : Array.isArray(envelope.tools)
      ? (envelope.tools as McpToolSpec[])
      : null
  if (toolsList) {
    return {
      kind: 'tools',
      tools: toolsList,
      prettyJson: JSON.stringify({ tools: toolsList }, null, 2),
    }
  }

  // 3. Unwrap MCP `result.content[0].text` when present
  const contentArr = Array.isArray(resultObj?.content)
    ? (resultObj.content as Array<Record<string, unknown>>)
    : null
  const isToolError = Boolean(resultObj?.isError)
  let innerObj: Record<string, unknown> = envelope
  let innerText: string | null = null

  if (contentArr && contentArr.length > 0 && typeof contentArr[0]?.text === 'string') {
    innerText = contentArr[0].text
    try {
      const parsed = JSON.parse(innerText) as unknown
      if (parsed && typeof parsed === 'object') {
        innerObj = parsed as Record<string, unknown>
      } else {
        return {
          kind: isToolError ? 'block_or_error' : 'raw',
          action: isToolError ? 'BLOCK' : undefined,
          errorTitle: isToolError ? 'MCP 工具阻断 / 执行异常' : undefined,
          errorMessage: isToolError ? innerText : undefined,
          prettyJson: innerText,
        }
      }
    } catch {
      return {
        kind: isToolError ? 'block_or_error' : 'raw',
        action: isToolError ? 'BLOCK' : undefined,
        errorTitle: isToolError ? 'MCP 工具阻断 / 执行异常' : undefined,
        errorMessage: isToolError ? innerText : undefined,
        prettyJson: innerText,
      }
    }
  }

  const prettyInner = JSON.stringify(innerObj, null, 2)

  // 4. Local restore payload
  if (typeof innerObj.restored_text === 'string') {
    const traces = Array.isArray(innerObj.traces)
      ? (innerObj.traces as Array<Record<string, unknown>>)
      : []
    return {
      kind: 'restore',
      restoredText: innerObj.restored_text,
      traces,
      restoreCount:
        typeof innerObj.restore_count === 'number' ? innerObj.restore_count : traces.length,
      sessionId: typeof innerObj.session_id === 'string' ? innerObj.session_id : undefined,
      prettyJson: prettyInner,
    }
  }

  // 5. BLOCK or Tool Error structured card
  if (
    innerObj.action === 'BLOCK' ||
    isToolError ||
    typeof innerObj.error === 'string' ||
    (innerObj.error && typeof innerObj.error === 'object')
  ) {
    const errMsg =
      typeof innerObj.reason === 'string'
        ? innerObj.reason
        : typeof innerObj.error === 'string'
          ? innerObj.error
          : typeof innerObj.detail === 'string'
            ? innerObj.detail
            : typeof innerObj.message === 'string'
              ? innerObj.message
              : innerText || prettyInner
    return {
      kind: 'block_or_error',
      action: typeof innerObj.action === 'string' ? innerObj.action : 'BLOCK',
      riskCategory:
        typeof innerObj.risk_category === 'string' ? innerObj.risk_category : undefined,
      errorTitle:
        innerObj.action === 'BLOCK' ? 'MCP Fail-Closed 安全阻断（0 字节外泄）' : 'MCP 工具返回错误',
      errorMessage: errMsg,
      prettyJson: prettyInner,
    }
  }

  // 6. Cloak / Pass structured payload (read effective_numeric_profile ?? effective_profile)
  if (typeof innerObj.cloaked_text === 'string') {
    const profileRaw = innerObj.effective_numeric_profile ?? innerObj.effective_profile
    return {
      kind: 'cloak',
      action: typeof innerObj.action === 'string' ? innerObj.action : 'CLOAK',
      cloakedText: innerObj.cloaked_text,
      sessionId: typeof innerObj.session_id === 'string' ? innerObj.session_id : undefined,
      restoreToken:
        typeof innerObj.restore_token === 'string' ? innerObj.restore_token : undefined,
      effectiveProfile: typeof profileRaw === 'string' ? profileRaw : undefined,
      scaleFactor: typeof innerObj.scale_factor === 'number' ? innerObj.scale_factor : null,
      magnitudeTier:
        typeof innerObj.magnitude_tier === 'string' ? innerObj.magnitude_tier : undefined,
      mappingCount:
        typeof innerObj.mapping_count === 'number' ? innerObj.mapping_count : undefined,
      prettyJson: prettyInner,
    }
  }

  return { kind: 'raw', prettyJson: prettyInner }
}

const MCP_TOOL_ZH: Record<string, { badge: string; summary: string }> = {
  prism_inspect: {
    badge: '只读检测',
    summary: '本地执行 L0/L1/L2 + 单调骨架仲裁，返回 PASS/CLOAK/BLOCK 判决与脱敏遥测，绝不回显原始机密或发起外网调用。',
  },
  prism_cloak: {
    badge: '保形脱敏',
    summary: '对敏感客户实体与线性财务值执行会话级保形替换；命中不可逆工艺或密钥时 0 字节硬阻断，原值仅存于本地加密密库。',
  },
  prism_safe_read_file: {
    badge: '沙箱读文件',
    summary: '在授权目录白名单内安全读取文本文件（自动封堵 .env / .git / 私钥 / 软链穿越），经网关检测脱敏后再返回安全片段。',
  },
  prism_safe_ask: {
    badge: '脱敏问答代理',
    summary: '入口检测并保形脱敏后再调用上游大模型，默认仅返回脱敏答案与 session_id / restore_token，需经本地受信任端点显式还原。',
  },
}

interface Props {
  onMetaChange: (meta: McpCallMeta | null) => void
}

export function McpWorkbench({ onMetaChange }: Props) {
  const [mcpLoading, setMcpLoading] = useState(false)
  const [mcpLastSession, setMcpLastSession] = useState('')
  const [mcpLastToken, setMcpLastToken] = useState('')
  const [mcpLastCloaked, setMcpLastCloaked] = useState('')
  const [mcpEndpointLabel, setMcpEndpointLabel] = useState('JSON-RPC Request → POST /mcp')
  const [mcpRequestText, setMcpRequestText] = useState('')
  const [mcpRawResponse, setMcpRawResponse] = useState('')
  const [parsedView, setParsedView] = useState<ParsedMcpDisplay | null>(null)
  const [mcpViewMode, setMcpViewMode] = useState<'parsed' | 'raw'>('parsed')
  const [mcpMeta, setMcpMeta] = useState<McpCallMeta | null>(null)
  const [callSeq, setCallSeq] = useState(0)
  const [wireHistory, setWireHistory] = useState<McpWireTraceEntry[]>([])

  const updateMeta = useCallback(
    (next: McpCallMeta | null) => {
      setMcpMeta(next)
      onMetaChange(next)
      if (next) {
        setCallSeq((prev) => {
          const seq = prev + 1
          setWireHistory((hist) => [
            {
              seq,
              clock: formatClockMs(),
              action: next.action,
              status: next.status,
              ms: next.ms,
              isError: Boolean(next.isError),
            },
            ...hist.slice(0, 4),
          ])
          return seq
        })
      }
    },
    [onMetaChange],
  )

  const runMcpCall = useCallback(
    async (label: string, payload: Record<string, unknown>) => {
      setMcpLoading(true)
      setMcpEndpointLabel('JSON-RPC Request → POST /mcp')
      setMcpRequestText(JSON.stringify(payload, null, 2))
      const t0 = performance.now()
      try {
        const res = await mcpCall(payload)
        const ms = Number((performance.now() - t0).toFixed(2))
        const rawPretty = JSON.stringify(res.data, null, 2)
        setMcpRawResponse(rawPretty)

        const view = parseMcpDisplayPayload(res.data)
        setParsedView(view)

        if (
          view.kind === 'cloak' &&
          view.action === 'CLOAK' &&
          view.sessionId &&
          view.cloakedText
        ) {
          setMcpLastSession(view.sessionId)
          setMcpLastToken(view.restoreToken || '')
          setMcpLastCloaked(view.cloakedText)
        }

        updateMeta({
          action: label,
          status: res.status,
          ms,
          isError: !res.ok || view.kind === 'block_or_error',
        })
      } catch (err) {
        const s = err instanceof Error ? err.message : String(err)
        setMcpRawResponse(s)
        setParsedView({
          kind: 'block_or_error',
          action: 'ERROR',
          errorTitle: 'MCP 网络调用异常',
          errorMessage: s,
          prettyJson: s,
        })
        updateMeta({ action: label, status: 0, ms: 0, isError: true })
      } finally {
        setMcpLoading(false)
      }
    },
    [updateMeta],
  )

  const runLocalRestore = useCallback(async () => {
    if (!mcpLastSession || !mcpLastCloaked) return
    const payload: { session_id: string; text: string; restore_token?: string } = {
      session_id: mcpLastSession,
      text: mcpLastCloaked,
    }
    if (mcpLastToken) {
      payload.restore_token = mcpLastToken
    }
    setMcpLoading(true)
    setMcpEndpointLabel('Local Trusted Restore → POST /api/v1/restore')
    setMcpRequestText(JSON.stringify(payload, null, 2))
    const t0 = performance.now()
    try {
      const res = await restoreText(payload)
      const ms = Number((performance.now() - t0).toFixed(2))
      const pretty = JSON.stringify(res.data, null, 2)
      setMcpRawResponse(pretty)
      setParsedView(
        res.ok
          ? parseMcpDisplayPayload(res.data)
          : {
              kind: 'block_or_error',
              action: `HTTP ${res.status}`,
              errorTitle:
                res.status === 401
                  ? '本地还原需要管理员令牌 (HTTP 401)'
                  : `本地还原失败 (HTTP ${res.status})`,
              errorMessage: res.detail || pretty,
              prettyJson: pretty,
            },
      )
      updateMeta({ action: 'local /api/v1/restore', status: res.status, ms, isError: !res.ok })
    } catch (err) {
      const s = err instanceof Error ? err.message : String(err)
      setMcpRawResponse(s)
      setParsedView({
        kind: 'block_or_error',
        action: 'ERROR',
        errorTitle: '本地还原请求异常',
        errorMessage: s,
        prettyJson: s,
      })
      updateMeta({ action: 'local /api/v1/restore', status: 0, ms: 0, isError: true })
    } finally {
      setMcpLoading(false)
    }
  }, [mcpLastSession, mcpLastToken, mcpLastCloaked, updateMeta])

  useEffect(() => {
    void runMcpCall('tools/list', { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
  }, [runMcpCall])

  return (
    <div className="flex-1 min-h-0 flex flex-col p-4 overflow-y-auto gap-3">
      {/* Single-row compact MCP action bar */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={mcpLoading}
          data-testid="mcp-btn-list"
          onClick={() =>
            void runMcpCall('tools/list', {
              jsonrpc: '2.0',
              id: 1,
              method: 'tools/list',
              params: {},
            })
          }
          className={`h-8 px-2.5 rounded-[4px] border text-[12px] font-medium flex items-center gap-1.5 transition-colors ${
            mcpMeta?.action === 'tools/list'
              ? 'bg-[#1D4ED8] border-[#1D4ED8] text-white'
              : 'bg-white hover:bg-[#F8FAFC] border-[#CBD5E1] text-[#0F172A]'
          }`}
        >
          <Play className={`w-3 h-3 ${mcpMeta?.action === 'tools/list' ? 'text-white' : 'text-[#1D4ED8]'}`} />
          <span>1. tools/list</span>
        </button>

        <button
          type="button"
          disabled={mcpLoading}
          data-testid="mcp-btn-cloak"
          onClick={() =>
            void runMcpCall('prism_cloak', {
              jsonrpc: '2.0',
              id: 2,
              method: 'tools/call',
              params: {
                name: 'prism_cloak',
                arguments: {
                  text: '慕尼黑星耀能源2026Q3预计营收100亿元、成本80亿元，请测算毛利额与毛利率。',
                },
              },
            })
          }
          className={`h-8 px-2.5 rounded-[4px] border text-[12px] font-medium flex items-center gap-1.5 transition-colors ${
            mcpMeta?.action === 'prism_cloak'
              ? 'bg-[#1D4ED8] border-[#1D4ED8] text-white'
              : 'bg-white hover:bg-[#EFF6FF] border-[#BFDBFE] text-[#1D4ED8]'
          }`}
        >
          <Play className="w-3 h-3" />
          <span>2. prism_cloak 脱敏</span>
        </button>

        <button
          type="button"
          disabled={mcpLoading || !mcpLastSession}
          data-testid="mcp-btn-restore"
          onClick={() => void runLocalRestore()}
          className={`h-8 px-2.5 rounded-[4px] border disabled:opacity-50 text-[12px] font-medium flex items-center gap-1.5 transition-colors ${
            mcpMeta?.action === 'local /api/v1/restore'
              ? 'bg-[#0D9488] border-[#0D9488] text-white'
              : 'bg-white hover:bg-[#F0FDFA] border-[#CBD5E1] text-[#0D9488]'
          }`}
        >
          <Play className="w-3 h-3" />
          <span>3. 本地精确还原</span>
        </button>

        <button
          type="button"
          disabled={mcpLoading}
          data-testid="mcp-btn-block-env"
          onClick={() =>
            void runMcpCall('prism_safe_read_file(.env)', {
              jsonrpc: '2.0',
              id: 4,
              method: 'tools/call',
              params: {
                name: 'prism_safe_read_file',
                arguments: { path: '.env' },
              },
            })
          }
          className={`h-8 px-2.5 rounded-[4px] border text-[12px] font-medium flex items-center gap-1.5 transition-colors ${
            mcpMeta?.action === 'prism_safe_read_file(.env)'
              ? 'bg-[#DC2626] border-[#DC2626] text-white'
              : 'bg-white hover:bg-[#FEF2F2] border-[#FECACA] text-[#DC2626]'
          }`}
        >
          <ShieldAlert className="w-3.5 h-3.5" />
          <span>4. 阻断 .env 越权</span>
        </button>
      </div>

      {/* Live JSON-RPC Wire History Strip (proves fresh live stateful execution on every click) */}
      {wireHistory.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono text-[#64748B]">
          <span className="text-[#475569] font-sans font-medium">实时调用流水</span>
          {wireHistory.map((item, idx) => (
            <span
              key={item.seq}
              className={`px-1.5 py-0.5 rounded-[4px] border tabular-nums ${
                idx === 0
                  ? item.isError
                    ? 'bg-[#FEF2F2] border-[#FECACA] text-[#DC2626] font-medium'
                    : 'bg-[#EFF6FF] border-[#BFDBFE] text-[#1D4ED8] font-medium'
                  : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#64748B]'
              }`}
            >
              #{item.seq} {item.action} · {item.ms.toFixed(1)}ms ({item.clock})
            </span>
          ))}
        </div>
      )}

      {/* Scannable parsed summary bar */}
      {parsedView && parsedView.kind !== 'raw' && (
        <div
          key={`mcp-summary-${callSeq}`}
          data-testid="mcp-summary-bar"
          className="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-1.5 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] text-[12px] animate-stage-enter"
        >
          {parsedView.action && (
            <span>
              决策{' '}
              <strong
                className={`font-mono ${
                  parsedView.kind === 'block_or_error' ? 'text-[#C81E1E]' : 'text-[#1B4FD8]'
                }`}
              >
                {parsedView.action}
              </strong>
            </span>
          )}
          {parsedView.effectiveProfile && (
            <span>
              保形策略{' '}
              <strong className="font-mono text-[#111827]">{parsedView.effectiveProfile}</strong>
            </span>
          )}
          {typeof parsedView.scaleFactor === 'number' && (
            <span>
              保形因子{' '}
              <strong className="font-mono tabular-nums text-[#111827]">
                ×{parsedView.scaleFactor.toFixed(4)}
              </strong>
            </span>
          )}
          {typeof parsedView.restoreCount === 'number' && (
            <span>
              本地还原{' '}
              <strong className="font-mono tabular-nums text-[#0F766E]">
                {parsedView.restoreCount} 项
              </strong>
            </span>
          )}
          {parsedView.sessionId && (
            <span className="font-mono text-[#475467] truncate max-w-[200px]">
              会话 {parsedView.sessionId}
            </span>
          )}
          {parsedView.tools && (
            <span>
              暴露工具{' '}
              <strong className="font-mono text-[#111827]">{parsedView.tools.length} 个</strong>
            </span>
          )}
        </div>
      )}

      {mcpViewMode === 'parsed' ? (
        <div className="flex flex-col flex-1 min-h-[260px] border border-[#E4E7EC] rounded-[5px] overflow-hidden">
          <div className="px-3 py-2 bg-[#F6F8FA] border-b border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2 text-[12px]">
            <div className="flex items-center gap-2 min-w-0">
              <span className="px-1.5 py-0.5 rounded bg-white border border-[#D0D5DD] font-mono text-[12px] font-semibold text-[#1B4FD8] shrink-0">
                {mcpMeta?.action || 'MCP Ready'}
              </span>
              <span className="text-[#475467] truncate">{mcpEndpointLabel}</span>
            </div>
            <button
              type="button"
              onClick={() => setMcpViewMode('raw')}
              className="px-2 py-0.5 rounded bg-white hover:bg-[#EFF4FF] border border-[#D0D5DD] text-[11.5px] font-medium text-[#344054] hover:text-[#1B4FD8] transition-colors shrink-0"
            >
              按需展开原始 JSON-RPC 帧
            </button>
          </div>
          <div className="h-[2px] w-full bg-[#E2E8F0] overflow-hidden">
            <div
              key={`mcp-rail-${callSeq}`}
              className={`h-full w-full animate-trace-rail ${
                mcpMeta?.isError ? 'bg-[#DC2626]' : 'bg-[#1D4ED8]'
              }`}
            />
          </div>
          <div
            key={`mcp-body-${callSeq}`}
            data-testid="mcp-response-pre"
            style={IS_TEST_ENV ? undefined : { animationDelay: '75ms' }}
            className="flex-1 p-3.5 bg-white overflow-auto animate-stage-enter"
          >
              {parsedView?.kind === 'tools' && parsedView.tools ? (
                <div
                  data-testid="mcp-tools-grid"
                  className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-[12px]"
                >
                  {parsedView.tools.map((tool, idx) => {
                    const zh = MCP_TOOL_ZH[tool.name]
                    return (
                      <div
                        key={`${tool.name}-${idx}`}
                        className="p-3 rounded-[5px] border border-[#E4E7EC] bg-[#FAFBFD]"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-[#1B4FD8]">{tool.name}</span>
                          {zh && (
                            <span className="px-1.5 py-0.5 rounded bg-white border border-[#E4E7EC] text-[12px] font-medium text-[#344054] shrink-0">
                              {zh.badge}
                            </span>
                          )}
                        </div>
                        <div className="text-[#475467] text-[11.5px] mt-1.5 leading-relaxed">
                          {zh?.summary || tool.description || '—'}
                        </div>
                      </div>
                    )
                  })}
                </div>
              ) : parsedView?.kind === 'restore' ? (
                <div className="space-y-3 text-[13px]">
                  <div className="p-3 rounded-[5px] bg-[#ECFDF5] border border-[#A7F3D0] text-[#065F46] leading-relaxed">
                    <div className="text-[11.5px] font-semibold text-[#0F766E] mb-1">
                      本地受信任还原结果（共 {parsedView.restoreCount ?? 0} 项）
                    </div>
                    <div className="font-medium text-[#111827]">{parsedView.restoredText}</div>
                  </div>
                  {parsedView.traces && parsedView.traces.length > 0 && (
                    <div className="border border-[#E4E7EC] rounded-[5px] overflow-x-auto">
                      <table className="w-full text-left text-[12px] border-collapse">
                        <thead>
                          <tr className="bg-[#F6F8FA] border-b border-[#E4E7EC] text-[#475467]">
                            <th className="py-1.5 px-2.5 font-medium whitespace-nowrap">类型</th>
                            <th className="py-1.5 px-2.5 font-medium whitespace-nowrap">
                              云端脱敏形态
                            </th>
                            <th className="py-1.5 px-2.5 font-medium whitespace-nowrap">
                              本地还原真值
                            </th>
                            <th className="py-1.5 px-2.5 font-medium">逆运算与溯源说明</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#F0F2F5]">
                          {parsedView.traces.slice(0, 8).map((t, idx) => (
                            <tr key={idx}>
                              <td className="py-1.5 px-2.5 font-mono text-[#475467] whitespace-nowrap">
                                {String(t.kind ?? '')}
                              </td>
                              <td className="py-1.5 px-2.5 font-mono text-[#1B4FD8] whitespace-nowrap">
                                {String(t.cloaked_text ?? '')}
                              </td>
                              <td className="py-1.5 px-2.5 font-mono text-[#0F766E] font-semibold whitespace-nowrap">
                                {String(t.restored_text ?? '')}
                              </td>
                              <td className="py-1.5 px-2.5 text-[#475467] text-[11.5px]">
                                {String(t.formula ?? '')}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              ) : parsedView?.kind === 'cloak' ? (
                <div className="space-y-2.5 text-[13px]">
                  <div className="p-3 rounded-[5px] bg-[#EFF4FF] border border-[#BFDBFE] text-[#111827] leading-relaxed">
                    <div className="text-[11.5px] font-semibold text-[#1B4FD8] mb-1">
                      可安全外发脱敏文本（零原值暴露 · {parsedView.action ?? 'CLOAK'}）
                    </div>
                    <div>{parsedView.cloakedText}</div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[12px] font-mono">
                    <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px]">
                      <span className="text-[#667085] text-[12px] block">会话 ID</span>
                      <span className="text-[#111827] break-all">
                        {parsedView.sessionId ?? '—'}
                      </span>
                    </div>
                    <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px]">
                      <span className="text-[#667085] text-[12px] block">保形策略 / 量级</span>
                      <span data-testid="mcp-effective-profile" className="text-[#111827]">
                        {parsedView.effectiveProfile ?? '—'}
                        {typeof parsedView.scaleFactor === 'number'
                          ? ` · ×${parsedView.scaleFactor.toFixed(4)}`
                          : parsedView.magnitudeTier
                            ? ` · ${parsedView.magnitudeTier}`
                            : ' · 因子密存本地'}
                      </span>
                    </div>
                    <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px]">
                      <span className="text-[#667085] text-[12px] block">脱敏映射数</span>
                      <span className="text-[#0F766E] font-semibold">
                        {parsedView.mappingCount ?? '—'} 项
                      </span>
                    </div>
                  </div>
                </div>
              ) : parsedView?.kind === 'block_or_error' ? (
                <div
                  role="alert"
                  data-testid="mcp-block-error-card"
                  className="p-3.5 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[#7F1D1D] space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-semibold text-[13px] text-[#991B1B]">
                      <AlertCircle className="w-4 h-4 text-[#C81E1E] shrink-0" />
                      <span>{parsedView.errorTitle || 'MCP 安全阻断 / 错误'}</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {parsedView.riskCategory && (
                        <span className="px-1.5 py-0.5 rounded bg-white border border-[#FECACA] font-mono text-[12px] text-[#991B1B]">
                          {parsedView.riskCategory}
                        </span>
                      )}
                      {parsedView.errorCode !== undefined && (
                        <span className="px-1.5 py-0.5 rounded bg-white border border-[#FECACA] font-mono text-[12px] text-[#C81E1E]">
                          code {parsedView.errorCode}
                        </span>
                      )}
                      <span className="px-1.5 py-0.5 rounded bg-[#C81E1E] text-white font-mono text-[12px] font-semibold">
                        {parsedView.action || 'BLOCK'}
                      </span>
                    </div>
                  </div>
                  <div className="text-[12.5px] leading-relaxed break-words">
                    {parsedView.errorMessage}
                  </div>
                </div>
              ) : (
                <pre className="text-[12px] font-mono leading-relaxed text-[#111827] whitespace-pre-wrap break-all">
                  {parsedView?.prettyJson || ''}
                </pre>
              )}
            </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 flex-1 min-h-0">
          <div className="flex flex-col min-h-[260px] border border-[#E4E7EC] rounded-[5px] overflow-hidden">
            <div className="px-3 py-1.5 bg-[#F6F8FA] border-b border-[#E4E7EC] text-[12px] font-medium text-[#475467] flex items-center justify-between gap-2">
              <span className="truncate">{mcpEndpointLabel}</span>
              <span className="font-mono text-[12px] shrink-0">{mcpMeta?.action ?? ''}</span>
            </div>
            <pre className="flex-1 p-3 text-[12px] font-mono leading-relaxed text-[#111827] bg-white overflow-auto whitespace-pre-wrap break-all">
              {mcpRequestText}
            </pre>
          </div>
          <div className="flex flex-col min-h-[260px] border border-[#E4E7EC] rounded-[5px] overflow-hidden">
            <div className="px-3 py-1.5 bg-[#F6F8FA] border-b border-[#E4E7EC] text-[12px] font-medium text-[#475467] flex items-center justify-between gap-2">
              <span className="truncate">原始 JSON-RPC 2.0 帧</span>
              <button
                type="button"
                onClick={() => setMcpViewMode('parsed')}
                className="px-2 py-0.5 rounded bg-[#EFF4FF] text-[#1B4FD8] text-[12px] font-medium shrink-0"
              >
                返回结构化视图
              </button>
            </div>
            <pre
              data-testid="mcp-response-pre"
              className="flex-1 p-3 text-[12px] font-mono leading-relaxed text-[#111827] bg-white overflow-auto whitespace-pre-wrap break-all"
            >
              {mcpRawResponse}
            </pre>
          </div>
        </div>
      )}
    </div>
  )
}
