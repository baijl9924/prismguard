import { useCallback, useEffect, useState } from 'react'
import { Play, ShieldAlert } from 'lucide-react'
import { mcpCall, restoreText } from '../../api/client'

export interface McpCallMeta {
  action: string
  status: number
  ms: number
  isError?: boolean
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
  const [mcpParsedPayload, setMcpParsedPayload] = useState('')
  const [mcpViewMode, setMcpViewMode] = useState<'parsed' | 'raw'>('parsed')
  const [mcpMeta, setMcpMeta] = useState<McpCallMeta | null>(null)

  const updateMeta = useCallback(
    (next: McpCallMeta | null) => {
      setMcpMeta(next)
      onMetaChange(next)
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
        const data = res.data as {
          result?: { content?: Array<{ text?: string }>; isError?: boolean }
          error?: unknown
        }
        const rawPretty = JSON.stringify(data, null, 2)
        setMcpRawResponse(rawPretty)

        const contentText = data?.result?.content?.[0]?.text
        const isErr = Boolean(data?.result?.isError || data?.error)
        if (typeof contentText === 'string') {
          try {
            const parsed = JSON.parse(contentText) as Record<string, unknown>
            setMcpParsedPayload(JSON.stringify(parsed, null, 2))
            if (
              typeof parsed.session_id === 'string' &&
              typeof parsed.cloaked_text === 'string' &&
              parsed.action === 'CLOAK'
            ) {
              setMcpLastSession(parsed.session_id)
              setMcpLastToken(
                typeof parsed.restore_token === 'string' ? parsed.restore_token : '',
              )
              setMcpLastCloaked(parsed.cloaked_text)
            }
          } catch {
            setMcpParsedPayload(contentText)
          }
        } else {
          setMcpParsedPayload(rawPretty)
        }
        updateMeta({ action: label, status: res.status, ms, isError: isErr })
      } catch (err) {
        const s = String(err)
        setMcpRawResponse(s)
        setMcpParsedPayload(s)
        updateMeta({ action: label, status: 0, ms: 0, isError: true })
      } finally {
        setMcpLoading(false)
      }
    },
    [updateMeta],
  )

  const runLocalRestore = useCallback(async () => {
    if (!mcpLastSession || !mcpLastCloaked) return
    const payload = {
      session_id: mcpLastSession,
      restore_token: mcpLastToken,
      text: mcpLastCloaked,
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
      setMcpParsedPayload(pretty)
      updateMeta({ action: 'local /api/v1/restore', status: res.status, ms, isError: !res.ok })
    } catch (err) {
      const s = String(err)
      setMcpRawResponse(s)
      setMcpParsedPayload(s)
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
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] font-medium text-[#111827] flex items-center gap-1.5"
        >
          <Play className="w-3 h-3 text-[#1B4FD8]" />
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
          className="h-8 px-2.5 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12px] font-medium flex items-center gap-1.5"
        >
          <Play className="w-3 h-3" />
          <span>2. prism_cloak 脱敏</span>
        </button>

        <button
          type="button"
          disabled={mcpLoading || !mcpLastSession}
          data-testid="mcp-btn-restore"
          onClick={() => void runLocalRestore()}
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#EFF4FF] disabled:opacity-50 border border-[#D0D5DD] text-[12px] font-medium text-[#1B4FD8] flex items-center gap-1.5"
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
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[12px] font-medium text-[#C81E1E] flex items-center gap-1.5"
        >
          <ShieldAlert className="w-3.5 h-3.5" />
          <span>4. 阻断 .env 越权</span>
        </button>
      </div>

      {/* Scannable parsed summary bar */}
      {mcpParsedPayload &&
        (() => {
          try {
            const obj = JSON.parse(mcpParsedPayload)
            if (obj && typeof obj === 'object' && (obj.action || obj.restored_text || obj.tools)) {
              return (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-1.5 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] text-[12px]">
                  {obj.action && (
                    <span>
                      决策 <strong className="font-mono text-[#1B4FD8]">{String(obj.action)}</strong>
                    </span>
                  )}
                  {typeof obj.scale_factor === 'number' && (
                    <span>
                      保形因子{' '}
                      <strong className="font-mono tabular-nums text-[#111827]">
                        ×{obj.scale_factor}
                      </strong>
                    </span>
                  )}
                  {typeof obj.restore_count === 'number' && (
                    <span>
                      本地还原{' '}
                      <strong className="font-mono tabular-nums text-[#0F766E]">
                        {obj.restore_count} 项
                      </strong>
                    </span>
                  )}
                  {obj.session_id && (
                    <span className="font-mono text-[#475467] truncate max-w-[200px]">
                      会话 {String(obj.session_id)}
                    </span>
                  )}
                  {Array.isArray(obj.tools) && (
                    <span>
                      暴露工具{' '}
                      <strong className="font-mono text-[#111827]">{obj.tools.length} 个</strong>
                    </span>
                  )}
                </div>
              )
            }
          } catch {
            // ignore non-JSON preview
          }
          return null
        })()}

      {mcpViewMode === 'parsed' ? (
        <div className="flex flex-col gap-3 flex-1 min-h-0">
          <div className="px-3 py-2 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[5px] flex flex-wrap items-center justify-between gap-2 text-[12px]">
            <div className="flex items-center gap-2 min-w-0">
              <span className="px-1.5 py-0.5 rounded bg-white border border-[#D0D5DD] font-mono text-[11px] font-semibold text-[#1B4FD8] shrink-0">
                {mcpMeta?.action || 'MCP Ready'}
              </span>
              <span className="text-[#475467] truncate">{mcpEndpointLabel}</span>
            </div>
            <button
              type="button"
              onClick={() => setMcpViewMode('raw')}
              className="px-2 py-0.5 rounded bg-white hover:bg-[#EFF4FF] border border-[#D0D5DD] text-[11.5px] font-medium text-[#344054] hover:text-[#1B4FD8] shrink-0"
            >
              按需展开原始 JSON-RPC 帧
            </button>
          </div>

          <div className="flex flex-col flex-1 min-h-[240px] border border-[#E4E7EC] rounded-[5px] overflow-hidden">
            <div className="px-3 py-1.5 bg-[#F6F8FA] border-b border-[#E4E7EC] text-[12px] font-medium text-[#475467] flex items-center justify-between gap-2">
              <span className="truncate">结构化工具载荷（零原值外泄商用视图）</span>
              <span className="font-mono text-[11px] text-[#0F766E] shrink-0">Structured View</span>
            </div>
            <div data-testid="mcp-response-pre" className="flex-1 p-3.5 bg-white overflow-auto">
              {(() => {
                try {
                  const obj = JSON.parse(mcpParsedPayload)
                  if (obj && typeof obj === 'object') {
                    if (typeof obj.restored_text === 'string') {
                      const trs = Array.isArray(obj.traces) ? obj.traces : []
                      return (
                        <div className="space-y-3 text-[13px]">
                          <div className="p-3 rounded-[5px] bg-[#ECFDF5] border border-[#A7F3D0] text-[#065F46] leading-relaxed">
                            <div className="text-[11.5px] font-semibold text-[#0F766E] mb-1">
                              本地受信任还原结果（共 {obj.restore_count ?? trs.length} 项）
                            </div>
                            <div className="font-medium text-[#111827]">{obj.restored_text}</div>
                          </div>
                          {trs.length > 0 && (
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
                                  {trs.slice(0, 6).map((t: Record<string, unknown>, idx: number) => (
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
                      )
                    }
                    if (typeof obj.cloaked_text === 'string') {
                      return (
                        <div className="space-y-2.5 text-[13px]">
                          <div className="p-3 rounded-[5px] bg-[#EFF4FF] border border-[#BFDBFE] text-[#111827] leading-relaxed">
                            <div className="text-[11.5px] font-semibold text-[#1B4FD8] mb-1">
                              可安全外发脱敏文本（零原值暴露 · {String(obj.action ?? 'CLOAK')}）
                            </div>
                            <div>{obj.cloaked_text}</div>
                          </div>
                          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[12px] font-mono">
                            <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px]">
                              <span className="text-[#667085] text-[11px] block">会话 ID</span>
                              <span className="text-[#111827] break-all">
                                {String(obj.session_id ?? '—')}
                              </span>
                            </div>
                            <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px]">
                              <span className="text-[#667085] text-[11px] block">
                                保形策略 / 因子
                              </span>
                              <span className="text-[#111827]">
                                {String(obj.effective_profile ?? '—')}
                                {typeof obj.scale_factor === 'number'
                                  ? ` · ×${obj.scale_factor}`
                                  : ''}
                              </span>
                            </div>
                            <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px]">
                              <span className="text-[#667085] text-[11px] block">脱敏映射数</span>
                              <span className="text-[#0F766E] font-semibold">
                                {String(obj.mapping_count ?? '—')} 项
                              </span>
                            </div>
                          </div>
                        </div>
                      )
                    }
                    if (Array.isArray(obj.tools)) {
                      return (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[12px]">
                          {obj.tools.map((tool: Record<string, unknown>, idx: number) => (
                            <div
                              key={idx}
                              className="p-2.5 rounded-[4px] border border-[#E4E7EC] bg-[#FAFBFD]"
                            >
                              <div className="font-mono font-semibold text-[#1B4FD8]">
                                {String(tool.name ?? '')}
                              </div>
                              <div className="text-[#475467] text-[11.5px] mt-0.5 leading-snug">
                                {String(tool.description ?? '')}
                              </div>
                            </div>
                          ))}
                        </div>
                      )
                    }
                  }
                } catch {
                  // fall through
                }
                return (
                  <pre className="text-[12px] font-mono leading-relaxed text-[#111827] whitespace-pre-wrap break-all">
                    {mcpParsedPayload}
                  </pre>
                )
              })()}
            </div>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 flex-1 min-h-0">
          <div className="flex flex-col min-h-[260px] border border-[#E4E7EC] rounded-[5px] overflow-hidden">
            <div className="px-3 py-1.5 bg-[#F6F8FA] border-b border-[#E4E7EC] text-[12px] font-medium text-[#475467] flex items-center justify-between gap-2">
              <span className="truncate">{mcpEndpointLabel}</span>
              <span className="font-mono text-[11px] shrink-0">{mcpMeta?.action ?? ''}</span>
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
                className="px-2 py-0.5 rounded bg-[#EFF4FF] text-[#1B4FD8] text-[11px] font-medium shrink-0"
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
