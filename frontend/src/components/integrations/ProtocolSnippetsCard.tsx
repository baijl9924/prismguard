import { useCallback, useMemo, useState } from 'react'
import { Check, ChevronRight, Copy, RefreshCw } from 'lucide-react'
import { ClientOs, EnginesStatusResponse, SnippetsResponse, ToolSnippet } from '../../types'
import { copyToClipboard } from '../../utils/clipboard'

const OS_OPTIONS: ReadonlyArray<{ id: ClientOs; label: string }> = [
  { id: 'macos', label: 'macOS' },
  { id: 'windows', label: 'Windows' },
  { id: 'linux', label: 'Linux' },
]

function getCompactToolLabel(tool: ToolSnippet): string {
  switch (tool.id) {
    case 'cursor':
      return 'Cursor / Windsurf'
    case 'claude_code':
      return 'Claude Code CLI'
    case 'claude_desktop':
      return tool.name.includes('远程') ? 'Claude Desktop (HTTP)' : 'Claude Desktop (stdio)'
    case 'cherry_studio':
      return 'Cherry / Chatbox / Cline'
    case 'openai_responses':
      return 'Codex / Responses API'
    case 'python_sdk':
      return 'Python SDK'
    default:
      return tool.name
  }
}

interface Props {
  snippets: SnippetsResponse | null
  snippetsError: boolean
  engines: EnginesStatusResponse | null
  clientOs: ClientOs
  endpointTarget: 'local' | 'live'
  onOsChange: (os: ClientOs) => void
  onEndpointTargetChange: (next: 'local' | 'live') => void
  onRetry: () => void
}

export function ProtocolSnippetsCard({
  snippets,
  snippetsError,
  engines,
  clientOs,
  endpointTarget,
  onOsChange,
  onEndpointTargetChange,
  onRetry,
}: Props) {
  const [selectedToolId, setSelectedToolId] = useState<string>('cursor')
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [copyFailedKey, setCopyFailedKey] = useState<string | null>(null)

  const copyText = useCallback(async (key: string, text: string) => {
    const ok = await copyToClipboard(text)
    if (ok) {
      setCopyFailedKey(null)
      setCopiedKey(key)
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800)
    } else {
      setCopyFailedKey(key)
      window.setTimeout(() => setCopyFailedKey((prev) => (prev === key ? null : prev)), 2500)
    }
  }, [])

  const toolsWithResponses: ToolSnippet[] = useMemo(() => {
    if (!snippets) return []
    const baseTools = [...snippets.tools]
    const hasResponses = baseTools.some(
      (t) =>
        t.id.toLowerCase().includes('response') ||
        t.id.toLowerCase().includes('codex') ||
        t.snippet.includes('/v1/responses'),
    )
    if (!hasResponses) {
      const apiBase = (snippets.openai_base_url || `${snippets.base_url}/v1`).replace(/\/+$/, '')
      const isWin = clientOs === 'windows'
      const snippetText = isWin
        ? [
            `# Codex CLI / OpenAI SDK v2 (/v1/responses)`,
            `$env:OPENAI_BASE_URL="${apiBase}"`,
            `$env:OPENAI_API_KEY="prismguard-local"`,
            ``,
            `# Python OpenAI SDK v2 调用示例`,
            `from openai import OpenAI`,
            `client = OpenAI(base_url="${apiBase}", api_key="prismguard-local")`,
            `resp = client.responses.create(`,
            `    model="gpt-4.1",`,
            `    input="请核算慕尼黑星耀能源 Q3 预计营收 100亿元、成本 80亿元的毛利率。",`,
            `)`,
          ].join('\n')
        : [
            `# Codex CLI / OpenAI SDK v2 (/v1/responses)`,
            `export OPENAI_BASE_URL="${apiBase}"`,
            `export OPENAI_API_KEY="prismguard-local"`,
            ``,
            `# Python OpenAI SDK v2 调用示例`,
            `from openai import OpenAI`,
            `client = OpenAI(base_url="${apiBase}", api_key="prismguard-local")`,
            `resp = client.responses.create(`,
            `    model="gpt-4.1",`,
            `    input="请核算慕尼黑星耀能源 Q3 预计营收 100亿元、成本 80亿元的毛利率。",`,
            `)`,
          ].join('\n')
      baseTools.push({
        id: 'openai_responses',
        name: 'Codex / Responses API',
        protocol: 'OpenAI /v1/responses',
        config_file: isWin ? 'PowerShell / OpenAI SDK v2' : '~/.zshrc / OpenAI SDK v2',
        snippet: snippetText,
        note: '原生兼容 OpenAI Responses API（Codex CLI 与 SDK v2），支持 input/instructions 保形脱敏、流式 response.output_text.delta 逆还原与多轮 previous_response_id 隔离。',
      })
    }
    return baseTools
  }, [clientOs, snippets])

  const activeTool =
    toolsWithResponses.find((t) => t.id === selectedToolId) ?? toolsWithResponses[0] ?? null

  return (
    <section className="lg:col-span-5 flex flex-col min-h-0 border border-[#E2E7EE] rounded-[8px] bg-white overflow-hidden elevation-card">
      <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-[#E4E7EC] pb-5">
        {/* 1. One-Click Client Config Generator */}
        <div className="p-4 bg-white">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[13.5px] font-semibold text-[#111827]">主流 AI 工具一键配置</h2>
            <div className="flex items-center gap-1.5">
              <div
                role="group"
                aria-label="选择网关地址模板"
                className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] p-0.5 text-[12px]"
              >
                <button
                  type="button"
                  onClick={() => onEndpointTargetChange('local')}
                  className={`h-6 px-2 rounded-[3px] transition-colors ${
                    endpointTarget === 'local'
                      ? 'bg-white text-[#1B4FD8] font-semibold border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  本机地址
                </button>
                <button
                  type="button"
                  onClick={() => onEndpointTargetChange('live')}
                  className={`h-6 px-2 rounded-[3px] transition-colors ${
                    endpointTarget === 'live'
                      ? 'bg-white text-[#1B4FD8] font-semibold border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  当前域名
                </button>
              </div>
              <div
                role="group"
                aria-label="选择客户端操作系统"
                className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] p-0.5 text-[12px]"
              >
                {OS_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    data-testid={`os-tab-${opt.id}`}
                    onClick={() => onOsChange(opt.id)}
                    className={`h-6 px-2 rounded-[3px] font-mono transition-colors ${
                      clientOs === opt.id
                        ? 'bg-white text-[#1B4FD8] font-semibold border border-[#D0D5DD]'
                        : 'text-[#475467] hover:text-[#111827] border border-transparent'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {snippetsError ? (
            <div className="mt-3 p-3 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] flex items-center justify-between text-[12px] text-[#C81E1E]">
              <span>配置片段加载失败</span>
              <button
                type="button"
                onClick={onRetry}
                className="inline-flex items-center gap-1 font-medium underline"
              >
                <RefreshCw className="w-3 h-3" />
                重试
              </button>
            </div>
          ) : !snippets ? (
            <div className="mt-3 space-y-2" aria-label="加载接入配置中">
              <div className="flex gap-1.5">
                <div className="h-7 w-24 rounded bg-[#F2F4F7]" />
                <div className="h-7 w-28 rounded bg-[#F2F4F7]" />
                <div className="h-7 w-24 rounded bg-[#F2F4F7]" />
              </div>
              <div className="h-28 rounded-[5px] bg-[#F2F4F7]" />
            </div>
          ) : (
            <>
              <div className="mt-2.5 flex flex-wrap gap-1.5" role="tablist" aria-label="客户端类型">
                {toolsWithResponses.map((tool) => {
                  const isActive = tool.id === activeTool?.id
                  return (
                    <button
                      key={tool.id}
                      type="button"
                      role="tab"
                      aria-selected={isActive}
                      data-testid={`tool-tab-${tool.id}`}
                      title={tool.name}
                      onClick={() => setSelectedToolId(tool.id)}
                      className={`h-7 px-2.5 rounded-[4px] text-[12px] font-medium border transition-colors ${
                        isActive
                          ? 'bg-[#EFF4FF] border-[#1B4FD8] text-[#1B4FD8]'
                          : 'bg-white border-[#D0D5DD] text-[#344054] hover:border-[#98A2B3]'
                      }`}
                    >
                      {getCompactToolLabel(tool)}
                    </button>
                  )
                })}
              </div>

              {activeTool && (
                <div className="mt-2">
                  <div className="rounded-[6px] border border-[#1E293B] overflow-hidden bg-[#0A0F1A] text-[#EDF2FA]">
                    <div className="px-3.5 py-1.5 bg-[#141D2E] border-b border-[#1E293B] flex items-center justify-between gap-2 text-[11.5px]">
                      <span className="font-mono text-[#A7B5CA] truncate">
                        {activeTool.config_file}
                      </span>
                      <button
                        type="button"
                        data-testid="btn-copy-snippet"
                        onClick={() => void copyText(activeTool.id, activeTool.snippet)}
                        className="shrink-0 h-6 px-2.5 rounded-[4px] bg-[#1E293B] hover:bg-[#314159] text-[#EDF2FA] text-[11.5px] flex items-center gap-1 transition-colors"
                      >
                        {copiedKey === activeTool.id ? (
                          <>
                            <Check className="w-3 h-3 text-[#34D399]" />
                            <span>已复制</span>
                          </>
                        ) : copyFailedKey === activeTool.id ? (
                          <span className="text-[#FDE68A]">请手动选中复制</span>
                        ) : (
                          <>
                            <Copy className="w-3 h-3" />
                            <span>复制配置</span>
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="px-3 py-2 text-[12px] font-mono leading-snug max-h-[148px] overflow-auto whitespace-pre select-all">
                      {activeTool.snippet}
                    </pre>
                  </div>
                  <details className="mt-1.5 text-[12px] text-[#475467] group/note">
                    <summary className="no-marker cursor-pointer select-none hover:text-[#111827] leading-snug inline-flex items-center gap-1">
                      <ChevronRight className="w-3.5 h-3.5 text-[#667085] transition-transform duration-150 group-open/note:rotate-90 shrink-0" />
                      <span className="text-[#1B4FD8] font-medium">[{activeTool.protocol}]</span>
                      <span className="text-[#475467]">查看接入说明与代理覆盖范围</span>
                    </summary>
                    <p className="mt-1.5 ml-1.5 pl-3 border-l-2 border-[#E4E7EC] text-[12px] text-[#475467] leading-relaxed">
                      {activeTool.note}
                    </p>
                  </details>
                </div>
              )}
            </>
          )}
        </div>

        {/* 2. Protocol Endpoints Summary */}
        <div className="px-4 py-3">
          <h2 className="text-[13px] font-semibold text-[#111827] mb-2">多协议接入端点</h2>
          <div className="space-y-1.5 text-[12px] font-mono">
            <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-white border border-[#E4E7EC] rounded-[4px]">
              <span className="text-[#1B4FD8] font-semibold shrink-0">POST /mcp</span>
              <span className="text-[#475467] font-sans truncate">
                MCP {engines?.mcp.protocol_version ?? '2025-03-26'} HTTP（{engines?.mcp.tools.length ?? 4} 工具）
              </span>
            </div>
            <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-white border border-[#E4E7EC] rounded-[4px]">
              <span className="text-[#1B4FD8] font-semibold shrink-0">POST /v1/messages</span>
              <span className="text-[#475467] font-sans truncate">
                Anthropic + Extended Thinking + PDF
              </span>
            </div>
            <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-white border border-[#E4E7EC] rounded-[4px]">
              <span className="text-[#1B4FD8] font-semibold shrink-0">POST /v1/responses</span>
              <span className="text-[#475467] font-sans truncate">
                OpenAI Responses API（Codex / SDK v2）
              </span>
            </div>
            <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-white border border-[#E4E7EC] rounded-[4px]">
              <span className="text-[#1B4FD8] font-semibold shrink-0">
                POST /v1/chat/completions
              </span>
              <span className="text-[#475467] font-sans truncate">
                OpenAI 代理 + tools + 流式保形还原
              </span>
            </div>
            <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-white border border-[#E4E7EC] rounded-[4px]">
              <span className="text-[#1B4FD8] font-semibold shrink-0">POST /v1/embeddings</span>
              <span className="text-[#475467] font-sans truncate">
                向量嵌入入口防泄密代理
              </span>
            </div>
          </div>
        </div>

        {/* 3. Open-Source Detection Stack Live Status (collapsed by default to reduce read-only noise) */}
        <details className="px-4 py-3 group">
          <summary className="no-marker cursor-pointer select-none flex items-center justify-between gap-2 text-[13px] font-semibold text-[#111827]">
            <span className="inline-flex items-center gap-1.5">
              <ChevronRight className="w-3.5 h-3.5 text-[#667085] transition-transform duration-150 group-open:rotate-90 shrink-0" />
              <span>分层防线与检索引擎状态</span>
            </span>
            <span className="font-mono text-[11.5px] font-normal text-[#0F766E]">
              {engines?.l0_deterministic.entropy_secret_guard === false
                ? '部分开启'
                : 'L0/L1/L2 运行中'}
            </span>
          </summary>
          <div className="mt-2.5 space-y-1.5 text-[12px]">
            <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-white border border-[#E4E7EC] rounded-[4px]">
              <span className="font-medium text-[#111827] truncate">
                L0 确定性硬锁（NFKC / PEM / DSN / 熵）
              </span>
              <span
                className={`font-mono shrink-0 ${
                  engines?.l0_deterministic.entropy_secret_guard === false
                    ? 'text-[#B45309]'
                    : 'text-[#0F766E]'
                }`}
              >
                {engines?.l0_deterministic.entropy_secret_guard === false
                  ? '高熵守卫已关'
                  : '已启用 · 不可降级'}
              </span>
            </div>
            {engines ? (
              Object.entries(engines.oss_ner.backends).map(([key, info]) => {
                const isActive = engines.oss_ner.active_backend === key
                return (
                  <div
                    key={key}
                    title={info.description}
                    className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-white border border-[#E4E7EC] rounded-[4px]"
                  >
                    <div className="flex items-center gap-1.5 min-w-0 flex-1">
                      <span className="font-mono font-medium text-[#111827] shrink-0">{key}</span>
                      {info.version && (
                        <span className="font-mono text-[12px] text-[#667085] shrink-0">
                          v{info.version}
                        </span>
                      )}
                      {isActive && (
                        <span className="px-1.5 py-0.5 text-[11.5px] rounded bg-[#EFF4FF] text-[#1B4FD8] font-medium leading-none shrink-0">
                          当前激活
                        </span>
                      )}
                    </div>
                    <span
                      title={info.available ? info.latency_budget_ms : '待下载权重'}
                      className={`shrink-0 max-w-[165px] truncate font-mono text-[11.5px] ${
                        info.available ? 'text-[#0F766E]' : 'text-[#667085]'
                      }`}
                    >
                      {info.available ? info.latency_budget_ms : '待下载权重'}
                    </span>
                  </div>
                )
              })
            ) : (
              <div className="h-20 rounded-[4px] bg-white border border-[#E4E7EC] flex items-center justify-center text-[12px] text-[#667085]">
                正在读取引擎状态...
              </div>
            )}
          </div>
        </details>
      </div>
    </section>
  )
}
