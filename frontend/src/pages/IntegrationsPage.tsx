import { useCallback, useEffect, useState } from 'react'
import { FileSpreadsheet, ShieldAlert, Terminal } from 'lucide-react'
import { fetchEnginesStatus, fetchIntegrationSnippets } from '../api/client'
import { ClientOs, EnginesStatusResponse, SnippetsResponse } from '../types'
import { ArbiterPlayground } from '../components/integrations/ArbiterPlayground'
import { FileCloakPanel } from '../components/integrations/FileCloakPanel'
import { McpCallMeta, McpWorkbench } from '../components/integrations/McpWorkbench'
import { ProtocolSnippetsCard } from '../components/integrations/ProtocolSnippetsCard'
import { RedTeamLabPanel } from '../components/integrations/RedTeamLabPanel'

type PlaygroundTab = 'mcp' | 'security' | 'files'
type SecuritySubMode = 'redteam' | 'arbiter'

function detectDefaultOs(): ClientOs {
  if (typeof navigator === 'undefined') return 'macos'
  const ua = navigator.userAgent.toLowerCase()
  if (ua.includes('win')) return 'windows'
  if (ua.includes('linux') && !ua.includes('android')) return 'linux'
  return 'macos'
}

export function IntegrationsPage() {
  const [clientOs, setClientOs] = useState<ClientOs>(() => detectDefaultOs())
  const [endpointTarget, setEndpointTarget] = useState<'local' | 'live'>('local')
  const [snippets, setSnippets] = useState<SnippetsResponse | null>(null)
  const [snippetsError, setSnippetsError] = useState(false)
  const [engines, setEngines] = useState<EnginesStatusResponse | null>(null)
  const [playTab, setPlayTab] = useState<PlaygroundTab>('mcp')
  const [securitySubMode, setSecuritySubMode] = useState<SecuritySubMode>('redteam')
  const [mcpMeta, setMcpMeta] = useState<McpCallMeta | null>(null)

  const fetchSnippetsForOs = useCallback(
    (os: ClientOs, target: 'local' | 'live') => {
      setSnippetsError(false)
      const origin =
        target === 'live' && typeof window !== 'undefined' && window.location?.origin
          ? window.location.origin
          : 'http://127.0.0.1:8080'
      fetchIntegrationSnippets({ origin, os })
        .then((data) => setSnippets(data))
        .catch(() => setSnippetsError(true))
    },
    [],
  )

  const fetchMeta = useCallback(() => {
    fetchSnippetsForOs(clientOs, endpointTarget)
    fetchEnginesStatus()
      .then((data) => setEngines(data))
      .catch(() => {
        // non-fatal
      })
  }, [clientOs, endpointTarget, fetchSnippetsForOs])

  useEffect(() => {
    fetchMeta()
  }, [fetchMeta])

  const handleOsChange = useCallback((nextOs: ClientOs) => {
    setClientOs(nextOs)
  }, [])

  return (
    <div className="bg-white text-[#111827] lg:h-[calc(100vh-52px)] lg:overflow-hidden">
      <div className="h-full flex flex-col max-w-[1360px] mx-auto px-4 sm:px-6 lg:px-8 py-4 lg:overflow-hidden">
        {/* Top Cleanroom Header */}
        <header className="shrink-0 pb-3 border-b border-[#E4E7EC] flex flex-wrap items-end justify-between gap-4">
          <div className="max-w-3xl">
            <h1 className="text-[19px] font-semibold tracking-[-0.015em] text-[#111827] leading-tight">
              多协议接入中心与安全验证
            </h1>
            <p className="text-[12.5px] text-[#475467] mt-1 leading-snug">
              支持 <span className="font-mono text-[#111827]">MCP (stdio + HTTP)</span>、
              <span className="font-mono text-[#111827]">OpenAI /v1/responses &amp; /v1/chat/completions</span>、
              <span className="font-mono text-[#111827]">/v1/embeddings</span> 与{' '}
              <span className="font-mono text-[#111827]">Anthropic /v1/messages</span>{' '}
              代理接入，内置安全对抗检验与 Office/PDF 文档脱敏。
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-[12px] text-[#475467] shrink-0 font-mono">
            <span>MCP {engines?.mcp.protocol_version ?? '2025-03-26'}</span>
            <span className="h-3.5 w-px bg-[#E4E7EC]" aria-hidden="true" />
            <span>NER: {engines?.oss_ner.active_backend ?? 'builtin_zero_shot'}</span>
            <span className="h-3.5 w-px bg-[#E4E7EC]" aria-hidden="true" />
            <span
              className={
                engines?.skeleton_arbiter.mode === 'off'
                  ? 'text-[#667085] font-medium'
                  : 'text-[#0F766E] font-medium'
              }
            >
              {engines?.skeleton_arbiter.mode === 'off' ? '骨架仲裁已关闭' : 'Fail-Closed 单调锁'}
            </span>
          </div>
        </header>

        {/* Main 2-Column Workspace */}
        <div className="flex-1 min-h-0 mt-3 grid grid-cols-1 lg:grid-cols-12 gap-5 lg:overflow-hidden">
          {/* LEFT: Config Snippets + Multi-Protocol Endpoints + Open-Source Engine Status */}
          <ProtocolSnippetsCard
            snippets={snippets}
            snippetsError={snippetsError}
            engines={engines}
            clientOs={clientOs}
            endpointTarget={endpointTarget}
            onOsChange={handleOsChange}
            onEndpointTargetChange={setEndpointTarget}
            onRetry={fetchMeta}
          />

          {/* RIGHT: Interactive MCP, Arbiter & Document Cloak Verification Lab */}
          <section className="lg:col-span-7 flex flex-col min-h-0 border border-[#E4E7EC] rounded-[6px] bg-white overflow-hidden">
            {/* Sub-Tab Bar (consolidated from 4 tabs down to 3) */}
            <div className="shrink-0 h-10 px-4 border-b border-[#E4E7EC] bg-[#F6F8FA] flex items-center justify-between gap-3 overflow-x-auto">
              <div className="flex items-center gap-5 h-full shrink-0">
                <button
                  type="button"
                  data-testid="playground-tab-mcp"
                  onClick={() => setPlayTab('mcp')}
                  className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors whitespace-nowrap ${
                    playTab === 'mcp' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
                  }`}
                >
                  <Terminal className="w-3.5 h-3.5 text-[#1B4FD8]" />
                  <span>MCP 工具台</span>
                  {playTab === 'mcp' && (
                    <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
                  )}
                </button>
                <button
                  type="button"
                  data-testid="playground-tab-redteam"
                  onClick={() => setPlayTab('security')}
                  className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors whitespace-nowrap ${
                    playTab === 'security' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
                  }`}
                >
                  <ShieldAlert className="w-3.5 h-3.5 text-[#C81E1E]" />
                  <span>安全对抗</span>
                  {playTab === 'security' && (
                    <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
                  )}
                </button>
                <button
                  type="button"
                  data-testid="playground-tab-files"
                  onClick={() => setPlayTab('files')}
                  className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors whitespace-nowrap ${
                    playTab === 'files' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
                  }`}
                >
                  <FileSpreadsheet className="w-3.5 h-3.5 text-[#1B4FD8]" />
                  <span>文档脱敏</span>
                  {playTab === 'files' && (
                    <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
                  )}
                </button>
              </div>
              {playTab === 'mcp' && mcpMeta && (
                <span
                  title="浏览器至远端服务器的完整网络往返耗时（含网络 RTT，非本地网关检测耗时）"
                  className="font-mono text-[12px] text-[#475467] tabular-nums whitespace-nowrap shrink-0"
                >
                  HTTP {mcpMeta.status} · 往返 RTT {mcpMeta.ms} ms
                </span>
              )}
              {playTab === 'security' && (
                <div
                  role="group"
                  aria-label="安全对抗模式切换"
                  className="inline-flex items-center p-0.5 rounded-[4px] bg-white border border-[#E4E7EC] text-[11.5px] shrink-0"
                >
                  <button
                    type="button"
                    data-testid="security-submode-redteam"
                    onClick={() => setSecuritySubMode('redteam')}
                    className={`h-6 px-2 rounded-[3px] font-medium transition-colors whitespace-nowrap ${
                      securitySubMode === 'redteam'
                        ? 'bg-[#FEF2F2] text-[#C81E1E] border border-[#FECACA]'
                        : 'text-[#475467] hover:text-[#111827] border border-transparent'
                    }`}
                  >
                    对抗载荷 (6 向量)
                  </button>
                  <button
                    type="button"
                    data-testid="security-submode-arbiter"
                    onClick={() => setSecuritySubMode('arbiter')}
                    className={`h-6 px-2 rounded-[3px] font-medium transition-colors whitespace-nowrap ${
                      securitySubMode === 'arbiter'
                        ? 'bg-[#F0FDF4] text-[#0F766E] border border-[#BBF7D0]'
                        : 'text-[#475467] hover:text-[#111827] border border-transparent'
                    }`}
                  >
                    骨架仲裁自测
                  </button>
                </div>
              )}
            </div>

            {playTab === 'mcp' ? (
              <McpWorkbench onMetaChange={setMcpMeta} />
            ) : playTab === 'security' ? (
              securitySubMode === 'redteam' ? (
                <RedTeamLabPanel />
              ) : (
                <ArbiterPlayground />
              )
            ) : (
              <FileCloakPanel />
            )}
          </section>
        </div>
      </div>
    </div>
  )
}

export default IntegrationsPage
