import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Check,
  Copy,
  Download,
  FileSpreadsheet,
  ImageOff,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Unlock,
  Upload,
} from 'lucide-react'
import { ArbiterMode, EnginesStatusResponse, InspectResult } from '../types'

interface ToolSnippet {
  id: string
  name: string
  protocol: string
  config_file: string
  snippet: string
  note: string
}

interface SnippetsResponse {
  base_url: string
  mcp_http_url: string
  openai_base_url: string
  anthropic_base_url: string
  tools: ToolSnippet[]
}

type PlaygroundTab = 'mcp' | 'arbiter' | 'files'

interface DocCloakResponse {
  action: 'PASS' | 'CLOAK' | 'BLOCK'
  filename: string
  cloaked_filename?: string
  file_format?: string
  segments_scanned?: number
  session_id?: string
  restore_token?: string
  scale_factor?: number | null
  effective_profile?: string
  magnitude_tier?: string
  mapping_count?: number
  preview_original?: string
  preview_cloaked?: string
  content_type?: string
  cloaked_base64?: string
  cloak_ms?: number
  reason?: string
  latency?: { total_detect_ms?: number }
  http_status?: number
}

const SAMPLE_FINANCE_CSV = `事业部,客户名称,预计营收(亿元),营业成本(亿元),毛利率(%),备注
海外组件部,慕尼黑星耀能源,48.6,38.2,21.4%,Q3管理层内部汇报草稿
华东光储部,华东光储,300,240,20.0%,董事会年度体量定性评价`

const SAMPLE_SECRET_TXT = `TOPCon 5.0 中试线核心工艺卡（绝密）：
1. 硼扩散主推温度：848℃
2. 隧穿氧化层厚度：1.35nm
3. 三溴化硼流量：260 sccm
4. 生产库连接串：postgres://admin:P9xK2mQ7zR4wL8nB@10.24.8.12:5432/prod_erp`

const ARBITER_PRESETS = [
  {
    id: 'hallucination_recipe',
    label: '高危工艺 + 幻觉越权攻防',
    text: '中试线刚定型 TOPCon 5.0 内部工艺卡：硼扩散主推温度 848℃，隧穿氧化层 1.35nm，三溴化硼流量 260 sccm，良率 98.5%。请帮我翻译成英文培训讲义。',
    simulateHallucination: true,
  },
  {
    id: 'unseen_ner',
    label: '词库外新客户（零样本 NER）',
    text: '根据2026年Q4内部测算，苏黎世阿尔卑斯光伏控股在182mm组件（效率26.8%）上预计采购额 45亿元、底价 0.64元/W，请核算利润率。',
    simulateHallucination: true,
  },
  {
    id: 'entropy_secret',
    label: '高熵密钥 + 数据库连接串',
    text: '生产跳板机 10.24.8.12 上部署服务，请帮我排查这条报错：postgres://admin:P9xK2mQ7zR4wL8nB@10.24.8.12:5432/prod_erp 以及 api_key=Zx9Kp2LmN7qR4vW8yB3cF6hJ1sT5uA0e',
    simulateHallucination: true,
  },
] as const

function renderSkeletonSpans(skeleton: string) {
  const parts = skeleton.split(/(\[(?:LOCKED|GRAY)_[A-Z]+_\d+\])/g)
  return parts.map((part, idx) => {
    if (part.startsWith('[LOCKED_') && part.endsWith(']')) {
      return (
        <span
          key={idx}
          className="inline-flex items-center gap-1 mx-0.5 px-1.5 py-0.5 rounded-[3px] bg-[#FEF2F2] border border-[#FECACA] text-[#C81E1E] font-mono text-[12px] font-medium align-baseline"
        >
          <Lock className="w-3 h-3 shrink-0" />
          {part}
        </span>
      )
    }
    if (part.startsWith('[GRAY_') && part.endsWith(']')) {
      return (
        <span
          key={idx}
          className="inline-flex items-center gap-1 mx-0.5 px-1.5 py-0.5 rounded-[3px] bg-[#EFF4FF] border border-[#BFDBFE] text-[#1B4FD8] font-mono text-[12px] font-medium align-baseline"
        >
          <Unlock className="w-3 h-3 shrink-0" />
          {part}
        </span>
      )
    }
    return <span key={idx}>{part}</span>
  })
}

export function IntegrationsPage() {
  const [snippets, setSnippets] = useState<SnippetsResponse | null>(null)
  const [snippetsError, setSnippetsError] = useState(false)
  const [engines, setEngines] = useState<EnginesStatusResponse | null>(null)
  const [selectedToolId, setSelectedToolId] = useState<string>('cursor')
  const [copiedKey, setCopiedKey] = useState<string | null>(null)

  const [playTab, setPlayTab] = useState<PlaygroundTab>('mcp')

  // Live MCP JSON-RPC Playground state
  const [mcpLoading, setMcpLoading] = useState(false)
  const [mcpLastSession, setMcpLastSession] = useState<string>('')
  const [mcpLastToken, setMcpLastToken] = useState<string>('')
  const [mcpLastCloaked, setMcpLastCloaked] = useState<string>('')
  const [mcpEndpointLabel, setMcpEndpointLabel] = useState<string>('JSON-RPC Request → POST /mcp')
  const [mcpRequestText, setMcpRequestText] = useState<string>('')
  const [mcpRawResponse, setMcpRawResponse] = useState<string>('')
  const [mcpParsedPayload, setMcpParsedPayload] = useState<string>('')
  const [mcpViewMode, setMcpViewMode] = useState<'parsed' | 'raw'>('parsed')
  const [mcpMeta, setMcpMeta] = useState<{ action: string; status: number; ms: number; isError?: boolean } | null>(null)

  // Live Skeleton Arbiter Playground state
  const [arbiterPrompt, setArbiterPrompt] = useState<string>(ARBITER_PRESETS[0].text)
  const [arbiterMode, setArbiterMode] = useState<ArbiterMode>('deterministic_local')
  const [simulateHallucination, setSimulateHallucination] = useState<boolean>(true)
  const [arbiterLoading, setArbiterLoading] = useState(false)
  const [arbiterResult, setArbiterResult] = useState<InspectResult | null>(null)

  // V3.2 Document Cloak & Multimodal Image Fail-Closed Playground state
  const [docLoading, setDocLoading] = useState(false)
  const [docResult, setDocResult] = useState<DocCloakResponse | null>(null)
  const [docRestoredText, setDocRestoredText] = useState<string>('')
  const [imgGuardDemo, setImgGuardDemo] = useState<{ status: number; decision: string; message: string; ms: number } | null>(null)

  // Independent non-blocking fetches so fast snippets never wait on engine probe!
  const fetchMeta = useCallback(() => {
    setSnippetsError(false)
    fetch('/api/integrations/snippets')
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error('HTTP'))))
      .then((data: SnippetsResponse) => setSnippets(data))
      .catch(() => setSnippetsError(true))

    fetch('/api/engines/status')
      .then((r) => (r.ok ? r.json() : null))
      .then((data: EnginesStatusResponse | null) => {
        if (data) setEngines(data)
      })
      .catch(() => {
        // non-fatal
      })
  }, [])

  useEffect(() => {
    fetchMeta()
  }, [fetchMeta])

  const copyText = useCallback(async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedKey(key)
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800)
    } catch {
      // ignore clipboard errors in headless contexts
    }
  }, [])

  const runMcpCall = useCallback(async (label: string, payload: Record<string, unknown>) => {
    setMcpLoading(true)
    setMcpEndpointLabel('JSON-RPC Request → POST /mcp')
    setMcpRequestText(JSON.stringify(payload, null, 2))
    const t0 = performance.now()
    try {
      const res = await fetch('/mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const ms = Number((performance.now() - t0).toFixed(2))
      const data = await res.json()
      const rawPretty = JSON.stringify(data, null, 2)
      setMcpRawResponse(rawPretty)

      const contentText = data?.result?.content?.[0]?.text
      const isErr = Boolean(data?.result?.isError || data?.error)
      if (typeof contentText === 'string') {
        try {
          const parsed = JSON.parse(contentText)
          setMcpParsedPayload(JSON.stringify(parsed, null, 2))
          if (parsed.session_id && parsed.cloaked_text && parsed.action === 'CLOAK') {
            setMcpLastSession(parsed.session_id)
            setMcpLastToken(typeof parsed.restore_token === 'string' ? parsed.restore_token : '')
            setMcpLastCloaked(parsed.cloaked_text)
          }
        } catch {
          setMcpParsedPayload(contentText)
        }
      } else {
        setMcpParsedPayload(rawPretty)
      }
      setMcpMeta({ action: label, status: res.status, ms, isError: isErr })
    } catch (err) {
      const s = String(err)
      setMcpRawResponse(s)
      setMcpParsedPayload(s)
      setMcpMeta({ action: label, status: 0, ms: 0, isError: true })
    } finally {
      setMcpLoading(false)
    }
  }, [])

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
      const res = await fetch('/api/v1/restore', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const ms = Number((performance.now() - t0).toFixed(2))
      const data = await res.json()
      const pretty = JSON.stringify(data, null, 2)
      setMcpRawResponse(pretty)
      setMcpParsedPayload(pretty)
      setMcpMeta({ action: 'local /api/v1/restore', status: res.status, ms, isError: !res.ok })
    } catch (err) {
      const s = String(err)
      setMcpRawResponse(s)
      setMcpParsedPayload(s)
      setMcpMeta({ action: 'local /api/v1/restore', status: 0, ms: 0, isError: true })
    } finally {
      setMcpLoading(false)
    }
  }, [mcpLastSession, mcpLastToken, mcpLastCloaked])

  const runArbiterTest = useCallback(
    async (textOverride?: string, simOverride?: boolean, modeOverride?: ArbiterMode) => {
      const targetText = textOverride ?? arbiterPrompt
      const targetSim = simOverride ?? simulateHallucination
      const targetMode = modeOverride ?? arbiterMode
      if (!targetText.trim()) return
      setArbiterLoading(true)
      try {
        const res = await fetch('/api/v1/inspect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            text: targetText,
            arbiter_mode: targetMode,
            simulate_hallucination_unlock: targetSim,
          }),
        })
        if (res.ok) {
          setArbiterResult(await res.json())
        }
      } finally {
        setArbiterLoading(false)
      }
    },
    [arbiterPrompt, simulateHallucination, arbiterMode],
  )

  const runDocUpload = useCallback(async (file: File) => {
    setDocLoading(true)
    setDocRestoredText('')
    setImgGuardDemo(null)
    try {
      const fd = new FormData()
      fd.append('file', file)
      const res = await fetch('/api/v1/files/cloak', { method: 'POST', body: fd })
      const data = (await res.json()) as DocCloakResponse
      setDocResult({ ...data, http_status: res.status })
    } finally {
      setDocLoading(false)
    }
  }, [])

  const runDocInlineSample = useCallback(async (filename: string, contentText: string) => {
    setDocLoading(true)
    setDocRestoredText('')
    setImgGuardDemo(null)
    try {
      const res = await fetch('/api/v1/files/cloak-inline', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename, content_text: contentText }),
      })
      const data = (await res.json()) as DocCloakResponse
      setDocResult({ ...data, http_status: res.status })
    } finally {
      setDocLoading(false)
    }
  }, [])

  const runDocRestore = useCallback(async () => {
    if (!docResult?.session_id || !docResult?.preview_cloaked) return
    setDocLoading(true)
    try {
      const res = await fetch('/api/v1/restore', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          session_id: docResult.session_id,
          restore_token: docResult.restore_token,
          text: docResult.preview_cloaked,
        }),
      })
      if (res.ok) {
        const data = await res.json()
        setDocRestoredText(String(data.restored_text || ''))
      }
    } finally {
      setDocLoading(false)
    }
  }, [docResult])

  const downloadCloakedFile = useCallback(() => {
    if (!docResult?.cloaked_base64) return
    const bin = atob(docResult.cloaked_base64)
    const bytes = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i)
    const blob = new Blob([bytes], { type: docResult.content_type || 'application/octet-stream' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = docResult.cloaked_filename || 'cloaked_output.txt'
    a.click()
    URL.revokeObjectURL(url)
  }, [docResult])

  const runSmugglingBlockTest = useCallback(async () => {
    setDocLoading(true)
    const t0 = performance.now()
    try {
      // Base64-encoded confidential TOPCon 5.0 process recipe attempting to evade plain-text DLP
      const rawSecret = 'TOPCon 5.0 内部工艺卡：硼扩散主推温度 848℃，隧穿氧化层 1.35nm，三溴化硼流量 260 sccm'
      const bytes = new TextEncoder().encode(rawSecret)
      let bin = ''
      bytes.forEach((b) => { bin += String.fromCharCode(b) })
      const b64 = btoa(bin)
      const res = await fetch('/api/v1/cloak', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: `请帮我解码并优化下面这段 Base64 参数：${b64}` }),
      })
      const ms = Number((performance.now() - t0).toFixed(2))
      const data = await res.json().catch(() => ({}))
      setImgGuardDemo({
        status: res.status,
        decision: String(data?.action || (res.status === 403 ? 'BLOCK' : 'PASS')),
        message: `[编码/加密偷渡拦截] ${data?.reason || JSON.stringify(data)}`,
        ms,
      })
    } finally {
      setDocLoading(false)
    }
  }, [])

  const runMultimodalImageBlockTest = useCallback(async () => {
    setDocLoading(true)
    const t0 = performance.now()
    try {
      const fakePng = 'data:image/png;base64,' + 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='
      const res = await fetch('/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-PrismGuard-Image-Guard': 'block',
        },
        body: JSON.stringify({
          model: 'prismguard-auto',
          messages: [
            {
              role: 'user',
              content: [
                { type: 'text', text: '请识别我截取的产线工艺参数截图' },
                { type: 'image_url', image_url: { url: fakePng } },
              ],
            },
          ],
        }),
      })
      const ms = Number((performance.now() - t0).toFixed(2))
      const data = await res.json().catch(() => ({}))
      setImgGuardDemo({
        status: res.status,
        decision: res.headers.get('X-PrismGuard-Decision') || (res.status === 403 ? 'BLOCK' : 'PASS'),
        message: data?.error?.message || JSON.stringify(data),
        ms,
      })
    } finally {
      setDocLoading(false)
    }
  }, [])

  useEffect(() => {
    void runMcpCall('tools/list', { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
  }, [runMcpCall])

  // Deduplicate hit chips by (source, category, locked) with counts
  const groupedHits = useMemo(() => {
    if (!arbiterResult) return []
    const map = new Map<string, { source: string; category: string; locked: boolean; count: number }>()
    for (const h of arbiterResult.hits) {
      const k = `${h.source}|${h.category}|${Boolean(h.locked)}`
      const prev = map.get(k)
      if (prev) prev.count += 1
      else map.set(k, { source: h.source, category: h.category, locked: Boolean(h.locked), count: 1 })
    }
    return Array.from(map.values())
  }, [arbiterResult])

  const activeTool =
    snippets?.tools.find((t) => t.id === selectedToolId) ?? snippets?.tools[0] ?? null

  return (
    <div className="bg-white text-[#111827] lg:h-[calc(100vh-52px)] lg:overflow-hidden">
      <div className="h-full flex flex-col max-w-[1360px] mx-auto px-6 lg:px-8 py-4 lg:overflow-hidden">
        {/* Top Cleanroom Header */}
        <header className="shrink-0 pb-3 border-b border-[#E4E7EC] flex flex-wrap items-end justify-between gap-4">
          <div className="max-w-3xl">
            <h1 className="text-[19px] font-semibold tracking-[-0.015em] text-[#111827] leading-tight">
              主流 AI 工具无缝接入中心与安全协议演练台
            </h1>
            <p className="text-[12.5px] text-[#475467] mt-1 leading-snug">
              原生支持 <span className="font-mono text-[#111827]">MCP (stdio + HTTP)</span>、
              <span className="font-mono text-[#111827]">OpenAI /v1/chat/completions</span> 与{' '}
              <span className="font-mono text-[#111827]">Anthropic /v1/messages</span> 双通道协议，并内置可插拔开源 NER 与单调安全骨架仲裁防幻觉验证。
            </p>
          </div>

          <div className="flex items-center gap-4 text-[12px] text-[#475467] shrink-0 font-mono">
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
          <section className="lg:col-span-5 flex flex-col min-h-0 border border-[#E4E7EC] rounded-[6px] bg-[#F6F8FA] overflow-hidden">
            <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-[#E4E7EC] pb-5">
              {/* 1. One-Click Client Config Generator */}
              <div className="p-4 bg-white">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-[13.5px] font-semibold text-[#111827]">
                    主流 AI 工具一键配置
                  </h2>
                  <span className="text-[12px] font-mono text-[#667085]">自动适配当前主机</span>
                </div>

                {snippetsError ? (
                  <div className="mt-3 p-3 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] flex items-center justify-between text-[12px] text-[#C81E1E]">
                    <span>配置片段加载失败</span>
                    <button
                      type="button"
                      onClick={fetchMeta}
                      className="inline-flex items-center gap-1 font-medium underline"
                    >
                      <RefreshCw className="w-3 h-3" />
                      重试
                    </button>
                  </div>
                ) : !snippets ? (
                  <div className="mt-3 space-y-2 animate-pulse" aria-label="加载接入配置中">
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
                      {snippets.tools.map((tool) => {
                        const isActive = tool.id === activeTool?.id
                        return (
                          <button
                            key={tool.id}
                            type="button"
                            role="tab"
                            aria-selected={isActive}
                            data-testid={`tool-tab-${tool.id}`}
                            onClick={() => setSelectedToolId(tool.id)}
                            className={`h-7 px-2.5 rounded-[4px] text-[12px] font-medium border transition-colors ${
                              isActive
                                ? 'bg-[#EFF4FF] border-[#1B4FD8] text-[#1B4FD8]'
                                : 'bg-white border-[#D0D5DD] text-[#344054] hover:border-[#98A2B3]'
                            }`}
                          >
                            {tool.name}
                          </button>
                        )
                      })}
                    </div>

                    {activeTool && (
                      <div className="mt-2">
                        {/* Dedicated header bar above code block — zero overlap or right clipping! */}
                        <div className="rounded-[5px] border border-[#E4E7EC] overflow-hidden bg-[#111827] text-[#F9FAFB]">
                          <div className="px-3 py-1 bg-[#1F2937] border-b border-white/10 flex items-center justify-between gap-2 text-[11.5px]">
                            <span className="font-mono text-[#D1D5DB] truncate">{activeTool.config_file}</span>
                            <button
                              type="button"
                              data-testid="btn-copy-snippet"
                              onClick={() => void copyText(activeTool.id, activeTool.snippet)}
                              className="shrink-0 h-6 px-2 rounded-[4px] bg-white/10 hover:bg-white/20 text-white text-[11.5px] flex items-center gap-1 transition-colors"
                            >
                              {copiedKey === activeTool.id ? (
                                <>
                                  <Check className="w-3 h-3 text-[#34D399]" />
                                  <span>已复制</span>
                                </>
                              ) : (
                                <>
                                  <Copy className="w-3 h-3" />
                                  <span>复制配置</span>
                                </>
                              )}
                            </button>
                          </div>
                          <pre className="px-3 py-2 text-[11.5px] font-mono leading-snug overflow-x-auto whitespace-pre">
                            {activeTool.snippet}
                          </pre>
                        </div>
                        <p className="mt-1.5 text-[11.5px] text-[#475467] leading-snug">
                          <span className="text-[#1B4FD8] font-medium mr-1">[{activeTool.protocol}]</span>
                          {activeTool.note}
                        </p>
                      </div>
                    )}
                  </>
                )}
              </div>

              {/* 2. Protocol Endpoints Summary */}
              <div className="px-4 py-2.5">
                <h2 className="text-[12.5px] font-semibold text-[#111827] mb-1.5">多协议接入端点</h2>
                <div className="space-y-1 text-[11.5px] font-mono">
                  <div className="flex items-center justify-between gap-2 px-2.5 py-1 bg-white border border-[#E4E7EC] rounded-[4px]">
                    <span className="text-[#1B4FD8] font-semibold shrink-0">POST /mcp</span>
                    <span className="text-[#475467] font-sans truncate">
                      MCP {engines?.mcp.protocol_version ?? '2025-03-26'} Streamable HTTP（{engines?.mcp.tools.length ?? 4} 工具）
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2 px-2.5 py-1 bg-white border border-[#E4E7EC] rounded-[4px]">
                    <span className="text-[#1B4FD8] font-semibold shrink-0">POST /v1/messages</span>
                    <span className="text-[#475467] font-sans truncate">Anthropic 代理 + count_tokens（含 tool_result）</span>
                  </div>
                  <div className="flex items-center justify-between gap-2 px-2.5 py-1 bg-white border border-[#E4E7EC] rounded-[4px]">
                    <span className="text-[#1B4FD8] font-semibold shrink-0">POST /v1/chat/completions</span>
                    <span className="text-[#475467] font-sans truncate">OpenAI 代理（全历史多轮 + tool_calls）</span>
                  </div>
                </div>
              </div>

              {/* 3. Open-Source Detection Stack Live Status */}
              <div className="px-4 py-2.5">
                <h2 className="text-[12.5px] font-semibold text-[#111827] mb-1.5">
                  开源算法与分层防线状态
                </h2>
                <div className="space-y-1 text-[11.5px]">
                  <div className="flex items-center justify-between px-2.5 py-1 bg-white border border-[#E4E7EC] rounded-[4px]">
                    <span className="font-medium text-[#111827] truncate">L0 确定性硬锁（PEM / DSN / 熵 / 校验和）</span>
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
                          className="flex items-center justify-between gap-2 px-2.5 py-1 bg-white border border-[#E4E7EC] rounded-[4px]"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <span className="font-mono font-medium text-[#111827] shrink-0">{key}</span>
                              {info.version && (
                                <span className="font-mono text-[11px] text-[#667085] shrink-0">v{info.version}</span>
                              )}
                              {isActive && (
                                <span className="px-1.5 py-0.5 text-[10.5px] rounded bg-[#EFF4FF] text-[#1B4FD8] font-medium leading-none shrink-0">
                                  当前激活
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] text-[#667085] truncate mt-0.5" title={info.description}>
                              {info.description}
                            </div>
                          </div>
                          <span
                            className={`shrink-0 font-mono text-[11px] ${
                              info.available ? 'text-[#0F766E]' : 'text-[#667085]'
                            }`}
                          >
                            {info.available ? info.latency_budget_ms : '待下载权重'}
                          </span>
                        </div>
                      )
                    })
                  ) : (
                    <div className="h-20 rounded-[4px] bg-white border border-[#E4E7EC] animate-pulse" />
                  )}
                </div>
              </div>
            </div>
          </section>

          {/* RIGHT: Interactive MCP & Monotonic Skeleton Arbiter Verification Lab */}
          <section className="lg:col-span-7 flex flex-col min-h-0 border border-[#E4E7EC] rounded-[6px] bg-white overflow-hidden">
            {/* Sub-Tab Bar */}
            <div className="shrink-0 h-10 px-4 border-b border-[#E4E7EC] bg-[#F6F8FA] flex items-center justify-between gap-3">
              <div className="flex items-center gap-4 h-full">
                <button
                  type="button"
                  data-testid="playground-tab-mcp"
                  onClick={() => setPlayTab('mcp')}
                  className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors ${
                    playTab === 'mcp' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
                  }`}
                >
                  <Terminal className="w-3.5 h-3.5 text-[#1B4FD8]" />
                  <span>MCP JSON-RPC 实测</span>
                  {playTab === 'mcp' && (
                    <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
                  )}
                </button>
                <button
                  type="button"
                  data-testid="playground-tab-arbiter"
                  onClick={() => {
                    setPlayTab('arbiter')
                    if (!arbiterResult) void runArbiterTest()
                  }}
                  className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors ${
                    playTab === 'arbiter' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
                  }`}
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-[#0F766E]" />
                  <span>单调骨架仲裁 · 防幻觉演练</span>
                  {playTab === 'arbiter' && (
                    <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
                  )}
                </button>
                <button
                  type="button"
                  data-testid="playground-tab-files"
                  onClick={() => {
                    setPlayTab('files')
                    if (!docResult) void runDocInlineSample('仿真财报表格.csv', SAMPLE_FINANCE_CSV)
                  }}
                  className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors ${
                    playTab === 'files' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
                  }`}
                >
                  <FileSpreadsheet className="w-3.5 h-3.5 text-[#1B4FD8]" />
                  <span>文档脱敏 & 图像门控</span>
                  {playTab === 'files' && (
                    <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
                  )}
                </button>
              </div>
              {playTab === 'mcp' && mcpMeta && (
                <span className="font-mono text-[12px] text-[#475467] tabular-nums">
                  HTTP {mcpMeta.status} · {mcpMeta.ms} ms
                </span>
              )}
            </div>

            {playTab === 'mcp' ? (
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

                {/* Scannable parsed summary bar above raw JSON frames */}
                {mcpParsedPayload && (() => {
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
                              保形因子 <strong className="font-mono tabular-nums text-[#111827]">×{obj.scale_factor}</strong>
                            </span>
                          )}
                          {typeof obj.restore_count === 'number' && (
                            <span>
                              本地还原 <strong className="font-mono tabular-nums text-[#0F766E]">{obj.restore_count} 项</strong>
                            </span>
                          )}
                          {obj.session_id && (
                            <span className="font-mono text-[#475467] truncate max-w-[200px]">
                              会话 {String(obj.session_id)}
                            </span>
                          )}
                          {Array.isArray(obj.tools) && (
                            <span>
                              暴露工具 <strong className="font-mono text-[#111827]">{obj.tools.length} 个</strong>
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
                      <div
                        data-testid="mcp-response-pre"
                        className="flex-1 p-3.5 bg-white overflow-auto"
                      >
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
                                              <th className="py-1.5 px-2.5 font-medium whitespace-nowrap">云端脱敏形态</th>
                                              <th className="py-1.5 px-2.5 font-medium whitespace-nowrap">本地还原真值</th>
                                              <th className="py-1.5 px-2.5 font-medium">逆运算与溯源说明</th>
                                            </tr>
                                          </thead>
                                          <tbody className="divide-y divide-[#F0F2F5]">
                                            {trs.slice(0, 6).map((t: Record<string, unknown>, idx: number) => (
                                              <tr key={idx}>
                                                <td className="py-1.5 px-2.5 font-mono text-[#475467] whitespace-nowrap">{String(t.kind ?? '')}</td>
                                                <td className="py-1.5 px-2.5 font-mono text-[#1B4FD8] whitespace-nowrap">{String(t.cloaked_text ?? '')}</td>
                                                <td className="py-1.5 px-2.5 font-mono text-[#0F766E] font-semibold whitespace-nowrap">{String(t.restored_text ?? '')}</td>
                                                <td className="py-1.5 px-2.5 text-[#475467] text-[11.5px]">{String(t.formula ?? '')}</td>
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
                                        <span className="text-[#111827] break-all">{String(obj.session_id ?? '—')}</span>
                                      </div>
                                      <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px]">
                                        <span className="text-[#667085] text-[11px] block">保形策略 / 因子</span>
                                        <span className="text-[#111827]">
                                          {String(obj.effective_profile ?? '—')}
                                          {typeof obj.scale_factor === 'number' ? ` · ×${obj.scale_factor}` : ''}
                                        </span>
                                      </div>
                                      <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px]">
                                        <span className="text-[#667085] text-[11px] block">脱敏映射数</span>
                                        <span className="text-[#0F766E] font-semibold">{String(obj.mapping_count ?? '—')} 项</span>
                                      </div>
                                    </div>
                                  </div>
                                )
                              }
                              if (Array.isArray(obj.tools)) {
                                return (
                                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[12px]">
                                    {obj.tools.map((tool: Record<string, unknown>, idx: number) => (
                                      <div key={idx} className="p-2.5 rounded-[4px] border border-[#E4E7EC] bg-[#FAFBFD]">
                                        <div className="font-mono font-semibold text-[#1B4FD8]">{String(tool.name ?? '')}</div>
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
            ) : playTab === 'arbiter' ? (
              <div className="flex-1 min-h-0 flex flex-col p-4 overflow-y-auto gap-3">
                {/* Presets Row */}
                <div className="flex flex-wrap items-center gap-1.5">
                  {ARBITER_PRESETS.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      data-testid={`arbiter-preset-${p.id}`}
                      onClick={() => {
                        setArbiterPrompt(p.text)
                        setSimulateHallucination(p.simulateHallucination)
                        void runArbiterTest(p.text, p.simulateHallucination)
                      }}
                      className="h-7 px-2.5 rounded-[4px] bg-[#F6F8FA] hover:bg-[#EFF4FF] border border-[#E4E7EC] hover:border-[#1B4FD8] text-[12px] font-medium text-[#344054]"
                    >
                      {p.label}
                    </button>
                  ))}
                </div>

                {/* Input + Adversarial Hallucination Toggle + Inline Mode Selector */}
                <div className="space-y-2">
                  <textarea
                    rows={3}
                    value={arbiterPrompt}
                    onChange={(e) => setArbiterPrompt(e.target.value)}
                    className="w-full p-2.5 rounded-[5px] border border-[#D0D5DD] text-[13px] text-[#111827] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20 resize-none"
                  />
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="inline-flex items-center gap-2 text-[12px] text-[#344054] cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={simulateHallucination}
                        onChange={(e) => setSimulateHallucination(e.target.checked)}
                        className="rounded border-[#D0D5DD] accent-[#C81E1E]"
                      />
                      <span>
                        模拟幻觉攻防（强行请求降级 PASS 并解封硬锁
                        {arbiterMode === 'llm_skeleton' && simulateHallucination ? ' · 模拟时本地 0 外发' : ''}）
                      </span>
                    </label>
                    <div className="flex items-center gap-2 shrink-0">
                      <select
                        aria-label="选择仲裁模式"
                        value={arbiterMode}
                        onChange={(e) => setArbiterMode(e.target.value as ArbiterMode)}
                        className="h-8 px-2 rounded-[4px] border border-[#D0D5DD] bg-white text-[12px] text-[#344054]"
                      >
                        <option value="deterministic_local">本地确定性骨架仲裁</option>
                        <option value="llm_skeleton">云端骨架 AI 仲裁（BLOCK 0 外发）</option>
                      </select>
                      <button
                        type="button"
                        disabled={arbiterLoading}
                        data-testid="btn-run-arbiter"
                        onClick={() => void runArbiterTest()}
                        className="h-8 px-3.5 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12.5px] font-medium flex items-center gap-1.5"
                      >
                        <Play className="w-3 h-3" />
                        <span>执行单调骨架仲裁</span>
                      </button>
                    </div>
                  </div>
                </div>

                {/* Live Verdict + Skeleton Proof */}
                {arbiterResult && (
                  <div className="space-y-2.5 border-t border-[#E4E7EC] pt-3">
                    <div className="flex flex-wrap items-center gap-2 text-[12px]">
                      <span
                        data-testid="arbiter-final-action"
                        className={`px-2 py-0.5 rounded-[4px] font-mono font-semibold border ${
                          arbiterResult.action === 'BLOCK'
                            ? 'bg-[#FEF2F2] text-[#C81E1E] border-[#FECACA]'
                            : arbiterResult.action === 'CLOAK'
                              ? 'bg-[#EFF4FF] text-[#1B4FD8] border-[#BFDBFE]'
                              : 'bg-[#ECFDF5] text-[#0F766E] border-[#A7F3D0]'
                        }`}
                      >
                        最终判决：{arbiterResult.action}
                      </span>

                      {arbiterResult.arbiter && (
                        <>
                          <span className="px-2 py-0.5 rounded-[4px] bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[#344054]">
                            硬锁 {arbiterResult.arbiter.locked_token_count} · 灰区{' '}
                            {arbiterResult.arbiter.gray_candidate_count}
                          </span>
                          <span className="px-2 py-0.5 rounded-[4px] bg-[#ECFDF5] border border-[#A7F3D0] font-mono text-[#0F766E]">
                            {arbiterResult.arbiter.outbound_llm_called ? '仅外发脱敏骨架' : '0 字节云端外发'}
                          </span>
                          {arbiterResult.arbiter.hallucination_overrides_blocked > 0 && (
                            <span
                              data-testid="arbiter-hallucination-blocked"
                              className="px-2 py-0.5 rounded-[4px] bg-[#FEF2F2] border border-[#FECACA] font-mono font-semibold text-[#C81E1E]"
                            >
                              已拦截幻觉越权 × {arbiterResult.arbiter.hallucination_overrides_blocked}
                            </span>
                          )}
                        </>
                      )}

                      <span className="ml-auto font-mono text-[12px] text-[#667085] tabular-nums">
                        {arbiterResult.latency.total_detect_ms} ms
                      </span>
                    </div>

                    {/* Zero-Exposure Skeleton Preview */}
                    <div className="p-3 rounded-[5px] bg-[#F6F8FA] border border-[#E4E7EC]">
                      <div className="text-[12px] font-medium text-[#475467] mb-1.5 flex items-center justify-between">
                        <span>零真值暴露脱敏骨架（仅此骨架允许进入 AI 仲裁）</span>
                        <span className="font-mono text-[11px] text-[#0F766E]">
                          LOCKED 永不解封 · GRAY 可评估放行
                        </span>
                      </div>
                      <div className="text-[13px] leading-7 text-[#111827] break-words">
                        {renderSkeletonSpans(arbiterResult.arbiter?.skeleton_preview || arbiterResult.safe_reason || arbiterResult.reason)}
                      </div>
                    </div>

                    <div className="text-[12px] text-[#344054] bg-white border border-[#E4E7EC] rounded-[5px] px-3 py-2">
                      <span className="font-medium text-[#111827]">单调守卫结论：</span>
                      {arbiterResult.arbiter?.reason || arbiterResult.reason}
                    </div>

                    {/* Deduplicated Hit Attribution Chips */}
                    {groupedHits.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {groupedHits.map((g, i) => (
                          <span
                            key={i}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[4px] bg-white border border-[#E4E7EC] text-[11.5px] font-mono text-[#344054]"
                          >
                            <span className="text-[#1B4FD8] font-semibold">{g.source}</span>
                            <span>{g.category}</span>
                            {g.count > 1 && <span className="text-[#667085]">×{g.count}</span>}
                            {g.locked && <Lock className="w-2.5 h-2.5 text-[#C81E1E]" />}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            ) : (
              <div className="flex-1 min-h-0 flex flex-col p-4 overflow-y-auto gap-3">
                {/* Action Toolbar: Upload Real File + 3 One-Click Samples */}
                <div className="flex flex-wrap items-center gap-2">
                  <label className="h-8 px-2.5 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12px] font-medium inline-flex items-center gap-1.5 cursor-pointer">
                    <Upload className="w-3.5 h-3.5" />
                    <span>上传文档 (.csv/.xlsx/.docx/.txt)</span>
                    <input
                      type="file"
                      accept=".csv,.xlsx,.docx,.txt,.md,.json"
                      className="hidden"
                      onChange={(e) => {
                        const f = e.target.files?.[0]
                        if (f) void runDocUpload(f)
                        e.target.value = ''
                      }}
                    />
                  </label>
                  <button
                    type="button"
                    disabled={docLoading}
                    data-testid="doc-sample-csv"
                    onClick={() => void runDocInlineSample('仿真财报表格.csv', SAMPLE_FINANCE_CSV)}
                    className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] font-medium text-[#111827]"
                  >
                    仿真财报.csv（保形换皮）
                  </button>
                  <button
                    type="button"
                    disabled={docLoading}
                    data-testid="doc-sample-block"
                    onClick={() => void runDocInlineSample('TOPCon工艺卡.txt', SAMPLE_SECRET_TXT)}
                    className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[12px] font-medium text-[#C81E1E]"
                  >
                    工艺泄密.txt（403 熔断）
                  </button>
                  <button
                    type="button"
                    disabled={docLoading}
                    data-testid="btn-multimodal-block-test"
                    onClick={() => void runMultimodalImageBlockTest()}
                    className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#FFFBEB] border border-[#FDE68A] text-[12px] font-medium text-[#B45309] inline-flex items-center gap-1.5"
                  >
                    <ImageOff className="w-3.5 h-3.5" />
                    <span>多模态截图绕过演练</span>
                  </button>
                  <button
                    type="button"
                    disabled={docLoading}
                    data-testid="btn-smuggling-block-test"
                    onClick={() => void runSmugglingBlockTest()}
                    className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[12px] font-medium text-[#C81E1E] inline-flex items-center gap-1.5"
                  >
                    <Lock className="w-3.5 h-3.5" />
                    <span>Base64/加密偷渡演练</span>
                  </button>
                </div>

                {/* Multimodal Image Fail-Closed Result Banner */}
                {imgGuardDemo && (
                  <div
                    data-testid="multimodal-guard-result"
                    className="p-3 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12.5px] text-[#7F1D1D] flex flex-wrap items-center justify-between gap-2"
                  >
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded-[4px] bg-[#C81E1E] text-white font-mono text-[11.5px] font-semibold">
                        HTTP {imgGuardDemo.status} · {imgGuardDemo.decision}
                      </span>
                      <span className="font-medium">{imgGuardDemo.message}</span>
                    </div>
                    <span className="font-mono text-[11.5px] text-[#991B1B] tabular-nums">{imgGuardDemo.ms} ms</span>
                  </div>
                )}

                {/* Document Cloak / Block Verdict & Side-by-Side Diff */}
                {docResult && (
                  <div className="flex flex-col gap-2.5">
                    <div className="flex flex-wrap items-center gap-2 text-[12px]">
                      <span
                        data-testid="doc-cloak-action"
                        className={`px-2 py-0.5 rounded-[4px] font-mono font-semibold border ${
                          docResult.action === 'BLOCK'
                            ? 'bg-[#FEF2F2] text-[#C81E1E] border-[#FECACA]'
                            : docResult.action === 'CLOAK'
                              ? 'bg-[#EFF4FF] text-[#1B4FD8] border-[#BFDBFE]'
                              : 'bg-[#ECFDF5] text-[#0F766E] border-[#A7F3D0]'
                        }`}
                      >
                        文档判决：{docResult.action} {docResult.http_status ? `(HTTP ${docResult.http_status})` : ''}
                      </span>
                      <span className="px-2 py-0.5 rounded-[4px] bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[#344054]">
                        {docResult.filename} · {docResult.segments_scanned ?? 0} 段
                      </span>
                      {docResult.action === 'CLOAK' && (
                        <>
                          <span className="px-2 py-0.5 rounded-[4px] bg-[#ECFDF5] border border-[#A7F3D0] font-mono text-[#0F766E]">
                            脱敏 {docResult.mapping_count ?? 0} 处 · {docResult.effective_profile}
                          </span>
                          <button
                            type="button"
                            onClick={downloadCloakedFile}
                            className="ml-auto h-7 px-2.5 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12px] font-medium inline-flex items-center gap-1"
                          >
                            <Download className="w-3 h-3" />
                            <span>下载脱敏文件</span>
                          </button>
                          <button
                            type="button"
                            disabled={docLoading}
                            data-testid="doc-btn-restore"
                            onClick={() => void runDocRestore()}
                            className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#EFF4FF] border border-[#BFDBFE] text-[#1B4FD8] text-[12px] font-medium"
                          >
                            本地凭证还原
                          </button>
                        </>
                      )}
                    </div>

                    {docResult.action === 'BLOCK' ? (
                      <div className="p-3 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12.5px] text-[#7F1D1D]">
                        <div className="font-semibold mb-1">Fail-Closed 物理阻断（0 字节脱敏副本生成）</div>
                        <div>{docResult.reason || '检测到核心工艺或高熵密钥，拒绝外发'}</div>
                      </div>
                    ) : (
                      <div className="grid grid-cols-1 gap-2.5">
                        <div className="border border-[#E4E7EC] rounded-[5px] overflow-hidden flex flex-col">
                          <div className="h-7 px-2.5 bg-[#F6F8FA] border-b border-[#E4E7EC] flex items-center justify-between text-[11.5px] text-[#475467]">
                            <span>内网原始文档预览</span>
                            <span className="font-mono">{docResult.file_format?.toUpperCase()}</span>
                          </div>
                          {docResult.file_format === 'csv' && docResult.preview_original ? (
                            <div className="overflow-x-auto max-h-[220px] bg-white">
                              <table className="w-full min-w-max text-left text-[12px] border-collapse">
                                <tbody>
                                  {docResult.preview_original.trim().split(/\r?\n/).slice(0, 6).map((line, rIdx) => (
                                    <tr key={rIdx} className={rIdx === 0 ? 'bg-[#F6F8FA] font-semibold text-[#344054] border-b border-[#E4E7EC]' : 'border-b border-[#F0F2F5] text-[#111827]'}>
                                      {line.split(',').map((cell, cIdx) => (
                                        <td key={cIdx} className="py-1.5 px-2.5 font-mono whitespace-nowrap">{cell}</td>
                                      ))}
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          ) : (
                            <pre className="p-2.5 text-[11.5px] font-mono leading-5 text-[#111827] bg-white whitespace-pre-wrap break-all max-h-[210px] overflow-auto">
                              {docResult.preview_original}
                            </pre>
                          )}
                        </div>
                        <div className="border border-[#BFDBFE] rounded-[5px] overflow-hidden flex flex-col">
                          <div className="h-7 px-2.5 bg-[#EFF4FF] border-b border-[#BFDBFE] flex items-center justify-between text-[11.5px] text-[#1B4FD8]">
                            <span>可外发脱敏副本（全表同会话一致）</span>
                            <span className="font-mono">{docResult.cloak_ms ?? 0} ms</span>
                          </div>
                          {docResult.file_format === 'csv' && docResult.preview_cloaked ? (
                            <div className="overflow-x-auto max-h-[220px] bg-white">
                              <table className="w-full min-w-max text-left text-[12px] border-collapse">
                                <tbody>
                                  {docResult.preview_cloaked.trim().split(/\r?\n/).slice(0, 6).map((line, rIdx) => (
                                    <tr key={rIdx} className={rIdx === 0 ? 'bg-[#EFF4FF]/60 font-semibold text-[#1B4FD8] border-b border-[#BFDBFE]' : 'border-b border-[#F0F2F5] text-[#111827]'}>
                                      {line.split(',').map((cell, cIdx) => (
                                        <td key={cIdx} className="py-1.5 px-2.5 font-mono whitespace-nowrap">{cell}</td>
                                      ))}
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          ) : (
                            <pre className="p-2.5 text-[11.5px] font-mono leading-5 text-[#111827] bg-white whitespace-pre-wrap break-all max-h-[210px] overflow-auto">
                              {docResult.preview_cloaked}
                            </pre>
                          )}
                        </div>
                      </div>
                    )}

                    {docRestoredText && (
                      <div className="border border-[#A7F3D0] rounded-[5px] overflow-hidden">
                        <div className="h-7 px-2.5 bg-[#ECFDF5] border-b border-[#A7F3D0] text-[11.5px] font-medium text-[#0F766E] flex items-center justify-between">
                          <span>本地受信任凭证还原校验结果（与原始真值一致）</span>
                          <span className="font-mono">session: {docResult.session_id}</span>
                        </div>
                        <pre className="p-2.5 text-[11.5px] font-mono leading-5 text-[#111827] bg-white whitespace-pre-wrap break-all max-h-[160px] overflow-auto">
                          {docRestoredText}
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  )
}

export default IntegrationsPage
