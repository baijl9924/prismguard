import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { ApiError, fetchAuditLogs, openConsoleStream } from '../api/client'
import {
  AuditRecord,
  CloakedRequestPayload,
  ConsoleDonePayload,
  InspectResult,
  NumericCloakProfile,
  PolicyConfig,
  RestoreTrace,
} from '../types'
import { AuditLogsTabPanel } from '../components/console/AuditLogsTabPanel'
import { ConsoleLeftStreamPane } from '../components/console/ConsoleLeftStreamPane'
import { PrismSeamIndicator } from '../components/console/PrismSeamIndicator'
import { TelemetryTabPanel } from '../components/console/TelemetryTabPanel'
import { WiretapTabPanel } from '../components/console/WiretapTabPanel'
import { getMappingKey, InspectorTab } from '../components/console/presets'

interface Props {
  policy: PolicyConfig | null
  authEpoch?: number
}

export function ConsolePage({ policy, authEpoch = 0 }: Props) {
  const [composerText, setComposerText] = useState('')
  const [activePrompt, setActivePrompt] = useState('')
  const [activePresetId, setActivePresetId] = useState<string | null>(null)
  const [running, setRunning] = useState(false)
  const [stoppedByUser, setStoppedByUser] = useState(false)
  const [beamSeq, setBeamSeq] = useState(0)
  const [inspect, setInspect] = useState<InspectResult | null>(null)
  const [cloaked, setCloaked] = useState<CloakedRequestPayload | null>(null)
  const [blockedReason, setBlockedReason] = useState<string | null>(null)
  const [streamError, setStreamError] = useState<string | null>(null)
  const [upstreamError, setUpstreamError] = useState<{ code?: string; message: string } | null>(
    null,
  )
  const [doneInfo, setDoneInfo] = useState<ConsoleDonePayload | null>(null)
  const [upstreamReply, setUpstreamReply] = useState('')
  const [restoredReply, setRestoredReply] = useState('')
  const [traces, setTraces] = useState<RestoreTrace[]>([])
  const [logs, setLogs] = useState<AuditRecord[]>([])
  const [logsAuthRequired, setLogsAuthRequired] = useState(false)
  const [logSearchQuery, setLogSearchQuery] = useState('')
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('wiretap')
  const [selectedMappingKey, setSelectedMappingKey] = useState<string | null>(null)
  const [hoveredMappingKey, setHoveredMappingKey] = useState<string | null>(null)
  const [sessionId, setSessionId] = useState(() => `ui_${Math.random().toString(36).slice(2, 10)}`)
  const [numericProfile, setNumericProfile] = useState<NumericCloakProfile>(
    policy?.numeric_cloak_profile ?? 'auto_intent',
  )

  const abortRef = useRef<AbortController | null>(null)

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

  const loadLogs = useCallback(
    async (qOverride?: string) => {
      try {
        const items = await fetchAuditLogs({
          limit: 20,
          q: qOverride ?? logSearchQuery,
        })
        setLogs(items)
        setLogsAuthRequired(false)
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          setLogsAuthRequired(true)
        }
      }
    },
    [logSearchQuery],
  )

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadLogs()
    }, logSearchQuery ? 200 : 0)
    return () => window.clearTimeout(timer)
  }, [loadLogs, authEpoch, logSearchQuery])

  useEffect(() => {
    return () => {
      abortRef.current?.abort()
    }
  }, [])

  const handleStopStream = useCallback(() => {
    if (abortRef.current) {
      setStoppedByUser(true)
      abortRef.current.abort()
      abortRef.current = null
    }
  }, [])

  const runInspection = useCallback(
    async (overridePrompt?: string, presetId?: string | null) => {
      const fromComposer = overridePrompt === undefined
      const textToSend = (overridePrompt ?? composerText).trim()
      if (!textToSend || running) return

      let effectiveSessionId = sessionRef.current
      if (presetId) {
        effectiveSessionId = `ui_${Math.random().toString(36).slice(2, 10)}`
        sessionRef.current = effectiveSessionId
        setSessionId(effectiveSessionId)
      }

      const controller = new AbortController()
      abortRef.current = controller

      setActivePrompt(textToSend)
      setActivePresetId(presetId ?? null)
      setStoppedByUser(false)
      setStreamError(null)
      setUpstreamError(null)
      setDoneInfo(null)
      setRunning(true)
      setBeamSeq((s) => s + 1)
      setInspect(null)
      setCloaked(null)
      setBlockedReason(null)
      setUpstreamReply('')
      setRestoredReply('')
      setTraces([])
      setSelectedMappingKey(null)
      setHoveredMappingKey(null)
      setInspectorTab('wiretap')

      let receivedContentOrInspect = false

      try {
        const resp = await openConsoleStream(
          {
            prompt: textToSend,
            session_id: effectiveSessionId,
            mode: policy?.mode,
            upstream_mode: policy?.upstream_mode,
            numeric_profile: numericProfile,
          },
          controller.signal,
        )

        if (!resp.ok) {
          let detail = `HTTP ${resp.status}`
          try {
            const errJson = (await resp.json()) as {
              detail?: string
              error?: { message?: string }
              reason?: string
            }
            detail =
              errJson?.detail || errJson?.error?.message || errJson?.reason || `HTTP ${resp.status}`
          } catch {
            // keep status text
          }
          setStreamError(`HTTP ${resp.status} · ${detail}`)
          // Restore user's input so it is never lost on error
          if (fromComposer) {
            setComposerText((prev) => (prev.trim() ? prev : textToSend))
          }
          return
        }

        // Only clear composer once gateway accepts the SSE stream
        if (fromComposer) {
          setComposerText('')
        }

        if (!resp.body) {
          setStreamError('网关未返回可读事件流（Response body 为空）。')
          if (fromComposer) setComposerText((prev) => (prev.trim() ? prev : textToSend))
          return
        }

        const reader = resp.body.getReader()
        const decoder = new TextDecoder('utf-8')
        let buffer = ''

        const processEventBlock = (rawEv: string) => {
          let evName = 'message'
          let dataLine = ''
          for (const line of rawEv.split('\n')) {
            if (line.startsWith('event:')) evName = line.slice(6).trim()
            else if (line.startsWith('data:')) dataLine += line.slice(5).trim()
          }
          if (!dataLine) return
          let payload: Record<string, unknown>
          try {
            payload = JSON.parse(dataLine) as Record<string, unknown>
          } catch {
            return
          }

          if (evName === 'inspect') {
            receivedContentOrInspect = true
            setInspect(payload as unknown as InspectResult)
          } else if (evName === 'cloaked_request') {
            receivedContentOrInspect = true
            const cloakPayload = payload as unknown as CloakedRequestPayload
            setCloaked(cloakPayload)
            if (Array.isArray(cloakPayload.mappings) && cloakPayload.mappings.length > 0) {
              setSelectedMappingKey(getMappingKey(cloakPayload.mappings[0]))
            } else {
              setSelectedMappingKey(null)
            }
          } else if (evName === 'blocked') {
            receivedContentOrInspect = true
            setBlockedReason(String(payload.reason || '请求触发安全阻断策略'))
          } else if (evName === 'upstream_chunk') {
            receivedContentOrInspect = true
            setUpstreamReply((prev) => prev + String(payload.delta || ''))
          } else if (evName === 'restored_chunk') {
            receivedContentOrInspect = true
            setRestoredReply((prev) => prev + String(payload.delta || ''))
          } else if (evName === 'restore_traces') {
            const nextTraces = Array.isArray(payload.traces)
              ? (payload.traces as RestoreTrace[])
              : []
            if (nextTraces.length > 0) {
              setTraces((prev) => [...prev, ...nextTraces])
            }
          } else if (evName === 'upstream_error') {
            receivedContentOrInspect = true
            setUpstreamError({
              code: typeof payload.code === 'string' ? payload.code : undefined,
              message: String(payload.message || '上游模型调用失败'),
            })
          } else if (evName === 'done') {
            const donePayload = payload as unknown as ConsoleDonePayload
            setDoneInfo(donePayload)
            if (donePayload.upstream_status === 'error' && donePayload.upstream_error) {
              setUpstreamError((prev) => prev ?? { message: String(donePayload.upstream_error) })
            }
          }
        }

        while (true) {
          const { value, done } = await reader.read()
          if (done) break
          buffer += decoder.decode(value, { stream: true })
          const events = buffer.split('\n\n')
          buffer = events.pop() || ''
          for (const rawEv of events) {
            processEventBlock(rawEv)
          }
        }
        if (buffer.trim()) {
          processEventBlock(buffer)
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          setStoppedByUser(true)
        } else {
          setStreamError(
            err instanceof Error ? err.message : '与网关流式连接中断，请检查后端服务状态。',
          )
          if (fromComposer && !receivedContentOrInspect) {
            setComposerText((prev) => (prev.trim() ? prev : textToSend))
          }
        }
      } finally {
        if (abortRef.current === controller) {
          abortRef.current = null
        }
        setRunning(false)
        void loadLogs()
      }
    },
    [composerText, loadLogs, numericProfile, policy?.mode, policy?.upstream_mode, running],
  )

  const handleResetSession = useCallback(() => {
    if (running) return
    setSessionId(`ui_${Math.random().toString(36).slice(2, 10)}`)
    setActivePrompt('')
    setActivePresetId(null)
    setComposerText('')
    setStoppedByUser(false)
    setStreamError(null)
    setUpstreamError(null)
    setDoneInfo(null)
    setInspect(null)
    setCloaked(null)
    setBlockedReason(null)
    setUpstreamReply('')
    setRestoredReply('')
    setTraces([])
    setSelectedMappingKey(null)
    setHoveredMappingKey(null)
  }, [running])

  const handleNumericProfileChange = useCallback((next: NumericCloakProfile) => {
    setNumericProfile(next)
    setSessionId(`ui_${Math.random().toString(36).slice(2, 10)}`)
  }, [])

  const handleLoadPromptFromLog = useCallback((text: string) => {
    setComposerText(text)
  }, [])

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

  const totalMs = inspect?.latency.total_detect_ms ?? 0

  return (
    <div className="flex flex-col lg:flex-row lg:h-[calc(100vh-52px)] min-h-[calc(100vh-52px)] w-full bg-white lg:overflow-hidden">
      {/* LEFT PANE (~58%): Cleanroom Intranet Employee Workspace */}
      <ConsoleLeftStreamPane
        activePrompt={activePrompt}
        activePresetId={activePresetId}
        composerText={composerText}
        running={running}
        stoppedByUser={stoppedByUser}
        inspect={inspect}
        mappings={mappings}
        blockedReason={blockedReason}
        streamError={streamError}
        upstreamError={upstreamError}
        doneInfo={doneInfo}
        restoredReply={restoredReply}
        traces={traces}
        activeOriginal={activeMapping?.original ?? null}
        activeMappingIndex={activeMappingIndex}
        numericProfile={numericProfile}
        sessionId={sessionId}
        onComposerChange={setComposerText}
        onRunInspection={(p, id) => void runInspection(p, id)}
        onStopStream={handleStopStream}
        onResetSession={handleResetSession}
        onNumericProfileChange={handleNumericProfileChange}
        onHoverOriginal={handleHoverOriginal}
        onToggleOriginal={handleToggleOriginal}
      />

      {/* CENTER VERTICAL BOUNDARY — THE PRISM REFRACTION SEAM (desktop split view) */}
      <div className="hidden lg:flex">
        <PrismSeamIndicator
          inspect={inspect}
          cloaked={cloaked}
          running={running}
          beamSeq={beamSeq}
        />
      </div>

      {/* RIGHT PANE (~42%): Cloud Wiretap & Telemetry Inspector */}
      <aside className="w-full lg:w-[42%] min-w-0 flex flex-col bg-[#F6F8FA] min-h-[420px] lg:min-h-0 border-t lg:border-t-0 border-[#E4E7EC]">
        <div className="h-12 border-b border-[#E4E7EC] px-4 xl:px-5 flex items-center justify-between gap-2 shrink-0">
          <div
            ref={tabContainerRef}
            className="relative flex items-center gap-4 xl:gap-5 h-full min-w-0"
          >
            {(
              [
                { id: 'wiretap', label: '抓包报文' },
                { id: 'telemetry', label: '检测溯源' },
                { id: 'logs', label: '审计日志' },
              ] as const
            ).map((t) => (
              <button
                key={t.id}
                ref={(el) => {
                  tabBtnRefs.current[t.id] = el
                }}
                type="button"
                data-testid={`inspector-tab-${t.id}`}
                onClick={() => setInspectorTab(t.id)}
                className={`h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors whitespace-nowrap ${
                  inspectorTab === t.id
                    ? 'text-[#111827]'
                    : 'text-[#475467] hover:text-[#111827]'
                }`}
              >
                <span>{t.label}</span>
                {t.id === 'logs' && (
                  <span className="font-mono text-[12px] text-[#475467] tabular-nums">
                    {logsAuthRequired ? '🔒' : logs.length}
                  </span>
                )}
              </button>
            ))}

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
            title="入口检测延迟（仅含本地 L0/L1/L2 扫描与保形，不含外部大模型网络往返）"
            className={`font-mono text-[12px] tabular-nums px-2 py-1 rounded bg-white border border-[#E4E7EC] whitespace-nowrap shrink-0 ${
              inspect && totalMs >= 100
                ? 'text-[#C81E1E] font-medium'
                : inspect
                  ? 'text-[#0F766E] font-medium'
                  : 'text-[#667085]'
            }`}
          >
            {inspect ? `入口检测 ${totalMs.toFixed(1)} ms / 100 ms` : '待检测 · SLA <100 ms'}
          </span>
        </div>

        <div className="h-9 bg-[#F6F8FA] border-b border-[#E4E7EC] px-4 xl:px-5 flex items-center justify-between gap-3 shrink-0">
          <span className="text-[13px] font-semibold text-[#111827]">公网抓包域</span>
          <span className="text-[12px] text-[#475467] truncate">敏感实体与财务值已替换 · 公开参数透传</span>
        </div>

        <div className="flex-1 overflow-y-auto min-h-0 px-4 lg:pl-[76px] lg:pr-4 xl:pl-[86px] xl:pr-6 py-5">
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
            <AuditLogsTabPanel
              logs={logs}
              authRequired={logsAuthRequired}
              searchQuery={logSearchQuery}
              onSearchChange={setLogSearchQuery}
              onLoadPrompt={handleLoadPromptFromLog}
            />
          )}
        </div>
      </aside>
    </div>
  )
}
