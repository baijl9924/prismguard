import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { fetchAuditLogs, openConsoleStream } from '../api/client'
import {
  AuditRecord,
  CloakedRequestPayload,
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
}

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

  const loadLogs = useCallback(async () => {
    try {
      const items = await fetchAuditLogs(16)
      setLogs(items)
    } catch {
      // ignore audit fetch errors when admin token is required
    }
  }, [])

  useEffect(() => {
    void loadLogs()
  }, [loadLogs])

  const runInspection = useCallback(
    async (overridePrompt?: string, presetId?: string | null) => {
      const textToSend = (overridePrompt ?? composerText).trim()
      if (!textToSend || running) return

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
      setSelectedMappingKey(null)
      setHoveredMappingKey(null)
      setInspectorTab('wiretap')

      try {
        const resp = await openConsoleStream({
          prompt: textToSend,
          session_id: effectiveSessionId,
          mode: policy?.mode,
          upstream_mode: policy?.upstream_mode,
          numeric_profile: numericProfile,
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
    <div className="flex h-[calc(100vh-52px)] min-h-0 w-full bg-white overflow-hidden">
      {/* LEFT PANE (~58%): Cleanroom Intranet Employee Workspace */}
      <ConsoleLeftStreamPane
        activePrompt={activePrompt}
        activePresetId={activePresetId}
        composerText={composerText}
        running={running}
        inspect={inspect}
        mappings={mappings}
        blockedReason={blockedReason}
        restoredReply={restoredReply}
        traces={traces}
        activeOriginal={activeMapping?.original ?? null}
        activeMappingIndex={activeMappingIndex}
        numericProfile={numericProfile}
        sessionId={sessionId}
        onComposerChange={setComposerText}
        onRunInspection={(p, id) => void runInspection(p, id)}
        onResetSession={handleResetSession}
        onNumericProfileChange={handleNumericProfileChange}
        onHoverOriginal={handleHoverOriginal}
        onToggleOriginal={handleToggleOriginal}
      />

      {/* CENTER VERTICAL BOUNDARY — THE PRISM REFRACTION SEAM */}
      <PrismSeamIndicator
        inspect={inspect}
        cloaked={cloaked}
        running={running}
        beamSeq={beamSeq}
      />

      {/* RIGHT PANE (~42%): Cloud Wiretap & Telemetry Inspector */}
      <aside className="w-[42%] min-w-0 flex flex-col bg-[#F6F8FA] min-h-0">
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
                    {logs.length}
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
            className={`font-mono text-[12px] tabular-nums px-2 py-1 rounded bg-white border border-[#E4E7EC] whitespace-nowrap shrink-0 ${
              totalMs >= 100 ? 'text-[#C81E1E] font-medium' : 'text-[#344054]'
            }`}
          >
            {totalMs.toFixed(2)} ms / 100 ms
          </span>
        </div>

        <div className="h-9 bg-[#F6F8FA] border-b border-[#E4E7EC] px-4 xl:px-5 flex items-center justify-between gap-3 shrink-0">
          <span className="text-[13px] font-semibold text-[#111827]">公网抓包域</span>
          <span className="text-[12px] text-[#475467] truncate">外部大模型仅见假名与假数</span>
        </div>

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
