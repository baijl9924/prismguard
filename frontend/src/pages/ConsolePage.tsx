import { CSSProperties, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Lock } from 'lucide-react'
import {
  ApiError,
  fetchAuditLogs,
  fetchAuditMetrics,
  fetchRulePacks,
  openConsoleStream,
} from '../api/client'
import {
  AuditMetrics,
  AuditRecord,
  CloakedRequestPayload,
  ConsoleDonePayload,
  ConsoleHistoryTurn,
  CostComparison,
  InspectResult,
  NumericCloakProfile,
  PolicyConfig,
  RestoreTrace,
} from '../types'
import { AuditLogsTabPanel } from '../components/console/AuditLogsTabPanel'
import { ConsoleLeftStreamPane, ConsoleTurn } from '../components/console/ConsoleLeftStreamPane'
import { PrismSeamIndicator } from '../components/console/PrismSeamIndicator'
import { TelemetryTabPanel } from '../components/console/TelemetryTabPanel'
import { WiretapTabPanel } from '../components/console/WiretapTabPanel'
import { getMappingKey, InspectorTab, PresetScenario } from '../components/console/presets'

interface Props {
  policy: PolicyConfig | null
  authEpoch?: number
  onOpenLiveProof?: () => void
  onOpenPolicy?: () => void
  onOpenIntegrations?: () => void
  onOpenUpstreamConfig?: () => void
}

function makeSessionId(prefix = 'ui'): string {
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}`
}

const EDGE_CPU_USD_PER_HOUR = 0.08
const LLM_GUARD_COST_PER_1K_USD = 0.0652

function resolveCostComparison(inspect: InspectResult): CostComparison {
  if (
    inspect.cost_comparison &&
    typeof inspect.cost_comparison.gateway_cost_per_1k_usd === 'number' &&
    typeof inspect.cost_comparison.llm_guard_cost_per_1k_usd === 'number' &&
    typeof inspect.cost_comparison.savings_pct === 'number'
  ) {
    return inspect.cost_comparison
  }
  const totalMs = Math.max(0, Number(inspect.latency?.total_detect_ms ?? 0))
  const rawGw1k = (totalMs * EDGE_CPU_USD_PER_HOUR) / 3600
  const savingsPct = Math.max(0, (1 - rawGw1k / LLM_GUARD_COST_PER_1K_USD) * 100)
  return {
    gateway_cost_per_1k_usd: Number(rawGw1k.toFixed(6)),
    llm_guard_cost_per_1k_usd: LLM_GUARD_COST_PER_1K_USD,
    savings_pct: Number(savingsPct.toFixed(2)),
  }
}

function formatCostPer1kUsd(val: number): string {
  if (val <= 0) return '$0.0000'
  if (val < 0.0001) return `$${val.toFixed(5)}`
  return `$${val.toFixed(4)}`
}

function formatSavingsPct(pct: number, gwCost: number): string {
  if (gwCost > 0 && pct >= 99.95) return '99.9%'
  return `${pct.toFixed(1)}%`
}

export function ConsolePage({
  policy,
  authEpoch = 0,
  onOpenLiveProof,
  onOpenPolicy,
  onOpenIntegrations,
  onOpenUpstreamConfig,
}: Props) {
  const [composerText, setComposerText] = useState('')
  const [turns, setTurns] = useState<ConsoleTurn[]>([])
  const [selectedTurnId, setSelectedTurnId] = useState<string | null>(null)
  const [activePresetId, setActivePresetId] = useState<string | null>(null)
  const [running, setRunning] = useState(false)
  const [sequenceProgress, setSequenceProgress] = useState<{
    current: number
    total: number
    label: string
  } | null>(null)
  const [beamSeq, setBeamSeq] = useState(0)

  const [logs, setLogs] = useState<AuditRecord[]>([])
  const [auditMetrics, setAuditMetrics] = useState<AuditMetrics | null>(null)
  const [activePackLabel, setActivePackLabel] = useState<string>('pv_semiconductor')
  const [logsAuthRequired, setLogsAuthRequired] = useState(false)
  const [logSearchQuery, setLogSearchQuery] = useState('')
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('wiretap')
  const [selectedMappingKey, setSelectedMappingKey] = useState<string | null>(null)
  const [hoveredMappingKey, setHoveredMappingKey] = useState<string | null>(null)
  const [sessionId, setSessionId] = useState(() => makeSessionId('ui'))
  const [numericProfile, setNumericProfile] = useState<NumericCloakProfile>(
    policy?.numeric_cloak_profile ?? 'auto_intent',
  )
  const [leftPanePct, setLeftPanePct] = useState<number>(() => {
    if (typeof window === 'undefined') return 56
    try {
      const saved = Number(window.localStorage.getItem('prism_console_split_pct'))
      return Number.isFinite(saved) && saved >= 32 && saved <= 72 ? saved : 56
    } catch {
      return 56
    }
  })
  const [isResizingSplit, setIsResizingSplit] = useState(false)
  const splitContainerRef = useRef<HTMLDivElement | null>(null)
  const latestSplitPctRef = useRef<number>(leftPanePct)
  latestSplitPctRef.current = leftPanePct

  useEffect(() => {
    if (typeof window === 'undefined') return
    try {
      window.localStorage.setItem('prism_console_split_pct', String(Number(leftPanePct.toFixed(1))))
    } catch {
      // ignore storage quota errors
    }
  }, [leftPanePct])

  useEffect(() => {
    if (!isResizingSplit) return
    const prevCursor = document.body.style.cursor
    const prevUserSelect = document.body.style.userSelect
    document.body.style.cursor = 'col-resize'
    document.body.style.userSelect = 'none'

    let rafId: number | null = null
    let pendingPct = latestSplitPctRef.current

    const flushWidth = () => {
      rafId = null
      const container = splitContainerRef.current
      if (container) {
        container.style.setProperty('--console-left-w', `${pendingPct}%`)
      }
    }

    const handleMouseMove = (ev: MouseEvent) => {
      const container = splitContainerRef.current
      if (!container) return
      const rect = container.getBoundingClientRect()
      if (rect.width <= 0) return
      const rawPct = ((ev.clientX - rect.left) / rect.width) * 100
      const clamped = Math.min(72, Math.max(32, Math.round(rawPct * 2) / 2))
      pendingPct = clamped
      latestSplitPctRef.current = clamped
      if (rafId == null) {
        rafId = window.requestAnimationFrame(flushWidth)
      }
    }

    const handleMouseUp = () => {
      if (rafId != null) {
        window.cancelAnimationFrame(rafId)
        rafId = null
      }
      const finalPct = latestSplitPctRef.current
      splitContainerRef.current?.style.setProperty('--console-left-w', `${finalPct}%`)
      setLeftPanePct(finalPct)
      setIsResizingSplit(false)
    }

    window.addEventListener('mousemove', handleMouseMove)
    window.addEventListener('mouseup', handleMouseUp)
    return () => {
      if (rafId != null) {
        window.cancelAnimationFrame(rafId)
      }
      document.body.style.cursor = prevCursor
      document.body.style.userSelect = prevUserSelect
      window.removeEventListener('mousemove', handleMouseMove)
      window.removeEventListener('mouseup', handleMouseUp)
    }
  }, [isResizingSplit])

  const handleStepSplit = useCallback((deltaPct: number) => {
    setLeftPanePct((prev) => Math.min(72, Math.max(32, Number((prev + deltaPct).toFixed(1)))))
  }, [])

  const handleResetSplit = useCallback(() => {
    setLeftPanePct(56)
  }, [])

  const abortRef = useRef<AbortController | null>(null)
  const sequenceCancelledRef = useRef(false)
  const turnsRef = useRef<ConsoleTurn[]>(turns)
  turnsRef.current = turns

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
        if (!(qOverride ?? logSearchQuery)) {
          void Promise.allSettled([fetchAuditMetrics(), fetchRulePacks()]).then(
            ([mRes, rpRes]) => {
              if (
                mRes.status === 'fulfilled' &&
                typeof mRes.value?.total_requests === 'number'
              ) {
                setAuditMetrics(mRes.value)
              }
              if (
                rpRes.status === 'fulfilled' &&
                Array.isArray(rpRes.value?.pack_ids) &&
                rpRes.value.pack_ids.length > 0
              ) {
                setActivePackLabel(rpRes.value.pack_ids.join(' + '))
              }
            },
          )
        }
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
      sequenceCancelledRef.current = true
      abortRef.current?.abort()
    }
  }, [])

  const handleStopStream = useCallback(() => {
    sequenceCancelledRef.current = true
    if (abortRef.current) {
      abortRef.current.abort()
      abortRef.current = null
    }
  }, [])

  const updateTurn = useCallback((turnId: string, updater: (prev: ConsoleTurn) => ConsoleTurn) => {
    setTurns((prev) => prev.map((t) => (t.id === turnId ? updater(t) : t)))
  }, [])

  /**
   * Execute a single streamed turn, appending it to the conversation list and
   * returning the completed turn snapshot (for multi-turn history chaining).
   */
  const executeSingleTurn = useCallback(
    async (opts: {
      prompt: string
      sessionId: string
      history: ConsoleHistoryTurn[]
      turnNumber: number
      fromComposer: boolean
      badge?: string
      resetBefore?: boolean
    }): Promise<{
      completed: boolean
      blocked: boolean
      restoredReply: string
      aborted: boolean
    }> => {
      const turnId = `turn_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`
      const initialTurn: ConsoleTurn = {
        id: turnId,
        turnNumber: opts.turnNumber,
        sessionId: opts.sessionId,
        prompt: opts.prompt,
        badge: opts.badge,
        running: true,
        stoppedByUser: false,
        inspect: null,
        cloaked: null,
        blockedReason: null,
        streamError: null,
        upstreamError: null,
        doneInfo: null,
        upstreamReply: '',
        restoredReply: '',
        traces: [],
      }

      if (opts.resetBefore) {
        setTurns([initialTurn])
      } else {
        setTurns((prev) => [...prev, initialTurn])
      }
      setSelectedTurnId(turnId)
      setBeamSeq((s) => s + 1)
      setSelectedMappingKey(null)
      setHoveredMappingKey(null)
      setInspectorTab('wiretap')

      const controller = new AbortController()
      abortRef.current = controller

      let receivedContentOrInspect = false
      let localBlocked = false
      let localRestored = ''
      let localAborted = false

      try {
        const resp = await openConsoleStream(
          {
            prompt: opts.prompt,
            session_id: opts.sessionId,
            mode: policy?.mode,
            upstream_mode: policy?.upstream_mode,
            numeric_profile: numericProfile,
            history: opts.history.length > 0 ? opts.history : undefined,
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
          updateTurn(turnId, (t) => ({
            ...t,
            running: false,
            streamError: `HTTP ${resp.status} · ${detail}`,
          }))
          if (opts.fromComposer) {
            setComposerText((prev) => (prev.trim() ? prev : opts.prompt))
          }
          return { completed: false, blocked: false, restoredReply: '', aborted: false }
        }

        if (opts.fromComposer) {
          setComposerText('')
        }

        if (!resp.body) {
          updateTurn(turnId, (t) => ({
            ...t,
            running: false,
            streamError: '网关未返回可读事件流（Response body 为空）。',
          }))
          if (opts.fromComposer) {
            setComposerText((prev) => (prev.trim() ? prev : opts.prompt))
          }
          return { completed: false, blocked: false, restoredReply: '', aborted: false }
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
            const insp = payload as unknown as InspectResult
            updateTurn(turnId, (t) => ({ ...t, inspect: insp }))
          } else if (evName === 'cloaked_request') {
            receivedContentOrInspect = true
            const cloakPayload = payload as unknown as CloakedRequestPayload
            updateTurn(turnId, (t) => ({ ...t, cloaked: cloakPayload }))
            if (Array.isArray(cloakPayload.mappings) && cloakPayload.mappings.length > 0) {
              setSelectedMappingKey(getMappingKey(cloakPayload.mappings[0]))
            } else {
              setSelectedMappingKey(null)
            }
          } else if (evName === 'blocked') {
            receivedContentOrInspect = true
            localBlocked = true
            const reason = String(payload.reason || '请求触发安全阻断策略')
            updateTurn(turnId, (t) => ({ ...t, blockedReason: reason }))
          } else if (evName === 'upstream_chunk') {
            receivedContentOrInspect = true
            const delta = String(payload.delta || '')
            updateTurn(turnId, (t) => ({ ...t, upstreamReply: t.upstreamReply + delta }))
          } else if (evName === 'restored_chunk') {
            receivedContentOrInspect = true
            const delta = String(payload.delta || '')
            localRestored += delta
            updateTurn(turnId, (t) => ({ ...t, restoredReply: t.restoredReply + delta }))
          } else if (evName === 'restore_traces') {
            const nextTraces = Array.isArray(payload.traces)
              ? (payload.traces as RestoreTrace[])
              : []
            if (nextTraces.length > 0) {
              updateTurn(turnId, (t) => ({ ...t, traces: [...t.traces, ...nextTraces] }))
            }
          } else if (evName === 'upstream_error') {
            receivedContentOrInspect = true
            const errObj = {
              code: typeof payload.code === 'string' ? payload.code : undefined,
              message: String(payload.message || '上游模型调用失败'),
            }
            updateTurn(turnId, (t) => ({ ...t, upstreamError: errObj }))
          } else if (evName === 'done') {
            const donePayload = payload as unknown as ConsoleDonePayload
            updateTurn(turnId, (t) => ({
              ...t,
              doneInfo: donePayload,
              upstreamError:
                donePayload.upstream_status === 'error' && donePayload.upstream_error
                  ? t.upstreamError ?? { message: String(donePayload.upstream_error) }
                  : t.upstreamError,
            }))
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
        return {
          completed: true,
          blocked: localBlocked,
          restoredReply: localRestored,
          aborted: false,
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          localAborted = true
          updateTurn(turnId, (t) => ({ ...t, stoppedByUser: true }))
        } else {
          const msg =
            err instanceof Error ? err.message : '与网关流式连接中断，请检查后端服务状态。'
          updateTurn(turnId, (t) => ({ ...t, streamError: msg }))
          if (opts.fromComposer && !receivedContentOrInspect) {
            setComposerText((prev) => (prev.trim() ? prev : opts.prompt))
          }
        }
        return {
          completed: false,
          blocked: localBlocked,
          restoredReply: localRestored,
          aborted: localAborted,
        }
      } finally {
        if (abortRef.current === controller) {
          abortRef.current = null
        }
        updateTurn(turnId, (t) => ({ ...t, running: false }))
      }
    },
    [numericProfile, policy?.mode, policy?.upstream_mode, updateTurn],
  )

  const buildHistoryForSession = useCallback((sid: string, list: ConsoleTurn[]): ConsoleHistoryTurn[] => {
    const history: ConsoleHistoryTurn[] = []
    for (const t of list) {
      if (t.sessionId !== sid || t.blockedReason || t.streamError) continue
      history.push({ role: 'user', content: t.prompt })
      if (t.restoredReply) {
        history.push({ role: 'assistant', content: t.restoredReply })
      }
    }
    return history
  }, [])

  const runInspection = useCallback(
    async (overridePrompt?: string, presetId?: string | null) => {
      const fromComposer = overridePrompt === undefined
      const textToSend = (overridePrompt ?? composerText).trim()
      if (!textToSend || running) return

      sequenceCancelledRef.current = false
      setRunning(true)
      setSequenceProgress(null)

      let effectiveSessionId = sessionRef.current
      let resetBefore = false
      let history: ConsoleHistoryTurn[] = []
      let turnNumber = turnsRef.current.length + 1

      if (presetId) {
        effectiveSessionId = makeSessionId('ui')
        sessionRef.current = effectiveSessionId
        setSessionId(effectiveSessionId)
        setActivePresetId(presetId)
        resetBefore = true
        turnNumber = 1
      } else {
        history = buildHistoryForSession(effectiveSessionId, turnsRef.current)
      }

      try {
        await executeSingleTurn({
          prompt: textToSend,
          sessionId: effectiveSessionId,
          history,
          turnNumber,
          fromComposer,
          resetBefore,
        })
      } finally {
        setRunning(false)
        void loadLogs()
      }
    },
    [buildHistoryForSession, composerText, executeSingleTurn, loadLogs, running],
  )

  const runPreset = useCallback(
    async (scenario: PresetScenario) => {
      if (running) return
      if (!scenario.sequence) {
        await runInspection(scenario.prompt, scenario.id)
        return
      }

      sequenceCancelledRef.current = false
      setRunning(true)
      setActivePresetId(scenario.id)

      const seq = scenario.sequence
      const baseSessionId = makeSessionId(seq.mode === 'cross_session' ? 'rg' : 'mt')
      sessionRef.current = baseSessionId
      setSessionId(baseSessionId)

      const runningHistory: ConsoleHistoryTurn[] = []

      try {
        for (let idx = 0; idx < seq.turns.length; idx += 1) {
          if (sequenceCancelledRef.current) break
          const step = seq.turns[idx]
          const stepSessionId =
            seq.mode === 'cross_session' ? makeSessionId(`rg_s${idx + 1}`) : baseSessionId
          if (seq.mode === 'cross_session') {
            sessionRef.current = stepSessionId
            setSessionId(stepSessionId)
          }

          setSequenceProgress({
            current: idx + 1,
            total: seq.turns.length,
            label: step.badge || scenario.label,
          })

          const outcome = await executeSingleTurn({
            prompt: step.prompt,
            sessionId: stepSessionId,
            history: seq.mode === 'same_session' ? [...runningHistory] : [],
            turnNumber: idx + 1,
            fromComposer: false,
            badge: step.badge,
            resetBefore: idx === 0,
          })

          if (outcome.aborted) break

          if (seq.mode === 'same_session' && !outcome.blocked) {
            runningHistory.push({ role: 'user', content: step.prompt })
            if (outcome.restoredReply) {
              runningHistory.push({ role: 'assistant', content: outcome.restoredReply })
            }
          }
        }
      } finally {
        setSequenceProgress(null)
        setRunning(false)
        void loadLogs()
      }
    },
    [executeSingleTurn, loadLogs, runInspection, running],
  )

  const handleResetSession = useCallback(() => {
    if (running) return
    const nextSid = makeSessionId('ui')
    sessionRef.current = nextSid
    setSessionId(nextSid)
    setTurns([])
    setSelectedTurnId(null)
    setActivePresetId(null)
    setComposerText('')
    setSelectedMappingKey(null)
    setHoveredMappingKey(null)
  }, [running])

  const handleNumericProfileChange = useCallback((next: NumericCloakProfile) => {
    setNumericProfile(next)
    const nextSid = makeSessionId('ui')
    sessionRef.current = nextSid
    setSessionId(nextSid)
  }, [])

  const handleLoadPromptFromLog = useCallback((text: string) => {
    setComposerText(text)
  }, [])

  const selectedTurn = useMemo(() => {
    if (turns.length === 0) return null
    return turns.find((t) => t.id === selectedTurnId) ?? turns[turns.length - 1]
  }, [selectedTurnId, turns])

  const inspect = selectedTurn?.inspect ?? null
  const cloaked = selectedTurn?.cloaked ?? null
  const blockedReason = selectedTurn?.blockedReason ?? null
  const upstreamReply = selectedTurn?.upstreamReply ?? ''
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

  const handleSelectTurn = useCallback(
    (turnId: string) => {
      setSelectedTurnId(turnId)
      const target = turnsRef.current.find((t) => t.id === turnId)
      if (target?.cloaked?.mappings && target.cloaked.mappings.length > 0) {
        setSelectedMappingKey(getMappingKey(target.cloaked.mappings[0]))
      } else {
        setSelectedMappingKey(null)
      }
      setHoveredMappingKey(null)
    },
    [],
  )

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
  const costComparison = useMemo(
    () => (inspect ? resolveCostComparison(inspect) : null),
    [inspect],
  )

  return (
    <div
      ref={splitContainerRef}
      style={{ '--console-left-w': `${leftPanePct}%` } as CSSProperties}
      className="flex flex-col lg:flex-row lg:h-[calc(100vh-54px)] min-h-[calc(100vh-54px)] w-full bg-white lg:overflow-hidden"
    >
      {/* LEFT PANE (Resizable 32%–72%, default 56%): Cleanroom Intranet Multi-Turn Employee Workspace */}
      <ConsoleLeftStreamPane
        policy={policy}
        auditMetrics={auditMetrics}
        activePackLabel={activePackLabel}
        recentLogCount={logs.length}
        turns={turns}
        selectedTurnId={selectedTurn?.id ?? null}
        activePresetId={activePresetId}
        composerText={composerText}
        running={running}
        sequenceProgress={sequenceProgress}
        activeOriginal={activeMapping?.original ?? null}
        activeMappingIndex={activeMappingIndex}
        numericProfile={numericProfile}
        sessionId={sessionId}
        onComposerChange={setComposerText}
        onSelectTurn={handleSelectTurn}
        onRunInspection={(p, id) => void runInspection(p, id)}
        onRunPreset={(sc) => void runPreset(sc)}
        onStopStream={handleStopStream}
        onResetSession={handleResetSession}
        onNumericProfileChange={handleNumericProfileChange}
        onHoverOriginal={handleHoverOriginal}
        onToggleOriginal={handleToggleOriginal}
        onOpenLiveProof={onOpenLiveProof}
        onOpenPolicy={onOpenPolicy}
        onOpenIntegrations={onOpenIntegrations}
        onOpenUpstreamConfig={onOpenUpstreamConfig}
      />

      {/* CENTER 1PX ARCHITECTURAL DRAGGABLE HAIRLINE (Zero gap, zero scrollbar overlap) */}
      <div className="hidden lg:flex relative w-px shrink-0 bg-[#E2E8F0] z-20 group">
        <div
          role="separator"
          aria-orientation="vertical"
          aria-label="左右拖动调整内网区与公网抓包区宽度（双击恢复默认比例）"
          aria-valuenow={Math.round(leftPanePct)}
          aria-valuemin={32}
          aria-valuemax={72}
          tabIndex={0}
          data-testid="console-split-resizer"
          title="左右拖动调整双栏宽度，双击恢复默认比例"
          onMouseDown={(ev) => {
            ev.preventDefault()
            setIsResizingSplit(true)
          }}
          onDoubleClick={handleResetSplit}
          onKeyDown={(ev) => {
            if (ev.key === 'ArrowLeft') {
              ev.preventDefault()
              handleStepSplit(-3)
            } else if (ev.key === 'ArrowRight') {
              ev.preventDefault()
              handleStepSplit(3)
            } else if (ev.key === 'Home') {
              ev.preventDefault()
              handleStepSplit(-100)
            } else if (ev.key === 'End') {
              ev.preventDefault()
              handleStepSplit(100)
            }
          }}
          className="absolute inset-y-0 -left-[5px] w-[11px] cursor-col-resize select-none flex items-center justify-center focus:outline-none"
        >
          <span
            aria-hidden="true"
            className={`h-full w-[2px] transition-colors duration-150 ${
              isResizingSplit
                ? 'bg-[#1D4ED8]'
                : 'bg-transparent group-hover:bg-[#1D4ED8]/55'
            }`}
          />
          <span
            aria-hidden="true"
            className={`absolute top-1/2 -translate-y-1/2 h-8 w-[3px] rounded-full transition-colors ${
              isResizingSplit
                ? 'bg-[#1D4ED8]'
                : 'bg-[#CBD5E1] opacity-0 group-hover:opacity-100 group-hover:bg-[#1D4ED8]'
            }`}
          />
        </div>

        {/* Subtle 260ms optical scanline pulse along the 1px hairline when a request fires */}
        {beamSeq > 0 && (
          <div className="pointer-events-none absolute inset-y-0 -left-[1px] w-[3px] overflow-hidden">
            <div
              key={beamSeq}
              className={`w-full h-24 rounded-full animate-prism-beam ${
                inspect?.action === 'BLOCK'
                  ? 'bg-[#DC2626]/80'
                  : inspect?.action === 'PASS'
                    ? 'bg-[#0D9488]/80'
                    : 'bg-[#1D4ED8]/80'
              }`}
            />
          </div>
        )}
      </div>

      {/* RIGHT PANE: Calm Cool-Slate Wiretap & Telemetry Inspector */}
      <aside className="w-full lg:flex-1 min-w-0 flex flex-col bg-[#F1F5F9] text-[#0F172A] min-h-[440px] lg:min-h-0 border-t lg:border-t-0 border-[#E2E8F0]">
        <div className="h-12 bg-[#F8FAFC] border-b border-[#E2E8F0] px-5 flex items-center justify-between gap-3 shrink-0">
          <div
            ref={tabContainerRef}
            className="relative flex items-center gap-5 h-full min-w-0"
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
                className={`h-full flex items-center gap-1.5 text-[13px] transition-colors whitespace-nowrap ${
                  inspectorTab === t.id
                    ? 'text-[#0F172A] font-semibold'
                    : 'text-[#64748B] font-medium hover:text-[#0F172A]'
                }`}
              >
                <span>{t.label}</span>
                {t.id === 'logs' && (
                  <span className="inline-flex items-center px-1.5 py-0.5 rounded-[4px] bg-[#E2E8F0]/80 font-mono text-[11px] text-[#475569] tabular-nums leading-none">
                    {logsAuthRequired ? <Lock className="w-3 h-3" aria-label="需鉴权" /> : logs.length}
                  </span>
                )}
              </button>
            ))}

            {tabIndicator.ready && (
              <span
                aria-hidden="true"
                className="pointer-events-none absolute left-0 bottom-0 h-[2px] w-px origin-left bg-[#1D4ED8] transition-transform duration-200 ease-out"
                style={{
                  transform: `translateX(${tabIndicator.left}px) scaleX(${tabIndicator.width})`,
                }}
              />
            )}
          </div>

          <span
            title="入口检测延迟（仅含本地 L0/L1/L2 扫描与保形，不含外部大模型网络往返）"
            className={`font-mono text-[11.5px] tabular-nums px-2 py-0.5 rounded-[4px] bg-white border border-[#E2E8F0] whitespace-nowrap shrink-0 ${
              inspect && totalMs >= 100
                ? 'text-[#DC2626] font-medium'
                : inspect
                  ? 'text-[#0D9488] font-medium'
                  : 'text-[#64748B]'
            }`}
          >
            {inspect ? `入口检测 ${totalMs.toFixed(1)} ms / 100 ms` : 'SLA <100 ms'}
          </span>
        </div>

        {/* Integrated Horizontal Optical Prism Verdict Strip */}
        <PrismSeamIndicator
          inspect={inspect}
          cloaked={cloaked}
          running={Boolean(selectedTurn?.running ?? running)}
          beamSeq={beamSeq}
        />

        {selectedTurn && (
          <div className="min-h-8 py-1.5 bg-[#F1F5F9] border-b border-[#E2E8F0] px-5 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 shrink-0">
            <div className="flex items-center gap-2 min-w-0">
              <span className="text-[12px] font-semibold text-[#334155] whitespace-nowrap">
                公网抓包域
              </span>
              <span className="px-1.5 py-0.5 rounded-[4px] bg-white border border-[#E2E8F0] font-mono text-[11px] text-[#1D4ED8] tabular-nums whitespace-nowrap">
                同步第 #{selectedTurn.turnNumber} 轮
              </span>
            </div>
            {costComparison ? (
              <span
                data-testid="console-cost-savings-badge"
                title="按 4-vCPU 边缘节点 $0.08/h 与本请求实际入口检测耗时动态折算，对比纯云端 LLM 安全审查（$0.0652/千次）"
                className="inline-flex items-center px-2 py-0.5 rounded-[4px] bg-[#F0FDFA] border border-[#99F6E4] font-mono text-[11px] font-medium text-[#0D9488] tabular-nums whitespace-nowrap"
              >
                网关成本 {formatCostPer1kUsd(costComparison.gateway_cost_per_1k_usd)}/千次 vs 纯LLM $
                {costComparison.llm_guard_cost_per_1k_usd.toFixed(4)} · 降本{' '}
                {formatSavingsPct(costComparison.savings_pct, costComparison.gateway_cost_per_1k_usd)}
              </span>
            ) : (
              <span className="text-[12px] text-[#64748B] truncate">
                敏感实体与财务值已替换 · 公开参数透传
              </span>
            )}
          </div>
        )}

        <div className="flex-1 overflow-y-auto min-h-0 px-5 py-4">
          {inspectorTab === 'wiretap' ? (
            <WiretapTabPanel
              inspect={inspect}
              cloaked={cloaked}
              blockedReason={blockedReason}
              upstreamReply={upstreamReply}
              running={Boolean(selectedTurn?.running ?? running)}
              recentLogs={logs}
              activeMappingKey={activeMappingKey}
              activeCloaked={activeMapping?.cloaked ?? null}
              activeIndex={activeMappingIndex}
              onHoverMapping={setHoveredMappingKey}
              onToggleMapping={handleToggleMapping}
              onSelectMappingKey={setSelectedMappingKey}
              onHoverCloaked={handleHoverCloaked}
              onToggleCloaked={handleToggleCloaked}
              onOpenAuditTab={() => setInspectorTab('logs')}
              onLoadPromptFromLog={handleLoadPromptFromLog}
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
