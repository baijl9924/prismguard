import { CSSProperties, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  Download,
  Lock,
  PanelLeftClose,
  PanelLeftOpen,
  SlidersHorizontal,
  Upload,
  X,
} from 'lucide-react'
import {
  ApiError,
  createKbEntry,
  deleteKbEntry,
  emitAuthRequired,
  exportPolicyConfig,
  fetchConformalCalibration,
  fetchEnginesStatus,
  fetchKbEntries,
  fetchPrivacyBudgetStatus,
  fetchRulePacks,
  importPolicyConfig,
  resetKb,
  uploadKbFile,
  uploadRulePackFile,
} from '../api/client'
import {
  ConformalCalibrationResponse,
  EnginesStatusResponse,
  KBEntry,
  KBReloadStats,
  PolicyConfig,
  PrivacyBudgetStatusResponse,
  RulePackSnapshotResponse,
} from '../types'
import { ConfirmModal } from '../components/ConfirmModal'
import { KbAssetDirectory } from '../components/policy/KbAssetDirectory'
import { KbHotReloadPanel } from '../components/policy/KbHotReloadPanel'
import {
  PolicyControlsPanel,
  PolicyDraftState,
} from '../components/policy/PolicyControlsPanel'
import { PublicEntityAllowlistPanel } from '../components/policy/PublicEntityAllowlistPanel'
import { RedactedAuditLogTable } from '../components/policy/RedactedAuditLogTable'
import { RulePackPanel } from '../components/policy/RulePackPanel'
import { DEMO_CSV_LINES, formatMs, StatusBanner } from '../components/policy/constants'

export interface PolicyHubPageProps {
  policy?: PolicyConfig | null
  authEpoch?: number
  onPolicyChange?: (patch: Partial<PolicyConfig>) => Promise<void>
  onKBChanged: () => void
}

function buildDraftFromPolicy(policy?: PolicyConfig | null): PolicyDraftState {
  return {
    mode: policy?.mode ?? 'smart_cloak',
    l2Enabled: policy?.l2_enabled ?? true,
    blockSim: policy?.l2_block_sim_threshold ?? 0.56,
    cloakSim: policy?.l2_cloak_sim_threshold ?? 0.54,
    publicAlpha: policy?.l2_public_alpha ?? 1.0,
    entropyGuard: policy?.entropy_secret_guard ?? true,
    ossNer: policy?.oss_ner_backend ?? 'builtin_zero_shot',
    arbiterMode: policy?.arbiter_mode ?? 'deterministic_local',
    numericProfile: policy?.numeric_cloak_profile ?? 'auto_intent',
    imageGuard: policy?.multimodal_image_guard ?? 'audit',
    conformalRiskAlpha: policy?.conformal_risk_alpha ?? 0.05,
    crossSessionBudgetLimit: policy?.cross_session_budget_limit ?? 3,
    fpeEnabled: policy?.fpe_enabled ?? true,
  }
}

export function PolicyHubPage({
  policy,
  authEpoch = 0,
  onPolicyChange,
  onKBChanged,
}: PolicyHubPageProps) {
  const [allEntries, setAllEntries] = useState<KBEntry[]>([])
  const [isLoadingEntries, setIsLoadingEntries] = useState(true)
  const [kbAuthRequired, setKbAuthRequired] = useState(false)
  const [isMutatingKB, setIsMutatingKB] = useState(false)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [lastReload, setLastReload] = useState<KBReloadStats | null>(null)
  const [banner, setBanner] = useState<StatusBanner | null>(null)

  const [pendingDeleteEntry, setPendingDeleteEntry] = useState<KBEntry | null>(null)
  const [pendingResetConfirm, setPendingResetConfirm] = useState(false)

  const [draft, setDraft] = useState<PolicyDraftState>(() => buildDraftFromPolicy(policy))
  const [isSavingPolicy, setIsSavingPolicy] = useState(false)
  const [rightView, setRightView] = useState<'kb' | 'public_entities' | 'audit'>('kb')
  const [rulePackSnapshot, setRulePackSnapshot] = useState<RulePackSnapshotResponse | null>(null)
  const [showKbImportModal, setShowKbImportModal] = useState(false)
  const [showYamlStudio, setShowYamlStudio] = useState(false)
  const [isUploadingYaml, setIsUploadingYaml] = useState(false)
  const [sidebarWidth, setSidebarWidth] = useState<number>(() => {
    if (typeof window === 'undefined') return 380
    try {
      const saved = Number(window.localStorage.getItem('prism_policy_sidebar_width'))
      return Number.isFinite(saved) && saved >= 290 && saved <= 560 ? saved : 380
    } catch {
      return 380
    }
  })
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [isResizingSidebar, setIsResizingSidebar] = useState(false)
  const splitContainerRef = useRef<HTMLDivElement | null>(null)
  const latestSidebarWidthRef = useRef<number>(sidebarWidth)
  latestSidebarWidthRef.current = sidebarWidth
  const [engineStatus, setEngineStatus] = useState<EnginesStatusResponse | null>(null)
  const [conformalCal, setConformalCal] = useState<ConformalCalibrationResponse | null>(null)
  const [budgetStatus, setBudgetStatus] = useState<PrivacyBudgetStatusResponse | null>(null)

  useEffect(() => {
    if (typeof window === 'undefined') return
    try {
      window.localStorage.setItem('prism_policy_sidebar_width', String(Math.round(sidebarWidth)))
    } catch {
      // ignore storage quota errors
    }
  }, [sidebarWidth])

  useEffect(() => {
    if (!isResizingSidebar) return
    const prevCursor = document.body.style.cursor
    const prevUserSelect = document.body.style.userSelect
    document.body.style.cursor = 'col-resize'
    document.body.style.userSelect = 'none'

    let rafId: number | null = null
    let pendingWidth = latestSidebarWidthRef.current

    const flushWidth = () => {
      rafId = null
      const container = splitContainerRef.current
      if (container) {
        container.style.setProperty('--policy-sidebar-w', `${pendingWidth}px`)
      }
    }

    const handleMouseMove = (ev: MouseEvent) => {
      const container = splitContainerRef.current
      if (!container) return
      const rect = container.getBoundingClientRect()
      const maxWidth =
        rect.width > 0 ? Math.max(290, Math.min(560, Math.floor(rect.width * 0.55))) : 560
      const next = Math.min(maxWidth, Math.max(290, Math.round(ev.clientX - rect.left)))
      pendingWidth = next
      latestSidebarWidthRef.current = next
      if (rafId == null) {
        rafId = window.requestAnimationFrame(flushWidth)
      }
    }

    const handleMouseUp = () => {
      if (rafId != null) {
        window.cancelAnimationFrame(rafId)
        rafId = null
      }
      const finalWidth = latestSidebarWidthRef.current
      splitContainerRef.current?.style.setProperty('--policy-sidebar-w', `${finalWidth}px`)
      setSidebarWidth(finalWidth)
      setIsResizingSidebar(false)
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
  }, [isResizingSidebar])

  useEffect(() => {
    if (!policy) return
    setDraft(buildDraftFromPolicy(policy))
  }, [
    policy?.mode,
    policy?.l2_enabled,
    policy?.l2_block_sim_threshold,
    policy?.l2_cloak_sim_threshold,
    policy?.l2_public_alpha,
    policy?.entropy_secret_guard,
    policy?.oss_ner_backend,
    policy?.arbiter_mode,
    policy?.numeric_cloak_profile,
    policy?.multimodal_image_guard,
    policy?.conformal_risk_alpha,
    policy?.cross_session_budget_limit,
    policy?.fpe_enabled,
  ])

  const loadEntries = useCallback(async () => {
    setIsLoadingEntries(true)
    try {
      const entries = await fetchKbEntries()
      setAllEntries(entries)
      setKbAuthRequired(false)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setKbAuthRequired(true)
        setBanner({
          tone: 'error',
          title: '读取知识库词条需要管理员令牌（HTTP 401）',
          detail: '请点击顶栏「需管理令牌」或下方按钮验证 PRISM_ADMIN_TOKEN 后自动解锁词库。',
        })
      } else {
        setBanner({
          tone: 'error',
          title: '无法读取知识库词条',
          detail: err instanceof Error ? err.message : '请确认网关后端服务运行正常，然后重试。',
        })
      }
    } finally {
      setIsLoadingEntries(false)
    }
  }, [])

  useEffect(() => {
    void loadEntries()
    let cancelled = false
    fetchEnginesStatus()
      .then((data) => {
        if (!cancelled) setEngineStatus(data)
      })
      .catch(() => {})
    fetchConformalCalibration()
      .then((data) => {
        if (!cancelled && data) setConformalCal(data)
      })
      .catch(() => {})
    fetchPrivacyBudgetStatus()
      .then((data) => {
        if (!cancelled && data) setBudgetStatus(data)
      })
      .catch(() => {})
    fetchRulePacks()
      .then((data) => {
        if (!cancelled && data && Array.isArray(data.pack_ids)) setRulePackSnapshot(data)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [loadEntries, authEpoch])

  useEffect(() => {
    if (!showYamlStudio && !showKbImportModal) return
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowYamlStudio(false)
        setShowKbImportModal(false)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [showYamlStudio, showKbImportModal])

  const handleQuickUploadYaml = async (file: File) => {
    setIsUploadingYaml(true)
    setBanner(null)
    try {
      const res = await uploadRulePackFile(file)
      setRulePackSnapshot(res.snapshot)
      onKBChanged()
      setBanner({
        tone: 'success',
        title: `已解析并导入 YAML 规则包「${res.overlay?.pack_id || file.name}」`,
        detail: `L1/L2 热重建 ${formatMs(res.reload_ms)} · 解析后的规则已自动并入下方规则词库目录并生效。`,
      })
    } catch (err) {
      setBanner({
        tone: 'error',
        title: `YAML 规则包导入失败（${file.name}）`,
        detail: err instanceof Error ? err.message : '请检查 YAML 语法后重试。',
      })
    } finally {
      setIsUploadingYaml(false)
    }
  }

  const isPolicyDirty = useMemo(() => {
    if (!policy) return false
    return (
      draft.mode !== policy.mode ||
      draft.l2Enabled !== policy.l2_enabled ||
      Math.abs(draft.blockSim - policy.l2_block_sim_threshold) > 1e-4 ||
      Math.abs(draft.cloakSim - policy.l2_cloak_sim_threshold) > 1e-4 ||
      Math.abs(draft.publicAlpha - policy.l2_public_alpha) > 1e-4 ||
      draft.entropyGuard !== (policy.entropy_secret_guard ?? true) ||
      draft.ossNer !== (policy.oss_ner_backend ?? 'builtin_zero_shot') ||
      draft.arbiterMode !== (policy.arbiter_mode ?? 'deterministic_local') ||
      draft.numericProfile !== (policy.numeric_cloak_profile ?? 'auto_intent') ||
      draft.imageGuard !== (policy.multimodal_image_guard ?? 'audit') ||
      Math.abs(draft.conformalRiskAlpha - (policy.conformal_risk_alpha ?? 0.05)) > 1e-4 ||
      draft.crossSessionBudgetLimit !== (policy.cross_session_budget_limit ?? 3) ||
      draft.fpeEnabled !== (policy.fpe_enabled ?? true)
    )
  }, [policy, draft])

  const handleDraftPatch = useCallback((patch: Partial<PolicyDraftState>) => {
    setDraft((prev) => ({ ...prev, ...patch }))
  }, [])

  const handleRevertPolicy = () => {
    if (!policy) return
    setDraft(buildDraftFromPolicy(policy))
  }

  const handleExportCurrentKbJson = useCallback(() => {
    const payload = JSON.stringify(allEntries, null, 2)
    const blob = new Blob([payload], { type: 'application/json;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `prismguard_kb_backup_${new Date().toISOString().slice(0, 10)}.json`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  }, [allEntries])

  const handleUpload = async (file: File) => {
    setIsMutatingKB(true)
    try {
      const data = await uploadKbFile(file)
      setLastReload(data.reload)
      setBanner({
        tone: 'success',
        title: `批量热更新完成：新增 ${data.added_count} 条资产（共解析 ${data.parsed_count} 条），总重建耗时 ${data.reload.total_reload_ms} ms`,
        detail: `L1 自动机重建 ${data.reload.l1_reload_ms} ms，L2 本地向量重编码 ${data.reload.l2_reload_ms} ms，无需重训模型已即时生效。`,
      })
      await loadEntries()
      onKBChanged()
    } catch (err) {
      setBanner({
        tone: 'error',
        title: '批量导入未完成',
        detail: err instanceof Error ? err.message : '请检查 CSV 或 JSON 字段格式（category, text, note）。',
      })
    } finally {
      setIsMutatingKB(false)
    }
  }

  const handleDemoBatchImport = async () => {
    const csv = DEMO_CSV_LINES.join('\n')
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
    const file = new File([blob], 'sim_jinko_hotreload_batch.csv', { type: 'text/csv' })
    await handleUpload(file)
  }

  const executeReset = async () => {
    setIsMutatingKB(true)
    try {
      const data = await resetKb()
      setLastReload(data.reload)
      setBanner({
        tone: 'success',
        title: `已恢复默认词库（共 ${data.total} 条资产），重建耗时 ${data.reload.total_reload_ms} ms`,
        detail: `L1 自动机 ${data.reload.l1_reload_ms} ms，L2 向量索引 ${data.reload.l2_reload_ms} ms。`,
      })
      setPendingResetConfirm(false)
      await loadEntries()
      onKBChanged()
    } catch (err) {
      setBanner({
        tone: 'error',
        title: '恢复默认词库失败',
        detail: err instanceof Error ? err.message : '无法连接到 /api/kb/reset，请稍后重试。',
      })
    } finally {
      setIsMutatingKB(false)
    }
  }

  const handleAddEntry = async (payload: {
    category: string
    text: string
    note: string
  }): Promise<boolean> => {
    setIsMutatingKB(true)
    try {
      const data = await createKbEntry(payload)
      setLastReload(data.reload)
      setBanner({
        tone: 'success',
        title: `词条已添加并立即生效：「${data.entry.text}」，重建耗时 ${data.reload.total_reload_ms} ms`,
        detail: `L1 自动机 ${data.reload.l1_reload_ms} ms，L2 向量编码 ${data.reload.l2_reload_ms} ms。`,
      })
      await loadEntries()
      onKBChanged()
      return true
    } catch (err) {
      setBanner({
        tone: 'error',
        title: '新增词条失败',
        detail: err instanceof Error ? err.message : '请检查输入内容是否与现有词条重复。',
      })
      return false
    } finally {
      setIsMutatingKB(false)
    }
  }

  const executeDeleteEntry = async () => {
    if (!pendingDeleteEntry) return
    const entry = pendingDeleteEntry
    setDeletingId(entry.id)
    try {
      const data = await deleteKbEntry(entry.id)
      setLastReload(data.reload)
      setBanner({
        tone: 'success',
        title: `已删除词条 ${entry.id}（「${entry.text}」），重建耗时 ${data.reload.total_reload_ms} ms`,
        detail: `索引已同步移除，L1 ${data.reload.l1_reload_ms} ms，L2 ${data.reload.l2_reload_ms} ms。`,
      })
      setPendingDeleteEntry(null)
      await loadEntries()
      onKBChanged()
    } catch (err) {
      setBanner({
        tone: 'error',
        title: `删除词条 ${entry.id} 失败`,
        detail: err instanceof Error ? err.message : '请刷新资产列表后重试。',
      })
    } finally {
      setDeletingId(null)
    }
  }

  const handleApplyPolicy = async () => {
    if (!onPolicyChange) return
    setIsSavingPolicy(true)
    try {
      await onPolicyChange({
        mode: draft.mode,
        l2_enabled: draft.l2Enabled,
        l2_block_sim_threshold: Number(draft.blockSim.toFixed(2)),
        l2_cloak_sim_threshold: Number(draft.cloakSim.toFixed(2)),
        l2_public_alpha: Number(draft.publicAlpha.toFixed(2)),
        entropy_secret_guard: draft.entropyGuard,
        oss_ner_backend: draft.ossNer,
        arbiter_mode: draft.arbiterMode,
        numeric_cloak_profile: draft.numericProfile,
        multimodal_image_guard: draft.imageGuard,
        conformal_risk_alpha: Number(draft.conformalRiskAlpha.toFixed(3)),
        cross_session_budget_limit: draft.crossSessionBudgetLimit,
        fpe_enabled: draft.fpeEnabled,
      })
      setBanner({
        tone: 'success',
        title: '实时引擎策略参数已应用',
        detail: `运行模式：${draft.mode}，保形档位：${draft.numericProfile}，Conformal α=${draft.conformalRiskAlpha.toFixed(3)}，RootGuard 阈值=${draft.crossSessionBudgetLimit}，FPE=${draft.fpeEnabled ? '开' : '关'}。`,
      })
      fetchConformalCalibration().then((d) => d && setConformalCal(d)).catch(() => {})
      fetchPrivacyBudgetStatus().then((d) => d && setBudgetStatus(d)).catch(() => {})
    } catch (err) {
      setBanner({
        tone: 'error',
        title: '策略参数更新失败',
        detail:
          err instanceof Error ? err.message : '无法写入 /api/policy，请检查网关连接状态。',
      })
    } finally {
      setIsSavingPolicy(false)
    }
  }

  const handleExportPolicyAsCode = async () => {
    try {
      const data = await exportPolicyConfig()
      const blob = new Blob([JSON.stringify(data, null, 2)], {
        type: 'application/json;charset=utf-8',
      })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `prismguard_policy_v40_${new Date().toISOString().slice(0, 10)}.json`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      URL.revokeObjectURL(url)
      setBanner({
        tone: 'success',
        title: 'Policy-as-Code 策略 JSON 已导出',
        detail: '已通过 /api/policy/export 导出当前完整安全策略配置，可直接纳入 GitOps 审计。',
      })
    } catch (err) {
      setBanner({
        tone: 'error',
        title: '导出策略 JSON 失败',
        detail: err instanceof Error ? err.message : '请检查管理员权限或网关状态。',
      })
    }
  }

  const handleImportPolicyAsCode = async (file: File) => {
    setIsSavingPolicy(true)
    try {
      const text = await file.text()
      const parsed = JSON.parse(text) as Record<string, unknown>
      const updated = await importPolicyConfig(parsed)
      setDraft(buildDraftFromPolicy(updated))
      onKBChanged()
      setBanner({
        tone: 'success',
        title: `Policy-as-Code 策略已导入生效（${file.name}）`,
        detail: `模式：${updated.mode}，Conformal α=${(updated.conformal_risk_alpha ?? 0.05).toFixed(3)}，RootGuard 阈值=${updated.cross_session_budget_limit ?? 3}。`,
      })
    } catch (err) {
      setBanner({
        tone: 'error',
        title: '导入策略 JSON 失败',
        detail: err instanceof Error ? err.message : '请检查 JSON 格式是否符合 PrismGuard 策略规范。',
      })
    } finally {
      setIsSavingPolicy(false)
    }
  }

  const rightViewMeta: Record<typeof rightView, string> = {
    kb: '统一规则目录 · 自定义词条与 YAML 规则包解析项合并检索、并行生效',
    public_entities: '公开实体白名单 · 0.08ms Trie 防误杀',
    audit: '本地脱敏留痕 · 零商密明文落盘',
  }

  const viewToggle = (
    <div
      data-testid="policy-right-tab-bar"
      className="shrink-0 min-h-[46px] lg:h-[46px] px-4 py-1.5 lg:py-0 bg-white border-b border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2"
    >
      <div className="flex items-center gap-2 min-w-0 overflow-x-auto">
        <button
          type="button"
          data-testid="btn-toggle-policy-sidebar"
          onClick={() => setSidebarCollapsed((v) => !v)}
          title={sidebarCollapsed ? '展开左侧策略配置栏' : '收起左侧策略栏（右侧全宽查看）'}
          aria-label={sidebarCollapsed ? '展开左侧策略栏' : '收起左侧策略栏'}
          className="hidden lg:inline-flex h-7 px-2 rounded-[4px] border border-[#E4E7EC] bg-white hover:bg-[#F6F8FA] text-[#475467] hover:text-[#111827] text-[12px] font-medium items-center gap-1.5 shrink-0 transition-colors"
        >
          {sidebarCollapsed ? (
            <>
              <PanelLeftOpen className="w-3.5 h-3.5 text-[#1B4FD8]" />
              <span>展开策略栏</span>
            </>
          ) : (
            <PanelLeftClose className="w-3.5 h-3.5" />
          )}
        </button>

        <div className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] p-0.5 text-[12px] shrink-0">
          <button
            type="button"
            data-testid="policy-right-tab-kb"
            onClick={() => setRightView('kb')}
            className={`h-6 px-2.5 rounded-[3px] font-medium transition-colors whitespace-nowrap ${
              rightView === 'kb'
                ? 'bg-white text-[#1B4FD8] border border-[#D0D5DD]'
                : 'text-[#475467] hover:text-[#111827] border border-transparent'
            }`}
          >
            规则词库
          </button>
          <button
            type="button"
            data-testid="policy-right-tab-public"
            onClick={() => setRightView('public_entities')}
            className={`h-6 px-2.5 rounded-[3px] font-medium transition-colors whitespace-nowrap ${
              rightView === 'public_entities'
                ? 'bg-white text-[#0F766E] border border-[#D0D5DD]'
                : 'text-[#475467] hover:text-[#111827] border border-transparent'
            }`}
          >
            公开白名单
          </button>
          <button
            type="button"
            data-testid="policy-right-tab-audit"
            onClick={() => setRightView('audit')}
            className={`h-6 px-2.5 rounded-[3px] font-medium transition-colors whitespace-nowrap ${
              rightView === 'audit'
                ? 'bg-white text-[#1B4FD8] border border-[#D0D5DD]'
                : 'text-[#475467] hover:text-[#111827] border border-transparent'
            }`}
          >
            脱敏审计
          </button>
        </div>
      </div>
      <span className="text-[12px] text-[#667085] truncate">{rightViewMeta[rightView]}</span>
    </div>
  )

  return (
    <div className="bg-white text-[#111827] lg:h-[calc(100vh-52px)] lg:overflow-hidden">
      <div className="h-full flex flex-col max-w-[1360px] mx-auto px-4 sm:px-6 lg:px-8 py-4 lg:overflow-hidden">
        {/* Top Studio Header Bar */}
        <header className="shrink-0 pb-3 border-b border-[#E4E7EC] flex flex-wrap items-end justify-between gap-4">
          <div className="max-w-4xl">
            <h1 className="text-[19px] font-semibold tracking-[-0.015em] text-[#111827] leading-tight">
              企业敏感资产知识库与策略工作室
            </h1>
            <p className="text-[12.5px] text-[#475467] mt-1 leading-snug">
              增删词条或批量导入客户与工艺清单后，SQLite WAL 持久化并驱动 L1 自动机与 L2 本地 int8 ONNX 语义索引原子重建，免重训毫秒级热生效。
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-[12px] text-[#475467] shrink-0">
            <div className="flex items-baseline gap-1.5">
              <span>当前词条</span>
              {kbAuthRequired ? (
                <button
                  type="button"
                  onClick={() => emitAuthRequired('读取企业敏感资产词库需要管理员令牌')}
                  className="inline-flex items-center gap-1 font-mono text-[12px] font-medium text-[#C81E1E] underline"
                >
                  <Lock className="w-3 h-3" />
                  需鉴权
                </button>
              ) : (
                <span className="font-mono tabular-nums text-[15px] font-semibold text-[#111827]">
                  {allEntries.length}
                </span>
              )}
            </div>
            <span className="h-3.5 w-px bg-[#E4E7EC]" aria-hidden="true" />
            <div className="flex items-baseline gap-1.5">
              <span>最近重建</span>
              <span className="font-mono tabular-nums text-[13px] font-medium text-[#111827]">
                {lastReload ? formatMs(lastReload.total_reload_ms) : '待触发'}
              </span>
            </div>
          </div>
        </header>

        {/* Crisp Status / Confirmation Strip */}
        {banner && (
          <div
            role="status"
            className={`shrink-0 mt-2.5 px-4 py-2 border flex items-start justify-between gap-3 ${
              banner.tone === 'success'
                ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#14532D]'
                : 'bg-[#FEF2F2] border-[#FECACA] text-[#991B1B]'
            }`}
          >
            <div className="flex items-start gap-2.5 min-w-0">
              {banner.tone === 'success' ? (
                <CheckCircle2 className="w-4 h-4 text-[#15803D] shrink-0 mt-0.5" />
              ) : (
                <AlertCircle className="w-4 h-4 text-[#C81E1E] shrink-0 mt-0.5" />
              )}
              <div className="min-w-0 space-y-1">
                <div className="text-[13px] font-medium leading-snug">{banner.title}</div>
                {banner.detail && (
                  <div className="text-[12px] font-mono tabular-nums leading-snug">
                    {banner.detail}
                  </div>
                )}
                {kbAuthRequired && banner.tone === 'error' && (
                  <button
                    type="button"
                    onClick={() => emitAuthRequired('管理敏感资产词库与策略需要管理员令牌')}
                    className="mt-1 h-7 px-2.5 rounded bg-[#C81E1E] hover:bg-[#991B1B] text-white text-[12px] font-medium inline-flex items-center gap-1"
                  >
                    <Lock className="w-3 h-3" />
                    <span>输入管理令牌解锁</span>
                  </button>
                )}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setBanner(null)}
              aria-label="关闭通知"
              className="p-0.5 text-[#475467] hover:text-[#111827] transition-colors shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* Main 2-Column Resizable & Collapsible Cleanroom Studio */}
        <div
          ref={splitContainerRef}
          style={{ '--policy-sidebar-w': `${sidebarWidth}px` } as CSSProperties}
          className="mt-3 flex-1 min-h-0 flex flex-col lg:flex-row border border-[#E4E7EC] bg-white overflow-hidden"
        >
          {/* Left Column: Dedicated Policy & Engine Controls Sidebar */}
          {!sidebarCollapsed && (
            <aside
              data-testid="policy-left-sidebar"
              className="w-full lg:w-[var(--policy-sidebar-w)] lg:shrink-0 lg:h-full min-h-0 flex flex-col bg-[#F6F8FA] border-b lg:border-b-0 border-[#E4E7EC]"
            >
            <div className="shrink-0 h-[46px] px-4 bg-white border-b border-[#E4E7EC] flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[#111827]">
                <SlidersHorizontal className="w-3.5 h-3.5 text-[#1B4FD8] shrink-0" />
                <span>引擎与风控策略</span>
              </div>
              {isPolicyDirty && (
                <span
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-[#B45309]"
                  aria-label="有未保存修改"
                >
                  <span className="w-1.5 h-1.5 rounded-full bg-[#D97706] shrink-0" />
                  <span>未保存</span>
                </span>
              )}
            </div>

            <div className="flex-1 min-h-0 lg:overflow-y-auto divide-y divide-[#E4E7EC]">
              {policy && onPolicyChange && (
                <PolicyControlsPanel
                  draft={draft}
                  isDirty={isPolicyDirty}
                  engineStatus={engineStatus}
                  conformalCalibration={conformalCal}
                  privacyBudgetStatus={budgetStatus}
                  onChange={handleDraftPatch}
                />
              )}
            </div>

            {policy && onPolicyChange && (
              <div className="shrink-0 border-t border-[#E4E7EC] bg-white px-4 py-2.5 space-y-2">
                <div className="flex items-center gap-2">
                  {isPolicyDirty && (
                    <button
                      type="button"
                      disabled={isSavingPolicy}
                      onClick={handleRevertPolicy}
                      className="h-8 px-3 rounded-[4px] bg-white hover:bg-[#F9FAFB] text-[#344054] border border-[#D0D5DD] text-[12.5px] font-medium transition-colors disabled:opacity-50"
                    >
                      还原修改
                    </button>
                  )}
                  <button
                    type="button"
                    data-testid="btn-apply-policy"
                    disabled={isSavingPolicy}
                    onClick={() => void handleApplyPolicy()}
                    className={`flex-1 h-8 px-3 rounded-[4px] text-[13px] font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30 disabled:opacity-50 ${
                      isPolicyDirty
                        ? 'bg-[#1B4FD8] hover:bg-[#1641B3] text-white'
                        : 'bg-white hover:bg-[#F9FAFB] text-[#344054] border border-[#D0D5DD]'
                    }`}
                  >
                    {isSavingPolicy ? '正在写入策略...' : isPolicyDirty ? '保存并热生效' : '策略已生效'}
                  </button>
                </div>

                {/* Quiet Policy-as-Code JSON Export / Import Links */}
                <div className="flex items-center justify-between gap-2 pt-1 border-t border-[#F0F2F5] text-[12px]">
                  <span className="text-[#667085]">策略快照 (JSON)</span>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      data-testid="btn-export-policy-json"
                      onClick={() => void handleExportPolicyAsCode()}
                      className="text-[#475467] hover:text-[#1B4FD8] font-medium inline-flex items-center gap-1 transition-colors"
                    >
                      <Download className="w-3 h-3" />
                      <span>导出</span>
                    </button>
                    <label className="text-[#475467] hover:text-[#1B4FD8] font-medium inline-flex items-center gap-1 cursor-pointer transition-colors">
                      <Upload className="w-3 h-3" />
                      <span>导入</span>
                      <input
                        type="file"
                        data-testid="input-import-policy-json"
                        accept=".json,application/json"
                        className="sr-only"
                        onChange={(e) => {
                          const f = e.target.files?.[0]
                          if (f) void handleImportPolicyAsCode(f)
                          e.target.value = ''
                        }}
                      />
                    </label>
                  </div>
                </div>
              </div>
            )}
          </aside>
          )}

          {/* Draggable Vertical Splitter Handle (Desktop >= 1024px) */}
          {!sidebarCollapsed && (
            <div
              role="separator"
              aria-orientation="vertical"
              aria-label="左右拖动调整策略栏宽度（双击恢复默认宽度）"
              aria-valuenow={sidebarWidth}
              aria-valuemin={290}
              aria-valuemax={560}
              tabIndex={0}
              data-testid="policy-sidebar-resizer"
              title="左右拖动调整策略栏宽度，双击恢复默认 380px"
              onMouseDown={(ev) => {
                ev.preventDefault()
                setIsResizingSidebar(true)
              }}
              onDoubleClick={() => setSidebarWidth(380)}
              onKeyDown={(ev) => {
                if (ev.key === 'ArrowLeft') {
                  ev.preventDefault()
                  setSidebarWidth((w) => Math.max(290, w - 20))
                } else if (ev.key === 'ArrowRight') {
                  ev.preventDefault()
                  setSidebarWidth((w) => Math.min(560, w + 20))
                } else if (ev.key === 'Home') {
                  ev.preventDefault()
                  setSidebarWidth(290)
                } else if (ev.key === 'End') {
                  ev.preventDefault()
                  setSidebarWidth(520)
                }
              }}
              className="hidden lg:flex relative w-2 -mx-[3px] z-20 cursor-col-resize select-none items-center justify-center group focus:outline-none"
            >
              <span
                className={`h-full w-[2px] origin-center transition-[transform,background-color] duration-150 ${
                  isResizingSidebar
                    ? 'scale-x-100 bg-[#1B4FD8]'
                    : 'scale-x-50 bg-[#E4E7EC] group-hover:scale-x-100 group-hover:bg-[#1B4FD8]'
                }`}
              />
              <span
                aria-hidden="true"
                className={`absolute h-9 w-[3px] rounded-full transition-colors ${
                  isResizingSidebar
                    ? 'bg-[#1B4FD8]'
                    : 'bg-[#CBD5E1] group-hover:bg-[#1B4FD8]'
                }`}
              />
            </div>
          )}

          {/* Right Column: Fixed View Switcher Bar + Active Sub-View */}
          <section className="flex-1 flex flex-col min-w-0 min-h-0 lg:h-full bg-white overflow-hidden">
            {viewToggle}
            <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
              {rightView === 'kb' ? (
                <KbAssetDirectory
                  entries={allEntries}
                  rulePackSnapshot={rulePackSnapshot}
                  isLoading={isLoadingEntries}
                  isMutating={isMutatingKB}
                  deletingId={deletingId}
                  onDeleteEntry={(entry) => setPendingDeleteEntry(entry)}
                  onOpenImportModal={() => setShowKbImportModal(true)}
                  onOpenYamlStudio={() => setShowYamlStudio(true)}
                />
              ) : rightView === 'public_entities' ? (
                <PublicEntityAllowlistPanel authEpoch={authEpoch} />
              ) : (
                <RedactedAuditLogTable authEpoch={authEpoch} />
              )}
            </div>
          </section>
        </div>
      </div>

      {/* Modal: Unified Add Entry & Batch Import (CSV / JSON / YAML) */}
      {showKbImportModal && (
        <div
          data-testid="kb-import-modal"
          role="dialog"
          aria-modal="true"
          aria-label="新增词条与批量导入规则"
          onClick={() => setShowKbImportModal(false)}
          className="fixed inset-0 z-50 bg-[#0F172A]/60 flex items-center justify-center p-4 animate-backdrop-in"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-[560px] bg-white rounded-[6px] border border-[#D0D5DD] elevation-modal overflow-hidden animate-surface-in"
          >
            <div className="px-5 py-3 border-b border-[#E4E7EC] bg-[#F8FAFC] flex items-center justify-between gap-3">
              <div>
                <h2 className="text-[14px] font-semibold text-[#0F172A]">新增词条与批量导入规则</h2>
                <p className="text-[11.5px] text-[#667085] mt-0.5">
                  支持单条录入、CSV/JSON 词库导入及 YAML 规则包自动解析入库
                </p>
              </div>
              <button
                type="button"
                data-testid="btn-close-kb-import"
                onClick={() => setShowKbImportModal(false)}
                className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] font-medium text-[#344054] inline-flex items-center gap-1 shrink-0"
              >
                <X className="w-3.5 h-3.5" />
                <span>关闭</span>
              </button>
            </div>
            <KbHotReloadPanel
              isMutating={isMutatingKB}
              isUploadingYaml={isUploadingYaml}
              onUploadFile={async (file) => {
                await handleUpload(file)
                setShowKbImportModal(false)
              }}
              onUploadYaml={async (file) => {
                await handleQuickUploadYaml(file)
                setShowKbImportModal(false)
              }}
              onDemoImport={async () => {
                await handleDemoBatchImport()
                setShowKbImportModal(false)
              }}
              onResetKb={async () => {
                setShowKbImportModal(false)
                setPendingResetConfirm(true)
              }}
              onAddEntry={async (payload) => {
                const ok = await handleAddEntry(payload)
                if (ok) setShowKbImportModal(false)
                return ok
              }}
            />
          </div>
        </div>
      )}

      {/* Modal: Declarative YAML Rule Pack Source & Overlay Manager */}
      {showYamlStudio && (
        <div
          data-testid="yaml-studio-modal"
          role="dialog"
          aria-modal="true"
          aria-label="YAML 规则包源码与 Overlay 管理"
          onClick={() => setShowYamlStudio(false)}
          className="fixed inset-0 z-50 bg-[#0F172A]/60 flex items-center justify-center p-4 lg:p-6 animate-backdrop-in"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-[980px] h-[min(84vh,760px)] bg-white rounded-[6px] border border-[#D0D5DD] elevation-modal flex flex-col overflow-hidden animate-surface-in"
          >
            <div className="shrink-0 px-4 py-2.5 border-b border-[#E4E7EC] bg-[#F8FAFC] flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-[13.5px] font-semibold text-[#0F172A]">
                  YAML 规则包源码与 Overlay 管理
                </span>
                <span className="text-[12px] text-[#667085] hidden sm:inline">
                  修改或上传后自动解析并实时同步到「规则词库」目录
                </span>
              </div>
              <button
                type="button"
                data-testid="btn-close-yaml-studio"
                onClick={() => setShowYamlStudio(false)}
                className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] font-medium text-[#344054] inline-flex items-center gap-1"
              >
                <X className="w-3.5 h-3.5" />
                <span>关闭 (Esc)</span>
              </button>
            </div>
            <div className="flex-1 min-h-0 overflow-hidden flex flex-col">
              <RulePackPanel
                authEpoch={authEpoch}
                initialSnapshot={rulePackSnapshot}
                onChanged={(nextSnap) => {
                  setRulePackSnapshot(nextSnap)
                  onKBChanged()
                }}
              />
            </div>
          </div>
        </div>
      )}

      {/* Confirm Modal: Reset KB to defaults (with 1-click JSON backup before reset) */}
      <ConfirmModal
        open={pendingResetConfirm}
        title="确认恢复默认敏感资产词库？"
        description={
          <div className="space-y-2">
            <p>
              此操作将<strong>永久清空所有手动新增与批量导入的企业自定义词条</strong>
              （当前共 <span className="font-mono font-semibold">{allEntries.length}</span> 条），
              并重置为系统出厂默认词库后立即原子重建 L1/L2 索引。
            </p>
            <p className="text-[12px] text-[#667085]">
              建议先点击左下角导出当前词库 JSON 备份文件，再执行重置。
            </p>
          </div>
        }
        confirmLabel="确认重置默认词库"
        busy={isMutatingKB}
        extraAction={
          <button
            type="button"
            data-testid="btn-export-kb-json"
            disabled={allEntries.length === 0}
            onClick={handleExportCurrentKbJson}
            className="h-8 px-2.5 rounded-[5px] bg-[#EFF4FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#1B4FD8] text-[12px] font-medium inline-flex items-center gap-1.5 disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            <span>先导出当前词库 JSON</span>
          </button>
        }
        onConfirm={() => void executeReset()}
        onCancel={() => setPendingResetConfirm(false)}
      />

      {/* Confirm Modal: Delete single KB entry */}
      <ConfirmModal
        open={Boolean(pendingDeleteEntry)}
        title="确认删除该敏感资产词条？"
        description={
          pendingDeleteEntry ? (
            <div className="space-y-2">
              <p>删除后将立即触发 L1/L2 索引热重建，该词条将不再匹配入口防护规则：</p>
              <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E4E7EC] text-[12px] space-y-1">
                <div className="font-mono text-[#667085]">
                  ID: {pendingDeleteEntry.id} · 分类: {pendingDeleteEntry.category}
                </div>
                <div className="font-medium text-[#111827] break-words">
                  「{pendingDeleteEntry.text}」
                </div>
              </div>
            </div>
          ) : null
        }
        confirmLabel="确认删除并重建索引"
        busy={Boolean(deletingId)}
        onConfirm={() => void executeDeleteEntry()}
        onCancel={() => setPendingDeleteEntry(null)}
      />
    </div>
  )
}

export default PolicyHubPage
