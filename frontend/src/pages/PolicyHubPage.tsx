import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  SlidersHorizontal,
  Upload,
  X,
  Zap,
} from 'lucide-react'
import {
  createKbEntry,
  deleteKbEntry,
  fetchEnginesStatus,
  fetchKbEntries,
  resetKb,
  uploadKbFile,
} from '../api/client'
import { EnginesStatusResponse, KBEntry, KBReloadStats, PolicyConfig } from '../types'
import { KbAssetDirectory } from '../components/policy/KbAssetDirectory'
import { KbHotReloadPanel } from '../components/policy/KbHotReloadPanel'
import {
  PolicyControlsPanel,
  PolicyDraftState,
} from '../components/policy/PolicyControlsPanel'
import { RedactedAuditLogTable } from '../components/policy/RedactedAuditLogTable'
import { DEMO_CSV_LINES, formatMs, StatusBanner } from '../components/policy/constants'

export interface PolicyHubPageProps {
  policy?: PolicyConfig | null
  onPolicyChange?: (patch: Partial<PolicyConfig>) => Promise<void>
  onKBChanged: () => void
}

function buildDraftFromPolicy(policy?: PolicyConfig | null): PolicyDraftState {
  return {
    l2Enabled: policy?.l2_enabled ?? true,
    blockSim: policy?.l2_block_sim_threshold ?? 0.56,
    cloakSim: policy?.l2_cloak_sim_threshold ?? 0.54,
    publicAlpha: policy?.l2_public_alpha ?? 1.0,
    entropyGuard: policy?.entropy_secret_guard ?? true,
    ossNer: policy?.oss_ner_backend ?? 'builtin_zero_shot',
    arbiterMode: policy?.arbiter_mode ?? 'deterministic_local',
    numericProfile: policy?.numeric_cloak_profile ?? 'auto_intent',
    imageGuard: policy?.multimodal_image_guard ?? 'audit',
  }
}

export function PolicyHubPage({ policy, onPolicyChange, onKBChanged }: PolicyHubPageProps) {
  const [allEntries, setAllEntries] = useState<KBEntry[]>([])
  const [isLoadingEntries, setIsLoadingEntries] = useState(true)
  const [isMutatingKB, setIsMutatingKB] = useState(false)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [lastReload, setLastReload] = useState<KBReloadStats | null>(null)
  const [banner, setBanner] = useState<StatusBanner | null>(null)

  const [draft, setDraft] = useState<PolicyDraftState>(() => buildDraftFromPolicy(policy))
  const [isSavingPolicy, setIsSavingPolicy] = useState(false)
  const [leftTab, setLeftTab] = useState<'policy' | 'kb'>('policy')
  const [rightView, setRightView] = useState<'kb' | 'audit'>('kb')
  const [engineStatus, setEngineStatus] = useState<EnginesStatusResponse | null>(null)

  useEffect(() => {
    if (!policy) return
    setDraft(buildDraftFromPolicy(policy))
  }, [
    policy?.l2_enabled,
    policy?.l2_block_sim_threshold,
    policy?.l2_cloak_sim_threshold,
    policy?.l2_public_alpha,
    policy?.entropy_secret_guard,
    policy?.oss_ner_backend,
    policy?.arbiter_mode,
    policy?.numeric_cloak_profile,
    policy?.multimodal_image_guard,
  ])

  const loadEntries = useCallback(async () => {
    setIsLoadingEntries(true)
    try {
      const entries = await fetchKbEntries()
      setAllEntries(entries)
    } catch {
      setBanner({
        tone: 'error',
        title: '无法读取知识库词条',
        detail: '请确认网关后端服务运行正常（若已启用管理令牌请配置 X-PrismGuard-Admin-Token），然后重试。',
      })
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
    return () => {
      cancelled = true
    }
  }, [loadEntries])

  const isPolicyDirty = useMemo(() => {
    if (!policy) return false
    return (
      draft.l2Enabled !== policy.l2_enabled ||
      Math.abs(draft.blockSim - policy.l2_block_sim_threshold) > 1e-4 ||
      Math.abs(draft.cloakSim - policy.l2_cloak_sim_threshold) > 1e-4 ||
      Math.abs(draft.publicAlpha - policy.l2_public_alpha) > 1e-4 ||
      draft.entropyGuard !== (policy.entropy_secret_guard ?? true) ||
      draft.ossNer !== (policy.oss_ner_backend ?? 'builtin_zero_shot') ||
      draft.arbiterMode !== (policy.arbiter_mode ?? 'deterministic_local') ||
      draft.numericProfile !== (policy.numeric_cloak_profile ?? 'auto_intent') ||
      draft.imageGuard !== (policy.multimodal_image_guard ?? 'audit')
    )
  }, [policy, draft])

  const handleDraftPatch = useCallback((patch: Partial<PolicyDraftState>) => {
    setDraft((prev) => ({ ...prev, ...patch }))
  }, [])

  const handleRevertPolicy = () => {
    if (!policy) return
    setDraft(buildDraftFromPolicy(policy))
  }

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

  const handleReset = async () => {
    setIsMutatingKB(true)
    try {
      const data = await resetKb()
      setLastReload(data.reload)
      setBanner({
        tone: 'success',
        title: `已恢复默认词库（共 ${data.total} 条资产），重建耗时 ${data.reload.total_reload_ms} ms`,
        detail: `L1 自动机 ${data.reload.l1_reload_ms} ms，L2 向量索引 ${data.reload.l2_reload_ms} ms。`,
      })
      await loadEntries()
      onKBChanged()
    } catch {
      setBanner({
        tone: 'error',
        title: '恢复默认词库失败',
        detail: '无法连接到 /api/kb/reset，请稍后重试。',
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

  const handleDeleteEntry = async (entry: KBEntry) => {
    setDeletingId(entry.id)
    try {
      const data = await deleteKbEntry(entry.id)
      setLastReload(data.reload)
      setBanner({
        tone: 'success',
        title: `已删除词条 ${entry.id}（「${entry.text}」），重建耗时 ${data.reload.total_reload_ms} ms`,
        detail: `索引已同步移除，L1 ${data.reload.l1_reload_ms} ms，L2 ${data.reload.l2_reload_ms} ms。`,
      })
      await loadEntries()
      onKBChanged()
    } catch {
      setBanner({
        tone: 'error',
        title: `删除词条 ${entry.id} 失败`,
        detail: '请刷新资产列表后重试。',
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
        l2_enabled: draft.l2Enabled,
        l2_block_sim_threshold: Number(draft.blockSim.toFixed(2)),
        l2_cloak_sim_threshold: Number(draft.cloakSim.toFixed(2)),
        l2_public_alpha: Number(draft.publicAlpha.toFixed(2)),
        entropy_secret_guard: draft.entropyGuard,
        oss_ner_backend: draft.ossNer,
        arbiter_mode: draft.arbiterMode,
        numeric_cloak_profile: draft.numericProfile,
        multimodal_image_guard: draft.imageGuard,
      })
      setBanner({
        tone: 'success',
        title: '实时引擎策略参数已应用',
        detail: `保形档位：${draft.numericProfile}，开源 NER：${draft.ossNer}，骨架仲裁：${draft.arbiterMode}，L2 ${draft.l2Enabled ? '已启用' : '已停用'}。`,
      })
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

  const viewToggle = (
    <div className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] p-0.5 text-[11.5px]">
      <button
        type="button"
        onClick={() => setRightView('kb')}
        className={`h-6 px-2 rounded-[3px] font-medium transition-colors ${
          rightView === 'kb'
            ? 'bg-white text-[#1B4FD8] border border-[#D0D5DD]'
            : 'text-[#475467] hover:text-[#111827] border border-transparent'
        }`}
      >
        词库目录
      </button>
      <button
        type="button"
        onClick={() => setRightView('audit')}
        className={`h-6 px-2 rounded-[3px] font-medium transition-colors ${
          rightView === 'audit'
            ? 'bg-white text-[#1B4FD8] border border-[#D0D5DD]'
            : 'text-[#475467] hover:text-[#111827] border border-transparent'
        }`}
      >
        脱敏审计
      </button>
    </div>
  )

  return (
    <div className="bg-white text-[#111827] lg:h-[calc(100vh-52px)] lg:overflow-hidden">
      <div className="h-full flex flex-col max-w-[1360px] mx-auto px-6 lg:px-8 py-4 lg:overflow-hidden">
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

          <div className="flex items-center gap-4 text-[12px] text-[#475467] shrink-0">
            <div className="flex items-baseline gap-1.5">
              <span>当前词条</span>
              <span className="font-mono tabular-nums text-[15px] font-semibold text-[#111827]">
                {allEntries.length}
              </span>
            </div>
            <span className="h-3.5 w-px bg-[#E4E7EC]" aria-hidden="true" />
            <div className="flex items-baseline gap-1.5">
              <span>最近重建</span>
              <span className="font-mono tabular-nums text-[13px] font-medium text-[#111827]">
                {lastReload ? formatMs(lastReload.total_reload_ms) : '待触发'}
              </span>
            </div>
            <span className="h-3.5 w-px bg-[#E4E7EC]" aria-hidden="true" />
            <button
              type="button"
              data-testid="btn-demo-import"
              disabled={isMutatingKB}
              onClick={() => void handleDemoBatchImport()}
              className="h-7 px-2.5 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] disabled:opacity-50 text-white text-[12px] font-medium inline-flex items-center gap-1.5 transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30"
            >
              <Zap className="w-3.5 h-3.5 shrink-0" />
              <span>一键导入仿真词条</span>
            </button>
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
              <div className="min-w-0">
                <div className="text-[13px] font-medium leading-snug">{banner.title}</div>
                {banner.detail && (
                  <div className="text-[12px] mt-0.5 font-mono tabular-nums leading-snug">
                    {banner.detail}
                  </div>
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

        {/* Main 2-Column Exact-Viewport Cleanroom Studio */}
        <div className="mt-3 flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-[minmax(360px,34%)_minmax(0,1fr)] border border-[#E4E7EC] bg-white overflow-hidden">
          {/* Left Column: Policy & KB Import Studio Controls */}
          <aside className="lg:h-full min-h-0 flex flex-col bg-[#F6F8FA] border-b lg:border-b-0 lg:border-r border-[#E4E7EC]">
            <div className="shrink-0 px-3 pt-2.5 pb-2 bg-white border-b border-[#E4E7EC] flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setLeftTab('policy')}
                className={`flex-1 h-7 px-2.5 rounded-[4px] text-[12px] font-medium transition-colors flex items-center justify-center gap-1.5 ${
                  leftTab === 'policy'
                    ? 'bg-[#EEF2FF] text-[#1B4FD8] border border-[#C7D7FE]'
                    : 'bg-white text-[#475467] border border-transparent hover:bg-[#F6F8FA] hover:text-[#111827]'
                }`}
              >
                <SlidersHorizontal className="w-3.5 h-3.5 shrink-0" />
                <span>分层引擎与策略</span>
                {isPolicyDirty && (
                  <span
                    className="w-1.5 h-1.5 rounded-full bg-[#D97706] shrink-0"
                    aria-label="有未保存修改"
                  />
                )}
              </button>
              <button
                type="button"
                onClick={() => setLeftTab('kb')}
                className={`flex-1 h-7 px-2.5 rounded-[4px] text-[12px] font-medium transition-colors flex items-center justify-center gap-1.5 ${
                  leftTab === 'kb'
                    ? 'bg-[#EEF2FF] text-[#1B4FD8] border border-[#C7D7FE]'
                    : 'bg-white text-[#475467] border border-transparent hover:bg-[#F6F8FA] hover:text-[#111827]'
                }`}
              >
                <Upload className="w-3.5 h-3.5 shrink-0" />
                <span>热更新导入与新增</span>
              </button>
            </div>

            <div className="flex-1 min-h-0 lg:overflow-y-auto divide-y divide-[#E4E7EC]">
              {leftTab === 'kb' && (
                <KbHotReloadPanel
                  isMutating={isMutatingKB}
                  onDemoBatchImport={handleDemoBatchImport}
                  onUploadFile={handleUpload}
                  onResetKb={handleReset}
                  onAddEntry={handleAddEntry}
                />
              )}

              {leftTab === 'policy' && policy && onPolicyChange && (
                <PolicyControlsPanel
                  draft={draft}
                  isDirty={isPolicyDirty}
                  engineStatus={engineStatus}
                  onChange={handleDraftPatch}
                />
              )}
            </div>

            {leftTab === 'policy' && policy && onPolicyChange && (
              <div className="shrink-0 border-t border-[#E4E7EC] bg-white px-4 py-2.5 flex items-center gap-2">
                <button
                  type="button"
                  disabled={!isPolicyDirty || isSavingPolicy}
                  onClick={handleRevertPolicy}
                  className={`h-8 px-3 rounded-[4px] text-[12.5px] font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/25 ${
                    isPolicyDirty && !isSavingPolicy
                      ? 'bg-white hover:bg-[#F9FAFB] text-[#344054] border border-[#D0D5DD] cursor-pointer'
                      : 'bg-[#F3F4F6] text-[#667085] border border-[#E4E7EC] cursor-not-allowed'
                  }`}
                >
                  还原修改
                </button>
                <button
                  type="button"
                  disabled={isSavingPolicy}
                  onClick={() => void handleApplyPolicy()}
                  className={`flex-1 h-8 px-3 rounded-[4px] text-[13px] font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30 disabled:opacity-50 ${
                    isPolicyDirty
                      ? 'bg-[#1B4FD8] hover:bg-[#1641B3] text-white'
                      : 'bg-white hover:bg-[#F9FAFB] text-[#111827] border border-[#D0D5DD]'
                  }`}
                >
                  {isSavingPolicy ? '正在写入策略...' : '应用策略参数'}
                </button>
              </div>
            )}
          </aside>

          {/* Right Column: KB Asset Directory (Default) or Redacted Audit Log Table */}
          <section className="flex flex-col min-w-0 min-h-0 lg:h-full bg-white overflow-hidden">
            {rightView === 'kb' ? (
              <KbAssetDirectory
                entries={allEntries}
                isLoading={isLoadingEntries}
                isMutating={isMutatingKB}
                deletingId={deletingId}
                onDeleteEntry={(entry) => void handleDeleteEntry(entry)}
                headerExtra={viewToggle}
              />
            ) : (
              <RedactedAuditLogTable headerExtra={viewToggle} />
            )}
          </section>
        </div>
      </div>
    </div>
  )
}

export default PolicyHubPage
