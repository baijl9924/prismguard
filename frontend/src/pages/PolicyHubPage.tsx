import { FormEvent, useCallback, useDeferredValue, useEffect, useMemo, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  Plus,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Trash2,
  Upload,
  X,
  Zap,
} from 'lucide-react'
import {
  KBEntry,
  OssNerBackend,
  ArbiterMode,
  NumericCloakProfile,
  MultimodalImageGuard,
  PolicyConfig,
  EnginesStatusResponse,
} from '../types'

export interface PolicyHubPageProps {
  policy?: PolicyConfig | null
  onPolicyChange?: (patch: Partial<PolicyConfig>) => Promise<void>
  onKBChanged: () => void
}

interface ReloadStats {
  l1_reload_ms: number
  l2_reload_ms: number
  total_reload_ms: number
}

interface StatusBanner {
  tone: 'success' | 'error'
  title: string
  detail?: string
}

interface CategoryMeta {
  key: string
  label: string
  shortLabel: string
  dotColor: string
}

const CATEGORIES: readonly CategoryMeta[] = [
  { key: 'all', label: '全部资产', shortLabel: '全部', dotColor: '#475467' },
  { key: 'process_term', label: 'L1 工艺黑名单', shortLabel: '工艺黑名单', dotColor: '#C81E1E' },
  { key: 'customer_entity', label: 'L1 客户名单', shortLabel: '客户名单', dotColor: '#1B4FD8' },
  { key: 'project_code', label: 'L1 内部项目', shortLabel: '内部项目', dotColor: '#2563EB' },
  { key: 'finance_trigger', label: 'L1 财报触发词', shortLabel: '财报触发词', dotColor: '#4F46E5' },
  { key: 'process_prototype', label: 'L2 工艺原型', shortLabel: '工艺原型', dotColor: '#DC2626' },
  { key: 'sensitive_prototype', label: 'L2 商密原型', shortLabel: '商密原型', dotColor: '#475467' },
  { key: 'public_whitelist', label: 'L2 公开白名单', shortLabel: '公开白名单', dotColor: '#0F766E' },
]

const CATEGORY_MAP = new Map<string, CategoryMeta>(CATEGORIES.map((c) => [c.key, c]))

const MUTABLE_CATEGORIES = CATEGORIES.filter((c) => c.key !== 'all')

const DEMO_CSV_LINES = [
  'category,text,note',
  'customer_entity,马德里伊比利亚光伏控股,仿真批量导入欧洲客户',
  'customer_entity,阿布扎比沙漠之光EPC,仿真批量导入中东客户',
  'process_term,钙钛矿叠层TCO溅射配方,仿真批量导入前沿工艺配方',
]

function formatMs(value: number | undefined | null): string {
  if (typeof value !== 'number' || Number.isNaN(value)) return '0.00 ms'
  return `${value.toFixed(2)} ms`
}

function clampNumeric(value: number, min: number, max: number): number {
  if (Number.isNaN(value)) return min
  return Math.min(max, Math.max(min, Number(value.toFixed(2))))
}

interface NumericStepperInputProps {
  ariaLabel: string
  value: number
  min: number
  max: number
  step: number
  disabled?: boolean
  onChange: (next: number) => void
}

function NumericStepperInput({
  ariaLabel,
  value,
  min,
  max,
  step,
  disabled,
  onChange,
}: NumericStepperInputProps) {
  const [text, setText] = useState(() => value.toFixed(2))
  const [focused, setFocused] = useState(false)

  useEffect(() => {
    if (!focused) {
      setText(value.toFixed(2))
    }
  }, [value, focused])

  return (
    <input
      type="number"
      aria-label={ariaLabel}
      min={min}
      max={max}
      step={step}
      disabled={disabled}
      value={focused ? text : value.toFixed(2)}
      onFocus={() => {
        setFocused(true)
        setText(value.toFixed(2))
      }}
      onChange={(e) => {
        const raw = e.target.value
        setText(raw)
        const parsed = parseFloat(raw)
        if (!Number.isNaN(parsed) && parsed >= min && parsed <= max) {
          onChange(Number(parsed.toFixed(2)))
        }
      }}
      onBlur={() => {
        setFocused(false)
        const parsed = parseFloat(text)
        const clamped = Number.isNaN(parsed) ? value : clampNumeric(parsed, min, max)
        onChange(clamped)
        setText(clamped.toFixed(2))
      }}
      className="w-[68px] h-7 px-1.5 text-right font-mono tabular-nums text-[12px] text-[#111827] bg-white border border-[#D0D5DD] rounded-[4px] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20 disabled:bg-[#F3F4F6] disabled:text-[#667085]"
    />
  )
}

export function PolicyHubPage({ policy, onPolicyChange, onKBChanged }: PolicyHubPageProps) {
  const [allEntries, setAllEntries] = useState<KBEntry[]>([])
  const [isLoadingEntries, setIsLoadingEntries] = useState(true)
  const [activeCategory, setActiveCategory] = useState<string>('all')
  const [searchQuery, setSearchQuery] = useState('')
  const deferredSearch = useDeferredValue(searchQuery)

  const [newCategory, setNewCategory] = useState('customer_entity')
  const [newText, setNewText] = useState('')
  const [newNote, setNewNote] = useState('')
  const [isMutatingKB, setIsMutatingKB] = useState(false)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [lastReload, setLastReload] = useState<ReloadStats | null>(null)
  const [banner, setBanner] = useState<StatusBanner | null>(null)

  const [draftL2Enabled, setDraftL2Enabled] = useState<boolean>(policy?.l2_enabled ?? true)
  const [draftBlockSim, setDraftBlockSim] = useState<number>(policy?.l2_block_sim_threshold ?? 0.56)
  const [draftCloakSim, setDraftCloakSim] = useState<number>(policy?.l2_cloak_sim_threshold ?? 0.54)
  const [draftPublicAlpha, setDraftPublicAlpha] = useState<number>(policy?.l2_public_alpha ?? 1.0)
  const [draftEntropyGuard, setDraftEntropyGuard] = useState<boolean>(policy?.entropy_secret_guard ?? true)
  const [draftOssNer, setDraftOssNer] = useState<OssNerBackend>(policy?.oss_ner_backend ?? 'builtin_zero_shot')
  const [draftArbiterMode, setDraftArbiterMode] = useState<ArbiterMode>(policy?.arbiter_mode ?? 'deterministic_local')
  const [draftNumericProfile, setDraftNumericProfile] = useState<NumericCloakProfile>(
    policy?.numeric_cloak_profile ?? 'auto_intent',
  )
  const [draftImageGuard, setDraftImageGuard] = useState<MultimodalImageGuard>(
    policy?.multimodal_image_guard ?? 'audit',
  )
  const [isSavingPolicy, setIsSavingPolicy] = useState(false)
  const [leftTab, setLeftTab] = useState<'policy' | 'kb'>('policy')
  const [engineStatus, setEngineStatus] = useState<EnginesStatusResponse | null>(null)

  useEffect(() => {
    if (!policy) return
    setDraftL2Enabled(policy.l2_enabled)
    setDraftBlockSim(policy.l2_block_sim_threshold)
    setDraftCloakSim(policy.l2_cloak_sim_threshold)
    setDraftPublicAlpha(policy.l2_public_alpha)
    setDraftEntropyGuard(policy.entropy_secret_guard ?? true)
    setDraftOssNer(policy.oss_ner_backend ?? 'builtin_zero_shot')
    setDraftArbiterMode(policy.arbiter_mode ?? 'deterministic_local')
    setDraftNumericProfile(policy.numeric_cloak_profile ?? 'auto_intent')
    setDraftImageGuard(policy.multimodal_image_guard ?? 'audit')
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
      const res = await fetch('/api/kb/entries')
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`)
      }
      const data = await res.json()
      setAllEntries(Array.isArray(data.entries) ? data.entries : [])
    } catch {
      setBanner({
        tone: 'error',
        title: '无法读取知识库词条',
        detail: '请确认网关后端服务运行正常，然后重试。',
      })
    } finally {
      setIsLoadingEntries(false)
    }
  }, [])

  useEffect(() => {
    loadEntries()
    let cancelled = false
    fetch('/api/engines/status')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: EnginesStatusResponse | null) => {
        if (!cancelled && data) setEngineStatus(data)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [loadEntries])

  const categoryCounts = useMemo(() => {
    const counts = new Map<string, number>()
    counts.set('all', allEntries.length)
    for (const entry of allEntries) {
      counts.set(entry.category, (counts.get(entry.category) ?? 0) + 1)
    }
    return counts
  }, [allEntries])

  const filteredEntries = useMemo(() => {
    const keyword = deferredSearch.trim().toLowerCase()
    return allEntries.filter((entry) => {
      if (activeCategory !== 'all' && entry.category !== activeCategory) {
        return false
      }
      if (!keyword) return true
      const meta = CATEGORY_MAP.get(entry.category)
      return (
        entry.text.toLowerCase().includes(keyword) ||
        entry.note.toLowerCase().includes(keyword) ||
        entry.id.toLowerCase().includes(keyword) ||
        entry.category.toLowerCase().includes(keyword) ||
        (meta?.label.toLowerCase().includes(keyword) ?? false)
      )
    })
  }, [allEntries, activeCategory, deferredSearch])

  const isPolicyDirty = useMemo(() => {
    if (!policy) return false
    return (
      draftL2Enabled !== policy.l2_enabled ||
      Math.abs(draftBlockSim - policy.l2_block_sim_threshold) > 1e-4 ||
      Math.abs(draftCloakSim - policy.l2_cloak_sim_threshold) > 1e-4 ||
      Math.abs(draftPublicAlpha - policy.l2_public_alpha) > 1e-4 ||
      draftEntropyGuard !== (policy.entropy_secret_guard ?? true) ||
      draftOssNer !== (policy.oss_ner_backend ?? 'builtin_zero_shot') ||
      draftArbiterMode !== (policy.arbiter_mode ?? 'deterministic_local') ||
      draftNumericProfile !== (policy.numeric_cloak_profile ?? 'auto_intent') ||
      draftImageGuard !== (policy.multimodal_image_guard ?? 'audit')
    )
  }, [
    policy,
    draftL2Enabled,
    draftBlockSim,
    draftCloakSim,
    draftPublicAlpha,
    draftEntropyGuard,
    draftOssNer,
    draftArbiterMode,
    draftNumericProfile,
    draftImageGuard,
  ])

  const handleRevertPolicy = () => {
    if (!policy) return
    setDraftL2Enabled(policy.l2_enabled)
    setDraftBlockSim(policy.l2_block_sim_threshold)
    setDraftCloakSim(policy.l2_cloak_sim_threshold)
    setDraftPublicAlpha(policy.l2_public_alpha)
    setDraftEntropyGuard(policy.entropy_secret_guard ?? true)
    setDraftOssNer(policy.oss_ner_backend ?? 'builtin_zero_shot')
    setDraftArbiterMode(policy.arbiter_mode ?? 'deterministic_local')
    setDraftNumericProfile(policy.numeric_cloak_profile ?? 'auto_intent')
    setDraftImageGuard(policy.multimodal_image_guard ?? 'audit')
  }

  const canSubmitNewEntry = newText.trim().length > 0 && !isMutatingKB

  const handleUpload = async (file: File) => {
    setIsMutatingKB(true)
    try {
      const fd = new FormData()
      fd.append('file', file)
      const res = await fetch('/api/kb/upload', { method: 'POST', body: fd })
      if (!res.ok) {
        const errData = await res.json().catch(() => null)
        throw new Error(errData?.detail || `上传失败（HTTP ${res.status}）`)
      }
      const data = await res.json()
      const reload: ReloadStats = data.reload
      setLastReload(reload)
      setBanner({
        tone: 'success',
        title: `批量热更新完成：新增 ${data.added_count} 条资产（共解析 ${data.parsed_count} 条），总重建耗时 ${reload.total_reload_ms} ms`,
        detail: `L1 自动机重建 ${reload.l1_reload_ms} ms，L2 本地向量重编码 ${reload.l2_reload_ms} ms，无需重训模型已即时生效。`,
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
      const res = await fetch('/api/kb/reset', { method: 'POST' })
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`)
      }
      const data = await res.json()
      const reload: ReloadStats = data.reload
      setLastReload(reload)
      setBanner({
        tone: 'success',
        title: `已恢复默认词库（共 ${data.total} 条资产），重建耗时 ${reload.total_reload_ms} ms`,
        detail: `L1 自动机 ${reload.l1_reload_ms} ms，L2 向量索引 ${reload.l2_reload_ms} ms。`,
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

  const handleAddEntry = async (e: FormEvent) => {
    e.preventDefault()
    const trimmed = newText.trim()
    if (!trimmed) return
    setIsMutatingKB(true)
    try {
      const res = await fetch('/api/kb/entries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          category: newCategory,
          text: trimmed,
          note: newNote.trim() || '手动热更新',
        }),
      })
      if (!res.ok) {
        const errData = await res.json().catch(() => null)
        throw new Error(errData?.detail || `写入失败（HTTP ${res.status}）`)
      }
      const data = await res.json()
      const reload: ReloadStats = data.reload
      setLastReload(reload)
      setNewText('')
      setNewNote('')
      setBanner({
        tone: 'success',
        title: `词条已添加并立即生效：「${data.entry.text}」，重建耗时 ${reload.total_reload_ms} ms`,
        detail: `L1 自动机 ${reload.l1_reload_ms} ms，L2 向量编码 ${reload.l2_reload_ms} ms。`,
      })
      await loadEntries()
      onKBChanged()
    } catch (err) {
      setBanner({
        tone: 'error',
        title: '新增词条失败',
        detail: err instanceof Error ? err.message : '请检查输入内容是否与现有词条重复。',
      })
    } finally {
      setIsMutatingKB(false)
    }
  }

  const handleDeleteEntry = async (entry: KBEntry) => {
    setDeletingId(entry.id)
    try {
      const res = await fetch(`/api/kb/entries/${entry.id}`, { method: 'DELETE' })
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`)
      }
      const data = await res.json()
      const reload: ReloadStats = data.reload
      setLastReload(reload)
      setBanner({
        tone: 'success',
        title: `已删除词条 ${entry.id}（「${entry.text}」），重建耗时 ${reload.total_reload_ms} ms`,
        detail: `索引已同步移除，L1 ${reload.l1_reload_ms} ms，L2 ${reload.l2_reload_ms} ms。`,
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
        l2_enabled: draftL2Enabled,
        l2_block_sim_threshold: Number(draftBlockSim.toFixed(2)),
        l2_cloak_sim_threshold: Number(draftCloakSim.toFixed(2)),
        l2_public_alpha: Number(draftPublicAlpha.toFixed(2)),
        entropy_secret_guard: draftEntropyGuard,
        oss_ner_backend: draftOssNer,
        arbiter_mode: draftArbiterMode,
        numeric_cloak_profile: draftNumericProfile,
        multimodal_image_guard: draftImageGuard,
      })
      setBanner({
        tone: 'success',
        title: '实时引擎策略参数已应用',
        detail: `保形档位：${draftNumericProfile}，开源 NER：${draftOssNer}，骨架仲裁：${draftArbiterMode}，L2 ${draftL2Enabled ? '已启用' : '已停用'}。`,
      })
    } catch {
      setBanner({
        tone: 'error',
        title: '策略参数更新失败',
        detail: '无法写入 /api/policy，请检查网关连接状态。',
      })
    } finally {
      setIsSavingPolicy(false)
    }
  }

  const activeCategoryLabel = CATEGORY_MAP.get(activeCategory)?.label ?? '全部资产'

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
              增删词条或批量导入客户与工艺清单后，L1 自动机与 L2 本地 int8 ONNX 语义索引原子重建，免重训毫秒级热生效。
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
              onClick={handleDemoBatchImport}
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

        {/* Main 2-Column Exact-Viewport Cleanroom Studio with Independent Scroll Panes */}
        <div className="mt-3 flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-[minmax(360px,34%)_minmax(0,1fr)] border border-[#E4E7EC] bg-white overflow-hidden">
          {/* Left Column: 2-Tab Cleanroom Studio Controls (All V3 Engine Controls 100% Above Fold) */}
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
                  <span className="w-1.5 h-1.5 rounded-full bg-[#D97706] shrink-0" aria-label="有未保存修改" />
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
                <>
                  {/* Section 1: Sub-second Hot-Reload Import */}
                  <section className="px-4 py-3">
                    <div className="flex items-center justify-between gap-2">
                      <h2 className="text-[13px] font-semibold text-[#111827]">秒级热更新导入</h2>
                      <span className="text-[11.5px] font-mono tabular-nums text-[#667085]">CSV / JSON</span>
                    </div>

                    <div className="mt-2 space-y-2">
                      <button
                        type="button"
                        disabled={isMutatingKB}
                        onClick={handleDemoBatchImport}
                        className="w-full h-8 px-3 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] disabled:opacity-50 text-white text-[12.5px] font-medium flex items-center justify-center gap-1.5 transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30"
                      >
                        <Zap className="w-3.5 h-3.5 shrink-0" />
                        <span>一键导入仿真新客户与工艺</span>
                      </button>

                      <div className="grid grid-cols-2 gap-2">
                        <label className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#F9FAFB] border border-[#D0D5DD] text-[#111827] text-[12px] font-medium flex items-center justify-center gap-1.5 cursor-pointer transition-colors">
                          <Upload className="w-3.5 h-3.5 text-[#475467] shrink-0" />
                          <span>上传 CSV / JSON</span>
                          <input
                            type="file"
                            accept=".csv,.json"
                            disabled={isMutatingKB}
                            className="sr-only"
                            onChange={(e) => {
                              const file = e.target.files?.[0]
                              if (file) {
                                void handleUpload(file)
                              }
                              e.target.value = ''
                            }}
                          />
                        </label>

                        <button
                          type="button"
                          disabled={isMutatingKB}
                          onClick={handleReset}
                          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#FEF2F2] hover:border-[#FECACA] hover:text-[#C81E1E] disabled:opacity-50 border border-[#D0D5DD] text-[#344054] text-[12px] font-medium flex items-center justify-center gap-1.5 transition-colors focus:outline-none focus:ring-2 focus:ring-[#C81E1E]/20"
                        >
                          <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                          <span>恢复默认词库</span>
                        </button>
                      </div>
                    </div>
                  </section>

                  {/* Section 2: Manual Sensitive Term Addition */}
                  <section className="px-4 py-3">
                    <h2 className="text-[13px] font-semibold text-[#111827]">手动新增敏感词条</h2>

                    <form onSubmit={handleAddEntry} className="mt-2 space-y-2">
                      <div className="grid grid-cols-2 gap-2">
                        <div>
                          <label htmlFor="kb-new-category" className="block text-[12px] font-medium text-[#344054] mb-1">
                            资产分类
                          </label>
                          <select
                            id="kb-new-category"
                            value={newCategory}
                            onChange={(e) => setNewCategory(e.target.value)}
                            className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20"
                          >
                            {MUTABLE_CATEGORIES.map((c) => (
                              <option key={c.key} value={c.key}>
                                {c.label}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div>
                          <label htmlFor="kb-new-note" className="block text-[12px] font-medium text-[#344054] mb-1">
                            备注说明
                          </label>
                          <input
                            id="kb-new-note"
                            type="text"
                            value={newNote}
                            onChange={(e) => setNewNote(e.target.value)}
                            placeholder="可选，来源或原因"
                            className="w-full h-8 px-2.5 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] placeholder:text-[#667085] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20"
                          />
                        </div>
                      </div>

                      <div>
                        <label htmlFor="kb-new-text" className="block text-[12px] font-medium text-[#344054] mb-1">
                          词条或语义原型
                        </label>
                        <input
                          id="kb-new-text"
                          type="text"
                          value={newText}
                          onChange={(e) => setNewText(e.target.value)}
                          placeholder="例如：阿布扎比新能集团、TOPCon 钝化配方"
                          className="w-full h-8 px-2.5 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] placeholder:text-[#667085] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20"
                        />
                      </div>

                      <div>
                        <button
                          type="submit"
                          disabled={!canSubmitNewEntry}
                          className={`w-full h-8 px-3 rounded-[4px] text-[12.5px] font-medium flex items-center justify-center gap-1.5 transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30 ${
                            canSubmitNewEntry
                              ? 'bg-[#1B4FD8] hover:bg-[#1641B3] text-white border border-[#1B4FD8] cursor-pointer'
                              : 'bg-[#EAECF0] text-[#667085] border border-[#D0D5DD] cursor-not-allowed'
                          }`}
                        >
                          <Plus className="w-3.5 h-3.5 shrink-0" />
                          <span>添加并立即生效</span>
                        </button>
                        {!newText.trim() && (
                          <p className="mt-1 text-[11.5px] text-[#667085]">填写词条内容后启用提交</p>
                        )}
                      </div>
                    </form>
                  </section>
                </>
              )}

              {/* Policy & V3.0 Layered Engine Controls (Default Visible Above Fold) */}
              {leftTab === 'policy' && policy && onPolicyChange && (
                <section className="px-4 py-3">
                  <div className="flex items-center justify-between gap-2">
                    <h2 className="text-[13px] font-semibold text-[#111827]">
                      V3.3 分层检测与保形策略
                    </h2>
                    {isPolicyDirty && (
                      <span className="text-[11px] font-medium text-[#92400E] bg-[#FFFBEB] border border-[#FDE68A] px-1.5 py-0.5 rounded-[3px] leading-none">
                        未保存
                      </span>
                    )}
                  </div>

                  <div className="mt-2.5 space-y-2.5">
                    {/* V3.0 L0 Hard-Lock Entropy Guard */}
                    <div className="flex items-center justify-between gap-3 py-1.5 px-2.5 bg-white border border-[#E4E7EC] rounded-[4px]">
                      <div className="min-w-0">
                        <div className="text-[12px] font-medium text-[#111827] leading-tight">
                          L0 确定性硬锁与高熵守卫
                        </div>
                        <div className="text-[11px] text-[#667085] leading-tight mt-0.5">
                          PEM/DSN/JWT + Shannon 熵 + Luhn/GB11643
                        </div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={draftEntropyGuard}
                        aria-label="切换 L0 高熵密钥硬锁"
                        onClick={() => setDraftEntropyGuard((prev) => !prev)}
                        className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors ${
                          draftEntropyGuard
                            ? 'bg-[#1B4FD8] border-[#1B4FD8]'
                            : 'bg-[#D0D5DD] border-[#D0D5DD]'
                        }`}
                      >
                        <span
                          className={`inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform ${
                            draftEntropyGuard ? 'translate-x-[18px]' : 'translate-x-[2px]'
                          }`}
                        />
                      </button>
                    </div>

                    {/* V3.0 Pluggable Open-Source NER Selector */}
                    <div>
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <label htmlFor="select-oss-ner" className="text-[12px] font-medium text-[#344054]">
                          开源零样本实体引擎 <span className="font-mono text-[#667085] font-normal">oss_ner</span>
                        </label>
                        {engineStatus && (
                          <span
                            className={`text-[11px] font-mono ${
                              draftOssNer === 'off'
                                ? 'text-[#667085]'
                                : engineStatus.oss_ner.backends[draftOssNer]?.available
                                  ? 'text-[#0F766E]'
                                  : 'text-[#B45309]'
                            }`}
                          >
                            {(() => {
                              const b = engineStatus.oss_ner.backends[draftOssNer]
                              if (draftOssNer === 'off') return '已关闭'
                              if (!b) return ''
                              return b.available ? '已就绪' : '需下载权重·自动回退'
                            })()}
                          </span>
                        )}
                      </div>
                      <select
                        id="select-oss-ner"
                        value={draftOssNer}
                        onChange={(e) => setDraftOssNer(e.target.value as OssNerBackend)}
                        className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
                      >
                        <option value="builtin_zero_shot">内置零样本 NER（默认 · &lt;2ms 零权重）</option>
                        <option value="presidio">
                          Microsoft Presidio{' '}
                          {engineStatus?.oss_ner.backends.presidio?.version
                            ? `v${engineStatus.oss_ner.backends.presidio.version}（已就绪）`
                            : engineStatus?.oss_ner.backends.presidio?.available
                              ? '（已就绪）'
                              : '（可选安装）'}
                        </option>
                        <option value="gliner_onnx">
                          GLiNER-PII ONNX{' '}
                          {engineStatus?.oss_ner.backends.gliner_onnx?.available
                            ? '（权重就绪）'
                            : '（需下载权重·自动回退）'}
                        </option>
                        <option value="off">关闭开源零样本 NER</option>
                      </select>
                    </div>

                    {/* V3.0 Monotonic Skeleton Arbiter Selector */}
                    <div>
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <label htmlFor="select-arbiter-mode" className="text-[12px] font-medium text-[#344054]">
                          单调安全骨架仲裁 <span className="font-mono text-[#667085] font-normal">arbiter</span>
                        </label>
                        <span
                          className={`text-[11px] font-medium ${
                            draftArbiterMode === 'off' ? 'text-[#667085]' : 'text-[#15803D]'
                          }`}
                        >
                          {draftArbiterMode === 'off'
                            ? '已关闭'
                            : draftArbiterMode === 'llm_skeleton'
                              ? '仅发脱敏骨架'
                              : '0字节外发'}
                        </span>
                      </div>
                      <select
                        id="select-arbiter-mode"
                        value={draftArbiterMode}
                        onChange={(e) => setDraftArbiterMode(e.target.value as ArbiterMode)}
                        className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
                      >
                        <option value="deterministic_local">本地确定性骨架仲裁（默认 · &lt;1ms 零外发）</option>
                        <option value="llm_skeleton">云端骨架 AI 仲裁（严禁降级/解封硬锁）</option>
                        <option value="off">关闭骨架仲裁</option>
                      </select>
                    </div>

                    {/* V3.1 Semantic-Preserving Financial Cloaking Profile */}
                    <div>
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <label htmlFor="select-numeric-profile" className="text-[12px] font-medium text-[#344054]">
                          数值保形与量级档位 <span className="font-mono text-[#667085] font-normal">numeric</span>
                        </label>
                        <span
                          className={`text-[11px] font-medium ${
                            draftNumericProfile === 'tier_symbolic'
                              ? 'text-[#0F766E]'
                              : draftNumericProfile === 'wide_anonymous'
                                ? 'text-[#475467]'
                                : 'text-[#1B4FD8]'
                          }`}
                        >
                          {draftNumericProfile === 'auto_intent'
                            ? '汇报自动同量级'
                            : draftNumericProfile === 'same_magnitude'
                              ? '不跨量级台阶'
                              : draftNumericProfile === 'tier_symbolic'
                                ? '0精确金额出境'
                                : '抗差分宽因子'}
                        </span>
                      </div>
                      <select
                        id="select-numeric-profile"
                        data-testid="select-policy-numeric-profile"
                        value={draftNumericProfile}
                        onChange={(e) => setDraftNumericProfile(e.target.value as NumericCloakProfile)}
                        className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
                      >
                        <option value="auto_intent">意图自适应（默认 · 汇报同量级 / 测算宽因子）</option>
                        <option value="same_magnitude">同量级台阶守护（±10–24% 微扰 · 绝不跨百亿台阶）</option>
                        <option value="tier_symbolic">PAPILLON 符号委派（0精确金额出境 · 本地预计算）</option>
                        <option value="wide_anonymous">宽因子强匿名（0.35–2.65× · 最大抗差分保护）</option>
                      </select>
                    </div>

                    {/* V3.2 Multimodal Screenshot / Image Bypass Guard */}
                    <div>
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <label htmlFor="select-image-guard" className="text-[12px] font-medium text-[#344054]">
                          多模态图像防绕过 <span className="font-mono text-[#667085] font-normal">image_guard</span>
                        </label>
                        <span
                          className={`text-[11px] font-medium ${
                            draftImageGuard === 'block'
                              ? 'text-[#C81E1E]'
                              : draftImageGuard === 'audit'
                                ? 'text-[#1B4FD8]'
                                : 'text-[#667085]'
                          }`}
                        >
                          {draftImageGuard === 'block'
                            ? 'Fail-Closed 403'
                            : draftImageGuard === 'audit'
                              ? '审计头标记'
                              : '允许直放'}
                        </span>
                      </div>
                      <select
                        id="select-image-guard"
                        data-testid="select-policy-image-guard"
                        value={draftImageGuard}
                        onChange={(e) => setDraftImageGuard(e.target.value as MultimodalImageGuard)}
                        className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
                      >
                        <option value="audit">审计追踪（默认 · 标记多模态图像外发头并留痕）</option>
                        <option value="block">严控阻断（Fail-Closed · 拦截截图绕过，HTTP 403）</option>
                        <option value="allow">直放图像（跳过图像块门控）</option>
                      </select>
                    </div>

                    {/* L2 Semantic Toggle + Compact Calibrated Sliders */}
                    <div className="pt-2 border-t border-[#E4E7EC] space-y-2.5">
                      <div className="flex items-center justify-between gap-3 py-1.5 px-2.5 bg-white border border-[#E4E7EC] rounded-[4px]">
                        <div className="min-w-0">
                          <div className="text-[12px] font-medium text-[#111827] leading-tight">
                            L2 本地语义引擎
                          </div>
                          <div className="text-[11px] text-[#667085] leading-tight mt-0.5">
                            int8 ONNX 语义改写召回
                          </div>
                        </div>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={draftL2Enabled}
                          aria-label="切换 L2 本地语义引擎"
                          onClick={() => setDraftL2Enabled((prev) => !prev)}
                          className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30 ${
                            draftL2Enabled
                              ? 'bg-[#1B4FD8] border-[#1B4FD8]'
                              : 'bg-[#D0D5DD] border-[#D0D5DD]'
                          }`}
                        >
                          <span
                            className={`inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform ${
                              draftL2Enabled ? 'translate-x-[18px]' : 'translate-x-[2px]'
                            }`}
                          />
                        </button>
                      </div>

                      <div className={`space-y-2 ${draftL2Enabled ? '' : 'opacity-60'}`}>
                        {/* 1. block_sim */}
                        <div>
                          <div className="flex items-center justify-between gap-2 text-[12px]">
                            <label htmlFor="slider-block-sim" className="text-[#344054] font-medium">
                              工艺阻断阈值 <span className="font-mono text-[#667085] font-normal">block_sim</span>
                            </label>
                            <NumericStepperInput
                              ariaLabel="工艺阻断阈值数值"
                              min={0.3}
                              max={0.9}
                              step={0.01}
                              disabled={!draftL2Enabled}
                              value={draftBlockSim}
                              onChange={setDraftBlockSim}
                            />
                          </div>
                          <input
                            id="slider-block-sim"
                            type="range"
                            min={0.3}
                            max={0.9}
                            step={0.01}
                            disabled={!draftL2Enabled}
                            value={draftBlockSim}
                            onChange={(e) => setDraftBlockSim(parseFloat(e.target.value))}
                            className="w-full h-3.5 mt-0.5 accent-[#1B4FD8] cursor-pointer disabled:cursor-not-allowed"
                          />
                          <div className="flex items-center justify-between text-[11px] text-[#667085] tabular-nums">
                            <span>0.30（严）</span>
                            <span className="text-[#475467]">推荐 0.52–0.65</span>
                            <span>0.90（宽）</span>
                          </div>
                        </div>

                        {/* 2. cloak_sim */}
                        <div>
                          <div className="flex items-center justify-between gap-2 text-[12px]">
                            <label htmlFor="slider-cloak-sim" className="text-[#344054] font-medium">
                              商密保形阈值 <span className="font-mono text-[#667085] font-normal">cloak_sim</span>
                            </label>
                            <NumericStepperInput
                              ariaLabel="商密保形阈值数值"
                              min={0.3}
                              max={0.9}
                              step={0.01}
                              disabled={!draftL2Enabled}
                              value={draftCloakSim}
                              onChange={setDraftCloakSim}
                            />
                          </div>
                          <input
                            id="slider-cloak-sim"
                            type="range"
                            min={0.3}
                            max={0.9}
                            step={0.01}
                            disabled={!draftL2Enabled}
                            value={draftCloakSim}
                            onChange={(e) => setDraftCloakSim(parseFloat(e.target.value))}
                            className="w-full h-3.5 mt-0.5 accent-[#1B4FD8] cursor-pointer disabled:cursor-not-allowed"
                          />
                          <div className="flex items-center justify-between text-[11px] text-[#667085] tabular-nums">
                            <span>0.30（严）</span>
                            <span className="text-[#475467]">推荐 0.50–0.62</span>
                            <span>0.90（宽）</span>
                          </div>
                        </div>

                        {/* 3. public_alpha */}
                        <div>
                          <div className="flex items-center justify-between gap-2 text-[12px]">
                            <label htmlFor="slider-public-alpha" className="text-[#344054] font-medium">
                              公开抑制权重 <span className="font-mono text-[#667085] font-normal">public_alpha</span>
                            </label>
                            <NumericStepperInput
                              ariaLabel="公开抑制权重数值"
                              min={0.2}
                              max={1.5}
                              step={0.05}
                              disabled={!draftL2Enabled}
                              value={draftPublicAlpha}
                              onChange={setDraftPublicAlpha}
                            />
                          </div>
                          <input
                            id="slider-public-alpha"
                            type="range"
                            min={0.2}
                            max={1.5}
                            step={0.05}
                            disabled={!draftL2Enabled}
                            value={draftPublicAlpha}
                            onChange={(e) => setDraftPublicAlpha(parseFloat(e.target.value))}
                            className="w-full h-3.5 mt-0.5 accent-[#1B4FD8] cursor-pointer disabled:cursor-not-allowed"
                          />
                          <div className="flex items-center justify-between text-[11px] text-[#667085] tabular-nums">
                            <span>0.20（弱抑制）</span>
                            <span className="text-[#475467]">推荐 0.85–1.10</span>
                            <span>1.50（强抑制）</span>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </section>
              )}
            </div>

            {/* Anchored Bottom Policy Action Footer */}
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
                  onClick={handleApplyPolicy}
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

          {/* Right Column: Searchable KB Asset Directory (Sticky Header + Independent Scroll + Sticky Footer) */}
          <section className="flex flex-col min-w-0 min-h-0 lg:h-full bg-white overflow-hidden">
            {/* Sticky Directory Toolbar: Search + 32px Category Filter Tabs */}
            <div className="shrink-0 sticky top-0 z-20 bg-white border-b border-[#E4E7EC]">
              <div className="px-5 pt-3 pb-2.5 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-baseline gap-2.5">
                  <h2 className="text-[14px] font-semibold text-[#111827]">敏感资产词库目录</h2>
                  <span className="text-[12px] text-[#475467] font-mono tabular-nums">
                    显示 {filteredEntries.length} / {allEntries.length} 条
                  </span>
                </div>

                {/* Inline Keyword Search */}
                <div className="relative w-full sm:w-72">
                  <Search className="w-3.5 h-3.5 text-[#667085] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="搜索词条、备注、分类或 ID"
                    aria-label="搜索敏感资产词条"
                    className="w-full h-8 pl-8 pr-7 rounded-[4px] bg-[#F6F8FA] focus:bg-white border border-[#D0D5DD] focus:border-[#1B4FD8] text-[12.5px] text-[#111827] placeholder:text-[#667085] focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/20 transition-colors"
                  />
                  {searchQuery && (
                    <button
                      type="button"
                      onClick={() => setSearchQuery('')}
                      aria-label="清空搜索"
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-[#667085] hover:text-[#111827] transition-colors"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>

              {/* Clean 32px Underline Category Filter Tabs */}
              <div
                role="tablist"
                aria-label="资产分类筛选"
                className="px-5 flex items-center gap-1 overflow-x-auto"
              >
                {CATEGORIES.map((cat) => {
                  const isActive = activeCategory === cat.key
                  const count = categoryCounts.get(cat.key) ?? 0
                  return (
                    <button
                      key={cat.key}
                      type="button"
                      role="tab"
                      aria-selected={isActive}
                      onClick={() => setActiveCategory(cat.key)}
                      className={`h-8 px-2.5 text-[13px] whitespace-nowrap border-b-2 transition-colors flex items-center gap-1.5 ${
                        isActive
                          ? 'border-[#1B4FD8] text-[#111827] font-medium'
                          : 'border-transparent text-[#475467] hover:text-[#111827]'
                      }`}
                    >
                      <span>{cat.shortLabel}</span>
                      <span
                        className={`text-[12px] font-mono tabular-nums ${
                          isActive ? 'text-[#1B4FD8] font-medium' : 'text-[#667085]'
                        }`}
                      >
                        {count}
                      </span>
                    </button>
                  )
                })}
              </div>
            </div>

            {/* Independently Scrollable Hairline Asset Table with Sticky Header */}
            <div className="flex-1 min-h-0 overflow-y-auto overflow-x-auto">
              <table className="w-full text-left border-separate border-spacing-0">
                <thead className="sticky top-0 z-10 bg-[#F6F8FA]">
                  <tr className="text-[12px] text-[#475467]">
                    <th className="py-2.5 pl-5 pr-3 font-medium w-[92px] border-b border-[#E4E7EC] bg-[#F6F8FA]">
                      ID
                    </th>
                    <th className="py-2.5 px-3 font-medium w-[144px] border-b border-[#E4E7EC] bg-[#F6F8FA]">
                      分类
                    </th>
                    <th className="py-2.5 px-3 font-medium border-b border-[#E4E7EC] bg-[#F6F8FA]">
                      词条或语义原型
                    </th>
                    <th className="py-2.5 px-3 font-medium w-[196px] border-b border-[#E4E7EC] bg-[#F6F8FA]">
                      备注
                    </th>
                    <th className="py-2.5 pl-3 pr-5 font-medium w-[60px] text-right border-b border-[#E4E7EC] bg-[#F6F8FA]">
                      操作
                    </th>
                  </tr>
                </thead>
                <tbody className="text-[13px]">
                  {isLoadingEntries ? (
                    <tr>
                      <td colSpan={5} className="py-12 text-center text-[13px] text-[#667085]">
                        正在载入知识库词条...
                      </td>
                    </tr>
                  ) : filteredEntries.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-12 text-center text-[13px] text-[#667085]">
                        当前筛选条件下无匹配词条，可清空搜索词或从左侧添加新资产。
                      </td>
                    </tr>
                  ) : (
                    filteredEntries.map((entry) => {
                      const catMeta = CATEGORY_MAP.get(entry.category)
                      const isDeleting = deletingId === entry.id
                      return (
                        <tr key={entry.id} className="hover:bg-[#F9FAFB] transition-colors">
                          <td className="py-2.5 pl-5 pr-3 font-mono tabular-nums text-[12px] text-[#667085] align-top border-b border-[#F0F2F5]">
                            {entry.id}
                          </td>
                          <td className="py-2.5 px-3 align-top border-b border-[#F0F2F5]">
                            <span
                              title={entry.category}
                              className="inline-flex items-center gap-2 text-[12.5px] text-[#344054] whitespace-nowrap"
                            >
                              <span
                                className="w-1.5 h-1.5 rounded-full shrink-0"
                                style={{ backgroundColor: catMeta?.dotColor ?? '#475467' }}
                                aria-hidden="true"
                              />
                              <span>{catMeta?.label ?? entry.category}</span>
                            </span>
                          </td>
                          <td className="py-2.5 px-3 text-[#111827] leading-snug align-top break-words border-b border-[#F0F2F5]">
                            {entry.text}
                          </td>
                          <td className="py-2.5 px-3 text-[12px] text-[#475467] leading-snug align-top break-words border-b border-[#F0F2F5]">
                            {entry.note || '—'}
                          </td>
                          <td className="py-2.5 pl-3 pr-5 text-right align-top border-b border-[#F0F2F5]">
                            <button
                              type="button"
                              disabled={isDeleting || isMutatingKB}
                              onClick={() => handleDeleteEntry(entry)}
                              aria-label={`删除词条 ${entry.text}`}
                              title="删除并立即重建索引"
                              className="p-1.5 rounded-[3px] text-[#667085] hover:text-[#C81E1E] hover:bg-[#FEF2F2] disabled:opacity-40 transition-colors focus:outline-none focus:ring-2 focus:ring-[#C81E1E]/25"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </td>
                        </tr>
                      )
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* Sticky Bottom Footer Bar */}
            <footer className="shrink-0 border-t border-[#E4E7EC] bg-[#F9FAFB] px-5 py-2.5 text-[12px] text-[#475467] flex flex-wrap items-center justify-between gap-2">
              <div className="tabular-nums">
                共 <span className="font-mono font-semibold text-[#111827]">{allEntries.length}</span> 条敏感资产（当前筛选显示{' '}
                <span className="font-mono font-semibold text-[#111827]">{filteredEntries.length}</span> 条，上下滚动浏览完整词库）
              </div>
              <div className="text-[12px] text-[#667085]">
                当前视图：{activeCategoryLabel}
              </div>
            </footer>
          </section>
        </div>
      </div>
    </div>
  )
}

export default PolicyHubPage
