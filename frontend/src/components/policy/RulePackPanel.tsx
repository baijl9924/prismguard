import React, { useCallback, useDeferredValue, useEffect, useMemo, useState } from 'react'
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  RotateCcw,
  Search,
  Trash2,
  Upload,
  Zap,
} from 'lucide-react'
import {
  applyRulePackOverlay,
  clearRulePackOverlays,
  deleteRulePackOverlay,
  fetchRulePacks,
  uploadRulePackFile,
} from '../../api/client'
import { RulePackSnapshotResponse } from '../../types'
import { copyToClipboard } from '../../utils/clipboard'

export interface RulePackPanelProps {
  headerExtra?: React.ReactNode
  authEpoch?: number
  initialSnapshot?: RulePackSnapshotResponse | null
  onChanged?: (snapshot: RulePackSnapshotResponse) => void
}

export function RulePackPanel({
  headerExtra,
  authEpoch = 0,
  initialSnapshot = null,
  onChanged,
}: RulePackPanelProps) {
  const [snapshot, setSnapshot] = useState<RulePackSnapshotResponse | null>(initialSnapshot)
  const [loading, setLoading] = useState(!initialSnapshot)
  const [busy, setBusy] = useState(false)
  const [subTab, setSubTab] = useState<'inspect' | 'editor'>('inspect')
  const [searchTerm, setSearchTerm] = useState('')
  const [yamlDraft, setYamlDraft] = useState(initialSnapshot?.sample_overlay_yaml || '')
  const [filenameDraft, setFilenameDraft] = useState('custom_rules_overlay.yaml')
  const [copied, setCopied] = useState(false)
  const [notice, setNotice] = useState<{ tone: 'success' | 'error'; text: string } | null>(null)
  const onChangedRef = React.useRef(onChanged)
  onChangedRef.current = onChanged
  const hasSnapshotRef = React.useRef(Boolean(initialSnapshot))

  const loadSnapshot = useCallback(async () => {
    if (!hasSnapshotRef.current) {
      setLoading(true)
    }
    try {
      const data = await fetchRulePacks()
      hasSnapshotRef.current = true
      setSnapshot(data)
      setYamlDraft((prev) => (prev.trim() ? prev : data.sample_overlay_yaml || ''))
    } catch (err) {
      setNotice({
        tone: 'error',
        text: err instanceof Error ? `读取 YAML 规则包失败：${err.message}` : '无法读取 YAML 规则包。',
      })
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadSnapshot()
  }, [loadSnapshot, authEpoch])

  const handleUploadFile = async (file: File) => {
    setBusy(true)
    setNotice(null)
    try {
      const res = await uploadRulePackFile(file)
      hasSnapshotRef.current = true
      setSnapshot(res.snapshot)
      onChangedRef.current?.(res.snapshot)
      setFilenameDraft(file.name)
      const txt = await file.text()
      setYamlDraft(txt)
      setNotice({
        tone: 'success',
        text: `已加载并热生效 YAML 规则包「${res.overlay?.pack_id || file.name}」（重建耗时 ${res.reload_ms} ms，L1/L2 已同步生效）`,
      })
    } catch (err) {
      setNotice({
        tone: 'error',
        text: err instanceof Error ? err.message : 'YAML 文件上传解析失败',
      })
    } finally {
      setBusy(false)
    }
  }

  const handleApplyYamlDraft = async () => {
    if (!yamlDraft.trim()) return
    setBusy(true)
    setNotice(null)
    try {
      const res = await applyRulePackOverlay({
        yaml_text: yamlDraft,
        filename: filenameDraft.trim() || 'custom_overlay.yaml',
      })
      hasSnapshotRef.current = true
      setSnapshot(res.snapshot)
      onChangedRef.current?.(res.snapshot)
      setNotice({
        tone: 'success',
        text: `自定义 YAML Overlay「${res.overlay?.pack_id}」（mode=${res.overlay?.mode}）已热生效，L1/L2 重建耗时 ${res.reload_ms} ms`,
      })
    } catch (err) {
      setNotice({
        tone: 'error',
        text: err instanceof Error ? err.message : 'YAML 规则校验失败',
      })
    } finally {
      setBusy(false)
    }
  }

  const handleDeleteOverlay = async (packId: string) => {
    setBusy(true)
    setNotice(null)
    try {
      const res = await deleteRulePackOverlay(packId)
      hasSnapshotRef.current = true
      setSnapshot(res.snapshot)
      onChangedRef.current?.(res.snapshot)
      setNotice({
        tone: 'success',
        text: `已移除规则包「${packId}」，引擎已热重载（${res.reload_ms} ms）`,
      })
    } catch (err) {
      setNotice({
        tone: 'error',
        text: err instanceof Error ? err.message : '移除规则包失败',
      })
    } finally {
      setBusy(false)
    }
  }

  const handleClearOverlays = async () => {
    setBusy(true)
    setNotice(null)
    try {
      const res = await clearRulePackOverlays()
      hasSnapshotRef.current = true
      setSnapshot(res.snapshot)
      onChangedRef.current?.(res.snapshot)
      setNotice({
        tone: 'success',
        text: `已恢复出厂默认 pv_semiconductor.yaml（${res.reload_ms} ms）`,
      })
    } catch (err) {
      setNotice({
        tone: 'error',
        text: err instanceof Error ? err.message : '重置默认规则包失败',
      })
    } finally {
      setBusy(false)
    }
  }

  const handleDownloadDefaultYaml = () => {
    if (!snapshot?.default_yaml_source) return
    const blob = new Blob([snapshot.default_yaml_source], { type: 'text/yaml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = snapshot.default_pack_file || 'pv_semiconductor.yaml'
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  }

  const handleCopyYaml = async () => {
    if (!snapshot?.default_yaml_source) return
    const ok = await copyToClipboard(snapshot.default_yaml_source)
    if (ok) {
      setCopied(true)
      setTimeout(() => setCopied(false), 1800)
    }
  }

  const deferredSearchTerm = useDeferredValue(searchTerm)

  const allLines = useMemo(() => {
    const src = snapshot?.default_yaml_source || ''
    return src.split('\n').map((line, idx) => ({ no: idx + 1, line, low: line.toLowerCase() }))
  }, [snapshot?.default_yaml_source])

  const filteredLines = useMemo(() => {
    const q = deferredSearchTerm.trim().toLowerCase()
    if (!q) return allLines
    return allLines.filter((item) => item.low.includes(q))
  }, [allLines, deferredSearchTerm])

  return (
    <div className="flex flex-col h-full min-h-0 bg-white">
      {/* Header matching KbAssetDirectory / PublicEntityAllowlistPanel */}
      <div className="shrink-0 px-5 py-2.5 border-b border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <FileCode2 className="w-4 h-4 text-[#1B4FD8] shrink-0" />
          <h2 className="text-[13.5px] font-semibold text-[#111827] truncate">
            声明式 YAML 规则包
          </h2>
          {snapshot && (
            <span className="font-mono text-[11.5px] px-1.5 py-0.5 rounded bg-[#EFF4FF] border border-[#BFDBFE] text-[#1B4FD8]">
              {snapshot.default_pack_file}
            </span>
          )}
        </div>
        {headerExtra}
      </div>

      {/* Active Pack Pills + Counts + Actions */}
      <div className="shrink-0 px-5 py-2.5 bg-[#F8FAFC] border-b border-[#E4E7EC] space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
            <span className="text-[#475467]">生效链路：</span>
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white border border-[#D0D5DD] font-mono text-[11.5px] text-[#111827]">
              pv_semiconductor
              <span className="text-[10.5px] text-[#0F766E]">默认</span>
            </span>
            {(snapshot?.active_overlays ?? []).map((ov) => (
              <span
                key={ov.pack_id}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#EEF2FF] border border-[#C7D7FE] font-mono text-[11.5px] text-[#1B4FD8]"
              >
                <span>+{ov.pack_id}</span>
                <span className="text-[10px] opacity-75">({ov.mode})</span>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDeleteOverlay(ov.pack_id)}
                  title={`移除规则包 ${ov.pack_id}`}
                  className="ml-0.5 text-[#1B4FD8] hover:text-[#C81E1E]"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              </span>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <label className="h-7 px-2.5 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12px] font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors">
              <Upload className="w-3.5 h-3.5" />
              <span>上传 .yaml 规则</span>
              <input
                type="file"
                data-testid="input-upload-rule-pack-yaml"
                accept=".yaml,.yml,.json,text/yaml,application/x-yaml,application/json"
                className="sr-only"
                disabled={busy}
                onChange={(e) => {
                  const f = e.target.files?.[0]
                  if (f) void handleUploadFile(f)
                  e.target.value = ''
                }}
              />
            </label>
            <button
              type="button"
              onClick={handleDownloadDefaultYaml}
              disabled={!snapshot}
              className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[#344054] text-[12px] font-medium inline-flex items-center gap-1"
            >
              <Download className="w-3.5 h-3.5" />
              <span>下载 YAML</span>
            </button>
            {(snapshot?.active_overlays?.length ?? 0) > 0 && (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleClearOverlays()}
                className="h-7 px-2 rounded-[4px] bg-white hover:bg-[#FEF2F2] border border-[#D0D5DD] hover:border-[#FECACA] text-[#475467] hover:text-[#C81E1E] text-[12px] font-medium inline-flex items-center gap-1"
              >
                <RotateCcw className="w-3 h-3" />
                <span>重置默认</span>
              </button>
            )}
          </div>
        </div>

        {snapshot && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-[#475467] font-mono tabular-nums">
            <span>
              中文工艺 <strong className="text-[#111827]">{snapshot.counts.process_cn}</strong>
            </span>
            <span>
              英文工艺 <strong className="text-[#111827]">{snapshot.counts.process_en}</strong>
            </span>
            <span>
              财务合规(中/英){' '}
              <strong className="text-[#111827]">
                {snapshot.counts.finance_cn}/{snapshot.counts.finance_en}
              </strong>
            </span>
            <span>
              长文风险锚点 <strong className="text-[#111827]">{snapshot.counts.lexical_cues}</strong>
            </span>
            <span>
              公开豁免词 <strong className="text-[#0F766E]">{snapshot.counts.pub_rep}</strong>
            </span>
          </div>
        )}
      </div>

      {/* Sub-tabs: Inspect YAML source vs Online YAML Editor */}
      <div className="shrink-0 px-5 pt-2 border-b border-[#E4E7EC] flex items-center justify-between gap-2 bg-white">
        <div className="flex items-center gap-4 text-[12.5px]">
          <button
            type="button"
            data-testid="rulepack-subtab-inspect"
            onClick={() => setSubTab('inspect')}
            className={`pb-2 border-b-2 font-medium transition-colors ${
              subTab === 'inspect'
                ? 'border-[#1B4FD8] text-[#1B4FD8]'
                : 'border-transparent text-[#475467] hover:text-[#111827]'
            }`}
          >
            查看生效规则（pv_semiconductor.yaml）
          </button>
          <button
            type="button"
            data-testid="rulepack-subtab-editor"
            onClick={() => setSubTab('editor')}
            className={`pb-2 border-b-2 font-medium transition-colors ${
              subTab === 'editor'
                ? 'border-[#1B4FD8] text-[#1B4FD8]'
                : 'border-transparent text-[#475467] hover:text-[#111827]'
            }`}
          >
            在线编写 / 追加 YAML Overlay
          </button>
        </div>

        {subTab === 'inspect' && (
          <div className="flex items-center gap-2 pb-1.5">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[#667085] absolute left-2 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="搜关键词如 拉晶 / 钨丝 / HOT 4.0 / UFLPA"
                className="h-7 w-60 pl-7 pr-2 rounded-[4px] border border-[#D0D5DD] text-[12px] text-[#111827] placeholder:text-[#98A2B3] focus:outline-none focus:border-[#1B4FD8]"
              />
            </div>
            <button
              type="button"
              onClick={() => void handleCopyYaml()}
              className="h-7 px-2 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[#344054] text-[11.5px] inline-flex items-center gap-1"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-[#0F766E]" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? '已复制' : '复制'}</span>
            </button>
          </div>
        )}
      </div>

      {/* Inline Feedback Notice */}
      {notice && (
        <div
          role="status"
          className={`shrink-0 mx-4 mt-2.5 px-3 py-2 rounded-[4px] border text-[12px] flex items-center gap-2 ${
            notice.tone === 'success'
              ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#14532D]'
              : 'bg-[#FEF2F2] border-[#FECACA] text-[#991B1B]'
          }`}
        >
          {notice.tone === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0 text-[#15803D]" />
          ) : (
            <AlertCircle className="w-4 h-4 shrink-0 text-[#C81E1E]" />
          )}
          <span className="break-words">{notice.text}</span>
        </div>
      )}

      {/* Body */}
      <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4">
        {loading ? (
          <div className="text-[12.5px] text-[#667085] py-8 text-center">正在加载 YAML 规则包...</div>
        ) : subTab === 'inspect' ? (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
              <span className="text-[#667085]">快速定位：</span>
              {['拉晶', '钨丝金刚线', 'HOT 4.0', '层压', '液冷流道', '非硅成本', 'UFLPA', '20-F'].map((tag) => (
                <button
                  key={tag}
                  type="button"
                  onClick={() => setSearchTerm((prev) => (prev === tag ? '' : tag))}
                  className={`px-2 py-0.5 rounded border font-mono transition-colors ${
                    searchTerm === tag
                      ? 'bg-[#1B4FD8] text-white border-[#1B4FD8]'
                      : 'bg-[#F8FAFC] hover:bg-[#EFF4FF] text-[#344054] border-[#E4E7EC]'
                  }`}
                >
                  {tag}
                </button>
              ))}
              {searchTerm && (
                <span className="ml-auto font-mono text-[#667085]">
                  命中 {filteredLines.length} 行
                </span>
              )}
            </div>

            <div className="border border-[#E2E8F0] rounded-[5px] bg-[#0F172A] text-[#E2E8F0] overflow-x-auto">
              <pre className="p-3.5 text-[12px] leading-[1.65] font-mono">
                {filteredLines.map((item) => {
                  const trimmed = item.line.trimStart()
                  const isComment = trimmed.startsWith('#')
                  const isKeyLine = !isComment && !trimmed.startsWith('-') && trimmed.includes(':')
                  return (
                    <div key={item.no} className="flex">
                      <span className="select-none w-10 pr-3.5 text-right text-[#64748B] shrink-0 tabular-nums">
                        {item.no}
                      </span>
                      <span className="whitespace-pre-wrap break-all">
                        {isComment ? (
                          <span className="text-[#94A3B8]">{item.line}</span>
                        ) : isKeyLine ? (
                          <span className="text-[#93C5FD]">{item.line}</span>
                        ) : (
                          item.line
                        )}
                      </span>
                    </div>
                  )
                })}
              </pre>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="text-[12px] text-[#475467] leading-relaxed bg-[#F8FAFC] border border-[#E4E7EC] rounded-[5px] p-3">
              支持通过 <strong>YAML Overlay</strong> 增量追加（<code>mode: extend</code>）或按段覆盖（<code>mode: replace</code>）行业工艺词、英文词边界、财务合规词与长文锚点。保存后立即原子重建 L1 自动机与 L2 预筛索引，并可在「实时透视台」直接测试生效效果。
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <label className="text-[12px] text-[#475467]" htmlFor="yaml-filename-input">
                  规则文件名
                </label>
                <input
                  id="yaml-filename-input"
                  type="text"
                  value={filenameDraft}
                  onChange={(e) => setFilenameDraft(e.target.value)}
                  className="h-7 w-56 px-2 rounded-[4px] border border-[#D0D5DD] font-mono text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
                />
              </div>
              <button
                type="button"
                onClick={() => {
                  if (snapshot?.sample_overlay_yaml) {
                    setYamlDraft(snapshot.sample_overlay_yaml)
                    setFilenameDraft('custom_rules_overlay.yaml')
                  }
                }}
                className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[#344054] text-[12px] inline-flex items-center gap-1"
              >
                <Zap className="w-3.5 h-3.5 text-[#1B4FD8]" />
                <span>填入扩展示例</span>
              </button>
            </div>

            <textarea
              data-testid="textarea-rule-pack-yaml"
              value={yamlDraft}
              onChange={(e) => setYamlDraft(e.target.value)}
              rows={16}
              spellCheck={false}
              className="w-full p-3 rounded-[6px] border border-[#D0D5DD] bg-[#0F172A] text-[#E2E8F0] font-mono text-[12px] leading-[1.6] focus:outline-none focus:border-[#1B4FD8]"
              placeholder="输入 YAML 规则包内容..."
            />

            <div className="flex items-center justify-between gap-2">
              <span className="text-[11.5px] text-[#667085]">
                环境变量静态加载同样支持：<code>PRISM_RULE_PACKS=/path/to/custom.yaml</code>
              </span>
              <button
                type="button"
                data-testid="btn-apply-rule-pack-yaml"
                disabled={busy || !yamlDraft.trim()}
                onClick={() => void handleApplyYamlDraft()}
                className="h-8 px-4 rounded-[5px] bg-[#1B4FD8] hover:bg-[#1641B3] disabled:opacity-50 text-white text-[12.5px] font-medium transition-colors"
              >
                {busy ? '正在校验并热重载...' : '应用 YAML 规则并热生效'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
