import React, { useEffect, useRef, useState } from 'react'
import { CheckCircle2, Eye, EyeOff, KeyRound, Plug, Trash2, X } from 'lucide-react'
import {
  BYOK_UPSTREAM_PRESETS,
  ByokUpstreamConfig,
  clearByokUpstream,
  loadByokUpstream,
  saveByokUpstream,
} from '../api/byokUpstream'

interface Props {
  open: boolean
  onClose: () => void
  onChanged: (cfg: ByokUpstreamConfig) => void
}

export function ByokUpstreamModal({ open, onClose, onChanged }: Props) {
  const [baseUrl, setBaseUrl] = useState('')
  const [model, setModel] = useState('')
  const [apiKey, setApiKey] = useState('')
  const [providerLabel, setProviderLabel] = useState('阿里云百炼（千问）')
  const [showKey, setShowKey] = useState(false)
  const [testing, setTesting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [hasActiveKey, setHasActiveKey] = useState(false)
  const keyInputRef = useRef<HTMLInputElement | null>(null)

  useEffect(() => {
    if (!open) return
    const cur = loadByokUpstream()
    setBaseUrl(cur.baseUrl)
    setModel(cur.model)
    setApiKey(cur.apiKey)
    setProviderLabel(cur.providerLabel)
    setHasActiveKey(Boolean(cur.enabled && cur.apiKey))
    setError(null)
    const id = window.setTimeout(() => keyInputRef.current?.focus(), 20)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !testing) onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.clearTimeout(id)
      window.removeEventListener('keydown', onKey)
    }
  }, [open, onClose, testing])

  if (!open) return null

  const activePreset = BYOK_UPSTREAM_PRESETS.find((p) => p.baseUrl === baseUrl.replace(/\/+$/, ''))

  const handleApplyPreset = (preset: (typeof BYOK_UPSTREAM_PRESETS)[number]) => {
    setProviderLabel(preset.label)
    setBaseUrl(preset.baseUrl)
    setModel(preset.defaultModel)
    setError(null)
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const cleanUrl = baseUrl.trim().replace(/\/+$/, '')
    const cleanModel = model.trim()
    const cleanKey = apiKey.trim()
    if (!cleanUrl) {
      setError('请填写兼容 OpenAI 协议的 Base URL。')
      return
    }
    if (!cleanModel) {
      setError('请填写模型名称（例如 qwen-plus）。')
      return
    }
    if (!cleanKey) {
      setError('请粘贴您的 API Key（仅暂存于当前标签页 sessionStorage，不会上传至任何第三方仓库）。')
      return
    }

    setTesting(true)
    setError(null)
    try {
      const resp = await window.fetch(`${cleanUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${cleanKey}`,
        },
        body: JSON.stringify({
          model: cleanModel,
          messages: [{ role: 'user', content: '回复OK' }],
          max_tokens: 8,
        }),
      })
      if (!resp.ok) {
        const text = await resp.text().catch(() => '')
        throw new Error(`HTTP ${resp.status}${text ? `：${text.slice(0, 160)}` : ''}`)
      }
      const saved = saveByokUpstream({
        enabled: true,
        providerLabel,
        baseUrl: cleanUrl,
        model: cleanModel,
        apiKey: cleanKey,
      })
      onChanged(saved)
      onClose()
    } catch (err) {
      const msg = err instanceof Error ? err.message : '连接上游失败'
      setError(`连通性校验失败（${msg}）。请确认 API Key、模型名称与浏览器跨域（CORS）权限。`)
    } finally {
      setTesting(false)
    }
  }

  const handleClear = () => {
    const cleared = clearByokUpstream()
    setApiKey('')
    setHasActiveKey(false)
    setError(null)
    onChanged(cleared)
    onClose()
  }

  return (
    <div
      data-testid="byok-upstream-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="byok-upstream-title"
      className="fixed inset-0 z-50 bg-[#0F172A]/55 flex items-center justify-center p-4 animate-backdrop-in"
      onClick={() => {
        if (!testing) onClose()
      }}
    >
      <div
        className="w-full max-w-[480px] bg-white rounded-[6px] border border-[#D0D5DD] elevation-modal overflow-hidden animate-surface-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-4 py-3 bg-[#F6F8FA] border-b border-[#E4E7EC] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <Plug className="w-4 h-4 text-[#1B4FD8] shrink-0" />
            <h2
              id="byok-upstream-title"
              className="text-[14px] font-semibold text-[#0F172A] truncate"
            >
              接入实时上游模型（百炼 / OpenAI 兼容）
            </h2>
          </div>
          <button
            type="button"
            disabled={testing}
            aria-label="关闭上游配置弹窗"
            onClick={onClose}
            className="p-1 rounded text-[#667085] hover:text-[#111827] hover:bg-[#E4E7EC]/60 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="p-4 space-y-3.5">
          {/* Quick Provider Presets */}
          <div>
            <div className="text-[12px] font-medium text-[#344054] mb-1.5">快速选择服务商</div>
            <div className="flex flex-wrap gap-1.5">
              {BYOK_UPSTREAM_PRESETS.map((p) => {
                const isSelected = activePreset?.id === p.id
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => handleApplyPreset(p)}
                    className={`h-7 px-2.5 rounded-[4px] border text-[12px] font-medium transition-colors ${
                      isSelected
                        ? 'bg-[#EFF4FF] border-[#1B4FD8] text-[#1B4FD8]'
                        : 'bg-white border-[#D0D5DD] text-[#344054] hover:border-[#94A3B8]'
                    }`}
                  >
                    {p.label}
                  </button>
                )
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3">
            <div>
              <label
                htmlFor="byok-base-url"
                className="block text-[12px] font-medium text-[#344054] mb-1"
              >
                Base URL（OpenAI 兼容端点）
              </label>
              <input
                id="byok-base-url"
                data-testid="input-byok-base-url"
                type="url"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="https://dashscope.aliyuncs.com/compatible-mode/v1"
                className="w-full h-9 px-3 rounded-[5px] border border-[#CBD5E1] focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20 text-[12.5px] font-mono text-[#0F172A] focus:outline-none"
              />
            </div>

            <div>
              <div className="flex items-center justify-between gap-2 mb-1">
                <label
                  htmlFor="byok-model"
                  className="text-[12px] font-medium text-[#344054]"
                >
                  模型名称
                </label>
                {activePreset && (
                  <div className="flex items-center gap-1">
                    {activePreset.models.map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => setModel(m)}
                        className={`px-1.5 py-0.5 rounded text-[11px] font-mono border transition-colors ${
                          model === m
                            ? 'bg-[#EFF4FF] border-[#BFDBFE] text-[#1B4FD8] font-medium'
                            : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#475467] hover:text-[#0F172A]'
                        }`}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <input
                id="byok-model"
                data-testid="input-byok-model"
                type="text"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder="qwen-plus"
                className="w-full h-9 px-3 rounded-[5px] border border-[#CBD5E1] focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20 text-[12.5px] font-mono text-[#0F172A] focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="byok-api-key"
                className="block text-[12px] font-medium text-[#344054] mb-1"
              >
                API Key（仅存于本标签页 sessionStorage）
              </label>
              <div className="relative">
                <KeyRound className="w-3.5 h-3.5 text-[#667085] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  ref={keyInputRef}
                  id="byok-api-key"
                  data-testid="input-byok-api-key"
                  type={showKey ? 'text' : 'password'}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  autoComplete="off"
                  placeholder="sk-..."
                  className="w-full h-9 pl-8 pr-9 rounded-[5px] border border-[#CBD5E1] focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20 text-[12.5px] font-mono text-[#0F172A] focus:outline-none"
                />
                <button
                  type="button"
                  aria-label={showKey ? '隐藏密钥' : '显示密钥'}
                  onClick={() => setShowKey((v) => !v)}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-[#667085] hover:text-[#111827]"
                >
                  {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>
          </div>

          <div className="p-2.5 rounded-[5px] bg-[#F8FAFC] border border-[#E2E8F0] text-[11.5px] text-[#475467] leading-relaxed">
            密钥仅缓存在当前浏览器标签页 <code className="font-mono text-[#0F172A]">sessionStorage</code>，绝不写入公开仓库或第三方服务器。发送前均先由本地 PrismGuard 引擎执行阻断或保形脱敏，再直连上游模型并返回流式还原结果。
          </div>

          {error && (
            <div
              role="alert"
              data-testid="byok-error"
              className="p-2.5 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12px] text-[#991B1B] leading-snug"
            >
              {error}
            </div>
          )}

          <div className="pt-1 flex items-center justify-between gap-2">
            {hasActiveKey ? (
              <button
                type="button"
                data-testid="btn-byok-clear"
                disabled={testing}
                onClick={handleClear}
                className="h-8 px-3 rounded-[5px] bg-white hover:bg-[#FEF2F2] border border-[#D0D5DD] hover:border-[#FECACA] text-[12px] font-medium text-[#475467] hover:text-[#C81E1E] inline-flex items-center gap-1.5 transition-colors"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>断开并清除密钥</span>
              </button>
            ) : (
              <span className="text-[11.5px] text-[#667085]">支持阿里云百炼 CORS 浏览器直连</span>
            )}

            <div className="flex items-center gap-2 ml-auto">
              <button
                type="button"
                disabled={testing}
                onClick={onClose}
                className="h-8 px-3 rounded-[5px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12.5px] font-medium text-[#344054]"
              >
                取消
              </button>
              <button
                type="submit"
                data-testid="btn-byok-save"
                disabled={testing}
                className="h-8 px-3.5 rounded-[5px] bg-[#1B4FD8] hover:bg-[#1641B3] disabled:opacity-50 text-white text-[12.5px] font-medium inline-flex items-center gap-1.5 transition-colors"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>{testing ? '连通校验中...' : '校验并接入上游'}</span>
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  )
}
