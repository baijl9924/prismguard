import React, { useEffect, useRef, useState } from 'react'
import { Eye, EyeOff, KeyRound, Lock, LogOut, ShieldCheck, X } from 'lucide-react'
import { fetchAuthStatus, getAdminToken, setAdminToken } from '../api/client'
import { AuthStatusResponse } from '../types'

interface Props {
  open: boolean
  reason?: string | null
  authStatus: AuthStatusResponse | null
  onClose: () => void
  onAuthenticated: (status: AuthStatusResponse) => void
  onLoggedOut: (status: AuthStatusResponse | null) => void
}

export function AdminAuthModal({
  open,
  reason,
  authStatus,
  onClose,
  onAuthenticated,
  onLoggedOut,
}: Props) {
  const [tokenInput, setTokenInput] = useState('')
  const [showToken, setShowToken] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const inputRef = useRef<HTMLInputElement | null>(null)
  const hasStoredToken = Boolean(getAdminToken())

  useEffect(() => {
    if (!open) return
    setError(null)
    setTokenInput(getAdminToken() ?? '')
    const id = window.setTimeout(() => inputRef.current?.focus(), 20)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.clearTimeout(id)
      window.removeEventListener('keydown', onKey)
    }
  }, [open, onClose])

  if (!open) return null

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const trimmed = tokenInput.trim()
    if (!trimmed) {
      setError('请输入服务端环境变量 PRISM_ADMIN_TOKEN 对应的管理令牌。')
      return
    }
    setSubmitting(true)
    setError(null)
    const previousToken = getAdminToken()
    try {
      setAdminToken(trimmed)
      const status = await fetchAuthStatus()
      if (status.authenticated || !status.auth_required) {
        onAuthenticated(status)
        onClose()
      } else {
        setAdminToken(previousToken)
        setError('管理令牌校验未通过（服务器返回未认证），请核对 PRISM_ADMIN_TOKEN 后重试。')
      }
    } catch (err) {
      setAdminToken(previousToken)
      setError(
        err instanceof Error
          ? `校验失败：${err.message}`
          : '无法连接 /api/auth/status，请检查网关后端是否正常运行。',
      )
    } finally {
      setSubmitting(false)
    }
  }

  const handleSignOut = async () => {
    setSubmitting(true)
    setError(null)
    try {
      setAdminToken(null)
      setTokenInput('')
      const status = await fetchAuthStatus().catch(() => null)
      onLoggedOut(status)
      onClose()
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div
      data-testid="admin-auth-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="admin-auth-modal-title"
      className="fixed inset-0 z-50 bg-[#0F172A]/55 flex items-center justify-center p-4 animate-backdrop-in"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[440px] bg-white rounded-[6px] border border-[#D0D5DD] elevation-modal overflow-hidden animate-surface-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-4 py-3 bg-[#F6F8FA] border-b border-[#E4E7EC] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <KeyRound className="w-4 h-4 text-[#1B4FD8] shrink-0" />
            <h2
              id="admin-auth-modal-title"
              className="text-[14px] font-semibold text-[#111827] truncate"
            >
              管理员令牌认证（Admin Token）
            </h2>
          </div>
          <button
            type="button"
            aria-label="关闭认证弹窗"
            onClick={onClose}
            className="p-1 rounded text-[#667085] hover:text-[#111827] hover:bg-[#E4E7EC]/60 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="p-4 space-y-3.5">
          {reason && (
            <div className="p-2.5 rounded-[5px] bg-[#FFFBEB] border border-[#FDE68A] text-[12px] text-[#92400E] leading-relaxed">
              {reason}
            </div>
          )}

          <div className="p-2.5 rounded-[5px] bg-[#F8FAFC] border border-[#E4E7EC] text-[12px] text-[#475467] space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span>当前连接状态</span>
              <span className="font-mono text-[#111827]">
                {authStatus
                  ? authStatus.authenticated
                    ? authStatus.auth_required
                      ? '已通过令牌认证'
                      : authStatus.client_is_loopback
                        ? '本机回环免密'
                        : '已解锁'
                    : '需管理令牌 (HTTP 401)'
                  : '待校验'}
              </span>
            </div>
            <p className="text-[11.5px] text-[#667085] leading-relaxed">
              非回环地址或已开启{' '}
              <code className="font-mono text-[#111827] bg-white px-1 rounded border border-[#E4E7EC]">
                PRISM_ADMIN_TOKEN
              </code>{' '}
              的网关实例，策略修改、词库热更新、脱敏审计导出与本地凭证还原均受管理员令牌保护。令牌仅存于当前浏览器会话（sessionStorage）。
            </p>
          </div>

          <div>
            <label
              htmlFor="admin-token-input"
              className="block text-[12.5px] font-medium text-[#344054] mb-1"
            >
              X-PrismGuard-Admin-Token
            </label>
            <div className="relative">
              <input
                ref={inputRef}
                id="admin-token-input"
                data-testid="input-admin-token"
                type={showToken ? 'text' : 'password'}
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                autoComplete="off"
                placeholder="输入 PRISM_ADMIN_TOKEN"
                className="w-full h-9 pl-3 pr-9 rounded-[5px] border border-[#D0D5DD] focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20 text-[13px] font-mono text-[#111827] focus:outline-none"
              />
              <button
                type="button"
                aria-label={showToken ? '隐藏令牌' : '显示令牌'}
                onClick={() => setShowToken((v) => !v)}
                className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-[#667085] hover:text-[#111827]"
              >
                {showToken ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div
              role="alert"
              data-testid="admin-auth-error"
              className="p-2.5 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12px] text-[#991B1B]"
            >
              {error}
            </div>
          )}

          <div className="pt-1 flex items-center justify-between gap-2">
            {hasStoredToken ? (
              <button
                type="button"
                data-testid="btn-admin-logout"
                disabled={submitting}
                onClick={() => void handleSignOut()}
                className="h-8 px-3 rounded-[5px] bg-white hover:bg-[#FEF2F2] border border-[#D0D5DD] hover:border-[#FECACA] text-[12.5px] font-medium text-[#475467] hover:text-[#C81E1E] inline-flex items-center gap-1.5 transition-colors"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>清除退出</span>
              </button>
            ) : (
              <span className="inline-flex items-center gap-1 text-[11.5px] text-[#667085]">
                <Lock className="w-3 h-3" />
                实时调用 /api/auth/status 核验
              </span>
            )}

            <div className="flex items-center gap-2 ml-auto">
              <button
                type="button"
                onClick={onClose}
                className="h-8 px-3 rounded-[5px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12.5px] font-medium text-[#344054]"
              >
                取消
              </button>
              <button
                type="submit"
                data-testid="btn-admin-submit"
                disabled={submitting}
                className="h-8 px-3.5 rounded-[5px] bg-[#1B4FD8] hover:bg-[#1641B3] disabled:opacity-50 text-white text-[12.5px] font-medium inline-flex items-center gap-1.5"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>{submitting ? '校验中...' : '验证并解锁'}</span>
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  )
}
