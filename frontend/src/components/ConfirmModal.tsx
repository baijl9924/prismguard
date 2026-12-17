import React, { useEffect, useRef } from 'react'
import { AlertTriangle, X } from 'lucide-react'

interface Props {
  open: boolean
  title: string
  description: React.ReactNode
  confirmLabel?: string
  cancelLabel?: string
  tone?: 'danger' | 'primary'
  busy?: boolean
  extraAction?: React.ReactNode
  onConfirm: () => void
  onCancel: () => void
}

export function ConfirmModal({
  open,
  title,
  description,
  confirmLabel = '确认执行',
  cancelLabel = '取消',
  tone = 'danger',
  busy = false,
  extraAction,
  onConfirm,
  onCancel,
}: Props) {
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null)

  useEffect(() => {
    if (!open) return
    const id = window.setTimeout(() => cancelBtnRef.current?.focus(), 20)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) onCancel()
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.clearTimeout(id)
      window.removeEventListener('keydown', onKey)
    }
  }, [open, busy, onCancel])

  if (!open) return null

  return (
    <div
      data-testid="confirm-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-modal-title"
      className="fixed inset-0 z-50 bg-[#0F172A]/55 flex items-center justify-center p-4 animate-backdrop-in"
      onClick={() => {
        if (!busy) onCancel()
      }}
    >
      <div
        className="w-full max-w-[440px] bg-white rounded-[6px] border border-[#D0D5DD] elevation-modal overflow-hidden animate-surface-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className={`px-4 py-3 border-b flex items-center justify-between gap-3 ${
            tone === 'danger'
              ? 'bg-[#FEF2F2] border-[#FECACA]'
              : 'bg-[#F6F8FA] border-[#E4E7EC]'
          }`}
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle
              className={`w-4 h-4 shrink-0 ${
                tone === 'danger' ? 'text-[#C81E1E]' : 'text-[#1B4FD8]'
              }`}
            />
            <h2
              id="confirm-modal-title"
              className={`text-[14px] font-semibold truncate ${
                tone === 'danger' ? 'text-[#991B1B]' : 'text-[#111827]'
              }`}
            >
              {title}
            </h2>
          </div>
          <button
            type="button"
            disabled={busy}
            aria-label="关闭确认弹窗"
            onClick={onCancel}
            className="p-1 rounded text-[#667085] hover:text-[#111827] disabled:opacity-40"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 space-y-4">
          <div className="text-[13px] text-[#344054] leading-relaxed">{description}</div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div>{extraAction}</div>
            <div className="flex items-center gap-2 ml-auto">
              <button
                ref={cancelBtnRef}
                type="button"
                disabled={busy}
                onClick={onCancel}
                className="h-8 px-3 rounded-[5px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12.5px] font-medium text-[#344054] disabled:opacity-40"
              >
                {cancelLabel}
              </button>
              <button
                type="button"
                data-testid="btn-confirm-modal-ok"
                disabled={busy}
                onClick={onConfirm}
                className={`h-8 px-3.5 rounded-[5px] text-white text-[12.5px] font-medium disabled:opacity-50 transition-colors ${
                  tone === 'danger'
                    ? 'bg-[#C81E1E] hover:bg-[#991B1B]'
                    : 'bg-[#1B4FD8] hover:bg-[#1641B3]'
                }`}
              >
                {busy ? '处理中...' : confirmLabel}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
