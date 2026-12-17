import React, { useState } from 'react'
import { Download, Lock, Search, X } from 'lucide-react'
import { emitAuthRequired, exportAuditLogs } from '../../api/client'
import { AuditRecord } from '../../types'
import { formatAuditTime } from './presets'

export function isAuditPreviewRedacted(lg: AuditRecord): boolean {
  if (lg.action === 'BLOCK' || lg.action === 'CLOAK') return true
  const preview = (lg.prompt_preview || '').trim()
  return preview.startsWith('[高危') || preview.startsWith('[已保形脱敏') || preview.startsWith('[REDACTED')
}

export function shouldShowSecondaryCloakedPreview(lg: AuditRecord): boolean {
  const cloaked = (lg.cloaked_preview || '').trim()
  if (!cloaked) return false
  if (lg.action === 'CLOAK') {
    return false
  }
  if (lg.action === 'BLOCK' && cloaked.startsWith('[BLOCKED')) {
    return false
  }
  const prompt = (lg.prompt_preview || '').trim()
  if (prompt === cloaked || prompt.includes(cloaked)) return false
  return true
}

export const AuditLogsTabPanel = React.memo(function AuditLogsTabPanel({
  logs,
  authRequired = false,
  searchQuery = '',
  onSearchChange,
  onLoadPrompt,
}: {
  logs: AuditRecord[]
  authRequired?: boolean
  searchQuery?: string
  onSearchChange?: (q: string) => void
  onLoadPrompt: (text: string) => void
}) {
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [exporting, setExporting] = useState<'csv' | 'json' | null>(null)
  const [exportErr, setExportErr] = useState<string | null>(null)

  const handleExport = async (format: 'csv' | 'json') => {
    setExporting(format)
    setExportErr(null)
    try {
      await exportAuditLogs({ format, q: searchQuery })
    } catch (err) {
      setExportErr(err instanceof Error ? err.message : '导出审计日志失败')
    } finally {
      setExporting(null)
    }
  }

  if (authRequired) {
    return (
      <div
        data-testid="console-audit-auth-required"
        className="py-6 px-4 bg-white border border-[#FECACA] rounded-[8px] space-y-3 elevation-card"
      >
        <div className="flex items-center gap-2 text-[#991B1B] font-semibold text-[13.5px]">
          <Lock className="w-4 h-4 text-[#DC2626] shrink-0" />
          <span>查看与导出审计日志需要管理员令牌</span>
        </div>
        <p className="text-[12.5px] text-[#475569] leading-relaxed">
          当前网关已开启非回环管理保护（HTTP 401）。点击下方按钮验证{' '}
          <code className="font-mono text-[#0F172A] bg-[#F1F5F9] px-1.5 py-0.5 rounded-[4px]">
            PRISM_ADMIN_TOKEN
          </code>{' '}
          后将自动刷新审计流。
        </p>
        <button
          type="button"
          data-testid="btn-console-audit-unlock"
          onClick={() => emitAuthRequired('访问本地脱敏审计日志需要管理员令牌')}
          className="h-8 px-3 rounded-[5px] bg-[#1D4ED8] hover:bg-[#1E40AF] text-white text-[12px] font-medium"
        >
          输入管理令牌解锁
        </button>
      </div>
    )
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-[13px] font-semibold text-[#0F172A]">本地审计流（SQLite WAL）</h2>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={exporting !== null}
            data-testid="btn-console-export-csv"
            onClick={() => void handleExport('csv')}
            className="h-7 px-2.5 rounded-[5px] bg-white hover:bg-[#F8FAFC] border border-[#CBD5E1] text-[11.5px] font-medium text-[#334155] hover:text-[#0F172A] inline-flex items-center gap-1 disabled:opacity-50 transition-colors"
          >
            <Download className="w-3 h-3" />
            <span>{exporting === 'csv' ? '...' : 'CSV'}</span>
          </button>
          <button
            type="button"
            disabled={exporting !== null}
            data-testid="btn-console-export-json"
            onClick={() => void handleExport('json')}
            className="h-7 px-2.5 rounded-[5px] bg-white hover:bg-[#F8FAFC] border border-[#CBD5E1] text-[11.5px] font-medium text-[#334155] hover:text-[#0F172A] inline-flex items-center gap-1 disabled:opacity-50 transition-colors"
          >
            <Download className="w-3 h-3" />
            <span>{exporting === 'json' ? '...' : 'JSON'}</span>
          </button>
          <span className="font-mono text-[11.5px] text-[#64748B] tabular-nums ml-1">
            {logs.length} 条
          </span>
        </div>
      </div>

      {onSearchChange && (
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="检索关键词 / 风险类别 / Session ID"
            aria-label="检索控制台审计日志"
            className="w-full h-8 pl-8 pr-8 rounded-[6px] bg-white border border-[#CBD5E1] focus:border-[#1D4ED8] text-[12px] text-[#0F172A] placeholder:text-[#64748B] focus:outline-none"
          />
          {searchQuery && (
            <button
              type="button"
              aria-label="清空搜索"
              onClick={() => onSearchChange('')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#0F172A]"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      )}

      {exportErr && (
        <div className="px-3 py-2 rounded-[6px] bg-[#FEF2F2] border border-[#FECACA] text-[12px] text-[#991B1B]">
          {exportErr}
        </div>
      )}

      {logs.length === 0 ? (
        <div className="bg-white border border-[#E2E8F0] rounded-[8px] p-5 text-left elevation-card">
          <p className="text-[13.5px] font-semibold text-[#0F172A]">
            {searchQuery ? '无匹配的审计日志' : '暂无本地审计日志'}
          </p>
          <p className="text-[12.5px] text-[#64748B] mt-1">
            {searchQuery
              ? '请尝试调整检索关键词或清空筛选条件。'
              : '每次检测与放行决策都会实时写入 SQLite WAL 审计流。'}
          </p>
        </div>
      ) : (
        <div className="bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden elevation-card">
          <table className="w-full text-left border-collapse table-fixed">
            <thead>
              <tr className="border-b border-[#E2E8F0] bg-[#FAFBFD] text-[11.5px] text-[#64748B]">
                <th className="py-2 px-3 font-medium w-[78px]">时间</th>
                <th className="py-2 px-2 font-medium w-[72px]">判定</th>
                <th className="py-2 px-2 font-medium w-[68px] text-right">耗时</th>
                <th className="py-2 px-3 font-medium">输入摘要</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EEF2F6] text-[12px]">
              {logs.map((lg) => {
                const isOpen = expandedId === lg.id
                const redacted = isAuditPreviewRedacted(lg)
                const showSecondaryCloaked = shouldShowSecondaryCloakedPreview(lg)
                const hits = Array.isArray(lg.hits_summary) ? lg.hits_summary : []
                const badgeCls =
                  lg.action === 'BLOCK'
                    ? 'text-[#DC2626] bg-[#FEF2F2] border-[#FECACA]'
                    : lg.action === 'CLOAK'
                      ? 'text-[#1D4ED8] bg-[#EFF6FF] border-[#BFDBFE]'
                      : 'text-[#0D9488] bg-[#F0FDFA] border-[#99F6E4]'

                return (
                  <React.Fragment key={lg.id}>
                    <tr
                      tabIndex={0}
                      aria-expanded={isOpen}
                      onClick={() => setExpandedId(isOpen ? null : lg.id)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          setExpandedId(isOpen ? null : lg.id)
                        }
                      }}
                      className={`cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#1D4ED8] ${
                        isOpen ? 'bg-[#F8FAFC]' : 'hover:bg-[#F8FAFC]'
                      }`}
                    >
                      <td className="py-2.5 px-3 font-mono text-[11.5px] text-[#64748B] tabular-nums">
                        {formatAuditTime(lg.timestamp)}
                      </td>
                      <td className="py-2.5 px-2">
                        <span
                          className={`inline-block font-mono text-[11px] font-semibold px-1.5 py-0.5 rounded-[4px] border leading-none ${badgeCls}`}
                        >
                          {lg.action}
                        </span>
                      </td>
                      <td className="py-2.5 px-2 font-mono text-[11.5px] text-[#475569] text-right tabular-nums">
                        {lg.total_detect_ms.toFixed(1)}ms
                      </td>
                      <td className="py-2.5 px-3 text-[#0F172A] truncate" title={lg.prompt_preview}>
                        {lg.prompt_preview}
                      </td>
                    </tr>
                    {isOpen && (
                      <tr className="bg-[#F8FAFC]">
                        <td colSpan={4} className="px-3.5 py-3 text-[12px] space-y-2.5">
                          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11.5px] text-[#475569] tabular-nums">
                            <span>mode: {lg.mode}</span>
                            <span>category: {lg.risk_category}</span>
                            {lg.shadow_would_action && (
                              <span className="text-[#B45309]">
                                shadow_would: {lg.shadow_would_action}
                              </span>
                            )}
                            <span>
                              L1 {lg.l1_ms.toFixed(1)}ms / L2 {lg.l2_ms.toFixed(1)}ms / Cloak{' '}
                              {lg.cloak_ms.toFixed(1)}ms
                            </span>
                            {lg.restore_count > 0 && (
                              <span className="text-[#1D4ED8]">还原 {lg.restore_count} 处</span>
                            )}
                          </div>

                          {showSecondaryCloaked && (
                            <div className="font-mono text-[12px] text-[#334155] bg-white border border-[#E2E8F0] rounded-[5px] px-2.5 py-1.5 break-all">
                              {lg.cloaked_preview}
                            </div>
                          )}

                          {hits.length > 0 && (
                            <div className="space-y-1">
                              <div className="text-[11.5px] font-medium text-[#475569]">
                                脱敏命中特征摘要（hits_summary · {hits.length} 项）
                              </div>
                              <div className="flex flex-wrap gap-1.5">
                                {hits.map((h, idx) => (
                                  <span
                                    key={idx}
                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[4px] bg-white border border-[#E2E8F0] font-mono text-[11.5px] text-[#334155]"
                                  >
                                    {h.source ? (
                                      <span className="text-[#1D4ED8] font-semibold">
                                        {String(h.source)}
                                      </span>
                                    ) : null}
                                    <span>{String(h.category ?? 'hit')}</span>
                                    {h.detail ? (
                                      <span className="text-[#64748B] truncate max-w-[160px]">
                                        · {String(h.detail)}
                                      </span>
                                    ) : null}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}

                          <div className="flex items-center justify-between gap-2 pt-0.5">
                            {redacted ? (
                              <span className="text-[11.5px] text-[#64748B]">
                                已脱敏记录不落盘明文，已禁用重填输入框
                              </span>
                            ) : (
                              <span className="text-[11.5px] text-[#64748B]">
                                公开无害记录支持快速重测
                              </span>
                            )}
                            {!redacted && (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation()
                                  onLoadPrompt(lg.prompt_preview)
                                }}
                                className="h-7 px-2.5 rounded-[5px] text-[12px] font-medium text-[#1D4ED8] hover:bg-[#EFF6FF] transition-colors"
                              >
                                载入输入框重测
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
})
