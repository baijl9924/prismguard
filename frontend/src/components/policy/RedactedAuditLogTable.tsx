import React, { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  Download,
  Eye,
  Lock,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react'
import {
  ApiError,
  emitAuthRequired,
  exportAuditLogs,
  exportLabeledAuditCorpus,
  fetchAuditLogs,
  fetchAuditMetrics,
  fetchAuditShadowSummary,
  verifyAuditHashChain,
} from '../../api/client'
import {
  AuditHashChainVerifyResponse,
  AuditMetrics,
  AuditRecord,
  ShadowSummaryResponse,
} from '../../types'
import { shouldShowSecondaryCloakedPreview } from '../console/AuditLogsTabPanel'

interface Props {
  headerExtra?: React.ReactNode
  authEpoch?: number
}

function formatAuditTimestamp(ts: string): string {
  if (!ts) return '—'
  return ts.slice(0, 19).replace('T', ' ')
}

export function RedactedAuditLogTable({ headerExtra, authEpoch = 0 }: Props) {
  const [logs, setLogs] = useState<AuditRecord[]>([])
  const [metrics, setMetrics] = useState<AuditMetrics | null>(null)
  const [shadowSummary, setShadowSummary] = useState<ShadowSummaryResponse | null>(null)
  const [hashVerify, setHashVerify] = useState<AuditHashChainVerifyResponse | null>(null)
  const [verifyingChain, setVerifyingChain] = useState(false)
  const [actionFilter, setActionFilter] = useState<string>('ALL')
  const [searchQuery, setSearchQuery] = useState<string>('')
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [authRequired, setAuthRequired] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [exporting, setExporting] = useState<'csv' | 'json' | 'labeled' | null>(null)

  const loadData = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [items, stat, shadow] = await Promise.all([
        fetchAuditLogs({
          limit: 80,
          action: actionFilter === 'ALL' ? undefined : actionFilter,
          q: searchQuery || undefined,
        }),
        fetchAuditMetrics().catch(() => null),
        fetchAuditShadowSummary().catch(() => null),
      ])
      setLogs(items)
      setAuthRequired(false)
      if (stat) setMetrics(stat)
      if (shadow) setShadowSummary(shadow)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthRequired(true)
        setError('访问本地脱敏审计日志需要管理员令牌认证（HTTP 401）。')
      } else {
        setAuthRequired(false)
        setError(err instanceof Error ? err.message : '无法读取本地审计日志。')
      }
    } finally {
      setLoading(false)
    }
  }, [actionFilter, searchQuery])

  const handleVerifyHashChain = useCallback(async () => {
    setVerifyingChain(true)
    setError(null)
    try {
      const res = await verifyAuditHashChain()
      setHashVerify(res)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthRequired(true)
        setError('校验 SHA-256 审计哈希链需要管理员令牌认证（HTTP 401）。')
      } else {
        setError(err instanceof Error ? err.message : '哈希链校验失败。')
      }
    } finally {
      setVerifyingChain(false)
    }
  }, [])

  useEffect(() => {
    if (!searchQuery) {
      void loadData()
      return
    }
    const timer = window.setTimeout(() => {
      void loadData()
    }, 180)
    return () => window.clearTimeout(timer)
  }, [loadData, authEpoch, searchQuery])

  const handleExport = async (format: 'csv' | 'json') => {
    setExporting(format)
    setError(null)
    try {
      await exportAuditLogs({
        format,
        action: actionFilter === 'ALL' ? undefined : actionFilter,
        q: searchQuery || undefined,
      })
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthRequired(true)
        setError('导出审计日志需要管理员令牌认证（HTTP 401）。')
      } else {
        setError(err instanceof Error ? err.message : '导出审计日志失败。')
      }
    } finally {
      setExporting(null)
    }
  }

  const handleExportLabeled = async () => {
    setExporting('labeled')
    setError(null)
    try {
      await exportLabeledAuditCorpus({
        action: actionFilter === 'ALL' ? undefined : actionFilter,
        q: searchQuery || undefined,
      })
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthRequired(true)
        setError('导出打标语料需要管理员令牌认证（HTTP 401）。')
      } else {
        setError(err instanceof Error ? err.message : '导出打标语料 JSONL 失败。')
      }
    } finally {
      setExporting(null)
    }
  }

  return (
    <>
      <div className="shrink-0 sticky top-0 z-20 bg-white border-b border-[#E4E7EC]">
        <div className="px-5 pt-3 pb-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#1B4FD8] shrink-0" />
              <h2 className="text-[14px] font-semibold text-[#111827]">
                本地脱敏审计日志（零商密明文落盘）
              </h2>
            </div>
            {headerExtra}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-48 sm:w-56">
              <Search className="w-3.5 h-3.5 text-[#667085] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                data-testid="audit-search-input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="检索关键词 / Session / 类别"
                aria-label="检索审计日志"
                className="w-full h-7 pl-8 pr-6 rounded-[4px] bg-[#F6F8FA] focus:bg-white border border-[#D0D5DD] focus:border-[#1B4FD8] text-[12px] text-[#111827] placeholder:text-[#667085] focus:outline-none"
              />
              {searchQuery && (
                <button
                  type="button"
                  aria-label="清空检索"
                  onClick={() => setSearchQuery('')}
                  className="absolute right-1.5 top-1/2 -translate-y-1/2 text-[#667085] hover:text-[#111827]"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            <div className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] p-0.5 text-[12px]">
              {(['ALL', 'PASS', 'CLOAK', 'BLOCK', 'SHADOW'] as const).map((act) => (
                <button
                  key={act}
                  type="button"
                  data-testid={`audit-filter-${act}`}
                  onClick={() => setActionFilter(act)}
                  className={`h-6 px-2 rounded-[3px] font-mono transition-colors ${
                    actionFilter === act
                      ? act === 'SHADOW'
                        ? 'bg-[#FFFBEB] text-[#92400E] font-semibold border border-[#FDE68A]'
                        : 'bg-white text-[#1B4FD8] font-semibold border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  {act}
                </button>
              ))}
            </div>

            <button
              type="button"
              disabled={verifyingChain}
              data-testid="btn-verify-hash-chain"
              onClick={() => void handleVerifyHashChain()}
              className="h-7 px-2.5 rounded-[4px] bg-[#F0FDF4] hover:bg-[#DCFCE7] border border-[#BBF7D0] text-[12px] font-medium text-[#0F766E] inline-flex items-center gap-1 disabled:opacity-50"
            >
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>{verifyingChain ? '校验中...' : '校验 SHA-256 哈希链'}</span>
            </button>

            <button
              type="button"
              disabled={exporting !== null}
              data-testid="btn-export-audit-csv"
              onClick={() => void handleExport('csv')}
              className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#EFF4FF] border border-[#D0D5DD] hover:border-[#BFDBFE] text-[12px] text-[#344054] hover:text-[#1B4FD8] inline-flex items-center gap-1 disabled:opacity-50"
            >
              <Download className="w-3 h-3" />
              <span>{exporting === 'csv' ? '导出中...' : '导出 CSV'}</span>
            </button>
            <button
              type="button"
              disabled={exporting !== null}
              data-testid="btn-export-audit-json"
              onClick={() => void handleExport('json')}
              className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#EFF4FF] border border-[#D0D5DD] hover:border-[#BFDBFE] text-[12px] text-[#344054] hover:text-[#1B4FD8] inline-flex items-center gap-1 disabled:opacity-50"
            >
              <Download className="w-3 h-3" />
              <span>{exporting === 'json' ? '导出中...' : '导出 JSON'}</span>
            </button>
            <button
              type="button"
              disabled={exporting !== null}
              data-testid="btn-export-audit-labeled"
              title="输出零明文风险标签语料，反哺对话打标与平台评测"
              onClick={() => void handleExportLabeled()}
              className="h-7 px-2.5 rounded-[4px] bg-[#EFF4FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[12px] font-medium text-[#1B4FD8] inline-flex items-center gap-1 disabled:opacity-50"
            >
              <Download className="w-3 h-3" />
              <span>{exporting === 'labeled' ? '导出中...' : '导出打标语料 JSONL'}</span>
            </button>
            <button
              type="button"
              onClick={() => void loadData()}
              className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] text-[#344054] inline-flex items-center gap-1"
            >
              <RefreshCw className="w-3 h-3" />
              <span>刷新</span>
            </button>
          </div>
        </div>

        {metrics && (
          <div className="px-5 py-2 bg-[#F6F8FA] border-t border-[#E4E7EC] flex flex-wrap items-center gap-x-5 gap-y-1 text-[12px] font-mono tabular-nums text-[#475467]">
            <span>
              总请求 <strong className="text-[#111827]">{metrics.total_requests}</strong>
            </span>
            <span>
              PASS <strong className="text-[#0F766E]">{metrics.pass_count}</strong>
            </span>
            <span>
              CLOAK <strong className="text-[#1B4FD8]">{metrics.cloak_count}</strong>
            </span>
            <span>
              BLOCK <strong className="text-[#C81E1E]">{metrics.block_count}</strong>
            </span>
            <span>
              P50 / P95{' '}
              <strong className="text-[#111827]">
                {metrics.p50_detect_ms.toFixed(1)} / {metrics.p95_detect_ms.toFixed(1)} ms
              </strong>
            </span>
          </div>
        )}

        {/* Shadow Mode Dry-Run Impact Dashboard */}
        {shadowSummary && (
          <div
            data-testid="shadow-summary-bar"
            className="px-5 py-2 bg-[#FFFBEB]/70 border-t border-[#FDE68A] flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#92400E]"
          >
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono tabular-nums">
              <span className="inline-flex items-center gap-1.5 font-sans font-semibold text-[#92400E]">
                <Eye className="w-3.5 h-3.5 text-[#D97706]" />
                <span>Shadow 影子试运行影响面</span>
              </span>
              <span>
                Shadow 总计 <strong>{shadowSummary.shadow_total}</strong>
              </span>
              <span>
                模拟阻断 <strong className="text-[#C81E1E]">{shadowSummary.would_block}</strong>
              </span>
              <span>
                模拟保形 <strong className="text-[#1B4FD8]">{shadowSummary.would_cloak}</strong>
              </span>
              <span>
                模拟放行 <strong className="text-[#0F766E]">{shadowSummary.would_pass}</strong>
              </span>
            </div>
            <span className="font-mono tabular-nums text-[#B45309]">
              近期占比 {(shadowSummary.recent_shadow_rate * 100).toFixed(1)}%
            </span>
          </div>
        )}

        {/* Cryptographic SHA-256 Audit Hash Chain Verification Seal */}
        {hashVerify && (
          <div
            data-testid="audit-hash-chain-seal"
            role="status"
            className={`px-5 py-2 border-t flex flex-wrap items-center justify-between gap-2 text-[12px] ${
              hashVerify.valid
                ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#065F46]'
                : 'bg-[#FEF2F2] border-[#FECACA] text-[#991B1B]'
            }`}
          >
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              {hashVerify.valid ? (
                <ShieldCheck className="w-4 h-4 text-[#0F766E] shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-[#C81E1E] shrink-0" />
              )}
              <span className="font-semibold">
                {hashVerify.valid
                  ? 'SHA-256 审计哈希链核验通过（完整防篡改）'
                  : `告警：审计哈希链断裂（疑似篡改行 ${hashVerify.broken_row_id ?? '未知'}）`}
              </span>
              <span className="font-mono tabular-nums">
                共 {hashVerify.total_rows} 条链上记录
              </span>
              {hashVerify.head_hash && (
                <span
                  title={`Head SHA-256: ${hashVerify.head_hash}`}
                  className="px-1.5 py-0.5 rounded bg-white border border-current/20 font-mono"
                >
                  head: {hashVerify.head_hash.slice(0, 16)}…
                </span>
              )}
              {hashVerify.detail && (
                <span className="text-[#475467]">({hashVerify.detail})</span>
              )}
            </div>
            <button
              type="button"
              aria-label="收起校验印章"
              onClick={() => setHashVerify(null)}
              className="p-0.5 opacity-70 hover:opacity-100"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto overflow-x-auto">
        {error ? (
          <div
            data-testid="audit-table-error"
            className="m-5 p-4 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12.5px] text-[#991B1B] space-y-2.5"
          >
            <div className="flex items-center gap-2 font-medium">
              <Lock className="w-4 h-4 text-[#C81E1E] shrink-0" />
              <span>{error}</span>
            </div>
            {authRequired && (
              <div>
                <button
                  type="button"
                  data-testid="btn-audit-unlock"
                  onClick={() => emitAuthRequired('查看与导出本地脱敏审计日志需要管理员令牌')}
                  className="h-8 px-3 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12px] font-medium"
                >
                  输入管理令牌解锁
                </button>
              </div>
            )}
          </div>
        ) : (
          <table className="w-full text-left border-separate border-spacing-0">
            <thead className="sticky top-0 z-10 bg-[#F6F8FA]">
              <tr className="text-[12px] text-[#475467]">
                <th className="py-2.5 pl-5 pr-3 font-medium w-[150px] border-b border-[#E4E7EC] bg-[#F6F8FA] whitespace-nowrap">
                  时间
                </th>
                <th className="py-2.5 px-3 font-medium w-[80px] border-b border-[#E4E7EC] bg-[#F6F8FA]">
                  判决
                </th>
                <th className="py-2.5 px-3 font-medium w-[140px] border-b border-[#E4E7EC] bg-[#F6F8FA]">
                  风险类别
                </th>
                <th className="py-2.5 px-3 font-medium w-[82px] text-right border-b border-[#E4E7EC] bg-[#F6F8FA]">
                  检测耗时
                </th>
                <th className="py-2.5 pl-3 pr-5 font-medium border-b border-[#E4E7EC] bg-[#F6F8FA]">
                  脱敏后审计摘要（点击行展开命中特征 · 严禁落盘原始商密）
                </th>
              </tr>
            </thead>
            <tbody className="text-[12.5px]">
              {loading ? (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-[13px] text-[#667085]">
                    正在读取 SQLite WAL 审计记录...
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-[13px] text-[#667085]">
                    暂无匹配的审计日志记录。
                  </td>
                </tr>
              ) : (
                logs.map((lg) => {
                  const isOpen = expandedId === lg.id
                  const showSecondary = shouldShowSecondaryCloakedPreview(lg)
                  const hits = Array.isArray(lg.hits_summary) ? lg.hits_summary : []
                  const badgeCls =
                    lg.action === 'BLOCK'
                      ? 'text-[#C81E1E] bg-[#FEF2F2] border-[#FECACA]'
                      : lg.action === 'CLOAK'
                        ? 'text-[#1B4FD8] bg-[#EFF4FF] border-[#BFDBFE]'
                        : 'text-[#0F766E] bg-[#F0FDF4] border-[#BBF7D0]'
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
                        className="hover:bg-[#F9FAFB] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#1B4FD8]"
                      >
                        <td className="py-3 pl-5 pr-3 font-mono tabular-nums text-[12px] text-[#667085] align-top border-b border-[#F0F2F5] whitespace-nowrap">
                          {formatAuditTimestamp(lg.timestamp)}
                        </td>
                        <td className="py-3 px-3 align-top border-b border-[#F0F2F5]">
                          <span
                            className={`inline-block font-mono text-[12px] font-semibold px-2 py-0.5 rounded border leading-none ${badgeCls}`}
                          >
                            {lg.action}
                          </span>
                          {lg.shadow_would_action && (
                            <div className="mt-1 font-mono text-[12px] text-[#B45309]">
                              shadow→{lg.shadow_would_action}
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-3 font-mono text-[12px] text-[#475467] align-top border-b border-[#F0F2F5]">
                          {lg.risk_category}
                        </td>
                        <td className="py-3 px-3 font-mono tabular-nums text-[12px] text-[#344054] text-right align-top border-b border-[#F0F2F5] whitespace-nowrap">
                          {lg.total_detect_ms.toFixed(1)} ms
                        </td>
                        <td className="py-3 pl-3 pr-5 text-[#111827] leading-relaxed align-top break-words border-b border-[#F0F2F5]">
                          <div className={isOpen ? '' : 'line-clamp-2'}>{lg.prompt_preview}</div>
                          {showSecondary && isOpen && (
                            <div className="mt-1.5 font-mono text-[12px] text-[#475467] bg-[#F6F8FA] px-2.5 py-1.5 rounded border border-[#E4E7EC]">
                              {lg.cloaked_preview}
                            </div>
                          )}
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-[#FAFBFD]">
                          <td
                            colSpan={5}
                            className="px-5 py-2.5 border-b border-[#E4E7EC] text-[12px] space-y-2"
                          >
                            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11.5px] text-[#475467] tabular-nums">
                              <span>id: {lg.id}</span>
                              <span>session: {lg.session_id}</span>
                              <span>mode: {lg.mode}</span>
                              <span>
                                L1 {lg.l1_ms.toFixed(1)}ms · L2 {lg.l2_ms.toFixed(1)}ms · Cloak{' '}
                                {lg.cloak_ms.toFixed(1)}ms
                              </span>
                              <span>命中 {lg.hit_count} 处</span>
                              {lg.restore_count > 0 && (
                                <span className="text-[#1B4FD8]">还原 {lg.restore_count} 处</span>
                              )}
                              {lg.row_hash && (
                                <span title={`row_hash: ${lg.row_hash}`} className="text-[#0F766E]">
                                  sha256: {lg.row_hash.slice(0, 12)}…
                                </span>
                              )}
                            </div>
                            {hits.length > 0 ? (
                              <div className="flex flex-wrap gap-1.5">
                                {hits.map((h, idx) => (
                                  <span
                                    key={idx}
                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white border border-[#E4E7EC] font-mono text-[12px] text-[#344054]"
                                  >
                                    {h.source ? (
                                      <span className="text-[#1B4FD8] font-semibold">
                                        {String(h.source)}
                                      </span>
                                    ) : null}
                                    <span>{String(h.category ?? 'hit')}</span>
                                    {h.detail ? (
                                      <span className="text-[#667085]">· {String(h.detail)}</span>
                                    ) : null}
                                  </span>
                                ))}
                              </div>
                            ) : (
                              <div className="text-[11.5px] text-[#667085]">
                                无脱敏命中特征明细（hits_summary 为空）
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  )
                })
              )}
            </tbody>
          </table>
        )}
      </div>

      <footer className="shrink-0 border-t border-[#E4E7EC] bg-[#F9FAFB] px-5 py-2.5 text-[12px] text-[#475467] flex flex-wrap items-center justify-between gap-2">
        <div className="tabular-nums">
          当前列表展示最近 <span className="font-mono font-semibold text-[#111827]">{logs.length}</span>{' '}
          条 SQLite WAL 审计记录
        </div>
        <div className="text-[12px] text-[#0F766E]">CLOAK / BLOCK 均执行明文脱敏落盘策略</div>
      </footer>
    </>
  )
}
