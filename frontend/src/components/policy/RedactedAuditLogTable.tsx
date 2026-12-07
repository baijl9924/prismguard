import { useCallback, useEffect, useState } from 'react'
import { RefreshCw, Shield } from 'lucide-react'
import { ApiError, fetchAuditLogs, fetchAuditMetrics } from '../../api/client'
import { AuditMetrics, AuditRecord } from '../../types'

interface Props {
  headerExtra?: React.ReactNode
}

function formatAuditTimestamp(ts: string): string {
  if (!ts) return '—'
  return ts.slice(0, 19).replace('T', ' ')
}

export function RedactedAuditLogTable({ headerExtra }: Props) {
  const [logs, setLogs] = useState<AuditRecord[]>([])
  const [metrics, setMetrics] = useState<AuditMetrics | null>(null)
  const [actionFilter, setActionFilter] = useState<string>('ALL')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadData = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [items, stat] = await Promise.all([
        fetchAuditLogs(80, actionFilter === 'ALL' ? undefined : actionFilter),
        fetchAuditMetrics().catch(() => null),
      ])
      setLogs(items)
      if (stat) setMetrics(stat)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setError('访问审计日志需要管理令牌（请在 sessionStorage 设置 prismguard_admin_token）。')
      } else {
        setError(err instanceof Error ? err.message : '无法读取本地审计日志。')
      }
    } finally {
      setLoading(false)
    }
  }, [actionFilter])

  useEffect(() => {
    void loadData()
  }, [loadData])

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

          <div className="flex items-center gap-2">
            <div className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] p-0.5 text-[12px]">
              {(['ALL', 'PASS', 'CLOAK', 'BLOCK'] as const).map((act) => (
                <button
                  key={act}
                  type="button"
                  onClick={() => setActionFilter(act)}
                  className={`h-6 px-2 rounded-[3px] font-mono transition-colors ${
                    actionFilter === act
                      ? 'bg-white text-[#1B4FD8] font-semibold border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  {act}
                </button>
              ))}
            </div>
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
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto overflow-x-auto">
        {error ? (
          <div className="m-5 p-3 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12.5px] text-[#991B1B]">
            {error}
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
                  脱敏后审计摘要（严禁落盘原始商密与凭据）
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
                  const badgeCls =
                    lg.action === 'BLOCK'
                      ? 'text-[#C81E1E] bg-[#FEF2F2] border-[#FECACA]'
                      : lg.action === 'CLOAK'
                        ? 'text-[#1B4FD8] bg-[#EFF4FF] border-[#BFDBFE]'
                        : 'text-[#0F766E] bg-[#F0FDF4] border-[#BBF7D0]'
                  return (
                    <tr key={lg.id} className="hover:bg-[#F9FAFB]">
                      <td className="py-2.5 pl-5 pr-3 font-mono tabular-nums text-[11.5px] text-[#667085] align-top border-b border-[#F0F2F5] whitespace-nowrap">
                        {formatAuditTimestamp(lg.timestamp)}
                      </td>
                      <td className="py-2.5 px-3 align-top border-b border-[#F0F2F5]">
                        <span
                          className={`inline-block font-mono text-[11.5px] font-semibold px-1.5 py-0.5 rounded border leading-none ${badgeCls}`}
                        >
                          {lg.action}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11.5px] text-[#475467] align-top border-b border-[#F0F2F5]">
                        {lg.risk_category}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-[12px] text-[#344054] text-right align-top border-b border-[#F0F2F5] whitespace-nowrap">
                        {lg.total_detect_ms.toFixed(1)} ms
                      </td>
                      <td className="py-2.5 pl-3 pr-5 text-[#111827] leading-snug align-top break-words border-b border-[#F0F2F5]">
                        <div>{lg.prompt_preview}</div>
                        {lg.cloaked_preview && lg.cloaked_preview !== lg.prompt_preview && (
                          <div className="mt-1 font-mono text-[11.5px] text-[#475467] bg-[#F6F8FA] px-2 py-1 rounded border border-[#E4E7EC]">
                            {lg.cloaked_preview}
                          </div>
                        )}
                      </td>
                    </tr>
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
