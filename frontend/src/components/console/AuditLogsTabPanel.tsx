import React, { useState } from 'react'
import { AuditRecord } from '../../types'
import { formatAuditTime } from './presets'

export const AuditLogsTabPanel = React.memo(function AuditLogsTabPanel({
  logs,
  onLoadPrompt,
}: {
  logs: AuditRecord[]
  onLoadPrompt: (text: string) => void
}) {
  const [expandedId, setExpandedId] = useState<string | null>(null)

  if (logs.length === 0) {
    return (
      <div className="py-10 text-left">
        <p className="text-[14px] font-medium text-[#111827]">暂无本地审计日志</p>
        <p className="text-[13px] text-[#475467] mt-1">
          每次检测与放行决策都会实时写入 SQLite WAL 审计流。
        </p>
      </div>
    )
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-2.5">
        <h2 className="text-[13px] font-semibold text-[#111827]">本地审计流（SQLite WAL）</h2>
        <span className="font-mono text-[12px] text-[#475467] tabular-nums">
          最近 {logs.length} 条
        </span>
      </div>

      <div className="bg-white border border-[#E4E7EC] rounded-md overflow-hidden">
        <table className="w-full text-left border-collapse table-fixed">
          <thead>
            <tr className="border-b border-[#E4E7EC] bg-[#F9FAFB] text-[12px] text-[#475467]">
              <th className="py-2 px-2.5 font-medium w-[76px]">时间</th>
              <th className="py-2 px-2 font-medium w-[72px]">判定</th>
              <th className="py-2 px-2 font-medium w-[68px] text-right">耗时</th>
              <th className="py-2 px-2.5 font-medium">输入摘要</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#E4E7EC] text-[12px]">
            {logs.map((lg) => {
              const isOpen = expandedId === lg.id
              const badgeCls =
                lg.action === 'BLOCK'
                  ? 'text-[#C81E1E] bg-[#FEF2F2] border-[#FECACA]'
                  : lg.action === 'CLOAK'
                    ? 'text-[#1B4FD8] bg-[#EFF4FF] border-[#BFDBFE]'
                    : 'text-[#344054] bg-[#F6F8FA] border-[#E4E7EC]'

              return (
                <React.Fragment key={lg.id}>
                  <tr
                    onClick={() => setExpandedId(isOpen ? null : lg.id)}
                    className={`cursor-pointer transition-colors ${
                      isOpen ? 'bg-[#F9FAFB]' : 'hover:bg-[#F9FAFB]'
                    }`}
                  >
                    <td className="py-2.5 px-2.5 font-mono text-[12px] text-[#475467] tabular-nums">
                      {formatAuditTime(lg.timestamp)}
                    </td>
                    <td className="py-2.5 px-2">
                      <span
                        className={`inline-block font-mono text-[12px] font-medium px-1.5 py-0.5 rounded border leading-none ${badgeCls}`}
                      >
                        {lg.action}
                      </span>
                    </td>
                    <td className="py-2.5 px-2 font-mono text-[12px] text-[#475467] text-right tabular-nums">
                      {lg.total_detect_ms.toFixed(1)}ms
                    </td>
                    <td className="py-2.5 px-2.5 text-[#111827] truncate" title={lg.prompt_preview}>
                      {lg.prompt_preview}
                    </td>
                  </tr>
                  {isOpen && (
                    <tr className="bg-[#F9FAFB]">
                      <td colSpan={4} className="px-3 py-2.5 text-[12px] space-y-2">
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[12px] text-[#475467] tabular-nums">
                          <span>mode: {lg.mode}</span>
                          <span>category: {lg.risk_category}</span>
                          <span>
                            L1 {lg.l1_ms.toFixed(1)}ms / L2 {lg.l2_ms.toFixed(1)}ms / Cloak{' '}
                            {lg.cloak_ms.toFixed(1)}ms
                          </span>
                          {lg.restore_count > 0 && (
                            <span className="text-[#1B4FD8]">还原 {lg.restore_count} 处</span>
                          )}
                        </div>
                        {lg.cloaked_preview && (
                          <div className="font-mono text-[12px] text-[#344054] bg-white border border-[#E4E7EC] rounded px-2.5 py-1.5 break-all">
                            {lg.cloaked_preview}
                          </div>
                        )}
                        <div className="flex justify-end">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation()
                              onLoadPrompt(lg.prompt_preview)
                            }}
                            className="h-8 px-2.5 rounded text-[12px] font-medium text-[#1B4FD8] hover:bg-[#EFF4FF] transition-colors"
                          >
                            载入输入框重测
                          </button>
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
    </div>
  )
})
