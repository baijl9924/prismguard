import { useDeferredValue, useMemo, useState } from 'react'
import { Search, Trash2, X } from 'lucide-react'
import { KBEntry } from '../../types'
import { CATEGORIES, CATEGORY_MAP } from './constants'

interface Props {
  entries: KBEntry[]
  isLoading: boolean
  isMutating: boolean
  deletingId: string | null
  onDeleteEntry: (entry: KBEntry) => void
  headerExtra?: React.ReactNode
}

export function KbAssetDirectory({
  entries,
  isLoading,
  isMutating,
  deletingId,
  onDeleteEntry,
  headerExtra,
}: Props) {
  const [activeCategory, setActiveCategory] = useState<string>('all')
  const [searchQuery, setSearchQuery] = useState('')
  const deferredSearch = useDeferredValue(searchQuery)

  const categoryCounts = useMemo(() => {
    const counts = new Map<string, number>()
    counts.set('all', entries.length)
    for (const entry of entries) {
      counts.set(entry.category, (counts.get(entry.category) ?? 0) + 1)
    }
    return counts
  }, [entries])

  const filteredEntries = useMemo(() => {
    const keyword = deferredSearch.trim().toLowerCase()
    return entries.filter((entry) => {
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
  }, [entries, activeCategory, deferredSearch])

  const activeCategoryLabel = CATEGORY_MAP.get(activeCategory)?.label ?? '全部资产'

  return (
    <>
      {/* Sticky Directory Toolbar: Search + Category Filter Tabs */}
      <div className="shrink-0 sticky top-0 z-20 bg-white border-b border-[#E4E7EC]">
        <div className="px-5 pt-3 pb-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex items-baseline gap-2.5">
              <h2 className="text-[14px] font-semibold text-[#111827]">敏感资产词库目录</h2>
              <span className="text-[12px] text-[#475467] font-mono tabular-nums">
                显示 {filteredEntries.length} / {entries.length} 条
              </span>
            </div>
            {headerExtra}
          </div>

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

        {/* Category Filter Tabs */}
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

      {/* Scrollable Hairline Asset Table */}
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
            {isLoading ? (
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
                        disabled={isDeleting || isMutating}
                        onClick={() => onDeleteEntry(entry)}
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
          共 <span className="font-mono font-semibold text-[#111827]">{entries.length}</span>{' '}
          条敏感资产（当前筛选显示{' '}
          <span className="font-mono font-semibold text-[#111827]">{filteredEntries.length}</span>{' '}
          条，上下滚动浏览完整词库）
        </div>
        <div className="text-[12px] text-[#667085]">当前视图：{activeCategoryLabel}</div>
      </footer>
    </>
  )
}
