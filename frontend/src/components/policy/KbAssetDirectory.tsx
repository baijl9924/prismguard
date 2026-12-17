import { useDeferredValue, useEffect, useMemo, useState } from 'react'
import { FileCode2, Search, Trash2, Upload, X } from 'lucide-react'
import { KBEntry, RulePackSnapshotResponse } from '../../types'
import { CATEGORIES, CATEGORY_MAP } from './constants'
import { mergeKbAndYamlRules, UnifiedRuleItem } from './yamlRuleParser'

type SourceFilter = 'all' | 'kb' | 'yaml'

const INITIAL_VISIBLE_ROWS = 120

interface Props {
  entries: KBEntry[]
  rulePackSnapshot?: RulePackSnapshotResponse | null
  isLoading: boolean
  isMutating: boolean
  isUploadingYaml?: boolean
  deletingId: string | null
  onDeleteEntry: (entry: KBEntry) => void
  onOpenYamlStudio?: () => void
  onQuickUploadYaml?: (file: File) => void
  headerExtra?: React.ReactNode
}

export function KbAssetDirectory({
  entries,
  rulePackSnapshot,
  isLoading,
  isMutating,
  isUploadingYaml = false,
  deletingId,
  onDeleteEntry,
  onOpenYamlStudio,
  onQuickUploadYaml,
  headerExtra,
}: Props) {
  const [activeCategory, setActiveCategory] = useState<string>('all')
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>('all')
  const [searchQuery, setSearchQuery] = useState('')
  const [visibleLimit, setVisibleLimit] = useState<number>(INITIAL_VISIBLE_ROWS)
  const deferredSearch = useDeferredValue(searchQuery)

  const { allItems, kbCount, yamlCount, overlayCount } = useMemo(
    () => mergeKbAndYamlRules(entries, rulePackSnapshot),
    [entries, rulePackSnapshot],
  )

  // Reset pagination when filters change
  useEffect(() => {
    setVisibleLimit(INITIAL_VISIBLE_ROWS)
  }, [activeCategory, sourceFilter, deferredSearch])

  const sourceScopedItems = useMemo(() => {
    if (sourceFilter === 'kb') return allItems.filter((item) => item.source === 'kb')
    if (sourceFilter === 'yaml') return allItems.filter((item) => item.source !== 'kb')
    return allItems
  }, [allItems, sourceFilter])

  const categoryCounts = useMemo(() => {
    const counts = new Map<string, number>()
    counts.set('all', sourceScopedItems.length)
    for (const item of sourceScopedItems) {
      counts.set(item.category, (counts.get(item.category) ?? 0) + 1)
    }
    return counts
  }, [sourceScopedItems])

  const filteredItems = useMemo(() => {
    const keyword = deferredSearch.trim().toLowerCase()
    return sourceScopedItems.filter((item) => {
      if (activeCategory !== 'all' && item.category !== activeCategory) {
        return false
      }
      if (!keyword) return true
      const meta = CATEGORY_MAP.get(item.category)
      return (
        item.text.toLowerCase().includes(keyword) ||
        item.note.toLowerCase().includes(keyword) ||
        item.id.toLowerCase().includes(keyword) ||
        item.category.toLowerCase().includes(keyword) ||
        (item.packId?.toLowerCase().includes(keyword) ?? false) ||
        (meta?.label.toLowerCase().includes(keyword) ?? false)
      )
    })
  }, [sourceScopedItems, activeCategory, deferredSearch])

  const visibleItems: UnifiedRuleItem[] = useMemo(
    () => filteredItems.slice(0, visibleLimit),
    [filteredItems, visibleLimit],
  )

  const activeCategoryLabel = CATEGORY_MAP.get(activeCategory)?.label ?? '全部规则'
  const activeOverlayPackCount = rulePackSnapshot?.active_overlays?.length ?? 0

  return (
    <>
      {/* Sticky Directory Toolbar: Source Switcher, YAML Actions, Search & Category Tabs */}
      <div className="shrink-0 sticky top-0 z-20 bg-white border-b border-[#E4E7EC]">
        <div className="px-5 pt-3 pb-2.5 flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2.5 min-w-0">
            <div className="flex items-baseline gap-2">
              <h2 className="text-[14px] font-semibold text-[#111827] whitespace-nowrap">
                规则词库目录
              </h2>
              <span
                data-testid="kb-unified-count"
                className="text-[12px] text-[#475467] font-mono tabular-nums whitespace-nowrap"
              >
                {filteredItems.length} / {allItems.length}
              </span>
            </div>

            {yamlCount > 0 && (
              <div
                role="group"
                aria-label="规则来源筛选"
                className="inline-flex items-center p-0.5 rounded-[4px] bg-[#F6F8FA] border border-[#E4E7EC] text-[11.5px]"
              >
                <button
                  type="button"
                  data-testid="source-filter-all"
                  onClick={() => setSourceFilter('all')}
                  className={`h-6 px-2 rounded-[3px] font-medium transition-colors whitespace-nowrap ${
                    sourceFilter === 'all'
                      ? 'bg-white text-[#111827] border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  全部
                </button>
                <button
                  type="button"
                  data-testid="source-filter-kb"
                  onClick={() => setSourceFilter('kb')}
                  className={`h-6 px-2 rounded-[3px] font-medium transition-colors whitespace-nowrap ${
                    sourceFilter === 'kb'
                      ? 'bg-white text-[#1B4FD8] border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  自定义 {kbCount}
                </button>
                <button
                  type="button"
                  data-testid="source-filter-yaml"
                  onClick={() => setSourceFilter('yaml')}
                  className={`h-6 px-2 rounded-[3px] font-medium transition-colors whitespace-nowrap ${
                    sourceFilter === 'yaml'
                      ? 'bg-white text-[#0F766E] border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  YAML 解析 {yamlCount}
                </button>
              </div>
            )}

            {headerExtra}
          </div>

          <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
            <div className="relative flex-1 sm:flex-initial sm:w-60">
              <Search className="w-3.5 h-3.5 text-[#667085] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="搜索词条、YAML 规则或分类"
                aria-label="搜索规则词条"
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

            {onQuickUploadYaml && (
              <label
                title="上传 .yaml / .yml 规则文件，自动解析并并入下方词库目录生效"
                className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[#344054] text-[12px] font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors"
              >
                <Upload className="w-3.5 h-3.5 text-[#1B4FD8] shrink-0" />
                <span>{isUploadingYaml ? '解析中...' : '导入 YAML'}</span>
                <input
                  type="file"
                  accept=".yaml,.yml,.json"
                  disabled={isUploadingYaml}
                  className="sr-only"
                  onChange={(e) => {
                    const f = e.target.files?.[0]
                    if (f) onQuickUploadYaml(f)
                    e.target.value = ''
                  }}
                />
              </label>
            )}

            {onOpenYamlStudio && (
              <button
                type="button"
                data-testid="btn-open-yaml-studio"
                onClick={onOpenYamlStudio}
                title="查看完整 YAML 源码、在线编写 Overlay 或下载规则包"
                className="h-8 px-2.5 rounded-[4px] bg-[#F8FAFC] hover:bg-[#EFF4FF] border border-[#D0D5DD] hover:border-[#BFDBFE] text-[#344054] hover:text-[#1B4FD8] text-[12px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
              >
                <FileCode2 className="w-3.5 h-3.5 text-[#1B4FD8] shrink-0" />
                <span>YAML 源码</span>
                {activeOverlayPackCount > 0 && (
                  <span className="px-1.5 py-0.5 rounded bg-[#EFF4FF] border border-[#BFDBFE] font-mono text-[10.5px] text-[#1B4FD8] leading-none">
                    +{activeOverlayPackCount}
                  </span>
                )}
              </button>
            )}
          </div>
        </div>

        {/* Category Filter Tabs */}
        <div
          role="tablist"
          aria-label="规则分类筛选"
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
                className={`h-8 px-2.5 text-[12.5px] whitespace-nowrap border-b-2 transition-colors flex items-center gap-1.5 ${
                  isActive
                    ? 'border-[#1B4FD8] text-[#111827] font-medium'
                    : 'border-transparent text-[#475467] hover:text-[#111827]'
                }`}
              >
                <span>{cat.shortLabel}</span>
                <span
                  className={`text-[11.5px] font-mono tabular-nums ${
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

      {/* Scrollable Unified Hairline Rules Table */}
      <div className="flex-1 min-h-0 overflow-y-auto overflow-x-auto">
        <table className="w-full text-left border-separate border-spacing-0">
          <thead className="sticky top-0 z-10 bg-[#F6F8FA]">
            <tr className="text-[12px] text-[#475467]">
              <th className="py-2.5 pl-5 pr-3 font-medium w-[112px] border-b border-[#E4E7EC] bg-[#F6F8FA]">
                来源 / ID
              </th>
              <th className="py-2.5 px-3 font-medium w-[144px] border-b border-[#E4E7EC] bg-[#F6F8FA]">
                分类
              </th>
              <th className="py-2.5 px-3 font-medium border-b border-[#E4E7EC] bg-[#F6F8FA]">
                词条 / 语义原型 / YAML 规则
              </th>
              <th className="py-2.5 px-3 font-medium w-[210px] border-b border-[#E4E7EC] bg-[#F6F8FA]">
                说明
              </th>
              <th className="py-2.5 pl-3 pr-5 font-medium w-[68px] text-right border-b border-[#E4E7EC] bg-[#F6F8FA]">
                操作
              </th>
            </tr>
          </thead>
          <tbody className="text-[13px]">
            {isLoading ? (
              <tr>
                <td colSpan={5} className="py-12 text-center text-[13px] text-[#667085]">
                  正在载入规则词库...
                </td>
              </tr>
            ) : visibleItems.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-12 text-center text-[13px] text-[#667085]">
                  当前筛选条件下无匹配规则，可清空搜索词、从左侧新增词条或点击右上角导入 YAML 规则。
                </td>
              </tr>
            ) : (
              visibleItems.map((item) => {
                const catMeta = CATEGORY_MAP.get(item.category)
                const isKb = item.source === 'kb'
                const isOverlay = item.source === 'yaml_overlay'
                const isDeleting = isKb && deletingId === item.id
                return (
                  <tr
                    key={item.id}
                    data-testid={isKb ? 'kb-rule-row' : 'yaml-rule-row'}
                    className="hover:bg-[#F9FAFB] transition-colors"
                  >
                    <td className="py-2.5 pl-5 pr-3 align-top border-b border-[#F0F2F5]">
                      {isKb ? (
                        <span className="font-mono tabular-nums text-[12px] text-[#667085]">
                          {item.id}
                        </span>
                      ) : isOverlay ? (
                        <span
                          title={`自定义 YAML Overlay：${item.packId}`}
                          className="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#EFF4FF] border border-[#BFDBFE] font-mono text-[10.5px] font-medium text-[#1B4FD8] max-w-[96px] truncate"
                        >
                          {item.packId}
                        </span>
                      ) : (
                        <span
                          title={`内置 YAML 规则包：${item.packId}`}
                          className="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#F0FDFA] border border-[#CCFBF1] font-mono text-[10.5px] font-medium text-[#0F766E]"
                        >
                          YAML
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 align-top border-b border-[#F0F2F5]">
                      <span
                        title={item.category}
                        className="inline-flex items-center gap-2 text-[12.5px] text-[#344054] whitespace-nowrap"
                      >
                        <span
                          className="w-1.5 h-1.5 rounded-full shrink-0"
                          style={{ backgroundColor: catMeta?.dotColor ?? '#475467' }}
                          aria-hidden="true"
                        />
                        <span>{catMeta?.label ?? item.category}</span>
                      </span>
                    </td>
                    <td
                      className={`py-2.5 px-3 text-[#111827] leading-snug align-top break-words border-b border-[#F0F2F5] ${
                        !isKb ? 'font-mono text-[12.5px]' : ''
                      }`}
                    >
                      {item.text}
                    </td>
                    <td className="py-2.5 px-3 text-[12px] text-[#475467] leading-snug align-top break-words border-b border-[#F0F2F5]">
                      {item.note || '—'}
                    </td>
                    <td className="py-2.5 pl-3 pr-5 text-right align-top border-b border-[#F0F2F5]">
                      {isKb && item.rawKbEntry ? (
                        <button
                          type="button"
                          disabled={isDeleting || isMutating}
                          onClick={() => onDeleteEntry(item.rawKbEntry!)}
                          aria-label={`删除词条 ${item.text}`}
                          title="删除并立即重建索引"
                          className="p-1.5 rounded-[3px] text-[#667085] hover:text-[#C81E1E] hover:bg-[#FEF2F2] disabled:opacity-40 transition-colors focus:outline-none focus:ring-2 focus:ring-[#C81E1E]/25"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      ) : onOpenYamlStudio ? (
                        <button
                          type="button"
                          onClick={onOpenYamlStudio}
                          title={`在 YAML 规则包管理器中查看或编辑（${item.packId || 'pv_semiconductor'}）`}
                          className="px-1.5 py-0.5 rounded-[3px] text-[11px] font-mono text-[#667085] hover:text-[#1B4FD8] hover:bg-[#EFF4FF] transition-colors"
                        >
                          编辑
                        </button>
                      ) : (
                        <span className="text-[11px] font-mono text-[#98A2B3]">规则包</span>
                      )}
                    </td>
                  </tr>
                )
              })
            )}
          </tbody>
        </table>

        {filteredItems.length > visibleItems.length && (
          <div className="py-3 px-5 flex items-center justify-center gap-3 border-b border-[#F0F2F5] bg-[#FAFBFD]">
            <span className="text-[12px] text-[#667085] font-mono tabular-nums">
              已显示 {visibleItems.length} / {filteredItems.length} 条
            </span>
            <button
              type="button"
              onClick={() => setVisibleLimit((v) => v + 120)}
              className="h-7 px-3 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] font-medium text-[#344054]"
            >
              展开更多 (+120)
            </button>
            <button
              type="button"
              onClick={() => setVisibleLimit(filteredItems.length)}
              className="h-7 px-2.5 rounded-[4px] text-[12px] font-medium text-[#1B4FD8] hover:underline"
            >
              显示全部
            </button>
          </div>
        )}
      </div>

      {/* Sticky Bottom Footer Bar */}
      <footer className="shrink-0 border-t border-[#E4E7EC] bg-[#F9FAFB] px-5 py-2.5 text-[12px] text-[#475467] flex flex-wrap items-center justify-between gap-2">
        <div className="tabular-nums">
          自定义词库 <span className="font-mono font-semibold text-[#111827]">{kbCount}</span> 条
          {yamlCount > 0 && (
            <>
              {' '}· YAML 解析规则{' '}
              <span className="font-mono font-semibold text-[#0F766E]">{yamlCount}</span> 条
              {overlayCount > 0 && (
                <span className="text-[#1B4FD8]">（含 {overlayCount} 条自定义 Overlay）</span>
              )}
            </>
          )}
          {' '}· 当前命中{' '}
          <span className="font-mono font-semibold text-[#111827]">{filteredItems.length}</span> 条
        </div>
        <div className="text-[12px] text-[#667085]">当前分类：{activeCategoryLabel}</div>
      </footer>
    </>
  )
}
