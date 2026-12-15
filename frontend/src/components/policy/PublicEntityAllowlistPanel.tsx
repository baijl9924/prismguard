import React, { FormEvent, useCallback, useDeferredValue, useEffect, useMemo, useState } from 'react'
import { Globe, Lock, Plus, RefreshCw, Search, Trash2, X } from 'lucide-react'
import {
  addPublicEntity,
  ApiError,
  emitAuthRequired,
  fetchPublicEntities,
  removePublicEntity,
} from '../../api/client'

interface Props {
  headerExtra?: React.ReactNode
  authEpoch?: number
}

export function PublicEntityAllowlistPanel({ headerExtra, authEpoch = 0 }: Props) {
  const [entities, setEntities] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [mutating, setMutating] = useState(false)
  const [unavailable, setUnavailable] = useState(false)
  const [authRequired, setAuthRequired] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [newEntity, setNewEntity] = useState('')
  const deferredSearch = useDeferredValue(searchQuery)

  const loadEntities = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetchPublicEntities()
      if (res === null) {
        setUnavailable(true)
        setEntities([])
      } else {
        setUnavailable(false)
        setEntities(res.entities)
      }
      setAuthRequired(false)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthRequired(true)
        setError('管理公开实体白名单需要管理员令牌（HTTP 401）。')
      } else {
        setError(err instanceof Error ? err.message : '无法加载公开实体白名单。')
      }
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadEntities()
  }, [loadEntities, authEpoch])

  const filtered = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase()
    if (!q) return entities
    return entities.filter((item) => item.toLowerCase().includes(q))
  }, [deferredSearch, entities])

  const handleAdd = async (e: FormEvent) => {
    e.preventDefault()
    const name = newEntity.trim()
    if (!name || mutating) return
    setMutating(true)
    setError(null)
    setNotice(null)
    try {
      const res = await addPublicEntity(name)
      if (res.entities.length > 0) {
        setEntities(res.entities)
      } else {
        await loadEntities()
      }
      setNewEntity('')
      setNotice(`已将「${name}」加入公开实体白名单并热重建 Trie 索引。`)
    } catch (err) {
      setError(err instanceof Error ? err.message : '添加公开实体失败。')
    } finally {
      setMutating(false)
    }
  }

  const handleRemove = async (name: string) => {
    if (mutating) return
    setMutating(true)
    setError(null)
    setNotice(null)
    try {
      const res = await removePublicEntity(name)
      if (res.entities.length > 0 || res.total === 0) {
        setEntities(res.entities)
      } else {
        await loadEntities()
      }
      setNotice(`已从公开白名单移除「${name}」。`)
    } catch (err) {
      setError(err instanceof Error ? err.message : `移除「${name}」失败。`)
    } finally {
      setMutating(false)
    }
  }

  return (
    <div data-testid="public-entity-allowlist-panel" className="flex flex-col h-full min-h-0">
      <div className="shrink-0 sticky top-0 z-20 bg-white border-b border-[#E4E7EC]">
        <div className="px-5 pt-3 pb-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-[#0F766E] shrink-0" />
              <h2 className="text-[14px] font-semibold text-[#111827]">
                公开实体白名单（0.08ms Trie 防误杀）
              </h2>
              <span className="font-mono text-[12px] text-[#475467] tabular-nums">
                {filtered.length}/{entities.length}
              </span>
            </div>
            {headerExtra}
          </div>

          <div className="flex items-center gap-2">
            <div className="relative w-48 sm:w-56">
              <Search className="w-3.5 h-3.5 text-[#667085] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                data-testid="public-entity-search-input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="筛选上市公司 / 公开机构"
                aria-label="筛选公开实体白名单"
                className="w-full h-7 pl-8 pr-6 rounded-[4px] bg-[#F6F8FA] focus:bg-white border border-[#D0D5DD] focus:border-[#1B4FD8] text-[12px] text-[#111827] placeholder:text-[#667085] focus:outline-none"
              />
              {searchQuery && (
                <button
                  type="button"
                  aria-label="清空筛选"
                  onClick={() => setSearchQuery('')}
                  className="absolute right-1.5 top-1/2 -translate-y-1/2 text-[#667085] hover:text-[#111827]"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
            <button
              type="button"
              onClick={() => void loadEntities()}
              className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] text-[#344054] inline-flex items-center gap-1"
            >
              <RefreshCw className="w-3 h-3" />
              <span>刷新</span>
            </button>
          </div>
        </div>

        {/* Fast 2-Second Inline Add Bar */}
        <form
          onSubmit={(e) => void handleAdd(e)}
          className="px-5 py-2.5 bg-[#F6F8FA] border-t border-[#E4E7EC] flex flex-wrap items-center gap-2"
        >
          <input
            type="text"
            data-testid="public-entity-add-input"
            value={newEntity}
            onChange={(e) => setNewEntity(e.target.value)}
            disabled={mutating || unavailable}
            placeholder="输入公开名企或标准机构名称（如：隆基绿能、ASML、比亚迪）"
            className="flex-1 min-w-[220px] h-8 px-3 rounded-[4px] bg-white border border-[#D0D5DD] focus:border-[#1B4FD8] text-[12.5px] text-[#111827] placeholder:text-[#667085] focus:outline-none"
          />
          <button
            type="submit"
            data-testid="btn-add-public-entity"
            disabled={mutating || unavailable || !newEntity.trim()}
            className="h-8 px-3.5 rounded-[4px] bg-[#0F766E] hover:bg-[#0D655E] disabled:opacity-45 text-white text-[12.5px] font-medium inline-flex items-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>加入白名单</span>
          </button>
        </form>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto p-5 space-y-3">
        {notice && (
          <div className="px-3 py-2 rounded-[4px] bg-[#F0FDF4] border border-[#BBF7D0] text-[12px] text-[#065F46]">
            {notice}
          </div>
        )}
        {error && (
          <div className="p-3 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12px] text-[#991B1B] space-y-2">
            <div className="flex items-center gap-2 font-medium">
              <Lock className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
            {authRequired && (
              <button
                type="button"
                onClick={() => emitAuthRequired('管理公开实体白名单需要管理员令牌')}
                className="h-7 px-3 rounded-[4px] bg-[#1B4FD8] text-white text-[12px] font-medium"
              >
                输入管理令牌解锁
              </button>
            )}
          </div>
        )}

        {loading ? (
          <div className="py-10 text-center text-[13px] text-[#667085]">
            正在加载公开实体白名单...
          </div>
        ) : unavailable ? (
          <div className="p-4 rounded-[5px] bg-[#F8FAFC] border border-[#E4E7EC] text-[12.5px] text-[#475467]">
            后端尚未挂载 <code className="font-mono">/api/public-entities</code> 端点（升级至 V4.0 网关后自动生效）。
          </div>
        ) : filtered.length === 0 ? (
          <div className="py-10 text-center text-[13px] text-[#667085]">
            当前筛选条件下无匹配公开实体，可在上方输入框快速新增。
          </div>
        ) : (
          <div className="flex flex-wrap gap-2">
            {filtered.map((name) => (
              <span
                key={name}
                data-testid="public-entity-chip"
                className="inline-flex items-center gap-1.5 pl-2.5 pr-1.5 py-1 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] hover:border-[#D0D5DD] text-[12.5px] text-[#111827]"
              >
                <span>{name}</span>
                <button
                  type="button"
                  disabled={mutating}
                  aria-label={`移除公开实体 ${name}`}
                  onClick={() => void handleRemove(name)}
                  className="p-0.5 rounded text-[#667085] hover:text-[#C81E1E] hover:bg-[#FEF2F2] disabled:opacity-40 transition-colors"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              </span>
            ))}
          </div>
        )}
      </div>

      <footer className="shrink-0 border-t border-[#E4E7EC] bg-[#F9FAFB] px-5 py-2.5 text-[12px] text-[#475467] flex flex-wrap items-center justify-between gap-2">
        <span>
          命中白名单的公开公司/学术实体在无内部机密语境时直接放行，不再被过度脱敏。
        </span>
        <span className="font-mono text-[#0F766E]">/api/public-entities</span>
      </footer>
    </div>
  )
}
