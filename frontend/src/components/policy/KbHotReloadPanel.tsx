import { FormEvent, useState } from 'react'
import { Plus, RotateCcw, Upload, Zap } from 'lucide-react'
import { MUTABLE_CATEGORIES } from './constants'

interface Props {
  isMutating: boolean
  onDemoBatchImport: () => Promise<void>
  onUploadFile: (file: File) => Promise<void>
  onResetKb: () => Promise<void>
  onAddEntry: (payload: { category: string; text: string; note: string }) => Promise<boolean>
}

export function KbHotReloadPanel({
  isMutating,
  onDemoBatchImport,
  onUploadFile,
  onResetKb,
  onAddEntry,
}: Props) {
  const [newCategory, setNewCategory] = useState('customer_entity')
  const [newText, setNewText] = useState('')
  const [newNote, setNewNote] = useState('')

  const canSubmit = newText.trim().length > 0 && !isMutating

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    const trimmed = newText.trim()
    if (!trimmed) return
    const ok = await onAddEntry({
      category: newCategory,
      text: trimmed,
      note: newNote.trim() || '手动热更新',
    })
    if (ok) {
      setNewText('')
      setNewNote('')
    }
  }

  return (
    <>
      {/* Section 1: Sub-second Hot-Reload Import */}
      <section className="px-4 py-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-[13px] font-semibold text-[#111827]">秒级热更新导入</h2>
          <span className="text-[11.5px] font-mono tabular-nums text-[#667085]">CSV / JSON</span>
        </div>

        <div className="mt-2 space-y-2">
          <button
            type="button"
            disabled={isMutating}
            onClick={() => void onDemoBatchImport()}
            className="w-full h-8 px-3 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] disabled:opacity-50 text-white text-[12.5px] font-medium flex items-center justify-center gap-1.5 transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30"
          >
            <Zap className="w-3.5 h-3.5 shrink-0" />
            <span>一键导入仿真新客户与工艺</span>
          </button>

          <div className="grid grid-cols-2 gap-2">
            <label className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#F9FAFB] border border-[#D0D5DD] text-[#111827] text-[12px] font-medium flex items-center justify-center gap-1.5 cursor-pointer transition-colors">
              <Upload className="w-3.5 h-3.5 text-[#475467] shrink-0" />
              <span>上传 CSV / JSON</span>
              <input
                type="file"
                accept=".csv,.json"
                disabled={isMutating}
                className="sr-only"
                onChange={(e) => {
                  const file = e.target.files?.[0]
                  if (file) void onUploadFile(file)
                  e.target.value = ''
                }}
              />
            </label>

            <button
              type="button"
              disabled={isMutating}
              onClick={() => void onResetKb()}
              className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#FEF2F2] hover:border-[#FECACA] hover:text-[#C81E1E] disabled:opacity-50 border border-[#D0D5DD] text-[#344054] text-[12px] font-medium flex items-center justify-center gap-1.5 transition-colors focus:outline-none focus:ring-2 focus:ring-[#C81E1E]/20"
            >
              <RotateCcw className="w-3.5 h-3.5 shrink-0" />
              <span>恢复默认词库</span>
            </button>
          </div>
        </div>
      </section>

      {/* Section 2: Manual Sensitive Term Addition */}
      <section className="px-4 py-3">
        <h2 className="text-[13px] font-semibold text-[#111827]">手动新增敏感词条</h2>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-2 space-y-2">
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label
                htmlFor="kb-new-category"
                className="block text-[12px] font-medium text-[#344054] mb-1"
              >
                资产分类
              </label>
              <select
                id="kb-new-category"
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value)}
                className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20"
              >
                {MUTABLE_CATEGORIES.map((c) => (
                  <option key={c.key} value={c.key}>
                    {c.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="kb-new-note"
                className="block text-[12px] font-medium text-[#344054] mb-1"
              >
                备注说明
              </label>
              <input
                id="kb-new-note"
                type="text"
                value={newNote}
                onChange={(e) => setNewNote(e.target.value)}
                placeholder="可选，来源或原因"
                className="w-full h-8 px-2.5 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] placeholder:text-[#667085] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="kb-new-text"
              className="block text-[12px] font-medium text-[#344054] mb-1"
            >
              词条或语义原型
            </label>
            <input
              id="kb-new-text"
              type="text"
              value={newText}
              onChange={(e) => setNewText(e.target.value)}
              placeholder="例如：阿布扎比新能集团、TOPCon 钝化配方"
              className="w-full h-8 px-2.5 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] placeholder:text-[#667085] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20"
            />
          </div>

          <div>
            <button
              type="submit"
              disabled={!canSubmit}
              className={`w-full h-8 px-3 rounded-[4px] text-[12.5px] font-medium flex items-center justify-center gap-1.5 transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30 ${
                canSubmit
                  ? 'bg-[#1B4FD8] hover:bg-[#1641B3] text-white border border-[#1B4FD8] cursor-pointer'
                  : 'bg-[#EAECF0] text-[#667085] border border-[#D0D5DD] cursor-not-allowed'
              }`}
            >
              <Plus className="w-3.5 h-3.5 shrink-0" />
              <span>添加并立即生效</span>
            </button>
            {!newText.trim() && (
              <p className="mt-1 text-[11.5px] text-[#667085]">填写词条内容后启用提交</p>
            )}
          </div>
        </form>
      </section>
    </>
  )
}
