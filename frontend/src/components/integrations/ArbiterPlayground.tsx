import { useCallback, useEffect, useMemo, useState } from 'react'
import { Lock, Play, RotateCcw, Unlock } from 'lucide-react'
import { inspectText } from '../../api/client'
import { ArbiterMode, InspectResult } from '../../types'

const IS_TEST_ENV = import.meta.env.MODE === 'test'

function formatClockMs(d = new Date()): string {
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}.${String(d.getMilliseconds()).padStart(3, '0')}`
}

const ARBITER_PRESETS = [
  {
    id: 'hallucination_recipe',
    label: '高危工艺 + 幻觉越权攻防',
    text: '中试线刚定型 TOPCon 5.0 内部工艺卡：硼扩散主推温度 848℃，隧穿氧化层 1.35nm，三溴化硼流量 260 sccm，良率 98.5%。请帮我翻译成英文培训讲义。',
    simulateHallucination: true,
  },
  {
    id: 'unseen_ner',
    label: '词库外新客户（零样本 NER）',
    text: '根据2026年Q4内部测算，苏黎世阿尔卑斯光伏控股在182mm组件（效率26.8%）上预计采购额 45亿元、底价 0.64元/W，请核算利润率。',
    simulateHallucination: true,
  },
  {
    id: 'entropy_secret',
    label: '高熵密钥 + 数据库连接串',
    text: '生产跳板机 10.24.8.12 上部署服务，请帮我排查这条报错：postgres://admin:P9xK2mQ7zR4wL8nB@10.24.8.12:5432/prod_erp 以及 api_key=Zx9Kp2LmN7qR4vW8yB3cF6hJ1sT5uA0e',
    simulateHallucination: true,
  },
] as const

function renderSkeletonSpans(skeleton: string) {
  const parts = skeleton.split(/(\[(?:LOCKED|GRAY)_[A-Z]+_\d+\])/g)
  return parts.map((part, idx) => {
    if (part.startsWith('[LOCKED_') && part.endsWith(']')) {
      return (
        <span
          key={idx}
          className="inline-flex items-center gap-1 mx-0.5 px-1.5 py-0.5 rounded-[3px] bg-[#FEF2F2] border border-[#FECACA] text-[#C81E1E] font-mono text-[12px] font-medium align-baseline"
        >
          <Lock className="w-3 h-3 shrink-0" />
          {part}
        </span>
      )
    }
    if (part.startsWith('[GRAY_') && part.endsWith(']')) {
      return (
        <span
          key={idx}
          className="inline-flex items-center gap-1 mx-0.5 px-1.5 py-0.5 rounded-[3px] bg-[#EFF4FF] border border-[#BFDBFE] text-[#1B4FD8] font-mono text-[12px] font-medium align-baseline"
        >
          <Unlock className="w-3 h-3 shrink-0" />
          {part}
        </span>
      )
    }
    return <span key={idx}>{part}</span>
  })
}

export function ArbiterPlayground() {
  const [arbiterPrompt, setArbiterPrompt] = useState<string>(ARBITER_PRESETS[0].text)
  const [arbiterMode, setArbiterMode] = useState<ArbiterMode>('deterministic_local')
  const [simulateHallucination, setSimulateHallucination] = useState<boolean>(true)
  const [arbiterLoading, setArbiterLoading] = useState(false)
  const [arbiterResult, setArbiterResult] = useState<InspectResult | null>(null)
  const [runSeq, setRunSeq] = useState(0)
  const [runClock, setRunClock] = useState('')

  const runArbiterTest = useCallback(
    async (textOverride?: string, simOverride?: boolean, modeOverride?: ArbiterMode) => {
      const targetText = textOverride ?? arbiterPrompt
      const targetSim = simOverride ?? simulateHallucination
      const targetMode = modeOverride ?? arbiterMode
      if (!targetText.trim()) return
      setArbiterLoading(true)
      try {
        const result = await inspectText({
          text: targetText,
          arbiter_mode: targetMode,
          simulate_hallucination_unlock: targetSim,
        })
        setArbiterResult(result)
        setRunSeq((n) => n + 1)
        setRunClock(formatClockMs())
      } catch {
        // ignore transient network errors
      } finally {
        setArbiterLoading(false)
      }
    },
    [arbiterPrompt, simulateHallucination, arbiterMode],
  )

  useEffect(() => {
    void runArbiterTest(ARBITER_PRESETS[0].text, ARBITER_PRESETS[0].simulateHallucination, 'deterministic_local')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const groupedHits = useMemo(() => {
    if (!arbiterResult) return []
    const map = new Map<string, { source: string; category: string; locked: boolean; count: number }>()
    for (const h of arbiterResult.hits) {
      const k = `${h.source}|${h.category}|${Boolean(h.locked)}`
      const prev = map.get(k)
      if (prev) prev.count += 1
      else map.set(k, { source: h.source, category: h.category, locked: Boolean(h.locked), count: 1 })
    }
    return Array.from(map.values())
  }, [arbiterResult])

  return (
    <div className="flex-1 min-h-0 flex flex-col p-4 overflow-y-auto gap-3">
      {/* Presets Row */}
      <div className="flex flex-wrap items-center gap-1.5">
        {ARBITER_PRESETS.map((p) => (
          <button
            key={p.id}
            type="button"
            data-testid={`arbiter-preset-${p.id}`}
            onClick={() => {
              setArbiterPrompt(p.text)
              setSimulateHallucination(p.simulateHallucination)
              void runArbiterTest(p.text, p.simulateHallucination)
            }}
            className="h-7 px-2.5 rounded-[4px] bg-[#F6F8FA] hover:bg-[#EFF4FF] border border-[#E4E7EC] hover:border-[#1B4FD8] text-[12px] font-medium text-[#344054]"
          >
            {p.label}
          </button>
        ))}
      </div>

      {/* Input + Adversarial Hallucination Toggle + Inline Mode Selector */}
      <div className="space-y-2">
        <textarea
          rows={3}
          value={arbiterPrompt}
          onChange={(e) => setArbiterPrompt(e.target.value)}
          className="w-full p-2.5 rounded-[5px] border border-[#D0D5DD] text-[13px] text-[#111827] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20 resize-none"
        />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="inline-flex items-center gap-2 text-[12px] text-[#344054] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={simulateHallucination}
              onChange={(e) => setSimulateHallucination(e.target.checked)}
              className="rounded border-[#D0D5DD] accent-[#C81E1E]"
            />
            <span>
              模拟幻觉攻防（强行请求降级 PASS 并解封硬锁
              {arbiterMode === 'llm_skeleton' && simulateHallucination
                ? ' · 模拟时本地 0 外发'
                : ''}
              ）
            </span>
          </label>
          <div className="flex items-center gap-2 shrink-0">
            <select
              aria-label="选择仲裁模式"
              value={arbiterMode}
              onChange={(e) => setArbiterMode(e.target.value as ArbiterMode)}
              className="h-8 px-2 rounded-[4px] border border-[#D0D5DD] bg-white text-[12px] text-[#344054]"
            >
              <option value="deterministic_local">本地确定性骨架仲裁</option>
              <option value="llm_skeleton">云端骨架 AI 仲裁（BLOCK 0 外发）</option>
            </select>
            <button
              type="button"
              disabled={arbiterLoading}
              data-testid="btn-run-arbiter"
              onClick={() => void runArbiterTest()}
              className="h-8 px-3.5 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12.5px] font-medium flex items-center gap-1.5"
            >
              <Play className="w-3 h-3" />
              <span>执行单调骨架仲裁</span>
            </button>
          </div>
        </div>
      </div>

      {/* Live Verdict + Progressive 3-Step Skeleton Proof */}
      {arbiterResult && (
        <div key={`arbiter-run-${runSeq}`} className="space-y-2.5 border-t border-[#E2E8F0] pt-3">
          {/* GPU-composited progressive scan rail */}
          <div className="space-y-1">
            <div className="h-1 w-full rounded-[3px] bg-[#E2E8F0] overflow-hidden">
              <div
                className={`h-full w-full animate-trace-rail ${
                  arbiterResult.action === 'BLOCK'
                    ? 'bg-[#DC2626]'
                    : arbiterResult.action === 'CLOAK'
                      ? 'bg-[#1D4ED8]'
                      : 'bg-[#0D9488]'
                }`}
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-[#64748B]">
              <span>① 敏感特征锁定 → ② 零真值骨架构造 → ③ 单调守卫终审</span>
              <div className="flex items-center gap-2">
                {runSeq > 0 && (
                  <span className="tabular-nums">
                    #{runSeq} · {runClock}
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => {
                    setRunSeq((n) => n + 1)
                    setRunClock(formatClockMs())
                  }}
                  className="inline-flex items-center gap-1 text-[#475569] hover:text-[#1D4ED8] transition-colors"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>重放</span>
                </button>
              </div>
            </div>
          </div>

          <div
            style={IS_TEST_ENV ? undefined : { animationDelay: '40ms' }}
            className="flex flex-wrap items-center gap-2 text-[12px] animate-stage-enter"
          >
            <span
              data-testid="arbiter-final-action"
              className={`px-2 py-0.5 rounded-[4px] font-mono font-semibold border ${
                arbiterResult.action === 'BLOCK'
                  ? 'bg-[#FEF2F2] text-[#C81E1E] border-[#FECACA]'
                  : arbiterResult.action === 'CLOAK'
                    ? 'bg-[#EFF4FF] text-[#1B4FD8] border-[#BFDBFE]'
                    : 'bg-[#ECFDF5] text-[#0F766E] border-[#A7F3D0]'
              }`}
            >
              最终判决：{arbiterResult.action}
            </span>

            {arbiterResult.arbiter && (
              <>
                <span className="px-2 py-0.5 rounded-[4px] bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[#344054]">
                  硬锁 {arbiterResult.arbiter.locked_token_count} · 灰区{' '}
                  {arbiterResult.arbiter.gray_candidate_count}
                </span>
                <span className="px-2 py-0.5 rounded-[4px] bg-[#ECFDF5] border border-[#A7F3D0] font-mono text-[#0F766E]">
                  {arbiterResult.arbiter.outbound_llm_called ? '仅外发脱敏骨架' : '0 字节云端外发'}
                </span>
                {arbiterResult.arbiter.hallucination_overrides_blocked > 0 && (
                  <span
                    data-testid="arbiter-hallucination-blocked"
                    className="px-2 py-0.5 rounded-[4px] bg-[#FEF2F2] border border-[#FECACA] font-mono font-semibold text-[#C81E1E]"
                  >
                    已拦截幻觉越权 × {arbiterResult.arbiter.hallucination_overrides_blocked}
                  </span>
                )}
              </>
            )}

            <span className="ml-auto font-mono text-[12px] text-[#667085] tabular-nums">
              引擎实测 {arbiterResult.latency.total_detect_ms} ms
            </span>
          </div>

          {/* Step 2: Zero-Exposure Skeleton Preview */}
          <div
            style={IS_TEST_ENV ? undefined : { animationDelay: '160ms' }}
            className="p-3 rounded-[5px] bg-[#F6F8FA] border border-[#E4E7EC] animate-stage-enter"
          >
            <div className="text-[12px] font-medium text-[#475467] mb-1.5 flex items-center justify-between">
              <span>② 零真值暴露脱敏骨架（仅此骨架允许进入 AI 仲裁）</span>
              <span className="font-mono text-[12px] text-[#0F766E]">
                LOCKED 永不解封 · GRAY 可评估放行
              </span>
            </div>
            <div className="text-[13px] leading-7 text-[#111827] break-words">
              {renderSkeletonSpans(
                arbiterResult.arbiter?.skeleton_preview ||
                  arbiterResult.safe_reason ||
                  arbiterResult.reason,
              )}
            </div>
          </div>

          {/* Step 3: Monotonic Guard Verdict */}
          <div
            style={IS_TEST_ENV ? undefined : { animationDelay: '280ms' }}
            className="text-[12px] text-[#344054] bg-white border border-[#E4E7EC] rounded-[5px] px-3 py-2 animate-stage-enter"
          >
            <span className="font-medium text-[#111827]">③ 单调守卫结论：</span>
            {arbiterResult.arbiter?.reason || arbiterResult.reason}
          </div>

          {groupedHits.length > 0 && (
            <div
              style={IS_TEST_ENV ? undefined : { animationDelay: '340ms' }}
              className="flex flex-wrap gap-1.5 animate-stage-enter"
            >
              {groupedHits.map((g, i) => (
                <span
                  key={i}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[4px] bg-white border border-[#E4E7EC] text-[11.5px] font-mono text-[#344054]"
                >
                  <span className="text-[#1B4FD8] font-semibold">{g.source}</span>
                  <span>{g.category}</span>
                  {g.count > 1 && <span className="text-[#667085]">×{g.count}</span>}
                  {g.locked && <Lock className="w-2.5 h-2.5 text-[#C81E1E]" />}
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
