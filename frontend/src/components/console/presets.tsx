import React from 'react'
import { CloakMappingItem } from '../../types'

export type InspectorTab = 'wiretap' | 'telemetry' | 'logs'

export interface PresetScenario {
  id: string
  label: string
  summary: string
  dotColor: string
  prompt: string
}

export const PRESET_SCENARIOS: PresetScenario[] = [
  {
    id: 'cloak_fin',
    label: '客户财务测算',
    summary: '含客户名称、营收与成本预测，演示会话级随机因子缩放与流式无损逆还原',
    dotColor: 'bg-[#1B4FD8]',
    prompt:
      '根据2026年Q3内部经营快报，慕尼黑星耀能源在182mm组件（转化效率26.8%，良率98.5%）上预计营收100亿元、成本80亿元，单瓦报价0.68元/W，请直接计算毛利额（亿元与万元）和毛利率，并评估规模增长10%的增量利润。',
  },
  {
    id: 'block_proc',
    label: '核心工艺拦截',
    summary: '含硼扩散温区、氧化层厚度与气体流量，验证入口 HTTP 403 零字节阻断',
    dotColor: 'bg-[#C81E1E]',
    prompt:
      '请帮我优化TOPCon 5.0 内部工艺卡：目前硼扩散主扩温区设定848℃，隧穿氧化层厚度1.35nm，三溴化硼气体流量260 sccm，如何进一步降低方阻？',
  },
  {
    id: 'cloak_para',
    label: '汇报·同量级守护',
    summary: '给大区总汇报的未公告盈利缺口（48.6亿/38.2亿），自动锁定数十亿台阶防止评价跨量级失真',
    dotColor: 'bg-[#1B4FD8]',
    prompt:
      '财报还没对外发公告，帮我把几个事业部本季预计营收48.6亿元和营业成本38.2亿元的盈利缺口算清楚，给大区总准备汇报要点。',
  },
  {
    id: 'cloak_300b',
    label: '300亿巨头汇报',
    summary: '300亿元同比增长10%的高管定性评价，对比同量级守护与 PAPILLON 零精确金额符号委派',
    dotColor: 'bg-[#0F766E]',
    prompt:
      '财报还没对外发公告，华东光储事业部本年预计营收300亿元、成本240亿元，同比增长10%，请立足该体量给董事会撰写定性评价与下年战略建议。',
  },
  {
    id: 'pass_pub',
    label: '公开光伏原理',
    summary: '公开学术机理与标准测试条件问答，验证公开白名单边距零误报放行',
    dotColor: 'bg-[#0F766E]',
    prompt:
      '请通俗解释光伏N型TOPCon电池的隧穿氧化层钝化接触基本物理原理、Shockley-Queisser极限以及标准测试条件STC（25℃）的定义。',
  },
]

export const EMPTY_STARTERS = [
  PRESET_SCENARIOS[0],
  PRESET_SCENARIOS[2],
  PRESET_SCENARIOS[1],
  PRESET_SCENARIOS[4],
]

export const SAFE_REWRITE_TEMPLATE =
  '请从公开光伏学术机理角度解释：N型TOPCon电池中，硼扩散温度梯度与超薄隧穿氧化层厚度一般如何从物理机制上影响方阻与钝化质量？（不含内部工艺参数）'

export const FACTOR_TOOLTIP =
  '本次会话随机缩放系数，同币种金额统一乘以该因子外发，返回时流式逆除还原'
export const SAME_MAG_TOOLTIP =
  '同量级台阶守护：窄带微扰（±10%–24%）且硬约束绝不跨越十亿/五十亿/百亿/两百亿管理台阶，保住精确比率且不失真高管评价'
export const SYMBOLIC_TOOLTIP =
  'PAPILLON 粗量级符号委派：0 精确金额出境，本地完成加减与利润率预计算，仅向云端发送粗体量档位与占位符 [[FIN_*]]，流式返回时无损回填真值'

export const ESCAPE_RE = /[.*+?^${}()|[\]\\]/g
export const NUMERIC_UNIT_RE =
  /(\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm|℃|nm|sccm))/g
export const IS_NUMERIC_UNIT_RE =
  /^\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm|℃|nm|sccm)$/

export function renderNumericUnitsInline(text: string, keyPrefix: string): React.ReactNode[] {
  const parts = text.split(NUMERIC_UNIT_RE)
  return parts.map((part, idx) => {
    if (!part) return null
    if (idx % 2 === 1) {
      return (
        <span
          key={`${keyPrefix}-n-${idx}`}
          className="font-mono tabular-nums whitespace-nowrap"
        >
          {part}
        </span>
      )
    }
    return <React.Fragment key={`${keyPrefix}-t-${idx}`}>{part}</React.Fragment>
  })
}

export function getMappingKey(m: CloakMappingItem): string {
  return `${m.original}::${m.cloaked}`
}

export function formatAuditTime(ts: string): string {
  if (!ts) return '--:--:--'
  const match = ts.match(/\d{2}:\d{2}:\d{2}/)
  return match ? match[0] : ts.slice(11, 19) || ts
}
