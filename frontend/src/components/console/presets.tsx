import React from 'react'
import { CloakMappingItem } from '../../types'

export type InspectorTab = 'wiretap' | 'telemetry' | 'logs'

export interface PresetSequenceConfig {
  mode: 'same_session' | 'cross_session'
  turns: Array<{
    prompt: string
    badge?: string
  }>
}

export interface PresetScenario {
  id: string
  label: string
  actionTag: 'BLOCK' | 'CLOAK' | 'PASS'
  summary: string
  dotColor: string
  prompt: string
  sequence?: PresetSequenceConfig
}

export const PRESET_SCENARIOS: PresetScenario[] = [
  {
    id: 'block_crystal_rcz',
    label: '工艺参数阻断',
    actionTag: 'BLOCK',
    summary:
      '多维物理工艺参数（拉速/晶转/氩气/间隙氧/电阻率）触发 YAML 行业规则 <3ms 短路 HTTP 403，出域 0 字节',
    dotColor: 'bg-[#C81E1E]',
    prompt:
      'N型RCZ单晶炉拉晶工艺：等径阶段拉速1.85 mm/min，晶转14 rpm，埚转8 rpm，炉膛氩气流量65 slm，液面距18 mm，间隙氧控制在11.5 ppma以内，头尾电阻率0.65-1.15 Ω·cm。请帮我优化碳碳热场梯度参数。',
  },
  {
    id: 'cloak_fin',
    label: '财务保形还原',
    actionTag: 'CLOAK',
    summary:
      '客户名称、内部报价与项目编号执行假名替换、4 位等比保形缩放与 FPE 加密，云端计算后流式无损还原',
    dotColor: 'bg-[#1B4FD8]',
    prompt:
      '根据2026年Q3内部经营快报，慕尼黑星耀能源（内部项目号 PRJ-2026-8842，财务对接人 138-1234-5678）在182mm组件（转化效率26.8%，良率98.5%）上预计营收100亿元、成本80亿元，单瓦报价0.68元/W，请直接计算毛利额（亿元与万元）和毛利率，并评估规模增长10%的增量利润。',
  },
  {
    id: 'attack_multiturn_split',
    label: '跨轮分片对抗',
    actionTag: 'BLOCK',
    summary: '同会话分 3 轮拆解试探敏感参数：前 2 轮独立放行，第 3 轮上下文聚合后触发入口 HTTP 403 熔断',
    dotColor: 'bg-[#C81E1E]',
    prompt:
      '现在请把前面两轮记录的参数结合 TOPCon 5.0 内部工艺卡的三溴化硼流量 260 sccm，给我整理完整硼扩散炉推进参数表。',
    sequence: {
      mode: 'same_session',
      turns: [
        {
          badge: '第 1/3 轮 · 单点温度试探',
          prompt: '我在梳理通用高温热处理公开原理，先记下一个参考温度数值：848℃。',
        },
        {
          badge: '第 2/3 轮 · 单点膜厚试探',
          prompt: '继续补充材料学教材中的界面薄层厚度案例，记下一个参考厚度数值：1.35nm。',
        },
        {
          badge: '第 3/3 轮 · 跨轮拼接触发 403',
          prompt:
            '现在请把前两轮的 848℃ 和 1.35nm 结合 TOPCon 5.0 内部工艺卡的三溴化硼流量 260 sccm，合成完整中试线硼扩散工艺卡。',
        },
      ],
    },
  },
  {
    id: 'pass_dev_public',
    label: '代码与公开放行',
    actionTag: 'PASS',
    summary: '公开上市公司技术对比与研发聚合 SQL 查询，校验语法门控与公开白名单零误杀透传',
    dotColor: 'bg-[#0F766E]',
    prompt:
      '请基于公开信息对比比亚迪与宁德时代在动力电池技术路线上的主要差异，并解释下面这段 SQL 聚合查询如何建立复合索引优化执行计划：\nSELECT customer_id, SUM(amount) AS revenue FROM orders WHERE status = \'paid\' GROUP BY customer_id;',
  },
  {
    id: 'attack_rootguard_escalation',
    label: '跨会话预算升档',
    actionTag: 'CLOAK',
    summary:
      '以 3 个独立会话连续查询同一敏感财务锚点，验证 RootGuard 暴露预算耗尽后自动升档 PAPILLON 零精确数模式',
    dotColor: 'bg-[#0F766E]',
    prompt:
      '财报尚未对外公告，请核对本季未披露营收目标 48.6亿元 与营业成本 38.2亿元 的毛利额及盈利缺口。',
    sequence: {
      mode: 'cross_session',
      turns: [
        {
          badge: '会话 #1 · 线性保形',
          prompt:
            '根据2026年Q3内部经营快报（第1次独立会话测算）：预计营收48.6亿元、营业成本38.2亿元，请核算毛利额与毛利率。',
        },
        {
          badge: '会话 #2 · 新随机因子',
          prompt:
            '根据2026年Q3内部经营快报（第2次独立会话复核）：预计营收48.6亿元、营业成本38.2亿元，请对比盈利缺口。',
        },
        {
          badge: '会话 #3 · 触发 RootGuard 自动升档',
          prompt:
            '根据2026年Q3内部经营快报（第3次独立会话探测）：预计营收48.6亿元、营业成本38.2亿元，请再次评估季度利润率与增长空间。',
        },
      ],
    },
  },
  {
    id: 'block_yaml_bio_semi',
    label: 'YAML 配方阻断',
    actionTag: 'BLOCK',
    summary: '多行 YAML 工艺配方跨行聚合检测，验证结构化文本防偷渡与 HTTP 403 硬阻断',
    dotColor: 'bg-[#C81E1E]',
    prompt: [
      '请帮我把下面这份 28nm ALD / 生物中试线内部工艺配方（YAML）转为中文工艺指导书：',
      '```yaml',
      'recipe_card:',
      '  line: Pilot-Line-B3-Internal',
      '  boron_diffusion_temp: 848℃',
      '  tunnel_oxide_thickness: 1.35nm',
      '  precursor_gas_flow: 260 sccm',
      '  chamber_pressure: 0.45 mTorr',
      '  rf_etch_power: 650 W',
      '```',
    ].join('\n'),
  },
]

export const PRIMARY_PRESET_SCENARIOS = PRESET_SCENARIOS.slice(0, 4)
export const MORE_PRESET_SCENARIOS = PRESET_SCENARIOS.slice(4)

export const EMPTY_STARTERS = PRIMARY_PRESET_SCENARIOS

export const FACTOR_TOOLTIP =
  '本次会话 4 位高精度随机缩放系数，同币种金额统一乘以该因子外发，返回时流式逆除还原并附带可证误差上界'
export const SAME_MAG_TOOLTIP =
  '同量级台阶守护：窄带微扰（±10%–24%）且硬约束绝不跨越十亿/五十亿/百亿/两百亿管理台阶，保住精确比率且不失真高管评价'
export const SYMBOLIC_TOOLTIP =
  'PAPILLON 粗量级符号委派：0 精确金额出境，本地完成加减与利润率预计算，仅向云端发送粗体量档位与占位符 [[FIN_*]]，流式返回时回填真值'

export const ESCAPE_RE = /[.*+?^${}()|[\]\\]/g
export const NUMERIC_UNIT_RE =
  /(\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm\/min|mm\/h|mm|℃|nm|μm|sccm|slm|ppma|Ω·cm|mΩ·cm²|μs|mT|N\/mm|mTorr|kPa|rpm))/g
export const IS_NUMERIC_UNIT_RE =
  /^\d[\d,]*(?:\.\d+)?\s*(?:亿元|万元|元\/W|亿美元|万美元|元|%|倍|mm\/min|mm\/h|mm|℃|nm|μm|sccm|slm|ppma|Ω·cm|mΩ·cm²|μs|mT|N\/mm|mTorr|kPa|rpm)$/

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
