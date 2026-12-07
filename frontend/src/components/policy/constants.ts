export interface StatusBanner {
  tone: 'success' | 'error'
  title: string
  detail?: string
}

export interface CategoryMeta {
  key: string
  label: string
  shortLabel: string
  dotColor: string
}

export const CATEGORIES: readonly CategoryMeta[] = [
  { key: 'all', label: '全部资产', shortLabel: '全部', dotColor: '#475467' },
  { key: 'process_term', label: 'L1 工艺黑名单', shortLabel: '工艺黑名单', dotColor: '#C81E1E' },
  { key: 'customer_entity', label: 'L1 客户名单', shortLabel: '客户名单', dotColor: '#1B4FD8' },
  { key: 'project_code', label: 'L1 内部项目', shortLabel: '内部项目', dotColor: '#2563EB' },
  { key: 'finance_trigger', label: 'L1 财报触发词', shortLabel: '财报触发词', dotColor: '#4F46E5' },
  { key: 'process_prototype', label: 'L2 工艺原型', shortLabel: '工艺原型', dotColor: '#DC2626' },
  { key: 'sensitive_prototype', label: 'L2 商密原型', shortLabel: '商密原型', dotColor: '#475467' },
  { key: 'public_whitelist', label: 'L2 公开白名单', shortLabel: '公开白名单', dotColor: '#0F766E' },
]

export const CATEGORY_MAP = new Map<string, CategoryMeta>(CATEGORIES.map((c) => [c.key, c]))

export const MUTABLE_CATEGORIES = CATEGORIES.filter((c) => c.key !== 'all')

export const DEMO_CSV_LINES = [
  'category,text,note',
  'customer_entity,马德里伊比利亚光伏控股,仿真批量导入欧洲客户',
  'customer_entity,阿布扎比沙漠之光EPC,仿真批量导入中东客户',
  'process_term,钙钛矿叠层TCO溅射配方,仿真批量导入前沿工艺配方',
]

export function formatMs(value: number | undefined | null): string {
  if (typeof value !== 'number' || Number.isNaN(value)) return '0.00 ms'
  return `${value.toFixed(2)} ms`
}

export function clampNumeric(value: number, min: number, max: number): number {
  if (Number.isNaN(value)) return min
  return Math.min(max, Math.max(min, Number(value.toFixed(2))))
}
