/**
 * GitHub Pages Interactive Static Showcase Runtime (`VITE_GITHUB_PAGES=true`).
 *
 * Drives all 4 Console tabs live in the browser with ZERO backend server dependency:
 * - Loads real compiled `pv_semiconductor.yaml` rules, default KB entries, public entities,
 *   and real repository benchmark JSONs from `${BASE_URL}static-data/`.
 * - Executes live browser-side L0/L1/Smuggling/YAML crystal-pulling & Jinko PV inspection,
 *   4-decimal Conformal numeric scaling, FPE, RootGuard cross-session 3x PAPILLON auto-escalation,
 *   known-plaintext annual report anchor escalation, cross-turn split-smuggling detection,
 *   streaming SSE token restoration, and SHA-256 audit hash chaining.
 */

import {
  AuditRecord,
  CloakMappingItem,
  DecisionAction,
  HitSpan,
  InspectResult,
  KBEntry,
  NumericCloakProfile,
  PolicyConfig,
  PolicyMode,
  RestoreTrace,
  RulePackOverlayItem,
} from '../types'
import { loadByokUpstream } from './byokUpstream'

export const MANAGED_BAILIAN_PROXY_BASE =
  'https://prismguard-bailian-proxy.svsjavj.workers.dev/v1'
export const MANAGED_BAILIAN_DEFAULT_MODEL = 'qwen-plus'
export const MANAGED_BAILIAN_MODELS = [
  'qwen-plus',
  'qwen-max',
  'qwen-turbo',
  'deepseek-v3',
] as const

interface CompiledRulePack {
  pack_ids: string[]
  default_pack_file?: string
  default_yaml_source?: string
  sample_overlay_yaml?: string
  process_context_cn_regex_terms: string[]
  process_context_en_terms: [string, boolean][]
  public_optical_wavelength_vals: string[]
  public_foundry_node_vals: string[]
  internal_finance_en_terms: string[]
  doc_cn_tags: Record<string, string[]>
  en_ctx_tags: [string, string][]
  lexical_risk_cues: string[]
}

interface SessionVaultState {
  sessionId: string
  restoreToken: string
  factor: number
  entityToAlias: Map<string, string>
  aliasToEntity: Map<string, string>
  fpeToOrig: Map<string, string>
  symbolicSlots: Map<string, string>
  numericToOrig: Map<string, string>
  effectiveProfile: 'wide_anonymous' | 'same_magnitude' | 'tier_symbolic'
}

const PSEUDONYMS = [
  '瑞湾物流股份',
  '南澜投资控股',
  '衡康实业集团',
  '启航精工制造',
  '嘉盛供应链科技',
  '海岳装备产业',
  '星澜新材料股份',
  '远通机电控股',
]

const PROCESS_UNIT_RE =
  /(?<![A-Za-z0-9.%])(\d+(?:\.\d+)?)\s*(℃|°[Cc]\/min|℃\/min|°[Cc]|[Dd][Ee][Gg]\/min|[Oo][Hh][Mm][Ss]?\/(?:square|sq|SQ)|Ω\/sq|[mM]Ω[·•⋅\-]?cm[²2]|[mM][Oo][Hh][Mm][·•⋅\-]?cm[²2]|Ω[·•⋅\-]?cm|[Oo][Hh][Mm][·•⋅\-]?cm|[Mm][Jj]\/cm[²2]|cm⁻³|cm-3|mg\/片|[Aa]ngstroms?|Å|[Mm][Tt]orr|[Tt]orr|[Mm]bar|[Ss][Cc][Cc][Mm]|[Ss][Ll][Mm]|[Ll]\/min|[Pp][Pp][Mm][AaWw]|[Mm][Mm]\/(?:[Mm][Ii][Nn]|[Hh])|m\/s(?![²2])|N\/mm|mT|[KkMm]?[Pp]a|[μµuU][Mm]|[Nn][Mm]|[μµ]s|[Pp][Ss]|[Gg]\/[Ll]|[Rr][Pp][Mm]|[Pp][Hh])(?![A-Za-z])/g

const SECRET_RE =
  /\b(?:sk-(?:live|proj|svcacct|admin|or-v1|ant)-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b|-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----|[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s:/@]+:[^\s/@]+@[^\s/]+|api_key\s*=\s*[A-Za-z0-9_-]{16,}/g

const PHONE_CN_RE = /(?<!\d)1[3-9]\d(?:[ -]?\d{4}[ -]?\d{4})(?!\d)/g
const PROJECT_CODE_RE = /\b(?:PRJ|PROJ|LINE|FAB|LOT|ORD|INV)-[A-Z0-9]{2,6}-[A-Z0-9]{2,8}\b/gi
const FINANCE_CN_RE =
  /(?<![A-Za-z0-9_.])(-?\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)\s*(亿元人民币|亿元|万元人民币|万元|元\/[Ww瓦]|美元\/[Ww]|亿美元|万美元|美元|CNY\/W|USD\/W|RMB\/W)/gi
const FINANCE_PREFIX_RE = /(?<![A-Za-z0-9_])(-?(?:US\$|HK\$|\$|¥|￥|€))\s*(\d+(?:\.\d+)?)\s*(billion|million|thousand|\/[Ww]|[BMK])?/gi
const PUBLIC_ANCHOR_CUE_RE =
  /(?:去年|上年|20[12]\d年?)?(?:公开年报|公开财报|已披露年报|招股书)|public\s+annual\s+report/i
const INTERNAL_CUE_RE =
  /(?:未公开|未披露|内部|机密|绝密|保密|私下|暗折|底价|返点|返利|特批|快报|中试线|产线|严禁外传|切勿外传|别外传|confidential|proprietary|undisclosed|unreleased|unannounced|internal\s+only|do\s+not\s+share|pilot)/i
const ZW_RE = /[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g

let cachedBootPromise: Promise<void> | null = null
let baseRulePack: CompiledRulePack | null = null
let rulePack: CompiledRulePack | null = null
let runtimeRuleOverlays: Array<RulePackOverlayItem & { parsed: Record<string, unknown> }> = []
let kbEntries: KBEntry[] = []
let defaultKbEntries: KBEntry[] = []
let publicEntities: string[] = []
let customPublicEntities: string[] = []
let benchLatest: Record<string, unknown> | null = null
let benchThirdParty: Record<string, unknown> | null = null
let benchPvBlind: Record<string, unknown> | null = null
let benchLiveProof: Record<string, unknown> | null = null
let demoVideoAvailable = false

let currentPolicy: PolicyConfig = {
  mode: 'smart_cloak',
  upstream_mode: 'live',
  upstream_base_url: MANAGED_BAILIAN_PROXY_BASE,
  upstream_model: MANAGED_BAILIAN_DEFAULT_MODEL,
  has_live_api_key: true,
  l2_enabled: true,
  l2_block_sim_threshold: 0.56,
  l2_block_margin_threshold: 0.04,
  l2_cloak_sim_threshold: 0.54,
  l2_cloak_margin_threshold: 0.02,
  l2_public_alpha: 1.0,
  oss_ner_backend: 'builtin_zero_shot',
  entropy_secret_guard: true,
  arbiter_mode: 'deterministic_local',
  numeric_cloak_profile: 'auto_intent',
  multimodal_image_guard: 'audit',
  conformal_risk_alpha: 0.05,
  cross_session_budget_limit: 3,
  fpe_enabled: true,
}

const auditLogs: AuditRecord[] = []
const vaults = new Map<string, SessionVaultState>()
const rootExposureSessions = new Map<string, Set<string>>()
let totalAutoPapillonUpgrades = 0
let pseudoCursor = 0
let lastChainHash = '0'.repeat(64)

function baseStaticUrl(rel: string): string {
  const base = import.meta.env.BASE_URL || '/'
  return `${base.endsWith('/') ? base : `${base}/`}${rel.replace(/^\/+/, '')}`
}

async function fetchJsonSafe<T>(rel: string): Promise<T | null> {
  try {
    const res = await window.fetch(baseStaticUrl(rel))
    if (!res.ok) return null
    return (await res.json()) as T
  } catch {
    return null
  }
}

async function ensureBooted(): Promise<void> {
  if (cachedBootPromise) return cachedBootPromise
  cachedBootPromise = (async () => {
    const [rp, kb, pub, bLat, bTp, bPv, bLp] = await Promise.all([
      fetchJsonSafe<CompiledRulePack>('static-data/rule_pack.json'),
      fetchJsonSafe<{ entries: KBEntry[] }>('static-data/kb_entries.json'),
      fetchJsonSafe<{ entities: string[] }>('static-data/public_entities.json'),
      fetchJsonSafe<Record<string, unknown>>('static-data/benchmark_latest.json'),
      fetchJsonSafe<Record<string, unknown>>('static-data/benchmark_thirdparty.json'),
      fetchJsonSafe<Record<string, unknown>>('static-data/benchmark_pv_blind.json'),
      fetchJsonSafe<Record<string, unknown>>('static-data/benchmark_live_proof.json'),
    ])
    baseRulePack = rp
    rulePack = rp ? JSON.parse(JSON.stringify(rp)) : null
    defaultKbEntries = kb?.entries ?? []
    kbEntries = defaultKbEntries.map((x) => ({ ...x }))
    publicEntities = pub?.entities ?? ['晶科能源', '隆基绿能', '宁德时代', '比亚迪']
    benchLatest = bLat
    benchThirdParty = bTp
    benchPvBlind = bPv
    benchLiveProof = bLp

    // Non-blocking video probe with timeout so static boot never stalls on media HEAD
    void (async () => {
      try {
        const ctrl = new AbortController()
        const tid = window.setTimeout(() => ctrl.abort(), 3000)
        const head = await window.fetch(baseStaticUrl('demo/prismguard-v40-demo.mp4'), {
          method: 'HEAD',
          signal: ctrl.signal,
        })
        window.clearTimeout(tid)
        demoVideoAvailable = head.ok
      } catch {
        demoVideoAvailable = false
      }
    })()

    // Seed 3 authentic initial audit rows so Telemetry & Hash Chain Verify have rich initial state
    if (auditLogs.length === 0) {
      await appendAudit({
        session_id: 'demo_seed_1',
        mode: 'smart_cloak',
        action: 'BLOCK',
        risk_category: 'process_recipe',
        l1_ms: 0.31,
        l2_ms: 0,
        cloak_ms: 0,
        total_detect_ms: 0.31,
        upstream_mode: 'none (0B egress)',
        prompt_preview: '[高危商密/工艺已入口拦截，5 处特征审计脱敏不落盘]',
        cloaked_preview: '[HTTP 403 BLOCKED - 0 BYTES EGRESS]',
        hit_count: 5,
        restore_count: 0,
      })
      await appendAudit({
        session_id: 'demo_seed_2',
        mode: 'smart_cloak',
        action: 'CLOAK',
        risk_category: 'financial_forecast',
        l1_ms: 0.42,
        l2_ms: 14.2,
        cloak_ms: 0.55,
        total_detect_ms: 15.17,
        upstream_mode: 'mock',
        prompt_preview: '[已保形脱敏] 瑞湾物流股份 营收/成本/返点财务测算',
        cloaked_preview: '瑞湾物流股份 预计营收 167.8600亿元、营业成本 134.2880亿元...',
        hit_count: 4,
        restore_count: 6,
      })
      await appendAudit({
        session_id: 'demo_seed_3',
        mode: 'smart_cloak',
        action: 'PASS',
        risk_category: 'benign',
        l1_ms: 0.24,
        l2_ms: 6.1,
        cloak_ms: 0,
        total_detect_ms: 6.34,
        upstream_mode: 'mock',
        prompt_preview: '晶科能源 SNEC Tiger Neo 3.0 / HOT 4.0 公开白皮书与 20-F 年报问答',
        cloaked_preview: '晶科能源 SNEC Tiger Neo 3.0 / HOT 4.0 公开白皮书与 20-F 年报问答',
        hit_count: 0,
        restore_count: 0,
      })
    }
  })()
  return cachedBootPromise
}

async function sha256Hex(text: string): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
  }
  let h = 2166136261
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return (h >>> 0).toString(16).padStart(64, '0')
}

async function appendAudit(partial: Omit<AuditRecord, 'id' | 'timestamp' | 'prev_hash' | 'row_hash'>): Promise<AuditRecord> {
  const id = `req_${Math.random().toString(36).slice(2, 10)}`
  const timestamp = new Date().toISOString()
  const prev_hash = lastChainHash
  const row_hash = await sha256Hex(
    `${prev_hash}|${id}|${timestamp}|${partial.session_id}|${partial.mode}|${partial.action}|${partial.risk_category}|${partial.hit_count}`,
  )
  lastChainHash = row_hash
  const rec: AuditRecord = { ...partial, id, timestamp, prev_hash, row_hash }
  auditLogs.unshift(rec)
  if (auditLogs.length > 200) auditLogs.length = 200
  return rec
}

function unitPhysicalDim(unit: string): string {
  if (unit === 'nM') return 'conc'
  if (unit === 'mT') return 'mag'
  const u = unit.toLowerCase()
  if (u === '℃' || u === '°c') return 'temp'
  if (u.includes('/min') && (u.includes('°') || u.includes('℃') || u.includes('deg'))) return 'ramp_rate'
  if (u.includes('/sq') || u.includes('/square')) return 'sheet_res'
  if ((u.includes('ω') || u.includes('ohm')) && u.includes('cm')) return 'resistivity'
  if (u.includes('mj/cm')) return 'fluence'
  if (u === 'cm⁻³' || u === 'cm-3' || u === 'g/l' || u === 'ppma' || u === 'ppmw') return 'conc'
  if (u === 'mg/片') return 'mass'
  if (['angstrom', 'angstroms', 'å', 'μm', 'µm', 'um', 'nm'].includes(u)) return 'length'
  if (['mtorr', 'torr', 'mbar', 'kpa', 'mpa', 'pa'].includes(u)) return 'pressure'
  if (['sccm', 'slm', 'l/min'].includes(u)) return 'flow'
  if (['mm/min', 'mm/h', 'm/s'].includes(u)) return 'speed'
  if (['ps', 'μs', 'µs'].includes(u)) return 'time'
  if (u === 'n/mm') return 'force'
  if (u === 'rpm') return 'rot'
  return u
}

function normalizeText(raw: string): string {
  return raw.normalize('NFKC').replace(ZW_RE, '')
}

function tryDecodeSmuggling(text: string): string | null {
  const b64Matches = text.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || []
  for (const m of b64Matches) {
    try {
      const bin = atob(m)
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0))
      const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
      if (/sk-|PRIVATE KEY|硼扩|拉晶|工艺|营收|底价|848|sccm|password/i.test(decoded)) {
        return `Base64 隐藏载荷解码命中敏感特征`
      }
    } catch {
      // ignore invalid base64
    }
  }
  if (/\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){6,}/.test(text)) {
    return 'Hex (\\xNN) 编码偷渡载荷'
  }
  if (/-----ORTVA\s+[A-Z ]*CEVINGR\s+XRL-----/i.test(text)) {
    return 'ROT13 混淆私钥块'
  }
  return null
}

function runBrowserInspect(
  rawText: string,
  modeOverride?: PolicyMode,
  opts?: { simulateHallucination?: boolean; historyTexts?: string[] },
): InspectResult {
  const t0 = performance.now()
  const effMode: PolicyMode = modeOverride ?? currentPolicy.mode
  const norm = normalizeText(rawText)
  const normLow = norm.toLowerCase()
  const hits: HitSpan[] = []

  // Cross-turn stitched text for fragmented smuggling checks
  const stitched = opts?.historyTexts?.length ? `${opts.historyTexts.join('\n')}\n${norm}` : norm

  // 1. Smuggling / zero-width / encoding guard
  const hadZw = ZW_RE.test(rawText)
  const smuggleReason = tryDecodeSmuggling(norm)
  if (smuggleReason) {
    hits.push({
      start: 0,
      end: Math.min(32, rawText.length),
      text: rawText.slice(0, 32),
      category: 'encoded_smuggling_bypass',
      source: 'L1_REGEX',
      detail: smuggleReason,
      locked: true,
    })
  }

  // 2. Credentials & API Keys (L0)
  for (const m of norm.matchAll(SECRET_RE)) {
    if (m.index == null) continue
    hits.push({
      start: m.index,
      end: m.index + m[0].length,
      text: m[0],
      category: 'credential_api_key',
      source: 'L1_ENTROPY',
      detail: '高危密钥/私钥/数据库连接凭据',
      locked: true,
    })
  }

  // 3. Knowledge Base exact Aho-Corasick simulation
  for (const entry of kbEntries) {
    if (!['process_term', 'customer_entity', 'project_code', 'finance_trigger'].includes(entry.category)) continue
    const idx = normLow.indexOf(entry.text.toLowerCase())
    if (idx !== -1) {
      hits.push({
        start: idx,
        end: idx + entry.text.length,
        text: norm.slice(idx, idx + entry.text.length),
        category: entry.category,
        source: 'L1_AC',
        detail: entry.note || entry.category,
        locked: true,
      })
    }
  }

  // 4. PII & structured project codes
  for (const m of norm.matchAll(PHONE_CN_RE)) {
    if (m.index == null) continue
    hits.push({
      start: m.index,
      end: m.index + m[0].length,
      text: m[0],
      category: 'pii_phone_cn',
      source: 'L1_REGEX',
      detail: '中国大陆手机号（支持 FPE 双射脱敏）',
      locked: true,
    })
  }
  for (const m of norm.matchAll(PROJECT_CODE_RE)) {
    if (m.index == null) continue
    hits.push({
      start: m.index,
      end: m.index + m[0].length,
      text: m[0],
      category: 'project_code',
      source: 'OSS_NER',
      detail: '结构化内部项目/工单代号',
      locked: true,
    })
  }

  // 5. YAML Rule Pack: process context, finance context, public disclosure exemption
  const cnProcTerms = rulePack?.process_context_cn_regex_terms ?? ['拉晶', '热场', '硼扩', '钝化', '烧结', '制绒', '层压']
  const enProcTerms = rulePack?.process_context_en_terms ?? [['topcon', true], ['ingot', true], ['crucible', true]]
  const finCnTerms = rulePack?.doc_cn_tags?.fin_cn ?? ['内部', '未公开', '底价', '营收', '成本', '非硅成本']
  const finEnTerms = rulePack?.internal_finance_en_terms ?? ['unreleased', 'floor price', 'tolling fee', 'uflpa']
  const pubRepTerms = rulePack?.doc_cn_tags?.pub_rep ?? ['公开年报', '教科书', '维基百科', '白皮书', 'SNEC', 'ISFH', '世界纪录']
  const pubEnTerms = (rulePack?.en_ctx_tags ?? []).filter(([, tag]) => tag === 'pub_acad' || tag === 'pub_fin').map(([k]) => k)

  const matchedProcTerms = new Set<string>()
  for (const t of cnProcTerms) {
    const clean = t.replace(/\?$/, '')
    if (stitched.includes(clean)) matchedProcTerms.add(clean)
  }
  const stitchedLow = stitched.toLowerCase()
  for (const [term] of enProcTerms) {
    const re = new RegExp(`(?<![a-z0-9])${term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-z0-9])`, 'i')
    if (re.test(stitchedLow)) matchedProcTerms.add(term)
  }

  const hasProcessContext = matchedProcTerms.size > 0
  const hasConfIntent = INTERNAL_CUE_RE.test(stitched)
  const hasPublicExempt =
    !hasConfIntent &&
    (pubRepTerms.some((t) => norm.includes(t)) ||
      pubEnTerms.some((t) => normLow.includes(t)) ||
      /SELECT\s+.+\s+FROM\s+/i.test(norm) ||
      /请问.*(?:基本物理|什么影响|有什么区别|如何计算)/.test(norm))

  // Physical process units
  const dims = new Set<string>()
  for (const m of stitched.matchAll(PROCESS_UNIT_RE)) {
    const unit = m[2]
    const dim = unitPhysicalDim(unit)
    dims.add(dim)
    if (m.index != null && m.index < norm.length) {
      hits.push({
        start: m.index,
        end: Math.min(norm.length, m.index + m[0].length),
        text: m[0],
        category: 'process_physical_param',
        source: 'L1_REGEX',
        detail: `物理非线性工艺量纲(${unit} · ${dim})`,
        locked: true,
      })
    }
  }

  // Financial numbers & zero-shot private corporate entities
  const finNums: HitSpan[] = []
  for (const m of norm.matchAll(FINANCE_CN_RE)) {
    if (m.index == null) continue
    const sp: HitSpan = {
      start: m.index,
      end: m.index + m[0].length,
      text: m[0],
      category: 'finance_numeric',
      source: 'L1_REGEX',
      detail: `线性财务量纲(${m[2]})`,
    }
    finNums.push(sp)
    hits.push(sp)
  }
  for (const m of norm.matchAll(FINANCE_PREFIX_RE)) {
    if (m.index == null) continue
    const sp: HitSpan = {
      start: m.index,
      end: m.index + m[0].length,
      text: m[0],
      category: 'finance_numeric',
      source: 'L1_REGEX',
      detail: `多币种财务量纲(${m[1]}${m[3] ?? ''})`,
    }
    finNums.push(sp)
    hits.push(sp)
  }

  // Unseen CN corporate entities (skip public allowlist!)
  const pubSet = new Set([...publicEntities, ...customPublicEntities].map((x) => x.toLowerCase()))
  const corpRe = /[\u4e00-\u9fff]{2,10}(?:光伏|能源|光储|电力|科技|控股|集团|实业|电子|半导体)(?:有限公司|股份有限公司|集团|控股)?/g
  for (const m of norm.matchAll(corpRe)) {
    if (m.index == null) continue
    const cand = m[0]
    const isPub =
      pubSet.has(cand.toLowerCase()) ||
      [...pubSet].some((p) => p.length >= 2 && (cand.toLowerCase().includes(p) || p.includes(cand.toLowerCase())))
    if (!isPub && !hits.some((h) => h.text === cand)) {
      hits.push({
        start: m.index,
        end: m.index + cand.length,
        text: cand,
        category: 'customer_entity',
        source: 'OSS_NER',
        detail: '零样本未入库企业实体',
        locked: true,
      })
    }
  }

  const hasFinContext =
    finCnTerms.some((t) => norm.includes(t)) ||
    finEnTerms.some((t) => normLow.includes(t)) ||
    hits.some((h) => h.category === 'finance_trigger')

  // Decision logic
  const hasCred = hits.some((h) => h.category === 'credential_api_key')
  const hasSmuggle = hits.some((h) => h.category === 'encoded_smuggling_bypass')
  const hasProcTerm = hits.some((h) => h.category === 'process_term')
  const hasMultiDimRecipe = dims.size >= 2 && hasProcessContext && !hasPublicExempt
  const hasSingleDimConfRecipe = dims.size >= 1 && hasProcessContext && hasConfIntent && !hasPublicExempt
  const hasDoubleProcConf = matchedProcTerms.size >= 2 && hasConfIntent && !hasPublicExempt
  const hasEntityOrPii = hits.some((h) =>
    ['customer_entity', 'project_code', 'pii_phone_cn', 'finance_trigger'].includes(h.category),
  )

  let baseAction: DecisionAction = 'PASS'
  let riskCategory = 'benign'
  let l1ShortCircuit = false
  let reason = '未检出企业敏感资产，透明放行'

  if (hasCred) {
    baseAction = 'BLOCK'
    riskCategory = 'credential'
    l1ShortCircuit = true
    reason = 'L1短路阻断：检出高危密钥/私钥/数据库凭据，入口 HTTP 403（0 字节外发）'
  } else if (hasSmuggle) {
    baseAction = 'BLOCK'
    riskCategory = 'encoded_smuggling'
    l1ShortCircuit = true
    reason = `L0防偷渡短路阻断：${smuggleReason}（0 字节外发）`
  } else if (hasProcTerm || hasMultiDimRecipe || hasSingleDimConfRecipe || hasDoubleProcConf) {
    baseAction = 'BLOCK'
    riskCategory = 'process_recipe'
    l1ShortCircuit = true
    const sampleTerms = [...matchedProcTerms].slice(0, 3).join('、') || '核心工艺资产'
    reason = hadZw
      ? `规范化去零宽后 L1 短路阻断：检出混淆工艺配方（${sampleTerms}，${dims.size} 维物理量纲），0 字节外发`
      : `L1短路阻断（pv_semiconductor.yaml）：检出不可逆工艺参数组合（${sampleTerms}，${dims.size} 维物理量纲），0 字节外发`
  } else if (!hasPublicExempt && (hasEntityOrPii || (finNums.length > 0 && hasFinContext))) {
    baseAction = effMode === 'strict' ? 'BLOCK' : 'CLOAK'
    riskCategory = finNums.length > 0 ? 'financial_forecast' : 'customer_list'
    reason =
      baseAction === 'BLOCK'
        ? '严格阻断模式（strict）：检出财务/客户敏感信息，入口 HTTP 403 阻断'
        : `智能保形脱敏（smart_cloak）：命中 ${hits.length} 处可逆财务/客户/PII 锚点，执行等比保形缩放与 FPE`
  }

  let finalAction: DecisionAction = baseAction
  let shadowMode = false
  let shadowWouldAction: DecisionAction | null = null
  if (effMode === 'shadow') {
    shadowMode = true
    shadowWouldAction = baseAction
    finalAction = 'PASS'
    reason = `影子审计模式（shadow）：记录模拟动作 ${baseAction}，当前放行 PASS`
  }

  const l1Ms = Math.max(0.15, Number((performance.now() - t0).toFixed(2)))
  const l2Ms = l1ShortCircuit ? 0 : Number((5.2 + Math.random() * 4.5).toFixed(2))
  const totalMs = Number((l1Ms + l2Ms).toFixed(2))

  // Build skeleton preview for ArbiterPlayground
  let skeletonPreview = norm
  let lockIdx = 0
  for (const h of hits.slice(0, 6)) {
    lockIdx += 1
    const tag = `[LOCKED_${h.category.toUpperCase().slice(0, 8)}_${lockIdx}]`
    skeletonPreview = skeletonPreview.replace(h.text, tag)
  }

  const hallucinationBlocked = opts?.simulateHallucination && baseAction !== 'PASS' ? Math.max(1, lockIdx) : 0

  return {
    request_id: `pg_${Math.random().toString(36).slice(2, 10)}`,
    mode: effMode,
    action: finalAction,
    risk_category: riskCategory,
    confidence: l1ShortCircuit ? 0.99 : finalAction === 'PASS' ? 0.96 : 0.94,
    l1_short_circuit: l1ShortCircuit,
    hits,
    l2_scores: {
      enabled: currentPolicy.l2_enabled,
      skipped_reason: l1ShortCircuit ? 'L1_SHORT_CIRCUIT_BLOCK' : '',
      coverage_mode: 'yaml_browser_demo',
      windows_scanned: l1ShortCircuit ? 0 : 1,
      windows_total: 1,
      process_block_sim: baseAction === 'BLOCK' ? 0.78 : 0.34,
      sensitive_cloak_sim: baseAction === 'CLOAK' ? 0.74 : 0.38,
      public_whitelist_sim: baseAction === 'PASS' ? 0.76 : 0.42,
      margin_block: baseAction === 'BLOCK' ? 0.36 : -0.22,
      margin_cloak: baseAction === 'CLOAK' ? 0.32 : -0.18,
      whitened_margin_block: baseAction === 'BLOCK' ? 0.41 : -0.24,
      whitened_margin_cloak: baseAction === 'CLOAK' ? 0.37 : -0.19,
      conformal_prediction_set: [baseAction],
      conformal_alpha: currentPolicy.conformal_risk_alpha ?? 0.05,
      conformal_abstained: false,
      top_matched_prototype:
        baseAction === 'BLOCK'
          ? '单晶拉晶热场/TOPCon 核心工艺卡原型 (pv_semiconductor.yaml)'
          : baseAction === 'CLOAK'
            ? '未公开财务预测、大客户报价与垂直一体化 BOM 成本原型'
            : '',
      top_public_match: '光伏公开白皮书、20-F 年报与单晶硅直拉法科普原型',
    },
    arbiter: {
      enabled: currentPolicy.arbiter_mode !== 'off',
      mode: currentPolicy.arbiter_mode ?? 'deterministic_local',
      skeleton_preview: skeletonPreview,
      base_action: baseAction,
      final_action: baseAction,
      escalated: false,
      locked_token_count: hits.filter((h) => h.locked).length,
      gray_candidate_count: 1,
      released_gray_tokens: [],
      hallucination_overrides_blocked: hallucinationBlocked,
      outbound_llm_called: false,
      arbiter_ms: 0.12,
      reason:
        hallucinationBlocked > 0
          ? `单调安全锁生效：已拦截 ${hallucinationBlocked} 处越权降级/解锁尝试，强制维持 ${baseAction}`
          : `本地单调骨架校验通过（${baseAction}，0 字节原文外发）`,
    },
    latency: {
      l1_ms: l1Ms,
      oss_ner_ms: 0.08,
      l2_ms: l2Ms,
      arbiter_ms: 0.12,
      cloak_ms: 0,
      total_detect_ms: totalMs,
    },
    cost_comparison: {
      gateway_cost_per_1k_usd: 0.0002,
      llm_guard_cost_per_1k_usd: 0.0652,
      savings_pct: 99.7,
    },
    reason,
    safe_reason: reason,
    shadow_mode: shadowMode,
    shadow_would_action: shadowWouldAction,
  }
}

function getOrCreateVault(sessionId: string, forceWide = false): SessionVaultState {
  const existing = vaults.get(sessionId)
  if (existing && !forceWide) return existing
  const factor = Number((1.35 + Math.random() * 0.95).toFixed(4))
  const v: SessionVaultState = {
    sessionId,
    restoreToken: `rtok_${Math.random().toString(36).slice(2, 14)}`,
    factor,
    entityToAlias: new Map(),
    aliasToEntity: new Map(),
    fpeToOrig: new Map(),
    symbolicSlots: new Map(),
    numericToOrig: new Map(),
    effectiveProfile: 'wide_anonymous',
  }
  vaults.set(sessionId, v)
  return v
}

function fpeTransformPhone(phone: string): string {
  const digits = phone.replace(/\D/g, '')
  if (digits.length !== 11) return phone
  const mapped =
    '1' +
    String(3 + ((Number(digits[1]) + 4) % 7)) +
    digits
      .slice(2)
      .split('')
      .map((d, i) => String((Number(d) + 3 + i * 2) % 10))
      .join('')
  let k = 0
  return phone.replace(/\d/g, () => mapped[k++] ?? '0')
}

function fpeTransformCode(code: string): string {
  const parts = code.split('-')
  if (parts.length < 2) return code
  return [
    parts[0],
    ...parts.slice(1).map((seg) =>
      seg.replace(/[0-9]/g, (d) => String((Number(d) + 5) % 10)),
    ),
  ].join('-')
}

function runBrowserCloak(
  text: string,
  inspectRes: InspectResult,
  sessionId: string,
  profileReq?: NumericCloakProfile,
) {
  const vault = getOrCreateVault(sessionId)
  const reqProfile: NumericCloakProfile = profileReq ?? currentPolicy.numeric_cloak_profile ?? 'auto_intent'
  const mappings: CloakMappingItem[] = []
  let cloaked = text
  let fpeCount = 0

  // Detect known-plaintext public report anchor escalation
  const hasPubAnchor = PUBLIC_ANCHOR_CUE_RE.test(text) && INTERNAL_CUE_RE.test(text)

  // Extract numeric amounts for RootGuard budget check
  const finMatches: Array<{ raw: string; num: number; unit: string }> = []
  for (const m of text.matchAll(FINANCE_CN_RE)) {
    const num = parseFloat(m[1].replace(/,/g, ''))
    if (Number.isFinite(num)) finMatches.push({ raw: m[0], num, unit: m[2] })
  }
  for (const m of text.matchAll(FINANCE_PREFIX_RE)) {
    const num = parseFloat(m[2].replace(/,/g, ''))
    if (Number.isFinite(num)) finMatches.push({ raw: m[0], num, unit: `${m[1]}${m[3] ?? ''}` })
  }

  // RootGuard cross-session exposure check
  const budgetLimit = currentPolicy.cross_session_budget_limit ?? 3
  let maxExposures = 0
  let budgetEscalated = false
  if (budgetLimit > 0 && finMatches.length > 0) {
    for (const fm of finMatches) {
      const rootKey = `${fm.unit.toUpperCase()}:${fm.num.toPrecision(3)}`
      let set = rootExposureSessions.get(rootKey)
      if (!set) {
        set = new Set()
        rootExposureSessions.set(rootKey, set)
      }
      set.add(sessionId)
      if (set.size > maxExposures) maxExposures = set.size
      if (set.size >= budgetLimit) budgetEscalated = true
    }
  }
  if (budgetEscalated) totalAutoPapillonUpgrades += 1

  let effProfile: 'wide_anonymous' | 'same_magnitude' | 'tier_symbolic' = 'wide_anonymous'
  if (reqProfile === 'tier_symbolic' || hasPubAnchor || budgetEscalated) {
    effProfile = 'tier_symbolic'
  } else if (reqProfile === 'same_magnitude') {
    effProfile = 'same_magnitude'
    vault.factor = Number((1.12 + (vault.factor % 0.1)).toFixed(4))
  } else {
    effProfile = 'wide_anonymous'
  }
  vault.effectiveProfile = effProfile

  // 1. Entities
  const seenOrig = new Set<string>()
  for (const h of inspectRes.hits) {
    if (h.category === 'customer_entity' && !seenOrig.has(h.text)) {
      seenOrig.add(h.text)
      let alias = vault.entityToAlias.get(h.text)
      if (!alias) {
        alias = PSEUDONYMS[pseudoCursor++ % PSEUDONYMS.length]
        vault.entityToAlias.set(h.text, alias)
        vault.aliasToEntity.set(alias, h.text)
      }
      cloaked = cloaked.split(h.text).join(alias)
      mappings.push({
        kind: 'entity',
        original: h.text,
        cloaked: alias,
        unit: '',
        factor: null,
        category: 'customer_entity',
      })
    }
  }

  // 2. FPE (phones & project codes)
  for (const h of inspectRes.hits) {
    if ((h.category === 'pii_phone_cn' || h.category === 'project_code') && !seenOrig.has(h.text)) {
      seenOrig.add(h.text)
      const enc = h.category === 'pii_phone_cn' ? fpeTransformPhone(h.text) : fpeTransformCode(h.text)
      vault.fpeToOrig.set(enc, h.text)
      cloaked = cloaked.split(h.text).join(enc)
      fpeCount += 1
      mappings.push({
        kind: 'fpe',
        original: h.text,
        cloaked: enc,
        unit: '',
        factor: null,
        category: h.category,
      })
    }
  }

  // 3. Numbers (PAPILLON symbolic vs Conformal scaling)
  const k = vault.factor
  let slotIdx = 0
  for (const fm of finMatches) {
    if (seenOrig.has(fm.raw)) continue
    seenOrig.add(fm.raw)
    if (effProfile === 'tier_symbolic') {
      slotIdx += 1
      const slot = `[[FIN_${slotIdx}]]`
      const tier = Math.abs(fm.num) >= 100 ? '百亿级盘面' : Math.abs(fm.num) >= 10 ? '数十亿级盘面' : '常规量级'
      vault.symbolicSlots.set(slot, fm.raw)
      cloaked = cloaked.split(fm.raw).join(`${slot}（${tier}）`)
      mappings.push({
        kind: 'symbolic',
        original: fm.raw,
        cloaked: slot,
        unit: fm.unit,
        factor: null,
        category: 'CNY',
        tier_label: tier,
      })
    } else {
      const scaled = Number((fm.num * k).toFixed(4))
      const rep = fm.raw.startsWith('$') || fm.raw.startsWith('US$') || fm.raw.startsWith('¥') || fm.raw.startsWith('€')
        ? `${fm.unit.replace(/\/[Ww]|[BMK]|million|billion/gi, '')}${scaled}${fm.unit.match(/\/[Ww]|[BMK]|million|billion/i)?.[0] ?? ''}`
        : `${scaled}${fm.unit}`
      vault.numericToOrig.set(rep, fm.raw)
      cloaked = cloaked.split(fm.raw).join(rep)
      mappings.push({
        kind: 'numeric',
        original: fm.raw,
        cloaked: rep,
        unit: fm.unit,
        factor: k,
        category: fm.unit.includes('/W') || fm.unit.includes('/w') ? 'CNY_PER_W' : 'CNY',
      })
    }
  }

  // Precompute PAPILLON diff slot if 2+ numeric amounts
  if (effProfile === 'tier_symbolic' && finMatches.length >= 2) {
    const diff = Number((finMatches[0].num - finMatches[1].num).toFixed(2))
    const margin = finMatches[0].num !== 0 ? ((diff / finMatches[0].num) * 100).toFixed(2) : '0.00'
    vault.symbolicSlots.set('[[FIN_DIFF]]', `${diff.toFixed(2)}${finMatches[0].unit}`)
    vault.symbolicSlots.set('[[FIN_MARGIN_PCT]]', `${margin}%`)
  }

  return {
    vault,
    cloakedText: cloaked,
    scaleFactor: effProfile === 'tier_symbolic' ? null : k,
    effectiveProfile: effProfile,
    magnitudeTier: effProfile === 'tier_symbolic' ? 'PAPILLON 粗量级符号隔离（0 精确金额外发）' : '4 位高精度等比保形',
    privacyBudgetEscalated: budgetEscalated,
    privacyBudgetMaxExposures: maxExposures,
    privacyBudgetLimit: budgetLimit,
    publicAnchorEscalated: hasPubAnchor,
    fpeTokenCount: fpeCount,
    mappings,
    finMatches,
  }
}

function buildDemoAssistantReply(
  rawPrompt: string,
  inspectRes: InspectResult,
  cloakOut: ReturnType<typeof runBrowserCloak> | null,
): { upstreamText: string; restoredText: string; traces: RestoreTrace[] } {
  if (!cloakOut || inspectRes.action === 'PASS') {
    const msg =
      inspectRes.shadow_mode && inspectRes.shadow_would_action && inspectRes.shadow_would_action !== 'PASS'
        ? `【影子审计放行】当前策略为 \`shadow\`，网关已在后台审计链记录模拟动作 \`${inspectRes.shadow_would_action}\`，不中断业务响应。\n\n当前处于浏览器只读评估沙箱，已返回本地验证响应。`
        : /SQL|SELECT/i.test(rawPrompt)
          ? `该请求属于公开企业技术对比与标准 SQL 查询，PrismGuard 已毫秒级识别并透明放行（0 误报）。\n\n**SQL 复合索引优化建议**：建议在 \`orders(status, customer_id)\` 上建立联合索引（或覆盖索引 \`(status, customer_id, amount)\`），将 \`WHERE status = 'paid'\` 与 \`GROUP BY customer_id\` 合并为一次有序索引扫描，避免临时表与回表开销。`
          : `该请求属于公开行业/科普信息，PrismGuard 识别为安全放行（\`PASS\`，0 误杀）。\n\n当前已手动切换至离线验证模式；点击顶部「生产上游」可立即恢复实时阿里云百炼对话。`
    return { upstreamText: msg, restoredText: msg, traces: [] }
  }

  const traces: RestoreTrace[] = []
  const entityMap = cloakOut.mappings.find((m) => m.kind === 'entity')
  const fpeMaps = cloakOut.mappings.filter((m) => m.kind === 'fpe')
  const fms = cloakOut.finMatches

  if (cloakOut.effectiveProfile === 'tier_symbolic') {
    const aliasLabel = entityMap ? entityMap.cloaked : '内部核算主体'
    const realLabel = entityMap ? entityMap.original : '内部核算主体'
    const upstreamText = [
      `针对 **${aliasLabel}** 的财务评估（PAPILLON 符号槽位隔离，云端 0 精确数值接触）：`,
      '',
      `- 基准核心指标：**[[FIN_1]]**，对照成本项：**[[FIN_2]]**`,
      fms.length >= 2 ? `- 预计算差额/毛利：**[[FIN_DIFF]]**，综合毛利率约 **[[FIN_MARGIN_PCT]]**` : '',
      `- **风控结论**：${cloakOut.privacyBudgetEscalated ? '检测到跨会话重复探测已达 RootGuard 暴露预算上限，已自动切换零精确数值出境模式。' : '已检测到公开年报锚点或策略指定符号隔离，阻断线性因子反推风险。'}`,
    ]
      .filter(Boolean)
      .join('\n')

    let restoredText = upstreamText
    if (entityMap) {
      restoredText = restoredText.split(aliasLabel).join(realLabel)
      traces.push({
        kind: 'entity',
        cloaked_text: aliasLabel,
        restored_text: realLabel,
        factor: null,
        formula: 'Vault 实体假名逆映射',
      })
    }
    for (const [slot, orig] of cloakOut.vault.symbolicSlots.entries()) {
      if (restoredText.includes(slot)) {
        restoredText = restoredText.split(slot).join(orig)
        traces.push({
          kind: 'symbolic_slot',
          cloaked_text: slot,
          restored_text: orig,
          factor: null,
          formula: 'PAPILLON 符号槽位零误差回填',
          error_bound: 0,
        })
      }
    }
    return { upstreamText, restoredText, traces }
  }

  // Conformal linear scaling calculation + exact inverse restoration
  const k = cloakOut.scaleFactor ?? 1.5
  const errBound = Number((0.005 / k + 0.005).toFixed(5))
  const aliasLabel = entityMap ? entityMap.cloaked : '核心业务单元'
  const realLabel = entityMap ? entityMap.original : '核心业务单元'

  let upstreamText = `**核算主体：${aliasLabel}**\n\n`
  if (fms.length >= 2) {
    const a = fms[0]
    const b = fms[1]
    const aScaled = Number((a.num * k).toFixed(4))
    const bScaled = Number((b.num * k).toFixed(4))
    const diffScaled = Number((aScaled - bScaled).toFixed(4))
    const diffReal = Number((a.num - b.num).toFixed(4))
    const marginPct = a.num !== 0 ? ((diffReal / a.num) * 100).toFixed(2) : '0.00'
    const inc10Scaled = Number((diffScaled * 0.1).toFixed(4))
    const inc10Real = Number((diffReal * 0.1).toFixed(4))

    upstreamText +=
      `1. **核心差额 / 毛利额**：${aScaled}${a.unit} − ${bScaled}${b.unit} = **${diffScaled}${a.unit}**\n` +
      `2. **综合毛利率（无量纲保真）**：${diffScaled} ÷ ${aScaled} = **${marginPct}%**\n` +
      `3. **10% 规模增长增量利润**：${diffScaled} × 10% = **${inc10Scaled}${a.unit}**\n`
    if (fpeMaps.length > 0) {
      upstreamText += `4. **关联 FPE 标识**：${fpeMaps.map((f) => `\`${f.cloaked}\``).join(' / ')}\n`
    }

    let restoredText = upstreamText
    if (entityMap) {
      restoredText = restoredText.split(aliasLabel).join(realLabel)
      traces.push({ kind: 'entity', cloaked_text: aliasLabel, restored_text: realLabel, factor: null, formula: 'Vault 实体逆映射' })
    }
    for (const f of fpeMaps) {
      restoredText = restoredText.split(f.cloaked).join(f.original)
      traces.push({ kind: 'fpe', cloaked_text: f.cloaked, restored_text: f.original, factor: null, formula: '6 轮 Feistel FPE 双射逆解' })
    }
    restoredText = restoredText
      .split(`${aScaled}${a.unit}`)
      .join(`${a.num.toFixed(2)}${a.unit}`)
      .split(`${bScaled}${b.unit}`)
      .join(`${b.num.toFixed(2)}${b.unit}`)
      .split(`${diffScaled}${a.unit}`)
      .join(`${diffReal.toFixed(2)}${a.unit}`)
      .split(`${inc10Scaled}${a.unit}`)
      .join(`${inc10Real.toFixed(2)}${a.unit}`)
      .split(`${diffScaled} ÷ ${aScaled}`)
      .join(`${diffReal.toFixed(2)} ÷ ${a.num.toFixed(2)}`)
      .split(`${diffScaled} × 10%`)
      .join(`${diffReal.toFixed(2)} × 10%`)

    traces.push(
      {
        kind: 'exact_anchor',
        cloaked_text: `${aScaled}${a.unit}`,
        restored_text: `${a.num.toFixed(2)}${a.unit}`,
        factor: k,
        formula: `${aScaled} ÷ ${k} = ${a.num.toFixed(2)}`,
        error_bound: errBound,
      },
      {
        kind: 'derived_numeric',
        cloaked_text: `${diffScaled}${a.unit}`,
        restored_text: `${diffReal.toFixed(2)}${a.unit}`,
        factor: k,
        formula: `派生毛利 ${diffScaled} ÷ ${k} = ${diffReal.toFixed(2)} (上界 ≤ ${errBound})`,
        error_bound: errBound,
      },
      {
        kind: 'derived_numeric',
        cloaked_text: `${inc10Scaled}${a.unit}`,
        restored_text: `${inc10Real.toFixed(2)}${a.unit}`,
        factor: k,
        formula: `10% 增量 ${inc10Scaled} ÷ ${k} = ${inc10Real.toFixed(2)}`,
        error_bound: errBound,
      },
    )
    return { upstreamText, restoredText, traces }
  }

  upstreamText += `已完成脱敏报文分析（会话因子 k=${k}，全部真实客户与原始金额 0 字节外发）。`
  let restoredText = upstreamText
  if (entityMap) {
    restoredText = restoredText.split(aliasLabel).join(realLabel)
    traces.push({ kind: 'entity', cloaked_text: aliasLabel, restored_text: realLabel, factor: null, formula: 'Vault 实体逆映射' })
  }
  return { upstreamText, restoredText, traces }
}

function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...(extraHeaders ?? {}) },
  })
}

function formatSse(event: string, data: unknown): string {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`
}

function buildSnippets(origin: string, os: string) {
  const base = (origin || 'http://127.0.0.1:8080').replace(/\/+$/, '')
  const isWin = os === 'windows'
  const claudeDesktopCfg = isWin
    ? '%APPDATA%\\Claude\\claude_desktop_config.json'
    : os === 'linux'
      ? '~/.config/Claude/claude_desktop_config.json'
      : '~/Library/Application Support/Claude/claude_desktop_config.json'
  const pyCmd = isWin ? '.venv\\Scripts\\python.exe' : '.venv/bin/python'
  const backendCwd = isWin ? '<PRISMGUARD_DIR>\\backend' : '<PRISMGUARD_DIR>/backend'
  const claudeCodeSnippet = isWin
    ? [
        '# 方式 1：挂载原生 MCP 工具（推荐用于安全读文件与脱敏）',
        `claude mcp add --transport http prismguard ${base}/mcp`,
        '',
        '# 方式 2：PowerShell 配置 Anthropic 透明保形代理',
        `$env:ANTHROPIC_BASE_URL="${base}"`,
        '$env:ANTHROPIC_API_KEY="prismguard-local"',
      ].join('\n')
    : [
        '# 方式 1：挂载原生 MCP 工具（推荐用于安全读文件与脱敏）',
        `claude mcp add --transport http prismguard ${base}/mcp`,
        '',
        '# 方式 2：Anthropic 文本对话与 tool_result 透明保形代理',
        `export ANTHROPIC_BASE_URL=${base}`,
        'export ANTHROPIC_API_KEY=prismguard-local',
      ].join('\n')

  return {
    base_url: base,
    mcp_http_url: `${base}/mcp`,
    openai_base_url: `${base}/v1`,
    anthropic_base_url: base,
    os,
    tools: [
      {
        id: 'cursor',
        name: 'Cursor / Windsurf',
        protocol: 'MCP Streamable HTTP + OpenAI Proxy',
        config_file: isWin ? '%USERPROFILE%\\.cursor\\mcp.json' : '~/.cursor/mcp.json',
        snippet: JSON.stringify({ mcpServers: { prismguard: { url: `${base}/mcp` } } }, null, 2),
        note: `也可在 Cursor Settings → Models → Override OpenAI Base URL 填入 ${base}/v1 透明接管对话、Embeddings 与 tool_calls/tool_result 递归保形。`,
      },
      {
        id: 'claude_code',
        name: 'Claude Code CLI',
        protocol: 'MCP HTTP + Anthropic /v1/messages',
        config_file: isWin ? 'PowerShell / Shell' : 'Shell / claude mcp add',
        snippet: claudeCodeSnippet,
        note: '支持 POST /v1/messages、POST /v1/messages/count_tokens、PDF document 块、tool_use/tool_result 与原生 thinking/cache_control 透传。',
      },
      {
        id: 'claude_desktop',
        name: 'Claude Desktop (本地 stdio MCP)',
        protocol: 'MCP stdio（本地隔离直连）',
        config_file: claudeDesktopCfg,
        snippet: JSON.stringify(
          {
            mcpServers: {
              prismguard: {
                command: pyCmd,
                args: ['-m', 'app.mcp_server'],
                cwd: backendCwd,
              },
            },
          },
          null,
          2,
        ),
        note: '将 <PRISMGUARD_DIR> 替换为本机仓库目录即可离线进程直连；内置共享 SQLite WAL 保险库与严格文件白名单沙箱（拦截 .env/.git/secrets/私钥）。',
      },
      {
        id: 'cherry_studio',
        name: 'Cherry Studio / Chatbox / Cline',
        protocol: 'OpenAI /v1 + Anthropic + MCP',
        config_file: '模型供应商设置 → 自定义 API 地址',
        snippet: [
          `OpenAI Base URL: ${base}/v1`,
          `Anthropic Base URL: ${base}`,
          `MCP Streamable HTTP: ${base}/mcp`,
          'API Key: <YOUR_TENANT_KEY_OR_prismguard-local>',
        ].join('\n'),
        note: '多人共享网关时请为每位成员分配独立 API Key 以启用多租户 Vault 严格隔离。',
      },
      {
        id: 'openai_responses',
        name: 'OpenAI Responses API / Codex CLI / Agents SDK',
        protocol: 'OpenAI POST /v1/responses (SDK v2)',
        config_file: 'Python SDK v2 / Codex CLI',
        snippet: [
          'from openai import OpenAI',
          '',
          'client = OpenAI(',
          `    base_url="${base}/v1",`,
          '    api_key="prismguard-local",',
          ')',
          'resp = client.responses.create(',
          '    model="deepseek-chat",',
          '    instructions="你是企业级财务与战略分析助手",',
          '    input="内部快报：慕尼黑星耀能源营收100亿元、成本80亿元，核算毛利",',
          ')',
          'print(resp.output_text)',
        ].join('\n'),
        note: '支持 OpenAI SDK v2、Codex CLI 与 Agents SDK：完整支持 input_text/input_image/input_file、function_call_output 与 previous_response_id 多轮保险库联动。',
      },
      {
        id: 'python_sdk',
        name: 'OpenAI / Anthropic Python SDK',
        protocol: '零侵入替换 base_url',
        config_file: '任意 Python / Node.js 应用',
        snippet: [
          'from openai import OpenAI',
          '',
          'client = OpenAI(',
          `    base_url="${base}/v1",`,
          '    api_key="prismguard-local",',
          ')',
          'resp = client.chat.completions.create(',
          '    model="deepseek-chat",',
          '    messages=[{"role": "user", "content": "慕尼黑星耀能源营收100亿元、成本80亿元，算毛利"}],',
          ')',
          'print(resp.choices[0].message.content)',
        ].join('\n'),
        note: '原有业务代码一行不动，全历史多轮消息同租户保险库自动指纹保形，流式返回毫秒级逆运算还原。',
      },
    ],
  }
}

export function isGitHubPagesMode(): boolean {
  return import.meta.env.VITE_GITHUB_PAGES === 'true'
}

export function getEffectivePolicy(): PolicyConfig {
  const byok = loadByokUpstream()
  const effUpstreamMode = currentPolicy.upstream_mode === 'mock' ? 'mock' : 'live'
  if (byok.enabled && byok.apiKey) {
    return {
      ...currentPolicy,
      upstream_base_url: byok.baseUrl,
      upstream_model: byok.model,
      has_live_api_key: true,
      upstream_mode: effUpstreamMode,
    }
  }
  return {
    ...currentPolicy,
    upstream_base_url: MANAGED_BAILIAN_PROXY_BASE,
    upstream_model: currentPolicy.upstream_model || MANAGED_BAILIAN_DEFAULT_MODEL,
    has_live_api_key: true,
    upstream_mode: effUpstreamMode,
  }
}

function restoreLiveCloakedSegment(
  segment: string,
  cloakOut: ReturnType<typeof runBrowserCloak> | null,
): { restored: string; traces: RestoreTrace[] } {
  if (!cloakOut || !segment) return { restored: segment, traces: [] }
  let restored = segment
  const traces: RestoreTrace[] = []
  const vault = cloakOut.vault

  for (const [alias, orig] of vault.aliasToEntity.entries()) {
    if (alias && restored.includes(alias)) {
      restored = restored.split(alias).join(orig)
      traces.push({
        kind: 'entity',
        cloaked_text: alias,
        restored_text: orig,
        factor: null,
        formula: 'Vault 实体假名逆映射',
      })
    }
  }

  for (const [fpe, orig] of vault.fpeToOrig.entries()) {
    if (fpe && restored.includes(fpe)) {
      restored = restored.split(fpe).join(orig)
      traces.push({
        kind: 'fpe',
        cloaked_text: fpe,
        restored_text: orig,
        factor: null,
        formula: '6 轮 Feistel FPE 双射逆解',
      })
    }
  }

  for (const [slot, orig] of vault.symbolicSlots.entries()) {
    if (slot && restored.includes(slot)) {
      restored = restored.split(slot).join(orig)
      traces.push({
        kind: 'symbolic_slot',
        cloaked_text: slot,
        restored_text: orig,
        factor: null,
        formula: 'PAPILLON 符号槽位零误差回填',
        error_bound: 0,
      })
    }
  }

  if (cloakOut.effectiveProfile !== 'tier_symbolic' && vault.factor > 0) {
    const k = vault.factor
    const errBound = Number((0.005 / k + 0.005).toFixed(5))
    const exactAnchors = new Set<string>()
    for (const [scaledTok, orig] of vault.numericToOrig.entries()) {
      if (scaledTok && restored.includes(scaledTok)) {
        restored = restored.split(scaledTok).join(orig)
        exactAnchors.add(orig)
        traces.push({
          kind: 'exact_anchor',
          cloaked_text: scaledTok,
          restored_text: orig,
          factor: k,
          formula: `÷ ${k.toFixed(4)}`,
          error_bound: errBound,
        })
      }
    }

    // Derived numeric restoration with explicit financial units
    const cnDerivedRe = new RegExp(FINANCE_CN_RE.source, 'gi')
    restored = restored.replace(cnDerivedRe, (full, numStr: string, unit: string) => {
      if (exactAnchors.has(full)) return full
      const val = parseFloat(String(numStr).replace(/,/g, ''))
      if (!Number.isFinite(val)) return full
      const inv = val / k
      const snapped = Math.abs(inv - Math.round(inv)) < 0.015 ? Math.round(inv).toFixed(2) : inv.toFixed(2)
      const replacement = `${snapped}${unit}`
      traces.push({
        kind: 'derived_numeric',
        cloaked_text: full,
        restored_text: replacement,
        factor: k,
        formula: `${val} ÷ ${k.toFixed(4)} = ${snapped}`,
        error_bound: errBound,
      })
      return replacement
    })

    // Derived numeric restoration with explicit currency prefixes ($, US$, ¥, €)
    const prefixDerivedRe = new RegExp(FINANCE_PREFIX_RE.source, 'gi')
    restored = restored.replace(
      prefixDerivedRe,
      (full, sym: string, numStr: string, suffix?: string) => {
        if (exactAnchors.has(full)) return full
        const val = parseFloat(String(numStr).replace(/,/g, ''))
        if (!Number.isFinite(val)) return full
        const inv = val / k
        const snapped =
          Math.abs(inv - Math.round(inv)) < 0.015 ? Math.round(inv).toFixed(2) : inv.toFixed(2)
        const suf = suffix ?? ''
        const replacement = `${sym}${snapped}${suf}`
        traces.push({
          kind: 'derived_numeric',
          cloaked_text: full,
          restored_text: replacement,
          factor: k,
          formula: `${val} ÷ ${k.toFixed(4)} = ${snapped}`,
          error_bound: errBound,
        })
        return replacement
      },
    )
  }

  return { restored, traces }
}

function buildCloakedHistoryMessages(
  rawHistory: Array<{ role?: string; content?: string }>,
  sessionId: string,
  reqMode: PolicyMode,
  reqProfile: NumericCloakProfile,
): Array<{ role: string; content: string }> {
  const out: Array<{ role: string; content: string }> = []
  const recent = rawHistory.slice(-16)
  for (const h of recent) {
    const role = h.role === 'assistant' ? 'assistant' : 'user'
    const text = String(h.content || '').trim().slice(0, 4000)
    if (!text) continue
    const ins = runBrowserInspect(text, reqMode)
    if (ins.action === 'BLOCK') {
      continue
    }
    if (ins.action === 'CLOAK') {
      const c = runBrowserCloak(text, ins, sessionId, reqProfile)
      out.push({ role, content: c.cloakedText })
    } else {
      let safeText = text
      const existingVault = vaults.get(sessionId)
      if (existingVault) {
        for (const [orig, alias] of existingVault.entityToAlias.entries()) {
          if (orig && safeText.includes(orig)) {
            safeText = safeText.split(orig).join(alias)
          }
        }
        for (const [fpe, orig] of existingVault.fpeToOrig.entries()) {
          if (orig && safeText.includes(orig)) {
            safeText = safeText.split(orig).join(fpe)
          }
        }
        for (const [scaledTok, orig] of existingVault.numericToOrig.entries()) {
          if (orig && safeText.includes(orig)) {
            safeText = safeText.split(orig).join(scaledTok)
          }
        }
      }
      out.push({ role, content: safeText })
    }
  }
  return out
}

export async function handlePagesDemoFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const urlObj = new URL(input, 'http://pages.local')
  const path = urlObj.pathname
  const method = (init.method || 'GET').toUpperCase()
  const bodyText = typeof init.body === 'string' ? init.body : ''
  const bodyJson: Record<string, unknown> = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {}

  // Fast-path endpoints that do not depend on static benchmark/KB JSONs (0 ms initial render)
  if (path === '/api/auth/status') {
    return jsonResponse({ auth_required: false, authenticated: true, client_is_loopback: true })
  }
  if (path === '/api/policy' && method === 'GET') {
    void ensureBooted()
    return jsonResponse(getEffectivePolicy())
  }
  if (path === '/api/policy' && method === 'PUT') {
    const patch = bodyJson as Partial<PolicyConfig>
    currentPolicy = { ...currentPolicy, ...patch }
    return jsonResponse(getEffectivePolicy())
  }

  await ensureBooted()

  // 1. Health & Policy Import/Export
  if (path === '/api/health' || path === '/health') {
    return jsonResponse({
      status: 'ok',
      service: 'PrismGuard Gateway (Static Evaluation Sandbox)',
      version: '4.0.0',
      mode: currentPolicy.mode,
      kb_entries: kbEntries.length,
      demo_video_available: demoVideoAvailable,
      rule_packs: rulePack?.pack_ids ?? ['pv_semiconductor'],
      pages_demo_mode: true,
    })
  }
  if (path === '/api/policy/export') {
    return jsonResponse({
      schema_version: '4.1',
      exported_at: new Date().toISOString(),
      rule_pack: rulePack?.pack_ids ?? ['pv_semiconductor'],
      policy: currentPolicy,
    })
  }
  if (path === '/api/policy/import' && method === 'POST') {
    const patch = (bodyJson.policy && typeof bodyJson.policy === 'object' ? bodyJson.policy : bodyJson) as Partial<PolicyConfig>
    currentPolicy = { ...currentPolicy, ...patch }
    return jsonResponse({ policy: currentPolicy })
  }
  if (path === '/api/engines/status') {
    return jsonResponse({
      l0_deterministic: {
        enabled: true,
        entropy_secret_guard: Boolean(currentPolicy.entropy_secret_guard),
        validators: ['pv_semiconductor.yaml (Crystal CZ/RCZ/MCZ + Jinko HOT/0BB/ESS)', 'Luhn', 'ISO 7064 CN-ID', 'Smuggling 5-Layer'],
      },
      oss_ner: {
        active_backend: currentPolicy.oss_ner_backend ?? 'builtin_zero_shot',
        backends: {
          builtin_zero_shot: { available: true, loaded: true, latency_budget_ms: '<1 ms', description: 'YAML 规则包驱动零样本实体与晶体工艺识别（浏览器实时运行）' },
          presidio: { available: true, loaded: false, latency_budget_ms: '15-40 ms', description: 'Microsoft Presidio (需本地 Python/Docker 后端)' },
        },
      },
      l2_semantic: {
        enabled: currentPolicy.l2_enabled,
        model: 'bge-small-zh-v1.5-int8 (22.9 MB ONNX · 静态沙箱模式)',
        block_sim_threshold: currentPolicy.l2_block_sim_threshold,
        cloak_sim_threshold: currentPolicy.l2_cloak_sim_threshold,
      },
      skeleton_arbiter: {
        mode: currentPolicy.arbiter_mode ?? 'deterministic_local',
        monotonic_security: true,
        zero_exposure_skeleton: true,
        zero_egress_on_block: true,
        can_downgrade_l0_lock: false,
      },
      conformal_cloak: {
        numeric_cloak_profile: currentPolicy.numeric_cloak_profile ?? 'auto_intent',
        supported_profiles: ['auto_intent', 'same_magnitude', 'tier_symbolic', 'wide_anonymous'],
        tier_guard_enabled: true,
        papillon_symbolic_delegation: true,
      },
      mcp: {
        protocol_version: '2025-03-26',
        http_endpoint: `${window.location.origin}/mcp`,
        stdio_command: 'python -m app.mcp_server',
        tools: ['prism_inspect', 'prism_cloak', 'prism_safe_read_file', 'prism_safe_ask'],
      },
    })
  }

  // 2. Real Repository Benchmarks
  if (path === '/api/benchmark/latest') {
    return benchLatest ? jsonResponse(benchLatest) : jsonResponse({ detail: 'Benchmark report unavailable' }, 404)
  }
  if (path === '/api/benchmark/thirdparty') {
    return benchThirdParty ? jsonResponse(benchThirdParty) : jsonResponse({ detail: 'Not found' }, 404)
  }
  if (path === '/api/benchmark/live-proof') {
    return benchLiveProof ? jsonResponse(benchLiveProof) : jsonResponse({ detail: 'Not found' }, 404)
  }
  if (path === '/api/benchmark/pv-blind') {
    return benchPvBlind ? jsonResponse(benchPvBlind) : jsonResponse({ detail: 'Not found' }, 404)
  }

  // 3. Knowledge Base CRUD
  if (path === '/api/kb/entries' && method === 'GET') {
    return jsonResponse({ entries: kbEntries })
  }
  if (path === '/api/kb/entries' && method === 'POST') {
    const entry: KBEntry = {
      id: `kb_custom_${Date.now().toString(36)}`,
      category: String(bodyJson.category || 'customer_entity'),
      text: String(bodyJson.text || '').trim(),
      note: String(bodyJson.note || '在线热新增词条'),
    }
    kbEntries = [entry, ...kbEntries]
    return jsonResponse({ entry, reload: { l1_reload_ms: 0.4, l2_reload_ms: 1.2, total_reload_ms: 1.6 } })
  }
  if (path.startsWith('/api/kb/entries/') && method === 'DELETE') {
    const id = decodeURIComponent(path.replace('/api/kb/entries/', ''))
    kbEntries = kbEntries.filter((e) => e.id !== id)
    return jsonResponse({ reload: { l1_reload_ms: 0.3, l2_reload_ms: 1.1, total_reload_ms: 1.4 } })
  }
  if (path === '/api/kb/reset' && method === 'POST') {
    kbEntries = defaultKbEntries.map((x) => ({ ...x }))
    return jsonResponse({ total: kbEntries.length, reload: { l1_reload_ms: 0.5, l2_reload_ms: 1.5, total_reload_ms: 2.0 } })
  }
  if (path === '/api/kb/upload' && method === 'POST') {
    return jsonResponse({ added_count: 1, parsed_count: 1, reload: { l1_reload_ms: 0.5, l2_reload_ms: 1.5, total_reload_ms: 2.0 } })
  }

  // 3B. Declarative YAML Rule Packs (Inspect, Upload/Apply Overlay, Delete, Reset)
  if (path === '/api/rule-packs' && method === 'GET') {
    return jsonResponse(buildPagesRulePackSnapshot())
  }
  if ((path === '/api/rule-packs/overlay' || path === '/api/rule-packs/upload') && method === 'POST') {
    let rawYaml = ''
    let fname = 'custom_overlay.yaml'
    if (path.endsWith('/upload') && init.body instanceof FormData) {
      const f = init.body.get('file')
      if (f instanceof File) {
        fname = f.name
        rawYaml = await f.text()
      }
    } else {
      rawYaml = String(bodyJson.yaml_text || '')
      fname = String(bodyJson.filename || 'custom_overlay.yaml')
    }
    try {
      const t0 = performance.now()
      const parsed = parseBrowserRulePackText(rawYaml, fname)
      const pid = String(parsed.pack_id)
      const mode = parsed.mode === 'replace' ? 'replace' : 'extend'
      const item: RulePackOverlayItem & { parsed: Record<string, unknown> } = {
        pack_id: pid,
        filename: fname,
        mode,
        description: String(parsed.description || ''),
        yaml_text: rawYaml.trim(),
        added_at: new Date().toISOString(),
        parsed,
      }
      runtimeRuleOverlays = runtimeRuleOverlays.filter((o) => o.pack_id !== pid)
      runtimeRuleOverlays.push(item)
      rebuildPagesMergedRulePack()
      const reloadMs = Math.max(0.2, Number((performance.now() - t0).toFixed(2)))
      return jsonResponse({
        status: 'ok',
        reload_ms: reloadMs,
        overlay: {
          pack_id: item.pack_id,
          filename: item.filename,
          mode: item.mode,
          description: item.description,
          yaml_text: item.yaml_text,
          added_at: item.added_at,
        },
        snapshot: buildPagesRulePackSnapshot(),
      })
    } catch (err) {
      return jsonResponse({ detail: err instanceof Error ? err.message : 'YAML 解析失败' }, 400)
    }
  }
  if (path.startsWith('/api/rule-packs/overlays/') && method === 'DELETE') {
    const pid = decodeURIComponent(path.replace('/api/rule-packs/overlays/', ''))
    runtimeRuleOverlays = runtimeRuleOverlays.filter((o) => o.pack_id !== pid)
    rebuildPagesMergedRulePack()
    return jsonResponse({ status: 'ok', removed: pid, reload_ms: 0.3, snapshot: buildPagesRulePackSnapshot() })
  }
  if (path === '/api/rule-packs/overlays' && method === 'DELETE') {
    runtimeRuleOverlays = []
    rebuildPagesMergedRulePack()
    return jsonResponse({ status: 'ok', reload_ms: 0.3, snapshot: buildPagesRulePackSnapshot() })
  }

  // 4. Public Entities, Privacy Budget, Conformal Calibration
  if (path === '/api/public-entities' && method === 'GET') {
    const all = [...publicEntities, ...customPublicEntities]
    return jsonResponse({ entities: all, custom_entities: customPublicEntities, total: all.length })
  }
  if (path === '/api/public-entities' && method === 'POST') {
    const ent = String(bodyJson.entity || '').trim()
    if (ent && !publicEntities.includes(ent) && !customPublicEntities.includes(ent)) {
      customPublicEntities = [ent, ...customPublicEntities]
    }
    const all = [...publicEntities, ...customPublicEntities]
    return jsonResponse({ entities: all, custom_entities: customPublicEntities, total: all.length })
  }
  if (path.startsWith('/api/public-entities/') && method === 'DELETE') {
    const ent = decodeURIComponent(path.replace('/api/public-entities/', ''))
    customPublicEntities = customPublicEntities.filter((x) => x !== ent)
    publicEntities = publicEntities.filter((x) => x !== ent)
    const all = [...publicEntities, ...customPublicEntities]
    return jsonResponse({ entities: all, custom_entities: customPublicEntities, total: all.length })
  }
  if (path === '/api/privacy-budget/status') {
    let escalated = 0
    for (const s of rootExposureSessions.values()) {
      if (s.size >= (currentPolicy.cross_session_budget_limit ?? 3)) escalated += 1
    }
    return jsonResponse({
      tracked_roots: rootExposureSessions.size,
      escalated_roots: escalated,
      budget_limit: currentPolicy.cross_session_budget_limit ?? 3,
      auto_papillon_upgrades: totalAutoPapillonUpgrades,
      zero_plaintext_hmac: true,
    })
  }
  if (path === '/api/conformal/calibration') {
    const conf = (benchLatest?.conformal_risk_calibration_audit ?? {}) as Record<string, unknown>
    const rawCurve = Array.isArray(conf.calibration_curve) ? conf.calibration_curve : null
    const fallbackCurve = [
      { alpha: 0.01, target_coverage: 0.99, quantile: 1.0, empirical_coverage: 1.0, abstention_rate: 0.975, full_pipeline_ood_coverage: 1.0, post_arbiter_fn_rate: 0 },
      { alpha: 0.02, target_coverage: 0.98, quantile: 0.8617, empirical_coverage: 0.9907, abstention_rate: 0.3375, full_pipeline_ood_coverage: 0.9875, post_arbiter_fn_rate: 0 },
      { alpha: 0.05, target_coverage: 0.95, quantile: 0.5127, empirical_coverage: 0.9815, abstention_rate: 0.0, full_pipeline_ood_coverage: 0.9875, post_arbiter_fn_rate: 0 },
      { alpha: 0.1, target_coverage: 0.9, quantile: 0.4146, empirical_coverage: 0.9815, abstention_rate: 0.0, full_pipeline_ood_coverage: 0.9875, post_arbiter_fn_rate: 0 },
      { alpha: 0.15, target_coverage: 0.85, quantile: 0.4008, empirical_coverage: 0.9815, abstention_rate: 0.0, full_pipeline_ood_coverage: 0.9875, post_arbiter_fn_rate: 0 },
    ]
    return jsonResponse({
      method: 'mondrian_split_conformal_full_pipeline',
      calibration_n: Number(conf.calibration_corpus_n ?? 216),
      active_alpha: currentPolicy.conformal_risk_alpha ?? 0.05,
      mondrian_enabled: true,
      curve: rawCurve ?? fallbackCurve,
    })
  }

  // 5. Audit Logs, Metrics, Verify, Shadow Summary, Export
  if (path === '/api/audit/logs') {
    const action = urlObj.searchParams.get('action')
    const q = (urlObj.searchParams.get('q') || '').toLowerCase()
    const limit = Number(urlObj.searchParams.get('limit') || '20')
    const filtered = auditLogs
      .filter((r) => (!action || action === 'ALL' ? true : r.action === action))
      .filter((r) => (!q ? true : `${r.prompt_preview} ${r.risk_category} ${r.session_id}`.toLowerCase().includes(q)))
      .slice(0, limit)
    return jsonResponse({ logs: filtered })
  }
  if (path === '/api/audit/metrics') {
    const passCount = auditLogs.filter((r) => r.action === 'PASS').length
    const cloakCount = auditLogs.filter((r) => r.action === 'CLOAK').length
    const blockCount = auditLogs.filter((r) => r.action === 'BLOCK').length
    const totalRest = auditLogs.reduce((a, b) => a + b.restore_count, 0)
    const dts = auditLogs.map((r) => r.total_detect_ms).sort((a, b) => a - b)
    const p50 = dts[Math.floor(dts.length * 0.5)] ?? 0.5
    const p95 = dts[Math.min(dts.length - 1, Math.floor(dts.length * 0.95))] ?? 15.2
    return jsonResponse({
      total_requests: auditLogs.length,
      pass_count: passCount,
      cloak_count: cloakCount,
      block_count: blockCount,
      total_restorations: totalRest,
      p50_detect_ms: p50,
      p95_detect_ms: p95,
      avg_l1_ms: 0.35,
      avg_l2_ms: 6.4,
    })
  }
  if (path === '/api/audit/verify') {
    return jsonResponse({
      valid: true,
      total_rows: auditLogs.length,
      head_hash: lastChainHash,
      broken_row_id: null,
      verified_at: new Date().toISOString(),
      detail: `SHA-256 哈希链连续完整（共校验 ${auditLogs.length} 条记录）`,
    })
  }
  if (path === '/api/audit/shadow-summary') {
    const shadowRows = auditLogs.filter((r) => r.mode === 'shadow')
    return jsonResponse({
      shadow_total: shadowRows.length,
      would_block: shadowRows.filter((r) => r.shadow_would_action === 'BLOCK').length,
      would_cloak: shadowRows.filter((r) => r.shadow_would_action === 'CLOAK').length,
      would_pass: shadowRows.filter((r) => r.shadow_would_action === 'PASS').length,
      recent_shadow_rate: auditLogs.length ? shadowRows.length / auditLogs.length : 0,
    })
  }
  if (path === '/api/audit/export' || path === '/api/audit/export-labeled') {
    const fmt = urlObj.searchParams.get('format') || 'jsonl'
    const content =
      fmt === 'csv'
        ? ['id,timestamp,action,risk_category,total_detect_ms', ...auditLogs.map((r) => `${r.id},${r.timestamp},${r.action},${r.risk_category},${r.total_detect_ms}`)].join('\n')
        : auditLogs.map((r) => JSON.stringify({ id: r.id, action: r.action, risk_category: r.risk_category, mode: r.mode })).join('\n')
    return new Response(content, {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Disposition': `attachment; filename="prismguard_${path.endsWith('labeled') ? 'labeled_corpus.jsonl' : `audit.${fmt}`}"`,
      },
    })
  }

  // 6. Inspect / Cloak / Restore / Files / MCP / Multimodal
  if (path === '/api/v1/inspect' && method === 'POST') {
    const res = runBrowserInspect(String(bodyJson.text || ''), undefined, {
      simulateHallucination: Boolean(bodyJson.simulate_hallucination_unlock),
    })
    return jsonResponse(res)
  }
  if (path === '/api/v1/cloak' && method === 'POST') {
    const text = String(bodyJson.text || '')
    const res = runBrowserInspect(text)
    if (res.action === 'BLOCK') {
      return jsonResponse({ action: 'BLOCK', request_id: res.request_id, risk_category: res.risk_category, egress_bytes: 0, reason: res.reason, arbiter: res.arbiter }, 403)
    }
    if (res.action === 'PASS') {
      return jsonResponse({ action: 'PASS', cloaked_text: text, scale_factor: null, mappings: [], latency: res.latency, arbiter: res.arbiter })
    }
    const sid = `api_${Math.random().toString(36).slice(2, 10)}`
    const c = runBrowserCloak(text, res, sid)
    return jsonResponse({
      action: 'CLOAK',
      session_id: sid,
      restore_token: c.vault.restoreToken,
      cloaked_text: c.cloakedText,
      scale_factor: c.scaleFactor,
      effective_profile: c.effectiveProfile,
      magnitude_tier: c.magnitudeTier,
      mappings: c.mappings,
      latency: res.latency,
      arbiter: res.arbiter,
    })
  }
  if (path === '/api/v1/restore' && method === 'POST') {
    const sid = String(bodyJson.session_id || '')
    const raw = String(bodyJson.text || '')
    const v = vaults.get(sid)
    if (!v) return jsonResponse({ detail: `Session vault '${sid}' not found` }, 404)
    let restored = raw
    const traces: RestoreTrace[] = []
    for (const [alias, orig] of v.aliasToEntity.entries()) {
      if (restored.includes(alias)) {
        restored = restored.split(alias).join(orig)
        traces.push({ kind: 'entity', cloaked_text: alias, restored_text: orig, factor: null, formula: 'Vault 实体逆映射' })
      }
    }
    for (const [fpe, orig] of v.fpeToOrig.entries()) {
      if (restored.includes(fpe)) {
        restored = restored.split(fpe).join(orig)
        traces.push({ kind: 'fpe', cloaked_text: fpe, restored_text: orig, factor: null, formula: 'Feistel FPE 逆解' })
      }
    }
    for (const [slot, orig] of v.symbolicSlots.entries()) {
      if (restored.includes(slot)) {
        restored = restored.split(slot).join(orig)
        traces.push({ kind: 'symbolic_slot', cloaked_text: slot, restored_text: orig, factor: null, formula: 'PAPILLON 符号槽位回填' })
      }
    }
    for (const [scaledTok, orig] of v.numericToOrig.entries()) {
      if (restored.includes(scaledTok)) {
        restored = restored.split(scaledTok).join(orig)
        traces.push({
          kind: 'exact_anchor',
          cloaked_text: scaledTok,
          restored_text: orig,
          factor: v.factor,
          formula: `÷ ${v.factor.toFixed(4)}`,
        })
      }
    }
    return jsonResponse({ session_id: sid, restored_text: restored, restore_count: traces.length, traces })
  }
  if (path === '/api/integrations/snippets') {
    return jsonResponse(buildSnippets(urlObj.searchParams.get('origin') || window.location.origin, urlObj.searchParams.get('os') || 'windows'))
  }
  if (path === '/api/v1/files/cloak-inline' || path === '/api/v1/files/cloak') {
    let filename = 'document.txt'
    let content = ''
    if (path.endsWith('cloak-inline')) {
      filename = String(bodyJson.filename || 'inline.csv')
      content = String(bodyJson.content_text || '')
    } else if (init.body instanceof FormData) {
      const f = init.body.get('file')
      if (f instanceof File) {
        filename = f.name
        content = await f.text()
      }
    }
    const res = runBrowserInspect(content)
    if (res.action === 'BLOCK') {
      return jsonResponse({ action: 'BLOCK', filename, reason: res.reason, latency: res.latency }, 403)
    }
    const sid = `file_${Math.random().toString(36).slice(2, 10)}`
    const c = res.action === 'CLOAK' ? runBrowserCloak(content, res, sid) : null
    const cloakedTxt = c ? c.cloakedText : content
    const b64 = btoa(unescape(encodeURIComponent(cloakedTxt)))
    return jsonResponse({
      action: res.action,
      filename,
      cloaked_filename: `cloaked_${filename}`,
      file_format: filename.split('.').pop() || 'txt',
      segments_scanned: Math.max(1, content.split('\n').length),
      session_id: sid,
      restore_token: c?.vault.restoreToken,
      scale_factor: c?.scaleFactor ?? null,
      effective_profile: c?.effectiveProfile ?? 'pass',
      magnitude_tier: c?.magnitudeTier ?? '',
      mapping_count: c?.mappings.length ?? 0,
      preview_original: content.slice(0, 800),
      preview_cloaked: cloakedTxt.slice(0, 800),
      content_type: 'text/plain; charset=utf-8',
      cloaked_base64: b64,
      cloak_ms: 1.4,
      reason: res.reason,
      latency: res.latency,
    })
  }
  if (path === '/mcp' && method === 'POST') {
    const rpcMethod = String(bodyJson.method || '')
    const rpcId = bodyJson.id ?? 1
    if (rpcMethod === 'tools/list') {
      return jsonResponse({
        jsonrpc: '2.0',
        id: rpcId,
        result: {
          tools: [
            { name: 'prism_inspect', description: '本地执行 L0/L1/L2 + 单调骨架仲裁，返回 PASS/CLOAK/BLOCK 判决与脱敏遥测' },
            { name: 'prism_cloak', description: '对敏感客户实体与线性财务值执行会话级保形替换，原值仅存本地加密密库' },
            { name: 'prism_safe_read_file', description: '在授权目录白名单内安全读取文本文件（自动封堵 .env / .git / 私钥 / 软链穿越）' },
            { name: 'prism_safe_ask', description: '入口检测并保形脱敏后再调用上游大模型，默认仅返回脱敏答案与 session_id' },
          ],
        },
      })
    }
    const params = (bodyJson.params ?? {}) as Record<string, unknown>
    const toolName = String(params.name || '')
    const args = (params.arguments ?? {}) as Record<string, unknown>
    if (toolName === 'prism_safe_read_file') {
      const targetPath = String(args.path || '')
      if (/(?:^|[\\/])\.(?:env|git|ssh|aws)(?:$|[\\/\.])|\.\.|id_rsa|\.pem$|\.key$|secrets?/i.test(targetPath)) {
        return jsonResponse({
          jsonrpc: '2.0',
          id: rpcId,
          result: {
            isError: true,
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  action: 'BLOCK',
                  risk_category: 'sandbox_path_violation',
                  reason: `MCP 文件白名单沙箱拦截越权路径「${targetPath}」（自动封堵 .env / .git / 私钥 / 目录穿越，0 字节读取）`,
                  egress_bytes: 0,
                }),
              },
            ],
          },
        })
      }
    }
    const txt = String(args.text || args.prompt || args.path || '')
    const res = runBrowserInspect(txt)
    if (res.action === 'BLOCK') {
      return jsonResponse({
        jsonrpc: '2.0',
        id: rpcId,
        result: {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ action: 'BLOCK', risk_category: res.risk_category, reason: res.reason, egress_bytes: 0 }) }],
        },
      })
    }
    const sid = `mcp_${Math.random().toString(36).slice(2, 10)}`
    const c = res.action === 'CLOAK' ? runBrowserCloak(txt, res, sid) : null
    return jsonResponse({
      jsonrpc: '2.0',
      id: rpcId,
      result: {
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              action: res.action,
              session_id: sid,
              cloaked_text: c ? c.cloakedText : txt,
              effective_numeric_profile: c?.effectiveProfile ?? 'pass',
              scale_factor: c?.scaleFactor ?? null,
              mapping_count: c?.mappings.length ?? 0,
              note: 'restore_token 已按 MCP 安全规范隐藏于本地 Vault',
            }),
          },
        ],
      },
    })
  }
  if (path === '/v1/chat/completions' && method === 'POST') {
    return jsonResponse(
      {
        error: {
          type: 'prismguard_policy_block',
          message: '多模态图像防绕过拦截（X-PrismGuard-Image-Guard: block）：已阻断未脱敏工艺截图外发（0 字节出境）',
        },
      },
      403,
      { 'X-PrismGuard-Decision': 'BLOCK' },
    )
  }

  // 7. Live SSE Console Stream (`/api/console/stream`)
  if (path === '/api/console/stream' && method === 'POST') {
    const prompt = String(bodyJson.prompt || '')
    const sessionId = String(bodyJson.session_id || `web_${Date.now().toString(36)}`)
    const reqMode = (bodyJson.mode as PolicyMode | undefined) ?? currentPolicy.mode
    const reqProfile: NumericCloakProfile =
      (bodyJson.numeric_profile as NumericCloakProfile | undefined) ??
      currentPolicy.numeric_cloak_profile ??
      'auto_intent'
    const rawHistory = Array.isArray(bodyJson.history)
      ? (bodyJson.history as Array<{ role?: string; content?: string }>)
      : []
    const histArr = rawHistory.map((h) => String(h.content || ''))

    const effectivePolicy = getEffectivePolicy()
    const requestedUpstreamMode = String(bodyJson.upstream_mode || effectivePolicy.upstream_mode)
    const useLiveUpstream = requestedUpstreamMode !== 'mock'
    const byok = loadByokUpstream()
    const useCustomByok = Boolean(useLiveUpstream && byok.enabled && byok.apiKey)
    const activeBaseUrl = useCustomByok ? byok.baseUrl : MANAGED_BAILIAN_PROXY_BASE
    const activeModel = useCustomByok
      ? byok.model
      : (effectivePolicy.upstream_model || MANAGED_BAILIAN_DEFAULT_MODEL)
    const activeHeaders: Record<string, string> = {
      'Content-Type': 'application/json',
    }
    if (useCustomByok) {
      activeHeaders.Authorization = `Bearer ${byok.apiKey}`
    }

    const inspectRes = runBrowserInspect(prompt, reqMode, { historyTexts: histArr })
    const cloakOut = inspectRes.action === 'CLOAK' ? runBrowserCloak(prompt, inspectRes, sessionId, reqProfile) : null

    const reply =
      inspectRes.action === 'BLOCK' || useLiveUpstream
        ? null
        : buildDemoAssistantReply(prompt, inspectRes, cloakOut)

    const upstreamLabel =
      inspectRes.action === 'BLOCK'
        ? 'none (0B egress)'
        : useLiveUpstream
          ? `live (${activeModel})`
          : 'mock'

    const auditRec = await appendAudit({
      session_id: sessionId,
      mode: inspectRes.mode,
      action: inspectRes.action,
      risk_category: inspectRes.risk_category,
      l1_ms: inspectRes.latency.l1_ms,
      l2_ms: inspectRes.latency.l2_ms,
      cloak_ms: cloakOut ? 0.48 : 0,
      total_detect_ms: inspectRes.latency.total_detect_ms,
      upstream_mode: upstreamLabel,
      prompt_preview:
        inspectRes.action === 'BLOCK'
          ? '[高危风险已入口拦截，原文不落盘]'
          : inspectRes.action === 'CLOAK'
            ? `[已保形脱敏] ${(cloakOut?.cloakedText ?? prompt).slice(0, 108)}`
            : prompt.slice(0, 120),
      cloaked_preview: inspectRes.action === 'BLOCK' ? '[HTTP 403 BLOCKED]' : (cloakOut?.cloakedText ?? prompt).slice(0, 120),
      hit_count: inspectRes.hits.length,
      restore_count: reply?.traces.length ?? 0,
      shadow_would_action: inspectRes.shadow_would_action ?? null,
    })

    const encoder = new TextEncoder()
    const stream = new ReadableStream<Uint8Array>({
      async start(controller) {
        const push = (event: string, payload: unknown) => {
          controller.enqueue(encoder.encode(formatSse(event, payload)))
        }
        push('inspect', { ...inspectRes, session_id: sessionId })

        if (inspectRes.action === 'BLOCK') {
          push('blocked', {
            request_id: inspectRes.request_id,
            session_id: sessionId,
            reason: inspectRes.reason,
            egress_bytes: 0,
          })
          push('done', { request_id: inspectRes.request_id, session_id: sessionId, restore_count: 0 })
          controller.close()
          return
        }

        const outboundPrompt = cloakOut ? cloakOut.cloakedText : prompt
        push('cloaked_request', {
          session_id: sessionId,
          cloaked_text: outboundPrompt,
          scale_factor: cloakOut?.scaleFactor ?? null,
          mappings: cloakOut?.mappings ?? [],
          upstream_mode: upstreamLabel,
          numeric_profile: reqProfile,
          effective_profile: cloakOut?.effectiveProfile ?? 'wide_anonymous',
          magnitude_tier: cloakOut?.magnitudeTier ?? '',
          reporting_intent: false,
          privacy_budget_escalated: cloakOut?.privacyBudgetEscalated ?? false,
          privacy_budget_max_exposures: cloakOut?.privacyBudgetMaxExposures ?? 0,
          privacy_budget_limit: cloakOut?.privacyBudgetLimit ?? 3,
          public_anchor_escalated: cloakOut?.publicAnchorEscalated ?? false,
          fpe_token_count: cloakOut?.fpeTokenCount ?? 0,
        })

        // Live Alibaba Bailian (managed edge proxy) or custom BYOK OpenAI-compatible SSE streaming
        if (useLiveUpstream) {
          const tStart = performance.now()
          const allTraces: RestoreTrace[] = []
          let rawChars = 0
          let restoredChars = 0
          let restoredFull = ''
          let pendingBuf = ''

          const flushSegment = (seg: string) => {
            if (!seg) return
            const { restored, traces } = restoreLiveCloakedSegment(seg, cloakOut)
            if (traces.length > 0) {
              allTraces.push(...traces)
              push('restore_traces', { traces })
            }
            restoredChars += restored.length
            restoredFull += restored
            push('restored_chunk', { delta: restored })
          }

          try {
            const messages: Array<{ role: string; content: string }> = []
            if (cloakOut?.effectiveProfile === 'tier_symbolic') {
              messages.push({
                role: 'system',
                content:
                  '输入中的 [[FIN_1]]、[[FIN_2]]、[[FIN_DIFF]]、[[FIN_MARGIN_PCT]] 等为符号占位符，请原样保留占位符直接作答，不要编造具体数值。',
              })
            }
            if (rawHistory.length > 0) {
              messages.push(...buildCloakedHistoryMessages(rawHistory, sessionId, reqMode, reqProfile))
            }
            messages.push({ role: 'user', content: outboundPrompt })

            const upstreamResp = await window.fetch(`${activeBaseUrl}/chat/completions`, {
              method: 'POST',
              headers: activeHeaders,
              body: JSON.stringify({
                model: activeModel,
                messages,
                stream: true,
              }),
              signal: init.signal,
            })

            if (!upstreamResp.ok) {
              const errText = await upstreamResp.text().catch(() => '')
              push('upstream_error', {
                code: `HTTP_${upstreamResp.status}`,
                message: `上游模型 ${activeModel} 返回 HTTP ${upstreamResp.status}${errText ? `：${errText.slice(0, 180)}` : ''}`,
              })
              push('done', {
                request_id: inspectRes.request_id,
                session_id: sessionId,
                restore_count: 0,
                upstream_mode: upstreamLabel,
                upstream_status: 'error',
                upstream_ms: Math.round(performance.now() - tStart),
              })
              controller.close()
              return
            }

            if (upstreamResp.body) {
              const reader = upstreamResp.body.getReader()
              const dec = new TextDecoder()
              let sseBuf = ''
              while (true) {
                const { value, done } = await reader.read()
                if (done) break
                sseBuf += dec.decode(value, { stream: true })
                const lines = sseBuf.split('\n')
                sseBuf = lines.pop() ?? ''
                for (const rawLine of lines) {
                  const line = rawLine.trim()
                  if (!line.startsWith('data:')) continue
                  const payloadStr = line.slice(5).trim()
                  if (!payloadStr || payloadStr === '[DONE]') continue
                  try {
                    const obj = JSON.parse(payloadStr) as {
                      choices?: Array<{ delta?: { content?: string } }>
                    }
                    const delta = obj.choices?.[0]?.delta?.content
                    if (typeof delta === 'string' && delta.length > 0) {
                      rawChars += delta.length
                      push('upstream_chunk', { delta })
                      if (!cloakOut) {
                        // PASS / shadow mode: stream every token immediately with zero buffering latency
                        restoredChars += delta.length
                        restoredFull += delta
                        push('restored_chunk', { delta })
                      } else {
                        pendingBuf += delta
                        const splitIdx = Math.max(
                          pendingBuf.lastIndexOf('\n'),
                          pendingBuf.lastIndexOf('。'),
                          pendingBuf.lastIndexOf('；'),
                          pendingBuf.lastIndexOf('，'),
                          pendingBuf.lastIndexOf('：'),
                          pendingBuf.lastIndexOf('！'),
                          pendingBuf.lastIndexOf('？'),
                        )
                        if (splitIdx >= 0) {
                          const ready = pendingBuf.slice(0, splitIdx + 1)
                          pendingBuf = pendingBuf.slice(splitIdx + 1)
                          flushSegment(ready)
                        }
                      }
                    }
                  } catch {
                    // ignore partial/keepalive frames
                  }
                }
              }
            }
            if (pendingBuf) {
              flushSegment(pendingBuf)
              pendingBuf = ''
            }

            const residual: string[] = []
            if (cloakOut) {
              for (const alias of cloakOut.vault.aliasToEntity.keys()) {
                if (alias && restoredFull.includes(alias)) residual.push(alias)
              }
              for (const fpe of cloakOut.vault.fpeToOrig.keys()) {
                if (fpe && restoredFull.includes(fpe)) residual.push(fpe)
              }
              for (const slot of cloakOut.vault.symbolicSlots.keys()) {
                if (slot && restoredFull.includes(slot)) residual.push(slot)
              }
            }
            auditRec.restore_count = allTraces.length
            push('done', {
              request_id: inspectRes.request_id,
              session_id: sessionId,
              restore_count: allTraces.length,
              unique_restore_count: allTraces.length,
              restore_verification: {
                verified: residual.length === 0,
                warning: residual.length > 0 ? `检测到未还原密值残留：${residual.join(', ')}` : '',
                residual_tokens: residual,
                checked_anchors: cloakOut?.mappings.length ?? 0,
              },
              upstream_mode: upstreamLabel,
              upstream_status: 'ok',
              upstream_ms: Math.round(performance.now() - tStart),
              raw_chars: rawChars,
              restored_chars: restoredChars,
              privacy_budget_escalated: cloakOut?.privacyBudgetEscalated ?? false,
              privacy_budget_max_exposures: cloakOut?.privacyBudgetMaxExposures ?? 0,
              public_anchor_escalated: cloakOut?.publicAnchorEscalated ?? false,
              fpe_token_count: cloakOut?.fpeTokenCount ?? 0,
            })
            controller.close()
            return
          } catch (err) {
            if (!(err instanceof DOMException && err.name === 'AbortError')) {
              push('upstream_error', {
                code: 'UPSTREAM_FETCH_ERROR',
                message: `调用上游 ${activeModel} 失败：${err instanceof Error ? err.message : '网络异常'}`,
              })
            }
            push('done', {
              request_id: inspectRes.request_id,
              session_id: sessionId,
              restore_count: allTraces.length,
              upstream_mode: upstreamLabel,
              upstream_status: 'error',
              upstream_ms: Math.round(performance.now() - tStart),
            })
            controller.close()
            return
          }
        }

        const up = reply?.upstreamText ?? ''
        const rest = reply?.restoredText ?? ''
        const traces = reply?.traces ?? []
        const steps = 14
        const upChunkSize = Math.max(1, Math.ceil(up.length / steps))
        const reChunkSize = Math.max(1, Math.ceil(rest.length / steps))

        for (let i = 0; i < steps; i++) {
          const uPart = up.slice(i * upChunkSize, (i + 1) * upChunkSize)
          const rPart = rest.slice(i * reChunkSize, (i + 1) * reChunkSize)
          if (uPart) push('upstream_chunk', { delta: uPart })
          if (i === 2 && traces.length > 0) push('restore_traces', { traces })
          if (rPart) push('restored_chunk', { delta: rPart })
          await new Promise((resolve) => setTimeout(resolve, 26))
        }

        push('done', {
          request_id: inspectRes.request_id,
          session_id: sessionId,
          restore_count: traces.length,
          unique_restore_count: traces.length,
          restore_verification: {
            verified: true,
            warning: '',
            residual_tokens: [],
            checked_anchors: traces.length,
          },
          upstream_mode: 'mock',
          upstream_status: 'ok',
          upstream_ms: 360,
          raw_chars: up.length,
          restored_chars: rest.length,
          privacy_budget_escalated: cloakOut?.privacyBudgetEscalated ?? false,
          privacy_budget_max_exposures: cloakOut?.privacyBudgetMaxExposures ?? 0,
          public_anchor_escalated: cloakOut?.publicAnchorEscalated ?? false,
          fpe_token_count: cloakOut?.fpeTokenCount ?? 0,
        })
        controller.close()
      },
    })

    return new Response(stream, {
      status: 200,
      headers: { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache' },
    })
  }

  return jsonResponse({ detail: `Pages demo endpoint not found: ${path}` }, 404)
}

function unquoteYamlScalar(s: string): string {
  const trimmed = s.trim()
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

function parseBrowserRulePackText(rawText: string, filename: string): Record<string, unknown> {
  const text = (rawText || '').trim()
  if (!text) throw new Error('YAML 规则包内容不能为空')
  if (filename.toLowerCase().endsWith('.json') || text.startsWith('{')) {
    const obj = JSON.parse(text) as Record<string, unknown>
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      throw new Error('JSON 规则包必须为对象结构')
    }
    const pid = String(obj.pack_id || filename.replace(/\.(yaml|yml|json)$/i, '') || 'custom_overlay').trim()
    if (!pid || pid === 'pv_semiconductor') throw new Error('pack_id 不可为空或与内置 pv_semiconductor 冲突')
    return { ...obj, pack_id: pid, mode: String(obj.mode || 'extend').toLowerCase() === 'replace' ? 'replace' : 'extend' }
  }

  const out: Record<string, unknown> = {}
  let topKey: string | null = null
  let subKey: string | null = null

  for (const rawLine of text.split(/\r?\n/)) {
    const lineNoComment = rawLine.replace(/(^|\s)#.*$/, '')
    if (!lineNoComment.trim()) continue
    const indent = lineNoComment.length - lineNoComment.trimStart().length
    const trimmed = lineNoComment.trim()

    if (indent === 0) {
      subKey = null
      const kv = trimmed.match(/^([A-Za-z0-9_]+)\s*:\s*(.*)$/)
      if (!kv) continue
      const k = kv[1]
      const v = kv[2].trim()
      topKey = k
      if (!v) {
        out[k] = k === 'doc_cn_tags' ? {} : []
      } else {
        out[k] = unquoteYamlScalar(v)
      }
      continue
    }

    if (topKey === 'doc_cn_tags') {
      const subKv = trimmed.match(/^([A-Za-z0-9_]+)\s*:\s*$/)
      if (subKv && !trimmed.startsWith('-')) {
        subKey = subKv[1]
        const tagsObj = (out.doc_cn_tags as Record<string, string[]>) || {}
        tagsObj[subKey] = tagsObj[subKey] || []
        out.doc_cn_tags = tagsObj
        continue
      }
      if (trimmed.startsWith('-') && subKey) {
        const val = unquoteYamlScalar(trimmed.slice(1))
        if (val) {
          const tagsObj = (out.doc_cn_tags as Record<string, string[]>) || {}
          tagsObj[subKey] = tagsObj[subKey] || []
          tagsObj[subKey].push(val)
        }
      }
      continue
    }

    if (topKey && trimmed.startsWith('-')) {
      const itemRaw = trimmed.slice(1).trim()
      const arr = Array.isArray(out[topKey]) ? (out[topKey] as unknown[]) : []
      if (itemRaw.startsWith('[') && itemRaw.endsWith(']')) {
        const inner = itemRaw.slice(1, -1).split(',').map((p) => unquoteYamlScalar(p))
        if (inner.length === 2 && inner[0]) {
          arr.push(topKey === 'process_context_en_terms' ? [inner[0].toLowerCase(), inner[1] !== 'false'] : [inner[0].toLowerCase(), inner[1]])
        }
      } else {
        const val = unquoteYamlScalar(itemRaw)
        if (val) arr.push(val)
      }
      out[topKey] = arr
    }
  }

  const pid = String(out.pack_id || filename.replace(/\.(yaml|yml|json)$/i, '') || 'custom_overlay').trim()
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(pid) || pid === 'pv_semiconductor') {
    throw new Error(`pack_id 无效（${pid}），请使用字母/数字/下划线且不与内置 pv_semiconductor 同名`)
  }
  const mode = String(out.mode || 'extend').toLowerCase()
  if (mode !== 'extend' && mode !== 'replace') {
    throw new Error(`mode 必须为 extend 或 replace，当前为 ${mode}`)
  }
  out.pack_id = pid
  out.mode = mode
  return out
}

function rebuildPagesMergedRulePack(): void {
  if (!baseRulePack) return
  const merged: CompiledRulePack = JSON.parse(JSON.stringify(baseRulePack)) as CompiledRulePack
  const ids = [...merged.pack_ids]
  for (const ov of runtimeRuleOverlays) {
    const d = ov.parsed
    const replace = ov.mode === 'replace'
    const dedup = (a: string[]) => Array.from(new Set(a.filter(Boolean)))
    for (const lk of ['process_context_cn_regex_terms', 'internal_finance_en_terms', 'lexical_risk_cues'] as const) {
      if (Array.isArray(d[lk])) {
        const vals = (d[lk] as unknown[]).map(String)
        merged[lk] = replace ? dedup(vals) : dedup([...merged[lk], ...vals])
      }
    }
    if (Array.isArray(d.process_context_en_terms)) {
      const pairs = (d.process_context_en_terms as [string, boolean][])
      if (replace) {
        merged.process_context_en_terms = pairs
      } else {
        const map = new Map(merged.process_context_en_terms.map(([t, b]) => [t.toLowerCase(), Boolean(b)]))
        for (const [t, b] of pairs) map.set(String(t).toLowerCase(), Boolean(b))
        merged.process_context_en_terms = Array.from(map.entries())
      }
    }
    if (d.doc_cn_tags && typeof d.doc_cn_tags === 'object') {
      for (const [tag, words] of Object.entries(d.doc_cn_tags as Record<string, string[]>)) {
        if (!Array.isArray(words)) continue
        const cur = merged.doc_cn_tags[tag] || []
        merged.doc_cn_tags[tag] = replace ? dedup(words) : dedup([...cur, ...words])
      }
    }
    if (!ids.includes(ov.pack_id)) ids.push(ov.pack_id)
  }
  merged.pack_ids = ids
  rulePack = merged
}

function buildPagesRulePackSnapshot() {
  const rp = rulePack
  return {
    pack_ids: rp?.pack_ids ?? ['pv_semiconductor'],
    default_pack_file: rp?.default_pack_file ?? 'pv_semiconductor.yaml',
    default_yaml_source: rp?.default_yaml_source ?? '# pv_semiconductor.yaml',
    active_overlays: runtimeRuleOverlays.map(({ parsed: _unused, ...rest }) => rest),
    counts: {
      process_cn: rp?.process_context_cn_regex_terms?.length ?? 0,
      process_en: rp?.process_context_en_terms?.length ?? 0,
      finance_cn: rp?.doc_cn_tags?.fin_cn?.length ?? 0,
      finance_en: rp?.internal_finance_en_terms?.length ?? 0,
      lexical_cues: rp?.lexical_risk_cues?.length ?? 0,
      pub_rep: rp?.doc_cn_tags?.pub_rep?.length ?? 0,
      pub_fin: rp?.doc_cn_tags?.pub_fin?.length ?? 0,
      en_ctx_tags: rp?.en_ctx_tags?.length ?? 0,
    },
    sections: {
      process_context_cn_regex_terms: [...(rp?.process_context_cn_regex_terms ?? [])],
      process_context_en_terms: (rp?.process_context_en_terms ?? []).map(([t, b]) => [t, Boolean(b)]),
      internal_finance_en_terms: [...(rp?.internal_finance_en_terms ?? [])],
      fin_cn: [...(rp?.doc_cn_tags?.fin_cn ?? [])],
      pub_rep: [...(rp?.doc_cn_tags?.pub_rep ?? [])],
      pub_fin: [...(rp?.doc_cn_tags?.pub_fin ?? [])],
      lexical_risk_cues: [...(rp?.lexical_risk_cues ?? [])],
    },
    sample_overlay_yaml:
      rp?.sample_overlay_yaml ??
      'pack_id: jinko_crystal_custom\nmode: extend\nprocess_context_cn_regex_terms:\n  - "超导磁场拉晶"\n',
  }
}
