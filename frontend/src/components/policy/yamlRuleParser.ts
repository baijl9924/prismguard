import { KBEntry, RulePackSnapshotResponse } from '../../types'

export type UnifiedRuleSource = 'kb' | 'yaml_overlay' | 'yaml_builtin'

export interface UnifiedRuleItem {
  id: string
  category: string
  text: string
  note: string
  source: UnifiedRuleSource
  packId?: string
  rawKbEntry?: KBEntry
}

/**
 * Extract term strings defined inside each active YAML overlay so parsed rules
 * can be attributed to their exact overlay pack_id and surfaced ahead of built-ins.
 */
function buildOverlayTermOwnerMap(snapshot: RulePackSnapshotResponse): Map<string, string> {
  const owners = new Map<string, string>()
  for (const ov of snapshot.active_overlays ?? []) {
    const raw = ov.yaml_text || ''
    for (const line of raw.split(/\r?\n/)) {
      const m = line.match(/^\s*-\s+(.+?)\s*$/)
      if (!m) continue
      let token = m[1].trim()
      if (token.startsWith('[')) {
        const inner = token.match(/^\[\s*["']?([^"',\]]+)["']?/)
        if (inner) token = inner[1].trim()
      } else if (
        (token.startsWith('"') && token.endsWith('"')) ||
        (token.startsWith("'") && token.endsWith("'"))
      ) {
        token = token.slice(1, -1).trim()
      }
      if (token) {
        owners.set(token.toLowerCase(), ov.pack_id)
      }
    }
  }
  return owners
}

/**
 * Flatten compiled YAML rule-pack sections into unified structured lexicon rows
 * that integrate natively with the KB rules table (category filter + search).
 */
export function parseRulePackSnapshotToItems(
  snapshot: RulePackSnapshotResponse | null | undefined,
): UnifiedRuleItem[] {
  const sec = snapshot?.sections
  if (!snapshot || !sec) return []

  const overlayOwners = buildOverlayTermOwnerMap(snapshot)
  const defaultPack = (snapshot.default_pack_file || 'pv_semiconductor.yaml').replace(
    /\.(yaml|yml|json)$/i,
    '',
  )

  const overlayItems: UnifiedRuleItem[] = []
  const builtinItems: UnifiedRuleItem[] = []

  const pushItem = (prefix: string, idx: number, category: string, text: string, note: string) => {
    const clean = text.trim()
    if (!clean) return
    const owner = overlayOwners.get(clean.toLowerCase())
    const item: UnifiedRuleItem = {
      id: `yaml_${prefix}_${String(idx + 1).padStart(3, '0')}`,
      category,
      text: clean,
      note,
      source: owner ? 'yaml_overlay' : 'yaml_builtin',
      packId: owner || defaultPack,
    }
    if (owner) {
      overlayItems.push(item)
    } else {
      builtinItems.push(item)
    }
  }

  ;(sec.process_context_cn_regex_terms ?? []).forEach((term, idx) => {
    pushItem('pcn', idx, 'process_term', term, 'YAML 解析 · 中文工艺语境（正则）')
  })

  ;(sec.process_context_en_terms ?? []).forEach(([term, boundary], idx) => {
    pushItem(
      'pen',
      idx,
      'process_term',
      term,
      boundary ? 'YAML 解析 · 英文工艺语境（词边界）' : 'YAML 解析 · 英文工艺语境（子串）',
    )
  })

  ;(sec.fin_cn ?? []).forEach((term, idx) => {
    pushItem('fcn', idx, 'finance_trigger', term, 'YAML 解析 · 中文财务与合规语境')
  })

  ;(sec.internal_finance_en_terms ?? []).forEach((term, idx) => {
    pushItem('fen', idx, 'finance_trigger', term, 'YAML 解析 · 英文内部财务语境')
  })

  ;(sec.lexical_risk_cues ?? []).forEach((term, idx) => {
    pushItem('cue', idx, 'sensitive_prototype', term, 'YAML 解析 · 长文预筛风险锚点')
  })

  ;(sec.pub_rep ?? []).forEach((term, idx) => {
    pushItem('pre', idx, 'public_whitelist', term, 'YAML 解析 · 公开研报/百科豁免词')
  })

  ;(sec.pub_fin ?? []).forEach((term, idx) => {
    pushItem('pfi', idx, 'public_whitelist', term, 'YAML 解析 · 公开财报披露豁免词')
  })

  return [...overlayItems, ...builtinItems]
}

export function mergeKbAndYamlRules(
  kbEntries: KBEntry[],
  snapshot: RulePackSnapshotResponse | null | undefined,
): {
  allItems: UnifiedRuleItem[]
  kbCount: number
  yamlCount: number
  overlayCount: number
} {
  const kbItems: UnifiedRuleItem[] = kbEntries.map((entry) => ({
    id: entry.id,
    category: entry.category,
    text: entry.text,
    note: entry.note,
    source: 'kb',
    rawKbEntry: entry,
  }))
  const yamlItems = parseRulePackSnapshotToItems(snapshot)
  const overlayCount = yamlItems.filter((i) => i.source === 'yaml_overlay').length
  return {
    allItems: [...kbItems, ...yamlItems],
    kbCount: kbItems.length,
    yamlCount: yamlItems.length,
    overlayCount,
  }
}
