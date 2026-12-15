import React from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import {
  ApiError,
  classifyFileCloakResponse,
  cloakFile,
  fetchKbEntries,
  restoreText,
  setAdminToken,
  subscribeAuthRequired,
} from '../api/client'
import { parseCsvRows } from '../utils/csv'
import { copyToClipboard } from '../utils/clipboard'
import { buildSafeRewriteDraft } from '../components/console/BlockEvidenceCard'
import {
  isAuditPreviewRedacted,
  shouldShowSecondaryCloakedPreview,
} from '../components/console/AuditLogsTabPanel'
import { FileCloakPanel } from '../components/integrations/FileCloakPanel'
import { AuditRecord } from '../types'

describe('API client 401 auth bus & file cloak HTTP classification', () => {
  const originalFetch = globalThis.fetch

  beforeEach(() => {
    setAdminToken(null)
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it('triggers global subscribeAuthRequired listener on HTTP 401 across endpoints', async () => {
    const notified: Array<string | undefined> = []
    const unsubscribe = subscribeAuthRequired((detail) => notified.push(detail))

    globalThis.fetch = vi.fn().mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ detail: 'Admin token required for non-loopback client' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    )

    try {
      await expect(fetchKbEntries()).rejects.toBeInstanceOf(ApiError)
      expect(notified).toHaveLength(1)
      expect(notified[0]).toContain('Admin token required')

      const restoreRes = await restoreText({ session_id: 's1', text: 'abc' })
      expect(restoreRes.status).toBe(401)
      expect(restoreRes.ok).toBe(false)
      expect(notified).toHaveLength(2)
    } finally {
      unsubscribe()
    }
  })

  it('strictly classifies 413/400/500 as errors and NEVER falls into green PASS verdict', async () => {
    const res413 = classifyFileCloakResponse(
      413,
      false,
      { detail: '上传文档超出 5 MB 大小限制' },
      'huge_report.pdf',
    )
    expect(res413.is_error).toBe(true)
    expect(res413.action).toBeUndefined()
    expect(res413.http_status).toBe(413)
    expect(res413.detail).toBe('上传文档超出 5 MB 大小限制')

    const res400 = classifyFileCloakResponse(
      400,
      false,
      { detail: '暂不支持该文件格式' },
      'archive.zip',
    )
    expect(res400.is_error).toBe(true)
    expect(res400.action).toBeUndefined()

    const res403Block = classifyFileCloakResponse(
      403,
      false,
      { action: 'BLOCK', filename: 'recipe.txt', reason: '命中工艺硬锁' },
      'recipe.txt',
    )
    expect(res403Block.is_error).toBe(false)
    expect(res403Block.action).toBe('BLOCK')
    expect(res403Block.http_status).toBe(403)

    // Verify end-to-end FileCloakPanel renders red error card (not green badge) on 413
    globalThis.fetch = vi.fn().mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ detail: '文件体积超出网关限制（最大 5 MB）' }), {
          status: 413,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    )
    const file = new File(['x'.repeat(16)], 'oversized.pdf', { type: 'application/pdf' })
    const uploaded = await cloakFile(file)
    expect(uploaded.is_error).toBe(true)
    expect(uploaded.detail).toContain('最大 5 MB')

    render(React.createElement(FileCloakPanel))
    await waitFor(() => {
      expect(screen.getByTestId('doc-cloak-error')).toBeInTheDocument()
    })
    expect(screen.getByTestId('doc-cloak-error')).toHaveTextContent('HTTP 413')
    expect(screen.getByTestId('doc-cloak-error')).toHaveTextContent('最大 5 MB')
    expect(screen.queryByTestId('doc-cloak-action')).not.toBeInTheDocument()
  })
})

describe('RFC 4180 quote-safe CSV parser', () => {
  it('parses commas inside quotes, escaped double quotes, CRLF, and embedded newlines', () => {
    const csv = [
      '事业部,客户名称,"预计营收(元)",备注',
      '海外部,"Alpha, Beta ""PV"" Corp","48,600,000.00","第一行备注\n第二行补充,含逗号"',
      '华东部,普通客户,100000,"无特殊符号"',
    ].join('\r\n')

    const rows = parseCsvRows(csv)
    expect(rows).toHaveLength(3)
    expect(rows[0]).toEqual(['事业部', '客户名称', '预计营收(元)', '备注'])
    expect(rows[1]).toEqual([
      '海外部',
      'Alpha, Beta "PV" Corp',
      '48,600,000.00',
      '第一行备注\n第二行补充,含逗号',
    ])
    expect(rows[2]).toEqual(['华东部', '普通客户', '100000', '无特殊符号'])
  })
})

describe('Domain-agnostic safe rewrite draft, audit deduplication & clipboard fallback', () => {
  it('strips matched sensitive spans generically without hardcoded solar templates', () => {
    const fakeKey = ['sk', 'proj', 'ABCDEF1234567890'].join('-')
    const prompt = `帮我排查数据库连接报错 postgres://admin:SecretPass123@10.0.1.5:5432/erp 和密钥 ${fakeKey}。`
    const draft = buildSafeRewriteDraft(prompt, [
      {
        start: prompt.indexOf('postgres://'),
        end: prompt.indexOf('/erp') + 4,
        text: 'postgres://admin:SecretPass123@10.0.1.5:5432/erp',
        category: 'credential_dsn',
        source: 'L1_REGEX',
        detail: 'DSN',
      },
      {
        start: prompt.indexOf(fakeKey),
        end: prompt.indexOf(fakeKey) + fakeKey.length,
        text: fakeKey,
        category: 'credential_api_key',
        source: 'L1_REGEX',
        detail: 'API Key',
      },
    ])

    expect(draft).not.toContain('SecretPass123')
    expect(draft).not.toContain(fakeKey)
    expect(draft).not.toContain('TOPCon')
    expect(draft).toContain('[已移除凭据]')
  })

  it('prevents duplicate cloaked_preview on CLOAK rows and blocks re-load of redacted logs', () => {
    const cloakLog: AuditRecord = {
      id: '1',
      timestamp: '2026-12-07T12:00:00Z',
      session_id: 's1',
      mode: 'smart_cloak',
      action: 'CLOAK',
      risk_category: 'commercial_secret',
      l1_ms: 0.4,
      l2_ms: 8.2,
      cloak_ms: 0.9,
      total_detect_ms: 9.5,
      upstream_mode: 'mock',
      prompt_preview: '[已保形脱敏] 极光能源预计营收120亿元',
      cloaked_preview: '极光能源预计营收120亿元',
      hit_count: 2,
      restore_count: 2,
    }
    const passLog: AuditRecord = {
      ...cloakLog,
      id: '2',
      action: 'PASS',
      prompt_preview: '什么是光伏STC标准测试条件？',
      cloaked_preview: '什么是光伏STC标准测试条件？',
    }

    expect(isAuditPreviewRedacted(cloakLog)).toBe(true)
    expect(shouldShowSecondaryCloakedPreview(cloakLog)).toBe(false)
    expect(isAuditPreviewRedacted(passLog)).toBe(false)
  })

  it('falls back to execCommand("copy") when navigator.clipboard is unavailable (non-HTTPS LAN)', async () => {
    const originalClipboard = navigator.clipboard
    const execMock = vi.fn().mockReturnValue(true)
    document.execCommand = execMock

    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    })

    try {
      const ok = await copyToClipboard('prismguard-lan-snippet')
      expect(ok).toBe(true)
      expect(execMock).toHaveBeenCalledWith('copy')
    } finally {
      Object.defineProperty(navigator, 'clipboard', {
        value: originalClipboard,
        configurable: true,
      })
    }
  })
})
