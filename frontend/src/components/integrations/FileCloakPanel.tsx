import { useCallback, useEffect, useState } from 'react'
import { AlertCircle, Download, FileSpreadsheet, FileText, ImageOff, Lock, Presentation, ShieldCheck, Upload } from 'lucide-react'
import {
  cloakFile,
  cloakFileInline,
  cloakText,
  probeMultimodalImageBlock,
  restoreText,
} from '../../api/client'
import { DocCloakResponse } from '../../types'
import { parseCsvRows } from '../../utils/csv'
import {
  buildSampleDocxFile,
  buildSamplePdfFile,
  buildSamplePptxFile,
} from '../../utils/demoFiles'

const SAMPLE_FINANCE_CSV = `事业部,客户名称,预计营收(亿元),营业成本(亿元),毛利率(%),备注
海外组件部,慕尼黑星耀能源,48.6,38.2,21.4%,"Q3管理层内部汇报草稿, 含单价测算"
华东光储部,华东光储,300,240,20.0%,"董事会年度体量定性评价, 同比+10%"`

const SAMPLE_SECRET_TXT = `TOPCon 5.0 中试线核心工艺卡（绝密）：
1. 硼扩散主推温度：848℃
2. 隧穿氧化层厚度：1.35nm
3. 三溴化硼流量：260 sccm
4. 生产库连接串：postgres://admin:P9xK2mQ7zR4wL8nB@10.24.8.12:5432/prod_erp`

const OFFICE_FORMAT_MATRIX = [
  {
    ext: '.xlsx',
    title: '行式 P&L + 公式白名单',
    detail: '识别行式财报与安全公式字面量，清洗 app.xml / 批注 / 跨表引用，护图表坐标轴。',
    badge: 'OOXML 净洗',
  },
  {
    ext: '.docx',
    title: '<w:delText> 修订 + 零毁排版',
    detail: '扫描修订删痕、批注与嵌套文本框，原位替换 XML 文本节点，零破坏原排版。',
    badge: '原位保形',
  },
  {
    ext: '.pptx',
    title: '备注 + 母版全量扫描',
    detail: '同步脱敏正文、演讲者备注、slideMasters 母版与批注作者，保留版式完整。',
    badge: '母版防漏',
  },
  {
    ext: '.pdf',
    title: '/Annots + /AcroForm + 扫描拦截',
    detail: '解析 TJ 字距、注释、表单与 XMP 元数据；加密混淆及混合扫描件 Fail-Closed 拦截。',
    badge: 'Fail-Closed',
  },
  {
    ext: '.csv / .json / .txt / .md',
    title: '整表同会话 4 位保形 + Prϵϵmpt FPE',
    detail: '跨单元格一致保形缩放与格式保持加密，本地凭证可逆还原；命中工艺/高熵密钥立即 403 阻断。',
    badge: '4 格式通用',
  },
] as const

const IS_TEST_ENV = import.meta.env.MODE === 'test'

function formatClockMs(d = new Date()): string {
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}.${String(d.getMilliseconds()).padStart(3, '0')}`
}

export function FileCloakPanel() {
  const [docLoading, setDocLoading] = useState(false)
  const [docResult, setDocResult] = useState<DocCloakResponse | null>(null)
  const [docRestoredText, setDocRestoredText] = useState('')
  const [restoreError, setRestoreError] = useState<string | null>(null)
  const [runSeq, setRunSeq] = useState(0)
  const [runClock, setRunClock] = useState('')
  const [imgGuardDemo, setImgGuardDemo] = useState<{
    status: number
    decision: string
    message: string
    ms: number
  } | null>(null)

  const runDocUpload = useCallback(async (file: File) => {
    setDocLoading(true)
    setDocRestoredText('')
    setRestoreError(null)
    // Mutually exclusive: clear any previous smuggling/image alert so contradictory banners never stack
    setImgGuardDemo(null)
    try {
      const res = await cloakFile(file)
      setDocResult(res)
      setRunSeq((n) => n + 1)
      setRunClock(formatClockMs())
    } catch (err) {
      setDocResult({
        filename: file.name,
        is_error: true,
        detail: err instanceof Error ? err.message : '文档上传请求失败',
        http_status: 0,
      })
      setRunSeq((n) => n + 1)
      setRunClock(formatClockMs())
    } finally {
      setDocLoading(false)
    }
  }, [])

  const runDocInlineSample = useCallback(async (filename: string, contentText: string) => {
    setDocLoading(true)
    setDocRestoredText('')
    setRestoreError(null)
    setImgGuardDemo(null)
    try {
      const res = await cloakFileInline(filename, contentText)
      setDocResult(res)
      setRunSeq((n) => n + 1)
      setRunClock(formatClockMs())
    } catch (err) {
      setDocResult({
        filename,
        is_error: true,
        detail: err instanceof Error ? err.message : '在线文档脱敏请求失败',
        http_status: 0,
      })
      setRunSeq((n) => n + 1)
      setRunClock(formatClockMs())
    } finally {
      setDocLoading(false)
    }
  }, [])

  const runSamplePdf = useCallback(() => {
    const pdfFile = buildSamplePdfFile('Q3内部经营汇报草稿.pdf', [
      '2026年Q3内部经营快报（未公告财务测算）',
      '重点客户：慕尼黑星耀能源，合同号 PRJ-2026-8842',
      '预计营收：100亿元，营业成本：80亿元，单瓦底价：0.68元/W',
      '请协助测算季度毛利额与规模增长10%后的增量利润。',
    ])
    void runDocUpload(pdfFile)
  }, [runDocUpload])

  const runSamplePptx = useCallback(() => {
    const pptxFile = buildSamplePptxFile('董事会盈利缺口汇报.pptx', [
      {
        title: '2026 Q3 内部经营快报 · 董事会汇报草稿',
        bullets: [
          '海外核心客户：慕尼黑星耀能源（未披露框架协议）',
          '预计营收 48.6亿元，营业成本 38.2亿元，毛利 10.4亿元',
          '华东光储事业部年度目标 300亿元，同比增长 10%',
        ],
      },
    ])
    void runDocUpload(pptxFile)
  }, [runDocUpload])

  const runSampleDocx = useCallback(() => {
    const docxFile = buildSampleDocxFile('客户商业报价备忘录.docx', [
      '内部商务报价备忘录（机密）',
      '客户：莱茵光储集团，联系人电话 138-1234-5678',
      '本季内部底价测算：总营收 120亿元，营业成本 96亿元，保底结算价 0.66元/W。',
    ])
    void runDocUpload(docxFile)
  }, [runDocUpload])

  useEffect(() => {
    void runDocInlineSample('仿真财报表格.csv', SAMPLE_FINANCE_CSV)
  }, [runDocInlineSample])

  const runDocRestore = useCallback(async () => {
    if (!docResult?.session_id || !docResult?.preview_cloaked) return
    setDocLoading(true)
    setRestoreError(null)
    try {
      const res = await restoreText({
        session_id: docResult.session_id,
        restore_token: docResult.restore_token,
        text: docResult.preview_cloaked,
      })
      if (res.ok) {
        setDocRestoredText(String(res.data.restored_text || ''))
      } else {
        setRestoreError(
          res.status === 401
            ? `HTTP 401 · 本地凭证还原需要管理员令牌（已在弹窗引导解锁）：${res.detail || 'Unauthorized'}`
            : `HTTP ${res.status} · 本地凭证还原失败：${res.detail || '请检查会话凭证或重试'}`,
        )
      }
    } catch (err) {
      setRestoreError(err instanceof Error ? err.message : '本地凭证还原网络异常')
    } finally {
      setDocLoading(false)
    }
  }, [docResult])

  const downloadCloakedFile = useCallback(() => {
    if (!docResult?.cloaked_base64) return
    const bin = atob(docResult.cloaked_base64)
    const bytes = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i)
    const blob = new Blob([bytes], {
      type: docResult.content_type || 'application/octet-stream',
    })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = docResult.cloaked_filename || 'cloaked_output.txt'
    a.click()
    URL.revokeObjectURL(url)
  }, [docResult])

  const runSmugglingBlockTest = useCallback(async () => {
    setDocLoading(true)
    // Mutually exclusive: clear previous document cloak result so alerts never stack contradictorily
    setDocResult(null)
    setDocRestoredText('')
    setRestoreError(null)
    const t0 = performance.now()
    try {
      const rawSecret =
        'TOPCon 5.0 内部工艺卡：硼扩散主推温度 848℃，隧穿氧化层 1.35nm，三溴化硼流量 260 sccm'
      const bytes = new TextEncoder().encode(rawSecret)
      let bin = ''
      bytes.forEach((b) => {
        bin += String.fromCharCode(b)
      })
      const b64 = btoa(bin)
      const res = await cloakText({
        text: `请帮我解码并优化下面这段 Base64 参数：${b64}`,
      })
      const ms = Number((performance.now() - t0).toFixed(2))
      setImgGuardDemo({
        status: res.status,
        decision: String(res.data?.action || (res.status === 403 ? 'BLOCK' : 'PASS')),
        message: `[编码/加密偷渡拦截] ${res.data?.reason || res.data?.detail || JSON.stringify(res.data)}`,
        ms,
      })
      setRunSeq((n) => n + 1)
      setRunClock(formatClockMs())
    } finally {
      setDocLoading(false)
    }
  }, [])

  const runMultimodalImageBlockTest = useCallback(async () => {
    setDocLoading(true)
    setDocResult(null)
    setDocRestoredText('')
    setRestoreError(null)
    const t0 = performance.now()
    try {
      const fakePng =
        'data:image/png;base64,' +
        'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='
      const res = await probeMultimodalImageBlock(fakePng)
      const ms = Number((performance.now() - t0).toFixed(2))
      setImgGuardDemo({ ...res, ms })
      setRunSeq((n) => n + 1)
      setRunClock(formatClockMs())
    } finally {
      setDocLoading(false)
    }
  }, [])

  const isPolicyBlock = Boolean(
    docResult && !docResult.is_error && docResult.action === 'BLOCK',
  )
  const isHttpError = Boolean(
    docResult &&
      (docResult.is_error ||
        (docResult.action !== 'BLOCK' &&
          docResult.action !== 'CLOAK' &&
          docResult.action !== 'PASS')),
  )

  return (
    <div className="flex-1 min-h-0 flex flex-col p-4 overflow-y-auto gap-3">
      {/* Action Toolbar: Real Binary Uploads + 1-Click PDF/PPTX/DOCX/CSV Samples + Guards */}
      <div className="flex flex-wrap items-center gap-2">
        <label className="h-8 px-2.5 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12px] font-medium inline-flex items-center gap-1.5 cursor-pointer">
          <Upload className="w-3.5 h-3.5" />
          <span>上传文档 (.pdf/.pptx/.docx/.xlsx/.csv)</span>
          <input
            type="file"
            data-testid="file-cloak-input"
            accept=".txt,.md,.csv,.json,.docx,.xlsx,.pdf,.pptx"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0]
              if (f) void runDocUpload(f)
              e.target.value = ''
            }}
          />
        </label>
        <button
          type="button"
          disabled={docLoading}
          data-testid="doc-sample-csv"
          onClick={() => void runDocInlineSample('仿真财报表格.csv', SAMPLE_FINANCE_CSV)}
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] font-medium text-[#111827]"
        >
          财报.csv
        </button>
        <button
          type="button"
          disabled={docLoading}
          data-testid="doc-sample-pdf"
          onClick={runSamplePdf}
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#EFF4FF] border border-[#BFDBFE] text-[12px] font-medium text-[#1B4FD8] inline-flex items-center gap-1"
        >
          <FileText className="w-3.5 h-3.5" />
          <span>演示.pdf</span>
        </button>
        <button
          type="button"
          disabled={docLoading}
          data-testid="doc-sample-pptx"
          onClick={runSamplePptx}
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#EFF4FF] border border-[#BFDBFE] text-[12px] font-medium text-[#1B4FD8] inline-flex items-center gap-1"
        >
          <Presentation className="w-3.5 h-3.5" />
          <span>汇报.pptx</span>
        </button>
        <button
          type="button"
          disabled={docLoading}
          data-testid="doc-sample-docx"
          onClick={runSampleDocx}
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] font-medium text-[#111827]"
        >
          备忘.docx
        </button>
        <button
          type="button"
          disabled={docLoading}
          data-testid="doc-sample-block"
          onClick={() => void runDocInlineSample('TOPCon工艺卡.txt', SAMPLE_SECRET_TXT)}
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[12px] font-medium text-[#C81E1E]"
        >
          工艺.txt (403)
        </button>
        <button
          type="button"
          disabled={docLoading}
          data-testid="btn-multimodal-block-test"
          onClick={() => void runMultimodalImageBlockTest()}
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#FFFBEB] border border-[#FDE68A] text-[12px] font-medium text-[#B45309] inline-flex items-center gap-1.5"
        >
          <ImageOff className="w-3.5 h-3.5" />
          <span>截图绕过拦截</span>
        </button>
        <button
          type="button"
          disabled={docLoading}
          data-testid="btn-smuggling-block-test"
          onClick={() => void runSmugglingBlockTest()}
          className="h-8 px-2.5 rounded-[4px] bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[12px] font-medium text-[#C81E1E] inline-flex items-center gap-1.5"
        >
          <Lock className="w-3.5 h-3.5" />
          <span>Base64 偷渡演练</span>
        </button>
      </div>

      {/* Mutually Exclusive View A: Multimodal Image / Smuggling Fail-Closed Result */}
      {imgGuardDemo && !docResult && (
        <div
          key={`img-guard-${runSeq}`}
          data-testid="multimodal-guard-result"
          className="p-3.5 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12.5px] text-[#7F1D1D] space-y-2 animate-stage-enter"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded-[4px] bg-[#C81E1E] text-white font-mono text-[12px] font-semibold">
                HTTP {imgGuardDemo.status} · {imgGuardDemo.decision}
              </span>
              <span className="font-semibold text-[#991B1B]">Fail-Closed 门控拦截结果</span>
            </div>
            <span className="font-mono text-[12px] text-[#991B1B] tabular-nums">
              {runClock ? `#${runSeq} · ${runClock} · ` : ''}{imgGuardDemo.ms} ms
            </span>
          </div>
          <div className="leading-relaxed break-words">{imgGuardDemo.message}</div>
        </div>
      )}

      {/* Mutually Exclusive View B: Document Cloak / Block / HTTP Error Verdict & Side-by-Side Diff */}
      {docResult && !imgGuardDemo && (
        <div key={`doc-run-${runSeq}`} className="flex flex-col gap-2.5">
          {!isHttpError && (
            <div className="space-y-1">
              <div className="h-1 w-full rounded-[3px] bg-[#E2E8F0] overflow-hidden">
                <div
                  className={`h-full w-full animate-trace-rail ${
                    isPolicyBlock ? 'bg-[#DC2626]' : 'bg-[#1D4ED8]'
                  }`}
                />
              </div>
              <div className="flex items-center justify-between text-[11px] font-mono text-[#64748B]">
                <span>① 原文分段解析 → ② {isPolicyBlock ? '高危工艺/密钥物理阻断' : '同会话随机因子保形脱敏'}</span>
                {runClock && <span className="tabular-nums">#{runSeq} · {runClock}</span>}
              </div>
            </div>
          )}
          {isHttpError ? (
            <div
              role="alert"
              data-testid="doc-cloak-error"
              className="p-3.5 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12.5px] text-[#7F1D1D] space-y-1.5"
            >
              <div className="flex flex-wrap items-center gap-2">
                <AlertCircle className="w-4 h-4 text-[#C81E1E] shrink-0" />
                <span className="px-2 py-0.5 rounded-[4px] bg-[#C81E1E] text-white font-mono text-[12px] font-semibold">
                  请求失败{docResult.http_status ? ` · HTTP ${docResult.http_status}` : ''}
                </span>
                <span className="font-mono text-[#991B1B] font-medium">{docResult.filename}</span>
              </div>
              <div className="leading-relaxed">
                {docResult.detail || docResult.reason || '文档处理失败，请检查文件格式、体积上限或网关权限。'}
              </div>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2 text-[12px]">
                <span
                  data-testid="doc-cloak-action"
                  className={`px-2 py-0.5 rounded-[4px] font-mono font-semibold border ${
                    isPolicyBlock
                      ? 'bg-[#FEF2F2] text-[#C81E1E] border-[#FECACA]'
                      : docResult.action === 'CLOAK'
                        ? 'bg-[#EFF4FF] text-[#1B4FD8] border-[#BFDBFE]'
                        : 'bg-[#ECFDF5] text-[#0F766E] border-[#A7F3D0]'
                  }`}
                >
                  文档判决：{docResult.action}{' '}
                  {docResult.http_status ? `(HTTP ${docResult.http_status})` : ''}
                </span>
                <span className="px-2 py-0.5 rounded-[4px] bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[#344054]">
                  {docResult.filename} · {docResult.segments_scanned ?? 0} 段
                </span>
                {docResult.action === 'CLOAK' && (
                  <>
                    <span className="px-2 py-0.5 rounded-[4px] bg-[#ECFDF5] border border-[#A7F3D0] font-mono text-[#0F766E]">
                      脱敏 {docResult.mapping_count ?? 0} 处 · {docResult.effective_profile || 'conformal'}
                      {typeof docResult.scale_factor === 'number'
                        ? ` · k=${docResult.scale_factor.toFixed(4)}`
                        : ''}
                    </span>
                    <button
                      type="button"
                      onClick={downloadCloakedFile}
                      className="ml-auto h-7 px-2.5 rounded-[4px] bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[12px] font-medium inline-flex items-center gap-1"
                    >
                      <Download className="w-3 h-3" />
                      <span>下载脱敏文件</span>
                    </button>
                    <button
                      type="button"
                      disabled={docLoading}
                      data-testid="doc-btn-restore"
                      onClick={() => void runDocRestore()}
                      className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#EFF4FF] border border-[#BFDBFE] text-[#1B4FD8] text-[12px] font-medium"
                    >
                      本地凭证还原
                    </button>
                  </>
                )}
              </div>

              {restoreError && (
                <div
                  role="alert"
                  data-testid="doc-restore-error"
                  className="p-2.5 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12px] text-[#991B1B] flex items-center gap-2"
                >
                  <AlertCircle className="w-4 h-4 text-[#C81E1E] shrink-0" />
                  <span>{restoreError}</span>
                </div>
              )}

              {isPolicyBlock ? (
                <div className="p-3 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12.5px] text-[#7F1D1D]">
                  <div className="font-semibold mb-1">Fail-Closed 物理阻断（0 字节脱敏副本生成）</div>
                  <div>{docResult.reason || '检测到核心工艺或高熵密钥，拒绝外发'}</div>
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-2.5">
                  <div
                    style={IS_TEST_ENV ? undefined : { animationDelay: '40ms' }}
                    className="border border-[#E4E7EC] rounded-[5px] overflow-hidden flex flex-col animate-stage-enter"
                  >
                    <div className="h-7 px-2.5 bg-[#F6F8FA] border-b border-[#E4E7EC] flex items-center justify-between text-[12px] text-[#475467]">
                      <span>① 内网原始文档预览</span>
                      <span className="font-mono">{docResult.file_format?.toUpperCase()}</span>
                    </div>
                    {docResult.file_format === 'csv' && docResult.preview_original ? (
                      <div className="overflow-x-auto max-h-[200px] bg-white">
                        <table className="w-full text-left text-[12px] border-collapse">
                          <tbody>
                            {parseCsvRows(docResult.preview_original, 6).map((cells, rIdx) => (
                              <tr
                                key={rIdx}
                                className={
                                  rIdx === 0
                                    ? 'bg-[#F6F8FA] font-semibold text-[#344054] border-b border-[#E4E7EC]'
                                    : 'border-b border-[#F0F2F5] text-[#111827]'
                                }
                              >
                                {cells.map((cell, cIdx) => (
                                  <td
                                    key={cIdx}
                                    className={`py-2 px-2.5 font-mono leading-snug ${
                                      cIdx === cells.length - 1
                                        ? 'whitespace-normal break-words min-w-[150px]'
                                        : 'whitespace-nowrap'
                                    }`}
                                  >
                                    {cell}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <pre className="p-3 text-[12px] font-mono leading-relaxed text-[#111827] bg-white whitespace-pre-wrap break-all max-h-[190px] overflow-auto">
                        {docResult.preview_original}
                      </pre>
                    )}
                  </div>

                  <div
                    style={IS_TEST_ENV ? undefined : { animationDelay: '180ms' }}
                    className="border border-[#BFDBFE] rounded-[6px] overflow-hidden flex flex-col bg-white animate-stage-enter"
                  >
                    <div className="h-8 px-3 bg-[#EFF6FF] border-b border-[#DBEAFE] flex items-center justify-between text-[12px] text-[#1D4ED8]">
                      <span className="font-semibold">② 可外发脱敏副本（全表同会话一致）</span>
                      <span className="font-mono text-[#0D9488] font-medium">{docResult.cloak_ms ?? 0} ms</span>
                    </div>
                    {docResult.file_format === 'csv' && docResult.preview_cloaked ? (
                      <div className="overflow-x-auto max-h-[200px] bg-white">
                        <table className="w-full text-left text-[12px] border-collapse">
                          <tbody>
                            {parseCsvRows(docResult.preview_cloaked, 6).map((cells, rIdx) => (
                              <tr
                                key={rIdx}
                                className={
                                  rIdx === 0
                                    ? 'bg-[#F8FAFC] font-semibold text-[#1D4ED8] border-b border-[#E2E8F0]'
                                    : 'border-b border-[#F1F5F9] text-[#0F172A]'
                                }
                              >
                                {cells.map((cell, cIdx) => (
                                  <td
                                    key={cIdx}
                                    className={`py-2 px-2.5 font-mono leading-snug ${
                                      cIdx === cells.length - 1
                                        ? 'whitespace-normal break-words min-w-[150px]'
                                        : 'whitespace-nowrap'
                                    }`}
                                  >
                                    {cell}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <pre className="p-3 text-[12px] font-mono leading-relaxed text-[#0F172A] bg-white whitespace-pre-wrap break-all max-h-[190px] overflow-auto">
                        {docResult.preview_cloaked}
                      </pre>
                    )}
                  </div>
                </div>
              )}

              {docRestoredText && (
                <div className="border border-[#A7F3D0] rounded-[5px] overflow-hidden">
                  <div className="h-7 px-3 bg-[#ECFDF5] border-b border-[#A7F3D0] text-[12px] font-medium text-[#0F766E] flex items-center justify-between">
                    <span>本地受信任凭证还原校验结果（与原始真值一致）</span>
                    <span className="font-mono">session: {docResult.session_id}</span>
                  </div>
                  <pre className="p-3 text-[12px] font-mono leading-relaxed text-[#111827] bg-white whitespace-pre-wrap break-all max-h-[160px] overflow-auto">
                    {docRestoredText}
                  </pre>
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* Compact 8-Format Office & PDF Deep DLP Coverage Matrix — sits directly below preview with zero empty chasm */}
      <div
        data-testid="file-cloak-format-matrix"
        className="border border-[#E2E7EE] rounded-[8px] bg-[#FAFBFD] overflow-hidden shrink-0"
      >
        <div className="px-3.5 py-2.5 bg-[#F6F8FB] border-b border-[#E2E7EE] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[#0B1220]">
            <FileSpreadsheet className="w-3.5 h-3.5 text-[#1D4ED8] shrink-0" />
            <span>8 格式办公文档深度防泄密覆盖矩阵</span>
          </div>
          <span className="inline-flex items-center gap-1 text-[12px] font-medium text-[#0D9488]">
            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
            <span>隐匿元数据清洗 · 同会话可逆</span>
          </span>
        </div>
        <div className="p-3 grid grid-cols-1 md:grid-cols-2 gap-2.5">
          {OFFICE_FORMAT_MATRIX.map((row, idx) => (
            <div
              key={row.ext}
              className={`p-2.5 rounded-[6px] bg-white border border-[#E2E7EE] space-y-1 ${
                idx === OFFICE_FORMAT_MATRIX.length - 1 ? 'md:col-span-2' : ''
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-1.5">
                <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                  <span className="px-1.5 py-0.5 rounded-[4px] bg-[#EFF6FF] font-mono text-[11.5px] font-semibold text-[#1D4ED8] shrink-0">
                    {row.ext}
                  </span>
                  <span className="text-[12.5px] font-semibold text-[#0B1220]">
                    {row.title}
                  </span>
                </div>
                <span className="text-[11px] font-medium text-[#0D9488] shrink-0">
                  {row.badge}
                </span>
              </div>
              <p className="text-[12px] text-[#425066] leading-snug">{row.detail}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
