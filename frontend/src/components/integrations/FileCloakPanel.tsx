import { useCallback, useEffect, useState } from 'react'
import { AlertCircle, Download, FileText, ImageOff, Lock, Presentation, Upload } from 'lucide-react'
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

export function FileCloakPanel() {
  const [docLoading, setDocLoading] = useState(false)
  const [docResult, setDocResult] = useState<DocCloakResponse | null>(null)
  const [docRestoredText, setDocRestoredText] = useState('')
  const [restoreError, setRestoreError] = useState<string | null>(null)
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
    } catch (err) {
      setDocResult({
        filename: file.name,
        is_error: true,
        detail: err instanceof Error ? err.message : '文档上传请求失败',
        http_status: 0,
      })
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
    } catch (err) {
      setDocResult({
        filename,
        is_error: true,
        detail: err instanceof Error ? err.message : '在线文档脱敏请求失败',
        http_status: 0,
      })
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
          data-testid="multimodal-guard-result"
          className="p-3.5 rounded-[5px] bg-[#FEF2F2] border border-[#FECACA] text-[12.5px] text-[#7F1D1D] space-y-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded-[4px] bg-[#C81E1E] text-white font-mono text-[12px] font-semibold">
                HTTP {imgGuardDemo.status} · {imgGuardDemo.decision}
              </span>
              <span className="font-semibold text-[#991B1B]">Fail-Closed 门控拦截结果</span>
            </div>
            <span className="font-mono text-[12px] text-[#991B1B] tabular-nums">
              {imgGuardDemo.ms} ms
            </span>
          </div>
          <div className="leading-relaxed break-words">{imgGuardDemo.message}</div>
        </div>
      )}

      {/* Mutually Exclusive View B: Document Cloak / Block / HTTP Error Verdict & Side-by-Side Diff */}
      {docResult && !imgGuardDemo && (
        <div className="flex flex-col gap-2.5">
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
                  <div className="border border-[#E4E7EC] rounded-[5px] overflow-hidden flex flex-col">
                    <div className="h-7 px-2.5 bg-[#F6F8FA] border-b border-[#E4E7EC] flex items-center justify-between text-[12px] text-[#475467]">
                      <span>内网原始文档预览</span>
                      <span className="font-mono">{docResult.file_format?.toUpperCase()}</span>
                    </div>
                    {docResult.file_format === 'csv' && docResult.preview_original ? (
                      <div className="overflow-x-auto max-h-[220px] bg-white">
                        <table className="w-full min-w-max text-left text-[12px] border-collapse">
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
                                  <td key={cIdx} className="py-1.5 px-2.5 font-mono whitespace-nowrap">
                                    {cell}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <pre className="p-2.5 text-[12px] font-mono leading-5 text-[#111827] bg-white whitespace-pre-wrap break-all max-h-[210px] overflow-auto">
                        {docResult.preview_original}
                      </pre>
                    )}
                  </div>

                  <div className="border border-[#BFDBFE] rounded-[5px] overflow-hidden flex flex-col">
                    <div className="h-7 px-2.5 bg-[#EFF4FF] border-b border-[#BFDBFE] flex items-center justify-between text-[12px] text-[#1B4FD8]">
                      <span>可外发脱敏副本（全表同会话一致）</span>
                      <span className="font-mono">{docResult.cloak_ms ?? 0} ms</span>
                    </div>
                    {docResult.file_format === 'csv' && docResult.preview_cloaked ? (
                      <div className="overflow-x-auto max-h-[220px] bg-white">
                        <table className="w-full min-w-max text-left text-[12px] border-collapse">
                          <tbody>
                            {parseCsvRows(docResult.preview_cloaked, 6).map((cells, rIdx) => (
                              <tr
                                key={rIdx}
                                className={
                                  rIdx === 0
                                    ? 'bg-[#EFF4FF]/60 font-semibold text-[#1B4FD8] border-b border-[#BFDBFE]'
                                    : 'border-b border-[#F0F2F5] text-[#111827]'
                                }
                              >
                                {cells.map((cell, cIdx) => (
                                  <td key={cIdx} className="py-1.5 px-2.5 font-mono whitespace-nowrap">
                                    {cell}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <pre className="p-2.5 text-[12px] font-mono leading-5 text-[#111827] bg-white whitespace-pre-wrap break-all max-h-[210px] overflow-auto">
                        {docResult.preview_cloaked}
                      </pre>
                    )}
                  </div>
                </div>
              )}

              {docRestoredText && (
                <div className="border border-[#A7F3D0] rounded-[5px] overflow-hidden">
                  <div className="h-7 px-2.5 bg-[#ECFDF5] border-b border-[#A7F3D0] text-[12px] font-medium text-[#0F766E] flex items-center justify-between">
                    <span>本地受信任凭证还原校验结果（与原始真值一致）</span>
                    <span className="font-mono">session: {docResult.session_id}</span>
                  </div>
                  <pre className="p-2.5 text-[12px] font-mono leading-5 text-[#111827] bg-white whitespace-pre-wrap break-all max-h-[160px] overflow-auto">
                    {docRestoredText}
                  </pre>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}
