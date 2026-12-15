/**
 * Zero-dependency pure-TypeScript builders for genuine sample binary documents
 * (.pdf, .pptx, .docx) so evaluators can 1-click test real binary file cloaking
 * against POST /api/v1/files/cloak without external files or npm bloat.
 */

const textEncoder = new TextEncoder()

// Standard IEEE 802.3 CRC-32 lookup table (lazily computed once)
let crcTable: Uint32Array | null = null

function getCrcTable(): Uint32Array {
  if (crcTable) return crcTable
  const table = new Uint32Array(256)
  for (let i = 0; i < 256; i += 1) {
    let c = i
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    }
    table[i] = c >>> 0
  }
  crcTable = table
  return table
}

function crc32(bytes: Uint8Array): number {
  const table = getCrcTable()
  let crc = 0xffffffff
  for (let i = 0; i < bytes.length; i += 1) {
    crc = table[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8)
  }
  return (crc ^ 0xffffffff) >>> 0
}

function writeU16(view: DataView, offset: number, value: number) {
  view.setUint16(offset, value & 0xffff, true)
}

function writeU32(view: DataView, offset: number, value: number) {
  view.setUint32(offset, value >>> 0, true)
}

/**
 * Build a 100% standards-compliant uncompressed (STORE method 0) ZIP archive.
 * Compatible with Python zipfile, LibreOffice, PowerPoint, and Word.
 */
export function buildStoredZip(
  entries: ReadonlyArray<{ name: string; content: string | Uint8Array }>,
): Uint8Array<ArrayBuffer> {
  const localParts: Uint8Array[] = []
  const centralParts: Uint8Array[] = []
  let offset = 0

  for (const entry of entries) {
    const nameBytes = textEncoder.encode(entry.name)
    const dataBytes =
      typeof entry.content === 'string' ? textEncoder.encode(entry.content) : entry.content
    const checksum = crc32(dataBytes)

    // Local File Header (30 bytes + filename + data)
    const localHeader = new Uint8Array(30 + nameBytes.length)
    const lv = new DataView(localHeader.buffer)
    writeU32(lv, 0, 0x04034b50) // Signature
    writeU16(lv, 4, 20) // Version needed
    writeU16(lv, 6, 0x0800) // UTF-8 filename flag
    writeU16(lv, 8, 0) // Compression: STORE
    writeU16(lv, 10, 0) // Mod time
    writeU16(lv, 12, 0x5921) // Mod date
    writeU32(lv, 14, checksum)
    writeU32(lv, 18, dataBytes.length)
    writeU32(lv, 22, dataBytes.length)
    writeU16(lv, 26, nameBytes.length)
    writeU16(lv, 28, 0) // Extra len
    localHeader.set(nameBytes, 30)

    localParts.push(localHeader, dataBytes)

    // Central Directory Header (46 bytes + filename)
    const centralHeader = new Uint8Array(46 + nameBytes.length)
    const cv = new DataView(centralHeader.buffer)
    writeU32(cv, 0, 0x02014b50) // Signature
    writeU16(cv, 4, 20) // Version made by
    writeU16(cv, 6, 20) // Version needed
    writeU16(cv, 8, 0x0800) // UTF-8 flag
    writeU16(cv, 10, 0) // Compression: STORE
    writeU16(cv, 12, 0) // Mod time
    writeU16(cv, 14, 0x5921) // Mod date
    writeU32(cv, 16, checksum)
    writeU32(cv, 20, dataBytes.length)
    writeU32(cv, 24, dataBytes.length)
    writeU16(cv, 28, nameBytes.length)
    writeU16(cv, 30, 0) // Extra len
    writeU16(cv, 32, 0) // Comment len
    writeU16(cv, 34, 0) // Disk number
    writeU16(cv, 36, 0) // Internal attrs
    writeU32(cv, 38, 0) // External attrs
    writeU32(cv, 42, offset) // Relative offset of local header
    centralHeader.set(nameBytes, 46)

    centralParts.push(centralHeader)
    offset += localHeader.length + dataBytes.length
  }

  const centralSize = centralParts.reduce((acc, p) => acc + p.length, 0)
  const eocd = new Uint8Array(22)
  const ev = new DataView(eocd.buffer)
  writeU32(ev, 0, 0x06054b50) // EOCD signature
  writeU16(ev, 4, 0)
  writeU16(ev, 6, 0)
  writeU16(ev, 8, entries.length)
  writeU16(ev, 10, entries.length)
  writeU32(ev, 12, centralSize)
  writeU32(ev, 16, offset)
  writeU16(ev, 20, 0)

  const totalLen = offset + centralSize + eocd.length
  const out = new Uint8Array(new ArrayBuffer(totalLen))
  let pos = 0
  for (const part of localParts) {
    out.set(part, pos)
    pos += part.length
  }
  for (const part of centralParts) {
    out.set(part, pos)
    pos += part.length
  }
  out.set(eocd, pos)
  return out
}

function escapeXml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

function encodePdfUtf16BeHex(text: string): string {
  let hex = 'FEFF'
  for (let i = 0; i < text.length; i += 1) {
    hex += text.charCodeAt(i).toString(16).toUpperCase().padStart(4, '0')
  }
  return `<${hex}>`
}

/**
 * Build a genuine, valid unencrypted %PDF-1.4 file with UTF-16BE text streams
 * cleanly parsed by PrismGuard's PDF gateway (pypdf + stdlib fallback).
 */
export function buildSamplePdfFile(filename: string, lines: string[]): File {
  const streamLines = ['BT', '/F1 11 Tf', '56 760 Td', '16 TL']
  lines.forEach((ln, idx) => {
    const hex = encodePdfUtf16BeHex(ln)
    streamLines.push(idx === 0 ? `${hex} Tj` : `T* ${hex} Tj`)
  })
  streamLines.push('ET')
  const streamContent = streamLines.join('\n')
  const streamByteLen = textEncoder.encode(streamContent).length

  const objects = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n',
    '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    `5 0 obj\n<< /Length ${streamByteLen} >>\nstream\n${streamContent}\nendstream\nendobj\n`,
  ]

  const header = '%PDF-1.4\n'
  const offsets: number[] = [0]
  let body = header
  for (const obj of objects) {
    offsets.push(textEncoder.encode(body).length)
    body += obj
  }
  const xrefPos = textEncoder.encode(body).length
  let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`
  for (let i = 1; i < offsets.length; i += 1) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`
  }
  const trailer = `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`
  const pdfBytes = textEncoder.encode(body + xref + trailer)

  return new File([pdfBytes], filename, { type: 'application/pdf' })
}

/**
 * Build a genuine OOXML PowerPoint (.pptx) package with slide XML paragraphs.
 */
export function buildSamplePptxFile(
  filename: string,
  slides: ReadonlyArray<{ title: string; bullets: string[] }>,
): File {
  const safeSlides = slides.length > 0 ? slides : [{ title: '内部经营汇报', bullets: [] }]
  const contentTypeOverrides = safeSlides
    .map(
      (_, idx) =>
        `<Override PartName="/ppt/slides/slide${idx + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>`,
    )
    .join('')

  const sldIdLst = safeSlides
    .map((_, idx) => `<p:sldId id="${256 + idx}" r:id="rId${idx + 1}"/>`)
    .join('')

  const presRels = safeSlides
    .map(
      (_, idx) =>
        `<Relationship Id="rId${idx + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide${idx + 1}.xml"/>`,
    )
    .join('')

  const entries: Array<{ name: string; content: string }> = [
    {
      name: '[Content_Types].xml',
      content: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  ${contentTypeOverrides}
</Types>`,
    },
    {
      name: '_rels/.rels',
      content: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>`,
    },
    {
      name: 'ppt/presentation.xml',
      content: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst>${sldIdLst}</p:sldIdLst>
</p:presentation>`,
    },
    {
      name: 'ppt/_rels/presentation.xml.rels',
      content: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  ${presRels}
</Relationships>`,
    },
  ]

  safeSlides.forEach((slide, idx) => {
    const paragraphs = [slide.title, ...slide.bullets]
      .map(
        (line) =>
          `<a:p><a:r><a:t xml:space="preserve">${escapeXml(line)}</a:t></a:r></a:p>`,
      )
      .join('')
    entries.push({
      name: `ppt/slides/slide${idx + 1}.xml`,
      content: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:sp>
        <p:txBody>
          <a:bodyPr/>
          <a:lstStyle/>
          ${paragraphs}
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:sld>`,
    })
  })

  const zipBytes = buildStoredZip(entries)
  return new File([zipBytes], filename, {
    type: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  })
}

/**
 * Build a genuine OOXML Word (.docx) package with body paragraphs.
 */
export function buildSampleDocxFile(filename: string, paragraphs: string[]): File {
  const bodyXml = paragraphs
    .map(
      (line) =>
        `<w:p><w:r><w:t xml:space="preserve">${escapeXml(line)}</w:t></w:r></w:p>`,
    )
    .join('')

  const zipBytes = buildStoredZip([
    {
      name: '[Content_Types].xml',
      content: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>`,
    },
    {
      name: '_rels/.rels',
      content: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`,
    },
    {
      name: 'word/document.xml',
      content: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>${bodyXml}</w:body>
</w:document>`,
    },
  ])

  return new File([zipBytes], filename, {
    type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  })
}
