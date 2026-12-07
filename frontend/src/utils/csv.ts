/**
 * RFC 4180 quote-safe CSV parser.
 * Properly handles:
 * - Fields enclosed in double quotes containing commas (e.g., `"48,600.00"`)
 * - Escaped double quotes (`""` -> `"`)
 * - CRLF (`\r\n`) and LF (`\n`) row terminators
 * - Embedded newlines inside quoted fields
 */
export function parseCsvRows(input: string, maxRows?: number): string[][] {
  if (!input) return []

  const text = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input
  const rows: string[][] = []
  let row: string[] = []
  let field = ''
  let inQuotes = false
  let i = 0
  const len = text.length

  const pushRow = () => {
    row.push(field)
    rows.push(row)
    row = []
    field = ''
  }

  while (i < len) {
    const ch = text[i]

    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < len && text[i + 1] === '"') {
          field += '"'
          i += 2
          continue
        }
        inQuotes = false
        i += 1
        continue
      }
      field += ch
      i += 1
      continue
    }

    if (ch === '"' && field.length === 0) {
      inQuotes = true
      i += 1
      continue
    }

    if (ch === ',') {
      row.push(field)
      field = ''
      i += 1
      continue
    }

    if (ch === '\r') {
      if (i + 1 < len && text[i + 1] === '\n') {
        i += 2
      } else {
        i += 1
      }
      pushRow()
      if (maxRows != null && rows.length >= maxRows) {
        return rows
      }
      continue
    }

    if (ch === '\n') {
      i += 1
      pushRow()
      if (maxRows != null && rows.length >= maxRows) {
        return rows
      }
      continue
    }

    field += ch
    i += 1
  }

  if (field.length > 0 || row.length > 0) {
    pushRow()
  }

  // Drop trailing blank single-cell line caused by trailing newline
  while (rows.length > 0 && rows[rows.length - 1].length === 1 && rows[rows.length - 1][0] === '') {
    rows.pop()
  }

  return maxRows != null ? rows.slice(0, maxRows) : rows
}
