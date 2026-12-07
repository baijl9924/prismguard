/**
 * Copy text to clipboard with automatic fallback for non-HTTPS LAN deployments
 * where `navigator.clipboard` is undefined or blocked by browser permissions.
 */
export async function copyToClipboard(text: string): Promise<boolean> {
  if (!text) return false

  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // Fall through to legacy textarea + execCommand fallback
    }
  }

  if (typeof document === 'undefined' || !document.body) {
    return false
  }

  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.setAttribute('readonly', '')
  textarea.style.position = 'fixed'
  textarea.style.top = '-9999px'
  textarea.style.left = '-9999px'
  textarea.style.opacity = '0'

  const activeEl = document.activeElement as HTMLElement | null
  document.body.appendChild(textarea)

  try {
    textarea.focus()
    textarea.select()
    textarea.setSelectionRange(0, text.length)
    const ok = typeof document.execCommand === 'function' ? document.execCommand('copy') : false
    return Boolean(ok)
  } catch {
    return false
  } finally {
    document.body.removeChild(textarea)
    if (activeEl && typeof activeEl.focus === 'function') {
      try {
        activeEl.focus()
      } catch {
        // ignore restore focus error
      }
    }
  }
}
