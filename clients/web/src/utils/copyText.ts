/**
 * Copying text to the clipboard in any browser, and the tab-separated text a
 * spreadsheet takes from it.
 *
 * `copyText` tries the Clipboard API, then a selected offscreen textarea and
 * `execCommand('copy')`. When a locked-down browser allows neither it answers
 * `'manual'`, and the caller shows the text selected in a readonly box with a
 * "press Ctrl+C" hint (see shared/ManualCopy.tsx).
 */

export type CopyResult = 'copied' | 'manual'

/** An Excel cell holds 32,767 characters; a longer value is cut short of that. */
export const EXCEL_CELL_MAX = 32_000

const BREAKS = /[\t\r\n]+/g
const NUMBER = /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/
const FORMULA_START = new Set(['=', '@', '+', '-'])

export async function copyText(text: string): Promise<CopyResult> {
  const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined
  if (clipboard && typeof clipboard.writeText === 'function') {
    try {
      await clipboard.writeText(text)
      return 'copied'
    } catch {
      // refused (no permission, not focused, insecure origin): try the old way
    }
  }
  return copyBySelection(text) ? 'copied' : 'manual'
}

/** Selects the text in an offscreen textarea and asks the browser to copy the selection. */
function copyBySelection(text: string): boolean {
  if (typeof document === 'undefined' || !document.body) return false
  const area = document.createElement('textarea')
  area.value = text
  area.setAttribute('readonly', '')
  area.setAttribute('aria-hidden', 'true')
  Object.assign(area.style, { position: 'fixed', top: '0', left: '-9999px', opacity: '0' })
  const previous = document.activeElement as { focus?: () => void } | null
  document.body.appendChild(area)
  try {
    area.select()
    return document.execCommand('copy') === true
  } catch {
    return false
  } finally {
    document.body.removeChild(area)
    previous?.focus?.()
  }
}

/** One value as one spreadsheet cell: on one line, in full up to the cell limit, never run as a formula. */
export function excelCell(value: unknown): string {
  if (value === null || value === undefined) return ''
  let text = (typeof value === 'string' ? value : String(value)).replace(BREAKS, ' ')
  if (text.length > EXCEL_CELL_MAX) text = `${text.slice(0, EXCEL_CELL_MAX - 1)}…`
  // a spreadsheet runs a cell that starts with one of these, unless it is a plain number
  if (FORMULA_START.has(text.charAt(0)) && !NUMBER.test(text)) text = ` ${text}`
  // a leading quote would open a quoted field and swallow the tabs after it
  if (text.charAt(0) === '"') text = `"${text.replace(/"/g, '""')}"`
  return text
}

/**
 * Rows as tab-separated lines for pasting into Excel. Leave the header out of
 * every page after the first, so the pasted rows go straight under the ones
 * before them.
 */
export function formatTsvForExcel(
  columns: readonly string[],
  rows: readonly (readonly unknown[])[],
  { includeHeader = true }: { includeHeader?: boolean } = {},
): string {
  const lines = includeHeader ? [columns.map(excelCell).join('\t')] : []
  for (const row of rows) lines.push(row.map(excelCell).join('\t'))
  return lines.join('\n')
}
