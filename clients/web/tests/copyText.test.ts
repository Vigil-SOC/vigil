// node --test: copy helper and Excel cell rules (src/utils/copyText.ts)
import { afterEach, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { EXCEL_CELL_MAX, copyText, excelCell, formatTsvForExcel } from '../src/utils/copyText.ts'

describe('excelCell', () => {
  test('tabs and line breaks become one space', () => {
    assert.equal(excelCell('a\tb\r\nc\n\nd'), 'a b c d')
  })

  test('a leading = @ + - gets a space unless the value is a number', () => {
    assert.equal(excelCell('=SUM(A1:A9)'), ' =SUM(A1:A9)')
    assert.equal(excelCell('@cmd'), ' @cmd')
    assert.equal(excelCell('+1 555 0100'), ' +1 555 0100')
    assert.equal(excelCell('-x'), ' -x')
    assert.equal(excelCell('-1.5'), '-1.5')
    assert.equal(excelCell('+3e-7'), '+3e-7')
    assert.equal(excelCell('-.25'), '-.25')
    assert.equal(excelCell('-Infinity'), ' -Infinity')
  })

  test('a leading quote is quoted, inner quotes doubled', () => {
    assert.equal(excelCell('"quoted" text'), '"""quoted"" text"')
    assert.equal(excelCell('mid "quote"'), 'mid "quote"')
  })

  test('cells are cut short of the Excel limit', () => {
    const cell = excelCell('x'.repeat(40_000))
    assert.equal(cell.length, EXCEL_CELL_MAX)
    assert.ok(cell.endsWith('…'))
  })

  test('numbers keep every digit, empty values are empty', () => {
    assert.equal(excelCell(0.12345678901234568), '0.12345678901234568')
    assert.equal(excelCell(null), '')
    assert.equal(excelCell(undefined), '')
  })
})

describe('formatTsvForExcel', () => {
  const columns = ['finding_id', 'score', 'title']
  const rows = [
    ['f-1', '0.91', 'Beacon\tto 192.0.2.10'],
    ['f-2', '', '=HYPERLINK("x")'],
  ]

  test('first page carries the header', () => {
    assert.equal(
      formatTsvForExcel(columns, rows),
      'finding_id\tscore\ttitle\nf-1\t0.91\tBeacon to 192.0.2.10\nf-2\t\t =HYPERLINK("x")',
    )
  })

  test('later pages leave the header out so pastes line up', () => {
    assert.equal(formatTsvForExcel(columns, rows.slice(1), { includeHeader: false }), 'f-2\t\t =HYPERLINK("x")')
  })
})

// --- the fallback chain -------------------------------------------------------

const realNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator')

function setNavigator(value: unknown) {
  Object.defineProperty(globalThis, 'navigator', { value, configurable: true, writable: true })
}

/** A document just big enough for the offscreen-textarea copy. */
function fakeDocument(execResult: boolean | 'throw') {
  const appended: unknown[] = []
  const calls: string[] = []
  const doc = {
    activeElement: { focus: () => calls.push('refocus') },
    body: {
      appendChild: (el: unknown) => appended.push(el),
      removeChild: (el: unknown) => appended.splice(appended.indexOf(el), 1),
    },
    createElement: () => ({
      value: '',
      style: {},
      setAttribute: () => {},
      select: () => calls.push('select'),
    }),
    execCommand: (command: string) => {
      calls.push(`exec:${command}`)
      if (execResult === 'throw') throw new Error('blocked')
      return execResult
    },
  }
  ;(globalThis as { document?: unknown }).document = doc
  return { appended, calls }
}

afterEach(() => {
  delete (globalThis as { document?: unknown }).document
  if (realNavigator) Object.defineProperty(globalThis, 'navigator', realNavigator)
})

describe('copyText', () => {
  test('uses the Clipboard API when it works', async () => {
    const written: string[] = []
    setNavigator({ clipboard: { writeText: async (t: string) => void written.push(t) } })
    const { calls } = fakeDocument(true)
    assert.equal(await copyText('a\tb'), 'copied')
    assert.deepEqual(written, ['a\tb'])
    assert.deepEqual(calls, [], 'no fallback when the clipboard took it')
  })

  test('falls back to a selected textarea and execCommand when the clipboard refuses', async () => {
    setNavigator({ clipboard: { writeText: async () => { throw new Error('NotAllowedError') } } })
    const { appended, calls } = fakeDocument(true)
    assert.equal(await copyText('rows'), 'copied')
    assert.deepEqual(calls, ['select', 'exec:copy', 'refocus'])
    assert.equal(appended.length, 0, 'the textarea is removed again')
  })

  test('answers manual when neither way is allowed', async () => {
    setNavigator({ clipboard: { writeText: async () => { throw new Error('NotAllowedError') } } })
    fakeDocument(false)
    assert.equal(await copyText('rows'), 'manual')
  })

  test('answers manual when execCommand throws and there is no Clipboard API', async () => {
    setNavigator({})
    const { appended } = fakeDocument('throw')
    assert.equal(await copyText('rows'), 'manual')
    assert.equal(appended.length, 0)
  })

  test('answers manual with no document at all', async () => {
    setNavigator(undefined)
    assert.equal(await copyText('rows'), 'manual')
  })
})
