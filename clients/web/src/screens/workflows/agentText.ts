import { parseDocument } from 'yaml'
import { utcDayClock } from '../../shared/utc'

/** The agent builder's reading of a manifest's YAML text, which stays its only state. */

export const PREFIX = 'custom-'
export const STARTER_BASE = 'investigate'

/** Where the last save came from, in words. */
export const VIA_LABEL: Record<string, string> = { console: 'console', api: 'API', mcp: 'MCP', supervisory: 'Supervisory model' }

export type Doc = Record<string, unknown>
export const asText = (v: unknown) => (typeof v === 'string' ? v : v == null ? '' : String(v))
export const asList = (v: unknown) => (Array.isArray(v) ? v.map(asText) : [])
export const asMap = (v: unknown): Doc | null => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Doc) : null)

/** The manifest as fields, or why it cannot be read as any. */
export function readText(text: string): { doc: Doc; error: null } | { doc: null; error: string } {
  const parsed = parseDocument(text)
  if (parsed.errors.length) return { doc: null, error: parsed.errors[0].message.split('\n')[0] }
  const doc = parsed.toJS()
  if (doc != null && !asMap(doc)) return { doc: null, error: 'the manifest is not a mapping' }
  return { doc: (doc ?? {}) as Doc, error: null }
}

/** The text with one top-level key set (or removed when `value` is undefined), comments and order kept. */
export function withKey(text: string, key: string, value: unknown): string {
  const parsed = parseDocument(text)
  if (value === undefined) parsed.delete(key)
  else parsed.set(key, parsed.createNode(value))
  // no folding: a long line stays one line, and a multi-line string is a block
  return parsed.toString({ lineWidth: 0 })
}

/** The text with one key under a top-level mapping set or removed, the rest of that mapping as written. */
export function withSubKey(text: string, key: string, sub: string, value: unknown): string {
  const parsed = parseDocument(text)
  if (value === undefined) parsed.deleteIn([key, sub])
  else parsed.setIn([key, sub], parsed.createNode(value))
  return parsed.toString({ lineWidth: 0 })
}

// key order is not a difference
const stable = (v: unknown): unknown =>
  Array.isArray(v) ? v.map(stable) : asMap(v) ? Object.fromEntries(Object.keys(v as Doc).sort().map((k) => [k, stable((v as Doc)[k])])) : v
export const same = (a: unknown, b: unknown) => JSON.stringify(stable(a ?? null)) === JSON.stringify(stable(b ?? null))

/** Paragraphs of the instructions, split on blank lines. */
export const paragraphs = (s: string) => s.split(/\n\s*\n/).map((p) => p.trim()).filter(Boolean)

/** Which paragraphs hold a line the base's instructions don't, and how many of the base's lines are gone. */
export function paragraphMarks(mine: string, base: string): { text: string; differs: boolean }[] {
  const lines = (s: string) => s.split('\n').map((l) => l.trim()).filter(Boolean)
  const baseLines = new Set(lines(base))
  // a paragraph only re-wrapped is the same paragraph
  const flat = (p: string) => p.replace(/\s+/g, ' ')
  const baseParas = new Set(paragraphs(base).map(flat))
  return paragraphs(mine).map((text) => ({ text, differs: !baseParas.has(flat(text)) && lines(text).some((l) => !baseLines.has(l)) }))
}
export function linesGone(mine: string, base: string): number {
  const have = new Set(mine.split('\n').map((l) => l.trim()))
  return base.split('\n').map((l) => l.trim()).filter((l) => l && !have.has(l)).length
}

/** Field names as plain words; the YAML keeps the real ones. */
const LABELS: Record<string, string> = {
  id: 'Id',
  name: 'Name',
  description: 'Description',
  system: 'Instructions',
  skills: 'Skills',
  needs: 'Needs',
  optional: 'Optional needs',
  guard: 'Reviewer',
  escalation_guard: 'Reviewer on an alarm',
  conclusion: 'Conclusion',
  record: 'Hypothesis record',
  max_turns: 'Most turns',
  min_results: 'Fewest results',
  finish_with: 'Finish with',
}
export const labelOf = (key: string) => LABELS[key] ?? sentence(key)

/** The guard's subfields, labelled as the Harmless bar shows them. */
export const GUARD_LABELS: [string, string][] = [
  ['field', 'Verdict'],
  ['guarded', 'Verdicts it double-checks'],
  ['fallback', 'If the bar isn’t met'],
  ['min_sources', 'Minimum sources'],
  ['uncounted', 'Not counted'],
  ['min_hypotheses', 'Minimum hypotheses'],
  ['reviewer_prompt', 'Reviewer instructions'],
]

const WORDS: Record<string, string> = {
  keep_open: 'Keep the case open',
  needs_review: 'Hold for a person to review',
  tool: 'A tool call',
}
function sentence(s: string) {
  const t = s.replace(/[_-]+/g, ' ').trim()
  return t ? t[0].toUpperCase() + t.slice(1) : t
}
/** A code value as words: `keep_open` → "Keep the case open". */
export const words = (v: unknown) => WORDS[asText(v)] ?? sentence(asText(v))

/** A short value as words: a list by its items, a number as it is. */
export const shown = (v: unknown) => (v === undefined || v === null || v === '' ? 'Not set' : Array.isArray(v) ? (v.length ? v.map(words).join(', ') : 'None') : typeof v === 'number' ? String(v) : words(v))

/** A field's value in a few words for the summary. */
export function brief(v: unknown): string {
  if (v === undefined || v === null || v === '') return 'Not set'
  if (Array.isArray(v)) return v.length ? `${v.length} item${v.length === 1 ? '' : 's'}` : 'None'
  if (asMap(v)) return `${Object.keys(v as Doc).length} settings`
  if (typeof v === 'string' && (v.includes('\n') || v.length > 60)) {
    const n = paragraphs(v).length
    return `${n} paragraph${n === 1 ? '' : 's'}`
  }
  return typeof v === 'string' ? words(v) : String(v)
}

/** Whether the conclusion can give a value the guard double-checks, read from the file. */
export function canClose(doc: Doc): boolean {
  const guard = asMap(doc.guard)
  const conclusion = asMap(doc.conclusion)
  if (!guard || !conclusion) return false
  const prop = asMap(asMap(asMap(conclusion.schema)?.properties)?.[asText(guard.field)])
  if (!prop) return false
  const guarded = asList(guard.guarded)
  return Array.isArray(prop.enum) ? asList(prop.enum).some((v) => guarded.includes(v)) : guarded.length > 0
}

/** A guard note from the check (compared with investigate's guards), worded as the check words it. */
export const isGuardNote = (note: string) => /^(Its check on|It ends in prose|Its answer has no disposition)/.test(note)
/** The check's note that a required need has nothing connected. */
export const blindSpotNote = (notes: string[], need: string) =>
  notes.find((n) => n.startsWith(`Nothing connected here provides ${need},`) && n.includes('blind spot'))

/** Where each paragraph sits in the text, in the order `paragraphs` gives them. */
export function paragraphSpans(s: string): { start: number; end: number }[] {
  const out: { start: number; end: number }[] = []
  const push = (a: number, b: number) => {
    const chunk = s.slice(a, b)
    const lead = chunk.length - chunk.trimStart().length
    const len = chunk.trim().length
    if (len) out.push({ start: a + lead, end: a + lead + len })
  }
  const re = /\n\s*\n/g
  let at = 0
  for (let m = re.exec(s); m; m = re.exec(s)) {
    push(at, m.index)
    at = m.index + m[0].length
  }
  push(at, s.length)
  return out
}

/** The check's notes on the harmless call's guard, and which bar field each is about ('*' for all of them). */
const HARMLESS_NOTE = 'Its check on a harmless call'
const NOTE_FIELDS: [RegExp, string][] = [
  [/ is removed: /, '*'],
  [/ reads \S+ rather than /, 'field'],
  [/ no longer holds /, 'guarded'],
  [/ falls back to /, 'fallback'],
  [/independent source/, 'min_sources'],
  [/hypothes[ie]s/, 'min_hypotheses'],
  [/ as a source, which /, 'uncounted'],
  [/reviewer instructions/, 'reviewer_prompt'],
]
export function harmlessNotes(notes: string[]): { note: string; field: string | null }[] {
  return notes.filter((n) => n.startsWith(HARMLESS_NOTE)).map((note) => ({ note, field: NOTE_FIELDS.find(([re]) => re.test(note))?.[1] ?? null }))
}
/** The check's note that a tool needs a permission the saver lacks: that permission. */
export const permissionNote = (notes: string[], tool: string) =>
  notes.map((n) => (n.startsWith(`${tool} needs the `) ? /needs the (\S+) permission/.exec(n)?.[1] : undefined)).find(Boolean) ?? null

// saved_at is UTC without a zone
export const when = (iso: string) => utcDayClock(/(?:[zZ]|[+-]\d\d:?\d\d)$/.test(iso) ? iso : `${iso}Z`) ?? iso
