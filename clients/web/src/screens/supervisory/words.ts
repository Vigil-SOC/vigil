import { spanText } from '../../shared/duration'
import type { SupervisedFunction } from './supervisoryTypes'

export const FN_LABEL: Record<SupervisedFunction, string> = {
  triage: 'Triage',
  investigation: 'Investigation',
  response: 'Response',
}

/** "6 min ago", "2 h ago", from 48 h "3 d ago"; "just now" under a minute. */
export function ago(iso: string | null, now = Date.now()): string {
  const t = iso ? Date.parse(iso) : NaN
  if (Number.isNaN(t)) return '—'
  const s = Math.max(0, Math.round((now - t) / 1000))
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 48 * 3600) return `${Math.floor(s / 3600)} h ago`
  return `${Math.floor(s / 86400)} d ago`
}

/** "3 h 12 min" since a stamp. */
export function since(iso: string, now = Date.now()): string {
  return spanText(Math.round((now - Date.parse(iso)) / 1000))
}

/** A `facts.<tool>` card (#6227): its values are the tool's stored binding as JSON, not a setting. */
export const FACTS = 'facts.'

export function isFacts(key: string): boolean {
  return key.startsWith(FACTS)
}

/** The fact read a binding value carries, or null: none, or not a binding. */
export function factRead(value: string): Record<string, unknown> | null {
  try {
    const b = JSON.parse(value) as { facts?: Record<string, unknown> } | null
    return b?.facts ?? null
  } catch {
    return null
  }
}

/** "no fact read", or "fact read on host". */
function readWords(value: string): string {
  const kinds = Object.keys((factRead(value)?.kinds ?? {}) as Record<string, unknown>)
  return kinds.length ? `fact read on ${kinds.join(', ')}` : 'no fact read'
}

/** A change as one line: "0.90 → 0.93", or for a binding "no fact read → fact read on host". */
export function changeWords(key: string, from: string, to: string): string {
  return isFacts(key) ? `${readWords(from)} → ${readWords(to)}` : `${from} → ${to}`
}

/** What a key names on a card: the tool for a binding, else the setting. */
export function keyWords(key: string): string {
  return isFacts(key) ? key.slice(FACTS.length) : key
}
