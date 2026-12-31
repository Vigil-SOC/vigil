import { spanText } from '../../shared/duration'
import type { ApplyResult, MeasureName, MeasuredValue, PredictedMeasure, SupervisedFunction } from './supervisoryTypes'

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

/** One value as words: the value itself, or for a binding its fact read. */
export const valueWords = (key: string, v: string): string => (isFacts(key) ? readWords(v) : v)

/** A change as one line: "0.90 → 0.93", or for a binding "no fact read → fact read on host". */
export function changeWords(key: string, from: string, to: string): string {
  return `${valueWords(key, from)} → ${valueWords(key, to)}`
}

/** What a key names on a card: the tool for a binding, else the setting. */
export function keyWords(key: string): string {
  return isFacts(key) ? key.slice(FACTS.length) : key
}

/** What each part of the scheduled check is called on the page: a check's registered name, or another part. */
export const PART_WORD: Record<string, string> = {
  review_threshold: 'review threshold check',
  investigation_limits: 'investigation limits check',
  model_check: 'model check',
  agent_needs: 'agent needs check',
  run_start: 'run start check',
  medic_hold: 'Medic read',
  follow_up: 'follow-up',
  auto_model: 'automatic model changes',
  auto_procedure: 'automatic procedures',
}

export const partWord = (name: string): string => PART_WORD[name] ?? name

/** "Review threshold check" */
export const partTitle = (name: string): string => partWord(name).replace(/^./, (c) => c.toUpperCase())

/** A model id, or that none resolves. */
export const modelWords = (model: string | null | undefined): string => model ?? 'no model'

export const MEASURE_WORD: Record<MeasureName, string> = {
  missed_attacks: 'Missed attacks',
  false_alarms: 'False alarms',
  cost_per_run: 'Cost per run',
  time_per_run: 'Time per run',
}

export const VERDICT_WORD: Record<ApplyResult['verdict'], [string, 'good' | 'poor' | 'muted']> = {
  better: ['Better', 'good'],
  worse: ['Worse', 'poor'],
  no_clear_change: ['No clear change', 'muted'],
  not_enough: ['Not enough to tell', 'muted'],
}

export const HELD_WORD: Record<NonNullable<ApplyResult['held']>, [string, 'good' | 'poor' | 'muted']> = {
  held: ['Held', 'good'],
  missed: ['Missed', 'poor'],
  not_enough: ['Not enough to tell', 'muted'],
}

/** A measure's value: counts are rates (a share of judged examples), cost and time are means. */
function amount(measure: MeasureName, v: number): string {
  if (measure === 'cost_per_run') return `$${v.toFixed(4)}`
  if (measure === 'time_per_run') return `${v.toFixed(1)}s`
  return `${+(v * 100).toFixed(1)}%`
}

/** "10% → 1.8%": the value now and the predicted one. */
export const predictedWords = (m: PredictedMeasure): string => `${amount(m.measure, m.now)} → ${amount(m.measure, m.predicted)}`

/** "of 60 judged now · 55 with the change": the examples each side rests on. */
export const examplesWords = (m: PredictedMeasure): string => `${m.examples_now} judged now · ${m.examples} with the change`

/** "5 of 50 → 9 of 50", or "$0.0120 → $0.0090": measured before → after. */
export function measuredWords(measure: MeasureName, v: MeasuredValue): string {
  if (v.before_labelled !== undefined && v.after_labelled !== undefined) {
    return `${v.before} of ${v.before_labelled} → ${v.after} of ${v.after_labelled}`
  }
  return `${amount(measure, v.before)} → ${amount(measure, v.after)}`
}

/** Every measured value on one line: "Missed attacks 5 of 50 → 9 of 50 · False alarms …". */
export const resultMeasures = (r: ApplyResult): string =>
  // in MEASURE_WORD's order: the stored JSONB keeps no order of its own
  (Object.keys(MEASURE_WORD) as MeasureName[])
    .filter((m) => r.measures?.[m])
    .map((m) => `${MEASURE_WORD[m]} ${measuredWords(m, r.measures[m] as MeasuredValue)}`)
    .join(' · ')
