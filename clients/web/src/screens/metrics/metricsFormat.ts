import { format } from 'date-fns'
import type { AnalyticsRange, AnalyticsWindow } from '../../services/api'
import { dayEndIso, dayStartIso } from '../../services/exportQuery'

export const RANGE_PILLS: AnalyticsRange[] = ['24h', '7d', '30d', '90d']

/** A preset range, or custom days (`YYYY-MM-DD`, both ends inclusive) that override it. */
export interface RangeChoice {
  range: AnalyticsRange
  fromDay: string
  toDay: string
}

export const DEFAULT_RANGE: RangeChoice = { range: '7d', fromDay: '', toDay: '' }

/** The request window of a choice, or an error when the custom days can't make one. */
export function rangeWindow(choice: RangeChoice): { window: AnalyticsWindow; invalid: string | null } {
  const from = choice.fromDay ? dayStartIso(choice.fromDay) : undefined
  const to = choice.toDay ? dayEndIso(choice.toDay) : undefined
  const invalid = from && to && from >= to ? 'The start day must be on or before the end day.' : null
  return { window: { range: choice.range, from, to }, invalid }
}

/** Server times without a zone are UTC (naive columns), so they parse as such. */
export function parseServerTime(value: string | null | undefined): Date | null {
  if (!value) return null
  const at = new Date(/(?:[zZ]|[+-]\d\d:?\d\d)$/.test(value) ? value : `${value}Z`)
  return Number.isNaN(at.getTime()) ? null : at
}

/** Axis labels for time buckets: about seven of them, the rest blank; hours for short windows, days for long. */
export function bucketLabels(times: (string | null)[], hourly: boolean): { axis: string[]; full: string[] } {
  const every = Math.max(1, Math.ceil(times.length / 7))
  const full = times.map((t) => {
    const at = parseServerTime(t)
    return at ? format(at, hourly ? 'MMM d, HH:mm' : 'MMM d') : ''
  })
  const axis = times.map((t, i) => {
    if (i % every !== 0) return ''
    const at = parseServerTime(t)
    return at ? format(at, hourly ? 'HH:mm' : 'MMM d') : ''
  })
  return { axis, full }
}

/** Percent with up to one decimal; the dash for none. */
export function pct(share: number | null | undefined): string {
  return typeof share === 'number' && Number.isFinite(share) ? `${+(share * 100).toFixed(1)}%` : '—'
}

export const count = (n: number | null | undefined) => (typeof n === 'number' ? n.toLocaleString() : '—')

/** The server's percent change against the window before; it answers 0 when that window had none. */
export function changeNote(change: number | undefined): string | null {
  if (typeof change !== 'number' || !Number.isFinite(change) || change === 0) return null
  return `${change > 0 ? '+' : ''}${change}% vs the window before`
}
