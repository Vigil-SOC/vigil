import { useId } from 'react'
import { localWhen, parseUtc, utcWhen } from './utc'

/** A UTC clock time ("22:56", "12 Dec 22:56"); hover and screen readers give the local time. Not a tab stop. */
export function UtcTime({ at, refAt, utc = false, className, fallback = '—' }: {
  at?: string | null
  /** The day whose times need no date; today by default. */
  refAt?: string | null
  /** Says " UTC" after the time, for a time with no heading that says so. */
  utc?: boolean
  className?: string
  fallback?: string
}) {
  const id = useId()
  const t = parseUtc(at)
  const text = utcWhen(at, refAt)
  if (!t || !text) return <span className={className}>{fallback}</span>
  const local = `Your time: ${localWhen(at, refAt)}`
  return (
    <time className={className} dateTime={t.toISOString()} title={local} aria-describedby={id}>
      {text}{utc && ' UTC'}
      <span id={id} hidden>{local}</span>
    </time>
  )
}
