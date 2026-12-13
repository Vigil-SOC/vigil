/* Time is UTC, 24-hour, "14:22", with the date when not today (DESIGN.md §2). One basis for every screen. */
const DAY = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric', year: 'numeric' })
const SHORT_DAY = new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'short' })
// No locale or timeZone: the browser's own, with its zone named ("Dec 12, 14:56 PST")
const LOCAL = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'short' })

/** A Date from an ISO stamp; a naive stamp with a time ("2026-12-12 22:56:01") is UTC. Null when missing or unparsable. */
export function parseUtc(iso?: string | null): Date | null {
  if (!iso) return null
  const naive = /\d\d:\d\d/.test(iso) && !/([zZ]|[+-]\d\d:?\d\d)$/.test(iso)
  const t = new Date(naive ? `${iso.replace(' ', 'T')}Z` : iso)
  return Number.isNaN(t.getTime()) ? null : t
}

/** "14:22" from an ISO stamp; null when it is missing or does not parse. */
export function utcClock(iso?: string | null): string | null {
  return parseUtc(iso)?.toISOString().slice(11, 16) ?? null
}

/** "Jun 15, 2026"; null when the stamp is missing or does not parse. */
export function utcDay(iso?: string | null): string | null {
  const t = parseUtc(iso)
  return t && DAY.format(t)
}

/** "Jun 15, 2026 · 14:22"; null when the stamp is missing or does not parse. */
export function utcDayClock(iso?: string | null): string | null {
  const day = utcDay(iso)
  return day && `${day} · ${utcClock(iso)}`
}

/** "22:56" on the reference's UTC day (today by default), else "12 Dec 22:56"; null when it does not parse. */
export function utcWhen(iso?: string | null, ref?: string | null): string | null {
  const t = parseUtc(iso)
  if (!t) return null
  const clock = t.toISOString().slice(11, 16)
  const day = (parseUtc(ref) ?? new Date()).toISOString().slice(0, 10)
  return t.toISOString().slice(0, 10) === day ? clock : `${SHORT_DAY.format(t)} ${clock}`
}

/** The same moment in the browser's zone: "Dec 12, 14:56 PST"; null when it does not parse. */
export function localWhen(iso?: string | null): string | null {
  const t = parseUtc(iso)
  return t && LOCAL.format(t)
}
