/* Time is UTC, 24-hour, "14:22", with the date when not today (DESIGN.md §2). One basis for every screen. */
const DAY = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric', year: 'numeric' })
const SHORT_DAY = new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'short' })
// No locale or timeZone: the browser's own, with its zone named ("Dec 12, 14:56 PST")
const LOCAL_OPTS: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'short' }
const LOCAL = new Intl.DateTimeFormat(undefined, LOCAL_OPTS)
const LOCAL_YEAR = new Intl.DateTimeFormat(undefined, { ...LOCAL_OPTS, year: 'numeric' })
const SHORT_DAY_YEAR = new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'short', year: 'numeric' })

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

/** "22:56" on the reference's UTC day (today by default), "12 Dec 22:56" in its UTC year, else "12 Dec 2025 22:56"; null when it does not parse. */
export function utcWhen(iso?: string | null, ref?: string | null): string | null {
  const t = parseUtc(iso)
  if (!t) return null
  const stamp = t.toISOString()
  const at = (parseUtc(ref) ?? new Date()).toISOString()
  if (stamp.slice(0, 10) === at.slice(0, 10)) return stamp.slice(11, 16)
  return `${(stamp.slice(0, 4) === at.slice(0, 4) ? SHORT_DAY : SHORT_DAY_YEAR).format(t)} ${stamp.slice(11, 16)}`
}

/** The same moment in the browser's zone: "Dec 12, 14:56 PST", with the year when it is not the reference's year there (now by default); null when it does not parse. */
export function localWhen(iso?: string | null, ref?: string | null): string | null {
  const t = parseUtc(iso)
  if (!t) return null
  const sameYear = t.getFullYear() === (parseUtc(ref) ?? new Date()).getFullYear()
  return (sameYear ? LOCAL : LOCAL_YEAR).format(t)
}

/** datetime-local reads the viewer's zone; the server takes UTC. */
export function localInput(at: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}T${pad(at.getHours())}:${pad(at.getMinutes())}`
}
