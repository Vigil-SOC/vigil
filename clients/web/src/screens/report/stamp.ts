import { spanText } from '../../shared/duration'

/** UTC, 24-hour, with the day. Report times are not "today". */
export function reportStamp(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getUTCMonth()]
  const hh = String(d.getUTCHours()).padStart(2, '0')
  const mm = String(d.getUTCMinutes()).padStart(2, '0')
  return `${d.getUTCDate()} ${mon} ${hh}:${mm} UTC`
}

/** How long a window ran, to the minute: "24 h", "6 d 0 h"; "window" when the stamps do not make one. */
export function windowLength(start: string, end: string): string {
  const ms = Date.parse(end) - Date.parse(start)
  return Number.isFinite(ms) && ms >= 0 ? spanText(Math.round(ms / 60000) * 60) : 'window'
}
