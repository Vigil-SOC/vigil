export const toMinutes = (hours: number) => Math.round(hours * 60)

const plural = (n: number, unit: string) => `${n} ${unit}${n === 1 ? '' : 's'}`

/** In words, for tables and running text: "45 min", "1 hour 30 min", "24 hours"; from 48 h "7 days", "6 days 3 hours". */
export function formatDuration(hours: number): string {
  const total = toMinutes(hours)
  const h = Math.floor(total / 60)
  const m = total % 60
  if (h === 0) return `${m} min`
  // From 48 h, whole days lead; leftover hours and minutes are kept
  const big = h >= 48 ? [plural(Math.floor(h / 24), 'day'), h % 24 ? plural(h % 24, 'hour') : ''] : [plural(h, 'hour')]
  return [...big, m ? `${m} min` : ''].filter(Boolean).join(' ')
}

/** A measured span (DESIGN §2): "1.2 s" under 10 s, "42 s", "4 min 12 s", "7 h 5 min" below 48 h, "6 d 0 h" from 48 h. */
export function spanText(seconds: number): string {
  const s = Math.max(0, seconds)
  if (s < 9.95 && !Number.isInteger(s)) return `${s.toFixed(1)} s`
  const whole = Math.round(s)
  if (whole < 60) return `${whole} s`
  if (whole < 3600) {
    const rest = whole % 60
    return rest ? `${Math.floor(whole / 60)} min ${rest} s` : `${whole / 60} min`
  }
  const hours = Math.floor(whole / 3600)
  if (hours >= 48) return `${Math.floor(hours / 24)} d ${hours % 24} h`
  const min = Math.floor((whole % 3600) / 60)
  return min ? `${hours} h ${min} min` : `${hours} h`
}
