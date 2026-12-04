import { useSearchParams } from 'react-router-dom'
import type { CountRange } from '../services/api'

/** `?range=` on the current URL; Last 24h, the default, leaves the param off. `today` still reads. */
export function useCountRange(): [CountRange, (next: CountRange) => void] {
  const [params, setParams] = useSearchParams()
  const raw = params.get('range')
  const range: CountRange = raw === 'all' || raw === 'today' ? raw : '24h'
  const set = (next: CountRange) =>
    setParams(
      (prev) => {
        const out = new URLSearchParams(prev)
        if (next === '24h') out.delete('range')
        else out.set('range', next)
        return out
      },
      { replace: true },
    )
  return [range, set]
}

/** `href` carrying the range, so a linked screen counts over the same span. */
export function withRange(href: string, range: CountRange): string {
  if (range === '24h') return href
  return `${href}${href.includes('?') ? '&' : '?'}range=${range}`
}

/** How a count over `range` reads after its number. */
export function rangeWhen(range: CountRange): string {
  return range === 'all' ? 'in total' : range === 'today' ? 'today (UTC)' : 'in the last 24 hours'
}
