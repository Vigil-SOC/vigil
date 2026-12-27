import { Select } from './ui'
import './kit.css'

export type Period = '24h' | '7d' | '30d' | 'dates'

const PERIODS: { value: Period; label: string }[] = [
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: 'dates', label: 'Between dates' },
]

/** The period of a list of what agents did alone: a named span back from now, or two UTC dates. Cases and Triage share it. */
export function PeriodControl({ period, since, until, onChange }: {
  period: Period
  since: string
  until: string
  onChange: (partial: { period?: Period; since?: string; until?: string }) => void
}) {
  return (
    <>
      <Select name="Period" value={period} options={PERIODS} onSelect={(next) => onChange({ period: next as Period })} />
      {period === 'dates' && (
        <>
          <label className="dg-date">From <input type="date" aria-label="From date" value={since} max={until || undefined} onChange={(e) => onChange({ since: e.target.value })} /></label>
          <label className="dg-date">To <input type="date" aria-label="To date" value={until} min={since || undefined} onChange={(e) => onChange({ until: e.target.value })} /></label>
        </>
      )}
    </>
  )
}
