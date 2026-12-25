import { useEffect, useState } from 'react'
import { analyticsApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { InfoTip } from '../../shared/InfoTip'
import { CASES_CHANGED } from './useCases'

type Counts = Schema<'CloseCountsResponse'>
type Tally = Counts['held']

// A few cases each, so the band stays short over the closed list; the rest on "+N more".
const SHOWN = 3

const HELD_TIP = {
  source: 'The audit trail: an entry each time the close check held an agent’s close until the case was settled.',
  calculation: 'Held closes in the last 30 days. A close held by two things counts once in the total and once under each.',
  limit: 'Every team’s cases. A case you can’t read, or one since deleted, is counted but not named.',
}
const OVER_TIP = {
  source: 'The audit trail: each close that recorded open work it went over (live runs, open steps, unread alerts).',
  calculation: 'Closes in the last 30 days that went over open work. The local account in developer mode is left out.',
  limit: 'Every team’s cases. A case you can’t read, or one since deleted, is counted but not named.',
}

/** How often the close check held an agent's close, and how often a close went over open work (#7153). */
export function CloseCounts({ onOpen }: { onOpen: (id: string) => void }) {
  const [counts, setCounts] = useState<Counts | null>(null)
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    let live = true
    const load = () =>
      analyticsApi.getCloseCounts().then(
        (res) => { if (live) { setCounts(res.data); setFailed(false) } },
        () => { if (live) setFailed(true) },
      )
    load()
    window.addEventListener(CASES_CHANGED, load)
    return () => {
      live = false
      window.removeEventListener(CASES_CHANGED, load)
    }
  }, [])
  if (failed && !counts) return <p className="close-counts close-counts-failed" role="status">Couldn’t read how often closes were held or went over open work.</p>
  if (!counts) return null
  return (
    <section className="close-counts" aria-label={`Close check, last ${counts.days} days`}>
      <TallyBlock title="Agent closes held" times="held" by="Held by" tally={counts.held} days={counts.days} tip={HELD_TIP} onOpen={onOpen} none="No agent close was held." />
      <TallyBlock title="Closed over open work" times="closed" by="Over" tally={counts.closed_over} days={counts.days} tip={OVER_TIP} onOpen={onOpen} none="No close went over open work." />
    </section>
  )
}

function TallyBlock({ title, times, by, tally, days, tip, onOpen, none }: {
  title: string
  times: string
  /** before the counts by kind: "Held by", "Over" */
  by: string
  tally: Tally
  days: number
  tip: { source: string; calculation: string; limit: string }
  onOpen: (id: string) => void
  none: string
}) {
  const [all, setAll] = useState(false)
  const shown = all ? tally.cases : tally.cases.slice(0, SHOWN)
  return (
    <div className="close-count" role="group" aria-label={title}>
      <div className="close-count-head">
        <span className="close-count-title">{title}</span>
        <InfoTip label={`How ${title.toLowerCase()} is counted`} align="start" {...tip} />
        <span className="close-count-total mono">{tally.total.toLocaleString()}</span>
        <span className="close-count-days">last {days} days</span>
      </div>
      {tally.by_kind.length > 0 && (
        <p className="close-count-kinds">
          <span>{by}:</span>
          {tally.by_kind.map((k) => (
            <span key={k.kind}>{k.word} <span className="mono">{k.count}</span></span>
          ))}
        </p>
      )}
      {tally.cases.length === 0 ? (
        <p className="close-count-none">{none}</p>
      ) : (
        <ul className="close-count-cases">
          {shown.map((c, i) => (
            <li key={c.case_id ?? `restricted-${i}`}>
              {c.case_id && !c.restricted ? (
                <>
                  <button type="button" className="close-count-id mono" onClick={() => onOpen(c.case_id!)}>{c.case_id}</button>
                  <span className="close-count-case" title={c.title ?? ''}>{c.title}</span>
                  <span className="close-count-why">{[c.words, c.count > 1 && `${times} ${c.count} times`].filter(Boolean).join(' · ')}</span>
                </>
              ) : (
                <span className="close-count-restricted">A case you can’t open{c.count > 1 ? ` · ${times} ${c.count} times` : ''}</span>
              )}
            </li>
          ))}
        </ul>
      )}
      {tally.cases.length > SHOWN && (
        <button type="button" className="close-count-more" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? 'Show fewer' : `+${tally.cases.length - SHOWN} more`}
        </button>
      )}
    </div>
  )
}
