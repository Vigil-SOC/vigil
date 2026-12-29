import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { workflowApi, type LooksJoin } from '../../services/api'
import { spanText } from '../../shared/duration'
import { lookModelWords } from '../../shared/runModels'
import { IN_FLIGHT } from '../workflows/runRead'
import { wordDisplay } from './caseFold'

type Look = LooksJoin['looks'][number]

function runHref(id: string): string {
  return `/workflows?run=${encodeURIComponent(id)}`
}

/** The group's state in one line: who disagrees, what is unfinished, the settling hunt. */
function joinLine(join: LooksJoin): string {
  if (!join.ended) return 'Looks are still running. Each is blind to the others until it ends.'
  if (join.disagree) return 'The looks disagree: one cleared the case and another proved something. A close waits for every look to agree.'
  if (join.unfinished.length) return `Look ${join.unfinished.map((n) => n ?? '?').join(', ')} did not finish, so no look's close stands alone.`
  return 'Every look has ended.'
}

function LookRecord({ look, firstAdded }: { look: Look; firstAdded: boolean }) {
  const live = IN_FLIGHT.includes(look.status)
  const said = look.disposition ? `${wordDisplay(look.status)} · ${wordDisplay(look.disposition)}` : wordDisplay(look.status)
  const meta = [
    lookModelWords(look.model),
    typeof look.cost_usd === 'number' ? `$${look.cost_usd.toFixed(4)}` : null,
    typeof look.duration_ms === 'number' ? spanText(Math.round(look.duration_ms / 1000)) : null,
  ].filter(Boolean)
  const added = new Set(look.added)
  return (
    <li className="case-look">
      <div className="case-look-head">
        <Link to={runHref(look.run_id)}>Look {look.look ?? '?'}</Link>
        <span className="case-look-state">{said}</span>
      </div>
      <div className="case-look-meta">{meta.join(' · ')}</div>
      {look.proved.length > 0 ? (
        <ul className="case-look-proved" aria-label="What it proved">
          {look.proved.map((one) => (
            <li key={one.hypothesis_id}>
              <span>{one.statement}</span>
              <span className="case-look-keys">
                {[wordDisplay(one.status), one.technique, ...one.keys].filter(Boolean).join(' · ')}
                {added.has(one.hypothesis_id) && !firstAdded && <b> · new</b>}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <div className="case-look-meta">{live ? 'Nothing proved yet' : 'Proved nothing'}</div>
      )}
      {!live && <span className={`case-look-added ${look.added.length ? 'yes' : 'no'}`}>{look.added.length ? 'Added' : 'Added nothing'}</span>}
    </li>
  )
}

/** One hunt's looks on the Case (#7612): each look's record and what it added; side by side when they disagree. */
export function LooksPanel({ runId, refreshKey }: { runId: string; refreshKey: string }) {
  const [join, setJoin] = useState<LooksJoin | null>(null)
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    let live = true
    workflowApi.looks(runId).then(
      (res) => { if (live) { setJoin(res.data); setFailed(false) } },
      () => { if (live) setFailed(true) },
    )
    return () => { live = false }
  }, [runId, refreshKey])
  if (failed && !join) return <section className="case-looks" aria-label="Looks of this hunt"><h3>Looks of this hunt</h3><p className="case-other-note">Couldn’t read the looks.</p></section>
  if (!join || join.looks.length < 2) return null
  return (
    <section className="case-looks" aria-label="Looks of this hunt">
      <h3>Looks of this hunt</h3>
      <p className="case-other-note">{joinLine(join)}</p>
      {join.settling && (
        <p className="case-other-note">
          Settling hunt, reading every look: <Link to={runHref(join.settling.run_id)}>run {join.settling.run_id.slice(0, 8)}</Link> · {wordDisplay(join.settling.status)}
        </p>
      )}
      <ul className={`case-looks-list${join.disagree ? ' side' : ''}`}>
        {join.looks.map((look, i) => <LookRecord key={look.run_id} look={look} firstAdded={i === 0} />)}
      </ul>
    </section>
  )
}
