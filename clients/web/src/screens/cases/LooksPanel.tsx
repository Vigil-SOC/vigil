import { useEffect, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { Link } from 'react-router-dom'
import { workflowApi, type LooksJoin } from '../../services/api'
import { errMsg } from '../workflows/runRead'
import { useToast } from '../../shell/toast'
import { spanText } from '../../shared/duration'
import { LOOK_COUNTS, SEQUENCE_LINE, lookModelWords } from '../../shared/runModels'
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
        <Link state={{ backTo: 'case' }} to={runHref(look.run_id)}>Look {look.look ?? '?'}</Link>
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

/** "Add a look" with the next-look suggestion (#7613): shown once the latest look has ended. */
function AddLook({ runId, next, full, onAdded }: { runId: string; next: NonNullable<LooksJoin['next_look']>; full: boolean; onAdded: () => void }) {
  const { can } = useAuth()
  const { notify } = useToast()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const may = can('post /api/workflows/runs/{run_id}/looks')
  const add = () => {
    setBusy(true)
    setError(null)
    workflowApi.addLook(runId).then(
      (r) => { notify('ok', `Look ${r.data.look} started`); onAdded() },
      (e) => setError(errMsg(e)),
    ).finally(() => setBusy(false))
  }
  return (
    <div className="case-look-next">
      <p className="case-other-note">{next.text} {SEQUENCE_LINE}</p>
      {may && !full && (
        <button type="button" className={`btn${next.suggested ? ' primary' : ''}`} disabled={busy} onClick={add}>
          {busy ? 'Starting…' : 'Add a look'}
        </button>
      )}
      {error && <p role="alert" className="case-other-note is-refused">{error}</p>}
    </div>
  )
}

/** One hunt's looks on the Case (#7612): each look's record and what it added; side by side when they disagree. */
export function LooksPanel({ runId, refreshKey }: { runId: string; refreshKey: string }) {
  const [join, setJoin] = useState<LooksJoin | null>(null)
  const [failed, setFailed] = useState(false)
  const [added, setAdded] = useState(0)
  useEffect(() => {
    let live = true
    workflowApi.looks(runId).then(
      (res) => { if (live) { setJoin(res.data); setFailed(false) } },
      () => { if (live) setFailed(true) },
    )
    return () => { live = false }
  }, [runId, refreshKey, added])
  if (failed && !join) return <section className="case-looks" aria-label="Looks of this hunt"><h3>Looks of this hunt</h3><p className="case-other-note">Couldn’t read the looks.</p></section>
  if (!join || join.looks.length < 2) return null
  return (
    <section className="case-looks" aria-label="Looks of this hunt">
      <h3>Looks of this hunt</h3>
      <p className="case-other-note">{joinLine(join)}</p>
      {join.settling && (
        <p className="case-other-note">
          Settling hunt, reading every look: <Link state={{ backTo: 'case' }} to={runHref(join.settling.run_id)}>run {join.settling.run_id.slice(0, 8)}</Link> · {wordDisplay(join.settling.status)}
        </p>
      )}
      <ul className={`case-looks-list${join.disagree ? ' side' : ''}`}>
        {join.looks.map((look, i) => <LookRecord key={look.run_id} look={look} firstAdded={i === 0} />)}
      </ul>
      {join.next_look && <AddLook runId={join.looks_of} next={join.next_look} full={join.of >= LOOK_COUNTS.length} onAdded={() => setAdded((n) => n + 1)} />}
    </section>
  )
}
