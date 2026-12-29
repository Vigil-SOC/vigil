import { useCallback, useEffect, useState } from 'react'
import { casesApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { InfoTip } from '../../shared/InfoTip'
import { UtcTime } from '../../shared/UtcTime'
import { errorDetail } from './caseFormat'
import type { RunFold } from './caseFold'

type Standing = Schema<'CaseStandingResponse'>
type Act = Standing['containment']['acts'][number]

const NEXT_SHOWN = 4
const GROUP: Record<Act['group'], string> = {
  unconfirmed: 'Not confirmed',
  confirmed: 'Confirmed',
  not_carried_out: 'Not carried out',
  proposed: 'Proposed',
  released: 'Released',
}
// What a new case has anyway: a live run and unread alerts are not yet something to hand over.
const ORDINARY = new Set(['run', 'alerts'])

const TIP = {
  source: 'The case’s own records: its owner and handover, its containment as the containment lists read it, its tasks, and what a close would leave open. Nothing is stored for this card and no tool is asked.',
  calculation: 'Confirmed is only on the security tool’s word. A step asked for, run by hand or that can’t be read back is Not confirmed. Next lists what is overdue, then failed steps and an attack nobody has, then by due time.',
  limit: 'It decides nothing and holds nothing. Nobody named means no record names anyone.',
}

/** The standing read; the last answer stays up while it is read again. */
function useStanding(caseId: string, refreshKey: string) {
  const [data, setData] = useState<Standing | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [again, setAgain] = useState(0)
  useEffect(() => {
    let cancelled = false
    casesApi.getStanding(caseId).then(
      (r) => { if (!cancelled) { setData(r.data); setError(null) } },
      (e) => { if (!cancelled) { setData(null); setError(errorDetail(e, 'It could not be read')) } },
    )
    return () => { cancelled = true }
  }, [caseId, refreshKey, again])
  return { data, error, retry: useCallback(() => setAgain((n) => n + 1), []) }
}

function OwnerCell({ owner }: { owner: Standing['owner'] }) {
  const { handoff, alarm } = owner
  return (
    <div>
      <dt>Owner</dt>
      <dd className={owner.name && owner.state !== 'not_current' ? '' : 'ask'}>{owner.name ?? 'Nobody'}</dd>
      {owner.state === 'not_current' && <dd>No longer an active person</dd>}
      {handoff && <dd>Handover from {handoff.hander} {handoff.state === 'overdue' ? 'not acknowledged, overdue' : 'waiting for an answer'}</dd>}
      {alarm?.state === 'unclaimed' && <dd>Nobody has the confirmed attack</dd>}
    </div>
  )
}

function ContainmentCell({ counts }: { counts: Record<string, number> }) {
  const { confirmed = 0, unconfirmed = 0, not_carried_out: failed = 0, proposed = 0, released = 0 } = counts
  const lead = unconfirmed ? `${confirmed} confirmed · ${unconfirmed} not confirmed` : confirmed ? `${confirmed} confirmed` : 'None recorded in force'
  const rest = [failed && `${failed} not carried out`, proposed && `${proposed} proposed`, released && `${released} released`].filter(Boolean)
  return (
    <div>
      <dt>Containment</dt>
      <dd className={unconfirmed || failed ? 'ask' : ''}>{lead}</dd>
      {rest.length > 0 && <dd>{rest.join(' · ')}</dd>}
    </div>
  )
}

function RecoveryCell({ recovery: r }: { recovery: Standing['recovery'] }) {
  const tasks = r.tasks_open + r.tasks_done
  const after = r.alerts_after
  return (
    <div>
      <dt>Recovery <InfoTip label="What recovery rests on" align="start" text={r.note} /></dt>
      <dd>{tasks ? `${r.tasks_open} of ${tasks} ${tasks === 1 ? 'task' : 'tasks'} open` : 'No tasks recorded'}</dd>
      {after && (
        <dd>
          {after.count ? <>{after.count} {after.count === 1 ? 'alert' : 'alerts'} since the last containment, newest <UtcTime at={after.last_at} utc /></> : 'No alerts on the case since the last containment'}
          {(after.undated ?? 0) > 0 && ` · ${after.undated} with no time`}
        </dd>
      )}
    </div>
  )
}

/** What the lead run could not answer. A hunt's blind spots are on their own tab, so the cell points there. */
function UnknownCell({ fold }: { fold: RunFold | null }) {
  const gaps = fold?.kind === 'lead' ? (fold.conclusionGaps ?? []).map((row) => row.question) : []
  const none = !fold ? 'No run yet' : fold.kind !== 'lead' ? 'See Memory and blind spots' : fold.disposition === null ? 'The run has not concluded' : 'The run left no question open'
  return (
    <div>
      <dt>Can’t be said yet</dt>
      <dd className={gaps.length ? 'ask' : ''}>{gaps.length ? `${gaps.length} open ${gaps.length === 1 ? 'question' : 'questions'}` : none}</dd>
      {gaps.length > 0 && <dd title={gaps[0]}>{gaps[0]}{gaps.length > 1 && ' · more under Blind spots'}</dd>}
    </div>
  )
}

/**
 * Where the case stands, for the next shift (#6990, #6991): who has it, what containment is confirmed and what was
 * only asked for, what recovery would rest on, what can't be said yet, and what is owed next. It shows once the case
 * holds something to hand over, and it changes nothing.
 */
export function CaseStanding({ caseId, refreshKey, fold }: { caseId: string; refreshKey: string; fold: RunFold | null }) {
  const { data, error, retry } = useStanding(caseId, refreshKey)
  const [all, setAll] = useState(false)
  if (error) {
    return (
      <section className="case-card" aria-label="Where it stands">
        <h3>Where it stands</h3>
        <p className="muted" role="alert">Couldn’t read where the case stands, so what is contained or owed is unknown. ({error}) <button type="button" className="btn ghost" onClick={retry}>Retry</button></p>
      </section>
    )
  }
  if (!data || (data.containment.acts.length === 0 && data.next.every((one) => ORDINARY.has(one.kind)))) return null
  const { acts, counts } = data.containment
  const next = all ? data.next : data.next.slice(0, NEXT_SHOWN)
  return (
    <section className="case-card case-standing" aria-label="Where it stands">
      <h3>Where it stands <InfoTip label="How this is worked out" align="start" {...TIP} /></h3>
      <dl className="standing-cells">
        <OwnerCell owner={data.owner} />
        <ContainmentCell counts={counts} />
        <RecoveryCell recovery={data.recovery} />
        <UnknownCell fold={fold} />
      </dl>
      {data.next.length > 0 && (
        <div className="guide-group">
          <h4>{data.closed ? 'Left after the close' : 'Next'} · {data.next.length}</h4>
          <ul className="standing-next">
            {next.map((one, i) => (
              <li key={one.action_id ?? one.task_id ?? `${one.kind}-${i}`}>
                <p className="guide-q">{one.what}</p>
                <p className="guide-why">
                  {one.who ?? 'Nobody named'}
                  {one.due_at && <> · <span className={one.overdue ? 'standing-late' : undefined}>{one.overdue ? 'was due ' : 'due '}<UtcTime at={one.due_at} utc /></span></>}
                </p>
              </li>
            ))}
          </ul>
          {data.next.length > NEXT_SHOWN && <button type="button" className="btn ghost standing-all" onClick={() => setAll(!all)}>{all ? 'Show fewer' : `Show all ${data.next.length}`}</button>}
        </div>
      )}
      {acts.length > 0 && (
        <details className="case-fold">
          <summary>Each containment, and what Vigil knows of it</summary>
          <ul className="guide-items">
            {acts.map((act) => (
              <li key={act.action_id}>
                <p className="guide-q">{act.title} · <b>{GROUP[act.group]}</b></p>
                <p className="guide-why">{act.words}{act.until && <> · ends <UtcTime at={act.until} utc /></>}</p>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  )
}
