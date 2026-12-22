import { useEffect, useState, type FormEvent } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { utcDayClock } from '../../shared/utc'
import { detectionRulesApi, type RuleStages as Stages } from '../../services/api'
import { STAGE_NAME, sampledText, stageLine, unprovenNote, waitingNote, who, type StageFields } from './ruleStage'
import DeployAgain from './DeployAgain'
import RuleProposals from './RuleProposals'

/** An overlay rule's rollout moves, newest first, read when the panel opens, with
 * Revert to shadow and Switch off (live), Switch on (a person switched it off) or
 * Release (held by a person) where Add exception sits on the Exceptions panel. ``row`` is the rule's listing row, refetched after a change. */
export default function RuleStages({ ruleId, row, asking: askFirst, onChanged }: {
  ruleId: number
  row: StageFields
  /** Opened from the line's Revert link: ask why straight away. */
  asking: boolean
  /** A Revert, switch off or Release was written: the listing (counts and this row) is read again. */
  onChanged: () => void
}) {
  const canWrite = useAuth().hasPermission('detections.write')
  const [asking, setAsking] = useState<Action | null>(askFirst ? 'revert' : null)
  const [data, setData] = useState<Stages | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = () =>
    detectionRulesApi.ruleStages(ruleId)
      .then((res) => { setData(res.data); setError(null) })
      .catch((e) => setError(errorText(e, 'Its rollout did not load.')))
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { load() }, [ruleId])

  const line = stageLine(row)
  const waiting = waitingNote(row, canWrite)
  const unproven = line?.held ? null : unprovenNote(row)
  // The move that switched it off: a later release of an off rule writes another off row.
  const offMove = row.stage === 'off' ? data?.stages.find((r) => r.to_stage === 'off' && r.from_stage !== 'off') : undefined
  // A person's own held switch-off is the newest row: releasing it switches the rule back on into
  // shadow. Vigil's off (lint, failed runs, source removed) over an older Revert is only released.
  const personOff = row.stage === 'off' && data?.stages[0]?.to_stage === 'off' && data.stages[0].hold === true
  const actions: Action[] = !canWrite || !line ? [] : line.live ? ['revert', 'switch_off'] : !line.held ? [] : personOff ? ['switch_on'] : ['release']
  const changed = () => { load(); onChanged() }
  if (!data) {
    return (
      <div className="de-x">
        {error ? <span className="de-x-err" role="alert">{error}</span> : <span className="x1-muted">Reading its rollout…</span>}
      </div>
    )
  }
  const rows = data.stages
  return (
    <div className="de-x">
      <div className="de-x-head">
        <b>Rollout <span>· {plural(rows.length, 'move', 'moves')}</span></b>
        {waiting?.again && canWrite && <DeployAgain ruleId={ruleId} className="de-x-add" onDone={changed} />}
        {!asking && actions.length > 0 && (
          // One group, so on a narrow card the links wrap together at the right.
          <span className={`de-x-acts ${waiting?.again && canWrite ? 'de-x-also' : 'de-x-add'}`}>
            {actions.map((a) => <button key={a} type="button" className="x1-link" onClick={() => setAsking(a)}>{ASK[a].label}</button>)}
          </span>
        )}
      </div>
      {asking && actions.includes(asking) && <Ask ruleId={ruleId} action={asking} onDone={(done) => { setAsking(null); if (done) changed() }} />}
      {rows.length === 0 ? (
        <p className="de-x-none">No moves yet.</p>
      ) : (
        <ul className="de-x-list de-st-list">
          {rows.map((r) => (
            <li key={r.stage_id}>
              <span className="de-st-when" title={r.at}>{utcDayClock(r.at)}</span>
              <span className="de-st-move">{r.from_stage ? `${STAGE_NAME[r.from_stage]} → ${STAGE_NAME[r.to_stage]}` : STAGE_NAME[r.to_stage]}</span>
              <span className="de-st-why" title={r.reason}><b className={r.actor === 'system' ? 'vigil' : ''}>{who(r.actor)}</b> · {r.reason || '—'}</span>
            </li>
          ))}
        </ul>
      )}
      {row.sampled && <p className="de-x-none" data-testid="rule-sampled">{sampledText(row.sampled)}</p>}
      <p className="de-x-none">
        {waiting
          ? waiting.panel
          : line?.live
          ? canWrite
            ? 'Revert takes it out of production: analysts stop getting its alerts, and Vigil keeps running it in shadow until a person releases it. Switch off stops it running at all until a person switches it back on.'
            : 'Live: analysts get its alerts. A person who can edit detections can move it back to shadow.'
          : row.stage === 'off'
            ? offText(offMove, personOff)
            : line?.held
            ? 'Held in shadow: it runs but alerts nobody, and stays there until a person releases it.'
            : unproven
              ? `In shadow it runs but alerts nobody. ${unproven}`
              : 'In shadow it runs but alerts nobody. Vigil moves it live after 7 quiet days with its data arriving, once it has been shown to catch the attack it was written for.'}
      </p>
      <RuleProposals ruleId={ruleId} />
    </div>
  )
}

/** Who switched it off, when and why, read from its newest move. */
function offText(last: Stages['stages'][number] | undefined, personOff: boolean): string {
  const back = personOff ? ' A person can switch it back on: it returns to shadow.' : ''
  if (!last || last.to_stage !== 'off') return `Switched off: it no longer runs.${back}`
  const by = last.actor === 'system' ? 'Vigil' : who(last.actor)
  return `Switched off by ${by} on ${utcDayClock(last.at)}${last.reason ? `: ${last.reason}` : ''}. It no longer runs.${back}`
}

type Action = 'revert' | 'switch_off' | 'switch_on' | 'release'
/** Each control's link and button label, reason prompt, error and endpoint. */
const ASK: Record<Action, { label: string; prompt: string; failed: string; call: (id: number, reason: string) => Promise<unknown> }> = {
  revert: { label: 'Revert to shadow', prompt: 'Why move it back to shadow (required)', failed: 'Could not revert it.', call: detectionRulesApi.revertRule },
  switch_off: { label: 'Switch off', prompt: 'Why switch it off (required)', failed: 'Could not switch it off.', call: detectionRulesApi.switchOffRule },
  switch_on: { label: 'Switch on', prompt: 'Why switch it back on (required)', failed: 'Could not switch it on.', call: detectionRulesApi.releaseRule },
  release: { label: 'Release', prompt: 'Why release it (required)', failed: 'Could not release it.', call: detectionRulesApi.releaseRule },
}

const plural = (v: number, one: string, many: string) => `${v.toLocaleString()} ${v === 1 ? one : many}`

function Ask({ ruleId, action, onDone }: { ruleId: number; action: Action; onDone: (changed: boolean) => void }) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!reason.trim()) { setError('Say why.'); return }
    setBusy(true)
    ASK[action].call(ruleId, reason.trim())
      .then(() => onDone(true))
      .catch((err) => { setError(errorText(err, ASK[action].failed)); setBusy(false) })
  }
  return (
    <form className="de-x-form de-x-remove" onSubmit={submit}>
      <input className="de-x-in" aria-label="Reason" placeholder={ASK[action].prompt} value={reason} onChange={(e) => setReason(e.target.value)} autoFocus />
      {error && <span className="de-x-err" role="alert">{error}</span>}
      <div className="de-x-actions">
        <button type="submit" className="btn primary de-x-btn" disabled={busy}>{busy ? 'Saving…' : ASK[action].label}</button>
        <button type="button" className="btn ghost de-x-btn" onClick={() => onDone(false)}>Cancel</button>
      </div>
    </form>
  )
}
