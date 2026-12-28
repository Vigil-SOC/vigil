import { useEffect, useState, type FormEvent } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { utcDayClock } from '../../shared/utc'
import { detectionRulesApi, type RuleStages as Stages } from '../../services/api'
import { STAGE_NAME, sampledText, sensorNote, stageLine, unprovenNote, waitingNote, who, type StageFields } from './ruleStage'
import DeployAgain from './DeployAgain'
import RuleProposals from './RuleProposals'

/** An overlay rule's rollout moves, newest first, read when the panel opens, with
 * Revert to shadow and Switch off (live), Release (held by a person) or Switch back
 * on (off) where Add exception sits on the Exceptions panel. ``row`` is the rule's listing row, refetched after a change. */
export default function RuleStages({ ruleId, row, asking: askFirst, onChanged }: {
  ruleId: number
  row: StageFields
  /** Opened from the line's Revert link: ask why straight away. */
  asking: boolean
  /** A move or Release was written: the listing (counts and this row) is read again. */
  onChanged: () => void
}) {
  const { can } = useAuth()
  // Each move is offered only where its own route is allowed.
  const may: Record<Action, boolean> = {
    revert: can('post /api/detection-rules/rules/{rule_id}/revert'),
    'switch-off': can('post /api/detection-rules/rules/{rule_id}/switch-off'),
    'switch-on': can('post /api/detection-rules/rules/{rule_id}/switch-on'),
    release: can('post /api/detection-rules/rules/{rule_id}/release'),
  }
  const mayDeploy = can('post /api/detection-rules/overlay-only/deploy')
  const [asking, setAsking] = useState<Action | null>(askFirst ? 'revert' : null)
  const [data, setData] = useState<Stages | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = () =>
    detectionRulesApi.ruleStages(ruleId)
      .then((res) => { setData(res.data); setError(null) })
      .catch((e) => setError(refusalOf(e) === 'permission' ? 'Its rollout not shown: your role can’t read detection rules.' : errorText(e, 'Its rollout did not load.')))
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { load() }, [ruleId])

  const line = stageLine(row)
  const waiting = waitingNote(row, mayDeploy && may.revert)
  const unproven = line?.held ? null : unprovenNote(row)
  // A Falco or Tetragon copy: what its sensor's findings show, in shadow or live.
  const sensor = line?.held ? null : sensorNote(row)
  // The move that switched it off: an older release of an off rule wrote another off row.
  const offMove = row.stage === 'off' ? data?.stages.find((r) => r.to_stage === 'off' && r.from_stage !== 'off') : undefined
  const moves: Action[] = !line ? [] : line.live ? ['revert', 'switch-off'] : row.stage === 'off' ? ['switch-on'] : line.held ? ['release'] : []
  const actions = moves.filter((a) => may[a])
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
        {row.instance && <span className="de-where de-instance" title={`Runs on Splunk instance ${row.instance}`}>Splunk · {row.instance}</span>}
        {waiting?.again && <DeployAgain ruleId={ruleId} className="de-x-add" onDone={changed} />}
        {!(asking && actions.includes(asking)) && actions.length > 0 && (
          // One group, so on a narrow card the links wrap together at the right.
          <span className={`de-x-acts ${waiting?.again && mayDeploy ? 'de-x-also' : 'de-x-add'}`}>
            {actions.map((a) => <button key={a} type="button" className="x1-link" onClick={() => setAsking(a)}>{ACT[a].label}</button>)}
          </span>
        )}
      </div>
      {/* an open form stays when a refusal takes the move away, so its reason is kept */}
      {asking && moves.includes(asking) && <Ask ruleId={ruleId} action={asking} onDone={(done) => { setAsking(null); if (done) changed() }} />}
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
          : sensor
          ? `${sensor}${line?.live && may.revert ? ' Revert takes it out of production and holds it in shadow until a person releases it.' : ''}`
          : line?.live
          ? may.revert && may['switch-off']
            ? 'Revert takes it out of production: analysts stop getting its alerts, and Vigil keeps running it in shadow until a person releases it. Switch off stops it running at all until a person switches it back on.'
            : 'Live: analysts get its alerts. A person who can edit detections can move it back to shadow.'
          : row.stage === 'off'
            ? offText(offMove, may['switch-on'])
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

/** Who switched it off, when and why, read from its newest move, and how it comes back. */
function offText(last: Stages['stages'][number] | undefined, canWrite: boolean): string {
  const back = canWrite
    ? 'Switch it back on to return it to shadow, where it runs but alerts nobody until the rollout moves it live again.'
    : 'A person who can edit detections can switch it back on.'
  if (!last || last.to_stage !== 'off') return `Switched off: it does not run. ${back}`
  const by = last.actor === 'system' ? 'Vigil' : who(last.actor)
  return `Switched off by ${by} on ${utcDayClock(last.at)}${last.reason ? `: ${last.reason}` : ''}. It does not run until it is switched back on. ${back}`
}

type Action = 'revert' | 'switch-off' | 'switch-on' | 'release'

/** Each move's link and button label, reason prompt, call and failure text. */
const ACT: Record<Action, { label: string; ask: string; call: (id: number, reason: string) => Promise<unknown>; failed: string; refused: string }> = {
  revert: { label: 'Revert to shadow', ask: 'Why move it back to shadow (required)', call: detectionRulesApi.revertRule, failed: 'Could not revert it.', refused: 'Your role can no longer revert rules.' },
  'switch-off': { label: 'Switch off', ask: 'Why switch it off (required)', call: detectionRulesApi.switchOffRule, failed: 'Could not switch it off.', refused: 'Your role can no longer switch rules off.' },
  'switch-on': { label: 'Switch back on', ask: 'Why switch it back on (required)', call: detectionRulesApi.switchOnRule, failed: 'Could not switch it back on.', refused: 'Your role can no longer switch rules on.' },
  release: { label: 'Release', ask: 'Why release it (required)', call: detectionRulesApi.releaseRule, failed: 'Could not release it.', refused: 'Your role can no longer release rules.' },
}

const plural = (v: number, one: string, many: string) => `${v.toLocaleString()} ${v === 1 ? one : many}`

function Ask({ ruleId, action, onDone }: { ruleId: number; action: Action; onDone: (changed: boolean) => void }) {
  const { refreshUser } = useAuth()
  const [refused, setRefused] = useState(false)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!reason.trim()) { setError('Say why.'); return }
    setBusy(true)
    ACT[action].call(ruleId, reason.trim())
      .then(() => onDone(true))
      .catch((err) => {
        // A missing permission re-reads who the person is; the typed reason stays, with no retry.
        if (refusalOf(err) === 'permission') { void refreshUser(); setRefused(true); setError(ACT[action].refused) }
        else setError(errorText(err, ACT[action].failed))
        setBusy(false)
      })
  }
  return (
    <form className="de-x-form de-x-remove" onSubmit={submit}>
      <input className="de-x-in" aria-label="Reason" placeholder={ACT[action].ask} value={reason} onChange={(e) => setReason(e.target.value)} autoFocus />
      {error && <span className="de-x-err" role="alert">{error}</span>}
      <div className="de-x-actions">
        <button type="submit" className="btn primary de-x-btn" disabled={busy || refused}>{busy ? 'Saving…' : ACT[action].label}</button>
        <button type="button" className="btn ghost de-x-btn" onClick={() => onDone(false)}>Cancel</button>
      </div>
    </form>
  )
}
