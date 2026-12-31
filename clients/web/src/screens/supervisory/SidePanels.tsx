import { useState } from 'react'
import { stepUpDetailOf } from '../../services/stepUp'
import { refusalOf } from '../../shared/decisionOffer'
import { Icon } from '../../shared/icons'
import { NotMeasured } from '../../shared/NotMeasured'
import { MeterBar } from '../../shared/MeterBar'
import type { Coverage, CurrentSetting, FailureReason, HistoryEntry, LearnsFrom, TrackRecord } from './supervisoryTypes'
import { ResultMeasured, ResultVerdict } from './Record'
import { useModelUndo } from './modelUndo'
import { FN_LABEL, VERDICT_WORD, ago, changeWords, keyWords, modelWords, partTitle, valueWords } from './words'

const HISTORY_SHOWN = 3
const SHORT_DAY = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric' })

/** `failures` null: not measured yet. */
export function FailuresPanel({ failures }: { failures: { days: number; items: FailureReason[] } | null }) {
  const items = failures?.items ?? []
  const top = Math.max(1, ...items.map((i) => i.count))
  return (
    <section className="spv-card spv-side" aria-label="Why runs failed">
      <h3>Why runs failed {failures && <span className="spv-quiet">· {failures.days} days</span>}</h3>
      {!failures && <NotMeasured align="end" tip="Why runs ended without an answer isn't counted on this install yet." />}
      {failures && items.length === 0 && <p className="spv-quiet">No failed runs.</p>}
      {items.map((f, i) => (
        <div key={f.reason} className="spv-fail">
          <div className="spv-row"><span>{f.reason}</span><span className="spv-mono spv-strong">{f.count}</span></div>
          <div className="spv-track"><div className={i === 0 ? 'spv-fill top' : 'spv-fill'} style={{ width: `${(f.count / top) * 100}%` }} /></div>
          {f.note && <span className="spv-note">{f.note}</span>}
        </div>
      ))}
    </section>
  )
}

/** Covered checks under their floor under the model in force; hidden when every check has enough. */
export function CoveragePanel({ items }: { items: Coverage[] }) {
  const short = items.filter((c) => c.state === 'not_enough')
  if (!short.length) return null
  return (
    <section className="spv-card spv-side" aria-label="Not enough under the current model yet">
      <h3>Not enough yet <span className="spv-quiet">· under the current model</span></h3>
      {short.map((c) => {
        // a per-subject floor: the workflow or agent closest to it
        const subjects = c.subjects ? Object.values(c.subjects) : []
        const counted = c.subjects ? Math.max(0, ...subjects.map((x) => x.counted)) : c.counted
        const per = subjects.length ? (c.check === 'agent_needs' ? ' in one agent' : ' in one workflow') : ''
        return (
          <div key={c.check} className="spv-cover">
            <div className="spv-row">
              <span>{partTitle(c.check)}</span>
              {c.model
                ? <span className="spv-quiet"><b className="spv-mono spv-strong">{counted} of {c.floor}</b>{per}</span>
                : <NotMeasured align="end" tip={`No model resolves for ${FN_LABEL[c.fn] ?? c.fn}, so this check counts nothing.`} />}
            </div>
            {c.model && <MeterBar pct={(counted / c.floor) * 100} level="fair" label={`${partTitle(c.check)}: ${counted} of ${c.floor} needed`} />}
            <span className="spv-note spv-cover-model">
              {FN_LABEL[c.fn] ?? c.fn} · {c.model ? <code>{c.model}</code> : 'no model resolves'}
            </span>
            <span className="spv-note">
              Not enough under the current model yet{c.left_out > 0 && <> · <span className="spv-mono">{c.left_out}</span> from earlier models left out</>}
            </span>
          </div>
        )
      })}
    </section>
  )
}

/** "Judged under A · Better", then how it stands under the model in force now. */
function Calibration({ h, openSuggestion }: { h: HistoryEntry; openSuggestion: (id: string) => void }) {
  const j = h.judged_under
  const u = h.under_current
  if (!j || !u) return null
  const verdict = j.verdict ? VERDICT_WORD[j.verdict] ?? [j.verdict, 'muted'] : ['Not followed up yet', 'muted']
  const model = <code>{modelWords(u.model)}</code>
  return (
    <span className="spv-note spv-calib">
      {/* a followed-up row already leads with this verdict */}
      <span>Judged under <code>{modelWords(j.model)}</code>{!h.result && <> · <span className={`spv-outcome ${verdict[1]}`}>{verdict[0]}</span></>}</span>
      {u.state === 'not_yet' && <span className="spv-outcome fair">Not yet judged under {model}: <span className="spv-mono">{u.counted ?? 0} of {u.floor ?? '—'}</span></span>}
      {u.state === 'holds' && <span className="spv-outcome good">Holds under {model}</span>}
      {u.state === 'new_suggestion' && (
        <span>
          {u.suggestion_id
            ? <button type="button" className="spv-link" onClick={() => openSuggestion(u.suggestion_id as string)}>{partTitle(u.check)} now suggests {valueWords(h.key, u.to ?? '')}</button>
            : <>{partTitle(u.check)} now suggests {valueWords(h.key, u.to ?? '')}</>}
          {' '}under {model}
        </span>
      )}
    </span>
  )
}

function outcomeLine(h: HistoryEntry): { text: string; tone: string } {
  const by = h.by_vigil ? ' by Vigil' : ''
  if (h.outcome === 'dismissed') return { text: `Dismissed · "${h.note}"`, tone: 'muted' }
  if (h.outcome === 'undone') return { text: `Undone${by} · ${h.by_vigil && h.note ? h.note : ago(h.at)}`, tone: 'muted' }
  // followed up since the record: the verdict word leads, the result lines follow
  if (h.result) return { text: `Applied${by} ·`, tone: VERDICT_WORD[h.result.verdict]?.[1] ?? 'muted' }
  if (!h.note) return { text: `Applied${by} · ${ago(h.at)}`, tone: 'good' }
  return { text: `Applied${by} · ${h.note}`, tone: h.improved ? 'good' : h.improved === false ? 'poor' : 'muted' }
}

function UndoButton({ entry, onUndo, onRefused }: { entry: HistoryEntry; onUndo: (h: HistoryEntry) => Promise<void>; onRefused: () => void }) {
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const back = useModelUndo(entry)
  const run = () => {
    setBusy(true)
    setFailed(false)
    onUndo(entry).catch((e) => {
      setBusy(false)
      if (refusalOf(e) === 'permission') onRefused()
      else if (!stepUpDetailOf(e)) setFailed(true)
    })
  }
  return (
    <>
      {' · '}
      <button type="button" className="spv-link" disabled={busy || back.asking} onClick={() => back.ask(run)}>
        {busy ? 'Undoing…' : back.asking ? 'Checking…' : back.preview ? 'Undo anyway' : 'Undo'}
      </button>
      {back.preview && !busy && <>{' · '}<button type="button" className="spv-link" onClick={back.cancel}>Cancel</button></>}
      {failed && <span className="spv-outcome poor" role="alert"> · couldn't undo</span>}
      {back.preview && <span className={`spv-undo-preview${back.preview.drops ? ' drops' : ''}`} role="status">{back.preview.text}</span>}
    </>
  )
}

export function HistoryPanel({ items, canUndo, onUndo, openSuggestion }: {
  items: HistoryEntry[]
  canUndo: boolean
  onUndo: (h: HistoryEntry) => Promise<void>
  /** brings an open card into view */
  openSuggestion: (id: string) => void
}) {
  const [all, setAll] = useState(false)
  // an undo refused for a missing permission; the re-read takes the Undo links away
  const [lost, setLost] = useState(false)
  const shown = all ? items : items.slice(0, HISTORY_SHOWN)
  return (
    <section className="spv-card spv-side" aria-label="History">
      <h3>History</h3>
      {items.length === 0 && <p className="spv-quiet">Nothing applied or dismissed yet.</p>}
      {lost && <p className="spv-outcome poor" role="alert">Your role can no longer undo changes.</p>}
      {!canUndo && !lost && items.some((h) => h.undoable) && <p className="spv-quiet">Undoing a change needs access to change AI autonomy.</p>}
      {shown.map((h) => {
        const o = outcomeLine(h)
        return (
          <div key={h.id} className="spv-hist">
            <span><span className="spv-quiet" title={h.at}>{SHORT_DAY.format(new Date(h.at))}</span> · <code>{keyWords(h.key)} {changeWords(h.key, h.from, h.to)}</code></span>
            <span className={`spv-outcome ${o.tone}`}>
              {o.text}
              {h.result && <> <ResultVerdict result={h.result} /></>}
              {canUndo && h.undoable && <UndoButton entry={h} onUndo={onUndo} onRefused={() => setLost(true)} />}
            </span>
            {h.result && <ResultMeasured result={h.result} />}
            {!!h.result?.incidents && <span className="spv-note">{h.note}</span>}
            {h.by_vigil && h.outcome === 'applied' && h.why && <span className="spv-note">Why: {h.why}</span>}
            <Calibration h={h} openSuggestion={openSuggestion} />
          </div>
        )
      })}
      {items.length > HISTORY_SHOWN && (
        <button type="button" className="spv-link spv-link-strong" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? 'Show less' : 'All history'}<Icon name={all ? 'chevD' : 'chevR'} size={12} />
        </button>
      )}
    </section>
  )
}

/** `items` null: not measured yet. */
export function SettingsPanel({ items }: { items: CurrentSetting[] | null }) {
  return (
    <section className="spv-card spv-side" aria-label="Current settings">
      <h3>Current settings</h3>
      {!items && <NotMeasured align="end" tip="The settings it watches, and where each value comes from, aren't reported here yet." />}
      {items?.length === 0 && <p className="spv-quiet">No settings it watches are set on this install.</p>}
      {items?.map((s) => (
        <div key={s.key} className={`spv-row spv-setting${s.key.startsWith('model.') ? ' wide' : ''}`}>
          <code title={s.key}>{s.key}</code>
          <span>{s.value} <span className="spv-quiet">{s.source}</span></span>
        </div>
      ))}
    </section>
  )
}

export function LearnsPanel({ days, items }: { days: number; items: LearnsFrom[] }) {
  return (
    <section className="spv-card spv-side" aria-label="What it learns from">
      <h3>What it learns from <span className="spv-quiet">· {days} days</span></h3>
      {items.map((l) => (
        <div key={l.label} className="spv-row"><span>{l.label}</span><span className="spv-mono spv-strong">{l.count}</span></div>
      ))}
    </section>
  )
}

/** Each check's followed-up predictions, counted apart. */
export function TrackRecordPanel({ items }: { items: TrackRecord[] }) {
  return (
    <section className="spv-card spv-side" aria-label="Track record">
      <h3>Track record <span className="spv-quiet">· predictions followed up</span></h3>
      {items.length === 0 && <p className="spv-quiet">No checks are registered.</p>}
      {items.map((t) => (
        <div key={t.check} className="spv-row spv-record">
          <span>{partTitle(t.check)}</span>
          {t.makes_predictions
            ? (
              <span className="spv-record-counts">
                <span className="spv-outcome good"><b className="spv-mono">{t.held}</b> held</span>
                <span className="spv-outcome poor"><b className="spv-mono">{t.missed}</b> missed</span>
                <span className="spv-outcome muted"><b className="spv-mono">{t.not_enough}</b> not enough to tell</span>
              </span>
            )
            : <span className="spv-quiet">makes no predictions</span>}
        </div>
      ))}
    </section>
  )
}
