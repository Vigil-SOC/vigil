import { useState } from 'react'
import { stepUpDetailOf } from '../../services/stepUp'
import { Icon } from '../../shared/icons'
import { NotMeasured } from '../../shared/NotMeasured'
import type { CurrentSetting, FailureReason, HistoryEntry, LearnsFrom, TrackRecord } from './supervisoryTypes'
import { ResultMeasured, ResultVerdict } from './Record'
import { useModelUndo } from './modelUndo'
import { VERDICT_WORD, ago, changeWords, partWord } from './words'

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

function outcomeLine(h: HistoryEntry): { text: string; tone: string } {
  const by = h.by_vigil ? ' by Vigil' : ''
  if (h.outcome === 'dismissed') return { text: `Dismissed · "${h.note}"`, tone: 'muted' }
  if (h.outcome === 'undone') return { text: `Undone${by} · ${h.by_vigil && h.note ? h.note : ago(h.at)}`, tone: 'muted' }
  // followed up since the record: the verdict word leads, the result lines follow
  if (h.result) return { text: `Applied${by} ·`, tone: VERDICT_WORD[h.result.verdict]?.[1] ?? 'muted' }
  if (!h.note) return { text: `Applied${by} · ${ago(h.at)}`, tone: 'good' }
  return { text: `Applied${by} · ${h.note}`, tone: h.improved ? 'good' : h.improved === false ? 'poor' : 'muted' }
}

function UndoButton({ entry, onUndo }: { entry: HistoryEntry; onUndo: (h: HistoryEntry) => Promise<void> }) {
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const back = useModelUndo(entry)
  const run = () => {
    setBusy(true)
    setFailed(false)
    onUndo(entry).catch((e) => { setBusy(false); if (!stepUpDetailOf(e)) setFailed(true) })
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

export function HistoryPanel({ items, canUndo, onUndo }: { items: HistoryEntry[]; canUndo: boolean; onUndo: (h: HistoryEntry) => Promise<void> }) {
  const [all, setAll] = useState(false)
  const shown = all ? items : items.slice(0, HISTORY_SHOWN)
  return (
    <section className="spv-card spv-side" aria-label="History">
      <h3>History</h3>
      {items.length === 0 && <p className="spv-quiet">Nothing applied or dismissed yet.</p>}
      {shown.map((h) => {
        const o = outcomeLine(h)
        return (
          <div key={h.id} className="spv-hist">
            <span><span className="spv-quiet" title={h.at}>{SHORT_DAY.format(new Date(h.at))}</span> · <code>{h.key} {changeWords(h.key, h.from, h.to)}</code></span>
            <span className={`spv-outcome ${o.tone}`}>
              {o.text}
              {h.result && <> <ResultVerdict result={h.result} /></>}
              {canUndo && h.undoable && <UndoButton entry={h} onUndo={onUndo} />}
            </span>
            {h.result && <ResultMeasured result={h.result} />}
            {!!h.result?.incidents && <span className="spv-note">{h.note}</span>}
            {h.by_vigil && h.outcome === 'applied' && h.why && <span className="spv-note">Why: {h.why}</span>}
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
          <span>{partWord(t.check).replace(/^./, (c) => c.toUpperCase())}</span>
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
