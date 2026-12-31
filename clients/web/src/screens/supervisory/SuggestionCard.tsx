import { useState } from 'react'
import { stepUpDetailOf } from '../../services/stepUp'
import { refusalOf } from '../../shared/decisionOffer'
import { factReadText } from '../../shared/factRead'
import { Icon } from '../../shared/icons'
import { utcDayClock } from '../../shared/utc'
import { DISMISS_REASONS, type DismissReason, type HistoryEntry, type EvidenceCell, type EvidenceColumnKind, type HeldBackSuggestion, type HeldSuggestion, type Suggestion } from './supervisoryTypes'
import { Attempts, Prediction } from './Record'
import { useModelUndo } from './modelUndo'
import { FN_LABEL, ago, changeWords, factRead, isFacts, isProcedure, keyWords, partWord, procedureText, since, valueWords } from './words'

/** agent_need.<agent>.<need>: a need in an operator agent's manifest (an agent id holds no dot). */
function agentNeed(key: string): { agent: string; need: string } | null {
  if (!key.startsWith('agent_need.')) return null
  const rest = key.slice('agent_need.'.length)
  const dot = rest.indexOf('.')
  return dot < 0 ? null : { agent: rest.slice(0, dot), need: rest.slice(dot + 1) }
}

/** "Apply 0.90 → 0.93", "Apply · turn on" for a switch, "Apply · add the fact read" for a binding,
 *  "Apply · take out <need>" for an agent's need. */
function applyLabel(s: Suggestion): string {
  if (isFacts(s.key)) return 'Apply · add the fact read'
  if (isProcedure(s.key)) return 'Apply · promote the Phase'
  const an = agentNeed(s.key)
  if (an) return `Apply · take out ${an.need}`
  return /^turn /i.test(s.verb) ? `Apply · ${s.verb.toLowerCase()}` : `Apply ${s.from} → ${s.to}`
}

function Cell({ cell, kind, openCase }: { cell: EvidenceCell; kind: EvidenceColumnKind; openCase: (id: string) => void }) {
  const cls = `${kind === 'text' ? '' : 'spv-mono'}${cell.attack ? ' spv-attack' : ''}`
  if (kind === 'case') {
    return <td><button type="button" className="spv-link spv-mono" onClick={() => openCase(cell.text)}>{cell.text}</button></td>
  }
  return <td className={cls || undefined}>{cell.text}</td>
}

function Evidence({ s, openCase }: { s: Suggestion; openCase: (id: string) => void }) {
  return (
    <div className="spv-evidence" id={`spv-ev-${s.id}`}>
      <div className="spv-plain" role="note">
        <Icon name="info" size={18} />
        <div>
          <span className="spv-plain-label">In plain words</span>
          <p>{s.plain_words}</p>
        </div>
      </div>
      <div className="spv-ev-table">
        <span className="spv-sub">{s.table.title}</span>
        <div className="spv-tbl-wrap">
          <table className="spv-tbl">
            <thead>
              <tr>{s.table.columns.map((c) => <th key={c.label} scope="col">{c.label}</th>)}</tr>
            </thead>
            <tbody>
              {s.table.rows.map((row, i) => (
                <tr key={i}>
                  {row.map((cell, j) => <Cell key={j} cell={cell} kind={s.table.columns[j]?.kind ?? 'text'} openCase={openCase} />)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <span className="spv-foot">{s.table.foot}</span>
      </div>
      {isFacts(s.key) && (
        <div className="spv-ev-draft">
          <span className="spv-sub">The draft fact read, in full</span>
          <pre className="spv-draft">{factReadText(factRead(s.to) ?? {})}</pre>
        </div>
      )}
      {isProcedure(s.key) && (
        <div className="spv-ev-draft">
          <span className="spv-sub">The draft procedure, in full</span>
          <pre className="spv-draft">{procedureText(s.to)}</pre>
        </div>
      )}
      <div className="spv-ev-replay">
        <span className="spv-sub">{s.replay_title}</span>
        {s.replay_rows.map((r) => (
          <div key={r.label} className="spv-replay-row">
            <span>{r.label}</span>
            <span className="spv-mono">
              <span className="spv-now">{r.now}</span> → <span className={`spv-next ${r.effect}`}>{r.next}</span>
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

export function SuggestionCard({
  s,
  expanded,
  onToggle,
  canApply,
  canDismiss,
  canUndo,
  applied,
  onApply,
  onUndo,
  onDismiss,
  openCase,
  currentModel,
}: {
  s: Suggestion
  expanded: boolean
  onToggle: () => void
  /** what the server's gates allow; without Apply and Dismiss the card shows its evidence and a line on who acts */
  canApply: boolean
  canDismiss: boolean
  canUndo: boolean
  /** set for a short window after an apply, while the card offers Undo */
  applied: HistoryEntry | null
  onApply: () => Promise<void>
  onUndo: () => Promise<void>
  onDismiss: (reason: DismissReason) => Promise<void>
  openCase: (id: string) => void
  /** the model in force for the card's check, from the coverage record; undefined when not covered */
  currentModel?: string | null
}) {
  const [dismissing, setDismissing] = useState(false)
  const [busy, setBusy] = useState<'apply' | 'undo' | 'dismiss' | null>(null)
  const [failed, setFailed] = useState<'apply' | 'undo' | 'dismiss' | null>(null)
  // the last write was refused for a missing permission (the re-read takes its control away)
  const [lost, setLost] = useState(false)
  // the dismiss reason picked; a refused dismiss keeps it chosen in its group
  const [picked, setPicked] = useState<DismissReason | null>(null)
  const run = (what: 'apply' | 'undo' | 'dismiss', call: () => Promise<void>) => {
    setBusy(what)
    setFailed(null)
    call().then(() => setBusy(null), (e) => {
      setBusy(null)
      if (stepUpDetailOf(e)) return
      setFailed(what)
      const refused = refusalOf(e) === 'permission'
      setLost(refused)
      if (refused && what === 'dismiss') setDismissing(true)
    })
  }
  const applying = busy === 'apply' || busy === 'dismiss'
  const back = useModelUndo(applied)
  const blocked = !s.apply.possible
  const need = agentNeed(s.key)
  // the lock itself is the server's (apply.reason); this only names the model the card rests on
  const earlier = s.model && currentModel !== undefined && s.model !== currentModel ? s.model : null
  return (
    <article id={`spv-sugg-${s.id}`} tabIndex={-1} className={`spv-card spv-sugg${s.widens_autonomy ? ' widens' : ''}`} aria-label={`${s.verb} ${keyWords(s.key)} ${changeWords(s.key, s.from, s.to).replace('→', 'to')}`}>
      <div className="spv-sugg-body">
        <div className="spv-sugg-top">
          <span className="spv-tags">
            <span className="spv-fn">{FN_LABEL[s.fn]}</span>
            {s.widens_autonomy && (
              <span className="spv-tag fair"><Icon name="alert" size={11} />Widens autonomy</span>
            )}
            {earlier && <span className="spv-tag fair spv-tag-model" title={earlier}>Rests on {earlier}</span>}
          </span>
          <span className="spv-quiet">
            {s.found_at && <span title={utcDayClock(s.found_at) ?? undefined}>Found {ago(s.found_at)}{s.check_name ? ` by the ${partWord(s.check_name)}` : ''} · </span>}
            <span title={utcDayClock(s.suggested_at) ?? undefined}>Suggested {ago(s.suggested_at)}</span>
          </span>
        </div>
        <h3 className="spv-change">
          {need
            ? <>Take <code>{need.need}</code> out of <code>{need.agent}</code></>
            : <>{s.verb} <code>{keyWords(s.key)}</code> <span className="spv-mono spv-fromto">{changeWords(s.key, s.from, s.to)}</span></>}
        </h3>
        <p className="spv-why">{s.why}</p>
        <div className="spv-facts">
          <div className="spv-fact"><span>Evidence</span><b>{s.evidence}</b></div>
          <div className="spv-fact"><span>Replay on your history</span><b>{s.replay}</b></div>
          {need && (
            <div className="spv-fact"><span>It would hold</span><b className="spv-mono">{s.to}</b></div>
          )}
          {s.check && (
            <div className="spv-fact">
              <span>30-case check</span>
              <b className={s.check.passed ? 'spv-pass' : 'spv-broke'}>
                <Icon name={s.check.passed ? 'check' : 'x2'} size={12} />{s.check.text}
              </b>
            </div>
          )}
        </div>
        <Prediction prediction={s.prediction ?? null} reason={s.no_prediction ?? null} />
        <Attempts attempts={s.attempts ?? []} />
        {dismissing ? (
          <div className="spv-dismiss" role="group" aria-label="Dismiss reason">
            <span>Why dismiss it? It uses your answer to stop suggesting things like this.</span>
            <div className="spv-dismiss-row">
              {DISMISS_REASONS.map((r) => (
                <button key={r} type="button" className={`filter-chip${picked === r ? ' active' : ''}`} aria-pressed={picked === r} disabled={lost}
                  onClick={() => { setPicked(r); setDismissing(false); run('dismiss', () => onDismiss(r)) }}>{r}</button>
              ))}
              <button type="button" className="spv-cancel" onClick={() => { setDismissing(false); setFailed(null); setLost(false) }}>Cancel</button>
            </div>
            {lost && <p className="spv-why-not failed" role="alert">Your role can no longer dismiss suggestions.</p>}
          </div>
        ) : applied ? (
          <div className="spv-actions">
            {applied.undoable !== false && canUndo && (
              <button type="button" className="btn ghost" disabled={busy === 'undo' || back.asking} onClick={() => back.ask(() => run('undo', onUndo))}>
                {busy === 'undo' ? 'Undoing…' : back.asking ? 'Checking…' : back.preview ? 'Undo anyway' : 'Undo'}
              </button>
            )}
            {applied.undoable !== false && canUndo && back.preview && busy !== 'undo' && (
              <button type="button" className="spv-cancel" onClick={back.cancel}>Cancel</button>
            )}
            <span className="spv-applied" role="status">
              {failed === 'undo'
                ? <span className="spv-failed" role="alert">{lost ? 'Your role can no longer undo it' : "Couldn't undo it"}; <code>{keyWords(s.key)}</code> {isFacts(s.key) ? 'still has the fact read' : isProcedure(s.key) ? `still has ${valueWords(s.key, applied.to)}` : `is still ${applied.to}`}</span>
                : <><Icon name="check" size={13} />Applied · <code>{keyWords(s.key)}</code> {isFacts(s.key) ? 'now answers at run start' : isProcedure(s.key) ? `now has ${valueWords(s.key, applied.to)}` : `is now ${applied.to}`}</>}
            </span>
            {back.preview && <p className={`spv-why-not spv-undo-preview${back.preview.drops ? ' drops' : ''}`} role="status">{back.preview.text}</p>}
          </div>
        ) : (
          <div className="spv-actions">
            {canApply && (
              <button
                type="button"
                className="btn primary"
                disabled={applying || blocked}
                aria-describedby={blocked || failed === 'apply' ? `spv-why-not-${s.id}` : undefined}
                onClick={() => run('apply', onApply)}
              >
                {applying ? 'Applying…' : applyLabel(s)}
              </button>
            )}
            {canDismiss && (
              <button type="button" className="btn ghost" disabled={applying} onClick={() => { setPicked(null); setDismissing(true) }}>{busy === 'dismiss' ? 'Dismissing…' : 'Dismiss…'}</button>
            )}
            <button
              type="button"
              className={`spv-toggle${expanded ? ' open' : ''}`}
              aria-expanded={expanded}
              aria-controls={`spv-ev-${s.id}`}
              onClick={onToggle}
            >
              {expanded ? 'Hide evidence' : 'Show evidence'}<Icon name="chevD" size={13} />
            </button>
            {failed === 'dismiss' ? (
              <p className="spv-why-not failed" role="alert">Couldn't dismiss it; try again.</p>
            ) : failed === 'apply' || (canApply && blocked) ? (
              <p className={`spv-why-not${failed === 'apply' ? ' failed' : ''}`} id={`spv-why-not-${s.id}`} role={failed === 'apply' ? 'alert' : undefined}>
                {failed !== 'apply' ? s.apply.reason : lost ? 'Your role can no longer apply suggestions.' : "Couldn't apply it. The card shows the setting as it is now."}
              </p>
            ) : !canApply && !canDismiss && (
              <p className="spv-why-not">Applying or dismissing needs access to change AI autonomy.</p>
            )}
          </div>
        )}
      </div>
      {expanded && <Evidence s={s} openCase={openCase} />}
    </article>
  )
}

export function HeldCard({ h, onOpenIncident }: { h: HeldSuggestion; onOpenIncident: () => void }) {
  return (
    <article className="spv-card spv-held" aria-label={`Held: ${h.verb} ${keyWords(h.key)}`}>
      <div className="spv-held-text">
        <span className="spv-tags">
          <span className="spv-fn">{FN_LABEL[h.fn]}</span>
          <span className="spv-tag">Held</span>
        </span>
        <span>
          {h.verb} <code>{keyWords(h.key)}</code> {changeWords(h.key, h.from, h.to)} waits while this Medic incident is open:{' '}
          <span className="spv-strong">{h.incident.title}</span> · firing {since(h.incident.firing_since)}
        </span>
      </div>
      <button type="button" className="spv-link spv-link-strong" onClick={onOpenIncident}>View on Medic<Icon name="chevR" size={12} /></button>
    </article>
  )
}

/** A change that read worse and was undone, held until the Vigil version or the function's model differs. No Apply, no Dismiss. */
export function HeldBackCard({ h }: { h: HeldBackSuggestion }) {
  return (
    <article className="spv-card spv-held spv-held-back" aria-label={`Held back: ${h.verb} ${keyWords(h.key)}`}>
      <div className="spv-held-text">
        <span className="spv-tags">
          <span className="spv-fn">{FN_LABEL[h.fn]}</span>
          <span className="spv-tag fair">Held back</span>
          {h.found_at && <span className="spv-quiet" title={utcDayClock(h.found_at) ?? undefined}>Found again {ago(h.found_at)}{h.check_name ? ` by the ${partWord(h.check_name)}` : ''}</span>}
        </span>
        <span>{h.verb} <code>{keyWords(h.key)}</code> {changeWords(h.key, h.from, h.to)}</span>
        <p className="spv-why">{h.held_because}</p>
        <Attempts attempts={h.attempts ?? (h.attempt ? [h.attempt] : [])} marked={h.attempt?.id} />
        <div className="spv-fact spv-releases"><span>What releases it</span><b>{h.releases}</b></div>
      </div>
    </article>
  )
}
