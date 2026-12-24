import { useEffect, useState, type FormEvent } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { utcDayClock } from '../../shared/utc'
import { detectionRulesApi, type KeptCheck, type KeptEvent } from '../../services/api'

interface RuleException {
  exception_id: number
  match: Record<string, unknown>
  note: string
  created_by: string | null
  created_at: string | null
  removed_at: string | null
  removed_by: string | null
  removal_reason: string | null
  /** Matches per UTC day, as Vigil's runner counted them (the last 14 days). */
  days: Record<string, number>
  /** The runner's last run that fetched rows: how many, how many this dropped, and which match fields none carried. */
  seen: { rows: number; matched?: number; missing: string[]; at: string } | null
  /** Its matches on the window's days. */
  silenced: number
  /** Finding ids an agent cited. Null when a person added it, or the copy was not checked. */
  cited_finding_ids: string[] | null
  /** Of those, how many a person currently judges false. Set when cited_finding_ids is a list. */
  cited_false?: number
}

/** The rule's own fires over the days exception matches are counted for. */
interface Window {
  days: number
  since: string
  fired: number
  silenced: number
  hits: number
}

interface Listing {
  handed_off: boolean
  /** What the copy's exceptions dropped together from its last run with rows. */
  seen: { rows: number; matched: number; ids: number[]; at: string } | null
  exceptions: RuleException[]
  window: Window
}

/** The days the runner keeps per-day counts for (rollout.KEEP_DAYS). */
export const KEEP_DAYS = 14

function Match({ match }: { match: Record<string, unknown> }) {
  return (
    <div className="de-x-match">
      {Object.entries(match).map(([f, v]) => <code key={f}>{f} = {String(v)}</code>)}
    </div>
  )
}

/** A match field absent from every row of the last run (a transforming search's input field, say). */
function Missing({ seen }: { seen: RuleException['seen'] }) {
  if (!seen?.missing?.length) return null
  const one = seen.rows === 1
  const verb = seen.missing.length === 1 ? 'was' : 'were'
  return (
    <div className="de-x-miss" title={`Last run with rows: ${utcDayClock(seen.at)}`}>
      {seen.missing.map((f, i) => <span key={f}>{i > 0 && ', '}<code>{f}</code></span>)}{' '}
      {one
        ? `${verb} not in the 1 row this rule's last run fetched, so this exception can't match it.`
        : `${verb} in none of the ${seen.rows.toLocaleString()} rows this rule's last run fetched, so this exception can't match them.`}
    </div>
  )
}

/** A share of the window's hits, as a whole percent; "<1%" rather than a misleading 0. */
function share(part: number, whole: number): string {
  if (!whole || !part) return '0%'
  const pct = (100 * part) / whole
  return pct < 1 ? '<1%' : `${Math.round(pct)}%`
}

/** What the rule did over the exceptions' days: hits, fired and silenced, split in a bar. */
function WindowStrip({ w }: { w: Window }) {
  if (!w.hits) return <p className="de-x-win-none">No hits in the last {w.days} days: nothing fired and no exception matched.</p>
  return (
    <div className="de-x-win">
      <div className="de-x-win-head">Last {w.days} days, the window exceptions are counted in</div>
      <div className="de-x-win-nums">
        <span><b>{w.hits.toLocaleString()}</b> hits</span>
        <span><b>{w.fired.toLocaleString()}</b> fired</span>
        <span><b className="de-x-win-sil">{w.silenced.toLocaleString()}</b> silenced by its current exceptions ({share(w.silenced, w.hits)})</span>
      </div>
      <div className="de-x-win-bar" aria-hidden="true">
        <i className="fired" style={{ width: `${(100 * w.fired) / w.hits}%` }} />
        <i className="sil" style={{ width: `${(100 * w.silenced) / w.hits}%` }} />
      </div>
    </div>
  )
}

/** Every row of a run dropped: the rule raised nothing. A strong hint, not proof (it may all be benign noise). */
function droppedAll(seen: { rows: number; matched?: number } | null): boolean {
  return !!seen && seen.rows > 0 && seen.matched === seen.rows
}

function Silenced({ seen, who }: { seen: { rows: number; at: string }; who: string }) {
  const rows = seen.rows === 1 ? 'the 1 row' : `all ${seen.rows.toLocaleString()} rows`
  return (
    <div className="de-x-miss" title={`Last run with rows: ${utcDayClock(seen.at)}`}>
      {who} {rows} this rule's last run fetched: the rule raised nothing.
    </div>
  )
}

/** Citations an agent stored. A null column shows nothing; an empty list cited none;
 *  a list shows how many a person currently judges false, including zero. */
function Cited({ x }: { x: RuleException }) {
  const ids = x.cited_finding_ids
  if (!Array.isArray(ids)) return null
  if (ids.length === 0) return <span className="de-x-cite">None were cited</span>
  const n = x.cited_false ?? 0
  const label = n === 1 ? 'cited alert a person judges false' : 'cited alerts a person judges false'
  return (
    <span className="de-x-cite" title="Cited alerts a person currently judges false. One later judged real drops out of this count.">
      <b>{n.toLocaleString()}</b> {label}
    </span>
  )
}

/** The hover for an exception's count: its matches on the window's days only. */
function matchedTitle(days: Record<string, number>, since: string): string {
  const entries = Object.entries(days)
    .filter(([d]) => d >= since)
    .sort(([a], [b]) => a.localeCompare(b))
  return (
    'Hits this exception dropped before they became findings, so none of them count as fires.\n\n' +
    (entries.length ? entries.map(([d, v]) => `${d}: ${v}`).join('\n') : 'None counted yet')
  )
}

/** What an exception add or remove answers about the kept events (proof_events.answer). */
interface KeptAnswer { result: 'pass' | 'fail' | 'none'; kept?: number; left?: number; dropped_by?: number[]; reason: string }

const exIds = (ids: number[]) => ids.map((i) => `#${i}`).join(', ')

/** The copy's kept proof events against its exceptions: "N of M left", or what dropped them all. */
function KeptProof({ ruleId, kept, canRead }: { ruleId: number; kept: KeptCheck | undefined; canRead: boolean }) {
  const [events, setEvents] = useState<KeptEvent[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  // A missing key (a version saved before the check) reads as none.
  const none = !kept || kept.result === 'none' || !kept.kept
  const total = kept?.kept ?? 0
  const left = kept?.left ?? 0
  const dropped = kept?.dropped_by ?? []
  const tooLarge = kept?.too_large ?? 0
  let line: string
  if (none) line = 'No kept events'
  else if (left > 0) line = `${n(left)} of ${n(total)} left`
  else {
    const why = []
    if (dropped.length) why.push(`${dropped.length === 1 ? 'exception' : 'exceptions'} ${exIds(dropped)} ${dropped.length === 1 ? 'drops' : 'drop'} them`)
    if (kept?.form_missed) why.push(`the current form no longer matches ${n(kept.form_missed)}`)
    line = `None left${why.length ? ` — ${why.join(' and ')}` : ''}`
  }
  const open = () => {
    if (events || !canRead) return
    detectionRulesApi.keptEvents(ruleId)
      .then((res) => { setEvents(res.data.events); setError(null) })
      .catch((e) => setError(refusalOf(e) === 'permission' ? 'Kept events not shown: your role can’t read them.' : errorText(e, 'Kept events did not load.')))
  }
  const tone = none ? '' : kept?.result === 'fail' ? ' fail' : ' pass'
  return (
    <div className="de-x-kept">
      <div className="de-x-kept-line" title={kept?.checked_at ? `Checked ${utcDayClock(kept.checked_at)}` : undefined}>
        <span className="de-x-kept-h">Proof events</span>
        <b className={`de-x-kept-n${tone}`}>{line}</b>
        {!none && kept?.query_replayed === false && (
          <span className="de-x-kept-q" title="This version was saved without new proof: its query was not run against these events, so they show only what its exceptions drop, not that the query still matches them.">· query not replayed</span>
        )}
        {tooLarge > 0 && <span className="de-x-kept-q">· {n(tooLarge)} too large to keep</span>}
      </div>
      {!none && canRead && (
        <details className="de-x-removed de-x-events" onToggle={(e) => { if ((e.target as HTMLDetailsElement).open) open() }}>
          <summary>Kept events · {n(total)}</summary>
          {error && <span className="de-x-err" role="alert">{error}</span>}
          {!events && !error && <span className="x1-muted">Reading kept events…</span>}
          {events && (
            <ul className="de-x-list">
              {events.map((ev) => (
                <li key={`${ev.siem}:${ev.event_id}`}>
                  <div className="de-x-body">
                    <div className="de-x-by">
                      <code>{ev.event_id}</code> · {ev.siem}{ev.kept_at && ` · kept ${utcDayClock(ev.kept_at)}`} ·{' '}
                      {ev.form_matches === false ? <span className="de-x-ev fail">Current form no longer matches</span>
                        : ev.dropped_by.length ? <span className="de-x-ev fail" title={ev.dropped_by.length > 1 ? `Matched by exceptions ${exIds(ev.dropped_by)}; the first drops it.` : undefined}>Dropped by exception #{ev.dropped_by[0]}</span>
                          : <span className="de-x-ev pass">Left</span>}
                    </div>
                    <pre className="de-raw de-x-doc">{JSON.stringify(ev.document, null, 2)}</pre>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </details>
      )}
    </div>
  )
}

/** What the last add or remove said about the kept events: its warning on a fail. */
function KeptNotice({ answer }: { answer: KeptAnswer }) {
  if (answer.result === 'none') return null
  if (answer.result === 'fail') return <div className="de-x-kept-warn" role="alert">{answer.reason}</div>
  return <div className="de-x-by" role="status">After this change: {answer.reason}.</div>
}

const n = (v: number) => v.toLocaleString()

/** An overlay copy's exceptions: Vigil's runner drops what they match before counting or alerting. */
export default function RuleExceptions({ ruleId, onChanged }: { ruleId: number; onChanged?: () => void }) {
  const { can } = useAuth()
  const mayAdd = can('post /api/detection-rules/rules/{rule_id}/exceptions')
  const mayRemove = can('delete /api/detection-rules/rules/{rule_id}/exceptions/{exception_id}')
  const [data, setData] = useState<Listing | null>(null)
  // refused: the rule read was refused, so the proof line says so rather than vanishing
  const [kept, setKept] = useState<{ check?: KeptCheck; refused?: boolean } | null>(null)
  const [answer, setAnswer] = useState<KeptAnswer | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<number | null>(null)

  const load = () => {
    // The kept check rides on the rule detail; a failed read hides it, not the exceptions.
    detectionRulesApi.rule(ruleId)
      .then((rule) => setKept({ check: rule.data.checks.kept as KeptCheck | undefined }))
      .catch((e) => setKept(refusalOf(e) === 'permission' ? { refused: true } : null))
    return detectionRulesApi.exceptions(ruleId)
      .then((res) => { setData(res.data as Listing); setError(null) })
      .catch((e) => setError(refusalOf(e) === 'permission' ? 'Exceptions not shown: your role can’t read detection rules.' : errorText(e, 'Exceptions did not load.')))
  }
  // An add or remove answers with the kept check's new result: shown as is, then the panel reloads.
  const edited = (res: { data?: { kept?: KeptAnswer } } | null) => {
    setAnswer(res?.data?.kept ?? null)
    onChanged?.() // the row's flags follow the kept check
    return load()
  }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { load() }, [ruleId])

  if (!data) return <div className="de-x">{error ? <span className="de-x-err" role="alert">{error}</span> : <span className="x1-muted">Reading exceptions…</span>}</div>

  const active = data.exceptions.filter((x) => !x.removed_at)
  const removed = data.exceptions.filter((x) => x.removed_at)
  // Exceptions that silenced a run between them, none of them alone; only while all are still active.
  const ids = new Set(active.map((x) => x.exception_id))
  const together = droppedAll(data.seen) && data.seen!.ids.length > 1 && data.seen!.ids.every((i) => ids.has(i))
    && !active.some((x) => droppedAll(x.seen) && x.seen!.at === data.seen!.at)
  return (
    <div className="de-x">
      <div className="de-x-head">
        <b>Exceptions <span>· {active.length} active</span></b>
        {data.handed_off && <span className="de-x-off">Not applied: the SIEM runs this rule</span>}
        {mayAdd && !adding && <button type="button" className="x1-link de-x-add" onClick={() => setAdding(true)}>Add exception</button>}
      </div>
      {error && <span className="de-x-err" role="alert">{error}</span>}
      {answer && <KeptNotice answer={answer} />}
      {kept?.refused ? <p className="de-x-none">Proof events not shown: your role can’t read this rule’s detail.</p>
        : kept && <KeptProof key={kept.check?.checked_at} ruleId={ruleId} kept={kept.check} canRead={can('get /api/detection-rules/rules/{rule_id}/kept-events')} />}
      {!data.handed_off && <WindowStrip w={data.window} />}
      {active.length === 0 && !adding && <p className="de-x-none">No active exceptions. Vigil counts every document this rule matches.</p>}
      {active.length > 0 && (
        <ul className={`de-x-list${data.handed_off ? ' off' : ''}`}>
          {active.map((x) => {
            return (
              <li key={x.exception_id}>
                <div className="de-x-body">
                  <Match match={x.match} />
                  <div className="de-x-note" title={x.note}>{x.note}</div>
                  <div className="de-x-by">Added by {x.created_by ?? 'unknown'}{x.created_at && ` · ${utcDayClock(x.created_at)}`}</div>
                  <Cited x={x} />
                  <Missing seen={x.seen} />
                  {droppedAll(x.seen) && <Silenced seen={x.seen!} who="Dropped" />}
                </div>
                <div className="de-x-side">
                  <span className="de-x-n" title={matchedTitle(x.days, data.window.since)}><b>{x.silenced.toLocaleString()}</b> {x.silenced === 1 ? 'hit' : 'hits'} silenced in {data.window.days}d</span>
                  {data.window.hits > 0 && !data.handed_off && (
                    <span className="de-x-share">{share(x.silenced, data.window.hits)} of this rule’s hits</span>
                  )}
                  {mayRemove && removing !== x.exception_id && (
                    <button type="button" className="x1-link de-x-rm" onClick={() => setRemoving(x.exception_id)}>Remove</button>
                  )}
                </div>
                {removing === x.exception_id && (
                  <RemoveForm ruleId={ruleId} exceptionId={x.exception_id} onDone={(res) => { if (res) edited(res).finally(() => setRemoving(null)); else setRemoving(null) }} />
                )}
              </li>
            )
          })}
        </ul>
      )}
      {together && <Silenced seen={data.seen!} who="Together, these exceptions dropped" />}
      {adding && <AddForm ruleId={ruleId} onDone={(res) => { if (res) edited(res).finally(() => setAdding(false)); else setAdding(false) }} />}
      {removed.length > 0 && (
        <details className="de-x-removed">
          <summary>Removed · {removed.length}</summary>
          <ul className="de-x-list">
            {removed.map((x) => (
              <li key={x.exception_id}>
                <div className="de-x-body">
                  <Match match={x.match} />
                  <div className="de-x-note" title={x.note}>{x.note}</div>
                  <div className="de-x-by">Added by {x.created_by ?? 'unknown'}{x.created_at && ` · ${utcDayClock(x.created_at)}`}</div>
                  <Cited x={x} />
                  <div className="de-x-by" title={x.removal_reason ?? ''}>Removed by {x.removed_by ?? 'unknown'} · {utcDayClock(x.removed_at)} · {x.removal_reason}</div>
                </div>
                <div className="de-x-side">
                  <span className="de-x-n" title={matchedTitle(x.days, data.window.since)}><b>{x.silenced.toLocaleString()}</b> {x.silenced === 1 ? 'hit' : 'hits'} silenced in {data.window.days}d</span>
                </div>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

type Done = (res: { data?: { kept?: KeptAnswer } } | null) => void

function AddForm({ ruleId, onDone }: { ruleId: number; onDone: Done }) {
  const { refreshUser } = useAuth()
  const [refused, setRefused] = useState(false)
  const [pairs, setPairs] = useState<[string, string][]>([['', '']])
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const set = (i: number, k: 0 | 1, v: string) => setPairs((p) => p.map((pair, j) => (j === i ? (k ? [pair[0], v] : [v, pair[1]]) : pair)))

  const submit = (e: FormEvent) => {
    e.preventDefault()
    const match = Object.fromEntries(pairs.filter(([f]) => f.trim()).map(([f, v]) => [f.trim(), v]))
    setBusy(true)
    detectionRulesApi.addException(ruleId, { match, note })
      .then(onDone)
      .catch((err) => {
        // A missing permission re-reads who the person is; the typed match and note stay.
        if (refusalOf(err) === 'permission') { void refreshUser(); setRefused(true); setError('Your role can no longer add exceptions.') }
        else setError(errorText(err, 'The exception was not added.'))
        setBusy(false)
      })
  }

  return (
    <form className="de-x-form" onSubmit={submit}>
      {pairs.map(([f, v], i) => (
        <div key={i} className="de-x-pair">
          <input className="de-x-in mono" aria-label="Field" placeholder="Field, as the rule names it (host.name)" value={f} onChange={(e) => set(i, 0, e.target.value)} />
          <span aria-hidden="true">=</span>
          <input className="de-x-in mono" aria-label="Value" placeholder="Value, or a CIDR for an address" value={v} onChange={(e) => set(i, 1, e.target.value)} />
          {pairs.length > 1 && <button type="button" className="x1-link de-x-rm" aria-label="Remove this pair" onClick={() => setPairs((p) => p.filter((_, j) => j !== i))}>Remove</button>}
        </div>
      ))}
      <button type="button" className="x1-link de-x-more" onClick={() => setPairs((p) => [...p, ['', '']])}>+ Another field (all must match)</button>
      <input className="de-x-in" aria-label="Note" placeholder="Why this is expected here (required)" value={note} onChange={(e) => setNote(e.target.value)} />
      {error && <span className="de-x-err" role="alert">{error}</span>}
      <div className="de-x-actions">
        <button type="submit" className="btn primary de-x-btn" disabled={busy || refused}>{busy ? 'Adding…' : 'Add exception'}</button>
        <button type="button" className="btn ghost de-x-btn" onClick={() => onDone(null)}>Cancel</button>
      </div>
    </form>
  )
}

function RemoveForm({ ruleId, exceptionId, onDone }: { ruleId: number; exceptionId: number; onDone: Done }) {
  const { refreshUser } = useAuth()
  const [refused, setRefused] = useState(false)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    detectionRulesApi.removeException(ruleId, exceptionId, reason)
      .then(onDone)
      .catch((err) => {
        if (refusalOf(err) === 'permission') { void refreshUser(); setRefused(true); setError('Your role can no longer remove exceptions.') }
        else setError(errorText(err, 'The exception was not removed.'))
        setBusy(false)
      })
  }
  return (
    <form className="de-x-form de-x-remove" onSubmit={submit}>
      <input className="de-x-in" aria-label="Reason" placeholder="Why remove it (required)" value={reason} onChange={(e) => setReason(e.target.value)} autoFocus />
      {error && <span className="de-x-err" role="alert">{error}</span>}
      <div className="de-x-actions">
        <button type="submit" className="btn de-x-btn danger" disabled={busy || refused}>{busy ? 'Removing…' : 'Remove exception'}</button>
        <button type="button" className="btn ghost de-x-btn" onClick={() => onDone(null)}>Cancel</button>
      </div>
    </form>
  )
}
