import { useEffect, useRef, useState, type ChangeEvent, type FormEvent, type ReactNode } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { utcDayClock } from '../../shared/utc'
import {
  detectionRulesApi, type Engagement, type EngagementCheck, type EngagementCrownJewel, type EngagementDraft,
  type EngagementImport, type EngagementPathFigures, type EngagementResult, type EngagementStep, type EngagementVerdict,
} from '../../services/api'
import { Comparison, LayerMap, Paths, duration, layerName, plural, type Pick } from './CoverageByLayer'

// Engagements (#5396, #5398): an attack Vigil did not start, recorded, its steps imported, its result read.
// Every check, count and verdict is the server's; the form asks POST /engagements/check before saving.

const MAX_STEPS_PER_POST = 2000 // the server's per-post limit
const PAGE = 100
const VERDICT: Record<EngagementVerdict, string> = { rule: 'Rule', loglm: 'LogLM', both: 'Rule and LogLM', missed: 'Missed', unknown: 'Unknown' }
const VERDICT_COUNT: Record<EngagementVerdict, string> = { rule: 'caught by a rule', loglm: 'by LogLM', both: 'by a rule and LogLM', missed: 'missed', unknown: 'unknown' }
const ASIDE: Record<string, string> = { time: 'no time', window: 'outside the window', scope: 'outside the scope', technique: 'not an ATT&CK id' }
type Field = keyof EngagementCheck['errors']

/** "Jun 15, 2026 · 14:22", UTC (DESIGN.md §2). */
const when = (iso: string | null | undefined) => utcDayClock(iso) ?? '—'
const lines = (text: string) => text.split(/[\n,]+/).map((t) => t.trim()).filter(Boolean)
// Times are typed as UTC, 24-hour (DESIGN.md §2); the server reads a time with no zone as UTC and says why it refuses one.
const toInput = (iso: string) => iso.slice(0, 16).replace('T', ' ')
const fromInput = (value: string) => value.trim()

interface Form { name: string; start: string; end: string; scope: string; hosts: string; attacker: string }
const EMPTY: Form = { name: '', start: '', end: '', scope: '', hosts: '', attacker: '' }
const draftOf = (f: Form): EngagementDraft => ({
  name: f.name, start: fromInput(f.start), end: fromInput(f.end), scope: lines(f.scope), emulation_hosts: lines(f.hosts), attacker: lines(f.attacker),
})
const formOf = (e: Engagement): Form => ({ name: e.name, start: toInput(e.start), end: toInput(e.end), scope: e.scope.join('\n'), hosts: '', attacker: e.attacker.join('\n') })

const REFUSED_READ = 'your role can’t read detection rules.'
const REFUSED = `Engagements are not shown: ${REFUSED_READ}`

export default function Engagements() {
  const { can } = useAuth()
  // Recording checks the draft and then saves it: both routes must be allowed.
  const check = can('post /api/detection-rules/engagements/check')
  const mayRecord = check && can('post /api/detection-rules/engagements')
  const may = {
    change: check && can('patch /api/detection-rules/engagements/{engagement_id}'),
    end: can('post /api/detection-rules/engagements/{engagement_id}/end'),
    steps: can('post /api/detection-rules/engagements/{engagement_id}/steps'),
  }
  const [params, setParams] = useSearchParams()
  const picked = params.get('engagement')
  const pick = (id: string | null) => setParams((now) => {
    const next = new URLSearchParams(now)
    if (id) next.set('engagement', id)
    else next.delete('engagement')
    return next
  })
  const [list, setList] = useState<Engagement[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  // The form: a new engagement, or a change to the picked one.
  const [editing, setEditing] = useState<'new' | Engagement | null>(null)
  const [saved, setSaved] = useState<string | null>(null)
  const [tick, setTick] = useState(0)
  const reload = () => setTick((t) => t + 1)

  useEffect(() => {
    detectionRulesApi.engagements()
      .then((res) => { setList(res.data.engagements); setError(null) })
      .catch((e) => setError(refusalOf(e) === 'permission' ? REFUSED : errorText(e, 'The engagements did not load.')))
  }, [tick])

  return (
    <div className="de-lay de-eng" data-testid="engagements">
      <div className="de-lay-scope">
        <span className="de-note">An engagement records an attack Vigil did not start: its window, scope and attacker, then the attacker’s own steps, scored against what each layer raised. It authorizes nothing.</span>
        {mayRecord && !editing && <button type="button" className="btn primary" onClick={() => { setSaved(null); setEditing('new') }}>Record an engagement</button>}
      </div>
      {saved && <p className="de-lay-msg" role="status">{saved}</p>}
      {/* an open form stays when a refusal takes the control away, so what was typed is kept */}
      {editing && (
        <EngagementForm
          key={editing === 'new' ? 'new' : `change-${editing.engagement_id}`}
          current={editing === 'new' ? null : editing}
          onCancel={() => setEditing(null)}
          onSaved={(e, jewels, verb) => {
            setEditing(null)
            setSaved(`${verb} “${e.name}”.${jewels.length ? ` Its scope touches ${plural(jewels.length, 'crown jewel')}: ${jewels.map((j) => j.name).join(', ')}.` : ''}`)
            pick(e.engagement_id)
            reload()
          }}
        />
      )}
      {error === REFUSED ? <p className="de-note" role="status">{REFUSED}</p>
        : error && <p className="de-lay-err" role="alert">{error} <button type="button" className="x1-link" onClick={reload}>Retry</button></p>}
      {list && list.length === 0 && <p className="de-note">No engagement recorded yet.</p>}
      {list && list.length > 0 && <EngagementList list={list} picked={picked} onPick={pick} />}
      {picked && (
        <EngagementView
          key={picked} id={picked} tick={tick} others={(list ?? []).filter((e) => e.engagement_id !== picked)} may={may}
          onChange={(e) => { setSaved(null); setEditing(e) }} onChanged={reload}
        />
      )}
    </div>
  )
}

function EngagementList({ list, picked, onPick }: { list: Engagement[]; picked: string | null; onPick: (id: string | null) => void }) {
  return (
    <div className="de-eng-wrap">
      <table className="de-eng-table" aria-label="Engagements">
        <thead><tr><th>Name</th><th>Window (UTC)</th><th>Scope</th><th>Steps kept</th><th>Set aside</th><th>State</th></tr></thead>
        <tbody>
          {list.map((e) => {
            const on = e.engagement_id === picked
            return (
              <tr key={e.engagement_id} className={on ? 'on' : undefined}>
                <td className="de-eng-name">
                  <button type="button" className="de-eng-pick" aria-pressed={on} onClick={() => onPick(on ? null : e.engagement_id)}>{e.name}</button>
                </td>
                <td className="x1-mono">{when(e.start)} → {when(e.end)}</td>
                <td className="de-eng-nw">{plural(e.scope.length, 'selector')}</td>
                <td className="x1-mono">{e.steps?.kept ?? 0}</td>
                <td className="x1-mono">{e.steps?.set_aside ?? 0}</td>
                <td className="de-eng-nw">{e.ended_at ? <span className="x1-muted">Ended {when(e.ended_at)}</span> : 'Open'}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

/** Record or change: each field shows the server's refusal before saving, and the crown jewels its scope touches. */
function EngagementForm({ current, onCancel, onSaved }: {
  current: Engagement | null; onCancel: () => void; onSaved: (e: Engagement, jewels: EngagementCrownJewel[], verb: string) => void
}) {
  const [form, setForm] = useState<Form>(current ? formOf(current) : EMPTY)
  const [touched, setTouched] = useState<Set<Field>>(() => new Set(current ? ['name', 'start', 'end', 'scope', 'attacker'] : []))
  const [check, setCheck] = useState<EngagementCheck | null>(null)
  const [checkError, setCheckError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const asked = useRef(0)
  const { refreshUser } = useAuth()
  const [refused, setRefused] = useState(false)
  // A missing permission re-reads who the person is, and the form keeps what was typed.
  const failed = (x: unknown, fallback: string) => {
    if (refusalOf(x) !== 'permission') return errorText(x, fallback)
    if (!refused) void refreshUser()
    setRefused(true)
    return current ? 'Your role can no longer change engagements.' : 'Your role can no longer record engagements.'
  }

  // The server reads the draft as recording would, a moment after the last keystroke; only the newest answer counts.
  useEffect(() => {
    const n = ++asked.current
    if (refused) return // refused once: no more checks until the form is opened again
    const t = setTimeout(() => {
      detectionRulesApi.checkEngagement(draftOf(form))
        .then((res) => { if (n === asked.current) { setCheck(res.data); setCheckError(null) } })
        .catch((e) => { if (n === asked.current) { setCheck(null); setCheckError(failed(e, 'The draft could not be checked.')) } })
    }, 350)
    return () => clearTimeout(t)
    // failed only re-reads the person and sets local state
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [form])

  const set = (k: keyof Form, f: Field) => (e: ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    setForm({ ...form, [k]: e.target.value })
    setTouched((s) => new Set(s).add(f))
  }
  const err = (f: Field) => (touched.has(f) ? check?.errors[f] : undefined)
  // The server names an emulation host's refusal under scope, as "host '…' is not listed…": shown by that field.
  const hostErr = form.hosts.trim() && /^host '/.test(err('scope') ?? '') ? err('scope') : undefined
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setTouched(new Set(['name', 'start', 'end', 'scope', 'attacker']))
    if (busy) return
    setBusy(true)
    setError(null)
    const draft = draftOf(form)
    try {
      // The debounced check may lag the last keystroke: ask again for exactly what is saved.
      asked.current++
      const checked = (await detectionRulesApi.checkEngagement(draft)).data
      setCheck(checked)
      setCheckError(null)
      if (!checked.ok) return
      if (current) {
        // Only what was edited, so an untouched window or scope is not re-sorted.
        const was = draftOf(formOf(current))
        const changed = Object.fromEntries(Object.entries(draft).filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(was[k as keyof EngagementDraft])))
        if (!Object.keys(changed).length) { onCancel(); return }
        const r = (await detectionRulesApi.changeEngagement(current.engagement_id, changed)).data
        onSaved(r.engagement, r.crown_jewels, 'Saved')
      } else {
        const r = (await detectionRulesApi.recordEngagement(draft)).data
        onSaved(r.engagement, r.crown_jewels, 'Recorded')
      }
    } catch (x) {
      setError(failed(x, 'It was not saved.'))
    } finally {
      setBusy(false)
    }
  }
  const jewels = check?.crown_jewels ?? []
  const row = (f: Field | 'hosts', label: string, input: ReactNode, hint?: string) => {
    const e = f === 'hosts' ? hostErr : f === 'scope' && hostErr ? undefined : err(f)
    return (
      <label className="de-eng-field">
        <span className="de-eng-label">{label}</span>
        {input}
        {e ? <span className="de-x-err" role="alert">{e}</span> : hint && <span className="de-note">{hint}</span>}
      </label>
    )
  }
  return (
    <form className="de-cov-detail de-eng-form" onSubmit={(e) => void submit(e)} aria-label={current ? 'Change the engagement' : 'Record an engagement'}>
      <b>{current ? `Change “${current.name}”` : 'Record an engagement'}</b>
      <div className="de-eng-grid">
        {row('name', 'Name', <input className="de-x-in" value={form.name} onChange={set('name', 'name')} aria-invalid={!!err('name')} />)}
        {row('start', 'Start (UTC)', <input className="de-x-in mono" value={form.start} onChange={set('start', 'start')} placeholder="2026-11-29 14:00" aria-invalid={!!err('start')} />, 'YYYY-MM-DD HH:MM, UTC.')}
        {row('end', 'End (UTC)', <input className="de-x-in mono" value={form.end} onChange={set('end', 'end')} placeholder="2026-11-30 18:00" aria-invalid={!!err('end')} />, 'YYYY-MM-DD HH:MM, UTC.')}
        {row('scope', 'Scope selectors', <textarea className="de-x-in mono de-eng-area" value={form.scope} onChange={set('scope', 'scope')} placeholder={'cidr:10.20.0.0/16\nhost:web-01'} aria-invalid={!!err('scope') && !hostErr} />, 'One per line: cidr:, or an Entity Key such as host:web-01.')}
        {row('hosts', 'Emulation hosts to add to the scope', <input className="de-x-in mono" value={form.hosts} onChange={set('hosts', 'scope')} placeholder="Listed hosts, comma separated" aria-invalid={!!hostErr} />, 'Each adds its host: key and its listed addresses.')}
        {row('attacker', 'Attacker addresses or hosts', <textarea className="de-x-in mono de-eng-area" value={form.attacker} onChange={set('attacker', 'attacker')} placeholder={'203.0.113.7\nredteam-box'} aria-invalid={!!err('attacker')} />, 'Where the attacker runs from; one per line.')}
      </div>
      {checkError && <span className="de-x-err">{checkError}</span>}
      {check?.scope && (
        <div data-testid="engagement-crown-jewels">
          {jewels.length === 0
            ? <span className="x1-muted">Its scope touches no declared crown jewel.</span>
            : (
              <>
                <span>In scope: {plural(jewels.length, 'declared crown jewel')}. {current ? 'Saving' : 'Recording'} is not refused for {jewels.length === 1 ? 'it' : 'them'}.</span>
                <ul className="de-lay-runs">
                  {jewels.map((j, i) => (
                    <li key={i}><b>{j.name}</b> through <span className="x1-mono">{j.selector}</span>{j.zone ? ` · zone ${j.zone}` : ''}{j.why ? ` · ${j.why}` : ''}</li>
                  ))}
                </ul>
              </>
            )}
        </div>
      )}
      {error && <span className="de-x-err" role="alert">{error}</span>}
      <div className="de-eng-actions">
        <button type="submit" className="btn primary" disabled={busy || !check || refused}>{busy ? 'Saving…' : current ? 'Save' : 'Record'}</button>
        <button type="button" className="btn ghost" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  )
}

/** One engagement: its record, the write actions, the import, and the result. */
function EngagementView({ id, tick, others, may, onChange, onChanged }: {
  id: string; tick: number; others: Engagement[]; may: { change: boolean; end: boolean; steps: boolean }; onChange: (e: Engagement) => void; onChanged: () => void
}) {
  const { refreshUser } = useAuth()
  const [data, setData] = useState<EngagementResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [offset, setOffset] = useState(0)
  const [verdict, setVerdict] = useState<EngagementVerdict | ''>('')
  const [compareTo, setCompareTo] = useState('')
  const [sel, setSel] = useState<Pick | null>(null)
  const [onlyBy, setOnlyBy] = useState<string | null>(null)
  const [ending, setEnding] = useState(false)
  const [endError, setEndError] = useState<string | null>(null)

  useEffect(() => {
    let live = true
    setBusy(true)
    detectionRulesApi.engagement(id, { offset, limit: PAGE, ...(verdict ? { verdict } : {}), ...(compareTo ? { compare_to: compareTo } : {}) })
      .then((res) => { if (live) { setData(res.data); setError(null) } })
      .catch((e) => { if (live) setError(refusalOf(e) === 'permission' ? `Its result is not shown: ${REFUSED_READ}` : errorText(e, 'Its result did not load.')) })
      .finally(() => { if (live) setBusy(false) })
    return () => { live = false }
  }, [id, offset, verdict, compareTo, tick])

  if (!data) {
    return error ? <p className="de-lay-err" role="alert">{error}</p> : <p className="de-note" role="status">Reading its result…</p>
  }
  const e = data.engagement
  const open = !e.ended_at
  const s = data.steps
  const end = () => {
    setEnding(true)
    setEndError(null)
    detectionRulesApi.endEngagement(e.engagement_id).then(onChanged)
      .catch((x) => {
        if (refusalOf(x) !== 'permission') return setEndError(errorText(x, 'It was not ended.'))
        void refreshUser()
        setEndError('Your role can no longer end engagements.')
      })
      .finally(() => setEnding(false))
  }
  const paths = data.paths.filter((p) => p.steps.length)
  return (
    <section className="de-eng-view" aria-label={`Engagement ${e.name}`} data-testid="engagement-result">
      <div className="de-cov-detail">
        <div className="de-cov-detail-head">
          <b>{e.name} · {open ? 'Open' : `Ended ${when(e.ended_at)} by ${e.ended_by ?? 'someone'}`}</b>
          {(may.change || (open && may.end)) && (
            <span className="de-eng-actions">
              {may.change && <button type="button" className="btn ghost" onClick={() => onChange(e)}>Change</button>}
              {open && may.end && <button type="button" className="btn ghost" disabled={ending} onClick={end}>{ending ? 'Ending…' : 'End now'}</button>}
            </span>
          )}
        </div>
        <span className="x1-mono">{when(e.start)} → {when(e.end)} (UTC)</span>
        <span>Scope: <span className="x1-mono">{e.scope.join(', ')}</span></span>
        <span>Attacker: {e.attacker.length ? <span className="x1-mono">{e.attacker.join(', ')}</span> : <span className="x1-muted">none declared</span>}</span>
        <span className="x1-muted">Recorded by {e.recorded_by} · {when(e.created_at)}</span>
        {endError && <span className="de-x-err" role="alert">{endError}</span>}
        <StepImport allowed={may.steps} id={e.engagement_id} onImported={onChanged} />
      </div>
      {error && <p className="de-lay-err" role="alert">{error}</p>}

      <div className="de-lay-measures" role="group" aria-label="Steps by verdict">
        <span><b>{s.kept}</b> steps kept</span>
        {(Object.keys(VERDICT) as EngagementVerdict[]).map((v) => <span key={v}><b>{s.by_verdict[v] ?? 0}</b> {VERDICT_COUNT[v]}</span>)}
        <span><b>{s.no_technique}</b> with no technique</span>
        <span><b>{data.set_aside.total}</b> set aside</span>
        <span className="de-note" role="status">{busy ? 'Reading…' : ''}</span>
      </div>
      {Object.keys(s.unknown_by_reason).length > 0 && (
        <div className="de-lay-msg">Not scored, unknown:
          <ul className="de-lay-runs">{Object.entries(s.unknown_by_reason).map(([r, n]) => <li key={r}><b>{n}</b> · {r}</li>)}</ul>
        </div>
      )}
      {open && <Raised raised={data.raised} />}
      {paths.length > 0 && <Paths paths={paths} own />}
      <SetAsideSteps aside={data.set_aside} />

      <Steps s={s} verdict={verdict} onVerdict={(v) => { setVerdict(v); setOffset(0) }} onOffset={setOffset} />

      <h3 className="de-eng-h">By layer, over its own techniques</h3>
      {data.by_layer.techniques
        ? <LayerMap data={data.by_layer} picked={null} sel={sel} onSelect={setSel} onlyBy={onlyBy} onOnlyBy={setOnlyBy}
            footer={<p className="de-note">States are the server’s, from this engagement’s stored verdicts. Steps with no technique credit no row.</p>} />
        : <p className="de-note">{data.by_layer.note ?? 'No technique was scored, so there is no map.'}</p>}

      {others.length > 0 && (
        <label className="de-lay-compare">
          <span className="x1-muted">Compare with</span>
          <select className="de-x-in" value={compareTo} onChange={(ev) => setCompareTo(ev.target.value)}>
            <option value="">Pick an engagement</option>
            {others.map((o) => <option key={o.engagement_id} value={o.engagement_id}>{o.name} · {when(o.start)}</option>)}
          </select>
        </label>
      )}
      {data.comparison && <EngagementComparison c={data.comparison} name={e.name} />}
    </section>
  )
}

/** Read the file here, then post it in parts at or under the server's limit, summing what each answer counts. */
function StepImport({ allowed, id, onImported }: { allowed: boolean; id: string; onImported: () => void }) {
  const { refreshUser } = useAuth()
  const [state, setState] = useState<{ progress?: string; totals?: EngagementImport; posts?: number; error?: string } | null>(null)
  const input = useRef<HTMLInputElement>(null)
  const read = async (file: File) => {
    let steps: unknown
    try {
      const body = JSON.parse(await file.text())
      steps = Array.isArray(body) ? body : body?.steps
    } catch (x) {
      setState({ error: `${file.name} is not JSON: ${(x as Error).message}` })
      return
    }
    if (!Array.isArray(steps)) { setState({ error: `${file.name} holds neither a list of steps nor {"steps": [...]}.` }); return }
    const parts = Math.max(1, Math.ceil(steps.length / MAX_STEPS_PER_POST))
    const totals: EngagementImport = { posted: 0, taken: 0, set_aside: 0, refused: 0, replaced: 0, duplicates_in_post: 0, refusals: [], steps_stored: 0 }
    for (let i = 0; i < parts; i++) {
      setState({ progress: `Posting part ${i + 1} of ${parts}…`, totals, posts: i })
      const chunk = steps.slice(i * MAX_STEPS_PER_POST, (i + 1) * MAX_STEPS_PER_POST)
      try {
        const r = (await detectionRulesApi.importEngagementSteps(id, chunk)).data
        for (const k of ['posted', 'taken', 'set_aside', 'refused', 'replaced', 'duplicates_in_post'] as const) totals[k] += r[k]
        // Refusal indexes are into the post: shift them into the file.
        totals.refusals.push(...r.refusals.map((f) => ({ ...f, index: f.index + i * MAX_STEPS_PER_POST })))
        totals.steps_stored = r.steps_stored
      } catch (x) {
        const denied = refusalOf(x) === 'permission'
        if (denied) void refreshUser()
        setState({ totals, posts: i, error: `Part ${i + 1} of ${parts} was refused: ${denied ? 'your role can no longer import engagement steps.' : errorText(x, 'the post failed.')}` })
        if (i) onImported()
        return
      }
    }
    setState({ totals, posts: parts })
    onImported()
  }
  const t = state?.totals
  // Hidden unless the import route is allowed; a refusal's line stays once said.
  if (!allowed && !state?.error) return null
  return (
    <div className="de-eng-import">
      <span className="de-eng-actions">
        <button type="button" className="btn ghost" disabled={!!state?.progress} onClick={() => input.current?.click()}>Import steps…</button>
        <span className="de-note">A JSON file: a list of steps, or {'{"steps": [...]}'}; sent {MAX_STEPS_PER_POST.toLocaleString()} per post.</span>
      </span>
      <input
        ref={input} type="file" accept=".json,application/json" hidden aria-label="Steps file"
        onChange={(ev) => { const f = ev.target.files?.[0]; ev.target.value = ''; if (f) void read(f) }}
      />
      {state?.progress && <span className="de-note" role="status">{state.progress}</span>}
      {t && !state?.progress && (state?.posts ?? 0) > 0 && (
        <span role="status" data-testid="engagement-import-totals">
          Across {plural(state!.posts!, 'post')}: <b>{t.taken}</b> taken · <b>{t.set_aside}</b> set aside · <b>{t.refused}</b> refused
          {t.replaced > 0 && <> · {t.replaced} replaced a stored step</>}{t.duplicates_in_post > 0 && <> · {t.duplicates_in_post} repeated in a post</>} · {t.steps_stored.toLocaleString()} stored in all
        </span>
      )}
      {state?.error && <span className="de-x-err" role="alert">{state.error}</span>}
      {t && t.refusals.length > 0 && (
        <details className="de-eng-details">
          <summary>Refused steps · {t.refused}{t.refusals.length < t.refused ? `, the first ${t.refusals.length} of each post shown` : ''}</summary>
          <ul className="de-lay-runs">
            {t.refusals.map((f) => <li key={f.index}>Step {f.index + 1}{f.id ? ` (${f.id})` : ''}: {f.reason}</li>)}
          </ul>
        </details>
      )}
    </div>
  )
}

/** The "during" view: what each layer raised in the window naming an in-scope entity or an attacker address. */
function Raised({ raised }: { raised: EngagementResult['raised'] }) {
  const sources = Object.entries(raised.by_data_source)
  return (
    <div className="de-lay-msg" data-testid="engagement-raised">
      While it is open, raised in its scope so far{raised.read ? ` (of ${plural(raised.read, 'finding')} in the window)` : ''}:
      {sources.length === 0
        ? <span className="x1-muted"> nothing yet.</span>
        : <div className="de-lay-measures">{sources.map(([src, n]) => <span key={src}><b>{n}</b> {src}</span>)}</div>}
      {raised.newest.length > 0 && (
        <div className="x1-muted">Newest: <span className="x1-mono">{raised.newest.map((f) => f.finding_id).join(', ')}</span></div>
      )}
      {raised.note && <div className="x1-muted">{raised.note}</div>}
    </div>
  )
}

const ASIDE_SHOWN = 8

function SetAsideSteps({ aside }: { aside: EngagementResult['set_aside'] }) {
  const [all, setAll] = useState(false)
  if (!aside.total) return null
  const shown = all ? aside.steps : aside.steps.slice(0, ASIDE_SHOWN)
  return (
    <div className="de-lay-msg" data-testid="engagement-set-aside">
      Set aside, never scored · {Object.entries(aside.by_kind).map(([k, n]) => `${n} ${ASIDE[k] ?? k}`).join(' · ')}
      <ul className="de-lay-runs">
        {shown.map((st) => (
          <li key={st.key}>
            <span className="x1-mono">{st.technique_id ?? 'no technique'}</span>{st.hostname ? ` on ${st.hostname}` : ''}{st.address ? ` (${st.address})` : ''}{st.subject ? ` against ${st.subject}` : ''}: {st.reason}
          </li>
        ))}
      </ul>
      {shown.length < aside.steps.length && <button type="button" className="x1-link" onClick={() => setAll(true)}>Show {aside.steps.length - shown.length} more</button>}
      {all && aside.steps.length < aside.total && <span className="x1-muted"> The server lists the first {aside.steps.length} of {aside.total}.</span>}
    </div>
  )
}

/** A step's citations; with no technique they are cited, not credited. */
function Cites({ st }: { st: EngagementStep }) {
  const c = st.citations ?? []
  if (!c.length) return <span className="x1-muted">none</span>
  const ids = c.map((x) => `${x.finding_id ?? ''}${x.data_source ? ` (${x.data_source})` : ''}`).join(', ')
  return st.technique_coverage
    ? <span title={st.technique_coverage}><span className="x1-muted">Cited, not credited: </span><span className="x1-mono">{ids}</span></span>
    : <span className="x1-mono">{ids}</span>
}

function Steps({ s, verdict, onVerdict, onOffset }: {
  s: EngagementResult['steps']; verdict: EngagementVerdict | ''; onVerdict: (v: EngagementVerdict | '') => void; onOffset: (n: number) => void
}) {
  const total = verdict ? s.by_verdict[verdict] ?? 0 : s.kept
  return (
    <div className="de-eng-steps">
      <div className="de-lay-scope">
        <h3 className="de-eng-h">Steps</h3>
        <div className="de-cov-lens" role="group" aria-label="Steps by verdict">
          <button type="button" className={`de-cov-lens-b${verdict === '' ? ' on' : ''}`} aria-pressed={verdict === ''} onClick={() => onVerdict('')}>All · {s.kept}</button>
          {(Object.keys(VERDICT) as EngagementVerdict[]).map((v) => (
            <button key={v} type="button" className={`de-cov-lens-b${verdict === v ? ' on' : ''}`} aria-pressed={verdict === v} disabled={!s.by_verdict[v]} onClick={() => onVerdict(v)}>
              {VERDICT[v]} · {s.by_verdict[v] ?? 0}
            </button>
          ))}
        </div>
      </div>
      {s.page.length === 0
        ? <p className="de-note">No kept step{verdict ? ' with this verdict' : ''}.</p>
        : (
          <div className="de-eng-wrap">
            <table className="de-eng-table" aria-label="Steps">
              <thead><tr><th>Technique</th><th>Host, address or subject</th><th>Started (UTC)</th><th>Campaign</th><th>Verdict</th><th>Citations</th></tr></thead>
              <tbody>
                {s.page.map((st) => (
                  <tr key={st.key}>
                    <td className="x1-mono">{st.technique_id ?? <span className="x1-muted" title={st.technique_coverage}>no technique</span>}</td>
                    <td className="x1-mono">{[st.hostname, st.address, st.subject].filter(Boolean).join(' · ') || '—'}</td>
                    <td className="x1-mono">{when(st.started_at)}</td>
                    <td className="x1-mono">{st.campaign ?? '—'}</td>
                    <td className={`de-eng-v ${st.verdict ?? ''}`}>
                      {st.verdict ? VERDICT[st.verdict] : '—'}{st.reason && <div className="de-note de-eng-prose">{st.reason}</div>}
                    </td>
                    <td className="de-eng-prose"><Cites st={st} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      {total > s.limit && (
        <div className="de-eng-actions">
          <button type="button" className="btn ghost" disabled={s.offset === 0} onClick={() => onOffset(Math.max(0, s.offset - s.limit))}>Previous</button>
          <span className="de-note">{s.offset + 1}–{Math.min(s.offset + s.limit, total)} of {total}</span>
          <button type="button" className="btn ghost" disabled={s.offset + s.limit >= total} onClick={() => onOffset(s.offset + s.limit)}>Next</button>
        </div>
      )}
    </div>
  )
}

const figure = (p: EngagementPathFigures) =>
  `${p.campaign ?? 'no campaign'}: ${plural(p.steps, 'step')}, ${p.seen ? `first seen after ${plural(p.depth ?? 0, 'unseen step')} by ${p.first_layers.map(layerName).join(', ')}${p.seconds_to_first !== null ? `, ${duration(p.seconds_to_first)} to first credit` : ''}` : 'unseen'}`

/** Two engagements read side by side: always the scope line, then the cells, then each side's paths. */
function EngagementComparison({ c, name }: { c: NonNullable<EngagementResult['comparison']>; name: string }) {
  const sides = (
    <div className="de-eng-sides">
      {([[name, c.paths.this], [c.compared_to.name, c.paths.compared_to]] as const).map(([n, ps]) => (
        <div key={n}>
          <span className="x1-muted">{n} · {plural(ps.length, 'path')}</span>
          <ul className="de-lay-runs">{ps.map((p, i) => <li key={i}>{figure(p)}</li>)}</ul>
        </div>
      ))}
    </div>
  )
  const scope = <span className={c.scopes_equal ? undefined : 'de-eng-differ'} data-testid="engagement-scope-line">{c.scope}</span>
  const title = <>“{name}” against “{c.compared_to.name}” · {when(c.compared_to.start)}</>
  if (!c.counts || !c.moves) {
    return <div className="de-cov-detail" data-testid="engagement-comparison"><b>{title}</b>{scope}<span className="x1-muted">No technique was scored here, so no cell is compared.</span>{sides}</div>
  }
  return (
    <div data-testid="engagement-comparison">
      <Comparison title={title} counts={c.counts} moves={c.moves} after={sides}>{scope}</Comparison>
    </div>
  )
}
