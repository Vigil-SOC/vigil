/* The investigation row's model comparison: pick candidates and replay the
   same person-closed cases and every shipped use case scenario on each, then
   read kept results side by side. Scenarios are a pass/fail list only. The
   figures, differences and old marks are the server's (computed on read);
   there is no score and no suggested model. The assignment saves elsewhere. */
import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  aiConfigApi,
  type AIModelInfo,
  type ComparisonCandidate,
  type ComparisonSchedule,
  type InvestigationReplayResponse,
  type SideBySide,
  type SharedFigures,
  type SharedPart,
  type StatedDifference,
} from '../../services/api'
import { agreementText, falseCloseText } from '../../shared/autonomy'
import { fmtCost } from '../../shared/cost'
import { NotMeasured } from '../../shared/NotMeasured'
import { Select, TextInput } from '../../shared/ui'
import { RESIDENCY_LABEL, type ResidencyClass } from '../../shared/residency'
import { utcDayClock } from '../../shared/utc'
import { useAuth } from '../../contexts/AuthContext'
import { readFailure, useWriteFailure } from './access'
import { heldWord, outcomeOf, scenarioCost, took, written } from '../../shared/useCase'

type Result = InvestigationReplayResponse
type Effort = '' | 'low' | 'medium' | 'high'
export interface Cand { providerId: string; modelId: string; effort: Effort; baseline: boolean }

const POLL_MS = 2_000
const IDLE_TICKS = 15
const LIST_LIMIT = 50
const LIST_SHOWN = 6
const MAX_COMPARED = 8
const MAX_CANDIDATES = 8
const LIVE = ['pending', 'running']
// local first, unknown last (as the issue orders the picker)
const CLASS_ORDER: ResidencyClass[] = ['local_by_address', 'your_cloud', 'hosted', 'unknown']
const EFFORT_OPTIONS = [
  { value: 'default', label: 'Model default' },
  { value: 'low', label: 'Low' },
  { value: 'medium', label: 'Medium' },
  { value: 'high', label: 'High' },
]
const CLOSURE_LABEL: Record<string, string> = {
  resolved: 'Resolved',
  false_positive: 'False positive',
  duplicate: 'Duplicate',
  unable_to_resolve: 'Unable to resolve',
}

const isLive = (r: Result) => LIVE.includes(r.status)
const classLabel = (cls: string | null | undefined) =>
  cls && cls !== 'unknown' && cls in RESIDENCY_LABEL ? RESIDENCY_LABEL[cls as Exclude<ResidencyClass, 'unknown'>] : 'Class not known'
const effortLabel = (e: string | null | undefined) => (e ? e.charAt(0).toUpperCase() + e.slice(1) : 'Model default')
const pickKey = (p: Cand) => `${p.providerId}\u0000${p.modelId}\u0000${p.effort}`

function httpStatus(e: unknown): number | undefined {
  return (e as { response?: { status?: number } })?.response?.status
}

function apiDetail(e: unknown, fallback: string): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' && detail ? detail : fallback
}

function money(usd: number): string {
  const digits = usd !== 0 && Math.abs(usd) < 0.01 ? 4 : 2
  return fmtCost(usd, undefined, digits)
}

/** "4 min 12 s" (DESIGN.md §2). */
function seconds(ms: number): string {
  const s = Math.round(ms / 1000)
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`
}

function perCase(r: Result): string | null {
  const times = r.cases.map((c) => c.duration_ms).filter((d): d is number => typeof d === 'number')
  return times.length ? seconds(times.reduce((a, b) => a + b, 0) / times.length) : null
}

const pct = (x: number) => Math.round(x * 100)
const bounds = (low?: number | null, high?: number | null) => (low != null && high != null ? ` · ${pct(low)}–${pct(high)}%` : '')

/** agreementText's "N reviews · X% agree", with the Wilson bounds. */
function agreementLine(f: Pick<SharedFigures, 'agreed' | 'disagreed' | 'agreement_rate' | 'agreement_wilson_low' | 'agreement_wilson_high'>): string | null {
  const base = agreementText({ agreed: f.agreed, disagreed: f.disagreed, agreement_rate: f.agreement_rate ?? null })
  return base && `${base.text}${bounds(f.agreement_wilson_low, f.agreement_wilson_high)}`
}

function falseCloseLine(f: { false_close_rate?: number | null; replayed: number; false_close_wilson_low?: number | null; false_close_wilson_high?: number | null }): string | null {
  // falseCloseText reads answered / wilson_*; the replay names them replayed / false_close_wilson_*.
  return falseCloseText({
    false_close_rate: f.false_close_rate ?? null,
    answered: f.replayed,
    wilson_low: f.false_close_wilson_low ?? null,
    wilson_high: f.false_close_wilson_high ?? null,
  })
}

function name(r: Result): string {
  return `${r.model_id} · ${effortLabel(r.effort)}`
}

/* ---------------- candidate picker ---------------- */

function Picker({ picks, setPicks, models, classOf, providerName, disabled }: {
  picks: Cand[]
  setPicks: (next: Cand[]) => void
  models: AIModelInfo[]
  classOf: (m: AIModelInfo) => ResidencyClass
  providerName: (providerId: string) => string
  disabled: boolean
}) {
  const ordered = useMemo(
    () =>
      [...models].sort(
        (a, b) =>
          CLASS_ORDER.indexOf(classOf(a)) - CLASS_ORDER.indexOf(classOf(b)) ||
          providerName(a.provider_id).localeCompare(providerName(b.provider_id)) ||
          (a.display_name || a.model_id).localeCompare(b.display_name || b.model_id),
      ),
    [models, classOf, providerName],
  )
  const distinct = new Set(models.map((m) => `${m.provider_id}\u0000${m.model_id}`)).size
  const classOfPick = (p: Cand) => {
    const m = models.find((x) => x.provider_id === p.providerId && x.model_id === p.modelId)
    return m ? classOf(m) : 'unknown'
  }
  const add = (value: string) => {
    const m = ordered[Number(value)]
    if (!m) return
    // a model already picked comes in again at the next free effort
    const used = picks.filter((p) => p.providerId === m.provider_id && p.modelId === m.model_id).map((p) => p.effort)
    const effort = (['', 'low', 'medium', 'high'] as Effort[]).find((e) => !used.includes(e))
    if (effort === undefined) return
    setPicks([...picks, { providerId: m.provider_id, modelId: m.model_id, effort, baseline: false }])
  }
  const set = (i: number, patch: Partial<Cand>) => setPicks(picks.map((p, j) => (j === i ? { ...p, ...patch } : p)))
  const dup = new Set(picks.map(pickKey)).size !== picks.length
  return (
    <>
      {distinct <= 1 && (
        <p className="aim-replay-line">A second model is needed to compare models. Efforts of this model can still be compared.</p>
      )}
      {picks.length > 0 && (
        <ul className="aim-cmp-picks">
          {picks.map((p, i) => (
            <li key={i}>
              <span className="aim-cmp-pick-name">
                <span className="aim-replay-id">{p.modelId}</span>
                {p.baseline && <span className="aim-default-chip">baseline</span>}
                <span className="aim-note">
                  {providerName(p.providerId)} · {classLabel(classOfPick(p))}
                </span>
              </span>
              <span className="aim-cmp-pick-effort">
                <Select
                  label={`Effort for ${p.modelId}`}
                  value={p.effort || 'default'}
                  options={EFFORT_OPTIONS}
                  disabled={disabled}
                  onSelect={(v) => set(i, { effort: v === 'default' ? '' : (v as Effort) })}
                />
              </span>
              <button type="button" className="btn ghost" disabled={disabled} onClick={() => setPicks(picks.filter((_, j) => j !== i))}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      {dup && <p className="aim-replay-reason">A model is picked twice at one effort.</p>}
      {picks.length < MAX_CANDIDATES && ordered.length > 0 && (
        <div className="aim-cmp-add">
          <Select
            label="Add a candidate"
            value=""
            placeholder="Add a candidate"
            searchable
            disabled={disabled}
            options={ordered.map((m, i) => ({
              value: String(i),
              label: `${m.display_name || m.model_id} · ${providerName(m.provider_id)} · ${classLabel(classOf(m))}`,
            }))}
            onSelect={add}
          />
        </div>
      )}
    </>
  )
}

/* ---------------- kept results ---------------- */

// onStop absent: the reader can't stop a comparison, so no Stop
function Status({ r, onStop, stopping }: { r: Result; onStop?: () => void; stopping: boolean }) {
  switch (r.status) {
    case 'pending':
      return <p className="aim-replay-line">Waiting for an earlier candidate in this comparison.</p>
    case 'running':
      return (
        <>
          <p className="aim-replay-line">
            Running · {r.replayed} replayed · {r.skipped} skipped · {r.false_closes} {r.false_closes === 1 ? 'false close' : 'false closes'} · {r.total} total · {r.scenarios.length} {r.scenarios.length === 1 ? 'scenario' : 'scenarios'} · {money(r.cost_usd)}
          </p>
          {r.reason && <p className="aim-replay-line">{r.reason}</p>}
          {onStop && (
            <div className="aim-replay-top">
              <button type="button" className="btn ghost" disabled={stopping} onClick={onStop}>
                {stopping ? 'Stopping…' : 'Stop'}
              </button>
            </div>
          )}
        </>
      )
    case 'failed':
      return <p className="aim-replay-reason">{r.reason || 'Replay failed.'}</p>
    case 'not_run':
      return <p className="aim-replay-line">Not run: {r.reason || 'the comparison ended first'}.</p>
    case 'stopped':
      return (
        <p className="aim-replay-line">
          Stopped after {r.replayed + r.skipped} of {r.total} cases and {r.scenarios.length} {r.scenarios.length === 1 ? 'scenario' : 'scenarios'}{r.reason ? `: ${r.reason}` : ''}. The finished ones are kept.
        </p>
      )
    case 'succeeded':
      return <p className="aim-replay-line">{r.total > 0 ? 'Succeeded' : r.scenarios.length > 0 ? 'Succeeded · on scenarios alone' : 'Succeeded · there were no qualifying cases'}</p>
    default:
      return <p className="aim-replay-line">{r.status}</p>
  }
}

// The side-by-side's rows: one field each, one column per kept result.
const FIELDS: { label: string; cell: (r: Result) => ReactNode }[] = [
  { label: 'Effort', cell: (r) => effortLabel(r.effort) },
  { label: 'Provider', cell: (r) => r.provider_id },
  { label: 'Class', cell: (r) => classLabel(r.provider_class) },
  { label: 'Vigil version', cell: (r) => <span className="aim-replay-id">{r.vigil_version ?? '—'}</span> },
  { label: 'Digest', cell: (r) => <span className="aim-replay-id">{r.model_digest ? r.model_digest.slice(0, 19) : '—'}</span> },
  { label: 'Started', cell: (r) => utcDayClock(r.started_at) },
  { label: 'Started by', cell: (r) => <span className="aim-replay-id">{r.started_by}</span> },
  { label: 'Replayed · skipped', cell: (r) => `${r.replayed} · ${r.skipped} of ${r.total}` },
  { label: 'Agreed · disagreed · abstained', cell: (r) => `${r.agreed} · ${r.disagreed} · ${r.abstained}` },
  { label: 'Agreement', cell: (r) => agreementLine(r) ?? <NotMeasured label="Agreement" /> },
  { label: 'False closes', cell: (r) => falseCloseLine(r) ?? <NotMeasured label="False close" /> },
  { label: 'Cost', cell: (r) => money(r.cost_usd) },
  { label: 'Time per case', cell: (r) => perCase(r) ?? '—' },
  { label: 'Scenarios run', cell: (r) => (r.scenarios_reason ? `${r.scenarios.length} · ${r.scenarios_reason}` : String(r.scenarios.length)) },
]

type ScenarioRow = Result['scenarios'][number]

function ScenarioCell({ s }: { s: ScenarioRow | undefined }) {
  if (!s) return <span className="aim-note">Not run</span>
  const outcome = outcomeOf(s.outcome)
  const facts = [took(s.elapsed_ms), scenarioCost(s)].filter(Boolean).join(' · ')
  return (
    <>
      <span className={`state-pill ${outcome.tone}`}>
        <span className="state-dot" aria-hidden="true" />
        {outcome.word}
      </span>
      {s.reason && <p className="aim-replay-line">{s.reason}</p>}
      {s.expectations.length > 0 && (
        <ul className="aim-replay-cases aim-cmp-expect">
          {s.expectations.map((e, i) => (
            <li key={i} className={e.held || e.mark !== 'must' ? undefined : 'aim-cmp-unheld'}>
              {e.mark === 'must' ? 'Must' : 'Report'}: {written(e)}, {heldWord(!!e.held)}.
            </li>
          ))}
        </ul>
      )}
      {facts && <p className="aim-note">{facts}</p>}
    </>
  )
}

/* Each shipped scenario on each result: outcome and expectations, no score. */
function ScenarioTable({ results }: { results: Result[] }) {
  const ids: string[] = []
  const useCase = new Map<string, string>()
  for (const r of results) {
    for (const s of r.scenarios) {
      if (!s.scenario || ids.includes(s.scenario)) continue
      ids.push(s.scenario)
      if (s.use_case) useCase.set(s.scenario, s.use_case)
    }
  }
  const notes = results.filter((r) => r.cases_note)
  return (
    <>
      <p className="aim-cmp-title">Use case scenarios</p>
      {notes.length > 0 && (
        <p className="aim-replay-line">
          {notes.length === results.length ? notes[0].cases_note : `${notes.map(name).join(', ')}: ${notes[0].cases_note}`}
        </p>
      )}
      {ids.length === 0 ? (
        <p className="aim-replay-line">No scenario has run on these results.</p>
      ) : (
        <div className="table-wrap aim-cmp-wrap">
          <table className="tbl aim-cmp-table">
            <thead>
              <tr>
                <th scope="col">Scenario</th>
                {results.map((r) => (
                  <th key={r.id} scope="col">
                    <span className="aim-replay-id">{name(r)}</span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {ids.map((id) => (
                <tr key={id}>
                  <th scope="row">{useCase.get(id) ?? id}</th>
                  {results.map((r) => (
                    <td key={r.id}>
                      <ScenarioCell s={r.scenarios.find((s) => s.scenario === id)} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

function SideBySideTable({ results, onStop, stopping }: { results: Result[]; onStop?: (r: Result) => void; stopping: boolean }) {
  return (
    <div className="table-wrap aim-cmp-wrap">
      <table className="tbl aim-cmp-table">
        <thead>
          <tr>
            <th scope="col" aria-label="Field" />
            {results.map((r) => (
              <th key={r.id} scope="col">
                <span className="aim-replay-id">{r.model_id}</span>
                {r.baseline && <span className="aim-default-chip">baseline</span>}
                {r.old.length > 0 && <span className="aim-cmp-old">old</span>}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          <tr>
            <th scope="row">Status</th>
            {results.map((r) => (
              <td key={r.id}>
                <Status r={r} onStop={onStop && (() => onStop(r))} stopping={stopping} />
                {r.old.length > 0 && <p className="aim-replay-line">Old: {r.old.join('; ')}.</p>}
              </td>
            ))}
          </tr>
          {FIELDS.map((f) => (
            <tr key={f.label}>
              <th scope="row">{f.label}</th>
              {results.map((r) => (
                <td key={r.id}>{f.cell(r)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/* ---------------- shared-case read ---------------- */

function Difference({ d, label, a, b }: { d: StatedDifference; label: string; a: Result; b: Result }) {
  if (!d.shown) return <p className="aim-replay-line">{label}: no difference shown by this sample ({d.why}).</p>
  const higher = d.higher === a.id ? a : b
  return (
    <p className="aim-replay-line">
      <b>{label} differs:</b> higher on {name(higher)}, and the intervals do not overlap.
    </p>
  )
}

function Part({ part, a, b }: { part: SharedPart; a: Result; b: Result }) {
  const side = (r: Result, f: SharedFigures) => (
    <li>
      <span className="aim-replay-id">{name(r)}</span>
      {' · '}
      {agreementLine(f) ?? 'no scored closes'}
      {' · '}
      {falseCloseLine(f) ?? 'no false-close rate'}
      {' · '}
      {f.abstained} abstained
    </li>
  )
  return (
    <>
      <ul className="aim-replay-cases">
        {side(a, part.a)}
        {side(b, part.b)}
      </ul>
      <Difference d={part.agreement} label="Agreement" a={a} b={b} />
      <Difference d={part.false_close} label="False close" a={a} b={b} />
    </>
  )
}

function Answer({ r, ans }: { r: Result; ans: SideBySide['pairs'][number]['differing'][number]['a'] }) {
  return (
    <p className="aim-replay-line">
      <span className="aim-replay-id">{name(r)}</span>: {ans.disposition ?? 'no answer'} ({ans.outcome ?? 'not counted'})
      {ans.summary ? ` — ${ans.summary}` : ''}
    </p>
  )
}

function Pair({ pair, byId }: { pair: SideBySide['pairs'][number]; byId: Map<number, Result> }) {
  const [workflows, setWorkflows] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const [more, setMore] = useState(false)
  const a = byId.get(pair.a)
  const b = byId.get(pair.b)
  if (!a || !b) return null
  const wfs = Object.entries(pair.by_workflow ?? {})
  const differing = pair.differing ?? []
  const shown = more ? differing : differing.slice(0, LIST_SHOWN)
  return (
    <div className="aim-cmp-pair">
      <p className="aim-replay-line">
        <b>{name(a)}</b> and <b>{name(b)}</b> on {pair.total.shared} shared {pair.total.shared === 1 ? 'case' : 'cases'}
      </p>
      <Part part={pair.total} a={a} b={b} />
      {wfs.length > 0 && (
        <div className="aim-replay-top">
          <button type="button" className="aim-replay-more" aria-expanded={workflows} onClick={() => setWorkflows(!workflows)}>
            {workflows ? 'Hide' : 'By workflow'} ({wfs.length})
          </button>
        </div>
      )}
      {workflows &&
        wfs.map(([wf, part]) => (
          <div key={wf} className="aim-cmp-wf">
            <p className="aim-replay-line">
              <span className="aim-replay-id">{wf}</span> · {part.shared} shared
            </p>
            <Part part={part} a={a} b={b} />
          </div>
        ))}
      <p className="aim-replay-line">
        {differing.length === 0
          ? 'Every shared case got the same disposition.'
          : `${differing.length} shared ${differing.length === 1 ? 'case' : 'cases'} answered differently:`}
      </p>
      {differing.length > 0 && (
        <ul className="aim-replay-cases">
          {shown.map((d) => {
            const isOpen = open === d.case_id
            return (
              <li key={d.case_id}>
                <button type="button" className="aim-cmp-case" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : d.case_id)}>
                  <span className="aim-replay-id">{d.case_id}</span>
                  {' · person closed it '}
                  {d.closure_category ? (CLOSURE_LABEL[d.closure_category] ?? d.closure_category) : 'category not readable'}
                  {' · '}
                  {a.model_id}: {d.a.disposition ?? 'no answer'} · {b.model_id}: {d.b.disposition ?? 'no answer'}
                </button>
                {isOpen && (
                  <div className="aim-cmp-answers">
                    <Answer r={a} ans={d.a} />
                    <Answer r={b} ans={d.b} />
                  </div>
                )}
              </li>
            )
          })}
          {differing.length > shown.length && (
            <li>
              <button type="button" className="aim-replay-more" onClick={() => setMore(true)}>
                +{differing.length - shown.length}
              </button>
            </li>
          )}
        </ul>
      )}
    </div>
  )
}

/* ---------------- scheduled comparisons (#6078) ---------------- */

const OUTCOME_TEXT: Record<string, string> = {
  nothing_old: 'no model\'s evidence was missing or old',
  running: 'a comparison was already running',
}

/** The site's daily window, off by default, and what the last one did. Wider,
    narrower and none are the admin's choice; each save is audited. */
function Schedule() {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canSet = can('put /api/ai/model-comparisons/schedule')
  // a save refused for a missing permission: the typed window stays, without Save
  const [refused, setRefused] = useState(false)
  const [sched, setSched] = useState<ComparisonSchedule | null>(null)
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [saving, setSaving] = useState(false)
  const [note, setNote] = useState<string | null>(null)

  const take = (s: ComparisonSchedule) => {
    setSched(s)
    const [a = '', b = ''] = s.window ? s.window.split('-') : []
    setFrom(a)
    setTo(b)
  }
  useEffect(() => {
    aiConfigApi
      .getComparisonSchedule()
      .then((res) => take(res.data))
      .catch((e: unknown) => setNote(readFailure(e, 'The scheduled window is not shown: your role can’t read it.', () => apiDetail(e, 'Could not load the scheduled window.')).text))
  }, [])

  const save = async (window: string) => {
    setSaving(true)
    try {
      take((await aiConfigApi.setComparisonSchedule(window)).data)
      setNote(null)
    } catch (e: unknown) {
      const failure = writeFailure(e, 'Your role can no longer set the window; the times you typed were not saved.', () => apiDetail(e, 'Could not save the window.'))
      setRefused(failure.refused)
      setNote(failure.text)
    } finally {
      setSaving(false)
    }
  }

  const typed = from || to ? `${from}-${to}` : ''
  const last = sched?.last_window
  return (
    <div className="aim-cmp-sched">
      <p className="aim-cmp-title">Scheduled comparisons</p>
      {canSet || refused ? (
      <div className="aim-replay-top">
        {/* each time stays beside its words when the row wraps */}
        <span className="aim-cmp-when">
          <span className="aim-replay-line">Each day from</span>
          <TextInput className="aim-cmp-time" aria-label="Window start (UTC)" placeholder="02:00" maxLength={5} value={from} disabled={saving} onChange={(e) => setFrom(e.target.value)} />
        </span>
        <span className="aim-cmp-when">
          <span className="aim-replay-line">to</span>
          <TextInput className="aim-cmp-time" aria-label="Window end (UTC)" placeholder="05:00" maxLength={5} value={to} disabled={saving} onChange={(e) => setTo(e.target.value)} />
          <span className="aim-replay-line">UTC</span>
        </span>
        {!refused && (
          <>
            <button type="button" className="btn ghost" disabled={saving || !sched || typed === sched.window || !from || !to} onClick={() => void save(typed)}>
              Save
            </button>
            {sched?.window && (
              <button type="button" className="btn ghost" disabled={saving} onClick={() => void save('')}>
                Clear
              </button>
            )}
          </>
        )}
      </div>
      ) : (
        sched?.window && <p className="aim-replay-line">Each day from {sched.window.replace('-', ' to ')} UTC.</p>
      )}
      <p className="aim-replay-line">
        {sched?.window
          ? `In the window Vigil starts one comparison: the assigned model as the baseline and up to 3 models of its class or nearer whose evidence is missing or old. It stops at the window's end.`
          : 'Off: no window is set, so Vigil starts no comparison itself.'}
      </p>
      {sched && (
        <p className="aim-replay-line">
          {sched.last_started_at ? `Last scheduled comparison started ${utcDayClock(sched.last_started_at)}.` : 'Vigil has not started a scheduled comparison.'}
          {last && last.outcome !== 'started' && last.opened && ` The window that opened ${utcDayClock(last.opened)} started nothing: ${OUTCOME_TEXT[last.outcome ?? ''] ?? last.outcome}.`}
        </p>
      )}
      {note && <p className="aim-replay-reason">{note}</p>}
    </div>
  )
}

/* ---------------- the panel ---------------- */

export function ModelComparison({ assignment, models, classOf, providerName }: {
  // The investigation assignment, preselected as the baseline at its saved effort; null when none.
  assignment: { providerId: string; modelId: string; effort: Effort } | null
  models: AIModelInfo[]
  classOf: (m: AIModelInfo) => ResidencyClass
  providerName: (providerId: string) => string
}) {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const mayStart = can('post /api/ai/model-comparisons')
  const mayStop = can('post /api/ai/model-comparisons/{comparison_id}/stop')
  const [results, setResults] = useState<Result[] | null>(null)
  const [selected, setSelected] = useState<number[]>([])
  const [read, setRead] = useState<SideBySide | null>(null)
  const [note, setNote] = useState<string | null>(null)
  const [readNote, setReadNote] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)
  const [stopping, setStopping] = useState(false)
  const [more, setMore] = useState(false)
  const [picks, setPicks] = useState<Cand[]>(() => (assignment ? [{ ...assignment, baseline: true }] : []))
  const listGen = useRef(0)
  const readGen = useRef(0)
  const resultsRef = useRef(results)
  resultsRef.current = results
  const touched = useRef(false)

  const load = () => {
    const mine = ++listGen.current
    aiConfigApi
      .listComparisonResults({ limit: LIST_LIMIT })
      .then((res) => {
        if (mine !== listGen.current) return
        const rows = res.data.results
        setResults(rows)
        // Until a person picks, the newest comparison's candidates (and, alone, the result before it).
        if (!touched.current && rows.length) {
          const newest = rows.filter((r) => r.comparison_id === rows[0].comparison_id).map((r) => r.id)
          const next = newest.length > 1 ? newest : [...newest, ...rows.filter((r) => !newest.includes(r.id)).slice(0, 1).map((r) => r.id)]
          // oldest first, so a comparison reads in its candidates' order (the baseline first)
          setSelected(next.sort((x, y) => x - y).slice(0, MAX_COMPARED))
        }
      })
      .catch((e: unknown) => {
        if (mine === listGen.current && !resultsRef.current) setNote(readFailure(e, 'Kept results are not shown: your role can’t read them.', () => apiDetail(e, 'Could not load the kept results.')).text)
      })
  }

  useEffect(() => {
    let on = true
    const tick = () => on && document.visibilityState !== 'hidden' && load()
    tick()
    let ticks = 0
    const id = window.setInterval(() => {
      // fast while a candidate is live; now and then otherwise, so a comparison started elsewhere shows
      if (resultsRef.current?.some(isLive) || ++ticks % IDLE_TICKS === 0) tick()
    }, POLL_MS)
    const onVisible = () => document.visibilityState === 'visible' && tick()
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      on = false
      window.clearInterval(id)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [])

  // The shared-case read, again whenever the picked results or their rows move.
  const stamp = (results ?? []).filter((r) => selected.includes(r.id)).map((r) => `${r.id}:${r.updated_at}`).join()
  useEffect(() => {
    // a newer selection, read or not, retires any read still in flight
    const mine = ++readGen.current
    if (selected.length < 2) {
      setRead(null)
      return
    }
    aiConfigApi
      .compareResults(selected)
      .then((res) => {
        if (mine !== readGen.current) return
        setRead(res.data)
        setReadNote(null)
      })
      .catch((e: unknown) => mine === readGen.current && setReadNote(readFailure(e, 'The comparison is not shown: your role can’t read it.', () => apiDetail(e, 'Could not compare the results.')).text))
  }, [stamp, selected])

  const running = !!results?.some(isLive)
  const dup = new Set(picks.map(pickKey)).size !== picks.length
  const canStart = picks.length > 0 && !dup && !running && !starting

  const start = async () => {
    if (!canStart) return
    setStarting(true)
    try {
      const candidates: ComparisonCandidate[] = picks.map((p) => ({
        provider_id: p.providerId,
        model_id: p.modelId,
        effort: p.effort || null,
        baseline: p.baseline,
      }))
      const res = await aiConfigApi.startComparison(candidates)
      touched.current = false
      setNote(null)
      setSelected(res.data.candidates.map((c) => c.id).slice(0, MAX_COMPARED))
      load()
    } catch (e: unknown) {
      if (httpStatus(e) === 409) setNote('A comparison is already running. Start this one when it ends.')
      else setNote(writeFailure(e, 'Your role can no longer start a comparison.', () => apiDetail(e, 'Could not start the comparison.')).text)
    } finally {
      setStarting(false)
    }
  }

  const stop = async (r: Result) => {
    if (stopping) return
    setStopping(true)
    try {
      await aiConfigApi.stopComparison(r.comparison_id)
      load()
    } catch (e: unknown) {
      setNote(writeFailure(e, 'Your role can no longer stop a comparison.', () => apiDetail(e, 'Could not stop the comparison.')).text)
    } finally {
      setStopping(false)
    }
  }

  const toggle = (id: number) => {
    touched.current = true
    setSelected((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : cur.length < MAX_COMPARED ? [...cur, id].sort((x, y) => x - y) : cur))
  }

  const rows = results ?? []
  const listed = more ? rows : rows.slice(0, LIST_SHOWN)
  // Picked results stay listed even past the first few.
  const extra = more ? [] : rows.filter((r) => selected.includes(r.id) && !listed.includes(r))
  const byId = new Map((read?.results ?? []).map((r) => [r.id, r]))
  // The read's copy counts only cases this reader may read; the list's is the stored tally.
  const picked = selected
    .map((id) => {
      const listed = rows.find((r) => r.id === id)
      const held = byId.get(id)
      return listed && held && held.updated_at === listed.updated_at ? held : listed
    })
    .filter((r): r is Result => !!r)
  const liveRows = rows.filter(isLive)

  return (
    <div className="aim-replay aim-cmp">
      <Schedule />
      <p className="aim-cmp-title">Compare models on replayed cases and use case scenarios</p>
      {mayStart && (
        <>
          <Picker picks={picks} setPicks={setPicks} models={models} classOf={classOf} providerName={providerName} disabled={running || starting} />
          <div className="aim-replay-top">
            <button type="button" className="btn ghost" disabled={!canStart} onClick={() => void start()}>
              {running || starting ? 'Replaying…' : picks.length > 1 ? `Compare ${picks.length} candidates` : 'Replay cases'}
            </button>
            {picks.length === 0 && <span className="aim-note">Add a candidate to replay.</span>}
          </div>
        </>
      )}
      {!(mayStart && mayStop) && <p className="aim-note">Starting or stopping a comparison, or setting its window, takes access to change platform settings.</p>}
      {note && <p className="aim-replay-reason">{note}</p>}

      {liveRows.length > 0 && (
        <div className="aim-cmp-live">
          {liveRows.map((r) => (
            <Fragment key={r.id}>
              <p className="aim-replay-line"><span className="aim-replay-id">{name(r)}</span></p>
              <Status r={r} onStop={mayStop ? () => void stop(r) : undefined} stopping={stopping} />
            </Fragment>
          ))}
        </div>
      )}

      {rows.length > 0 && (
        <>
          <p className="aim-cmp-title">Kept results</p>
          <ul className="aim-replay-cases aim-cmp-list">
            {[...listed, ...extra].map((r) => (
              <li key={r.id}>
                <label>
                  <input type="checkbox" checked={selected.includes(r.id)} onChange={() => toggle(r.id)} />
                  <span className="aim-replay-id">{name(r)}</span>
                  {' · '}
                  {utcDayClock(r.started_at)} · {r.status.replace('_', ' ')}
                  {r.old.length > 0 && <span className="aim-cmp-old">old</span>}
                </label>
              </li>
            ))}
            {!more && rows.length > LIST_SHOWN && (
              <li>
                <button type="button" className="aim-replay-more" onClick={() => setMore(true)}>
                  +{rows.length - LIST_SHOWN}
                </button>
              </li>
            )}
          </ul>
          {picked.length > 0 && <SideBySideTable results={picked} onStop={mayStop ? (r) => void stop(r) : undefined} stopping={stopping} />}
          {picked.length > 0 && <ScenarioTable results={picked} />}
          {picked.length === 1 && <p className="aim-replay-line">Tick a second result to compare them on the cases both replayed.</p>}
          {readNote && <p className="aim-replay-reason">{readNote}</p>}
          {read?.pairs.map((pair) => <Pair key={`${pair.a}:${pair.b}`} pair={pair} byId={byId} />)}
        </>
      )}
      {results && rows.length === 0 && <p className="aim-replay-line">No kept results yet.</p>}
    </div>
  )
}
