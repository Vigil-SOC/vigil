import { Link } from 'react-router-dom'
import { InfoTip } from '../../shared/InfoTip'
import { figureOf, share, type Figure } from './ProductionFigures'
import { sinceLine, sinceOf } from './PairingSection'
import { reportStamp } from './stamp'

// One Parallel Run's independent investigation agreement on a workflow's Cases.
type RunAgreement = { cases: number; counted: number; apart: number; figures: Figure[] } | null
// Per step: a figure per stored step-score band, and judged closes counted apart.
type StepBands = { step: string; bands: Figure[]; apart: Record<string, number> }
type ParallelEntry = { runId: string; start: string; end: string; agreement: RunAgreement }
type Workflow = {
  id: string
  name: string
  tier: 'act' | 'assist'
  followsFleet: boolean
  managedBy: string | null
  unattributed: number
  figure: Figure
  verdict: string | null
  lowerEdge: number | null
  floor: number | null
  heldBy: 'live' | 'replay' | 'raise' | null
  replayStartedAt: string | null
  parallel: ParallelEntry[]
  // Null in a body stored before the split, or when the model has no record here.
  steps: StepBands[] | null
  noStep: number
}
type Body = {
  notChecked: string | null
  windowStart: string
  windowEnd: string
  model: string | null
  restrictedLeftOut: number
  sets: { where: string; cases: string }[]
  measure: string
  parallelRun: string | null
  workflows: Workflow[]
}

const TIP = {
  source: 'Closures of the 30 days before the run, scored against the investigation, and the stored autonomy ceiling',
  calculation:
    'Agreement is the agreed count over agreed plus disagreed, for the investigation model in force now. Under 20 scored closes a share is k of n, and a zero adds its upper bound. At 20 or above it is that count with a 95% range.',
  limit:
    'A Case that names its readers is left out and counted. A close by Vigil alone is not scored. A Case marked for re-check is not counted. A person raises a workflow in Settings, never here.',
}
export const SETTINGS = '/settings?section=autoinvestigate'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function text(value: unknown): string | null {
  return typeof value === 'string' ? value : null
}

function num(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function pct(value: number): string {
  const shown = value * 100
  const rounded = Math.round(shown)
  return Math.abs(shown - rounded) < 0.05 ? `${rounded}%` : `${shown.toFixed(1)}%`
}

function workflowOf(value: unknown): Workflow | null {
  if (!isRecord(value) || typeof value.workflow_id !== 'string') return null
  const figure = figureOf(value.figure)
  if (!figure || (value.tier !== 'act' && value.tier !== 'assist')) return null
  const heldBy = value.held_by
  return {
    id: value.workflow_id,
    name: text(value.name) ?? value.workflow_id,
    tier: value.tier,
    followsFleet: value.follows_fleet === true,
    managedBy: text(value.managed_by),
    unattributed: num(value.unattributed) ?? 0,
    figure,
    verdict: text(value.verdict),
    lowerEdge: num(value.lower_edge),
    floor: num(value.floor),
    heldBy: heldBy === 'live' || heldBy === 'replay' || heldBy === 'raise' ? heldBy : null,
    replayStartedAt: text(value.replay_started_at),
    parallel: Array.isArray(value.parallel_runs) ? value.parallel_runs.flatMap(parallelOf) : [],
    steps: isRecord(value.step_bands) ? stepsOf(value.step_bands) : null,
    noStep: num(value.no_step) ?? 0,
  }
}

const STEP_ORDER = ['dismissal', 'blocked_attempt']
const STEP_LABELS: Record<string, string> = { dismissal: 'Dismissals', blocked_attempt: 'Blocked attempts' }
const BANDS = ['high', 'medium', 'low']
const APART_LABELS: Record<string, string> = { unknown: 'unknown', none: 'no factors in force', unscored: 'unscored' }

function stepsOf(value: Record<string, unknown>): StepBands[] {
  const rank = (step: string) => (STEP_ORDER.includes(step) ? STEP_ORDER.indexOf(step) : STEP_ORDER.length)
  return Object.keys(value)
    .sort((a, b) => rank(a) - rank(b) || a.localeCompare(b))
    .flatMap((step) => {
      const row = value[step]
      if (!isRecord(row) || !isRecord(row.bands)) return []
      // A stored body is JSONB, which keeps no key order: read the bands in their own.
      const bands = BANDS.flatMap((band) => (isRecord(row.bands) ? (figureOf(row.bands[band]) ?? []) : []))
      const counts = isRecord(row.apart) ? row.apart : {}
      const apart = Object.fromEntries(Object.keys(APART_LABELS).flatMap((k) => (num(counts[k]) ? [[k, counts[k] as number]] : [])))
      return [{ step, bands, apart }]
    })
}

// The workflow figure's words: the range from 20 judged, the count under it.
function bandText(f: Figure): string {
  if (f.n === 0) return 'none judged'
  if (f.n >= 20) return share(f)
  const bound = f.k === 0 && f.high != null ? `, upper bound ${pct(f.high)}` : ''
  return `${f.k} agreed of ${f.n} judged${bound}, not enough judged at this band`
}

function StepBandLines({ w }: { w: Workflow }) {
  if (!w.steps) return null
  return (
    <>
      {w.steps.map((s) => {
        const apart = Object.entries(s.apart).map(([k, n]) => `${n} ${APART_LABELS[k] ?? k}`)
        return (
          <p className="d1-facts" key={s.step}>
            {STEP_LABELS[s.step] ?? s.step} by step score: {s.bands.map((f) => `${f.label} ${bandText(f)}`).join('; ')}.
            {apart.length > 0 && ` Judged and counted apart: ${apart.join(', ')}.`}
          </p>
        )
      })}
      {w.noStep > 0 && <p className="d1-facts">{w.noStep} judged on a run that named no step, in no band.</p>}
    </>
  )
}

function parallelOf(value: unknown): ParallelEntry[] {
  if (!isRecord(value) || typeof value.run_id !== 'string') return []
  const window = isRecord(value.window) ? value.window : {}
  const a = isRecord(value.agreement) ? value.agreement : null
  return [
    {
      runId: value.run_id,
      start: text(window.start) ?? '',
      end: text(window.end) ?? '',
      agreement: a && {
        cases: num(a.pairs) ?? 0,
        counted: (num(a.agree) ?? 0) + (num(a.vigil_real_analysts_not_real) ?? 0) + (num(a.vigil_not_real_analysts_real) ?? 0),
        apart: num(a.counted_apart) ?? 0,
        figures: Array.isArray(a.figures) ? a.figures.flatMap((f) => figureOf(f) ?? []) : [],
      },
    },
  ]
}

// A string in a record from before per-workflow agreement; else none, or none since the last report.
function parallelLine(value: unknown): string | null {
  if (typeof value === 'string') return value || null
  if (!isRecord(value)) return null
  const since = sinceOf(value.none_since)
  return since ? sinceLine(since) : text(value.none)
}

function readBody(value: unknown): Body | null {
  if (!isRecord(value)) return null
  const sets = Array.isArray(value.sets)
    ? value.sets.filter(isRecord).flatMap((row) =>
        typeof row.where === 'string' && typeof row.cases === 'string' ? [{ where: row.where, cases: row.cases }] : [],
      )
    : []
  return {
    notChecked: text(value.not_checked),
    windowStart: text(value.window_start) ?? '',
    windowEnd: text(value.window_end) ?? '',
    model: text(value.model),
    restrictedLeftOut: num(value.restricted_left_out) ?? 0,
    sets,
    measure: text(value.measure) ?? '',
    parallelRun: parallelLine(value.parallel_run),
    workflows: Array.isArray(value.workflows)
      ? value.workflows.flatMap((row) => {
          const workflow = workflowOf(row)
          return workflow ? [workflow] : []
        })
      : [],
  }
}

function heldLine(w: Workflow): string {
  const floor = w.floor != null ? `Floor ${w.floor}%.` : 'No floor stored.'
  if (w.followsFleet) return `Acts because the fleet does. ${floor}`
  switch (w.heldBy) {
    case 'live':
      return `${floor} Held by its live record.`
    case 'replay':
      return `${floor} Held by a replay${w.replayStartedAt ? ` started ${reportStamp(w.replayStartedAt)}` : ''}.`
    default:
      return `${floor} Held by the record at the raise.`
  }
}

function ParallelLine({ run }: { run: ParallelEntry }) {
  const window = `Parallel Run ${reportStamp(run.start)} to ${reportStamp(run.end)}`
  const a = run.agreement
  if (!a) return <p className="d1-facts">{window}: no paired Cases. Not in the tally above.</p>
  return (
    <div className="d1-facts">
      <p>
        {window}, its own window, not in the tally above: {a.cases} paired {a.cases === 1 ? 'Case' : 'Cases'}, {a.counted} where
        both took a side. Counted apart, where Vigil and the analysts may have read each other: {a.apart}.
      </p>
      {a.counted > 0 &&
        a.figures.map((f) => (
          <p key={f.label}>
            {f.label}: {share(f)}. {f.kind === 'estimated' ? 'Estimated' : 'Measured'}.
          </p>
        ))}
    </div>
  )
}

function WorkflowRow({ w, model }: { w: Workflow; model: string | null }) {
  return (
    <div className="d1-row">
      <p>
        {w.name} · {w.tier === 'act' ? 'Act' : 'Assist'}
        {w.followsFleet ? ' · follows the fleet' : ''}
      </p>
      <p>Agreed: {share(w.figure)}.</p>
      {w.tier === 'act' ? (
        <p>{heldLine(w)}</p>
      ) : (
        <p>{w.verdict ?? (w.lowerEdge != null ? `Agreement at least ${pct(w.lowerEdge)}, the range's lower edge.` : '')}</p>
      )}
      <StepBandLines w={w} />
      {w.managedBy && <p className="d1-facts">Managed by {w.managedBy}. A local change may only narrow it.</p>}
      {model && w.unattributed > 0 && (
        <p className="d1-facts">{w.unattributed} closes ran under no single model, and are in no model's count.</p>
      )}
      {w.parallel.map((run) => (
        <ParallelLine key={run.runId} run={run} />
      ))}
    </div>
  )
}

export function TrackRecordSection({ evidence }: { evidence: unknown }) {
  const body = readBody(evidence)
  return (
    <section className="d1-card" aria-label="Autonomy track record">
      <div className="d1-card-head">
        <h2>Autonomy track record</h2>
        <InfoTip label="How the autonomy track record is judged" align="start" {...TIP} />
      </div>
      {!body && <p className="d1-quiet">Nothing to report in this section.</p>}
      {body?.notChecked && <p>{body.notChecked}</p>}
      {body && !body.notChecked && (
        <>
          <p>
            Closes from {reportStamp(body.windowStart)} to {reportStamp(body.windowEnd)}
            {body.model ? `, under ${body.model}` : ', every model together'}.
          </p>
          {body.workflows.length === 0 && <p className="d1-quiet">No investigate workflows.</p>}
          {body.workflows.length > 0 && (
            <div className="d1-rows">
              {body.workflows.map((w) => (
                <WorkflowRow key={w.id} w={w} model={body.model} />
              ))}
            </div>
          )}
          <p>{body.measure}</p>
          {body.parallelRun && <p>{body.parallelRun}</p>}
          <p className="d1-facts">Left out: {body.restrictedLeftOut} on a Case that names its readers.</p>
          {body.sets.length > 0 && (
            <p className="d1-facts">
              Cases counted: {body.sets.map((set) => `${set.where}, ${set.cases}`).join('. ')}.
            </p>
          )}
          <p className="d1-facts">
            Raising a workflow is done in <Link to={SETTINGS}>Settings</Link>.
          </p>
        </>
      )}
    </section>
  )
}
