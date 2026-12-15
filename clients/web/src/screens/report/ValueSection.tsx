import { InfoTip } from '../../shared/InfoTip'
import { figureOf, share, type Figure } from './ProductionFigures'
import { PoolRow, poolOf, sinceLine, sinceOf, type Pool } from './PairingSection'
import { reportStamp } from './stamp'
import { spanText } from '../../shared/duration'

type LeftOut = { key: string; label: string; count: number; definition: string }
type TakenOff = {
  received: number
  triage: Figure | null
  cases: Figure | null
  total: Figure | null
  byPerson: number
  unrecorded: number
  leftOut: LeftOut[]
  notChecked: string | null
}
type Cost = {
  label: string
  // Triage calls counted with the runs; null on a report stored before they were
  triage: { calls: number; priced: number; unpriced: number; failed: number; unfound: number; unfoundRuns: number } | null
  definition: string
  floor: string
  alerts: number
  runs: number
  calls: number
  wallMs: number | null
  wallUnrecorded: number
  pricedRuns: number
  unpricedRuns: number
  dollars: number | null
  zero: boolean
  local: boolean
  windowStart: string
  windowEnd: string
  windowLength: string
  windowName: string
  notChecked: string | null
}
type PairedRun = {
  runId: string
  runStart: string
  runEnd: string
  speedNone: string | null
  speedDefinition: string
  pools: Pool[]
  casesNote: string | null
  unreachedNone: string | null
  unreachedDefinition: string
  unreached: number
}
// One entry per frozen run with tickets, or a single line saying why there is none.
type Paired = { none: string | null; runs: PairedRun[] }
type Body = {
  notChecked: string | null
  windowName: string
  windowStart: string
  windowEnd: string
  windowLength: string
  takenOff: TakenOff | null
  cost: Cost | null
  paired: Paired | null
}

const TIP = {
  source: 'Alerts stored in the window, their outcomes, and the investigation spend records of the same window',
  calculation:
    'A share is of all alerts received. Under 20 it is k of n, and from 20 it is that count with a 95% range. Cost per alert is investigation spend over the alerts given a first verdict in the window.',
  limit:
    'Nothing is typed in or projected. A person\'s dismissal is not counted as Vigil\'s. Alerts on restricted Cases are left out and counted. Speed is a ratio only between two closes of the same alert, from a Parallel Run.',
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
const text = (value: unknown): string | null => (typeof value === 'string' && value ? value : null)
const num = (value: unknown): number | null =>
  typeof value === 'number' && Number.isFinite(value) ? value : null

function noun(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

function perAlert(value: number, alerts: number): string {
  return (value / alerts).toFixed(2).replace(/0+$/, '').replace(/\.$/, '')
}

function money(value: number): string {
  return `$${value.toFixed(4).replace(/0+$/, '').replace(/\.$/, '')}`
}


function takenOffOf(value: unknown): TakenOff | null {
  if (!isRecord(value)) return null
  return {
    received: num(value.received) ?? 0,
    triage: figureOf(value.triage),
    cases: figureOf(value.cases),
    total: figureOf(value.total),
    byPerson: num(value.dismissed_by_person) ?? 0,
    unrecorded: num(value.dismissed_unrecorded) ?? 0,
    leftOut: Array.isArray(value.left_out)
      ? value.left_out.filter(isRecord).flatMap((row) =>
          typeof row.key === 'string' && typeof row.label === 'string'
            ? [{ key: row.key, label: row.label, count: num(row.count) ?? 0, definition: text(row.definition) ?? '' }]
            : [],
        )
      : [],
    notChecked: text(value.not_checked),
  }
}

function costOf(value: unknown): Cost | null {
  if (!isRecord(value)) return null
  return {
    label: text(value.label) ?? 'Investigation spend per alert, a floor',
    triage:
      num(value.triage_calls) === null
        ? null
        : {
            calls: num(value.triage_calls) ?? 0,
            priced: num(value.priced_triage_calls) ?? 0,
            unpriced: num(value.unpriced_triage_calls) ?? 0,
            failed: num(value.uncosted_failed_triage_calls) ?? 0,
            unfound: num(value.unfound_triage_calls) ?? 0,
            unfoundRuns: num(value.unfound_runs) ?? 0,
          },
    definition: text(value.definition) ?? '',
    floor: text(value.floor) ?? '',
    alerts: num(value.alerts) ?? 0,
    runs: num(value.runs) ?? 0,
    calls: num(value.calls) ?? 0,
    wallMs: num(value.wall_ms),
    wallUnrecorded: num(value.wall_unrecorded) ?? 0,
    pricedRuns: num(value.priced_runs) ?? 0,
    unpricedRuns: num(value.unpriced_runs) ?? 0,
    dollars: num(value.dollars),
    zero: value.priced_at_zero === true,
    local: value.local_model === true,
    windowStart: text(value.window_start) ?? '',
    windowEnd: text(value.window_end) ?? '',
    windowLength: text(value.window_length) ?? '',
    windowName: text(value.window_name) ?? '',
    notChecked: text(value.not_checked),
  }
}

function pairedRunOf(value: unknown): PairedRun[] {
  if (!isRecord(value)) return []
  const window = isRecord(value.window) ? value.window : {}
  const speed = isRecord(value.speed) ? value.speed : {}
  const pools = isRecord(speed.pools) ? speed.pools : {}
  const unreached = isRecord(value.unreached) ? value.unreached : {}
  return [
    {
      runId: text(value.run_id) ?? '',
      runStart: text(window.start) ?? '',
      runEnd: text(window.end) ?? '',
      speedNone: text(speed.none),
      speedDefinition: text(speed.definition) ?? '',
      pools: [pools.triage, pools.cases].flatMap(poolOf),
      casesNote: text(speed.cases_note),
      unreachedNone: text(unreached.none),
      unreachedDefinition: text(unreached.definition) ?? '',
      unreached: num(unreached.count) ?? 0,
    },
  ]
}

function pairedOf(value: unknown): Paired | null {
  if (!isRecord(value)) return null
  const since = sinceOf(value.none_since)
  // A record from before per-run lines holds one run's lines at the top.
  const runs = Array.isArray(value.runs) ? value.runs.flatMap(pairedRunOf) : pairedRunOf(value)
  return { none: since ? sinceLine(since) : text(value.none), runs }
}

function runName(run: PairedRun): string {
  return run.runStart ? `the Parallel Run of ${reportStamp(run.runStart)} to ${reportStamp(run.runEnd)}` : 'the Parallel Run'
}

function PairedBlock({ body }: { body: Paired }) {
  return (
    <>
      <p className="d1-sub">Speed on the same alerts</p>
      {body.none && <p className="d1-quiet">{body.none}</p>}
      {body.runs.map((run) => (
        <div key={run.runId}>
          {run.speedNone ? (
            <p className="d1-quiet">{run.speedNone}</p>
          ) : (
            <>
              <div className="d1-rows">
                {run.pools.map((pool) => (
                  <PoolRow key={pool.label} pool={pool} />
                ))}
              </div>
              {run.casesNote && <p className="d1-facts">{run.casesNote}</p>}
              <p className="d1-facts">
                {run.speedDefinition} From {runName(run)}, which has its own window.
              </p>
            </>
          )}
        </div>
      ))}
      <p className="d1-sub">Alerts the old process had not reached</p>
      {body.none && <p className="d1-quiet">{body.none}</p>}
      {body.runs.map((run) =>
        run.unreachedNone ? (
          <p key={run.runId} className="d1-quiet">
            {run.unreachedNone}
          </p>
        ) : (
          <div key={run.runId}>
            <p>
              {noun(run.unreached, 'alert', 'alerts')}, from {runName(run)}. Measured.
            </p>
            <p className="d1-facts">{run.unreachedDefinition}</p>
          </div>
        ),
      )}
    </>
  )
}

function readBody(value: unknown): Body | null {
  if (!isRecord(value)) return null
  const window = isRecord(value.window) ? value.window : {}
  return {
    notChecked: text(value.not_checked),
    windowName: text(window.name) ?? '',
    windowStart: text(window.start) ?? '',
    windowEnd: text(window.end) ?? '',
    windowLength: text(window.length) ?? '',
    takenOff: takenOffOf(value.taken_off),
    cost: costOf(value.cost),
    paired: pairedOf(value.paired),
  }
}

function FigureRow({ figure, window }: { figure: Figure; window: string }) {
  return (
    <div className="d1-row">
      <p>
        {figure.label}: {share(figure)}. {figure.kind === 'estimated' ? 'Estimated' : 'Measured'}.
      </p>
      <p className="d1-facts">
        {figure.definition} Window {window}.
      </p>
    </div>
  )
}

function TakenOffBlock({ body, window }: { body: TakenOff; window: string }) {
  if (body.notChecked) return <p>{body.notChecked}</p>
  return (
    <>
      <p className="d1-sub">Work taken off the team</p>
      <p>
        {noun(body.received, 'alert', 'alerts')} received. The alerts below were resolved with no person touching them.
      </p>
      <div className="d1-rows">
        {body.triage && <FigureRow figure={body.triage} window={window} />}
        {body.cases && <FigureRow figure={body.cases} window={window} />}
        {body.total && <FigureRow figure={body.total} window={window} />}
      </div>
      <p className="d1-facts">
        Not counted: {noun(body.byPerson, 'alert', 'alerts')} dismissed by a person. Counted apart, not claimed for Vigil:{' '}
        {noun(body.unrecorded, 'dismissal', 'dismissals')} with no recorded marker.
      </p>
      <p className="d1-facts">
        Left out: {body.leftOut.map((row) => `${row.label.toLowerCase()} ${row.count}`).join(', ')}.
      </p>
    </>
  )
}

function CostBlock({ body }: { body: Cost }) {
  if (body.notChecked) return <p>{body.notChecked}</p>
  const window = `${reportStamp(body.windowStart)} to ${reportStamp(body.windowEnd)} (${body.windowLength}), ${body.windowName}`
  const alerts = noun(body.alerts, 'alert', 'alerts')
  const priced = body.dollars != null
  // An unpriced run is never $0; a zero-priced model is stated as such.
  const dollars = priced
    ? body.zero
      ? `priced at $0${body.local ? ' (local model)' : ''}`
      : `${money(body.dollars! / Math.max(body.alerts, 1))} per alert on ${noun(body.pricedRuns, 'priced run', 'priced runs')}${
          body.triage ? ` and ${noun(body.triage.priced, 'priced triage call', 'priced triage calls')}` : ''
        }`
    : 'unpriced'
  return (
    <>
      <p className="d1-sub">{body.label}</p>
      <p>
        {noun(body.runs, 'investigation run', 'investigation runs')}
        {body.triage ? ` and ${noun(body.triage.calls, 'triage call', 'triage calls')}` : ''} in the window, {alerts} given a verdict.
      </p>
      {body.alerts === 0 && <p className="d1-quiet">No alert was given a verdict in the window, so there is no per-alert figure.</p>}
      {body.alerts > 0 && (
        <div className="d1-rows">
          <div className="d1-row">
            <p>
              Per alert: {perAlert(body.runs, body.alerts)} {body.triage ? 'investigation runs' : 'runs'}, {perAlert(body.calls, body.alerts)} calls
              {body.wallMs != null ? `, ${spanText(body.wallMs / body.alerts / 1000)} of ${body.triage ? 'investigation run time' : 'run time'}` : ', run time not recorded'}.
              Measured.
            </p>
            <p>Money: {dollars}. Measured.</p>
            {body.unpricedRuns > 0 && (
              <p className="d1-facts">{noun(body.unpricedRuns, 'run', 'runs')} unpriced, so without a dollar figure.</p>
            )}
            {body.triage && body.triage.unpriced + body.triage.failed > 0 && (
              <p className="d1-facts">
                {noun(body.triage.unpriced, 'triage call', 'triage calls')} unpriced or with no reported usage,{' '}
                {noun(body.triage.failed, 'failed or stopped triage call', 'failed or stopped triage calls')} with no cost: counted, without a dollar figure.
              </p>
            )}
            {body.triage && body.triage.unfound + body.triage.unfoundRuns > 0 && (
              <p className="d1-facts">
                {noun(body.triage.unfound, 'triage call', 'triage calls')} and {noun(body.triage.unfoundRuns, 'investigation run', 'investigation runs')} on
                alerts that can&apos;t be found, left out.
              </p>
            )}
            {body.wallMs != null && body.wallUnrecorded > 0 && (
              <p className="d1-facts">{noun(body.wallUnrecorded, 'run', 'runs')} with no recorded run time.</p>
            )}
            <p className="d1-facts">
              {body.definition} Window {window}.
            </p>
          </div>
        </div>
      )}
      <p className="d1-facts">{body.floor}</p>
    </>
  )
}

export function ValueSection({ evidence, title = 'Business value' }: { evidence: unknown; title?: string }) {
  const body = readBody(evidence)
  const window = body ? `${reportStamp(body.windowStart)} to ${reportStamp(body.windowEnd)} (${body.windowLength}), ${body.windowName}` : ''
  return (
    <section className="d1-card" aria-label={title}>
      <div className="d1-card-head">
        <h2>{title}</h2>
        <InfoTip label="How business value is measured" align="start" {...TIP} />
      </div>
      {!body && <p className="d1-quiet">Nothing to report in this section.</p>}
      {body?.notChecked && <p>{body.notChecked}</p>}
      {body && !body.notChecked && (
        <>
          <p>Covers {window}.</p>
          {body.takenOff && <TakenOffBlock body={body.takenOff} window={window} />}
          {body.cost && <CostBlock body={body.cost} />}
          {body.paired && <PairedBlock body={body.paired} />}
        </>
      )}
    </section>
  )
}
