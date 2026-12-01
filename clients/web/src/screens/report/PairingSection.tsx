import { InfoTip } from '../../shared/InfoTip'
import { figureOf, share, type Figure } from './ProductionFigures'
import { reportStamp } from './stamp'

type Ticket = { ticketId: string; title: string; text: string }
type Pair = {
  source: string
  ref: string
  triage: string | null
  investigation: string | null
  apart: string | null
  analysts: string | null
  direction: string | null
  tickets: Ticket[] | null
}
type Tally = {
  unit: string
  pairs: number
  agree: number
  vigilRealAnalystsNotReal: number
  vigilNotRealAnalystsReal: number
  vigilNoSide: number
  differed: number
  apart: Record<string, number>
  figures: Figure[]
}
export type Pool = {
  label: string
  definition: string
  pairs: number
  vigilCloses: number
  closedFirst: number
  vigilMedian: number | null
  analystsMedian: number | null
  ratio: number | null
  figure: Figure | null
  why: string | null
}
type Median = { definition: string; n: number; median: number | null }
type Time = {
  notChecked: string | null
  analysts: Median & { approximate: Median; apart: Record<string, number> }
  vigil: Median
  pools: Pool[]
  casesNote: string | null
}
type Live = { statusField: boolean; noCalls: number; unreadable: number }
type SourceRow = {
  source: string
  alerts: number
  paired: number
  unpaired: number
  tickets: number
  arrived: boolean
  floor: string | null
  // Absent on a record made before live searches were checked.
  live: Live | null
}
type Run = {
  runId: string
  inProgress: boolean
  label: string | null
  start: string
  end: string
  cutoff: string
  frozenReason: string | null
  beforeStart: string | null
  alerts: number
  triage: Record<string, number>
  firstVerdict: { n: number; medianSeconds: number | null }
  restricted: number
  hasTickets: boolean
  kept: number
  paired: number
  unpairedTickets: Record<string, number>
  triageTally: Tally | null
  caseTally: Tally | null
  openWithVerdict: number
  time: Time | null
  unpairedAlerts: { count: number; noVerdict: number; noTickets: number }
  quiet: { source: string; from: string; to: string; tickets: number }[]
  sources: SourceRow[]
  pairs: Pair[]
  pairsTotal: number
  noStatusTime: number
  ticketsPresent: boolean
  investigationNote: string | null
  textNote: string | null
}
type Body = { notChecked: string | null; runs: Run[]; since: Since | null }
/** The latest frozen run, when none froze since the last Proof Report, and the record that showed it. */
export type Since = { runStart: string; runEnd: string; shownAt: string | null }

const TIP = {
  source: "A Parallel Run's analyst tickets, paired with the alerts Vigil stored from the run's sources in the run's window",
  calculation:
    'A ticket and an alert are paired only when the ticket carries the vendor alert id, never by entity or time. Triage is counted per alert and the investigation per Case, never together. Under 20 a share is k of n, and a zero adds its upper bound. From 20 it is that count with a 95% range, estimated.',
  limit:
    "Tickets closed in bulk, with no verdict, with an approximate close time, still open, or closed after the cut-off are counted apart and never as agreement. A Case where Vigil may have read the analysts' answer, or they may have read Vigil's, is counted apart too. This compares decisions; it is not a score of any analyst, and no analyst is named. A finding about the analysts' past work is a candidate until a person confirms it.",
}

const DIRECTION: Record<string, string> = {
  agree: 'Agree',
  vigil_real_analysts_not_real: 'Vigil real, analysts not real',
  vigil_not_real_analysts_real: 'Vigil not real, analysts real',
  vigil_no_side: 'Vigil took no side',
  differed: 'Analysts differed',
}
export const SIDE: Record<string, string> = {
  real: 'real',
  not_real: 'not real',
  undetermined: 'undetermined',
  differed: 'analysts differed',
  open: 'still open',
  after_cutoff: 'closed after the cut-off',
  bulk: 'closed in bulk',
  approximate: 'close time unknown',
  no_verdict: 'closed with no verdict',
  stored_copy: "Vigil's stored copy may carry the analysts' close",
  live_search: "Vigil's own search results showed the analysts' alert closed",
  write_back: "Vigil's status may have reached the analysts before their close",
}
const APART_TIME: Record<string, string> = {
  open: 'still open',
  after_cutoff: 'closed after the cut-off',
  bulk: 'closed in bulk',
  close_unknown: 'closed at an unknown time',
}
const UNPAIRED: Record<string, string> = {
  no_alert_id: 'carries no alert id',
  second_instance: 'its alert is stored under a second instance',
  restricted_case: 'its alert is on a Case that names its readers, left out',
  outside_window: "its alert was made outside the run's window",
  before_collection: "made before Vigil's first stored alert from the source",
  quiet_gap: 'in a stretch where Vigil stored no alert (below)',
  not_known: 'no reason Vigil knows',
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
const text = (value: unknown): string | null => (typeof value === 'string' && value ? value : null)
const num = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null)
const noun = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

function counts(value: unknown): Record<string, number> {
  if (!isRecord(value)) return {}
  return Object.fromEntries(Object.entries(value).flatMap(([k, v]) => (num(v) != null ? [[k, num(v) as number]] : [])))
}

function tallyOf(value: unknown): Tally | null {
  if (!isRecord(value)) return null
  return {
    unit: text(value.unit) ?? 'alert',
    pairs: num(value.pairs) ?? 0,
    agree: num(value.agree) ?? 0,
    vigilRealAnalystsNotReal: num(value.vigil_real_analysts_not_real) ?? 0,
    vigilNotRealAnalystsReal: num(value.vigil_not_real_analysts_real) ?? 0,
    vigilNoSide: num(value.vigil_no_side) ?? 0,
    differed: num(value.differed) ?? 0,
    apart: counts(value.apart),
    figures: Array.isArray(value.figures) ? value.figures.flatMap((f) => figureOf(f) ?? []) : [],
  }
}

function medianOf(value: unknown): Median {
  const v = isRecord(value) ? value : {}
  return { definition: text(v.definition) ?? '', n: num(v.n) ?? 0, median: num(v.median_seconds) }
}

export function poolOf(value: unknown): Pool[] {
  if (!isRecord(value)) return []
  return [
    {
      label: text(value.label) ?? '',
      definition: text(value.definition) ?? '',
      pairs: num(value.pairs) ?? 0,
      vigilCloses: num(value.vigil_closes) ?? 0,
      closedFirst: num(value.vigil_closed_first) ?? 0,
      vigilMedian: num(value.vigil_median_seconds),
      analystsMedian: num(value.analysts_median_seconds),
      ratio: num(value.ratio),
      figure: figureOf(value.figure),
      why: text(value.why),
    },
  ]
}

function timeOf(value: unknown, note?: unknown): Time | null {
  if (!isRecord(value)) return null
  const analysts = isRecord(value.analysts) ? value.analysts : {}
  const speed = isRecord(value.speed) ? value.speed : {}
  return {
    notChecked: text(value.not_checked),
    analysts: { ...medianOf(analysts), approximate: medianOf(analysts.approximate), apart: counts(analysts.apart) },
    vigil: medianOf(value.vigil),
    pools: [speed.triage, speed.cases].flatMap(poolOf),
    casesNote: text(note),
  }
}

function pairOf(value: unknown): Pair[] {
  if (!isRecord(value) || typeof value.ref !== 'string') return []
  const tickets = Array.isArray(value.tickets)
    ? value.tickets.filter(isRecord).map((t) => ({ ticketId: text(t.ticket_id) ?? '', title: text(t.title) ?? '', text: text(t.text) ?? '' }))
    : null
  return [
    {
      source: text(value.source) ?? '',
      ref: value.ref,
      triage: text(value.triage),
      investigation: text(value.investigation),
      apart: text(value.apart),
      analysts: text(value.analysts),
      direction: text(value.direction),
      tickets,
    },
  ]
}

function runOf(value: unknown): Run[] {
  if (!isRecord(value) || typeof value.run_id !== 'string') return []
  const window = isRecord(value.window) ? value.window : {}
  const vigil = isRecord(value.vigil) ? value.vigil : {}
  const first = isRecord(vigil.first_verdict) ? vigil.first_verdict : {}
  const tickets = isRecord(value.tickets) ? value.tickets : null
  const lone = isRecord(value.unpaired_alerts) ? value.unpaired_alerts : {}
  const independence = isRecord(value.independence) ? value.independence : {}
  const live = new Map<string, Live>(
    (Array.isArray(independence.live_search) ? independence.live_search.filter(isRecord) : []).map((l) => [
      text(l.source) ?? '',
      { statusField: l.status_field === true, noCalls: num(l.no_calls) ?? 0, unreadable: num(l.unreadable) ?? 0 },
    ]),
  )
  return [
    {
      runId: value.run_id,
      inProgress: value.in_progress === true,
      label: text(value.label),
      start: text(window.start) ?? '',
      end: text(window.end) ?? '',
      cutoff: text(window.cutoff) ?? '',
      frozenReason: text(value.freeze_reason),
      beforeStart: text(value.before_start),
      alerts: num(vigil.alerts) ?? 0,
      triage: counts(vigil.triage),
      firstVerdict: { n: num(first.n) ?? 0, medianSeconds: num(first.median_seconds) },
      restricted: num(value.restricted_left_out) ?? 0,
      hasTickets: tickets != null,
      kept: num(tickets?.kept) ?? 0,
      paired: num(tickets?.paired) ?? 0,
      unpairedTickets: counts(tickets?.unpaired),
      triageTally: tallyOf(value.triage),
      caseTally: tallyOf(value.investigation),
      openWithVerdict: num(value.open_with_verdict) ?? 0,
      time: timeOf(value.time, isRecord(value.time) ? value.time.cases_note : null),
      unpairedAlerts: { count: num(lone.count) ?? 0, noVerdict: num(lone.no_triage_verdict) ?? 0, noTickets: num(lone.no_tickets_from_source) ?? 0 },
      quiet: Array.isArray(value.quiet)
        ? value.quiet.filter(isRecord).map((q) => ({ source: text(q.source) ?? '', from: text(q.from) ?? '', to: text(q.to) ?? '', tickets: num(q.tickets) ?? 0 }))
        : [],
      sources: Array.isArray(value.per_source)
        ? value.per_source.filter(isRecord).map((s) => ({
            source: text(s.source) ?? '',
            alerts: num(s.alerts) ?? 0,
            paired: num(s.paired_alerts) ?? 0,
            unpaired: num(s.unpaired_alerts) ?? 0,
            tickets: num(s.tickets) ?? 0,
            arrived: s.tickets_arrived === true,
            floor: text(s.min_severity),
            live: live.get(text(s.source) ?? '') ?? null,
          }))
        : [],
      pairs: Array.isArray(value.pairs) ? value.pairs.flatMap(pairOf) : [],
      pairsTotal: num(value.pairs_total) ?? 0,
      noStatusTime: num(independence.elastic_cases_no_status_time) ?? 0,
      ticketsPresent: value.tickets_present === true,
      investigationNote: text(value.investigation_note),
      textNote: text(value.text_note),
    },
  ]
}

function readBody(value: unknown): Body | null {
  if (!isRecord(value)) return null
  return {
    notChecked: text(value.not_checked),
    runs: Array.isArray(value.runs) ? value.runs.flatMap(runOf) : [],
    since: sinceOf(value.none_since),
  }
}

export function sinceOf(value: unknown): Since | null {
  if (!isRecord(value)) return null
  const window = isRecord(value.window) ? value.window : {}
  return { runStart: text(window.start) ?? '', runEnd: text(window.end) ?? '', shownAt: text(value.shown_at) }
}

export function sinceLine(s: Since): string {
  const shown = s.shownAt ? `, shown in the Proof Report of ${reportStamp(s.shownAt)}` : ''
  return `No Parallel Run froze since the last Proof Report. The latest is the run of ${reportStamp(s.runStart)} to ${reportStamp(s.runEnd)}${shown}; it is not paired again.`
}

export function seconds(total: number): string {
  if (total >= 3600) return `${Math.floor(total / 3600)} h ${Math.floor((total % 3600) / 60)} min`
  if (total >= 60) return `${Math.floor(total / 60)} min`
  return `${total} s`
}

export function PoolRow({ pool }: { pool: Pool }) {
  const f = pool.figure
  return (
    <div className="d1-row">
      {pool.pairs === 0 || !f ? (
        <p>
          {pool.label}: no ratio. {pool.why}
        </p>
      ) : (
        <p>
          {pool.label}: Vigil closed first on {share(f)}. {f.kind === 'estimated' ? 'Estimated' : 'Measured'}. Median close: Vigil{' '}
          {pool.vigilMedian != null ? seconds(pool.vigilMedian) : 'not recorded'}, analysts{' '}
          {pool.analystsMedian != null ? seconds(pool.analystsMedian) : 'not recorded'}, over {noun(pool.pairs, 'pair', 'pairs')}.
          {pool.ratio != null && <> The analysts took {pool.ratio}× as long, the median of each alert's two closes.</>}
        </p>
      )}
      <p className="d1-facts">{pool.definition}</p>
    </div>
  )
}

function TimeBlock({ time }: { time: Time }) {
  if (time.notChecked) return <p>{time.notChecked}</p>
  const { analysts, vigil } = time
  const apart = Object.entries(analysts.apart).filter(([, n]) => n > 0)
  return (
    <>
      <p className="d1-sub">Time, side by side, on the paired alerts</p>
      <div className="d1-rows">
        <div className="d1-row">
          <p>
            The analysts' time to close: {analysts.median != null ? `median ${seconds(analysts.median)}` : 'none with a known time'}{' '}
            over {noun(analysts.n, 'alert', 'alerts')}. Measured.
          </p>
          <p className="d1-facts">{analysts.definition}</p>
          {apart.length > 0 && (
            <p className="d1-facts">
              Counted apart, not in that time: {apart.map(([k, n]) => `${APART_TIME[k] ?? k} ${n}`).join(', ')}.
            </p>
          )}
        </div>
        {analysts.approximate.n > 0 && (
          <div className="d1-row">
            <p>
              The analysts' time to close, approximate: median{' '}
              {analysts.approximate.median != null ? seconds(analysts.approximate.median) : 'not recorded'} over{' '}
              {noun(analysts.approximate.n, 'alert', 'alerts')}. Close time approximate; in no ratio.
            </p>
            <p className="d1-facts">{analysts.approximate.definition}</p>
          </div>
        )}
        <div className="d1-row">
          <p>
            Vigil's time to first verdict: {vigil.median != null ? `median ${seconds(vigil.median)}` : 'none recorded'} over{' '}
            {noun(vigil.n, 'alert', 'alerts')}. Measured.
          </p>
          <p className="d1-facts">{vigil.definition}</p>
        </div>
      </div>
      <p className="d1-sub">Close to close, the same alert</p>
      <div className="d1-rows">
        {time.pools.map((pool) => (
          <PoolRow key={pool.label} pool={pool} />
        ))}
      </div>
      {time.casesNote && <p className="d1-facts">{time.casesNote}</p>}
    </>
  )
}

function TallyBlock({ tally, title }: { tally: Tally; title: string }) {
  const apart = Object.entries(tally.apart).filter(([, n]) => n > 0)
  return (
    <>
      <p className="d1-sub">{title}</p>
      <p>
        {noun(tally.pairs, tally.unit, `${tally.unit}s`)} paired. Agree {tally.agree}. Vigil real, analysts not real{' '}
        {tally.vigilRealAnalystsNotReal}. Vigil not real, analysts real {tally.vigilNotRealAnalystsReal}. Vigil took no side{' '}
        {tally.vigilNoSide}.
      </p>
      <div className="d1-rows">
        {tally.figures.map((f) => (
          <div className="d1-row" key={f.label}>
            <p>
              {f.label}: {share(f)}. {f.kind === 'estimated' ? 'Estimated' : 'Measured'}.
            </p>
            <p className="d1-facts">{f.definition}</p>
          </div>
        ))}
      </div>
      <p className="d1-facts">
        Counted apart, never as agreement: analysts differed {tally.differed}
        {apart.map(([key, n]) => `, ${SIDE[key] ?? key} ${n}`).join('')}.
      </p>
    </>
  )
}

function PairRow({ pair, showCase }: { pair: Pair; showCase: boolean }) {
  return (
    <div className="d1-row">
      <p>
        <b>{pair.ref}</b> ({pair.source}). Triage: {pair.triage ? SIDE[pair.triage] : 'no triage verdict'}.
        {showCase && <> Investigation: {pair.investigation ? SIDE[pair.investigation] : 'none'}.</>}
        {pair.analysts && <> Analysts: {SIDE[pair.analysts] ?? pair.analysts}.</>}
        {pair.direction && <> {DIRECTION[pair.direction] ?? pair.direction}.</>}{' '}
        {pair.apart ? `Investigation not independent: ${SIDE[pair.apart] ?? pair.apart}.` : 'Independent.'}
      </p>
      {pair.tickets?.map((t) => (
        <details key={t.ticketId} className="d1-facts">
          <summary>
            {t.ticketId}: {t.title || 'no title'}
          </summary>
          {/* Untrusted text from the analysts' export: plain text only. */}
          <p className="d1-ticket-text">{t.text || 'No text.'}</p>
        </details>
      ))}
    </div>
  )
}

function LiveLine({ source, live }: { source: string; live: Live | null }) {
  const rest = "Otherwise it rests on the analysts not reading Vigil's console during the run, which Vigil cannot check."
  if (!live || !live.statusField) {
    const why = live ? ': Vigil does not know where its records carry a status' : ''
    return (
      <p className="d1-facts">
        Independence from live telemetry searches is not checked on {source}
        {why}. {rest}
      </p>
    )
  }
  return (
    <p className="d1-facts">
      Live telemetry searches are checked on {source}: a Case whose investigation's own search results showed the alert closed is
      counted apart.
      {live.noCalls > 0 && <> Not checked on {noun(live.noCalls, 'Case', 'Cases')} with no recorded call before the cut-off.</>}
      {live.unreadable > 0 && (
        <>
          {' '}
          {noun(live.unreadable, 'Case', 'Cases')}: the alert's record was in a search result, but its status could not be read (the
          result was cut, for example), so {live.unreadable === 1 ? 'it is' : 'they are'} not counted apart.
        </>
      )}{' '}
      {rest}
    </p>
  )
}

function RunBlock({ run }: { run: Run }) {
  const verdicts = ['real', 'not_real', 'undetermined', 'none']
    .filter((k) => (run.triage[k] ?? 0) > 0)
    .map((k) => `${run.triage[k]} ${k === 'none' ? 'no triage verdict' : SIDE[k]}`)
  const unpaired = Object.entries(run.unpairedTickets).filter(([, n]) => n > 0)
  return (
    <>
      <p className="d1-sub">
        Parallel Run {reportStamp(run.start)} to {reportStamp(run.end)}
        {run.inProgress ? `, ${run.label}` : ''}
        {run.beforeStart ? `, began before Production Start ${reportStamp(run.beforeStart)}` : ''}
      </p>
      <p>
        Vigil stored {noun(run.alerts, 'alert', 'alerts')} from its sources in the window
        {verdicts.length > 0 ? `: ${verdicts.join(', ')}` : ''}.
        {run.firstVerdict.medianSeconds != null && (
          <> Median time to first verdict {seconds(run.firstVerdict.medianSeconds)} over {run.firstVerdict.n}.</>
        )}
        {run.inProgress ? ` Vigil's side to date; the cut-off is ${reportStamp(run.cutoff)}.` : ''}
      </p>
      {run.restricted > 0 && <p className="d1-facts">Left out: {run.restricted} on a Case that names its readers.</p>}
      {!run.inProgress && !run.hasTickets && (
        <p className="d1-quiet">This run was frozen without the analysts' tickets, so nothing is paired.</p>
      )}
      {run.inProgress && <p className="d1-quiet">The analysts' tickets are paired once the run is frozen.</p>}
      {run.hasTickets && (
        <>
          <p>
            {noun(run.kept, 'ticket', 'tickets')} kept, {run.paired} paired with a Vigil alert, {run.kept - run.paired} unpaired
            {unpaired.length > 0 && <>: {unpaired.map(([k, n]) => `${n} ${UNPAIRED[k] ?? k}`).join('; ')}</>}.
          </p>
          {run.triageTally && <TallyBlock tally={run.triageTally} title="Triage, per alert" />}
          {run.caseTally && <TallyBlock tally={run.caseTally} title="Investigation, per Case" />}
          <p className="d1-facts">
            Independence, investigation only (triage never reads the stored copy): a Case is counted apart, never as agreement, when
            Vigil's stored copy of one of its alerts may carry the analysts' close (a Sentinel incident stored as Closed; with no
            readable status, and on every other source, an alert stored after the analysts closed it), or when its status changed in
            Vigil before the analysts closed it on Elastic, where Vigil writes the status back, or when its investigation's own live
            telemetry search results showed the alert closed. A Case counts when any of its paired alerts meets a rule, and one that
            meets several is counted once: under the stored copy first, then the live search, then the write-back. A ticket the analysts closed first
            stays independent. {noun(run.noStatusTime, 'Elastic Case has', 'Elastic Cases have')} no recorded status-change time and
            {run.noStatusTime === 1 ? ' is' : ' are'} not counted by the write-back rule.
          </p>
          {run.time && <TimeBlock time={run.time} />}
          <p>
            Paired, still open at the cut-off, with a Vigil verdict already: {run.openWithVerdict}.
          </p>
          <p>
            {noun(run.unpairedAlerts.count, 'alert', 'alerts')} with no ticket, {run.unpairedAlerts.noVerdict} of them with no triage
            verdict
            {run.unpairedAlerts.noTickets > 0 ? `; ${run.unpairedAlerts.noTickets} from a source whose tickets did not arrive` : ''}.
          </p>
          {run.quiet.map((q) => (
            <p className="d1-facts" key={`${q.source}${q.from}`}>
              Vigil stored no alert from {q.source} between {reportStamp(q.from)} and {reportStamp(q.to)}.{' '}
              {noun(q.tickets, 'unpaired ticket was', 'unpaired tickets were')} made then.
            </p>
          ))}
          <div className="d1-rows">
            {run.sources.map((s) => (
              <div className="d1-row" key={s.source}>
                <p>
                  <b>{s.source}</b>: {noun(s.alerts, 'alert', 'alerts')} ({s.paired} paired, {s.unpaired} without a ticket),{' '}
                  {noun(s.tickets, 'ticket', 'tickets')}
                  {s.arrived ? '' : ', tickets not received'}.
                </p>
                <LiveLine source={s.source} live={s.live} />
                {s.floor && (
                  <p className="d1-facts">
                    Severity floor {s.floor}: an alert under it was never stored, and the export carries no severity to tell.
                  </p>
                )}
              </div>
            ))}
          </div>
          {run.investigationNote && <p className="d1-facts">{run.investigationNote}</p>}
          {run.textNote && <p className="d1-facts">{run.textNote}</p>}
          {run.pairs.length > 0 && (
            <>
              <p className="d1-sub">
                Pairs{run.pairsTotal > run.pairs.length ? ` (${run.pairs.length} of ${run.pairsTotal}, disagreements first)` : ''}
              </p>
              {!run.ticketsPresent && (
                <p className="d1-quiet">The run's tickets were deleted: the counts above stay, and the analysts' close and text are gone.</p>
              )}
              <div className="d1-rows">
                {run.pairs.map((p) => (
                  <PairRow key={`${p.source}${p.ref}`} pair={p} showCase={!run.investigationNote} />
                ))}
              </div>
            </>
          )}
        </>
      )}
    </>
  )
}

export function PairingSection({ evidence, title = "The analysts' tickets beside Vigil's alerts" }: { evidence: unknown; title?: string }) {
  const body = readBody(evidence)
  return (
    <section className="d1-card" aria-label={title}>
      <div className="d1-card-head">
        <h2>{title}</h2>
        <InfoTip label="How tickets and alerts are paired" align="start" {...TIP} />
      </div>
      {!body && <p className="d1-quiet">Nothing to report in this section.</p>}
      {body?.notChecked && <p>{body.notChecked}</p>}
      {body?.since && <p className="d1-quiet">{sinceLine(body.since)}</p>}
      {body && !body.notChecked && !body.since && body.runs.length === 0 && (
        <p className="d1-quiet">No Parallel Run has been started.</p>
      )}
      {body?.runs.map((run) => <RunBlock key={run.runId} run={run} />)}
      <p className="d1-facts">
        Outside a Parallel Run, Vigil's time to first verdict and to close, per source, is in the section "Time to first verdict and time
        to close" (record production.time).
      </p>
    </section>
  )
}
