import { useCallback, useEffect, useMemo, useRef, useState, type JSX, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { DataTable, type ColumnDef } from '../../shared/DataTable'
import { Icon } from '../../shared/icons'
import { usePageSnapshot } from '../../shell/pageSnapshot'
import { InfoTip } from '../../shared/InfoTip'
import { NotMeasured } from '../../shared/NotMeasured'
import { useSourceBadge } from '../../shared/useSourceBadge'
import { EmptyState, Select } from '../../shared/ui'
import { StatCard, StatCards } from '../../shared/StatCard'
import { spanText } from '../../shared/duration'
import { UtcTime } from '../../shared/UtcTime'
import { utcDay, utcDayClock } from '../../shared/utc'
import { PeriodControl, type Period } from '../../shared/PeriodControl'
import { fmtPercent } from '../../shared/percent'
import type { ConsoleScreenProps } from '../../shared/types'
import { parseSourceEvidence } from '../../data/sourceEvidence'
import { SourceEvidenceSection } from '../dashboard/SourceEvidenceSection'
import { EmulationMark } from '../../shared/EmulationMark'
import { findingsApi, triageApi, type TriagePayload, type TriageQuery, type TriageRow, type TriageRaisedBy, type TriageSource, type TriageVerdict, type ThreatIntelCheck, type DismissPrecedent, type TriageDismissal, type TriageOverruled, type DismissalSample, type DismissalSamples } from '../../services/api'
import { SeverityMark } from '../../shared/SeverityMark'
import FindingDetails from '../../shared/FindingDetails'
import { PracticeMark } from '../../shared/PracticeMark'
import { isPracticeSource } from '../../shared/practice'
import { IntakeBanners } from '../../shared/AutoOpsOffBanner'
import { useAutoOpsOff } from '../../shared/useAutoOpsOff'
import { RangeToggle } from '../../shared/RangeToggle'
import { SavedViews } from '../../shared/SavedViews'
import { FilterChip } from '../../shared/FilterChip'
import { ModelLine, modelRow } from '../workflows/runSteps'
import type { RecordedCall } from '../workflows/runRead'
import { errorText } from '../../shared/errorText'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { rangeWhen, useCountRange } from '../../shared/countRange'
import { pollWhileVisible } from '../../shared/pollWhileVisible'

const POLL_MS = 10_000
const ROW_CAP = 200 // the server stops at this many rows
const BLANK = '—'
const PAGE_DESC =
  'Every incoming alert and what triage did with it. Agents pick alerts up on their own; check that grouping looks right.'
const PAGE_DESC_OFF =
  'Every incoming alert and what triage did with it. Agents pick alerts up only while AutoOps is on; check that grouping looks right.'

type Phase = 'loading' | 'error' | 'ready'
type FilterKey = 'kind' | 'source' | 'state' | 'by' | 'drawn' | 'zone' | 'overruled' | 'period' | 'since' | 'until'

const DETECTION = 'detection'
const QUEUED = 'queued'
const KINDS = [
  { value: 'detection', label: 'Alert' },
  { value: 'schedule', label: 'Schedule' },
  { value: 'human_ask', label: 'Ask' },
]

// the table pill's words (_state_label in triage_read.py); dot colours are tokens, the pill tone lives in styles.css
const STATES = [
  { value: 'queued', label: 'Waiting for triage', dot: 'tx1' },
  { value: 'launched', label: 'Started a case', dot: 'good', title: 'Also holds runs picked up without a case, which the table shows as Picked up' },
  { value: 'merged', label: 'Added to a case', dot: 'ac' },
  { value: 'expired', label: 'Expired', dot: 'tx2' },
  // an alert's states below are Overview's groups, not intake words: not picked up is on no case and not waiting
  { value: 'not_picked_up', label: 'Not picked up', dot: 'tx3' },
  // an alert marked as noise: Overview's Dismissed as noise
  { value: 'dismissed', label: 'Dismissed as noise', dot: 'tx3' },
  // an alert naming an excluded IP: the daemon skips its triage on purpose
  { value: 'excluded', label: 'Excluded', dot: 'tx3' },
]
const QUEUED_OFF = 'AutoOps is off'
const DISMISSED_BY = [
  { value: 'agents', label: 'Agents' },
  { value: 'people', label: 'People' },
]
const OVERRULED = [{ value: '1', label: 'Agent dismissals a person overruled' }]
const DRAWN_DAYS = 7
const DATE = /^\d{4}-\d{2}-\d{2}$/

// "Today", "Yesterday", then "12 Dec": the UTC days a dismissal can have been drawn on, newest first, plus a day the URL names
function drawnOptions(selected: string) {
  const day = (back: number) => new Date(Date.now() - back * 86_400_000).toISOString().slice(0, 10)
  const days = Array.from({ length: DRAWN_DAYS }, (_, back) => day(back))
  if (selected && !days.includes(selected)) days.push(selected)
  const label = (iso: string, back: number) =>
    back === 0 ? 'Today' : back === 1 ? 'Yesterday' : new Date(`${iso}T00:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' })
  return [{ value: '', label: 'Any day' }, ...days.map((iso, back) => ({ value: iso, label: label(iso, back) }))]
}

function fmtShare(share: number | null): string {
  if (share === null) return BLANK
  return fmtPercent(share)
}

// "987 of 988 in the last 24 hours", then what the 988 is: alerts, hunt or ask rows, and not-offered alerts left out
function pickedSub(picked: TriagePayload['strip']['picked_up'], when: string): ReactNode {
  if (picked.created_today === 0) return null
  const other = picked.created_today - picked.alerts
  const parts = [
    other > 0 && `${picked.alerts.toLocaleString()} alerts + ${other.toLocaleString()} hunt or ask`,
    picked.not_offered > 0 && `${picked.not_offered.toLocaleString()} not offered, left out`,
  ].filter(Boolean)
  return (
    <>
      {picked.launched_or_merged.toLocaleString()} of {picked.created_today.toLocaleString()}{other > 0 ? '' : ' alerts'}{when}
      {parts.length > 0 && <span className="tq-pick-parts">{parts.join(' · ')}</span>}
    </>
  )
}

// Detections show the source's alert name, else its description, else the finding id
function alertText(row: TriageRow): string {
  const text = row.kind === 'human_ask' || row.kind === 'schedule' ? row.document : row.title || row.description || row.finding_id
  return text || BLANK
}

function lagNote(source: TriageSource): string {
  if (source.quiet) return 'Quiet'
  return source.lag_seconds === null ? '' : `lag ${spanText(source.lag_seconds)}`
}

// "Grouped into, and why": the door (when there is one) is drawn as a link, this follows it
function groupedRest(row: TriageRow): string {
  if (!row.case_door) return row.reason || row.workflow_id || BLANK
  const why = row.state === 'launched' ? ' (new)' : row.state === 'merged' && row.merge_note ? ` · ${row.merge_note}` : ''
  return `${why}${row.workflow_id ? ` · ${row.workflow_id}` : ''}`
}

function EvidenceBody({ row }: { row: TriageRow }) {
  const evidence = row.source_evidence
  if (!evidence) return <p>No source evidence on this finding.</p>
  if (evidence.payload_included !== false) {
    const parsed = parseSourceEvidence(evidence)
    if (parsed) return <SourceEvidenceSection evidence={parsed} />
  }
  const kind = typeof evidence.telemetry_kind === 'string' ? evidence.telemetry_kind : 'Evidence'
  const status = typeof evidence.status === 'string' ? evidence.status : 'unknown'
  return (
    <p>
      {kind} · {status}
      {evidence.payload_included === false ? ' · records omitted from this list' : ''}
    </p>
  )
}

function Cards({ data, waitingOn, toggleWaiting }: { data: TriagePayload; waitingOn: boolean; toggleWaiting: () => void }) {
  const picked = data.strip.picked_up
  const info = data.strip_info
  // the strip's suffix for the range counted: " in the last 24 hours", " today (UTC)", or none
  const when = data.range === 'all' ? '' : ` ${rangeWhen(data.range)}`
  const floor = info.trust_floor
  return (
    <StatCards label="Intake strip">
      <StatCard
        label="Picked up automatically"
        info={<InfoTip label="How picked up automatically is worked out" {...info.picked_up} />}
        value={<span className={picked.share === null ? 'unmeasured' : undefined}>{fmtShare(picked.share)}</span>}
        sub={pickedSub(picked, when)}
      />
      <StatCard
        label={data.range === 'today' ? 'Cases created today' : data.range === '24h' ? 'Cases created, last 24h' : 'Cases created'}
        info={<InfoTip label={`How cases created${when} is worked out`} {...info.cases_created_today} />}
        value={data.strip.cases_created_today.toLocaleString()}
      />
      {/* strip.waiting counts alerts only, so the card filters Kind = Alert and What happened = Waiting together */}
      <StatCard
        label="Waiting for triage"
        info={<InfoTip label="How waiting for triage is worked out" {...info.waiting} />}
        value={data.strip.waiting.toLocaleString()}
        sub={data.strip.waiting_other > 0 && `+${data.strip.waiting_other} hunt or ask`}
        onClick={toggleWaiting}
        pressed={waitingOn}
      />
      <StatCard label="Trust floor" value={<NotMeasured align="end" tip={`${floor.source} ${floor.calculation} ${floor.limit}`} />} />
    </StatCards>
  )
}

function Filters({
  data, kind, source, state, by, drawn, zone, overruled, setFilter, clear, autoOpsOff,
}: {
  data: TriagePayload
  autoOpsOff: boolean | null
  kind: string
  source: string
  state: string
  by: string
  drawn: string
  zone: string
  overruled: string
  setFilter: (key: FilterKey, value: string) => void
  clear: () => void
}) {
  const { counts } = data
  const badge = useSourceBadge()
  const bySource = new Map(data.sources.map((row) => [row.data_source, row]))
  // an Overview link to a source with no rows still shows it, selected
  const sourceNames = Object.keys(counts.source)
  if (source && !sourceNames.includes(source)) sourceNames.push(source)
  sourceNames.sort()
  const filtered = Boolean(kind || source || state || by || drawn || zone || overruled)

  // the first option is All; each option carries its count, zeros stay selectable
  const menu = (key: 'kind' | 'source' | 'state', options: { value: string; label: string; dot?: string; title?: string }[]) => [
    { value: '', label: 'All', count: counts.total },
    ...options.map((o) => ({ ...o, dot: o.dot && `var(--${o.dot})`, count: counts[key][o.value] ?? 0 })),
  ]
  const sources = sourceNames.map((name) => {
    const row = bySource.get(name)
    return {
      value: name,
      label: badge(name).label,
      title: row ? [`${row.arrivals} arrived${data.range === 'all' ? '' : ` ${rangeWhen(data.range)}`}`, lagNote(row)].filter(Boolean).join(' · ') : undefined,
    }
  })
  const states = autoOpsOff ? STATES.map((s) => (s.value === QUEUED ? { ...s, label: `Waiting for triage: ${QUEUED_OFF}` } : s)) : STATES

  return (
    <div className="filter-row" role="group" aria-label="Filters">
      <div className="filter-row-picks">
        <SavedViews screen="triage" />
        <Select name="Kind" value={kind} options={menu('kind', KINDS)} onSelect={(v) => setFilter('kind', v)} />
        <span className="tq-source-pick">
          <Select name="Source" value={source} options={menu('source', sources)} onSelect={(v) => setFilter('source', v)} />
          <InfoTip label={data.arrival_info} text={data.arrival_info} align="start" />
        </span>
        <Select name="What happened" value={state} options={menu('state', states)} onSelect={(v) => setFilter('state', v)} />
        <Select name="Dismissed by" value={by} options={[{ value: '', label: 'Anyone' }, ...DISMISSED_BY]} onSelect={(v) => setFilter('by', v)} />
        <Select name="Overruled" value={overruled} options={[{ value: '', label: 'Any' }, ...OVERRULED]} onSelect={(v) => setFilter('overruled', v)} />
        <Select name="Drawn for a check" value={drawn} options={drawnOptions(drawn)} onSelect={(v) => setFilter('drawn', v)} />
        {/* set by a Site map link */}
        {zone && (
          <FilterChip
            list
            active
            label={`In zone ${zone}`}
            count={<Icon name="close" size={11} />}
            title="Remove this filter"
            onClick={() => setFilter('zone', '')}
          />
        )}
      </div>
      {data.overruled?.error ? null : filtered ? (
        <span className="filter-row-summary">
          Showing {data.rows.length.toLocaleString()} of {data.matched.toLocaleString()} ·{' '}
          <button type="button" onClick={clear}>Clear</button>
        </span>
      ) : data.matched > ROW_CAP ? (
        // the alert count apart, to read against Overview's alerts in; the rest are hunt or ask rows
        <span className="filter-row-summary">
          Showing {ROW_CAP} of {data.matched.toLocaleString()} ({(counts.kind.detection ?? 0).toLocaleString()} alerts
          {data.matched > (counts.kind.detection ?? 0) && `, ${(data.matched - (counts.kind.detection ?? 0)).toLocaleString()} hunt or ask`})
        </span>
      ) : null}
    </div>
  )
}

/** How many dismissals are not checked yet and how many were wrong; a list that could not be read says so, with no figures. */
function SampleCounts({ samples, drawn }: { samples: DismissalSamples; drawn: string }) {
  if (samples.error !== undefined) {
    return (
      <p className="tq-sample" aria-label="Dismissal check">
        <span className="tq-sample-error" role="alert">{samples.error}.</span> {samples.note}
      </p>
    )
  }
  return (
    <p className="tq-sample" aria-label="Dismissal check">
      <strong>Dismissals drawn for a check{drawn ? ` on ${drawn}` : ''}:</strong>{' '}
      {samples.unanswered.toLocaleString()} not checked yet · {samples.wrong.toLocaleString()} wrong of {samples.answered.toLocaleString()} answered. {samples.note}
    </p>
  )
}

/** Says what the period means while a drawn, dismissed-by or overruled filter is on. */
function ScopeNote({ by, drawn, overruled, data }: { by: string; drawn: string; overruled: string; data: TriagePayload }) {
  if (!by && !drawn && !overruled) return null
  const span = data.period ? ` (${utcDay(data.period.since)} to ${utcDay(new Date(Date.parse(data.period.until) - 1).toISOString())})` : ''
  const parts = [
    drawn && 'A drawn dismissal is listed whenever its alert arrived, whatever the period.',
    by && `With Dismissed by on, the period is when the alert was dismissed, not when it arrived${span}.`,
    overruled && `With Overruled on, the period is when a person overruled the dismissal${by ? '' : span}, whatever the alert’s state now.`,
    `The cards and counts above still count by arrival${by || overruled ? ` ${rangeWhen(data.range)}` : ''}.`,
  ].filter(Boolean)
  return <p className="tq-sample">{parts.join(' ')}</p>
}

/** Where the Overruled list starts: an undo or rescue that does not name whose dismissal it was makes no row. */
function OverruledNote({ note }: { note: NonNullable<TriagePayload['overruled']> }) {
  if (note.error) return null
  return (
    <p className="tq-sample" aria-label="Where the overruled list starts">
      {note.history_starts ? `History starts ${utcDayClock(note.history_starts)}, so nothing earlier can be established.` : 'The audit trail holds no history yet.'}{' '}
      An undo or rescue that does not say whose dismissal it was makes no row, and a person’s own dismissal is not listed.
    </p>
  )
}

function SourceName({ source }: { source: string }) {
  const { label } = useSourceBadge()(source)
  return <span className="tq-source" title={label}>{label}</span>
}

function BreakdownRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="tq-row">
      <span>{label}</span>
      <span className="tq-val">{children}</span>
    </div>
  )
}

const NOT_TRIAGED = 'Not triaged'
const TRIAGE_FAILED = 'Triage failed'
const STORM_MEMBER_WHY = 'Past the storm threshold while AutoOps was on: left for the storm case, not triaged one by one'
const IN_SHADOW = 'in shadow'
type Skipped = Extract<TriageVerdict, { state: 'skipped' }>
/** Why a skipped alert was not triaged: a storm member, or its rule's copy in shadow (#7568). */
const skippedWord = (v: Skipped) => (v.reason === 'shadow' ? IN_SHADOW : 'storm member')
const skippedWhy = (v: Skipped) =>
  v.reason === 'shadow' ? `Its rule is a Falco or Tetragon copy in shadow: ${v.why}. Vigil counts its alerts toward rollout and opens no case for them.` : STORM_MEMBER_WHY

// category and confidence as saved; a part triage did not give is left out, not filled in
function verdictParts(verdict: Extract<TriageVerdict, { state: 'done' }>): string[] {
  const parts: string[] = []
  if (verdict.category) parts.push(verdict.category)
  if (verdict.confidence !== null) parts.push(`${Math.round(verdict.confidence * 100)}%`)
  return parts
}

/** One line for the page snapshot: what triage decided, or why there is no verdict. */
function verdictText(verdict: TriageVerdict | null): string {
  if (!verdict) return '-'
  if (verdict.state === 'failed') return TRIAGE_FAILED
  if (verdict.state === 'none') return NOT_TRIAGED
  if (verdict.state === 'skipped') return `${NOT_TRIAGED}: ${skippedWord(verdict)}`
  return [verdict.severity ?? '', ...verdictParts(verdict)].filter(Boolean).join(' · ') || '-'
}

function Verdict({ verdict }: { verdict: TriageVerdict | null }) {
  if (!verdict) return <>{BLANK}</>
  if (verdict.state === 'failed') {
    return <span className="tq-verdict muted" title={verdict.error}>{TRIAGE_FAILED}</span>
  }
  if (verdict.state === 'none') {
    return (
      <span className="tq-verdict muted" title="No verdict is saved: not triaged yet, or it arrived while triage was off">
        {NOT_TRIAGED}
      </span>
    )
  }
  if (verdict.state === 'skipped') {
    // two lines in the verdict column's width rather than clipped
    return (
      <span className="tq-verdict muted wraps" title={skippedWhy(verdict)}>
        {NOT_TRIAGED}: <span className="tq-nowrap">{skippedWord(verdict)}</span>
      </span>
    )
  }
  const parts = verdictParts(verdict)
  if (!verdict.severity && parts.length === 0) return <>{BLANK}</>
  return (
    <span className="tq-verdict" title={verdict.reasoning ?? undefined}>
      {verdict.severity && <SeverityMark level={verdict.severity} />}
      {parts.length > 0 && <span className="tq-verdict-rest">{parts.join(' · ')}</span>}
    </span>
  )
}

/** The alert's model calls, read once the row is open and again when its verdict changes. */
function useTriageCalls(findingId: string | null, verdict: TriageVerdict) {
  const [calls, setCalls] = useState<RecordedCall[]>([])
  const [days, setDays] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const seen = JSON.stringify(verdict)
  useEffect(() => {
    if (!findingId) return
    let live = true
    triageApi.calls(findingId).then(
      (r) => { if (live) { setCalls(r.data.calls); setDays(r.data.retention_days); setError(null) } },
      (e) => { if (live) setError(refusalOf(e) === 'permission' ? 'Its model calls are not shown: your role can’t read them.' : errorText(e, 'Couldn’t read its model calls')) },
    )
    return () => { live = false }
  }, [findingId, seen])
  return { calls, days, error }
}

/** What the model was given, as sent (masked): the prompt as one block, or why it is not held. */
function CallInput({ call, days }: { call: RecordedCall; days: number }) {
  const { input } = call
  if (!input) {
    return (
      <p className="tq-call-input-gone">
        {call.input_gone === 'aged_out' ? `Input removed after ${days} days` : 'Input not kept (written before this release)'}
      </p>
    )
  }
  const text = [
    input.system_prompt,
    ...input.messages.map((m) => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content, null, 2))),
  ].filter(Boolean).join('\n\n')
  return (
    <details className="tq-call-input">
      <summary>Input</summary>
      <pre>{text}</pre>
    </details>
  )
}

// Each model call triage made, oldest first so the one that answered follows the ones that failed.
// No cost: no case surface shows a dollar figure (#3287).
function TriageCalls({ findingId, verdict }: { findingId: string | null; verdict: TriageVerdict }) {
  const { calls, days, error } = useTriageCalls(findingId, verdict)
  if (error) return <BreakdownRow label="Model calls">{error}</BreakdownRow>
  if (calls.length === 0) return null
  return (
    <ul className="tq-calls" aria-label="Model calls">
      {[...calls].reverse().map((c) => (
        <li key={c.key}>
          <UtcTime className="tq-call-at" at={c.at} utc />
          <ModelLine model={modelRow(c)} />
          <CallInput call={c} days={days} />
        </li>
      ))}
    </ul>
  )
}

function VerdictPanel({ verdict, findingId }: { verdict: TriageVerdict; findingId: string | null }) {
  return (
    <>
      <span className="tq-h">What triage decided</span>
      {verdict.state === 'done' && (
        <>
          <BreakdownRow label="Triage’s severity">{verdict.severity ?? BLANK}</BreakdownRow>
          <BreakdownRow label="Category">{verdict.category ?? BLANK}</BreakdownRow>
          <BreakdownRow label="Confidence">{verdict.confidence === null ? BLANK : `${Math.round(verdict.confidence * 100)}%`}</BreakdownRow>
          <BreakdownRow label="Triaged at"><UtcTime at={verdict.triaged_at} fallback={BLANK} utc /></BreakdownRow>
          {verdict.reasoning && <p className="tq-reasoning">{verdict.reasoning}</p>}
        </>
      )}
      {verdict.state === 'failed' && <BreakdownRow label={TRIAGE_FAILED}>{verdict.error}</BreakdownRow>}
      {verdict.state === 'none' && <BreakdownRow label={NOT_TRIAGED}>No verdict is saved for this alert</BreakdownRow>}
      {verdict.state === 'skipped' && <BreakdownRow label={`${NOT_TRIAGED}: ${skippedWord(verdict)}`}>{skippedWhy(verdict)}</BreakdownRow>}
      <TriageCalls findingId={findingId} verdict={verdict} />
    </>
  )
}

function CaseDoor({ id, openCase }: { id: string; openCase: (id: string) => void }) {
  return (
    <Link
      to={`/cases?case=${encodeURIComponent(id)}`}
      onClick={(event) => {
        event.stopPropagation()
        if (event.metaKey || event.ctrlKey || event.shiftKey) return // new tab or window
        event.preventDefault()
        openCase(id)
      }}
    >
      {id}
    </Link>
  )
}

/** Where the work on this row lives: its own run when it started one, else the case it joined. */
function WorkDone({ row, openCase }: { row: TriageRow; openCase: (id: string) => void }) {
  const { run_id: run, case_door: door } = row
  if (!run && !door) return null
  const started = row.state === 'launched'
  return (
    <>
      <span className="tq-h">What Vigil did</span>
      {!run && (
        <p className="tq-reasoning">
          {started
            ? 'This alert started a run, but the record of that run is not available.'
            : 'This alert started no run of its own. The runs on its case are listed on the case.'}
        </p>
      )}
      <div className="tq-actions">
        {run && door && (
          <Link to={`/cases?case=${encodeURIComponent(door)}&tab=Checked&run=${encodeURIComponent(run)}`} onClick={(event) => event.stopPropagation()}>
            What it checked
          </Link>
        )}
        {run && (
          <Link state={{ backTo: 'Triage queue' }} to={`/workflows?run=${encodeURIComponent(run)}`} onClick={(event) => event.stopPropagation()}>
            Watch the run
          </Link>
        )}
        {door && <span>{run || started ? 'Case' : 'Added to'} <CaseDoor id={door} openCase={openCase} /></span>}
      </div>
    </>
  )
}

const TI_OUTCOMES: Record<ThreatIntelCheck['outcome'], string> = {
  hit: 'Feed hit',
  no_hit: 'Checked, no match',
  nothing_to_check: 'Nothing to check: no IPs, domains or hashes',
  could_not_check: 'Could not run',
}

// what the feed answered; a failed or partial check names what failed
function threatIntelText(check: ThreatIntelCheck | null): string {
  if (!check) return 'Not recorded: no feed enabled, or enrichment did not run'
  const label = TI_OUTCOMES[check.outcome]
  return check.detail ? `${label} (${check.detail})` : label
}

// what launches the row ahead of older rows in its band, named where it was declared
function raisedText(raised: TriageRaisedBy | null): string {
  if (!raised) return 'No'
  if (raised.source === 'enrichment') return `enrichment: ${raised.criticality}`
  const what = raised.relation === 'depends_on' ? 'Dependency of crown jewel' : raised.relation === 'administered_by' ? 'Administrator of crown jewel' : 'Crown jewel'
  return `${what} ${raised.name} (${raised.file}:${raised.line} @ ${raised.revision ?? 'unknown'})`
}

function kindText(kind: DismissPrecedent['kind']): string {
  if (!kind) return 'this kind'
  return kind.kind === 'rule' ? `rule ${kind.name ?? kind.rule_id}` : `${kind.source} / ${kind.title ?? 'untitled'}`
}

// the precedent a triage dismissal was weighed on, and whether the dismissal stood
function precedentText(p: DismissPrecedent): string {
  const threshold = p.threshold.toFixed(2)
  if (p.error) return `Triage said dismiss; precedent could not be read (${p.error}), so the dismissal did not stand`
  const people = p.analyst ?? 0
  const bound = (p.bound ?? 0).toFixed(2)
  const judged = people ? `${people} people's determinations, ${p.false_person ?? 0} not real` : "0 people's determinations"
  const counts = `${judged}, bound ${bound}`
  if ((p.bound ?? 0) >= p.threshold) return `Triage said dismiss; people's precedent for ${kindText(p.kind)} holds (${counts} ≥ ${threshold})`
  return `Triage said dismiss; ${people ? 'not enough' : 'no'} precedent for ${kindText(p.kind)} (${counts} < ${threshold})`
}

// a person may say triage was wrong only where triage kept the alert from investigation
const RESCUABLE = new Set(['not_picked_up', 'expired', 'dismissed'])

function RescueMark({ rescue }: { rescue: NonNullable<TriageRow['rescue']> }) {
  return (
    <>
      <span className="tq-h">A person said this alert is real</span>
      <BreakdownRow label="By">{rescue.by ?? BLANK}</BreakdownRow>
      <BreakdownRow label="At"><UtcTime at={rescue.at} fallback={BLANK} utc /></BreakdownRow>
      {rescue.reason && <p className="tq-reasoning tq-rescue-reason">{rescue.reason}</p>}
    </>
  )
}

/** Says triage's verdict was wrong: the alert is recorded as real and queued for investigation. */
function RescueForm({ findingId, autoOpsOff, onDone }: { findingId: string; autoOpsOff: boolean; onDone: () => void }) {
  const { can, refreshUser } = useAuth()
  const allowed = can('post /api/findings/{finding_id}/rescue')
  const [open, setOpen] = useState(false)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Only the opener is gated: an open form keeps its typed reason through a refusal.
  if (!open) {
    if (!allowed) return null
    return (
      <button type="button" className="btn ghost tq-rescue-open" onClick={() => setOpen(true)}>
        Triage was wrong
      </button>
    )
  }
  const submit = () => {
    setBusy(true)
    setError(null)
    findingsApi
      .rescue(findingId, reason.trim())
      .then(onDone)
      .catch((e) => {
        if (refusalOf(e) === 'permission') {
          void refreshUser()
          setError('Your role can no longer mark alerts real.')
        } else setError(errorText(e, 'The alert was not marked real.'))
      })
      .finally(() => setBusy(false))
  }
  return (
    <form
      className="tq-rescue"
      onSubmit={(event) => {
        event.preventDefault()
        submit()
      }}
    >
      <label className="field">
        <span className="field-label">Why is this alert real?</span>
        <textarea className="field-input" rows={2} value={reason} autoFocus onChange={(e) => setReason(e.target.value)} />
      </label>
      <p className="tq-rescue-note">This records that the alert is real, clears any noise mark, and queues it for investigation.</p>
      {autoOpsOff && <p className="tq-rescue-note">Automatic investigations (AutoOps) are off: the alert is marked real and will be investigated once AutoOps is on.</p>}
      {error && <p className="tq-rescue-error" role="alert">{error}</p>}
      <div className="tq-actions">
        <button type="submit" className="btn primary" disabled={busy || !reason.trim() || !allowed}>
          {busy ? 'Sending…' : 'Mark real and investigate'}
        </button>
        <button type="button" className="btn ghost" disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
      </div>
    </form>
  )
}

/** One overruled alert: the agent's dismissal, then the person's undo or rescue, each with its date. Nothing is filled in: an absent part says so. */
function OverruledBlock({ one, where }: { one: TriageOverruled; where: 'cell' | 'panel' }) {
  return (
    <div className={`tq-overruled tq-overruled-${where}`}>
      <span>
        <b>{one.dismissed_by === 'triage' ? 'Triage' : 'An agent'} dismissed it</b> · {utcDayClock(one.dismissed_at) ?? 'time not recorded'}
        {one.run_id && <> · run <Link state={{ backTo: 'Triage queue' }} className="mono" to={`/workflows?run=${encodeURIComponent(one.run_id)}`} onClick={(event) => event.stopPropagation()}>{one.run_id}</Link></>}
      </span>
      <span className="tq-muted">Permitted by: {one.permitted ?? 'not recorded'}</span>
      <span className="tq-muted">Reason: {one.dismiss_reason ?? 'not recorded'}</span>
      <span>
        <b>{one.by ?? 'A person'} {one.how === 'rescued' ? 'rescued it' : 'undid it'}</b> · {utcDayClock(one.at)}
      </span>
      <span className="tq-muted">Their reason: {one.reason ?? 'none given'}</span>
    </div>
  )
}

const DISMISSERS: Record<TriageDismissal['by'], string> = { agent: 'An agent', triage: 'Triage', person: 'A person' }

/** Says an agent's dismissal drawn for a check was right. It is not a noise mark: it answers the sample only. */
function AgreeNoise({ findingId, onDone }: { findingId: string; onDone: () => void }) {
  const { can, refreshUser } = useAuth()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  if (!can('post /api/findings/{finding_id}/agree-noise')) return null
  return (
    <span className="tq-agree">
      <button
        type="button"
        className="btn ghost"
        disabled={busy}
        onClick={() => {
          setBusy(true)
          setError(null)
          findingsApi
            .agreeNoise(findingId)
            .then(onDone)
            .catch((e) => {
              if (refusalOf(e) === 'permission') void refreshUser()
              // a 403 for a session that is not a console person, or a 409 for an answer already given, says so
              setError(errorText(e, 'The answer was not recorded.'))
            })
            .finally(() => setBusy(false))
        }}
      >
        {busy ? 'Sending…' : 'Agree, it’s noise'}
      </button>
      {error && <p className="tq-rescue-error" role="alert">{error}</p>}
    </span>
  )
}

/** Who dismissed the alert, what permitted it, and the check a person made of it; the agent's reason stays beside the answer after a rescue. */
function DismissalPanel({ dismissal, sample, shownReason }: { dismissal: TriageDismissal | null; sample: DismissalSample | null; shownReason: string | null }) {
  const by = dismissal ? DISMISSERS[dismissal.by] : sample ? (sample.kind === 'triage' ? 'Triage' : 'An agent') : null
  const run = dismissal?.run_id ?? sample?.run_id
  if (!by) return null
  const answer = sample?.answer
  return (
    <>
      <span className="tq-h">{dismissal ? 'Dismissal' : 'Dismissal, since undone'}</span>
      <BreakdownRow label="Dismissed by">{dismissal?.who && dismissal.by !== 'agent' ? dismissal.who : by}</BreakdownRow>
      {dismissal?.at && <BreakdownRow label="Dismissed at"><UtcTime at={dismissal.at} fallback={BLANK} utc /></BreakdownRow>}
      {run && <BreakdownRow label="Run"><Link state={{ backTo: 'Triage queue' }} to={`/workflows?run=${encodeURIComponent(run)}`} onClick={(event) => event.stopPropagation()}>{run}</Link></BreakdownRow>}
      {dismissal && dismissal.by !== 'person' && (
        <BreakdownRow label="What permitted it">{dismissal.permitted_error ?? dismissal.permitted ?? 'not recorded'}</BreakdownRow>
      )}
      {sample && (
        <>
          {sample.reason && sample.reason !== shownReason && <p className="tq-reasoning tq-agent-reason">{sample.reason}</p>}
          <BreakdownRow label="Drawn for a check"><UtcTime at={sample.drawn_at} fallback={BLANK} utc /></BreakdownRow>
          <BreakdownRow label="Checked">
            {answer === 'real' ? 'Wrong: the alert was real' : answer === 'noise' ? 'Agreed: it’s noise' : 'Not checked yet'}
          </BreakdownRow>
          {answer && <BreakdownRow label="Answered by">{sample.answered_by ?? BLANK}</BreakdownRow>}
          {answer && <BreakdownRow label="Answered at"><UtcTime at={sample.answered_at} fallback={BLANK} utc /></BreakdownRow>}
        </>
      )}
    </>
  )
}

function Expanded({ row, data, autoOpsOff, openCase, onRescued }: { row: TriageRow; data: TriagePayload; autoOpsOff: boolean; openCase: (id: string) => void; onRescued: (findingId: string) => void }) {
  const tips = data.breakdown_info
  const findingId = row.finding_id
  const canRescue = row.kind === 'detection' && findingId !== null && RESCUABLE.has(row.state)
  // only while the dismissal stands: an undone one has nothing left to agree with
  const canAgree = findingId !== null && row.dismissal !== null && row.dismissal_sample !== null && row.dismissal_sample.answer === null
  return (
    <div className="tq-panel" aria-label="Expanded row">
      {row.reason && <BreakdownRow label="Why it was not picked up">{row.reason}</BreakdownRow>}
      {row.emulation && <BreakdownRow label="Explained by"><EmulationMark mark={row.emulation} /></BreakdownRow>}
      {row.payload?.dismiss_precedent && <BreakdownRow label="Triage dismissal">{precedentText(row.payload.dismiss_precedent)}</BreakdownRow>}
      {row.overruled && <OverruledBlock one={row.overruled} where="panel" />}
      <DismissalPanel dismissal={row.dismissal} sample={row.dismissal_sample} shownReason={row.reason} />
      <WorkDone row={row} openCase={openCase} />
      {row.triage && <VerdictPanel verdict={row.triage} findingId={row.finding_id} />}
      {row.rescue && <RescueMark rescue={row.rescue} />}
      {row.kind === 'detection' && <BreakdownRow label="Threat-intel check">{threatIntelText(row.threat_intel_check)}</BreakdownRow>}
      <span className="tq-h">How the ranking was worked out</span>
      <BreakdownRow label={row.kind === 'detection' ? 'Source’s severity band' : 'Severity band'}>{row.severity_band}</BreakdownRow>
      {row.kind === 'detection' && <BreakdownRow label="Raised in its band">{raisedText(row.raised_by)}</BreakdownRow>}
      <BreakdownRow label="Age">{spanText(row.age_seconds)}</BreakdownRow>
      <BreakdownRow label="Time to live">{spanText(row.ttl_seconds)}</BreakdownRow>
      <BreakdownRow label="In the last quarter of its wait">{row.last_quarter ? 'Yes' : 'No'}</BreakdownRow>
      <BreakdownRow label="Source trust"><NotMeasured align="end" tip={tips.trust} /></BreakdownRow>
      <BreakdownRow label="Weight"><NotMeasured align="end" tip={tips.weight} /></BreakdownRow>
      <BreakdownRow label="Score against a floor"><NotMeasured align="end" tip={tips.score} /></BreakdownRow>
      {row.kind === 'detection' && <div className="tq-evidence"><EvidenceBody row={row} />{row.finding_id && <FindingDetails findingId={row.finding_id} />}</div>}
      {row.source_link && (
        <div className="tq-actions">
          <a href={row.source_link} target="_blank" rel="noopener noreferrer">Open in source</a>
        </div>
      )}
      {(canRescue || canAgree) && findingId && (
        <div className="tq-decide">
          {canAgree && <AgreeNoise key={findingId} findingId={findingId} onDone={() => onRescued(findingId)} />}
          {canRescue && <RescueForm key={findingId} findingId={findingId} autoOpsOff={autoOpsOff} onDone={() => onRescued(findingId)} />}
        </div>
      )}
    </div>
  )
}

const TriageScreen: (props: ConsoleScreenProps) => JSX.Element = ({ openCase, setViewFull, goSettings }) => {
  const autoOpsOff = useAutoOpsOff()
  const [searchParams, setSearchParams] = useSearchParams()
  const kind = searchParams.get('kind') ?? ''
  const source = searchParams.get('source') ?? ''
  const state = searchParams.get('state') ?? ''
  const by = searchParams.get('by') ?? ''
  const drawn = searchParams.get('drawn') ?? ''
  const zone = searchParams.get('zone') ?? ''
  const overruled = searchParams.get('overruled') === '1' ? '1' : ''
  // the period of a Dismissed by or Overruled list, as Cases keeps it in its URL: 7 days is the default
  const listed = Boolean(by || overruled)
  const period: Period = (['24h', '30d', 'dates'] as const).find((p) => p === searchParams.get('period')) ?? '7d'
  const since = DATE.test(searchParams.get('since') ?? '') ? searchParams.get('since') ?? '' : ''
  const until = DATE.test(searchParams.get('until') ?? '') ? searchParams.get('until') ?? '' : ''
  const [range, setRange] = useCountRange()
  const [phase, setPhase] = useState<Phase>('loading')
  const [refused, setRefused] = useState(false)
  const [data, setData] = useState<TriagePayload | null>(null)
  usePageSnapshot('triage', phase === 'ready' && data ? [
    `Triage queue, ${rangeWhen(data.range)}: ${data.matched} items. Picked up automatically ${data.strip.picked_up.launched_or_merged} of ${data.strip.picked_up.created_today}; cases created ${data.strip.cases_created_today}; waiting in line ${data.strip.waiting}.`,
    'Rows (arrived | kind | source | alert | severity | triage verdict | what happened | picked up in | grouped into | finding):',
    ...data.rows.slice(0, 60).map((r) => [r.created_at ?? '-', r.kind_label, r.source || '-', r.title || r.description || r.document || '-', r.severity_band, verdictText(r.triage), r.state_label, r.pickup_seconds ?? '-', r.case_door || r.reason || r.workflow_id || '-', r.finding_id ?? '-'].join(' | ')),
  ].join('\n') : '')
  const [openId, setOpenId] = useState<number | null>(null)
  // a rescued alert's row comes back under its new intake row's id; reopen it there
  const reopenFinding = useRef<string | null>(null)
  const loadTicket = useRef(0)
  const loadedFilter = useRef('')

  // one URL update for any number of params, so none reads stale searchParams
  const setFilters = (values: Partial<Record<FilterKey, string>>) => {
    const next = new URLSearchParams(searchParams)
    for (const [key, value] of Object.entries(values)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    // the period belongs to those two lists only
    if (!next.get('by') && !next.get('overruled')) for (const key of ['period', 'since', 'until']) next.delete(key)
    setSearchParams(next, { replace: true })
  }
  const setFilter = (key: FilterKey, value: string) => setFilters({ [key]: value })
  const waitingOn = kind === DETECTION && state === QUEUED
  // only what changed is written; a named span clears the two dates
  const changePeriod = (next: { period?: Period; since?: string; until?: string }) =>
    setFilters({
      ...(next.period !== undefined && { period: next.period === '7d' ? '' : next.period, ...(next.period !== 'dates' && { since: '', until: '' }) }),
      ...(next.since !== undefined && { since: next.since }),
      ...(next.until !== undefined && { until: next.until }),
    })
  const toggleWaiting = () => setFilters(waitingOn ? { kind: '', state: '' } : { kind: DETECTION, state: QUEUED })

  const load = useCallback(() => {
    // only a filter change supersedes an in-flight request; a poll must not starve a slow one
    const filter = [kind, source, state, by, drawn, zone, overruled, listed && [period, since, until], range].join('|')
    if (filter !== loadedFilter.current) {
      loadedFilter.current = filter
      loadTicket.current++
    }
    const ticket = loadTicket.current
    // always sent: the API's own default is the UTC day, the console's Last 24h
    const params: TriageQuery = { range }
    if (kind) params.kind = kind
    if (source) params.source = source
    if (state) params.state = state
    if (by === 'agents' || by === 'people') params.by = by
    if (/^\d{4}-\d{2}-\d{2}$/.test(drawn)) params.drawn = drawn
    if (zone) params.zone = zone
    if (overruled) params.overruled = true
    if (listed) {
      // two dates with neither chosen yet read as the default week, as on Cases
      if (period === 'dates' && (since || until)) {
        if (since) params.since = since
        if (until) params.until = until
      } else params.period = period === 'dates' ? '7d' : period
    }
    triageApi
      .get(params)
      .then((res) => {
        if (ticket !== loadTicket.current) return
        const reopen = reopenFinding.current
        if (reopen) {
          reopenFinding.current = null
          const found = res.data.rows.find((r) => r.finding_id === reopen)
          if (found) setOpenId(found.id)
        }
        setData(res.data)
        setPhase('ready')
      })
      .catch((e) => {
        if (ticket !== loadTicket.current) return
        setRefused(refusalOf(e) === 'permission')
        setPhase('error')
      })
  }, [kind, source, state, by, drawn, zone, overruled, listed, period, since, until, range])

  useEffect(() => {
    load()
    return pollWhileVisible(load, POLL_MS)
  }, [load])

  // the queue fills the view and scrolls inside its card (as Cases, #2151)
  useEffect(() => {
    setViewFull(true)
  }, [setViewFull])

  const toggle = (id: number) => setOpenId((current) => (current === id ? null : id))

  // no column carries a sortVal: rows stay in the server's order
  const columns = useMemo<ColumnDef<TriageRow>[]>(() => [
    { key: 'kind', label: 'Kind', render: (row) => <span className="tq-kind">{row.kind_label}</span> },
    { key: 'source', label: 'Source', className: 'col-low', render: (row) => row.source ? <SourceName source={row.source} /> : BLANK },
    {
      key: 'alert',
      label: 'Alert, in the source’s words',
      // shown only while the col-low columns are hidden (styles.css, .col-low-note)
      header: <>Alert, in the source’s words<span className="col-low-note tq-hide-note">Source, intake score, arrived and picked up in are hidden while Ask Vigil is open</span></>,
      render: (row) => {
        const text = alertText(row)
        // the full description stays reachable when a title stands in for it
        const full = row.title && row.description ? row.description : text
        return (
          <>
            <span className="tq-alert" title={full === BLANK ? undefined : full}>{text}</span>
            {row.kind === 'detection' && isPracticeSource(row.source) && <PracticeMark />}
            {row.emulation && <EmulationMark mark={row.emulation} />}
            {row.overruled && <OverruledBlock one={row.overruled} where="cell" />}
          </>
        )
      },
    },
    {
      key: 'verdict',
      label: 'Triage verdict',
      render: (row) => <Verdict verdict={row.triage} />,
    },
    {
      key: 'score',
      label: 'Intake score',
      className: 'col-low',
      header: <span className="tq-th-info">Intake score{data && <InfoTip label="How the intake score is worked out" text={data.breakdown_info.score} align="start" />}</span>,
      render: (row) => (
        <button
          type="button"
          className="tq-score"
          title="Show how this was ranked"
          aria-label="Show how this was ranked"
          aria-expanded={openId === row.id}
          onClick={(event) => {
            event.stopPropagation()
            toggle(row.id)
          }}
        >
          {BLANK}
        </button>
      ),
    },
    { key: 'arrived', label: 'Arrived (UTC)', className: 'col-low', render: (row) => <UtcTime className="tq-time" at={row.created_at} fallback={BLANK} /> },
    {
      key: 'pickup',
      label: 'Picked up in',
      className: 'col-low',
      render: (row) => <span className="tq-time">{row.pickup_seconds === null ? BLANK : spanText(row.pickup_seconds)}</span>,
    },
    {
      key: 'state',
      label: 'What happened',
      render: (row) => {
        if (row.dismissed) return <span className="tq-pill dismissed">{row.state_label}</span>
        const label = autoOpsOff && row.state === 'queued' ? QUEUED_OFF : row.state_label
        return label ? <span className={`tq-pill ${row.state}`}>{label}</span> : BLANK
      },
    },
    {
      key: 'why',
      label: 'Grouped into, and why',
      header: <span className="tq-th-info">Grouped into, and why{data && <InfoTip label="Where this comes from" text={data.breakdown_info.reason} />}</span>,
      render: (row) => {
        const door = row.case_door
        const rest = groupedRest(row)
        return (
          <span className={`tq-why${row.reason ? ' reason' : ''}`} title={`${door ?? ''}${rest}`}>
            {door && <CaseDoor id={door} openCase={openCase} />}
            {rest}
          </span>
        )
      },
    },
  ], [openCase, openId, data, autoOpsOff])

  const filtered = Boolean(kind || source || state || by || drawn || overruled)

  return (
    <div className="tq-page">
      <div className="tq-head">
        <div className="tq-title">
          {/* inline weight: the shell's unlayered h1 rule would beat the stylesheet's */}
          <h1 style={{ fontWeight: 700, letterSpacing: '-0.2px' }}>Triage queue</h1>
          <p>{autoOpsOff ? PAGE_DESC_OFF : PAGE_DESC}</p>
        </div>
        <div className="tq-head-r">
          {/* while Dismissed by or Overruled is on, the period bounds that list instead */}
          {listed ? (
            <PeriodControl period={period} since={since} until={until} onChange={changePeriod} />
          ) : (
            <RangeToggle range={range} onChange={setRange} />
          )}
          <button type="button" className="btn ghost icon" title="Refresh" aria-label="Refresh" onClick={load}>
            <Icon name="refresh" />
          </button>
        </div>
      </div>

      <IntakeBanners autoOpsOff={autoOpsOff} goSettings={goSettings} />
      {phase === 'loading' && <EmptyState loading icon="clock" title="Loading triage…" />}
      {phase === 'error' && refused && <EmptyState icon="lock" title="Triage not shown" body="Your role can’t read the triage queue." />}
      {phase === 'error' && !refused && (
        <EmptyState error icon="alert" title="Couldn’t load triage" primary={{ label: 'Retry', onClick: load, icon: 'refresh' }} />
      )}
      {phase === 'ready' && data && (
        <>
          <Cards data={data} waitingOn={waitingOn} toggleWaiting={toggleWaiting} />
          <Filters
            data={data}
            kind={kind}
            source={source}
            state={state}
            by={by}
            drawn={drawn}
            zone={zone}
            overruled={overruled}
            setFilter={setFilter}
            // clearing the filters keeps the range
            clear={() => setSearchParams(range === '24h' ? {} : { range }, { replace: true })}
            autoOpsOff={autoOpsOff}
          />
          {data.dismissal_samples && <SampleCounts samples={data.dismissal_samples} drawn={drawn} />}
          <ScopeNote by={by} drawn={drawn} overruled={overruled} data={data} />
          {data.overruled && <OverruledNote note={data.overruled} />}
          {data.overruled?.error ? (
            <EmptyState error icon="alert" title="Couldn’t read the overruled dismissals" body={`${data.overruled.error}. This is not an empty list.`} primary={{ label: 'Retry', onClick: load, icon: 'refresh' }} />
          ) : (
          <div className="tq-card" data-testid="triage-scroll">
            <DataTable
              className="tbl tq-table"
              columns={columns}
              rows={data.rows}
              rowKey={(row) => String(row.id)}
              onRowClick={(row) => toggle(row.id)}
              expandedKey={openId === null ? null : String(openId)}
              renderExpanded={(row) => (
                <Expanded
                  row={row}
                  data={data}
                  autoOpsOff={autoOpsOff === true}
                  openCase={openCase}
                  onRescued={(findingId) => {
                    reopenFinding.current = findingId
                    load()
                  }}
                />
              )}
              emptyMessage={overruled ? 'No agent dismissal was overruled in this period. Try a longer one.' : filtered ? 'Nothing in the queue matches these filters.' : 'Nothing in intake.'}
            />
          </div>
          )}
        </>
      )}
    </div>
  )
}

export default TriageScreen
