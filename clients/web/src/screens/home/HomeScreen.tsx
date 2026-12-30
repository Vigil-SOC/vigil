import { useCallback, useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import { IntakeBanners } from '../../shared/AutoOpsOffBanner'
import { useAutoOpsOff } from '../../shared/useAutoOpsOff'
import { pollWhileVisible } from '../../shared/pollWhileVisible'
import { Link, useLocation, useSearchParams } from 'react-router-dom'
import type { ConsoleScreenProps } from '../../shared/types'
import { SETUP_GUIDE } from '../../shared/setupGuide'
import { ContainmentReview } from '../../shared/ContainmentReview'
import { ContainmentTestFailed } from '../../shared/ContainmentTest'
import { approvalsApi, casesApi, configApi, day1Api, parallelRunApi, productionReportApi, productionStartApi, triageApi, type CountRange, type NeedsYouItem } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { CallArgs } from '../../shared/CallArgs'
import { visibleText } from '../../shared/visibleText'
import { HoldButton } from '../../shared/HoldButton'
import { ContainmentTargets } from '../../shared/containment'
import { approvedText } from '../../shared/practice'
import { canApprove, chosenCandidate, containmentOf } from '../../shared/containmentRead'
import { Icon } from '../../shared/icons'
import { InfoTip } from '../../shared/InfoTip'
import { LIVE_COMMANDS } from '../../shell/commandBarModel'
import { useToast } from '../../shell/toast'
import { useFusedDecision } from '../../shell/useFusedDecision'
import {
  HOME_SETUP_ID,
  clearSetupHidden,
  hideSetupStep,
  hideSetupSteps,
  OPTIONAL_STEPS,
  openSetupSteps,
  SETUP_NOT_NEEDED_CHANGED,
  readSetupHidden,
} from './setupHidden'
import { errorText, responseStatus } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { spanText } from '../../shared/duration'
import { parseUtc, utcDay } from '../../shared/utc'
import { useAuth } from '../../contexts/AuthContext'
import {
  ExampleLoadDialog,
  LOOK_AROUND,
  LOOK_AROUND_TEXT,
  PRACTICE_SENTENCE,
  SAMPLE_CLEAR_NEEDS,
  WATCH_VIGIL_WORK,
  WATCH_VIGIL_WORK_TEXT,
} from '../settings/example'
import { notifyDemoModeChanged } from '../settings/useSettings'
import { stepUpDetailOf } from '../../services/stepUp'
import { reportStamp } from '../report/stamp'
import { ConfirmDialog } from '../../shared/ui'
import { RECORD_ACCEPT_BODY, recordAcceptTitle } from '../../shared/disposition'
import { reviewWords } from '../../shared/review'
import './home.css'
import { caseLabel } from '../../shared/caseLabel'
import { FailedStepControls } from '../../shared/FailedStepControls'
import { ReleasedOutsideControls } from '../../shared/ReleasedOutsideControls'
import { isNeedsYouGroup, NeedsYouGroup } from '../../shared/NeedsYouGroup'
import { rangeWhen } from '../../shared/countRange'
import { fmtPercent } from '../../shared/percent'

const POLL_MS = 20_000
const VISIBLE = 4

/** A whole number of days within the server's bounds, else the server's own sentence. */
function lengthProblem(text: string, length: Schema<'ParallelRunStatus'>['length']): string | null {
  const days = Number(text)
  return text.trim() !== '' && Number.isInteger(days) && days >= length.min && days <= length.max ? null : length.rule
}

const PARALLEL_STATE: Record<string, string> = {
  open: 'open',
  grace: 'in its grace period',
  waiting_for_tickets: "waiting for the analysts' export",
}

/** What an upload kept and set aside, in one sentence. */
function arrivalLine(source: string, counts: Schema<'TicketCounts'>): string {
  const parts = [
    `${counts.open} open`,
    `${counts.closed} closed`,
    `${counts.closed_in_bulk} closed in bulk`,
    `${counts.closed_no_verdict} closed with no verdict`,
    ...(counts.close_unknown ? [`${counts.close_unknown} closed, close time unknown`] : []),
  ]
  const aside = Object.entries(counts.set_aside).map(([why, n]) => `${n} ${why.replace(/_/g, ' ')}`)
  return `Tickets for ${source}: kept ${counts.kept} (${parts.join(', ')})${aside.length ? `; set aside ${aside.join(', ')}` : ''}.`
}

function sameInstant(left: string | null | undefined, right: string | null | undefined): boolean {
  if (!left || !right) return false
  const a = Date.parse(left)
  const b = Date.parse(right)
  if (Number.isNaN(a) || Number.isNaN(b)) return left === right
  return a === b
}

/** datetime-local is the viewer's zone; the server takes UTC. Seconds stay, so the minute setup finished in can still be declared. */
function dateTimeLocal(iso: string | null): string {
  const d = iso ? new Date(iso) : new Date()
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

type ParallelRunBlockProps = {
  parallel: Schema<'ParallelRunStatus'>
  canWrite: boolean
  canUpload: boolean
  form: 'start' | 'extend' | null
  days: string
  busy: boolean
  refusal: string | null
  setDays: (days: string) => void
  openForm: (form: 'start' | 'extend') => void
  run: (act: () => Promise<unknown>) => Promise<void>
}

/** The Parallel Run in Home's Production start section: its record and its controls. */
function ParallelRunBlock({ parallel, canWrite, canUpload, form, days, busy, refusal, setDays, openForm, run }: ParallelRunBlockProps) {
  const current = parallel.run
  // A run waiting for its tickets is shown to those who can freeze it or upload them, and to no one else.
  const shown = current && (current.state !== 'waiting_for_tickets' || canWrite || canUpload) ? current : null
  const problem = form ? lengthProblem(days, parallel.length) : null
  const [source, setSource] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [fileKey, setFileKey] = useState(0)
  const [arrival, setArrival] = useState<string | null>(null)
  const outstanding = shown ? shown.sources.filter((id) => !shown.arrived.includes(id)) : []
  const chosen = outstanding.includes(source) ? source : outstanding.length === 1 ? outstanding[0] : ''
  const upload = () => {
    if (!shown || !chosen || !file) return
    void run(async () => {
      const { data } = await parallelRunApi.uploadTickets(shown.run_id, chosen, file)
      setArrival(arrivalLine(chosen, data.counts))
      setFile(null)
      setFileKey((n) => n + 1)
    })
  }
  const submit = () => {
    if (!form || problem) return
    const length = Number(days)
    void run(() => (form === 'start' ? parallelRunApi.start(length) : parallelRunApi.extend(current!.run_id, length)))
  }
  return (
    <>
      {shown && (
        <p className="home-report-line">
          {`Parallel Run ${PARALLEL_STATE[shown.state] ?? shown.state}: started ${reportStamp(shown.started_at)}, ${
            shown.state === 'open' ? 'ends' : 'ended'
          } ${reportStamp(shown.planned_end)}.`}
          {canWrite && shown.state === 'open' && (
            <button type="button" className="btn ghost" disabled={busy} onClick={() => void run(() => parallelRunApi.end(shown.run_id))}>
              End early
            </button>
          )}
          {canWrite && shown.state !== 'waiting_for_tickets' && (
            <button type="button" className="btn ghost" aria-expanded={form === 'extend'} disabled={busy} onClick={() => openForm('extend')}>
              Extend
            </button>
          )}
          {canWrite && shown.state === 'waiting_for_tickets' && (
            <button type="button" className="btn ghost" disabled={busy} onClick={() => void run(() => parallelRunApi.freeze(shown.run_id))}>
              Freeze without the tickets
            </button>
          )}
        </p>
      )}
      {shown?.state === 'waiting_for_tickets' && (
        <p className="home-report-line">
          {outstanding.length ? `Still waiting for the export from: ${outstanding.join(', ')}.` : 'Every source has had its tickets arrive.'}
        </p>
      )}
      {shown?.state === 'waiting_for_tickets' &&
        shown.pulls
          .filter((pull) => pull.failure && !shown.arrived.includes(pull.source))
          .map((pull) => (
            <p className="home-report-line" role="alert" key={pull.source}>
              {`Couldn't fetch the analysts' tickets: ${pull.failure}`}
              {canUpload && (
                <button type="button" className="btn ghost" disabled={busy} onClick={() => void run(() => parallelRunApi.pull(shown.run_id))}>
                  Retry
                </button>
              )}
            </p>
          ))}
      {canUpload && shown?.state === 'waiting_for_tickets' && outstanding.length > 0 && (
        <form
          className="home-production-form"
          onSubmit={(event) => {
            event.preventDefault()
            upload()
          }}
        >
          <label className="home-length">
            Source
            <select className="field-input home-upload-field" value={chosen} disabled={busy} onChange={(event) => setSource(event.target.value)}>
              <option value="">Choose a source</option>
              {outstanding.map((id) => (
                <option key={id} value={id}>
                  {id}
                </option>
              ))}
            </select>
          </label>
          <label className="home-length">
            Export file
            <input
              key={fileKey}
              type="file"
              className="field-input home-upload-field"
              accept=".json,.csv,.jsonl,.ndjson,.parquet"
              disabled={busy}
              onChange={(event) => setFile(event.target.files?.[0] ?? null)}
            />
          </label>
          <button type="submit" className="btn ghost" disabled={busy || !chosen || !file}>
            Upload tickets
          </button>
        </form>
      )}
      {arrival && <p className="home-report-line">{arrival}</p>}
      {shown?.state === 'grace' && (
        <p className="home-report-line">Vigil's side is fixed at {reportStamp(shown.cutoff)}.</p>
      )}
      {canWrite && !current && parallel.start && (
        <p className="home-report-line">
          <button type="button" className="btn ghost" aria-expanded={form === 'start'} disabled={busy || !parallel.start.allowed} onClick={() => openForm('start')}>
            Start a Parallel Run
          </button>
          {!parallel.start.allowed && parallel.start.reason}
        </p>
      )}
      {canWrite && form && (
        <form
          className="home-production-form"
          onSubmit={(event) => {
            event.preventDefault()
            submit()
          }}
        >
          {form === 'start' && (
            <p className="home-report-line">
              A Parallel Run compares the team's current decisions with Vigil's on the same live alerts.
            </p>
          )}
          <label className="home-length">
            {form === 'start' ? 'Length in days' : 'New total length in days'}
            <input
              type="number"
              className="field-input"
              aria-invalid={problem !== null}
              min={parallel.length.min}
              max={parallel.length.max}
              value={days}
              disabled={busy}
              onChange={(event) => setDays(event.target.value)}
            />
          </label>
          <button type="submit" className="btn ghost" disabled={busy || problem !== null}>
            {form === 'start' ? 'Start' : 'Save'}
          </button>
          {problem && <p role="alert">{problem}</p>}
        </form>
      )}
      {refusal && <p role="alert">{refusal}</p>}
    </>
  )
}

/** The Deployment Survey step's command for the install shape Vigil detected, the other shape's one click away. */
function SurveyCommands({ help }: { help: NonNullable<Schema<'SetupStepsResponse'>['deployment_survey']> }) {
  const [first, ...others] = help.commands
  const [more, setMore] = useState(false)
  return (
    <div className="home-survey">
      <code title={first.label}>{first.command}</code>
      {more &&
        others.map((c) => (
          <p key={c.shape}>
            {c.label}
            <code>{c.command}</code>
          </p>
        ))}
      {others.length > 0 && (
        <button type="button" className="home-step-skip" aria-expanded={more} onClick={() => setMore(!more)}>
          {more ? 'Hide other installs' : 'Other installs'}
        </button>
      )}
    </div>
  )
}

const STEP_ACTION: Record<string, string> = {
  connect_tools: 'Set up',
  notify: 'Set up',
  rules: 'Link',
  history: 'Import',
  per_agent: 'Pick',
  custom_skill: 'Add',
  deployment_survey: 'Upload',
}

type Milestone = Schema<'SetupMilestone'>
const SITE_AGENT = { id: 'site_context', name: 'Site context agent' }

/** What a milestone's state reads as; sample data never ticks. */
function milestoneState(m: Milestone): string {
  const first = m.reached_at ? utcDay(m.reached_at) : null
  if (m.state === 'met') return first ? `Reached ${first}` : 'Reached'
  const now = m.state === 'sample_only' ? 'Done on sample data' : m.state === 'not_checked' ? 'Not checked' : 'Not yet'
  return first ? `${now} · first reached ${first}` : now
}

const KIND_LABEL: Record<NeedsYouItem['kind'], string> = {
  approval: 'Approval',
  checkpoint: 'Checkpoint',
  recommendation: 'Recommended action',
  parked: 'Stopped at a limit',
  blocked: 'Blocked',
  open_case: 'Case',
  containment_review: 'Containment to review',
  containment_test_failed: 'Containment test failed',
  failed_step: 'Failed step',
  released_outside: 'Released outside Vigil',
}

// A parked hunt, a blocked run and an open case are answered on the case, not approved from this card.
function answersOnCase(item: NeedsYouItem): boolean {
  return item.kind === 'parked' || item.kind === 'blocked' || item.kind === 'open_case'
}

type Pickup = { share: number; launched: number; today: number; range: CountRange }

const READINESS_TIP = {
  source: 'Background service, model routability and integration health',
  calculation: 'Computed when Home reads it',
  limit: 'None',
}

const SETUP_TIP = {
  source: 'Setup steps',
  calculation: 'Fixed order; steps hidden with Not now or marked Not needed for the install are left out, done steps show a tick',
  limit: 'None',
}

const NEEDS_TIP = {
  source: 'Open cases waiting on a person, pending approvals, checkpoints, hunts stopped at a limit, blocked runs and failed steps',
  calculation: 'Counted by case, plus one for an item with no case. The server orders them; Home shows the top four.',
}

const FIRST_RUN_HEADLINE = 'Nothing is connected yet, so nothing needs you'

function headline(count: number, autoOpsOff: boolean): string {
  const rest = autoOpsOff ? 'AutoOps is off, so no alert is being worked.' : 'Everything else is running.'
  if (count === 0) return autoOpsOff ? 'Board clear. AutoOps is off, so no alert is being worked.' : 'Board clear.'
  if (count === 1) return `Needs you: 1. ${rest}`
  return `Needs you: ${count}. ${rest}`
}

// Same form as the parked-runs banner above it (spanText)
function waited(createdAt: string): string {
  const then = parseUtc(createdAt)?.getTime()
  if (then === undefined) return ''
  const seconds = Math.floor((Date.now() - then) / 1000)
  return seconds < 60 ? 'Waited under a minute' : `Waited ${spanText(seconds)}`
}

const decisionFailText = (err: unknown) => errorText(err, 'Could not update that decision')

function briefText(text: string): string {
  const flat = text.replace(/\s+/g, ' ').trim()
  if (flat.length <= 60) return flat
  const head = flat.slice(0, 61)
  const cut = head.includes(' ') ? head.slice(0, head.lastIndexOf(' ')) : flat.slice(0, 60)
  return `${cut.replace(/[\s.,;:—-]+$/, '')}…`
}

/**
 * The ask as verb and object. A hypothesis approval names the explanation it starts
 * testing, shortened, with every one it tests in full on hover; the benign one is what they are
 * tested against, not what is approved. Anything else reads as served.
 */
function cardAsk(item: NeedsYouItem): { text: string; full: string } {
  const tested = (item.hypotheses ?? []).filter((h) => h.provenance !== 'base_rate' && h.statement.trim())
  if (tested.length === 0) return { text: item.title, full: item.title }
  const more = tested.length > 1 ? ` and ${tested.length - 1} more` : ''
  return {
    text: `Start testing “${briefText(tested[0].statement)}”${more}`,
    full: tested.map((h) => h.statement).join('\n'),
  }
}

function DecisionCard({
  item,
  busy,
  onApprove,
  onReject,
  onOpenCase,
  onChanged,
  notice,
}: {
  item: NeedsYouItem
  busy: boolean
  /** A failed step was run again or dealt with: read the list again. */
  onChanged: () => void
  onApprove: (item: NeedsYouItem, fused: boolean, candidate?: string, recordOnly?: boolean) => void
  onReject: (item: NeedsYouItem, reason: string) => void
  onOpenCase: (id: string) => void
  /** A carrier mismatch: the step, with the current state, for another decision. */
  notice?: string
}) {
  const { can } = useAuth()
  // Deciding is refused to a hidden-identity person, who may still read the card: no button for it.
  const mayApprove = can('post /api/approvals/{action_id}/approve')
  const mayReject = can('post /api/approvals/{action_id}/reject')
  const [rejecting, setRejecting] = useState(false)
  const [reason, setReason] = useState('')
  const [picked, setPicked] = useState<string | null>(null)
  const [confirming, setConfirming] = useState(false)
  const caseId = item.case_id
  const asking = item.case_ids?.length ?? 0
  const openCase = item.kind === 'open_case'
  const outside = item.kind === 'released_outside'
  const failedStep = item.kind === 'failed_step' || outside
  const caseWait = answersOnCase(item)
  const group = openCase && isNeedsYouGroup(item.group) ? item.group : null
  // On a restricted case you can't read: only its readers see it or decide it.
  const restricted = Boolean(item.restricted)
  const caseTitle = !restricted && item.case_title?.trim() ? item.case_title.trim() : null
  // Case-level waits lead with the case name so multiple held or blocked cases stay distinct;
  // the wait or block reason sits underneath. Caseless items keep their own title.
  const ask = caseWait ? { text: caseTitle || item.title, full: caseTitle || item.title } : cardAsk(item)
  const waitReason = restricted
    ? ''
    : openCase
      ? item.reason && item.reason !== ask.text
        ? item.reason
        : ''
      : item.kind === 'blocked' && caseTitle
        ? [item.title, item.reason].filter(Boolean).join(' · ')
        : item.kind === 'parked' && caseTitle
          ? item.reason || item.title
          : ''
  const meta = restricted
    ? 'Only the readers of its case can see or decide it'
    : [caseId && caseLabel(caseId), asking > 1 && `requested by ${asking} cases`, (caseWait && waitReason) || failedStep ? item.waiting : item.waiting || item.reason]
        .filter(Boolean)
        .join(' · ')
  // An isolation or disable acts on a resolved vendor record: none, and there is nothing to approve.
  // A step Vigil can't carry out is recorded instead: Accept stays available with no carrier.
  const containment = restricted ? null : containmentOf(item.containment)
  const recording = item.can_carry_out === false && (item.kind === 'approval' || item.kind === 'recommendation')
  const decidable = !restricted && !caseWait && !failedStep
  const approvable = decidable && mayApprove && (recording || !(containment && containment.candidates.length === 0))
  const ready = !busy && (recording || canApprove(containment, picked))
  const candidate = recording ? undefined : chosenCandidate(containment, picked)
  const verb = recording || item.kind !== 'checkpoint' ? 'Accept' : 'Approve'
  const linkClass = caseWait ? 'home-btn primary' : 'home-btn ghost'
  const review = restricted ? '' : reviewWords(item.review)

  return (
    <article className="home-card">
      <div className="home-card-top">
        <span className="home-waited">{waited(item.created_at)}</span>
        <span className="home-kind">
          {group ? <NeedsYouGroup group={group} /> : KIND_LABEL[item.kind]}
        </span>
      </div>
      <h3 title={visibleText(ask.full)}>{visibleText(ask.text)}</h3>
      {!caseWait && caseTitle && (
        <p className="home-card-case" title={visibleText(caseTitle)}>
          {visibleText(caseTitle)}
        </p>
      )}
      {waitReason && (
        <p className="home-card-reason" title={visibleText(waitReason)}>
          {visibleText(waitReason)}
        </p>
      )}
      <CallArgs tool={item.tool} args={item.args} />
      {containment && <ContainmentTargets containment={containment} picked={picked} onPick={setPicked} group={item.source_id} />}
      {meta && (
        <p className="home-card-meta" title={meta}>
          {meta}
        </p>
      )}
      {review && <p className="home-card-note">{review}</p>}
      {failedStep && !restricted && item.reason && <p className="home-card-note">{item.reason}</p>}
      {notice && <p className="home-card-note" role="alert">{notice}</p>}
      <div className="home-actions">
        {/* A hunt stopped at a limit is answered with Keep going on its case, not approved here. */}
        {!approvable ? null : recording ? (
          <button type="button" className="home-btn primary" aria-label={`${verb} ${ask.text}`} disabled={!ready} onClick={() => setConfirming(true)}>
            {verb}
          </button>
        ) : item.reversibility === 'reversible' ? (
          <button type="button" className="home-btn primary" aria-label={`${verb} ${ask.text}`} disabled={!ready} onClick={() => onApprove(item, true, candidate)}>
            {verb}
          </button>
        ) : (
          <HoldButton label={verb} name={`${verb} ${ask.text}`} disabled={!ready} onConfirm={() => onApprove(item, false, candidate)} />
        )}
        {!decidable || !mayReject ? null : rejecting ? (
          <form
            className="home-reject"
            onSubmit={(event) => {
              event.preventDefault()
              const text = reason.trim()
              if (!text) return
              onReject(item, text)
            }}
          >
            <textarea
              className="feedback-box"
              aria-label="Rejection reason"
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              placeholder="Why is this being rejected?"
              autoFocus
            />
            <button type="submit" className="home-btn secondary" disabled={busy || !reason.trim()}>
              Reject
            </button>
          </form>
        ) : (
          <button type="button" className="home-btn secondary" aria-label={`Reject ${ask.text}`} disabled={busy} onClick={() => setRejecting(true)}>
            Reject
          </button>
        )}
        {failedStep && !restricted && (outside ? <ReleasedOutsideControls item={item} variant="home" onChanged={onChanged} /> : <FailedStepControls item={item} variant="home" onChanged={onChanged} />)}
        {caseId && (
          <Link
            className={linkClass}
            to={`/cases?case=${encodeURIComponent(caseId)}`}
            aria-label={openCase ? `Open case ${caseLabel(caseId)}` : undefined}
            onClick={(event) => {
              if (event.metaKey || event.ctrlKey || event.shiftKey) return // new tab or window
              event.preventDefault()
              onOpenCase(caseId)
            }}
          >
            {openCase ? 'Open case' : 'View case'}
          </Link>
        )}
        {!caseId && item.finding_id && (
          <Link className={linkClass} to={`/overview?alert=${encodeURIComponent(item.finding_id)}`}>
            Open alert
          </Link>
        )}
        {!caseId && !item.finding_id && item.run_id && (
          <Link
            className={linkClass}
            to={`/workflows?run=${encodeURIComponent(item.run_id)}`}
          >
            Open run
          </Link>
        )}
      </div>
      <ConfirmDialog
        open={confirming}
        title={recordAcceptTitle(visibleText(ask.text))}
        body={RECORD_ACCEPT_BODY}
        confirmLabel="Accept"
        danger={false}
        busy={busy}
        onConfirm={() => {
          setConfirming(false)
          onApprove(item, false, undefined, true)
        }}
        onClose={() => setConfirming(false)}
      />
    </article>
  )
}

/** A containment left in force with no end time, due for review (#7015): answered here or on its case. */
function ReviewCard({ item, onOpenCase, onAnswered }: { item: NeedsYouItem; onOpenCase: (id: string) => void; onAnswered: () => void }) {
  const caseId = item.case_id
  const caseTitle = item.case_title?.trim()
  return (
    <article className="home-card">
      <div className="home-card-top">
        <span className="home-waited">{waited(item.created_at)}</span>
        <span className="home-kind">{KIND_LABEL[item.kind]}</span>
      </div>
      <h3 title={visibleText(item.title)}>{visibleText(item.title)}</h3>
      {caseTitle && (
        <p className="home-card-case" title={visibleText(caseTitle)}>
          {visibleText(caseTitle)}
        </p>
      )}
      {item.kind === 'containment_test_failed' ? (
        <ContainmentTestFailed item={item} onAnswered={onAnswered} buttonClass="home-btn secondary" />
      ) : (
        <ContainmentReview item={item} onAnswered={onAnswered} buttonClass="home-btn secondary" />
      )}
      {caseId && (
        <div className="home-actions">
          <Link
            className="home-btn ghost"
            to={`/cases?case=${encodeURIComponent(caseId)}`}
            aria-label={`Open case ${caseLabel(caseId)}`}
            onClick={(event) => {
              if (event.metaKey || event.ctrlKey || event.shiftKey) return // new tab or window
              event.preventDefault()
              onOpenCase(caseId)
            }}
          >
            Open case
          </Link>
        </div>
      )}
    </article>
  )
}

type Assigned = Schema<'CaseQueueItem'>
const ASSIGNED_LIMIT = 10
type Read<T> = { ok: true; data: T } | { ok: false; err: unknown } | null

/** A section's read, or null without asking when can() refuses its route: the section is not offered. */
const readIf = <T,>(allowed: boolean, call: () => Promise<{ data: T }>): Promise<Read<T>> =>
  allowed
    ? call().then(
        (res) => ({ ok: true as const, data: res.data }),
        (err: unknown) => ({ ok: false as const, err }),
      )
    : Promise.resolve(null)

export default function HomeScreen({ openCase, startTour, fillCommand, onCommandHost, goSettings, openChat }: ConsoleScreenProps) {
  const autoOpsOff = useAutoOpsOff()
  const [items, setItems] = useState<NeedsYouItem[]>([])
  // The server's case count, the same field the bell stores. Null until the first read lands.
  const [needsCount, setNeedsCount] = useState<number | null>(null)
  const [share, setShare] = useState<Pickup | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [showAll, setShowAll] = useState(false)
  const [setup, setSetup] = useState<Schema<'SetupStepsResponse'> | null>(null)
  const [setupError, setSetupError] = useState<string | null>(null)
  const [readiness, setReadiness] = useState<Schema<'InstallReadiness'> | null>(null)
  const [readinessError, setReadinessError] = useState<string | null>(null)
  const [hidden, setHidden] = useState<string[]>(() => readSetupHidden())
  const [demoMessage, setDemoMessage] = useState<string | null>(null)
  const [demoBusy, setDemoBusy] = useState(false)
  const [pickingExample, setPickingExample] = useState(false)
  const busyRef = useRef<string | null>(null)
  const loadTicket = useRef(0)
  const { notify, pending, settled } = useToast()
  const { can, user, refreshUser } = useAuth()
  const me = user?.username ?? ''
  // Each section is offered only when can() allows its read, so nobody sees a refusal (#6998).
  const canNeeds = can('get /api/approvals/needs-you')
  const canTriage = can('get /api/triage')
  const canReady = can('get /api/install-readiness')
  const canSetup = can('get /api/config/setup-steps')
  const canDay1 = can('get /api/day1-report/status')
  const canProduction = can('get /api/production-start')
  const canProductionReport = can('get /api/production-report/status')
  const canParallel = can('get /api/parallel-run')
  const canAssigned = Boolean(me) && can('get /api/cases')
  const [assigned, setAssigned] = useState<{ cases: Assigned[]; total: number } | null>(null)
  const [assignedError, setAssignedError] = useState<string | null>(null)
  // each report control on the route it calls
  const canRerunDay1 = can('post /api/day1-report')
  const canRunProduction = can('post /api/production-report')
  const canDeclare = can('put /api/production-start')
  const canChangeParallel = can('post /api/parallel-run')
  const canClearSamples = can('delete /api/ingest/sample-alerts')
  const canLoadSamples = can('post /api/ingest/sample-alerts')
  const canUploadTickets = can('post /api/parallel-run/{run_id}/tickets')
  const [reportLine, setReportLine] = useState<Schema<'Day1Status'> | null>(null)
  const [reportError, setReportError] = useState<string | null>(null)
  const [rerunning, setRerunning] = useState(false)
  const [production, setProduction] = useState<Schema<'ProductionStart'> | null>(null)
  const [productionError, setProductionError] = useState<string | null>(null)
  const [productionReport, setProductionReport] = useState<Schema<'ProductionReportStatus'> | null>(null)
  const [productionReportError, setProductionReportError] = useState<string | null>(null)
  const [runningProduction, setRunningProduction] = useState(false)
  const [declareOpen, setDeclareOpen] = useState(false)
  const [declareAt, setDeclareAt] = useState('')
  const [declaring, setDeclaring] = useState(false)
  const [declareError, setDeclareError] = useState<string | null>(null)
  const [parallel, setParallel] = useState<Schema<'ParallelRunStatus'> | null>(null)
  const [parallelError, setParallelError] = useState<string | null>(null)
  const [parallelForm, setParallelForm] = useState<'start' | 'extend' | null>(null)
  const [parallelDays, setParallelDays] = useState('')
  const [parallelBusy, setParallelBusy] = useState(false)
  const [parallelRefusal, setParallelRefusal] = useState<string | null>(null)
  const [notices, setNotices] = useState<Record<string, string>>({})

  const load = useCallback(async () => {
    const ticket = ++loadTicket.current
    const needs = readIf(canNeeds, () => approvalsApi.needsYou())
    const shareRead = canTriage
      ? triageApi.get({ range: 'today' }).then(
          (res) => {
            const { share: value, launched_or_merged: launched, created_today: today } = res.data.strip.picked_up
            return typeof value === 'number' ? { share: value, launched, today, range: res.data.range } : null
          },
          () => null,
        )
      : Promise.resolve(null)
    const readyRead = readIf(canReady, () => configApi.getInstallReadiness())
    const setupRead = readIf(canSetup, () => configApi.getSetupSteps())
    const reportRead = readIf(canDay1, () => day1Api.status())
    const productionRead = readIf(canProduction, () => productionStartApi.get())
    const productionReportRead = readIf(canProductionReport, () => productionReportApi.status())
    const parallelRead = readIf(canParallel, () => parallelRunApi.get())
    // the same owner filter as the Cases screen's Assigned to me; open cases by default
    const assignedRead = readIf(canAssigned, () => casesApi.getAll({ assignee: me, limit: ASSIGNED_LIMIT }))
    const [needsResult, pickup, readyResult, setupResult, reportResult, productionResult, productionReportResult, parallelResult, assignedResult] =
      await Promise.all([
        needs,
        shareRead,
        readyRead,
        setupRead,
        reportRead,
        productionRead,
        productionReportRead,
        parallelRead,
        assignedRead,
      ])
    if (ticket !== loadTicket.current) return
    setShare(pickup)
    if (assignedResult?.ok) {
      setAssigned({ cases: assignedResult.data.cases ?? [], total: assignedResult.data.total })
      setAssignedError(null)
    } else if (assignedResult) {
      setAssignedError(errorText(assignedResult.err, 'Could not load your cases'))
    }
    if (!readyResult) {
      // not offered
    } else if (readyResult.ok) {
      setReadiness(readyResult.data)
      setReadinessError(null)
    } else {
      setReadinessError(errorText(readyResult.err, 'Could not load install readiness'))
    }
    if (!setupResult) {
      // not offered
    } else if (setupResult.ok) {
      setSetup(setupResult.data)
      setSetupError(null)
    } else {
      setSetupError(
        refusalOf(setupResult.err) === 'permission'
          ? 'Setup steps not shown: your role can’t read them.'
          : errorText(setupResult.err, 'Could not load setup steps'),
      )
    }
    if (!reportResult) {
      // not offered
    } else if (reportResult.ok) {
      setReportLine(reportResult.data)
      setReportError(null)
    } else if ((reportResult.err as { response?: { status?: number } })?.response?.status === 403) {
      setReportLine(null)
      setReportError(null)
    } else {
      setReportError(errorText(reportResult.err, 'Could not load the Day 1 Report'))
    }
    if (!productionResult) {
      // not offered
    } else if (productionResult.ok) {
      setProduction(productionResult.data)
      setProductionError(null)
    } else if ((productionResult.err as { response?: { status?: number } })?.response?.status === 403) {
      setProduction(null)
      setProductionError(null)
    } else {
      setProductionError(errorText(productionResult.err, 'Could not load the production start'))
    }
    if (!productionReportResult) {
      // not offered
    } else if (productionReportResult.ok) {
      setProductionReport(productionReportResult.data)
      setProductionReportError(null)
    } else if ((productionReportResult.err as { response?: { status?: number } })?.response?.status === 403) {
      setProductionReport(null)
      setProductionReportError(null)
    } else {
      setProductionReportError(errorText(productionReportResult.err, 'Could not load the Production Start Report'))
    }
    if (!parallelResult) {
      // not offered
    } else if (parallelResult.ok) {
      setParallel(parallelResult.data)
      setParallelError(null)
    } else if ((parallelResult.err as { response?: { status?: number } })?.response?.status === 403) {
      setParallel(null)
      setParallelError(null)
    } else {
      setParallelError(errorText(parallelResult.err, 'Could not load the Parallel Run'))
    }
    if (!needsResult) return
    if (!needsResult.ok) {
      setError(errorText(needsResult.err, 'Could not load what needs you'))
      return
    }
    setItems(needsResult.data.items ?? [])
    setNeedsCount(needsResult.data.count)
    setError(null)
  }, [canNeeds, canTriage, canReady, canSetup, canDay1, canProduction, canProductionReport, canParallel, canAssigned, me])

  useEffect(() => {
    void load()
    return pollWhileVisible(() => void load(), POLL_MS)
  }, [load])

  // a fused commit just landed or failed (possibly after Home was left and reopened): refresh
  const seenSettled = useRef(settled)
  useEffect(() => {
    if (seenSettled.current === settled) return
    seenSettled.current = settled
    void load()
  }, [settled, load])

  const dismiss = (id: string) => setHidden(hideSetupStep(hidden, id))
  // Hide setup hides every served step; a step the server starts serving later shows up again
  const hideAll = () => setHidden(hideSetupSteps(hidden, (setup?.steps ?? []).map((step) => step.id)))
  const showHidden = () => setHidden(clearSetupHidden())
  // Not needed is for the install, kept on the server; Not now stays per browser
  const canMarkNotNeeded = can('put /api/config/setup-steps/not-needed')
  // a missing permission re-reads who this is, so the control goes; anything else keeps its words
  const refusedText = (err: unknown, refused: string, fallback: string) => {
    if (refusalOf(err) !== 'permission') return errorText(err, fallback)
    void refreshUser()
    return refused
  }
  const notNeeded = setup?.not_needed ?? []
  const [notNeededBusy, setNotNeededBusy] = useState(false)
  const markNotNeeded = async (ids: string[], value: boolean) => {
    if (notNeededBusy) return
    setNotNeededBusy(true)
    try {
      await configApi.putSetupNotNeeded(ids, value)
      await load()
      window.dispatchEvent(new Event(SETUP_NOT_NEEDED_CHANGED))
    } catch (err) {
      if (!stepUpDetailOf(err)) notify('err', refusedText(err, 'Your role can no longer mark steps Not needed.', 'Could not save Not needed'))
    } finally {
      setNotNeededBusy(false)
    }
  }

  // ?section=setup (the shell's Finish setup chip) scrolls to whichever setup list is showing,
  // once the steps have loaded and picked it
  const [searchParams] = useSearchParams()
  const { key: locationKey } = useLocation()
  const wantsSetup = searchParams.get('section') === 'setup'
  const setupSettled = setup !== null || setupError !== null
  useEffect(() => {
    if (wantsSetup && setupSettled) document.getElementById(HOME_SETUP_ID)?.scrollIntoView?.({ block: 'start' })
  }, [wantsSetup, setupSettled, locationKey])

  const exploreDemo = async () => {
    setDemoBusy(true)
    try {
      const res = await configApi.setDemoMode(true)
      const message = res.data?.message
      setDemoMessage(typeof message === 'string' ? message : '')
      setSetup((current) => (current ? { ...current, demo_enabled: true } : current))
      notifyDemoModeChanged()
    } catch (err) {
      setSetupError(errorText(err, 'Could not enable demo mode'))
    } finally {
      setDemoBusy(false)
    }
  }

  // Reversible approve and every reject commit through the toast's undo fuse, shared with the case
  // page's decision block. A held (irreversible) approve commits at once. A recorded accept
  // (nothing for Vigil to run) commits when its confirmation closes.
  const failText = useCallback((err: unknown, sourceId: string) => {
    const text = decisionFailText(err)
    if (responseStatus(err) === 409) setNotices((held) => ({ ...held, [sourceId]: text }))
    return text
  }, [])
  const fused = useFusedDecision(failText)

  const approve = (item: NeedsYouItem, fuse: boolean, candidate?: string, recordOnly?: boolean) => {
    setNotices((held) => {
      if (!(item.source_id in held)) return held
      const next = { ...held }
      delete next[item.source_id]
      return next
    })
    if (recordOnly) {
      void run(item.source_id, () => approvalsApi.approve(item.source_id, undefined, true), `Accepted: ${item.title}`)
      return
    }
    if (fuse) return fused.approve(item, candidate)
    // An isolation or disable runs on approval: say what the vendor answered.
    void run(item.source_id, () => approvalsApi.approve(item.source_id, candidate), (res) => approvedText(item.title, res))
  }

  const run = async (id: string, act: () => Promise<unknown>, doneText: string | ((res: unknown) => string)) => {
    if (busyRef.current) return
    busyRef.current = id
    setBusy(id)
    try {
      const res = await act()
      notify('ok', typeof doneText === 'string' ? doneText : doneText(res))
      await load()
    } catch (err) {
      const text = errorText(err, 'Could not update that decision')
      // A carrier mismatch names the current state and the step is decided again. Any other
      // refusal, including four-eyes, stays the page alert it was. Re-read either way, so a
      // step someone else already decided is not still offered.
      const mismatch = responseStatus(err) === 409
      if (mismatch) setNotices((held) => ({ ...held, [id]: text }))
      await load()
      if (!mismatch) setError(text)
    } finally {
      busyRef.current = null
      setBusy(null)
    }
  }

  // A card whose fuse is running drops out of the list. The number stays the server's count.
  const shown = items.filter((it) => !pending.includes(it.source_id))
  const shownCount = needsCount
  const visible = showAll ? shown : shown.slice(0, VISIBLE)
  const rest = shown.slice(visible.length)
  const moreWaiting = rest.length
  const openSteps = openSetupSteps(setup?.steps ?? [], hidden)
  // Get more is a status board: every step not hidden with Not now, done ones included
  const boardSteps = (setup?.steps ?? []).filter((step) => !hidden.includes(step.id))
  const firstOpenId = boardSteps.find((step) => !step.done && !OPTIONAL_STEPS.includes(step.id))?.id
  // optional steps carry no number, so the board's numbers are the steps the chip counts
  const boardNo = new Map(boardSteps.filter((step) => !OPTIONAL_STEPS.includes(step.id)).map((step, i) => [step.id, i + 1]))
  const noAlerts = setup !== null && setup.alerts_exist === 0
  const stepTag = (step: { id: string; done: boolean }) =>
    OPTIONAL_STEPS.includes(step.id) ? 'Optional' : !step.done && hidden.includes(step.id) ? 'Not now' : null
  // open steps first, then done ones, each in served order; the first open step is "next"
  const checklist = [
    ...(setup?.steps ?? []).filter((step) => !step.done),
    ...(setup?.steps ?? []).filter((step) => step.done),
  ]
  const nextStepId = [...(setup?.milestones ?? []).flatMap((m) => checklist.filter((step) => step.milestone === m.id)), ...checklist.filter((step) => !step.milestone)].find(
    (step) => !step.done && !OPTIONAL_STEPS.includes(step.id),
  )?.id
  const anyHidden = (setup?.steps ?? []).some((step) => hidden.includes(step.id))
  const milestones = setup?.milestones ?? []
  const allMet = milestones.length > 0 && milestones.every((m) => m.state === 'met')
  // the existing Hide setup: every open step hidden with Not now
  const setupHidden = anyHidden && openSteps.length === 0
  // with alerts, Get Vigil ready replaces Get more from Vigil until all five are met or it is hidden
  const showReady = setup !== null && (noAlerts || (!allMet && !setupHidden))
  // steps under their milestone, steps with none after; open steps before done ones in each
  const stepsOf = (id: string | null) => checklist.filter((step) => (step.milestone ?? null) === id)
  const looseSteps = stepsOf(null)
  const canChat = !!openChat && can('post /api/claude/chat/stream')
  const hideSetupButton = (
    <button type="button" className="home-step-skip" onClick={hideAll}>
      Hide setup
    </button>
  )
  const showHiddenButton = (
    <button type="button" className="home-step-skip" onClick={showHidden}>
      Show hidden steps
    </button>
  )
  const bringBackButton = canMarkNotNeeded && notNeeded.length > 0 && (
    <button
      type="button"
      className="home-step-skip"
      disabled={notNeededBusy}
      onClick={() => void markNotNeeded(notNeeded, false)}
    >
      Bring back {notNeeded.length} not needed step{notNeeded.length === 1 ? '' : 's'}
    </button>
  )
  const checkItem = (step: Schema<'SetupStep'>) => {
    const next = step.id === nextStepId
    return (
      <li key={step.id} className={`home-check${step.done ? ' done' : ''}${next ? ' next' : ''}`}>
        <span className="home-tick" aria-hidden="true">
          {step.done && <Icon name="check" size={13} />}
        </span>
        <div>
          <h3>
            {step.title}
            {step.done && <span className="sr-only"> (done)</span>}
            {stepTag(step) && <> <span className="home-step-tag">{stepTag(step)}</span></>}
          </h3>
          <p>{step.state_line}</p>
          {step.id === 'deployment_survey' && setup?.deployment_survey && <SurveyCommands help={setup.deployment_survey} />}
        </div>
        <Link className={next ? 'btn primary' : 'btn'} to={step.href}>
          {step.done ? 'Edit' : (STEP_ACTION[step.id] ?? 'Open')}
        </Link>
      </li>
    )
  }
  const placedAction = (m: Milestone) =>
    m.id === 'placed' &&
    m.state !== 'met' &&
    (canChat ? (
      <button type="button" className={m.next ? 'btn primary' : 'btn'} onClick={() => openChat?.(undefined, { agent: SITE_AGENT })}>
        Describe your site
      </button>
    ) : (
      <Link className={m.next ? 'btn primary' : 'btn'} to="/settings?section=autoinvestigate">
        Site settings
      </Link>
    ))
  const readyBlock = (id?: string) => (
    <div className="home-ready" id={id}>
      <div className="home-ready-head">
        <div>
          <h2>Get Vigil ready</h2>
          <p>{setup?.line || 'Tick steps off as you go.'}</p>
        </div>
        <div className="home-head-actions">
          {canChat && (
            <button type="button" className="btn" onClick={() => openChat?.(undefined, { agent: SETUP_GUIDE })}>
              Open the setup guide
            </button>
          )}
          {/* with no alerts the checklist keeps rendering (ON-P2); with alerts, Hide setup drops the block */}
          {anyHidden ? showHiddenButton : (openSteps.length > 0 || (!noAlerts && boardSteps.length > 0)) && hideSetupButton}
          {bringBackButton}
        </div>
      </div>
      <ol className="home-milestones" aria-label="Setup milestones">
        {milestones.map((m) => {
          const steps = stepsOf(m.id)
          return (
            <li key={m.id} className={`home-milestone ${m.state}${m.next ? ' next' : ''}`}>
              <div className="home-milestone-head">
                <span className="home-tick" aria-hidden="true">
                  {m.state === 'met' && <Icon name="check" size={13} />}
                </span>
                <div>
                  <h3>
                    {m.title}
                    {m.next && <> <span className="home-step-tag">Next</span></>}
                    <span className="home-milestone-state"> · {milestoneState(m)}</span>
                  </h3>
                  <p>{m.gives}</p>
                  {m.state === 'not_checked' && m.reason && <p className="home-milestone-reason">{m.reason}</p>}
                </div>
                {placedAction(m)}
              </div>
              {steps.length > 0 && (
                <ul className="home-checks" aria-label={`${m.title} steps`}>
                  {steps.map(checkItem)}
                </ul>
              )}
            </li>
          )
        })}
      </ol>
      {looseSteps.length > 0 && (
        <ul className="home-checks home-checks-loose" aria-label="More setup steps">
          {looseSteps.map(checkItem)}
        </ul>
      )}
    </div>
  )

  // Later commands stay in the palette. A trailing space is the bar's signal to open that command's preview.
  // Only the commands this person can run are offered.
  const shownChips = fillCommand ? LIVE_COMMANDS.filter((c) => can(c.needs.route)) : []
  const boardClear = shownCount === 0 && shown.length === 0 && !error && !noAlerts

  const openDeclare = () => {
    setDeclareError(null)
    setDeclareOpen((open) => {
      if (open) return false
      setDeclareAt(dateTimeLocal(production?.started_at ?? null))
      return true
    })
  }

  const saveProduction = async (startedAt: string | null) => {
    setDeclaring(true)
    setDeclareError(null)
    try {
      await productionStartApi.set(startedAt)
      setDeclareOpen(false)
      await load()
    } catch (err) {
      // the typed time stays in the form's state
      if (!stepUpDetailOf(err)) setDeclareError(refusedText(err, 'Your role can no longer change the production start.', 'Could not save the production start'))
    } finally {
      setDeclaring(false)
    }
  }

  const declareProduction = () => {
    const started = new Date(declareAt)
    if (Number.isNaN(started.getTime())) {
      setDeclareError('Enter a time.')
      return
    }
    void saveProduction(started.toISOString())
  }

  const openParallelForm = (form: 'start' | 'extend') => {
    setParallelRefusal(null)
    if (parallelForm === form) {
      setParallelForm(null)
      return
    }
    setParallelDays(String(form === 'start' ? parallel?.length.default ?? 7 : parallel?.run?.length_days ?? ''))
    setParallelForm(form)
  }

  // Each control shows the server's refusal as it words it, and reloads either way.
  const runParallel = async (act: () => Promise<unknown>) => {
    setParallelBusy(true)
    setParallelRefusal(null)
    try {
      await act()
      setParallelForm(null)
    } catch (err) {
      if (!stepUpDetailOf(err)) setParallelRefusal(errorText(err, 'Could not change the Parallel Run'))
    } finally {
      setParallelBusy(false)
      await load()
    }
  }

  const runProduction = async () => {
    setRunningProduction(true)
    try {
      await productionReportApi.run()
      notify('ok', 'Production Start Report is ready.')
      await load()
    } catch (err) {
      if (!stepUpDetailOf(err)) notify('err', refusedText(err, 'Your role can no longer run the Production Start Report.', 'Could not run the Production Start Report'))
    } finally {
      setRunningProduction(false)
    }
  }

  const rerunReport = async () => {
    setRerunning(true)
    try {
      await day1Api.run()
      notify('ok', 'Day 1 Report is ready.')
      await load()
    } catch (err) {
      if (!stepUpDetailOf(err)) notify('err', refusedText(err, 'Your role can no longer run the Day 1 Report.', 'Could not run the Day 1 Report'))
    } finally {
      setRerunning(false)
    }
  }

  const sectionHead = (title: string, sub: string | null, tip: ReactNode, link: ReactNode) => (
    <div className="home-head">
      <div className="home-head-title">
        <h2>{title}</h2>
        {sub && <span className="home-sub">{sub}</span>}
        {tip}
      </div>
      {link}
    </div>
  )

  return (
    <div className="home-screen">
      <div className="home-page">
        <IntakeBanners autoOpsOff={autoOpsOff} goSettings={goSettings} />
        {(shownCount !== null || share !== null || shownChips.length > 0 || onCommandHost) && (
          <div className="home-top">
            {shownCount !== null && (setup !== null || setupError !== null || !canSetup) && (
              <p className="home-headline">
                {noAlerts && shownCount === 0 ? FIRST_RUN_HEADLINE : headline(shownCount, autoOpsOff === true)}
              </p>
            )}
            {onCommandHost && <div ref={onCommandHost} className="home-command-host" />}
            {(share !== null || shownChips.length > 0) && (
              <div className="home-chips">
                {shownChips.map((command) => (
                  <button
                    key={command.id}
                    type="button"
                    className="home-chip"
                    onClick={() => fillCommand?.(`${command.name} `)}
                  >
                    {command.name}
                  </button>
                ))}
                {share !== null && (
                  <p className="home-share">
                    {shownChips.length > 0 && (
                      <span className="home-dot" aria-hidden="true">
                        ·
                      </span>
                    )}
                    {fmtPercent(share.share)} of alerts picked up automatically {rangeWhen(share.range)}
                    <InfoTip
                      label="How the pickup share is calculated"
                      align="start"
                      source="The Triage queue's strip: alerts in range plus schedule, ask and review rows; alerts triage did not offer are left out"
                      calculation={`Launched or merged ÷ those items, ${rangeWhen(share.range)}: ${share.launched} of ${share.today}`}
                      limit="None"
                    />
                  </p>
                )}
              </div>
            )}
          </div>
        )}
        {error && <p role="alert">{error}</p>}
        {(canNeeds || noAlerts) && (
        <section aria-label="Needs your attention">
          {canNeeds && sectionHead(
            'Needs your attention',
            shownCount === null
              ? null
              : `${shownCount} waiting${moreWaiting > 0 ? ` · showing ${VISIBLE}` : ''}`,
            <InfoTip label="How Needs your attention is calculated" align="start" {...NEEDS_TIP} />,
            <Link to="/cases">Cases →</Link>,
          )}
          {noAlerts && setup && (
            <>
          {setupError && <p role="alert">{setupError}</p>}
          <div className="home-first-grid">
            {readyBlock(HOME_SETUP_ID)}
            <div className="home-first-side">
              <div className="home-empty">
                <span className="home-empty-icon" aria-hidden="true">
                  <Icon name="link" size={20} />
                </span>
                <h3>No alerts yet</h3>
                <p>
                  Connect a SIEM, EDR or the LogLM pipeline and alerts start arriving within minutes. Decisions
                  that need you will show up here.
                </p>
                <Link className="btn primary" to="/settings?section=data">
                  <Icon name="plus" size={13} />
                  Connect data
                </Link>
              </div>
              {(!setup.demo_enabled || startTour || demoMessage) && (
              <div className="home-notready">
                <h3>Not ready to connect yet?</h3>
                {!setup.demo_enabled && (
                  <div className="home-notready-offer">
                    <button type="button" className="btn" disabled={demoBusy} onClick={() => void exploreDemo()}>
                      <Icon name="play" size={13} />
                      {LOOK_AROUND}
                    </button>
                    <p>{LOOK_AROUND_TEXT}</p>
                  </div>
                )}
                {!setup.demo_enabled && canLoadSamples && (
                  <div className="home-notready-offer">
                    <button type="button" className="btn" disabled={demoBusy} onClick={() => setPickingExample(true)}>
                      <Icon name="plus" size={13} />
                      {WATCH_VIGIL_WORK}
                    </button>
                    <p>
                      {WATCH_VIGIL_WORK_TEXT} {PRACTICE_SENTENCE}
                      {!canClearSamples && ` ${SAMPLE_CLEAR_NEEDS}`}
                    </p>
                  </div>
                )}
                {startTour && (
                  <div className="home-notready-actions">
                    <button type="button" className="btn ghost" onClick={startTour}>
                      Take the tour
                    </button>
                  </div>
                )}
                <ExampleLoadDialog
                  open={pickingExample}
                  onClose={() => setPickingExample(false)}
                  onDone={(_, text) => setDemoMessage(text)}
                />
                {demoMessage && <p className="home-meta">{demoMessage}</p>}
              </div>
              )}
            </div>
          </div>
            </>
          )}
          {boardClear && (
            <div className="home-clear">
              <p>Nothing waits on you. The fleet runs inside its limits; anything irreversible waits for a person.</p>
            </div>
          )}
          {visible.length > 0 && (
            <div className="home-cards">
              {visible.map((item) =>
                (item.kind === 'containment_review' || item.kind === 'containment_test_failed') && !item.restricted ? (
                  <ReviewCard key={item.source_id} item={item} onOpenCase={openCase} onAnswered={() => void load()} />
                ) : (
                  <DecisionCard
                    key={item.source_id}
                    item={item}
                    busy={busy !== null}
                    onApprove={approve}
                    onReject={fused.reject}
                    onOpenCase={openCase}
                    onChanged={() => void load()}
                    notice={notices[item.source_id]}
                  />
                ),
              )}
              {moreWaiting > 0 && (
                <aside className="home-more" aria-label="More waiting">
                  <h3>+{moreWaiting} more waiting</h3>
                  <ul>
                    {(Object.keys(KIND_LABEL) as NeedsYouItem['kind'][]).map((kind) => {
                      const n = rest.filter((it) => it.kind === kind).length
                      return (
                        n > 0 && (
                          <li key={kind}>
                            <span>{KIND_LABEL[kind]}</span>
                            <b>{n}</b>
                          </li>
                        )
                      )
                    })}
                  </ul>
                  <button type="button" className="home-btn primary" onClick={() => setShowAll(true)}>
                    Show all
                  </button>
                </aside>
              )}
            </div>
          )}
        </section>
        )}
        {canAssigned && (assigned !== null || assignedError !== null) && (
          <section aria-label="Assigned to you">
            {sectionHead(
              'Assigned to you',
              assigned ? `${assigned.total} open` : null,
              null,
              <Link to={`/cases?owner=${encodeURIComponent(me)}`}>Your cases →</Link>,
            )}
            {assignedError && <p role="alert">{assignedError}</p>}
            {assigned && (
              <div className="home-readiness home-assigned">
                {assigned.cases.length === 0 ? (
                  <p className="home-readiness-line">No open cases are assigned to you.</p>
                ) : (
                  <ul>
                    {assigned.cases.map((c) => (
                      <li key={c.case_id}>
                        <button type="button" className="home-assigned-open" onClick={() => openCase(c.case_id)}>
                          {c.title || caseLabel(c.case_id)}
                        </button>
                        <p className="home-assigned-meta">
                          {[caseLabel(c.case_id), c.priority, c.needs_you ? 'needs you' : null].filter(Boolean).join(' · ')}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </section>
        )}
        {(production !== null || productionError !== null) && (
          <section aria-label="Production start">
            {productionError && <p role="alert">{productionError}</p>}
            {production && (
              <div className="home-readiness">
                <p className="home-report-line">
                  {production.started_at
                    ? `In production since ${reportStamp(production.started_at)}`
                    : 'Not in production'}
                  {canDeclare && (
                    <button
                      type="button"
                      className="btn ghost"
                      aria-expanded={declareOpen}
                      onClick={openDeclare}
                      disabled={declaring}
                    >
                      {production.started_at ? 'Change production start' : 'Set production start'}
                    </button>
                  )}
                </p>
                <p className="home-report-line">
                  The Production Start Report, and the report sections that need a start, count from this time.
                  {!canDeclare && ' Setting it needs access to change platform settings.'}
                </p>
                {declareOpen && canDeclare && (
                  <form
                    className="home-production-form"
                    onSubmit={(event) => {
                      event.preventDefault()
                      declareProduction()
                    }}
                  >
                    <input
                      type="datetime-local"
                      className="field-input"
                      aria-label="Production start time"
                      step={1}
                      value={declareAt}
                      disabled={declaring}
                      onChange={(event) => setDeclareAt(event.target.value)}
                    />
                    <button type="submit" className="btn ghost" disabled={declaring || !declareAt}>
                      {declaring ? 'Saving…' : 'Save production start'}
                    </button>
                    {production.started_at && (
                      <button
                        type="button"
                        className="btn ghost"
                        disabled={declaring}
                        onClick={() => void saveProduction(null)}
                      >
                        Clear
                      </button>
                    )}
                  </form>
                )}
                {declareError && <p role="alert">{declareError}</p>}
                {productionReportError && <p role="alert">{productionReportError}</p>}
                {productionReport?.running_since && (
                  <p className="home-report-line">
                    Running since {reportStamp(productionReport.running_since)}.
                  </p>
                )}
                {productionReport?.incomplete_since && (
                  <p className="home-report-line">
                    Didn't complete.
                    {canRunProduction && production.started_at && (
                      <button
                        type="button"
                        className="btn ghost"
                        onClick={() => void runProduction()}
                        disabled={runningProduction}
                      >
                        {runningProduction ? 'Running…' : 'Re-run'}
                      </button>
                    )}
                  </p>
                )}
                {productionReport?.latest_id &&
                  !sameInstant(production.started_at, productionReport.latest_started_at) && (
                    <p className="home-report-line">
                      The latest report used a different start.
                      {canRunProduction && production.started_at && (
                        <button
                          type="button"
                          className="btn ghost"
                          onClick={() => void runProduction()}
                          disabled={runningProduction}
                        >
                          {runningProduction ? 'Running…' : 'Run'}
                        </button>
                      )}
                      {/* plain text, not a disabled button: name the action and why it is unavailable */}
                      {canRunProduction && !production.started_at && (
                        <span>Run is unavailable: no Production Start is declared.</span>
                      )}
                    </p>
                  )}
                {productionReport?.latest_id && (
                  <Link to={`/report?record=${encodeURIComponent(productionReport.latest_id)}`}>
                    Latest production report
                  </Link>
                )}
                {parallelError && <p role="alert">{parallelError}</p>}
                {parallel && (
                  <ParallelRunBlock
                    parallel={parallel}
                    canWrite={canChangeParallel}
                    canUpload={canUploadTickets}
                    form={parallelForm}
                    days={parallelDays}
                    busy={parallelBusy}
                    refusal={parallelRefusal}
                    setDays={setParallelDays}
                    openForm={openParallelForm}
                    run={runParallel}
                  />
                )}
              </div>
            )}
          </section>
        )}
        {(readiness !== null || readinessError !== null) && (
          <section aria-label="Install readiness">
            {sectionHead(
              'Install readiness',
              null,
              <InfoTip label="How install readiness is calculated" align="start" {...READINESS_TIP} />,
              null,
            )}
            {readinessError && <p role="alert">{readinessError}</p>}
            {readiness && (
              <div className="home-readiness">
                <p className="home-readiness-line">{readiness.line}</p>
                {readiness.items.length > 0 && (
                  <ul>
                    {readiness.items.map((item) => (
                      <li key={item.id} className={item.href ? 'has-link' : undefined}>
                        <p>{item.text}</p>
                        {item.href ? (
                          <Link to={item.href}>{item.fix}</Link>
                        ) : (
                          <p className="home-readiness-fix">{item.fix}</p>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
                {readiness.notes.length > 0 && (
                  <ul className="home-readiness-notes">
                    {readiness.notes.map((note) => (
                      <li key={note.id}>{note.text}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </section>
        )}
        {(reportLine !== null || reportError !== null) &&
          (reportError !== null ||
            reportLine?.running_since ||
            reportLine?.incomplete_since ||
            reportLine?.latest_id) && (
          <section aria-label="Day 1 Report">
            {sectionHead('Day 1 Report', null, null, null)}
            {reportError && <p role="alert">{reportError}</p>}
            {reportLine && (
              <div className="home-readiness">
                {reportLine.running_since && (
                  <p className="home-report-line">Running since {reportStamp(reportLine.running_since)}.</p>
                )}
                {reportLine.incomplete_since && (
                  <p className="home-report-line">
                    Didn't complete.
                    {canRerunDay1 && (
                      <button
                        type="button"
                        className="btn ghost"
                        onClick={() => void rerunReport()}
                        disabled={rerunning}
                      >
                        {rerunning ? 'Running…' : 'Re-run'}
                      </button>
                    )}
                  </p>
                )}
                {reportLine.latest_id && (
                  <Link to={`/report?record=${encodeURIComponent(reportLine.latest_id)}`}>Latest report</Link>
                )}
              </div>
            )}
          </section>
        )}
        {!noAlerts && canSetup && showReady && (
          <section aria-label="Setup" id={HOME_SETUP_ID}>
            {setupError && <p role="alert">{setupError}</p>}
            {readyBlock()}
          </section>
        )}
        {!noAlerts && canSetup && !showReady && (
          <section aria-label="Setup" id={HOME_SETUP_ID}>
            {sectionHead(
              'Get more from Vigil',
              'Fixed order · most impact first',
              <InfoTip label="How Get more from Vigil is calculated" align="start" {...SETUP_TIP} />,
              <div className="home-head-actions">
                {anyHidden && showHiddenButton}
                {bringBackButton}
                {boardSteps.length > 0 && hideSetupButton}
                <Link to="/settings?section=integrations">Browse integrations →</Link>
              </div>,
            )}
            {setupError && <p role="alert">{setupError}</p>}
            {boardSteps.length > 0 ? (
              <ul className="home-steps" style={{ '--steps': boardSteps.length } as CSSProperties}>
                {boardSteps.map((step) => (
                  <li key={step.id} className="home-step">
                    <span
                      className={`home-step-no${step.done ? ' done' : step.id === firstOpenId ? ' first' : boardNo.has(step.id) ? '' : ' optional'}`}
                      aria-hidden="true"
                    >
                      {step.done ? <Icon name="check" size={13} /> : boardNo.get(step.id)}
                    </span>
                    <h3>
                      {step.title}
                      {step.done && <span className="sr-only"> (done)</span>}
                      {stepTag(step) && <> <span className="home-step-tag">{stepTag(step)}</span></>}
                    </h3>
                    <p title={step.state_line}>{step.state_line}</p>
                    {step.id === 'deployment_survey' && setup?.deployment_survey && (
                      <SurveyCommands help={setup.deployment_survey} />
                    )}
                    <div className="home-step-foot">
                      {step.done ? (
                        <span />
                      ) : (
                        <span className="home-step-skips">
                          <button type="button" className="home-step-skip" onClick={() => dismiss(step.id)}>
                            Not now
                          </button>
                          {canMarkNotNeeded && (
                            <button
                              type="button"
                              className="home-step-skip"
                              disabled={notNeededBusy}
                              title="Hide this step for everyone on this install"
                              onClick={() => void markNotNeeded([step.id], true)}
                            >
                              Not needed
                            </button>
                          )}
                        </span>
                      )}
                      <Link className="home-step-act" to={step.href}>
                        {step.done ? 'Edit' : (STEP_ACTION[step.id] ?? 'Open')}
                        <Icon name="arrowR" size={13} />
                      </Link>
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              setup !== null && <p className="home-steps-none">Nothing to suggest right now.</p>
            )}
          </section>
        )}
      </div>
    </div>
  )
}
