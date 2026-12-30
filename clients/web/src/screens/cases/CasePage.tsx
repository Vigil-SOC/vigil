import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { parseUtc, utcDay, utcWhen } from '../../shared/utc'
import { UtcTime } from '../../shared/UtcTime'
import { spanText } from '../../shared/duration'
import { Link } from 'react-router-dom'
import { Breadcrumb } from '../../shared/Breadcrumb'
import { CopyButton } from '../../shared/CopyButton'
import { analyticsApi, approvalsApi, auditApi, autonomyApi, casesApi, orchestratorApi, workflowApi, type CaseRecordRow, type Ceiling, type NeedsYouItem, type WorkflowAgreement } from '../../services/api'
import { actsByDefault, agreementText, falseCloseText, sameWayHref, uncheckedText, workflowTier } from '../../shared/autonomy'
import { FigureLink } from '../../shared/FigureLink'
import { AUTONOMY_CHANGED, notifyAutonomyChanged } from '../settings/useSettings'
import { FilterChip } from '../../shared/FilterChip'
import { InfoTip } from '../../shared/InfoTip'
import { RecordOutageBanner } from '../../shared/AutoOpsOffBanner'
import { IN_FLIGHT, STOP_NEEDS_APPROVER, extendRun, useRunDetail, type Grant, type WfRunDetail } from '../workflows/runRead'
import { KeepGoing, RefusedSubjects, provenanceTag } from '../workflows/huntParts'
import { LevelBadge, type Level } from '../../shared/LevelBadge'
import { NotMeasured } from '../../shared/NotMeasured'
import { LATER_RELEASE } from '../../shared/later'
import { SeverityMark } from '../../shared/SeverityMark'
import { StopAction } from '../../shared/StopLine'
import { StatePill, statePill } from '../../shared/StatePill'
import { TabStrip } from '../../shared/TabStrip'
import { CallArgs } from '../../shared/CallArgs'
import { visibleText } from '../../shared/visibleText'
import { HoldButton } from '../../shared/HoldButton'
import { ContainmentTargets } from '../../shared/containment'
import { StepScore } from '../../shared/StepScore'
import { canApprove, chosenCandidate, containmentOf, undoable, type Containment } from '../../shared/containmentRead'
import { CaseRecommendations } from './CaseContainments'
import { CaseRules } from './CaseRules'
import { isCaseAskItem } from './caseAsks'

const DESC_LINES = 3

// The case's description as plain text under the title, clamped with Show more when it overflows.
function CaseDesc({ text }: { text?: string }) {
  const ref = useRef<HTMLParagraphElement>(null)
  const [open, setOpen] = useState(false)
  const [overflows, setOverflows] = useState(false)
  const body = text?.trim() ?? ''
  useEffect(() => {
    const el = ref.current
    if (!el || open) return
    const measure = () => setOverflows(el.scrollHeight > el.clientHeight + 1)
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [body, open])
  if (!body) return null
  return (
    <div>
      <p
        ref={ref}
        style={{
          margin: 0, fontSize: 13, lineHeight: 1.45, color: 'var(--tx1)', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere',
          ...(open ? {} : { display: '-webkit-box', WebkitBoxOrient: 'vertical', WebkitLineClamp: DESC_LINES, overflow: 'hidden' }),
        }}
      >{body}</p>
      {(overflows || open) && (
        <button
          type="button"
          aria-expanded={open}
          onClick={() => setOpen((o) => !o)}
          style={{ marginTop: 2, padding: 0, border: 0, background: 'none', color: 'var(--ac)', font: 'inherit', fontSize: 12, cursor: 'pointer' }}
        >{open ? 'Show less' : 'Show more'}</button>
      )}
    </div>
  )
}
import { ContainmentAnswer } from '../../shared/ContainmentAnswer'
import { ContainmentReview } from '../../shared/ContainmentReview'
import { ContainmentTestFailed } from '../../shared/ContainmentTest'
import { FailedStepControls } from '../../shared/FailedStepControls'
import { ReleasedOutsideControls } from '../../shared/ReleasedOutsideControls'
import { isNeedsYouGroup, NeedsYouGroup } from '../../shared/NeedsYouGroup'
import { reviewWords } from '../../shared/review'
import { rejectWords } from '../../shared/disposition'
import { RunModal, type RunSeed } from '../workflows/WorkflowsScreen'
import { Icon } from '../../shared/icons'
import { useToast } from '../../shell/toast'
import { useFusedDecision } from '../../shell/useFusedDecision'
import { keepReason, reasonFor, refusalOf, useDecisionFail, useDecisionOffer } from '../../shared/decisionOffer'
import { EmptyState, useMenuKeys, useOverlayFocus } from '../../shared/ui'
import { errorText } from '../../shared/errorText'
import { Markdown } from '../../shared/Markdown'
import { useAuth } from '../../contexts/AuthContext'
import type { CaseRecord } from '../../data/data'
import { RestrictedMark, useReaderNames } from './RestrictCase'
import { PracticeMark } from '../../shared/PracticeMark'
import { OwnerFix, PersonPicker, isOwnerNotCurrent } from '../../shared/people'
import { REOPEN_REASON_REQUIRED } from '../../shared/demoMode'
import type { ChatSeed } from '../../shared/types'
import Chat from '../../shell/Chat'
import { EvidenceTrail, MergedEvidenceTrail } from './EvidenceTrail'
import { RunNotes, RunTag } from './RunTag'
import { BlindSpots, CheckedList, blindSpotsOf } from './RunChecks'
import { EvidenceCard, IOCsCard } from './CaseSections'
import { FeedIndicators } from './FeedIndicators'
import { CarriedChallengeCard, ChallengeCard, CloseCaseDialog, DisagreementCard, closurePayload, type ClosureCategory } from './ClosureFields'
import { MergedConclusionsCard } from './MergeConclusions'
import { OpenCTISendDialog } from './OpenCTISendDialog'
import { CaseSide, SlaValue, type Sla } from './CaseSide'
import { caseCitations, evidenceInNote } from './caseCitations'
import { GuideCard } from './GuideCard'
import { GapsCard } from './GapsCard'
import { CaseStanding } from './CaseStanding'
import { LooksPanel } from './LooksPanel'
import type { Citation } from '../../shell/citations'
import type { Schema } from '../../services/apiTypes'
import { CaseConflicts, closedLine, type CaseConflict } from './CaseConflicts'
import { CaseReopen, ClosedRefusal, closeRefused, ReopenPanel, type Refused } from './ClosedRefusal'
import { caseConflicts, errorDetail, refusedText, type CaseClosed, OWNER_CANNOT_READ_NOTE, movedParts, runLabel, caseLooks, type RunLook, when } from './caseFormat'
import {
  addedBy,
  agentRows,
  caseVerdict,
  closureFlag,
  chainOldestFirst,
  endedRun,
  runReport,
  EVIDENCE_PAGE,
  EXPLANATION_TONE,
  explanationWord,
  foldRecord,
  heldLine,
  honestLine,
  moveTool,
  plainLine,
  plural,
  readFold,
  readRun,
  recallEntityCalls,
  recordChip,
  runSentence,
  stanceTotals,
  stoppedRun,
  strongestRows,
  toolShown,
  entityShown,
  visibilityGaps,
  wordDisplay,
  type CallRow,
  type CaseVerdict,
  type EndedRun,
  type HypothesisRow,
  type ChainStep,
  type OpenCheckpointRow,
  type OpenQuestionRow,
  type RecallProvenance,
  type RecordChip,
  type RunFold,
  type RunMeta,
  type StoppedRun,
  integrationsHref,
} from './caseFold'
import './cases.css'
import { CLOSURE_CATEGORIES, closureLabel, storedCategory, type CaseClosureView, type CaseInvestigationRef, type CaseLinkedFinding, type Phase, useMergedInto } from './useCases'
import { caseLabel } from '../../shared/caseLabel'
import { pollWhileVisible } from '../../shared/pollWhileVisible'
import { lookModelWords } from '../../shared/runModels'

const TABS = ['Summary', 'Explanations', 'Evidence', 'Checked', 'Memory and blind spots', 'Record'] as const
type Tab = (typeof TABS)[number]
const NEEDS_POLL_MS = 20_000

const RECORD_CHIPS = ['agent', 'human', 'memory', 'system'] as const
/** The tabs the run filter narrows. */
const RUN_TABS: readonly Tab[] = ['Explanations', 'Evidence', 'Checked', 'Memory and blind spots']

const ROOT_CAUSE_WORKFLOW = 'root-cause-analysis'
// What the Summary's disagreement button asks the composer, on a case with several runs.
const DISAGREE_ASK = "Where do this case's runs disagree, and what did each one say?"

function Mark({ text }: { text: string }) {
  return (
    <span className="case-mark" title={text} aria-label={text}>
      <Icon name="info" size={14} />
    </span>
  )
}

/** Whose reason the closed summary shows. A close from before closes kept their own reasons names nobody. */
function reasonSource(closure: CaseClosureView): string {
  if (closure.verdict_state === 'before') return 'Recorded before closes kept their own reasons; may be from an earlier close'
  return closure.verdict_by ? `Reason given by ${closure.verdict_by.replace(/^jira:/, '')}` : ''
}

/** The header's trust strip: this workflow's 30-day agreement, its false-close rate, and the share of
 *  agreements given without opening the evidence. The bar is judged against the workflow's floor when it has one. */
function TrustStrip({ row, ceiling, workflowId }: { row: WorkflowAgreement | undefined; ceiling: Ceiling | null; workflowId: string | undefined }) {
  const shown = agreementText(row)
  const acts = actsByDefault(ceiling, workflowId) ? ' · acts by default' : ''
  const falseClose = falseCloseText(row)
  const unchecked = uncheckedText(row)
  const floor = workflowTier(ceiling, workflowId)?.floor
  const tone = floor && row?.agreement_rate != null ? (row.agreement_rate * 100 >= floor ? ' good' : ' poor') : ''
  // each figure opens the cases it counted, for this workflow
  const link = (figure: string, text: string) => (workflowId ? <FigureLink figure={figure} workflow={workflowId}>{text}</FigureLink> : text)
  return (
    <span className="case-trust case-trust-on">
      {shown ? (
        <span className="case-trust-agree">
          <span className={`case-trust-bar${tone}`} aria-hidden><span style={{ width: `${shown.pct}%` }} /></span>
          {link('scored', shown.text)}
        </span>
      ) : (
        <NotMeasured />
      )}
      {falseClose ? <span>{link('false_closes', falseClose)}</span> : <NotMeasured label="30 days" />}
      {unchecked ? <span>{link('agreed_unchecked', unchecked)}</span> : <NotMeasured label="Without evidence" />}
      {acts}
      <InfoTip
        label="How this is measured"
        source="Cases closed in the last 30 days that a run of this workflow investigated, and the dismissals drawn into the sample in that window."
        calculation="Agreement is a person's closure, resolved or false positive, against the investigation's verdict: the share where both said the same. False close is answered draws the investigation called not real and the person called real, over those answers, with the 95% Wilson range. Without evidence is agreements given before the Evidence section was opened, over those plus the agreements that opened it."
        limit="Agreement leaves out abstentions, closures without a determination, cases the agent closed alone, and agreements given without opening the evidence. Nothing answered leaves the false-close rate unmeasured, and no agreement either way leaves the unchecked share unmeasured."
      />
    </span>
  )
}


/** How long a decision has waited: "4 min 12 s", "7 h 5 min", "3 d 2 h". Empty when the stamp doesn't parse. */
function waiting(since: string): string {
  const t = parseUtc(since)
  return t ? spanText(Math.round((Date.now() - t.getTime()) / 1000)) : ''
}

/** The rows a note cites, in words while the row is shut and as chips that open them once it is opened (#2459). */
function NoteCites({ ids, open, cites, onCite }: { ids: string[]; open: boolean; cites: ReadonlyMap<string, Citation>; onCite: (cite: Citation) => void }) {
  const known = ids.flatMap((id) => cites.get(id) ?? [])
  const rest = ids.length - known.length
  if (!open || known.length === 0) return <> · {plural(ids.length, 'evidence row')}</>
  return (
    <span className="case-expl-cites">
      {known.map((cite) => (
        <button
          key={cite.id}
          type="button"
          className="cite-chip evidence"
          title={cite.text}
          onClick={(e) => {
            e.stopPropagation()
            onCite(cite)
          }}
        >
          {cite.label}
        </button>
      ))}
      {rest > 0 && <span>and {plural(rest, 'older row')}</span>}
    </span>
  )
}

/** One explanation: the title stops at a line and the justification at two; the full text is on hover and when the row is opened. */
function ExplanationRow({ row, rootCauseRunId, cites, onCite, tag }: { row: HypothesisRow; rootCauseRunId: string | null; cites: ReadonlyMap<string, Citation>; onCite: (cite: Citation) => void; tag?: string }) {
  const [open, setOpen] = useState(false)
  const unhunted = row.unhunted === true
  const word = explanationWord(row.status, row.supports, row.weakens, unhunted)
  const by = addedBy(row.provenance)
  const title = row.statement || row.hypothesis_id
  const note = row.resolution_reason ? evidenceInNote(row.resolution_reason) : null
  return (
    <li>
      <div className={`case-expl-main${open ? ' open' : ''}`} role="button" tabIndex={0} aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); setOpen((v) => !v) } }}>
        <div className="case-expl-line">
          <span className={`case-expl-pill ${EXPLANATION_TONE[word] ?? 'neutral'}`}>{wordDisplay(word)}</span>
          <span className={`case-expl-text${word === 'ruled out' ? ' struck' : ''}`} title={title}>{title}</span>
        </div>
        {tag && <div className="case-expl-run"><RunTag label={tag} /></div>}
        {row.refused && <div className="case-expl-note"><RefusedSubjects subjects={row.refused} unhunted={unhunted} /></div>}
        {note && (
          <div className="case-expl-note" title={note.text}>
            {note.text}
            {note.ids.length > 0 && <NoteCites ids={note.ids} open={open} cites={cites} onCite={onCite} />}
          </div>
        )}
      </div>
      <div className="case-expl-side">
        {!unhunted && (
          <div>
            <span className="for">{row.supports} for</span> · <span className="against">{row.weakens} against</span>
          </div>
        )}
        {by && <div className="case-expl-by">Added by {by}</div>}
        {/* what happened after it was proven, never a status of its own */}
        {row.status === 'handed_off' && (
          <div className="case-expl-by">
            Handed off
            {rootCauseRunId && (
              <>
                {' · '}
                <Link className="text-accent-2 hover:underline" aria-label={`Open run ${rootCauseRunId}`} to={`/workflows?run=${encodeURIComponent(rootCauseRunId)}`}>
                  Root-cause run
                </Link>
              </>
            )}
          </div>
        )}
      </div>
    </li>
  )
}

/** A containment due for review, or whose test failed (#7678): answered beside its step. */
const besideStep = (it: NeedsYouItem) => it.kind === 'containment_review' || it.kind === 'containment_test_failed'

/** A paused run's question, a hunt stopped at a limit, or a blocked run: each gets the full block. */
const blocks = (it: NeedsYouItem) => it.kind === 'checkpoint' || it.kind === 'parked' || it.kind === 'blocked'

/** What's waiting, in a line: a paused run's ask, else the one proposal, else how many there are.
 *  An open case is not an ask: with nothing else waiting, the line is why it waits. */
function needsAsk(items: NeedsYouItem[]): string | undefined {
  const paused = items.find(blocks)
  if (paused) return paused.title
  const rest = items.filter((it) => it.kind !== 'open_case' && !besideStep(it))
  if (rest.length === 0) {
    const open = items.find((it) => it.kind === 'open_case')
    if (open) return open.reason || open.title
    const reviews = items.filter(besideStep)
    return reviews.length === 1 ? reviews[0].title : `${reviews.length} containments to review`
  }
  if (rest.length === 1) return rest[0].title
  return `${rest.length} proposed actions`
}

/** Stands in for a run's checkpoint until the approvals queue serves it; answered through the queue. */
const FROM_RUN = 'run-checkpoint:'

/** What the server says under each kind of question, for the moment before it has said it. */
const CHECKPOINT_REASON: Record<string, string> = {
  hypothesis_approval: 'Vigil wants your go-ahead on the explanations it will test.',
}

/** The run's own checkpoint as a decision, before the queue has caught up with it. */
function fromRun(cp: OpenCheckpointRow, caseId: string, runId: string | null): NeedsYouItem {
  return {
    kind: 'checkpoint',
    source_id: `${FROM_RUN}${cp.checkpoint_id}`,
    title: cp.question,
    reason: CHECKPOINT_REASON[cp.checkpoint_class] ?? '',
    created_at: cp.raised_at,
    reversibility: 'reversible',
    case_id: caseId,
    run_id: runId,
    checkpoint_id: cp.checkpoint_id,
    checkpoint_class: cp.checkpoint_class,
    hypotheses: cp.hypotheses,
    restricted: false,
    interrupted: false,
    closed_case: false,
  }
}

/** One explanation a hypothesis approval would start testing, and what it is to the hunt. */
interface ApprovedRow { statement: string; benign: boolean; tag: string | null }

/** Each explanation in full, the benign one last and labelled as what the others are tested against. */
function approvedRows(item: NeedsYouItem, board: HypothesisRow[]): ApprovedRow[] {
  const provenanceOf = new Map(board.map((h) => [h.hypothesis_id, h.provenance]))
  const listed = (item.hypotheses ?? []).map((h) => {
    const provenance = h.provenance || provenanceOf.get(h.hypothesis_id) || ''
    return { statement: h.statement, benign: provenance === 'base_rate', tag: provenanceTag(provenance)?.text ?? null }
  })
  return [...listed.filter((row) => !row.benign), ...listed.filter((row) => row.benign)]
}

/** Under the tabs on every tab but Summary while a decision waits; the decision itself is on Summary. */
function NeedsStrip({ ask, onDecide }: { ask?: string; onDecide: () => void }) {
  return (
    <div className="case-needs-strip">
      <span className="strip-dot" aria-hidden="true" />
      <b>Needs you</b>
      {ask && <span className="strip-ask">{ask}</span>}
      <button type="button" onClick={onDecide}>Decide on Summary</button>
    </div>
  )
}

/** Compact rows shown before "+N more proposed actions". */
const ROWS_SHOWN = 3

function CaseNeeds({
  items,
  busy,
  error,
  board,
  onApprove,
  onReject,
  foldOf,
  onTab,
  onChanged,
  alarmAction,
  onJiraClose,
  onKeepOpen,
  onReadyClose,
  onReadyKeepOpen,
}: {
  items: NeedsYouItem[]
  /** A failed step was run again or dealt with: read the case's items again. */
  onChanged: () => void
  busy: boolean
  error: string | null
  /** Claim or Acknowledge, on a confirmed attack's entry: beside any approval that waits. */
  alarmAction?: ReactNode
  /** Close (prepared from Jira's resolution) and Keep open, on a Jira entry. */
  onJiraClose: (prepared: Schema<'NeedsYouJiraClose'>) => void
  onKeepOpen: () => Promise<void>
  /** Close (the agent's stored conclusion, or the dialog) and Keep open, on a waiting close. */
  onReadyClose: (ready: Schema<'NeedsYouReadyToClose'>) => Promise<void>
  onReadyKeepOpen: () => Promise<void>
  /** The run's explanations, to say which one an approval tests against when the queue does not. */
  board: HypothesisRow[]
  onApprove: (item: NeedsYouItem, candidate?: string) => void
  onReject: (item: NeedsYouItem, reason: string) => void
  foldOf: (runId: string) => RunFold | null
  onTab: (tab: Tab) => void
}) {
  const [showAll, setShowAll] = useState(false)
  if (items.length === 0) return null
  // An open case is why the case waits. It is not a proposal, so it is not in the action rows.
  const openCases = items.filter((it) => it.kind === 'open_case')
  const steps = items.filter((it) => it.kind === 'failed_step' || it.kind === 'released_outside')
  // A containment due for review is answered beside its step, not here.
  const decisions = items.filter(
    (it) =>
      it.kind !== 'open_case' &&
      it.kind !== 'failed_step' &&
      it.kind !== 'released_outside' &&
      !besideStep(it),
  )
  if (openCases.length === 0 && decisions.length === 0 && steps.length === 0) return null
  // Checkpoints, parked hunts and blocked runs keep the full card. With none, the first of the rest does; the others collapse.
  const fullCards = decisions.filter(blocks)
  const rest = decisions.filter((it) => !blocks(it))
  const lead = fullCards.length > 0 ? fullCards : rest.slice(0, 1)
  const rows = fullCards.length > 0 ? rest : rest.slice(1)
  const visible = showAll ? rows : rows.slice(0, ROWS_SHOWN)
  const openFirst = items[0]?.kind === 'open_case'
  const stepCard = (item: NeedsYouItem) =>
    item.kind === 'failed_step' || item.kind === 'released_outside' ? (
      <FailedStepNeed key={item.source_id} item={item} onChanged={onChanged} />
    ) : item.kind === 'containment_test_failed' ? (
      <article key={item.source_id}>
        <h3>{visibleText(item.title)}</h3>
        <ContainmentTestFailed item={item} onAnswered={onChanged} buttonClass="btn neutral" onCase />
      </article>
    ) : item.kind === 'containment_review' ? (
      // a containment held in the waiting close: answered here, with who answers for it
      <article key={item.source_id}>
        <h3>{visibleText(item.title)}</h3>
        <ContainmentReview item={item} onAnswered={onChanged} buttonClass="btn neutral" onCase />
      </article>
    ) : (
      <CaseNeed key={item.source_id} item={item} busy={busy} board={board} onApprove={onApprove} onReject={onReject} foldOf={foldOf} onTab={onTab} />
    )
  const openBlock = openCases.map((item) => (
    <OpenCaseNeed key={item.source_id} item={item} action={item.group === 'alarm' ? alarmAction : undefined} onJiraClose={onJiraClose} onKeepOpen={onKeepOpen} onReadyClose={onReadyClose} onReadyKeepOpen={onReadyKeepOpen} stepCard={stepCard} onChanged={onChanged} />
  ))
  const decisionBlock = lead.map((item) => (
    <CaseNeed key={item.source_id} item={item} busy={busy} board={board} onApprove={onApprove} onReject={onReject} foldOf={foldOf} onTab={onTab} />
  ))
  return (
    <section className="case-needs" aria-label="Needs you">
      {error && <p role="alert">{error}</p>}
      {openFirst ? openBlock : decisionBlock}
      {openFirst ? decisionBlock : openBlock}
      {steps.map((item) => (
        <FailedStepNeed key={item.source_id} item={item} onChanged={onChanged} />
      ))}
      {rows.length > 0 && (
        <div className="needs-more">
          <h3>{lead[0]?.kind === 'approval' ? 'More proposed actions' : 'Proposed actions'} · {rows.length}</h3>
          <ul aria-label="Proposed actions">
            {visible.map((item) => (
              <CaseNeedRow key={item.source_id} item={item} busy={busy} onApprove={onApprove} onReject={onReject} />
            ))}
          </ul>
          {rows.length > visible.length && (
            <div className="needs-more-foot">
              <span>+{rows.length - visible.length} more proposed actions</span>
              <button type="button" className="btn neutral" onClick={() => setShowAll(true)}>Show all</button>
            </div>
          )}
        </div>
      )}
    </section>
  )
}

const UNDOABLE = 'Vigil can undo this'

/** Whether Vigil can undo a containment: the picked carrier's undo, or every carrier's when they agree (#5234). */
function undoFact(containment: Containment | null, picked: string | null): string | null {
  const candidates = containment?.candidates ?? []
  if (candidates.length === 0) return null
  const chosen = candidates.filter((c) => (picked ? c.id === picked : true))
  const can = new Set((chosen.length ? chosen : candidates).map(undoable))
  if (can.size > 1) return 'Depends on the carrier: pick one'
  return can.has(true) ? UNDOABLE : 'Vigil cannot undo this'
}

type NeedProps = {
  item: NeedsYouItem
  busy: boolean
  board?: HypothesisRow[]
  /** An isolation or account disable sends the resolved candidate it acts on. */
  onApprove: (item: NeedsYouItem, candidate?: string) => void
  onReject: (item: NeedsYouItem, reason: string) => void
  /** A parked hunt's fold, for what its last turns did and what it could not see. */
  foldOf?: (runId: string) => RunFold | null
  onTab?: (tab: Tab) => void
}

/** Approve, sending the picked containment candidate; not shown when nothing resolved, waiting while several await a pick. */
function ApproveButton({ item, busy, onApprove, label, picked = null }: NeedProps & { label?: string; picked?: string | null }) {
  const containment = containmentOf(item.containment)
  if (containment && containment.candidates.length === 0) return null
  const blocked = busy || !canApprove(containment, picked)
  const go = () => onApprove(item, chosenCandidate(containment, picked))
  return item.reversibility === 'reversible' ? (
    <button type="button" className="btn primary" aria-label={label} disabled={blocked} onClick={go}>
      Approve
    </button>
  ) : (
    <HoldButton label="Hold to approve" name={label && `Hold to approve ${item.title}`} disabled={blocked} onConfirm={go} />
  )
}

function RejectForm({ item, busy, onReject }: NeedProps) {
  const [reason, setReason] = useState(() => reasonFor(item.source_id))
  return (
    <form
      className="needs-reject"
      onSubmit={(event) => {
        event.preventDefault()
        const text = reason.trim()
        if (!text) return
        onReject(item, text)
      }}
    >
      <label htmlFor={`reject-${item.source_id}`}>{rejectWords(item.kind === 'checkpoint' || item.checkpoint_id?.trim() ? 'checkpoint' : item.containment ? 'containment' : 'other')}</label>
      <textarea
        id={`reject-${item.source_id}`}
        className="feedback-box"
        aria-label="Rejection reason"
        value={reason}
        onChange={(event) => {
          setReason(event.target.value)
          keepReason(item.source_id, event.target.value)
        }}
        placeholder="Why is this being rejected?"
        autoFocus
      />
      <button type="submit" className="btn neutral" disabled={busy || !reason.trim()}>
        Confirm reject
      </button>
    </form>
  )
}

/** The case page's ticket line: key, status, last read, and the resolution once read. */
function jiraTicketLine(t: Schema<'CaseJiraTicket'>): string {
  const set = utcWhen(t.resolved_at)
  return [
    `Jira ${t.key}`,
    t.status,
    t.resolution && `${t.resolution}${t.resolver ? ` by ${t.resolver}` : ''}${set ? `, ${set} UTC` : ''}`,
    t.unreadable_since ? `unreadable since ${utcWhen(t.unreadable_since)} UTC` : t.last_read && `read ${utcWhen(t.last_read)} UTC`,
  ].filter(Boolean).join(' · ')
}

/** The prepared category when it is one the close form offers; anything else leaves the person to pick. */
const closureCategoryOf = (value?: string | null): ClosureCategory | null =>
  CLOSURE_CATEGORIES.find((c) => c.value === value)?.value ?? null

/** One Jira issue as the entry lists it: what Jira says, who set it and when. */
function jiraIssueSaid(issue: Schema<'NeedsYouJiraIssue'>): string {
  const set = utcWhen(issue.resolved_at)
  return [
    issue.status,
    issue.resolution ? `${issue.resolution}${issue.resolver ? ` by ${issue.resolver}` : ''}` : 'not resolved',
    set && `${set} UTC`,
    issue.unreadable_since && `unreadable since ${utcWhen(issue.unreadable_since)} UTC`,
  ].filter(Boolean).join(' · ')
}

/** A resolved Jira issue of the case: what each says, what a close would leave, and Close (prepared) or Keep open. */
function JiraNeed({ jira, onClose, onKeepOpen }: {
  jira: Schema<'NeedsYouJira'>
  onClose?: (prepared: Schema<'NeedsYouJiraClose'>) => void
  onKeepOpen?: () => Promise<void>
}) {
  const [keeping, setKeeping] = useState(false)
  const unsettled = jira.unsettled ?? []
  const { prepared } = jira
  const keep = async () => {
    setKeeping(true)
    await onKeepOpen?.()
    setKeeping(false)
  }
  const { agent } = jira
  const issueRows = jira.issues.map((issue) => (
    <Fragment key={issue.key}>
      <dt className="mono">{issue.key}</dt>
      <dd>{jiraIssueSaid(issue)}</dd>
    </Fragment>
  ))
  const leaves = unsettled.length > 0 && (
    <>
      <dt>A close leaves</dt>
      <dd>
        <ul className="needs-list">
          {unsettled.map((line) => <li key={line}>{line}</li>)}
        </ul>
      </dd>
    </>
  )
  return (
    <>
      {agent ? (
        <>
          {/* Jira's answer and the agent's own, side by side; stacked on a narrow screen. */}
          <div className="needs-sides">
            <section aria-label="Jira's answer">
              <h4>Jira</h4>
              <dl className="needs-facts">
                {issueRows}
                {agent.jira_category && (
                  <>
                    <dt>Maps to</dt>
                    <dd>{closureLabel(agent.jira_category)}</dd>
                  </>
                )}
              </dl>
            </section>
            <section aria-label="The agent's look">
              <h4>Agent’s look</h4>
              <dl className="needs-facts">
                <dt>Concluded</dt>
                <dd>{agent.disposition.replace(/_/g, ' ')}{agent.category ? ` (would close as ${closureLabel(agent.category)})` : ''}</dd>
                <dt>Looked</dt>
                <dd>{utcWhen(agent.at)} UTC</dd>
                {agent.reason && (
                  <>
                    <dt>Why</dt>
                    <dd className="clamp6" title={agent.reason}>{agent.reason}</dd>
                  </>
                )}
              </dl>
            </section>
          </div>
          {leaves && <dl className="needs-facts">{leaves}</dl>}
        </>
      ) : (
        <dl className="needs-facts">
          {issueRows}
          {leaves}
        </dl>
      )}
      {!closureCategoryOf(prepared.category) && prepared.note && <p className="needs-why">{prepared.note}</p>}
      {(onClose || onKeepOpen) && (
        <div className="needs-actions">
          {onClose && <button type="button" className="btn primary" disabled={keeping} onClick={() => onClose(prepared)}>Close</button>}
          {onKeepOpen && <button type="button" className="btn neutral" disabled={keeping} onClick={() => void keep()}>Keep open</button>}
        </div>
      )}
    </>
  )
}

/** A run's stored score that is a waiting close (#7149's `_waiting`). */
const waitingScore = (score?: Record<string, unknown> | null): score is Record<string, unknown> =>
  !!score && score.check === 'held' && (score.awaiting === 'close' || (score.awaiting === 'response' && score.step === 'blocked_attempt'))

/** One list of what a waiting close waits for, as a facts row. */
function unsettledRow(term: string, items: Schema<'NeedsYouUnsettled'>[], onChanged?: () => void) {
  if (items.length === 0) return null
  return (
    <>
      <dt>{term}</dt>
      <dd>
        <ul className="needs-list">
          {items.map((one, i) => (
            <li key={`${one.kind}-${i}`}>
              {one.reason.charAt(0).toUpperCase() + one.reason.slice(1)}
              {(one.finding_ids ?? []).length > 0 && <>: <span className="mono">{(one.finding_ids ?? []).join(', ')}</span></>}
              {one.kind === 'containment' && one.action_id && onChanged && (
                <div className="needs-actions">
                  <ContainmentAnswer actionId={one.action_id} timed={!!one.timed} onChanged={onChanged} />
                </div>
              )}
            </li>
          ))}
        </ul>
      </dd>
    </>
  )
}

/** An agent's waiting close (#7152): its conclusion, what only a person can settle, what Vigil still is, and Close or Keep open. */
function ReadyNeed({ ready, onClose, onKeepOpen, stepCard, onChanged }: {
  ready: Schema<'NeedsYouReadyToClose'>
  /** Re-reads Needs you and the case after a containment is answered: the server then closes the case. */
  onChanged?: () => void
  onClose?: () => Promise<void>
  onKeepOpen?: () => Promise<void>
  /** A held step's own card, answered here rather than listed on its own. */
  stepCard?: (item: NeedsYouItem) => ReactNode
}) {
  const [busy, setBusy] = useState(false)
  const act = async (fn?: () => Promise<void>) => {
    setBusy(true)
    try {
      await fn?.()
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <dl className="needs-facts">
        <dt>Agent’s conclusion</dt>
        <dd>{ready.conclusion}</dd>
        {ready.summary && (
          <>
            <dt>Summary</dt>
            <dd className="clamp2" title={ready.summary}>{ready.summary}</dd>
          </>
        )}
        {unsettledRow('Only you can settle', ready.person ?? [], onChanged)}
        {unsettledRow('Vigil is settling', ready.vigil ?? [])}
      </dl>
      {stepCard && (ready.steps ?? []).length > 0 && <div className="needs-ready-steps">{(ready.steps ?? []).map(stepCard)}</div>}
      {(onClose || onKeepOpen) && (
        <div className="needs-actions">
          {onClose && <button type="button" className="btn primary" disabled={busy} onClick={() => void act(onClose)}>Close</button>}
          {onKeepOpen && <button type="button" className="btn neutral" disabled={busy} onClick={() => void act(onKeepOpen)}>Keep open</button>}
        </div>
      )}
    </>
  )
}

/** Why this case waits. Nothing to approve: opening it is the answer. A demo case has no group. */
function OpenCaseNeed({ item, action, onJiraClose, onKeepOpen, onReadyClose, onReadyKeepOpen, stepCard, onChanged }: {
  item: NeedsYouItem
  onChanged?: () => void
  action?: ReactNode
  onJiraClose?: (prepared: Schema<'NeedsYouJiraClose'>) => void
  onKeepOpen?: () => Promise<void>
  onReadyClose?: (ready: Schema<'NeedsYouReadyToClose'>) => Promise<void>
  onReadyKeepOpen?: () => Promise<void>
  stepCard?: (item: NeedsYouItem) => ReactNode
}) {
  const { can } = useAuth()
  const [again, setAgain] = useState<{ busy: boolean; said: string }>({ busy: false, said: '' })
  const group = isNeedsYouGroup(item.group) ? item.group : null
  const ready = item.ready_to_close ?? null
  // A waiting close says it all in its facts.
  const reason = ready ? '' : item.reason || item.title
  // A run the emergency Stop interrupted is started again here, as you (#7021).
  const investigation = item.interrupted ? item.investigation_id : null
  const canAgain = !!investigation && can('post /api/orchestrator/investigations/{investigation_id}/wake')
  const runAgain = async () => {
    setAgain({ busy: true, said: '' })
    try {
      await orchestratorApi.wake(investigation!)
      // A Human Ask: it launches when automatic investigation is on and there is room.
      setAgain({ busy: true, said: 'Queued as yours. It starts when automatic investigation is on and there is room.' })
    } catch (err) {
      setAgain({ busy: false, said: errorText(err, 'Could not start it again.') })
    }
  }
  return (
    <article>
      <span className="needs-head">
        <span className="needs-dot" aria-hidden="true" />
        Needs you
        {group && (
          <>
            {' · '}
            <NeedsYouGroup group={group} />
          </>
        )}
      </span>
      {reason && <p className="needs-why">{reason}</p>}
      {item.jira && (
        <JiraNeed
          jira={item.jira}
          onClose={can('post /api/v1/cases/{case_id}/close') ? onJiraClose : undefined}
          onKeepOpen={can('post /api/v1/cases/{case_id}/jira/keep-open') ? onKeepOpen : undefined}
        />
      )}
      {ready && (
        <ReadyNeed
          ready={ready}
          onClose={onReadyClose && can('post /api/v1/cases/{case_id}/close') ? () => onReadyClose(ready) : undefined}
          onKeepOpen={ready.can_keep_open !== false && can('post /api/v1/cases/{case_id}/close/keep-open') ? onReadyKeepOpen : undefined}
          stepCard={stepCard}
          onChanged={onChanged}
        />
      )}
      {(action || canAgain) && (
        <div className="needs-actions">
          {action}
          {canAgain && <button type="button" className="btn neutral" disabled={again.busy} onClick={runAgain}>Run investigation again</button>}
          {again.said && <span className="needs-blocked" role="status">{again.said}</span>}
        </div>
      )}
    </article>
  )
}

/** A step that failed, is owed, or was never confirmed: what happened, then Run again and Mark dealt with. */
function FailedStepNeed({ item, onChanged }: { item: NeedsYouItem; onChanged: () => void }) {
  const waited = waiting(item.created_at)
  const outside = item.kind === 'released_outside'
  return (
    <article>
      <span className="needs-head">
        <span className="needs-dot" aria-hidden="true" />
        {outside ? 'Released outside Vigil' : 'Failed step'}{waited && ` · waiting ${waited}`}
      </span>
      <h3>{visibleText(item.title)}</h3>
      {item.reason && <p className="needs-why">{item.reason}</p>}
      <div className="needs-actions">
        {outside ? <ReleasedOutsideControls item={item} variant="case" onChanged={onChanged} /> : <FailedStepControls item={item} variant="case" onChanged={onChanged} />}
      </div>
    </article>
  )
}

function CaseNeed(props: NeedProps) {
  const { item, busy, board = [] } = props
  const [rejecting, setRejecting] = useState(() => reasonFor(item.source_id) !== '')
  const [picked, setPicked] = useState<string | null>(null)
  const offer = useDecisionOffer()(item)
  const waited = waiting(item.created_at)
  const approving = approvedRows(item, board)
  const containment = containmentOf(item.containment)

  if (item.kind === 'open_case') return <OpenCaseNeed item={item} />
  if (item.kind === 'blocked') return <BlockedNeed item={item} waited={waited} />
  if (item.kind === 'parked') return <ParkedNeed item={item} waited={waited} fold={props.foldOf?.(item.run_id || item.source_id) ?? null} onTab={props.onTab ?? (() => {})} />
  return (
    <article>
      <span className="needs-head">
        <span className="needs-dot" aria-hidden="true" />
        Needs your decision{waited && ` · waiting ${waited}`}
      </span>
      <h3>{visibleText(item.title)}</h3>
      <CallArgs tool={item.tool} args={item.args} />
      {containment && <ContainmentTargets containment={containment} picked={picked} onPick={setPicked} group={item.source_id} />}
      {approving.length > 0 && (
        <ul className="needs-approving" aria-label="What you are approving">
          {approving.map((row, i) => (
            <li key={i} className={row.benign ? 'benign' : undefined}>
              <span className="needs-approving-tag">{row.benign ? 'The benign explanation it is tested against' : row.tag === 'yours' ? 'Yours, to test' : 'To test'}</span>
              <span className="needs-approving-text">{row.statement}</span>
            </li>
          ))}
        </ul>
      )}
      <dl className="needs-facts">
        {item.reason && (
          <>
            <dt>Why it stopped</dt>
            <dd>{item.reason}</dd>
          </>
        )}
        {reviewWords(item.review) && (
          <>
            <dt>Review</dt>
            <dd>{reviewWords(item.review)}</dd>
          </>
        )}
        <dt>Reversibility</dt>
        <dd>{undoFact(containment, picked) ?? (item.reversibility === 'reversible' ? 'Reversible' : 'Cannot be undone')}</dd>
        {item.step_score && (
          <>
            <dt>Step score</dt>
            <dd><StepScore score={item.step_score} /></dd>
          </>
        )}
      </dl>
      <div className="needs-actions">
        {offer.approve ? <ApproveButton {...props} picked={picked} /> : offer.note && <span className="needs-blocked">{offer.note}</span>}
        {offer.reject && (
          <button
            type="button"
            className="btn neutral"
            aria-expanded={rejecting}
            disabled={busy}
            onClick={() => setRejecting((open) => !open)}
          >
            Reject
          </button>
        )}
      </div>
      {rejecting && offer.reject && <RejectForm {...props} />}
    </article>
  )
}

/** A dismissal's close check in words: closed on its own (and the bar it passed), or held and why. */
function dismissalCheck(score: Record<string, unknown>): string {
  const bar = typeof score.bar === 'number' ? ` ${score.bar.toFixed(2)}` : ''
  const reason = typeof score.reason === 'string' && score.reason ? `: ${score.reason}` : ''
  if (score.check === 'closed') return `Closed on its own${bar && ` · bar${bar}`}`
  if (score.check === 'held') return `Held for a person${reason}`
  // The bar's own reason already names the bar and the score.
  if (score.check === 'held_by_bar') return `Held by the workflow's bar${reason || bar}`
  // The cap's reason names the priority read and the cap (#5770).
  if (score.check === 'held_by_cap') return `Held by the workflow's cap${reason}`
  return ''
}

/** A dismissal's stored check and whole step score (#5388), as a containment row shows its score; an unscored run shows the check alone. */
function DismissalScore({ score }: { score: Record<string, unknown> }) {
  const check = dismissalCheck(score)
  const scored = !score.unscored
  if (!check && !scored) return null
  return (
    <div className="case-dismissal">
      {check && <span className="case-dismissal-check">{check}</span>}
      {scored && (
        <div className="needs-row-score">
          <span className="needs-row-score-label">Step score</span>
          <StepScore score={score} />
        </div>
      )}
    </div>
  )
}

/** Turns the parked card sums up, and what counts as a repeat: same tool, same query text (#6105). */
const LAST_TURNS = 5
const queryKey = (call: CallRow) => `${call.tool}|${(call.query ?? '').trim().replace(/\s+/g, ' ')}`

/** How many of the run's last turns' queries asked something it had already asked; null when no call carries a query. */
function repeatsOf(fold: RunFold | null): { repeated: number; queries: number; turns: number } | null {
  const calls = [...(fold?.calls ?? [])].sort((a, b) => (a.iteration ?? 0) - (b.iteration ?? 0))
  const turns = [...new Set(calls.map((call) => call.iteration ?? 0))].slice(-LAST_TURNS)
  const last = new Set(turns)
  const seen = new Set<string>()
  let repeated = 0
  let queries = 0
  for (const call of calls) {
    if (!call.query?.trim()) continue
    const key = queryKey(call)
    if (last.has(call.iteration ?? 0)) {
      queries++
      if (seen.has(key)) repeated++
    }
    seen.add(key)
  }
  return queries ? { repeated, queries, turns: turns.length } : null
}

/** What a parked hunt did with its last turns and what it could not see, each linked to where it is read or fixed. */
function ParkedFacts({ fold, onTab }: { fold: RunFold | null; onTab: (tab: Tab) => void }) {
  const repeats = repeatsOf(fold)
  const { groups, unconnected } = blindSpotsOf(fold)
  const last = repeats && (repeats.turns === 1 ? 'the last turn’s' : `the last ${repeats.turns} turns’`)
  return (
    <>
      {repeats && (
        <>
          <dt>Last turns</dt>
          <dd>
            {repeats.repeated} of {last} {plural(repeats.queries, 'query', 'queries')} repeated an earlier one ·{' '}
            <button type="button" className="parked-link" onClick={() => onTab('Checked')}>Checked</button>
          </dd>
        </>
      )}
      {(groups.length > 0 || unconnected.length > 0) && (
        <>
          <dt>Could not see</dt>
          <dd>
            <ul className="parked-gaps">
              {unconnected.map(({ text, source }, i) => (
                <li key={i}>
                  {text} · <Link className="parked-link" to={integrationsHref(source)}>Integrations</Link>
                </li>
              ))}
              {groups.map((group) => (
                <li key={group.key}>
                  {group.source} {group.why}
                  {group.calls.length > 0 && ` (${plural(group.calls.length, 'query', 'queries')})`} ·{' '}
                  <button type="button" className="parked-link" onClick={() => onTab('Memory and blind spots')}>Memory and blind spots</button>
                  {group.note && <p className="parked-note" title={group.note}>{group.note}</p>}
                </li>
              ))}
            </ul>
          </dd>
        </>
      )}
    </>
  )
}

/** Keep going on a hunt stopped at a limit, or Stop here with a reason: the run page's grants, and the run's own cancel.
 *  A blocked run has only Stop: Keep going cannot lift a refusal, and autonomy is changed where it is set. */
function KeepGoingRow({ runId, blocked = false }: { runId: string; blocked?: boolean }) {
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState<{ ok: boolean; text: string } | null>(null)
  // Read once off the run: a run whose calls are not billed gets no dollar grant. Until it answers (null)
  // no grant is offered; a failed read offers turns and time only.
  const [unbilled, setUnbilled] = useState<boolean | null>(null)
  // The run's own word on whether this person may stop it; nothing is offered until it answers.
  const [canStop, setCanStop] = useState(false)
  const [refused, setRefused] = useState(false)
  useEffect(() => {
    let live = true
    setUnbilled(null)
    workflowApi.getRun(runId)
      .then((res) => {
        if (!live) return
        const run = res.data as WfRunDetail
        setUnbilled(run?.hunt?.unbilled === true)
        setCanStop(run?.can_stop === true)
        setRefused(run?.can_stop === false)
      })
      .catch(() => live && setUnbilled(true))
    return () => { live = false }
  }, [runId])
  const [stopping, setStopping] = useState(false)
  const [reason, setReason] = useState('')
  const grant = (amount: Grant, label: string) => {
    setBusy(true)
    setSaid(null)
    extendRun(runId, '', amount)
      .then(() => setSaid({ ok: true, text: `Keep going sent: ${label}. The hunt carries on from where it stopped at its next turn.` }))
      .catch((e) => setSaid({ ok: false, text: errorDetail(e, 'Could not send Keep going') }))
      .finally(() => setBusy(false))
  }
  // Ends the run only; the case stays open for a person to close.
  const stop = (text: string) => {
    setBusy(true)
    setSaid(null)
    workflowApi
      .cancelRun(runId, text)
      .then(() => setSaid({ ok: true, text: blocked ? 'Stop sent. The run is stopping and keeps what it had recorded; the case stays open.' : 'Stop sent. The hunt is stopping and keeps what it found; the case stays open.' }))
      .catch((e) => setSaid({ ok: false, text: errorDetail(e, blocked ? 'Could not stop the run' : 'Could not stop the hunt') }))
      .finally(() => setBusy(false))
  }
  if (said?.ok) return <p className="needs-sent" role="status">{said.text}</p>
  return (
    <>
      <div className="needs-actions needs-keep-going">
        {!blocked && unbilled !== null && <KeepGoing busy={busy} unbilled={unbilled} className="btn neutral" onGrant={grant} />}
        {canStop && (
          <button type="button" className="btn neutral" aria-expanded={stopping} disabled={busy} onClick={() => setStopping((open) => !open)}>
            {blocked ? 'Stop run' : 'Stop here'}
          </button>
        )}
        {refused && <span className="muted">{STOP_NEEDS_APPROVER}</span>}
        {said && <span role="alert" className="needs-error">{said.text}</span>}
      </div>
      {canStop && stopping && (
        <form
          className="needs-reject"
          onSubmit={(event) => {
            event.preventDefault()
            if (reason.trim()) stop(reason.trim())
          }}
        >
          <label htmlFor={`stop-${runId}`}>{blocked ? 'Why stop this run? The reason goes into the case Record.' : 'Why stop here? The reason goes into the case Record.'}</label>
          <textarea
            id={`stop-${runId}`}
            className="feedback-box"
            aria-label="Stop reason"
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            placeholder={blocked ? 'Why is this run not worth waiting for?' : 'Why is more time not worth it?'}
            autoFocus
          />
          <button type="submit" className="btn neutral" disabled={busy || !reason.trim()}>
            Confirm stop
          </button>
        </form>
      )}
    </>
  )
}

/** A hunt stopped at its turn, time or budget limit: it keeps what it found and waits for Keep going or Stop here. */
function ParkedNeed({ item, waited, fold, onTab }: { item: NeedsYouItem; waited: string; fold: RunFold | null; onTab: (tab: Tab) => void }) {
  return (
    <article>
      <span className="needs-head">
        <span className="needs-dot" aria-hidden="true" />
        Needs your decision{waited && ` · waiting ${waited}`}
      </span>
      <h3>{item.title}</h3>
      <dl className="needs-facts">
        <dt>Why it stopped</dt>
        <dd>{item.reason || 'It reached one of its own limits.'}</dd>
        <ParkedFacts fold={fold} onTab={onTab} />
        <dt>If you do nothing</dt>
        <dd>It keeps everything it found and waits here.</dd>
      </dl>
      <KeepGoingRow runId={item.run_id || item.source_id} />
    </article>
  )
}

/** A run whose last call was refused. It waits on a person to change what blocks it, so there is no Approve and no Keep going: Stop is the one thing to do here. */
function BlockedNeed({ item, waited }: { item: NeedsYouItem; waited: string }) {
  return (
    <article>
      <span className="needs-head">
        <span className="needs-dot" aria-hidden="true" />
        Needs you{waited && ` · waiting ${waited}`}
      </span>
      <h3>{item.title}</h3>
      <dl className="needs-facts">
        <dt>Why it is blocked</dt>
        <dd>{item.reason}</dd>
        <dt>If you do nothing</dt>
        <dd>About every 15 minutes Vigil asks the agent again what to do next. If the block has been lifted by then, the agent can take the step. If not, it may carry on another way, or end with what it has, without the refused step.</dd>
      </dl>
      <KeepGoingRow runId={item.run_id || item.source_id} blocked />
    </article>
  )
}

/** One proposed action as a row: title, reversibility, its own Approve and Reject. */
function CaseNeedRow(props: NeedProps) {
  const { item, busy } = props
  const [rejecting, setRejecting] = useState(() => reasonFor(item.source_id) !== '')
  const [picked, setPicked] = useState<string | null>(null)
  const offer = useDecisionOffer()(item)
  const containment = containmentOf(item.containment)
  // A containment says whether its carrier can be undone; anything else reads its stored class.
  const fact = undoFact(containment, picked)
  const reversible = fact ? fact === UNDOABLE : item.reversibility === 'reversible'
  return (
    <li>
      <div className="needs-row">
        <span className="needs-row-title">{visibleText(item.title)}</span>
        <span className={reversible ? 'needs-row-rev' : 'needs-row-rev irreversible'}>
          {fact ?? (reversible ? 'Reversible' : 'Cannot be undone')}
        </span>
        <div className="needs-actions">
          {offer.approve ? <ApproveButton {...props} label={`Approve ${item.title}`} picked={picked} /> : offer.note && <span className="needs-blocked">{offer.note}</span>}
          {offer.reject && (
            <button
              type="button"
              className="btn neutral"
              aria-label={`Reject ${item.title}`}
              aria-expanded={rejecting}
              disabled={busy}
              onClick={() => setRejecting((open) => !open)}
            >
              Reject
            </button>
          )}
        </div>
      </div>
      <CallArgs tool={item.tool} args={item.args} />
      {containment && <ContainmentTargets containment={containment} picked={picked} onPick={setPicked} group={item.source_id} />}
      {item.step_score && (
        <div className="needs-row-score">
          <span className="needs-row-score-label">Step score</span>
          <StepScore score={item.step_score} />
        </div>
      )}
      {reviewWords(item.review) && <p className="needs-row-reason">{reviewWords(item.review)}</p>}
      {rejecting && offer.reject && <RejectForm {...props} />}
    </li>
  )
}

/** Rows the Memory tab's two cards show. */
function memoryRows(fold: RunFold | null): number {
  const recall = fold?.recall
  const opening = recall && !recall.unavailable ? recall.notes.length + recall.sightings.length + recall.verdicts.length : 0
  return opening + recallEntityCalls(fold).length + (recall?.gaps.length ?? 0) + visibilityGaps(fold).length + leftOpen(fold).length
}

/** An investigation's questions still open on its record: blind spots it declared. A hunt's open questions are leads, shown where it stopped on one. */
function leftOpen(fold: RunFold | null): OpenQuestionRow[] {
  return fold?.kind === 'lead' ? fold.record?.openQuestions ?? [] : []
}

function counts(fold: RunFold | null, record: number): Record<Tab, number> {
  const calls = fold?.calls.length ?? 0
  const memory = memoryRows(fold)
  const kept = foldRecord(fold)
  if (kept) {
    return {
      Summary: kept.hypotheses.length,
      Explanations: kept.hypotheses.length,
      Evidence: kept.evidenceCount,
      Checked: calls,
      'Memory and blind spots': memory,
      Record: record,
    }
  }
  const findings = fold?.kind === 'lead' ? fold.findings.length : 0
  return {
    Summary: findings,
    Explanations: 0,
    Evidence: findings,
    Checked: calls,
    'Memory and blind spots': memory,
    Record: record,
  }
}

/** The grouped tabs count every run's rows, so a door's number is what its tab lists; Summary stays the primary run's. */
function caseCounts(primary: RunFold | null, folds: (RunFold | null)[], record: number): Record<Tab, number> {
  const each = folds.map((fold) => counts(fold, record))
  const sum = (tab: Tab) => each.reduce((n, one) => n + one[tab], 0)
  return {
    ...counts(primary, record),
    Explanations: sum('Explanations'),
    Evidence: sum('Evidence'),
    Checked: sum('Checked'),
    'Memory and blind spots': sum('Memory and blind spots'),
  }
}

const DOOR_ORDER = ['proven', 'standing', 'weakened', 'forming', 'set aside', 'ruled out']
/** Where a word sits in DOOR_ORDER; a word outside it comes last. */
const doorRank = (word: string) => (DOOR_ORDER.includes(word) ? DOOR_ORDER.indexOf(word) : DOOR_ORDER.length)

/** The line under each door's count, from the folds already loaded: the primary run's alone on a one-run case, every run's otherwise. */
function doorLines(folds: (RunFold | null)[], foldPhase: Phase, hasRun: boolean, rows: CaseRecordRow[], recordPhase: Phase): Record<Exclude<Tab, 'Summary'>, string> {
  const none = foldPhase === 'loading' ? 'Loading…' : foldPhase === 'error' ? 'Couldn’t read the run' : hasRun ? 'Run started' : 'No run yet'
  const read = folds.filter((one): one is RunFold => one !== null)
  const fold = folds.length === 1 ? folds[0] : null
  const tally = new Map<string, number>()
  const records = read.flatMap((one) => foldRecord(one) ?? [])
  const record = records.length ? records[0] : null
  for (const kept of records) {
    for (const row of kept.hypotheses) {
      const word = explanationWord(row.status, row.supports, row.weakens, row.unhunted === true)
      tally.set(word, (tally.get(word) ?? 0) + 1)
    }
  }
  const words = [...tally.keys()].sort((a, b) => doorRank(a) - doorRank(b))
  let evidence = none
  if (folds.length > 1 && read.length) {
    const total = read.reduce((n, one) => n + counts(one, 0).Evidence, 0)
    evidence = `${plural(total, 'row')} across ${plural(folds.length, 'run')}`
  } else if (fold?.kind === 'hunt') {
    const n = stanceTotals(fold)
    evidence = !fold.evidence.length ? 'None shown' : !n ? plural(fold.evidenceCount, 'row') : `${n.supports} support · ${n.weakens} go against · ${n.neither} neither`
  } else if (record) {
    evidence = record.evidenceCount ? `${plural(record.evidenceCount, 'row')} weighed` : 'None linked yet'
  } else if (fold) {
    evidence = 'Findings, no for or against'
  }
  const recalls = read.flatMap((one) => one.recall ?? [])
  const recallRows = recalls.reduce((n, r) => n + r.notes.length + r.sightings.length + r.verdicts.length + r.gaps.length, 0) + read.reduce((n, one) => n + recallEntityCalls(one).length, 0)
  const blind = read.reduce((n, one) => n + visibilityGaps(one).length, 0)
  const open = read.reduce((n, one) => n + leftOpen(one).length, 0)
  const memory = [recallRows && plural(recallRows, 'recall row'), blind && plural(blind, 'gap'), open && plural(open, 'open question')].filter(Boolean).join(' · ')
  const chained = rows.filter((row) => row.chained).length
  return {
    Explanations: record ? (words.length ? words.map((w) => `${tally.get(w)} ${w.replace(/_/g, ' ')}`).join(' · ') : 'None yet') : read.length ? 'Does not test explanations yet' : none,
    Evidence: evidence,
    Checked: read.length ? plural(blind, 'gap') : none,
    'Memory and blind spots': recalls.length && recalls.every((r) => r.unavailable) ? 'Recall did not happen' : memory || (recalls.length ? 'Recalled, no rows' : 'Nothing recalled'),
    Record: recordPhase === 'loading' ? 'Loading…' : recordPhase === 'error' ? 'Couldn’t load' : `${plural(rows.length, 'row')} · ${chained} chained`,
  }
}

/** One run on the case, as the page has read it. */
interface CaseRun {
  ref: CaseInvestigationRef
  fold: RunFold | null
  phase: Phase
}

/** What RunReader reports up for one run: its fold, where the read stands, and the dismissal's stored score (#5388). */
interface RunRead {
  fold: RunFold | null
  /** The run row's own state, which speaks for a run whose ledger has no fold. */
  row: RunMeta | null
  phase: Phase
  stepScore: Record<string, unknown> | null
  /** The execute request's parameters as sent: what running it again starts from. */
  trigger: Record<string, unknown> | null
}

/** Reads one run on the case on Watch a run's interval while it is in flight, and reports each read up. Renders nothing. */
function RunReader({ runId, evidenceLimit, onRead, onLoader, onSettled, onReread }: {
  runId: string
  evidenceLimit?: number
  onRead: (runId: string, read: RunRead | null) => void
  onLoader: (runId: string, load: (() => Promise<void>) | null) => void
  /** A read at this evidence limit has answered, with rows or without. */
  onSettled: (runId: string, evidenceLimit: number) => void
  /** A re-read of a run that was in flight: the case and record follow it. */
  onReread: () => void
}) {
  const run = useRunDetail(runId, true, undefined, evidenceLimit)
  const { load, setDphase } = run
  useEffect(() => {
    setDphase('loading')
    void load().finally(() => onSettled(runId, evidenceLimit ?? 0))
  }, [load, setDphase, onSettled, runId, evidenceLimit])
  useEffect(() => {
    onLoader(runId, load) // a failed read keeps what is shown
    return () => onLoader(runId, null)
  }, [runId, load, onLoader])
  const detail = run.detail?.run_id === runId ? run.detail : null
  const fold = useMemo(() => readFold(detail), [detail])
  const row = useMemo(() => readRun(detail), [detail])
  const phase: Phase = detail ? 'ready' : run.dphase === 'error' ? 'error' : 'loading'
  const stepScore = detail?.step_score ?? null
  const trigger = detail?.trigger_context ?? null
  useEffect(() => onRead(runId, { fold, row, phase, stepScore, trigger }), [runId, fold, row, phase, stepScore, trigger, onRead])
  useEffect(() => () => onRead(runId, null), [runId, onRead])
  const seen = useRef<string | null>(null)
  useEffect(() => {
    const prev = seen.current
    seen.current = detail?.status ?? null
    if (detail && prev && IN_FLIGHT.includes(prev)) onReread()
  }, [detail]) // eslint-disable-line react-hooks/exhaustive-deps
  return null
}

/** The case a merge moved a run here from. */
function RunOrigin({ id, gone }: { id?: string | null; gone?: boolean }) {
  if (!id) return null
  return (
    <span className="case-other-origin">
      From case {gone ? <>{id} (deleted)</> : <Link to={`/cases?case=${encodeURIComponent(id)}`}>{id}</Link>}
    </span>
  )
}

/** Look n of m and its model, on its own line so a narrow page wraps it rather than cutting it off. */
function LookLine({ look }: { look?: RunLook }) {
  if (!look) return null
  return <span className="case-other-look">Look {look.n ?? '?'} of {look.of} on {lookModelWords(look.model)}</span>
}

/** The other runs on the case, one head line each, under the primary run's cards. */
function OtherRuns({ runs, withheld, names, looks }: { runs: CaseRun[]; withheld: CaseInvestigationRef[]; names: Record<string, string>; looks: Record<string, RunLook> }) {
  if (runs.length === 0 && withheld.length === 0) return null
  return (
    <section className="case-other-runs" aria-label="Other runs on this case">
      <h3>Other runs on this case</h3>
      {Object.values(looks).some((one) => one.shared) && <p className="case-other-note">These looks share a model.</p>}
      <ul>
        {runs.map((run) => {
          const word = run.fold?.disposition
          const state = run.phase === 'loading' ? 'Loading…' : run.phase === 'error' ? 'Couldn’t read the run' : wordDisplay(run.fold?.outcome || run.fold?.run.status || run.ref.status || '—')
          return (
            <li key={run.ref.run_id}>
              <div className="case-other-main">
                <Link className="case-other-name" to={`/workflows?run=${encodeURIComponent(run.ref.run_id)}`} title={runLabel(run.ref, names)}>{runLabel(run.ref, names)}</Link>
                <RunOrigin id={run.ref.origin_case_id} />
                <LookLine look={looks[run.ref.run_id]} />
              </div>
              <span className="case-other-state">
                {state}
                {word && <> · <b>{wordDisplay(word)}</b></>}
              </span>
            </li>
          )
        })}
        {withheld.map((ref) => (
          <li key={ref.run_id}>
            <div className="case-other-main">
              <span className="case-other-name" title="Its case was deleted, so what the run did is not shown.">Run {ref.run_id.slice(0, 8)} · details withheld</span>
              <RunOrigin id={ref.origin_case_id} gone />
            </div>
            <span className="case-other-state">
              {wordDisplay(ref.status || '—')}
            </span>
          </li>
        ))}
      </ul>
    </section>
  )
}

/** The newest root-cause run on the case that recorded a chain, with its steps oldest first; else why the card is silent. */
function howStarted(runs: CaseRun[]): { run: CaseRun; chain: ChainStep[] } | 'error' | null {
  const newest = [...runs].sort((a, b) => (b.ref.created_at ?? '').localeCompare(a.ref.created_at ?? ''))
  const ready = newest.find((one) => one.fold?.kind === 'head' && one.fold.steps.length > 0)
  if (ready?.fold?.kind === 'head') return { run: ready, chain: chainOldestFirst(ready.fold.steps) }
  return newest.some((one) => one.ref.workflow_id === ROOT_CAUSE_WORKFLOW && one.phase === 'error') ? 'error' : null
}

/** Where the incident started and how far the trace proved it: the root-cause run's chain, first and last links only. */
function HowStarted({ started, names }: { started: NonNullable<ReturnType<typeof howStarted>>; names: Record<string, string> }) {
  if (started === 'error') {
    return (
      <section className="case-card" aria-label="How it started">
        <h3>How it started</h3>
        <p className="how-line">The run could not be read.</p>
      </section>
    )
  }
  const { run, chain } = started
  const origin = chain[0]
  const rows = chain.length > 2 ? [origin, chain[chain.length - 1]] : chain
  const proven = run.fold?.kind === 'head' ? run.fold.proven : 0
  const accounts = run.fold?.kind === 'head' ? run.fold.accounts : []
  const to = `/workflows?run=${encodeURIComponent(run.ref.run_id)}`
  return (
    <section className="case-card how-started" aria-label="How it started">
      <h3>How it started</h3>
      <p className="how-origin">
        <b>{origin.event || '—'}</b>
        <span>{[origin.who, origin.at && when(origin.at)].filter(Boolean).join(' · ')}</span>
      </p>
      <p className="how-line">{plural(chain.length, 'event')} · {proven} proven</p>
      <ul className="how-rows">
        {rows.map((step, i) => (
          <li key={step.step_id || i}>
            <span className="how-event">{step.event || '—'}</span>
            <span className="how-at">{step.at ? when(step.at) : '—'}</span>
            <b className={step.proven ? 'good' : undefined}>{step.proven ? 'proven' : 'unproven'}</b>
          </li>
        ))}
      </ul>
      {accounts.length > 0 && (
        <ul className="how-rows how-accounts">
          {accounts.map((one, i) => {
            const line = [
              one.name,
              wordDisplay(one.role),
              one.usedBy?.length ? `used by ${one.usedBy.join(', ')}` : '',
              one.seenAs?.length ? `seen as ${one.seenAs.join(', ')}` : '',
            ].filter(Boolean).join(' · ')
            return <li key={i} title={line}>{line}</li>
          })}
        </ul>
      )}
      <Link className="how-all" to={to} title={runLabel(run.ref, names)}>
        {chain.length > 2 ? `Show all ${chain.length}` : 'Open the trace'}
      </Link>
    </section>
  )
}

/** The one word the runs stand behind, its basis when they part ways, and what to do now. Open moods draw it as a card; the closed Summary draws it inside its own. */
function VerdictBlock({ verdict, card }: { verdict: CaseVerdict; card: boolean }) {
  return (
    <div className={`case-verdict${card ? ' card' : ''}`} {...(card ? { role: 'region', 'aria-label': 'Case verdict' } : {})}>
      <span className="case-verdict-label">Runs say</span>
      <div>
        <b className="case-verdict-word">{wordDisplay(verdict.word)}</b>
        {verdict.basis && <p>{verdict.basis}</p>}
      </div>
      {verdict.doNow.length > 0 && (
        <>
          <span className="case-verdict-label">Do now</span>
          <ul>
            {verdict.doNow.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ul>
        </>
      )}
    </div>
  )
}

/** Five doors into the audit tabs, in every mood. */
function Doors({ counts: n, lines, onOpen }: { counts: Record<Tab, number>; lines: Record<Exclude<Tab, 'Summary'>, string>; onOpen: (tab: Tab) => void }) {
  return (
    <section className="case-doors" aria-label="Audit doors">
      {TABS.filter((name) => name !== 'Summary').map((name) => (
        <button key={name} type="button" className="case-door" onClick={() => onOpen(name)}>
          <span className="door-label"><span className="door-name">{name}</span><span aria-hidden="true">›</span></span>
          <span className="door-count">{n[name]}</span>
          <span className="door-sub">{lines[name as Exclude<Tab, 'Summary'>]}</span>
        </button>
      ))}
    </section>
  )
}

/** The way into Watch a run for the run this card describes. */
function WatchLink({ runId }: { runId: string | null }) {
  if (!runId) return null
  return (
    <Link className="rec-btn watch-link" to={`/workflows?run=${encodeURIComponent(runId)}`}>
      Watch it run
    </Link>
  )
}

/** Now · step N (turn N for a hunt): the latest move, who has it, with which tool, since when. */
function NowCard({ fold, phase, watch }: { fold: RunFold | null; phase: Phase; watch: ReactNode }) {
  const move = fold?.moves[0]
  const meta = fold ? [fold.worker, moveTool(fold, move), `since ${utcWhen(move?.at)?.concat(' UTC') ?? '—'}`].filter(Boolean).join(' · ') : ''
  return (
    <section className="case-now" aria-label="Now">
      <div className="now-head">
        <span className="now-dot" aria-hidden="true" />
        <b>{fold ? `Now · ${fold.kind === 'hunt' ? 'turn' : 'step'} ${Math.max(fold.kind === 'hunt' ? fold.iteration : fold.kind === 'lead' ? fold.iterations : 0, move?.iteration ?? 0)}` : 'Now'}</b>
        {meta && <span className="now-meta">{meta}</span>}
      </div>
      <p className="clamp2" title={phase === 'ready' ? fold?.doing : undefined}>
        {phase === 'loading' && 'Loading the run…'}
        {phase === 'error' && 'The run could not be read.'}
        {phase === 'ready' && (fold ? fold.doing || 'Nothing decided yet' : 'The run has started and has not reported yet.')}
      </p>
      {watch}
    </section>
  )
}

/** A run that is not going on: paused or stopped, with the one-line why and the raw text behind the ⓘ.
 *  A hunt stopped at a limit takes Keep going here too, before the queue has listed it. */
function StoppedCard({ stopped, runId, fold, watch, onRunAgain, onTab }: { stopped: StoppedRun; runId: string | null; fold: RunFold | null; watch: ReactNode; onRunAgain?: () => void; onTab: (tab: Tab) => void }) {
  // A run that ended (not one parked or paused, which can still wake) can be started afresh from its own inputs.
  const again = stopped.state === 'stopped' && !stopped.atLimit && onRunAgain
  return (
    <section className="case-stopped" aria-label="Run state">
      <div className="stopped-line">
        <b>{stopped.word}</b>
        <span className="clamp2" title={stopped.raw || stopped.line}>{stopped.line}</span>
        {stopped.note && <span className="clamp2">{stopped.note}</span>}
        {stopped.raw && <InfoTip label="What the run reported" text={stopped.raw} align="start" />}
        {watch}
      </div>
      {stopped.atLimit && (
        <dl className="needs-facts">
          <ParkedFacts fold={fold} onTab={onTab} />
        </dl>
      )}
      {stopped.atLimit && runId && <KeepGoingRow runId={runId} />}
      {((stopped.cause && !stopped.atLimit) || again) && (
        <div className="needs-actions needs-keep-going">
          {stopped.cause && !stopped.atLimit && <StopAction cause={stopped.cause} className="btn neutral" />}
          {again && <button type="button" className="btn neutral" onClick={onRunAgain}>Run investigation again</button>}
        </div>
      )}
    </section>
  )
}

/** A question answered here, while the run has yet to read the answer: said at once, so the page never
 *  flips back to waiting. */
function AnsweredCard({ answer, sending, watch }: { answer: 'approve' | 'reject' | null; sending: boolean; watch: ReactNode }) {
  const word = answer === 'approve' ? 'Approved' : answer === 'reject' ? 'Rejected' : sending ? 'Sending' : 'Answered'
  const next = answer === 'reject' ? 'The run stops at its next turn.' : answer === 'approve' ? 'The run carries on at its next turn.' : sending ? 'Your decision is about to be sent.' : 'The run carries on or stops at its next turn.'
  return (
    <section className="case-stopped case-answered" aria-label="Run state">
      <div className="stopped-line">
        <b>{word}</b>
        <span className="clamp2">{next}</span>
        {watch}
      </div>
    </section>
  )
}

/** A run that has ended: its verdicts in one statement and the open
 *  question it could not conclude past put to you as a decision rather than buried in prose. */
function OutcomeCard({ ended, watch, onAsk }: { ended: EndedRun; watch: ReactNode; onAsk: (text: string) => void }) {
  return (
    <>
      <section className="case-stopped case-ended" aria-label="Run outcome">
        <div className="stopped-line">
          <b>Ended</b>
          <span className="clamp2" title={ended.line}>{ended.line}</span>
          {ended.note && <span className="clamp2">{ended.note}</span>}
          {watch}
        </div>
        {ended.cause && (
          <>
            <span className="clamp2">{ended.cause.sentence}</span>
            <div className="needs-actions needs-keep-going">
              <StopAction cause={ended.cause} className="btn neutral" />
            </div>
          </>
        )}
      </section>
      {ended.question && (
        <section className="case-needs" aria-label="Left open">
          <article>
            <span className="needs-head">
              <span className="needs-dot" aria-hidden="true" />
              Left open · the hunt would not conclude without it
            </span>
            <h3>{ended.question.question}</h3>
            <dl className="needs-facts">
              <dt>Why it matters</dt>
              <dd>The hunt stopped with this unanswered, so the verdicts above are where it stopped, not where it would have ended.</dd>
            </dl>
            <div className="needs-actions">
              <button type="button" className="btn primary" onClick={() => onAsk(ended.question!.question)}>Ask about this</button>
            </div>
          </article>
        </section>
      )}
    </>
  )
}

/** What the latest concluded run reported, as Markdown: a typical report in full, a very long one cut until opened. */
function ReportCard({ report }: { report: string }) {
  const [open, setOpen] = useState(false)
  const long = report.length > 4000 || report.split('\n').length > 50
  return (
    <section className="case-card" aria-label="Report">
      <h3>Report</h3>
      <div className={`case-report${long && !open ? ' case-report-clamped' : ''}`}><Markdown>{report}</Markdown></div>
      {long && (
        <button type="button" className="btn neutral case-report-toggle" onClick={() => setOpen(!open)} aria-expanded={open}>
          {open ? 'Show less' : 'Show all'}
        </button>
      )}
    </section>
  )
}

function AgentsTable({ fold, row, phase }: { fold: RunFold | null; row: RunMeta | null; phase: Phase }) {
  // A paused or stopped run is already said by the card above; its rows would be stale.
  if (stoppedRun(fold, row)) return null
  const inFlight = !!fold && IN_FLIGHT.includes(fold.run.status)
  const rows = inFlight ? agentRows(fold) : []
  return (
    <section className="case-agents" aria-label="Agents on this case">
      <h3>Agents on this case, right now <span className="case-utc">· times in UTC</span></h3>
      {phase === 'loading' && <p className="muted">Loading the run…</p>}
      {phase === 'error' && <p className="muted">The run could not be read.</p>}
      {phase === 'ready' && rows.length === 0 && <p className="muted">{inFlight ? 'No agent has acted yet.' : 'No live investigation.'}</p>}
      {rows.length > 0 && (
        <div className="agent-rows" role="table" aria-label="Agents">
          {rows.map((row, i) => (
            <div key={row.who} className="agent-row" role="row">
              <span className="agent-who" role="cell" title={row.who}>{row.who}</span>
              <span className="agent-doing" role="cell" title={row.doing}>{row.doing || '—'}</span>
              <span className="agent-tool" role="cell" title={row.tool}>{row.tool || '—'}</span>
              <span className="agent-since" role="cell"><UtcTime at={row.at} /></span>
              {/* The agent holding the latest move is working; the others are between moves. */}
              <span className={`agent-state${i === 0 ? ' live' : ''}`} role="cell"><span className="state-dot" aria-hidden="true" />{i === 0 ? 'Working' : 'Idle'}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}

/** ⋯ menu in the head row. Closes on outside click, Tab out, and Escape. */
function CaseMenu({ onEdit, onMerge, onDelete }: { onEdit?: () => void; onMerge?: () => void; onDelete?: () => void }) {
  const [open, setOpen] = useState(false)
  const [initialFocus, setInitialFocus] = useState<'first' | 'last'>('first')
  const ref = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const close = useCallback(() => setOpen(false), [])

  useOverlayFocus({
    open,
    onClose: close,
    returnFocusRef: triggerRef,
    restoreFocus: 'escape',
    containsTarget: (t) => Boolean(ref.current?.contains(t)),
    label: 'case-menu',
  })
  const onMenuKeyDown = useMenuKeys(open, menuRef, triggerRef, close, initialFocus)

  const pick = (fn: () => void) => () => {
    setOpen(false)
    triggerRef.current?.focus() // the dialog returns focus here when it closes
    fn()
  }

  return (
    <div
      className="vg-more dh-more"
      ref={ref}
      onBlur={(e) => {
        const next = e.relatedTarget as Node | null
        if (open && next && !ref.current?.contains(next)) setOpen(false)
      }}
    >
      <button
        type="button"
        ref={triggerRef}
        className="btn ghost icon"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label="Case actions"
        title="Case actions"
        onClick={() => { setInitialFocus('first'); setOpen((v) => !v) }}
        onKeyDown={(e) => {
          if (!open && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
            e.preventDefault()
            setInitialFocus(e.key === 'ArrowUp' ? 'last' : 'first')
            setOpen(true)
          }
        }}
      >
        <Icon name="more" size={15} />
      </button>
      {open && (
        <div ref={menuRef} className="vg-more-menu dh-menu" role="menu" aria-label="Case actions" onKeyDown={onMenuKeyDown}>
          {onEdit && <button type="button" role="menuitem" onClick={pick(onEdit)}><Icon name="edit" size={14} /> Edit</button>}
          {onMerge && <button type="button" role="menuitem" onClick={pick(onMerge)}><Icon name="link" size={14} /> Merge</button>}
          {onDelete && (
            <button type="button" role="menuitem" className="danger" onClick={pick(onDelete)}>
              <Icon name="trash" size={14} /> Delete case
            </button>
          )}
        </div>
      )}
    </div>
  )
}

export function CasePage({
  id,
  openTab,
  openRun,
  c,
  created,
  combinedState,
  investigations,
  closure,
  linkedFindings,
  openedFrom = null,
  recheck = null,
  reviewersDiffer = false,
  jira = [],
  opencti = null,
  phase,
  error,
  pageKey,
  seed,
  onSeedConsumed,
  parent,
  onExpand,
  onClose,
  onCollapse,
  onEdit,
  onMerge,
  onDelete,
  canDelete,
  canWrite,
  canClose,
  onChanged,
  onRefresh,
  onClaim,
  claimRefused,
  onClaimRefused,
  onMove,
  onRestrict,
}: {
  id: string
  /** The tab and run to land on; an unknown tab lands on Summary, a run not on the case on All runs. */
  openTab?: string | null
  openRun?: string | null
  c: CaseRecord | null
  created: string
  combinedState: string
  investigations: CaseInvestigationRef[]
  closure: CaseClosureView | null
  linkedFindings: CaseLinkedFinding[]
  /** The finding the case was opened from (the first linked). */
  openedFrom?: string | null
  /** Set when the Case was opened from a re-check. */
  recheck?: { source: string; closed_at: string; run_id: string } | null
  /** A later review disagreed. Names nobody. */
  reviewersDiffer?: boolean
  /** The case's Jira issues, as last read. */
  jira?: Schema<'CaseJiraTicket'>[]
  /** Whether Send to OpenCTI is offered, and the case's report (#6959). */
  opencti?: Schema<'CaseOpenCTI'> | null
  phase: Phase
  error: string | null
  /** Route key stored as page_context. Cases passes `cases`; the drawer passes SocConsole's current. */
  pageKey: string
  /** Text typed in the command bar; handed to the composer, then cleared. */
  seed?: ChatSeed | null
  onSeedConsumed?: () => void
  parent: ReactNode
  /** Set only in the drawer: shows the Expand and Close icons. */
  onExpand?: () => void
  onClose: () => void
  /** Full page: back to the side panel; shows the Collapse icon. */
  onCollapse?: () => void
  onEdit: () => void
  /** Set only when the merge route is allowed: a merge closes the source case. */
  onMerge?: () => void
  onDelete: () => void
  canDelete: boolean
  /** The case PATCH: edits, Hand back, and the status PATCH Reopen uses. */
  canWrite: boolean
  /** The close route behind Close case. */
  canClose: boolean
  onChanged: () => void
  /** Re-read the case in place, without blanking it. Used while the run is live. */
  onRefresh?: () => void
  /** Assign to me, when the caller may take this case. */
  onClaim?: () => void
  /** An Assign to me the closed case refused (#6968), shown over the tabs until reopened or dismissed. */
  claimRefused?: Refused | null
  onClaimRefused?: (refused: Refused | null) => void
  /** Open the move dialog: set only when the case's answer allows a move and there is a team to move to. */
  onMove?: () => void
  /** Open the restrict dialog: restrict, change readers or lift. Set only when the restrict route is allowed. */
  onRestrict?: () => void
}) {
  const landingTab: Tab = TABS.find((name) => name === openTab) ?? 'Summary'
  const [tab, setTab] = useState<Tab>(landingTab)
  // True only after this session's tab is Evidence, or a citation focuses an evidence row.
  // The run fetch on mount does not count. Reset when the case changes.
  const [evidenceOpened, setEvidenceOpened] = useState(landingTab === 'Evidence')
  const [sla, setSla] = useState<Sla>('loading')
  const [slaKey, setSlaKey] = useState(0) // bumped to read the SLA again
  const [heldImports, setHeldImports] = useState(0) // imported tickets a Parallel Run held out of this case's reads
  const [workflowNames, setWorkflowNames] = useState<Record<string, string>>({})
  // What the run form gates its fields on, per workflow; a workflow not listed cannot be run again from here.
  const [workflowKinds, setWorkflowKinds] = useState<Record<string, { runKind: string; huntLike: boolean }>>({})
  const [rerun, setRerun] = useState(false)
  const [rows, setRows] = useState<CaseRecordRow[]>([])
  const [recordPhase, setRecordPhase] = useState<Phase>('loading')
  const [recordError, setRecordError] = useState<string | null>(null)
  const [recordKey, setRecordKey] = useState(0)
  const quietRecord = useRef(false) // a poll's re-read keeps the rows and tab as they are
  const recordReady = useRef(false)
  recordReady.current = recordPhase === 'ready'
  const [chip, setChip] = useState<RecordChip | 'all'>('all')
  const [runFilter, setRunFilter] = useState<string | null>(openRun ?? null)
  const [askSeed, setAskSeed] = useState<{ id: string; seed: ChatSeed } | null>(null)
  const [focusEvidence, setFocusEvidence] = useState<string | null>(null)
  const chooseTab = (next: Tab) => {
    setTab(next)
    if (next === 'Evidence') setEvidenceOpened(true)
  }
  const focusEvidenceRow = (rowId: string) => {
    setFocusEvidence(rowId)
    setEvidenceOpened(true)
  }
  const [note, setNote] = useState('') // Reopen's failure, on Summary
  // Verify chain / Export audit outcome, shown in the Record header; level null while in flight
  const [recStatus, setRecStatus] = useState<{ level: Level; text: string } | null>(null)
  const recStatusTicket = useRef(0)
  const [busy, setBusy] = useState(false)
  const [closing, setClosing] = useState(false)
  const [sendingOpenCTI, setSendingOpenCTI] = useState(false)
  // The close a Jira entry prepared: the dialog opens with it; the header's Close case opens empty.
  const [prepared, setPrepared] = useState<Schema<'NeedsYouJiraClose'> | null>(null)
  // Bumped when the close dialog's feed indicator boxes write, so the side card reads again.
  const [feedWrites, setFeedWrites] = useState(0)
  const onFeedWrite = useCallback(() => setFeedWrites((n) => n + 1), [])
  const [disagreeing, setDisagreeing] = useState(false)
  // This session's review of an agent's closure; the re-close makes the person the closer, so the buttons go.
  const [assessed, setAssessed] = useState<'Agreed' | 'Disagreed' | null>(null)
  const [agreement, setAgreement] = useState<WorkflowAgreement[]>([])
  const [agreementKey, setAgreementKey] = useState(0)
  const [ceiling, setCeiling] = useState<Ceiling | null>(null)
  const { user, can, hasPermission, refreshUser } = useAuth()
  const canExportAudit = can('get /api/audit/export')
  const canVerify = can('get /api/workflows/runs/{run_id}/verify')
  // The PATCH checks cases.assign itself, for an owner other than yourself.
  const canAssign = canWrite && hasPermission('cases.assign')
  const me = user?.username ?? ''
  const { names: readerNames } = useReaderNames()
  // Reopen's owner: the stored one unless changed here; sent only when changed.
  const storedOwner = c?.stored.assignee ?? ''
  // Shown as the server returns it: it decides whether the handover is live and whether it is overdue.
  const handoff = c?.handoff ?? null
  const handedAt = parseUtc(handoff?.handed_at)
  const handedAgo = handedAt ? spanText(Math.round((Date.now() - handedAt.getTime()) / 1000)) : ''
  // A confirmed attack's alarm, as the server judges it (#7019).
  const alarm = c?.alarm ?? null
  const alarmOpenedAt = parseUtc(alarm?.opened_at)
  const alarmAgo = alarmOpenedAt ? spanText(Math.round((Date.now() - alarmOpenedAt.getTime()) / 1000)) : ''
  const alarmWaits = alarm?.state === 'owed' || alarm?.state === 'unclaimed'
  // The follow-up (#7020): when it falls due, when it went, and the PagerDuty page it opened.
  const followedAt = parseUtc(alarm?.followed_up_at)
  const followedAgo = followedAt ? spanText(Math.round((Date.now() - followedAt.getTime()) / 1000)) : ''
  const alarmOwesMe = alarmWaits && !!me && storedOwner === me && c?.ownerState === 'current' && c?.ownerOnTeam !== false
  const [reopenOwner, setReopenOwner] = useState<string | null>(null)
  const [reopenStale, setReopenStale] = useState('') // the owner a Reopen was refused over
  // Reopen asks why first (#7003): null until Reopen is pressed; the refusal shows at the field.
  const [reopenWhy, setReopenWhy] = useState<string | null>(null)
  const [reopenWhyErr, setReopenWhyErr] = useState('')
  // A person's conclusion stays on the reopened case unless the reopener says it no longer holds (#7004).
  const [noLongerHolds, setNoLongerHolds] = useState(false)
  // Agree or Reopen refused because the case moved since it was shown; `again` resends without the comparison.
  const [moved, setMoved] = useState<{ lead: string; conflicts: CaseConflict[]; again: () => void } | null>(null)
  const [needsItems, setNeedsItems] = useState<NeedsYouItem[]>([])
  const [needsCount, setNeedsCount] = useState(0)
  const [decisionBusy, setDecisionBusy] = useState<string | null>(null)
  const [decisionError, setDecisionError] = useState<string | null>(null)
  const decisionBusyRef = useRef<string | null>(null)
  // Checkpoints the queue has served for this case, and how each one answered here was answered: a
  // checkpoint that has left the queue while the run still holds it open has been answered.
  const [seenCheckpoints, setSeenCheckpoints] = useState<ReadonlySet<string>>(() => new Set())
  const [answers, setAnswers] = useState<Record<string, 'approve' | 'reject'>>({})
  const { pending, settled, notify } = useToast()
  const needsTicket = useRef(0)
  const seenCase = useRef(id)
  if (seenCase.current !== id) {
    seenCase.current = id
    setEvidenceOpened(landingTab === 'Evidence')
    needsTicket.current += 1
    decisionBusyRef.current = null
    setNeedsItems([])
    setNeedsCount(0)
    setDecisionBusy(null)
    setDecisionError(null)
    setSeenCheckpoints(new Set())
    setAnswers({})
  }

  const loadNeeds = useCallback(async () => {
    const ticket = ++needsTicket.current
    const forCase = id
    try {
      const res = await approvalsApi.needsYou(forCase)
      if (ticket !== needsTicket.current || forCase !== seenCase.current) return
      setNeedsItems(res.data.items)
      setNeedsCount(res.data.count)
    } catch {
      if (ticket !== needsTicket.current || forCase !== seenCase.current) return
    }
  }, [id])

  useEffect(() => {
    void loadNeeds()
    return pollWhileVisible(() => void loadNeeds(), NEEDS_POLL_MS)
  }, [loadNeeds])
  // A claim, an acknowledgement or a new owner changes the alarm, and a reopen can end a question
  // (#7172): read Needs you again at once.
  const alarmKey = `${c?.alarm?.state}:${c?.alarm?.owes}:${c?.alarm?.holder}:${c?.status}`
  useEffect(() => {
    void loadNeeds()
  }, [alarmKey, loadNeeds])

  useEffect(() => {
    const served = needsItems.flatMap((it) => (it.checkpoint_id ? [it.checkpoint_id] : []))
    if (served.every((cp) => seenCheckpoints.has(cp))) return
    setSeenCheckpoints((held) => new Set([...held, ...served]))
  }, [needsItems, seenCheckpoints])

  // Read once per case open (not per poll), and again after a review.
  useEffect(() => {
    let live = true
    analyticsApi.getAgreement('30d').then((block) => { if (live) setAgreement(block.by_workflow) }, () => { if (live) setAgreement([]) })
    return () => { live = false }
  }, [id, agreementKey])

  // A person's close may drop a workflow below its floor: re-read the agreement here and the tier everywhere.
  const afterClose = () => {
    setAgreementKey((k) => k + 1)
    notifyAutonomyChanged()
  }

  useEffect(() => {
    let live = true
    const read = () => autonomyApi.get().then(({ data }) => { if (live) setCeiling(data) }, () => { if (live) setCeiling(null) })
    read()
    window.addEventListener(AUTONOMY_CHANGED, read)
    return () => { live = false; window.removeEventListener(AUTONOMY_CHANGED, read) }
  }, [id])

  useEffect(() => {
    setTab(landingTab)
    setRerun(false)
    if (landingTab === 'Evidence') setEvidenceOpened(true)
    setAssessed(null)
    setAskSeed(null)
    setFocusEvidence(null)
    setNote('')
    setReopenOwner(null)
    setReopenStale('')
    setReopenWhy(null)
    setReopenWhyErr('')
    setNoLongerHolds(false)
    setMoved(null)
    setChip('all')
    setRunFilter(openRun ?? null)
    setEvidenceLimits({})
  }, [id, landingTab, openRun])

  // leaving the Record tab (or the case) drops its status and ignores a call still in flight
  useEffect(() => {
    recStatusTicket.current += 1
    setRecStatus(null)
  }, [id, tab])

  // the command bar's text rides the composer's own seed path
  useEffect(() => {
    if (!seed) return
    setAskSeed({ id, seed })
    onSeedConsumed?.()
  }, [seed, id, onSeedConsumed])

  // The run the page reads, header and record included: a hunt's handoff queues a
  // root-cause run onto the same case, and that follow-up is not the case's run.
  const latest = investigations.find((item) => item.primary) ?? null
  const runId = latest?.run_id ?? null
  const rootCauseRunId = investigations.find((item) => item.workflow_id === ROOT_CAUSE_WORKFLOW)?.run_id ?? null
  // The list maps every status other than open/investigating to closed, so a
  // `new` case must not use that fallback while the detail read is in flight.
  const closed = combinedState === 'closed' || (phase === 'ready' && !combinedState && c?.status === 'closed')
  const mergedInto = useMergedInto(id, closed)
  // Each time the case is seen reopened (here, in the edit dialog, or by someone else), any
  // "Reopen and save" left on the page is cleared; the forms keep what was typed.
  const [reopens, setReopens] = useState(0)
  const wasClosed = useRef<boolean | null>(null)
  const readClosed = phase === 'ready' ? closed : null // a re-read blanks the case first
  useEffect(() => {
    if (readClosed === null) return
    if (wasClosed.current && !readClosed) setReopens((n) => n + 1)
    wasClosed.current = readClosed
  }, [readClosed])
  // A reason typed for a close that has since ended (reopened elsewhere) is not carried to the next close.
  useEffect(() => {
    if (!closed) { setReopenWhy(null); setReopenWhyErr('') }
  }, [closed])
  const workflowAgreement = latest ? agreement.find((row) => row.workflow_id === latest.workflow_id) : undefined
  // Agree and Disagree re-close through the close route: cases.close.
  // Only a Vigil run's close is an agent's to review (#7154): not chat, a token, an outside client or the local account.
  const reviewable = canClose && closure?.closer_kind === 'run' && !assessed
  const pill = combinedState || (phase === 'loading' ? '…' : c?.status || '—')

  // Every run on the case, the primary first, then the rest newest first. Each is read by its own
  // RunReader, re-read on Watch a run's interval while it is in flight, and pages its evidence alone.
  const caseRuns = useMemo(() => {
    const rest = investigations
      .filter((item, i) => item.run_id && investigations.findIndex((one) => one.run_id === item.run_id) === i && item.run_id !== latest?.run_id && !item.withheld)
      .sort((a, b) => (b.created_at ?? '').localeCompare(a.created_at ?? ''))
    return latest ? [latest, ...rest] : rest
  }, [investigations, latest])
  const [evidenceLimits, setEvidenceLimits] = useState<Record<string, number>>({})
  const [reads, setReads] = useState<Record<string, RunRead>>({})
  const onRead = useCallback((key: string, read: RunRead | null) => {
    setReads((held) => {
      if (read === null) {
        if (!(key in held)) return held
        const { [key]: _gone, ...rest } = held // eslint-disable-line @typescript-eslint/no-unused-vars
        return rest
      }
      return held[key]?.fold === read.fold && held[key]?.row === read.row && held[key]?.phase === read.phase && held[key]?.stepScore === read.stepScore && held[key]?.trigger === read.trigger ? held : { ...held, [key]: read }
    })
  }, [])
  const loaders = useRef(new Map<string, () => Promise<void>>())
  const onLoader = useCallback((key: string, load: (() => Promise<void>) | null) => {
    if (load) loaders.current.set(key, load)
    else loaders.current.delete(key)
  }, [])
  // "Show older" asks a run for a larger page; the ask settles once a read at that size answers, with rows or without.
  const heldLimits = useRef(evidenceLimits)
  heldLimits.current = evidenceLimits
  const olderAsks = useRef(new Map<string, { limit: number; settle: () => void }[]>())
  const showOlder = useCallback(
    (key: string, shown: number) =>
      new Promise<void>((settle) => {
        const limit = shown + EVIDENCE_PAGE
        if ((heldLimits.current[key] ?? 0) >= limit) {
          // already asked for, and that read failed: read again at the same size
          const load = loaders.current.get(key)
          if (load) void load().finally(settle)
          else settle()
          return
        }
        olderAsks.current.set(key, [...(olderAsks.current.get(key) ?? []), { limit, settle }])
        setEvidenceLimits((held) => ({ ...held, [key]: limit }))
      }),
    [],
  )
  const onSettled = useCallback((key: string, limit: number) => {
    const asks = olderAsks.current.get(key) ?? []
    asks.filter((ask) => ask.limit <= limit).forEach((ask) => ask.settle())
    const left = asks.filter((ask) => ask.limit > limit)
    if (left.length) olderAsks.current.set(key, left)
    else olderAsks.current.delete(key)
  }, [])
  // Each re-read of any run that was in flight re-reads the case and the record too, the last one when it ends.
  const onRefreshRef = useRef(onRefresh)
  onRefreshRef.current = onRefresh
  const onReread = useCallback(() => {
    quietRecord.current = true
    setRecordKey((k) => k + 1)
    onRefreshRef.current?.()
  }, [])
  const runs: CaseRun[] = caseRuns.map((ref) => ({ ref, fold: reads[ref.run_id]?.fold ?? null, phase: reads[ref.run_id]?.phase ?? 'loading' }))
  const fold = runId ? reads[runId]?.fold ?? null : null
  const runRow = runId ? reads[runId]?.row ?? null : null
  // The run id is unknown until the case read returns, so the run is still loading, not absent.
  const foldPhase: Phase = phase === 'loading' && !runId ? 'loading' : !runId ? 'ready' : reads[runId]?.phase ?? 'loading'
  // The run the four record tabs are narrowed to; All once that run is no longer on the case.
  const filter = runs.some((one) => one.ref.run_id === runFilter) ? runFilter : null
  const shownRuns = filter ? runs.filter((one) => one.ref.run_id === filter) : runs
  useEffect(() => {
    // no runs yet means the case is still loading, not that the run left it
    if (runFilter && !filter && runs.length > 0) setRunFilter(null)
  }, [runFilter, filter, runs.length])

  // A case refresh that moves another run on the case (a hunt's root-cause follow-up) re-reads the record in place.
  const otherRuns = investigations.filter((item) => !item.primary).map((item) => `${item.run_id}:${item.status}`).join(' ')
  const seenOthers = useRef<{ id: string; runs: string } | null>(null)
  useEffect(() => {
    if (phase !== 'ready') return // the first read of the case is not a change
    const prev = seenOthers.current
    seenOthers.current = { id, runs: otherRuns }
    if (!prev || prev.id !== id || prev.runs === otherRuns) return
    quietRecord.current = true
    setRecordKey((k) => k + 1)
  }, [id, otherRuns, phase])

  // An edit to the case writes its trail rows; re-read the record in place so they show without a reload.
  const editStamp = c ? [c.status, c.prio, c.owner, c.title, c.desc ?? ''].join('\u0000') : ''
  const seenEdit = useRef<{ id: string; stamp: string } | null>(null)
  useEffect(() => {
    if (!c) return // a reload blanks the row first; compare against the last row that was shown
    const prev = seenEdit.current
    seenEdit.current = { id, stamp: editStamp }
    if (!prev || prev.id !== id || prev.stamp === editStamp) return
    quietRecord.current = true
    setRecordKey((k) => k + 1)
  }, [id, editStamp, c])

  // A side-panel write (comment, task, file, IOC) writes a trail row too; re-read the record in place.
  const onSideWrite = useCallback(() => {
    quietRecord.current = true
    setRecordKey((k) => k + 1)
  }, [])

  // Each run is named once, on its tag, the filter, the cost lines and the Record's rows.
  // A hunt run as looks (#7611) names its look and model, from each run's own trigger.
  const triggerKey = caseRuns.map((one) => `${one.run_id}:${String(reads[one.run_id]?.trigger?.looks_of ?? '')}`).join(' ')
  const looks = useMemo(
    () => caseLooks(Object.fromEntries(caseRuns.map((one) => [one.run_id, reads[one.run_id]?.trigger]))),
    // eslint-disable-next-line react-hooks/exhaustive-deps -- keyed on what caseLooks reads, not every read
    [triggerKey],
  )
  const runLabels = useMemo(() => Object.fromEntries(investigations.map((item) => [item.run_id, runLabel(item, workflowNames, looks[item.run_id])])), [investigations, workflowNames, looks])
  // One looks panel per group on the case (#7612), re-read as any run on the case moves.
  const lookGroups = useMemo(
    () => [...new Set(caseRuns.map((one) => reads[one.run_id]?.trigger?.looks_of).filter((first): first is string => typeof first === 'string' && first !== ''))],
    // eslint-disable-next-line react-hooks/exhaustive-deps -- keyed on what it reads, as looks above
    [triggerKey],
  )
  const runStatusKey = investigations.map((item) => `${item.run_id}:${item.status ?? ''}`).join(' ')

  // A live run may have added evidence the answer just cited; re-read without blanking the page.
  const refreshFold = useCallback(() => {
    if (runId) void loaders.current.get(runId)?.()
  }, [runId])

  useEffect(() => {
    let cancelled = false
    workflowApi
      .listAll()
      .then((res) => {
        if (cancelled) return
        const list = (res.data?.workflows ?? []) as { id: string; name?: string; run_kind?: string; hunt_like?: boolean }[]
        setWorkflowNames(Object.fromEntries(list.filter((w) => w.name).map((w) => [w.id, w.name as string])))
        // The same fallbacks as the Workflows screen's mapper.
        setWorkflowKinds(Object.fromEntries(list.map((w) => [w.id, { runKind: w.run_kind || 'compose', huntLike: w.hunt_like ?? w.run_kind === 'hunt' }])))
      })
      .catch(() => undefined) // the header falls back to the id
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    setHeldImports(0)
    casesApi
      .getHeldImports(id)
      .then((res) => {
        if (!cancelled) setHeldImports(res.data?.held ?? 0)
      })
      .catch(() => undefined) // the line is simply absent
    return () => {
      cancelled = true
    }
  }, [id])

  useEffect(() => {
    let cancelled = false
    setSla('loading')
    casesApi
      .getSLA(id)
      .then((res) => {
        if (cancelled) return
        // null: the case has no SLA
        const due = res.data?.resolution_due
        const d = res.data
        setSla(
          due
            ? {
                due,
                health: d?.health_status || '',
                running: d?.resolution_remaining_seconds != null,
                missed: d?.missed_deadlines ?? [],
                notRecorded: [d?.response_not_recorded && 'response', d?.resolution_not_recorded && 'resolution'].filter(
                  (w): w is string => !!w,
                ),
              }
            : 'none',
        )
      })
      .catch(() => {
        if (!cancelled) setSla('unreadable') // not "none": the deadline may exist
      })
    return () => {
      cancelled = true
    }
  }, [id, slaKey])

  useEffect(() => {
    let cancelled = false
    const quiet = quietRecord.current && recordReady.current // only a record on screen is re-read in place
    quietRecord.current = false
    if (!quiet) {
      setRecordPhase('loading')
      setRecordError(null)
    }
    casesApi
      .getRecord(id)
      .then((res) => {
        if (cancelled) return
        setRows(res.data.rows || [])
        setRecordPhase('ready')
      })
      .catch((e) => {
        if (cancelled || quiet) return
        setRows([])
        setRecordError(errorDetail(e, 'Couldn’t load the record'))
        setRecordPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [id, recordKey])

  const tabCounts = runs.length > 1 ? caseCounts(fold, runs.map((one) => one.fold), rows.length) : counts(fold, rows.length)
  const shown = chip === 'all' ? rows : rows.filter((row) => recordChip(row.kind, row.source) === chip)
  // Record entries added to the case while it stood closed; a reopen keeps them.
  const lateCount = rows.filter((row) => row.after_close).length
  const chipCounts = useMemo(() => {
    const counts: Record<RecordChip, number> = { agent: 0, human: 0, memory: 0, system: 0 }
    for (const row of rows) counts[recordChip(row.kind, row.source)] += 1
    return counts
  }, [rows])

  const promptFor = (text?: string) => {
    const base = c
      ? `Investigate case ${c.id}: "${c.title}" — ${c.prio} priority, status ${pill}, ${c.findings} linked findings.`
      : `Investigate case ${id}.`
    return text ? `${base}\n\nWhy?\n${text}` : base
  }

  const verify = async () => {
    if (!runId) return
    const ticket = ++recStatusTicket.current
    const report = (status: { level: Level; text: string }) => {
      if (ticket === recStatusTicket.current) setRecStatus(status)
    }
    setBusy(true)
    report({ level: null, text: 'Verifying…' })
    try {
      const res = await workflowApi.verifyRun(runId)
      const data = res.data as { ok?: boolean; events?: number; reason?: string }
      report(
        data.ok
          ? { level: 'good', text: `Chain verified · ${data.events ?? 0} events` }
          : { level: 'poor', text: `Chain break${data.reason ? `: ${data.reason}` : ''}` },
      )
    } catch (e) {
      report({ level: 'poor', text: errorDetail(e, 'Verify failed') })
    } finally {
      setBusy(false)
    }
  }

  // The audit trail's entries naming this case (decision 16): the trail export with the case as object.
  const download = async () => {
    const ticket = ++recStatusTicket.current
    setBusy(true)
    setRecStatus(null)
    try {
      await auditApi.download({ object: id }, `audit-${id}.ndjson`)
    } catch (e) {
      if (ticket === recStatusTicket.current) setRecStatus({ level: 'poor', text: errorDetail(e, 'Export failed') })
    } finally {
      setBusy(false)
    }
  }

  // Fused decisions the server refused: they never left, so the settle effect keeps them in the block.
  const refusedSends = useRef(new Set<string>())
  // a fused commit just landed or failed (maybe after this page was closed and reopened): refresh.
  // onChanged is a fresh closure each render, so it is read through a ref, not an effect dependency.
  const onChangedRef = useRef(onChanged)
  onChangedRef.current = onChanged
  const seenSettled = useRef(settled)
  const lastPending = useRef(pending)
  useEffect(() => {
    const before = lastPending.current
    lastPending.current = pending
    // A fuse started or was undone: nothing was sent.
    if (seenSettled.current === settled) return
    seenSettled.current = settled
    // What was just sent leaves the block now, not when the re-read lands; a failed one comes back with it.
    const sent = before.filter((key) => !pending.includes(key) && !refusedSends.current.delete(key))
    if (sent.length > 0) setNeedsItems((items) => items.filter((it) => !sent.includes(it.source_id)))
    void loadNeeds()
    onChangedRef.current()
  }, [settled, pending, loadNeeds])

  // Reversible approve and every reject commit through the toast's undo fuse, the same path as
  // Home's card, and survive closing the case. A held (irreversible) approve commits at once via decide().
  const failText = useDecisionFail('Could not update that decision')
  const fused = useFusedDecision(failText)

  /** A decision drawn from the run before the queue served it is answered through the queue's own item. */
  const throughQueue = async (item: NeedsYouItem, act: (served: NeedsYouItem) => void) => {
    if (!item.source_id.startsWith(FROM_RUN)) return act(item)
    const forCase = id
    try {
      const res = await approvalsApi.needsYou(forCase)
      if (seenCase.current !== forCase) return
      const served = res.data.items.find((it) => it.checkpoint_id === item.checkpoint_id)
      if (served) {
        setNeedsItems(res.data.items)
        setNeedsCount(res.data.count)
        act(served)
      } else setDecisionError('This decision has not reached the approvals queue yet. Try again in a moment.')
    } catch (e) {
      if (seenCase.current === forCase) setDecisionError(errorDetail(e, 'Could not update that decision'))
    }
  }

  const answered = (item: NeedsYouItem, answer: 'approve' | 'reject') => {
    const cp = item.checkpoint_id
    if (cp) setAnswers((held) => ({ ...held, [cp]: answer }))
  }

  // "Approved" and "Rejected" are said once the server has confirmed, never before.
  const approve = (item: NeedsYouItem, candidate?: string) =>
    void throughQueue(item, (served) => {
      const done = () => answered(served, 'approve')
      if (served.reversibility === 'reversible') fused.approve(served, candidate, { done, fail: () => refusedSends.current.add(served.source_id) })
      else
        void decide(served.source_id, async () => {
          await approvalsApi.approve(served.source_id, candidate)
          done()
        })
    })

  const reject = (item: NeedsYouItem, reason: string) =>
    void throughQueue(item, (served) =>
      fused.reject(served, reason, {
        done: () => {
          keepReason(served.source_id, '')
          answered(served, 'reject')
        },
        fail: () => refusedSends.current.add(served.source_id),
      }),
    )

  const decide = async (sourceId: string, act: () => Promise<unknown>) => {
    if (decisionBusyRef.current) return
    const forCase = id
    decisionBusyRef.current = sourceId
    setDecisionBusy(sourceId)
    setDecisionError(null)
    try {
      await act()
      if (seenCase.current === forCase) {
        await loadNeeds()
        onChanged()
      }
    } catch (e) {
      if (seenCase.current === forCase) {
        setDecisionError(failText(e))
        // A refusal by an item rule: read the item again to see what changed.
        if (refusalOf(e)) await loadNeeds()
      }
    } finally {
      if (seenCase.current === forCase && decisionBusyRef.current === sourceId) {
        decisionBusyRef.current = null
        setDecisionBusy(null)
      }
    }
  }

  // The new owner acknowledges the handover; the server's refusal (403/409) is shown as it says it.
  const [ackError, setAckError] = useState('')
  useEffect(() => setAckError(''), [id])
  const acknowledge = async () => {
    if (busy) return
    setBusy(true)
    setAckError('')
    try {
      await casesApi.acknowledge(id)
      onChanged()
    } catch (e) {
      setAckError(refusedText(e, 'Couldn’t acknowledge the case', refreshUser))
      onChanged() // a refusal means this page is stale: re-read who holds it and what is pending
    } finally {
      setBusy(false)
    }
  }

  // Claim sits beside any approval: approving an action isn't taking the case.
  const alarmAction = alarmWaits ? (
    alarmOwesMe ? (
      <button type="button" className="btn" onClick={() => void acknowledge()} disabled={busy}>Acknowledge</button>
    ) : onClaim && storedOwner !== me && (!storedOwner || c?.ownerState !== 'current' || canAssign) ? (
      <button type="button" className="btn" onClick={onClaim} disabled={busy}>Claim</button>
    ) : undefined
  ) : undefined

  // Keep open: the entry clears once the server has it; the case and Needs you are read again.
  const keepOpen = async () => {
    try {
      await casesApi.keepJiraOpen(id)
      await loadNeeds()
      onChanged()
    } catch (e) {
      notify('err', errorDetail(e, 'Couldn’t keep the case open'))
    }
  }

  // A waiting close (#7152): with nothing left for a person, Close posts the agent's
  // conclusion; otherwise it opens the Close dialog with it, which closes in one press.
  const readyClose = async (ready: Schema<'NeedsYouReadyToClose'>) => {
    const category = closureCategoryOf(ready.prepared.category)
    if ((ready.person ?? []).length > 0 || !category) {
      setPrepared({ category: ready.prepared.category, reason: ready.prepared.reason ?? null, note: null })
      setClosing(true)
      return
    }
    try {
      await casesApi.closeCase(id, {
        ...closurePayload(category, ready.prepared.reason ?? '', ''),
        ...(evidenceOpened === undefined ? {} : { evidence_opened: evidenceOpened }),
        ...(c ? { expected: { status: c.stored.status } } : {}),
      })
      await loadNeeds()
      afterClose()
      onChanged()
    } catch (e) {
      notify('err', errorDetail(e, 'Couldn’t close the case'))
      onChanged()
    }
  }
  const readyKeepOpen = async () => {
    try {
      await casesApi.keepCloseOpen(id)
      await loadNeeds()
      onChanged()
    } catch (e) {
      notify('err', errorDetail(e, 'Couldn’t keep the case open'))
    }
  }

  const handBack = async () => {
    if (!storedOwner || busy) return
    setBusy(true)
    setNote('')
    try {
      await casesApi.update(id, { assignee: '', expected: { assignee: storedOwner } })
      onChanged()
    } catch (e) {
      const message = refusedText(e, 'Couldn’t hand the case back', refreshUser, onChanged)
      setNote(message)
      notify('err', message)
    } finally {
      setBusy(false)
    }
  }

  // An agent's challenge to the conclusion that stands (#7006): answered here, Keep or Change; one ended (#7172) is not open.
  const openChallenge = closure?.challenge && !closure.challenge.answered && !closure.challenge.ended ? closure.challenge : null
  const challengeCard = closure?.challenge ? (
    <ChallengeCard
      key={closure.challenge.raised_at ?? ''}
      caseId={id}
      challenge={closure.challenge}
      standing={storedCategory(closure)}
      standingBy={closure.closed_by}
      closed={closed}
      canAnswer={canWrite}
      onAnswered={() => { void loadNeeds(); onChanged() }}
    />
  ) : null
  const carriedCards = (
    <>
      <MergedConclusionsCard items={c?.mergedConclusions ?? []} ownStands={!!closure && storedCategory(closure) !== 'unspecified'} />
      {(c?.carriedChallenges ?? []).map((one) => <CarriedChallengeCard key={one.case_id} carried={one} />)}
      {(c?.disagreements ?? []).map((one, i) => <DisagreementCard key={`${one.run_id ?? 'hidden'}-${i}`} item={one} />)}
    </>
  )

  // The close on screen, for Agree, Disagree and Reopen to name: refused if it is no longer standing.
  const seenClose: Schema<'CaseExpected'> = { status: 'closed', ...(closure?.concluded_at ? { concluded_at: closure.concluded_at } : {}) }

  // A 409 keeps the body: "Go ahead anyway" sends it again without `expected`.
  const refused = (e: unknown, lead: string, again: () => void) => {
    const conflicts = caseConflicts(e)
    if (!conflicts) return false
    setMoved({ lead, conflicts, again })
    onChanged()
    return true
  }

  const sendReopen = async (sent: Schema<'CaseUpdate'>) => {
    await casesApi.update(id, sent)
    setAssessed(null)
    setReopenOwner(null)
    setReopenWhy(null)
    setNoLongerHolds(false)
    onChanged()
  }
  // "Reopen and save" after a refused change (#6968): this Reopen; the refused write is sent again after it.
  // The owner picked under "Owner when reopened" goes with it, as with the Reopen above.
  const reopenWith = {
    reopen: (reason: string, refusal: CaseClosed) => {
      const owner = reopenOwner ?? storedOwner
      return sendReopen({ status: 'open', reason, ...(owner !== storedOwner ? { assignee: owner } : {}), expected: closeRefused(refusal) })
    },
    reopens,
  }

  const reopen = async (body?: Schema<'CaseUpdate'>) => {
    const why = (reopenWhy ?? '').trim()
    if (!body && !why) {
      setReopenWhy(reopenWhy ?? '')
      setReopenWhyErr(REOPEN_REASON_REQUIRED)
      return
    }
    setBusy(true)
    setNote('')
    setReopenStale('')
    setReopenWhyErr('')
    setMoved(null)
    const owner = reopenOwner ?? storedOwner
    const sent: Schema<'CaseUpdate'> = body ?? {
      status: 'open',
      reason: why,
      ...(noLongerHolds && closure?.person_conclusion ? { conclusion_no_longer_holds: true } : {}),
      ...(owner !== storedOwner ? { assignee: owner } : {}),
      expected: seenClose,
    }
    try {
      await sendReopen(sent)
    } catch (e) {
      const again = { ...sent, expected: undefined }
      if (refused(e, 'The case was not reopened: it changed after you looked.', () => void reopen(again))) return
      if (isOwnerNotCurrent(e)) setReopenStale(storedOwner)
      else setNote(refusedText(e, 'Couldn’t reopen the case', refreshUser, onChanged))
    } finally {
      setBusy(false)
    }
  }

  // Agree: re-close with the standing category and nothing else, so the person becomes the closer
  // and no write-up is touched.
  const agree = async (body?: Parameters<typeof casesApi.closeCase>[1]) => {
    if (!closure && !body) return
    setBusy(true)
    setNote('')
    setMoved(null)
    const sent = body ?? {
      closure_category: closure!.closure_category as Schema<'ClosureInfo'>['closure_category'],
      ...(closure!.outcome ? { outcome: closure!.outcome as ClosureCategory } : {}),
      evidence_opened: evidenceOpened,
      expected: seenClose,
    }
    try {
      await casesApi.closeCase(id, sent)
      setAssessed('Agreed')
      afterClose()
      onChanged()
    } catch (e) {
      const again = { ...sent, expected: undefined }
      if (refused(e, 'Your agreement was not recorded: the case changed after you looked.', () => void agree(again))) return
      setNote(refusedText(e, 'Couldn’t record your agreement', refreshUser, onChanged))
    } finally {
      setBusy(false)
    }
  }

  // The question the run itself is stopped on. The queue mirrors it a moment later, and polls slower
  // than the run is read, so until it serves it the decision is drawn from the run; once the queue has
  // served it and it has gone (here, or from Home), it was answered and the run has yet to read that.
  const runCheckpoint = fold?.kind === 'hunt' && !closed ? fold.openCheckpoint : null
  const queued = runCheckpoint ? needsItems.find((it) => it.checkpoint_id === runCheckpoint.checkpoint_id) : undefined
  const awaitingQueue = runCheckpoint !== null && !queued && !seenCheckpoints.has(runCheckpoint.checkpoint_id)
  const answeredHere = runCheckpoint !== null && !awaitingQueue && (!queued || pending.includes(queued.source_id))
  const answer = runCheckpoint ? answers[runCheckpoint.checkpoint_id] ?? null : null
  // Each read of the run asks the queue again until it serves the run's question.
  useEffect(() => {
    if (awaitingQueue) void loadNeeds()
  }, [awaitingQueue, fold, loadNeeds])
  // A run that moves on (resumes, parks, ends) changes what waits on a person.
  const runMood = `${fold?.run.status}|${fold?.run.huntStatus}|${runCheckpoint?.checkpoint_id ?? ''}`
  const lastMood = useRef(runMood)
  useEffect(() => {
    if (lastMood.current === runMood) return
    lastMood.current = runMood
    void loadNeeds()
  }, [runMood, loadNeeds])

  // items whose fuse is running stay out of the block, the ask and the count, so a poll can't bring them back
  const served = needsItems.filter((it) => !pending.includes(it.source_id))
  // A case's asks are the recommendations list, so they leave this block and are not shown twice.
  const proposedAsks = served.filter(isCaseAskItem)
  const decisions = served.filter((it) => !isCaseAskItem(it))
  const shownNeeds = awaitingQueue && runCheckpoint ? [fromRun(runCheckpoint, id, runId), ...decisions] : decisions
  // A closed case's containment review is listed, but does not make the case wait on a person.
  const needsShown = shownNeeds.filter((it) => !(closed && besideStep(it))).length + proposedAsks.length
  // An open case keeps the Needs you pill on. It is not a decision, so it does not offer Decide on Summary.
  const toDecide = shownNeeds.filter((it) => it.kind !== 'open_case' && !besideStep(it))
  const decideCount = toDecide.length + proposedAsks.length
  const waiting = [...shownNeeds, ...proposedAsks]
  const hypotheses = foldRecord(fold)?.hypotheses ?? []
  const citations = caseCitations(fold, linkedFindings)
  const citeById = new Map(citations.map((cite) => [cite.id, cite]))
  const openCite = (cite: Citation) => {
    chooseTab(cite.kind === 'explanation' ? 'Explanations' : 'Evidence')
    setRunFilter((held) => (held === runId ? held : null)) // citations point at the primary run
    if (cite.kind === 'evidence') focusEvidenceRow(cite.id)
  }
  // Needs you wins; otherwise a run that is paused or stopped says so over the server's combined state.
  const stopped = closed || needsShown > 0 || answeredHere ? null : stoppedRun(fold, runRow)
  const ended = closed || needsShown > 0 ? null : endedRun(fold, runRow)
  // Run investigation again (#5672): the stopped run's workflow, prefilled from what its execute was sent.
  const rerunWf = latest && workflowKinds[latest.workflow_id]
    ? { id: latest.workflow_id, name: workflowNames[latest.workflow_id] || latest.workflow_id, ...workflowKinds[latest.workflow_id] }
    : null
  const canRunAgain = !!rerunWf && can('post /api/workflows/{workflow_id}/execute')
  const rerunSeed = (): RunSeed => {
    const t = (runId ? reads[runId]?.trigger : null) ?? {}
    const subjects = t.hypothesis_subjects && typeof t.hypothesis_subjects === 'object'
      ? Object.fromEntries(Object.entries(t.hypothesis_subjects as Record<string, unknown>)
          .map(([line, keys]) => [line, Array.isArray(keys) ? keys.map(String) : []]))
      : undefined
    const num = (v: unknown) => (typeof v === 'number' ? v : undefined)
    return {
      caseId: id,
      hypothesis: typeof t.hypothesis === 'string' ? t.hypothesis : undefined,
      subjects,
      iterations: num(t.iterations),
      maxCost: num(t.max_cost_usd),
      maxWall: num(t.max_wall_minutes),
      reported: stopped?.raw || stopped?.line,
      // A wide hunt's objective, zones and parts at once (#7639), when its trigger has them.
      objective: typeof t.context === 'string' && t.context ? t.context : undefined,
      zones: Array.isArray(t.zones) ? t.zones.filter((z): z is string => typeof z === 'string') : undefined,
      maxParts: num(t.max_parts),
    }
  }
  const report = runReport(fold)
  // The newest run's stored dismissal score with one of these checks, as its RunReader read it.
  const dismissal = (checks: string[]) =>
    [...runs]
      .sort((a, b) => (b.ref.created_at ?? '').localeCompare(a.ref.created_at ?? ''))
      .map((one) => reads[one.ref.run_id]?.stepScore)
      .find((score) => checks.includes(String(score?.check))) ?? null
  // The run that closed the case, while an agent is still its closer; a held one while it stays open.
  const closedScore = closed && (closure?.closer_kind === 'run' || closure?.closer_kind === 'unrecorded') ? dismissal(['closed']) : null
  const heldScore = closed ? null : dismissal(['held', 'held_by_bar', 'held_by_cap'])
  // A waiting close is said in the header, not as a close held for a person (#7152).
  const heldForPerson = heldScore && !waitingScore(heldScore) ? heldScore : null
  const pillState = closed ? 'closed' : answeredHere ? (answer === 'reject' ? 'stopped' : 'executing') : stopped?.state ?? pill
  // Full page only: the drawer has its own Escape handler. Escape leaves the page unless something
  // else took the key (a menu or dialog is showing, or a text field has focus). A closed dialog that
  // stays mounted, like the Ask Vigil dock, is aria-hidden and doesn't count.
  useEffect(() => {
    if (onExpand) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return
      const t = e.target as HTMLElement | null
      if (t?.closest('input, textarea, select, [contenteditable="true"]')) return
      const showing = [...document.querySelectorAll('[role="dialog"], [role="menu"]')].some(
        (el) => !el.closest('[aria-hidden="true"], [hidden]'),
      )
      if (showing) return
      onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onExpand, onClose])

  const watch = <WatchLink runId={runId} />
  const doors = <Doors counts={tabCounts} lines={doorLines(runs.length > 1 ? runs.map((one) => one.fold) : [fold], foldPhase, runId !== null, rows, recordPhase)} onOpen={chooseTab} />
  const tone = statePill(pillState, needsShown > 0).tone
  // Running furniture needs a run: a run-less case, or one whose needs item sits in the undo fuse, shows none.
  const running = runId !== null && !closed && !stopped && !ended && !answeredHere && tone !== 'needs'
  // Reason after the pill: the ask, where a live run stands (its directive is in the Now card), or who closed it.
  const reason =
    tone === 'needs' ? needsAsk(waiting) : answeredHere ? '' : tone === 'live' ? runSentence(fold) : closed ? closedLine(closure) : stopped ? '' : ended?.reason ?? ''
  // An agent's waiting close (#7152): what its Ready to close item says, else what the hold stored.
  const readyItem = needsItems.find((it) => it.ready_to_close)?.ready_to_close ?? null
  const hold = runs.map((one) => reads[one.ref.run_id]?.stepScore).find((score) => waitingScore(score)) ?? null
  const waitingFor = closed
    ? null
    : readyItem
      ? [...(readyItem.person ?? []), ...(readyItem.vigil ?? [])].map((one) => one.reason).join('; ')
      : hold
        ? String(hold.reason ?? '')
        : null
  // The Ready to close item's own words are already said beside Waiting to close.
  const sameAsWaiting = !!readyItem && reason === needsItems.find((it) => it.ready_to_close)?.reason
  // Why root cause did not run, in the activity's own words (rows are newest first).
  const rootCauseNotStarted = rows.find((row) => row.source === 'case_activities' && row.kind === 'agent_run_root_cause_not_started') ?? null
  // Newest run first, which is not `runs` order (primary first).
  const verdict = caseVerdict(
    [...runs]
      .sort((a, b) => (b.ref.created_at ?? '').localeCompare(a.ref.created_at ?? ''))
      // The run row's word, as the Cases list reads it; the ledger's only for a finished run whose row kept none (before 0174).
      .map((one) => ({
        disposition: one.ref.disposition ?? (one.ref.live ? null : one.fold?.disposition ?? null),
        fold: one.fold,
        label: runLabels[one.ref.run_id] ?? runLabel(one.ref, workflowNames),
        phase: one.phase,
      })),
  )
  // A case with several runs can ask where they part ways; the brief carries every run.
  const started = howStarted(runs)
  const startedCard = started && <HowStarted started={started} names={workflowNames} />
  const disagree = investigations.filter((item) => !item.withheld).length > 1 && (
    <div className="case-disagree">
      <button type="button" className="btn" onClick={() => setAskSeed({ id, seed: { text: DISAGREE_ASK } })}>
        Where do the runs disagree?
      </button>
    </div>
  )
  const needsBlock = (
    <CaseNeeds
      key={id} // Show all is per case
      items={shownNeeds}
      busy={decisionBusy !== null}
      error={decisionError}
      board={hypotheses}
      onApprove={approve}
      onReject={reject}
      foldOf={(run) => reads[run]?.fold ?? null}
      onTab={chooseTab}
      onChanged={() => { void loadNeeds(); onChanged() }}
      alarmAction={alarmAction}
      onJiraClose={(prepared) => { setPrepared(prepared); setClosing(true) }}
      onKeepOpen={keepOpen}
      onReadyClose={readyClose}
      onReadyKeepOpen={readyKeepOpen}
    />
  )
  // What was approved on this case and where it stands: Release, Enable or Run again (#5060).
  // Not offered when its read is refused; a hidden-identity role reads it hidden, and its Release/Run again stay can()-gated.
  const containBlock = can('get /api/approvals') ? (
    <CaseRecommendations key={`recs-${id}`} caseId={id} closed={closed} needs={needsItems} refreshKey={needsCount} onRefused={() => void loadNeeds()} onAnswered={() => { void loadNeeds(); onChanged() }} />
  ) : null
  // The rule copies drafted from this case, with their stage and proof, beside its acts (#7674).
  const rulesBlock = can('get /api/detection-engineering/cases/{case_id}/proposals') ? <CaseRules key={`rules-${id}`} caseId={id} /> : null
  // Read again after anything the card is worked out from changes: a side write, a decision, a run's end, the owner or a close.
  const standingKey = [recordKey, runStatusKey, combinedState, c?.ownerName, ...needsItems.map((it) => it.source_id)].join(' ')
  const standing = can('get /api/cases/{case_id}/standing') ? <CaseStanding key={`stands-${id}`} caseId={id} refreshKey={standingKey} fold={fold} /> : null

  return (
    <CaseReopen.Provider value={reopenWith}>
    <div className="detail-pane case-page">
      {caseRuns.map((ref) => (
        <RunReader key={ref.run_id} runId={ref.run_id} evidenceLimit={evidenceLimits[ref.run_id]} onRead={onRead} onLoader={onLoader} onSettled={onSettled} onReread={onReread} />
      ))}
      <div className="detail-head">
        <div className="dh-crumb">
          <Breadcrumb parent={parent}><span className="mono">{caseLabel(id)}</span></Breadcrumb>
          <CopyButton text={id} label="case id" />
          <div className="dh-crumb-end">
            {c && (canWrite || onMerge || canDelete) && (
              <CaseMenu onEdit={canWrite ? onEdit : undefined} onMerge={onMerge} onDelete={canDelete ? onDelete : undefined} />
            )}
            {onExpand && (
              <button type="button" className="btn ghost icon" aria-label="Open as full page" title="Open as full page" onClick={onExpand}>
                <Icon name="fit" size={15} />
              </button>
            )}
            {onCollapse && (
              <button type="button" className="btn ghost icon" aria-label="Back to side panel" title="Back to side panel" onClick={onCollapse}>
                <Icon name="shrink" size={15} />
              </button>
            )}
            <button type="button" className="btn ghost icon" aria-label="Close" title="Close" onClick={onClose}>
              <Icon name="close" size={15} />
            </button>
          </div>
        </div>
        {phase === 'error' ? (
          <div className="muted" style={{ padding: '6px 0' }}>Couldn’t load this case: {error}</div>
        ) : c ? (
          <>
            <div className="case-title-row">
              <h2>{c.title}</h2>
              <div className="case-title-actions">
                {((handoff && handoff.recipient === me) || alarmOwesMe) && (
                  <button type="button" className="btn" onClick={() => void acknowledge()} disabled={busy}>Acknowledge</button>
                )}
                {onClaim && (!storedOwner || c.ownerState === 'not_current') && (
                  <button type="button" className="btn" onClick={onClaim} disabled={busy}>Assign to me</button>
                )}
                {canWrite && storedOwner && (storedOwner === me || canAssign) && (
                  <button type="button" className="btn" onClick={() => void handBack()} disabled={busy}>Hand back</button>
                )}
                {onMove && !closed && (
                  <button type="button" className="btn" onClick={onMove} disabled={busy}>Move</button>
                )}
                {onRestrict && (
                  <button type="button" className="btn" onClick={onRestrict} disabled={busy}>{c.restricted ? 'Readers' : 'Restrict'}</button>
                )}
                {canClose && !closed && <button type="button" className="btn primary" onClick={() => { setPrepared(null); setClosing(true) }}>Close case</button>}
                {closed && opencti?.sendable && can('post /api/v1/cases/{case_id}/export/opencti') && (
                  <button type="button" className="btn" onClick={() => setSendingOpenCTI(true)}>Send to OpenCTI</button>
                )}
              </div>
            </div>
            <CaseDesc text={c.desc} />
            {handoff && (
              <p className="case-handoff" role="status">
                {handoff.state === 'overdue' ? <strong className="overdue">Overdue</strong> : <strong>Not yet acknowledged</strong>}
                {' · '}handed over by {handoff.hander}
                {handedAgo && ` ${handedAgo} ago`}
                {handoff.state !== 'overdue' && handoff.due_at && ` · due ${utcWhen(handoff.due_at) ?? handoff.due_at} UTC`}
                {handoff.outcome === 'notified' && ` · ${handoff.hander} was notified`}
                {handoff.outcome === 'no_recipient' && ' · No one to notify'}
                {ackError && <span className="err"> {ackError}</span>}
              </p>
            )}
            {!handoff && ackError && <p className="case-handoff"><span className="err">{ackError}</span></p>}
            {alarm && (alarm.state !== 'ended' || alarm.resolve_error) && (
              <p className="case-handoff case-alarm" role="status">
                <strong className={alarm.state === 'held' || alarm.state === 'ended' ? undefined : 'overdue'}>Confirmed attack</strong>
                {' · '}
                {alarm.state === 'ended'
                  ? 'ended'
                  : alarm.state === 'held'
                    ? `${alarm.holder} has it`
                    : alarm.state === 'owed'
                      ? `waiting for ${alarm.owes} to acknowledge it`
                      : 'nobody has claimed it'}
                {alarmAgo && alarm.state !== 'ended' && ` · opened ${alarmAgo} ago`}
                {alarm.due_at && ` · follow-up due ${utcWhen(alarm.due_at) ?? alarm.due_at} UTC`}
                {followedAgo && ` · followed up ${followedAgo} ago`}
                {followedAgo && alarm.followed_up_late && ' (late: Vigil was not running when it fell due)'}
                {alarm.page === 'sent' && ' · PagerDuty paged'}
                {alarm.page === 'owed' && ' · paging PagerDuty'}
                {alarm.page === 'failed' && <span className="err"> · PagerDuty page failed ({alarm.page_error}); retrying</span>}
                {alarm.resolve_error && <span className="err"> · an earlier PagerDuty page could not be resolved ({alarm.resolve_error}); retrying</span>}
              </p>
            )}
            {alarm && alarmWaits && !alarm.paging_on && (
              <p className="case-handoff case-alarm-paging">
                PagerDuty paging is off, so a follow-up pages nobody. To turn it on, connect PagerDuty in Integrations and set DAEMON_PAGERDUTY_ENABLED, which also turns on containment pages.
              </p>
            )}
            <RecordOutageBanner />
            {mergedInto && (
              <p className="case-recheck">
                Merged into <Link className="mono" to={`/cases?case=${encodeURIComponent(mergedInto.id)}`}>{mergedInto.id}</Link>
                {mergedInto.title && ` · ${mergedInto.title}`}
              </p>
            )}
            {recheck && (
              <p className="case-recheck">
                Opened from a re-check of a ticket closed on {utcDay(recheck.closed_at) || recheck.closed_at} in {recheck.source}.{' '}
                <Link to={`/workflows?run=${encodeURIComponent(recheck.run_id)}`}>Run</Link>
                {reviewersDiffer && <span className="differ">Reviewers differ.</span>}
              </p>
            )}
            <div className="case-state-line">
              <SeverityMark level={c.prio} />
              {/* Open or Closed, with the work state beside it (#7153); the Closed pill says Closed itself */}
              {!closed && <span className="case-status-word">Open</span>}
              <StatePill state={pillState} needs={needsShown > 0} label={stopped?.word} />
              {reason && !sameAsWaiting && <span className="case-reason clamp2" title={reason}>{reason}</span>}
              {waitingFor !== null && (
                <>
                  <span className="state-pill fair">
                    <span className="state-dot" aria-hidden="true" />
                    Waiting to close
                  </span>
                  {waitingFor && <span className="case-reason clamp2" title={`Waiting for: ${waitingFor}`}>Waiting for: {waitingFor}</span>}
                </>
              )}
              {c.ownerCannotRead && <span className="owner-note">{OWNER_CANNOT_READ_NOTE}</span>}
              {c.practice && <PracticeMark />}
              {c.restricted && <RestrictedMark names={readerNames(c.readers, c.readerTeams)} />}
            </div>
            <div className="dh-meta">
              {latest && <span>{workflowNames[latest.workflow_id] || latest.workflow_name || latest.workflow_id}</span>}
              {c.findings > 0 && (
                <span>
                  Combined from {c.findings} {c.findings === 1 ? 'alert' : 'alerts'}
                  {c.alertsSinceLastRun > 0 && (
                    <>
                      , {c.alertsSinceLastRun} since last run{' '}
                      <InfoTip
                        label="How alerts since last run are counted"
                        source="Intake rows merged into this case, and the case's newest run."
                        calculation="The alerts merged after that run started. It did not read them. Alerts marked as noise are left out."
                      />
                    </>
                  )}
                </span>
              )}
              <span>Opened {created}</span>
              {jira.map((ticket) => <span key={ticket.key} className="case-ticket">{jiraTicketLine(ticket)}</span>)}
              {opencti?.report?.url && (
                <a className="case-ticket text-accent-2 no-underline hover:underline" href={opencti.report.url} target="_blank" rel="noreferrer" title={opencti.report.name}>OpenCTI report</a>
              )}
              <span>
                <Icon name="clock" size={13} /> {sla !== 'unreadable' && 'Resolve by '}<SlaValue sla={sla} closed={closed} onRetry={() => setSlaKey((k) => k + 1)} />
              </span>
              {heldImports > 0 && (
                <span title="A Parallel Run is open, so Vigil's reads for this case leave out the tickets imported from its window.">
                  {heldImports} imported {heldImports === 1 ? 'ticket' : 'tickets'} held back from Vigil
                </span>
              )}
              <TrustStrip row={workflowAgreement} ceiling={ceiling} workflowId={latest?.workflow_id} />
            </div>
          </>
        ) : (
          <div className="muted" style={{ padding: '6px 0' }}>Loading case…</div>
        )}
        <TabStrip
          label="Case sections"
          tabs={TABS.map((name) => ({ id: name, label: name, count: name === 'Summary' ? undefined : tabCounts[name] }))}
          active={tab}
          onChange={chooseTab}
        />
      </div>

      {claimRefused && (
        <div className="case-refused-strip">
          <ClosedRefusal refused={claimRefused} onDismiss={() => onClaimRefused?.(null)} />
        </div>
      )}
      {decideCount > 0 && tab !== 'Summary' && <NeedsStrip ask={needsAsk([...toDecide, ...proposedAsks])} onDecide={() => setTab('Summary')} />}

      <div className="case-stage">
        <div className="detail-body" key={tab}>
          {tab === 'Summary' && (
            closed ? (
              <>
                {standing}
                {needsBlock}
                {containBlock}
                {rulesBlock}
                <section className="case-closed" aria-label="Closed summary">
                  <span className="case-closed-line">
                    {closedLine(closure)}
                  </span>
                  <p className="case-closed-verdict">{closure?.verdict || 'No reason given'}</p>
                  {closure?.verdict && reasonSource(closure) && <span className="case-closed-line">{reasonSource(closure)}</span>}
                  {closure?.closed_by_kind === 'agent' && closure.closed_at && (
                    <Link className="case-closed-late" to={sameWayHref(id, closure.closed_at)}>What else went the same way</Link>
                  )}
                  {lateCount > 0 && (
                    <button type="button" className="case-closed-late" onClick={() => chooseTab('Record')}>
                      {lateCount} {lateCount === 1 ? 'entry' : 'entries'} added after close
                    </button>
                  )}
                  {closedScore && <DismissalScore score={closedScore} />}
                  {verdict && closureFlag(closure, verdict.word) && <VerdictBlock verdict={verdict} card={false} />}
                  <ClosedRows fold={fold} phase={foldPhase} shown={[report, closure?.verdict ?? '']} />
                  {(canWrite || assessed) && (
                    <div className="case-assess">
                      {(reviewable || assessed) && <span>Your assessment</span>}
                      {reviewable && (
                        <>
                          <button type="button" className="btn primary" onClick={() => void agree()} disabled={busy}>Agree</button>
                          <button type="button" className="btn" onClick={() => setDisagreeing(true)} disabled={busy}>Disagree</button>
                        </>
                      )}
                      {assessed && <span className="case-assess-done">{[assessed, agreementText(workflowAgreement)?.text].filter(Boolean).join(' · ')}</span>}
                      {canWrite && (
                        <div className="case-actions case-reopen">
                          {canAssign && (
                            <span className="case-reopen-owner">
                              <PersonPicker
                                label="Owner when reopened"
                                value={reopenOwner ?? storedOwner}
                                state={reopenOwner === null || reopenOwner === storedOwner ? c?.ownerState : undefined}
                                onSelect={setReopenOwner}
                                disabled={busy}
                                teamId={c?.teamId}
                                ownersOnly
                              />
                            </span>
                          )}
                          {reopenWhy === null && <button className="btn" onClick={() => setReopenWhy('')} disabled={busy}>Reopen</button>}
                        </div>
                      )}
                      {canWrite && reopenWhy !== null && (
                        <ReopenPanel
                          value={reopenWhy}
                          onChange={(v) => { setReopenWhy(v); setReopenWhyErr('') }}
                          error={reopenWhyErr}
                          busy={busy}
                          label="Reopen"
                          onCancel={() => { setReopenWhy(null); setReopenWhyErr(''); setNoLongerHolds(false) }}
                          onSubmit={() => void reopen()}
                        >
                          {mergedInto && (
                            <p className="muted">This case was merged into {mergedInto.id}. Reopening it does not bring its alerts or work back: they stay on {mergedInto.id}.</p>
                          )}
                          {closure?.person_conclusion && (
                            <label className="case-reopen-holds">
                              <input type="checkbox" checked={noLongerHolds} onChange={(e) => setNoLongerHolds(e.target.checked)} disabled={busy} />
                              <span>The conclusion no longer holds: clear {closureLabel(storedCategory(closure))}, by {closure.closed_by}. Unticked, it stays on the reopened case.{openChallenge && ' Ticked, this answers the agent’s challenge to it, with your reason.'}</span>
                            </label>
                          )}
                        </ReopenPanel>
                      )}
                      {reopenStale && <OwnerFix owner={reopenStale} canChange={canAssign} onAssignToMe={onClaim} />}
                    </div>
                  )}
                </section>
                {challengeCard}
                {carriedCards}
                {report && <ReportCard key={runId} report={report} />}
                <GuideCard fold={fold} runId={runId} linked={linkedFindings} />
                <GapsCard fold={fold} runId={runId} />
                {startedCard}
                {disagree}
                {doors}
              </>
            ) : (
              <>
                {standing}
                {needsBlock}
                {containBlock}
                {rulesBlock}
                {closure?.person_conclusion && (
                  // Kept through a reopen (#7004): a person's conclusion stands on the open case.
                  <section className="case-closed" aria-label="Conclusion that stands">
                    <span className="case-closed-line">Conclusion that stands · {closedLine(closure)}</span>
                    <p className="case-closed-verdict">{closure.verdict || 'No reason given'}</p>
                    {closure.verdict && reasonSource(closure) && <span className="case-closed-line">{reasonSource(closure)}</span>}
                  </section>
                )}
                {challengeCard}
                {carriedCards}
                {verdict && <VerdictBlock verdict={verdict} card />}
                {startedCard}
                {running && <NowCard fold={fold} phase={foldPhase} watch={watch} />}
                {answeredHere && needsShown === 0 && <AnsweredCard answer={answer} sending={queued !== undefined && pending.includes(queued.source_id)} watch={watch} />}
                {stopped && <StoppedCard stopped={stopped} runId={runId} fold={fold} watch={watch} onRunAgain={canRunAgain ? () => setRerun(true) : undefined} onTab={chooseTab} />}
                {rerun && rerunWf && (
                  <RunModal
                    wf={rerunWf}
                    seed={rerunSeed()}
                    onStarted={() => { setRerun(false); onRefresh?.() }}
                    // The new run is attached to this case and becomes its primary run; re-reading the case follows it.
                    onWatch={() => { setRerun(false); onRefresh?.() }}
                    onClose={() => setRerun(false)}
                  />
                )}
                {ended && <OutcomeCard ended={ended} watch={watch} onAsk={(text) => setAskSeed({ id, seed: { text } })} />}
                {heldForPerson && (
                  <section className="case-stopped" aria-label="Left open">
                    <div className="stopped-line"><b>Left open</b></div>
                    <DismissalScore score={heldForPerson} />
                  </section>
                )}
                {report && <ReportCard key={runId} report={report} />}
                <GuideCard fold={fold} runId={runId} linked={linkedFindings} />
                <GapsCard fold={fold} runId={runId} />
                {rootCauseNotStarted && (
                  <section className="case-stopped" aria-label="Root cause">
                    <div className="stopped-line">
                      <b>Root cause</b>
                      <span className="clamp2" title={rootCauseNotStarted.text}>{rootCauseNotStarted.text}</span>
                    </div>
                  </section>
                )}
                {lookGroups.map((one) => <LooksPanel key={one} runId={one} refreshKey={runStatusKey} />)}
                <OtherRuns runs={runs.filter((one) => one.ref !== latest)} withheld={investigations.filter((item) => item.withheld)} names={workflowNames} looks={looks} />
                {runId !== null && (
                  <section className="case-card" aria-label="Findings so far">
                    <h3>Findings so far</h3>
                    <FindingList fold={fold} />
                  </section>
                )}
                {disagree}
                {running && (
                  <>
                    <LaterRow title="What it changed" line="What this phase changed in the estate." />
                    <LaterRow title="Planned next" line="What the run intends to do next." />
                  </>
                )}
                <AgentsTable fold={fold} row={runRow} phase={foldPhase} />
                {doors}
              </>
            )
          )}

          {runs.length > 1 && RUN_TABS.includes(tab) && (
            <RunFilter runs={runs} labels={runLabels} value={filter} onChange={setRunFilter} />
          )}

          {tab === 'Explanations' && (
            runs.length > 1 ? (
              <RunExplanations runs={shownRuns} labels={runLabels} primaryId={runId} rootCauseRunId={rootCauseRunId} cites={citeById} onCite={openCite} />
            ) : (
              <Explanations fold={fold} phase={foldPhase} rootCauseRunId={rootCauseRunId} cites={citeById} onCite={openCite} />
            )
          )}

          {tab === 'Evidence' && (
            runs.length > 1 ? (
              <MergedEvidenceTrail
                runs={shownRuns.map((one) => ({ id: one.ref.run_id, label: runLabels[one.ref.run_id], fold: one.fold, phase: one.phase }))}
                primaryId={runId}
                focusId={focusEvidence}
                onShowOlder={showOlder}
              />
            ) : (
              <EvidenceTrail
                fold={fold}
                phase={foldPhase}
                focusId={focusEvidence}
                onShowOlder={runId ? (shown) => showOlder(runId, shown) : undefined}
              />
            )
          )}

          {tab === 'Checked' && (runs.length > 1 ? <MergedChecked runs={shownRuns} labels={runLabels} /> : <Checked fold={fold} phase={foldPhase} runId={runId} />)}

          {tab === 'Memory and blind spots' && (runs.length > 1 ? <MergedMemory runs={shownRuns} labels={runLabels} /> : <Memory fold={fold} phase={foldPhase} runId={runId} />)}

          {tab === 'Record' && (
            <section className="rec-card">
              <div className="rec-bar">
                <div className="rec-chips" role="group" aria-label="Record source">
                  <FilterChip label={`All ${rows.length}`} active={chip === 'all'} onClick={() => setChip('all')} />
                  {RECORD_CHIPS.map((name) => (
                    <FilterChip key={name} label={`${name[0].toUpperCase() + name.slice(1)} ${chipCounts[name]}`} active={chip === name} onClick={() => setChip(name)} />
                  ))}
                  <InfoTip
                    label="About the record"
                    align="start"
                    source="Each run’s journal, the case’s audit trail entries, the case audit log and the case’s activity history, newest first."
                    calculation="Each row is typed Agent, Human, Memory or System from what wrote it."
                    limit="Only run rows are chained on the run’s ledger. Audit trail rows are tamper-checked on the trail’s own chain, in Settings › Audit. Case audit and activity rows are not chained."
                  />
                </div>
                <div className="rec-actions">
                  <span className="case-utc">Times in UTC</span>
                  <span className="rec-status" role="status" aria-live="polite">
                    {recStatus && (
                      <>
                        <LevelBadge level={recStatus.level} variant="pill" />
                        {recStatus.text}
                      </>
                    )}
                  </span>
                  {runId ? (
                    <Link className="rec-btn" to={`/workflows?run=${encodeURIComponent(runId)}`}>
                      Replay
                    </Link>
                  ) : (
                    <>
                      <button type="button" className="rec-btn" disabled>Replay</button>
                      <InfoTip label="Why Replay is unavailable" text="This case has no run to replay." />
                    </>
                  )}
                  {runId && canVerify && <button type="button" className="rec-btn" onClick={verify} disabled={busy}>Verify chain</button>}
                  {canExportAudit && <button type="button" className="rec-btn" onClick={download} disabled={busy}>Export audit</button>}
                </div>
              </div>
              {recordPhase === 'loading' && <EmptyState loading compact icon="clock" title="Loading the record…" />}
              {recordPhase === 'error' && (
                <EmptyState
                  error
                  compact
                  icon="alert"
                  title="Couldn’t load the record"
                  body={recordError || undefined}
                  primary={{ label: 'Retry', onClick: () => setRecordKey((k) => k + 1), icon: 'refresh' }}
                />
              )}
              {recordPhase === 'ready' && shown.length === 0 && (
                <EmptyState compact icon="clock" title="No record yet" />
              )}
              {recordPhase === 'ready' && shown.length > 0 && (
                <div className="rec-rows">
                  {shown.map((row) => {
                    const type = recordChip(row.kind, row.source)
                    const runLabel = row.run_id ? runLabels[row.run_id] || row.run_id.slice(0, 8) : null
                    const moved = row.merged ? movedParts(row.merged) : []
                    return (
                      <div key={row.id} className="rec-row">
                        <UtcTime className="rec-time" at={row.at} />
                        <span className={`rec-type ${type}`}>{type[0].toUpperCase() + type.slice(1)}</span>
                        <span className="rec-text" title={row.text}>
                          {row.after_close && <span className="after-close">After close</span>}
                          {row.disagrees && !row.disagrees.answered && <span className="after-close disagrees">Disagrees, not answered</span>}
                          {runLabel && <span className="rec-run">{runLabel}</span>}
                          {row.from_case_id && (
                            <span className="rec-run">from <Link className="mono" to={`/cases?case=${encodeURIComponent(row.from_case_id)}`}>{row.from_case_id}</Link></span>
                          )}
                          {row.text || row.kind}
                          {row.chained && <span className="rec-chained">chained</span>}
                          {moved.length > 0 && <span className="rec-moved">Moved: {moved.join(' · ')}</span>}
                        </span>
                        <button type="button" className="rec-why" onClick={() => setAskSeed({ id, seed: { text: promptFor(row.text) } })}>Why?</button>
                        {row.replaced_text?.some((r) => r.text !== null) && (
                          <details className="rec-replaced">
                            <summary>Replaced text</summary>
                            {row.replaced_text.map((r) => (
                              <div key={r.field}>
                                <b>{r.field[0].toUpperCase() + r.field.slice(1)}</b>
                                <p>{r.text ?? 'Erased'}</p>
                              </div>
                            ))}
                          </details>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </section>
          )}
          {tab === 'Summary' && note && <p className="muted">{note}</p>}
          {tab === 'Summary' && moved && (
            <CaseConflicts conflicts={moved.conflicts} lead={moved.lead}>
              <button className="btn" onClick={moved.again} disabled={busy}>Go ahead anyway</button>
              <button className="btn ghost" onClick={() => setMoved(null)} disabled={busy}>Dismiss</button>
            </CaseConflicts>
          )}
          <CloseCaseDialog
            open={closing}
            id={id}
            initialCategory={closureCategoryOf(prepared?.category)}
            initialReason={prepared?.reason}
            evidenceOpened={evidenceOpened}
            expected={c ? { status: c.stored.status } : undefined}
            challenge={openChallenge}
            standing={storedCategory(closure) || undefined}
            onIndicatorsWritten={onFeedWrite}
            onClose={() => setClosing(false)}
            onClosed={() => { void loadNeeds(); afterClose(); onChanged() }}
            onStale={onChanged}
          />
          {c && (
            <OpenCTISendDialog
              open={sendingOpenCTI}
              caseId={id}
              defaultTitle={c.title}
              defaultSummary={closure?.verdict || c.desc || ''}
              onClose={() => setSendingOpenCTI(false)}
              onSent={onRefresh ?? onChanged}
            />
          )}
          <CloseCaseDialog
            open={disagreeing}
            id={id}
            evidenceOpened={evidenceOpened}
            expected={seenClose}
            onStale={onChanged}
            title="Disagree · close it as"
            challenge={openChallenge}
            standing={storedCategory(closure) || undefined}
            onIndicatorsWritten={onFeedWrite}
            onClose={() => setDisagreeing(false)}
            onClosed={() => { setAssessed('Disagreed'); afterClose(); onChanged() }}
          />
        </div>

        <aside className="case-side" aria-label="Case details">
          <CaseSide key={id} caseId={id} linked={linkedFindings} openedFrom={openedFrom} owner={c ? c.ownerName || 'Unassigned' : '—'} ownerStale={c?.ownerStale ?? false} latest={latest} workflowNames={workflowNames} sla={sla} closed={closed} fold={fold} onWritten={onSideWrite} onRetrySla={() => setSlaKey((k) => k + 1)} />
          <details className="case-fold">
            <summary>Files</summary>
            <EvidenceCard caseId={id} title="Files" onWritten={onSideWrite} />
          </details>
          <details className="case-fold">
            <summary>IOCs</summary>
            <IOCsCard caseId={id} onWritten={onSideWrite} />
          </details>
          <FeedIndicators key={id} caseId={id} variant="side" onWritten={onSideWrite} refresh={feedWrites} />
        </aside>
      </div>

      <Chat
        pinned
        open
        onClose={() => undefined}
        pageKey={pageKey}
        lockedCaseId={id}
        collapseKey={tab}
        seed={askSeed?.id === id ? askSeed.seed : null}
        onSeedConsumed={() => setAskSeed(null)}
        onTurnDone={refreshFold}
        citations={citations}
        onCite={openCite}
      />
    </div>
    </CaseReopen.Provider>
  )
}

const NO_CITES: ReadonlyMap<string, Citation> = new Map()

/** All, then one entry per run in `investigations[]` order; narrows the four record tabs together. */
function RunFilter({ runs, labels, value, onChange }: { runs: CaseRun[]; labels: Record<string, string>; value: string | null; onChange: (runId: string | null) => void }) {
  return (
    <div className="rec-chips run-filter" role="group" aria-label="Run">
      <FilterChip label="All runs" active={value === null} onClick={() => onChange(null)} />
      {runs.map((one) => (
        <FilterChip key={one.ref.run_id} label={labels[one.ref.run_id]} title={labels[one.ref.run_id]} active={value === one.ref.run_id} onClick={() => onChange(one.ref.run_id)} />
      ))}
    </div>
  )
}

/** The honest line for runs that keep no record. */
function NoRecord({ head }: { head: boolean }) {
  return (
    <p>
      {honestLine()}
      <InfoTip
        label="About explanations"
        text={head ? 'A root-cause run traces a chain of steps, shown on Watch a run.' : 'Hunt, root cause, and adjudicate test explanations. This run does not.'}
        align="start"
      />
    </p>
  )
}

function ExplanationsCard({ children }: { children: ReactNode }) {
  return (
    <section className="case-expl-card">
      <div className="case-expl-head">
        <div>
          <span className="case-expl-title">Every explanation this case has held</span>
          <div className="case-expl-sub">Status, the rows for and against, who added it, and why it moved.</div>
        </div>
        <div className="case-expl-actions">
          <button type="button" disabled title={LATER_RELEASE}>+ Add an explanation</button>
          <button type="button" disabled title={LATER_RELEASE}>Rule one out</button>
        </div>
      </div>
      {children}
    </section>
  )
}

/** One run's explanations; the honest line for a run that keeps no record. */
function Explanations({ fold, phase, rootCauseRunId, cites, onCite }: {
  fold: RunFold | null
  phase: Phase
  rootCauseRunId: string | null
  cites: ReadonlyMap<string, Citation>
  onCite: (cite: Citation) => void
}) {
  if (phase === 'loading') return <p className="muted">Loading the run…</p>
  if (phase === 'error') return <p>The run could not be read.</p>
  const record = foldRecord(fold)
  if (!record) return <NoRecord head={fold?.kind === 'head'} />
  return (
    <ExplanationsCard>
      {record.hypotheses.length === 0 ? (
        <EmptyState compact icon="search" title="No explanations yet" />
      ) : (
        <ul className="case-expl-rows">
          {record.hypotheses.map((row) => (
            <ExplanationRow key={row.hypothesis_id} row={row} rootCauseRunId={rootCauseRunId} cites={cites} onCite={onCite} />
          ))}
        </ul>
      )}
    </ExplanationsCard>
  )
}

const runsOf = (runs: CaseRun[], labels: Record<string, string>) => runs.map((one) => ({ id: one.ref.run_id, label: labels[one.ref.run_id], phase: one.phase }))

/**
 * Every selected run's explanations in one list: by standing word, then newest run first. Rows are
 * never matched or paired across runs, so a run's rows stay keyed by the run.
 */
function RunExplanations({ runs, labels, primaryId, rootCauseRunId, cites, onCite }: {
  runs: CaseRun[]
  labels: Record<string, string>
  primaryId: string | null
  rootCauseRunId: string | null
  cites: ReadonlyMap<string, Citation>
  onCite: (cite: Citation) => void
}) {
  const read = runs.filter((one) => one.phase === 'ready')
  const kept = [...read]
    .sort((a, b) => (b.ref.created_at ?? '').localeCompare(a.ref.created_at ?? ''))
    .flatMap((one) => foldRecord(one.fold)?.hypotheses.map((row) => ({ run: one, row })) ?? [])
  const keeps = read.some((one) => foldRecord(one.fold))
  const rows = kept.sort((a, b) => doorRank(explanationWord(a.row.status, a.row.supports, a.row.weakens, a.row.unhunted === true)) - doorRank(explanationWord(b.row.status, b.row.supports, b.row.weakens, b.row.unhunted === true)))
  return (
    <>
      {keeps && (
        <ExplanationsCard>
          {rows.length === 0 ? (
            <EmptyState compact icon="search" title="No explanations yet" />
          ) : (
            <ul className="case-expl-rows">
              {rows.map(({ run, row }) => (
                <ExplanationRow
                  key={`${run.ref.run_id}:${row.hypothesis_id}`}
                  row={row}
                  rootCauseRunId={rootCauseRunId}
                  cites={run.ref.run_id === primaryId ? cites : NO_CITES}
                  onCite={onCite}
                  tag={labels[run.ref.run_id]}
                />
              ))}
            </ul>
          )}
        </ExplanationsCard>
      )}
      {!keeps && read.length === runs.length && <NoRecord head={read.every((one) => one.fold?.kind === 'head')} />}
      <RunNotes runs={runsOf(runs, labels)} />
    </>
  )
}

/** What one run asked, and where it had no source. */
function Checked({ fold, phase, runId }: { fold: RunFold | null; phase: Phase; runId: string | null }) {
  const gaps = visibilityGaps(fold)
  if (phase === 'loading') return <EmptyState loading compact icon="search" title="Loading the run…" />
  if (phase === 'error') return <EmptyState error compact icon="search" title="The run could not be read." />
  if (!fold || (fold.calls.length === 0 && gaps.length === 0)) return <EmptyState compact icon="search" title="No questions asked yet" />
  return (
    <section className="case-card case-checked">
      <h3>
        What Vigil checked · {fold.calls.length} {fold.calls.length === 1 ? 'query' : 'queries'}
        {gaps.length > 0 && ` · ${gaps.length} with no source`}
      </h3>
      <CheckedList runId={runId} calls={fold.calls} answer={'answerReasoning' in fold ? fold.answerReasoning : null} />
    </section>
  )
}

/** What every selected run asked, under one header: each turn tagged with its run, a call opening its own run's ledger. */
function MergedChecked({ runs, labels }: { runs: CaseRun[]; labels: Record<string, string> }) {
  const read = runs.filter((one) => one.phase === 'ready' && one.fold)
  const calls = read.reduce((n, one) => n + one.fold!.calls.length, 0)
  const gaps = read.reduce((n, one) => n + visibilityGaps(one.fold).length, 0)
  return (
    <>
      {calls > 0 || gaps > 0 ? (
        <section className="case-card case-checked">
          <h3>
            What Vigil checked · {calls} {calls === 1 ? 'query' : 'queries'}
            {gaps > 0 && ` · ${gaps} with no source`}
          </h3>
          {read.map((one) => <CheckedList key={one.ref.run_id} runId={one.ref.run_id} calls={one.fold!.calls} tag={labels[one.ref.run_id]} answer={'answerReasoning' in one.fold! ? one.fold.answerReasoning : null} />)}
        </section>
      ) : (
        runs.every((one) => one.phase === 'ready') && <EmptyState compact icon="search" title="No questions asked yet" />
      )}
      <RunNotes runs={runsOf(runs, labels)} />
    </>
  )
}

/** Calls the run could not read, or an operator or policy stopped: what the BlindSpots panel lists. */
const hasBlindSpots = (fold: RunFold | null) => {
  const { groups, stopped } = blindSpotsOf(fold)
  return groups.length > 0 || stopped.length > 0
}

/** Nothing for the Memory tab to show of this run. */
const memoryEmpty = (fold: RunFold | null) =>
  !fold?.recall && recallEntityCalls(fold).length === 0 && visibilityGaps(fold).length === 0 && leftOpen(fold).length === 0 && !hasBlindSpots(fold)

/** One run's recall and blind spots. */
function Memory({ fold, phase, runId }: { fold: RunFold | null; phase: Phase; runId: string | null }) {
  if (phase === 'loading') return <EmptyState loading compact icon="brain" title="Loading the run…" />
  if (phase === 'error') return <EmptyState error compact icon="alert" title="The run could not be read" />
  if (memoryEmpty(fold)) return <EmptyState compact icon="brain" title="No memory recorded" body="Recall is what the run journaled, not a fresh read." />
  return <MemoryCards parts={[{ fold, runId }]} />
}

/** Recalled and Blind spots across every selected run that has any, each row tagged with its run. */
function MergedMemory({ runs, labels }: { runs: CaseRun[]; labels: Record<string, string> }) {
  const parts = runs.filter((one) => one.phase === 'ready' && !memoryEmpty(one.fold)).map((one) => ({ fold: one.fold, runId: one.ref.run_id, tag: labels[one.ref.run_id] }))
  const settled = runs.every((one) => one.phase === 'ready')
  return (
    <>
      {parts.length > 0 ? (
        <MemoryCards parts={parts} />
      ) : (
        settled && <EmptyState compact icon="brain" title="No memory recorded" body="Recall is what the run journaled, not a fresh read." />
      )}
      <RunNotes runs={runsOf(runs, labels)} error="The run could not be read" />
    </>
  )
}

const KIND_LABEL: Record<string, string> = { hunt: 'Hunt', case: 'Case', analyst: 'Analyst' }

/** "Hunt h-12 · Jun 15, 2026": the investigation a recalled row concluded in. */
function provenance(p: RecallProvenance): string {
  const day = utcDay(p.concludedAt) ?? ''
  return [[KIND_LABEL[p.kind] ?? p.kind, p.id].filter(Boolean).join(' '), day].filter(Boolean).join(' · ')
}

function MemoryRow({ text, meta, tone, tag, run, action }: { text: string; meta?: string; tone?: 'poor'; tag?: string; run?: string; action?: ReactNode }) {
  return (
    <div className={`case-mem-row${tone ? ` ${tone}` : ''}`}>
      <span className="case-mem-text">{run && <RunTag label={run} />}{tag && <span className="tag">{tag}</span>}{text}</span>
      {(meta || action) && <span className="case-mem-meta">{meta}{action}</span>}
    </div>
  )
}

/** A run's share of the Memory tab; `tag` names the run when several are listed. */
interface MemoryPart { fold: RunFold | null; runId: string | null; tag?: string }

/** Recalled and Blind spots. Withdraw and Record a blind spot wait on Written back, so they are shown disabled. */
function MemoryCards({ parts }: { parts: MemoryPart[] }) {
  const each = parts.map((part) => {
    const recall = part.fold?.recall
    return { ...part, recall, opened: recall && !recall.unavailable ? recall : null, recalled: recallEntityCalls(part.fold), gaps: visibilityGaps(part.fold), open: leftOpen(part.fold) }
  })
  const none = each.every((part) => part.gaps.length === 0 && !part.recall?.gaps.length && part.open.length === 0 && !hasBlindSpots(part.fold))
  return (
    <>
      <section className="case-mem-card" aria-label="Recalled">
        <div className="case-mem-head"><h3>Recalled</h3></div>
        {each.map(({ runId, tag, recall, opened, recalled }) => (
          <Fragment key={runId ?? 'run'}>
            {recall?.unavailable ? (
              <p className="muted">{tag && <RunTag label={tag} />}Recall did not happen: {recall.unavailable}{recall.keys.length ? ` (${recall.keys.join(', ')})` : ''}</p>
            ) : opened ? (
              <p className="muted">{tag && <RunTag label={tag} />}{opened.keys.length ? `Asked about ${opened.keys.map(entityShown).join(', ')}` : 'No entities recalled.'}</p>
            ) : (
              <p className="muted">{tag && <RunTag label={tag} />}The run did not journal an opening recall.</p>
            )}
            {(opened?.notes.length || opened?.sightings.length || opened?.verdicts.length || recalled.length) ? (
              <div className="case-mem-rows">
                {/* A person's statement, as the run read it: no Withdraw here (the side panel has it). */}
                {opened?.notes.map((row, i) => (
                  <MemoryRow
                    key={`n${i}`}
                    run={tag}
                    tag="Note"
                    text={[entityShown(row.entity), row.statement].filter(Boolean).join(' — ')}
                    meta={[row.writtenBy || '—', utcDay(row.concludedAt)].filter(Boolean).join(' · ')}
                  />
                ))}
                {opened?.sightings.map((row, i) => (
                  <MemoryRow
                    key={`s${i}`}
                    run={tag}
                    text={[entityShown(row.entity), row.source, row.hits == null ? '' : `${row.hits} ${row.hits === 1 ? 'hit' : 'hits'}`].filter(Boolean).join(' · ')}
                    meta={provenance(row)}
                  />
                ))}
                {opened?.verdicts.map((row, i) => (
                  <MemoryRow
                    key={`v${i}`}
                    run={tag}
                    text={[row.outcome, row.statement].filter(Boolean).join(' — ')}
                    meta={provenance(row)}
                    action={<button type="button" className="btn ghost" disabled title={LATER_RELEASE}>Withdraw</button>}
                  />
                ))}
                {recalled.map((call, i) => (
                  <MemoryRow key={`c${i}`} run={tag} text={call.question || toolShown(call)} meta={`${call.result_length} bytes`} />
                ))}
              </div>
            ) : null}
          </Fragment>
        ))}
      </section>
      <section className="case-mem-card" aria-label="Blind spots">
        <div className="case-mem-head">
          <h3>Blind spots that touched this case</h3>
          <button type="button" className="btn ghost" disabled title={LATER_RELEASE}>Record a blind spot</button>
        </div>
        {none && <p className="muted">None recorded.</p>}
        {each.map(({ fold, runId, tag, recall, gaps, open }) => (
          <Fragment key={runId ?? 'run'}>
            {(recall?.gaps.length || open.length > 0) ? (
              <div className="case-mem-rows">
                {recall?.gaps.map((gap, i) => (
                  <MemoryRow
                    key={`d${i}`}
                    tone="poor"
                    run={tag}
                    tag="Declared"
                    text={[gap.disposition.replace(/_/g, ' '), gap.statement].filter(Boolean).join(' — ')}
                    meta={provenance(gap)}
                  />
                ))}
                {open.map((q) => <MemoryRow key={q.question_id} tone="poor" run={tag} tag="Open question" text={q.question} />)}
              </div>
            ) : null}
            {blindSpotsOf(fold).groups.length === 0 && gaps.length > 0 && (
              // A run whose calls do not say which failed: its gaps as it wrote them.
              <div className="case-mem-rows">
                {gaps.map((gap) => <MemoryRow key={gap.id} tone="poor" run={tag} tag="Visibility" text={gap.text} />)}
              </div>
            )}
            {hasBlindSpots(fold) && <BlindSpots fold={fold} runId={runId} tag={tag} />}
          </Fragment>
        ))}
      </section>
    </>
  )
}

function LaterRow({ title, line }: { title: string; line: string }) {
  return (
    <div className="case-later" aria-disabled="true">
      <b>{title}</b>
      <span>{line}</span>
      <Mark text={LATER_RELEASE} />
    </div>
  )
}

/** Markdown and spacing dropped, so the same text compares equal however it was written. */
const flat = (text: string) => plainLine(text).replace(/\s+/g, ' ').trim()
// The disposition word answerText puts before a conclusion's summary.
const VERDICT_PREFIX = /^(?:Malicious|Suspicious|Benign|False positive|Inconclusive|Needs review) — /

function ClosedRows({ fold, phase, shown }: { fold: RunFold | null; phase: Phase; shown: string[] }) {
  if (phase === 'loading') return <p className="muted">Loading the run…</p>
  if (phase === 'error') return <p className="muted">The run could not be read.</p>
  const all = strongestRows(fold)
  if (all.length === 0) return <p className="muted">No findings yet.</p>
  // A step-less row is the run's summary under its verdict word; the report or banner already says it.
  const said = shown.map(flat).filter(Boolean)
  const rows = all.filter((row) => {
    if (row.step !== '—') return true
    const text = flat(row.text.replace(VERDICT_PREFIX, ''))
    // Short answers ("No", "Benign") appear in any report; only a whole repeated summary is dropped.
    return text.length < 40 || !said.some((one) => one.includes(text))
  })
  if (rows.length === 0) return null
  return (
    <ul className="case-closed-rows">
      {rows.map((row, i) => (
        <li key={i}>
          <span className="mono">{row.step === '—' ? '—' : `Step ${row.step}`}</span>
          <span title={row.text}>{row.text}</span>
          <b className={row.stance === 'For' ? 'good' : row.stance === 'Against' ? 'poor' : undefined}>{row.stance ?? '—'}</b>
        </li>
      ))}
    </ul>
  )
}

/** One finding: two lines then an ellipsis, the full text on hover and when the row is opened. */
function FindingRow({ lead, text, trail }: { lead: ReactNode; text: string; trail?: ReactNode }) {
  const [open, setOpen] = useState(false)
  return (
    <li>
      <div className={`case-finding${open ? ' open' : ''}`} role="button" tabIndex={0} aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); setOpen((v) => !v) } }}>
        {lead}
        <span className="case-finding-text clamp2" title={text}>{text}</span>
        {trail}
      </div>
    </li>
  )
}

const FINDINGS_SHOWN = 6

/** Past the first few rows: the rest behind a count, never cut silently. */
function ShowAll({ total, children }: { total: number; children: (shown: number) => ReactNode }) {
  const [all, setAll] = useState(false)
  const more = total - FINDINGS_SHOWN
  return (
    <>
      {children(all ? total : FINDINGS_SHOWN)}
      {!all && more > 0 && (
        <li>
          <button type="button" className="case-findings-more" onClick={() => setAll(true)}>Show all ({more} more)</button>
        </li>
      )}
    </>
  )
}

/** Findings so far as rows, never as raw list markup: a hunt's explanations by their word, a lead's answers as one plain line each. */
function FindingList({ fold }: { fold: RunFold | null }) {
  if (!fold) return <p className="muted">No findings yet.</p>
  const ranked = [...(foldRecord(fold)?.hypotheses ?? [])].sort((a, b) => b.supports - a.supports || b.weakens - a.weakens)
  // A hunt's findings are its explanations; an investigation's are its answer, a held one first, then what it weighed.
  const lead = fold.kind === 'lead' ? fold : null
  const held = lead?.held ?? null
  const answers = lead?.findings ?? []
  if (!held && answers.length === 0 && ranked.length === 0) return <p className="muted">No findings yet.</p>
  return (
    <ul className="case-findings">
      {held && (
        <FindingRow lead={<span className="case-expl-pill poor">Held</span>} text={`${heldLine(held)}: ${held.reason}`} />
      )}
      <ShowAll total={answers.length}>
        {(shown) => answers.slice(0, shown).map((row, i) => (
          <FindingRow key={i} lead={<span className="case-findings-who">{row.agent_id}</span>} text={plainLine(row.answer) || '—'} />
        ))}
      </ShowAll>
      <ShowAll total={ranked.length}>
        {(shown) => ranked.slice(0, shown).map((row) => {
          const word = explanationWord(row.status, row.supports, row.weakens, row.unhunted === true)
          return (
            <FindingRow key={row.hypothesis_id}
              lead={<span className={`case-expl-pill ${EXPLANATION_TONE[word] ?? 'neutral'}`}>{wordDisplay(word)}</span>}
              text={row.statement || row.hypothesis_id}
              trail={row.status === 'handed_off' ? <span className="case-findings-next">handed off</span> : undefined} />
          )
        })}
      </ShowAll>
    </ul>
  )
}
