/* What the run pages read of a run: its shapes, its two readers, and the small
   formatters both the Workflows screen and the Watch a run page use. Kept out of
   WorkflowsScreen.tsx so the page can import them without importing the screen. */
import { useCallback, useEffect, useRef, useState } from 'react'
import { workflowApi, type HuntLooks } from '../../services/api'
import { exitCodeIn, failedKindIn } from './runReadFrozen'
import { isFailureOwner, RUN_STATUSES, RUN_STATUS_PROPS, type FailureOwner } from '../../shared/sharedFacts.generated'

export function errMsg(e: unknown): string {
  const r = e as { response?: { data?: { detail?: string | { msg?: string }[] | { message?: string } } }; message?: string }
  const detail = r?.response?.data?.detail
  // a 422 carries a list of {msg} objects, a coded refusal one {code, message}; neither reaches the page as is
  const text = Array.isArray(detail)
    ? detail.map((d) => d?.msg).filter(Boolean).join('; ')
    : typeof detail === 'object' ? detail?.message : detail
  return text || r?.message || 'Something went wrong'
}

export interface WfRun {
  workflow_id?: string | null
  run_id: string
  status: string
  /** The status as rates read it: a run a person rejected is stored failed and rated rejected. */
  rated_status?: string | null
  triggered_by?: string
  started_at?: string | null
  duration_ms?: number | null
  total_cost_usd?: number
  error?: string | null
  /** The agent-layer terminal. Null when this side finalized the run itself. */
  outcome?: string | null
  reason?: string | null
  /** Why the model path stopped the run; read through stopCauseOf. */
  stop_cause?: string | null
  /** Optional: runs that predate the name and version columns carry neither. */
  workflow_name?: string | null
  workflow_version?: number | null
  trigger_context?: Record<string, unknown> | null
  /** A dismissal's whole score with its close check: closed (with bar), held (with reason),
   *  held_by_bar (with reason and bar), or held_by_cap (with reason, cap and priority, #5770).
   *  Null on a run that never dismissed. */
  step_score?: Record<string, unknown> | null
}

/** The record a run's detail holds: a hunt's, or the projection of any other kind. Absent on a list row. */
export const recordOf = (d: WfRunDetail) => (d.hunt ?? d.projection ?? null) as { outcome?: unknown; stop_cause?: unknown } | null

export function fmtDuration(ms?: number | null): string {
  if (!ms) return '—'
  if (ms < 1000) return `${ms}ms`
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`
  return `${Math.round(ms / 60000)}m`
}

/** A phase's status as words; an unknown one is shown as sent. */
export const PHASE_WORD: Record<string, string> = {
  pending: 'Waiting', running: 'Running', completed: 'Done', failed: 'Failed', skipped: 'Skipped',
  pending_approval: 'Waiting for approval', rejected: 'Rejected', cancelled: 'Stopped',
}

interface WfPhase {
  phase_id: string
  phase_order: number
  agent_id: string
  status: string
  approval_state?: string | null
  duration_ms?: number | null
  cost_usd?: number | null
  error?: string | null
  /** What the phase's agent answered with; details has no fixed shape. */
  output?: { summary?: string; details?: Record<string, unknown> } | null
}
/** A hunt reports beliefs and where each stands; it has no phases to report against. */
export interface HuntStanding {
  hypothesis_id: string
  statement: string
  status: string
  attack_technique?: string | null
  /** Techniques cited by evidence bearing on this belief — earned, not declared. */
  techniques_cited?: string[]
  resolution_reason?: string | null
  /** Declared subjects as Entity Keys (`type:value`); absent when none are held. */
  subjects?: string[]
  /** Subjects the start named that no entity could be read from, with why; absent when none were refused or the run predates them. */
  refused_subjects?: { key: string; reason: string }[]
  /** Every subject was refused, so the claim stays on the board but the hunt never took it up. */
  unhunted?: boolean
  /** hunt_spec, operator or base_rate — which belief the operator put up themselves. */
  provenance?: string
  /** Counted from the full link set; absent on a run the projection predates. */
  supports?: number
  weakens?: number
}
/** One record the hunt gathered. */
export interface HuntEvidence {
  evidence_id: string
  iteration: number
  source_system: string
  summary: string
  why_notable?: string
  salience?: string
  attack_technique?: string | null
  /** A cited technique the ATT&CK catalogue refused when the record was written. */
  technique_refusal?: { claimed_attack_technique: string; technique_refusal: string; technique_suggestions: string[] } | null
  attacker_influenceable?: boolean
  /** Whether anything the finding rests on was attested by the telemetry rather than
   *  authored by the adversary. The projection computes it, so the console shows the
   *  rule a verdict is gated on rather than a second opinion about it. */
  sensor_attested?: boolean
  rests_on?: { field: string; authored: 'sensor' | 'adversary' | 'third_party' }[]
  instruction_like?: boolean
  provenance?: string
  is_gap?: boolean
  /** Why the hunt could not look — kept out of the summary so plumbing is not read
   *  as telemetry, which makes this the only place an operator sees it. */
  gap_detail?: string | null
  bears_on?: { hypothesis_id: string; relation: string }[]
  /** Normalized Entity Keys (`type:value`) extracted for this record. */
  entity_keys?: string[]
  /** When the run recorded it: what places it before or after a step in a replay. */
  captured_at?: string
}

/** What the hunt could not answer. A blind spot, not a finding. */
export interface HuntGap {
  evidence_id: string
  iteration: number
  summary: string
  query_intent?: string
  hypothesis_id?: string | null
}
/** One critic verdict. The text is model output, not a finding. */
export interface HuntReview {
  iteration: number
  hypothesis_id: string
  survives: boolean
  strongest_benign_explanation: string
  rationale?: string
}
export interface HuntCheckpoint {
  checkpoint_id: string
  class: string
  raised_iteration?: number
  question: string
  resolution?: { answer: string; actor: string; text?: string; resolved_at?: string; directive_id?: string | null } | null
}
export interface HuntDirective {
  directive_id: string
  actor: string
  kind: string
  text: string
  created_at: string
  checkpoint_id?: string
  hypothesis_id?: string
  question_id?: string
  entity_key?: string
}
/** A lead opened and not yet taken; an operator pins one with a boost directive. */
export interface HuntQuestion {
  question_id: string
  question: string
  entity_key?: string | null
  hypothesis_id?: string | null
  spawned_iteration?: number
}

/** One move the Hunt Lead made. The rationale is the whole of why a hunt did what
 *  it did, and rejected_attempts is the only account of a turn that stalled. */
export interface HuntMove {
  decision_id: string
  iteration: number
  action: string
  rationale: string
  target_entity?: string | null
  target_hypothesis_id?: string | null
  query_intent?: string
  worker_agent_id?: string | null
  cost_usd?: number
  rejected_attempts?: string[]
  duration_ms?: number
  models?: ModelRow[]
  created_at?: string
}

/** One request of a model call: a limiter retry, an empty reply asked again, a corrective re-ask. */
export interface ModelAttempt { attempt: number; outcome: 'ok' | 'failed' | 'empty'; status?: number; message?: string; duration_ms?: number }
/** One model call behind a step, any role's (agent-view.ts ModelRow). `unrecorded` is a call journaled
 *  before spends carried an outcome: not known to be ok. `no_outcome` is a call nothing settled: cut off,
 *  or its run ended first. `tokens` is null when the provider reported none; `cost_usd` null when nothing
 *  priced the call or its usage is unknown. */
export interface ModelRow {
  role: string
  /** The model that answered. When the gateway fell back to the assignment's fallback: `served_via`, the provider
   *  it answered on, and `fallback_from`, the route asked for (`<provider>/<model>`). */
  model_id: string
  served_via?: string
  fallback_from?: string
  outcome: 'ok' | 'failed' | 'unrecorded' | 'no_outcome'
  duration_ms?: number
  tokens: { input: number; output: number } | null
  cost_usd: number | null
  retries: number
  attempts?: ModelAttempt[]
  error?: string
  /** Where the call's frame is, to open its input: `ledger` is a child's, absent when it is the run's own. No `frame_seq`, no input to open. */
  ledger?: string
  frame_seq?: number
}
/** What the model was given on one frame (agent layer readFrame). Only `shown` carries parts. */
export interface FrameInput {
  state: 'shown' | 'recorded_before_masking' | 'not_held'
  parts?: { key: string; label: string; text: string }[]
}
/** One recorded model call (analytics_service._call_row): the spend panel's calls and an alert's
 *  triage calls. Its facts and error, never its reply; only a triage call carries its input. */
export interface RecordedCall {
  key: string
  source: 'run' | 'call'
  at: string
  caller: string
  model: string
  provider_type: string | null
  outcome: 'ok' | 'failed' | 'stopped' | 'not_recorded'
  input_tokens: number
  output_tokens: number
  cost_usd: number | null
  usage_reported: boolean | null
  attempts: ModelAttempt[]
  error: string | null
  served: string | null
  /** set for a ledger call outside chat: opens in Watch run */
  run_id: string | null
  /** set for a triage call: opens its alert */
  finding_id: string | null
  /** set for a replay call: opens its case */
  case_id: string | null
  /** an alert's triage call only: the masked prompt it was sent */
  input?: { system_prompt: string | null; messages: { role: string; content: unknown }[] }
  /** an alert's triage call with no input: never kept, or cleared after the retention period */
  input_gone?: 'not_kept' | 'aged_out'
}
/** The account of the run, as data. next_steps arrive already normalised to
 *  strings, so this side never has two shapes to read. */
interface HuntNarrative {
  summary: string
  what_happened: string
  next_steps: string[]
  model_id: string
  written_at: string
}

/** What a run read out of episodic memory before it started. Mirrors the recall
 *  contract in services/agent/contracts/memory.ts; the fields this panel does not
 *  show are omitted rather than restated. */
export interface RecalledFrom {
  investigation_kind: string
  investigation_id: string
  concluded_at: string
}
export interface RecalledWindow { first_seen: string; last_seen: string }
export interface RecalledVerdict extends RecalledFrom {
  hypothesis_id: string
  statement: string
  outcome: string
  rationale: string
  subject_entities: string[]
  /** A conclusion resting only on fields an adversary could have written is not one
   *  to lean on, which is why it is called out rather than left in the rationale. */
  attacker_influenceable_only: boolean
  trust: string
  window: RecalledWindow
  window_source: string
  /** The burst this row stands for; absent on a ledger journaled before collapse. */
  burst?: { entity_key: string; count: number; first_concluded_at: string; last_concluded_at: string } | null
}
export interface RecalledGap extends RecalledFrom {
  hypothesis_id: string
  statement: string
  disposition: string
  reason: string
  subject_entities: string[]
}
export interface RecalledSighting extends RecalledFrom {
  entity_key: string
  source_system: string
  hit_count: number
  attacker_influenceable: boolean
  window: RecalledWindow
}
/** What a person on the team said about one entity: context, not a finding. */
export interface RecalledNote extends RecalledFrom {
  entity_key: string
  statement: string
  written_by: string
}
/** `collapsed` is verdicts folded into a burst's newest close; absent before it existed. */
interface DroppedRows { per_key_cap: number; overall_cap: number; collapsed?: number }
/** The journaled read. `unavailable` means it could not be served; empty lists mean
 *  it ran and found nothing, which is a fact about the entities rather than about
 *  memory. The panel must not render the two alike. */
export interface HuntRecall {
  keys: string[]
  as_of: string
  unavailable?: string
  sightings?: RecalledSighting[]
  verdicts?: RecalledVerdict[]
  gaps?: RecalledGap[]
  /** Absent on a ledger journaled before notes. */
  notes?: RecalledNote[]
  dropped?: { sightings: DroppedRows; verdicts: DroppedRows; gaps: DroppedRows; notes?: DroppedRows }
}

export interface HuntHandoff {
  /** The Vigil case the handoff was filed on. */
  case_id: string
  /** The hunt's own name for the handoff, as its report and ledger say it. */
  handoff_key?: string
  hypothesis_id: string
  iteration: number
  rationale: string
}
export interface HuntStrength {
  corroborating_sources: number
  contradicting_records: number
  open_gaps: number
  attacker_influenceable_only: boolean
  survived_disconfirmation: boolean
}
/** The derived deliverable. Null until the hunt writes one, so the panel reads
 *  the live fields until it exists and the report itself afterwards. */
interface HuntReport {
  gaps: HuntGap[]
  checkpoints: HuntCheckpoint[]
  hypotheses: { hypothesis_id: string; evidence_strength?: HuntStrength | null }[]
  unruled?: number
}
interface HuntCall {
  question: string
  tool: string
  result_length: number
  cost_usd: number
  duration_ms?: number
  iteration?: number
  /** How the call failed; null when it did not; absent when the record says neither. */
  failed?: CallFailure | null
  /** The exit code a shell tool's command reported; absent when the record says none. */
  exit_code?: number
  /** Rows the call returned, when the record says. */
  rows?: number
  /** A failed call's owner, only where the ledger recorded one; read through callOwner. */
  owner?: unknown
}
interface HuntBudgets {
  max_iterations: number
  max_cost_usd: number
  /** Extensions included; absent on older runs. */
  max_wall_ms?: number
}
export interface HuntView {
  run_id?: string
  name?: string
  scope?: Record<string, unknown>
  status: string
  /** Why it ended, which is not whether it succeeded: a hunt stopped at its ceiling
   *  finalises as completed. */
  outcome?: string | null
  /** The model call that stopped it, from the same terminal as `outcome`; absent when none did. */
  stop_cause?: string | null
  /** Which arm of the budget bound, or what an operator did. Not an error. */
  reason?: string | null
  iteration: number
  evidence_count: number
  /** Capped by the projection; evidence_count stays the untruncated total. */
  evidence?: HuntEvidence[]
  cost_usd?: number
  /** Every model call so far was not billed (pricing source "zero"); absent on older agents. */
  unbilled?: boolean
  /** What this run was granted, extensions included — not the shipped default. */
  budgets?: HuntBudgets
  /** Wall time used against max_wall_ms as the agent counts it, waits on a person left out.
   *  Read at request time while the run is live; absent before it started. */
  wall_used_ms?: number
  hypotheses: HuntStanding[]
  /** Every critic verdict, in ledger order; absent before the projection carried them. */
  reviews?: HuntReview[]
  /** Every deployment and operator gap, uncapped; the same rows can also be in `evidence`. */
  declared_gaps?: HuntEvidence[]
  open_checkpoint?: {
    checkpoint_id: string
    checkpoint_class?: string
    question: string
    raised_at?: string
    context?: Record<string, unknown>
  } | null
  /** Every operator directive in ledger order, uncapped (controller notes excluded). */
  directives?: HuntDirective[]
  /** Every raised checkpoint with its resolution when answered, live or finalized. */
  checkpoints?: HuntCheckpoint[]
  report?: HuntReport | null
  report_markdown?: string | null
  narrative?: HuntNarrative | null
  handoffs?: HuntHandoff[]
  /** Newest first, capped by the projection (MOVES_SHOWN). */
  moves?: HuntMove[]
  /** Every dispatch's calls in ledger order; `iteration` ties one to its move. */
  calls?: HuntCall[]
  open_questions?: HuntQuestion[]
  /** Off the run's own ledger, never a fresh read: memory has moved since, and a
   *  panel that re-read it would show what the hunt never saw. Absent when the run
   *  never asked -- older runs, and runs whose beliefs named no entity. */
  recall?: HuntRecall | null
}
export interface WfRunDetail extends WfRun {
  /** A hunt run as independent looks (#7611): look n of m and each look's model; null for a plain hunt. */
  looks?: HuntLooks | null
  result_summary?: string | null
  phases?: WfPhase[]
  hunt?: HuntView | null
  /** What the agent layer folds for a run that is not a hunt. Its shape is the kind's. */
  projection?: unknown
  /** The site's trace viewer at this run's traces (VIGIL_TRACE_LINK); null when the site names none. */
  trace_link?: string | null
  /** Whether the signed-in person may stop this run; the server decides, the console only reads it. */
  can_stop?: boolean
  /** A wide hunt's parts joined to its lead's ledger (#7609); null when it could not be read. */
  wide_hunt?: WideHuntRead | null
}

/** One part of a wide hunt and its hunt's run. state: not_started, a live run's status, done,
 *  ended_by_lead, stopped_at_budget, stopped (by a person), failed or out_of_budget. */
export interface WideHuntPart {
  part_id: string
  hypothesis: string
  zone: string | null
  entity_keys: string[]
  state: string
  why: string | null
  ended?: boolean
  run_id?: string
  cost_usd?: number
  max_cost_usd?: number
  started_at?: string | null
  ended_at?: string | null
  verdicts?: { hypothesis_id: string; statement: string; status: string; subjects?: string[] | null }[]
  evidence_count?: number | null
}

export interface WideHuntChange {
  at: string
  tool: string
  ok: boolean
  refused: string | null
  part_id: string | null
  steer: string | null
  parts: string[] | null
  reason: string | null
}

export interface WideHuntRead {
  scope: { hypotheses: string[]; zones: string[]; entity_keys: string[] }
  limits: {
    cost_usd: number; lead_spent_usd: number; remainder_usd: number; minutes: number; minutes_left: number
    parts_at_once: { limit: number; held_by: string }; running: number
  }
  parts: WideHuntPart[]
  runs_not_in_split: WideHuntPart[]
  not_covered: ({ kind: 'part'; part_id: string; state: string; run_id: string | null; zone: string | null; entity_keys: string[]; hypothesis: string; why: string }
    | { kind: 'zone' | 'entity_key' | 'hypothesis'; name: string; why: string })[]
  cost: { limit_usd: number; lead_spent_usd: number; parts_spent_usd: number; spent_usd: number; remainder_usd: number; note: string }
  facts_passed: { at: string; source_part: string; source_run: string | null; record: string; text: string; entity_key: string | null; to: { part_id: string; run_id: string | null }[] }[]
  disagreements: { entity_key: string; hypothesis: string; sides: { part_id: string; run_id: string; status: string }[] }[]
  changes: WideHuntChange[]
  directions: { at: string; actor: string; kind: string; text: string; followed_by: WideHuntChange[] }[]
  ledger_read: boolean
}

const RUN_POLL_MS = 5_000
/** Said where Stop would be when the signed-in person may not stop the run. */
export const STOP_NEEDS_APPROVER = 'Stopping this needs someone who can approve response actions'

export const IN_FLIGHT: readonly string[] = RUN_STATUSES.filter((status) => RUN_STATUS_PROPS[status].live)

/** One run's detail, refreshed while it is in flight. Shared by the start modal and
 *  the history row so one run has one poller. */
export function useRunDetail(runId: string, watching: boolean, seed?: string, evidenceLimit?: number, movesLimit?: number) {
  const [detail, setDetail] = useState<WfRunDetail | null>(null)
  const [dphase, setDphase] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')

  const current = useRef(runId)
  current.current = runId
  const load = useCallback(
    () =>
      (evidenceLimit || movesLimit ? workflowApi.getRun(runId, evidenceLimit, movesLimit) : workflowApi.getRun(runId))
        .then((res) => {
          if (current.current !== runId) return // a read for a run no longer shown
          setDetail(res.data as WfRunDetail)
          setDphase('ready')
        })
        .catch(() => setDphase((p) => (p === 'ready' ? p : 'error'))),
    [runId, evidenceLimit, movesLimit],
  )

  // Polls only while we know the run is in flight. A missing status is not
  // treated as running: a deep-link with no seed would otherwise poll a 404
  // until a later effect stopped it.
  const status = detail?.status ?? seed
  const live = Boolean(watching && status && IN_FLIGHT.includes(status))
  useEffect(() => {
    if (!live) return
    const timer = setInterval(() => { void load() }, RUN_POLL_MS)
    return () => clearInterval(timer)
  }, [live, load])

  return { detail, dphase, setDphase, load }
}

/** What replay returns for an investigate run. Compose 404s
 *  here; that is not a failure, and the phase view stays as it was. */
export interface InvestigateDecisionView {
  iteration: number
  action: string
  rationale: string
  cost_usd: number
  calls: unknown[]
  /** Absent until the agent records them; the page hides what it cannot show. */
  at?: string
  worker?: string | null
  duration_ms?: number
  models?: ModelRow[]
}

/** One entry of a root-cause replay, in ledger order. `recorded_at` is when the
 *  ledger wrote it; a step's own `at` is when its event happened. */
export type RootCauseEntry = (
  | { kind: 'search'; recorded_at: string; tool: string; args: string; rows?: number; failed: boolean; failure?: CallFailure }
  | {
      kind: 'step'; recorded_at: string; step_id: string; event: string; who: string; at: string; link: string
      cause_id: string | null; origin: boolean; link_status: string; origin_status: string
    }
  | { kind: 'notice'; recorded_at: string; text: string }
) & { models?: ModelRow[] }

/** Absent on a ledger that predates the run event's budgets. */
export interface RootCauseBudgets { max_calls?: number }

type ReplayRead =
  | { kind: 'pending' }
  | { kind: 'absent' }
  | { kind: 'failed'; message: string }
  | { kind: 'investigate'; decisions: InvestigateDecisionView[] }
  | { kind: 'root_cause'; entries: RootCauseEntry[]; budgets: RootCauseBudgets }

function statusOf(e: unknown): number | undefined {
  return (e as { response?: { status?: number } }).response?.status
}

/** Rows a newer or older agent service sends that are not model rows are dropped. */
function modelsOf(raw: unknown): ModelRow[] {
  return Array.isArray(raw) ? raw.filter((m): m is ModelRow => typeof m === 'object' && m !== null && typeof (m as ModelRow).outcome === 'string' && typeof (m as ModelRow).role === 'string') : []
}

function decisionsOf(raw: unknown[]): InvestigateDecisionView[] {
  return raw.map((item, at) => {
    const row = (typeof item === 'object' && item !== null ? item : {}) as Partial<InvestigateDecisionView>
    return {
      iteration: typeof row.iteration === 'number' ? row.iteration : at + 1,
      action: typeof row.action === 'string' ? row.action : '',
      rationale: typeof row.rationale === 'string' ? row.rationale : '',
      cost_usd: typeof row.cost_usd === 'number' ? row.cost_usd : 0,
      calls: Array.isArray(row.calls) ? row.calls : [],
      ...(typeof row.at === 'string' ? { at: row.at } : {}),
      ...(typeof row.worker === 'string' ? { worker: row.worker } : {}),
      ...(typeof row.duration_ms === 'number' ? { duration_ms: row.duration_ms } : {}),
      ...(modelsOf(row.models).length > 0 ? { models: modelsOf(row.models) } : {}),
    }
  })
}

const str = (v: unknown) => (typeof v === 'string' ? v : '')

/** Unknown entry kinds are dropped, so a newer agent service cannot break the page. */
export function entriesOf(raw: unknown[]): RootCauseEntry[] {
  return raw.flatMap((item): RootCauseEntry[] => {
    const row = (typeof item === 'object' && item !== null ? item : {}) as Record<string, unknown>
    const recorded_at = str(row.recorded_at)
    const models = modelsOf(row.models)
    return entryOf(row, recorded_at).map((entry) => (models.length > 0 ? { ...entry, models } : entry))
  })
}

function entryOf(row: Record<string, unknown>, recorded_at: string): RootCauseEntry[] {
  if (row.kind === 'search') {
    const failure = str(row.failure) || undefined
    return [{
      kind: 'search', recorded_at, tool: str(row.tool) || 'search', args: str(row.args),
      ...(typeof row.rows === 'number' ? { rows: row.rows } : {}), failed: row.failed === true, ...(failure ? { failure } : {}),
    }]
  }
  if (row.kind === 'step') {
    return [{
      kind: 'step', recorded_at, step_id: str(row.step_id), event: str(row.event), who: str(row.who), at: str(row.at),
      link: str(row.link), cause_id: typeof row.cause_id === 'string' ? row.cause_id : null, origin: row.origin === true,
      link_status: str(row.link_status) || 'none', origin_status: str(row.origin_status) || 'none',
    }]
  }
  return row.kind === 'notice' ? [{ kind: 'notice', recorded_at, text: str(row.text) }] : []
}

function pullReplay(runId: string, live: () => boolean, setRead: (next: ReplayRead) => void) {
  workflowApi
    .replayRun(runId)
    .then((res) => {
      if (!live()) return
      const body = res.data as { run_kind?: unknown; decisions?: unknown; steps?: unknown; budgets?: { max_calls?: unknown } }
      if (body?.run_kind === 'root_cause' && Array.isArray(body.steps)) {
        const max = body.budgets?.max_calls
        setRead({ kind: 'root_cause', entries: entriesOf(body.steps), budgets: typeof max === 'number' ? { max_calls: max } : {} })
      } else if (body?.run_kind === 'investigate' && Array.isArray(body.decisions)) {
        setRead({ kind: 'investigate', decisions: decisionsOf(body.decisions) })
      } else {
        setRead({ kind: 'absent' })
      }
    })
    .catch((e: unknown) => {
      if (!live()) return
      setRead(statusOf(e) === 404 ? { kind: 'absent' } : { kind: 'failed', message: errMsg(e) })
    })
}

/** Own request, not folded into getRun. Polled on the same interval while the
 *  detail is open and the run is in flight; a finished run is read once.
 *  A slower earlier response cannot overwrite a later one. */
export function useInvestigateReplay(runId: string, inFlight: boolean): ReplayRead {
  const [read, setRead] = useState<ReplayRead>({ kind: 'pending' })
  const req = useRef(0)

  const pull = useCallback(() => {
    const mine = ++req.current
    pullReplay(runId, () => req.current === mine, setRead)
  }, [runId])

  useEffect(() => {
    setRead({ kind: 'pending' })
    pull()
    return () => { req.current += 1 }
  }, [pull])

  useEffect(() => {
    if (!inFlight) return
    const timer = setInterval(pull, RUN_POLL_MS)
    return () => clearInterval(timer)
  }, [inFlight, pull])

  // getRun can observe terminal before the next replay tick. One more read then,
  // so the decision that ended the run is on the open panel.
  const wasLive = useRef(inFlight)
  useEffect(() => {
    if (wasLive.current && !inFlight) pull()
    wasLive.current = inFlight
  }, [inFlight, pull])

  return read
}

export function callLine(call: unknown): { tool: string; rest: string } {
  if (typeof call !== 'object' || call === null) return { tool: 'call', rest: String(call) }
  const rec = call as { tool?: unknown; arguments?: unknown; result?: unknown }
  const tool = typeof rec.tool === 'string' && rec.tool !== '' ? rec.tool : 'call'
  const args = rec.arguments
  const argText = typeof args === 'string' ? args : args === undefined ? '' : JSON.stringify(args)
  const result = typeof rec.result === 'string' ? rec.result : ''
  const clipped = result.length > 160 ? `${result.slice(0, 160)}…` : result
  const rest = [argText !== '' && argText !== '{}' ? argText : '', clipped].filter(Boolean).join(' — ')
  return { tool, rest }
}

/** How a journaled call failed, if it did: a FailureKind, or the word a newer agent wrote, which is
 *  kept raw and shown as unrecognised. */
export type CallFailure = string

/** A call as its record states it. failure is a kind, null (it did not fail) or absent (not
 *  recorded); exit_code and count are a number, null (not applicable) or absent (not recorded).
 *  Absent fields are read from the text only for a run recorded before they were journaled
 *  (runReadFrozen.ts). */
interface RecordedFields { failure?: unknown; result?: unknown; exit_code?: unknown; count?: unknown }
const fields = (call: unknown): RecordedFields => (typeof call === 'object' && call !== null ? call : {}) as RecordedFields

/** The call's failure kind; null when the record says it did not fail; undefined when it says
 *  nothing either way, which a reader shows as not recorded, never as done. */
export function callFailure(call: unknown): CallFailure | null | undefined {
  const { failure, result } = fields(call)
  return typeof failure === 'string' ? failure : failure === null ? null : failedKindIn(result)
}

/** A failed call's recorded owner; null when none is recorded or this build does not know it (no attribution). */
export function callOwner(call: unknown): FailureOwner | null {
  const owner = typeof call === 'object' && call !== null ? (call as { owner?: unknown }).owner : undefined
  return isFailureOwner(owner) ? owner : null
}

/** The exit code a shell tool's command reported: the call itself is ok, only the command it ran
 *  may have failed. Null when the record says none, or the call is not a shell call. */
export function exitCodeOf(call: unknown): number | null {
  const { exit_code, result } = fields(call)
  return typeof exit_code === 'number' ? exit_code : exit_code === null ? null : exitCodeIn(result)
}

/** How many rows the call returned, when the record says. */
export function countOf(call: unknown): number | undefined {
  const { count } = fields(call)
  return typeof count === 'number' ? count : undefined
}

/** What a run reads as: a step a person rejected ends it failed, which is a decision, not a fault. */
export const shownStatus = (run: Pick<WfRun, 'status' | 'rated_status'>): string => run.rated_status ?? run.status

/** The same for one step. */
export const shownPhaseStatus = (p: Pick<WfPhase, 'status' | 'approval_state'>): string =>
  p.status === 'failed' && p.approval_state === 'rejected' ? 'rejected' : p.status

export function runStatusColor(s: string): string {
  if (s === 'completed') return 'var(--ok)'
  if (s === 'rejected') return 'var(--tx-2)'
  if (s === 'failed' || s === 'cancelled') return 'var(--crit)'
  if (s === 'paused') return 'var(--high)'
  return 'var(--med)' // running
}

/** What one press of extend buys. Sent as a typed grant rather than as prose the run
 *  has to parse: `extend` with an empty note parsed to nothing, journaled a note saying
 *  so, and left the hunt parked at the ceiling it was asking to be let past. */
export type Grant = { iterations: number; cost_usd: number; wall_ms: number }
export const GRANTS: [string, Grant][] = [
  ['+3 turns', { iterations: 3, cost_usd: 0, wall_ms: 0 }],
  ['+$5', { iterations: 0, cost_usd: 5, wall_ms: 0 }],
  ['+30 min', { iterations: 0, cost_usd: 0, wall_ms: 30 * 60_000 }],
]

/** The grants worth offering: a run whose calls are not billed is never stopped by dollars. */
export const grantsFor = (unbilled: boolean) => (unbilled ? GRANTS.filter(([, grant]) => grant.cost_usd === 0) : GRANTS)

/** The one extend directive a parked hunt takes, from the run page or its case. */
export const extendRun = (runId: string, note: string, grant: Grant) => workflowApi.steer(runId, 'extend', note, { grant })

/** Moves whose name is not a word as written (services/agent/plugins/hunt/words.ts). */
const MOVE_WORD: Record<string, string> = { HANDOFF_IR: 'Hand off' }

/** A step's move as a word: `VALIDATE` → "Validate", `HANDOFF_IR` → "Hand off" (#2459). */
export function moveWord(action: string): string {
  if (MOVE_WORD[action]) return MOVE_WORD[action]
  const words = action.replace(/[_-]+/g, ' ').trim().toLowerCase()
  return words.charAt(0).toUpperCase() + words.slice(1)
}

const rec = (v: unknown): Record<string, unknown> => (typeof v === 'object' && v !== null ? (v as Record<string, unknown>) : {})
const num = (v: unknown): number | undefined => (typeof v === 'number' ? v : undefined)

/** An investigation's record on its projection (plugins/investigate/view.ts recordView),
 *  read into the hunt's view so History lays it out with the hunt's own tables. Null
 *  unless the projection carries `hypotheses`: a legacy lead ledger or compose has none. */
export function investigationOf(projection: unknown): HuntView | null {
  const p = rec(projection)
  if (!Array.isArray(p.hypotheses)) return null
  const hypotheses = p.hypotheses.map((raw): HuntStanding => {
    const h = rec(raw)
    return {
      hypothesis_id: str(h.hypothesis_id), statement: str(h.statement), status: str(h.status),
      resolution_reason: typeof h.resolution_reason === 'string' ? h.resolution_reason : null,
      ...(typeof h.provenance === 'string' ? { provenance: h.provenance } : {}),
      ...(num(h.supports) !== undefined ? { supports: num(h.supports) } : {}),
      ...(num(h.weakens) !== undefined ? { weakens: num(h.weakens) } : {}),
    }
  })
  const evidence = (Array.isArray(p.evidence) ? p.evidence : []).map((raw): HuntEvidence => {
    const e = rec(raw)
    return {
      evidence_id: str(e.evidence_id), iteration: num(e.iteration) ?? 0, source_system: str(e.source_system), summary: str(e.summary),
      is_gap: e.is_gap === true, gap_detail: typeof e.gap_detail === 'string' ? e.gap_detail : null,
      bears_on: (Array.isArray(e.bears_on) ? e.bears_on : []).map((b) => ({ hypothesis_id: str(rec(b).hypothesis_id), relation: str(rec(b).relation) })),
      ...(typeof e.captured_at === 'string' ? { captured_at: e.captured_at } : {}),
    }
  })
  const open_questions = (Array.isArray(p.open_questions) ? p.open_questions : []).map((raw): HuntQuestion => {
    const q = rec(raw)
    return { question_id: str(q.question_id), question: str(q.question), hypothesis_id: typeof q.hypothesis_id === 'string' ? q.hypothesis_id : null }
  })
  return {
    status: str(p.status), iteration: num(p.iterations) ?? 0, evidence_count: num(p.evidence_count) ?? evidence.length,
    hypotheses, evidence, open_questions, report: null,
  }
}

/** Copied from caseFold.ts answerText rather than imported, so History does not read
 *  through the case fold. A structured conclusion leads with its disposition. */
function answerText(answer: unknown, lead: boolean): string {
  if (typeof answer === 'string') return answer
  const o = rec(answer)
  if (typeof o.summary === 'string' && o.summary) return [lead && typeof o.disposition === 'string' ? moveWord(o.disposition) : '', o.summary].filter(Boolean).join(' — ')
  return ''
}

/** A v3 account's disposition is already the sentence the report prints. It is not
 *  a token, so it must not go through moveWord. The chip stays the head's. */
function v3Headline(projection: unknown): string | null {
  const head = rec(projection)
  if (head.engine !== 'rootcause-v3') return null
  if (typeof head.account !== 'object' || head.account === null || Array.isArray(head.account)) return null
  const sentence = rec(head.account).disposition
  return typeof sentence === 'string' && sentence.trim() ? sentence : null
}

/** What a run concluded, in one line: the head's disposition when it carries one
 *  (every projection's, #2451), and the kind's own headline: a hunt's account
 *  or report, an investigation's answer, a v3 account's disposition sentence,
 *  or a root cause's reason. */
export function verdictOf(d: WfRunDetail, rootCauseReason: string | null): { disposition: string | null; headline: string } {
  const head = rec(d.hunt ?? d.projection)
  const disposition = typeof head.disposition === 'string' && head.disposition ? moveWord(head.disposition) : null
  let headline = ''
  if (d.hunt) {
    const firstLine = (d.hunt.report_markdown ?? '').split('\n').map((line) => line.replace(/^#+\s*/, '').trim()).find(Boolean)
    headline = d.hunt.narrative?.summary || firstLine || ''
  } else {
    const sentence = v3Headline(d.projection)
    if (sentence) headline = sentence
    else if (rootCauseReason !== null) headline = rootCauseReason
    else if (Array.isArray(head.findings)) {
      // The answer leads with its own disposition only when the head does not say it.
      headline = answerText(rec(head.findings[0]).answer, disposition === null)
    }
  }
  return { disposition, headline }
}
