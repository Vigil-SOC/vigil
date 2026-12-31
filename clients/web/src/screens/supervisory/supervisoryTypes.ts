/** The functions the supervisory model watches in phase 1. */
export type SupervisedFunction = 'triage' | 'investigation' | 'response'

/** running: checks on schedule. on_hold: a related Medic incident is open, so it suggests nothing. off: not running on this install. unknown: no check has run yet, the last one is more than two intervals old, or the server could not read its own state. */
export type SupervisorState = 'running' | 'on_hold' | 'off' | 'unknown'

export interface SupervisorStatus {
  state: SupervisorState
  /** ISO times; null before the first check */
  last_check_at: string | null
  next_check_at: string | null
  history_days: number
  functions_watched: number
  /** Medic incidents open that hold a suggestion; 0 when none */
  medic_open_related: number
  /** Parts of the last check that failed: a check's name, `medic_hold`, `follow_up`, `auto_model` or `auto_procedure` */
  failed: string[]
}

/** One function's labelled examples against the floor. `state` is the server's read, never derived here. */
export interface FunctionEvidence {
  fn: SupervisedFunction
  state: 'ready' | 'waiting'
  labelled: number
  floor: number
  /** what a labelled example is, e.g. "closed cases" */
  unit: string
}

/** How a column's cells read: plain text, a fixed-width value, or an id that opens a case. */
export type EvidenceColumnKind = 'text' | 'mono' | 'case' | 'action'

export interface EvidenceCell {
  text: string
  /** an analyst found it was an attack */
  attack?: boolean
}

export interface EvidenceTable {
  title: string
  columns: { label: string; kind: EvidenceColumnKind }[]
  rows: EvidenceCell[][]
  /** e.g. "8 more · all from the last 30 days" */
  foot: string
}

/** One measure on the customer's history, as it is now and as it would have been. */
export interface ReplayRow {
  label: string
  now: string
  next: string
  effect: 'better' | 'worse' | 'same'
}

/** The measures a prediction may name and the follow-up counts. */
export type MeasureName = 'missed_attacks' | 'false_alarms' | 'cost_per_run' | 'time_per_run'

/** One measure a card predicts: counts as a rate of judged examples, cost and time as a mean. */
export interface PredictedMeasure {
  measure: MeasureName
  now: number
  predicted: number
  examples_now: number
  examples: number
}

/** A measure the follow-up counted before and after an apply; counts carry their labelled totals. */
export interface MeasuredValue {
  before: number
  after: number
  before_labelled?: number
  after_labelled?: number
}

/** What the follow-up measured after an apply. `held` only when the suggestion predicted. */
export interface ApplyResult {
  verdict: 'better' | 'worse' | 'no_clear_change' | 'not_enough'
  measures: Partial<Record<MeasureName, MeasuredValue>>
  held?: 'held' | 'missed' | 'not_enough'
  /** Medic llm incidents opened after a model change */
  incidents?: number
}

/** What an apply was made under. */
export interface ApplyContext {
  version: string
  model: string | null
  model_unread?: boolean
}

/** A history row of the same setting, with who acted and what its suggestion predicted. Newest first from the server. */
export interface Attempt extends HistoryEntry {
  actor: string
  prediction: PredictedMeasure[] | null
  no_prediction: string | null
}

/** A card's prediction, or null with the reason in words. */
interface Predicts {
  prediction: PredictedMeasure[] | null
  no_prediction: string | null
}

export interface Suggestion extends Predicts {
  id: string
  fn: SupervisedFunction
  /** "Raise", "Lower", "Turn on" … */
  verb: string
  key: string
  from: string
  to: string
  widens_autonomy: boolean
  suggested_at: string
  /** when its check last found it; null on rows from before the record */
  found_at: string | null
  check_name: string | null
  attempts: Attempt[]
  why: string
  /** e.g. "71 decisions · 30 days" */
  evidence: string
  /** e.g. "11 fewer wrong proposals" */
  replay: string
  /** the 30-case eval; investigation suggestions only, null elsewhere */
  check: { passed: boolean; text: string } | null
  plain_words: string
  table: EvidenceTable
  replay_title: string
  replay_rows: ReplayRow[]
  /** whether Vigil can change the value itself; `reason` says why not */
  apply: { possible: boolean; reason?: string }
  /** the model id its check counted under; absent on older cards */
  model?: string | null
}

/** A suggestion that waits while a related Medic incident is open. */
export interface HeldSuggestion {
  id: string
  fn: SupervisedFunction
  verb: string
  key: string
  from: string
  to: string
  incident: { id: string; title: string; firing_since: string }
}

/** The same change read worse and was undone: shown, never applied or dismissed, until the Vigil version or the function's model differs. */
export interface HeldBackSuggestion extends Predicts {
  id: string
  fn: SupervisedFunction
  verb: string
  key: string
  from: string
  to: string
  check_name: string | null
  found_at: string | null
  why: string
  /** the apply that read worse; null when its history row is gone */
  attempt: Attempt | null
  held_because: string
  releases: string
  /** includes `attempt` */
  attempts: Attempt[]
}

/** A check's followed-up predictions, counted apart; a check that has never predicted carries no counts. */
export type TrackRecord =
  | { check: string; makes_predictions: true; held: number; missed: number; not_enough: number }
  | { check: string; makes_predictions: false }

export interface FailureReason {
  reason: string
  count: number
  note: string | null
}

export interface HistoryEntry {
  id: string
  at: string
  key: string
  from: string
  to: string
  outcome: 'applied' | 'dismissed' | 'undone'
  /** applied: what changed since; dismissed: the reason given; '' when there is nothing yet */
  note: string
  /** applied only: whether results improved after */
  improved?: boolean | null
  /** applied here and can still be put back */
  undoable?: boolean
  /** Vigil made this change itself (automatic model changes) */
  by_vigil?: boolean
  /** with by_vigil: the card's reason */
  why?: string
  /** applied only; null on rows from before the record */
  context?: ApplyContext | null
  /** applied only; null until followed up, and on rows from before the record */
  result?: ApplyResult | null
  /** an apply still in force on a covered key: the model it was judged under */
  judged_under?: { model: string | null; verdict: ApplyResult['verdict'] | null }
  /** with judged_under: how it stands under the model in force now */
  under_current?: UnderCurrent
}

/** current: the model has not changed; not_yet: its check has not counted the floor under it;
 *  new_suggestion: it has, and suggests another value; holds: it has, and suggests nothing else. */
export interface UnderCurrent {
  check: string
  model: string | null
  state: 'current' | 'not_yet' | 'new_suggestion' | 'holds'
  counted?: number
  floor?: number | null
  suggestion_id?: string
  from?: string
  to?: string
}

/** A covered check's last count under the function's model in force. `state` is the server's read. */
export interface Coverage {
  check: string
  fn: SupervisedFunction
  /** null: no model resolves for the function, so nothing counts */
  model: string | null
  counted: number
  floor: number
  /** evidence under another model, or none, that was not counted */
  left_out: number
  at: string
  /** per workflow or agent where the floor is per subject; enough when one reaches it */
  subjects?: Record<string, { counted: number }>
  state: 'enough' | 'not_enough'
}

export interface CurrentSetting {
  key: string
  value: string
  /** where the value comes from */
  source: 'env' | 'database' | 'default' | 'INTENT.md'
  /** whether Vigil can change it itself; `reason` says why not, or why only one way */
  change: { possible: boolean; reason?: string }
}

export interface LearnsFrom {
  label: string
  count: number
}

export const DISMISS_REASONS = ['Too risky', 'Evidence looks wrong', 'Not now', 'Already handled'] as const
export type DismissReason = (typeof DISMISS_REASONS)[number]

/** Everything the page reads, in one response. */
export interface SupervisoryRead {
  status: SupervisorStatus
  functions: FunctionEvidence[]
  suggestions: Suggestion[]
  held: HeldSuggestion[]
  held_back: HeldBackSuggestion[]
  track_record: TrackRecord[]
  /** null: not measured yet; an empty `items` was measured and found nothing */
  failures: { days: number; items: FailureReason[] } | null
  history: HistoryEntry[]
  /** null: not measured yet; empty was measured and found nothing */
  settings: CurrentSetting[] | null
  learns_from: { days: number; items: LearnsFrom[] }
  /** older servers send none */
  coverage?: Coverage[]
}

/** One tool of a workflow in the tool record (GET /supervisory/tool-record). */
export interface ToolRow {
  /** a compose run's phase id; null for every other kind */
  phase: string | null
  tool: string
  /** the capability its binding answers, else the tool itself */
  need: string
  /** runs whose own frames offered it */
  held: number
  calls: number
  failed: number
  /** served calls the review cited; null for a kind that writes no review.cited */
  cited: number | null
  median_ms: number | null
}

/** Calls of turns 1–early_turns by tool and opening entity kind (null: no kind). */
export interface EarlyLookup {
  tool: string
  entity_kind: string | null
  calls: number
  runs: number
}

/** A compose Phase's procedure standing, worked out when read (#7755). */
export interface PhaseStanding {
  state: 'promoted' | 'suggested' | 'demoted' | 'not_judged' | 'none'
  /** not_judged: why */
  reason?: string
  by?: string | null
  at?: string | null
  /** promoted or demoted; null when it can't be counted, never 0 in its place */
  promoted_runs?: number | null
  hand_backs?: number | null
  /** the agent's own calls per run, before the promotion and during it */
  calls_before?: number | null
  calls_after?: number | null
  no_other_call?: number | null
}

export interface WorkflowTools {
  workflow_id: string
  name: string
  kind: string
  runs: number
  tools: ToolRow[]
  early: EarlyLookup[]
  /** compose only: per Phase id; `*` stands for every other Phase the check read */
  standings?: Record<string, PhaseStanding>
}

export interface ToolRecord {
  days: number
  early_turns: number
  workflows: WorkflowTools[]
}
