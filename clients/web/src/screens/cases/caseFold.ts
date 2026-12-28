// What the case page reads off GET /workflows/runs/{id}. Hunt-like runs arrive
// under `hunt`; every other kind arrives under `projection`.
import { sourceBadge } from '../../config/sourceBadges'
import { GAP_PROVENANCE, isFailureOwner, isHypothesisStatus, type FailureOwner, RUN_STATUSES, RUN_STATUS_PROPS, type HypothesisStatus } from '../../shared/sharedFacts.generated'
import { endingNote, runEnding, type RunEnding } from '../../shared/runEnding'
import { stopCauseOf, type StopRead } from '../../shared/stopCause'
import type { Phase } from './useCases'
import { headingsToH3, withoutHeader } from '../../shared/reportMarkdown'

export interface CallRow {
  question: string
  tool: string
  result_length: number
  /** Null when nothing priced it: shown as not recorded, never as $0. */
  cost_usd: number | null
  duration_ms?: number
  iteration?: number
  /** The call's ref, opened whole at /workflows/runs/{id}/calls/{ref}. */
  ref?: string
  /** The query text it sent, when the run carries it. */
  query?: string
  /** Rows the result said it held. */
  rows?: number
  /** served, visibility_gap or defect. */
  class?: string
  /** The turn's words before its calls, shared by every call of that turn. */
  thought?: string
  /** What a reasoning model reasoned on that turn, as its ledger kept it. Shown, never sent back. */
  reasoning?: string
  /** The kind a failed call reported: timeout, unavailable, refused... Null when it did not
   *  fail; absent when the record says neither (not recorded). */
  failed?: string | null
  /** The exit code a shell call's command reported, when it says one. */
  exit_code?: number
  /** A failed call's owner, only where the ledger recorded one: absent means no attribution. */
  owner?: FailureOwner
  /** The source a failed call was tried against, when it resolved to one. */
  source_system?: string
  /** The tool in words, as the server names it ("Looked up in threat intel"). */
  tool_words: string
}

/** A call's tool as a reader sees it: the server's words, or its name in words on a run that predates them. */
export function toolShown(call: Pick<CallRow, 'tool' | 'tool_words'>): string {
  return call.tool_words || call.tool.replace(/_/g, ' ')
}

/** The kinds a recall key is written with ("domain:cdn-invoicesync.net"); a reader is shown the value alone. */
const ENTITY_KIND = /^(?:host|user|ip|domain|hash|email|url|file|process|account|arn|aws_key|gcp_resource|azure_resource|workload):(?=\S)/

/** An entity as the case shows it: the value without its kind (#2459). */
export function entityShown(key: string): string {
  return key.replace(ENTITY_KIND, '')
}

/** One lead move, newest first in `moves`. Lead decisions carry no time or iteration. */
interface MoveRow {
  doing: string
  worker: string
  at: string | null
  iteration: number | null
}

export interface HypothesisRow {
  hypothesis_id: string
  statement: string
  status: string
  supports: number
  weakens: number
  /** Over every evidence row, like supports and weakens; null from a server that does not count it. */
  neither: number | null
  resolution_reason: string | null
  provenance: string
  /** Subjects the start named that no entity could be read from, with why; absent when none, and on older runs. */
  refused?: { key: string; reason: string }[]
  /** Every subject was refused: still on the board, never hunted. */
  unhunted?: boolean
}

/**
 * What a row that read no system is, named for what it is rather than by the hunt's role words
 * (#2458): the critic's rebuttal, the deployment's own gap, an operator's declared gap, a query
 * that could not run.
 */
const NOT_A_SYSTEM: Record<string, string> = {
  critic: 'Reviewer',
  deployment: 'Not connected',
  operator: 'You',
  dispatcher: 'Not answered',
}

/** The system an evidence row's rows came from, as the board names it; the hunt's domain word only when none is known. One reading for the trail and the citation chips. */
export function evidenceSource(row: Pick<EvidenceRow, 'origins' | 'source_system'> & { is_gap?: boolean }): string {
  if (row.origins.length > 0) return row.origins.map((one) => sourceBadge(one).label).join(', ')
  const named = NOT_A_SYSTEM[row.source_system]
  if (named) return named
  // a query the hunt recorded as failed read nothing, whatever domain it was meant for
  return row.is_gap ? NOT_A_SYSTEM.dispatcher : row.source_system
}

export interface GapSource {
  server: string
  name: string
}

function gapSourceOf(raw: unknown): GapSource | null {
  const o = raw as Partial<GapSource> | null
  return o && typeof o.server === 'string' && o.server && typeof o.name === 'string' && o.name ? { server: o.server, name: o.name } : null
}

/** Integrations, opened on one server's row when the gap names one. */
export const integrationsHref = (source: GapSource | null) =>
  `/settings?section=integrations${source ? `&server=${encodeURIComponent(source.server)}` : ''}`

interface EvidenceRow {
  evidence_id: string
  iteration: number
  source_system: string
  summary: string
  is_gap: boolean
  gap_detail: string | null
  /** The enabled integration a deployment gap's tool should have come from; null when none was. */
  gap_source: GapSource | null
  /** Stamped by the API on non-gap hunt rows; a display label, as configured now. */
  source_tier: string | null
  /** The systems its rows came from (a cited alert's data_source, or the integration that answered); empty when none is known. */
  origins: string[]
  bears_on: { hypothesis_id: string; relation: string }[]
  /** worker, a gap provenance (GAP_PROVENANCES), null_check... */
  provenance: string
  /** When the row was captured, as the server stamped it; "" when the view carries none. */
  captured_at: string
}

interface LeadGapRow {
  dispatch_id: string
  agent_id: string
  failure_reason: string | null
  query_intent?: string
}

/** Where a recalled row came from: the investigation that concluded it. */
export interface RecallProvenance {
  kind: string
  id: string
  concludedAt: string
  /** Reached only through an Entity Link (#6582): the linked key and who states the link. */
  via?: { key: string; linkedKey: string; source: string }
}

export interface RecalledSighting extends RecallProvenance {
  entity: string
  source: string
  hits: number | null
}

export interface RecalledVerdict extends RecallProvenance {
  outcome: string
  statement: string
}

/** A Declared Gap from a prior investigation, not this run's Visibility Gap. */
export interface RecalledGap extends RecallProvenance {
  disposition: string
  statement: string
}

/** What an analyst told the agents about one entity; `id` is the note's id. */
export interface RecalledNote extends RecallProvenance {
  entity: string
  statement: string
  writtenBy: string
}

/** A verdict on another entity sharing a queried key's declared role and zone (#6037). */
export interface RecalledPeer extends RecalledVerdict {
  peerKeys: string[]
  role: string
  zone: string
  count: number
}

interface RecallView {
  keys: string[]
  notes: RecalledNote[]
  gaps: RecalledGap[]
  sightings: RecalledSighting[]
  verdicts: RecalledVerdict[]
  peers: RecalledPeer[]
  /** Why there are no peers: no site declared, or one that could not be read; null otherwise. */
  peerSite: 'none' | 'unreadable' | null
  /** The entity links could not be read, so only the asked keys were. */
  linksUnreadable: boolean
  unavailable: string | null
}

/** What the run row itself says, beside the fold of its ledger. */
export interface RunMeta {
  status: string
  error: string
  reason: string
  /** The hunt's own status (`parked`, ...); empty for a run that is not a hunt. */
  huntStatus: string
  stopCause: StopRead | null
  /** How it ended: the record's terminal when the ledger has one, else the row's own columns; null while it has not ended. */
  ending: RunEnding | null
  /** The run's own name, for its moves that name no worker: the workflow's, else its kind's. */
  agent: string
}

/** The question a run is stopped on, as the run itself holds it. */
export interface OpenCheckpointRow {
  checkpoint_id: string
  checkpoint_class: string
  question: string
  raised_at: string
  /** A hypothesis approval's explanations, with where each came from where the run recorded it. */
  hypotheses: { hypothesis_id: string; statement: string; provenance: string }[]
}

export interface OpenQuestionRow {
  question_id: string
  question: string
}

interface HuntFold {
  kind: 'hunt'
  run: RunMeta
  /** What the model reasoned on the turn that answered: '' when it returned none, null before a conclusion. */
  answerReasoning: string | null
  iteration: number
  openCheckpoint: OpenCheckpointRow | null
  /** Leads the hunt opened and has not closed. */
  openQuestions: OpenQuestionRow[]
  doing: string
  worker: string
  moves: MoveRow[]
  hypotheses: HypothesisRow[]
  evidence: EvidenceRow[]
  evidenceCount: number
  /** Every deployment and operator gap, shipped outside the newest-first evidence window. */
  declaredGaps: EvidenceRow[]
  /** Always empty: join_evidence is not offered on a hunt's record. */
  joins: JoinRow[]
  calls: CallRow[]
  recall: RecallView | null
  outcome: string | null
  reason: string
  /** The narrator's account as projected (steps already strings); null when none was written. */
  narrative: { summary: string; whatHappened: string; nextSteps: string[] } | null
  /** The generated report, metadata header included; '' when the projection carries none. */
  reportMarkdown: string
  costUsd: number | null
  /** What this run was granted, extensions included; null when the run row carries no budgets. */
  maxCostUsd: number | null
  /** The word the run concluded on, as held by the reviewer guard; null when it said none. */
  disposition: string | null
}

/** Two evidence rows the run joined on a key both hold, checked when filed; cited when the verdict cites both. */
export interface JoinRow {
  left_ref: string
  right_ref: string
  key: string
  value: string
  cited: boolean
}

/** What a run's record holds: the explanations it weighed, the rows linked to them, the questions left open. */
export interface RunRecord {
  hypotheses: HypothesisRow[]
  evidence: EvidenceRow[]
  evidenceCount: number
  openQuestions: OpenQuestionRow[]
  /** An investigation's joins (#5563); empty for a hunt. */
  joins: JoinRow[]
}

/** A dismissal the reviewer guard held for a person: what the run asked for, what it ends on, and why. */
export interface HeldRow {
  field: string
  asked: string
  final: string
  reason: string
}

/** One rule guide question as the kernel judged it: answered only when a ref it cites is a served result the run holds. */
export interface GuideRow {
  question: string
  answered: boolean
  refs: string[]
  open_because?: string
}

/** One conclusion gap as the kernel evaluated it: tried when a ref names a non-local call of this run; plain on older ledgers. */
export interface ConclusionGapRow {
  question: string
  tried: boolean
  refs: string[]
  open_because?: string
  plain?: true
}

interface LeadFold {
  kind: 'lead'
  /** The kernel's verdict on each rule guide question; null on a run whose conclusion carries no guide. */
  guide: GuideRow[] | null
  /** The kernel's verdict on each conclusion gap; null when the conclusion carries no gaps. */
  conclusionGaps: ConclusionGapRow[] | null
  /** As a hunt's: the answering turn's reasoning, '' for none, null before a conclusion. */
  answerReasoning: string | null
  /** A kernel investigation's record; null for a run that keeps none. */
  record: RunRecord | null
  held: HeldRow | null
  run: RunMeta
  iterations: number
  doing: string
  worker: string
  moves: MoveRow[]
  findings: { agent_id: string; answer: string }[]
  /** The steps the conclusion lists for a reader to take, most important first; empty when it lists none. */
  nextSteps: string[]
  calls: CallRow[]
  gaps: LeadGapRow[]
  recall: RecallView | null
  outcome: string | null
  reason: string
  costUsd: number | null
  /** What this run was granted; null when the projection carries no positive cap. */
  maxCostUsd: number | null
  /** The word the run concluded on, as held by the reviewer guard; null when it said none. */
  disposition: string | null
}

/** One link of a root-cause chain as the projection serves it; `cause_id` names the earlier step. */
export interface ChainStep {
  step_id: string
  event: string
  who: string
  at: string
  link: string
  cause_id: string | null
  origin: boolean
  proven: boolean
}

/** One account the root-cause report named (`AccountRow` in services/agent plugins/rootcause/v3/report.ts). */
export interface AccountRow {
  name: string
  role: 'attacker' | 'victim' | 'legitimate'
  usedBy?: string[]
  seenAs?: string[]
}

/** A run whose chain stays on Watch a run (root cause): its head and chain. The row fields stay empty so every reader shows nothing for it. */
interface HeadFold {
  kind: 'head'
  run: RunMeta
  openCheckpoint: OpenCheckpointRow | null
  outcome: string | null
  reason: string
  costUsd: number | null
  maxCostUsd: number | null
  /** The word the run concluded on, as held by the reviewer guard; null when it said none. */
  disposition: string | null
  /** The recorded chain in projection order; empty when absent. */
  steps: ChainStep[]
  proven: number
  /** The accounts the report named, in projection order; empty when absent. */
  accounts: AccountRow[]
  doing: ''
  worker: ''
  moves: MoveRow[]
  calls: CallRow[]
  recall: null
}

export type RunFold = HuntFold | LeadFold | HeadFold

export type RecordChip = 'memory' | 'human' | 'system' | 'agent'

const HONEST = 'This workflow does not test explanations yet.'

export function honestLine(): string {
  return HONEST
}

/** A status the word is fixed by; null when it reads off the bearing. One entry per status in
 *  services/agent/contracts/facts.json: a status added there fails the typecheck until it has one. */
const STATUS_WORD: Record<HypothesisStatus, 'proven' | 'set aside' | 'ruled out' | null> = {
  active: null,
  proven: 'proven',
  handed_off: 'proven',
  disproven: 'ruled out',
  parked: 'set aside',
  inconclusive: null,
}

/** The design's word for a hypothesis: forming, standing, weakened, set aside, ruled out or proven, never a ledger status.
 *  A hand-off is proven with a next step; an abandoned (parked) explanation is set aside, a disproven one ruled out;
 *  one the hunt ended on unresolved (inconclusive) still reads off its bearing, since unresolved is not cleared. A status this
 *  build does not know, from a newer agent, reads as unrecognised with its raw word, never as a standing. */
export function explanationWord(status: string, supports: number, weakens: number, unhunted = false): string {
  // Every subject was refused: the claim stays active but was never looked at, so no bearing is read off it.
  if (unhunted) return 'not hunted'
  if (status !== '' && !isHypothesisStatus(status)) return `unrecognised (${status.length > 40 ? `${status.slice(0, 40)}…` : status})`
  const fixed = isHypothesisStatus(status) ? STATUS_WORD[status] : null
  if (fixed) return fixed
  if (weakens > 0) return 'weakened'
  if (supports > 0) return 'standing'
  return 'forming'
}

// Tone per explanationWord(), from the WorkflowRun and CaseDetail boards; a hypothesis is never poor or crit.
export const EXPLANATION_TONE: Record<string, 'good' | 'fair' | 'ac' | 'muted'> = {
  proven: 'good',
  standing: 'good',
  weakened: 'fair',
  forming: 'ac',
  'set aside': 'muted',
  'ruled out': 'muted',
}

/** The colour an explanationWord() is drawn in. */
export function explanationColor(word: string): string {
  const tone = EXPLANATION_TONE[word] ?? 'muted'
  return tone === 'muted' ? 'var(--tx3)' : `var(--${tone})`
}

/** "handed_off" → "Handed off". */
export function wordDisplay(word: string): string {
  const text = word.replace(/_/g, ' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

// The kernel hunt's moves (services/agent plugins/hunt/words.ts) come after the controller's.
const HUNT_ACTIONS = ['INVESTIGATE', 'EXPAND', 'PIVOT', 'DEEPEN', 'ABANDON', 'VALIDATE', 'CHECKPOINT', 'CONCLUDE', 'HANDOFF_IR', 'STALLED', 'RECORD', 'LINK', 'PROPOSE', 'QUERY', 'QUESTION', 'READ'] as const
type HuntAction = (typeof HUNT_ACTIONS)[number]

function isHuntAction(token: string): token is HuntAction {
  return (HUNT_ACTIONS as readonly string[]).includes(token)
}

/** A lead's decision action in plain words; an unknown token reads as a sentence, never the raw enum. */
export function actionWords(token: string): string {
  if (!isHuntAction(token)) return wordDisplay(token.toLowerCase())
  switch (token) {
    case 'INVESTIGATE':
      return 'Look into a new lead'
    case 'EXPAND':
      return 'Widen the search'
    case 'PIVOT':
      return 'Switch to a different angle'
    case 'DEEPEN':
      return 'Dig deeper into the same lead'
    case 'ABANDON':
      return 'Set an explanation aside'
    case 'VALIDATE':
      return 'Check an explanation against the evidence'
    case 'CHECKPOINT':
      return 'Stop to ask you'
    case 'CONCLUDE':
      return 'Wrap up and report'
    // The label core/workflows/hunt_preflight.py gives HANDOFF_IR.
    case 'HANDOFF_IR':
      return 'Start incident response on a proven explanation'
    case 'STALLED':
      return 'Stalled, no decision made'
    case 'RECORD':
      return 'Record evidence'
    case 'LINK':
      return 'Weigh evidence against the explanations'
    case 'PROPOSE':
      return 'Propose an explanation'
    case 'QUERY':
      return 'Query the estate'
    case 'QUESTION':
      return 'Open or close a lead'
    case 'READ':
      return 'Read the board'
    default: {
      const unhandled: never = token
      return unhandled
    }
  }
}

const ADDED_BY: Record<string, string> = {
  hunt_spec: 'the hunt definition',
  operator: 'you',
  base_rate: 'the base rate',
  [GAP_PROVENANCE.deployment_gap]: 'the deployment-gap check',
}

/** "Added by" words for a hypothesis provenance; the raw token when unknown, '' when absent. */
export function addedBy(provenance: string): string {
  return ADDED_BY[provenance] ?? provenance
}

/** How many more evidence rows each "Show older" asks the server for; it lists 50 by default. */
export const EVIDENCE_PAGE = 50

export type Stance = 'supports' | 'weakens' | 'neither'

export const STANCE_WORD: Record<Stance, string> = { supports: 'Supports', weakens: 'Goes against', neither: 'Neither' }

export const TIER_WORD: Record<string, string> = { telemetry: 'Telemetry', feed: 'Feed', not_evidence: 'Not counted' }

/** The word for one link's relation; an unknown relation shows as written. */
export function relationWord(relation: string): string {
  return relation === 'supports' || relation === 'weakens' || relation === 'neither' ? STANCE_WORD[relation] : relation
}

/** A row bears on several explanations; it is counted once, by its link to this one (neither when it has none). */
export function stanceOn(row: EvidenceRow, hypothesisId: string | undefined): Stance {
  const relation = row.bears_on.find((link) => link.hypothesis_id === hypothesisId)?.relation
  return relation === 'supports' || relation === 'weakens' ? relation : 'neither'
}

/**
 * The explanation the hunt was opened to test: the caller's own, else the definition's. The base rate
 * and the deployment-gap check are never it, however they rank.
 */
export function huntHypothesis(fold: HuntFold): HypothesisRow | null {
  const own = (provenance: string) => fold.hypotheses.find((h) => h.provenance === provenance)
  return own('operator') ?? own('hunt_spec') ?? null
}

/** Totals over every row the run holds, not the slice listed, each row once; critic rows are listed but not counted. Null when there is no explanation to read against. */
export function stanceTotals(fold: HuntFold, hypothesisId = huntHypothesis(fold)?.hypothesis_id): Record<Stance, number> | null {
  const h = fold.hypotheses.find((x) => x.hypothesis_id === hypothesisId)
  if (!h) return null
  return { supports: h.supports, weakens: h.weakens, neither: h.neither ?? Math.max(0, fold.evidenceCount - h.supports - h.weakens) }
}

/** Who made the move at this iteration; null when it fell outside the capped list. */
export function workerAt(fold: HuntFold, iteration: number): string | null {
  return fold.moves.find((move) => move.iteration === iteration)?.worker || null
}

/**
 * Who wrote a record row. A case activity is typed by its own activity_type, never as the run-event
 * kind it may share a name with: runs, their proposals (filed or refused) and findings are the agent's, a merge or a
 * repeated request the system's, the rest (approvals included) an analyst's. An audit trail row's kind is the server's word for its actor's principal.
 */
export function recordChip(kind: string, source = 'run'): RecordChip {
  if (source === 'audit_trail') return kind === 'human' || kind === 'system' ? kind : 'agent'
  if (source === 'case_activities') {
    if (kind.startsWith('agent_run_') || kind === 'finding_added' || kind === 'actions_proposed' || kind === 'proposal_rejected') return 'agent'
    return kind === 'case_merged' || kind === 'alert_added' || kind === 'request_not_run' || kind === 'action_already_requested' ? 'system' : 'human'
  }
  switch (kind) {
    case 'recall':
      return 'memory'
    case 'resolution':
    case 'directive':
    case 'case_audit_logs':
      return 'human'
    case 'policy':
    case 'run':
    case 'spend':
    case 'resumed':
    case 'unread':
      return 'system'
    default:
      return 'agent'
  }
}

function num(value: unknown): number | null {
  return typeof value === 'number' ? value : null
}

function str(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function answerText(answer: unknown): string {
  if (typeof answer === 'string') return answer
  if (answer == null) return ''
  // A structured conclusion leads with its disposition, which a clamped JSON line would cut off.
  const o = answer as Record<string, unknown>
  if (typeof o.summary === 'string' && o.summary) return [typeof o.disposition === 'string' ? wordDisplay(o.disposition) : '', o.summary].filter(Boolean).join(' — ')
  try {
    return JSON.stringify(answer)
  } catch {
    return ''
  }
}

// The conclusion's next_steps, which answerText flattens away; only strings count.
function nextStepsOf(answer: unknown): string[] {
  const steps = answer && typeof answer === 'object' ? (answer as Record<string, unknown>).next_steps : null
  return Array.isArray(steps) ? steps.filter((one): one is string => typeof one === 'string' && one.trim() !== '') : []
}

/** The kernel conclusion's reasoning (#5664); null on a run with no kernel conclusion. */
function answerReasoningOf(raw: Record<string, unknown>): string | null {
  const kernel = raw.kernel && typeof raw.kernel === 'object' ? (raw.kernel as Record<string, unknown>) : null
  const conclusion = kernel?.conclusion && typeof kernel.conclusion === 'object' ? (kernel.conclusion as Record<string, unknown>) : null
  if (conclusion === null) return null
  return typeof conclusion.reasoning === 'string' ? conclusion.reasoning : ''
}

/** The projection's guide verdicts, as the kernel gave them; the console does not judge them again. */
function guideOf(raw: unknown): GuideRow[] | null {
  if (!Array.isArray(raw)) return null
  return raw.flatMap((item) => {
    if (!item || typeof item !== 'object') return []
    const o = item as Record<string, unknown>
    return [{
      question: str(o.question),
      answered: o.answered === true,
      refs: Array.isArray(o.refs) ? o.refs.filter((ref): ref is string => typeof ref === 'string') : [],
      ...(typeof o.open_because === 'string' && o.open_because ? { open_because: o.open_because } : {}),
    }]
  })
}

/** The projection's conclusion gaps, as the kernel evaluated them; handles both structured items and legacy plain strings. */
function conclusionGapsOf(raw: unknown): ConclusionGapRow[] | null {
  if (!Array.isArray(raw)) return null
  return raw.flatMap((item) => {
    if (typeof item === 'string') {
      const question = item.trim()
      return question ? [{ question, tried: false, refs: [], plain: true as const }] : []
    }
    if (!item || typeof item !== 'object' || Array.isArray(item)) return []
    const o = item as Record<string, unknown>
    const why = typeof o.open_because === 'string' ? o.open_because.trim() : ''
    const refs = Array.isArray(o.refs) ? [...new Set(o.refs.filter((ref): ref is string => typeof ref === 'string'))] : []
    return [{
      question: str(o.question),
      tried: o.tried === true,
      refs,
      ...(why ? { open_because: why } : {}),
      ...(o.plain === true ? { plain: true as const } : {}),
    }]
  })
}

function callsOf(raw: unknown): CallRow[] {
  if (!Array.isArray(raw)) return []
  return raw.flatMap((item) => {
    if (!item || typeof item !== 'object') return []
    const o = item as Record<string, unknown>
    return [{
      question: str(o.question),
      tool: str(o.tool),
      tool_words: str(o.tool_words),
      result_length: num(o.result_length) ?? 0,
      cost_usd: num(o.cost_usd),
      ...(typeof o.duration_ms === 'number' ? { duration_ms: o.duration_ms } : {}),
      ...(typeof o.iteration === 'number' ? { iteration: o.iteration } : {}),
      ...(typeof o.ref === 'string' ? { ref: o.ref } : {}),
      ...(typeof o.query === 'string' ? { query: o.query } : {}),
      ...(typeof o.rows === 'number' ? { rows: o.rows } : {}),
      ...(typeof o.class === 'string' ? { class: o.class } : {}),
      ...(typeof o.thought === 'string' ? { thought: o.thought } : {}),
      ...(typeof o.reasoning === 'string' && o.reasoning !== '' ? { reasoning: o.reasoning } : {}),
      ...(typeof o.failed === 'string' || o.failed === null ? { failed: o.failed } : {}),
      ...(typeof o.exit_code === 'number' ? { exit_code: o.exit_code } : {}),
      // an owner this build does not know is dropped: no attribution rather than a wrong one
      ...(isFailureOwner(o.owner) ? { owner: o.owner } : {}),
      ...(typeof o.source_system === 'string' && o.source_system ? { source_system: o.source_system } : {}),
    }]
  })
}

function provenanceOf(o: Record<string, unknown>): RecallProvenance {
  const via = o.via && typeof o.via === 'object' ? (o.via as Record<string, unknown>) : null
  return {
    kind: str(o.investigation_kind),
    id: str(o.investigation_id),
    concludedAt: str(o.concluded_at),
    // A ledger journaled before links has no via: a direct row.
    ...(via && str(via.linked_key) ? { via: { key: str(via.key), linkedKey: str(via.linked_key), source: str(via.source) } } : {}),
  }
}

/** Rows of one recalled kind; a bare string is a statement with no provenance. */
function rowsOf<T>(raw: unknown, read: (o: Record<string, unknown>) => T | null): T[] {
  if (!Array.isArray(raw)) return []
  return raw.flatMap((item) => {
    const o = typeof item === 'string' ? { statement: item } : item
    if (!o || typeof o !== 'object') return []
    const row = read(o as Record<string, unknown>)
    return row ? [row] : []
  })
}

function recallOf(raw: unknown): RecallView | null {
  if (!raw || typeof raw !== 'object') return null
  const o = raw as Record<string, unknown>
  const keys = Array.isArray(o.keys) ? o.keys.flatMap((key) => (typeof key === 'string' ? [key] : [])) : []
  const gaps = rowsOf(o.gaps, (r) => (str(r.statement) ? { ...provenanceOf(r), disposition: str(r.disposition), statement: str(r.statement) } : null))
  const sightings = rowsOf(o.sightings, (r) =>
    str(r.entity_key) ? { ...provenanceOf(r), entity: str(r.entity_key), source: str(r.source_system), hits: num(r.hit_count) } : null,
  )
  // A ledger journaled before notes has no key: none.
  const notes = rowsOf(o.notes, (r) =>
    str(r.statement) ? { ...provenanceOf(r), entity: str(r.entity_key), statement: str(r.statement), writtenBy: str(r.written_by) } : null,
  )
  const verdicts = rowsOf(o.verdicts, (r) => (str(r.statement) ? { ...provenanceOf(r), outcome: str(r.outcome), statement: str(r.statement) } : null))
  // A ledger journaled before peer history has no key: none.
  const peerSection = o.peers && typeof o.peers === 'object' ? (o.peers as Record<string, unknown>) : {}
  const peers = rowsOf(peerSection.verdicts, (r) =>
    str(r.statement)
      ? {
          ...provenanceOf(r),
          outcome: str(r.outcome),
          statement: str(r.statement),
          peerKeys: Array.isArray(r.peer_keys) ? r.peer_keys.flatMap((k) => (typeof k === 'string' ? [k] : [])) : [],
          role: str(r.role),
          zone: str(r.zone),
          count: num(r.count) ?? 1,
        }
      : null,
  )
  const peerSite = peerSection.site === 'none' || peerSection.site === 'unreadable' ? peerSection.site : null
  const linksUnreadable = !!o.links && typeof o.links === 'object' && (o.links as Record<string, unknown>).condition === 'unreadable'
  const unavailable = typeof o.unavailable === 'string' ? o.unavailable : null
  // A journaled empty result is known-to-be-none. An absent payload is not a recall.
  if (unavailable === null && !Array.isArray(o.keys)) return null
  return { keys, notes, gaps, sightings, verdicts, peers, peerSite, linksUnreadable, unavailable }
}

function checkpointOf(raw: unknown): OpenCheckpointRow | null {
  if (!raw || typeof raw !== 'object') return null
  const o = raw as Record<string, unknown>
  if (!str(o.checkpoint_id)) return null
  const context = o.context && typeof o.context === 'object' ? (o.context as Record<string, unknown>) : {}
  const hypotheses = Array.isArray(context.hypotheses)
    ? context.hypotheses.flatMap((item) => {
        if (!item || typeof item !== 'object') return []
        const h = item as Record<string, unknown>
        return str(h.statement) ? [{ hypothesis_id: str(h.hypothesis_id), statement: str(h.statement), provenance: str(h.provenance) }] : []
      })
    : []
  return { checkpoint_id: str(o.checkpoint_id), checkpoint_class: str(o.checkpoint_class), question: str(o.question), raised_at: str(o.raised_at), hypotheses }
}

/** Evidence rows as a projection ships them. */
function evidenceRowsOf(raw: unknown): EvidenceRow[] {
  return Array.isArray(raw)
    ? raw.flatMap((item) => {
        if (!item || typeof item !== 'object') return []
        const o = item as Record<string, unknown>
        const bears = Array.isArray(o.bears_on)
          ? o.bears_on.flatMap((link) => {
              if (!link || typeof link !== 'object') return []
              const b = link as Record<string, unknown>
              return [{ hypothesis_id: str(b.hypothesis_id), relation: str(b.relation) }]
            })
          : []
        return [{
          evidence_id: str(o.evidence_id),
          iteration: num(o.iteration) ?? 0,
          source_system: str(o.source_system),
          summary: str(o.summary),
          is_gap: o.is_gap === true,
          gap_detail: typeof o.gap_detail === 'string' ? o.gap_detail : null,
          gap_source: gapSourceOf(o.gap_source),
          source_tier: typeof o.source_tier === 'string' ? o.source_tier : null,
          origins: Array.isArray(o.origins) ? o.origins.filter((one): one is string => typeof one === 'string' && one !== '') : [],
          bears_on: bears,
          provenance: str(o.provenance),
          captured_at: str(o.captured_at),
        }]
      })
    : []
}

function refusedOf(o: Record<string, unknown>): Pick<HypothesisRow, 'refused' | 'unhunted'> {
  const refused = Array.isArray(o.refused_subjects)
    ? o.refused_subjects.flatMap((one) => {
        const r = one && typeof one === 'object' ? (one as Record<string, unknown>) : {}
        return str(r.key) ? [{ key: str(r.key), reason: str(r.reason) }] : []
      })
    : []
  return refused.length === 0 ? {} : { refused, ...(o.unhunted === true ? { unhunted: true } : {}) }
}

/** The record rows a hunt projection carries, and a kernel investigation's carries in the same shapes. */
function recordOf(raw: Record<string, unknown>): RunRecord {
  const hypotheses: HypothesisRow[] = Array.isArray(raw.hypotheses)
    ? raw.hypotheses.flatMap((item) => {
        if (!item || typeof item !== 'object') return []
        const o = item as Record<string, unknown>
        return [{
          hypothesis_id: str(o.hypothesis_id),
          statement: str(o.statement),
          status: str(o.status),
          supports: num(o.supports) ?? 0,
          weakens: num(o.weakens) ?? 0,
          neither: num(o.neither),
          resolution_reason: typeof o.resolution_reason === 'string' ? o.resolution_reason : null,
          provenance: str(o.provenance),
          ...refusedOf(o),
        }]
      })
    : []
  const evidence = evidenceRowsOf(raw.evidence)
  return {
    hypotheses,
    evidence,
    evidenceCount: num(raw.evidence_count) ?? evidence.length,
    openQuestions: Array.isArray(raw.open_questions)
      ? raw.open_questions.flatMap((item) => {
          if (!item || typeof item !== 'object') return []
          const o = item as Record<string, unknown>
          return str(o.question) ? [{ question_id: str(o.question_id), question: str(o.question) }] : []
        })
      : [],
    joins: Array.isArray(raw.joins)
      ? raw.joins.flatMap((item) => {
          if (!item || typeof item !== 'object') return []
          const o = item as Record<string, unknown>
          return str(o.left_ref) && str(o.right_ref) && str(o.value)
            ? [{ left_ref: str(o.left_ref), right_ref: str(o.right_ref), key: str(o.key), value: str(o.value), cited: o.cited === true }]
            : []
        })
      : [],
  }
}

function heldOf(raw: unknown): HeldRow | null {
  if (!raw || typeof raw !== 'object') return null
  const o = raw as Record<string, unknown>
  return str(o.asked) && str(o.final) ? { field: str(o.field), asked: str(o.asked), final: str(o.final), reason: str(o.reason) } : null
}

// Every projection carries its disposition in the head, null when the run concluded none.
function dispositionOf(raw: Record<string, unknown>): string | null {
  return str(raw.disposition) || null
}

// Every projection carries the ceiling in its head; a ledger read before it did keeps it under budgets.
function ceilingOf(raw: Record<string, unknown>): number | null {
  const head = num(raw.max_cost_usd)
  if (head !== null) return head
  return raw.budgets && typeof raw.budgets === 'object' ? num((raw.budgets as Record<string, unknown>).max_cost_usd) : null
}

function asHunt(raw: Record<string, unknown>, run: RunMeta): HuntFold {
  const moves = Array.isArray(raw.moves) ? raw.moves : []
  // The server sends moves newest first.
  const rows = moves.flatMap((item) => {
    if (!item || typeof item !== 'object') return []
    const o = item as Record<string, unknown>
    return [{
      doing: str(o.query_intent) || actionWords(str(o.action)),
      worker: str(o.worker_agent_id),
      at: typeof o.created_at === 'string' ? o.created_at : null,
      iteration: num(o.iteration),
    }]
  })
  return {
    kind: 'hunt',
    run,
    iteration: num(raw.iteration) ?? 0,
    openCheckpoint: checkpointOf(raw.open_checkpoint),
    ...recordOf(raw),
    declaredGaps: evidenceRowsOf(raw.declared_gaps),
    doing: rows[0]?.doing ?? '',
    worker: rows[0]?.worker ?? '',
    moves: rows,
    calls: callsOf(raw.calls),
    answerReasoning: answerReasoningOf(raw),
    recall: recallOf(raw.recall),
    outcome: typeof raw.outcome === 'string' ? raw.outcome : null,
    reason: str(raw.reason),
    narrative: narrativeOf(raw.narrative),
    reportMarkdown: str(raw.report_markdown),
    costUsd: num(raw.cost_usd),
    maxCostUsd: ceilingOf(raw),
    disposition: dispositionOf(raw),
  }
}

function narrativeOf(raw: unknown): HuntFold['narrative'] {
  if (!raw || typeof raw !== 'object') return null
  const o = raw as Record<string, unknown>
  return {
    summary: str(o.summary),
    whatHappened: str(o.what_happened),
    nextSteps: Array.isArray(o.next_steps) ? o.next_steps.filter((s): s is string => typeof s === 'string' && s.trim() !== '') : [],
  }
}

/** A hunt's account as one Markdown report: summary, what happened, then its steps; else the generated report; else ''. */
function huntReport(fold: HuntFold): string {
  const n = fold.narrative
  if (n && (n.summary.trim() || n.whatHappened.trim() || n.nextSteps.length > 0)) {
    const steps = n.nextSteps.map((step, i) => `${i + 1}. ${step.trim()}`).join('\n')
    return [
      n.summary.trim(),
      headingsToH3(n.whatHappened.trim()),
      steps && `### What to do now\n${steps}`,
    ].filter(Boolean).join('\n\n')
  }
  return withoutHeader(fold.reportMarkdown).trim()
}

function stepsOf(raw: unknown): ChainStep[] {
  if (!Array.isArray(raw)) return []
  return raw.flatMap((item) => {
    if (!item || typeof item !== 'object') return []
    const o = item as Record<string, unknown>
    return [{
      step_id: str(o.step_id),
      event: str(o.event),
      who: str(o.who),
      at: str(o.at),
      link: str(o.link),
      cause_id: str(o.cause_id) || null,
      origin: o.origin === true,
      proven: o.proven === true,
    }]
  })
}

const ROLES = ['attacker', 'victim', 'legitimate'] as const

function strings(raw: unknown): string[] | null {
  return Array.isArray(raw) && raw.every((v) => typeof v === 'string') ? raw : null
}

// Only `account.accounts`: `account.disposition` is the report's sentence, not the head's word.
function accountsOf(raw: unknown): AccountRow[] {
  if (!raw || typeof raw !== 'object') return []
  const rows = (raw as Record<string, unknown>).accounts
  if (!Array.isArray(rows)) return []
  return rows.flatMap((item) => {
    if (!item || typeof item !== 'object') return []
    const o = item as Record<string, unknown>
    const role = ROLES.find((r) => r === o.role)
    if (typeof o.name !== 'string' || !role) return []
    const usedBy = strings(o.usedBy)
    const seenAs = strings(o.seenAs)
    return [{ name: o.name, role, ...(usedBy ? { usedBy } : {}), ...(seenAs ? { seenAs } : {}) }]
  })
}

/** The chain oldest first. `cause_id` points at the earlier step, so the walk goes forward from the origin; steps it does not reach keep projection order at the end. */
export function chainOldestFirst(steps: ChainStep[]): ChainStep[] {
  const start = steps.find((s) => s.origin) ?? steps.find((s) => s.cause_id === null)
  const seen = new Set<ChainStep>()
  for (let at = start; at && !seen.has(at); ) {
    seen.add(at)
    const id = at.step_id
    at = id ? steps.find((s) => s.cause_id === id && !seen.has(s)) : undefined
  }
  return [...seen, ...steps.filter((s) => !seen.has(s))]
}

function asHead(raw: Record<string, unknown>, run: RunMeta): HeadFold {
  const ceiling = ceilingOf(raw)
  const steps = stepsOf(raw.steps)
  return {
    kind: 'head',
    run,
    openCheckpoint: checkpointOf(raw.open_checkpoint),
    outcome: typeof raw.outcome === 'string' ? raw.outcome : null,
    reason: str(raw.reason),
    costUsd: num(raw.cost_usd),
    maxCostUsd: (ceiling ?? 0) > 0 ? ceiling : null,
    disposition: dispositionOf(raw),
    steps,
    proven: num(raw.proven) ?? steps.filter((s) => s.proven).length,
    accounts: accountsOf(raw.account),
    doing: '',
    worker: '',
    moves: [],
    calls: [],
    recall: null,
  }
}

function asLead(raw: Record<string, unknown>, run: RunMeta): LeadFold {
  const decisions = Array.isArray(raw.decisions) ? raw.decisions : []
  // Decisions arrive oldest first; keep moves newest first like a hunt's.
  const rows = decisions.flatMap((item) => {
    if (!item || typeof item !== 'object') return []
    const o = item as Record<string, unknown>
    return [{ doing: actionWords(str(o.action)), worker: str(o.worker), at: null, iteration: null }]
  }).reverse()
  const findings = Array.isArray(raw.findings)
    ? raw.findings.flatMap((item) => {
        if (!item || typeof item !== 'object') return []
        const o = item as Record<string, unknown>
        return [{ agent_id: str(o.agent_id), answer: answerText(o.answer) }]
      })
    : []
  const gaps = Array.isArray(raw.gaps)
    ? raw.gaps.flatMap((item) => {
        if (!item || typeof item !== 'object') return []
        const o = item as Record<string, unknown>
        return [{
          dispatch_id: str(o.dispatch_id),
          agent_id: str(o.agent_id),
          failure_reason: typeof o.failure_reason === 'string' ? o.failure_reason : null,
          ...(typeof o.query_intent === 'string' ? { query_intent: o.query_intent } : {}),
        }]
      })
    : []
  const ceiling = ceilingOf(raw)
  return {
    kind: 'lead',
    // A legacy lead ledger keeps no record, so carries none of its fields.
    record: Array.isArray(raw.hypotheses) ? recordOf(raw) : null,
    held: heldOf(raw.held),
    run,
    iterations: num(raw.iterations) ?? 0,
    doing: rows[0]?.doing ?? '',
    worker: rows[0]?.worker ?? '',
    moves: rows,
    findings,
    nextSteps: nextStepsOf(Array.isArray(raw.findings) && raw.findings[0] ? (raw.findings[0] as Record<string, unknown>).answer : null),
    calls: callsOf(raw.calls),
    answerReasoning: answerReasoningOf(raw),
    guide: guideOf(raw.guide),
    conclusionGaps: conclusionGapsOf(raw.conclusion_gaps),
    gaps,
    recall: recallOf(raw.recall),
    outcome: typeof raw.outcome === 'string' ? raw.outcome : null,
    reason: str(raw.reason),
    costUsd: num(raw.cost_usd),
    maxCostUsd: (ceiling ?? 0) > 0 ? ceiling : null,
    disposition: dispositionOf(raw),
  }
}

/** The run row's own state, read whether or not its ledger has a fold (a run can end before its ledger opens). */
export function readRun(body: unknown): RunMeta | null {
  if (!body || typeof body !== 'object') return null
  const row = body as Record<string, unknown>
  const status = str(row.status)
  return { status, error: str(row.error), reason: str(row.reason), huntStatus: '', stopCause: stopCauseOf(row.stop_cause), ending: runEnding(status, null, row), agent: str(row.workflow_name) }
}

export function readFold(body: unknown): RunFold | null {
  if (!body || typeof body !== 'object') return null
  const row = body as Record<string, unknown>
  const hunt = row.hunt && typeof row.hunt === 'object' ? (row.hunt as Record<string, unknown>) : null
  const projection = row.projection && typeof row.projection === 'object' ? (row.projection as Record<string, unknown>) : null
  const folded = hunt ?? projection
  if (!folded) return null
  // The head's run_kind decides; a body without one (a hunt before #2399) goes by the key it came under.
  const kind = str(folded.run_kind)
  const meta = readRun(body)!
  // A run row with no workflow name goes by its kind: a lead ledger (investigate, or legacy with none) is an investigation.
  // The record's ending and its stop cause replace the row's; the row's cause stands only while the record has not ended.
  const ending = runEnding(meta.status, folded, row)
  const run = { ...meta, ending, stopCause: ending ? ending.cause : meta.stopCause, huntStatus: str(hunt?.status), agent: meta.agent || (!kind || kind === 'investigate' ? 'Investigation' : kind.replace(/_/g, ' ')) }
  if (kind === 'root_cause') return asHead(folded, run)
  if (kind === 'hunt' || (!kind && hunt)) return asHunt(folded, { ...run, huntStatus: str(folded.status) })
  return asLead(folded, run)
}

/** The record a run keeps, a hunt's or an investigation's; null for a run that tests no explanations. */
export function foldRecord(fold: RunFold | null): RunRecord | null {
  if (!fold) return null
  return fold.kind === 'hunt' ? fold : fold.kind === 'lead' ? fold.record : null
}

/** "Asked benign · held as needs review": the answer the guard would not let stand, in words. */
export function heldLine(held: HeldRow): string {
  return `Asked ${held.asked.replace(/_/g, ' ')} · held as ${held.final.replace(/_/g, ' ')}`
}

/** A run that is not going on and did not conclude: parked or paused (it can wake), or failed (it cannot). */
export interface StoppedRun {
  state: 'paused' | 'stopped'
  /** One plain sentence: the first of the joined reasons. */
  line: string
  /** The reason as the server wrote it; '' when none was recorded. */
  raw: string
  /** A hunt parked at one of its own limits (turns, time or budget), not on a question: Keep going lifts it. */
  atLimit: boolean
  /** A model call is why it stopped: the line is the table's sentence, and the table holds the next step. */
  cause: StopRead | null
  /** The state in the run's own ending words: "Stopped at budget", "Failed", "Paused". */
  word: string
  /** What the ending adds beside the word (the record's disagreement with the row, an outcome not recognised); null when nothing. */
  note: string | null
}

// The finished statuses other than completed, from the declared set.
const ENDED: readonly string[] = RUN_STATUSES.filter((status) => !RUN_STATUS_PROPS[status].live && status !== 'completed')

/** Whether the run ended without concluding. The record's outcome decides when the fold has one, so a completed row beside an
 *  aborted record is stopped; with only the row, its finished status does. */
function endedShort({ ending, status }: RunMeta): boolean {
  if (ending?.from === 'record') return ending.kind !== 'concluded'
  return ENDED.includes(status) || (ending !== null && ending.kind !== 'concluded')
}

const capital = (word: string) => `${word.charAt(0).toUpperCase()}${word.slice(1)}`

/** `row` is the run row, read when the ledger has no fold: a run that ended before its ledger opened. */
export function stoppedRun(fold: RunFold | null, row: RunMeta | null = null): StoppedRun | null {
  const run = fold?.run ?? row
  if (!run) return null
  const { status, error, reason, huntStatus, stopCause: cause, ending } = run
  const stopped = endedShort(run)
  if (!stopped && huntStatus !== 'parked' && status !== 'paused') return null
  const said = fold?.reason ?? ''
  const raw = stopped ? error || said || (fold ? '' : reason) : said || reason
  const first = raw.split(' | ')[0].trim()
  const line = cause
    ? cause.sentence
    : first
      ? `${first.charAt(0).toUpperCase()}${first.slice(1)}${/[.!?]$/.test(first) ? '' : '.'}`
      : stopped ? 'The run ended without concluding and did not say why.' : 'The run is paused and did not say why.'
  const atLimit = !stopped && fold?.kind === 'hunt' && huntStatus === 'parked' && fold.openCheckpoint === null
  return { state: stopped ? 'stopped' : 'paused', line, raw, atLimit, cause, word: stopped ? (ending ? capital(ending.word) : 'Stopped') : 'Paused', note: stopped && ending ? endingNote(ending) : null }
}

/** A run that ended for good without failing: what it found, in one statement read off the ledger's own
 *  verdicts, and the open question it could not conclude past, when its reason names one. */
export interface EndedRun {
  /** "1 proven · 1 set aside"; for a run that tests no explanations, its findings. */
  line: string
  /** What follows the Idle pill: "hunt concluded, handed to IR", or "hunt concluded · " and the line. */
  reason: string
  question: OpenQuestionRow | null
  /** A model call is why it ended here (a gateway budget refusal keeps its report): said beside the line. */
  cause: StopRead | null
  /** What the ending adds beside the line: the record's disagreement with the row; null when nothing. */
  note: string | null
}

// The termination predicate's refusal names the question it would not conclude past.
const BLOCKED_BY = /\bopen question (q-[\w-]+)/

const ENDED_ORDER = ['proven', 'standing', 'weakened', 'forming', 'set aside', 'ruled out']

export function endedRun(fold: RunFold | null, row: RunMeta | null = null): EndedRun | null {
  if (!fold) {
    // A run whose row says it completed, with no ledger to report from: ended, and nothing more to say.
    if (row?.status !== 'completed' || endedShort(row)) return null
    const said = row.stopCause ? row.stopCause.sentence : null
    return { line: 'The run recorded nothing.', reason: said ?? 'run concluded', question: null, cause: row.stopCause, note: row.ending && endingNote(row.ending) }
  }
  if (endedShort(fold.run)) return null
  if (fold.run.status !== 'completed' && fold.run.huntStatus !== 'terminal') return null
  const note = fold.run.ending && endingNote(fold.run.ending)
  const concluded = `${fold.kind === 'hunt' ? 'hunt' : 'run'} concluded`
  const cause = fold.run.stopCause
  const said = cause ? cause.sentence : null
  const record = foldRecord(fold)
  if (!record) {
    const line = plural(fold.kind === 'lead' ? fold.findings.length : 0, 'finding')
    return { line, reason: said ?? `${concluded} · ${line}`, question: null, cause, note }
  }
  const tally = new Map<string, number>()
  for (const row of record.hypotheses) {
    const word = explanationWord(row.status, row.supports, row.weakens, row.unhunted === true)
    tally.set(word, (tally.get(word) ?? 0) + 1)
  }
  const rank = (word: string) => (ENDED_ORDER.indexOf(word) < 0 ? ENDED_ORDER.length : ENDED_ORDER.indexOf(word))
  const words = [...tally.keys()].sort((a, b) => rank(a) - rank(b)).map((word) => `${tally.get(word)} ${word}`).join(' · ')
  const cited = BLOCKED_BY.exec(fold.reason)?.[1]
  const held = fold.kind === 'lead' && fold.held ? heldLine(fold.held) : ''
  const line = [held, words || 'No explanation was tested'].filter(Boolean).join(' · ')
  const handedOff = record.hypotheses.some((row) => row.status === 'handed_off')
  return {
    line,
    reason: said ?? (handedOff ? `${concluded}, handed to IR` : `${concluded} · ${line}`),
    question: cited ? record.openQuestions.find((q) => q.question_id === cited) ?? null : null,
    cause,
    note,
  }
}

/** What the latest concluded run reported, as the server wrote it ('' when it has not concluded or said nothing).
 *  Unlike endedRun it does not depend on the case's state, so a closed case still has its report. */
export function runReport(fold: RunFold | null): string {
  // A hunt stopped at its ceiling keeps its report, like a gateway budget refusal.
  if (!fold || (endedShort(fold.run) && fold.run.ending?.kind !== 'ceiling')) return ''
  if (fold.run.status !== 'completed' && fold.run.huntStatus !== 'terminal') return ''
  return (fold.kind === 'hunt' && huntReport(fold)) || fold.reason.trim()
}

/** Model or worker text as one plain line: list markers, headings and emphasis dropped, so no raw markdown shows. */
export function plainLine(text: string): string {
  return text
    .split('\n')
    .map((line) => line.replace(/^\s*(?:[-*+]|\d+[.)]|#{1,6})\s+/, '').trim())
    .filter(Boolean)
    .join(' ')
    .replace(/(\*\*|__|`)/g, '')
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`
}

/** The header's sentence for a live run: where it stands, from what the fold already holds. */
export function runSentence(fold: RunFold | null): string {
  if (!fold) return ''
  if (fold.kind === 'lead') return `Step ${fold.iterations} · ${plural(fold.findings.length, 'finding')} so far`
  if (fold.kind === 'head') return ''
  return `Turn ${fold.iteration} · ${plural(fold.hypotheses.length, 'explanation')} · ${plural(fold.evidenceCount, 'evidence row')} so far`
}

export function recallEntityCalls(fold: RunFold | null): CallRow[] {
  if (!fold) return []
  return fold.calls.filter((call) => call.tool === 'recall_entity')
}

export function visibilityGaps(fold: RunFold | null): { id: string; text: string }[] {
  if (!fold) return []
  if (fold.kind === 'hunt') {
    return fold.evidence
      .filter((row) => row.is_gap)
      .map((row) => ({ id: row.evidence_id, text: row.gap_detail || row.summary || 'Could not look' }))
  }
  if (fold.kind === 'head') return []
  return fold.gaps.map((gap) => ({
    id: gap.dispatch_id,
    text: [gap.query_intent || gap.agent_id, gap.failure_reason].filter(Boolean).join(' — ') || 'Dispatch failed',
  }))
}

interface AgentRow {
  who: string
  doing: string
  tool: string
  at: string | null
}

/** The tool of the call that ran for this move; none when no call carries its iteration. */
export function moveTool(fold: RunFold, move: MoveRow | undefined): string {
  if (!move || move.iteration === null) return ''
  return fold.calls.find((call) => call.iteration === move.iteration)?.tool ?? ''
}

/** One row per distinct worker, latest action first. A move with no worker is the run's own. */
export function agentRows(fold: RunFold | null): AgentRow[] {
  if (!fold) return []
  const seen = new Set<string>()
  return fold.moves.flatMap((move) => {
    const who = move.worker || (fold.kind === 'lead' ? fold.run.agent : '')
    if (!who || seen.has(who)) return []
    seen.add(who)
    return [{ who, doing: move.doing, tool: moveTool(fold, move), at: move.at }]
  })
}

interface StrongRow {
  step: string
  text: string
  stance: 'For' | 'Against' | null
}

/** Up to 3 rows for the closed summary: a hunt's evidence that bears on a hypothesis, or a lead's answers. */
export function strongestRows(fold: RunFold | null): StrongRow[] {
  if (!fold || fold.kind === 'head') return []
  if (fold.kind === 'lead') {
    return fold.findings.slice(0, 3).map((row) => ({ step: '—', text: row.answer || '—', stance: null }))
  }
  const rows = fold.evidence.flatMap((row, i) => {
    if (row.is_gap) return []
    const relation = row.bears_on.find((link) => link.relation === 'supports' || link.relation === 'weakens')?.relation
    if (!relation) return []
    const stance: StrongRow['stance'] = relation === 'supports' ? 'For' : 'Against'
    return [{ i, step: String(row.iteration), text: row.summary || row.evidence_id, stance }]
  })
  // Keep one of each stance first so both sides show, then fill in order.
  const picked = new Set([rows.find((r) => r.stance === 'For'), rows.find((r) => r.stance === 'Against')].filter(Boolean))
  for (const r of rows) if (picked.size < 3) picked.add(r)
  return rows.filter((r) => picked.has(r)).map(({ step, text, stance }) => ({ step, text, stance }))
}

/** One run as the case verdict reads it. */
export interface VerdictRun {
  /** The run's own disposition word; null when it said none. */
  disposition: string | null
  /** The run's read, where one is loaded (the Summary): only "Do now" reads it. */
  fold?: RunFold | null
  /** The run's title, as the page's headings write it. */
  label: string
  phase: Phase
}

export interface CaseVerdict {
  word: string
  /** One sentence naming the run that objects or could not be read; null when the runs agree. */
  basis: string | null
  /** What the run that spoke says to do next; empty when it lists none (a hunt lists none). */
  doNow: string[]
}

const ALARMS = ['malicious', 'suspicious']
const DISMISSALS = ['benign', 'false_positive']
// The words that challenge a dismissal: a run that found something (or stopped it), or was itself held.
const OBJECTIONS = ['malicious', 'suspicious', 'blocked_attempt', 'needs_review']

/**
 * The one word every run on the case stands behind, or null before one can be said. Runs come NEWEST
 * FIRST (the page sorts by created_at descending; its own list puts the primary run first, which is not
 * that order). A run with no disposition does not speak; one still loading holds the whole verdict back,
 * so a dismissal never shows before every run is read. The newest speaker speaks, except that malicious
 * outranks suspicious and neither is outranked by a later inconclusive or needs_review. A dismissal
 * stands over silent, inconclusive or dismissing runs and readable details: a malicious, suspicious or
 * needs_review run, or an unread one, makes it read needs_review and the basis names that run.
 */
export function caseVerdict(runs: VerdictRun[]): CaseVerdict | null {
  if (runs.some((run) => run.phase === 'loading')) return null
  const spoke = runs.flatMap((run) => (run.disposition ? [{ label: run.label, word: run.disposition, fold: run.fold ?? null }] : []))
  const newest = spoke[0]
  if (!newest) return null
  const doNow = (fold: RunFold | null) => (fold?.kind === 'lead' ? fold.nextSteps : [])
  if (!DISMISSALS.includes(newest.word)) {
    const lead = ALARMS.map((word) => spoke.find((one) => one.word === word)).find(Boolean) ?? newest
    return { word: lead.word, basis: null, doNow: doNow(lead.fold) }
  }
  const objectors = spoke.filter((one) => OBJECTIONS.includes(one.word))
  const unread = runs.filter((run) => run.phase === 'error')
  if (objectors.length === 0 && unread.length === 0) return { word: newest.word, basis: null, doNow: doNow(newest.fold) }
  const parts = [...objectors.map((one) => `${one.label} says ${one.word.replace(/_/g, ' ')}`), ...unread.map((run) => `${run.label} could not be read`)]
  // The objector's own steps: the dismissing run's would argue the other way.
  const speaker = objectors[0] ?? newest
  return { word: 'needs_review', basis: `${parts.join('; ')}.`, doNow: doNow(speaker.fold) }
}

/** A closure that says false positive or says nothing, over a verdict that is not a dismissal. */
export function closureFlag(closure: { closure_category: string } | null | undefined, word: string | null | undefined): boolean {
  const category: string = closure?.closure_category ?? ''
  return (category === 'false_positive' || category === 'unspecified') && OBJECTIONS.includes(word ?? '')
}
