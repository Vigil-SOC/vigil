import { unbilledOf } from "../../contracts/budget.js";
import { openCheckpoint, type OpenCheckpoint, type StopCause, type TerminalPayload } from "../../contracts/events.js";
import { firstTerminal } from "../../ledger/terminal.js";
import { refusalOf, type TechniqueRefusal } from "./attack.js";
import { recalledPayloadOf, type RecallPayload } from "../../contracts/memory.js";
import { callViews, type CallView } from "../../core/call-view.js";
import type { ChildLedger, ModelRow } from "../../core/agent-view.js";
import { recordRows, type BearsOn, type RecordQuestion, type RecordRows, type RecordStanding } from "../../core/record.js";
import { checkpointRecords, type CheckpointRecord } from "./checkpoints.js";
import { key } from "./entities.js";
import { CONTROLLER_ACTOR } from "./inbox.js";
import { fold, type HuntEvent, type Projection } from "./ledger.js";
import { findingsCitedBy } from "./findings.js";
import { GAP_PROVENANCE } from "../../contracts/sharedFacts.generated.js";
import { citedTechniques, declaredGap, isGap, NULL_CHECK_PROVENANCE, sensorAttested, unboundInWords } from "./strength.js";
import { alignReport, headerFromRun, renderReport, type HuntReport } from "./report.js";
import { stepsOf, type Narrative } from "./narrative.js";
import { toolWords } from "./words.js";
import { isGapSource, type GapSource } from "./config.js";
import { unhunted } from "./opening.js";
import type {
  Budgets,
  DecisionRecord,
  Directive,
  DirectiveKind,
  EvidenceRecord,
  Handoff,
  HuntOutcome,
  HuntState,
  HuntStatus,
  OpenQuestion,
  RefusedSubject,
  RestsOn,
  Salience,
} from "./types.js";

// What a reader outside this process is told about a hunt. A hunt has no steps to
// report progress against, so what it has tested and how each belief stands is it.
export interface HuntProjection {
  run_id: string;
  run_kind: "hunt";
  name: string;
  // What the hunt was asked to cover, as the caller stated it at start.
  scope: Record<string, unknown>;
  status: HuntStatus;
  outcome: HuntOutcome | null;
  // What stopped the run, from its first terminal; absent when no model call did (or the ledger predates causes).
  stop_cause?: StopCause;
  reason: string;
  iteration: number;
  cost_usd: number;
  // The ceiling every projection carries in its head, off budgets below.
  max_cost_usd: number;
  // Every model call so far was "zero" (not billed), so the console offers no dollar grant.
  unbilled: boolean;
  // The word the hunt concluded on, held as the guard left it. Null here: only a kernel
  // hunt concludes (huntView fills it).
  disposition: string | null;
  // What this run was granted, extensions included, so a reader can say how far
  // through its budget the hunt is.
  budgets: Budgets;
  hypotheses: HypothesisStanding[];
  evidence_count: number;
  // The records themselves, newest first, so a reader need not wait for the report.
  // Capped at EVIDENCE_SHOWN unless the reader asks for more; evidence_count above
  // stays the untruncated total.
  evidence: EvidenceView[];
  // Every disconfirmation verdict the critic gave, in ledger order and uncapped:
  // the evidence list above is capped and a verdict is not worth losing to it.
  reviews: ReviewView[];
  // Every deployment and operator gap, uncapped: written once at the hunt's start,
  // they are a fact about the whole run that the newest-first window above drops.
  declared_gaps: EvidenceView[];
  open_checkpoint: OpenCheckpoint | null;
  // Every operator directive in ledger order, uncapped (controller notes excluded).
  directives: DirectiveView[];
  // Every raised checkpoint with its resolution when answered, live or finalized.
  checkpoints: CheckpointRecord[];
  // The deliverable, null until the hunt writes one. Rendered here because the
  // renderer is this side's: a reader that formatted the report itself would be a
  // second opinion about what a hunt found.
  report: HuntReport | null;
  report_markdown: string | null;
  // The account as data rather than baked into the markdown, so a console can lay
  // it out rather than re-render a wall of text.
  narrative: HuntNarrative | null;
  // What the hunt asked someone else to take on, each carrying its own case file.
  handoffs: Handoff[];
  // The frontier: leads opened and not yet taken, in the order a worker would take
  // them. An operator who cannot see these cannot pin one with a boost directive.
  open_questions: QuestionView[];
  // Every move the Hunt Lead made and why, newest first: the standings say what a
  // hunt believes, never how it got there.
  moves: MoveView[];
  // Every question a dispatch asked, in ledger order.
  calls: CallView[];
  // What the run opened on: the episodic rows it read at start, off its own ledger
  // rather than from a fresh read -- memory has moved since, and a panel that
  // re-read it would show the reader something the hunt never saw (ADR 0015).
  //
  // Null means the run never asked, which is not the same as asking and finding
  // nothing: that is a payload of empty lists. A payload carrying `unavailable` is
  // a third thing again, a read that could not be served. The console says which.
  recall: RecallPayload | null;
}

// next_steps normalised to strings here, so every reader downstream gets one shape:
// the ledger holds both, the schema having asked for objects before strings.
export interface HuntNarrative {
  summary: string;
  what_happened: string;
  next_steps: string[];
  model_id: string;
  written_at: string;
}

export interface DirectiveView {
  directive_id: string;
  actor: string;
  kind: DirectiveKind;
  text: string;
  created_at: string;
  checkpoint_id?: string;
  hypothesis_id?: string;
  question_id?: string;
  entity_key?: string;
}

export interface QuestionView extends RecordQuestion {
  entity_key: string | null;
  spawned_iteration: number;
}

// One decision, without the digest it was made over: that payload is a whole prompt,
// and this is read on a five-second poll.
export interface MoveView {
  decision_id: string;
  iteration: number;
  action: string;
  rationale: string;
  target_entity: string | null;
  target_hypothesis_id: string | null;
  query_intent: string;
  worker_agent_id: string | null;
  evidence_citations: string[];
  // Null where the ledger recorded no price for the move's model call: not recorded, not $0.
  cost_usd: number | null;
  // What was refused before this move was accepted: a stalled turn is nothing but these.
  rejected_attempts: string[];
  // Wall time of the model calls for this move. Absent on a ledger that did
  // not record it, which reads as "not recorded" rather than zero.
  duration_ms?: number;
  // The model calls before the move, every role's, one row each. Absent where none was journaled.
  models?: ModelRow[];
  created_at: string;
}

// One critic verdict, read off the payload the controller wrote rather than
// re-derived from the links.
export interface ReviewView {
  iteration: number;
  hypothesis_id: string;
  survives: boolean;
  strongest_benign_explanation: string;
  rationale: string;
  model_id: string;
}

// What a piece of evidence is to somebody watching. The payload is left out: it is the
// worker's raw answer, sized for a model rather than a table.
export interface EvidenceView {
  evidence_id: string;
  iteration: number;
  source_system: string;
  summary: string;
  why_notable: string;
  salience: Salience;
  attack_technique: string | null;
  // A cited technique the ATT&CK catalogue refused when it was recorded: off the
  // payload, which the view leaves out, as gap_detail is.
  technique_refusal: TechniqueRefusal | null;
  // A record an adversary could have written cannot carry a verdict alone.
  attacker_influenceable: boolean;
  // Whether anything this finding rests on was attested by the telemetry. Computed
  // here rather than in the console, so a reader sees the rule a verdict is gated on
  // rather than a second opinion about it.
  sensor_attested: boolean;
  // Which values, and who chose each. Empty on a run written before the split.
  rests_on: RestsOn[];
  instruction_like: boolean;
  provenance: string;
  // A blind spot rather than a finding: "not there" and "could not look" otherwise read
  // identically.
  is_gap: boolean;
  // Why the hunt could not look, for the operator only: off the summary, because a
  // transport error names our plumbing rather than the estate.
  gap_detail: string | null;
  // The enabled integration a deployment gap's tool should have come from (#6212).
  gap_source: GapSource | null;
  captured_at: string;
  // Where its rows came from (#2287): the alerts its rows cite, whose data_source the
  // reader looks up, and the integration that answered when one alone did. The
  // source_system above is the hunt's domain word, which names no system.
  finding_ids: string[];
  served_by: string | null;
  // The calls that answered since the hunt's last record, by ref: the reads this row could
  // rest on, which the reader names the part of Vigil by when they were Vigil's own.
  call_refs: string[];
  // The call the row names as the one it was read from; null when it names none.
  read_ref: string | null;
  // Normalized Entity Keys (`type:value`) extracted for this record.
  entity_keys: string[];
  // Which beliefs it bears on and how. Evidence attached to nothing is worth seeing.
  bears_on: BearsOn[];
}

// The record's row, counted from the full link set rather than the capped evidence list
// above, with what the hunt adds to it.
export interface HypothesisStanding extends RecordStanding {
  // What a belief was declared to test, which nothing declares any more. Kept because
  // the ledger's record carries it and a historical run has one.
  attack_technique: string | null;
  // What evidence bearing on this belief actually cited: earned rather than asserted.
  techniques_cited: string[];
  // Declared subjects as Entity Keys (`type:value`); absent when none are held.
  subjects?: string[];
  // The subjects the caller named that no entity could be read from, with why. Absent on
  // a hypothesis that had none refused, and on every run written before they were kept.
  refused_subjects?: RefusedSubject[];
  // True when every subject was refused: the claim stays active but the hunt never took it up.
  unhunted?: true;
}

// A reader may ask for more than EVIDENCE_SHOWN or MOVES_SHOWN rows, to page back through a long hunt.
export interface ProjectionOptions {
  evidence_limit?: number;
  moves_limit?: number;
  // The read's clock, for wall time used on a live run. Tests pin it.
  now?: number;
  // The run's judges and subagents, whose model calls' frames are on ledgers of their own.
  children?: readonly ChildLedger[];
}

export function huntProjection(runId: string, events: readonly HuntEvent[], options: ProjectionOptions = {}): HuntProjection {
  const view = fold(events);
  const stopCause = (firstTerminal(events)?.payload as TerminalPayload | undefined)?.stop_cause;
  const answered = new Set(view.resolutions.map((resolution) => resolution.checkpoint_id));
  const open = [...view.checkpoints.values()].find((checkpoint) => !answered.has(checkpoint.checkpoint_id));
  const report = reportIn(events);
  const header = report === null ? null : headerFromRun(events, report);
  // neither counts every row that is not a critic verdict, over the full ledger:
  // supports + weakens + neither is the evidence the run gathered.
  const record = recordRows(
    view,
    [...view.evidence.values()].filter((one) => one.provenance !== NULL_CHECK_PROVENANCE).map((one) => one.evidence_id),
  );

  return {
    run_id: runId,
    run_kind: "hunt",
    name: view.hunt.name,
    scope: view.hunt.scope,
    status: view.hunt.status,
    outcome: view.hunt.outcome,
    ...(stopCause === undefined ? {} : { stop_cause: stopCause }),
    reason: why(view.hunt),
    iteration: view.hunt.iteration,
    cost_usd: view.hunt.cost_usd,
    max_cost_usd: view.hunt.budgets.max_cost_usd,
    unbilled: unbilledOf(events),
    disposition: null,
    budgets: view.hunt.budgets,
    hypotheses: record.hypotheses.map((row) => standing(row, view)),
    evidence_count: view.evidence.size,
    // Ledger order reversed rather than sorted on captured_at, which ties within a
    // millisecond.
    evidence: [...view.evidence.values()]
      .reverse()
      .slice(0, Math.max(EVIDENCE_SHOWN, options.evidence_limit ?? 0))
      .map((one) => evidenceView(one, record.bears_on)),
    reviews: [...view.evidence.values()].filter((record) => record.provenance === NULL_CHECK_PROVENANCE).map(reviewView),
    declared_gaps: [...view.evidence.values()].filter(declaredGap).map((one) => evidenceView(one, record.bears_on)),
    open_checkpoint: open === undefined ? null : openCheckpoint(open),
    directives: view.directives
      .filter((directive) => directive.origin !== "controller" && directive.actor !== CONTROLLER_ACTOR)
      .map(directiveView),
    checkpoints: checkpointRecords(view),
    report,
    // The finalized report froze its cost and end time when the hunt stopped
    // reasoning. The header follows the run record: spend through the terminal,
    // and the instant that terminal was sealed.
    report_markdown:
      report === null || header === null
        ? null
        : alignReport(
            renderReport(report, view, narrativeIn(events), recalledPayloadOf(events)),
            header.cost_usd,
            header.ended ?? "still running",
            report.budgets.max_cost_usd,
          ),
    narrative: narrativeView(narrativeIn(events)),
    handoffs: events.filter((event) => event.kind === "handoff").map((event) => event.payload as Handoff),
    open_questions: record.open_questions.map(({ question_id, question, hypothesis_id }) => {
      const { entity_key, spawned_iteration } = view.questions.get(question_id) as OpenQuestion;
      return { question_id, question, entity_key, hypothesis_id, spawned_iteration };
    }),
    moves: [...view.decisions]
      .reverse()
      .slice(0, Math.max(MOVES_SHOWN, options.moves_limit ?? 0))
      .map(moveView),
    calls: callViews(view.dispatches.values(), toolWords),
    recall: recalledPayloadOf(events),
  };
}

// Enough to read a whole hunt's reasoning, bounded for the reason the evidence is.
export const MOVES_SHOWN = 50;

function directiveView(directive: Directive): DirectiveView {
  return {
    directive_id: directive.directive_id,
    actor: directive.actor,
    kind: directive.kind,
    text: directive.text,
    created_at: directive.created_at,
    ...(directive.checkpoint_id === undefined ? {} : { checkpoint_id: directive.checkpoint_id }),
    ...(directive.hypothesis_id === undefined ? {} : { hypothesis_id: directive.hypothesis_id }),
    ...(directive.question_id === undefined ? {} : { question_id: directive.question_id }),
    ...(directive.entity_key === undefined ? {} : { entity_key: directive.entity_key }),
  };
}

function moveView(record: DecisionRecord): MoveView {
  const { decision } = record;
  return {
    decision_id: record.decision_id,
    iteration: record.iteration,
    action: decision.action,
    rationale: decision.rationale,
    target_entity: decision.target_entity ?? null,
    target_hypothesis_id: decision.target_hypothesis_id ?? null,
    query_intent: decision.query_intent ?? "",
    worker_agent_id: decision.worker_agent_id ?? null,
    evidence_citations: decision.evidence_citations ?? [],
    cost_usd: record.cost_usd,
    rejected_attempts: record.rejected_attempts ?? [],
    ...(record.duration_ms === undefined ? {} : { duration_ms: record.duration_ms }),
    created_at: record.created_at,
  };
}

// The last one written. A run that resumed past its own terminal wrote a second,
// and the later one is the report of the hunt that actually happened.
function reportIn(events: readonly HuntEvent[]): HuntReport | null {
  const finalized = events.filter((event) => event.kind === "finalize");
  const last = finalized.at(-1);
  return last === undefined ? null : (last.payload as HuntReport);
}

// The latest account, so a regenerate supersedes without the earlier ones leaving the
// record. Read off the events, which the fold deliberately holds neither of.
function narrativeIn(events: readonly HuntEvent[]): Narrative | null {
  const written = events.filter((event) => event.kind === "narrative");
  const last = written.at(-1);
  return last === undefined ? null : (last.payload as Narrative);
}

function narrativeView(held: Narrative | null): HuntNarrative | null {
  if (held === null) return null;
  return {
    summary: held.summary,
    what_happened: held.what_happened,
    next_steps: stepsOf(held.next_steps),
    model_id: held.model_id,
    written_at: held.written_at,
  };
}

// A parked hunt is asked why it stopped, a terminal one why it ended, and the two
// are different fields: a hunt that resumed and later ended still holds both.
function why(hunt: HuntState): string {
  return (hunt.status === "terminal" ? hunt.termination_reason : hunt.parked_reason) ?? "";
}

// Enough to see what a hunt has been doing, without shipping a whole run's transcript
// on a five-second poll.
export const EVIDENCE_SHOWN = 50;

function evidenceView(record: EvidenceRecord, bearsOn: RecordRows["bears_on"]): EvidenceView {
  return {
    evidence_id: record.evidence_id,
    iteration: record.iteration,
    source_system: record.source_system,
    summary: summaryOf(record),
    why_notable: record.why_notable,
    salience: record.salience,
    attack_technique: record.attack_technique ?? null,
    technique_refusal: refusalOf(record.payload),
    attacker_influenceable: record.attacker_influenceable,
    sensor_attested: sensorAttested(record),
    rests_on: record.rests_on ?? [],
    instruction_like: record.instruction_like,
    provenance: record.provenance,
    is_gap: isGap(record),
    gap_detail: typeof record.payload["failure_reason"] === "string" ? record.payload["failure_reason"] : null,
    gap_source: gapSourceOf(record) ?? null,
    captured_at: record.captured_at,
    finding_ids: findingsCitedBy(record),
    served_by: record.served_by ?? null,
    call_refs: record.call_refs ?? [],
    read_ref: record.read_ref ?? null,
    entity_keys: (record.entities ?? []).map(key),
    bears_on: bearsOn.get(record.evidence_id) ?? [],
  };
}

// A deployment gap in words even on a ledger written before it was (#2287): the
// capability it names is on the payload either way. A gap journalled before #6212
// carries no source, so it keeps the sentence it was written with.
export function summaryOf(record: EvidenceRecord): string {
  const capability = record.payload["capability"];
  if (record.provenance !== GAP_PROVENANCE.deployment_gap || typeof capability !== "string") return record.summary;
  return unboundInWords(capability, gapSourceOf(record));
}

// The enabled integration a deployment gap names, for the console to link its row.
function gapSourceOf(record: EvidenceRecord): GapSource | undefined {
  const source = record.payload["source"];
  return record.provenance === GAP_PROVENANCE.deployment_gap && isGapSource(source) ? { server: source.server, name: source.name } : undefined;
}

function reviewView(record: EvidenceRecord): ReviewView {
  const { payload } = record;
  const text = (key: string): string => (typeof payload[key] === "string" ? (payload[key] as string) : "");
  return {
    iteration: record.iteration,
    hypothesis_id: text("hypothesis_id"),
    survives: payload["survives"] === true,
    strongest_benign_explanation: text("strongest_benign_explanation"),
    rationale: text("rationale"),
    model_id: text("model_id"),
  };
}

function standing(row: RecordStanding, view: Projection): HypothesisStanding {
  const { hypothesis_id, statement, status, resolution_reason, provenance, supports, weakens, neither } = row;
  const held = view.hypotheses.get(hypothesis_id);
  const subjects = held?.subjects;
  const refused = held?.refused_subjects;
  return {
    hypothesis_id,
    statement,
    status,
    attack_technique: held?.attack_technique ?? null,
    techniques_cited: citedTechniques(view, hypothesis_id),
    ...(subjects !== undefined && subjects.length > 0 ? { subjects: subjects.map(key) } : {}),
    resolution_reason,
    provenance,
    supports,
    weakens,
    neither,
    ...(refused === undefined ? {} : { refused_subjects: refused }),
    ...(held !== undefined && unhunted(held) ? { unhunted: true as const } : {}),
  };
}
