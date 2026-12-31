// One of the four Phase-0 contracts. Consumed by the ledger and resume paths,
// the hunt workflow, the checkpoint mirror, and Python's two permitted reads.

import type { BudgetLimits, SpendPayload } from "./budget.js";
import type { FactsPayload } from "./facts.js";
import type { RecallPayload } from "./memory.js";
import { HYPOTHESIS_STATUSES, RUN_KINDS, type CallClass, type FailureOwner, type HypothesisStatus, type RunKind, type RunOutcome, type StopCause } from "./sharedFacts.generated.js";

// The kinds and statuses are defined once in facts.json; importers keep reading them here.
// tally is the conformance workflow, not a product surface: it keeps the harness
// boundary exercised by something that is not a real domain.
// root-cause reuses the hunt loop (its arch entry declares workflow: "hunt"): a
// hunt confirms that a threat exists, root-cause works backward from a confirmed
// one to how it got there. Same machinery, its own kind so it is never mislabelled.
// adjudicate is the same loop again, framed as a shadow second opinion on a finding
// intake already admitted: it proposes a workflow and executes nothing.
// subagent is a child run: a judge or helper a run started under its own prompt,
// journaled on a ledger of its own and linked to its parent. Never enqueued.
export { HYPOTHESIS_STATUSES, RUN_KINDS, type HypothesisStatus, type RunKind };

// Adding a kind is never a migration: kind is text in the table and validated here
// against a closed union. Changing an existing kind's payload bumps this.
export const EVENT_SCHEMA_VERSION = 1;

// Domain-free, so the harness never imports a workflow's vocabulary.
// A workflow declares its own kinds and the ledger repository is generic over them.
export const RUN_EVENT_KINDS = [
  "run",
  "spend",
  "recall",
  // The entity facts an investigation opened on (#4742), beside its recall.
  "facts",
  "dispatch",
  "checkpoint",
  "resolution",
  "directive",
  "patch",
  "resumed",
  "terminal",
  // The kernel's own: a tool call and its result, the answer a run ends on and its
  // second look. Every plugin writes them, so one projection, replay and distil read all.
  "call",
  "conclusion",
  "review",
  // What each model call was shown, by hash, and the bytes behind each hash once
  // per run: what a replay rebuilds the call's input from and checks it against.
  "frame",
  "content",
  // A judge or subagent run under its own ledger, linked here when it ends.
  "child",
  // The hypothesis record: what the run believes, what bears on it, and what it
  // has not been able to answer. Every plugin may keep one; some must.
  "hypothesis",
  "link",
  "question",
  // Two results the run read stated to be one event, on a key both of them hold (#5563).
  "join",
  // The run's guarded-reader switch (core/guards.ts), journaled before its first turn.
  "guarded_reader",
] as const;
export type RunEventKind = (typeof RUN_EVENT_KINDS)[number];

// How a run ended. The set, and the status each store reads it as, are generated from
// contracts/facts.json (run_outcomes): abandoned is not aborted, and data_starved answered
// without being able to look.
export { RUN_OUTCOMES, type RunOutcome } from "./sharedFacts.generated.js";

// Why the model path stopped a run, beside the outcome and never instead of it. Named once,
// where the call failed. The set is generated from contracts/facts.json.
export { STOP_CAUSES, type StopCause } from "./sharedFacts.generated.js";

// seq 0. Carries the resolved spec so resume needs no configuration file and
// editing an arch mid-run cannot change a run already in flight.
export interface RunPayload {
  run_kind: RunKind;
  spec: unknown;
  budgets: BudgetLimits;
  seed: string;
  // Never read or written. Older rows hold null.
  tenant_id?: string | null;
  // The actor principal id when the start job named one. Older rows hold the
  // free-text enqueued_by this replaced.
  started_by: string;
  // person, schedule, alert, or parent. Absent on rows written before it existed.
  origin?: "person" | "schedule" | "alert" | "parent";
  // The API-signed token for this run, when one was minted. A resume reads it
  // back: the resume job does not carry the start request, and does not mint one.
  principal?: string;
  // Set on a child run: the run it was started by, and what for.
  parent?: ParentLink;
}

export interface ParentLink {
  run_id: string;
  run_kind: RunKind;
  role: string;
  key: string;
}

export interface DispatchPayload {
  dispatch_id: string;
  agent_id: string;
  status: "pending" | "complete" | "failed";
  question_id: string | null;
  failure_reason: string | null;
  // Optional because the harness reads none of them: a dispatch is written by a
  // workflow, and which of these it fills is that workflow's business.
  iteration?: number;
  query_intent?: string;
  target_hypothesis_id?: string | null;
  cost_usd?: number;
  calls?: unknown[];
  // What a gated call returned. Written by the harness and by nothing else, and
  // what makes an approved call run once however many times the run resumes.
  result?: unknown;
  // Set on a call to a tool the deployment marks as an emulator, gated or not:
  // the only results whose steps an emulation's coverage report reads.
  tool?: string;
  emulator?: true;
}

// A capability, or a phase's tool, this deployment cannot answer: journalled once
// when the run opens so a blind spot is a ledger fact rather than a log line.
export interface UnboundPayload {
  capability: string;
  reason: string;
  phase_id?: string;
}

// checkpoint_class and directive kind are workflow vocabulary, so they stay
// strings here; the closed set for each lives in the workflow that declares it.
export interface CheckpointPayload {
  checkpoint_id: string;
  checkpoint_class: string;
  question: string;
  raised_at: string;
  // What a workflow needs to answer its own checkpoint. Optional because the
  // harness raises checkpoints too, and its approval gate carries neither.
  raised_iteration?: number;
  context?: Record<string, unknown>;
  // A tool approval's parking turn: what the model reasoned before asking, kept for the
  // call the resumed run records once approved. Capped; never sent back to the model.
  reasoning?: string;
}

// The one a resolution must answer for a run to go on -- the only question a
// supervisor actually asks of one, so every projection reports it the same way.
export interface OpenCheckpoint {
  checkpoint_id: string;
  checkpoint_class: string;
  question: string;
  raised_at: string;
  context: Record<string, unknown>;
}

export function openCheckpoint(checkpoint: CheckpointPayload): OpenCheckpoint {
  const { checkpoint_id, checkpoint_class, question, raised_at } = checkpoint;
  return { checkpoint_id, checkpoint_class, question, raised_at, context: checkpoint.context ?? {} };
}

// The resolution event is what unblocks a run, and nothing else does.
export interface ResolutionPayload {
  checkpoint_id: string;
  actor: string;
  answer: "approve" | "reject";
  text: string;
  resolved_at: string;
  // The operator directive that carried it, when a human answered. Absent on a
  // policy resolution: there was no input, only a rule.
  directive_id?: string | null;
}

export interface DirectivePayload {
  directive_id: string;
  actor: string;
  kind: string;
  text: string;
  created_at: string;
}

export interface PatchPayload {
  target: string;
  id: string;
  fields: Record<string, unknown>;
}

// Its own kind rather than a patch to run status, so Python can report an
// outcome with one indexed query and never reimplements the fold.
// A run picked back up. Nothing marked one, so a run that died and recovered read
// as one that never stopped: the gap in the record had no explanation in it.
// Written only where the run then made progress, so a parked run swept every
// interval leaves one mark rather than one per sweep.
export interface ResumedPayload {
  worker: string;
  // Who put it back on the queue -- the watchdog, the console, an answered
  // checkpoint. Which of those it was is the whole question a reader is asking.
  enqueued_by: string;
}

// One entry per cited result the disposition guard could count (sourceReasons), with
// its named fields by label; a result whose citation names no field is all zeros.
export interface OutsideInfluenceResult {
  capability: string;
  observed: number;
  subject: number;
  outside: number;
  unreported: number;
}

export interface OutsideInfluence {
  // The plugin has a disposition guard, and the count it requires.
  guarded: boolean;
  min_sources: number | null;
  // Its conclusion declares deciding_fields_field.
  declares_fields: boolean;
  // The run's journaled guarded-reader switch; null on a ledger with none.
  reader: boolean | null;
  // Whose reader prompt: the plugin's quarantine override or the default.
  reader_prompt: "default" | "plugin";
  results: OutsideInfluenceResult[];
}

export interface TerminalPayload {
  outcome: RunOutcome;
  reason: string;
  // Set only when a model call is what stopped the run. Older ledgers never carry it.
  stop_cause?: StopCause;
  // What the run leaves behind. Written by the workflow, because only it knows
  // what its deliverable is, and read from here by whoever reports the run out.
  summary?: string;
  handoffs?: TerminalHandoff[];
  proposed_actions?: ProposedAction[];
  // Pending steps agents proposed that this run's close drops, each with why (#7149).
  // Only a completed run whose plugin names a dropped_field sets it.
  dropped_suggestions?: DroppedSuggestion[];
  // How sure the run said it was of its verdict. Only a completed run whose plugin
  // names a confidence_field sets it.
  confidence?: Confidence;
  // The run's verdict, after the guard, for the case it was started from. Only a
  // completed run whose plugin names a disposition_field sets it.
  disposition?: string;
  // A short title for the case the run was started from. Only a completed run whose
  // plugin names a title_field sets it.
  title?: string;
  // When the run finished, chosen as the terminal was sealed. The workflow row
  // stores this as finished_at, and the hunt report's Ended line is the same instant.
  finished_at?: string;
  // What the report stands on (#4962). capped is false on a run with no conclusion;
  // citation_count is absent when the plugin declares no citations field, and
  // grounded when its last review did not say. Older ledgers carry none of them.
  capped?: boolean;
  citation_count?: number;
  grounded?: boolean;
  // Calls the estate failed to a required tool that no later call served, and
  // those tools (#5275). Older ledgers carry neither.
  blind_spots?: number;
  unserved_tools?: string[];
  // The rule guide's questions the conclusion accounted for, and how many of them
  // cite a served estate call the run holds. Only a plugin naming a guide_field sets
  // them, on a run with a conclusion. Older ledgers carry neither.
  guide_questions?: number;
  guide_answered?: number;
  // Who wrote the fields a guarded answer rests on (#7707), for step confidence's
  // outside_influence factor: counts only, never a ref, value, field name or model text.
  // Set on every run with a conclusion. Older ledgers do not carry it.
  outside_influence?: OutsideInfluence;
  // For the row's ending (#6503). asked and held_because: only on a held call, the word
  // asked for and why the guard moved it. review: "upheld" when a completed run's guard
  // checked the call and left it standing. stopped_by: the actor of the abort that ended it.
  asked?: string;
  held_because?: string;
  review?: string;
  stopped_by?: string;
}

// How sure a run may say it is of its verdict.
export const CONFIDENCES = ["low", "medium", "high"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

// The words a run's conclusion may say its disposition in. blocked_attempt is investigate's only.
export const DISPOSITIONS = ["malicious", "suspicious", "benign", "false_positive", "blocked_attempt", "inconclusive", "needs_review"] as const;
// The words that can close a case where autonomy lets the run act, so each must pass a review first.
export const CLOSING: readonly string[] = ["benign", "false_positive", "blocked_attempt"];

// Work the run finished by giving away, each carrying the document it hands over
// rather than a pointer to one: the receiver has no access to this ledger.
export interface TerminalHandoff {
  case_id: string;
  title: string;
  markdown: string;
}

// An action a run's conclusion asks a person to approve. The run takes none of
// them; the backend files each as a pending approval on the run's case.
export interface ProposedAction {
  action_type: string;
  target: string;
  reason: string;
}

// A pending step an agent proposed that the run's close drops; it becomes Not taken
// with this reason. A person's step, or containment for a confirmed attack, never does.
export interface DroppedSuggestion {
  action_id: string;
  reason: string;
}

// What a tool result was: served, visibility_gap or defect. Generated from contracts/facts.json.
export { CALL_CLASSES, type CallClass } from "./sharedFacts.generated.js";

// One tool call, journaled the moment its result is in: what a resume rebuilds the
// transcript from and what a reader cites. ref is the id the model was shown.
export interface CallPayload {
  ref: string;
  // The model turn that asked for it, counted from 1 across resumes.
  turn: number;
  call_id: string;
  tool: string;
  arguments: string;
  // What the model read: credentials masked, scrubbed, capped and delimited.
  result: string;
  ok: boolean;
  failure: string | null;
  // What the structured result said, never the wrapped text. Absent means not recorded (a run from
  // before these were written); null means not applicable. exit_code: a shell tool's command, null for
  // any other tool or a shell that reported none. count: rows the call returned (a single wrapper's own
  // results, or the count the tool stated), null on a failed call or a tool with none to state.
  exit_code?: number | null;
  count?: number | null;
  // Absent only on ledgers written before calls were classified; classOf reads those.
  class?: CallClass;
  // What the model said before asking, on the first call of its turn only.
  thought?: string;
  // What a reasoning model reasoned on that turn, as the gateway returned it, on the same
  // first call. Capped. Shown to a reader only: neither resume nor replay sends it back.
  reasoning?: string;
  duration_ms?: number;
  // How many credentials were masked in result. Absent when there were none.
  redacted?: number;
  // The role that made the call, when it was not the run's one agent: a step a
  // plugin ran under its own prompt and grants.
  role?: string;
  // The agent principal, when the run was started as one.
  actor?: string;
  // Experimental guards: what the model was shown in place of result, which
  // stays the raw text, and the reader's findings it was rendered from.
  shown?: string;
  read?: unknown;
  // In a conversation, the question it was made for, counted from 1. Each question
  // restarts turn, so this is what files a call under the answer it grounded.
  exchange?: number;
  // An MCP-served call: the server that answered and the hash of the tool definition
  // it ran against, which joins the call to the class row's pin. A failed call: the
  // source it was tried against, when it resolved to one, and no hash.
  source_system?: string;
  definition_hash?: string;
  // A failed call only: whose it is, where its kind's default owner (facts.json) is wrong.
  // Absent otherwise, as on every call journaled before owners were.
  owner?: FailureOwner;
  // Made by the Phase's procedure before its agent's first model call, not chosen by
  // the model. Absent on every other call, so readers that count choices leave it out.
  procedure?: true;
}

// The answer the run ends on, in the shape its plugin declared.
export interface ConclusionPayload {
  plugin: string;
  value: Record<string, unknown>;
  // True when the turn cap, not the model, ended the tool loop.
  capped: boolean;
  turns: number;
  cost_usd: number;
  // What the model reasoned on the turn that answered, beside value and never inside it.
  // An answer by tool keeps it on that call too.
  reasoning?: string;
  // Refs of failed calls removed from the cited field of an answer that did not come through
  // conclude, which could not be asked to cite again.
  dropped_refs?: string[];
  // Set when the provider cut the prose answer off before the model finished it, so the
  // terminal says the answer is incomplete even on a resume that reads only this.
  stop_cause?: StopCause;
  // What the run could not settle, off the ledger: open questions, what its answer said it
  // could not settle, and every call the estate failed. Absent on older ledgers.
  declared_gaps?: {
    open_questions: string[];
    declared: string[];
    visibility: { ref: string; tool: string; failure: string | null }[];
  };
}

// The second look: refs the conclusion cited that no step carries are counted
// here, deterministically, whatever the reviewer said.
export interface ReviewPayload {
  stance: "uphold" | "overturn" | "insufficient" | "skipped";
  reasons: string;
  missing: string[];
  cited: string[];
  // Cited refs no call holds, and cited refs whose calls failed: neither supports the answer.
  // failed_refs is absent on a review written before they were told apart.
  unknown_refs: string[];
  failed_refs?: string[];
  // Set when the plugin guards a field: the value it asked for, and the value the
  // run ends on once the guard has been applied.
  guarded?: { field: string; asked: string; final: string };
  // Set when the reviewer itself could not answer.
  failure?: string;
  // Set when the plugin requires a record: whether it links a cited, served result
  // to a hypothesis. A guarded answer with no such link does not stand.
  grounded?: boolean;
  // Set when the guard counts sources: the distinct capabilities among the cited,
  // served, non-empty results. Fewer than the guard asks and the answer does not stand.
  sources?: { counted: string[]; required: number };
  // Set on a dismissal that fell short of the checks above: whether its conclude was told what
  // it lacked, or why it was not (too few turns left, or too few counted capabilities bound).
  dismissal_ask?: "asked" | "skipped_turns" | "skipped_sources_unavailable";
  // The child run the reviewer ran as.
  child_run_id?: string;
}

// One model call's input, content-addressed. Every hash names a content event on
// this ledger, so a replay rebuilds the input from the ledger alone and diffs it.
export interface FramePayload {
  role: string;
  // Model calls by this role in this run, counted from 1 across resumes.
  call: number;
  model_id: string;
  provider_type: string;
  sampling: Record<string, unknown>;
  system: string;
  task: string;
  // The rendered recall block, which the recall event's rows render to.
  recall: string;
  // The rendered entity-facts block, which the facts event renders to. Absent when
  // the run's prefix carried none, as every frame before #4742 did.
  facts?: string;
  tools: { id: string; hash: string }[];
  // Every skill the plugin offers, by the hash of the body load_skill would return.
  skills: { name: string; hash: string }[];
  // The calls whose results the input carries, in order, by ref. Messages from
  // before the run -- a conversation's own history -- are hashed in history.
  transcript: string[];
  history: string | null;
  // How the transcript was trimmed: the fold policy, how many messages it folded, and the
  // model window's lower ceiling when set (#2125). Deterministic, so a replay folds the same.
  fold: { policy: Record<string, number> | null; folded: number; ceiling?: number };
  // The transient ask after the transcript, and the answer's schema, on an emission.
  tail: string | null;
  emit: string | null;
  // The hash of the whole request: messages, tool schemas and emission schema.
  input: string;
  // Every part of the input above was masked of sign-in values before it was hashed, so a
  // replay masks what it rebuilds from the journal the same way. Absent on a frame recorded
  // before masking, which rebuilds exactly as it was sent.
  masked?: true;
  // Personal data (payment cards, IBANs, US SSNs) was masked too: the install-wide setting
  // was on for this call. Absent when it was off.
  personal?: true;
}

export interface ContentPayload {
  hash: string;
  text: string;
}

// The parent's end of a child run's link: written when the child has ended.
export interface ChildPayload {
  child_run_id: string;
  role: string;
  key: string;
  outcome: RunOutcome | "waiting_approval";
  reason: string;
  cost_usd: number;
}

// The hypothesis record's kernel shape. A plugin may write a richer one under the
// same kind (the hunt's carries its verdict machinery); every field here is in it.
export interface HypothesisPayload {
  hypothesis_id: string;
  statement: string;
  status: HypothesisStatus;
  provenance: string;
  resolution_reason: string | null;
  // The subjects a start named that could not be read, with the reason for each.
  refused_subjects?: { key: string; reason: string }[];
}

// Evidence bearing on a hypothesis. evidence_id is a call ref in a plain run and
// an evidence record in a run that keeps its own.
export interface LinkPayload {
  evidence_id: string;
  hypothesis_id: string;
  relation: "supports" | "weakens" | "neither";
}

export interface QuestionPayload {
  question_id: string;
  question: string;
  status: "open" | "closed" | "parked";
  hypothesis_id: string | null;
  closed_reason?: string | null;
}

// Two call refs joined on a key the result text of both holds, checked when filed.
// A client address is held as "address:port" ("[v6]:port"): it joins nothing without its port.
export const JOIN_KEYS = ["trace_id", "mcp_session_id", "conversation_id", "tool_call_id", "principal", "client_address"] as const;
export type JoinKey = (typeof JOIN_KEYS)[number];

export interface JoinPayload {
  left_ref: string;
  right_ref: string;
  key: JoinKey;
  value: string;
}

// The run's guarded-reader switch as it started: from the stored setting, from a setting that
// could not be read (on), or from the ledger of a run begun before the switch was journaled.
export interface GuardedReaderPayload {
  on: boolean;
  from: "setting" | "unreadable" | "ledger";
}

export interface RunEventPayloads {
  run: RunPayload;
  spend: SpendPayload;
  // The read of episodic memory the run opened on, verbatim. Journaled because
  // the prefix carries the rows but nothing else records them, and a rebuild that
  // re-reads memory reads a neighbourhood that has moved since (ADR 0015).
  // With the guarded reader on, the reader's read of the rows and what the prefix showed.
  recall: RecallPayload & { guarded?: { shown: string; read: unknown } };
  // The entity-facts read an investigation opened on, verbatim, for the same reason:
  // the prefix carries the rows and a replay renders them from here, not the table.
  facts: FactsPayload;
  dispatch: DispatchPayload;
  checkpoint: CheckpointPayload;
  resolution: ResolutionPayload;
  directive: DirectivePayload;
  patch: PatchPayload;
  resumed: ResumedPayload;
  terminal: TerminalPayload;
  call: CallPayload;
  conclusion: ConclusionPayload;
  review: ReviewPayload;
  frame: FramePayload;
  content: ContentPayload;
  child: ChildPayload;
  hypothesis: HypothesisPayload;
  link: LinkPayload;
  question: QuestionPayload;
  join: JoinPayload;
  guarded_reader: GuardedReaderPayload;
}

// snapshot holds the digest presented to the lead. Selected only by replay and
// never by the fold: decision events reach 56.7 KB and a long run tens of MB.
export interface EventEnvelope<K extends string, P> {
  run_id: string;
  run_kind: RunKind;
  seq: number;
  ts: string;
  kind: K;
  payload: P;
  snapshot?: unknown;
  schema_version: number;
}

type EventsOf<M> = { [K in keyof M & string]: EventEnvelope<K, M[K]> }[keyof M & string];

export type RunEvent = EventsOf<RunEventPayloads>;

// What a workflow's ledger holds: the domain-free kinds plus its own. A kind the
// workflow declares itself is read in its shape, not the kernel's.
export type AgentEvent<M> = Exclude<RunEvent, { kind: keyof M }> | EventsOf<M>;

// What is appended. seq and ts are assigned by the repository, so no caller can
// choose its own position in the log.
export type NewEvent<M> = Omit<AgentEvent<M>, "seq" | "ts" | "schema_version">;
