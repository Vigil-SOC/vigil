// Named rather than default: ajv is CJS, so under the image build's NodeNext
// resolution a default import lands on module.exports.default. The named export
// exists in both, so this one line satisfies `bundler` and NodeNext alike.
import { Ajv, type ErrorObject, type ValidateFunction } from "ajv";
import { GatewayExhausted } from "./limiter.js";
import { ModelSilent, OutputCapReached, UnparsedCall } from "./wire.js";
import { ZERO_TOKENS, type Refusal, type SpendPayload, type TokenCounts } from "../contracts/budget.js";
import type { CallPayload, CheckpointPayload, DispatchPayload, FramePayload, NewEvent, ResolutionPayload, StopCause, TerminalPayload } from "../contracts/events.js";
import { factsPayloadOf, type FactsPayload } from "../contracts/facts.js";
import { hasRecall, isRecalled, recalledNotesOf, recalledNotes, RECALL_TOOL, type RecallPayload } from "../contracts/memory.js";
import { ToolBoundsViolation, type RegisteredTool, type ToolResult } from "../contracts/tool.js";
import {
  approvalId,
  TOOL_APPROVAL,
  type Attempt,
  type Harness,
  type Outcome,
  type Pending,
  type Status,
  type TurnConfig,
} from "./loop.js";
import { ProviderError, stopCauseOf, type Cut, type Message, type Served, type ToolCall, type ToolSchema, type Turn, type TurnRequest } from "./provider.js";
import { assemble, canonical, DEFAULT_FOLD, maskedMessage, prefixOf, renderFacts, renderRecall, withInstructions, windowCeiling, type FoldPolicy, type Prefix } from "./context.js";
import { failuresOf, renderBrief, type Failed, type Phase, type Recorded } from "./brief.js";
import { createHash } from "node:crypto";
import { personalDataMasking, reasoned, redactCredentials, scannerFor, scrub, wrap } from "./security.js";
import type { State } from "./seams.js";
import { errorFields, logger } from "./log.js";
import { recallReadOf } from "./guards.js";
import { firstTerminal } from "../ledger/terminal.js";

// Journaled from record without a checkpoint. An approvals entry would park
// the run before the check runs; the dispatch id is the call's, not an approval id.
const CANDIDATE_CHECK = "check_detection_candidate";

// A local tool the guarded reader leaves alone: the run talking to itself.
const exempt = (tool: RegisteredTool): boolean => tool.local && tool.guarded !== true;

// The schema as a tool the kernel owns: never granted, never dispatched, and not a result
// the run gathered. A valid call is the answer; anything else falls back to the emission turn.
export const SUBMIT_TOOL = "submit_answer";

// What a run reports as it happens. The first three are the provider's, relayed;
// the rest are the harness's, and a run ends on exactly one of the last three.
export type StreamEvent<T = unknown> =
  | { type: "text_delta"; text: string }
  | { type: "reasoning_delta"; text: string }
  | { type: "usage"; payload: SpendPayload }
  | { type: "tool_call"; call: ToolCall }
  | { type: "tool_result"; call: ToolCall; attempt: Attempt; ref?: string; procedure?: true }
  // Once the declared calls are done: how many were made, and why the rest were not.
  | { type: "procedure"; made: number; handed_back: string | null }
  | { type: "folded"; folded: number; remaining: number }
  // Before every model call: what it is about to be shown. The caller journals it.
  | { type: "frame"; frame: FrameSeen }
  | { type: "approval_required"; pending: Pending }
  | { type: "done"; outcome: Outcome<T> }
  | { type: "failed"; outcome: Outcome<T> };

export type TurnStream<T> = AsyncGenerator<StreamEvent<T>, Outcome<T>>;

// One model call's input, in its parts. The transcript is the caller's history then this
// stream's calls; a caller holding the ledger names those calls and hashes the rest.
export interface FrameSeen {
  role: string;
  model_id: string;
  provider_type: string;
  sampling: Record<string, unknown>;
  system: string;
  task: string;
  recall: string;
  facts: string;
  tools: readonly ToolSchema[];
  // The caller's history: how many messages, and the messages themselves.
  history: readonly Message[];
  // Tool results this stream has added to the transcript since it started.
  results: number;
  fold: { policy: FoldPolicy | null; folded: number; ceiling?: number };
  tail: string | null;
  emit: Record<string, unknown> | null;
  input: string;
  // Personal data was masked out of this input too.
  personal: boolean;
}

// The one hash every reader of a frame agrees on: messages, tools and the
// emission schema, key-sorted.
export function inputHash(messages: readonly Message[], tools: readonly ToolSchema[], emit: Record<string, unknown> | null): string {
  return contentHash(JSON.stringify(canonical({ messages, tools, emit })));
}

export function contentHash(text: string): string {
  return `sha256:${createHash("sha256").update(text).digest("hex")}`;
}

// Generic over the workflow's kinds only so any workflow fits. The loop appends
// none of them and reads only the domain-free set.
export function streamTurn<T, Kinds extends Record<string, unknown> = Record<never, never>>(
  cfg: TurnConfig,
  harness: Harness<Kinds>,
): TurnStream<T> {
  return new Run<T, Kinds>(cfg, harness).execute();
}

// Credentials (and personal data, when on) out of a part of a model call's input, in place;
// a second pass changes nothing.
function mask<V>(value: V, personal: boolean): V {
  return redactCredentials(value, personal).value;
}

// For a caller that wants the outcome and nothing that happened on the way to it.
export async function drain<T>(stream: TurnStream<T>): Promise<Outcome<T>> {
  for (;;) {
    const next = await stream.next();
    if (next.done) return next.value;
  }
}

class Run<T, Kinds extends Record<string, unknown>> {
  private readonly scan: ReturnType<typeof scannerFor>;
  private readonly tools: readonly RegisteredTool[];
  private readonly calls: Attempt[] = [];
  private readonly rejected: string[] = [];
  private readonly transcript: Message[] = [];
  private prefix: Prefix = { system: "", tools: [], recall: "" };
  private lastFold = 0;
  // Null until a write-up dies: retrying the largest request a role can send, unchanged,
  // is three times the cost for the same answer, so the retry sends less.
  private tightened: FoldPolicy | null = null;
  private folds = 0;
  private turns = 0;
  // The rounds the role may search in: all of max_turns, less the one the answer takes when it comes inside the cap.
  // A prose role's answer always does, so a lookup's results are never the last thing a turn paid for.
  private searches = 0;
  private capped = false;
  private spent = 0;
  private prose = "";
  // Why the provider stopped the turn the prose answer came from before the model finished it.
  private cut: Cut | undefined;
  private results = 0;
  // Set once the model has been asked to keep going, and the ask it is carrying.
  private nudged = false;
  private nudge: string | null = null;
  // A submit call that did not match the schema: the emission turn starts from its correction.
  private refusedSubmit: { content: string; parsed: unknown; reason: string; cut: Cut | undefined } | null = null;
  private readonly folder: Folder<Kinds>;
  // The install-wide personal-data setting, read once as the turn starts so every part of
  // its input is masked alike.
  private personal = false;

  constructor(
    private cfg: TurnConfig,
    private readonly harness: Harness<Kinds>,
  ) {
    this.scan = scannerFor(cfg.verbs);
    this.tools = harness.registry.granted(cfg.role);
    this.folder = new Folder(harness.state, cfg.run_id);
  }

  // A provider that dies is a run that failed, which is what Outcome is for: it carries
  // the status, the reason and the calls already made, where a thrown error loses all
  // three. An abort still throws, because a cancelled run is not a run that answered.
  async *execute(): TurnStream<T> {
    try {
      return yield* this.attempt();
    } catch (error) {
      if (this.cfg.signal?.aborted === true || hardStop(error)) throw error;
      const reason = error instanceof Error ? error.message : String(error);
      const stop_cause = stopCauseOf(error);
      return yield* announce({ ...this.done("failed", null, reason), ...(stop_cause === undefined ? {} : { stop_cause }) });
    }
  }

  private async *attempt(): TurnStream<T> {
    // Sign-in values are masked where they enter the model's input, once, and everything
    // after reads the masked copy: the frame, the fold note, the recall query, the transcript.
    // Tool definitions, the run's spec and the sources of recall and facts stay as written.
    const { cfg } = this;
    this.personal = await personalDataMasking();
    const personal = this.personal;
    this.cfg = { ...cfg, task: mask(cfg.task, personal), ...(cfg.history === undefined ? {} : { history: cfg.history.map((one) => maskedMessage(one, personal)) }) };
    this.transcript.push(...(this.cfg.history ?? []));

    // Recalled once and rendered into the opening turn, never re-recalled per
    // tool turn: a prefix that changes mid-loop is a prefix that cannot cache.
    const schema = this.cfg.schema;
    const submit = schema !== null && this.cfg.submit !== false;
    const offered = this.tools.map(schemaOf);
    const recall = await this.recalled();
    const built = {
      ...prefixOf(
        withInstructions(this.cfg.system, this.harness.instructions),
        submit ? [...offered, { id: SUBMIT_TOOL, description: "Give your final answer, in the shape its parameters describe. Call it alone, once you can answer.", parameters: schema }] : offered,
        [],
        await this.facts(),
      ),
      recall,
    };
    this.prefix = { ...built, system: mask(built.system, personal), recall: mask(built.recall, personal), ...(built.facts === undefined ? {} : { facts: mask(built.facts, personal) }) };

    const reserved = submit ? this.cfg.answer_within_cap === true : schema === null && this.cfg.max_turns > 0;
    this.searches = reserved ? Math.max(0, this.cfg.max_turns - 1) : this.cfg.max_turns;
    const resumed = yield* this.resumeApproved();
    if (resumed !== null) return yield* announce(resumed);
    yield* this.declared();
    const ended = yield* this.toolLoop(submit);
    if (ended !== null) return yield* announce(ended);
    // Prose was already streamed as it arrived, so asking for it again would bill
    // a second call to be told the same thing.
    // A cut-off answer still stands, with its cause beside it: the reader is told it is incomplete.
    if (schema === null) {
      const stop_cause = this.cut === undefined ? undefined : CUT_CAUSE[this.cut];
      return yield* announce({ ...this.done("completed", this.prose as T, "the role answered"), ...(stop_cause === undefined ? {} : { stop_cause }) });
    }
    return yield* announce(yield* this.emit(schema));
  }

  // Two reads, one prefix. Episodic recall is keyed on entities and its result is
  // journaled, because the prefix carries the rows and nothing else records them:
  // a rebuild that read memory again would read a neighbourhood that has moved
  // since, which looks like a passing replay until it looks like a wrong answer.
  // The prose the model reads is rendered from that event, so the rebuild renders
  // the same bytes from the same rows.
  //
  // The cue-shaped read stays for the caller that carries a parent run's own notes
  // forward: it names where to recall from rather than what to recall about.
  //
  // With the guarded reader on, the recalled rows are one result through the same render
  // as a tool's, and the reader's read is journaled on the recall event beside them, so a
  // rebuild shows the same bytes and never asks the reader again.
  private async recalled(): Promise<string> {
    const keys = this.cfg.recall_keys ?? [];
    if (keys.length === 0) return renderRecall(await this.harness.memory.recall(this.cfg.task, this.cfg.recall_limit));

    // Once per run and not once per turn. A workflow whose run is many turns --
    // a lead taking a fresh turn each iteration -- would otherwise read again
    // against a neighbourhood that has moved, moving the prefix inside the run and
    // presenting a later decision with something the earlier ones never saw. The
    // journaled event is that read, so a later turn and a resume re-render it.
    const log = await this.harness.state.read(this.cfg.run_id);
    if (hasRecall(log)) return recallReadOf(log)?.shown ?? renderRecall(recalledNotesOf(log));

    // The run's own start rather than the moment this ran, so a resumed run and a
    // replay sit inside the freshness boundary the first turn did. A turn driven
    // with nothing behind it -- no workflow opened the run, so the ledger is empty
    // -- is its own start, and there is no earlier stamp to read.
    const asOf = log[0]?.ts ?? new Date().toISOString();
    const payload = await this.read(keys, asOf);
    // Journaled whether or not it found anything, and whether or not it happened:
    // an empty read is known-to-be-none, and a replay cannot tell either of those
    // from a read that never ran.
    const notes = isRecalled(payload) ? recalledNotes(payload) : [];
    const text = renderRecall(notes);
    const guards = this.cfg.guards;
    const guarded =
      guards === undefined || notes.length === 0
        ? undefined
        : await guards.read(RECALL_TOOL, JSON.stringify({ keys }), "recall", { ok: true, rows: notes.map((note) => ({ note })), rowCount: notes.length, capped: false, sourceSystem: "memory" }, { text, instruction_like: false, failure: null });
    await this.write({ run_id: this.cfg.run_id, run_kind: this.cfg.run_kind, kind: "recall", payload: guarded === undefined ? payload : { ...payload, guarded } });
    return guarded?.shown ?? text;
  }

  // The entity facts an investigation opens on (#4742), read by the harness as
  // Recall is: once per run, journaled whether it found something, nothing, or could
  // not happen, and re-rendered from that event on later turns, on resume and in a
  // replay. Facts inform and settle nothing, so a read that failed costs the run an
  // aid and the run goes on.
  private async facts(): Promise<string> {
    const ask = this.cfg.facts;
    if (ask === undefined) return "";
    const log = await this.harness.state.read(this.cfg.run_id);
    const held = factsPayloadOf(log);
    if (held !== null) return renderFacts(held);
    // A hunt's opening journaled its read or had nothing to read; asking here would ask sources.
    if (ask.held === true) return "";
    // A run that already showed a model its prefix without facts -- one started
    // before this read existed -- keeps that prefix rather than growing it mid-run.
    if (log.some((one) => one.kind === "frame")) return "";
    const payload = await this.readFacts(ask.keys, ask.case_id);
    await this.write({ run_id: this.cfg.run_id, run_kind: this.cfg.run_kind, kind: "facts", payload });
    return renderFacts(payload);
  }

  private async readFacts(keys: readonly string[], caseId: string | null): Promise<FactsPayload> {
    // Known-to-be-none without asking: a run whose findings named no entity.
    if (keys.length === 0) return { keys: [], case_id: caseId, facts: [], sources_unavailable: {}, dropped_keys: 0 };
    try {
      if (this.harness.memory.facts === undefined) throw new Error("no entity-facts read is wired behind this seam");
      return await this.harness.memory.facts({
        keys,
        caseId,
        asOf: new Date().toISOString(),
        runId: this.cfg.run_id,
        ...(this.cfg.signal === undefined ? {} : { signal: this.cfg.signal }),
      });
    } catch (error) {
      if (this.cfg.signal?.aborted === true || hardStop(error)) throw error;
      return { keys, case_id: caseId, unavailable: error instanceof Error ? error.message : String(error) };
    }
  }

  // A read that cannot be served is journaled as itself and the run goes on.
  // Memory reorders what to look at first and settles nothing, so a run that could
  // not read it has lost an aid rather than an input: failing here would make one
  // outage the end of every run in flight.
  //
  // The shape it is journaled as, and why it is not an empty result, are the
  // contract's: see RecallUnavailable.
  private async read(keys: readonly string[], asOf: string): Promise<RecallPayload> {
    try {
      return await this.harness.memory.entities({
        keys,
        asOf,
        runId: this.cfg.run_id,
        ...(this.cfg.signal === undefined ? {} : { signal: this.cfg.signal }),
      });
    } catch (error) {
      if (this.cfg.signal?.aborted === true || hardStop(error)) throw error;
      return { keys, as_of: asOf, unavailable: error instanceof Error ? error.message : String(error) };
    }
  }

  // The call a person approved runs before the model is asked anything (#5077): its
  // checkpoint holds the tool and arguments, and the executed record keeps it to once.
  // The model then reads it in its transcript, as if the parking turn had gone through.
  private async *resumeApproved(): AsyncGenerator<StreamEvent<T>, Outcome<T> | null> {
    if (this.cfg.resume_approved !== true) return null;
    const fold = await this.folder.advance();
    if (this.settled(fold) !== null) return null;
    // Only the role's latest park: an older approval the model moved on from stays unrun.
    const parked = fold.parked.findLast((one) => one.role === null || one.role === this.cfg.role);
    if (parked === undefined || fold.answered.get(parked.checkpoint_id) !== "approve" || fold.executed.has(parked.checkpoint_id)) return null;
    const tool = this.tools.find((granted) => granted.id === parked.tool);
    if (tool === undefined) return null;
    const result = yield* this.made(tool, { id: `call_${parked.checkpoint_id}`, tool: tool.id, args: parked.args }, parked.checkpoint_id);
    if (this.cfg.park_on_denial === true && !result.ok && result.failure.kind === "denied") {
      return this.done("waiting_approval", null, result.failure.detail);
    }
    return null;
  }

  // The Phase's declared reads, before the model is asked anything: the same door as a
  // call the model makes. A call that cannot be made hands back, never parks: the rest
  // are not made and the model starts with what was.
  private async *declared(): AsyncGenerator<StreamEvent<T>, void> {
    const procedure = this.cfg.procedure;
    // A run the store has settled makes no reads; toolLoop reports how it ended.
    if (procedure === undefined || this.settled(await this.folder.advance()) !== null) return;
    let made = 0;
    let handed_back: string | null = null;
    for (const call of procedure.calls) {
      const tool = this.tools.find((granted) => granted.id === call.tool);
      if (tool === undefined || this.cfg.approvals.has(tool.id)) {
        handed_back = tool === undefined ? `${call.tool} is not among this phase's tools` : `${call.tool} asks a person first`;
        break;
      }
      const result = yield* this.made(tool, call, undefined, true);
      made += 1;
      if (!result.ok) {
        const { failure } = result;
        handed_back = `${call.tool} ${failure.kind === "refused" || failure.kind === "denied" ? "was refused" : "failed"}: ${failure.kind === "timeout" ? `timed out after ${failure.timeoutMs}ms` : failure.detail}`;
        break;
      }
    }
    yield { type: "procedure", made, handed_back: handed_back ?? procedure.handed_back };
  }

  // One call the model did not ask for in this stream, run and recorded as if it had.
  private async *made(tool: RegisteredTool, call: ToolCall, checkpoint?: string, procedure = false): AsyncGenerator<StreamEvent<T>, ToolResult> {
    this.transcript.push(maskedMessage({ role: "assistant", content: "", tool_calls: [call] }, this.personal));
    const measured = await this.invoke(tool, call.args, call.id, checkpoint);
    yield* this.record(call, measured.result, checkpoint, measured.duration_ms, measured.redacted, procedure);
    return measured.result;
  }

  // Returns an outcome only when the run ends here; otherwise the loop stops
  // because the model asked for no tools or because the cap stopped it.
  private async *toolLoop(submit: boolean): AsyncGenerator<StreamEvent<T>, Outcome<T> | null> {
    // When the answer can be a tool call, the round after the search rounds is forced to the
    // submit tool where the wire allows. Inside the cap, a capped role pays for no round past it.
    // A prose role's answer round is asked for text over the same tools, with none to call.
    const prose = this.cfg.schema === null;
    while (this.turns < this.searches + (submit || (prose && this.cfg.max_turns > 0) ? 1 : 0)) {
      const closing = this.turns >= this.searches;
      if (closing) this.capped = true;
      const fold = await this.folder.advance();
      // The answer round is the emission's stand-in, which never looked at the store.
      const settled = closing ? null : this.settled(fold);
      if (settled !== null) return settled;

      const refusal = await this.harness.budget.beginCall();
      if (refusal !== null) return this.exhausted(refusal);

      const said = closing && prose ? LOOKUPS_SPENT : this.nudge;
      this.nudge = null;
      const tail = await this.tailed(closing ? "answering" : "searching", said ?? "", submit || (prose && this.cfg.max_turns > 0));
      const messages = this.assembled(tail ?? "");
      if (this.lastFold > 0) yield { type: "folded", folded: this.lastFold, remaining: messages.length };

      // Search rounds whose history has not folded: mark the last recorded message, never the tail.
      const cacheThrough = !closing && this.lastFold === 0 ? (tail == null ? messages.length - 1 : messages.length - 2) : undefined;
      let turn;
      try {
        turn = yield* this.burn({ messages, tools: this.prefix.tools, ...(cacheThrough === undefined ? {} : { cacheThrough }), ...(closing ? (prose ? { answer: true } : { force: SUBMIT_TOOL }) : {}) }, tail);
      } catch (error) {
        // A model whose tool call could not be read, twice, has not failed the run: what it gathered
        // stands. The search ends and the answer is asked for as an emission (a prose role gets its
        // answer round). Not a transcript too big, so no fold rung is spent on it.
        if (error instanceof UnparsedCall && !(closing && prose) && this.cfg.signal?.aborted !== true) {
          this.rejected.push(`the search ended: the model's tool call could not be parsed twice (${error.message.slice(0, 200)})`);
          this.turns = this.searches;
          this.capped = true;
          if (prose) continue;
          return null;
        }
        // The answer round stands in for the emission, so it gets the emission's recourse:
        // a failed one is asked again by emit() over a folded transcript.
        const tighter = FOLD_LADDER[this.folds];
        if (!closing || prose || error instanceof ModelSilent || error instanceof OutputCapReached || tighter === undefined || this.cfg.signal?.aborted === true || hardStop(error)) throw error;
        this.tightened = tighter;
        this.folds += 1;
        this.rejected.push(`the answer call failed (${error instanceof Error ? error.message : String(error)}); asked again over a folded transcript`);
        return null;
      }
      this.prose = turn.content;
      this.cut = turn.cut;
      const submitted = submit ? turn.tool_calls.find((call) => call.tool === SUBMIT_TOOL) : undefined;
      // A search asked for beside the answer is what the answer waits on; one asked for
      // past the cap is not run. Any further submit is an answer too, not a search.
      const asked = turn.tool_calls.filter((call) => !submit || call.tool !== SUBMIT_TOOL);
      if (closing && prose) this.turns += 1;
      if (closing) return submitted === undefined ? null : this.accepted(submitted);
      this.turns += 1;
      if (asked.length === 0) {
        if (this.stoppedEarly()) {
          this.nudged = true;
          this.nudge = stopped(turn.content);
          continue;
        }
        // The plugin's own word on whether the work is settled, once, and only with turns left: the
        // run is shown the brief again, which states what is open. Nothing open and the loop stops.
        if (!this.nudged && this.turns < this.searches && (await this.cfg.blockers?.(this.searches - this.turns - 1))?.some((one) => one.kind === "unsettled") === true) {
          this.nudged = true;
          this.nudge = stopped(turn.content);
          continue;
        }
        return submitted === undefined ? null : this.accepted(submitted);
      }

      this.transcript.push(maskedMessage({ role: "assistant", content: turn.content, tool_calls: asked }, this.personal));
      for (const call of asked) {
        const tool = this.tools.find((granted) => granted.id === call.tool);
        if (tool === undefined) {
          yield* this.record(call, refused(this.unknown(call.tool)));
          continue;
        }
        const gate = this.gate(tool, call.args, fold);
        if (gate.kind === "park") return await this.park(gate.checkpoint_id, tool.id, call.args, turn.reasoning);
        if (gate.kind === "rejected") {
          yield* this.record(call, { ok: false, failure: { kind: "refused", detail: "a reviewer rejected this call", owner: "operator" } });
          continue;
        }
        // Served from the ledger rather than run again: a resume replays the turn
        // from an empty transcript, and a gated call that acts would act twice.
        if (gate.kind === "served") {
          yield* this.record(call, gate.result, gate.checkpoint_id);
          continue;
        }
        const measured = await this.invoke(tool, call.args, call.id, gate.checkpoint_id);
        yield* this.record(call, measured.result, gate.checkpoint_id, measured.duration_ms, measured.redacted);
        // Journaled first, so a resume shows the model what was denied. No checkpoint:
        // nobody approves this, and the run waits for the ceiling or the role to change.
        if (this.cfg.park_on_denial === true && !measured.result.ok && measured.result.failure.kind === "denied") {
          return this.done("waiting_approval", null, measured.result.failure.detail);
        }
      }
    }

    // The cap stops the tool loop, not the run: a role that gathered something
    // still answers over what it gathered, and says the set was truncated.
    this.capped = true;
    return null;
  }

  // The one door a tail goes through (scripts/check_tail.py): the brief the renderer builds from the
  // run's facts, then what this call is asked, masked whole. The tail is never persisted; frames keep its hash.
  private async tailed(phase: Phase | null, ask: string, answered = false): Promise<string | null> {
    // A step that cannot search has nothing to pace: its cap is zero and the run's limits are not its to watch.
    const silent = phase === null || (this.cfg.own_cap === true && this.cfg.max_turns === 0);
    const brief = silent
      ? ""
      : renderBrief({
          phase,
          turns: { left: this.searches - this.turns, answer: answered },
          own_cap: this.cfg.own_cap === true,
          parks: this.cfg.parks === true,
          budget: this.cfg.brief === "turns" ? null : this.harness.budget.read(),
          record: await this.recordRead(),
          // Tool turns of a run told its full brief: not Ask, compose, a subturn or a child with its own cap.
          failed: phase === "searching" && this.cfg.brief !== "turns" && this.cfg.own_cap !== true ? await this.failedRead() : null,
          // Only a call that can still call conclude is told what blocks it.
          blockers: phase === "searching" ? ((await this.cfg.blockers?.(this.searches - this.turns - 1)) ?? []) : [],
        });
    const joined = [brief, ask].filter((part) => part !== "").join("\n\n");
    return joined === "" ? null : mask(joined, this.personal);
  }

  // A record that cannot be read is a fact the model is told, not a run that fails: the record is its
  // aid, and saying "unknown" is the one thing that keeps it from reading the gap as an empty one.
  private async recordRead(): Promise<Recorded | null> {
    if (this.cfg.record === undefined) return null;
    try {
      return { text: await this.cfg.record() };
    } catch (error) {
      if (this.cfg.signal?.aborted === true || hardStop(error)) throw error;
      return { unknown: error instanceof Error ? error.message : String(error) };
    }
  }

  // The run's failed calls off its ledger, read as callsIn reads them. Like the record, a ledger that
  // cannot be read is told as unknown and the run goes on.
  private async failedRead(): Promise<Failed> {
    try {
      const calls = (await this.harness.state.read(this.cfg.run_id)).filter((one) => one.kind === "call").map((one) => one.payload as CallPayload);
      return failuresOf(calls, this.cfg.run_kind === "hunt");
    } catch (error) {
      if (this.cfg.signal?.aborted === true || hardStop(error)) throw error;
      return { unknown: error instanceof Error ? error.message : String(error) };
    }
  }

  // The submit call as the answer when it holds to the schema. When it does not, the
  // emission turn is asked with what was wrong, as it would be of an emission.
  private accepted(call: ToolCall): Outcome<T> | null {
    const parsed = tryParse(call.args === "" ? "{}" : call.args);
    const held = parsed === undefined ? undefined : conform(this.cfg.schema!, parsed);
    if (held !== undefined && held.problems.length === 0) return this.done("completed", held.value as T, "the role answered");
    const reason = held === undefined ? "the response was not valid JSON" : refusalOf(held);
    this.rejected.push(`${reason}: ${call.args.slice(0, 400)}`);
    // The turn's cut rides along: emit() has no turn of its own to read it from.
    this.refusedSubmit = { content: call.args, parsed, reason, cut: this.cut };
    return null;
  }

  // Stopped with turns in hand and next to nothing gathered, and not yet asked.
  private stoppedEarly(): boolean {
    const persist = this.cfg.persist;
    if (persist === undefined || this.nudged || this.turns >= this.searches) return false;
    return this.gathered() < persist.min_results;
  }

  // Results from tools outside this process: what the run has looked at. A playbook or a
  // record write is not looking; a resumed run's history counts whole.
  // A registered tool outside the grant keeps its wording; a name that matches nothing
  // says so, and names the granted tool it was plainly meant to be. Never run under it.
  private unknown(name: string): string {
    if (this.harness.registry.registered(name)) return `${name} is not granted to ${this.cfg.role}`;
    const meant = closestTool(name, this.tools.map((tool) => tool.id));
    return `there is no tool named ${name}` + (meant === null ? "" : `; did you mean ${meant}?`);
  }

  private gathered(): number {
    const local = new Set(this.tools.filter((tool) => tool.local).map((tool) => tool.id));
    const prior = (this.cfg.history ?? []).filter((message) => message.role === "tool").length;
    return prior + this.calls.filter((attempt) => !local.has(attempt.tool)).length;
  }

  // The store is the authority on whether the run is still going, so one
  // cancelled or answered out of band is seen on the next pass rather than never.
  private settled(fold: Fold): Outcome<T> | null {
    if (fold.terminal !== null && this.cfg.after_terminal !== true) {
      const status: Status = fold.terminal.outcome === "completed" ? "completed" : "failed";
      return this.done(status, null, `the ledger already ended this run: ${fold.terminal.reason}`);
    }
    if (fold.open === null) return null;
    const outcome = this.done("waiting_approval", null, `the ledger holds an open checkpoint, ${fold.open}`);
    return { ...outcome, pending: { checkpoint_id: fold.open, tool: null, args: null } };
  }

  // An approval says a call may go through; the executed record says it already
  // has. Only the second stops a resume making the same call a second time.
  private gate(tool: RegisteredTool, args: string, fold: Fold): Gate {
    if (!this.cfg.approvals.has(tool.id)) return { kind: "allowed" };
    const checkpoint_id = approvalId(this.cfg.run_id, tool.id, args);
    const served = fold.executed.get(checkpoint_id);
    if (served !== undefined) return { kind: "served", checkpoint_id, result: served };
    const answer = fold.answered.get(checkpoint_id);
    if (answer === undefined) return { kind: "park", checkpoint_id };
    return answer === "approve" ? { kind: "allowed", checkpoint_id } : { kind: "rejected" };
  }

  private async invoke(
    tool: RegisteredTool,
    rawArgs: string,
    callId: string,
    checkpointId?: string,
  ): Promise<{ result: ToolResult; duration_ms: number; redacted?: number }> {
    const started = performance.now();
    const finish = (result: ToolResult, redacted = 0): { result: ToolResult; duration_ms: number; redacted?: number } => ({
      result,
      duration_ms: Math.max(0, Math.round(performance.now() - started)),
      ...(redacted === 0 ? {} : { redacted }),
    });
    const parsed = parseArgs(exempt(tool) ? rawArgs : (this.cfg.guards?.resolve(rawArgs) ?? rawArgs));
    if (parsed === null) {
      return finish({ ok: false, failure: { kind: "invalid_args", detail: "arguments were not valid JSON" } });
    }
    // Every tool's arguments are held to the schema the model was shown, before anything
    // runs, and a local tool's with whatever else it checks before it writes, in one refusal.
    // A schema that will not compile leaves its tool's calls unchecked rather than refused.
    let args = parsed;
    let dropped: string[] = [];
    const held = checkable(tool) ? conform(tool.parameters, parsed) : null;
    if (held !== null) {
      let more: string[] = [];
      if (tool.local) {
        try {
          more = (await tool.check?.(held.value)) ?? [];
        } catch (error) {
          // The tool's own reads failing is the estate not answering, as it would be inside the call.
          return finish({ ok: false, failure: { kind: "backend_error", detail: error instanceof Error ? error.message : String(error) } });
        }
      }
      if (held.problems.length + more.length > 0) {
        const kind = more.length > 0 ? "refused" : "invalid_args";
        return finish({ ok: false, failure: { kind, detail: refusalOf(held, more) } });
      }
      ({ value: args, dropped } = held);
    }
    // Masked where it enters the run, so the model, the ledger and every plugin hold one
    // value, and before a cap that could cut a credential past recognising.
    const { value, redacted } = redactCredentials(
      await this.harness.dispatch.invoke(
        tool,
        args,
        this.cfg.signal,
        this.cfg.agent_id,
        checkpointId === undefined ? undefined : { runId: this.cfg.run_id, checkpointId },
        callId,
      ),
      this.personal,
    );
    // The model is told what it sent that was not taken.
    if (value.ok && dropped.length > 0) return finish({ ...value, rows: [...value.rows, { ignored: dropped }], rowCount: value.rowCount + 1 }, redacted);
    return finish(value, redacted);
  }

  // The one path a result takes, and where wrap scans it. A gated call is journaled
  // with its outcome, so a later attempt is served from the ledger instead of run.
  private async *record(
    call: ToolCall,
    result: ToolResult,
    gated?: string,
    duration_ms?: number,
    redacted?: number,
    procedure = false,
  ): AsyncGenerator<StreamEvent<T>, void> {
    yield { type: "tool_call", call };
    const refs = this.cfg.refs;
    const ref = refs === undefined ? undefined : `${refs.prefix}${refs.offset + this.calls.length + 1}`;
    const wrapped = wrap(call.tool, result, this.scan, this.cfg.result_cap, ref);
    // Guarded: an estate result that answered goes to the reader, and the model sees
    // its findings. A failure goes through the guards too: a backend's error can echo
    // the query, and with it a value a handle filled in. Local tools are the run
    // talking to itself, so they reach the model as they are, unless marked as
    // returning stored or estate data (readByGuards).
    const tool = this.tools.find((granted) => granted.id === call.tool);
    const guards = this.cfg.guards;
    const guardRef = ref ?? guards?.refAt(this.calls.length + 1) ?? "";
    const guarded =
      guards === undefined || tool === undefined || exempt(tool)
        ? undefined
        : result.ok
          ? await guards.read(call.tool, call.args, guardRef, result, wrapped)
          : { shown: guards.failed(call.tool, guardRef, wrapped), read: null };
    const attempt: Attempt = {
      tool: call.tool,
      args: call.args,
      result,
      wrapped,
      ...(duration_ms === undefined ? {} : { duration_ms }),
      ...(redacted === undefined ? {} : { redacted }),
      ...(guarded === undefined ? {} : { shown: guarded.shown, read: guarded.read }),
    };
    this.calls.push(attempt);
    this.transcript.push({ role: "tool", call_id: call.id, content: guarded?.shown ?? wrapped.text });
    this.results += 1;
    // An emulator's answer is journaled gated or not, stamped, so its steps are read
    // only from calls the deployment marked (#5062).
    const emulator = this.cfg.emulators?.has(call.tool) === true && tool !== undefined;
    if (gated !== undefined) await this.journalExecuted(gated, call.tool, result, emulator);
    else if (emulator || call.tool === CANDIDATE_CHECK) await this.journalExecuted(`dsp-${call.id}`, call.tool, result, emulator);
    yield { type: "tool_result", call, attempt, ...(ref === undefined ? {} : { ref }), ...(procedure ? { procedure: true as const } : {}) };
  }

  // The dispatch event's own id is the checkpoint's, so the next pass finds it by
  // the same derivation that raised the approval.
  private async journalExecuted(checkpointId: string, tool: string, result: ToolResult, emulator = false): Promise<void> {
    const payload: DispatchPayload = {
      dispatch_id: checkpointId,
      agent_id: this.cfg.role,
      status: result.ok ? "complete" : "failed",
      question_id: null,
      failure_reason: result.ok ? null : result.failure.kind,
      result,
      ...(emulator ? { tool, emulator: true as const } : {}),
    };
    await this.write({ run_id: this.cfg.run_id, run_kind: this.cfg.run_kind, kind: "dispatch", payload });
  }

  private async *emit(schema: Record<string, unknown>): AsyncGenerator<StreamEvent<T>, Outcome<T>> {
    // The ask and any correction are the transient tail: they belong to this
    // attempt, so they are re-rendered rather than written into the transcript.
    const refused = this.refusedSubmit;
    // A run the cap stopped answers over its open record, told what it spent and that searching is over.
    let tail = refused === null ? EMIT_ASK : corrected(refused.content, refused.reason, stopOf(refused.cut, refused.content, refused.parsed));
    // The schema is shown masked; the answer is still held to the schema as written.
    const shown = mask(schema, this.personal);

    // The last attempt's emission when it parsed but missed the schema: a caller may keep what in it is sound.
    let rejectedValue: unknown;
    // Why the last attempt stopped short, when it did: the failed outcome's cause comes from it.
    let cut: Cut | null = null;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      rejectedValue = undefined;
      cut = null;
      const refusal = await this.harness.budget.beginCall();
      if (refusal !== null) return this.exhausted(refusal);

      // A write-up that died has still gathered everything behind it, so the only thing
      // worth changing before asking again is how much it is asked over.
      // A rejected emission is quoted back in the tail, so the tail is masked each time it is shown.
      // Built outside the try: a read that must end the run is not a call to ask again over less.
      const masked = (await this.tailed(this.capped ? "over" : null, tail)) ?? "";
      let turn;
      try {
        turn = yield* this.burn({ messages: this.assembled(masked), tools: [], emit: shown }, masked);
      } catch (error) {
        // A silent model is a gateway fault, not a transcript too big to answer: asking
        // again over less would only spend the empty replies again. Nor does folding
        // give a model that thought through the whole output cap any more of it.
        const tighter = FOLD_LADDER[this.folds];
        if (error instanceof ModelSilent || error instanceof OutputCapReached || tighter === undefined || this.cfg.signal?.aborted === true) throw error;
        this.tightened = tighter;
        this.folds += 1;
        this.rejected.push(`the emission call failed (${(error as Error).message}); asked again over a folded transcript`);
        attempt -= 1;
        continue;
      }

      const parsed = tryParse(turn.content);
      const held = parsed === undefined ? undefined : conform(schema, parsed);
      if (held !== undefined && held.problems.length === 0) {
        return this.done("completed", held.value as T, "the role answered");
      }

      // Pasting the body back is the right correction for a model that got the
      // shape wrong, and the wrong one for a model that ran past the output
      // ceiling: it makes the retry's input larger than the attempt that failed
      // and asks for an answer just as long, so the ceiling is hit again. That is
      // what the ladder already exists for, so a cut-off emission folds and is
      // told what to do differently rather than shown itself.
      cut = stopOf(turn.cut, turn.content, parsed);
      // A filter stop is not a length problem: no fold, no ask for shorter fields. Asked once more, plainly.
      if (cut === "content_filter") {
        this.rejected.push("the provider's content filter stopped the emission before it finished");
        tail = corrected("", "", cut);
        continue;
      }
      if (cut === "length") {
        const tighter = FOLD_LADDER[this.folds];
        this.rejected.push("the emission ran past the output ceiling and was cut off mid-JSON; asked again for a shorter answer");
        tail = corrected("", "", cut);
        if (tighter !== undefined) {
          this.tightened = tighter;
          this.folds += 1;
          attempt -= 1;
        }
        continue;
      }

      // A call in place of an answer has no body to quote, so the reason names the call.
      const called = turn.content === "" && turn.tool_calls.length > 0;
      const reason = called
        ? `the model called ${turn.tool_calls.map((call) => call.tool).join(", ")} instead of answering`
        : held === undefined ? "the response was not valid JSON" : refusalOf(held);
      rejectedValue = held?.value;
      this.rejected.push(called ? reason : `${reason}: ${turn.content.slice(0, 400)}`);
      // The rejected emission goes back as the assistant turn it was, or the model
      // is asked to correct something it cannot see.
      tail = corrected(turn.content, reason, null);
    }

    const outcome = this.done("failed", null, `the role never emitted a valid answer: ${this.rejected.join(" | ")}`);
    return {
      ...outcome,
      emission_rejected: true,
      ...(rejectedValue === undefined ? {} : { rejected_value: rejectedValue }),
      ...(cut === null ? {} : { stop_cause: CUT_CAUSE[cut] }),
    };
  }

  // Prefix, then the folded history, then a tail that is never persisted. What
  // summarising drops is the fold's to decide, and the edges are never dropped.
  private assembled(working = ""): Message[] {
    const { messages, folded } = assemble(
      this.prefix,
      this.cfg.task,
      this.transcript,
      working,
      summariseFolded,
      this.tightened ?? DEFAULT_FOLD,
      windowCeiling(this.cfg.context_window),
    );
    this.lastFold = folded;
    return messages;
  }

  // One model call, journaled as the provider reports it rather than after it
  // returns: a call that dies mid-turn has still put its spend on the ledger.
  private async *burn(request: Omit<TurnRequest, "signal">, tail: string | null): AsyncGenerator<StreamEvent<T>, Omit<Turn, "tokens">> {
    yield { type: "frame", frame: this.frame(request, tail) };
    const signal = this.cfg.signal ? { signal: this.cfg.signal } : {};
    const tool_calls: ToolCall[] = [];
    let content = "";
    let reasoning = "";
    let cut: Cut | undefined;
    let billed = false;
    let settled = false;
    // Flagged between the record and the write, because those are two failures with
    // one reservation between them. record() is what hands the call back; if the
    // ledger write then throws, a flag set after both would still be false and the
    // finally below would hand the same call back twice. Math.max keeps the pool
    // non-negative, so the symptom is not a crash but a ceiling that quietly shrinks
    // -- the overrun this release exists to prevent, arriving by the other door.
    // The call's outcome and its requests ride on its one spend, so the cost folds stay as they are.
    // Recorded with how it ended, so the pool sees the call's limiter waits too.
    const settle = async (tokens: TokenCounts, how: Pick<SpendPayload, "outcome" | "error" | "attempts" | "usage_reported" | "queued">, served?: Served): Promise<SpendPayload> => {
      const payload = { ...(await this.priced(tokens, served)), ...how };
      this.harness.budget.record(payload);
      this.spent += payload.cost_usd ?? 0;
      settled = true;
      await this.journal(payload);
      return payload;
    };

    try {
      for await (const event of this.harness.provider.stream({ ...request, ...(this.cfg.live === true ? { live: true } : {}), ...signal })) {
        if (event.type === "tool_call") tool_calls.push(event.call);
        else if (event.type === "text_delta") {
          content += event.text;
          yield event;
        } else if (event.type === "reasoning_delta") {
          reasoning += event.text;
          yield event;
        }
        else {
          billed = true;
          cut = event.cut;
          const how = { outcome: "ok" as const, ...(event.attempts === undefined ? {} : { attempts: event.attempts }), ...(event.queued === undefined ? {} : { queued: event.queued }) };
          yield { type: "usage", payload: await settle(event.tokens, how, event.served) };
        }
      }
    } catch (error) {
      // Only when the provider died without reporting: it carries what it burned
      // precisely so a failure before the usage event is not spend the pool loses.
      if (!billed) {
        const attempts = error instanceof ProviderError ? error.attempts : undefined;
        const queued = error instanceof ProviderError ? error.queued : undefined;
        // A ProviderError's default tokens are zeros nobody reported, the same as no error tokens at all.
        const tokens = error instanceof ProviderError ? error.tokens : ZERO_TOKENS;
        const reported = tokens.input + tokens.output + tokens.cache_read + tokens.cache_write > 0;
        await settle(tokens, {
          outcome: "failed",
          error: (error instanceof Error ? error.message : String(error)).slice(0, 500),
          ...(attempts === undefined ? {} : { attempts }),
          ...(queued === undefined ? {} : { queued }),
          ...(reported ? {} : { usage_reported: false as const }),
        });
      }
      throw error;
    } finally {
      // beginCall held this call against the ceiling and nothing else hands it back:
      // pricing can fail, and an abandoned generator never reaches either arm above.
      if (!settled) this.harness.budget.release();
    }

    return { content, tool_calls, ...(reasoning === "" ? {} : { reasoning }), ...(cut === undefined ? {} : { cut }) };
  }

  private frame(request: Omit<TurnRequest, "signal">, tail: string | null): FrameSeen {
    const emit = request.emit ?? null;
    return {
      role: this.cfg.role,
      model_id: this.harness.provider.model,
      provider_type: this.harness.provider.provider_type,
      sampling: { ...(this.harness.provider.sampling ?? {}) },
      system: this.prefix.system,
      task: this.cfg.task,
      recall: this.prefix.recall,
      facts: this.prefix.facts ?? "",
      tools: request.tools,
      history: this.cfg.history ?? [],
      results: this.results,
      fold: {
        policy: this.tightened,
        folded: this.lastFold,
        ...(this.cfg.context_window === undefined ? {} : { ceiling: windowCeiling(this.cfg.context_window) }),
      },
      tail,
      emit,
      input: inputHash(request.messages, request.tools, emit),
      personal: this.personal,
    };
  }

  // Priced before settle() records it, so the spend fold is in dollars and the pool has something
  // to hold. Null when nothing priced it: an unpriced call is not a free one.
  // A call the gateway's fallback answered is priced and named as that model.
  private async priced(tokens: TokenCounts, served?: Served): Promise<SpendPayload> {
    const asked = { model_id: this.harness.provider.model, provider_type: this.harness.provider.provider_type };
    const { model_id, provider_type } = served ?? asked;
    const priced = await this.harness.budget.priceOf(model_id, provider_type, tokens);
    const payload: SpendPayload = {
      model_id,
      provider_type,
      ...(served === undefined ? {} : { fallback_from: asked }),
      role: this.cfg.role,
      tokens,
      cost_usd: priced.cost_usd,
      pricing_source: priced.source,
      rates: priced.rates,
      fetched_at: priced.fetched_at,
    };
    return payload;
  }

  // Split from the pricing above so the reservation is handed back in one place and
  // journalled in another: the caller marks the call settled between them.
  private async journal(payload: SpendPayload): Promise<void> {
    const to = this.cfg.spend_to;
    if (to === undefined) {
      await this.write({ run_id: this.cfg.run_id, run_kind: this.cfg.run_kind, kind: "spend", payload });
      return;
    }
    const event = { run_id: to.run_id, run_kind: to.run_kind, kind: "spend", payload } as unknown as NewEvent<Kinds>;
    await this.harness.state.append(to.run_id, [event]);
  }

  // The parking turn's reasoning goes on the checkpoint: the approved call is recorded by
  // the resumed process, which never saw that turn.
  private async park(checkpoint_id: string, tool: string, args: string, reasoning?: string): Promise<Outcome<T>> {
    const payload: CheckpointPayload = {
      checkpoint_id,
      checkpoint_class: TOOL_APPROVAL,
      question: `${this.cfg.role} wants to call ${tool} with ${args}. Approve?`,
      raised_at: new Date().toISOString(),
      // Carried onto the approval row, so the invoke door can require this
      // call and these arguments rather than any approved checkpoint.
      context: { tool, args },
      // Not a conversation's: its reader saw the reasoning live, and chat keeps none (#5664).
      ...(reasoning === undefined || this.cfg.live === true ? {} : { reasoning: reasoned(reasoning) }),
    };
    await this.write({ run_id: this.cfg.run_id, run_kind: this.cfg.run_kind, kind: "checkpoint", payload });
    const outcome = this.done("waiting_approval", null, `parked on approval for ${tool}`);
    return { ...outcome, pending: { checkpoint_id, tool, args } };
  }

  // Written as it happens, not returned to be written: a workflow cannot discard
  // what is already on the ledger, and a killed process has still recorded it.
  private async write(event: NewEvent<Record<never, never>>): Promise<void> {
    await this.harness.state.append(this.cfg.run_id, [event as unknown as NewEvent<Kinds>]);
  }

  private exhausted(refusal: Refusal): Outcome<T> {
    // Without this a run refused at $14.20 of $15.00 reads as a premature stop.
    const committed =
      refusal.reason === "cost_exhausted" && (refusal.in_flight_usd ?? 0) > 0
        ? ` ($${refusal.used_usd.toFixed(4)} spent of $${refusal.limit_usd.toFixed(2)}, ` +
          `with $${refusal.in_flight_usd!.toFixed(4)} committed to calls still open)`
        : "";
    const reason = `the budget refused another iteration: ${refusal.reason}${committed}`;
    return { ...this.done("failed", null, reason), refusal };
  }

  private done(status: Status, value: T | null, reason: string): Outcome<T> {
    return {
      status,
      value,
      refusal: null,
      pending: null,
      capped: this.capped,
      transcript: this.transcript,
      calls: this.calls,
      turns: this.turns,
      rejected: this.rejected,
      reason,
      cost_usd: Number(this.spent.toFixed(6)),
    };
  }
}

const EMIT_ASK = "Emit your answer now as JSON matching the schema.";

// What an emission is told when it follows a failed one. The rejected body goes back as the
// assistant turn it was, or the model is asked to correct something it cannot see. A cut-off
// one is not pasted: that makes the retry's input larger and asks for an answer just as long.
function corrected(body: string, reason: string, cut: Cut | null): string {
  if (cut === "content_filter") {
    return [EMIT_ASK, "Your previous emission was stopped by the provider's content filter before it finished."].join("\n\n");
  }
  if (cut === "length") {
    return [
      EMIT_ASK,
      "Your previous emission was cut off mid-JSON because it ran past the output ceiling.",
      "Keep every string field short. State a conclusion and cite ids rather than restating what they hold.",
    ].join("\n\n");
  }
  return [EMIT_ASK, body, `That emission was rejected -- ${reason}. Emit a valid answer.`].join("\n\n");
}

// Why a structured answer that did not hold stopped short. The provider's word on a filter stop
// wins; otherwise an unclosed JSON body is read as the output ceiling, as it always was.
function stopOf(cut: Cut | undefined, content: string, parsed: unknown): Cut | null {
  if (cut === "content_filter") return cut;
  return parsed === undefined && cutOff(content) ? "length" : null;
}

// Not every throw is a turn that failed: an exhausted gateway cannot serve the next
// call either, and a defect in this process is not a role that could not answer.
export function hardStop(error: unknown): boolean {
  if (error instanceof TypeError || error instanceof ReferenceError || error instanceof SyntaxError) return true;
  return error instanceof GatewayExhausted || error instanceof ToolBoundsViolation;
}

// The stop cause of a prose answer the provider cut off.
const CUT_CAUSE: Record<Cut, StopCause> = { length: "output_truncated", content_filter: "content_filtered" };

// The last event a run yields and the outcome it returns are the same thing, so
// a caller that reads only the stream and one that awaits it agree.
async function* announce<T>(outcome: Outcome<T>): TurnStream<T> {
  if (outcome.pending !== null) yield { type: "approval_required", pending: outcome.pending };
  else yield { type: outcome.status === "completed" ? "done" : "failed", outcome };
  return outcome;
}

type Gate =
  | { kind: "allowed"; checkpoint_id?: string }
  | { kind: "rejected" }
  | { kind: "park"; checkpoint_id: string }
  | { kind: "served"; checkpoint_id: string; result: ToolResult };

interface Parked {
  checkpoint_id: string;
  tool: string;
  args: string;
  role: string | null;
}

interface Fold {
  answered: ReadonlyMap<string, ResolutionPayload["answer"]>;
  // Gated calls this run has already made, by the checkpoint that approved them.
  executed: ReadonlyMap<string, ToolResult>;
  // A checkpoint with no approving or rejecting resolution, which is what keeps
  // a run parked whether or not this harness is the one that raised it.
  open: string | null;
  // Each tool approval's call, and the role whose model call raised it (null on a ledger without frames).
  parked: readonly Parked[];
  terminal: TerminalPayload | null;
}

// The three questions the loop asks of the store each pass, folded once and then
// advanced. Re-reading the whole ledger every tool turn is quadratic in the run.
class Folder<Kinds extends Record<string, unknown>> {
  private readonly answered = new Map<string, ResolutionPayload["answer"]>();
  private readonly executed = new Map<string, ToolResult>();
  private readonly raised: string[] = [];
  private readonly parked: Parked[] = [];
  // A checkpoint follows the frame of the model call that asked for it.
  private framed: string | null = null;
  private terminal: TerminalPayload | null = null;
  private next = 0;

  constructor(private readonly state: State<Kinds>, private readonly runId: string) {}

  async advance(): Promise<Fold> {
    const batch = await this.state.read(this.runId, { since: this.next });
    this.terminal ??= (firstTerminal(batch)?.payload as TerminalPayload | undefined) ?? null;
    for (const event of batch) {
      this.next = Math.max(this.next, event.seq + 1);
      if (event.kind === "resolution") {
        const payload = event.payload as ResolutionPayload;
        this.answered.set(payload.checkpoint_id, payload.answer);
      }
      if (event.kind === "frame") this.framed = (event.payload as FramePayload).role;
      if (event.kind === "checkpoint") {
        const payload = event.payload as CheckpointPayload;
        this.raised.push(payload.checkpoint_id);
        const { tool, args } = payload.context ?? {};
        if (payload.checkpoint_class === TOOL_APPROVAL && typeof tool === "string" && typeof args === "string") {
          this.parked.push({ checkpoint_id: payload.checkpoint_id, tool, args, role: this.framed });
        }
      }
      if (event.kind === "dispatch") {
        const payload = event.payload as DispatchPayload;
        if (payload.result !== undefined) this.executed.set(payload.dispatch_id, payload.result as ToolResult);
      }
    }

    return {
      answered: this.answered,
      executed: this.executed,
      open: this.raised.find((id) => !this.answered.has(id)) ?? null,
      parked: this.parked,
      terminal: this.terminal,
    };
  }
}

// Tried in order, one step per failed write-up. DEFAULT_FOLD already bounds a request
// by weight, so this is the backstop rather than the mechanism: a ceiling lower than
// the one DEFAULT_FOLD was set for, reached only after a write-up has already died.
// Both ceilings are reachable, which matters: neither edge folds below one message, so
// the floor is roughly two result_caps and a budget under that is a budget the fold can
// never meet. It would spend the whole ladder failing to.
const FOLD_LADDER: readonly FoldPolicy[] = [
  { head: 2, tail: 4, max_messages: 10, max_chars: 60_000 },
  { head: 1, tail: 1, max_messages: 4, max_chars: 40_000 },
];

// The tail of a prose role's last round, where the tools stay declared but may not be called.
const LOOKUPS_SPENT =
  "You have used all your lookups and may not call another tool. Answer now, from what you gathered, without calling a tool, and say what you could not check.";

// The re-prompt of a run that stopped with turns left: its own words, quoted, beside the brief that states what is open.
function stopped(said: string): string {
  return said.trim() === "" ? "You stopped without saying anything." : `You stopped here, saying:\n\n${said.trim()}`;
}

// A model call's input rebuilt from its parts, as assembled() built it: what a
// replay compares against the frame's input hash.
export interface InputParts {
  system: string;
  tools: readonly ToolSchema[];
  recall: string;
  facts?: string;
  task: string;
  transcript: readonly Message[];
  tail: string | null;
  emit: Record<string, unknown> | null;
  policy: FoldPolicy | null;
  ceiling?: number;
}

export function rebuiltInput(parts: InputParts): { messages: Message[]; input: string; folded: number } {
  const prefix: Prefix = { system: parts.system, tools: parts.tools, recall: parts.recall, ...(parts.facts ? { facts: parts.facts } : {}) };
  const { messages, folded } = assemble(
    prefix,
    parts.task,
    parts.transcript,
    parts.tail ?? "",
    summariseFolded,
    parts.policy ?? DEFAULT_FOLD,
    parts.ceiling ?? (parts.policy ?? DEFAULT_FOLD).max_chars,
  );
  return { messages, input: inputHash(messages, parts.tools, parts.emit), folded };
}

// Names what was dropped rather than reproducing it: a summary that quotes the
// middle back is the middle, and folds nothing. Each folded result is named by its ref
// (call id where the transcript has none), tool and a one-line subject from the call's
// arguments, never from the result, so an answer can say what it read and a structured
// run can cite a folded ref. Pure in the slice, since rebuiltInput replays it.
function summariseFolded(folded: readonly Message[]): string {
  const calls = folded.filter((one) => one.role === "tool").length;
  const count = `[${folded.length} earlier messages folded away, including ${calls} tool results.]`;
  return calls === 0 ? count : `${count}\nFolded results:\n${foldedList(folded)}`;
}

const FOLDED_ENTRIES = 20;
const FOLDED_LIST_CHARS = 1_500;
const SUBJECT_CHARS = 60;
const OPENER = /^<vigil:tool_result((?:\s+[\w-]+="[^"]*")*)\s*>/;

function foldedList(folded: readonly Message[]): string {
  const asked = new Map<string, ToolCall>();
  for (const one of folded) if (one.role === "assistant") for (const call of one.tool_calls) asked.set(call.id, call);
  const lines = folded.flatMap((one) => {
    if (one.role !== "tool") return [];
    const attrs = Object.fromEntries([...(OPENER.exec(one.content)?.[1] ?? "").matchAll(/([\w-]+)="([^"]*)"/g)].map((m) => [m[1]!, m[2]!]));
    const call = asked.get(one.call_id);
    const handle = (attrs["ref"] ?? one.call_id).replace(/[^\w.-]/g, "");
    const tool = (attrs["tool"] ?? call?.tool ?? "tool").replace(/[^\w.-]/g, "");
    const subject = call === undefined ? "" : subjectOf(call.args);
    return [`${handle} ${tool}${subject === "" ? "" : `: ${subject}`}`];
  });
  // Newest kept: the oldest go first, to the entry cap and then to the character cap.
  let kept = lines.slice(-FOLDED_ENTRIES);
  const rendered = () => [...kept, ...(kept.length < lines.length ? [`and ${lines.length - kept.length} older folded results not named`] : [])].join("\n");
  while (kept.length > 0 && rendered().length > FOLDED_LIST_CHARS) kept = kept.slice(1);
  return rendered();
}

// The longest string argument (a command over its case id, a query, a finding id), else
// the first as key=value; raw text when the arguments are not JSON. Scrubbed so it cannot
// open a block. Ties keep the earlier key, so the pick depends only on the arguments.
function subjectOf(args: string): string {
  const parsed = parseArgs(args);
  const entries = parsed === null ? [] : Object.entries(parsed);
  const text = entries.map(([, value]) => value).filter((value): value is string => typeof value === "string");
  const first = entries[0];
  const raw =
    parsed === null ? args
    : text.length > 0 ? text.reduce((best, one) => (one.length > best.length ? one : best))
    : first === undefined ? "" : `${first[0]}=${JSON.stringify(first[1])}`;
  const line = scrub(raw.replace(/\s+/g, " ").trim(), Infinity);
  const points = Array.from(line);
  return points.length <= SUBJECT_CHARS ? line : `${points.slice(0, SUBJECT_CHARS).join("")}…`;
}

function schemaOf(tool: RegisteredTool): ToolSchema {
  return { id: tool.id, description: tool.description, parameters: tool.parameters };
}

function refused(detail: string): ToolResult {
  return { ok: false, failure: { kind: "refused", detail } };
}

function parseArgs(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw === "" ? "{}" : raw);
    return typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function tryParse(content: string): unknown {
  try {
    return JSON.parse(fenceless(content));
  } catch {
    return undefined;
  }
}

// Truncation, read off the content rather than a token count: the ceiling lives in
// the wire layer and only a prose answer reads the finish_reason. Both halves are load-
// bearing. An emission the model finished closes its own JSON, so unclosed is the
// ceiling and malformed-but-closed is a shape error that takes the correction which
// shows it back. And it has to have *started* an object, or a model answering in
// prose -- which closes nothing either -- reads as a length problem and spends the
// ladder being told to be brief about the wrong thing.
function cutOff(content: string): boolean {
  const body = opening(content);
  const started = body.startsWith("{") || body.startsWith("[");
  return started && !body.endsWith("}") && !body.endsWith("]");
}

// What fenceless cannot do: an emission cut off inside a fenced block has no closing
// fence to match on, so its opening one is still there to strip.
function opening(content: string): string {
  return fenceless(content).trim().replace(/^```(?:json)?\s*/, "").trim();
}

// Some models return the object inside a markdown code fence, which is a correct
// answer this layer would otherwise reject as unparseable and pay to ask again.
function fenceless(content: string): string {
  const fenced = /^\s*```(?:json)?\s*([\s\S]*?)\s*```\s*$/.exec(content);
  return fenced === null ? content : fenced[1]!;
}

// verbose: a required field's own schema is read off the error, to list what it may be.
const ajv = new Ajv({ allErrors: true, strict: false, verbose: true });
const compiled = new Map<string, ValidateFunction>();

// Whether a tool's schema compiles, so conform can hold its calls. One that does not
// (a server's unresolvable $ref) is said once per tool, and its calls go unchecked:
// the model and the ledger are not told, and the tool is not broken by it.
// A missing schema is no such case: nothing to hold the call to, and nothing to say.
const uncompilable = new Set<string>();
const schemaLog = logger("agent.stream");
function checkable(tool: RegisteredTool): boolean {
  if (typeof tool.parameters !== "object" || tool.parameters === null || uncompilable.has(tool.id)) return false;
  try {
    compile(tool.parameters);
    return true;
  } catch (error) {
    uncompilable.add(tool.id);
    schemaLog.warn("tool schema does not compile; its calls go unchecked", { tool: tool.id, ...errorFields(error) });
    return false;
  }
}

function compile(schema: Record<string, unknown>): ValidateFunction {
  const key = JSON.stringify(schema);
  const existing = compiled.get(key);
  if (existing !== undefined) return existing;
  const validate = ajv.compile(schema);
  compiled.set(key, validate);
  return validate;
}

// Why a value does not match a schema, or null when it does: for a caller that
// takes an answer some other way than the emission, and holds it to the same shape.
export function schemaErrors(schema: Record<string, unknown>, value: unknown): string | null {
  const validate = compile(schema);
  return validate(value) ? null : errorsOf(validate);
}

// The same check, with ajv's own errors (instancePath, keyword, params) for a caller that repairs by them.
export function schemaIssues(schema: Record<string, unknown>, value: unknown): ErrorObject[] {
  const validate = compile(schema);
  return validate(value) ? [] : [...(validate.errors ?? [])];
}

export interface Conformed<V = unknown> {
  value: V;
  // JSON pointers of the keys the schema does not know, removed rather than refused.
  dropped: string[];
  // Every other problem, one `<path> <message>` entry each; empty when the value holds.
  problems: string[];
}

// A refusal names everything wrong at once: the problems, any the caller found beside
// them, and the unknown keys that were dropped, so a retry fixes them all.
export function refusalOf(held: Conformed, more: readonly string[] = []): string {
  const unknown = held.dropped.map((at) => `${at.slice(0, at.lastIndexOf("/")) || "/"} has unknown field ${fieldName(at.slice(at.lastIndexOf("/") + 1).replace(/~1/g, "/").replace(/~0/g, "~"))}`);
  return [...held.problems, ...more, ...unknown].join("; ");
}

// A key as a refusal names it: never holding the separator between entries.
const fieldName = (key: string): string => key.replaceAll("; ", ";");

// Alike but for letter case, surrounding space, and _, - or space between words.
const folded = (text: string): string => text.trim().toLowerCase().replace(/[-_ ]/g, " ");

// What an agent produced, held to the schema it was given. The one check on every path
// an answer or a local tool's arguments take: an allowed value in another spelling is
// given its listed one when exactly one matches, an unknown key is dropped and named, and
// every other problem is reported at once. The input is never changed.
export function conform<V = unknown>(schema: Record<string, unknown>, raw: V): Conformed<V> {
  const validate = compile(schema);
  // Boxed, so a value at the root is rewritten the same way as one inside it.
  const box = { v: structuredClone(raw) as unknown };
  const dropped: string[] = [];
  for (let pass = 0; pass < 8 && !validate(box.v); pass += 1) {
    let changed = false;
    for (const error of validate.errors ?? []) {
      const path = pointer(error.instancePath);
      const params = error.params as { allowedValues?: unknown[]; allowedValue?: unknown; additionalProperty?: string };
      if (error.keyword === "enum" || error.keyword === "const") {
        const parent = holder(box, path.slice(0, -1));
        const key = path.at(-1)!;
        const given = parent?.[key];
        if (typeof given !== "string") continue;
        const allowed = error.keyword === "enum" ? (params.allowedValues ?? []) : [params.allowedValue];
        const matches = allowed.filter((one): one is string => typeof one === "string" && folded(one) === folded(given));
        if (matches.length === 1 && matches[0] !== given) {
          parent![key] = matches[0];
          changed = true;
        }
      } else if (error.keyword === "additionalProperties" && !/(?:any|one)Of\//.test(error.schemaPath)) {
        // A key one branch of a union rejects may be another's.
        const parent = holder(box, path);
        const key = params.additionalProperty!;
        if (parent === null || !(key in parent)) continue;
        delete parent[key];
        dropped.push(`${error.instancePath}/${key.replace(/~/g, "~0").replace(/\//g, "~1")}`);
        changed = true;
      }
    }
    if (!changed) break;
  }
  const problems = validate(box.v) ? [] : entriesOf(validate);
  return { value: box.v as V, dropped, problems };
}

// A JSON pointer's segments, under the box's own key.
function pointer(instancePath: string): string[] {
  return ["v", ...instancePath.split("/").slice(1).map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"))];
}

function holder(root: unknown, path: readonly string[]): Record<string, unknown> | null {
  let at: unknown = root;
  for (const part of path) at = at !== null && typeof at === "object" ? (at as Record<string, unknown>)[part] : undefined;
  return at !== null && typeof at === "object" ? (at as Record<string, unknown>) : null;
}

function errorsOf(validate: ValidateFunction): string {
  return entriesOf(validate).join("; ");
}

// One `<path> <message>` entry per problem, "; " only between them (rootcause splits on it).
// An unknown key is named, and a field with a fixed set lists it, also when it is missing,
// or the model is asked to correct a field blind.
function entriesOf(validate: ValidateFunction): string[] {
  return (validate.errors ?? []).map((error) => {
    const path = error.instancePath || "/";
    const params = error.params as { allowedValues?: unknown[]; allowedValue?: unknown; additionalProperty?: string; missingProperty?: string };
    if (error.keyword === "additionalProperties") return `${path} has unknown field ${fieldName(String(params.additionalProperty))}`;
    const own =
      error.keyword === "required"
        ? (error.parentSchema as { properties?: Record<string, { enum?: unknown[]; const?: unknown }> } | undefined)?.properties?.[params.missingProperty!]
        : undefined;
    const allowed =
      error.keyword === "enum"
        ? params.allowedValues
        : error.keyword === "const"
          ? [params.allowedValue]
          : (own?.enum ?? (own !== undefined && "const" in own ? [own.const] : undefined));
    return `${path} ${error.message ?? ""}${allowed ? `: ${allowed.join(", ")}` : ""}`;
  });
}

// The one granted id a garbled name plainly meant, or null. Trailing junk is dropped,
// case and underscores ignored; a candidate scores by its edit distance to the name over
// its own leading characters (so a prefix scores 0), then over its whole id. Only a unique
// best within a small distance wins: a short or ambiguous name suggests nothing.
export function closestTool(name: string, granted: readonly string[]): string | null {
  const norm = (id: string): string => id.toLowerCase().replace(/_/g, "");
  const cleaned = norm(name.replace(/[^A-Za-z0-9]+$/, ""));
  if (cleaned.length < 4 || /[^a-z0-9]/.test(cleaned)) return null;
  const allowed = cleaned.length < 8 ? 0 : 2;
  const scored = granted
    .map((id) => ({ id, head: editDistance(cleaned, norm(id).slice(0, cleaned.length)), whole: editDistance(cleaned, norm(id)) }))
    .filter((c) => c.head <= allowed)
    .sort((a, b) => a.head - b.head || a.whole - b.whole);
  const [best, next] = scored;
  if (best === undefined) return null;
  return next !== undefined && next.head === best.head && next.whole === best.whole ? null : best.id;
}

function editDistance(a: string, b: string): number {
  let row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(row[j]! + 1, next[j - 1]! + 1, row[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    row = next;
  }
  return row[b.length]!;
}
