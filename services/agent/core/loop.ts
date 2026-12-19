import { createHash } from "node:crypto";
import type { KqlCache } from "./kql.js";
import type { Budget, Refusal } from "../contracts/budget.js";
import type { NewEvent, RunKind, StopCause } from "../contracts/events.js";
import type { ToolResult } from "../contracts/tool.js";
import type { Blocker } from "./brief.js";
import type { Message, Provider } from "./provider.js";
import type { Registry } from "./registry.js";
import type { Wrapped } from "./security.js";
import type { Memory, State, ToolDispatch } from "./seams.js";

// A checkpoint a gated call raised, so a run parked on approval can be found by
// class alone. Workflow classes are the workflow's; this one is the harness's.
export const TOOL_APPROVAL = "tool_approval";


export type Status = "completed" | "waiting_approval" | "failed";

// Everything the loop is given rather than builds. Provider and registry sit
// beside the four seams because they are injected on the same terms.
// Reads an operator skill's current text from the backend, for a run that carries
// only its digest. The refusal's kind and detail go to the model as the call's failure.
export type SkillBodies = (
  name: string,
) => Promise<{ ok: true; body: string } | { ok: false; kind: "invalid_args" | "refused" | "unavailable"; detail: string }>;

export interface Harness<Kinds extends Record<string, unknown> = Record<never, never>> {
  provider: Provider;
  // Absent where nothing is behind the run to ask: a skill with no carried body then fails to load.
  skillBodies?: SkillBodies;
  registry: Registry;
  dispatch: ToolDispatch;
  kqlCache?: KqlCache;
  budget: Budget;
  memory: Memory;
  state: State<Kinds>;
  // Experimental (core/guards.ts): the guarded reader's model, when it is
  // not the run's own. A reader only extracts and labels, so a cheaper one serves.
  guards_provider?: Provider;
  // The run's operator instructions (Config.instructions). On the harness rather
  // than each turn, so every model call the run makes -- plugin turns, subturns,
  // compose phases, children -- carries them from the one place prompts are built.
  instructions?: string;
}

export interface TurnConfig {
  // What blocks the answer, read for the brief of each tool call, `after` search turns being left once
  // this one is spent. A model that stops with an unsettled blocker and turns left is re-prompted once.
  blockers?: (after: number) => Promise<readonly Blocker[]>;
  // The one record reader: the run's record as it stands, read before every call the brief is
  // rendered for (core/brief.ts). Absent for a run that keeps no kernel record.
  record?: () => Promise<string>;
  // "turns": the brief is the turns line alone (a conversation, a compose phase). Absent adds the run's limits.
  brief?: "turns";
  // The turn cap is this step's own, not the run's: a subturn or a child run.
  own_cap?: true;
  // A run limit parks the run for an operator to extend (a hunt) rather than ending it.
  parks?: true;
  // Experimental (core/guards.ts): estate results go to a guarded reader,
  // and the model sees its findings; handles in arguments are filled at dispatch.
  guards?: {
    // The ref of this pass's nth result, numbered after the calls already on the
    // ledger: a resumed run reusing r1 would point old handles at new values.
    refAt(n: number): string;
    read(tool: string, args: string, ref: string, result: ToolResult, wrapped: Wrapped): Promise<{ shown: string; read: unknown }>;
    failed(tool: string, ref: string, wrapped: Wrapped): string;
    resolve(rawArgs: string): string;
  };
  run_id: string;
  run_kind: RunKind;
  role: string;
  // The Vigil agent this turn runs as, when one does. It rides the turn
  // rather than the harness because a compose run shares one harness across
  // phases run by different agents, and a skill read must be credited to the
  // phase's agent (#1560). Absent means unattributed: a run with no agent
  // behind it records its reads with no agent.
  agent_id?: string;
  system: string;
  task: string;
  // null for a conversational role, whose answer is prose: the last text turn is
  // the answer, and there is no second call asking for it again as JSON.
  schema: Record<string, unknown> | null;
  // Whether the schema is also offered as a submit tool beside the granted ones, so the
  // answer can come with the last round instead of an extra call. False for a caller that
  // registers its own answering tool.
  submit?: boolean;
  // Whether that submit takes the cap's last round rather than one past it. A subturn's cap
  // is what its step may spend, so the answer comes inside it, a call fewer at the cap. An
  // agent's cap counts its working turns, which a plugin budgets by, so its answer comes after.
  answer_within_cap?: boolean;
  // Turns the caller already holds, seeded before the loop. A stateless client
  // posts the whole conversation each time and the run is one turn of it.
  history?: readonly Message[];
  // On a resume, the approved tool call this role parked on and has not made runs once,
  // through the invoke door under its checkpoint, before the first model call (#5077).
  resume_approved?: boolean;
  // The harness's own cap on tool turns, held whatever a workflow asks for.
  max_turns: number;
  // Which tools ask a human first is deployment's answer, not a property of the
  // tool: the same tool needs approval in one deployment and not in another.
  approvals: ReadonlySet<string>;
  // Tools the deployment marks as emulators (`emulator` on a tool spec). Each call
  // to one is journaled with its result, gated or not.
  emulators?: ReadonlySet<string>;
  // Whether a denied call parks the run on its reason. A conversation's turn gets
  // the denial as a result instead: the person is there to read it.
  park_on_denial?: boolean;
  // The workflow's vocabulary, for the injection scanner and nothing else. The
  // harness passes it to the scanner and never reads it.
  verbs: readonly string[];
  result_cap: number;
  recall_limit: number;
  // The model's window in tokens, when known. It only lowers the fold ceiling.
  context_window?: number;
  // Each call's text reaches the reader as it is written (TurnRequest.live).
  live?: boolean;
  // The entity keys the run opens on, for the episodic read. Empty is the default
  // and means a run that recalls nothing: which keys a run is about is the
  // workflow's answer, and a harness that guessed would query on prose.
  recall_keys?: readonly string[];
  // Set when the run is an investigation of trigger findings: it opens on the entity
  // facts for these keys, on its case's rows when it has one (#4742). Absent reads
  // none -- a chat, a subagent. held: render only the read the run's opening already
  // journaled, and never read here -- a hunt's (#5212), whose read is declared-only.
  facts?: { keys: readonly string[]; case_id: string | null; held?: true };
  // Numbers each result so the model can cite it: the nth call is `${prefix}${offset + n}`.
  // Absent leaves results unnumbered, as the workflows written before the kernel expect.
  refs?: { prefix: string; offset: number };
  // Asked once more when the model stops with turns left and fewer than min_results
  // results: keep going or say it is done. The ask is the next frame's transient tail.
  persist?: { min_results: number };
  // Where this turn's spend is journaled when not on its own ledger: a child's model calls
  // are its parent's spend, while its own ledger holds what it was shown and said.
  spend_to?: { run_id: string; run_kind: RunKind };
  // Lets this turn run against a ledger that already holds a terminal. Only for a turn
  // that describes a run rather than continues one -- never one that can reach a tool.
  after_terminal?: boolean;
  signal?: AbortSignal;
}

export interface Attempt {
  tool: string;
  args: string;
  // Structured for the workflow, rendered for the model: a workflow reading rows
  // never parses what was rendered, and rendering stays in one place.
  result: ToolResult;
  wrapped: Wrapped;
  // Set by invoke. Absent when the attempt never ran: a refusal, a rejection,
  // or a result served from an earlier pass of the ledger.
  duration_ms?: number;
  // Credentials masked out of result as it entered the run. Absent when there were none.
  redacted?: number;
  // Experimental guards (core/guards.ts): what the model was shown in place
  // of wrapped.text, and the reader's findings it was rendered from.
  shown?: string;
  read?: unknown;
}

// tool and args are null when the run parked on a checkpoint the harness did not
// raise, which is the only way it learns of one: the ledger names no call.
export interface Pending {
  checkpoint_id: string;
  tool: string | null;
  args: string | null;
}

export interface Outcome<T> {
  status: Status;
  value: T | null;
  refusal: Refusal | null;
  // Set only when a failed model call is why this turn failed.
  stop_cause?: StopCause;
  // Set only when parked: the call the harness stopped at, and the checkpoint a
  // resolution must answer for it to go through.
  pending: Pending | null;
  // Set only when the role answered but never in a shape the schema accepts: a defect
  // in the emission, structured so a workflow never parses the reason to see it.
  emission_rejected?: true;
  // With emission_rejected: the last emission, parsed whole, when it was JSON that missed the schema (unset when it
  // did not parse or was cut off), so a caller can keep the part that is sound.
  rejected_value?: unknown;
  // True when the tool loop was stopped by the cap rather than by the model, so
  // a workflow knows the answer was reached over a truncated set of calls.
  capped: boolean;
  transcript: Message[];
  calls: Attempt[];
  turns: number;
  rejected: string[];
  reason: string;
  // What this turn spent, tallied by the turn itself: the pool's running total is only
  // this turn's spend when nothing else is spending concurrently.
  cost_usd: number;
}

// The workflow's events for this turn; the harness appends its own as it burns them.
// No position is offered: the store assigns one, so concurrent turns cannot collide.
export async function commitTurn<Kinds extends Record<string, unknown>>(
  state: State<Kinds>,
  runId: string,
  own: readonly NewEvent<Kinds>[],
): Promise<number> {
  return state.append(runId, own);
}

// Derived from the call rather than generated, so a resumed run recognises the
// resolution that answered this exact call and no other.
export function approvalId(runId: string, tool: string, args: string): string {
  return `apr-${createHash("sha256").update(`${runId}\n${tool}\n${args}`).digest("hex").slice(0, 12)}`;
}
