import type {
  CallPayload,
  ChildPayload,
  ConclusionPayload,
  ContentPayload,
  FramePayload,
  ReviewPayload,
  TerminalPayload,
} from "../contracts/events.js";
import { firstTerminal } from "../ledger/terminal.js";
import { factsPayloadOf } from "../contracts/facts.js";
import { hasRecall, recalledNotesOf } from "../contracts/memory.js";
import { maskedMessage, renderFacts, renderRecall, type FoldPolicy } from "./context.js";
import { historyFrom } from "./frames.js";
import type { Message, ToolSchema } from "./provider.js";
import { classOf } from "./record.js";
import { redactCredentials } from "./security.js";
import { contentHash, rebuiltInput, type InputParts } from "./stream.js";

// Replay, from the ledger alone: each model call's input is rebuilt and its hash diffed
// against the one sent. Nothing is called or recalled: that would test today's estate.

interface Envelope {
  kind: string;
  seq: number;
  payload: unknown;
}

export interface FrameCheck {
  seq: number;
  role: string;
  call: number;
  model_id: string;
  // Null when the rebuilt input hashes to the one sent; otherwise what differed.
  mismatch: string | null;
  rebuilt: string | null;
  recorded: string;
}

export interface FrameReplay {
  frames: FrameCheck[];
  reproduced: number;
  // Hashes a frame names that no content event on this ledger holds.
  missing: string[];
  // Whether the recall the run's keyed read journaled renders to the block its
  // frames carried. Null when the run made no keyed read.
  recall_matches: boolean | null;
  // The same for the entity facts an investigation opened on (#4742). Null when
  // the run journaled no facts read.
  facts_matches: boolean | null;
}

export function contentOf(events: readonly Envelope[]): Map<string, string> {
  const held = new Map<string, string>();
  for (const event of events) {
    if (event.kind !== "content") continue;
    const payload = event.payload as ContentPayload;
    held.set(payload.hash, payload.text);
  }
  return held;
}

export function callsByRef(events: readonly Envelope[]): Map<string, CallPayload> {
  const held = new Map<string, CallPayload>();
  for (const event of events) if (event.kind === "call") held.set((event.payload as CallPayload).ref, event.payload as CallPayload);
  return held;
}

// The transcript a frame lists, as the stream held it: each turn's thought and
// the calls it asked for, then their results in order. The journal holds them as written; a
// frame marked masked was sent with them masked, so they are masked here the same way.
export function transcriptOf(calls: readonly CallPayload[], masked = false, personal = false): Message[] {
  const messages: Message[] = [];
  let turn: number | null = null;
  let asking: CallPayload[] = [];
  const flush = (): void => {
    if (asking.length === 0) return;
    const kept = (message: Message): Message => (masked ? maskedMessage(message, personal) : message);
    messages.push(
      kept({
        role: "assistant",
        content: asking.find((one) => one.thought !== undefined)?.thought ?? "",
        tool_calls: asking.map((one) => ({ id: one.call_id, tool: one.tool, args: one.arguments })),
      }),
    );
    for (const one of asking) messages.push(kept({ role: "tool", call_id: one.call_id, content: one.shown ?? one.result }));
    asking = [];
  };
  for (const call of calls) {
    if (call.turn !== turn) flush();
    turn = call.turn;
    asking.push(call);
  }
  flush();
  return messages;
}

// The input one frame describes, rebuilt, with the parts it was built from.
// Throws MissingContent on a hash the ledger cannot answer.
export function inputOf(frame: FramePayload, content: ReadonlyMap<string, string>, calls: ReadonlyMap<string, CallPayload>): { messages: Message[]; input: string; folded: number; parts: InputParts } {
  const text = (hash: string): string => {
    const held = content.get(hash);
    if (held === undefined) throw new MissingContent(hash);
    if (contentHash(held) !== hash) throw new Error(`content ${hash} does not hash to its own name`);
    return held;
  };
  const listed = frame.transcript.map((ref) => {
    const call = calls.get(ref);
    if (call === undefined) throw new Error(`the frame lists ${ref}, which this ledger never journaled`);
    return call;
  });
  const history = frame.history === null ? [] : historyFrom(text(frame.history));
  const parts: InputParts = {
    system: text(frame.system),
    tools: frame.tools.map((tool) => JSON.parse(text(tool.hash)) as ToolSchema),
    recall: text(frame.recall),
    ...(frame.facts === undefined ? {} : { facts: text(frame.facts) }),
    task: text(frame.task),
    transcript: [...history, ...transcriptOf(listed, frame.masked === true, frame.personal_data === true)],
    tail: frame.tail === null ? null : text(frame.tail),
    emit: frame.emit === null ? null : (JSON.parse(text(frame.emit)) as Record<string, unknown>),
    policy: frame.fold.policy as FoldPolicy | null,
    ...(frame.fold.ceiling === undefined ? {} : { ceiling: frame.fold.ceiling }),
  };
  return { ...rebuiltInput(parts), parts };
}

export class MissingContent extends Error {
  constructor(readonly hash: string) {
    super(`no content event holds ${hash}`);
  }
}

export function replayFrames(events: readonly Envelope[]): FrameReplay {
  const content = contentOf(events);
  const calls = callsByRef(events);
  const missing = new Set<string>();
  const frames: FrameCheck[] = [];
  for (const event of events) {
    if (event.kind !== "frame") continue;
    const frame = event.payload as FramePayload;
    const check: FrameCheck = { seq: event.seq, role: frame.role, call: frame.call, model_id: frame.model_id, mismatch: null, rebuilt: null, recorded: frame.input };
    try {
      const rebuilt = inputOf(frame, content, calls);
      check.rebuilt = rebuilt.input;
      if (rebuilt.input !== frame.input) check.mismatch = "the input rebuilt from the ledger hashes differently from the one sent";
      else if (rebuilt.folded !== frame.fold.folded) check.mismatch = `the rebuild folded ${rebuilt.folded} messages where the call folded ${frame.fold.folded}`;
    } catch (error) {
      if (error instanceof MissingContent) missing.add(error.hash);
      check.mismatch = error instanceof Error ? error.message : String(error);
    }
    frames.push(check);
  }
  return {
    frames,
    reproduced: frames.filter((frame) => frame.mismatch === null).length,
    missing: [...missing],
    recall_matches: recallMatches(events, content),
    facts_matches: factsMatch(events, content),
  };
}

// The facts block re-rendered from the journaled read alone, against the one each
// agent frame carried. An empty block is carried as no facts at all.
function factsMatch(events: readonly Envelope[], content: ReadonlyMap<string, string>): boolean | null {
  const held = factsPayloadOf(events as never);
  if (held === null) return null;
  const rendered = renderFacts(held);
  const agent = events.filter((event) => event.kind === "frame" && (event.payload as FramePayload).role === "agent");
  if (agent.length === 0) return null;
  return agent.every((event) => {
    const frame = event.payload as FramePayload;
    const shown = frame.masked === true ? redactCredentials(rendered, frame.personal_data === true).value : rendered;
    const hash = shown === "" ? undefined : contentHash(shown);
    return frame.facts === hash && (hash === undefined || content.has(hash));
  });
}

// A keyed read journals its rows, and the agent's frames carry the block they render to,
// so a replay knows the recall it shows is the one the run was shown.
function recallMatches(events: readonly Envelope[], content: ReadonlyMap<string, string>): boolean | null {
  const log = events as never;
  if (!hasRecall(log)) return null;
  const rendered = renderRecall(recalledNotesOf(log));
  const agent = events.filter((event) => event.kind === "frame" && (event.payload as FramePayload).role === "agent");
  if (agent.length === 0) return null;
  return agent.every((event) => {
    const frame = event.payload as FramePayload;
    const hash = contentHash(frame.masked === true ? redactCredentials(rendered, frame.personal_data === true).value : rendered);
    return frame.recall === hash && content.has(hash);
  });
}

// --- trajectories --------------------------------------------------------------

// One model call as a learner reads it, all off the ledger. Rewards are the reader's; the
// signals they are built from (review, declared gaps, outcome) are here.
export interface TrajectoryStep {
  role: string;
  call: number;
  model_id: string;
  input: Message[];
  input_hash: string;
  // The calls this model call asked for, with what each returned and what it was.
  actions: { ref: string; tool: string; arguments: string; result: string; class: string }[];
  // Set on the call that emitted the run's answer.
  answer: Record<string, unknown> | null;
}

export interface Trajectory {
  run_id: string;
  steps: TrajectoryStep[];
  conclusion: ConclusionPayload | null;
  review: ReviewPayload | null;
  terminal: TerminalPayload | null;
  children: ChildPayload[];
  // False when any step's input could not be rebuilt to the hash it was sent with:
  // a trajectory a learner cannot trust to be what the model saw.
  faithful: boolean;
}

export function trajectoryOf(runId: string, events: readonly Envelope[]): Trajectory {
  const content = contentOf(events);
  const calls = callsByRef(events);
  const steps: TrajectoryStep[] = [];
  let faithful = true;
  let conclusion: ConclusionPayload | null = null;
  let review: ReviewPayload | null = null;
  const terminal = (firstTerminal(events)?.payload as TerminalPayload | undefined) ?? null;
  const children: ChildPayload[] = [];

  // A call's actions are the calls journaled after its frame and before the next
  // frame of the same role.
  const open = new Map<string, TrajectoryStep>();
  for (const event of events) {
    if (event.kind === "frame") {
      const frame = event.payload as FramePayload;
      let input: Message[] = [];
      try {
        const rebuilt = inputOf(frame, content, calls);
        input = rebuilt.messages;
        if (rebuilt.input !== frame.input) faithful = false;
      } catch {
        faithful = false;
      }
      const step: TrajectoryStep = { role: frame.role, call: frame.call, model_id: frame.model_id, input, input_hash: frame.input, actions: [], answer: null };
      steps.push(step);
      open.set(frame.role, step);
    } else if (event.kind === "call") {
      const call = event.payload as CallPayload;
      open.get(call.role ?? "agent")?.actions.push({ ref: call.ref, tool: call.tool, arguments: call.arguments, result: call.result, class: classOf(call) });
    } else if (event.kind === "conclusion") {
      conclusion = event.payload as ConclusionPayload;
      const last = open.get("agent");
      if (last !== undefined && last.actions.length === 0) last.answer = conclusion.value;
    } else if (event.kind === "review") review = event.payload as ReviewPayload;
    else if (event.kind === "child") children.push(event.payload as ChildPayload);
  }
  return { run_id: runId, steps, conclusion, review, terminal, children, faithful };
}
