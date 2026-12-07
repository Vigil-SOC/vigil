import type { BudgetLimits, ModelAttempt, SpendPayload } from "../contracts/budget.js";
import {
  openCheckpoint,
  type CheckpointPayload,
  type ConclusionPayload,
  type OpenCheckpoint,
  type ResolutionPayload,
  type ReviewPayload,
  type RunKind,
  type RunPayload,
  type CallPayload,
  type ChildPayload,
  type FramePayload,
  type TerminalPayload,
  type UnboundPayload,
  CLOSING,
  DISPOSITIONS,
} from "../contracts/events.js";
import { recalledPayloadOf, type RecallPayload } from "../contracts/memory.js";
import { deniedPark, heldBecause } from "./agent.js";
import { replayFrames, type FrameReplay } from "./replay.js";

// What a reader outside this process is told about a kernel run and what each turn
// was shown. One fold for every plugin, since the events are the kernel's own.

interface Envelope {
  kind: string;
  ts: string;
  seq: number;
  payload: unknown;
}

export interface AgentProjection {
  run_id: string;
  run_kind: RunKind | null;
  plugin: string | null;
  budgets: BudgetLimits | null;
  // parked: the door denied the run's last call, so it waits for a person to change
  // the ceiling or the role. No checkpoint: nobody can answer it with an approval.
  status: "running" | "waiting_approval" | "parked" | "terminal";
  outcome: TerminalPayload["outcome"] | null;
  reason: string;
  summary: string | null;
  // Model turns that asked for tools, and the calls they made.
  turns: number;
  calls: CallPayload[];
  // Null until a gateway prices something.
  cost_usd: number | null;
  conclusion: ConclusionPayload | null;
  review: ReviewPayload | null;
  open_checkpoint: OpenCheckpoint | null;
  unbound: UnboundPayload[];
  recall: RecallPayload | null;
}

// What the reviewer guard changed: the answer asked for, the one the run ends on, and why.
export interface Held {
  field: string;
  asked: string;
  final: string;
  reason: string;
}

export function heldOf(kernel: AgentProjection): Held | null {
  const guarded = kernel.review?.guarded;
  const reason = kernel.review === null ? null : heldBecause(kernel.review);
  return guarded === undefined || reason === null ? null : { ...guarded, reason };
}

// The word the run concluded on, as held: a closing word the guard moved reads as what it was
// moved to. One no review ever saw (a crash between the two) is not one that stands.
// Null when the run said none, or said a word that is not one of DISPOSITIONS.
export function dispositionOf(kernel: AgentProjection): string | null {
  const said = heldOf(kernel)?.final ?? kernel.conclusion?.value["disposition"];
  const word = (DISPOSITIONS as readonly unknown[]).includes(said) ? (said as string) : null;
  return kernel.review === null && word !== null && CLOSING.includes(word) ? "needs_review" : word;
}

export function agentProjection(runId: string, events: readonly Envelope[]): AgentProjection {
  const steps: CallPayload[] = [];
  const unbound: UnboundPayload[] = [];
  const raised: CheckpointPayload[] = [];
  const answered = new Set<string>();
  let run: Partial<RunPayload> | null = null;
  let terminal: TerminalPayload | null = null;
  let conclusion: ConclusionPayload | null = null;
  let review: ReviewPayload | null = null;
  let cost: number | null = null;

  for (const event of events) {
    switch (event.kind) {
      case "run":
        run = event.payload as Partial<RunPayload>;
        break;
      case "call":
        steps.push(event.payload as CallPayload);
        break;
      case "unbound":
        unbound.push(event.payload as UnboundPayload);
        break;
      case "checkpoint":
        raised.push(event.payload as CheckpointPayload);
        break;
      case "resolution":
        answered.add((event.payload as ResolutionPayload).checkpoint_id);
        break;
      case "spend": {
        const spent = (event.payload as SpendPayload).cost_usd;
        if (spent !== null) cost = (cost ?? 0) + spent;
        break;
      }
      case "conclusion":
        conclusion = event.payload as ConclusionPayload;
        break;
      case "review":
        review = event.payload as ReviewPayload;
        break;
      case "terminal":
        terminal = event.payload as TerminalPayload;
        break;
    }
  }

  const open = raised.find((checkpoint) => !answered.has(checkpoint.checkpoint_id)) ?? null;
  const denied = terminal === null && open === null ? deniedPark(events) : null;
  const sections = ((run?.spec as { sections?: Record<string, unknown> } | undefined)?.sections) ?? {};
  return {
    run_id: runId,
    run_kind: run?.run_kind ?? null,
    plugin: typeof sections["plugin"] === "string" ? (sections["plugin"] as string) : null,
    budgets: run?.budgets ?? null,
    status: terminal !== null ? "terminal" : open !== null ? "waiting_approval" : denied !== null ? "parked" : "running",
    outcome: terminal?.outcome ?? null,
    reason: terminal?.reason ?? denied?.reason ?? "",
    summary: terminal?.summary ?? null,
    turns: new Set(steps.map((step) => step.turn)).size,
    calls: steps,
    cost_usd: cost,
    conclusion,
    review,
    open_checkpoint: open === null ? null : openCheckpoint(open),
    unbound,
    recall: recalledPayloadOf(events as never),
  };
}

export interface AgentReplayTurn {
  turn: number;
  // When the turn's first result was journaled.
  at: string;
  thought: string;
  // What the model reasoned on the turn, when it returned any. Apart from thought: never replayed.
  reasoning?: string;
  // What the turn's model calls cost, summed from the spend events written since
  // the previous turn's last result. A call nobody priced adds nothing.
  cost_usd: number;
  calls: CallPayload[];
}

export interface AgentReplay {
  run_id: string;
  recall: RecallPayload | null;
  turns: AgentReplayTurn[];
  conclusion: ConclusionPayload | null;
  review: ReviewPayload | null;
  // Every model call's input rebuilt from the ledger and diffed against the hash it
  // was sent with. Empty on a ledger written before calls were framed.
  frames: FrameReplay;
  // Judges and subagents, each on a ledger of its own.
  children: ChildPayload[];
}

// What each turn was shown is the steps before it. A resume is rebuilt from exactly
// these, so a reader rebuilding a turn reads what the model read.
export function agentReplay(runId: string, events: readonly Envelope[]): AgentReplay {
  const turns: AgentReplayTurn[] = [];
  let pending = 0;
  let conclusion: ConclusionPayload | null = null;
  let review: ReviewPayload | null = null;
  for (const event of events) {
    if (event.kind === "spend") {
      pending += (event.payload as SpendPayload).cost_usd ?? 0;
      continue;
    }
    if (event.kind === "conclusion") conclusion = event.payload as ConclusionPayload;
    if (event.kind === "review") review = event.payload as ReviewPayload;
    if (event.kind !== "call") continue;
    const step = event.payload as CallPayload;
    let current = turns.at(-1);
    if (current === undefined || current.turn !== step.turn) {
      current = { turn: step.turn, at: event.ts, thought: step.thought ?? "", ...(step.reasoning === undefined ? {} : { reasoning: step.reasoning }), cost_usd: 0, calls: [] };
      turns.push(current);
    }
    current.cost_usd = Number((current.cost_usd + pending).toFixed(6));
    pending = 0;
    current.calls.push(step);
  }
  return {
    run_id: runId,
    recall: recalledPayloadOf(events as never),
    turns,
    conclusion,
    review,
    frames: replayFrames(events),
    children: events.filter((event) => event.kind === "child").map((event) => event.payload as ChildPayload),
  };
}

// One model call of the run's own agent: the spend that settled it, and the time from its
// frame (written just before the call) to that spend. ms is null when no frame preceded it.
export interface ModelCall {
  at: string;
  ms: number | null;
  // The frame's call number, which a replay's frame check is keyed by.
  call: number | null;
  spend: SpendPayload;
}

// The agent's model calls grouped under the turn whose calls followed them: a turn's call is
// made after the model call that asked for it. What no call followed trails the last turn --
// a call that failed and ended the run, or one still settling. The one place frame meets spend.
export function modelCallsByTurn(events: readonly Envelope[]): { turns: Map<number, ModelCall[]>; trailing: ModelCall[] } {
  const turns = new Map<number, ModelCall[]>();
  let pending: ModelCall[] = [];
  let framed: { at: number; call: number } | null = null;
  let last: number | null = null;
  for (const event of events) {
    if (event.kind === "frame" && (event.payload as FramePayload).role === "agent") {
      framed = { at: Date.parse(event.ts), call: (event.payload as FramePayload).call };
    } else if (event.kind === "spend" && (event.payload as SpendPayload).role === "agent") {
      const ms = framed === null ? Number.NaN : Date.parse(event.ts) - framed.at;
      pending.push({ at: event.ts, ms: Number.isFinite(ms) && ms >= 0 ? ms : null, call: framed?.call ?? null, spend: event.payload as SpendPayload });
      framed = null;
    } else if (event.kind === "call" && (event.payload as CallPayload).role === undefined) {
      const turn = (event.payload as CallPayload).turn;
      if (turn === last) continue;
      last = turn;
      turns.set(turn, [...(turns.get(turn) ?? []), ...pending]);
      pending = [];
    }
  }
  return { turns, trailing: pending };
}

// What a step's model calls came to. "unrecorded" is a ledger written before spends carried
// an outcome: not known to be ok. Several calls read as one: failed if the last one failed,
// retried if any one took more than one request.
export interface ModelStatus {
  outcome: "ok" | "failed" | "unrecorded";
  calls: number;
  duration_ms?: number;
  tokens: { input: number; output: number };
  retries: number;
  // Every request of the calls, listed only when there was more than one or the call failed.
  attempts?: ModelAttempt[];
  error?: string;
}

export function modelStatusOf(calls: readonly ModelCall[]): ModelStatus | null {
  const last = calls.at(-1);
  if (last === undefined) return null;
  const timed = calls.filter((one) => one.ms !== null);
  const attempts = calls.flatMap((one) => one.spend.attempts ?? []);
  // A whole call that failed before the last one is a retry too: the run asked again.
  const retries = calls.reduce((sum, one, at) => sum + Math.max(0, (one.spend.attempts?.length ?? 0) - 1) + (at < calls.length - 1 && one.spend.outcome === "failed" ? 1 : 0), 0);
  const outcome = last.spend.outcome ?? "unrecorded";
  return {
    outcome,
    calls: calls.length,
    ...(timed.length === 0 ? {} : { duration_ms: timed.reduce((sum, one) => sum + (one.ms as number), 0) }),
    tokens: {
      input: calls.reduce((sum, one) => sum + (one.spend.tokens?.input ?? 0), 0),
      output: calls.reduce((sum, one) => sum + (one.spend.tokens?.output ?? 0), 0),
    },
    retries,
    ...(retries > 0 || outcome === "failed" ? { attempts: attempts.map((one, at) => ({ ...one, attempt: at + 1 })) } : {}),
    ...(outcome === "failed" && last.spend.error !== undefined ? { error: last.spend.error } : {}),
  };
}

// A trailing model call that failed, with no call after it, once the run has ended: the
// run-ending failure, drawn as a step of its own. Null for anything else trailing -- a live
// run may yet ask again or settle into its tool calls, and the step would come and go.
export function failedTrailing(events: readonly Envelope[], trailing: readonly ModelCall[]): ModelStatus | null {
  const ended = events.some((event) => event.kind === "terminal");
  return ended && trailing.at(-1)?.spend.outcome === "failed" ? modelStatusOf(trailing) : null;
}

// Keyed apart from a call ref (`call_N` or a tool's own) so a lookup by decision id cannot clash.
export const trailingKey = (calls: readonly ModelCall[]): string => `model:${calls.at(-1)?.at ?? ""}`;
