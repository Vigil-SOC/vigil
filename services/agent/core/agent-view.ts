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
  type StopCause,
  type TerminalPayload,
  type UnboundPayload,
  CLOSING,
  DISPOSITIONS,
} from "../contracts/events.js";
import { recalledPayloadOf, type RecallPayload } from "../contracts/memory.js";
import { deniedPark, heldBecause, REVIEW_ROLE } from "./agent.js";
import { firstTerminal } from "../ledger/terminal.js";
import { childRunId } from "./frames.js";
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
  // What stopped the run, from its first terminal; absent when no model call did (or the ledger predates causes).
  stop_cause?: StopCause;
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
  const terminal = (firstTerminal(events)?.payload as TerminalPayload | undefined) ?? null;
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
    ...(terminal?.stop_cause === undefined ? {} : { stop_cause: terminal.stop_cause }),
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

// A judge's or subagent's own ledger. Its frames are there; its spends are on the parent's.
export interface ChildLedger {
  run_id: string;
  events: readonly Envelope[];
}

// The children whose frames a reader needs. One that ended is linked from the parent; one cut
// off first is not, so the next key each child-starting role would use is tried too. A role
// that frames on this ledger (a subturn) starts no children and is not tried.
export async function childLedgers(state: { read(runId: string): Promise<readonly Envelope[]> }, runId: string, events: readonly Envelope[]): Promise<ChildLedger[]> {
  const linked = events.filter((one) => one.kind === "child").map((one) => one.payload as ChildPayload);
  const framed = new Set(events.filter((one) => one.kind === "frame").map((one) => (one.payload as FramePayload).role));
  // The roles that start children: the reviewer, readers, and the hunt's critic and narrator.
  const roles = new Set([REVIEW_ROLE, "reader", "critic", "narrator", ...linked.map((one) => one.role), ...events.filter((one) => one.kind === "spend").map((one) => (one.payload as SpendPayload).role)]);
  const keys = [REVIEW_ROLE, ...[...roles].filter((role) => !framed.has(role)).map((role) => `${role}:${linked.filter((one) => one.role === role).length + 1}`)];
  const ids = new Set([...linked.map((one) => one.child_run_id), ...keys.map((key) => childRunId(runId, key))]);
  const read = await Promise.all([...ids].map(async (id) => ({ run_id: id, events: await state.read(id) })));
  return read.filter((one) => (one.events[0]?.payload as { parent?: { run_id?: string } } | undefined)?.parent?.run_id === runId);
}

// One model call of the run, any role's: the frame written just before it, the spend that
// settled it, and the time between. spend is null when nothing settled the frame -- a call cut
// off mid-stream, or one its run ended under. ms is null when no frame preceded the spend and
// its requests carry no times.
export interface ModelCall {
  at: string;
  ms: number | null;
  // The frame's call number, which a replay's frame check is keyed by.
  call: number | null;
  role: string;
  model_id: string;
  provider_type: string;
  spend: SpendPayload | null;
  // The child ledger the frame is on, when it is not the run's own.
  child?: string;
  // The frame's seq on its ledger, so the row can open its input. Absent when no frame preceded the spend.
  frame_seq?: number;
}

interface Opened {
  at: string;
  seq: number;
  call: number;
  role: string;
  model_id: string;
  provider_type: string;
  ledger: string;
  // Its ledger has ended, so nothing will settle it now.
  done: boolean;
}

const unsettled = (frame: Opened): ModelCall => ({
  at: frame.at,
  ms: null,
  call: frame.call,
  role: frame.role,
  model_id: frame.model_id,
  provider_type: frame.provider_type,
  spend: null,
  ...(frame.ledger === "" ? {} : { child: frame.ledger }),
  frame_seq: frame.seq,
});

// Every model call grouped under the step whose calls followed it: a step's call is made after
// the model call that asked for it. What no call followed trails the last step -- a call that
// ended the run, a judge after it, or one still settling. The one place frame meets spend.
// A frame pairs with the next spend of its role, on its own ledger first: one agent's calls run
// one at a time, so a second frame of the same role on the same ledger means the first was cut
// off. step picks the calls that open a step; every call does by default.
export function modelCallsByTurn(
  events: readonly Envelope[],
  options: { children?: readonly ChildLedger[]; step?: (call: CallPayload) => boolean; over?: boolean } = {},
): { turns: Map<number, ModelCall[]>; trailing: ModelCall[] } {
  // over: the caller knows the run is finished even though its ledger has no terminal (a run that threw).
  const ended = options.over === true || events.some((event) => event.kind === "terminal");
  const endedAt = options.over === true ? Number.POSITIVE_INFINITY : Date.parse(events.find((event) => event.kind === "terminal")?.ts ?? "");
  // A child's frames merged into the run's events by time, the run's own order kept. A child's
  // frame is settled for good once the child ended, or when the parent ended after it: a narrator
  // writing up an ended run is still in flight.
  const frames = (options.children ?? [])
    .flatMap((child) => {
      const over = child.events.some((event) => event.kind === "terminal");
      return child.events
        .filter((event) => event.kind === "frame")
        .map((event) => ({ event, ledger: child.run_id, done: over || (ended && Date.parse(event.ts) <= endedAt) }));
    })
    .sort((a, b) => Date.parse(a.event.ts) - Date.parse(b.event.ts));
  const timeline: { event: Envelope; ledger: string; done: boolean }[] = [];
  let next = 0;
  for (const event of events) {
    // Strictly before: a frame never shares a millisecond with its own spend, but may with the one before it.
    while (next < frames.length && Date.parse(frames[next]!.event.ts) < Date.parse(event.ts)) timeline.push(frames[next++]!);
    timeline.push({ event, ledger: "", done: ended });
  }
  timeline.push(...frames.slice(next));

  const turns = new Map<number, ModelCall[]>();
  const open = new Map<string, Opened>();
  let pending: ModelCall[] = [];
  let last: number | null = null;
  for (const { event, ledger, done } of timeline) {
    if (event.kind === "frame") {
      const frame = event.payload as FramePayload;
      const key = `${ledger}|${frame.role}`;
      const cut = open.get(key);
      if (cut !== undefined) pending.push(unsettled(cut));
      open.set(key, { at: event.ts, seq: event.seq, call: frame.call, role: frame.role, model_id: frame.model_id, provider_type: frame.provider_type, ledger, done });
    } else if (event.kind === "spend") {
      const spend = event.payload as SpendPayload;
      const own = open.get(`|${spend.role}`);
      const framed = own ?? [...open.values()].find((one) => one.role === spend.role && one.ledger !== "");
      if (framed !== undefined) open.delete(`${framed.ledger}|${framed.role}`);
      const ms = framed === undefined ? Number.NaN : Date.parse(event.ts) - Date.parse(framed.at);
      const timed = spend.attempts?.filter((one) => one.duration_ms !== undefined) ?? [];
      pending.push({
        at: event.ts,
        ms: Number.isFinite(ms) && ms >= 0 ? ms : timed.length > 0 ? timed.reduce((sum, one) => sum + (one.duration_ms as number), 0) : null,
        call: framed?.call ?? null,
        role: spend.role,
        model_id: spend.model_id,
        provider_type: spend.provider_type,
        spend,
        ...(framed === undefined || framed.ledger === "" ? {} : { child: framed.ledger }),
        ...(framed === undefined ? {} : { frame_seq: framed.seq }),
      });
    } else if (event.kind === "call" && (options.step?.(event.payload as CallPayload) ?? true)) {
      const turn = (event.payload as CallPayload).turn;
      if (turn === last) continue;
      last = turn;
      turns.set(turn, [...(turns.get(turn) ?? []), ...pending]);
      pending = [];
    }
  }
  // A frame still open on a ledger that ended was never settled; on a live one it is in flight.
  for (const frame of open.values()) if (frame.done) pending.push(unsettled(frame));
  return { turns, trailing: pending };
}

// One model call as a reader is shown it. "unrecorded" is a spend written before spends carried
// an outcome: not known to be ok. "no_outcome" is a frame nothing settled. tokens is null when the
// provider reported none; cost_usd is null when nothing priced the call or its usage is unknown.
export interface ModelRow {
  role: string;
  // The model that answered. When the gateway fell back: the provider it answered on, and the
  // route asked for ("<provider>/<model>").
  model_id: string;
  served_via?: string;
  fallback_from?: string;
  outcome: "ok" | "failed" | "unrecorded" | "no_outcome";
  duration_ms?: number;
  tokens: { input: number; output: number } | null;
  cost_usd: number | null;
  retries: number;
  // Every request of the call, listed only when there was more than one or the call failed.
  attempts?: ModelAttempt[];
  error?: string;
  // Where the call's frame is, to open what the model was given: its ledger when that is a child's
  // (absent: the run's own) and its seq there. No frame_seq, no input to open.
  ledger?: string;
  frame_seq?: number;
}

export function modelRowOf(one: ModelCall): ModelRow {
  const spend = one.spend;
  const attempts = spend?.attempts ?? [];
  const outcome = spend === null ? "no_outcome" : (spend.outcome ?? "unrecorded");
  const reported = spend !== null && spend.usage_reported !== false;
  return {
    role: one.role,
    model_id: one.model_id,
    ...(spend?.fallback_from === undefined
      ? {}
      : { served_via: spend.provider_type, fallback_from: `${spend.fallback_from.provider_type}/${spend.fallback_from.model_id}` }),
    outcome,
    ...(one.ms === null ? {} : { duration_ms: one.ms }),
    tokens: reported ? { input: spend.tokens?.input ?? 0, output: spend.tokens?.output ?? 0 } : null,
    cost_usd: reported ? spend.cost_usd : null,
    retries: Math.max(0, attempts.length - 1),
    ...(attempts.length > 1 || outcome === "failed" ? { attempts } : {}),
    ...(outcome === "failed" && spend?.error !== undefined ? { error: spend.error } : {}),
    ...(one.frame_seq === undefined ? {} : { frame_seq: one.frame_seq, ...(one.child === undefined ? {} : { ledger: one.child }) }),
  };
}

export const modelRows = (calls: readonly ModelCall[]): ModelRow[] => calls.map(modelRowOf);

// The model time of a step's calls, where the ledger timed any.
export function modelMs(calls: readonly ModelCall[]): number | null {
  const timed = calls.map((one) => one.ms).filter((one): one is number => one !== null);
  return timed.length === 0 ? null : timed.reduce((sum, one) => sum + one, 0);
}

// What trails the last step once the run has ended, drawn as a step of its own: the call that
// ended the run, a cut-off one, a judge after. Empty for a live run -- it may yet ask again or
// settle into its tool calls, and the step would come and go.
export function endedTrailing(events: readonly Envelope[], trailing: readonly ModelCall[]): readonly ModelCall[] {
  return events.some((event) => event.kind === "terminal") ? trailing : [];
}

// Keyed apart from a call ref (`call_N` or a tool's own) so a lookup by decision id cannot clash.
export const trailingKey = (calls: readonly ModelCall[]): string => `model:${calls.at(-1)?.at ?? ""}`;
