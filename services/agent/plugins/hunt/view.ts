import { AGENT_ROLE } from "../../core/agent.js";
import { agentProjection, agentReplay, dispositionOf, endedTrailing, heldOf, modelCallsByTurn, modelMs, modelRows, trailingKey, type AgentProjection, type AgentReplay, type ChildLedger, type Held, type ModelCall, type ModelRow } from "../../core/agent-view.js";
import { RECORD_TOOLS } from "../../core/record.js";
import { callViews, recordedOf } from "../../core/call-view.js";
import { HUNT_TOOLS, operatorOf } from "./hooks.js";
import { recalledNotesOf } from "../../contracts/memory.js";
import { replayFrames } from "../../core/replay.js";
import { fold } from "./ledger.js";
import type { ReplayReport, ReplayedDecision } from "./replay.js";
import type { Digest } from "./types.js";
import type { CallPayload } from "../../contracts/events.js";
import type { HuntEvent } from "./ledger.js";
import { huntProjection, MOVES_SHOWN, type HuntProjection, type MoveView, type ProjectionOptions } from "./projection.js";
import { HUNT_AGENT, parsedArgs, toolWords, turnWords } from "./words.js";
import { seedFrom } from "../../core/budget.js";

// A kernel hunt writes the controller's record, so the projection folds it unchanged. It
// has no decision events, so its moves are read off the agent's calls: one move per model
// turn, the unit its turn limit counts, named for the most consequential call it made.

// The hunt's own record keeping: not a question asked of the estate.
const BOOKKEEPING = new Set<string>([...HUNT_TOOLS, ...RECORD_TOOLS, "load_skill", "expand"]);

interface Envelope {
  kind: string;
  ts: string;
  seq: number;
  payload: unknown;
}

export function huntView(
  runId: string,
  events: readonly Envelope[],
  options: ProjectionOptions = {},
): HuntProjection & { held: Held | null; engine: "plugin"; kernel: AgentProjection; wall_used_ms?: number } {
  const base = huntProjection(runId, events as readonly HuntEvent[], options);
  const turns = turnsOf(events, options.children ?? []);
  const moves = turns
    .map(moveOf)
    .reverse()
    .slice(0, MOVES_SHOWN);
  // The Checked tab: what the hunt asked the estate, turn by turn, at each turn's cost. A
  // kernel hunt has no workers, so these are its own calls, bookkeeping left out. A turn
  // nobody priced carries no cost rather than a zero.
  const costs = new Map(turns.map((turn) => [turn.turn, turn.cost_usd]));
  // Each call's question is the call in words, not the turn's prose.
  const calls = callViews(
    agentReplay(runId, events).turns.flatMap((turn) =>
      turn.calls
        .filter((call) => !BOOKKEEPING.has(call.tool))
        .map((call) => ({
          iteration: turn.turn,
          query_intent: turnWords([call]).words,
          ...(costs.get(turn.turn) == null ? {} : { cost_usd: costs.get(turn.turn) as number }),
          calls: [
            {
              tool: call.tool,
              result: call.result,
              ref: call.ref,
              arguments: call.arguments,
              ...recordedOf(call),
              ...(call.class === undefined ? {} : { class: call.class }),
              ...(turn.thought ? { thought: turn.thought } : {}),
              // The Checked tab's alone: never a move's rationale (#5664).
              ...(turn.reasoning ? { reasoning: turn.reasoning } : {}),
              ...(call.duration_ms === undefined ? {} : { duration_ms: call.duration_ms }),
            },
          ],
        })),
    ),
    toolWords,
  );
  const kernel = agentProjection(runId, events);
  // The word the conclusion said, held as the reviewer guard left it, and what it was held from.
  const wall = wallUsed(events, base.status === "terminal", options.now ?? Date.now());
  return {
    ...base,
    // Denied at the door: the ledger's own status stays active, the run waits all the same.
    ...(kernel.status === "parked" && base.status === "active" ? { status: "parked" as const, reason: kernel.reason } : {}),
    disposition: dispositionOf(kernel),
    held: heldOf(kernel),
    moves,
    calls,
    engine: "plugin",
    kernel,
    ...(wall === null ? {} : { wall_used_ms: wall }),
  };
}

// Wall time used as the budget counts it against max_wall_ms: waits on a person excused. A
// finished run reads to its last event, so the figure stops when the run did. Null before
// the ledger has a run event to count from.
function wallUsed(events: readonly Envelope[], terminal: boolean, now: number): number | null {
  const last = Date.parse(events.at(-1)?.ts ?? "");
  const end = terminal && Number.isFinite(last) ? last : now;
  const { started } = seedFrom(events, end);
  return started === 0 ? null : Math.max(0, end - started);
}

// A kernel hunt's replay in the controller's shape, one decision per model turn, each
// carrying the board as the ledger held it when the turn's first call was made.
// "Rebuilt" means the model call replayed exactly.
export function huntKernelReplay(runId: string, events: readonly Envelope[], decisionId: string | null = null, children: readonly ChildLedger[] = []): ReplayReport & { engine: "plugin"; kernel: AgentReplay } {
  const kernel = agentReplay(runId, events);
  const checked = new Map(
    replayFrames(events)
      .frames.filter((frame) => frame.role === "agent")
      .map((frame) => [frame.call, frame.mismatch]),
  );
  const decisions: ReplayedDecision[] = [];
  for (const turn of turnsOf(events, children)) {
    if (decisionId !== null && turn.ref !== decisionId) continue;
    const move = moveOf(turn);
    const board = boardAt(events.slice(0, turn.index), turn.turn, move.target_hypothesis_id);
    const mismatch = checked.get(turn.frame ?? turn.turn);
    const reproduced = mismatch === null;
    decisions.push({
      decision_id: turn.ref,
      iteration: turn.turn,
      action: move.action,
      target: move.target_hypothesis_id,
      cost_usd: turn.cost_usd,
      ...(turn.model_ms === null ? {} : { duration_ms: turn.model_ms }),
      exact: reproduced,
      rebuilt: reproduced ? board : null,
      recorded: board,
      mismatch: mismatch === undefined ? null : mismatch,
    });
  }
  const hunt = fold(events as readonly HuntEvent[]).hunt;
  return {
    hunt_id: hunt.hunt_id,
    decisions,
    reproduced: decisions.filter((one) => one.rebuilt !== null).length,
    inexact: decisions.filter((one) => !one.exact).length,
    recalled: recalledNotesOf(events as never),
    engine: "plugin",
    kernel,
  };
}

// One model turn of the hunt's own agent: the calls it asked for, what it said first,
// and what the model calls before it cost and took, where the ledger recorded either.
interface Turn {
  turn: number;
  // The first call's ref: what a move and its replayed decision are keyed by.
  ref: string;
  // Where the turn's first call sits in the ledger: the board it was made over is before it.
  index: number;
  at: string;
  thought: string;
  calls: CallPayload[];
  cost_usd: number | null;
  model_ms: number | null;
  models: ModelRow[];
  // The frame a replay checks the turn against, where it is not the turn's own number.
  frame?: number;
}

// Every model call since the previous turn is this turn's, any role's: its cost, time and rows.
// A call made under another role (a subagent's step) is not the agent's move. What trails the
// last turn of an ended run is a turn of its own, with no calls.
function turnsOf(events: readonly Envelope[], children: readonly ChildLedger[]): Turn[] {
  const { turns: models, trailing } = modelCallsByTurn(events, { children, step: (call) => call.role === undefined });
  const turns: Turn[] = [];
  for (const [index, event] of events.entries()) {
    if (event.kind !== "call") continue;
    const call = event.payload as CallPayload;
    if (call.role !== undefined) continue;
    const current = turns.at(-1);
    if (current !== undefined && current.turn === call.turn) {
      current.calls.push(call);
      if (!current.thought && call.thought) current.thought = call.thought;
      continue;
    }
    turns.push({ turn: call.turn, ref: call.ref, index, at: event.ts, thought: call.thought ?? "", calls: [call], ...modelOf(models.get(call.turn) ?? []) });
  }
  const ended = endedTrailing(events, trailing);
  const last = ended.at(-1);
  // Closing calls that went fine (the answer, a review) are the last turn's, not a move of their
  // own: only a call that failed or has no outcome is drawn apart, as the run-ending step.
  const troubled = ended.some((one) => one.spend === null || one.spend.outcome === "failed");
  const final = turns.at(-1);
  if (last !== undefined && !troubled && final !== undefined) {
    Object.assign(final, modelOf([...(models.get(final.turn) ?? []), ...ended]));
  } else if (last !== undefined) {
    const turn = (turns.at(-1)?.turn ?? 0) + 1;
    const frame = ended.filter((one) => one.role === AGENT_ROLE && one.child === undefined).at(-1)?.call ?? turn;
    turns.push({ turn, ref: trailingKey(ended), index: events.length, at: last.at, thought: "", calls: [], frame, ...modelOf(ended) });
  }
  return turns;
}

function modelOf(calls: readonly ModelCall[]): Pick<Turn, "cost_usd" | "model_ms" | "models"> {
  const priced = calls.map((one) => one.spend?.cost_usd ?? null).filter((one): one is number => one !== null);
  return {
    cost_usd: priced.length === 0 ? null : Number(priced.reduce((sum, one) => sum + one, 0).toFixed(6)),
    model_ms: modelMs(calls),
    models: modelRows(calls),
  };
}

const EVIDENCE_SHOWN = 8;

function boardAt(before: readonly Envelope[], iteration: number, focus: string | null): Digest {
  const view = fold(before as readonly HuntEvent[]);
  const evidence = [...view.evidence.values()];
  const shown = evidence.slice(-EVIDENCE_SHOWN);
  const entity = view.hunt.scope["entity"] as { type?: string; value?: string } | undefined;
  return {
    hunt_id: view.hunt.hunt_id,
    hunt_name: view.hunt.name,
    iteration,
    narrative: view.hunt.narrative,
    hypotheses: [...view.hypotheses.values()].map((one) => ({ hypothesis_id: one.hypothesis_id, statement: one.statement, status: one.status })),
    recent_evidence: shown.map((one) => ({
      evidence_id: one.evidence_id,
      source_system: one.source_system,
      summary: one.summary,
      salience: one.salience,
      why_notable: one.why_notable,
      instruction_like: one.instruction_like,
    })),
    weakens: {},
    entities: [],
    focus: {
      entity: entity?.type !== undefined && entity.value !== undefined ? `${entity.type}:${entity.value}` : null,
      hypothesis: focus,
    },
    pivot_candidates: [],
    omitted: { count: evidence.length - shown.length, evidence_ids: evidence.slice(0, evidence.length - shown.length).map((one) => one.evidence_id) },
    expansions: [],
    open_questions: [...view.questions.values()].filter((one) => one.status === "open").map((one) => one.question),
    budget_remaining: {
      iterations: Math.max(0, view.hunt.budgets.max_iterations - view.hunt.iteration),
      cost_usd: Number(Math.max(0, view.hunt.budgets.max_cost_usd - view.hunt.cost_usd).toFixed(4)),
    },
    directives: operatorOf(view),
    notes: [],
  } as Digest;
}

// What the model calls after the last turn came to, in words.
function trailingWords(models: readonly ModelRow[]): string {
  const failed = models.findLast((one) => one.outcome === "failed");
  if (failed !== undefined) return failed.error ?? "The model call failed";
  return models.some((one) => one.outcome === "no_outcome") ? "A model call has no outcome recorded" : "Model calls after the last turn";
}

// One turn as a move. query_intent is the turn in words, never a tool call's JSON;
// cost_usd and duration_ms are the turn's model call, absent where nothing recorded them.
function moveOf(turn: Turn): MoveView {
  // A model call nobody acted on says so, rather than "Read the board".
  const { action, words } = turn.calls.length === 0 ? { action: "MODEL_CALL", words: trailingWords(turn.models) } : turnWords(turn.calls);
  const args = turn.calls.map((call) => parsedArgs(call.arguments));
  const hypothesis = args.map((one) => one["hypothesis_id"]).find((one): one is string => typeof one === "string") ?? null;
  const said = args.map((one) => one["reason"] ?? one["rationale"]).filter((one): one is string => typeof one === "string" && one.trim() !== "");
  return {
    decision_id: turn.ref,
    iteration: turn.turn,
    action,
    rationale: [turn.thought, ...said].filter((part) => part).join(" — "),
    target_entity: null,
    target_hypothesis_id: hypothesis,
    query_intent: words.slice(0, 500),
    worker_agent_id: HUNT_AGENT,
    evidence_citations: [...new Set(args.flatMap((one) => (Array.isArray(one["evidence_ids"]) ? (one["evidence_ids"] as unknown[]).filter((id): id is string => typeof id === "string") : [])))],
    cost_usd: turn.cost_usd,
    rejected_attempts: turn.calls.filter((call) => !call.ok).map((call) => call.result.slice(0, 500)),
    ...(turn.model_ms === null ? {} : { duration_ms: turn.model_ms }),
    ...(turn.models.length === 0 ? {} : { models: turn.models }),
    created_at: turn.at,
  };
}
