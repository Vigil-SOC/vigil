import { agentProjection, type AgentProjection } from "../../core/agent-view.js";
import type { CallPayload } from "../../contracts/events.js";
import type { Directive } from "../hunt/types.js";

// A wide hunt's own ledger (#7609): the lead's split, start and steer calls and what people wrote
// to it, in order. Its parts' state is core's one read (core/workflows/wide_hunt.py), joined there.

interface Envelope {
  kind: string;
  ts: string;
  seq: number;
  payload: unknown;
}

const LEAD_TOOLS = new Set(["set_parts", "start_part", "steer_part"]);

export type LedgerEntry =
  | { kind: "call"; seq: number; at: string; turn: number; tool: string; arguments: unknown; ok: boolean; failure: string | null; result: string | null; thought: string | null }
  | { kind: "direction"; seq: number; at: string; actor: string; directive_kind: string; text: string };

export interface WideHuntView {
  run_id: string;
  run_kind: "wide_hunt";
  status: AgentProjection["status"];
  outcome: AgentProjection["outcome"];
  stop_cause?: AgentProjection["stop_cause"];
  reason: string;
  summary: string | null;
  cost_usd: number | null;
  conclusion: AgentProjection["conclusion"];
  ledger: LedgerEntry[];
  kernel: AgentProjection;
}

function parsed(raw: string): unknown {
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return raw;
  }
}

export function wideHuntView(runId: string, events: readonly Envelope[]): WideHuntView {
  const kernel = agentProjection(runId, events);
  // A turn's thought rides on its first call only; each call of the turn carries it here.
  const thoughts = new Map<number, string>();
  const ledger: LedgerEntry[] = [];
  for (const event of events) {
    if (event.kind === "call") {
      const call = event.payload as CallPayload;
      if (call.thought && !thoughts.has(call.turn)) thoughts.set(call.turn, call.thought);
      if (!LEAD_TOOLS.has(call.tool)) continue;
      // A refused call's result is what Vigil told the lead, shown to a person as why.
      ledger.push({ kind: "call", seq: event.seq, at: event.ts, turn: call.turn, tool: call.tool, arguments: parsed(call.arguments), ok: call.ok, failure: call.failure, result: call.ok ? null : call.result.slice(0, 600), thought: thoughts.get(call.turn) ?? null });
    } else if (event.kind === "directive") {
      const said = event.payload as Directive;
      // The controller's own notes are not a person's direction.
      if (said.origin === "controller") continue;
      ledger.push({ kind: "direction", seq: event.seq, at: event.ts, actor: said.actor, directive_kind: said.kind, text: said.text });
    }
  }
  return {
    run_id: runId,
    run_kind: "wide_hunt",
    status: kernel.status,
    outcome: kernel.outcome,
    ...(kernel.stop_cause === undefined ? {} : { stop_cause: kernel.stop_cause }),
    reason: kernel.reason,
    summary: kernel.summary,
    cost_usd: kernel.cost_usd,
    conclusion: kernel.conclusion,
    ledger,
    kernel,
  };
}
