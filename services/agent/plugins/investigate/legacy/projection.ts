import type { BudgetLimits, SpendPayload } from "../../../contracts/budget.js";
import { openCheckpoint, type AgentEvent, type CheckpointPayload, type DispatchPayload, type OpenCheckpoint, type ResolutionPayload, type RunPayload, type StopCause, type TerminalPayload, type UnboundPayload } from "../../../contracts/events.js";
import { recalledPayloadOf, type RecallPayload } from "../../../contracts/memory.js";
import { callViews, type CallView } from "../../../core/call-view.js";
import { firstTerminal } from "../../../ledger/terminal.js";
import { toolWords } from "../../hunt/words.js";
import type { DecisionPayload, FindingPayload, LeadKinds } from "./vocabulary.js";

// What a reader outside this process is told about a run -- deliberately not the
// ledger, so a caller reads what a run decided rather than how it was written down.
export interface LeadProjection {
  run_id: string;
  // Only investigate registers this projection.
  run_kind: "investigate";
  // The ceiling every projection carries in its head, off budgets below. Null with them.
  max_cost_usd: number | null;
  // The word the run concluded on, held as the guard left it. Null here: only a kernel run concludes.
  disposition: string | null;
  // What the run was granted, off its opening event. Null when the ledger has none.
  budgets: BudgetLimits | null;
  status: "running" | "waiting_approval" | "parked" | "terminal";
  outcome: TerminalPayload["outcome"] | null;
  // What stopped the run, from its first terminal; absent when no model call did (or the ledger predates causes).
  stop_cause?: StopCause;
  reason: string;
  iterations: number;
  dispatched: number;
  cost_usd: number | null;
  decisions: DecisionPayload[];
  findings: FindingPayload[];
  // Null while nothing is parked, which is what a supervisor is actually asking.
  open_checkpoint: OpenCheckpoint | null;
  // Every question a dispatch asked, in ledger order.
  calls: CallView[];
  // Dispatches that failed, from the same walk as calls. A visibility gap, not a finding.
  gaps: LeadGap[];
  // What the roles asked for that this deployment answers with nothing, off the opening.
  unbound: UnboundPayload[];
  // The opening recall, off the ledger. Null when the run never asked.
  recall: RecallPayload | null;
}

export interface LeadGap {
  dispatch_id: string;
  agent_id: string;
  failure_reason: string | null;
  query_intent?: string;
}

export function leadProjection(runId: string, events: readonly AgentEvent<LeadKinds>[]): LeadProjection {
  const decisions: DecisionPayload[] = [];
  const findings: FindingPayload[] = [];
  const dispatches: DispatchPayload[] = [];
  const gaps: LeadGap[] = [];
  const unbound: UnboundPayload[] = [];
  const raised: CheckpointPayload[] = [];
  const answered = new Set<string>();
  let dispatched = 0;
  const terminal = (firstTerminal(events)?.payload as TerminalPayload | undefined) ?? null;
  // Null until a gateway prices something. A run that has spent nothing yet and
  // one whose provider reports no cost are different claims.
  let cost: number | null = null;
  let budgets: BudgetLimits | null = null;

  for (const event of events) {
    switch (event.kind) {
      case "run":
        budgets = (event.payload as Partial<RunPayload>).budgets ?? null;
        break;
      case "decision":
        decisions.push(event.payload as DecisionPayload);
        break;
      case "unbound":
        unbound.push(event.payload as UnboundPayload);
        break;
      case "finding":
        findings.push(event.payload as FindingPayload);
        break;
      case "dispatch": {
        const payload = event.payload as DispatchPayload;
        dispatched += 1;
        dispatches.push(payload);
        if (payload.status === "failed") {
          gaps.push({
            dispatch_id: payload.dispatch_id,
            agent_id: payload.agent_id,
            failure_reason: payload.failure_reason,
            ...(payload.query_intent === undefined ? {} : { query_intent: payload.query_intent }),
          });
        }
        break;
      }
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
    }
  }

  const open = raised.find((checkpoint) => !answered.has(checkpoint.checkpoint_id)) ?? null;
  return {
    run_id: runId,
    run_kind: "investigate",
    max_cost_usd: budgets?.max_cost_usd ?? null,
    disposition: null,
    budgets,
    status: terminal !== null ? "terminal" : open !== null ? "waiting_approval" : "running",
    outcome: terminal?.outcome ?? null,
    ...(terminal?.stop_cause === undefined ? {} : { stop_cause: terminal.stop_cause }),
    reason: terminal?.reason ?? "",
    iterations: decisions.length,
    dispatched,
    cost_usd: cost,
    decisions,
    findings,
    open_checkpoint: open === null ? null : openCheckpoint(open),
    calls: callViews(dispatches, toolWords),
    gaps,
    unbound,
    recall: recalledPayloadOf(events),
  };
}
