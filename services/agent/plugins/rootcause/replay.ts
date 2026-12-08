import type { DispatchPayload } from "../../contracts/events.js";
import { endedTrailing, modelCallsByTurn, modelRowOf, modelRows, type ModelCall, type ModelRow } from "../../core/agent-view.js";
import type { ToolResult } from "../../contracts/tool.js";
import { latestSteps, redact, type NoticePayload, type StepPayload } from "./proof.js";
import { searchOf } from "./projection.js";

// What a root-cause run did, in ledger order: each search it ran, each step it
// recorded, each notice. The lead journals no rationale, so none is carried.
export interface RootCauseReplay {
  run_id: string;
  run_kind: "root_cause";
  // The run event's limits; left out on a ledger that predates them.
  budgets?: { max_calls?: number; max_cost_usd?: number; max_wall_ms?: number };
  steps: RootCauseReplayStep[];
}

// recorded_at is the envelope time. A step's own `at` is when its event happened.
// models: the model calls that led to the entry, any role's, one row each.
export type RootCauseReplayStep = (
  | { kind: "search"; recorded_at: string; tool: string; args: string; rows?: number; failed: boolean; failure?: string }
  | ({ kind: "step"; recorded_at: string } & Pick<
      StepPayload,
      "step_id" | "event" | "who" | "at" | "link" | "cause_id" | "origin" | "link_status" | "origin_status"
    >)
  | { kind: "notice"; recorded_at: string; text: string }
) & { models?: ModelRow[] };

// Each model call on the entry it led to: the first one `onto` takes that was recorded once the
// call had settled. What settled after the last of them, on a run that ended, is a notice of its own.
export function withModels(
  steps: RootCauseReplayStep[],
  events: readonly { kind: string; ts: string; seq: number; payload: unknown }[],
  onto: (step: RootCauseReplayStep) => boolean = () => true,
): RootCauseReplayStep[] {
  const { trailing } = modelCallsByTurn(events, { step: () => false });
  const out = steps.map((step) => ({ ...step }));
  const left: ModelCall[] = [];
  for (const call of trailing) {
    const at = Date.parse(call.at);
    const step = out.find((one) => onto(one) && Date.parse(one.recorded_at) >= at);
    if (step === undefined) left.push(call);
    else step.models = [...(step.models ?? []), modelRowOf(call)];
  }
  const ended = endedTrailing(events, left);
  if (ended.length === 0) return out;
  const notice: RootCauseReplayStep = { kind: "notice", recorded_at: ended.at(-1)?.at ?? "", text: "Model calls after the last step", models: modelRows(ended) };
  // Before the chain v3 lists at the end, which no call led to.
  const chain = out.findIndex((one) => !onto(one));
  return chain === -1 ? [...out, notice] : [...out.slice(0, chain), notice, ...out.slice(chain)];
}

const LIMITS = ["max_calls", "max_cost_usd", "max_wall_ms"] as const;

export function rootCauseReplay(runId: string, events: readonly { kind: string; ts: string; seq: number; payload: unknown }[]): RootCauseReplay {
  // Redacted against the whole ledger, so a name hidden in the final record never shows in an earlier frame.
  const written = latestSteps(events);
  const steps: RootCauseReplayStep[] = [];
  let budgets: RootCauseReplay["budgets"];

  for (const { kind, ts, payload } of events) {
    switch (kind) {
      case "run": {
        const given = (payload as { budgets?: Record<string, unknown> }).budgets;
        const picked = LIMITS.flatMap((key) => (typeof given?.[key] === "number" ? [[key, given[key]] as const] : []));
        if (picked.length > 0) budgets = Object.fromEntries(picked);
        break;
      }
      case "dispatch": {
        const search = searchOf(payload as DispatchPayload);
        if (search === null) break;
        const result = (payload as DispatchPayload).result as ToolResult | undefined;
        const failure = result !== undefined && !result.ok ? result.failure.kind : undefined;
        steps.push({ kind: "search", recorded_at: ts, ...search, ...(failure === undefined ? {} : { failure }) });
        break;
      }
      case "step": {
        const step = payload as StepPayload;
        steps.push({
          kind: "step",
          recorded_at: ts,
          step_id: step.step_id,
          event: redact(step.event, written),
          who: redact(step.who, written),
          at: step.at,
          link: redact(step.link, written),
          cause_id: step.cause_id,
          origin: step.origin,
          link_status: step.link_status,
          origin_status: step.origin_status,
        });
        break;
      }
      case "notice": {
        const text = (payload as NoticePayload).text;
        if (text !== "") steps.push({ kind: "notice", recorded_at: ts, text });
        break;
      }
    }
  }
  return { run_id: runId, run_kind: "root_cause", ...(budgets === undefined ? {} : { budgets }), steps: withModels(steps, events) };
}
