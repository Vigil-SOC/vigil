import { agentProjection, agentReplay, dispositionOf, endedTrailing, heldOf, modelCallsByTurn, modelMs, modelRows, type AgentProjection, type AgentReplay, type ChildLedger, type Held, type ModelCall, type ModelRow } from "../../core/agent-view.js";
import type { CallPayload, JoinKey } from "../../contracts/events.js";
import { classOf, gapItems, guideItems, recordOf, recordRows, type GapItem, type GuideItem, type RecordQuestion, type RecordStanding } from "../../core/record.js";
import { callViews, recordedOf } from "../../core/call-view.js";
import type { EvidenceView } from "../hunt/projection.js";
import { toolWords } from "../hunt/words.js";
import type { LeadProjection } from "./legacy/projection.js";
import type { InvestigateReplay } from "./legacy/replay.js";

// A kernel investigate run answers in the lead workflow's shape, with its own fields
// beside it, so nothing that renders investigations has to know which engine ran one.

interface Envelope {
  kind: string;
  ts: string;
  seq: number;
  payload: unknown;
}

// The record in the hunt projection's row shapes, so the console reads both with one reader.
type RecordEvidence = Pick<EvidenceView, "evidence_id" | "iteration" | "source_system" | "summary" | "is_gap" | "gap_detail" | "captured_at" | "bears_on">;

// Two results the run joined on a shared key; cited when the conclusion cites both.
export interface RecordJoin {
  left_ref: string;
  right_ref: string;
  key: JoinKey;
  value: string;
  cited: boolean;
}

export interface InvestigateRecord {
  hypotheses: RecordStanding[];
  evidence: RecordEvidence[];
  evidence_count: number;
  open_questions: RecordQuestion[];
  joins: RecordJoin[];
  held: Held | null;
}

// A decision's model calls, one row each, every role's: how long they took and how each went,
// absent where nothing was journaled.
function modelled(calls: readonly ModelCall[]): { duration_ms?: number; models?: ModelRow[] } {
  if (calls.length === 0) return {};
  const ms = modelMs(calls);
  return { ...(ms === null ? {} : { duration_ms: ms }), models: modelRows(calls) };
}

// Per turn, what the concluding decision's model calls were, and what trails the last turn of a
// run that ended without concluding, which is drawn as a decision of its own.
function modelsOf(events: readonly Envelope[], concluded: boolean, children: readonly ChildLedger[]) {
  const { turns, trailing } = modelCallsByTurn(events, { children });
  const last = turns.get(Math.max(0, ...turns.keys())) ?? [];
  const ended = endedTrailing(events, trailing);
  return {
    turns,
    conclusion: trailing.length > 0 ? trailing : last,
    failed: !concluded && ended.length > 0 ? ended : null,
  };
}

// The trailing model calls' own decision. No rationale: the provider's message is not the model's words.
function failedDecision(calls: readonly ModelCall[]) {
  return { action: "MODEL_CALL", rationale: "", worker: null, ...modelled(calls) };
}

export function investigateView(
  runId: string,
  events: readonly Envelope[],
  children: readonly ChildLedger[] = [],
): LeadProjection & InvestigateRecord & { guide?: GuideItem[]; conclusion_gaps?: GapItem[]; engine: "plugin"; kernel: AgentProjection } {
  const kernel = agentProjection(runId, events);
  const byTurn = groupByTurn(kernel.calls);
  const models = modelsOf(events, kernel.conclusion !== null, children);
  const decisions: { action: string; rationale: string; worker: null; duration_ms?: number; models?: ModelRow[] }[] = [...byTurn.entries()].map(([turn, steps]) => ({
    action: "EXAMINE",
    rationale: steps.find((one) => one.thought !== undefined)?.thought ?? "",
    worker: null,
    ...modelled(models.turns.get(turn) ?? []),
  }));
  const summary = conclusionSummary(kernel);
  const held = heldOf(kernel);
  if (kernel.conclusion !== null) decisions.push({ action: "CONCLUDE", rationale: summary, worker: null, ...modelled(models.conclusion) });
  if (models.failed !== null) decisions.push(failedDecision(models.failed));

  return {
    run_id: runId,
    run_kind: "investigate",
    max_cost_usd: kernel.budgets?.max_cost_usd ?? null,
    disposition: dispositionOf(kernel),
    budgets: kernel.budgets,
    status: kernel.status,
    outcome: kernel.outcome,
    // Beside the outcome: a model call that ended the run, or an answer the provider cut off.
    ...(kernel.stop_cause === undefined ? {} : { stop_cause: kernel.stop_cause }),
    reason: kernel.reason,
    iterations: decisions.length,
    dispatched: kernel.calls.length,
    cost_usd: kernel.cost_usd,
    decisions,
    // The answer the run ends on: a held dismissal reads as what it was held as, never as what was asked.
    findings: kernel.conclusion === null ? [] : [{ agent_id: "agent", answer: held === null ? kernel.conclusion.value : { ...kernel.conclusion.value, [held.field]: held.final } }],
    open_checkpoint: kernel.open_checkpoint,
    calls: callViews(
      [...byTurn.entries()].map(([turn, steps]) => ({
        iteration: turn,
        query_intent: steps.find((one) => one.thought !== undefined)?.thought ?? "",
        cost_usd: 0,
        calls: steps.map((one) => ({
          tool: one.tool,
          result: one.result,
          ref: one.ref,
          arguments: one.arguments,
          ...recordedOf(one),
          ...(one.class === undefined ? {} : { class: one.class }),
          ...(one.duration_ms === undefined ? {} : { duration_ms: one.duration_ms }),
          // The Checked tab's alone: never a decision's rationale (#5664).
          ...(one.reasoning === undefined ? {} : { reasoning: one.reasoning }),
        })),
      })),
      toolWords,
    ),
    gaps: kernel.calls
      .filter((one) => classOf(one) === "visibility_gap")
      .map((one) => ({ dispatch_id: one.ref, agent_id: "agent", failure_reason: one.failure, query_intent: one.thought ?? "" })),
    unbound: kernel.unbound,
    recall: kernel.recall,
    ...recordView(events, kernel.calls, citationsOf(kernel)),
    held,
    ...guideOf(kernel),
    ...conclusionGapsOf(kernel),
    engine: "plugin",
    kernel,
  };
}

// The kernel's verdict on each rule guide item (plugin.yaml guide_field: guide), judged as the
// terminal's guide_questions / guide_answered are. Absent when the conclusion has no guide key,
// so a run from before the field shows nothing about guides.
function guideOf(kernel: AgentProjection): { guide?: GuideItem[] } {
  const value = kernel.conclusion?.value;
  return value === undefined || !("guide" in value) ? {} : { guide: guideItems(value["guide"], kernel.calls) };
}

// The kernel's verdict on each conclusion gap (plugin.yaml open_questions_field: gaps),
// handling both structured items and legacy plain strings.
function conclusionGapsOf(kernel: AgentProjection): { conclusion_gaps?: GapItem[] } {
  const value = kernel.conclusion?.value;
  return value === undefined || !("gaps" in value) ? {} : { conclusion_gaps: gapItems(value["gaps"], kernel.calls) };
}

// Evidence is every call some link or join names, newest first as a hunt's is; neither
// counts the linked rows that take no stance on a hypothesis.
function recordView(events: readonly Envelope[], calls: readonly CallPayload[], cited: readonly string[]): Omit<InvestigateRecord, "held"> {
  const record = recordOf(events);
  const linked = new Set([...record.links.map((link) => link.evidence_id), ...record.joins.flatMap((join) => [join.left_ref, join.right_ref])]);
  const shown = calls.filter((call) => linked.has(call.ref)).reverse();
  const { hypotheses, bears_on, open_questions } = recordRows(record, shown.map((call) => call.ref));
  const at = new Map(events.filter((one) => one.kind === "call").map((one) => [(one.payload as CallPayload).ref, one.ts]));
  const evidence = shown.map((call) => ({
    evidence_id: call.ref,
    iteration: call.turn,
    source_system: call.tool,
    summary: excerpt(call.result),
    is_gap: classOf(call) === "visibility_gap",
    gap_detail: call.failure,
    captured_at: at.get(call.ref) ?? "",
    bears_on: bears_on.get(call.ref) ?? [],
  }));
  const citing = new Set(cited);
  const joins = record.joins.map((join) => ({ ...join, cited: citing.has(join.left_ref) && citing.has(join.right_ref) }));
  return { hypotheses, evidence, evidence_count: evidence.length, open_questions, joins };
}

// The refs the answer cites (plugin.yaml citations_field: citations).
function citationsOf(kernel: AgentProjection): string[] {
  const cited = kernel.conclusion?.value["citations"];
  return Array.isArray(cited) ? cited.filter((one): one is string => typeof one === "string").map((one) => one.trim()) : [];
}

// The result as a line: the wrapper dropped, whitespace collapsed, cut short.
function excerpt(result: string): string {
  const text = result.replace(/<\/?vigil:tool_result[^>]*>/g, "").replace(/\s+/g, " ").trim();
  return text.length > 240 ? `${text.slice(0, 240)}…` : text;
}

export function investigateKernelReplay(runId: string, events: readonly Envelope[], children: readonly ChildLedger[] = []): InvestigateReplay & { engine: "plugin"; kernel: AgentReplay } {
  const kernel = agentReplay(runId, events);
  const models = modelsOf(events, kernel.conclusion !== null, children);
  const decisions: InvestigateReplay["decisions"] = kernel.turns.map((turn, index) => ({
    iteration: index + 1,
    at: turn.at,
    action: "EXAMINE",
    rationale: turn.thought,
    worker: null,
    ...modelled(models.turns.get(turn.turn) ?? []),
    cost_usd: turn.cost_usd,
    calls: turn.calls.map((one) => ({ ref: one.ref, tool: one.tool, arguments: one.arguments, result: one.result, ...recordedOf(one), ...(one.duration_ms === undefined ? {} : { duration_ms: one.duration_ms }) })),
  }));
  const concluded = events.find((one) => one.kind === "conclusion");
  if (kernel.conclusion !== null && concluded !== undefined) {
    decisions.push({
      iteration: decisions.length + 1,
      at: concluded.ts,
      action: "CONCLUDE",
      rationale: JSON.stringify(kernel.conclusion.value),
      worker: null,
      ...modelled(models.conclusion),
      cost_usd: kernel.conclusion.cost_usd,
      calls: [],
    });
  }
  if (models.failed !== null) {
    const cost = models.failed.reduce((sum, one) => sum + (one.spend?.cost_usd ?? 0), 0);
    decisions.push({ iteration: decisions.length + 1, at: models.failed.at(-1)?.at ?? "", ...failedDecision(models.failed), cost_usd: Number(cost.toFixed(6)), calls: [] });
  }
  return { run_id: runId, run_kind: "investigate", decisions, engine: "plugin", kernel };
}

function groupByTurn(steps: readonly CallPayload[]): Map<number, CallPayload[]> {
  const grouped = new Map<number, CallPayload[]>();
  for (const step of steps) grouped.set(step.turn, [...(grouped.get(step.turn) ?? []), step]);
  return grouped;
}

function conclusionSummary(kernel: AgentProjection): string {
  if (kernel.summary !== null && kernel.summary !== "") return kernel.summary;
  const value = kernel.conclusion?.value ?? {};
  return typeof value["summary"] === "string" ? (value["summary"] as string) : "";
}
