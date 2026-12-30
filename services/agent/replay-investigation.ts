// One recorded investigate run, on today's plugin, against a candidate model.
// The ledger it writes is in memory. Nothing here reaches remoteDispatch, posts
// a terminal, or inserts a workflow run.

import { OPENING_HEADING } from "./core/brief.js";
import { randomUUID } from "node:crypto";

import type { SpendPayload } from "./contracts/budget.js";
import type { CallPayload, ConclusionPayload, ContentPayload, FramePayload } from "./contracts/events.js";
import { runAgent, type AgentKinds } from "./core/agent.js";
import { agentProjection, childLedgers, dispositionOf, modelCallsByTurn } from "./core/agent-view.js";
import { noAnswers } from "./core/answers.js";
import { noAnnounce } from "./core/checkpoints.js";
import { stable } from "./core/frames.js";
import { nullMemory } from "./core/memory.js";
import type { Provider } from "./core/provider.js";
import type { State, ToolDispatch } from "./core/seams.js";
import { DEFAULT_BUDGETS, DEFAULT_RUNTIME, EFFORTS, parseProfile, SpecError, type Effort, type Profile, type RunSpec } from "./core/spec.js";
import { InProcessState } from "./core/state.js";
import { harnessFor } from "./harness.js";
import type { Harness } from "./core/loop.js";
import type { ComposeKinds } from "./plugins/compose/vocabulary.js";
import { runCompose } from "./plugins/compose/workflow.js";
import { InProcessDirectiveQueue } from "./plugins/hunt/directives.js";
import type { HuntKinds } from "./plugins/hunt/ledger.js";
import { runHunt } from "./plugins/hunt/workflow.js";
import { archFor } from "./plugins/kinds.js";
import { toolsFrom } from "./tools/remote.js";
import { pluginOf, specOf } from "./worker.js";

const NEVER = "the recorded run never made this call";

export interface ReplayRequest {
  run_id: string;
  provider: string;
  model: string;
  // The candidate's effort. Absent runs with none, never the recorded run's.
  effort?: Effort;
  // The candidate route's profile, resolved by the API. Absent runs on the default.
  profile?: Profile;
}

// A frame nothing settled. Its own entry, not a SpendPayload outcome: budgets fold that contract.
export interface StoppedCall {
  role: string;
  model_id: string;
  provider_type: string;
  outcome: "stopped";
}

export type ReplayCall = SpendPayload | StoppedCall;

export type ReplayOutcome =
  | { disposition: string | null; summary: string | null; duration_ms: number; cost_usd: number; calls: ReplayCall[] }
  | { skipped: string };

export function replayRequest(value: unknown): ReplayRequest {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new SpecError("a replay request is a JSON object");
  }
  const fields = value as Record<string, unknown>;
  const text = (key: string): string => {
    const held = fields[key];
    if (typeof held !== "string" || held === "") throw new SpecError(`${key} must be a string`);
    return held;
  };
  const effort = fields["effort"];
  if (effort !== undefined && effort !== null && !(EFFORTS as readonly unknown[]).includes(effort)) {
    throw new SpecError(`effort must be one of ${EFFORTS.join(", ")}`);
  }
  const profile = parseProfile(fields["profile"]);
  return {
    run_id: text("run_id"),
    provider: text("provider"),
    model: text("model"),
    ...(typeof effort === "string" ? { effort: effort as Effort } : {}),
    ...(profile === undefined ? {} : { profile }),
  };
}

// The opening task is the first frame's task text. No frame, or no content for
// its hash, is a skip: the case is not re-read to fill the gap.
function openingTask(events: readonly { kind: string; payload: unknown }[]): string | null {
  const content = new Map<string, string>();
  let hash: string | null = null;
  for (const event of events) {
    if (event.kind === "content") content.set((event.payload as ContentPayload).hash, (event.payload as ContentPayload).text);
    if (event.kind === "frame" && hash === null) hash = (event.payload as FramePayload).task;
  }
  if (hash === null) return null;
  const text = content.get(hash);
  // The fixed facts are rendered again by the run this feeds.
  return text === undefined ? null : text.split(`\n\n${OPENING_HEADING}`)[0]!;
}

function argumentKey(tool: string, args: unknown): string {
  return `${tool}\0${stable(args)}`;
}

function recordedResults(events: readonly { kind: string; payload: unknown }[]): Map<string, string> {
  const held = new Map<string, string>();
  for (const event of events) {
    if (event.kind !== "call") continue;
    const call = event.payload as CallPayload;
    let args: unknown = call.arguments;
    try {
      args = JSON.parse(call.arguments);
    } catch {
      // Not JSON: only a call that sends this same string can match it.
    }
    const key = typeof args === "string" ? `${call.tool}\0${args}` : argumentKey(call.tool, args);
    if (!held.has(key)) held.set(key, call.result);
  }
  return held;
}

// Local tools run. Anything else, including a response tool, answers from the
// recorded call or comes back unavailable. A match returns the recorded result
// text and does not execute the tool.
function recordedDispatch(inner: ToolDispatch, recorded: Map<string, string>, response: ReadonlySet<string>): ToolDispatch {
  return {
    invoke: (tool, args, signal, agentId, approval, callId) => {
      if (tool.local && !response.has(tool.id)) return inner.invoke(tool, args, signal, agentId, approval, callId);
      const result = recorded.get(argumentKey(tool.id, args));
      if (result !== undefined) return Promise.resolve({ ok: true, rows: [result], rowCount: 1, capped: false, sourceSystem: "recorded" });
      return Promise.resolve({ ok: false, failure: { kind: "unavailable", detail: NEVER } });
    },
  };
}

function costUsd(events: readonly { kind: string; payload: unknown }[]): number {
  let cost = 0;
  for (const event of events) {
    if (event.kind !== "spend") continue;
    const spent = (event.payload as SpendPayload).cost_usd;
    if (typeof spent === "number") cost += spent;
  }
  return Number(cost.toFixed(6));
}

// Every model call of the replayed run, own and subagents', in order: the spend payloads as
// journaled, and a frame with no spend after it as a stopped call. The run is over here.
async function callsOf(state: InProcessState<AgentKinds>, runId: string, events: Parameters<typeof modelCallsByTurn>[0]): Promise<ReplayCall[]> {
  const children = await childLedgers(state, runId, events);
  const { trailing } = modelCallsByTurn(events, { children, step: () => false, over: true });
  return trailing.map((one) => one.spend ?? { role: one.role, model_id: one.model_id, provider_type: one.provider_type, outcome: "stopped" as const });
}

// The run kinds runInMemory drives.
export const IN_MEMORY_KINDS = ["investigate", "hunt", "compose"] as const;
export type InMemoryKind = (typeof IN_MEMORY_KINDS)[number];

// One investigate, hunt or compose run in memory: a fresh InProcessState, no memory, the spec's
// tools answered by whatever dispatch the caller wraps around the harness's own. Nothing
// is journaled to the live ledger. Investigation Replay and the use case check both run here.
export interface InMemoryRun {
  spec: RunSpec;
  // investigate when absent. A hunt runs its own plugin on a directive queue nobody else holds;
  // compose walks the spec's phases with no mirror, so nothing is told and no gate can be answered.
  run_kind?: InMemoryKind;
  // The opening task the investigate plugin's brief returns. A hunt or compose briefs from its spec.
  task: string;
  dispatch: (inner: ToolDispatch) => ToolDispatch;
  started_by: string;
  provider?: Provider;
}

export interface InMemoryResult {
  disposition: string | null;
  cost_usd: number;
  calls: ReplayCall[];
  // The run's own ledger, for whoever judges it.
  events: Awaited<ReturnType<InProcessState<AgentKinds>["read"]>>;
  // Every ledger the run wrote, its own and each child's at any depth (judges, readers, subagents).
  ledgers: Awaited<ReturnType<InProcessState<AgentKinds>["read"]>>[];
  // The run threw, or was cut off by its wall: no answer to judge.
  stopped: boolean;
  // Why the run parked rather than ended, when it did: no answer to judge either.
  parked: string | null;
}

export async function runInMemory(run: InMemoryRun): Promise<InMemoryResult> {
  const fresh = new InProcessState<AgentKinds>();
  const built = harnessFor(run.spec, fresh, nullMemory);
  const harness = {
    ...built,
    memory: nullMemory,
    dispatch: run.dispatch(built.dispatch),
    ...(run.provider === undefined ? {} : { provider: run.provider }),
  };
  const runId = randomUUID();
  const signal = AbortSignal.timeout(run.spec.budgets.max_wall_ms);
  // Loaded before the run, as it always was: a plugin that will not load is not a stopped run.
  // An operator manifest the spec carries runs as itself, as the worker runs it.
  const plugin = run.run_kind === "hunt" || run.run_kind === "compose" ? null : pluginOf(run.spec, "investigate");
  let threw = false;
  let parked: string | null = null;
  try {
    // No handoff, findings, cost or progress callbacks: there is no backend run to tell.
    const report =
      run.run_kind === "hunt"
        ? await runHunt(harness as unknown as Harness<HuntKinds>, {
            run_id: runId,
            run_kind: "hunt",
            spec: run.spec,
            actions: archFor("hunt").actions,
            queue: new InProcessDirectiveQueue(),
            started_by: run.started_by,
            announce: noAnnounce,
            signal,
          })
        : run.run_kind === "compose"
          ? await runCompose(harness as unknown as Harness<ComposeKinds>, { run_id: runId, spec: run.spec, started_by: run.started_by, signal })
          : await runAgent(harness, {
              run_id: runId,
              run_kind: "investigate",
              spec: run.spec,
              plugin: plugin!.manifest,
              hooks: { ...plugin!.hooks, brief: async () => run.task },
              tools: toolsFrom(run.spec.tools),
              started_by: run.started_by,
              answers: noAnswers,
              announce: noAnnounce,
              stop: async () => null,
              signal,
            });
    if (report.status === "waiting_approval") parked = report.reason;
  } catch {
    threw = true;
  }
  const events = await fresh.read(runId);
  const ledgers = await Promise.all(fresh.runIds().map((id) => fresh.read(id)));
  const result = { cost_usd: costUsd(events), calls: await callsOf(fresh, runId, events), events, ledgers, parked };
  if (threw) return { disposition: null, ...result, stopped: true };
  return { disposition: dispositionOf(agentProjection(runId, events)), ...result, stopped: signal.aborted };
}

export async function replayRecordedRun(state: State, request: ReplayRequest, provider?: Provider): Promise<ReplayOutcome> {
  const events = await state.read(request.run_id);
  const task = openingTask(events);
  if (task === null) return { skipped: "the ledger has no frame content to rebuild the opening task" };

  const recorded = await specOf(state, request.run_id);
  if (recorded === null) return { skipped: "the ledger holds no run event" };
  // The kernel parks a tool named in approvals before dispatch, and this ledger
  // has no approval to release it. The set still marks response tools so the
  // wrapper never executes them; the run itself approves nothing.
  const response = new Set(recorded.approvals ?? []);
  // The recorded effort and profile never ride along: the candidate's, or none.
  const { effort: _recorded, profile: _recordedProfile, ...rest } = recorded;
  const spec: RunSpec = {
    ...rest,
    ...(request.effort === undefined ? {} : { effort: request.effort }),
    ...(request.profile === undefined ? {} : { profile: request.profile }),
    model: request.model,
    provider: request.provider,
    budgets: { ...DEFAULT_BUDGETS },
    runtime: { ...DEFAULT_RUNTIME, ...recorded.runtime },
    approvals: [],
  };
  const results = recordedResults(events);
  const started = Date.now();
  const run = await runInMemory({
    spec,
    task,
    dispatch: (inner) => recordedDispatch(inner, results, response),
    started_by: "replay",
    ...(provider === undefined ? {} : { provider }),
  });
  const said = (run.events.findLast((event) => event.kind === "conclusion")?.payload as ConclusionPayload | undefined)?.value["summary"];
  // The shape core/reporting/investigation_replay.py reads.
  return {
    disposition: run.disposition,
    summary: typeof said === "string" ? said : null,
    duration_ms: Date.now() - started,
    cost_usd: run.cost_usd,
    calls: run.calls,
  };
}
