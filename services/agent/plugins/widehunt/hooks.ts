import type { AgentEvent, CallPayload, NewEvent } from "../../contracts/events.js";
import { defineTool, type RegisteredTool } from "../../contracts/tool.js";
import { AGENT_ROLE, briefOf, type Early, type PluginContext, type PluginHooks } from "../../core/agent.js";
import { errorFields, logger } from "../../core/log.js";
import { drain } from "../hunt/inbox.js";
import type { DirectiveQueue } from "../hunt/ports.js";
import type { Directive } from "../hunt/types.js";

// The wide hunt's lead (#7608): its four tools are the backend's, wait is here. A waiting
// lead stays parked, no model call, until a part ends, a person writes, or its time passes.

const log = logger("agent.widehunt");

export const WAIT_TOOL = "wait";
export const MAX_WAIT_MINUTES = 60;
const READ_PARTS = "read_parts";
const WAITING = "waiting for its parts";
const NOTED = "a person wrote to it; it reads the note when it picks up again";

type Event = AgentEvent<Record<never, never>>;

function waitTool(): RegisteredTool {
  return defineTool(
    {
      id: WAIT_TOOL,
      description: `Wait while your parts run, up to ${MAX_WAIT_MINUTES} minutes. You are woken early when a part ends or a person writes to you. Waiting costs nothing.`,
      parameters: {
        type: "object",
        additionalProperties: false,
        required: ["minutes"],
        properties: { minutes: { type: "integer", minimum: 1, maximum: MAX_WAIT_MINUTES } },
      },
      execute: async (args) => ({
        ok: true,
        rows: [{ waiting_minutes: args["minutes"], woken_by: "a part ending, a person's note, or the time passing; read_parts says which parts ended" }],
        rowCount: 1,
        capped: false,
        sourceSystem: "widehunt",
      }),
    },
    { maxRows: 1, timeoutMs: 1_000 },
    true,
  );
}

// The lead's ledger as the hunt's drain reads it: directives already journaled, and
// the ones it takes now appended under the run's own id and kind.
async function drainNotes(ctx: PluginContext, queue: DirectiveQueue): Promise<number> {
  const { run_id, run_kind } = ctx.options;
  const events = (await ctx.harness.state.read(run_id)) as Event[];
  const taken: NewEvent<Record<never, never>>[] = [];
  await drain({
    queue,
    runId: run_id,
    projection: { directives: events.filter((one) => one.kind === "directive").map((one) => one.payload as unknown as Directive) },
    append: (body) => taken.push({ run_id, run_kind, kind: "directive", payload: body.payload } as unknown as NewEvent<Record<never, never>>),
  });
  if (taken.length > 0) await ctx.harness.state.append(run_id, taken);
  // An abort is the kernel's to honour; it is no note to resume on.
  return taken.filter((one) => (one.payload as unknown as Directive).kind !== "abort").length;
}

// The wait the lead is in (its last call), or null. since: when it last knew its parts, its latest
// read_parts since its previous wait, else that stretch's first call; a part ended after it wakes it.
function waitingOn(events: readonly Event[]): { seq: number; since: number; until: number } | null {
  const calls = events.filter((one) => one.kind === "call");
  const last = calls.at(-1);
  const call = last?.payload as CallPayload | undefined;
  if (last === undefined || call?.tool !== WAIT_TOOL || !call.ok) return null;
  let minutes = MAX_WAIT_MINUTES;
  try {
    const asked = Number((JSON.parse(call.arguments) as { minutes?: unknown }).minutes);
    if (Number.isFinite(asked) && asked > 0) minutes = Math.min(asked, MAX_WAIT_MINUTES);
  } catch {
    // The schema held the call; an unreadable one waits the longest.
  }
  const before = calls.slice(0, -1);
  const stretch = before.slice(before.findLastIndex((one) => (one.payload as CallPayload).tool === WAIT_TOOL) + 1);
  const read = stretch.findLast((one) => (one.payload as CallPayload).tool === READ_PARTS);
  const known = read ?? stretch[0] ?? last;
  const since = Date.parse(known.ts) - ((known.payload as CallPayload).duration_ms ?? 0);
  return { seq: last.seq, since, until: Date.parse(last.ts) + minutes * 60_000 };
}

// Whether a part ended since the lead began waiting, as its own read_parts would say.
// A read that fails wakes it: better a turn spent than a lead asleep past its parts.
async function partEndedSince(ctx: PluginContext, since: number): Promise<boolean> {
  const tool = ctx.harness.registry.get(AGENT_ROLE, READ_PARTS);
  if (tool === undefined) return true;
  try {
    const result = await ctx.harness.dispatch.invoke(tool, {}, ctx.options.signal);
    if (!result.ok) return true;
    const read = result.rows[0] as { parts?: { ended_at?: string | null }[]; runs_not_in_split?: { ended_at?: string | null }[] } | undefined;
    return [...(read?.parts ?? []), ...(read?.runs_not_in_split ?? [])].some((part) => typeof part.ended_at === "string" && Date.parse(part.ended_at) > since);
  } catch (error) {
    log.warn("could not read the wide hunt's parts while it waited", { run_id: ctx.options.run_id, ...errorFields(error) });
    return true;
  }
}

function notesOf(events: readonly Event[]): string {
  const notes = events
    .filter((one) => one.kind === "directive")
    .map((one) => one.payload as unknown as Directive)
    .filter((one) => one.origin !== "controller" && one.kind !== "abort");
  if (notes.length === 0) return "";
  return ["## From people", "", ...notes.map((one) => `- ${one.created_at} ${one.actor} (${one.kind}): ${one.text}`)].join("\n");
}

export function wideHuntHooks(queue: DirectiveQueue): PluginHooks {
  return {
    tools: () => [waitTool()],

    // A wait parks the run here; before() decides on each pick-up whether it still waits.
    // A note taken between turns parks it too, so it picks up again with the note in its brief.
    observe: async (ctx, seen) => {
      if (seen.type !== "tool_result") return;
      if (seen.call.tool === WAIT_TOOL && seen.attempt.result.ok) return { parked: WAITING };
      if ((await drainNotes(ctx, queue)) > 0) return { parked: NOTED };
    },

    before: async (ctx): Promise<Early | null> => {
      await drainNotes(ctx, queue);
      const events = (await ctx.harness.state.read(ctx.options.run_id)) as Event[];
      const waiting = waitingOn(events);
      if (waiting === null || Date.now() >= waiting.until) return null;
      // Out of time: the next model call is refused, and the run ends on its limit.
      if (ctx.harness.budget.read().wall_ms.left <= 0) return null;
      // A person wrote since the wait began.
      if (events.some((one) => one.kind === "directive" && one.seq > waiting.seq)) return null;
      if (await partEndedSince(ctx, waiting.since)) return null;
      return { kind: "park", reason: WAITING };
    },

    // The playbook's brief, then what people have said to the lead, newest last.
    brief: async (ctx) => {
      const notes = notesOf((await ctx.harness.state.read(ctx.options.run_id)) as Event[]);
      const brief = briefOf(ctx.options.spec);
      return notes === "" ? brief : `${brief}\n\n${notes}`;
    },
  };
}
