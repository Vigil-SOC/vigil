import { AsyncLocalStorage } from "node:async_hooks";
import { SpanKind } from "@opentelemetry/api";
import OpenAI from "openai";
import { ZERO_TOKENS, type ModelAttempt, type QueuedWait, type TokenCounts } from "../contracts/budget.js";
import type { StopCause } from "../contracts/events.js";
import { AnswerBroken, estimateTokens, Limiter, sleep, statusOf, unparsedCall } from "./limiter.js";
import {
  ProviderError,
  stopCauseOfStatus,
  type Message,
  type Provider,
  type ProviderEvent,
  type Served,
  type ToolCall,
  type ToolSchema,
  type Turn,
  type TurnRequest,
} from "./provider.js";
import type { Pool } from "pg";
import type { Effort, Profile } from "./spec.js";
import { logger } from "./log.js";
import { capture, traced, traceHeaders } from "./tracing.js";
import { noVirtualKey, type VirtualKey } from "./vk.js";

// Unset, the gateway's own default cuts a long emission off mid-JSON, which
// arrives as an unparseable answer rather than as a limit that was hit. Kept low by
// default: a provider with a smaller output limit answers 400 to a larger one.
const DEFAULT_MAX_OUTPUT_TOKENS = 12_000;

// Read per call, so the value journaled is the value sent.
export function maxOutputTokens(): number {
  const raw = Number(process.env["AGENT_MAX_OUTPUT_TOKENS"]);
  return Number.isInteger(raw) && raw > 0 ? raw : DEFAULT_MAX_OUTPUT_TOKENS;
}

const log = logger("agent.wire");

// The requests one stream() call has made so far, so every retry path below records into
// the same list without threading it through each rung. The limiter never sees it.
const recording = new AsyncLocalStorage<ModelAttempt[]>();

// Each limiter wait one stream() call sat through, by the same route as `recording`.
const queueing = new AsyncLocalStorage<QueuedWait[]>();

// Who answered the stream() call's last request, when the gateway fell back (#6816).
const answering = new AsyncLocalStorage<{ served?: Served }>();

// A Bifrost chunk's own account of a fallback: routing_info.is_fallback and who answered.
function fellBack(chunk: unknown): Served | undefined {
  const extra = (chunk as { extra_fields?: Record<string, unknown> } | undefined)?.extra_fields;
  const routing = (extra?.["routing_info"] ?? {}) as Record<string, unknown>;
  if (routing["is_fallback"] !== true) return undefined;
  const provider_type = extra?.["provider"] ?? routing["provider"];
  const model_id = extra?.["resolved_model_used"] ?? routing["model"];
  return typeof provider_type === "string" && typeof model_id === "string" ? { model_id, provider_type } : undefined;
}

function attempted(entry: Omit<ModelAttempt, "attempt">): void {
  const held = recording.getStore();
  held?.push({ attempt: held.length + 1, ...entry });
}

// The last request answered, but not with something the call can use.
function spoiled(outcome: "empty" | "failed", message?: string): void {
  const last = recording.getStore()?.at(-1);
  if (last === undefined) return;
  last.outcome = outcome;
  if (message !== undefined) last.message = message.slice(0, 500);
}

export const EMIT_TOOL = "emit";

type Body = Omit<OpenAI.Chat.ChatCompletionCreateParams, "stream" | "stream_options">;

// Takes each piece of the answer's text, and of the reasoning before it, as it arrives.
type Heard = (piece: Extract<ProviderEvent, { type: "text_delta" | "reasoning_delta" }>) => void;

// Each kind of request shape a step-down can lower, highest rung first, as core/llm/target.py
// lists them. A route starts on its profile's declared rung, or the first one.
const RUNGS = {
  structured_answer: ["schema", "tool", "prompt"],
  forced_tool: ["tool_choice", "only_tool", "prompt"],
  answer_tools: ["tool_choice_none", "tools_offered"],
  output_cap: ["max_tokens", "max_completion_tokens"],
} as const;
type Kind = keyof typeof RUNGS;
type EmitMode = (typeof RUNGS)["structured_answer"][number];

// One map of step-downs. An emit step-down is keyed by model and schema together, because the
// refusal is a property of the schema as much as of the provider, and lives for the process.
// A forced-tool, answer or output-cap step-down is the route's: keyed by wire_model and, once
// written, `stored` in agent_route_step_downs, shared by every worker and kept across restarts.
interface StepDown {
  shape: string;
  at: number;
  stored: boolean;
  retried?: boolean;
}
const steps = new Map<string, StepDown>();

// assembleSpec bakes each run's domains, techniques and worker ids into the schema, so
// emit keys are per-run in a process that outlives every run. Re-learning costs one call.
const REMEMBERED_MODES = 256;

// A step-down is a guess about the gateway made from one reply, so it lapses: after this
// long the declared rung is tried again. A success there ends it; a refusal renews it.
const DOWNGRADE_MS = 10 * 60_000;

// Where a kind starts: the declared rung, or the step-down below it until that lapses.
function startOf(kind: Kind, key: string, declared: unknown): { rung: string; top: string } {
  const rungs: readonly string[] = RUNGS[kind];
  const top = typeof declared === "string" && rungs.includes(declared) ? declared : (rungs[0] as string);
  const held = steps.get(key);
  if (held === undefined) return { rung: top, top };
  if (Date.now() - held.at >= DOWNGRADE_MS) {
    if (held.retried !== true) log.info("step-down lapsed, trying the declared rung again", { key: key.split("\n").slice(0, 2).join(" "), was: held.shape, now: top });
    held.retried = true;
    return { rung: top, top };
  }
  return { rung: rungs.indexOf(held.shape) > rungs.indexOf(top) ? held.shape : top, top };
}

// Where step-downs are written, when the process has a database: the worker and serve set it.
let table: { pool: Pool; worker: string } | undefined;
let readAt = -Infinity;
let reading: Promise<void> | undefined;
const REREAD_MS = 60_000;
const STORE_KINDS = ["forced_tool", "answer_tools", "output_cap"] as const;
// When this process last learned or ended each route key, so a read that began before it
// does not undo it.
const touched = new Map<string, number>();

export function setStepDownStore(pool: Pool, worker: string): void {
  table = { pool, worker };
  readAt = -Infinity;
}

// The table answers within this or not at all: a model call never waits on it longer.
function bounded<T>(query: Promise<T>): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("the step-down table did not answer in 3s")), 3_000);
  });
  return Promise.race([query, late]).finally(() => clearTimeout(timer));
}

function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

// At most once a minute, the table replaces every stored step-down held here, so one another
// worker learned is picked up and one it ended is dropped. Ages come from the database's clock.
async function reread(): Promise<void> {
  const store = table;
  if (store === undefined || Date.now() - readAt < REREAD_MS) return;
  reading ??= (async () => {
    const began = Date.now();
    try {
      const { rows } = await bounded(
        store.pool.query<{ wire_model: string; kind: string; shape: string; age_ms: number }>(
          "SELECT wire_model, kind, shape, (EXTRACT(EPOCH FROM now() - last_seen) * 1000)::float8 AS age_ms FROM agent_route_step_downs",
        ),
      );
      const fresh = (key: string) => (touched.get(key) ?? -Infinity) >= began;
      for (const [key, held] of steps) if (held.stored && !fresh(key)) steps.delete(key);
      for (const row of rows) {
        const key = `${row.kind}\n${row.wire_model}`;
        if (fresh(key) || !(STORE_KINDS as readonly string[]).includes(row.kind) || !(RUNGS[row.kind as Kind] as readonly string[]).includes(row.shape)) continue;
        steps.set(key, { shape: row.shape, at: Date.now() - row.age_ms, stored: true });
      }
      for (const [key, at] of touched) if (at < began) touched.delete(key);
    } catch (error) {
      log.warn("route step-downs could not be read; learning in memory", { error: reason(error) });
    } finally {
      readAt = Date.now();
      reading = undefined;
    }
  })();
  await reading;
}

// A step-down taken: the rung above was refused and this one went through. A route's is written
// at once (count + 1, last seen now); an emit's stays in memory.
async function learned(key: string, shape: string, route?: { wire_model: string; kind: Kind; status: number }): Promise<void> {
  steps.delete(key);
  steps.set(key, { shape, at: Date.now(), stored: false });
  if (steps.size > REMEMBERED_MODES) {
    // Only the per-run emit keys are evicted: a process has few routes.
    for (const [oldest] of steps) {
      if (!oldest.startsWith("structured_answer\n")) continue;
      steps.delete(oldest);
      break;
    }
  }
  if (route === undefined || table === undefined) return;
  touched.set(key, Date.now());
  try {
    await bounded(
      table.pool.query(
        `INSERT INTO agent_route_step_downs (wire_model, kind, shape, status, worker) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (wire_model, kind) DO UPDATE SET shape = EXCLUDED.shape, status = EXCLUDED.status,
           worker = EXCLUDED.worker, last_seen = now(), count = agent_route_step_downs.count + 1`,
        [route.wire_model, route.kind, shape, route.status, table.worker],
      ),
    );
    const held = steps.get(key);
    if (held !== undefined) held.stored = true;
  } catch (error) {
    log.warn("route step-down could not be written; learning in memory", { ...route, shape, error: reason(error) });
  }
}

// The rung above a step-down went through: it is over, here and in the table.
async function cleared(key: string, route?: { wire_model: string; kind: Kind }): Promise<void> {
  const held = steps.get(key);
  if (held === undefined) return;
  steps.delete(key);
  log.info("step-down ended: the declared rung went through", { key: key.split("\n").slice(0, 2).join(" "), was: held.shape });
  if (!held.stored || route === undefined || table === undefined) return;
  touched.set(key, Date.now());
  try {
    await bounded(table.pool.query("DELETE FROM agent_route_step_downs WHERE wire_model = $1 AND kind = $2", [route.wire_model, route.kind]));
  } catch (error) {
    log.warn("route step-down could not be deleted", { ...route, error: reason(error) });
  }
}

function downgrade(key: string, model: string, to: EmitMode, reason: string): void {
  log.warn("emit mode downgraded", { model, from: steps.get(key)?.shape ?? "schema", to, reason });
  void learned(key, to);
}

// Statuses that mean the gateway will not carry this shape, however often it is asked.
// Everything else -- a 504, a 429, a dropped socket -- is a fact about load, not shape.
const REFUSED = new Set([400, 404, 422, 501]);

// Which field a model takes its output ceiling under: the reasoning families answer 400
// to max_tokens. A route-level step-down, like a forced tool's.
type OutputCap = (typeof RUNGS)["output_cap"][number];

// A reply with nothing in it -- no text, no call, and no output billed -- is the
// gateway or the model failing, not the model answering. Asked again after these
// pauses; still empty, the call fails as a ModelSilent rather than handing the role
// an empty answer it then blames on itself.
const silentPauses: readonly number[] = [2_000, 8_000];

export class ModelSilent extends ProviderError {
  constructor(message: string, tokens: TokenCounts) {
    super(message, tokens, "model_unavailable");
  }
}

// The output cap reached with nothing said: a reasoning model spent it all thinking.
// Asking again over the same cap buys the same empty reply.
export class OutputCapReached extends ProviderError {
  constructor(message: string, tokens: TokenCounts) {
    super(message, tokens, "output_truncated");
  }
}

// A reply the gateway could not read as a tool call, failed again after the corrective re-ask.
// Marked so the run can tell a model that mis-spoke twice from a server that is down.
export class UnparsedCall extends ProviderError {}

// Null when the failure is not a model call's: a defect here stays the defect it is.
function causeOfCall(error: unknown): StopCause | null {
  const status = statusOf(error);
  if (status !== undefined || error instanceof OpenAI.APIConnectionError) return stopCauseOfStatus(status);
  // A 200 whose stream then carries an error: the provider refused, with no status to read.
  return error instanceof OpenAI.APIError ? "unknown" : null;
}

// The one place a failed call gets its kind. Inside it the retries and fallbacks read the
// SDK's status; nothing past it does.
function named(error: unknown): unknown {
  if (error instanceof ProviderError) return error;
  const kind = causeOfCall(error);
  if (kind === null) return error;
  const message = error instanceof Error ? error.message : String(error);
  return new (unparsedCall(error) ? UnparsedCall : ProviderError)(message, ZERO_TOKENS, kind);
}

// A forced emit with no arguments counts as nothing: "{}" at zero output tokens is the
// gateway closing the call, not the model answering. A call to any other tool is an
// answer even when it takes no arguments and the gateway billed it at zero.
function said(response: OpenAI.Chat.ChatCompletion): boolean {
  const message = response.choices[0]?.message;
  const called = (message?.tool_calls ?? []).some((call) => {
    if (call.type !== "function" || call.function.name !== EMIT_TOOL) return true;
    const args = call.function.arguments.trim();
    return args !== "" && args !== "{}";
  });
  return (message?.content ?? "").trim() !== "" || called;
}

function silent(response: OpenAI.Chat.ChatCompletion): boolean {
  return !said(response) && (response.usage?.completion_tokens ?? 0) === 0;
}

// What the empty attempts were billed, carried onto the call that answered, so a
// retry is not spend the pool loses.
function plus(usage: OpenAI.CompletionUsage | undefined, wasted: TokenCounts): OpenAI.CompletionUsage | undefined {
  if (usage === undefined || wasted.input + wasted.output === 0) return usage;
  return {
    ...usage,
    prompt_tokens: usage.prompt_tokens + wasted.input,
    completion_tokens: usage.completion_tokens + wasted.output,
    total_tokens: usage.total_tokens + wasted.input + wasted.output,
  };
}

// The gateway relays the upstream complaint, and it names the field. Matching on that
// rather than on a model-id table, which goes stale on the next model release.
function renamed(error: unknown, current: OutputCap): OutputCap | null {
  if (statusOf(error) !== 400) return null;
  const message = error instanceof Error ? error.message : String(error);
  if (!message.includes(current)) return null;
  return current === "max_tokens" ? "max_completion_tokens" : "max_tokens";
}

// stream() reports usage once, but emit() discards every rung that carried the wrong
// shape. Summed onto the turn that wins, or a billed call governs nothing.
interface Tally {
  count(turn: Turn): Turn;
}

function tally(): Tally {
  let held: TokenCounts = { input: 0, output: 0, cache_read: 0, cache_write: 0 };
  return {
    count(turn: Turn): Turn {
      held = {
        input: held.input + turn.tokens.input,
        output: held.output + turn.tokens.output,
        cache_read: held.cache_read + turn.tokens.cache_read,
        cache_write: held.cache_write + turn.tokens.cache_write,
      };
      return { ...turn, tokens: held };
    },
  };
}

// Where a component's reasoning effort rides, as the route's profile places it: OpenRouter's
// `reasoning` object, Anthropic's `output_config`, or OpenAI's top-level `reasoning_effort`.
// Nothing when unplaced or unset, so the model keeps its own default. Python reads the same placement (core/llm/router/router.py).
function effortOf(profile: Profile | undefined, effort: Effort | undefined): object {
  if (effort === undefined) return {};
  const placement = profile?.["effort"]?.value;
  if (placement === "reasoning") return { reasoning: { effort } };
  if (placement === "output_config") return { output_config: { effort } };
  if (placement === "reasoning_effort") return { reasoning_effort: effort };
  return {};
}

// System breakpoint as today, plus the conversation through `through` when set.
// Never marks an empty text block: Anthropic refuses those, so the marker walks back.
function cacheable(messages: Body["messages"], through?: number): Body["messages"] {
  const at = messages.findLastIndex((message) => message.role === "system");
  const system = messages[at];
  let marked = messages;
  if (system !== undefined && typeof system.content === "string") {
    const block = { type: "text", text: system.content, cache_control: { type: "ephemeral" } };
    marked = messages.map((message, i) => (i === at ? ({ ...message, content: [block] } as typeof message) : message));
  }
  if (through === undefined) return marked;
  const mark = conversationAt(marked, through, at);
  if (mark < 0) return marked;
  return marked.map((message, i) => (i === mark ? withCache(message) : message));
}

// Last non-empty message at or before `through`, skipping the system breakpoint.
function conversationAt(messages: Body["messages"], through: number, systemAt: number): number {
  for (let i = Math.min(through, messages.length - 1); i >= 0; i -= 1) {
    if (i === systemAt) continue;
    if (spoken(messages[i]) !== "") return i;
  }
  return -1;
}

function spoken(message: Body["messages"][number] | undefined): string {
  if (message === undefined) return "";
  if (typeof message.content === "string") return message.content;
  if (!Array.isArray(message.content)) return "";
  return message.content.map((block) => (typeof block === "object" && block !== null && "text" in block ? String(block.text ?? "") : "")).join("");
}

function withCache(message: Body["messages"][number]): Body["messages"][number] {
  const text = spoken(message);
  return { ...message, content: [{ type: "text", text, cache_control: { type: "ephemeral" } }] } as unknown as typeof message;
}

export function openAiSurface(
  client: OpenAI,
  model: string,
  limiter: Limiter,
  provider_type: string,
  wire_model: string = model,
  vk: VirtualKey = noVirtualKey,
  effort?: Effort,
  profile?: Profile,
  fallback?: string,
): Provider {
  return new OpenAiSurface(client, model, limiter, provider_type, wire_model, vk, effort, profile, fallback);
}

// The one surface built. The gateway routes to either provider family behind a
// model name, so a second wire buys nothing until thinking.
class OpenAiSurface implements Provider {
  // Two names for one model, and they are not interchangeable. `wire_model` is
  // what the gateway is asked for and may be namespaced ("vertex/gemini-2.5-flash")
  // so it routes to the intended provider rather than whichever one happens to
  // claim the bare name first. `model` stays bare because that is the id the
  // price catalogue is keyed by -- sending the namespaced form there matched
  // nothing, and an unpriced call eventually stops the run.
  constructor(
    private readonly client: OpenAI,
    readonly model: string,
    private readonly limiter: Limiter,
    readonly provider_type: string,
    private readonly wire_model: string = model,
    private readonly vk: VirtualKey = noVirtualKey,
    private readonly effort?: Effort,
    // The route's request shapes, resolved by the API. Absent (an older API) runs on the
    // default, and the frames carry no profile: not recorded.
    private readonly profile?: Profile,
    // The assignment's fallback route ("<provider>/<model>"), handed to the gateway as
    // `fallbacks` on every request: Bifrost tries it when this model fails, not Vigil.
    private readonly fallback?: string,
  ) {}

  // What every call is sent with besides its messages. No temperature is set, so
  // the provider's default applies; the output ceiling and effort are this surface's.
  get sampling(): Readonly<Record<string, unknown>> {
    return {
      wire_model: this.wire_model,
      max_output_tokens: maxOutputTokens(),
      ...effortOf(this.profile, this.effort),
      ...(this.profile === undefined ? {} : { profile: this.profile }),
      ...(this.fallback === undefined ? {} : { fallback: this.fallback }),
    };
  }

  // Text is passed on as the model writes it when someone is reading, so they see the
  // answer form. An emission is JSON and arrives whole, and a run nobody reads keeps
  // the retry a broken answer would lose. Usage still precedes the tool calls.
  async *stream(request: TurnRequest): AsyncGenerator<ProviderEvent> {
    const attempts: ModelAttempt[] = [];
    const queued: QueuedWait[] = [];
    try {
      yield* this.answered(request, attempts, queued);
    } catch (error) {
      const failed = named(error);
      if (failed instanceof ProviderError) {
        failed.attempts = attempts;
        if (queued.length > 0) failed.queued = queued;
      }
      throw failed;
    }
  }

  private async *answered(request: TurnRequest, attempts: ModelAttempt[], queued: QueuedWait[]): AsyncGenerator<ProviderEvent> {
    const held: { served?: Served } = {};
    const record = <T>(work: () => Promise<T>): Promise<T> => answering.run(held, () => queueing.run(queued, () => recording.run(attempts, work)));
    if (request.emit !== undefined || request.live !== true) {
      const turn = await record(() => (request.emit === undefined ? this.ask(request) : this.emit(request, request.emit)));
      if (turn.content !== "") yield { type: "text_delta", text: turn.content };
      // Whole, after the answer: the run keeps it; a live reader was handed it as it came.
      if (turn.reasoning !== undefined && request.live !== true) yield { type: "reasoning_delta", text: turn.reasoning };
      yield* this.ended(turn, attempts, queued, held.served);
      return;
    }
    const heard: ProviderEvent[] = [];
    let wake = (): void => {};
    let over = false;
    const asked = record(() => this.ask(request, (piece) => {
      heard.push(piece);
      wake();
    })).finally(() => {
      over = true;
      wake();
    });
    // Rejections surface at the await below, after the text that preceded them.
    asked.catch(() => {});
    for (;;) {
      while (heard.length > 0) yield heard.shift() as ProviderEvent;
      if (over) break;
      await new Promise<void>((resolve) => {
        wake = resolve;
      });
    }
    yield* this.ended(await asked, attempts, queued, held.served);
  }

  private *ended(turn: Turn, attempts: ModelAttempt[], queued: QueuedWait[], served?: Served): Generator<ProviderEvent> {
    yield {
      type: "usage",
      tokens: turn.tokens,
      attempts,
      ...(queued.length === 0 ? {} : { queued }),
      ...(served === undefined ? {} : { served }),
      ...(turn.cut === undefined ? {} : { cut: turn.cut }),
    };
    for (const call of turn.tool_calls) yield { type: "tool_call", call };
  }

  private async ask(request: TurnRequest, heard?: Heard): Promise<Turn> {
    const body = (tools: readonly ToolSchema[]) => ({ model: this.wire_model, messages: wire(request.messages), ...(tools.length === 0 ? {} : { tools: wireTools(tools) }) });
    if (request.answer === true) return await this.answer(request, body, heard);
    const forced = request.tools.find((tool) => tool.id === request.force);
    if (forced === undefined) return turnOf(await this.call(body(request.tools), request.signal, heard, undefined, request.cacheThrough));
    // "only_tool" means the route refuses a forced choice, "prompt" that it refuses tools at all.
    // Each is kept once the next rung has gone through: a 400 about something else is not a refusal.
    const { rung, went, refused } = await this.ladder("forced_tool");
    const refusal = (error: unknown) => request.signal?.aborted !== true && REFUSED.has(statusOf(error) ?? 0);
    if (rung === "tool_choice") {
      try {
        const tool_choice = { type: "function" as const, function: { name: forced.id } };
        return await went("tool_choice", turnOf(await this.call({ ...body(request.tools), tool_choice }, request.signal, heard)));
      } catch (error) {
        if (!refusal(error)) throw error;
        refused(error);
      }
    }
    // Where the choice cannot be forced, offering only the named tool is the next best thing to it.
    if (rung !== "prompt") {
      try {
        return await went("only_tool", turnOf(await this.call(body([forced]), request.signal, heard)));
      } catch (error) {
        if (!refusal(error)) throw error;
        refused(error);
      }
    }
    // No tool goes through here, so the answer is asked for as an emission is, and handed back
    // as the call it stands in for. Every later forced round goes straight here.
    const emitted = await this.emit(request, forced.parameters);
    return await went("prompt", { ...emitted, content: "", tool_calls: [{ id: "emitted", tool: forced.id, args: emitted.content }] });
  }

  // A route-level kind's starting rung, after the table has been looked at, and what to do once a
  // rung goes through: the declared one ends any step-down, a lower one reached on this request
  // after a refusal above it is the route's new step-down.
  private async ladder(kind: Kind) {
    await reread();
    const key = `${kind}\n${this.wire_model}`;
    const route = { wire_model: this.wire_model, kind };
    const { rung, top } = startOf(kind, key, this.profile?.[kind]?.value);
    let status: number | undefined;
    const went = async <T>(shape: string, result: T): Promise<T> => {
      if (shape === top) await cleared(key, route);
      else if (status !== undefined) await learned(key, shape, { ...route, status });
      return result;
    };
    return { rung, top, went, refused: (error: unknown) => void (status = statusOf(error)) };
  }

  // Text only, over the same tools the earlier rounds declared (Anthropic refuses tool blocks in a
  // transcript that declares none). Remembered per model, like a forced choice, once the fallback has gone through.
  private async answer(request: TurnRequest, body: (tools: readonly ToolSchema[]) => Body, heard?: Heard): Promise<Turn> {
    const { rung, went, refused } = await this.ladder("answer_tools");
    if (rung === "tool_choice_none") {
      try {
        return await went("tool_choice_none", textOnly(turnOf(await this.call({ ...body(request.tools), tool_choice: "none" }, request.signal, heard)), this.wire_model));
      } catch (error) {
        if (request.signal?.aborted === true || !REFUSED.has(statusOf(error) ?? 0)) throw error;
        refused(error);
      }
    }
    return await went("tools_offered", textOnly(turnOf(await this.call(body(request.tools), request.signal, heard)), this.wire_model));
  }

  private async emit(request: TurnRequest, schema: Record<string, unknown>): Promise<Turn> {
    const messages = wire(request.messages);
    const mode = `structured_answer\n${this.model}\n${JSON.stringify(schema)}`;
    // Shared with viaTool, so a downgrade that spans both still reports one total.
    const spend = tally();
    // False once this call falls back alone: one misstep by the model says nothing about the gateway.
    let lasting = true;
    // Never stored: the process holds it, from the declared rung down.
    const { rung, top } = startOf("structured_answer", mode, this.profile?.["structured_answer"]?.value);
    if (rung === "schema") {
      try {
        const format = { type: "json_schema" as const, json_schema: { name: "emission", strict: false, schema } };
        const ask = async (asked: typeof messages) => spend.count(turnOf(await this.call({ model: this.wire_model, messages: asked, response_format: format }, request.signal, undefined, "schema")));
        const turn = await ask(messages);
        if (honours(turn.content, schema)) {
          void cleared(mode);
          return turn;
        }
        if (parses(turn.content)) {
          // A gateway that drops response_format answers 200 with an object of the model's
          // own invention, so fall through to the tool, whose parameters it does forward.
          downgrade(mode, this.model, "tool", "schema reply lacked the required keys");
        } else {
          // A call, or text that is no JSON: the model's slip, not the gateway's. Take a call that
          // carries the answer, else ask once more, else use the tool for this call only.
          lasting = false;
          const carried = turn.content === "" ? answeredBy(turn, schema) : undefined;
          if (carried !== undefined) return carried;
          const correction = turn.tool_calls.length > 0 ? instead(turn) : "Your last reply was not a JSON object. Answer with the JSON object only.";
          const fixed = await ask([...messages, { role: "user", content: correction }]);
          if (honours(fixed.content, schema)) return fixed;
          const carriedAgain = fixed.content === "" ? answeredBy(fixed, schema) : undefined;
          if (carriedAgain !== undefined) return carriedAgain;
        }
      } catch (error) {
        if (statusOf(error) !== 400) throw error;
        downgrade(mode, this.model, "tool", "gateway answered 400 to response_format");
      }
    }

    if (rung !== "prompt") {
      const carried = await this.viaTool(messages, schema, spend, request.signal);
      if (carried !== null && top === "tool") void cleared(mode);
      if (carried !== null) return carried;
      if (lasting) downgrade(mode, this.model, "prompt", "gateway refused the forced tool");
    }

    // Neither wire carried it, so the schema goes in the prompt, which asks nothing of
    // the gateway. What comes back is JSON the caller already parses and corrects.
    const asked = [...messages, { role: "user" as const, content: prompted(schema) }];
    const turn = spend.count(turnOf(await this.call({ model: this.wire_model, messages: asked }, request.signal, undefined, "prompt")));
    if (turn.content !== "" || turn.tool_calls.length === 0) return turn;

    // No tools were offered and it called one anyway: a provider that finds a name in
    // the transcript reaches for it rather than answering. A call whose arguments are
    // the answer is taken as it; anything else is corrected, as viaTool does.
    const carried = answeredBy(turn, schema);
    if (carried !== undefined) return carried;
    const fixed = spend.count(
      turnOf(
        await this.call(
          { model: this.wire_model, messages: [...asked, { role: "user", content: instead(turn) }] },
          request.signal,
          undefined,
          "prompt",
        ),
      ),
    );
    return (fixed.content === "" ? answeredBy(fixed, schema) : undefined) ?? fixed;
  }

  // The emission carried by a forced tool call, or null when this wire cannot carry it.
  // The tally is the caller's: an attempt that answers null was still billed.
  private async viaTool(
    messages: OpenAI.Chat.ChatCompletionMessageParam[],
    schema: Record<string, unknown>,
    spend: Tally,
    signal?: AbortSignal,
  ): Promise<Turn | null> {
    const emit = { name: EMIT_TOOL, description: described("Emit your answer.", schema), parameters: schema };
    const forced = {
      model: this.wire_model,
      messages,
      tools: [{ type: "function" as const, function: emit }],
      tool_choice: { type: "function" as const, function: { name: EMIT_TOOL } },
    };

    let turn: Turn;
    try {
      turn = spend.count(turnOf(await this.call(forced, signal, undefined, "tool")));
    } catch (error) {
      // Only a refusal: returning null claims this wire never works here, which a local
      // fault (no status) and a ceiling ("not now") do not establish.
      if (signal?.aborted === true || !REFUSED.has(statusOf(error) ?? 0)) throw error;
      return null;
    }

    // The emission arrived as the tool's arguments. It is returned as content so
    // the loop validates one shape whichever mode produced it.
    const emitted = emissionOf(turn);
    if (emitted !== undefined) return { ...turn, content: emitted, tool_calls: [] };
    const carried = answeredBy(turn, schema);
    if (carried !== undefined) return carried;

    // Asked for the emission and handed a call to something else: a provider that does
    // not enforce tool_choice reaches for a name out of the transcript. Say so plainly.
    const corrected = spend.count(
      turnOf(
        await this.call(
          { ...forced, messages: [...messages, { role: "user", content: instead(turn, `Call ${EMIT_TOOL} with your final answer, and call nothing else.`) }] },
          signal,
          undefined,
          "tool",
        ),
      ),
    );
    const second = emissionOf(corrected);
    return second === undefined ? (answeredBy(corrected, schema) ?? null) : { ...corrected, content: second, tool_calls: [] };
  }

  // Streamed, and not for the deltas: a buffered completion is subject to the gateway's
  // non-streaming ceiling -- 30 seconds in Bifrost, returned as a 504.
  // `mode` marks an emission's call on its chat span; asks and answers carry none.
  private async call(body: Body, signal?: AbortSignal, heard?: Heard, mode?: EmitMode, cacheThrough?: number): Promise<OpenAI.Chat.ChatCompletion> {
    // Before the limiter, not only inside the request: a call still queued behind
    // a rate limit is the cheapest one to give up on.
    signal?.throwIfAborted();
    if (this.profile?.["cache_marker"]?.value === true) body = { ...body, messages: cacheable(body.messages, cacheThrough) };
    try {
      return await this.capped(body, signal, heard, mode);
    } catch (error) {
      if (signal?.aborted === true || !unparsedCall(error)) throw error;
      // A reply the gateway could not read as a tool call is a bad turn, not a dead model: asked
      // once more with a correction that rides only on this request. Failing again, it surfaces as before.
      log.warn("model reply was not a readable tool call, asking again with a correction", { model: this.wire_model });
      const corrected = { ...body, messages: [...body.messages, { role: "user" as const, content: UNPARSED }] };
      const response = await this.capped(corrected, signal, heard, mode);
      const burned = error instanceof ProviderError ? error.tokens : ZERO_TOKENS;
      return { ...response, usage: plus(response.usage, burned) };
    }
  }

  private async capped(body: Body, signal?: AbortSignal, heard?: Heard, mode?: EmitMode): Promise<OpenAI.Chat.ChatCompletion> {
    const { rung, top, went, refused } = await this.ladder("output_cap");
    const cap = rung as OutputCap;
    let response: OpenAI.Chat.ChatCompletion;
    try {
      response = await this.send(body, cap, signal, heard, mode);
    } catch (error) {
      const other = renamed(error, cap);
      if (other === null) throw error;
      refused(error);
      response = await this.send(body, other, signal, heard, mode);
      // A rename above the declared field lasts this call only: a retry never climbs above it.
      return RUNGS.output_cap.indexOf(other) < RUNGS.output_cap.indexOf(top as OutputCap) ? response : await went(other, response);
    }
    return await went(cap, response);
  }

  private async send(body: Body, cap: OutputCap, signal?: AbortSignal, heard?: Heard, mode?: EmitMode): Promise<OpenAI.Chat.ChatCompletion> {
    let wasted: TokenCounts = { input: 0, output: 0, cache_read: 0, cache_write: 0 };
    // A cancel mid-retry still owes what the empty replies before it burned.
    const cancelled = (error: unknown): unknown => {
      if (signal?.aborted !== true || wasted.input + wasted.output === 0) return error;
      const burned = error instanceof ProviderError ? error.tokens : ZERO_TOKENS;
      const tokens = { ...burned, input: burned.input + wasted.input, output: burned.output + wasted.output };
      return new ProviderError(error instanceof Error ? error.message : String(error), tokens);
    };
    for (let attempt = 0; ; attempt += 1) {
      const { response, reported } = await this.sendOnce(body, cap, signal, heard, mode).catch((error: unknown) => {
        throw cancelled(error);
      });
      if (response.choices[0]?.finish_reason === "length" && !said(response)) {
        const spent = tokensOf(plus(response.usage, wasted));
        spoiled("failed", "finish_reason=length with an empty reply");
        throw new OutputCapReached(
          `the model spent all ${maxOutputTokens()} output tokens before answering (finish_reason=length, empty reply) from ${this.wire_model}; ` +
            "reasoning tokens count against the cap -- raise AGENT_MAX_OUTPUT_TOKENS",
          spent,
        );
      }
      if (!reported || !silent(response)) return { ...response, usage: plus(response.usage, wasted) };
      spoiled("empty", "an empty reply");
      const spent = tokensOf(response.usage);
      wasted = { input: wasted.input + spent.input, output: wasted.output + spent.output, cache_read: 0, cache_write: 0 };
      const pause = silentPauses[attempt];
      if (pause === undefined) {
        throw new ModelSilent(`the model stopped answering: ${attempt + 1} empty replies in a row from ${this.wire_model}`, wasted);
      }
      log.warn("model returned an empty reply, asking again", { model: this.wire_model, attempt: attempt + 1, pause_ms: pause });
      await sleep(pause, signal).catch((error: unknown) => {
        throw cancelled(error);
      });
    }
  }

  private async recorded<T>(request: () => Promise<T>): Promise<T> {
    const begun = Date.now();
    try {
      const answered = await request();
      attempted({ outcome: "ok", duration_ms: Date.now() - begun });
      return answered;
    } catch (error) {
      const status = statusOf(error);
      const message = (error instanceof Error ? error.message : String(error)).slice(0, 500);
      attempted({ outcome: "failed", ...(status === undefined ? {} : { status }), message, duration_ms: Date.now() - begun });
      throw error;
    }
  }

  // One request. `reported` says the gateway sent usage: a guessed usage cannot tell
  // an empty reply from one the stream lost.
  private async sendOnce(body: Body, cap: OutputCap, signal?: AbortSignal, heard?: Heard, mode?: EmitMode): Promise<{ response: OpenAI.Chat.ChatCompletion; reported: boolean }> {
    let reported = false;
    const ceiling = maxOutputTokens();
    const limit = cap === "max_tokens" ? { max_tokens: ceiling } : { max_completion_tokens: ceiling };
    const estimate = estimateTokens(JSON.stringify(body));
    const attributes = {
      "gen_ai.operation.name": "chat",
      "gen_ai.provider.name": this.provider_type,
      "gen_ai.request.model": this.wire_model,
      ...(mode === undefined ? {} : { "vigil.emit.mode": mode }),
    };
    // Opened before the limiter, so time queued behind a rate limit is on the span.
    const response = await traced(`chat ${this.wire_model}`, attributes, async (span) => {
      // What this call adds since the model last spoke: earlier spans hold the rest, and
      // the whole history cut at the cap would keep the oldest turns, not the newest.
      const spoke = body.messages.findLastIndex((message) => message.role === "assistant");
      capture(span, "gen_ai.input.messages", body.messages.slice(spoke + 1));
      // Assembled inside run() rather than after it, so the rate-limit slot is held
      // for the whole call and a mid-stream failure is retried like any other.
      // Each run of this closure is one request, retried or not: each is recorded as an attempt.
      const response = await this.limiter.run(estimate, () => this.recorded(async () => {
        span.addEvent("admitted");
        // Per request, not the client's defaultHeaders: the client is shared by every
        // run, and a key changed in Settings has to reach the next call.
        const vk = await this.vk();
        const stream = await this.client.chat.completions.create(
          {
            ...limit,
            ...body,
            ...effortOf(this.profile, this.effort),
            // Bifrost's request-level fallbacks; not in the OpenAI schema, so the SDK passes it through.
            ...(this.fallback === undefined ? {} : { fallbacks: [this.fallback] }),
            stream: true,
            stream_options: { include_usage: true },
          },
          // traceparent from this chat span, so the gateway can join its record to it; {} untraced.
          { ...(signal ? { signal } : {}), headers: { ...traceHeaders(), ...(vk === null ? {} : { "x-bf-vk": vk }) } },
        );
        if (!(Symbol.asyncIterator in stream)) {
          throw new ProviderError("the gateway answered a stream request with a whole completion");
        }
        let spoken = "";
        let thought = "";
        const response = await assemble(
          stream,
          heard &&
            ((piece) => {
              if (piece.type === "text_delta") spoken += piece.text;
              else thought += piece.text;
              heard(piece);
            }),
        ).catch((error: unknown) => {
          if (spoken === "" || signal?.aborted === true) throw error;
          // Asked again, the second answer would follow the first on the reader's screen.
          // The gateway never reported usage, so what it burned is guessed, reasoning included.
          const tokens = { ...ZERO_TOKENS, input: estimate, output: estimateTokens(thought + spoken) };
          throw new AnswerBroken(error instanceof Error ? error.message : String(error), tokens, causeOfCall(error) ?? "unknown");
        });
        reported = response.usage !== undefined;
        const usage = response.usage ?? guessed(estimate, response);
        // The SDK ends a stream aborted mid-body as if it had finished. A cut-off answer
        // is not one, but what it burned before the cut is still spend.
        if (signal?.aborted === true) throw new ProviderError(`the call was cancelled: ${String(signal.reason)}`, tokensOf(usage));
        return { ...response, usage };
      }), signal, ({ from, ms }) => {
        // On the span next to "admitted", and onto the call's spend so the run's clock can excuse it.
        span.setAttribute("vigil.limiter.queued_ms", ms);
        if (ms > 0) queueing.getStore()?.push({ at: new Date(from).toISOString(), ms });
      });
      const tokens = tokensOf(response.usage);
      span.setAttributes({
        "gen_ai.response.model": response.model,
        "gen_ai.response.finish_reasons": response.choices.map((choice) => choice.finish_reason),
        "gen_ai.usage.input_tokens": tokens.input,
        "gen_ai.usage.output_tokens": tokens.output,
      });
      // As before: the reasoning assemble() kept is the ledger's, not the trace's.
      capture(span, "gen_ai.output.messages", response.choices.map(({ message }) => ({ ...message, reasoning: undefined })));
      return response;
    }, { kind: SpanKind.CLIENT });
    return { response, reported };
  }
}

// The schema as an instruction, for a gateway carrying neither a response format nor a
// tool. Indented, and explicit about prose, because a fenced answer costs a parse.
function prompted(schema: Record<string, unknown>): string {
  return [
    "Emit your answer now as JSON matching this schema.",
    "Reply with the JSON object only -- no prose, no code fence.",
    "",
    JSON.stringify(schema, null, 1),
  ].join("\n");
}

// What to say to a model that answered with a call instead of an answer. Naming the
// function it reached for is what makes the correction answerable.
function instead(turn: Turn, ask = "Answer with the JSON object only, and call nothing."): string {
  const called = turn.tool_calls.map((call) => call.tool).join(", ");
  return `You called ${called === "" ? "no function" : called}, which is not available here. ${ask}`;
}

const UNPARSED = "Your last reply could not be read as a tool call. Reply with exactly one tool call.";

// The forced call's arguments, or undefined when the model called something else.
function emissionOf(turn: Turn): string | undefined {
  return turn.tool_calls.find((call) => call.tool === EMIT_TOOL)?.args;
}

// A call to whatever tool, made where an answer was asked for, whose arguments already
// are the answer: taken as it. Some parsers turn a tool named in the transcript into a
// call even when none was offered. conform() in the run loop still validates it. A schema
// with no required keys gives honours() nothing to test, so no call is taken under it.
function answeredBy(turn: Turn, schema: Record<string, unknown>): Turn | undefined {
  const required = schema["required"];
  if (!Array.isArray(required) || required.length === 0) return undefined;
  const call = turn.tool_calls.find((call) => call.args.trim() !== "" && honours(call.args, schema));
  return call === undefined ? undefined : { ...turn, content: call.args, tool_calls: [] };
}

function parses(content: string): boolean {
  try {
    JSON.parse(content);
    return true;
  } catch {
    return false;
  }
}

// Whether an emission looks like the schema's rather than the model's own. Shallow on
// purpose: this only decides which wire to use, and the caller validates properly.
function honours(content: string, schema: Record<string, unknown>): boolean {
  const required = schema["required"];
  if (!Array.isArray(required) || required.length === 0) return true;
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return false;
  }
  if (typeof parsed !== "object" || parsed === null) return false;
  return required.every((key) => typeof key === "string" && key in (parsed as Record<string, unknown>));
}

// One completion out of its chunks. A tool call arrives split across them, so held ids
// and names are kept rather than overwritten by the nulls that follow.
async function assemble(stream: AsyncIterable<OpenAI.Chat.ChatCompletionChunk>, heard?: Heard): Promise<OpenAI.Chat.ChatCompletion> {
  const calls = new Map<number, OpenAI.Chat.ChatCompletionMessageFunctionToolCall>();
  let content = "";
  let reasoning = "";
  let usage: OpenAI.CompletionUsage | undefined;
  let finish: OpenAI.Chat.ChatCompletion.Choice["finish_reason"] = "stop";
  let head: OpenAI.Chat.ChatCompletionChunk | undefined;

  for await (const chunk of stream) {
    head ??= chunk;
    // Sent once, in a final chunk of its own that carries no choice at all.
    if (chunk.usage) usage = chunk.usage;
    const choice = chunk.choices[0];
    if (choice === undefined) continue;
    if (choice.finish_reason) finish = choice.finish_reason;
    const text = textOf(choice.delta.content);
    content += text;
    if (text !== "") heard?.({ type: "text_delta", text });
    const thought = reasoningOf(choice.delta);
    reasoning += thought;
    if (thought !== "") heard?.({ type: "reasoning_delta", text: thought });
    for (const delta of choice.delta.tool_calls ?? []) {
      const held = calls.get(delta.index);
      calls.set(delta.index, {
        id: delta.id ?? held?.id ?? "",
        type: "function",
        function: {
          name: delta.function?.name ?? held?.function.name ?? "",
          arguments: (held?.function.arguments ?? "") + (delta.function?.arguments ?? ""),
        },
      });
    }
  }

  if (head === undefined) throw new ProviderError("the gateway closed the stream without sending anything", ZERO_TOKENS, "model_unavailable");
  // Each answered request says who answered; the call's last one is what it is billed as.
  const store = answering.getStore();
  if (store !== undefined) {
    const served = fellBack(head);
    if (served === undefined) delete store.served;
    else store.served = served;
  }
  const tool_calls = [...calls.entries()].sort(([a], [b]) => a - b).map(([, call]) => call);
  return {
    id: head.id,
    created: head.created,
    model: head.model,
    object: "chat.completion",
    choices: [
      {
        index: 0,
        finish_reason: finish,
        logprobs: null,
        // reasoning is not in the OpenAI schema; turnOf reads it back off the message.
        message: { role: "assistant", content, refusal: null, ...(tool_calls.length === 0 ? {} : { tool_calls }), ...(reasoning === "" ? {} : { reasoning }) },
      },
    ],
    ...(usage === undefined ? {} : { usage }),
  };
}

// A gateway that does not honour stream_options sends no usage chunk, and zero tokens
// price at $0 rather than null, so nothing would bind the run. An estimate is wrong by
// some margin; $0 is wrong by the whole amount and looks deliberate.
function guessed(promptTokens: number, response: OpenAI.Chat.ChatCompletion): OpenAI.CompletionUsage {
  const message = response.choices[0]?.message;
  const written =
    (message?.content ?? "") +
    (message?.tool_calls ?? []).map((call) => (call.type === "function" ? call.function.arguments : "")).join("");
  const completion_tokens = estimateTokens(written);
  return { prompt_tokens: promptTokens, completion_tokens, total_tokens: promptTokens + completion_tokens };
}

function turnOf(response: OpenAI.Chat.ChatCompletion): Turn {
  const tokens = tokensOf(response.usage);
  const message = response.choices[0]?.message;
  if (message === undefined) throw new ProviderError("the model returned no message", tokens);
  const reasoning = (message as { reasoning?: unknown }).reasoning;
  const finish = response.choices[0]?.finish_reason;
  return {
    content: textOf(message.content),
    tool_calls: callsOf(message.tool_calls),
    tokens,
    ...(typeof reasoning === "string" && reasoning.trim() !== "" ? { reasoning } : {}),
    ...(finish === "length" || finish === "content_filter" ? { cut: finish } : {}),
  };
}

// A reply to an answer round: what it says, whatever it asked for. Calls with nothing said is the
// model failing to answer, as an empty reply is.
function textOnly(turn: Turn, model: string): Turn {
  if (turn.content.trim() === "") throw new ModelSilent(`the model stopped answering: no text in its answer round from ${model}`, turn.tokens);
  return { ...turn, tool_calls: [] };
}

function callsOf(calls: OpenAI.Chat.ChatCompletionMessageToolCall[] | undefined): ToolCall[] {
  return (calls ?? []).flatMap((call) =>
    call.type === "function" ? [{ id: call.id, tool: call.function.name, args: call.function.arguments }] : [],
  );
}

// Not in the OpenAI schema: gateways put a reasoning model's thinking under one of these.
function reasoningOf(delta: OpenAI.Chat.ChatCompletionChunk.Choice.Delta): string {
  const held = delta as { reasoning?: unknown; reasoning_content?: unknown };
  const text = held.reasoning ?? held.reasoning_content;
  return typeof text === "string" ? text : "";
}

// Some providers reply with a content-block list. Handing an array to JSON.parse
// stringifies it to [object Object], throwing away an answer the model got right.
function textOf(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((block) => (typeof block === "object" && block !== null ? String((block as { text?: unknown }).text ?? "") : ""))
    .join("");
}

// Two surfaces disagreeing about an input token, normalised so input is always the
// total: OpenAI already counts the cached share, Anthropic excludes both counters.
function tokensOf(usage: OpenAI.CompletionUsage | undefined): TokenCounts {
  const alternate = usage as
    | (typeof usage & { cache_read_input_tokens?: number; cache_creation_input_tokens?: number })
    | undefined;
  const reported = usage?.prompt_tokens ?? 0;
  const native = alternate?.cache_read_input_tokens !== undefined || alternate?.cache_creation_input_tokens !== undefined;
  const cache_read = usage?.prompt_tokens_details?.cached_tokens ?? alternate?.cache_read_input_tokens ?? 0;
  // Bifrost's /v1 route reports a write inside prompt_tokens_details, already counted in prompt_tokens.
  const details = usage?.prompt_tokens_details as { cache_write_tokens?: number } | undefined;
  const cache_write = alternate?.cache_creation_input_tokens ?? details?.cache_write_tokens ?? 0;
  return {
    input: native ? reported + cache_read + cache_write : reported,
    output: usage?.completion_tokens ?? 0,
    cache_read,
    cache_write,
  };
}

function wire(messages: readonly Message[]): OpenAI.Chat.ChatCompletionMessageParam[] {
  return messages.map((message) => {
    if (message.role === "tool") return { role: "tool", tool_call_id: message.call_id, content: message.content };
    if (message.role !== "assistant") return { role: message.role, content: message.content };
    if (message.tool_calls.length === 0) return { role: "assistant", content: message.content };
    return { role: "assistant", content: message.content, tool_calls: message.tool_calls.map(wireCall) };
  });
}

function wireCall(call: ToolCall): OpenAI.Chat.ChatCompletionMessageToolCall {
  return { id: call.id, type: "function", function: { name: call.tool, arguments: call.args } };
}

function wireTools(tools: readonly ToolSchema[]): OpenAI.Chat.ChatCompletionTool[] {
  return tools.map((tool) => ({
    type: "function",
    function: { name: tool.id, description: described(tool.description, tool.parameters), parameters: tool.parameters },
  }));
}

// A tool's description with the parts of its schema a provider's renderer can drop spelled out:
// allowed values, array items, nested fields, and which arguments are optional. gpt-oss on Ollama
// renders tools as TypeScript signatures that keep only top-level names and primitive types, and
// comments out only a description's first line, so this stays on one line.
// Unchanged when the schema has nothing to add; the same schema always gives the same text.
function described(description: string, schema: Record<string, unknown>): string {
  const props = record(schema["properties"]);
  if (props === undefined) return description;
  const required = new Set(Array.isArray(schema["required"]) ? schema["required"] : []);
  const parts = Object.entries(props).flatMap(([name, value]) => {
    const prop = record(value) ?? {};
    // A required primitive with no allowed values already renders whole.
    const dropped = !required.has(name) || "enum" in prop || "const" in prop || prop["type"] === "array" || record(prop["properties"]) !== undefined;
    return dropped ? [`${name}${required.has(name) ? "" : "?"}: ${shape(prop)}`] : [];
  });
  return parts.length === 0 ? description : `${description} Arguments (? marks optional): ${parts.join("; ")}.`;
}

// The schema as a TypeScript-like type. Top-level descriptions survive the renderer, so only a
// nested field's goes in, as a comment.
function shape(schema: Record<string, unknown>): string {
  if ("const" in schema) return JSON.stringify(schema["const"]);
  if (Array.isArray(schema["enum"])) return schema["enum"].map((value) => JSON.stringify(value)).join(" | ");
  const props = record(schema["properties"]);
  if (props !== undefined) {
    const required = new Set(Array.isArray(schema["required"]) ? schema["required"] : []);
    const fields = Object.entries(props).map(([name, value]) => {
      const prop = record(value) ?? {};
      const note = typeof prop["description"] === "string" ? ` /* ${firstSentence(prop["description"])} */` : "";
      return `${name}${required.has(name) ? "" : "?"}: ${shape(prop)}${note}`;
    });
    return `{ ${fields.join(", ")} }`;
  }
  const items = record(schema["items"]);
  if (items !== undefined) {
    const item = shape(items);
    return item.includes(" | ") && !item.startsWith("{") ? `(${item})[]` : `${item}[]`;
  }
  const type = schema["type"];
  return Array.isArray(type) ? type.join(" | ") : typeof type === "string" ? type : "any";
}

function record(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

function firstSentence(text: string): string {
  const flat = text.replace(/\s+/g, " ").trim();
  const end = flat.search(/[.!?](\s|$)/);
  return end === -1 ? flat : flat.slice(0, end + 1);
}
