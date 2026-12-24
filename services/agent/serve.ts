import { SpanKind } from "@opentelemetry/api";
import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { hostname } from "node:os";
import pg from "pg";
import { archFor, isHuntLike, registeredKinds } from "./plugins/kinds.js";
import { bindHost, cachedReady, handleHealth, type Ready } from "./core/health.js";
import { LedgerRepository } from "./ledger/repository.js";
import { verifyLedger, type VerifyResult } from "./ledger/verify.js";
import { poolConfig } from "./core/db.js";
import { setStepDownStore } from "./core/wire.js";
import { personalDataSetting, setPersonalDataStore, withPersonalData } from "./core/security.js";
import { errorFields, logger } from "./core/log.js";
import { failed, initTracing, shutdownTracing, traced } from "./core/tracing.js";
import type { ToolPrincipal } from "./contracts/tool.js";
import { spendOf } from "./contracts/budget.js";
import { FRESH, wallUsedMs } from "./core/budget.js";
import { nullMemory, recalling } from "./core/memory.js";
import type { Memory, State } from "./core/seams.js";
import { assembleSpec, loadArch, parseConfig, parsePlaybook, SpecError, type Playbook, type RunSpec } from "./core/spec.js";
import { chatEvents, sse } from "./plugins/chat/sse.js";
import { runChat, type Turn } from "./plugins/chat/workflow.js";
import { harnessFor, internalToken, previousInternalToken, type HarnessFactory } from "./harness.js";
import { replayRecordedRun, replayRequest } from "./replay-investigation.js";
import { loadScenarios, runScenario, ScenarioError, scenarioRequest } from "./use-case-check.js";
import { guardChanges, operatorPlugin, pluginFor } from "./plugins/registry.js";
import type { ProjectionOptions } from "./plugins/hunt/projection.js";
import { narrateRun } from "./plugins/hunt/workflow.js";
import type { HuntEvent, HuntKinds } from "./plugins/hunt/ledger.js";
import { replay, type ReplayReport } from "./plugins/hunt/replay.js";
import { agentReplay, childLedgers } from "./core/agent-view.js";
import { callsByRef, contentOf, inputOf, MissingContent } from "./core/replay.js";
import type { FramePayload } from "./contracts/events.js";
import type { Message } from "./core/provider.js";
import { investigateReplay } from "./plugins/investigate/legacy/replay.js";
import { isAgentRun } from "./core/agent.js";
import { investigateKernelReplay } from "./plugins/investigate/view.js";
import { huntKernelReplay } from "./plugins/hunt/view.js";
import { rootCauseReplay } from "./plugins/rootcause/replay.js";
import { ENGINE as ROOT_CAUSE_V3, engineOf } from "./plugins/rootcause/v3/ledger.js";
import { rootCauseV3Replay } from "./plugins/rootcause/v3/projection.js";

const log = logger("agent.serve");

const CHAT = "/chat/stream";
// POST /plugins/check -- an operator manifest and its skills, refused as a run would
// refuse them, or 200. Stores nothing.
const CHECK = "/plugins/check";
// GET /runs/<id>/projection -- what a supervisor outside this process reads.
const PROJECTION = /^\/runs\/([0-9a-fA-F-]{36})\/projection$/;
// GET /runs/<id>/spend -- priced and unpriced model calls, and token totals, on that run.
const SPEND = /^\/runs\/([0-9a-fA-F-]{36})\/spend$/;
// GET /runs/<id>/distil -- what episodic memory reads once the run has ended.
const DISTIL = /^\/runs\/([0-9a-fA-F-]{36})\/distil$/;
const NARRATE = /^\/runs\/([0-9a-fA-F-]{36})\/narrate$/;
// GET /runs/<id>/replay[?decision_id=...] -- what each decision was shown, rebuilt
// from the ledger. Matched on the pathname, since this one takes a query.
const REPLAY = /^\/runs\/([0-9a-fA-F-]{36})\/replay$/;
// GET /runs/<id>/verify -- the hash chain, walked by verifyLedger. Python forwards it.
const VERIFY = /^\/runs\/([0-9a-fA-F-]{36})\/verify$/;
// GET /runs/<id>/events[?snapshots=1] -- the ledger itself. Snapshots stay off
// unless asked: a decision snapshot is the digest, and the case record does not show it.
const EVENTS = /^\/runs\/([0-9a-fA-F-]{36})\/events$/;
// GET /runs/<id>/calls/<ref>: one call as it was journaled -- the query it sent and
// the result it got back -- for a reader checking a record against its source.
const CALL = /^\/runs\/([0-9a-fA-F-]{36})\/calls\/(r\d+)$/;
// GET /runs/<id>/frames/<seq>[?ledger=<id>]: what the model was given on one frame, in labelled
// parts. The ledger is the run's own or one of its child ledgers; anything else is a 404.
const FRAME = /^\/runs\/([0-9a-fA-F-]{36})\/frames\/(\d+)$/;
// GET /scenarios -- the use case check's shipped scenarios. POST /scenarios/<id>/run
// {provider, model} -- one run in memory, judged from its own events (use-case-check.ts).
const SCENARIOS = "/scenarios";
const SCENARIO_RUN = /^\/scenarios\/([a-z0-9-]+)\/run$/;
// A conversation is prose and a config, not an upload. Anything larger is a
// mistake or an attack, and either way it is refused before it is parsed.
const MAX_BODY = 1_000_000;
const ORIGINS = ["person", "schedule", "alert", "parent"] as const;

export interface ChatRequest {
  run_id: string;
  turns: readonly Turn[];
  // Resolved by the caller, which is the side that knows what an agent is. It
  // layers onto the arch prompt rather than replacing the house rules.
  system_prompt: string;
  // The config layer as YAML: model, budgets, runtime and the tools this
  // conversation may reach. Assembled per request, so it arrives per request.
  config: string;
  parent_run_id?: string;
  // Signed by the API for the person in this conversation and handed back on
  // every tool call. Absent means no person, and the tools record "agent".
  principal?: ToolPrincipal;
  // In the clear. This process does not decode principal.
  actor?: string;
  origin?: (typeof ORIGINS)[number];
  // The agent this conversation belongs to, when it belongs to one (#1560).
  // The API has it on the chat request; a conversation with no agent sends
  // nothing and its skill reads are recorded unattributed.
  agent_id?: string;
}

function parseChatRequest(text: string): ChatRequest {
  const body: unknown = JSON.parse(text);
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw new SpecError("a chat request is a JSON object");
  const fields = body as Record<string, unknown>;
  const required = (key: string): string => {
    const value = fields[key];
    if (typeof value !== "string") throw new SpecError(`${key} must be a string`);
    return value;
  };
  const optional = (key: string): string | undefined => (fields[key] === undefined ? undefined : required(key));

  const { turns } = fields;
  if (!Array.isArray(turns) || !turns.every(isTurn)) throw new SpecError("turns must be a list of user and assistant turns");
  const origin = ORIGINS.find((known) => known === fields["origin"]);
  if (fields["origin"] !== undefined && origin === undefined) throw new SpecError(`origin must be one of ${ORIGINS.join(", ")}`);
  const run_id = required("run_id");
  if (run_id === "") throw new SpecError("run_id must not be empty");

  return {
    run_id,
    turns,
    system_prompt: required("system_prompt"),
    config: required("config"),
    parent_run_id: optional("parent_run_id"),
    principal: optional("principal"),
    actor: optional("actor"),
    origin,
    agent_id: optional("agent_id"),
  };
}

function isTurn(turn: unknown): turn is Turn {
  if (typeof turn !== "object" || turn === null) return false;
  const { role, content } = turn as Record<string, unknown>;
  return (role === "user" || role === "assistant") && typeof content === "string";
}

export function chatSpec(request: ChatRequest): RunSpec {
  const entry = archFor("chat");
  const playbook = parsePlaybook("");
  return assembleSpec({
    arch: loadArch(entry.arch, entry.actions),
    playbook: directed(playbook, request.system_prompt),
    config: parseConfig(request.config),
    prompt: "",
  });
}

// Through the directive layer the arch already has, so the caller's prompt is
// appended to the house rules rather than swapped for them.
function directed(playbook: Playbook, prompt: string): Playbook {
  return prompt.trim() === "" ? playbook : { ...playbook, directives: { ...playbook.directives, lead: prompt } };
}

// What the parent carries forward, if it carries anything. An unknown kind, an
// absent ledger and a kind with no renderer all recall nothing rather than fail.
export async function memoryFor(state: State, parentRunId: string | undefined): Promise<Memory> {
  if (parentRunId === undefined || parentRunId === "") return nullMemory;
  // Off the envelope rather than the seq-0 payload, whose shape depends on which
  // entry point opened the run. run_kind is on every event either way.
  const [opened] = await state.read(parentRunId);
  if (opened === undefined || !registeredKinds().includes(opened.run_kind)) return nullMemory;

  const notes = archFor(opened.run_kind).notes;
  return notes === undefined ? nullMemory : recalling(notes(state, parentRunId));
}

export async function streamChat(state: State, request: ChatRequest, res: ServerResponse, build: HarnessFactory = harnessFor): Promise<void> {
  // The reader leaving cancels the call in flight rather than waiting out the step:
  // the wire buffers a step whole, so the check between events comes after the bill.
  const reader = new AbortController();
  const leave = () => reader.abort(new Error("the reader stopped the turn"));
  res.on("close", leave);
  const write = (frame: string) => void (res.writableEnded || res.destroyed || res.write(frame));
  // Assembling the spec is inside the try because it is the likeliest thing to
  // refuse: the headers are already sent, so a refusal is a frame or it is nothing.
  try {
    // Read per turn, so a change to the personal-data setting reaches the next question.
    const personal = await personalDataSetting();
    await withPersonalData(personal, () => turn(state, request, reader, write, build));
  } catch (error) {
    log.error("chat turn failed", { run_id: request.run_id, ...errorFields(error) });
    failed(error);
    write(sse({ error: error instanceof Error ? error.message : String(error) }));
  } finally {
    // close also fires after a clean end(), which is not the reader stopping anything.
    res.off("close", leave);
  }
  res.end();
}

async function turn(state: State, request: ChatRequest, reader: AbortController, write: (frame: string) => void, build: HarnessFactory): Promise<void> {
  const spec = chatSpec(request);
  const harness = build(spec, state, await memoryFor(state, request.parent_run_id), FRESH, request.principal);
  const stream = runChat(harness, {
    run_id: request.run_id,
    spec,
    turns: request.turns,
    signal: reader.signal,
    ...(request.principal === undefined ? {} : { principal: request.principal }),
    ...(request.actor === undefined ? {} : { started_by: request.actor }),
    ...(request.origin === undefined ? {} : { origin: request.origin }),
    ...(request.agent_id === undefined ? {} : { agent_id: request.agent_id }),
  });

  for (;;) {
    const next = await stream.next();
    if (next.done) {
      if (reader.signal.aborted) log.info("chat turn stopped by its reader", { run_id: request.run_id, reason: next.value.reason });
      break;
    }
    // Drained even once the reader is gone: the abort ends the turn within the
    // call in flight, and return() here would abandon a step before its spend.
    for (const event of chatEvents(next.value)) write(sse(event));
  }
}

// The token alone, since ADR 0014, and the same trade Python's authorise makes --
// see core/agents/internal_auth.py. Both sides paired this with a loopback check
// until #635 made this process its own Deployment: the API then calls it from a pod
// address, which the check refused. The chart's NetworkPolicy names who may connect
// instead, which is what "same box" was standing in for.
//
// An unset token refuses everything, and that is now the only gate in the process.
//
// Over a digest rather than ===, which returns on the first differing byte.
// Hashed because timingSafeEqual throws on a length mismatch, and the throw would
// leak the length.
type RefusalKind = "unset" | "missing" | "wrong";

// None until the first call. One warning when a refusal kind starts, debug while
// it repeats, one info when a call succeeds and this process was not already
// succeeding. Checked before routing, so the sentences name no route.
let authKind: RefusalKind | "ok" | "none" = "none";

function noteRefusal(kind: RefusalKind): void {
  const repeat = authKind === kind;
  authKind = kind;
  const write = repeat ? log.debug.bind(log) : log.warn.bind(log);
  switch (kind) {
    case "unset":
      write("AGENT_INTERNAL_TOKEN is not configured");
      return;
    case "missing":
      write("no credential sent");
      return;
    case "wrong":
      write("wrong credential");
      return;
    default: {
      const unreachable: never = kind;
      return unreachable;
    }
  }
}

function noteAccepted(): void {
  if (authKind !== "ok") log.info("internal token accepted");
  authKind = "ok";
}

function authorised(req: IncomingMessage): boolean {
  const expected = internalToken();
  // Previous is ignored until current is set: an empty current stays not configured.
  if (expected === "") {
    noteRefusal("unset");
    return false;
  }
  let previous = previousInternalToken();
  // Empty, or the same value current already has, is unset. No trimming.
  if (previous === "" || previous === expected) previous = "";
  const presented = req.headers.authorization ?? "";
  const digest = (value: string): Buffer => createHash("sha256").update(value).digest();
  const presentedDigest = digest(presented);
  // Both comparisons run when previous is set, including after the first matches,
  // so the time taken does not say which value was presented.
  const currentOk = timingSafeEqual(presentedDigest, digest(`Bearer ${expected}`));
  const previousOk = previous === "" ? false : timingSafeEqual(presentedDigest, digest(`Bearer ${previous}`));
  if (currentOk || previousOk) {
    noteAccepted();
    return true;
  }
  if (presented === "") noteRefusal("missing");
  else noteRefusal("wrong");
  return false;
}

async function body(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY) throw new SpecError(`a chat request may not exceed ${MAX_BODY} bytes`);
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function refuse(res: ServerResponse, status: number, detail: string): void {
  // A 4xx is the caller's doing and says nothing about this process; 5xx callers log first.
  if (status < 500) log.debug("request refused", { status });
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify({ detail }));
}

// A route that threw: logged with the run, then answered as the refusal it is.
function fail(res: ServerResponse, status: number, route: string, runId: string, error: unknown): void {
  log.error("request failed", { route, run_id: runId, status, ...errorFields(error) });
  failed(error);
  refuse(res, status, error instanceof Error ? error.message : String(error));
}

// A run folded by the workflow that owns it. The events stay ours: a reader gets
// what the run decided or what it saw, never how either was written down.
async function foldedBy(state: State, runId: string, view: "projection" | "distil", options?: ProjectionOptions): Promise<unknown | null> {
  const events = await state.read(runId);
  const opened = events[0];
  if (opened === undefined || !registeredKinds().includes(opened.run_kind)) return null;

  const project = archFor(opened.run_kind)[view];
  if (project === undefined) return null;
  // A judge's or subagent's frames are on its own ledger; only a kernel run has any.
  try {
    const folded = await project(runId, events, view === "projection" && isAgentRun(events) ? { ...options, children: await childLedgers(state, runId, events) } : options);
    // The supervisor's runtime backstop reads the wall the worker counts, off the record,
    // for every kind: a fold that already carries it (a hunt's) keeps its own.
    if (view !== "projection" || folded === null || typeof folded !== "object" || "wall_used_ms" in folded) return folded;
    const wall = wallUsedMs(events, (folded as { status?: unknown }).status === "terminal");
    return wall === null ? folded : { ...folded, wall_used_ms: wall };
  } catch (error) {
    // A run ended before any worker opened it (a stop, or no worker took it) holds only
    // its terminal, which a hunt's fold cannot open. Its reader needs the ending, and
    // there is nothing of it to distil; any other ledger that will not fold still throws.
    if (opened.kind !== "terminal") throw error;
    if (view === "distil") return null;
    const { outcome, reason } = opened.payload as { outcome: string; reason?: string };
    return { run_id: runId, run_kind: opened.run_kind, status: "terminal", outcome, reason: reason ?? "", iterations: 0, cost_usd: null, open_checkpoint: null };
  }
}

async function readFold(state: State, runId: string, view: "projection" | "distil", res: ServerResponse, options?: ProjectionOptions): Promise<void> {
  let folded: unknown | null;
  try {
    folded = await foldedBy(state, runId, view, options);
  } catch (error) {
    // A registered kind is not a foldable ledger: distil throws when the first event
    // is not the run event. Answered as 502, as readReplay does, so the caller retries.
    return fail(res, 502, view, runId, error);
  }
  if (folded === null) return refuse(res, 404, `no readable run: ${runId}`);
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(folded));
}

// A fresh account of a run, on demand. Served here rather than queued as a directive
// because it needs neither the lease nor the loop, which also makes it answerable for a
// run that has ended. The store assigns seq and the fold ignores the kind, so appending
// from outside does not break the ledger's one-writer rule.
async function writeNarrative(state: State, runId: string, res: ServerResponse, build: HarnessFactory): Promise<void> {
  const events = await state.read(runId);
  const opened = events[0];
  // Only a hunt-like ledger has this account. root_cause is not one, so it 404s
  // here. isHuntLike is the one gate, so a new hunt-like kind needs no edit here.
  if (opened === undefined || !isHuntLike(opened.run_kind)) return refuse(res, 404, `no hunt to write up: ${runId}`);

  // Narrowed on the line that established the kind: the store holds payloads as JSON and
  // never reads them. archFor() is the typed fix when a second kind wants an account.
  const hunt = state as unknown as State<HuntKinds>;
  const written = events as readonly HuntEvent[];

  try {
    const narrative = await narrateRun(hunt, runId, written, build);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(narrative));
  } catch (error) {
    return fail(res, 502, "narrate", runId, error);
  }
}

// What the hunt lead was shown at each decision, rebuilt from the ledger alone: no
// Memory, no verify, no append. An investigate run has no digest to rebuild, so it
// returns the journaled decisions and the calls that followed them, and a root-cause
// run its searches, steps and notices in order. Compose and chat stay 404.
async function readReplay(state: State, runId: string, decisionId: string | null, res: ServerResponse): Promise<void> {
  const events = await state.read(runId);
  const opened = events[0];
  if (opened?.run_kind === "investigate") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(isAgentRun(events) ? investigateKernelReplay(runId, events, await childLedgers(state, runId, events)) : investigateReplay(runId, events)));
    return;
  }
  if (opened?.run_kind === "root_cause") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(engineOf(events) === ROOT_CAUSE_V3 ? rootCauseV3Replay(runId, events) : rootCauseReplay(runId, events)));
    return;
  }
  // A judge or subagent, replayed from its own ledger like any kernel run.
  if (opened?.run_kind === "subagent") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(agentReplay(runId, events)));
    return;
  }
  if (opened === undefined || !isHuntLike(opened.run_kind)) return refuse(res, 404, `no hunt to replay: ${runId}`);
  // A kernel hunt has no digest to rebuild: what each turn was shown is the calls before it.
  if (isAgentRun(events)) {
    const report = huntKernelReplay(runId, events, decisionId, await childLedgers(state, runId, events));
    if (decisionId !== null && report.decisions.length === 0) return refuse(res, 404, `no such decision in ${runId}: ${decisionId}`);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(report));
    return;
  }

  let report: ReplayReport;
  try {
    report = replay(events as readonly HuntEvent[]);
  } catch (error) {
    // Hunt-like is not the same as foldable: a ledger fold() refuses is a 502, as
    // writeNarrative answers, rather than a rejection nothing catches.
    return fail(res, 502, "replay", runId, error);
  }
  if (decisionId !== null) {
    const one = report.decisions.filter((decision) => decision.decision_id === decisionId);
    if (one.length === 0) return refuse(res, 404, `no such decision in ${runId}: ${decisionId}`);
    // Counts follow the filtered list; hunt_id and recalled are report-level and stay.
    report.decisions = one;
    report.reproduced = one.filter((decision) => decision.rebuilt !== null && decision.mismatch === null).length;
    report.inexact = one.filter((decision) => !decision.exact).length;
  }
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(report));
}

async function readSpend(state: State, runId: string, res: ServerResponse): Promise<void> {
  let account: ReturnType<typeof spendOf>;
  try {
    account = spendOf(await state.read(runId));
  } catch (error) {
    return fail(res, 502, "spend", runId, error);
  }
  if (account === null) return refuse(res, 404, `no spend on ${runId}`);
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(account));
}

async function readEvents(state: State, runId: string, snapshots: boolean, res: ServerResponse): Promise<void> {
  const events = await state.read(runId, snapshots ? { snapshots: true } : {});
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ events }));
}

async function readCall(state: State, runId: string, ref: string, res: ServerResponse): Promise<void> {
  const found = (await state.read(runId)).find((event) => event.kind === "call" && (event.payload as { ref?: unknown }).ref === ref);
  if (found === undefined) return refuse(res, 404, `no call ${ref} in ${runId}`);
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ run_id: runId, ts: found.ts, ...(found.payload as object) }));
}

const FRAME_ID = /^[0-9a-fA-F-]{36}$/;

// A message as the model was sent it: who said it, what, and the calls an assistant turn asked for.
function shown(message: Message): string {
  const asked = message.role === "assistant" ? message.tool_calls.map((call) => `\n-> ${call.tool}(${call.args})`).join("") : "";
  return `[${message.role}] ${message.content}${asked}`;
}

// One frame's input, never served unless it was masked when it was sent: a frame from before masking
// still holds sign-in values, so the refusal is here and not only on the screen.
async function readFrame(state: State, runId: string, seq: number, asked: string | null, res: ServerResponse): Promise<void> {
  const ledger = asked ?? runId;
  if (!FRAME_ID.test(ledger)) return refuse(res, 404, `no frame ${seq} in ${runId}`);
  const events = await state.read(runId);
  const own = ledger === runId ? events : (await childLedgers(state, runId, events)).find((one) => one.run_id === ledger)?.events;
  const event = own?.find((one) => one.seq === seq && one.kind === "frame");
  if (own === undefined || event === undefined) return refuse(res, 404, `no frame ${seq} in ${runId}`);
  const frame = event.payload as FramePayload;
  const head = { run_id: runId, ledger, seq, role: frame.role, call: frame.call, model_id: frame.model_id };
  const reply = (body: object): void => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ...head, ...body }));
  };
  if (frame.masked !== true) return reply({ state: "recorded_before_masking" });
  try {
    const { messages, parts } = inputOf(frame, contentOf(own), callsByRef(own));
    // The conversation is what the call sent between its opening message and the transient tail,
    // folded as the call folded it.
    const conversation = messages.slice(2, parts.tail ? -1 : undefined);
    const labelled: [string, string, string | undefined][] = [
      ["instructions", "Instructions", parts.system],
      ["task", "Task", parts.task],
      ["recall", "Recall", parts.recall],
      ["facts", "Facts", parts.facts],
      ["tools", "Tools", parts.tools.map((tool) => tool.id).join("\n")],
      ["conversation", "Conversation", conversation.map(shown).join("\n\n")],
      ["tail", "Tail", parts.tail ?? undefined],
      ["emit", "Answer schema", parts.emit === null ? undefined : JSON.stringify(parts.emit, null, 2)],
    ];
    return reply({ state: "shown", parts: labelled.filter(([, , text]) => text !== undefined && text !== "").map(([key, label, text]) => ({ key, label, text })) });
  } catch (error) {
    if (error instanceof MissingContent) return reply({ state: "not_held" });
    return fail(res, 502, "frame", runId, error);
  }
}

async function readVerify(runId: string, verify: VerifyRun | undefined, res: ServerResponse): Promise<void> {
  if (verify === undefined) {
    log.error("ledger verify is not wired", { run_id: runId });
    return refuse(res, 500, "ledger verify is not wired");
  }
  try {
    const result = await verify(runId);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(result));
  } catch (error) {
    return fail(res, 502, "verify", runId, error);
  }
}

async function openChat(state: State, req: IncomingMessage, res: ServerResponse, build: HarnessFactory): Promise<void> {
  let request: ChatRequest;
  try {
    request = parseChatRequest(await body(req));
  } catch (error) {
    return refuse(res, 400, error instanceof Error ? error.message : String(error));
  }

  // Headers before the first token, so the reader is streaming rather than
  // buffering a response it will be handed all at once.
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" });
  const attributes = {
    "gen_ai.operation.name": "invoke_agent",
    "gen_ai.agent.name": "chat",
    "vigil.run_id": request.run_id,
    ...(request.agent_id === undefined ? {} : { "gen_ai.agent.id": request.agent_id }),
  };
  await traced("invoke_agent chat", attributes, () => streamChat(state, request, res, build), { kind: SpanKind.SERVER, parent: req.headers });
}

// The one parser, so a manifest that passes here is one a run will load.
async function checkManifest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  let request: { manifest?: unknown; skills?: unknown };
  try {
    request = JSON.parse(await body(req)) as typeof request;
    if (typeof request !== "object" || request === null) throw new SpecError("a check request must be a JSON object");
    const manifest = operatorPlugin(request.manifest, request.skills);
    res.writeHead(200, { "content-type": "application/json" });
    // Beside the id, how its guards compare with investigate's, in words the console shows as they are.
    res.end(JSON.stringify({ ok: true, id: manifest.id, guard_notes: guardChanges(manifest, pluginFor("investigate")) }));
  } catch (error) {
    if (error instanceof SpecError || error instanceof SyntaxError) return refuse(res, 422, error.message);
    throw error;
  }
}

// A scenario file that will not load is the harness's failure, not the caller's: 500, by name.
function scenarios(res: ServerResponse): ReturnType<typeof loadScenarios> | null {
  try {
    return loadScenarios();
  } catch (error) {
    if (!(error instanceof ScenarioError)) throw error;
    fail(res, 500, "scenarios", "", error);
    return null;
  }
}

function listScenarios(res: ServerResponse): void {
  const loaded = scenarios(res);
  if (loaded === null) return;
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ scenarios: loaded.map((one) => ({ id: one.id, use_case: one.use_case, workflow: one.workflow, expect: one.expect })) }));
}

async function checkScenario(req: IncomingMessage, res: ServerResponse, id: string): Promise<void> {
  let request: ReturnType<typeof scenarioRequest>;
  try {
    request = scenarioRequest(JSON.parse(await body(req)));
  } catch (error) {
    if (error instanceof SpecError || error instanceof SyntaxError) return refuse(res, 422, error.message);
    throw error;
  }
  const loaded = scenarios(res);
  if (loaded === null) return;
  const scenario = loaded.find((one) => one.id === id);
  if (scenario === undefined) return refuse(res, 404, `no such scenario: ${id}`);
  let result: Awaited<ReturnType<typeof runScenario>>;
  try {
    result = await runScenario(scenario, request);
  } catch (error) {
    // A scenario whose run kind its workflow does not run as: the harness's, like a bad file.
    if (!(error instanceof ScenarioError)) throw error;
    return fail(res, 500, "scenarios", id, error);
  }
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(result));
}

export type VerifyRun = (runId: string) => Promise<VerifyResult>;

export function chatServer(state: State, ready: Ready, build: HarnessFactory = harnessFor, verify?: VerifyRun): Server {
  return createServer((req, res) => {
    void (async () => {
      // Before the auth check, because the kubelet has no token. These say only
      // whether the process can work, which is not knowledge worth withholding.
      if (await handleHealth(req, res, ready)) return;

      // Before the route, not per route: an unauthorised caller learns nothing
      // about which routes exist.
      // Not refuse(): that also logs a debug line, and these three already latched one.
      if (!authorised(req)) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ detail: "a valid internal token" }));
        return;
      }

      const url = req.url ?? "";
      if (req.method === "POST" && url === CHAT) return openChat(state, req, res, build);
      if (req.method === "POST" && url === CHECK) return checkManifest(req, res);

      const distilled = req.method === "GET" ? DISTIL.exec(url) : null;
      if (distilled !== null) return readFold(state, distilled[1] as string, "distil", res);

      const asked = req.method === "POST" ? NARRATE.exec(url) : null;
      if (asked !== null) {
        const runId = asked[1] as string;
        const attributes = { "gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": "narrate", "vigil.run_id": runId };
        return traced(
          "invoke_agent narrate",
          attributes,
          async () => withPersonalData(await personalDataSetting(), () => writeNarrative(state, runId, res, build)),
          { kind: SpanKind.SERVER, parent: req.headers },
        );
      }

      // Parsed rather than matched raw because this route takes a query. Node accepts
      // request-targets URL rejects (absolute-form with a bad host), so a throw here
      // is a 400 rather than an unhandled rejection.
      let parsed: URL;
      try {
        parsed = new URL(url, "http://local");
      } catch {
        return refuse(res, 400, `not a request path: ${url}`);
      }
      // GET /runs/<id>/projection[?evidence_limit=N]: more than the usual newest rows of a hunt.
      const run = req.method === "GET" ? PROJECTION.exec(parsed.pathname) : null;
      if (run !== null) {
        const limit = Number(parsed.searchParams.get("evidence_limit"));
        return readFold(state, run[1] as string, "projection", res, Number.isInteger(limit) && limit > 0 ? { evidence_limit: limit } : undefined);
      }

      const spent = req.method === "GET" ? SPEND.exec(parsed.pathname) : null;
      if (spent !== null) return readSpend(state, spent[1] as string, res);

      // One recorded investigate run on a candidate model. Not GET /runs/<id>/replay.
      if (req.method === "POST" && parsed.pathname === "/investigation-replay") {
        try {
          const result = await replayRecordedRun(state, replayRequest(JSON.parse(await body(req))));
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(result));
        } catch (error) {
          if (error instanceof SpecError || error instanceof SyntaxError) return refuse(res, 422, error.message);
          throw error;
        }
        return;
      }

      if (req.method === "GET" && parsed.pathname === SCENARIOS) return listScenarios(res);
      const scenario = req.method === "POST" ? SCENARIO_RUN.exec(parsed.pathname) : null;
      if (scenario !== null) return checkScenario(req, res, scenario[1] as string);

      const replayed = req.method === "GET" ? REPLAY.exec(parsed.pathname) : null;
      if (replayed !== null) return readReplay(state, replayed[1] as string, parsed.searchParams.get("decision_id"), res);

      const verified = req.method === "GET" ? VERIFY.exec(parsed.pathname) : null;
      if (verified !== null) return readVerify(verified[1] as string, verify, res);

      const called = req.method === "GET" ? CALL.exec(parsed.pathname) : null;
      if (called !== null) return readCall(state, called[1] as string, called[2] as string, res);

      const framed = req.method === "GET" ? FRAME.exec(parsed.pathname) : null;
      if (framed !== null) return readFrame(state, framed[1] as string, Number(framed[2]), parsed.searchParams.get("ledger"), res);

      const logged = req.method === "GET" ? EVENTS.exec(parsed.pathname) : null;
      if (logged !== null) return readEvents(state, logged[1] as string, parsed.searchParams.get("snapshots") === "1", res);

      return refuse(res, 404, `no such route: ${req.method} ${url}`);
    })().catch((error: unknown) => {
      // Backstop: a route that throws must not become an unhandled rejection, which exits the process.
      if (!res.headersSent) return fail(res, 500, "request", req.url ?? "", error);
      log.error("request failed after headers", { route: "request", ...errorFields(error) });
      res.end();
    });
  });
}

export function chatPort(): number {
  return Number(process.env["AGENT_HTTP_PORT"] ?? 6989);
}

// Whether this process can answer. Postgres and not Redis: serve reads and writes
// the ledger and never touches the queue, so queue connectivity would be reporting
// on something it does not use.
export function serveReady(pool: pg.Pool): Ready {
  return async () => {
    await pool.query("SELECT 1");
    return true;
  };
}

// The entry point `npm run serve` has always named and never had, so until #635 it
// loaded this module and exited. Its own pool: serve is a separate Deployment from
// the worker now, and a pool cannot be shared across processes.
if (process.argv[1] !== undefined && import.meta.url.endsWith(process.argv[1].split("/").pop() ?? "")) {
  initTracing("vigil-agent-serve");
  const pool = new pg.Pool(poolConfig());
  // Chat surfaces learn a route's refused shapes into the table the workers share.
  setStepDownStore(pool, `${hostname()}:${process.pid}`);
  setPersonalDataStore(pool);
  // Cached: unauthenticated probes would otherwise take a connection each out of
  // the pool this process serves chat from.
  const serving = chatServer(new LedgerRepository(pool), cachedReady(serveReady(pool)), harnessFor, (runId) =>
    verifyLedger(pool, runId),
  ).listen(chatPort(), bindHost());
  const stop = () => {
    // Flushed once the open chats have drained, so their spans are not the ones lost.
    serving.close(() => void shutdownTracing());
    void pool.end();
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}
