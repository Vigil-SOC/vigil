import { Queue, UnrecoverableError, Worker, type Job } from "bullmq";
import { hostname } from "node:os";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { archFor } from "./plugins/kinds.js";
import { deniedPark, runAgent, type AgentKinds } from "./core/agent.js";
import { loadPlugin, type Plugin } from "./plugins/index.js";
import { ADDED_SKILLS, carriedSkills, operatorPlugin } from "./plugins/registry.js";
import { toolsFrom } from "./tools/remote.js";
import { httpAnswers, journalAnswers, noAnswers, type Answers } from "./core/answers.js";
import { httpAnnounce, noAnnounce, type Announce } from "./core/checkpoints.js";
import { harnessFor, internalToken, type HarnessFactory } from "./harness.js";
import { poolConfig, redisConfig } from "./core/db.js";
import { setStepDownStore } from "./core/wire.js";
import { bindHost, healthPort, healthServer } from "./core/health.js";
import { GatewayExhausted } from "./core/limiter.js";
import { claimsOf, LIFE_MARGIN_MS, OUTLIVED, REFUSED, RunRefused } from "./core/principal.js";
import { errorFields, logger } from "./core/log.js";
import { stopCauseOf } from "./core/provider.js";
import { failed, initTracing, shutdownTracing, traced } from "./core/tracing.js";
import { jobIdFor, RUN_QUEUE, JOB_SCHEMA_VERSION, type RunJob } from "./contracts/job.js";
import type { AgentEvent, CheckpointPayload, ResolutionPayload, RunPayload, TerminalPayload } from "./contracts/events.js";
import { costOf, roundCost } from "./contracts/budget.js";
import {
  LEASE_TTL_MS,
  PARK_EVERY_MS,
  RENEW_EVERY_MS,
  SWEEP_EVERY_MS,
  type Leases,
} from "./core/leases.js";
import { LeaseRepository } from "./ledger/leases.js";
import { seedFrom } from "./core/budget.js";
import type { State } from "./core/seams.js";
import { httpPlaybooks, isReference, workflowIdOf, type PlaybookResolver } from "./core/playbooks.js";
import { assembleSpec, buildSpec, DEFAULT_BUDGETS, loadArch, parseConfig, parsePlaybook, SpecError, withOverrides, type RunSpec } from "./core/spec.js";
import { LedgerRepository, RunEnded } from "./ledger/repository.js";
import { httpMirror, nullMirror, type Mirror, type StatusUpdate, type TerminalResult } from "./plugins/compose/mirror.js";
import { runCompose } from "./plugins/compose/workflow.js";
import { composeResult } from "./plugins/compose/hooks.js";
import type { ComposeKinds } from "./plugins/compose/vocabulary.js";
import { runHunt } from "./plugins/hunt/workflow.js";
import { runRootCauseV3 } from "./plugins/rootcause/v3/engine.js";
import type { V3Kinds } from "./plugins/rootcause/v3/ledger.js";
import type { HuntKinds } from "./plugins/hunt/ledger.js";
import type { DirectiveQueue } from "./plugins/hunt/ports.js";
import { InProcessDirectiveQueue, stopFrom } from "./plugins/hunt/directives.js";
import { DirectiveRepository } from "./ledger/directives.js";

const log = logger("agent.worker");

type StartJob = Extract<RunJob, { reason: "start" }>;

// The plugin a run drives: the operator manifest it carries, else the stock one. Read off
// the spec, never the request: a resume has none, and the run event holds it.
export function pluginOf(spec: RunSpec, id: string): Plugin {
  const carried = spec.sections["operator_manifest"];
  return carried === undefined ? loadPlugin(id) : { manifest: operatorPlugin(carried, spec.sections["operator_skills"]) };
}

// The registry is the only resolver, and it runs before the ledger opens: an
// unregistered run kind fails at startup rather than seven iterations in.
export async function resolveSpec(job: StartJob, resolve: PlaybookResolver = defaultResolver()): Promise<RunSpec> {
  const entry = archFor(job.run_kind);
  const arch = job.request.arch === "" ? entry.arch : job.request.arch;
  // Carried on the job, not the reference, which names a definition many runs share.
  const asked = job.request.hypotheses ?? [];
  const subjects = job.request.hypothesis_subjects ?? {};
  // Onto the spec, so they are journaled with the run event: a resume reads the spec
  // back, and one that lost its keys would open on a prefix its first turn never had.
  const recallKeys = job.request.recall_keys ?? [];
  const turns = job.request.iterations;
  // Only ever tightens: a caller may ask to be asked, never to skip a declared gate.
  const gate = job.request.approve_hypotheses === true ? { hypothesis_approval: "ask" } : {};
  // Journaled for the root span of every later job: a resume carries neither.
  const refs = refsOf(job);
  // An operator manifest stands in for plugins/investigate alone. Parsed here so a bad
  // one fails before the ledger opens, and journaled so a resume reads it back.
  const manifest = job.request.manifest;
  const manifestSkills = job.request.manifest_skills ?? [];
  if (manifest !== undefined) {
    if (entry.plugin !== "investigate") throw new SpecError(`an operator manifest runs only as investigate, not ${job.run_kind}`);
    operatorPlugin(manifest, manifestSkills);
  }
  const added = carriedSkills(job.request.added_skills, ADDED_SKILLS);
  const tighten = (spec: RunSpec): RunSpec =>
    withOverrides(
      {
        ...spec,
        sections: {
          ...spec.sections,
          ...(asked.length === 0 ? {} : { operator_hypotheses: asked }),
          ...(Object.keys(subjects).length === 0 ? {} : { operator_hypothesis_subjects: subjects }),
          ...(recallKeys.length === 0 ? {} : { recall_keys: recallKeys }),
          ...(job.request.zone === undefined ? {} : { zone: job.request.zone }),
          ...(Object.keys(refs).length === 0 ? {} : { refs }),
          ...(manifest === undefined ? {} : { operator_manifest: manifest, operator_skills: manifestSkills }),
          ...(added.length === 0 ? {} : { [ADDED_SKILLS]: added }),
          ...(Object.keys(gate).length === 0
            ? {}
            : { checkpoints: { ...((spec.sections?.["checkpoints"] as object) ?? {}), ...gate } }),
        },
        // Under thresholds: the harness refuses an unknown budgets key, and turns are
        // the workflow's unit rather than its own.
        ...(turns === undefined ? {} : { thresholds: { ...spec.thresholds, max_iterations: turns } }),
      },
      job.request.overrides,
    );
  if (!isReference(job.request.playbook)) {
    return tighten(buildSpec({ arch, playbook: job.request.playbook, config: job.request.config }, entry.actions, entry.owned, job.request.prompt));
  }

  // A reference answers with both layers, so a config path beside one is a second
  // source for a layer that already has one rather than an override of it.
  if (job.request.config !== "") {
    throw new SpecError(`${job.request.playbook} resolves its own config, so ${job.request.config} has nothing to say`);
  }
  const layers = await resolve(job.request.playbook);
  return tighten(
    assembleSpec({
      arch: loadArch(arch, entry.actions),
      playbook: parsePlaybook(layers.playbook, entry.owned),
      config: parseConfig(layers.config, entry.owned),
      prompt: job.request.prompt,
    }),
  );
}

// Off unless a deployment says where to mirror to: a run whose progress nobody
// collects still runs, and the ledger is the record either way. Per run: every
// call carries that run's principal beside the shared bearer.
function mirrorFor(principal: string | undefined): Mirror {
  const url = process.env["VIGIL_RUNS_URL"];
  return url === undefined || url === "" ? nullMirror : httpMirror({ url, token: internalToken(), ...(principal === undefined ? {} : { principal }) });
}

// The same endpoint the compose mirror answers from, read-only. Off unless a
// deployment says where, so a run nobody can answer parks rather than proceeds.
function answersFor(principal: string | undefined): Answers {
  const url = process.env["VIGIL_RUNS_URL"];
  return url === undefined || url === "" ? noAnswers : httpAnswers({ url, token: internalToken(), ...(principal === undefined ? {} : { principal }) });
}

// Where a parked run's question goes. The same endpoint the answer comes back
// from, so a deployment that can answer is one that can be told there is one.
function announceFor(principal: string | undefined): Announce {
  const url = process.env["VIGIL_RUNS_URL"];
  return url === undefined || url === "" ? noAnnounce : httpAnnounce({ url, token: internalToken(), ...(principal === undefined ? {} : { principal }) });
}

// A run's end, told to the console. Never throws RunRefused: the end is already
// on the ledger, and a refusal of the telling must not stop it being written.
async function report(job: RunJob, principal: string | undefined, result: TerminalResult): Promise<void> {
  try {
    await mirrorFor(principal).terminal(job.run_id, result);
  } catch (error) {
    if (!(error instanceof RunRefused)) throw error;
    log.warn("the run's end was refused by the bridge", { run_id: job.run_id });
  }
}

// The run's end as the ledger holds it, told to the console. Whatever wrote it --
// this worker, one that took the lease over, or the record's parent_ended -- that
// ending is the one told, never the one this worker proposed. None held: nothing
// is posted, and the lost-report sweep recovers the row.
async function reportEnded(state: State, job: RunJob, principal: string | undefined, held?: TerminalPayload): Promise<void> {
  const terminal = held ?? (await state.terminal(job.run_id));
  if (terminal === null) {
    log.warn("no terminal on the ledger to report", { run_id: job.run_id });
    return;
  }
  if (job.run_kind === "compose") {
    const spec = await specOf(state, job.run_id);
    if (spec === null) return log.warn("no run event to build the compose report from", { run_id: job.run_id });
    await report(job, principal, await composeResult(as<ComposeKinds>(state), job.run_id, spec, terminal));
    return;
  }
  const spent = await spentOn(state, job.run_id);
  await report(job, principal, {
    outcome: terminal.outcome,
    reason: terminal.reason,
    stop_cause: terminal.stop_cause,
    summary: terminal.summary ?? "",
    // A sealed hunt report already rounded to the row's four places. Other
    // kinds keep the raw sum, which the column rounds on its own.
    cost_usd: terminal.finished_at === undefined ? spent : roundCost(spent),
    ...(terminal.finished_at === undefined ? {} : { finished_at: terminal.finished_at }),
    handoffs: terminal.handoffs ?? [],
    proposed_actions: terminal.proposed_actions ?? [],
    dropped_suggestions: terminal.dropped_suggestions ?? [],
    ...(terminal.disposition === undefined ? {} : { disposition: terminal.disposition }),
    ...(terminal.title === undefined ? {} : { title: terminal.title }),
    ...(terminal.capped === undefined ? {} : { capped: terminal.capped }),
    ...(terminal.citation_count === undefined ? {} : { citation_count: terminal.citation_count }),
    ...(terminal.grounded === undefined ? {} : { grounded: terminal.grounded }),
    ...(terminal.blind_spots === undefined ? {} : { blind_spots: terminal.blind_spots }),
    ...(terminal.unserved_tools === undefined ? {} : { unserved_tools: terminal.unserved_tools }),
    ...(terminal.guide_questions === undefined ? {} : { guide_questions: terminal.guide_questions }),
    ...(terminal.guide_answered === undefined ? {} : { guide_answered: terminal.guide_answered }),
    ...(terminal.asked === undefined ? {} : { asked: terminal.asked }),
    ...(terminal.held_because === undefined ? {} : { held_because: terminal.held_because }),
    ...(terminal.review === undefined ? {} : { review: terminal.review }),
    ...(terminal.stopped_by === undefined ? {} : { stopped_by: terminal.stopped_by }),
  });
}

// What the console was last told of each open run, so a sweep that finds a hunt
// still parked, or an iteration that cost nothing, writes nothing. Per process: a
// restart repeats one write, which the backend takes as the no-op it is.
const told = new Map<string, string>();

async function tell(runId: string, principal: string | undefined, update: StatusUpdate): Promise<void> {
  const key = JSON.stringify(update);
  if (told.get(runId) === key) return;
  if (await mirrorFor(principal).status(runId, update)) told.set(runId, key);
}

function defaultResolver(): PlaybookResolver {
  return httpPlaybooks({
    url: process.env["VIGIL_PLAYBOOKS_URL"] ?? "http://localhost:6987/internal/playbooks",
    token: internalToken(),
  });
}

// The spec a run started under, read off the ledger. A resume re-reads no file,
// so an edited arch or config cannot reach a run already in flight.
//
// Budgets are backfilled from the defaults for keys the journaled spec predates.
// A run in flight when a new ceiling ships has never heard of it, and the arithmetic
// downstream is not defensive: Math.min against an undefined limit is NaN, which
// reaches Postgres as an interval it refuses, and the run then fails every sweep
// forever. Backfilling also keeps the promise above intact -- what a resume must not
// do is re-read the *file*, not decline to know a default.
export async function specOf(state: State, runId: string): Promise<RunSpec | null> {
  const opened = (await state.read(runId)).find((event) => event.kind === "run");
  if (opened === undefined) return null;
  const spec = (opened.payload as RunPayload).spec as RunSpec;
  return { ...spec, budgets: { ...DEFAULT_BUDGETS, ...spec.budgets } };
}

// A workflow's event kinds are its own and the repository is generic over them, so
// the ledger is retyped per branch rather than every workflow sharing one union.
function as<K extends Record<string, unknown>>(state: State): State<K> {
  return state as unknown as State<K>;
}

// The person the run acts for. Once the ledger is open, the run event's copy is
// the run's principal and a later job's is ignored; only a start with no run
// event yet uses the token the job carries.
export async function principalFor(state: State, job: RunJob): Promise<string | undefined> {
  const opened = (await state.read(job.run_id)).find((event) => event.kind === "run");
  const held = opened === undefined ? job.principal : (opened.payload as RunPayload).principal;
  return typeof held === "string" && held !== "" ? held : undefined;
}

// The actor principal the ledger stores as started_by. A start job names it in
// the clear. A resume reads the run event: it does not mint a token, and the
// watchdog's enqueued_by is who requeued, not who started the run.
export async function startedByFor(state: State, job: RunJob): Promise<string> {
  if (job.reason === "start" && typeof job.actor === "string" && job.actor !== "") return job.actor;
  const opened = (await state.read(job.run_id)).find((event) => event.kind === "run");
  const held = opened === undefined ? undefined : (opened.payload as RunPayload).started_by;
  if (typeof held === "string" && held !== "") return held;
  return job.enqueued_by;
}

// What started the run. A start job says; a resume reads the run event, since
// whether a person started it decides who is asked before an action (#3306).
export async function originFor(state: State, job: RunJob): Promise<RunPayload["origin"]> {
  if (job.reason === "start") return job.origin;
  const opened = (await state.read(job.run_id)).find((event) => event.kind === "run");
  return opened === undefined ? undefined : (opened.payload as RunPayload).origin;
}

// The one place a run kind becomes a loop. A kind with no workflow throws here,
// before the ledger opens, rather than journalling a run nothing will ever advance.
async function drive(
  state: State,
  job: RunJob,
  spec: RunSpec,
  factory: HarnessFactory,
  signal: AbortSignal,
  directives: DirectiveQueue,
  principal: string | undefined,
): Promise<string | null> {
  const { run_kind: kind, run_id } = job;
  const started_by = await startedByFor(state, job);
  const origin = await originFor(state, job);
  const named = {
    ...(principal === undefined ? {} : { principal }),
    ...(origin === undefined ? {} : { origin }),
  };
  // A caller that already bound someone wins. Otherwise every call this run
  // makes carries the person the job or the ledger named.
  const build: HarnessFactory = (s, st, memory, seed, given) => factory(s, st, memory, seed, given ?? principal);
  // Folded off the ledger, so a resumed run continues its allowance instead of
  // starting one. Without this, a run killed near its ceiling comes back with a
  // full budget, and a watchdog that resumes it automatically makes that a loop.
  const seed = seedFrom(await state.read(run_id));

  if (kind === "compose") {
    const done = await runCompose(build(spec, as<ComposeKinds>(state), undefined, seed), { run_id, spec, started_by, ...named, mirror: mirrorFor(principal), signal });
    // A phase parks itself on its approval. A denial has no phase row to say why.
    return done.status === "waiting_approval" && done.pending === null ? done.reason : null;
  }
  const entry = archFor(kind);
  // A kind whose plugin the worker drives directly: investigate. The others run their
  // plugin through the wrappers below, which carry what each one reports out.
  if (entry.plugin !== undefined) {
    const { manifest, hooks } = pluginOf(spec, entry.plugin);
    const harness = build(spec, as<AgentKinds>(state), undefined, seed);
    // The plugin's grants, not the arch's: the kernel registers the deployment's
    // tools, the plugin's own and the skill loader, and grants by the plugin's needs.
    const done = await runAgent(harness, {
      run_id, run_kind: kind, spec, plugin: manifest, ...(hooks === undefined ? {} : { hooks }),
      tools: toolsFrom(spec.tools), started_by, ...named, answers: answersFor(principal), announce: announceFor(principal), stop: stopFrom(directives, run_id), signal,
    });
    return done.status === "waiting_approval" ? done.reason : null;
  }
  if (entry.workflow === "hunt") {
    const harness = build(spec, as<HuntKinds>(state), undefined, seed);
    const mirror = mirrorFor(principal);
    // Only a forward hunt files its handoffs and findings early: it escalates and
    // keeps hunting, so its case must not wait on a terminal that may be far off
    // or never come.
    // Reaching an active iteration means the hunt is running, so the row clears its
    // reason as it takes the cost. The reason it parked goes back for settle.
    const onCost = (runId: string, cost_usd: number) => tell(runId, principal, { status: "running", reason: "", cost_usd });
    const done = await runHunt(harness, {
      run_id, run_kind: kind, spec, actions: entry.actions, queue: directives, started_by, ...named,
      announce: announceFor(principal),
      ...(kind === "hunt"
        ? {
            onHandoff: (runId: string, handoff) => mirror.handoff(runId, handoff),
            onFindings: (runId: string, findingIds) => mirror.findings(runId, findingIds),
          }
        : {}),
      onCost,
      onProgress: async (runId, iteration, max_cost_usd) => void (await mirror.progress(runId, { iteration, max_cost_usd })),
      signal,
    });
    return done.status === "waiting_approval" ? done.reason : null;
  }
  if (entry.workflow === "rootcause") {
    const harness = build(spec, as<V3Kinds>(state), undefined, seed);
    await runRootCauseV3(harness, { run_id, spec, started_by, ...named, signal, stop: stopFrom(directives, run_id), log: (line) => log.info(line, { run_id }) });
    return null;
  }
  throw new SpecError(`no workflow is wired for run_kind ${kind}`);
}

// Resolves the spec on a start and reads it back off the ledger on a resume, so an
// edited arch never reaches a run in flight, then hands both to the workflow.
//
// The lease is taken here and given back here, and renewed by a timer rather than
// by the workflow: an iteration can sit on one model call for minutes, so renewal
// cannot hang off an iteration boundary. Losing it aborts the call in flight,
// because a worker that has been declared dead is paying for a response no one
// will record.
export async function advance(
  state: State,
  leases: Leases,
  job: RunJob,
  build: HarnessFactory = harnessFor,
  directives: DirectiveQueue = new InProcessDirectiveQueue(),
  // Whether the queue will try this job again if it throws. True without a queue.
  final = true,
): Promise<void> {
  if ((await state.terminal(job.run_id)) !== null) {
    await leases.finish(job.run_id);
    return;
  }

  const owner = workerName();
  if (!(await leases.claim(job.run_id, job.run_kind, owner, LEASE_TTL_MS))) return;

  const halt = new AbortController();
  const renewing = setInterval(() => {
    void leases.renew(job.run_id, owner, LEASE_TTL_MS).then(
      (held) => {
        if (!held) halt.abort(new Error(LOST_LEASE));
      },
      // A renewal that could not be read is not a lost lease: the claim outlives
      // several attempts, and killing the run over one failed query would be worse
      // than the late renewal it is recovering from.
      (error: unknown) => log.warn("lease renewal failed", { run_id: job.run_id, ...errorFields(error) }),
    );
  }, RENEW_EVERY_MS);

  let principal: string | undefined = job.principal;
  try {
    const latest = await state.latestSeq(job.run_id);
    if (latest === null && job.reason !== "start") throw new Error(`cannot resume ${job.run_id}: it has no ledger`);
    principal = await principalFor(state, job);

    const spec = latest === null ? await resolveSpec(job as StartJob) : await specOf(state, job.run_id);
    if (spec === null) throw new Error(`cannot advance ${job.run_id}: its ledger holds no run event`);

    // Judged before any bridge call. A start with no ledger has nothing to end, so
    // it throws into forget's no-ledger path, refused, instead.
    const end = async (reason: string): Promise<void> => {
      if (latest === null) throw new RunRefused();
      await endFailed(state, leases, job, principal, reason);
    };
    const claims = claimsOf(principal);
    if (claims === null || claims.run_id !== job.run_id) return await end(REFUSED);
    // Already expired: decisions would be refused, so it is not read.
    if (claims.exp_ms <= Date.now()) return await end(OUTLIVED);

    // Before the park check, not after it: abandoning is irreversible, and a run
    // whose answer is sitting at the endpoint unjournaled has been answered. The
    // workflow journals again on every iteration; this is idempotent against what
    // the ledger already holds, so the second call appends nothing.
    const answered = await journalAnswers(state, job.run_id, job.run_kind, answersFor(principal));

    if (await abandonIfParkedOut(state, leases, job, spec, principal)) return;
    // The run-life cap: ended while its principal can still carry the end.
    if (claims.exp_ms - Date.now() < LIFE_MARGIN_MS) return await end(OUTLIVED);
    if (await abandonIfStalled(state, leases, job, principal)) return;
    if (latest !== null) await markResumed(state, job, owner, latest);
    // An answer was just taken, so the run is working again from here: the first
    // iteration can take minutes, and onCost only clears the row once it ends.
    // Compose reports its own state through its phases.
    if (answered > 0 && job.run_kind !== "compose") await tell(job.run_id, principal, { status: "running", reason: "", cost_usd: await spentOn(state, job.run_id) });
    const parked = await drive(state, job, spec, build, halt.signal, directives, principal);
    await settle(state, leases, job, spec, owner, parked, principal);
  } catch (error) {
    await forget(state, leases, job, owner, error, final || unrecoverable(error), principal);
    throw error;
  } finally {
    clearInterval(renewing);
  }
}

// A run that failed before it opened a ledger is not a run: no terminal can be
// journaled for it and no resume can read it back, so its lease row would sit there
// being swept forever, throwing on every attempt. Dropped here because this is the
// only place that knows the ledger stayed empty.
//
// A failure with a ledger behind it keeps its row -- that run is real and
// unfinished -- but hands the claim back. Holding it out the TTL would refuse the
// retry that lands seconds later, and a refused claim returns quietly, so BullMQ
// would retire the job as a success with the run stalled. release() is scoped to
// this owner, so a worker already reclaimed displaces nobody.
//
// A start that will not be tried again is still the console's run, though: its
// workflow_runs row was created running, so it is told failed here, for every kind,
// once. Not on an attempt that will be retried -- the row would flip to failed and
// back. A resume that found no ledger was never started by this layer and says nothing.
async function forget(state: State, leases: Leases, job: RunJob, owner: string, error: unknown, last: boolean, principal: string | undefined): Promise<void> {
  if ((await state.latestSeq(job.run_id)) === null) {
    if (job.reason === "start" && last) {
      await report(job, principal, { outcome: "failed", reason: messageOf(error), stop_cause: stopCauseOf(error), summary: "" });
    }
    await leases.finish(job.run_id);
    return;
  }
  if (await stopBecauseItCannotSucceed(state, leases, job, error, principal)) return;
  // Thrown after the run ended, as when its own end lost the race to another writer:
  // the ending that stands is told. With none, nothing is: the run is still open.
  const ended = await state.terminal(job.run_id);
  if (ended !== null) {
    await reportEnded(state, job, principal, ended);
    told.delete(job.run_id);
    await leases.finish(job.run_id);
    return;
  }
  await leases.release(job.run_id, owner, 0);
}

// A spec error answers the same way on every attempt, and on a resume the layers come
// off the ledger, so no retry can change it. A gateway 402 is the same shape: the
// budget is spent, and the next call is refused for the same reason. Say why it
// stopped and stop, rather than refilling the queue with jobs none of which could succeed.
async function stopBecauseItCannotSucceed(
  state: State,
  leases: Leases,
  job: RunJob,
  error: unknown,
  principal: string | undefined,
): Promise<boolean> {
  // Not exempted when a checkpoint is open: the gateway will refuse the next call
  // whether or not a person still owes this run an answer. The exemption below is
  // for a spec error whose cause is that open checkpoint.
  if (error instanceof GatewayExhausted) {
    const reason = error.message;
    await endRecord(state, job, { outcome: "budget_exhausted", reason, stop_cause: error.kind });
    await reportEnded(state, job, principal);
    await leases.finish(job.run_id);
    return true;
  }

  // Before the parked exemption: a refused run never gets another chance, open
  // checkpoint or not.
  if (error instanceof RunRefused) {
    await endFailed(state, leases, job, principal, error.message);
    return true;
  }

  if (!(error instanceof SpecError)) return false;
  // SpecError is not only about specs: a lead that emits no decision throws one, often
  // because a checkpoint is open. A run waiting on a person must never be killed.
  if (parkedFor(await state.read(job.run_id)) !== null) return false;

  const reason = `its spec cannot be built: ${error.message}`;
  await endRecord(state, job, { outcome: "failed", reason });
  // settle tells a terminal, and this path returns before reaching it.
  await reportEnded(state, job, principal);
  await leases.finish(job.run_id);
  return true;
}

// The worker's own ending of a run. The record refuses a second terminal; a refusal means
// something else ended the run first, and that ending stands.
async function endRecord(state: State, job: RunJob, payload: TerminalPayload): Promise<void> {
  try {
    await state.append(job.run_id, [{ run_id: job.run_id, run_kind: job.run_kind, kind: "terminal", payload }]);
  } catch (error) {
    if (!(error instanceof RunEnded)) throw error;
    log.info("not ending a run that has ended", { run_id: job.run_id, wanted: payload.outcome });
  }
}

// A run that can no longer carry its principal: ended as failed on the ledger,
// told to the console, and taken off the list, as abandonIfParkedOut ends one.
async function endFailed(state: State, leases: Leases, job: RunJob, principal: string | undefined, reason: string): Promise<void> {
  log.warn("ending a run that cannot continue", { run_id: job.run_id, reason });
  // A refusal can land after the workflow journaled its own end; that end stands.
  if ((await state.terminal(job.run_id)) === null) {
    await endRecord(state, job, { outcome: "failed", reason });
  }
  await reportEnded(state, job, principal);
  told.delete(job.run_id);
  await leases.finish(job.run_id);
}

// Where a run was picked back up, so a crash and its recovery are readable rather
// than a silent gap. Skipped when the last event is itself a resume: a parked run
// is swept on every interval, and a mark per sweep would say nothing happened
// several hundred times.
async function markResumed(state: State, job: RunJob, owner: string, latest: number): Promise<void> {
  const [last] = await state.read(job.run_id, { since: latest - 1 });
  if (last?.kind === "resumed") return;
  await state.append(job.run_id, [
    { run_id: job.run_id, run_kind: job.run_kind, kind: "resumed", payload: { worker: owner, enqueued_by: job.enqueued_by } } as never,
  ]);
}

export const LOST_LEASE = "the lease was reclaimed by another worker";

// Which process, not which person: a directive's actor is who steered a run and
// this is what is holding it. Reported to the console, never read to decide.
function workerName(): string {
  return `${hostname()}:${process.pid}`;
}

// Whether this worker is still the run's business, once the workflow returns. A
// run that reached terminal is nobody's; one that parked stays on the list and is
// looked at again when its interval passes or the console pulls it forward.
async function settle(state: State, leases: Leases, job: RunJob, spec: RunSpec, owner: string, parked: string | null, principal: string | undefined): Promise<void> {
  const terminal = await state.terminal(job.run_id);
  if (terminal !== null) {
    // Only compose was ever handed a mirror, so every other kind reached its end
    // with nobody to tell: the console read workflow_runs and showed a finished
<<<<<<< HEAD
    // hunt as running forever, with no duration and no cost. Off the terminal
    // this already read, so one place reports for every kind there is.
    if (job.run_kind !== "compose") {
      const spent = await spentOn(state, job.run_id);
      await report(job, principal, {
        outcome: terminal.outcome,
        reason: terminal.reason,
        stop_cause: terminal.stop_cause,
        summary: terminal.summary ?? "",
        // A sealed hunt report already rounded to the row's four places. Other
        // kinds keep the raw sum, which the column rounds on its own.
        cost_usd: terminal.finished_at === undefined ? spent : roundCost(spent),
        ...(terminal.finished_at === undefined ? {} : { finished_at: terminal.finished_at }),
        handoffs: terminal.handoffs ?? [],
        proposed_actions: terminal.proposed_actions ?? [],
        ...(terminal.disposition === undefined ? {} : { disposition: terminal.disposition }),
        ...(terminal.title === undefined ? {} : { title: terminal.title }),
        ...(terminal.capped === undefined ? {} : { capped: terminal.capped }),
        ...(terminal.citation_count === undefined ? {} : { citation_count: terminal.citation_count }),
        ...(terminal.grounded === undefined ? {} : { grounded: terminal.grounded }),
        ...(terminal.blind_spots === undefined ? {} : { blind_spots: terminal.blind_spots }),
        ...(terminal.unserved_tools === undefined ? {} : { unserved_tools: terminal.unserved_tools }),
        ...(terminal.guide_questions === undefined ? {} : { guide_questions: terminal.guide_questions }),
        ...(terminal.guide_answered === undefined ? {} : { guide_answered: terminal.guide_answered }),
      });
    }
=======
    // hunt as running forever, with no duration and no cost. Compose's kernel
    // told it through the ended hook.
    if (job.run_kind !== "compose") await reportEnded(state, job, principal, terminal);
>>>>>>> 73f5dbaf6 (Report the terminal the ledger holds from every worker end path (#7275))
    told.delete(job.run_id);
    await leases.finish(job.run_id);
    return;
  }
  // A hunt out of turns or budget has stopped, so its row says it is waiting and
  // why, rather than running with no end and no cost. Compose reports its own
  // pause through its phases.
  if (parked !== null) await tell(job.run_id, principal, { status: "paused", reason: parked, cost_usd: await spentOn(state, job.run_id) });
  await leases.release(job.run_id, owner, Math.min(PARK_EVERY_MS, spec.budgets.max_park_ms));
}

// What the run cost, off the spend events every kind writes (costOf).
export async function spentOn(state: State, runId: string): Promise<number> {
  return costOf((await state.read(runId)) as readonly AgentEvent<Record<never, never>>[]);
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

// What no retry can change; see handle().
function unrecoverable(error: unknown): error is SpecError | GatewayExhausted | RunRefused {
  return error instanceof SpecError || error instanceof GatewayExhausted || error instanceof RunRefused;
}

// A checkpoint nobody answered for max_park_ms. Saying so beats leaving the run
// parked forever, and abandoned is not aborted: aborted means a human stopped the
// run, and this is the case where nobody decided anything at all.
async function abandonIfParkedOut(state: State, leases: Leases, job: RunJob, spec: RunSpec, principal: string | undefined): Promise<boolean> {
  const events = await state.read(job.run_id);
  const waited = parkedFor(events);
  if (waited === null || waited < spec.budgets.max_park_ms) return false;

  const days = (waited / 86_400_000).toFixed(1);
  const reason = `parked ${days} days without an answer`;
  await endRecord(state, job, { outcome: "abandoned", reason });
  // This path returns before settle, so nobody reported it: the console showed the
  // run paused forever and its question stayed in the approvals queue for good.
  await reportEnded(state, job, principal);
  await leases.finish(job.run_id);
  return true;
}

// Sweeps that journal nothing but being picked up again: a run whose calls fail without
// throwing advances nothing, and the SpecError path cannot see it because nothing threw.
// Counted off the ledger, which is what survives a worker restart.
export const MAX_STALLED_RESUMES = 6;

// Neither is progress: a failing call writes a spend at zero, and a resume says only
// that somebody looked again.
const NOT_PROGRESS: ReadonlySet<string> = new Set(["resumed", "spend"]);

async function abandonIfStalled(state: State, leases: Leases, job: RunJob, principal: string | undefined): Promise<boolean> {
  const events = await state.read(job.run_id);
  // A parked hunt journals a resume on every sweep, so counting those would end every
  // run that asked a question. abandonIfParkedOut owns the case nobody answers.
  if (parkedFor(events) !== null) return false;
  let resumes = 0;
  for (let at = events.length - 1; at >= 0; at -= 1) {
    const kind = events[at]?.kind ?? "";
    if (!NOT_PROGRESS.has(kind)) break;
    if (kind === "resumed") resumes += 1;
  }
  if (resumes < MAX_STALLED_RESUMES) return false;

  const reason = `picked up ${resumes} times without advancing; something upstream is failing without saying so`;
  await endRecord(state, job, { outcome: "abandoned", reason });
  await reportEnded(state, job, principal);
  await leases.finish(job.run_id);
  return true;
}

// How long the oldest unanswered checkpoint has been waiting, or null when none
// is. Read off the ledger's own timestamps, which is the one thing in this ticket
// that folds ts -- and the reason only the store may stamp it.
function parkedFor(events: readonly AgentEvent<Record<never, never>>[]): number | null {
  const answered = new Set(
    events.filter((one) => one.kind === "resolution").map((one) => (one.payload as ResolutionPayload).checkpoint_id),
  );
  const open = events.filter(
    (one) => one.kind === "checkpoint" && !answered.has((one.payload as CheckpointPayload).checkpoint_id),
  );
  // A denial parks with no checkpoint, so it counts from the denied call (#3306).
  const denied = deniedPark(events);
  const raised = [...open.map((one) => Date.parse(one.ts)), ...(denied === null ? [] : [denied.at])].filter((at) => Number.isFinite(at));
  return raised.length === 0 ? null : Date.now() - Math.min(...raised);
}

// A run whose claim has lapsed, put back on the queue. Two cases reach here and
// neither needs telling apart: a worker died holding the run, or a parked run's
// interval passed. Both mean "look at this again", and advance() reads the ledger
// to decide which it is.
//
// Nothing distinguishes a sweep from a start to the queue either, so the resume
// carries no request -- the ledger holds the spec, and the RunJob union makes a
// resume that read one fail to compile.
// Structurally what the sweeper needs of a queue, so it is drivable without a
// Redis. BullMQ's Queue satisfies it as it stands.
export interface Enqueue {
  add(name: string, job: RunJob, options: JobOptions): Promise<unknown>;
}

// What every enqueue of a run carries, wherever it is enqueued from -- here, or
// core/agents/queue.py, which sets the same two.
//
// BullMQ defaults to one attempt, so a job that throws is permanently failed and
// nothing rescues it: the sweeper below sweeps lapsed lease rows, and a job that
// died on its way into leases.claim never wrote one. Transient Postgres and Redis
// failures are rare on a dev box and routine under Kubernetes.
//
// Retrying is safe rather than merely tolerable: advance() checks terminal first
// and leases.claim is a conditional UPDATE, so a second attempt takes exactly the
// path a sweeper resume takes.
// Reachable because forget() hands the lease back; see there.
export const RUN_ATTEMPTS = 3;
export const RUN_BACKOFF = { type: "exponential", delay: 5_000 } as const;

interface JobOptions {
  jobId: string;
  attempts: number;
  backoff: { type: string; delay: number };
}

// The reservation lasts a lease TTL because that is the order of magnitude a job
// spends between being queued and being picked up. It is not ownership: the row
// keeps a null owner, so the worker that dequeues the job can claim it, and if no
// worker ever does the run is offered again once the reservation lapses.
export async function sweepOnce(leases: Leases, queue: Enqueue, limit = 50): Promise<number> {
  const due = await leases.sweep(LEASE_TTL_MS, limit);
  for (const claim of due) {
    const job: RunJob = {
      schema_version: JOB_SCHEMA_VERSION,
      run_id: claim.run_id,
      run_kind: claim.run_kind,
      enqueued_at: new Date().toISOString(),
      enqueued_by: "system",
      reason: "resume",
    };
    await queue.add(RUN_QUEUE, job, { jobId: jobIdFor(job, randomUUID()), attempts: RUN_ATTEMPTS, backoff: { ...RUN_BACKOFF } });
  }
  return due.length;
}

// advance(), with the one distinction the retry policy above needs to be told
// about: a spec that does not parse parses no better on the third attempt, and a
// gateway that answered 402 answers 402 again. Retries exist for the infrastructure
// going away mid-run, not for a malformed playbook or a spent budget, and
// UnrecoverableError is how BullMQ is told which is which -- the job fails on
// attempt 1 and the console sees the real message rather than the same one thrice,
// fifteen seconds apart.
//
// Only here, not inside advance(): what a failure means to the queue is the queue's
// business, and advance() is driven without one by the tests and by run-once.ts.
// advance() still throws the original error; this is the only place that wraps it.
export async function handle(
  state: State,
  leases: Leases,
  job: RunJob,
  directives: DirectiveQueue,
  build: HarnessFactory = harnessFor,
  final = true,
): Promise<void> {
  // One span per job rather than per run: a run parked on an approval resumes as a
  // second job, hours later, and the run id is what ties the two together.
  const attributes = {
    "gen_ai.operation.name": "invoke_agent",
    "gen_ai.agent.name": job.run_kind,
    "vigil.run_id": job.run_id,
    "vigil.job.reason": job.reason,
  };
  await traced(`invoke_agent ${job.run_kind}`, attributes, async (span) => {
    if (span.isRecording()) span.setAttributes(await spanRefs(state, job));
    // A run can end failed without throwing: its span says so, with how and why it stopped. Only
    // this job's ending counts, and a span that cannot be marked never fails the job.
    const endedBefore = span.isRecording() ? await state.terminal(job.run_id).catch(() => undefined) : undefined;
    try {
      await advance(state, leases, job, build, directives, final);
      if (endedBefore === null) {
        const ended = await state.terminal(job.run_id).catch(() => null);
        if (ended?.outcome === "failed") {
          span.setAttributes({ "vigil.run.outcome": ended.outcome, ...(ended.stop_cause === undefined ? {} : { "vigil.run.stop_cause": ended.stop_cause }) });
          failed(new Error(ended.reason || "the run failed"), span);
        }
      }
    } catch (error) {
      if (unrecoverable(error)) {
        throw Object.assign(new UnrecoverableError(error.message), { cause: error });
      }
      throw error;
    }
  }, { parent: { traceparent: job.traceparent } });
}

interface RunRefs {
  case_id?: string;
  workflow_id?: string;
}

function refsOf(job: StartJob): RunRefs {
  const workflow_id = workflowIdOf(job.request.playbook);
  return {
    ...(job.case_id ? { case_id: job.case_id } : {}),
    ...(workflow_id === undefined ? {} : { workflow_id }),
  };
}

// vigil.case_id and vigil.workflow_id: off the job on a start, off the journaled
// spec on a resume. Absent when the run has none; never a reason to fail the job.
async function spanRefs(state: State, job: RunJob): Promise<Record<string, string>> {
  let refs: RunRefs = {};
  try {
    refs = job.reason === "start" ? refsOf(job) : (((await specOf(state, job.run_id))?.sections["refs"] as RunRefs | undefined) ?? {});
  } catch (error) {
    log.warn("run refs unread for its span", { run_id: job.run_id, ...errorFields(error) });
  }
  return {
    ...(refs.case_id ? { "vigil.case_id": refs.case_id } : {}),
    ...(refs.workflow_id ? { "vigil.workflow_id": refs.workflow_id } : {}),
  };
}

// One line per failed attempt: warn while BullMQ will retry, error once it will not.
// `job` is undefined when the failure is a stalled job BullMQ already discarded.
// Spec and gateway errors are wrapped in UnrecoverableError by handle(); the cause
// names the class the operator needs.
export function logFailure(job: Job<RunJob> | undefined, error: Error): void {
  const attempts = job?.opts.attempts ?? 1;
  const attempt = job?.attemptsMade ?? attempts;
  const retrying = !(error instanceof UnrecoverableError) && attempt < attempts;
  const cause = error instanceof UnrecoverableError && error.cause instanceof Error ? error.cause : error;
  log[retrying ? "warn" : "error"](retrying ? "run attempt failed, will retry" : "run failed", {
    run_id: job?.data.run_id,
    run_kind: job?.data.run_kind,
    attempt,
    attempts,
    ...errorFields(cause),
  });
}

// How many runs one worker drives at once. Tunable because the right number is a
// deployment's model quota divided by what a run asks of it, which this cannot know.
export const DEFAULT_RUN_CONCURRENCY = 4;

export function runConcurrency(): number {
  const asked = Number(process.env["VIGIL_RUN_CONCURRENCY"]);
  return Number.isInteger(asked) && asked > 0 ? asked : DEFAULT_RUN_CONCURRENCY;
}

// Finished jobs kept in Redis. Unset, BullMQ keeps every one, and a parked run
// finishes a job every sweep, so the shipped 512 MB noeviction Redis fills and
// refuses writes. Nothing reads finished jobs back -- the run record is the
// ledger. Set on the worker rather than on each enqueue: BullMQ falls back to the
// worker's when a job carries none, which covers core/agents/queue.py and
// sweepOnce alike. Ages are seconds; both bounds apply, enforced as later jobs finish.
export const RUN_RETENTION = {
  removeOnComplete: { age: 3_600, count: 1_000 },
  removeOnFail: { age: 604_800 },
} as const;

// Empties the completed set, which RUN_RETENTION never touches: it applies as a
// job finishes, so it neither reaches jobs finished before it nor runs at all on a
// Redis already at maxmemory, where the finishing script is refused. Completed only
// -- waiting, delayed, active and failed jobs are work or evidence.
// A limit of 0 is unbounded; BullMQ deletes in batches of 10000.
async function drainCompleted(queue: Queue<RunJob>): Promise<number> {
  const removed = (await queue.clean(0, 0, "completed")).length;
  if (removed > 0) log.info("drained completed jobs", { removed });
  return removed;
}

export interface Running {
  worker: Worker<RunJob>;
  ledger: LedgerRepository;
  leases: LeaseRepository;
  close: () => Promise<void>;
}

// The queue drains durable runs and the HTTP surface serves chat, which is
// synchronous and would gain nothing from a queue hop but latency. One process,
// one pool, two ways in.
// The factory is a parameter so a test can stand the model in and leave the
// queue, the ledger and the leases real, which is what the seam is made of.
export function startWorker(build: HarnessFactory = harnessFor): Running {
  const pool = new pg.Pool(poolConfig());
  setStepDownStore(pool, workerName());
  const ledger = new LedgerRepository(pool);
  const leases = new LeaseRepository(pool);
  const connection = redisConfig();

  // Long, because the lease is the liveness signal and a second clock that
  // disagreed with it would either double-process a run or wedge one. BullMQ's
  // stalled sweep still retires a dead worker's job eventually, and the lease
  // refuses it if it comes back around.
  const directives = new DirectiveRepository(pool);
  // BullMQ defaults to one, so a single hunt held the queue for its whole life and
  // every other run waited it out. A run is almost entirely waiting on a model, so
  // the ceiling is the provider's rate limit rather than this process's CPU -- the
  // limiter already holds that line, and the lease keeps two workers off one run.
  // attemptsMade counts the attempts already failed, so this one is the last when
  // it is the only one left.
  const worker = new Worker<RunJob>(RUN_QUEUE, (job) => handle(ledger, leases, job.data, directives, build, job.attemptsMade + 1 >= (job.opts.attempts ?? 1)), {
    connection,
    concurrency: runConcurrency(),
    lockDuration: LEASE_TTL_MS * 10,
    // Held back until drainCompleted below has run.
    autorun: false,
    ...RUN_RETENTION,
  });

  worker.on("failed", logFailure);
  // Connection-level faults arrive here and nowhere else; an unhandled one would also
  // crash the process.
  worker.on("error", (error) => log.error("worker error", errorFields(error)));

  // A plain interval rather than a repeatable job: a repeat key lives in Redis and
  // can be lost on a deploy, and a watchdog that has silently stopped looks exactly
  // like one with nothing to do. This cannot stop while the process lives.
  //
  // Several replicas all sweep. That is harmless rather than merely tolerable --
  // the claim is one conditional UPDATE, so only the sweeper that wins a row
  // enqueues it.
  const producer = new Queue<RunJob>(RUN_QUEUE, { connection });
  void drainCompleted(producer)
    .catch((error: unknown) => log.warn("completed-job drain failed", errorFields(error)))
    .then(() => worker.run())
    .catch((error: unknown) => log.error("worker error", errorFields(error)));
  const sweeping = setInterval(() => {
    void announcePresence(producer);
    void sweepOnce(leases, producer).catch((error: unknown) => {
      // A sweep that could not read the table tries again next tick. Throwing here
      // would take the process down with every run on it. Said out loud because a
      // watchdog failing every tick looks exactly like one with nothing to do.
      log.warn("sweep failed", errorFields(error));
    });
  }, SWEEP_EVERY_MS);
  // Said at once, not a sweep from now: the orchestrator reads the key to tell a
  // worker outage from a run nobody took.
  void announcePresence(producer);

  return { worker, ledger, leases, close: async () => {
    clearInterval(sweeping);
    await worker.close();
    await producer.close();
    await pool.end();
  } };
}

// A short-lived key per worker, renewed on each sweeper tick: the orchestrator
// counts them (core/agents/queue.py) to tell "no worker is running", where runs
// wait, from "workers are running and none took this run". Through the queue's own
// Redis connection. A failure is logged, never thrown: the tick must not take the
// process down, and a missed write only lets the key lapse until the next tick.
export const PRESENCE_PREFIX = "vigil:agent-workers:";
export async function announcePresence(queue: Queue<RunJob>): Promise<void> {
  try {
    const client = await queue.client;
    await client.set(`${PRESENCE_PREFIX}${workerName()}`, "1", { EX: Math.ceil(LEASE_TTL_MS / 1000) });
  } catch (error) {
    log.warn("presence write failed", errorFields(error));
  }
}

// Whether this worker is worth sending work to. `status` rather than a ping:
// ioredis queues commands while it is offline, so a ping against a dropped
// connection would sit in that queue until the probe timed out -- reporting a hang
// where the connection state already says "not ready" for free.
export function workerReady(worker: Worker<RunJob>): () => Promise<boolean> {
  return async () => {
    if (!worker.isRunning()) return false;
    return (await worker.client).status === "ready";
  };
}

// Both the mirror and the answers endpoint hang off this one variable, and both go
// quietly inert when it is unset: runs still succeed, no phase progress ever reaches
// the console, and a run that stops for a human parks until it is abandoned because
// nothing can carry the decision back. Said once at startup, because nothing later
// in the run says it -- a silently-off mirror looks exactly like a quiet one. The
// start line follows either way, so an alert on the ERROR can clear when a later
// start says `mirror: "on"`. No URL or hostname in it.
export function announceStart(): void {
  const url = process.env["VIGIL_RUNS_URL"];
  const off = url === undefined || url === "";
  if (off) log.error("VIGIL_RUNS_URL is unset: run progress will not be mirrored to the backend and checkpoints cannot be answered");
  log.info("agent worker started", { queue: RUN_QUEUE, concurrency: runConcurrency(), mirror: off ? "off" : "on", health_port: healthPort() });
}

if (process.argv[1] !== undefined && import.meta.url.endsWith(process.argv[1].split("/").pop() ?? "")) {
  initTracing("vigil-agent-worker");
  announceStart();
  const running = startWorker();
  // Probes only. Chat moved to serve.ts when #635 split the two into Deployments
  // that scale on different things -- a queue's depth and an open connection count
  // have nothing to say to each other.
  const probes = healthServer(workerReady(running.worker)).listen(healthPort(), bindHost());
  const stop = () => {
    probes.close();
    void running.close().finally(shutdownTracing);
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}
