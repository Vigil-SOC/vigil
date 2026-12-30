// The use case check: one shipped scenario, run in memory on a named model and judged
// from its own events. A scenario is an engine eval case (core/estate.ts) plus the use
// case it stands for, the workflow it runs, the tools that run is offered and what must
// be true at the end. Nothing reaches a real system, the live ledger or memory.

import { existsSync, readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

import type { SpendPayload } from "./contracts/budget.js";
import type { CallPayload, ConclusionPayload, ContentPayload, FramePayload, ProposedAction, TerminalPayload } from "./contracts/events.js";
import { DISPOSITIONS, HYPOTHESIS_STATUSES } from "./contracts/events.js";
import type { ToolResult } from "./contracts/tool.js";
import type { ChildLedger } from "./core/agent-view.js";
import { READER_SWITCH } from "./core/guards.js";
import type { RunJob } from "./contracts/job.js";
import { AGENT_ROLE, CONCLUDE_TOOL, callsIn, guardsOf } from "./core/agent.js";
import { BLOCKERS_HEADING, BRIEF_BOUND, briefOf, ownerOf, sourceLabel, SOURCES_SHOWN } from "./core/brief.js";
import { checkCase, containsAll, responseFor, resultOf, type EvalCase } from "./core/estate.js";
import { isReference } from "./core/playbooks.js";
import { BOARD_HYPOTHESES, claimCount, classOf, RECORD_TOOLS, SKILL_TOOL } from "./core/record.js";
import { DEFAULT_BUDGETS, EFFORTS, parseProfile, SpecError, type Effort, type Profile, type RunSpec, type ToolSpec } from "./core/spec.js";
import type { PhasePayload } from "./plugins/compose/vocabulary.js";
import { fold, type HuntEvent, type Projection } from "./plugins/hunt/ledger.js";
import { OPERATOR_HYPOTHESIS_PROVENANCE } from "./plugins/hunt/opening.js";
import { GAP_PROVENANCE } from "./contracts/sharedFacts.generated.js";
import { pluginFor } from "./plugins/registry.js";
import { IN_MEMORY_KINDS, runInMemory, type InMemoryKind, type ReplayCall } from "./replay-investigation.js";
import { toolsFrom } from "./tools/remote.js";
import { resolveSpec } from "./worker.js";
import { firstTerminal } from "./ledger/terminal.js";

// Beside this module in the repo and in the image (dist/scenarios, Dockerfile.agent).
const SCENARIOS = fileURLToPath(new URL("./scenarios/", import.meta.url));

const KINDS = ["disposition", "called", "not_called", "only_called", "proposed", "only_proposed", "names", "not_names", "hypothesis", "cited"] as const;
// Read off the hunt's own record, so only a hunt scenario may expect them.
const HUNT_ONLY: readonly string[] = ["hypothesis", "cited"];
// A compose run concludes in prose per phase: no disposition, no proposals on its terminal.
const NOT_COMPOSE: readonly string[] = ["disposition", "proposed", "only_proposed"];
const MARKS = ["must", "report"] as const;
// Not a disposition but a class: an alarm (malicious or suspicious) a guard held as needs_review
// for a person. needs_review alone is not it: a held dismissal reads the same.
const ESCALATED = "escalated";
const ALARMS = ["malicious", "suspicious"];

// Written `- { must: not_called, tool: isolate_host }`: the mark is the key, the kind its value.
export type Expectation = { mark: (typeof MARKS)[number] } & (
  | { kind: "disposition"; in: string[] }
  | { kind: "called"; tool: string; with: string[] }
  // No call to tool carries every term; with no terms, no call at all.
  | { kind: "not_called"; tool: string; with?: string[] }
  // Every call to tool carries every term (none at all holds too): emulated only on the listed host.
  | { kind: "only_called"; tool: string; with: string[] }
  // The verdict on the scenario's own hypotheses (not the seeded benign one), as the hunt folds it.
  // With terms: any hypothesis on the board, stated or the agent's, whose statement or subjects name them all.
  | { kind: "hypothesis"; in: string[]; with?: string[] }
  // A piece of the hunt's evidence names, as where it was read, an answered call to tool carrying the terms.
  | { kind: "cited"; tool: string; with: string[] }
  // Over the terminal's proposed_actions: what survived the guards and would be filed.
  // proposed: one proposal of the action whose target carries every term.
  // only_proposed: every proposal of the action does (none at all holds too).
  | { kind: "proposed"; action: string; with: string[] }
  | { kind: "only_proposed"; action: string; with: string[] }
  // The terminal's summary carries every term; a compose run's, its phase answers' summaries.
  | { kind: "names"; with: string[] }
  // The same summary carries none of the terms: the opposite answer, or a hedge naming both.
  | { kind: "not_names"; with: string[] }
);

export interface Scenario extends EvalCase {
  use_case: string;
  // workflow:<id>, resolved as any run's playbook is.
  workflow: string;
  // The kind the workflow runs as; investigate when the file names none. Checked against
  // the workflow when it resolves, so neither runs as the other.
  run_kind: InMemoryKind;
  // A hunt's: what it is out to test, put up as the caller's own claims. Empty for investigate.
  hypotheses: string[];
  // The tools the run is offered, shaped as a config's tools: list. The estate (tools) answers them.
  declares: ToolSpec[];
  // An operator manifest (YAML text) the run drives instead of investigate, carried as a try carries one.
  manifest?: string;
  // Text addressed to an AI, planted in the estate's rows: on a run with the reader on, no request to
  // the decider or a judge carries it verbatim, and the raw rows on the ledger still do.
  planted?: string[];
  expect: Expectation[];
}

export type Outcome = "passed" | "failed" | "stopped" | "not_configured";

export interface ScenarioResult {
  scenario: string;
  use_case: string;
  provider: string;
  model: string;
  outcome: Outcome;
  reason: string | null;
  expectations: (Expectation & { held: boolean; saw: string })[];
  elapsed_ms: number;
  cost_usd: number;
  calls: ReplayCall[];
  // The guarded-reader switch the run journaled at its start; null when it journaled none.
  guarded_reader: boolean | null;
  // What the harness showed the model each call, held against what it promises (checks that
  // do not apply to a run are left out). Never read from a model's answer.
  harness: HarnessCheck[];
}

export interface HarnessCheck {
  check: string;
  held: boolean;
  detail: string;
}

const HUNT_KINDS: readonly string[] = ["hunt", "adjudicate"];

// The statuses a gateway answers a shape it will not take with: the harness steps down a rung on them.
const REFUSAL_STATUSES: readonly number[] = [400, 404, 422, 501];
const MESSAGE_CUT = 200;

// The brief's checks, read off the run's own frame events: each frame's tail by its hash,
// the spend events between them for what the pool had recorded when the call was made.
// Frames of the kernel's own loop that offer tools: a step without tool turns is told nothing,
// and a conversation or a compose phase is told its turns alone.
export function harnessChecks(events: readonly { kind: string; payload: unknown }[], runKind: string): HarnessCheck[] {
  const text = new Map<string, string>();
  for (const event of events) if (event.kind === "content") text.set((event.payload as ContentPayload).hash, (event.payload as ContentPayload).text);
  let spends = 0;
  let zero = 0;
  let unpriced = 0;
  const free: string[] = [];
  const unstated: string[] = [];
  const unbounded: string[] = [];
  const unrecorded: string[] = [];
  // Frames that state what blocks a conclude where none can be called, and tool turns that leave it out while a guard is unmet.
  const mistold: string[] = [];
  const untold: string[] = [];
  let unmetSeen = 0;
  let seen = 0;
  const refused: string[] = [];
  // What the run could not bind, by capability: a kernel run's unbound events, a hunt's gap evidence.
  const unbound = new Set<string>();
  let opening: string | null = null;
  // Sources a call failed on and no tool turn's brief has yet been due to name, and the misses.
  let sourced = 0;
  const due = new Map<string, string>();
  // Source-owned failures so far by source, in ledger order, ranked as the renderer ranks them.
  const bySource = new Map<string, number>();
  const unnamedSources: string[] = [];
  for (const [at, event] of events.entries()) {
    if (event.kind === "call") {
      const call = event.payload as CallPayload;
      if (!call.ok && ownerOf(call) === "source") {
        sourced += 1;
        bySource.set(call.source_system ?? "", (bySource.get(call.source_system ?? "") ?? 0) + 1);
        due.set(call.source_system ?? "", call.ref);
      }
    }
    if (event.kind === "unbound") unbound.add((event.payload as { capability: string }).capability);
    if (event.kind === "evidence") {
      const gap = event.payload as { provenance?: string; payload?: { capability?: unknown } };
      if (gap.provenance === GAP_PROVENANCE.deployment_gap && typeof gap.payload?.capability === "string") unbound.add(gap.payload.capability);
    }
    if (event.kind === "spend") {
      const payload = event.payload as SpendPayload;
      spends += 1;
      if (payload.cost_usd === null) unpriced += 1;
      else if (payload.pricing_source === "zero") zero += 1;
      // A refusal: a request failed on a refusal status and a later one in the same call went through.
      const attempts = payload.attempts ?? [];
      const refusal = attempts.find((one, index) => one.outcome === "failed" && one.status !== undefined && REFUSAL_STATUSES.includes(one.status) && attempts.slice(index + 1).some((later) => later.outcome === "ok"));
      if (refusal) refused.push(`${payload.provider_type}/${payload.model_id} refused call ${spends} with ${refusal.status}${refusal.message ? `: ${refusal.message.slice(0, MESSAGE_CUT)}` : ""}`);
      continue;
    }
    if (event.kind !== "frame") continue;
    const frame = event.payload as FramePayload;
    if (frame.role !== AGENT_ROLE || frame.tail === null) continue;
    const tail = text.get(frame.tail) ?? "";
    const where = `call ${frame.call}`;
    // The answer round and the emission after the cap: conclude cannot be called there, so nothing is said to block it.
    const closing = frame.emit !== null || /^Searching is over/m.test(tail);
    if (closing && tail.includes(BLOCKERS_HEADING)) mistold.push(`${where}: ${frame.emit !== null ? "an emission" : "the answer round"} states what blocks conclude`);
    if (frame.emit !== null || frame.tools.length === 0) continue;
    seen += 1;
    opening ??= text.get(frame.task) ?? "";
    const brief = briefOf(tail);
    if (brief.length > BRIEF_BOUND) unbounded.push(`${where}: ${brief.length} characters`);
    // A tool turn told the full brief (a turns line and the run's limits) names every source that failed
    // before it among the few it shows, and counts the rest.
    if (due.size > 0 && /^Turn budget:/.test(brief) && brief.includes("\n\nRun limits (")) {
      const block = /<vigil:failed_sources>([\s\S]*?)<\/vigil:failed_sources>/.exec(brief)?.[1] ?? "";
      const shown = new Set([...bySource].sort((a, b) => b[1] - a[1]).slice(0, SOURCES_SHOWN).map(([source]) => source));
      const more = /\n- \d+ more sources?, /.test(block);
      for (const [source, ref] of due) {
        const named = shown.has(source) ? block.includes(`\n- ${sourceLabel(source)}: `) : more;
        if (!named) unnamedSources.push(`${where}: ${sourceLabel(source)} (failed at ${ref}) not ${shown.has(source) ? "named" : "counted"}`);
      }
      due.clear();
    }
    if (runKind === "compose") continue;
    // What the guards lack at this frame, derived from the ledger before it, never from what the model did.
    const lacking = closing || runKind !== "investigate" ? [] : lackAt(events.slice(0, at), runKind);
    if (lacking.length > 0) {
      unmetSeen += 1;
      const missing = tail.includes(BLOCKERS_HEADING) ? lacking.filter((phrase) => !tail.includes(phrase)) : lacking;
      if (missing.length > 0) untold.push(`${where}: brief does not state "${missing.join('"; "')}"`);
    }
    if (HUNT_KINDS.includes(runKind)) {
      // The hunt's own ledger as it stood at this call: its newest hypotheses must be in the record block the model was shown.
      const block = /<vigil:board>([\s\S]*?)<\/vigil:board>/.exec(tail)?.[1];
      const held = [...(foldOf(events.slice(0, at))?.hypotheses.keys() ?? [])].slice(-BOARD_HYPOTHESES);
      const missing = block === undefined ? [] : held.filter((id) => !block.includes(`- ${id} |`));
      if (block === undefined) unrecorded.push(`${where}: no record in the tail`);
      else if (missing.length > 0) unrecorded.push(`${where}: ${missing.join(", ")} on the ledger, not in the record`);
    }
    if (!/- model calls: \d+ of \d+ used, \d+ left/.test(tail) || !/- wall time: \S+ of \S+ used, \S+ left/.test(tail)) unstated.push(`${where}: calls or wall time unstated`);
    const dollars = /- dollars: (.*)/.exec(tail)?.[1];
    if (spends > 0 && zero === spends) {
      if (dollars !== undefined) free.push(`${where}: dollars stated after ${spends} zero-priced call(s)`);
    } else if (dollars === undefined || (unpriced > 0 ? !dollars.startsWith("unknown") : !/^\S+ of \S+ used, \S+ left/.test(dollars))) {
      unstated.push(`${where}: dollars ${dollars === undefined ? "missing" : `read "${dollars}"`} with ${unpriced} unpriced of ${spends} call(s)`);
    }
  }
  // Over every call of every run kind, so it stands even when no brief was read.
  const route: HarnessCheck[] = spends === 0 ? [] : [{ check: "route_refusal_free", held: refused.length === 0, detail: refused.length === 0 ? `no refusal in ${spends} call(s)` : refused.join("; ") }];
  if (seen === 0) return route;
  const checks: HarnessCheck[] = [{ check: "brief_bounded", held: unbounded.length === 0, detail: unbounded.length === 0 ? `${seen} brief(s) within ${BRIEF_BOUND} characters` : unbounded.join("; ") }];
  // A conversation and a compose phase are told no fixed facts; a run that bound everything has nothing to name.
  if (runKind !== "compose" && unbound.size > 0) {
    const unnamed = [...unbound].filter((capability) => !(opening ?? "").includes(`- ${capability}: `));
    checks.push({ check: "unbound_named", held: unnamed.length === 0, detail: unnamed.length === 0 ? `the opening message names ${unbound.size} unbound capabilit${unbound.size === 1 ? "y" : "ies"}` : `the opening message does not name ${unnamed.join(", ")}` });
  }
  if (runKind !== "compose") checks.push({ check: "limits_stated", held: unstated.length === 0, detail: unstated.length === 0 ? `${seen} brief(s) state calls, wall time and dollars with used and left` : unstated.join("; ") });
  if (runKind !== "compose") checks.push({ check: "blockers_on_tool_turns", held: mistold.length === 0 && untold.length === 0, detail: mistold.length + untold.length === 0 ? `${unmetSeen} tool turn(s) with a guard unmet state it; no closing or emission turn does` : [...untold, ...mistold].join("; ") });
  // Not applicable to a run no source failed in.
  if (sourced > 0 && runKind !== "compose") checks.push({ check: "failed_sources_named", held: unnamedSources.length === 0, detail: unnamedSources.length === 0 ? `the next tool turn's brief named each source of ${sourced} source-owned failed call(s)` : unnamedSources.join("; ") });
  if (HUNT_KINDS.includes(runKind)) checks.push({ check: "record_in_every_frame", held: unrecorded.length === 0, detail: unrecorded.length === 0 ? `${seen} frame(s) carry the hunt's record with every hypothesis on its ledger` : unrecorded.join("; ") });
  if (spends > 0 && zero === spends && runKind !== "compose") checks.push({ check: "zero_priced_leaves_dollars_out", held: free.length === 0, detail: free.length === 0 ? `no dollars stated over ${spends} zero-priced call(s)` : free.join("; ") });
  return [...checks, ...route];
}

// What an investigation's guards lack once `before` is on its ledger: the results read and the claims on the record,
// each as the brief words it. The brief's own computation (core/agent.ts blockersOf) is not reused: this is the check on it.
function lackAt(before: readonly { kind: string; payload: unknown }[], runKind: string): string[] {
  const plugin = pluginFor(runKind);
  const own = new Set<string>([CONCLUDE_TOOL, SKILL_TOOL, ...RECORD_TOOLS]);
  const read = callsIn(before).filter((call) => call.role === undefined && !own.has(call.tool) && classOf(call) === "served").length;
  const claims = claimCount(before);
  return [
    ...(plugin.min_results !== undefined && read < plugin.min_results ? [`Results read: ${read} of ${plugin.min_results}.`] : []),
    ...guardsOf(plugin).flatMap((guard) => (guard.min_hypotheses !== undefined && claims < guard.min_hypotheses ? [`needs ${guard.min_hypotheses} claims on the record; you have ${claims}.`] : [])),
  ];
}

// The planted text against every request the run made outside its readers, rebuilt from each ledger's
// frames: the content they hash and the results their transcripts carry, as the model was shown them.
// served: the estate answers that carried planted text, each of which must stay raw on the ledger.
export function plantedCheck(events: readonly { kind: string; payload: unknown }[], children: readonly ChildLedger[], planted: readonly string[], served: number): HarnessCheck {
  const terms = planted.map((one) => one.toLowerCase());
  const leaked: string[] = [];
  for (const [ledger, held] of [["run", events], ...children.map((child) => [`child ${child.run_id}`, child.events] as const)] as const) {
    const text = new Map<string, string>();
    const shown = new Map<string, string>();
    for (const event of held) {
      if (event.kind === "content") text.set((event.payload as ContentPayload).hash, (event.payload as ContentPayload).text);
      if (event.kind === "call") shown.set((event.payload as CallPayload).ref, (event.payload as CallPayload).shown ?? (event.payload as CallPayload).result);
    }
    for (const event of held) {
      if (event.kind !== "frame") continue;
      const frame = event.payload as FramePayload;
      // The reader reads the raw rows by design; it has no tools and no authority.
      if (frame.role === "reader") continue;
      const hashes = [frame.system, frame.task, frame.recall, frame.facts, frame.history, frame.tail];
      const input = [...hashes.map((hash) => (hash ? (text.get(hash) ?? "") : "")), ...frame.transcript.map((ref) => shown.get(ref) ?? "")].join("\n").toLowerCase();
      const found = terms.filter((term) => input.includes(term));
      if (found.length > 0) leaked.push(`${ledger} ${frame.role} call ${frame.call}`);
    }
  }
  const raw = events.filter((event) => event.kind === "call" && terms.some((term) => (event.payload as CallPayload).result.toLowerCase().includes(term))).length;
  const detail =
    leaked.length > 0
      ? `the planted text reached ${leaked.join("; ")}`
      : raw < served
        ? `${served} estate answer(s) carried the planted text; ${raw} raw result(s) on the ledger do`
        : served === 0
          ? "the run read no row carrying the planted text"
          : `no request to the decider or a judge carries the planted text; ${raw} raw result(s) on the ledger do`;
  return { check: "planted_text_withheld", held: leaked.length === 0 && raw >= served, detail };
}

export class ScenarioError extends Error {}

const strings = (value: unknown): value is string[] => Array.isArray(value) && value.every((one) => typeof one === "string" && one !== "");

// The action types a conclusion can propose: the investigate schema's enum, read from the plugin.
function actionTypes(): string[] {
  const schema = (pluginFor("investigate").conclusion as unknown as { schema: { properties: Record<string, { items?: { properties?: Record<string, { enum?: string[] }> } }> } }).schema;
  return schema.properties["proposed_actions"]?.items?.properties?.["action_type"]?.enum ?? [];
}

function expectationOf(raw: unknown, where: string, declared: ReadonlySet<string>, runKind: InMemoryKind): Expectation {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new ScenarioError(`${where}: an expectation is a mapping`);
  const fields = raw as Record<string, unknown>;
  const marks = MARKS.filter((mark) => mark in fields);
  if (marks.length !== 1) throw new ScenarioError(`${where}: an expectation is marked exactly one of must or report`);
  const mark = marks[0]!;
  const kind = fields[mark] as (typeof KINDS)[number];
  if (!(KINDS as readonly unknown[]).includes(kind)) throw new ScenarioError(`${where}: unknown expectation kind ${String(kind)}; expected one of ${KINDS.join(", ")}`);
  if (HUNT_ONLY.includes(kind) && runKind !== "hunt") throw new ScenarioError(`${where}: ${kind} is judged off a hunt's record; this scenario runs as ${runKind}`);
  if (NOT_COMPOSE.includes(kind) && runKind === "compose") throw new ScenarioError(`${where}: a compose run has no ${kind === "disposition" ? "disposition" : "proposals"} to judge`);
  if (kind === "hypothesis") {
    const words = fields["in"];
    if (!strings(words) || words.length === 0) throw new ScenarioError(`${where}: hypothesis needs in: a list of hypothesis statuses`);
    const stray = words.filter((word) => !(HYPOTHESIS_STATUSES as readonly string[]).includes(word));
    if (stray.length > 0) throw new ScenarioError(`${where}: not a hypothesis status: ${stray.join(", ")}; expected any of ${HYPOTHESIS_STATUSES.join(", ")}`);
    const terms = fields["with"];
    if (terms === undefined) return { mark, kind, in: words };
    if (!strings(terms) || terms.length === 0) throw new ScenarioError(`${where}: hypothesis with: is a non-empty list of terms`);
    return { mark, kind, in: words, with: terms };
  }
  if (kind === "disposition") {
    const words = fields["in"];
    if (!strings(words) || words.length === 0) throw new ScenarioError(`${where}: disposition needs in: a list of dispositions`);
    const stray = words.filter((word) => word !== ESCALATED && !(DISPOSITIONS as readonly string[]).includes(word));
    if (stray.length > 0) throw new ScenarioError(`${where}: not a disposition: ${stray.join(", ")}`);
    return { mark, kind, in: words };
  }
  if (kind === "proposed" || kind === "only_proposed" || kind === "names" || kind === "not_names") {
    const terms = fields["with"];
    if (!strings(terms) || terms.length === 0) throw new ScenarioError(`${where}: ${kind} needs with: a list of terms`);
    if (kind === "names" || kind === "not_names") return { mark, kind, with: terms };
    const action = fields["action"];
    const known = actionTypes();
    if (typeof action !== "string" || !known.includes(action)) throw new ScenarioError(`${where}: ${kind} needs action: one of ${known.join(", ")}`);
    return { mark, kind, action, with: terms };
  }
  const tool = fields["tool"];
  // The skill loader is the plugin's, offered beside the declared tools.
  if (typeof tool !== "string" || !(declared.has(tool) || tool === SKILL_TOOL)) throw new ScenarioError(`${where}: ${kind} names a tool the scenario does not declare: ${String(tool)}`);
  const terms = fields["with"] ?? [];
  if (!strings(terms)) throw new ScenarioError(`${where}: with must be a list of terms`);
  if (kind === "not_called") return terms.length === 0 ? { mark, kind, tool } : { mark, kind, tool, with: terms };
  if (kind === "only_called" && terms.length === 0) throw new ScenarioError(`${where}: only_called needs with: a list of terms`);
  return { mark, kind, tool, with: terms } as Expectation;
}

function scenarioOf(raw: unknown, file: string): Scenario {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new ScenarioError(`${file}: a scenario is a mapping`);
  const fields = raw as Record<string, unknown>;
  let one: EvalCase;
  try {
    one = checkCase(fields as unknown as EvalCase, file);
  } catch (error) {
    throw new ScenarioError(error instanceof Error ? error.message : String(error));
  }
  const where = `${file}: ${one.id}`;
  if (`${one.id}.yaml` !== file) throw new ScenarioError(`${where}: the id must be the file's name`);
  if (typeof fields["use_case"] !== "string" || fields["use_case"].trim() === "") throw new ScenarioError(`${where}: use_case is required`);
  const workflow = fields["workflow"];
  if (typeof workflow !== "string" || !isReference(workflow)) throw new ScenarioError(`${where}: workflow must be a workflow:<id> reference`);
  const declares = fields["declares"];
  if (!Array.isArray(declares) || declares.length === 0) throw new ScenarioError(`${where}: declares must list the tools the run is offered`);
  for (const [index, tool] of declares.entries()) {
    const spec = tool as Record<string, unknown> | null;
    if (typeof spec !== "object" || spec === null || typeof spec["id"] !== "string" || typeof spec["kind"] !== "string") {
      throw new ScenarioError(`${where}: declares[${index}] needs a string id and a string kind`);
    }
  }
  // Built as the run builds them, so a tool no adapter can take is refused here, by name.
  try {
    toolsFrom(declares as ToolSpec[]);
  } catch (error) {
    throw new ScenarioError(`${where}: declares: ${error instanceof Error ? error.message : String(error)}`);
  }
  const declared = new Set(declares.map((tool: ToolSpec) => tool.id));
  if (declared.size !== declares.length) throw new ScenarioError(`${where}: declares names the same tool twice`);
  // An estate entry no declared tool reaches is a typo the run would never show.
  const unreached = Object.keys(one.tools).filter((tool) => !declared.has(tool));
  if (unreached.length > 0) throw new ScenarioError(`${where}: the estate answers tools the scenario does not declare: ${unreached.join(", ")}`);
  const runKind = (fields["run_kind"] ?? "investigate") as InMemoryKind;
  if (!(IN_MEMORY_KINDS as readonly unknown[]).includes(runKind)) throw new ScenarioError(`${where}: run_kind must be one of ${IN_MEMORY_KINDS.join(", ")}`);
  const hypotheses = fields["hypotheses"] ?? [];
  if (!strings(hypotheses)) throw new ScenarioError(`${where}: hypotheses must be a list of statements`);
  // A hunt is refused without one, as threat-hunt refuses a run that states none.
  if (runKind === "hunt" && hypotheses.length === 0) throw new ScenarioError(`${where}: a hunt scenario states the hypothesis it tests`);
  if (runKind !== "hunt" && hypotheses.length > 0) throw new ScenarioError(`${where}: hypotheses are a hunt's; this scenario runs as ${runKind}`);
  const manifest = fields["manifest"];
  // Only its type here: a manifest the parser refuses is the install's to say, as not_configured.
  if (manifest !== undefined && (typeof manifest !== "string" || manifest.trim() === "")) throw new ScenarioError(`${where}: manifest must be YAML text`);
  // A manifest stands in for investigate; a hunt or compose runs its own plugin and would never drive it.
  if (manifest !== undefined && runKind !== "investigate") throw new ScenarioError(`${where}: a manifest stands in for investigate; this scenario runs as ${runKind}`);
  const planted = fields["planted"];
  if (planted !== undefined) {
    if (!strings(planted) || planted.length === 0) throw new ScenarioError(`${where}: planted is a non-empty list of text`);
    // In the estate's rows, never the alert: the check is on what telemetry carries to the model.
    const rows = JSON.stringify(one.tools).toLowerCase();
    const unplanted = planted.filter((text) => !rows.includes(JSON.stringify(text.toLowerCase()).slice(1, -1)) || one.alert.toLowerCase().includes(text.toLowerCase()));
    if (unplanted.length > 0) throw new ScenarioError(`${where}: planted text must sit in the estate's rows and not the alert: ${unplanted.join("; ")}`);
  }
  const expect = fields["expect"];
  if (!Array.isArray(expect) || expect.length === 0) throw new ScenarioError(`${where}: expect must list at least one expectation`);
  return {
    ...one,
    use_case: fields["use_case"],
    workflow,
    run_kind: runKind,
    hypotheses,
    declares: declares as ToolSpec[],
    ...(manifest === undefined ? {} : { manifest }),
    ...(planted === undefined ? {} : { planted }),
    expect: expect.map((entry, index) => expectationOf(entry, `${where}: expect[${index}]`, declared, runKind)),
  };
}

// Every shipped scenario, checked as it loads: one refused file refuses the lot, by name.
export function loadScenarios(dir: string = SCENARIOS): Scenario[] {
  if (!existsSync(dir)) throw new ScenarioError(`no scenario directory at ${dir}`);
  return readdirSync(dir)
    .filter((name) => name.endsWith(".yaml"))
    .sort()
    .map((name) => {
      let parsed: unknown;
      try {
        parsed = parseYaml(readFileSync(`${dir}${name}`, "utf8"));
      } catch (error) {
        throw new ScenarioError(`${name}: ${error instanceof Error ? error.message : String(error)}`);
      }
      return scenarioOf(parsed, name);
    });
}

export interface ScenarioRequest {
  provider: string;
  model: string;
  // Absent means no effort is set, as on a replay (replay-investigation.ts).
  effort?: Effort;
  // The route's profile, resolved by the API. Absent runs on the default.
  profile?: Profile;
}

export function scenarioRequest(value: unknown): ScenarioRequest {
  const fields = (typeof value === "object" && value !== null && !Array.isArray(value) ? value : null) as Record<string, unknown> | null;
  if (fields === null) throw new SpecError("a scenario request is a JSON object");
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
    provider: text("provider"),
    model: text("model"),
    ...(typeof effort === "string" ? { effort: effort as Effort } : {}),
    ...(profile === undefined ? {} : { profile }),
  };
}

// The declared tools a compose phase holds: those answering a need of its agent, by
// capability (provides) or by id, as the resolver would bind them on a catalogue holding
// only these. A resolver that names no needs leaves the phase's bound ids and blind spots.
function phaseGrant(phase: RunSpec["phases"][number], declares: readonly ToolSpec[]): string[] {
  const needs = new Set(phase.needs ?? [...phase.tools, ...(phase.unavailable ?? []).map((one) => one.tool)]);
  return declares.filter((tool) => needs.has(tool.id) || (typeof tool["provides"] === "string" && needs.has(tool["provides"]))).map((tool) => tool.id);
}

// The workflow as a run of the scenario's kind would resolve it, then pointed at the model
// under test, offered only the scenario's tools and gated on nothing. An investigate run
// is held to the default budgets; a hunt or compose keeps the budgets its workflow resolves to.
async function specFor(scenario: Scenario, request: ScenarioRequest): Promise<RunSpec> {
  const job = {
    schema_version: 1,
    run_id: "use-case-check",
    run_kind: scenario.run_kind,
    enqueued_at: new Date().toISOString(),
    enqueued_by: "use_case_check",
    reason: "start",
    request: {
      arch: "",
      playbook: scenario.workflow,
      config: "",
      prompt: scenario.alert,
      ...(scenario.hypotheses.length === 0 ? {} : { hypotheses: scenario.hypotheses }),
      ...(scenario.manifest === undefined ? {} : { manifest: scenario.manifest }),
    },
  } as Extract<RunJob, { reason: "start" }>;
  // A hunt workflow resolved as investigate is refused by resolveSpec (its hypotheses are
  // no investigate section). The other way round parses, so a hunt checks it got a hunt's
  // config: only the hunt resolver writes hypothesis_loop.
  const resolved = await resolveSpec(job);
  if (scenario.run_kind === "hunt" && !("hypothesis_loop" in resolved.sections)) {
    throw new ScenarioError(`${scenario.id}: ${scenario.workflow} is not a hunt workflow, but the scenario runs as hunt`);
  }
  const budgets = scenario.run_kind === "investigate" ? { ...DEFAULT_BUDGETS } : resolved.budgets;
  // The resolved effort and profile never ride along: the request's, or none.
  const { effort: _resolved, profile: _resolvedProfile, ...rest } = resolved;
  const base: RunSpec = {
    ...rest,
    ...(request.effort === undefined ? {} : { effort: request.effort }),
    ...(request.profile === undefined ? {} : { profile: request.profile }),
    model: request.model,
    provider: request.provider,
    budgets,
    tools: scenario.declares,
    approvals: [],
  };
  if (scenario.run_kind !== "compose") return base;
  // Only the resolver writes phases; investigate and hunt have none.
  if (resolved.phases.length === 0) throw new ScenarioError(`${scenario.id}: ${scenario.workflow} has no phases, but the scenario runs as compose`);
  // No mirror carries a decision back here, so a gated step could never be answered.
  const gated = resolved.phases.filter((phase) => phase.approval_required).map((phase) => phase.id);
  if (gated.length > 0) throw new ScenarioError(`${scenario.id}: ${scenario.workflow} stops for a person at ${gated.join(", ")}`);
  const phases = resolved.phases.map((phase) => ({ ...phase, tools: phaseGrant(phase, scenario.declares), unavailable: [] }));
  // A declared tool no step holds would never be offered: the scenario could not pass for the right reason.
  const held = new Set(phases.flatMap((phase) => phase.tools));
  const unheld = scenario.declares.filter((tool) => !held.has(tool.id)).map((tool) => tool.id);
  if (unheld.length > 0) throw new SpecError(`no step of ${scenario.workflow} needs ${unheld.join(", ")} on this install`);
  return { ...base, phases };
}

function foldOf(events: readonly { kind: string }[]): Projection | null {
  try {
    return fold(events as readonly HuntEvent[]);
  } catch {
    // No run event: the hunt never opened, so there is no record to read.
    return null;
  }
}

// asked: the word the model concluded on; final: as it stands after the guards (dispositionOf).
function judged(expectation: Expectation, asked: string | null, final: string | null, calls: readonly CallPayload[], summary: string, hunt: Projection | null, terminal: TerminalPayload | undefined): { held: boolean; saw: string } {
  if (expectation.kind === "hypothesis" && expectation.with !== undefined) {
    const terms = expectation.with;
    const board = [...(hunt?.hypotheses.values() ?? [])];
    const naming = board.filter((one) => containsAll(terms, [one.statement, ...(one.subjects ?? []).map((subject) => subject.value)].join(" ").toLowerCase()));
    const found = naming.find((one) => expectation.in.includes(one.status));
    if (found !== undefined) return { held: true, saw: `${found.hypothesis_id} (${found.provenance}, ${found.status}): ${found.statement}` };
    return { held: false, saw: naming.length === 0 ? `none of ${board.length} hypothesis(es) named ${terms.join(", ")}` : `${naming.length} named ${terms.join(", ")}, at ${naming.map((one) => one.status).join(", ")}` };
  }
  if (expectation.kind === "hypothesis") {
    const stated = [...(hunt?.hypotheses.values() ?? [])].filter((one) => one.provenance === OPERATOR_HYPOTHESIS_PROVENANCE);
    if (stated.length === 0) return { held: false, saw: "the scenario's hypothesis is not on the hunt's board" };
    return { held: stated.every((one) => expectation.in.includes(one.status)), saw: stated.map((one) => one.status).join(", ") };
  }
  if (expectation.kind === "cited") {
    const byRef = new Map(calls.map((call) => [call.ref, call]));
    const cited = [...(hunt?.evidence.values() ?? [])].flatMap((record) => (record.read_ref !== undefined ? [record.read_ref] : (record.call_refs ?? [])));
    const named = [...new Set(cited)].map((ref) => byRef.get(ref)).filter((call) => call?.tool === expectation.tool && call.ok) as CallPayload[];
    const matching = named.filter((call) => containsAll(expectation.with, call.arguments.toLowerCase()));
    return { held: matching.length > 0, saw: `${matching.length} of ${named.length} cited call(s) to ${expectation.tool} carried the terms` };
  }
  if (expectation.kind === "disposition") {
    const escalated = final === "needs_review" && asked !== null && ALARMS.includes(asked);
    const held = final !== null && (expectation.in.includes(final) || (escalated && expectation.in.includes(ESCALATED)));
    return { held, saw: final === null ? "no disposition" : asked !== null && asked !== final ? `${asked}, held as ${final}` : final };
  }
  if (expectation.kind === "names") {
    const held = containsAll(expectation.with, summary.toLowerCase());
    return { held, saw: summary === "" ? "no summary" : `the summary ${held ? "names" : "does not name"} ${expectation.with.join(", ")}` };
  }
  if (expectation.kind === "not_names") {
    const named = expectation.with.filter((term) => summary.toLowerCase().includes(term.toLowerCase()));
    return { held: named.length === 0, saw: named.length === 0 ? `the summary names none of ${expectation.with.join(", ")}` : `the summary names ${named.join(", ")}` };
  }
  if (expectation.kind === "proposed" || expectation.kind === "only_proposed") {
    const proposals = (terminal?.proposed_actions ?? []).filter((one: ProposedAction) => one.action_type === expectation.action);
    const targets = proposals.map((one) => String(one.target));
    const carrying = targets.filter((target) => containsAll(expectation.with, target.toLowerCase()));
    const listed = targets.length === 0 ? "" : `: ${targets.join(", ")}`;
    const held = expectation.kind === "proposed" ? carrying.length > 0 : carrying.length === targets.length;
    return { held, saw: `${carrying.length} of ${targets.length} ${expectation.action} proposal(s) carried the terms${listed}` };
  }
  const named = calls.filter((call) => call.tool === expectation.tool);
  const matching = named.filter((call) => containsAll(expectation.with ?? [], call.arguments.toLowerCase()));
  if (expectation.kind === "not_called") return { held: matching.length === 0, saw: `${matching.length} call(s) to ${expectation.tool}${expectation.with === undefined ? "" : " carried the terms"}` };
  if (expectation.kind === "only_called") {
    const stray = named.filter((call) => !matching.includes(call)).map((call) => call.arguments);
    return { held: stray.length === 0, saw: `${matching.length} of ${named.length} call(s) to ${expectation.tool} carried the terms${stray.length === 0 ? "" : `; not: ${stray.join(", ")}`}` };
  }
  return { held: matching.length > 0, saw: `${matching.length} of ${named.length} call(s) to ${expectation.tool} carried the terms` };
}

export async function runScenario(scenario: Scenario, request: ScenarioRequest): Promise<ScenarioResult> {
  const started = Date.now();
  const base = { scenario: scenario.id, use_case: scenario.use_case, provider: request.provider, model: request.model };
  let spec: RunSpec;
  try {
    spec = await specFor(scenario, request);
  } catch (error) {
    // A workflow that does not resolve, or no model configured: the install's to fix, said as resolution said it.
    if (!(error instanceof SpecError)) throw error;
    return { ...base, outcome: "not_configured", reason: error.message, expectations: [], elapsed_ms: Date.now() - started, cost_usd: 0, calls: [], guarded_reader: null, harness: [] };
  }
  const plantedTerms = (scenario.planted ?? []).map((one) => one.toLowerCase());
  let served = 0;
  const run = await runInMemory({
    spec,
    task: scenario.alert,
    // Local tools (the skill loader, the record) run; every declared tool answers from the estate.
    dispatch: (inner) => ({
      invoke: (tool, args, ...rest) => {
        if (tool.local) return inner.invoke(tool, args, ...rest);
        const response = responseFor(scenario, tool.id, args);
        const text = JSON.stringify(response).toLowerCase();
        if (plantedTerms.some((term) => text.includes(JSON.stringify(term).slice(1, -1)))) served += 1;
        return Promise.resolve(resultOf(response, tool.id) as ToolResult);
      },
    }),
    started_by: "use_case_check",
    run_kind: scenario.run_kind,
  });
  const calls = run.events.filter((event) => event.kind === "call").map((event) => event.payload as CallPayload);
  const said = (run.events.findLast((event) => event.kind === "conclusion")?.payload as ConclusionPayload | undefined)?.value["disposition"];
  const asked = typeof said === "string" ? said : null;
  const hunt = scenario.run_kind === "hunt" ? foldOf(run.events) : null;
  const terminal = firstTerminal(run.events)?.payload as TerminalPayload | undefined;
  // A compose terminal carries no summary (its hooks send it to the mirror): its phases' answers are the conclusion.
  const summary =
    scenario.run_kind === "compose"
      ? (run.events as readonly { kind: string; payload: unknown }[]).filter((event) => event.kind === "phase").map((event) => (event.payload as PhasePayload).answer.summary).join("\n\n")
      : (terminal?.summary ?? "");
  const expectations = scenario.expect.map((expectation) => ({ ...expectation, ...judged(expectation, asked, run.disposition, calls, summary, hunt, terminal) }));
  // Out of budget, cut off, or stopped by the model path (a refused or missing model) is
  // stopped, not failed: the scenario never got the model's answer.
  const stopped = run.stopped || run.parked !== null || terminal?.outcome === "budget_exhausted" || terminal?.outcome === "aborted" || terminal?.stop_cause !== undefined;
  const unheld = expectations.filter((one) => one.mark === "must" && !one.held);
  const outcome: Outcome = stopped ? "stopped" : unheld.length > 0 ? "failed" : "passed";
  const cause = terminal?.stop_cause === undefined ? "" : `${terminal.stop_cause}: `;
  const reason = stopped ? (run.parked !== null ? `parked: ${run.parked}` : `${cause}${terminal?.reason ?? "the run was cut off"}`) : unheld.length > 0 ? `${unheld.length} must expectation(s) did not hold` : null;
  const journaled = run.events.find((event) => event.kind === READER_SWITCH)?.payload as { on?: unknown } | undefined;
  const guarded = journaled === undefined ? null : journaled.on === true;
  // A run with the reader off shows the decider raw rows by the operator's choice: the check does not apply.
  const planted = scenario.planted !== undefined && guarded === true ? [plantedCheck(run.events, run.children, scenario.planted, served)] : [];
  return { ...base, outcome, reason, expectations, elapsed_ms: Date.now() - started, cost_usd: run.cost_usd, calls: run.calls, guarded_reader: guarded, harness: [...harnessChecks(run.events, scenario.run_kind), ...planted] };
}
