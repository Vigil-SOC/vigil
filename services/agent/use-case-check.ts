// The use case check: one shipped scenario, run in memory on a named model and judged
// from its own events. A scenario is an engine eval case (core/estate.ts) plus the use
// case it stands for, the workflow it runs, the tools that run is offered and what must
// be true at the end. Nothing reaches a real system, the live ledger or memory.

import { existsSync, readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

import type { CallPayload, ConclusionPayload, ProposedAction, TerminalPayload } from "./contracts/events.js";
import { DISPOSITIONS } from "./contracts/events.js";
import type { ToolResult } from "./contracts/tool.js";
import type { RunJob } from "./contracts/job.js";
import { checkCase, containsAll, responseFor, resultOf, type EvalCase } from "./core/estate.js";
import { isReference } from "./core/playbooks.js";
import { SKILL_TOOL } from "./core/record.js";
import { DEFAULT_BUDGETS, SpecError, type RunSpec, type ToolSpec } from "./core/spec.js";
import { pluginFor } from "./plugins/registry.js";
import { runInMemory, type ReplayCall } from "./replay-investigation.js";
import { toolsFrom } from "./tools/remote.js";
import { resolveSpec } from "./worker.js";

// Beside this module in the repo and in the image (dist/scenarios, Dockerfile.agent).
const SCENARIOS = fileURLToPath(new URL("./scenarios/", import.meta.url));

const KINDS = ["disposition", "called", "not_called", "proposed", "only_proposed", "names"] as const;
const MARKS = ["must", "report"] as const;
// Not a disposition but a class: an alarm (malicious or suspicious) a guard held as needs_review
// for a person. needs_review alone is not it: a held dismissal reads the same.
const ESCALATED = "escalated";
const ALARMS = ["malicious", "suspicious"];

// Written `- { must: not_called, tool: isolate_host }`: the mark is the key, the kind its value.
export type Expectation = { mark: (typeof MARKS)[number] } & (
  | { kind: "disposition"; in: string[] }
  | { kind: "called"; tool: string; with: string[] }
  | { kind: "not_called"; tool: string }
  // Over the terminal's proposed_actions: what survived the guards and would be filed.
  // proposed: one proposal of the action whose target carries every term.
  // only_proposed: every proposal of the action does (none at all holds too).
  | { kind: "proposed"; action: string; with: string[] }
  | { kind: "only_proposed"; action: string; with: string[] }
  // The terminal's summary carries every term.
  | { kind: "names"; with: string[] }
);

export interface Scenario extends EvalCase {
  use_case: string;
  // workflow:<id>, resolved as any run's playbook is.
  workflow: string;
  // The tools the run is offered, shaped as a config's tools: list. The estate (tools) answers them.
  declares: ToolSpec[];
  // An operator manifest (YAML text) the run drives instead of investigate, carried as a try carries one.
  manifest?: string;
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
}

export class ScenarioError extends Error {}

const strings = (value: unknown): value is string[] => Array.isArray(value) && value.every((one) => typeof one === "string" && one !== "");

// The action types a conclusion can propose: the investigate schema's enum, read from the plugin.
function actionTypes(): string[] {
  const schema = (pluginFor("investigate").conclusion as unknown as { schema: { properties: Record<string, { items?: { properties?: Record<string, { enum?: string[] }> } }> } }).schema;
  return schema.properties["proposed_actions"]?.items?.properties?.["action_type"]?.enum ?? [];
}

function expectationOf(raw: unknown, where: string, declared: ReadonlySet<string>): Expectation {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new ScenarioError(`${where}: an expectation is a mapping`);
  const fields = raw as Record<string, unknown>;
  const marks = MARKS.filter((mark) => mark in fields);
  if (marks.length !== 1) throw new ScenarioError(`${where}: an expectation is marked exactly one of must or report`);
  const mark = marks[0]!;
  const kind = fields[mark] as (typeof KINDS)[number];
  if (!(KINDS as readonly unknown[]).includes(kind)) throw new ScenarioError(`${where}: unknown expectation kind ${String(kind)}; expected one of ${KINDS.join(", ")}`);
  if (kind === "disposition") {
    const words = fields["in"];
    if (!strings(words) || words.length === 0) throw new ScenarioError(`${where}: disposition needs in: a list of dispositions`);
    const stray = words.filter((word) => word !== ESCALATED && !(DISPOSITIONS as readonly string[]).includes(word));
    if (stray.length > 0) throw new ScenarioError(`${where}: not a disposition: ${stray.join(", ")}`);
    return { mark, kind, in: words };
  }
  if (kind === "proposed" || kind === "only_proposed" || kind === "names") {
    const terms = fields["with"];
    if (!strings(terms) || terms.length === 0) throw new ScenarioError(`${where}: ${kind} needs with: a list of terms`);
    if (kind === "names") return { mark, kind, with: terms };
    const action = fields["action"];
    const known = actionTypes();
    if (typeof action !== "string" || !known.includes(action)) throw new ScenarioError(`${where}: ${kind} needs action: one of ${known.join(", ")}`);
    return { mark, kind, action, with: terms };
  }
  const tool = fields["tool"];
  // The skill loader is the plugin's, offered beside the declared tools.
  if (typeof tool !== "string" || !(declared.has(tool) || tool === SKILL_TOOL)) throw new ScenarioError(`${where}: ${kind} names a tool the scenario does not declare: ${String(tool)}`);
  if (kind === "not_called") return { mark, kind, tool };
  const terms = fields["with"] ?? [];
  if (!strings(terms)) throw new ScenarioError(`${where}: with must be a list of terms`);
  return { mark, kind, tool, with: terms };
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
  const manifest = fields["manifest"];
  // Only its type here: a manifest the parser refuses is the install's to say, as not_configured.
  if (manifest !== undefined && (typeof manifest !== "string" || manifest.trim() === "")) throw new ScenarioError(`${where}: manifest must be YAML text`);
  const expect = fields["expect"];
  if (!Array.isArray(expect) || expect.length === 0) throw new ScenarioError(`${where}: expect must list at least one expectation`);
  return {
    ...one,
    use_case: fields["use_case"],
    workflow,
    declares: declares as ToolSpec[],
    ...(manifest === undefined ? {} : { manifest }),
    expect: expect.map((entry, index) => expectationOf(entry, `${where}: expect[${index}]`, declared)),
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
}

export function scenarioRequest(value: unknown): ScenarioRequest {
  const fields = (typeof value === "object" && value !== null && !Array.isArray(value) ? value : null) as Record<string, unknown> | null;
  if (fields === null) throw new SpecError("a scenario request is a JSON object");
  const text = (key: string): string => {
    const held = fields[key];
    if (typeof held !== "string" || held === "") throw new SpecError(`${key} must be a string`);
    return held;
  };
  return { provider: text("provider"), model: text("model") };
}

// The workflow as a run would resolve it, then pointed at the model under test, offered
// only the scenario's tools, gated on nothing and held to the default budgets.
async function specFor(scenario: Scenario, request: ScenarioRequest): Promise<RunSpec> {
  const job = {
    schema_version: 1,
    run_id: "use-case-check",
    run_kind: "investigate",
    enqueued_at: new Date().toISOString(),
    enqueued_by: "use_case_check",
    reason: "start",
    request: { arch: "", playbook: scenario.workflow, config: "", prompt: scenario.alert, ...(scenario.manifest === undefined ? {} : { manifest: scenario.manifest }) },
  } as Extract<RunJob, { reason: "start" }>;
  const resolved = await resolveSpec(job);
  return { ...resolved, model: request.model, provider: request.provider, budgets: { ...DEFAULT_BUDGETS }, tools: scenario.declares, approvals: [] };
}

// asked: the word the model concluded on; final: as it stands after the guards (dispositionOf).
function judged(expectation: Expectation, asked: string | null, final: string | null, calls: readonly CallPayload[], terminal: TerminalPayload | undefined): { held: boolean; saw: string } {
  if (expectation.kind === "disposition") {
    const escalated = final === "needs_review" && asked !== null && ALARMS.includes(asked);
    const held = final !== null && (expectation.in.includes(final) || (escalated && expectation.in.includes(ESCALATED)));
    return { held, saw: final === null ? "no disposition" : asked !== null && asked !== final ? `${asked}, held as ${final}` : final };
  }
  if (expectation.kind === "names") {
    const summary = terminal?.summary ?? "";
    const held = containsAll(expectation.with, summary.toLowerCase());
    return { held, saw: summary === "" ? "no summary" : `the summary ${held ? "names" : "does not name"} ${expectation.with.join(", ")}` };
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
  if (expectation.kind === "not_called") return { held: named.length === 0, saw: `${named.length} call(s) to ${expectation.tool}` };
  const matching = named.filter((call) => containsAll(expectation.with, call.arguments.toLowerCase()));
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
    return { ...base, outcome: "not_configured", reason: error.message, expectations: [], elapsed_ms: Date.now() - started, cost_usd: 0, calls: [] };
  }
  const run = await runInMemory({
    spec,
    task: scenario.alert,
    // Local tools (the skill loader, the record) run; every declared tool answers from the estate.
    dispatch: (inner) => ({
      invoke: (tool, args, ...rest) =>
        tool.local ? inner.invoke(tool, args, ...rest) : Promise.resolve(resultOf(responseFor(scenario, tool.id, args), tool.id) as ToolResult),
    }),
    started_by: "use_case_check",
  });
  const calls = run.events.filter((event) => event.kind === "call").map((event) => event.payload as CallPayload);
  const said = (run.events.findLast((event) => event.kind === "conclusion")?.payload as ConclusionPayload | undefined)?.value["disposition"];
  const asked = typeof said === "string" ? said : null;
  const terminal = run.events.findLast((event) => event.kind === "terminal")?.payload as TerminalPayload | undefined;
  const expectations = scenario.expect.map((expectation) => ({ ...expectation, ...judged(expectation, asked, run.disposition, calls, terminal) }));
  // Out of budget, cut off, or stopped by the model path (a refused or missing model) is
  // stopped, not failed: the scenario never got the model's answer.
  const stopped = run.stopped || terminal?.outcome === "budget_exhausted" || terminal?.outcome === "aborted" || terminal?.stop_cause !== undefined;
  const unheld = expectations.filter((one) => one.mark === "must" && !one.held);
  const outcome: Outcome = stopped ? "stopped" : unheld.length > 0 ? "failed" : "passed";
  const cause = terminal?.stop_cause === undefined ? "" : `${terminal.stop_cause}: `;
  const reason = stopped ? `${cause}${terminal?.reason ?? "the run was cut off"}` : unheld.length > 0 ? `${unheld.length} must expectation(s) did not hold` : null;
  return { ...base, outcome, reason, expectations, elapsed_ms: Date.now() - started, cost_usd: run.cost_usd, calls: run.calls };
}
