import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { DEFAULT_PARK_MS, type BudgetLimits } from "../contracts/budget.js";

export class SpecError extends Error {}

export const EFFORTS = ["low", "medium", "high", "xhigh", "max"] as const;
export type Effort = (typeof EFFORTS)[number];

// One kind of request shape in a route's effective profile: its value and the layer
// (site, shipped or default) it came from. Only Python matches routes; the agent reads values.
export interface ProfileShape {
  value: unknown;
  layer: string;
  claim?: string;
}
export type Profile = Readonly<Record<string, ProfileShape>>;

export function parseProfile(raw: unknown): Profile | undefined {
  if (raw === undefined || raw === null) return undefined;
  const kinds = asRecord(raw, "profile");
  for (const [kind, shape] of Object.entries(kinds)) {
    const held = asRecord(shape, `profile.${kind}`);
    if (!("value" in held) || typeof held["layer"] !== "string") throw new SpecError(`profile.${kind} needs a value and a layer`);
  }
  return kinds as Profile;
}

// What a run that counts iterations may spend on each: agent turns, and model calls
// as a backstop on a turn running away. Scaled by however many iterations a run asks for.
export interface Allowance {
  turns_per_iteration: number;
  calls_per_iteration: number;
}

// Opaque counts: what a window means belongs to whoever folds the ledger, and the
// harness would have to know a domain to check any of them.
export type Counts = Readonly<Record<string, number>>;

// One role: what it is told, what shape it must answer in, what it may call.
export interface RoleSpec {
  prompt: string;
  description: string;
  // null for a role declared `output_schema: prose`. A missing key stays the error
  // it was, so a typo cannot quietly turn a role conversational.
  output_schema: Record<string, unknown> | null;
  tools: string[];
  // What the role needs, rather than what this deployment happens to call it. An
  // arch is versioned and shared, so it names a capability and the config binds it.
  needs: string[];
}

export const PROSE = "prose";

// Both optional: an arch whose order is authored elsewhere has nothing for a lead
// to decide, and one that proves nothing has no null for a critic to argue.
export interface Roles {
  lead?: RoleSpec;
  critic?: RoleSpec;
}

// The shape of a loop, operator-authored and never uploaded.
export interface ArchSpec {
  name: string;
  roles: Roles;
  digest: Counts;
  allowance?: Allowance;
  // The shape one recorded finding takes. Narrowed to the playbook's vocabulary at assembly.
  finding?: Record<string, unknown>;
}

// One authored step: which agent runs it, what it is told, and whether it stops
// for a human first. Order is the list's, so an agent may appear more than once.
export interface PhaseSpec {
  id: string;
  agent: string;
  name: string;
  instructions: string;
  approval_required: boolean;
  // Authored: what this step may call, narrowed from what its agent holds.
  tools: string[];
  // Resolved, not authored: tools the playbook named that this deployment lacks,
  // dropped from `tools` and journalled by the run as blind spots.
  unavailable?: { tool: string; reason: string }[];
  // Resolved, not authored: the agent's needs as capabilities, whatever this deployment
  // binds them to. Only the use case check reads them, to grant its declared tools.
  needs?: string[];
  // Resolved, not authored: an agent's own prompt is rendered at run start, so a
  // file leaves this empty and whoever resolves the reference fills it.
  prompt: string;
  // Resolved, not authored: the read calls made before the agent's first model call,
  // from the workflow.procedures row in force when the run started. Absent: none.
  procedure?: { calls: ProcedureCall[] };
}

// One declared read. With a kind, one argument holds "{value}", filled from the run's
// single opening key of that kind; every other argument is a constant.
export interface ProcedureCall {
  tool: string;
  kind: string | null;
  args: Record<string, unknown>;
}

// The uploadable layer: the scenario, and what an analyst should know. No schemas.
// It is also the registry for it — the catalog reads these fields, never restates them.
export interface Playbook {
  sections: Record<string, unknown>;
  name: string;
  description: string;
  use_case: string;
  trigger_examples: string[];
  objectives: string[];
  scope: Record<string, unknown>;
  directives: Record<string, string>;
  // Ordered, unlike directives: a Record keyed by role cannot say one role runs,
  // then a second, then the first again with something else to do.
  phases: PhaseSpec[];
  narrative: string;
}

export interface ToolSpec {
  id: string;
  kind: string;
  [key: string]: unknown;
}

export interface Runtime {
  max_turns: number;
  result_cap: number;
  recall_limit: number;
}

// Deployment: where this points, what it may spend, what it may call, which calls
// stop for a human, and the numbers a workflow measures itself against.
export interface Config {
  sections: Record<string, unknown>;
  model: string;
  // Which upstream serves `model`, when the caller knows. The gateway routes a
  // bare name to whichever provider claims it first, which is a coin flip on a
  // deployment holding two that both offer "gemini-2.5-flash". Optional because
  // a single-provider deployment has nothing to disambiguate.
  provider?: string;
  // Reasoning effort for `model`, from the model assignment's settings. Absent
  // leaves the model's own default.
  effort?: Effort;
  // The model assignment's fallback route ("<provider>/<model>"), sent to the gateway as
  // its request-level fallback. Absent: a failed call fails, as before.
  fallback?: string;
  // The route's request shapes, resolved by the API (core/llm/target.py). Absent, from an
  // older API, runs on the default and is journaled as not recorded.
  profile?: Profile;
  // The model's context window in tokens, when the gateway catalogue knows it.
  // Absent means unknown; it only ever lowers how much history a request carries.
  context_window?: number;
  // The deployment's operator instructions (Settings), read once when the run's
  // config was resolved. Journaled with the spec, so a resume and a replay see
  // what the run saw. They shape what the model writes; nothing here reads them
  // for grants, approvals or the autonomy ceiling.
  instructions?: string;
  budgets: BudgetLimits;
  runtime: Runtime;
  tools: ToolSpec[];
  approvals: string[];
  thresholds: Counts;
}

export interface RunSpec extends Config, Omit<Playbook, "directives"> {
  // Whatever the workflow declared it owns, untouched. The harness never reads it.
  sections: Record<string, unknown>;
  arch: string;
  roles: Roles;
  digest: Counts;
  // Absent on a plugin that counts no iterations, and on a ledger journaled before
  // either was stated; whoever reads them supplies its own.
  allowance?: Allowance;
  finding?: Record<string, unknown>;
  // The job's, not a file's: the playbook says what this kind of run does and
  // this says which one. Journalled with the spec, so a resume still knows.
  prompt: string;
  // The playbook's per-role prose, as written: folded into an arch role's prompt, read
  // here by a plugin's agent. Optional, as a ledger journaled before it has none.
  directives?: Record<string, string>;
}

export const DEFAULT_BUDGETS: BudgetLimits = {
  max_calls: 12,
  max_cost_usd: 5,
  max_wall_ms: 1_800_000,
  max_park_ms: DEFAULT_PARK_MS,
};
export const DEFAULT_RUNTIME: Runtime = { max_turns: 8, result_cap: 20_000, recall_limit: 3 };

// Disjoint by design: a key in the wrong file is a load error rather than a silent
// default, and there is no precedence chain to reason about.
const LAYERS = {
  arch: ["name", "roles", "digest", "allowance", "finding"],
  playbook: [
    "name",
    "description",
    "use_case",
    "trigger_examples",
    "objectives",
    "scope",
    "directives",
    "phases",
    "narrative",
  ],
  config: ["model", "provider", "effort", "fallback", "profile", "context_window", "instructions", "budgets", "runtime", "tools", "approvals", "thresholds"],
} as const;

export type Layer = keyof typeof LAYERS;

// Sections a workflow owns, declared by its registry entry. The loader accepts
// them and validates nothing: what they mean is the workflow's, not the harness's.
export type Owned = Partial<Record<Layer, readonly string[]>>;

const NONE: Owned = {};

function allowed(layer: Layer, owned: Owned): readonly string[] {
  return [...LAYERS[layer], ...(owned[layer] ?? [])];
}

function asRecord(value: unknown, what: string): Record<string, unknown> {
  if (value === null || value === undefined) return {};
  if (typeof value !== "object" || Array.isArray(value)) throw new SpecError(`${what} must be a mapping`);
  return value as Record<string, unknown>;
}

function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function strings(value: unknown, field: string): string[] {
  if (value === undefined || value === null) return [];
  if (typeof value === "string") return [value];
  if (!Array.isArray(value)) throw new SpecError(`${field} must be a string or a list of strings`);
  return value.map(String);
}

// One merge for every block that is a fixed key set over defaults, so an unknown
// key is refused in the same shape wherever it appears.
function merge<T extends object>(raw: unknown, defaults: T, what: string): T {
  const record = asRecord(raw, what);
  const stray = Object.keys(record).filter((key) => !(key in defaults));
  if (stray.length > 0) {
    throw new SpecError(
      `unknown ${what} key(s): ${stray.sort().join(", ")}; expected any of ${Object.keys(defaults).sort().join(", ")}`,
    );
  }
  return { ...defaults, ...record };
}

function counts(raw: unknown, what: string): Counts {
  const record = asRecord(raw, what);
  for (const [field, value] of Object.entries(record)) {
    if (!Number.isInteger(value) || (value as number) < 0) {
      throw new SpecError(`${what}.${field} must be a non-negative integer, got ${String(value)}`);
    }
  }
  return record as Counts;
}

function positive<T extends object>(block: T, what: string): T {
  for (const [field, value] of Object.entries(block)) {
    if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
      throw new SpecError(`${what}.${field} must be a positive number, got ${String(value)}`);
    }
  }
  return block;
}

// Where a parse failed, never what was there: the yaml package's message quotes
// the offending source line, and a run's error is readable by any signed-in user.
function position(error: unknown): string {
  const at = (error as { linePos?: { line: number; col: number }[] }).linePos?.[0];
  return at === undefined ? "" : ` at line ${at.line}, column ${at.col}`;
}

function parseYaml(text: string): unknown {
  try {
    return parse(text);
  } catch (error) {
    throw new SpecError(`not valid YAML${position(error)}`);
  }
}

function splitFrontMatter(text: string): [Record<string, unknown>, string] {
  const trimmed = text.trimStart();
  if (!trimmed.startsWith("---")) return [asRecord(parseYaml(text), "document"), ""];

  const parts = trimmed.split("---");
  if (parts.length < 3) throw new SpecError("unterminated YAML front matter (expected a closing ---)");
  return [asRecord(parseYaml(parts[1] ?? ""), "front matter"), parts.slice(2).join("---").trim()];
}

// Names the file a stray key belongs in: the three layers are disjoint, so a
// misplaced budgets is a typo with an address, not an unknown key.
function placed(key: string, layer: Layer, owned: Owned): string {
  const owner = (Object.keys(LAYERS) as Layer[]).find((other) => allowed(other, owned).includes(key));
  if (owner !== undefined) return `${key} belongs in the ${owner} file, not the ${layer} file`;
  return `${key} belongs in no file; a ${layer} file takes any of ${[...allowed(layer, owned)].sort().join(", ")}`;
}

// One reader for all three layers. A misplaced budgets would otherwise hand an
// autonomous run the default budget without saying so.
function read(text: string, layer: Layer, owned: Owned = NONE): [Record<string, unknown>, string] {
  const [front, body] = splitFrontMatter(text);
  const stray = Object.keys(front).filter((key) => !allowed(layer, owned).includes(key));
  if (stray.length > 0) throw new SpecError(stray.sort().map((key) => placed(key, layer, owned)).join("; "));
  return [front, body];
}

function load<T>(path: string, parse: (text: string) => T, layer: Layer): T {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") throw new SpecError(`no such ${layer} file: ${path}`);
    throw new SpecError(`unreadable ${layer} file ${path}: ${(error as Error).message}`);
  }
  try {
    return parse(text);
  } catch (error) {
    if (error instanceof SpecError) throw new SpecError(`${path}: ${error.message}`);
    throw new SpecError(`invalid ${layer} file ${path}${position(error)}`);
  }
}

function parseAllowance(raw: unknown): Allowance | undefined {
  if (raw === undefined || raw === null) return undefined;
  const allowance = merge(raw, { turns_per_iteration: 0, calls_per_iteration: 0 }, "allowance");
  for (const [field, value] of Object.entries(allowance)) {
    if (!Number.isInteger(value) || value < 1) throw new SpecError(`allowance.${field} must be a positive integer, got ${String(value)}`);
  }
  return allowance;
}

// An arch may drop an action its pipeline has no use for, but one no workflow
// handles is a dead end the lead would keep choosing.
function assertVocabulary(schema: Record<string, unknown>, handled: readonly string[]): void {
  const properties = asRecord(schema["properties"], "roles.lead.output_schema.properties");
  const declared = asRecord(properties["action"], "roles.lead.output_schema.properties.action")["enum"];
  if (!Array.isArray(declared) || declared.length === 0) {
    throw new SpecError("roles.lead.output_schema needs a non-empty action enum");
  }
  const invented = declared.map(String).filter((action) => !handled.includes(action));
  if (invented.length > 0) {
    throw new SpecError(`roles.lead declares action(s) no workflow handles: ${invented.sort().join(", ")}`);
  }
}

function parseRole(raw: unknown, name: string): RoleSpec {
  const record = asRecord(raw, `roles.${name}`);
  // Both optional: a role the kernel only grants tools to has no prompt of its own,
  // and one with no output_schema answers in prose.
  const prompt = str(record["prompt"]);
  const declared = record["output_schema"] ?? PROSE;

  return {
    prompt,
    description: str(record["description"]),
    output_schema: declared === PROSE ? null : asRecord(declared, `roles.${name}.output_schema`),
    tools: strings(record["tools"], `roles.${name}.tools`),
    needs: strings(record["needs"], `roles.${name}.needs`),
  };
}

const ROLE_GROUPS = ["lead", "critic"];

function parseRoles(raw: unknown, handled: readonly string[]): Roles {
  const record = asRecord(raw, "roles");
  const stray = Object.keys(record).filter((key) => !ROLE_GROUPS.includes(key));
  if (stray.length > 0) {
    throw new SpecError(`unknown role group(s): ${stray.sort().join(", ")}; expected any of ${[...ROLE_GROUPS].sort().join(", ")}`);
  }

  const roles: Roles = {};
  // No lead is a declaration that the order is authored elsewhere, so there is no
  // vocabulary to check: a workflow that sequences its own phases decides nothing.
  if (record["lead"] !== undefined) {
    const lead = parseRole(record["lead"], "lead");
    // A conversational lead chooses nothing, so there is no vocabulary to check.
    if (lead.output_schema !== null) assertVocabulary(lead.output_schema, handled);
    roles.lead = lead;
  }
  if (record["critic"] !== undefined) roles.critic = parseRole(record["critic"], "critic");
  return roles;
}

// The arch layer is a plugin's plugin.yaml (roles, digest, allowance, finding), named by its
// id; the rest is the plugin registry's. A file with no id is a bare arch, held to the arch keys.
export function parseArch(text: string, handled: readonly string[]): ArchSpec {
  const parsed = asRecord(parseYaml(text), "document");
  const [front] =
    typeof parsed["id"] === "string"
      ? [{ name: parsed["id"], roles: parsed["roles"], digest: parsed["digest"], allowance: parsed["allowance"], finding: parsed["finding"] }]
      : read(text, "arch");
  const allowance = parseAllowance(front["allowance"]);
  return {
    name: str(front["name"]) || "unnamed",
    roles: parseRoles(front["roles"], handled),
    digest: counts(front["digest"], "digest"),
    ...(allowance === undefined ? {} : { allowance }),
    ...(front["finding"] === undefined ? {} : { finding: asRecord(front["finding"], "finding") }),
  };
}

// Ids are the playbook's, not generated: a resumed run finds its place by phase
// id, so one that changed between enqueue and resume would restart the wrong step.
function parsePhases(raw: unknown): PhaseSpec[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) throw new SpecError("phases must be a list");

  const seen = new Set<string>();
  return raw.map((entry, index) => {
    const phase = asRecord(entry, `phases[${index}]`);
    const id = str(phase["id"]).trim() || `phase-${index + 1}`;
    const agent = str(phase["agent"]).trim();
    if (agent === "") throw new SpecError(`phases[${index}] needs an agent`);
    if (seen.has(id)) throw new SpecError(`phases declares the id ${id} twice; ids address a step, so they cannot repeat`);
    seen.add(id);
    const unavailable = parseUnavailable(phase["unavailable"], index);
    const needs = strings(phase["needs"], `phases[${index}].needs`);
    const procedure = parseProcedure(phase["procedure"], index);
    return {
      id,
      agent,
      name: str(phase["name"]).trim() || id,
      instructions: str(phase["instructions"]),
      approval_required: phase["approval_required"] === true,
      prompt: str(phase["prompt"]),
      tools: strings(phase["tools"], `phases[${index}].tools`),
      ...(unavailable.length === 0 ? {} : { unavailable }),
      ...(needs.length === 0 ? {} : { needs }),
      ...(procedure.length === 0 ? {} : { procedure: { calls: procedure } }),
    };
  });
}

function parseProcedure(raw: unknown, index: number): ProcedureCall[] {
  if (raw === undefined || raw === null) return [];
  const calls = asRecord(raw, `phases[${index}].procedure`)["calls"];
  if (!Array.isArray(calls)) throw new SpecError(`phases[${index}].procedure.calls must be a list`);
  return calls.map((entry) => {
    const one = asRecord(entry, `phases[${index}].procedure.calls`);
    return { tool: str(one["tool"]), kind: typeof one["kind"] === "string" ? one["kind"] : null, args: asRecord(one["args"], `phases[${index}].procedure.calls.args`) };
  });
}

function parseUnavailable(raw: unknown, index: number): { tool: string; reason: string }[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) throw new SpecError(`phases[${index}].unavailable must be a list`);
  return raw.map((entry) => {
    const one = asRecord(entry, `phases[${index}].unavailable`);
    return { tool: str(one["tool"]), reason: str(one["reason"]) };
  });
}

// Role names are checked against the arch's registry in applyDirectives, not
// here: a playbook is read without knowing which arch it will run under.
export function parsePlaybook(text: string, owned: Owned = NONE): Playbook {
  const [front, body] = read(text, "playbook", owned);
  const sections = Object.fromEntries((owned["playbook"] ?? []).filter((key) => key in front).map((key) => [key, front[key]]));
  const directives = asRecord(front["directives"], "directives");
  return {
    sections,
    name: str(front["name"]),
    description: str(front["description"]),
    use_case: str(front["use_case"]),
    trigger_examples: strings(front["trigger_examples"], "trigger_examples"),
    objectives: strings(front["objectives"], "objectives"),
    scope: asRecord(front["scope"], "scope"),
    directives: Object.fromEntries(Object.entries(directives).map(([role, value]) => [role, String(value)])),
    phases: parsePhases(front["phases"]),
    narrative: body || str(front["narrative"]),
  };
}

function parseTools(raw: unknown): ToolSpec[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) throw new SpecError("tools must be a list");
  return raw.map((entry, index) => {
    const tool = asRecord(entry, `tools[${index}]`);
    if (typeof tool["id"] !== "string" || typeof tool["kind"] !== "string") {
      throw new SpecError(`tools[${index}] needs a string id and a string kind`);
    }
    return tool as ToolSpec;
  });
}

export function parseConfig(text: string, owned: Owned = NONE): Config {
  const [front] = read(text, "config", owned);
  const sections = Object.fromEntries((owned["config"] ?? []).filter((key) => key in front).map((key) => [key, front[key]]));
  const model = str(front["model"]);
  if (model.trim() === "") throw new SpecError("config needs a model: a deployment that names none bills nothing and answers nothing");
  const provider = front["provider"] === undefined ? undefined : str(front["provider"]).trim() || undefined;
  const fallback = front["fallback"] === undefined ? undefined : str(front["fallback"]).trim() || undefined;

  const effort = front["effort"] === undefined ? undefined : str(front["effort"]).trim().toLowerCase();
  if (effort !== undefined && !(EFFORTS as readonly string[]).includes(effort)) {
    throw new SpecError(`effort must be one of ${EFFORTS.join(", ")}`);
  }

  const profile = parseProfile(front["profile"]);

  const window = front["context_window"];
  if (window !== undefined && (typeof window !== "number" || !Number.isInteger(window) || window < 0)) {
    throw new SpecError("context_window must be a non-negative integer");
  }

  const said = front["instructions"];
  if (said !== undefined && said !== null && typeof said !== "string") throw new SpecError("instructions must be a string");
  const instructions = typeof said === "string" ? said.trim() : "";

  const tools = parseTools(front["tools"]);
  const declared = new Set(tools.map((tool) => tool.id));
  if (declared.size !== tools.length) throw new SpecError("tools declares the same id twice");

  const approvals = strings(front["approvals"], "approvals");
  const ungranted = approvals.filter((id) => !declared.has(id));
  if (ungranted.length > 0) throw new SpecError(`approvals name tool(s) this config does not declare: ${ungranted.sort().join(", ")}`);

  return {
    sections,
    model,
    ...(provider === undefined ? {} : { provider }),
    ...(fallback === undefined ? {} : { fallback }),
    ...(effort === undefined ? {} : { effort: effort as Effort }),
    ...(profile === undefined ? {} : { profile }),
    ...(window === undefined ? {} : { context_window: window }),
    ...(instructions === "" ? {} : { instructions }),
    budgets: positive(merge(front["budgets"], DEFAULT_BUDGETS, "budgets"), "budgets"),
    runtime: positive(merge(front["runtime"], DEFAULT_RUNTIME, "runtime"), "runtime"),
    tools,
    approvals,
    thresholds: counts(front["thresholds"], "thresholds"),
  };
}

function extend(role: RoleSpec, name: string, additions: (string | undefined)[], declared: ReadonlySet<string>): RoleSpec {
  const missing = role.tools.filter((id) => !declared.has(id));
  if (missing.length > 0) {
    throw new SpecError(`arch role ${name} needs tool(s) the config does not declare: ${missing.join(", ")}`);
  }
  const prompt = [role.prompt, ...additions.filter((text) => text)].join("\n\n");
  return prompt === role.prompt ? role : { ...role, prompt };
}

// Playbook prose layers onto the arch prompt rather than replacing it: the
// playbook says what this scenario is, the arch says how to reason about any of them.
function applyDirectives(roles: Roles, directives: Record<string, string>, declared: ReadonlySet<string>): Roles {
  const known = new Set(["lead", "critic"]);
  const stray = Object.keys(directives).filter((key) => !known.has(key));
  if (stray.length > 0) {
    throw new SpecError(`directives name unknown role(s): ${stray.sort().join(", ")}; expected any of ${[...known].sort().join(", ")}`);
  }

  const applied: Roles = {};
  if (roles.lead !== undefined) applied.lead = extend(roles.lead, "lead", [directives["lead"]], declared);
  if (roles.critic !== undefined) applied.critic = extend(roles.critic, "critic", [directives["critic"]], declared);
  return applied;
}

// A field of a finding, narrowed to a vocabulary the playbook declared: a reader
// counting distinct values of a free string counts a typo as a second source.
function constrainField(schema: Record<string, unknown>, field: string, values: readonly string[]): Record<string, unknown> {
  const properties = schema["properties"];
  if (values.length === 0 || typeof properties !== "object" || properties === null) return schema;
  const target = (properties as Record<string, unknown>)[field];
  if (typeof target !== "object" || target === null) return schema;
  return { ...schema, properties: { ...properties, [field]: { ...target, enum: [...values] } } };
}

// A finding's source_system narrowed to the run's declared data_domains, as guidance:
// attributeSource is the check. Its technique is free here and checked against the
// ATT&CK catalogue when recorded (plugins/hunt/attack.ts).
export function narrowFinding(schema: Record<string, unknown>, sections: Record<string, unknown>): Record<string, unknown> {
  return constrainField(schema, "source_system", declaredStrings(sections, "data_domains"));
}

// The vocabulary a playbook declared for a section. Absent constrains nothing.
function declaredStrings(sections: Record<string, unknown>, section: string): readonly string[] {
  const declared = sections[section];
  return Array.isArray(declared) ? declared.filter((one): one is string => typeof one === "string") : [];
}

export interface SpecPaths {
  arch: string;
  playbook: string;
  config: string;
}

export interface SpecSources {
  arch: ArchSpec;
  playbook: Playbook;
  config: Config;
  prompt?: string;
}

// What each capability the arch asks for is called here. One nothing provides is
// dropped rather than fatal: the deployment loses that tool and the run goes on.
function providersOf(tools: readonly ToolSpec[]): Map<string, string[]> {
  const byCapability = new Map<string, string[]>();
  for (const tool of tools) {
    const provides = tool["provides"];
    if (typeof provides !== "string" || provides === "") continue;
    byCapability.set(provides, [...(byCapability.get(provides) ?? []), tool.id]);
  }
  return byCapability;
}

// What an agent needs that this deployment answers with nothing. Declaration order,
// so a ledger replays the same; "*" asks for whatever there is, so it is never unbound.
export function unboundCapabilities(needs: readonly string[], tools: readonly ToolSpec[]): string[] {
  const providers = providersOf(tools);
  return [...new Set(needs)].filter((need) => need !== "*" && !providers.has(need));
}

function bindCapabilities(roles: Roles, tools: readonly ToolSpec[]): Roles {
  const providers = providersOf(tools);
  const bind = (role: RoleSpec): RoleSpec => {
    const granted = role.needs.flatMap((capability) => providers.get(capability) ?? []);
    const merged = [...new Set([...role.tools, ...granted])];
    return merged.length === role.tools.length ? role : { ...role, tools: merged };
  };

  return {
    ...(roles.lead === undefined ? {} : { lead: bind(roles.lead) }),
    ...(roles.critic === undefined ? {} : { critic: bind(roles.critic) }),
  };
}

// The one place the three layers converge, over parsed layers rather than files:
// a playbook an operator never wrote to disk converges here on the same terms.
export function assembleSpec(sources: SpecSources): RunSpec {
  const { arch, playbook, config } = sources;
  const bound = bindCapabilities(arch.roles, config.tools);
  const declared = new Set(config.tools.map((tool) => tool.id));
  const roles = applyDirectives(bound, playbook.directives, declared);
  return {
    ...config,
    sections: { ...config.sections, ...playbook.sections },
    arch: arch.name,
    roles,
    digest: arch.digest,
    ...(arch.allowance === undefined ? {} : { allowance: arch.allowance }),
    ...(arch.finding === undefined ? {} : { finding: narrowFinding(arch.finding, playbook.sections) }),
    name: playbook.name || arch.name,
    description: playbook.description,
    use_case: playbook.use_case,
    trigger_examples: playbook.trigger_examples,
    objectives: playbook.objectives,
    scope: playbook.scope,
    phases: playbook.phases,
    narrative: playbook.narrative,
    prompt: sources.prompt ?? "",
    ...(Object.keys(playbook.directives).length === 0 ? {} : { directives: playbook.directives }),
  };
}

// What a caller may tighten about the run it is paying for, and nothing else. The
// arch is operator-authored and never uploaded, so it has no reference form.
export function withOverrides(spec: RunSpec, overrides: Record<string, unknown> | undefined): RunSpec {
  if (overrides === undefined) return spec;
  const stray = Object.keys(overrides).filter((key) => key !== "budgets" && key !== "runtime");
  if (stray.length > 0) {
    throw new SpecError(`overrides may name budgets or runtime, not ${stray.sort().join(", ")}`);
  }
  return {
    ...spec,
    budgets: positive(merge(overrides["budgets"] ?? {}, spec.budgets, "overrides.budgets"), "overrides.budgets"),
    runtime: positive(merge(overrides["runtime"] ?? {}, spec.runtime, "overrides.runtime"), "overrides.runtime"),
  };
}

export function loadArch(path: string, handled: readonly string[]): ArchSpec {
  return load(path, (text) => parseArch(text, handled), "arch");
}

// handled is the workflow's action set, which is what makes an arch declaring
// anything else a load error; owned is the sections its workflow reads.
export function buildSpec(paths: SpecPaths, handled: readonly string[], owned: Owned = NONE, prompt = ""): RunSpec {
  return assembleSpec({
    arch: loadArch(paths.arch, handled),
    config: load(paths.config, (text) => parseConfig(text, owned), "config"),
    playbook: load(paths.playbook, (text) => parsePlaybook(text, owned), "playbook"),
    prompt,
  });
}
