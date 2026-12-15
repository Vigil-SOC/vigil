import { DEFAULT_BUDGETS, HUNT_ALLOWANCE, type Budgets, type Entity, type RefusedSubject } from "./types.js";
import { fromText, key, parseSubject } from "./entities.js";
import { SpecError, type Allowance, type Counts, type RunSpec } from "../../core/spec.js";
import { checkpointsFrom, DEFAULT_CHECKPOINTS, type Checkpoints } from "./checkpoints.js";
import type { ZoneScope } from "../../contracts/job.js";
import { sanitizeQuestion } from "./sanitize.js";

// The core spec carries domain config as untyped numeric bags, so what a
// threshold means is stated here rather than in a harness the hunt shares.

export interface Verdicts {
  min_corroborating_sources: number;
  gap_lock_threshold: number;
}

// Two systems because one system agreeing with itself is not corroboration;
// three gaps because a hypothesis with that much unseen has not been cleared.
export const DEFAULT_VERDICTS: Verdicts = { min_corroborating_sources: 2, gap_lock_threshold: 3 };

export interface Termination {
  priority_floor: number;
  park_ttl_ms: number;
  hard_max_iterations: number;
  hard_max_calls: number;
  hard_max_cost_usd: number;
  hard_max_wall_ms: number;
}

// A frontier score tops out at 16, so five is a novel lead bearing on one active
// hypothesis: below it a lead is backlog rather than a reason to keep spending.
// Twice the budget, not equal to it: a ceiling on the default clamps every extension
// to what the hunt already had.
export const DEFAULT_TERMINATION: Termination = {
  priority_floor: 5,
  park_ttl_ms: 604_800_000,
  hard_max_iterations: 2 * DEFAULT_BUDGETS.max_iterations,
  hard_max_calls: 2 * DEFAULT_BUDGETS.max_calls,
  hard_max_cost_usd: 2 * DEFAULT_BUDGETS.max_cost_usd,
  hard_max_wall_ms: 2 * DEFAULT_BUDGETS.max_wall_ms,
};

// The bound's keys alone: stamped into a new run's spec so its ledger says which
// bound it ran under, and absent from a ledger written before there was one.
export const DIGEST_BOUNDS = {
  // The window plus its resurfaced records, with headroom for older anomalies. At a
  // typical record that renders to well under half the request ceiling.
  evidence_max: 40,
  questions_max: 20,
  // The lead expands by id, so the ids it is shown are worth more than a count, but
  // a full list on a long hunt is the same unbounded growth in a different section.
  omitted_ids_max: 50,
} as const;

// A bag the deployment left out keeps the default, key by key: a config naming
// one threshold should not silently drop the rest.
function over<T extends object>(defaults: T, held: Counts): T {
  const merged = { ...defaults } as Record<string, number>;
  for (const key of Object.keys(defaults)) {
    const value = held[key];
    if (typeof value === "number") merged[key] = value;
  }
  return merged as T;
}

// Checked against the union because verdicts and termination share one bag: a
// threshold of zero locks or proves everything, and a misspelled key is silent.
export function validateThresholds(held: Counts): void {
  const known = { ...DEFAULT_VERDICTS, ...DEFAULT_TERMINATION, max_iterations: 0 } as Record<string, number>;
  for (const [key, value] of Object.entries(held)) {
    if (!(key in known)) throw new SpecError(`unknown thresholds key: ${key}`);
    if (!Number.isFinite(value) || value <= 0) throw new SpecError(`thresholds.${key} must be a positive number`);
  }
}

export function verdictsOf(spec: RunSpec): Verdicts {
  return over(DEFAULT_VERDICTS, spec.thresholds);
}

// The ceiling rides the budget unless a config states its own, so a spec asking for
// more than the default is run rather than refused.
const atLeast = (deployment: number, asked: number): number => Math.max(deployment, asked);

export function terminationOf(spec: RunSpec): Termination {
  const budgets = budgetsOf(spec);
  return {
    ...over(DEFAULT_TERMINATION, spec.thresholds),
    // The deployment's ceiling or twice this run's ask, whichever is higher: twice the
    // ask alone makes the cap proportional to the thing it caps, locking a short run short.
    hard_max_iterations: spec.thresholds["hard_max_iterations"] ?? atLeast(DEFAULT_TERMINATION.hard_max_iterations, 2 * budgets.max_iterations),
    hard_max_calls: spec.thresholds["hard_max_calls"] ?? atLeast(DEFAULT_TERMINATION.hard_max_calls, 2 * budgets.max_calls),
    hard_max_cost_usd: spec.thresholds["hard_max_cost_usd"] ?? atLeast(DEFAULT_TERMINATION.hard_max_cost_usd, 2 * budgets.max_cost_usd),
    hard_max_wall_ms: spec.thresholds["hard_max_wall_ms"] ?? atLeast(DEFAULT_TERMINATION.hard_max_wall_ms, 2 * budgets.max_wall_ms),
  };
}

// Turns are the hunt's unit, not the harness's, whose budget block refuses added keys.
// max_calls rises with the count, or the call meter would end the hunt first.
export function budgetsOf(spec: RunSpec): Budgets {
  // A resumed run's journaled count wins over the shipped default.
  const held = (spec.budgets as Partial<Budgets>).max_iterations;
  const asked = spec.thresholds["max_iterations"] ?? held ?? DEFAULT_BUDGETS.max_iterations;
  return {
    ...spec.budgets,
    max_iterations: asked,
    max_calls: Math.max(spec.budgets.max_calls, asked * allowanceOf(spec).calls_per_iteration),
  };
}

// The plugin's stated allowance, or the shipped one for a ledger journaled before it stated one.
export function allowanceOf(spec: RunSpec): Allowance {
  return spec.allowance ?? HUNT_ALLOWANCE;
}

export interface EnrichmentChain {
  id: string;
  on: string;
  tool: string;
  query: string;
}

export interface EnrichmentPolicy {
  max_depth: number;
  max_entities: number;
  chains: EnrichmentChain[];
}

export const DEFAULT_ENRICHMENT: EnrichmentPolicy = { max_depth: 1, max_entities: 8, chains: [] };

// The p.6 hypothesis loop: null seeded at base rate, frontier ranked by
// discrimination, termination on dominance. Per run, so a ledger replays as ranked.
export const DEFAULT_HYPOTHESIS_LOOP = false;

// Typed rather than a bag: a hypothesis is shaped by results and reshaped again,
// so it has to be a first-class record everywhere the workflow touches it.
export interface HuntSpec extends RunSpec {
  // Narrowed from the harness's: the hunt's carries the turn count too.
  budgets: Budgets;
  hypothesis_loop: boolean;
  hypotheses: string[];
  // The caller's own, kept apart from the definition's so the console can show an
  // operator that the thing they asked about is a thing being tested.
  operator_hypotheses: string[];
  // Their subjects, by statement. Parsed here so an unusable key is refused where
  // the spec is built, rather than reaching the ledger as an entity nothing means.
  // A statement whose every subject was refused maps to [], which is not the same as a
  // statement with no entry: that one is about nobody and is hunted, this one is not.
  operator_hypothesis_subjects: Record<string, Entity[]>;
  // What was refused, by statement, with the reason. Absent when nothing was, so a spec
  // journaled before this field reads unchanged.
  refused_subjects?: Record<string, RefusedSubject[]>;
  data_domains: string[];
  // The site-declared telemetry among data_domains (#5291), with what each covers.
  site_telemetry: SiteTelemetry[];
  enrichment: EnrichmentPolicy;
  checkpoints: Checkpoints;
  termination: Termination;
  // The declared zone the hunt started on (#5212), as Python resolved it.
  zone?: ZoneScope;
  // The enabled integration a capability that bound nothing should have come from,
  // by capability, as Python resolved it: the source a deployment gap names.
  unbound_sources: Record<string, GapSource>;
}

export interface GapSource {
  server: string;
  name: string;
}

// Only well-formed entries: a gap's sentence names one, so a bad one is dropped.
function unboundSourcesOf(held: unknown): Record<string, GapSource> {
  if (typeof held !== "object" || held === null || Array.isArray(held)) return {};
  return Object.fromEntries(
    Object.entries(held as Record<string, unknown>).filter(
      (entry): entry is [string, GapSource] => isGapSource(entry[1]),
    ),
  );
}

export function isGapSource(one: unknown): one is GapSource {
  const o = one as Partial<GapSource> | null;
  return typeof o === "object" && o !== null && typeof o.server === "string" && o.server !== "" && typeof o.name === "string" && o.name !== "";
}

export interface SiteTelemetry {
  name: string;
  covers: string;
}

// Only well-formed entries: the brief renders each one, so a bad one is dropped, not shown.
function siteTelemetryOf(held: unknown): SiteTelemetry[] {
  if (!Array.isArray(held)) return [];
  return held.filter(
    (one): one is SiteTelemetry => typeof one === "object" && one !== null && typeof one.name === "string" && typeof one.covers === "string",
  );
}

// A ceiling under the budget it caps would clamp every extension to less than
// the hunt already had, so an operator could never buy headroom.
function validateCeilings(termination: Termination, budgets: Budgets): void {
  if (termination.hard_max_iterations < budgets.max_iterations)
    throw new SpecError(`thresholds.hard_max_iterations is below budgets.max_iterations (${budgets.max_iterations})`);
  if (termination.hard_max_calls < budgets.max_calls)
    throw new SpecError(`thresholds.hard_max_calls is below budgets.max_calls (${budgets.max_calls})`);
  if (termination.hard_max_cost_usd < budgets.max_cost_usd)
    throw new SpecError(`thresholds.hard_max_cost_usd is below budgets.max_cost_usd (${budgets.max_cost_usd})`);
  if (termination.hard_max_wall_ms < budgets.max_wall_ms)
    throw new SpecError(`thresholds.hard_max_wall_ms is below budgets.max_wall_ms (${budgets.max_wall_ms})`);
}

// An unreadable key is skipped and recorded with its reason rather than failing the start:
// the hunt goes on with what it can read, and the refusal reaches the ledger so the
// subject the caller meant to name is never silently lost. Only a malformed map throws.
export function subjectsOf(held: unknown): { subjects: Record<string, Entity[]>; refused: Record<string, RefusedSubject[]> } {
  const out = { subjects: {} as Record<string, Entity[]>, refused: {} as Record<string, RefusedSubject[]> };
  if (held === undefined || held === null) return out;
  if (typeof held !== "object" || Array.isArray(held)) {
    throw new SpecError("operator_hypothesis_subjects must map a statement to its subject keys");
  }

  for (const [statement, keys] of Object.entries(held as Record<string, unknown>)) {
    if (!Array.isArray(keys)) throw new SpecError(`the subjects of "${statement}" are not a list`);
    const subjects: Entity[] = [];
    const refused: RefusedSubject[] = [];
    for (const raw of keys) {
      const read = parseSubject(String(raw));
      if ("refused" in read) {
        if (!refused.some((one) => one.key === String(raw))) refused.push({ key: String(raw), reason: read.refused });
        continue;
      }
      const entity = read.entity;
      if (!subjects.some((one) => one.type === entity.type && one.value === entity.value)) subjects.push(entity);
    }
    if (refused.length > 0) out.refused[statement] = refused;
    if (subjects.length > 0 || refused.length > 0) out.subjects[statement] = subjects;
  }
  return out;
}

// A statement is one board line and a map key, so it is normalised once, here, the way
// propose and raise treat the same text. Statements that collapse to one are one statement.
const statementsOf = (held: unknown): string[] =>
  Array.isArray(held) ? [...new Set((held as string[]).map(sanitizeQuestion))] : [];

// Re-keys a subject map the same way; collapsed statements pool their subjects.
function rekeyed<T>(by: Record<string, T[]>, same: (one: T, other: T) => boolean): Record<string, T[]> {
  const out: Record<string, T[]> = {};
  for (const [statement, held] of Object.entries(by)) {
    const key = sanitizeQuestion(statement);
    const pooled = out[key] ?? [];
    for (const one of held) if (!pooled.some((other) => same(one, other))) pooled.push(one);
    out[key] = pooled;
  }
  return out;
}

export function huntSpec(spec: RunSpec): HuntSpec {
  const held = spec.sections;
  const read = subjectsOf(held["operator_hypothesis_subjects"]);
  const subjects = rekeyed(read.subjects, (one, other) => one.type === other.type && one.value === other.value);
  const refused = rekeyed(read.refused, (one, other) => one.key === other.key);
  validateThresholds(spec.thresholds);
  const budgets = budgetsOf(spec);
  validateCeilings(terminationOf(spec), budgets);
  return {
    ...spec,
    // Journaled with the run, so a replay rebuilds each digest under the same bound.
    digest: { ...DIGEST_BOUNDS, ...spec.digest },
    budgets,
    hypothesis_loop: held["hypothesis_loop"] === true,
    hypotheses: statementsOf(held["hypotheses"]),
    operator_hypotheses: statementsOf(held["operator_hypotheses"]),
    operator_hypothesis_subjects: subjects,
    ...(Object.keys(refused).length === 0 ? {} : { refused_subjects: refused }),
    data_domains: Array.isArray(held["data_domains"]) ? (held["data_domains"] as string[]) : [],
    site_telemetry: siteTelemetryOf(held["site_telemetry"]),
    enrichment: { ...DEFAULT_ENRICHMENT, ...(held["enrichment"] as object | undefined) },
    checkpoints: { ...DEFAULT_CHECKPOINTS, ...checkpointsFrom(held["checkpoints"]) },
    termination: terminationOf(spec),
    unbound_sources: unboundSourcesOf(held["unbound_sources"]),
    ...(typeof held["zone"] === "object" && held["zone"] !== null ? { zone: held["zone"] as ZoneScope } : {}),
  };
}

// The operator's statements the hunt takes up: all but those whose every subject was refused.
export function huntedStatements(spec: HuntSpec): string[] {
  return spec.operator_hypotheses.filter((statement) => spec.operator_hypothesis_subjects[statement]?.length !== 0);
}

// The keys a hunt names, for its declared-only opening read (#5212): what its statements
// are about, what its scope lists, and the zone's selectors that name one entity. Keys
// only; the matching is core/site.py's, and a range's or pattern's blind spots ride the
// zone itself, as Python's overlap found them.
export function declaredKeysOf(spec: HuntSpec): readonly string[] {
  const listed = spec.scope["entities"];
  const scoped = Array.isArray(listed) ? listed.filter((one): one is string => typeof one === "string") : [];
  const zoned = (spec.zone?.selectors ?? []).filter((selector) => !selector.startsWith("cidr:") && !selector.includes("*"));
  return [...new Set([...recallKeysOf(spec), ...scoped, ...zoned])].sort();
}

// What the run's episodic read is keyed on, deduped and sorted so the same hunt
// asks the same question in the same order.
//
// Declared subjects first, and only for statements actually being put up: a
// subject keyed to a statement the caller then edited away is not what this hunt
// is about, which is the same rule core/workflows/hypothesis_subjects.py applies
// on the other side.
//
// Extraction is the fallback rather than the rule, because a declared key was
// typed by a person and parsed where an unusable one is still refused. It is not
// no fallback at all: a scheduled hunt declares no subjects -- the scheduler
// queues a hypothesis and nothing else -- so the autonomous path would otherwise
// never read memory. A key read out of a statement can be beside the point rather
// than wrong, which spends prefix budget and, because recall only reorders what to
// look at, can never move a verdict.
export function recallKeysOf(spec: HuntSpec): readonly string[] {
  const declared = spec.operator_hypotheses.flatMap((statement) => spec.operator_hypothesis_subjects[statement] ?? []);
  // A refused statement is not read for keys either: that would hunt it unscoped by another road.
  const named = () => [...huntedStatements(spec), ...spec.hypotheses].flatMap((statement) => fromText(statement));
  const held = declared.length > 0 ? declared : named();
  return [...new Set(held.map(key))].sort();
}
