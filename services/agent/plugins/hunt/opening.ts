import type { RunKind, RunPayload } from "../../contracts/events.js";
import { DECLARED, isFactsRead, type FactsPayload } from "../../contracts/facts.js";
import type { State } from "../../core/seams.js";
import { unboundCapabilities } from "../../core/spec.js";
import { AUTO_ACTOR, DEFAULT_CHECKPOINTS, raiseCheckpoint, resolveCheckpoint } from "./checkpoints.js";
import { huntedStatements, type HuntSpec } from "./config.js";
import { newId } from "./ids.js";
import { Journal, type HuntKinds } from "./journal.js";
import type { DirectiveQueue } from "./ports.js";
import { narrativeOf, operatorLine } from "./render.js";
import { GAP_PROVENANCE } from "../../contracts/sharedFacts.generated.js";
import { unboundInWords } from "./strength.js";
import type { HuntState, Hypothesis } from "./types.js";

// How a hunt opens and is picked back up, and the names its record is written in, so
// the ledger a hunt opens on is the one every fold over it was written against.

// Seeded at its base rate: most activity that looks like this is not an attack,
// so the benign account starts as the hypothesis to beat rather than an objection.
export const BASE_RATE_PROVENANCE = "base_rate";
// The generic fallback, used only when there is no hypothesis to specialise from.
export const NULL_HYPOTHESIS = "The activity has a benign explanation and no attack occurred.";

// How long the benign account's name for the hypothesis runs, in characters. It is read
// beside the hypothesis in full, so it only has to say which one it answers.
const BRIEF_CHARS = 60;

// The hypothesis by its first sentence, cut on a whole word: "A finance workstation that
// opened an invoice-themed ISO…". Quoted whole, a long hypothesis made the benign
// account a paragraph that repeated it.
export function briefHypothesis(hypothesis: string): string {
  const flat = hypothesis.replace(/\s+/g, " ").trim().replace(/^["'“]+|["'”]+$/g, "");
  const sentence = (flat.match(/^.+?[.!?](?=\s|$)/)?.[0] ?? flat).replace(/[.!?;:,]+$/, "");
  if (sentence.length <= BRIEF_CHARS) return sentence;
  const head = sentence.slice(0, BRIEF_CHARS + 1);
  const cut = head.includes(" ") ? head.slice(0, head.lastIndexOf(" ")) : sentence.slice(0, BRIEF_CHARS);
  return `${cut.replace(/[\s.,;:—-]+$/, "")}…`;
}

// The null, phrased against the activity actually under test. A generic "no attack
// occurred" is a strawman the evidence never has to engage; a base rate that names
// this activity's legitimate explanation is a harder claim to beat, and it keeps the
// benign account a genuine competitor from turn 0 rather than a placeholder. The
// argue-the-null critic still sharpens it further with the specific counter-story it
// constructs against the linked evidence at VALIDATE. A sentence of its own, naming the
// hypothesis briefly: it is shown on Home, in the decision block and in Explanations.
export function nullHypothesisFor(hypotheses: readonly string[]): string {
  const primary = hypotheses.find((h) => h.trim().length > 0);
  if (primary === undefined) return NULL_HYPOTHESIS;
  return `The activity behind "${briefHypothesis(primary)}" has a legitimate explanation — expected operations, sanctioned tooling, or normal user/automation behavior — and is not adversary action.`;
}

// What the deployment reports about its own reach, never a worker's telemetry. Kept
// out of data_domains so it earns no corroboration credit.
export const DEPLOYMENT_SOURCE = "deployment";

// A belief the caller put up for this run, rather than one the definition states.
// Both are contenders the null must beat; only the provenance tells them apart.
export const OPERATOR_HYPOTHESIS_PROVENANCE = "operator";

// A claim whose every subject was refused: still active on the board, with its refusals,
// but never taken up. Told apart from a claim with no subjects key, which is about nobody
// and is hunted.
export function unhunted(hypothesis: Hypothesis): boolean {
  return (hypothesis.refused_subjects?.length ?? 0) > 0 && hypothesis.subjects?.length === 0;
}

// Nothing to hunt: claims were refused and no other claim stands -- the definition's own,
// or one the agent put up. The null alone is nothing to hunt.
export function nothingLeftToHunt(hypotheses: Iterable<Hypothesis>): boolean {
  const claims = [...hypotheses].filter((one) => one.provenance !== BASE_RATE_PROVENANCE);
  return claims.some(unhunted) && claims.every(unhunted);
}

export class HuntAlreadyTerminal extends Error {}

// Which arm of the budget stopped the run, or null while both have room. Named, so
// "budget exhausted" is never reported beside a cost ceiling with room left in it.
export function boundBy(hunt: HuntState): "iterations" | "cost" | null {
  if (hunt.cost_usd >= hunt.budgets.max_cost_usd) return "cost";
  if (hunt.iteration >= hunt.budgets.max_iterations) return "iterations";
  return null;
}

// " · $0.42 over" once the run has spent past its ceiling, else nothing. Strict on the
// unrounded figures, and never "$0.00": a ceiling that is 0, absent or not a number is no ceiling.
export function overBy(cost: number, ceiling: number | null | undefined): string {
  if (typeof ceiling !== "number" || !Number.isFinite(ceiling) || ceiling <= 0 || !(cost > ceiling)) return "";
  const over = cost - ceiling;
  return over < 0.01 ? " · under $0.01 over" : ` · $${over.toFixed(2)} over`;
}

// Both numbers either way, because the one with room is the answer to "then why
// did it stop" and is the first thing an operator looks for. A run whose calls were
// all unbilled has no dollar figure worth reading, so only its turns are named.
export function boundReason(hunt: HuntState, unbilled = false): string {
  const spend = `$${hunt.cost_usd.toFixed(4)} of $${hunt.budgets.max_cost_usd.toFixed(2)}${overBy(hunt.cost_usd, hunt.budgets.max_cost_usd)}`;
  const turns = `${hunt.iteration} of ${hunt.budgets.max_iterations}`;
  // "spent its allowance" leads verbatim: core/supervisory/checks/limits.py matches on it.
  if (boundBy(hunt) === "cost") return `spent its allowance: ${spend}, at turn ${turns}`;
  return unbilled ? `reached its turn limit: ${turns}` : `reached its turn limit: ${turns}, having spent ${spend}`;
}

// Where the hunt stood, claiming nothing about why it stopped — unlike boundReason,
// which is only ever asked when a ceiling bound.
export function standingOf(hunt: HuntState, unbilled = false): string {
  const turns = `turn ${hunt.iteration} of ${hunt.budgets.max_iterations}`;
  if (unbilled) return turns;
  return `${turns}, having spent $${hunt.cost_usd.toFixed(4)} of $${hunt.budgets.max_cost_usd.toFixed(2)}${overBy(hunt.cost_usd, hunt.budgets.max_cost_usd)}`;
}

// A declared Site Blind Spot (#5212): a place the operator states Vigil cannot see.
export interface SiteBlindSpot {
  what: string;
  selectors: readonly string[];
  file: string;
  line: number;
  revision: string;
}

// Each distinct blind spot the opening read matched or the zone overlaps, once: keyed
// by file, line and revision, so one matched both ways, or by two keys, counts once.
export function blindSpotsOf(facts: FactsPayload | null, spec: HuntSpec): SiteBlindSpot[] {
  const read = facts !== null && isFactsRead(facts) ? facts.facts : [];
  const matched = read
    .filter((row) => row.source === DECLARED && row.fields["declared"] === "blind spot")
    .map((row) => ({
      what: String(row.fields["what"] ?? ""),
      selectors: typeof row.fields["selector"] === "string" ? [row.fields["selector"]] : [],
      file: String(row.fields["file"] ?? ""),
      line: Number(row.fields["line"]) || 0,
      revision: String(row.fields["revision"] ?? ""),
    }));
  const held = new Map<string, SiteBlindSpot>();
  for (const spot of [...matched, ...(spec.zone?.blind_spots ?? [])]) {
    const at = `${spot.file}\0${spot.line}\0${spot.revision}`;
    const seen = held.get(at);
    held.set(at, seen === undefined ? spot : { ...seen, selectors: [...new Set([...seen.selectors, ...spot.selectors])] });
  }
  return [...held.values()];
}

// Named by place and words, so two blind spots are two gaps in openGaps.
export function blindSpotInWords(spot: SiteBlindSpot): string {
  return `Declared blind spot (${spot.file}:${spot.line}, revision ${spot.revision}): ${operatorLine(spot.what)}`;
}

export async function startHunt(
  state: State<HuntKinds>,
  queue: DirectiveQueue,
  runId: string,
  spec: HuntSpec,
  startedBy = "worker",
  // Defaults to "hunt" so every existing caller and test is unchanged. Adjudicate
  // passes its own kind so the ledger is not filed as a hunt.
  runKind: RunKind = "hunt",
  // What the agent needs, as its plugin declares it: one nothing here answers is
  // journalled as a blind spot.
  needs: readonly string[] = [],
  principal?: string,
  origin?: RunPayload["origin"],
  // The open hook's declared-only read (#5212), journaled once as the run's facts event.
  facts: FactsPayload | null = null,
): Promise<Journal> {
  const now = new Date().toISOString();
  const huntId = newId("hunt");
  const policy = (spec.checkpoints ?? DEFAULT_CHECKPOINTS).hypothesis_approval;
  const ledger = await Journal.create(state, queue, runId, {
    hunt_id: huntId,
    name: spec.name,
    spec,
    seed: newId("seed", 8),
    // A hunt awaiting its start approval has not begun: no query runs, no money
    // is spent, and the checkpoint below is the only thing that releases it.
    status: policy === "ask" ? "pending_approval" : "active",
    outcome: null,
    iteration: 0,
    cost_usd: 0,
    budgets: spec.budgets,
    scope: scopeOf(spec),
    // Journalled once, so a replay shows exactly what the lead was told and the
    // critic argues the null against the same context.
    narrative: narrativeOf(spec),
    created_at: now,
    terminated_at: null,
    parked_at: null,
    parked_reason: null,
    termination_reason: null,
  }, runKind, {
    run_kind: runKind,
    spec,
    budgets: spec.budgets,
    seed: runId,
    started_by: startedBy,
    ...(principal === undefined ? {} : { principal }),
    ...(origin === undefined ? {} : { origin }),
  });

  for (const statement of spec.hypotheses) {
    ledger.append({
      kind: "hypothesis",
      payload: {
        hypothesis_id: newId("h", 4),
        statement,
        status: "active",
        // No per-hypothesis label: what a hypothesis is about is what its evidence cited.
        attack_technique: null,
        provenance: "hunt_spec",
        resolution_reason: null,
        evidence_strength: null,
      },
    });
  }

  // The caller's own claim, on the board as a peer of the definition's, carrying
  // whatever they said it was about. Absent when they said nothing, which is not
  // the same as a claim about nobody.
  for (const statement of spec.operator_hypotheses) {
    const subjects = spec.operator_hypothesis_subjects[statement];
    const refused = spec.refused_subjects?.[statement];
    ledger.append({
      kind: "hypothesis",
      payload: {
        hypothesis_id: newId("h", 4),
        statement,
        status: "active",
        attack_technique: null,
        provenance: OPERATOR_HYPOTHESIS_PROVENANCE,
        resolution_reason: null,
        evidence_strength: null,
        ...(subjects === undefined ? {} : { subjects }),
        ...(refused === undefined ? {} : { refused_subjects: refused }),
      },
    });
  }

  // The null on the board before anything is argued. Without it the benign
  // explanation is only ever an objection, never a competing claim.
  if (spec.hypothesis_loop) {
    ledger.append({
      kind: "hypothesis",
      payload: {
        hypothesis_id: newId("h", 4),
        statement: nullHypothesisFor([...huntedStatements(spec), ...spec.hypotheses]),
        status: "active",
        attack_technique: null,
        provenance: BASE_RATE_PROVENANCE,
        resolution_reason: null,
        evidence_strength: null,
      },
    });
  }

  // Journalled once at start, so a missing capability reaches the report as a blind
  // spot the verdicts count. resumeHunt seeds nothing, so a handover cannot re-declare.
  const unbound = unboundCapabilities(needs, spec.tools);
  for (const capability of unbound) {
    const source = spec.unbound_sources[capability];
    ledger.append({
      kind: "evidence",
      payload: {
        evidence_id: newId("ev"),
        dispatch_id: null,
        iteration: 0,
        source_system: DEPLOYMENT_SOURCE,
        summary: unboundInWords(capability, source),
        // The enabled source it should have come from, when there was one (#6212).
        payload: { capability, hypothesis_id: null, ...(source === undefined ? {} : { source }) },
        salience: "notable",
        why_notable: "the roles that need it run without it, so no query can close this",
        provenance: GAP_PROVENANCE.deployment_gap,
        attacker_influenceable: false,
        instruction_like: false,
        entities: [],
        captured_at: now,
      },
    });
  }

  // The declared rows the hunt opens on, before the approval, so the model's prefix
  // renders them from this event and a resume or replay reads them back, never again.
  if (facts !== null) ledger.append({ kind: "facts", payload: facts });

  // Each declared blind spot it touches, journalled once as an operator gap carrying no
  // hypothesis, so it floors open_gaps for every claim. resumeHunt seeds nothing.
  const blind = blindSpotsOf(facts, spec);
  for (const spot of blind) {
    ledger.append({
      kind: "evidence",
      payload: {
        evidence_id: newId("ev"),
        dispatch_id: null,
        iteration: 0,
        source_system: "operator",
        summary: blindSpotInWords(spot),
        payload: { hypothesis_id: null, what: spot.what, selectors: [...spot.selectors], file: spot.file, line: spot.line, revision: spot.revision },
        salience: "notable",
        why_notable: "the operator declares Vigil blind here, and no query will tell the hunt so",
        provenance: GAP_PROVENANCE.operator_gap,
        attacker_influenceable: false,
        instruction_like: false,
        entities: [],
        captured_at: now,
      },
    });
  }

  // Raised whichever way the policy falls, so the approval is a ledger fact
  // rather than something a caller remembers. An ask with nothing pending deadlocks.
  //
  // "hunt" only for a hunt: a root-cause run parks here too, and it is usually one
  // no operator started -- a hunt's escalation teed it up -- so calling it a hunt
  // names the wrong run. spec.name is no substitute: it is the playbook's own name,
  // as often a phrase about the activity as it is a title.
  //
  // Counted over the whole board, the benign explanation included, because that is what
  // the case's Explanations tab shows once the run starts; each carries its provenance so
  // the approval can say which one is the claim to beat.
  const count = ledger.projection.hypotheses.size;
  const checkpoint = raiseCheckpoint(
    "hypothesis_approval",
    0,
    `Approve and start this ${runKind === "hunt" ? "hunt" : "run"} on ${count} ${count === 1 ? "explanation" : "explanations"}`,
    {
      hypotheses: [...ledger.projection.hypotheses.values()].map((hypothesis) => ({
        hypothesis_id: hypothesis.hypothesis_id,
        statement: hypothesis.statement,
        provenance: hypothesis.provenance,
      })),
      budgets: spec.budgets,
      scope: scopeOf(spec),
      // What the operator is approving a hunt to run without.
      unbound_capabilities: unbound,
      blind_spots: blind.map(({ what, file, line, revision }) => ({ what, file, line, revision })),
    },
  );
  ledger.append({ kind: "checkpoint", payload: checkpoint });
  if (policy === "auto") {
    const resolution = resolveCheckpoint(checkpoint, "approve", AUTO_ACTOR, "checkpoint policy hypothesis_approval=auto");
    ledger.append({ kind: "resolution", payload: resolution });
  }
  await ledger.flush();
  return ledger;
}

// A zone hunt's scope carries the zone under scope.zone, never scope.entities: its
// selectors are patterns and ranges, not entities.
function scopeOf(spec: HuntSpec): Record<string, unknown> {
  if (spec.zone === undefined) return spec.scope;
  const { name, selectors, file, line, revision } = spec.zone;
  return { ...spec.scope, zone: { name, selectors, file, line, revision } };
}

// The ledger is the resume point: the spec came with it, so nothing is re-read
// from disk and a mid-run edit to an arch file cannot change a hunt in flight.
export async function resumeHunt(
  state: State<HuntKinds>,
  queue: DirectiveQueue,
  runId: string,
  // Only reached for a ledger with no run event to read the kind off, which a
  // resume does not have: Journal.open prefers what the ledger itself says.
  runKind: RunKind = "hunt",
): Promise<{ ledger: Journal; spec: HuntSpec }> {
  const ledger = await Journal.open(state, queue, runId, runKind);
  const { hunt } = ledger.projection;
  if (hunt.status === "terminal") throw new HuntAlreadyTerminal(`${hunt.hunt_id} already ended as ${hunt.outcome}`);
  return { ledger, spec: hunt.spec };
}
