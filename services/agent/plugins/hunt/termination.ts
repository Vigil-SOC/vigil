import { BASE_RATE_PROVENANCE, unhunted } from "./opening.js";
import { scoredFrontier } from "./frontier.js";
import type { Projection } from "./ledger.js";
import { DEFAULT_VERDICTS, type Termination, type Verdicts } from "./config.js";
import { openGaps } from "./strength.js";
import { starved } from "../../core/record.js";
import type { Hypothesis, OpenQuestion } from "./types.js";

// Sub-floor leads ride along on a passing verdict so the caller can close them as
// backlog in one place. data_starved carries them for the same reason completed
export type TerminationVerdict =
  | { outcome: "completed"; park: OpenQuestion[] }
  | { outcome: "data_starved"; park: OpenQuestion[] }
  // Why the hunt must continue. A CONCLUDE that lands here is refused, not rejected.
  // `blocking` names every hypothesis that refuses it, when hypotheses are why.
  | { outcome: null; blocked_by: string; blocking?: Hypothesis[] };

// A hypothesis the hunt closed because it could not look, rather than because it
// looked and found nothing. Read off the strength snapshot the verdict wrote, not
function gapLocked(projection: Projection, hypothesis: Hypothesis, verdicts: Verdicts): boolean {
  const strength = hypothesis.evidence_strength;
  if (strength === undefined || strength === null) return false;
  // A verdict that could not look leaves the hypothesis as it stands, so the snapshot
  // alone is not enough: the gaps must still be open. Older ledgers closed it
  // inconclusive, and that snapshot is the whole of what they hold.
  if (hypothesis.status === "inconclusive") return strength.open_gaps >= verdicts.gap_lock_threshold;
  return (
    hypothesis.status === "active" &&
    strength.open_gaps >= verdicts.gap_lock_threshold &&
    openGaps(projection, hypothesis.hypothesis_id) >= verdicts.gap_lock_threshold
  );
}

function blockingActive(projection: Projection, verdicts: Verdicts): TerminationVerdict | null {
  const blocking = [...projection.hypotheses.values()].filter(
    (hypothesis) => hypothesis.status === "active" && !unhunted(hypothesis) && !gapLocked(projection, hypothesis, verdicts),
  );
  const active = blocking[0];
  if (active === undefined) return null;
  return { outcome: null, blocked_by: `${active.hypothesis_id} is still active: ${active.statement}`, blocking };
}

// One dominates, or none can. A claim that beat the null is the first; every
// remaining claim being blind is the second, and it is an answer rather than a failure.
function dominates(projection: Projection, hypotheses: readonly Hypothesis[], verdicts: Verdicts): TerminationVerdict | null {
  const settled = (hypothesis: Hypothesis) => hypothesis.status === "proven" || hypothesis.status === "handed_off";
  if (hypotheses.some(settled)) return null;

  const active = hypotheses.filter((hypothesis) => hypothesis.status === "active");
  const contenders = active.filter(
    (hypothesis) => hypothesis.provenance !== BASE_RATE_PROVENANCE && !unhunted(hypothesis) && !gapLocked(projection, hypothesis, verdicts),
  );
  if (contenders.length === 0) return null;

  // Every claim that could still have beaten the null is blind, so no further
  // query changes the answer. Saying so is the point; guessing instead is the failure.
  if (hypotheses.filter((h) => h.provenance !== BASE_RATE_PROVENANCE && !unhunted(h)).every((h) => gapLocked(projection, h, verdicts))) return null;

  const first = contenders[0]!;
  return { outcome: null, blocked_by: `${first.hypothesis_id} is still active: ${first.statement}`, blocking: contenders };
}

// The estate results the record links as evidence, by call ref: what the hunt's answer rests on.
function linkedRefs(projection: Projection): string[] {
  const linked = new Set(projection.links.map((link) => link.evidence_id));
  return [...projection.evidence.values()]
    .filter((record) => linked.has(record.evidence_id))
    .flatMap((record) => [...(record.call_refs ?? []), ...(record.read_ref === undefined ? [] : [record.read_ref])]);
}

// Nothing proven, and either a blind claim or the kernel's own test (#3248): the ledger
// could not look, and no served estate result is linked as evidence. `events` is the
// whole run ledger, kernel calls included; without it only the gap lock can tell.
export function huntStarved(
  projection: Projection,
  events: readonly { kind: string; payload: unknown }[],
  verdicts: Verdicts = DEFAULT_VERDICTS,
  optional: ReadonlySet<string> = new Set(),
): boolean {
  const hypotheses = [...projection.hypotheses.values()];
  if (hypotheses.some((hypothesis) => hypothesis.status === "proven")) return false;
  return hypotheses.some((hypothesis) => gapLocked(projection, hypothesis, verdicts)) || starved(events, linkedRefs(projection), optional);
}

// The controller's own answer to "may this hunt stop?", computed from the
// projection exactly like evidence_strength — never from anything the Hunt Lead
export function terminationVerdict(
  projection: Projection,
  iteration: number,
  config: Termination,
  verdicts: Verdicts = DEFAULT_VERDICTS,
  events: readonly { kind: string; payload: unknown }[] = [],
  optional: ReadonlySet<string> = new Set(),
): TerminationVerdict {
  const hypotheses = [...projection.hypotheses.values()];

  // Under the hypothesis loop the null is always active until something beats it,
  // so "nothing active" would never come true and the hunt could never stop.
  const dominance = projection.hunt.spec.hypothesis_loop
    ? dominates(projection, hypotheses, verdicts)
    : blockingActive(projection, verdicts);
  if (dominance !== null) return dominance;

  const frontier = scoredFrontier(projection, iteration);
  const above = frontier.find((entry) => entry.score >= config.priority_floor);
  if (above !== undefined) {
    return {
      outcome: null,
      blocked_by:
        `open question ${above.question.question_id} scores ${above.score}, at or above the priority ` +
        `floor of ${config.priority_floor}: ${above.question.question}`,
    };
  }

  // Everything left on the frontier is below the floor, so the hunt is done
  // spending on it and it becomes the backlog deliverable.
  const park = frontier.map((entry) => entry.question);

  // Outranks completed when both match: a hunt that could not see is not a hunt
  // that finished, and reporting it as finished is how a blind spot becomes a
  return huntStarved(projection, events, verdicts, optional) ? { outcome: "data_starved", park } : { outcome: "completed", park };
}
