import type { Projection } from "./ledger.js";
import type { Verdicts } from "./config.js";
import { NOT_RULED, type DispatchRecord, type EvidenceRecord, type EvidenceStrength, type LinkRelation } from "./types.js";
import { DROPPED } from "./sanitize.js";

export const NULL_CHECK_PROVENANCE = "null_check";
export const CRITIC_SOURCE_SYSTEM = "critic";
export const UNDECLARED_SOURCE = "undeclared";

// A blind spot an operator declared rather than one a tool discovered: "we have
// no EDR on that subnet" is a fact about visibility that no query would ever
export const OPERATOR_GAP_PROVENANCE = "operator_gap";

// A capability the arch's roles asked for that this deployment binds no tool to:
// nothing was installed to fail, and no query will discover it.
export const DEPLOYMENT_GAP_PROVENANCE = "deployment_gap";

// What a deployment gap reads as, to whoever is shown it (#2287): what is missing and
// what the hunt could not do for it, never the capability's id.
const UNBOUND_IN_WORDS: Readonly<Record<string, string>> = {
  telemetry_search: "No SIEM is connected, so the hunt could not search raw telemetry",
  indicator_lookup: "No threat-intel source is connected, so the hunt could not look up indicators",
  findings_search: "Vigil's findings could not be searched, so the hunt could not read what detection already scored",
  get_finding: "Vigil's findings could not be opened, so the hunt could not read an alert's raw record",
  entity_recall: "Episodic memory is not available, so the hunt could not recall what earlier investigations saw",
  // Optional needs, so never journalled as a gap; worded for any reader that names one.
  intel_observable: "No threat-intel platform is connected, so the hunt could not look up an observable's indicators",
  intel_indicator: "No threat-intel platform is connected, so the hunt could not read an indicator's detail",
  intel_entities: "No threat-intel platform is connected, so the hunt could not look up actors, malware or campaigns",
  intel_relationships: "No threat-intel platform is connected, so the hunt could not follow what an actor or malware is linked to",
  identity_lookup: "No identity provider is connected, so the hunt could not look the account up",
  host_record: "No EDR or system of record is connected, so the hunt could not look the host up",
};

// The tool an enabled source should have given the hunt, by what it answers.
const TOOL_IN_WORDS: Readonly<Record<string, string>> = { telemetry_search: "search tool" };

// With an enabled source behind the capability, the gap names it: it is enabled, but its
// tool was not there when the hunt started. Without one, the sentence is the old one.
export function unboundInWords(capability: string, source?: { name: string }): string {
  const words = UNBOUND_IN_WORDS[capability] ?? "A tool this hunt needs is not connected, so part of the estate could not be searched";
  if (source === undefined) return words;
  const tool = TOOL_IN_WORDS[capability] ?? (capability in UNBOUND_IN_WORDS ? "lookup tool" : "tool");
  return `${source.name} is enabled, but its ${tool} was not available when this hunt started, ${words.slice(words.indexOf(", so ") + 2)}`;
}

// Stated rather than discovered: both name a blind spot no dispatch can close, unlike
// a tool_failure a retry might.
export function declaredGap(record: EvidenceRecord): boolean {
  return record.provenance === OPERATOR_GAP_PROVENANCE || record.provenance === DEPLOYMENT_GAP_PROVENANCE;
}

// The one gap reader over evidence, which is why a new kind of blind spot
// updates exactly this function and the count below it.
export function isGap(record: EvidenceRecord): boolean {
  return record.provenance === "tool_failure" || declaredGap(record);
}

// A worker's observation that says its own query came back empty or never ran. The
// worker's flag is the contract; the wording is the net for a worker that wrote the
// sentence and forgot the flag, because "could not look" ruled as evidence is what
// turns a missing SIEM into a hypothesis weakened with nothing found against it.
const FAILED_QUERY =
  /\b(not retrieved|no records? (were |was )?(retrieved|returned)|timed? ?out|timeout|unreachable|source unavailable)\b/i;

export function recordsFailedQuery(record: { summary: string; query_failed?: boolean }): boolean {
  return record.query_failed === true || FAILED_QUERY.test(record.summary);
}

// What went unanswered, not how many times it failed: three retries of one query
// are one blind spot. The intent is the key when no lead owns the dispatch.
export function gapKey(dispatch: DispatchRecord): string {
  return dispatch.question_id ?? dispatch.query_intent;
}

// A gap belongs to the hypothesis the dispatch was serving, and stops being a
// gap once the same question is answered — being unable to look once is not a
export function openGaps(projection: Projection, hypothesisId: string): number {
  const answered = new Set<string>();
  const unanswered = new Set<string>();
  // The latest completed dispatch per key: a call-level gap (a tool that timed out under
  // a worker that still answered) stays open until a later dispatch on the same key
  // completes without it. Dispatches fold in creation order, so a replay agrees.
  const latest = new Map<string, string>();

  for (const dispatch of projection.dispatches.values()) {
    if (dispatch.target_hypothesis_id !== hypothesisId) continue;
    if (dispatch.status === "complete") {
      answered.add(gapKey(dispatch));
      latest.set(gapKey(dispatch), dispatch.dispatch_id);
    }
    // Counting our own ceiling would mean a hunt that ran out of money also loses the
    // ability to conclude once it is extended, and counting an operator's stop would
    // do the same to a hunt somebody paused. A worker that could not shape its answer
    // is a defect, not a blind spot (CONTEXT.md, Visibility Gap).
    if (dispatch.status === "failed" && (dispatch.stopped_by ?? null) === null) {
      unanswered.add(gapKey(dispatch));
    }
  }

  // Counted per (key, tool): two kinds of failure from one tool are one blind spot.
  const callGaps = new Set<string>();

  for (const record of projection.evidence.values()) {
    const { tool, gap_key } = record.payload;
    // A kernel hunt's failed call has no dispatch: one blind spot per tool, on the hypothesis
    // it names or every claim, never closed by a later answer, since not looking is a fact.
    if (record.provenance === "tool_failure" && record.dispatch_id === null && typeof tool === "string") {
      const bears = record.payload["hypothesis_id"];
      if (bears === null || bears === undefined || bears === hypothesisId) callGaps.add(`call\0${tool}`);
      continue;
    }
    if (record.provenance === "tool_failure" && typeof tool === "string" && typeof gap_key === "string") {
      if (record.dispatch_id !== null && latest.get(gap_key) === record.dispatch_id) callGaps.add(`${gap_key}\0${tool}`);
      continue;
    }
    if (!declaredGap(record)) continue;
    // A blind spot the hunt cannot attribute is one it carries into every claim, so
    // an unattributed gap floors open_gaps for the whole run.
    const bears = record.payload["hypothesis_id"];
    if (bears !== null && bears !== undefined && bears !== hypothesisId) continue;
    unanswered.add(record.summary);
  }

  return [...unanswered].filter((key) => !answered.has(key)).length + callGaps.size;
}

// Read off the appended record rather than the critic's return value, so a
// verdict rests on the ledger and replays to the same answer.
function nullChecksFor(projection: Projection, hypothesisId: string): EvidenceRecord[] {
  return [...projection.evidence.values()].filter(
    (record) => record.provenance === NULL_CHECK_PROVENANCE && record.payload["hypothesis_id"] === hypothesisId,
  );
}

// A verdict rests on a *current* argument. The latest null check must have
// stood, and it must have been argued against everything now linked: an earlier
function survivedDisconfirmation(projection: Projection, hypothesisId: string, linked: readonly string[]): boolean {
  const checks = nullChecksFor(projection, hypothesisId);
  const latest = checks[checks.length - 1];
  if (latest === undefined || latest.payload["survives"] !== true) return false;
  if (arguedWasCut(latest)) return false;

  const argued = new Set((latest.payload["argued_evidence_ids"] as string[] | undefined) ?? []);
  return linked.every((evidenceId) => argued.has(evidenceId));
}

// A list the sanitiser shortened, which is not a list the critic did not argue against.
// Both fail the predicate -- unsure is not cleared -- but they are told apart so the
// report does not say the benign explanation stood when the critic ruled it out.
function arguedWasCut(check: EvidenceRecord): boolean {
  const dropped = check.payload[`argued_evidence_ids${DROPPED}`];
  return (typeof dropped === "number" && dropped > 0) || check.payload["argued_evidence_ids"] === undefined;
}

// Why the disconfirmation predicate failed, for a report that would otherwise report
// our own trimming as the critic's finding.
export function disconfirmationUnmet(projection: Projection, hypothesisId: string): string {
  const checks = nullChecksFor(projection, hypothesisId);
  const latest = checks[checks.length - 1];
  if (latest === undefined) return "no argue-the-null pass was run against it";
  if (latest.payload["survives"] !== true) {
    return "the strongest benign explanation was not ruled out against everything now linked to it";
  }
  if (arguedWasCut(latest)) {
    return "the critic ruled the benign explanation out, but its record of what it argued against was too large to keep in full";
  }
  return "the strongest benign explanation was not ruled out against everything now linked to it";
}

// Distinct techniques evidence bearing on this hypothesis actually cited, not
// what the hypothesis was declared to test -- a hunt can find something its
// playbook did not name. Presentation only: nothing here is part of the
// journaled report, so a run's frozen record cannot disagree with a rendering
// of it.
export function citedTechniques(projection: Projection, hypothesisId: string): string[] {
  const cited = projection.links
    .filter((link) => link.hypothesis_id === hypothesisId && link.relation !== "neither")
    .map((link) => projection.evidence.get(link.evidence_id)?.attack_technique)
    .filter((technique): technique is string => typeof technique === "string" && technique !== "");
  return [...new Set(cited)].sort();
}

// Whether anything this finding rests on was attested by the telemetry rather than
// chosen by the adversary. One sensor-attested basis is enough: a connection count and
// an attacker-chosen filename in the same record still leaves the count standing.
//
// Falls back to the record-level boolean where no basis was named, so a ledger written
// before the split reads exactly as it did.
export function sensorAttested(record: EvidenceRecord): boolean {
  const rests = record.rests_on ?? [];
  if (rests.length === 0) return !record.attacker_influenceable;
  return rests.some((basis) => basis.authored === "sensor");
}

export function evidenceStrength(projection: Projection, hypothesisId: string): EvidenceStrength {
  const linked = (relation: LinkRelation): EvidenceRecord[] =>
    projection.links
      .filter((link) => link.hypothesis_id === hypothesisId && link.relation === relation)
      .map((link) => projection.evidence.get(link.evidence_id))
      .filter((record): record is EvidenceRecord => record !== undefined);

  const supporting = linked("supports");
  const contradicting = linked("weakens");
  const allLinked = [...supporting, ...contradicting].map((record) => record.evidence_id);

  return {
    // Distinct systems: ten records out of one tool are one system agreeing with
    // itself, which is not corroboration.
    corroborating_sources: new Set(supporting.map((record) => record.source_system)).size,
    contradicting_records: contradicting.length,
    open_gaps: openGaps(projection, hypothesisId),
    // Vacuously true with no support at all, which is the fail-closed answer.
    // Named for what it gates rather than for what it counts: true when nothing
    // supporting this claim rests on an observation the adversary could not have written.
    attacker_influenceable_only: !supporting.some(sensorAttested),
    survived_disconfirmation: survivedDisconfirmation(projection, hypothesisId, allLinked),
  };
}

// Every predicate a verdict fails, so "not proven" is never a bare no.
// why is the projection and hypothesis the strength was read from, where the caller has
// them: without it a predicate that failed because we trimmed the critic's record reads
// as the critic having found against the hypothesis.
export function unmetPredicates(
  strength: EvidenceStrength,
  verdicts: Verdicts,
  why?: { projection: Projection; hypothesisId: string },
): string[] {
  const unmet: string[] = [];
  if (!strength.survived_disconfirmation) {
    unmet.push(
      why === undefined
        ? "the strongest benign explanation was not ruled out against everything now linked to it"
        : disconfirmationUnmet(why.projection, why.hypothesisId),
    );
  }
  if (strength.corroborating_sources < verdicts.min_corroborating_sources) {
    unmet.push(
      `${strength.corroborating_sources} corroborating source ${strength.corroborating_sources === 1 ? "system" : "systems"}, ${verdicts.min_corroborating_sources} required`,
    );
  }
  if (strength.attacker_influenceable_only) {
    unmet.push("nothing supporting it rests on an observation the telemetry attested rather than the adversary authored");
  }
  if (strength.open_gaps >= verdicts.gap_lock_threshold) {
    unmet.push(`${strength.open_gaps} open visibility ${strength.open_gaps === 1 ? "gap bears" : "gaps bear"} on it`);
  }
  return unmet;
}

export const pairKey = (evidenceId: string, hypothesisId: string) => `${evidenceId} ${hypothesisId}`;

// Observations the lead has seen and not yet ruled on, against every hypothesis
// still standing. Scoped to the latest iteration because that is what it can see.
export function unclassified(projection: Projection): { evidence_id: string; hypothesis_id: string }[] {
  const active = [...projection.hypotheses.values()].filter((hypothesis) => hypothesis.status === "active");
  const observed = [...projection.evidence.values()].filter((record) => record.provenance === "worker");
  if (active.length === 0 || observed.length === 0) return [];

  const latest = Math.max(...observed.map((record) => record.iteration));
  const linked = new Set(projection.links.map((link) => pairKey(link.evidence_id, link.hypothesis_id)));
  return observed
    .filter((record) => record.iteration === latest)
    .flatMap((record) => active.map((hypothesis) => ({ evidence_id: record.evidence_id, hypothesis_id: hypothesis.hypothesis_id })))
    .filter((pair) => !linked.has(pairKey(pair.evidence_id, pair.hypothesis_id)));
}

// What the hunt never ruled on at all. Distinct from unclassified(), which is
// scoped to active hypotheses: by report time the terminal coercion resolved them.
// A "neither" the controller filled in is not a ruling; a real one is.
export function unruledObservations(projection: Projection): number {
  const linked = new Set(projection.links.filter((link) => link.note !== NOT_RULED).map((link) => link.evidence_id));
  return [...projection.evidence.values()].filter(
    (record) => record.provenance === "worker" && !linked.has(record.evidence_id),
  ).length;
}
