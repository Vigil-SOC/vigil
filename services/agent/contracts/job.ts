// One of the four Phase-0 contracts. Consumed by the resume path, deployment,
// and the Python backend, which enqueues plain JSON and writes no ledger.

import type { RunKind, RunPayload } from "./events.js";
import type { SkillSpec } from "./plugin.js";

export const JOB_SCHEMA_VERSION = 1;

// No colon: BullMQ's Node library refuses a queue name containing one, while
// its Python library accepts it and writes the keys anyway. Keys are bull:agent-runs:*.
export const RUN_QUEUE = "agent-runs";

interface JobBase {
  schema_version: number;
  run_id: string;
  run_kind: RunKind;
  enqueued_at: string;
  enqueued_by: string;
  // API-signed token for the run. Absent for a system run that predates one,
  // and on a resume, which reads it back off the ledger instead.
  principal?: string;
  // In the clear, so this process never decodes the token. The actor is the
  // agent principal. origin is what started the run.
  actor?: string;
  origin?: RunPayload["origin"];
  // The W3C traceparent of whoever enqueued it, so the run's spans continue that
  // request's trace. Optional: absent when tracing is off, and on any older job.
  traceparent?: string;
  // The case the run was started on, when there is one. Put on the run's root span
  // and journaled with the spec (sections.refs), so a resume carries it too.
  case_id?: string;
}

// References rather than resolved content: the worker resolves them and journals
// the result into the run event, so Python never writes the ledger (D2).
export interface StartRequest {
  arch: string;
  playbook: string;
  config: string;
  prompt: string;
  overrides?: Record<string, unknown>;
  // What the caller wants tested, beside what the playbook states. Per-run, so it is
  // not resolvable from the reference.
  hypotheses?: string[];
  // What each of those claims is about, keyed by the statement rather than paired
  // by position: an order the caller cannot see is not an order they can get right.
  // Values are `type:value` keys, the form the hunt already writes an entity in.
  hypothesis_subjects?: Record<string, string[]>;
  // Entity Keys the run opens its episodic read on, minted Python-side by the one rule.
  // Optional and additive, so a job queued before the field existed still parses.
  recall_keys?: string[];
  // How many turns this run may take. Per-run for the same reason; absent leaves the
  // config's.
  iterations?: number;
  // Whether a person approves the hypotheses before the hunt spends anything. The policy
  // defaults to auto, so a headless run advances with nobody to ask.
  approve_hypotheses?: boolean;
  // An operator's plugin manifest (YAML) for an investigate run, in place of
  // plugins/investigate, and the skills it names that the bundled library lacks,
  // resolved Python-side. Journaled on the spec, so a resume needs no request.
  manifest?: string;
  manifest_skills?: SkillSpec[];
  // The skills an operator added, less any a content scan holds, resolved Python-side.
  // Every run is offered them beside its plugin's own. Journaled on the spec.
  added_skills?: SkillSpec[];
  // The declared zone a hunt starts on (#5212), resolved Python-side by core/site.py:
  // its selectors are the hunt's scope, and its overlapping blind spots open as gaps.
  zone?: ZoneScope;
  // A model named for this one hunt, checked Python-side (core/llm/target.py): the
  // playbook resolves on it in place of the investigation assignment. The resolved
  // config is journaled with the run event, so a resume keeps it.
  model?: RunModel;
}

export interface RunModel {
  // The provider row's id, which the API resolves to the gateway's name.
  provider: string;
  provider_type?: string;
  model: string;
  effort?: string;
}

// A blind spot of the applied site revision, as the zone's resolution carries it.
export interface ZoneBlindSpot {
  what: string;
  selectors: string[];
  file: string;
  line: number;
  revision: string;
}

export interface ZoneScope {
  name: string;
  selectors: string[];
  file: string;
  line: number;
  revision: string;
  blind_spots: ZoneBlindSpot[];
}

// A resume carries no request, so a resume path that read one would not compile.
// That is the "resumable from the payload plus the ledger" guarantee, as a type.
export type RunJob =
  | (JobBase & { reason: "start"; request: StartRequest })
  | (JobBase & { reason: "resume" });

// jobId = run_id for a start, so a double POST dedupes in BullMQ. A resume takes a
// fresh id and does not dedupe: run-level exclusion is the lease's, which is stronger.
//
// Joined with a dash for the same reason RUN_QUEUE holds no colon: BullMQ refuses a
// custom id containing one, and the sweeper's add is the only caller -- a throw there
// means no parked or crashed run is ever resumed.
export function jobIdFor(job: RunJob, attempt: string): string {
  return job.reason === "start" ? job.run_id : `${job.run_id}-${attempt}`;
}
