import type { DroppedSuggestion, OutsideInfluence, ProposedAction, ResolutionPayload, RunOutcome, StopCause, TerminalHandoff } from "../../contracts/events.js";
import { httpAnswers } from "../../core/answers.js";
import { errorFields, logger } from "../../core/log.js";
import { bridgeHeaders, RunRefused } from "../../core/principal.js";

const log = logger("agent.mirror");

// Where a run's progress goes for a human to read, and where a human's answer
// comes back from. The ledger stays the record; this is the copy the UI reads.
export interface PhaseUpdate {
  phase_id: string;
  agent: string;
  name: string;
  order: number;
  status: "running" | "completed" | "failed" | "pending_approval";
  // How a gate on this step was answered. Absent means the step has no gate, so
  // the row keeps whatever it already said.
  approval_state?: "approved" | "rejected";
  output?: Record<string, unknown>;
  error?: string;
  checkpoint_id?: string;
  question?: string;
  // Set when the pause is one call. The approval records both, and the invoke
  // door refuses the call unless that record is the one a person approved.
  tool?: string;
  args?: string;
}

// How a run ended, as the console records it. summary is the deliverable, cost is
// what it took, handoffs are the case files it wants someone else to pick up, and
// proposed_actions the actions it wants a person to approve.
export interface TerminalResult {
  outcome: RunOutcome;
  reason: string;
  stop_cause?: StopCause | undefined;
  summary: string;
  cost_usd?: number;
  // The instant the run finished. The row's finished_at, not the arrival of this post.
  finished_at?: string;
  handoffs?: TerminalHandoff[];
  proposed_actions?: ProposedAction[];
  dropped_suggestions?: DroppedSuggestion[];
  disposition?: string;
  // What the report stands on, from the terminal; absent where the run did not say.
  capped?: boolean;
  citation_count?: number;
  grounded?: boolean;
  blind_spots?: number;
  unserved_tools?: string[];
  guide_questions?: number;
  guide_answered?: number;
  outside_influence?: OutsideInfluence;
  asked?: string;
  held_because?: string;
  review?: string;
  stopped_by?: string;
}

// Where a run stands while it is still open. paused is a run waiting on someone
// with no phase to say so (a hunt out of turns or budget); running is it going
// again. reason is why it waits ("" clears it) and cost_usd what it has spent so
// far, so a live run's cost reads right. Absent fields leave the row as it is.
export interface StatusUpdate {
  status: "running" | "paused";
  reason?: string;
  cost_usd?: number;
}

// decisions is the only inbound direction: a human answers over there, and this
// side journals what comes back, so the ledger keeps its single writer.
// How far a hunt has got: the iteration it has finished and the cost ceiling it runs
// under, extensions included, so a list of cases can say "step 8 of $15" without
// reading the ledger.
export interface ProgressUpdate {
  iteration: number;
  max_cost_usd: number;
}

export interface Mirror {
  // Whether a human can answer through this one. Losing progress does not change
  // a run; a gate nobody can see or answer stops it for good.
  readonly answerable: boolean;
  phase(runId: string, update: PhaseUpdate): Promise<void>;
  terminal(runId: string, result: TerminalResult): Promise<void>;
  // Not a terminal: the run stays open, so this never finalizes it. Answers whether
  // it landed, so a caller that skips repeats can tell a write it must try again.
  status(runId: string, update: StatusUpdate): Promise<boolean>;
  // A case handed to IR mid-run, filed the moment it is journaled rather than
  // held back until the run ends. A hunt escalates and keeps hunting, so its
  // terminal can be an hour of parking away -- or never arrive, if the run parks
  // for good. The terminal still carries the same handoffs, so the backend that
  // takes this must be idempotent per case.
  //
  // The one update that answers whether it landed, because it is the one whose
  // failure the terminal cannot cover: a run that parks for good writes no
  // terminal, so a push nobody retries is a case IR never receives. false means
  // "not filed, ask again"; the caller decides when to stop.
  handoff(runId: string, handoff: TerminalHandoff): Promise<boolean>;
  // Alerts a hunt's evidence cites, for the backend to link to the hunt's case. Like
  // handoff it answers whether it landed, and the backend is idempotent per finding,
  // so a caller that is unsure may ask again.
  findings(runId: string, findingIds: readonly string[]): Promise<boolean>;
  // Where a hunt stands, after each iteration whatever it left the run as. Like
  // findings it answers whether it landed; the backend overwrites, so asking again is safe.
  progress(runId: string, update: ProgressUpdate): Promise<boolean>;
  decisions(runId: string): Promise<ResolutionPayload[]>;
}

// A run whose progress nobody is watching still runs. Used by tests and by any
// deployment with no backend to mirror into.
export const nullMirror: Mirror = {
  answerable: false,
  phase: async () => {},
  terminal: async () => {},
  status: async () => true,
  // true, not false: there is nowhere to file to, so the escalation is as filed as
  // it will ever be. Reporting failure here would have a caller that retries on it
  // re-asking a no-op on every iteration for the life of the run.
  handoff: async () => true,
  findings: async () => true,
  progress: async () => true,
  decisions: async () => [],
};

export interface MirrorOptions {
  url: string;
  token: string;
  principal?: string;
  fetch?: typeof globalThis.fetch;
}

export function httpMirror(options: MirrorOptions): Mirror {
  const call = options.fetch ?? globalThis.fetch;
  const base = options.url.replace(/\/$/, "");
  const headers = bridgeHeaders(options.token, options.principal);

  // Progress is not the run. A backend that cannot take an update must not fail
  // the phase that produced it, so this reports and carries on -- and answers
  // whether it landed, for the one caller that has to know. A 403 is the one
  // exception: the run's own principal was refused, and no later call will fare better.
  const post = async (path: string, body: unknown): Promise<boolean> => {
    let response: Response;
    try {
      response = await call(`${base}${path}`, { method: "POST", headers, body: JSON.stringify(body) });
    } catch (error) {
      log.warn("mirror failed", { path, ...errorFields(error) });
      return false;
    }
    if (response.status === 403) throw new RunRefused();
    if (!response.ok) log.warn("mirror was refused", { path, status: response.status });
    return response.ok;
  };

  return {
    answerable: true,
    // Discarded here: a phase or a terminal that did not land has no second chance
    // to take, and the ledger is the record either way.
    phase: async (runId, update) => void (await post(`/${encodeURIComponent(runId)}/phases`, update)),
    terminal: async (runId, result) => void (await post(`/${encodeURIComponent(runId)}/terminal`, result)),
    status: (runId, update) => post(`/${encodeURIComponent(runId)}/status`, update),
    handoff: (runId, handoff) => post(`/${encodeURIComponent(runId)}/handoff`, handoff),
    findings: (runId, findingIds) => post(`/${encodeURIComponent(runId)}/findings`, { finding_ids: findingIds }),
    progress: (runId, update) => post(`/${encodeURIComponent(runId)}/progress`, update),
    decisions: httpAnswers(options),
  };
}
