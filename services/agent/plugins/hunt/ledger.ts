import type { AgentEvent, CheckpointPayload, PatchPayload, ResolutionPayload } from "../../contracts/events.js";
import type { Narrative } from "./narrative.js";
import { firstTerminal } from "../../ledger/terminal.js";
import type {
  DecisionRecord,
  Directive,
  DispatchRecord,
  EvidenceLink,
  EvidenceRecord,
  Handoff,
  HuntState,
  Hypothesis,
  OpenQuestion,
} from "./types.js";

// What the hunt adds to the domain-free kinds. dispatch, checkpoint, resolution,
// directive, patch and terminal are the harness's and are not restated here.
export type HuntKinds = {
  hypothesis: Hypothesis;
  question: OpenQuestion;
  evidence: EvidenceRecord;
  link: EvidenceLink;
  decision: DecisionRecord;
  handoff: Handoff;
  // The report is a deliverable the fold ignores, so its shape is the report
  // builder's to own rather than the ledger's.
  finalize: unknown;
  // Written at the end and again on request: the latest wins, the earlier ones stay.
  narrative: Narrative;
};

export type HuntEvent = AgentEvent<HuntKinds>;

export class LedgerError extends Error {}

export interface Projection {
  hunt: HuntState;
  hypotheses: Map<string, Hypothesis>;
  questions: Map<string, OpenQuestion>;
  evidence: Map<string, EvidenceRecord>;
  links: EvidenceLink[];
  dispatches: Map<string, DispatchRecord>;
  decisions: DecisionRecord[];
  directives: Directive[];
  checkpoints: Map<string, CheckpointPayload>;
  resolutions: ResolutionPayload[];
  handoffs: Handoff[];
}

function opened(hunt: HuntState): Projection {
  return {
    hunt: structuredClone(hunt),
    hypotheses: new Map(),
    questions: new Map(),
    evidence: new Map(),
    links: [],
    dispatches: new Map(),
    decisions: [],
    directives: [],
    checkpoints: new Map(),
    resolutions: [],
    handoffs: [],
  };
}

// Patched in place rather than replaced, so a field the patch does not name keeps
// the value the record already held.
function applyPatch(view: Projection, payload: PatchPayload, seq: number): void {
  const target =
    payload.target === "hunt"
      ? view.hunt
      : payload.target === "hypothesis"
        ? view.hypotheses.get(payload.id)
        : payload.target === "question"
          ? view.questions.get(payload.id)
          : view.dispatches.get(payload.id);

  if (target === undefined) {
    throw new LedgerError(`patch at seq ${seq} targets unknown ${payload.target} ${payload.id}`);
  }
  Object.assign(target, payload.fields);
}

function exhaustive(event: never): never {
  throw new LedgerError(`no fold arm for ${JSON.stringify(event)}`);
}

export function fold(events: readonly HuntEvent[]): Projection {
  const first = events[0];
  if (first === undefined || first.kind !== "run") {
    throw new LedgerError("ledger does not open with a run event");
  }

  const view = opened((first.payload as unknown as { hunt: HuntState }).hunt);
  const ending = firstTerminal(events);
  for (const event of events.slice(1)) {
    switch (event.kind) {
      case "run":
        throw new LedgerError(`second run event at seq ${event.seq}`);
      case "hypothesis":
        view.hypotheses.set(event.payload.hypothesis_id, structuredClone(event.payload));
        break;
      case "question":
        view.questions.set(event.payload.question_id, structuredClone(event.payload));
        break;
      case "evidence":
        view.evidence.set(event.payload.evidence_id, structuredClone(event.payload));
        break;
      // Upserted, not appended: the lead re-rules on every observation each iteration,
      // and evidenceStrength counting duplicate and self-contradicting links is corrupt,
      // not thorough. The latest ruling is the belief; the ledger holds the earlier ones.
      case "link": {
        const link = structuredClone(event.payload);
        const at = view.links.findIndex(
          (held) => held.evidence_id === link.evidence_id && held.hypothesis_id === link.hypothesis_id,
        );
        if (at === -1) view.links.push(link);
        else view.links[at] = link;
        break;
      }
      case "dispatch":
        view.dispatches.set(
          (event.payload as unknown as DispatchRecord).dispatch_id,
          structuredClone(event.payload) as unknown as DispatchRecord,
        );
        break;
      case "decision":
        view.decisions.push(structuredClone(event.payload));
        break;
      case "directive":
        view.directives.push(structuredClone(event.payload) as unknown as Directive);
        break;
      case "checkpoint":
        view.checkpoints.set(event.payload.checkpoint_id, structuredClone(event.payload));
        break;
      case "resolution":
        view.resolutions.push(structuredClone(event.payload));
        break;
      case "handoff":
        view.handoffs.push(structuredClone(event.payload));
        break;
      case "terminal":
        if (event === ending) Object.assign(view.hunt, { status: "terminal", outcome: event.payload.outcome });
        break;
      case "patch":
        applyPatch(view, event.payload, event.seq);
        break;
      // Where the run was picked back up, which is the worker's history and not
      // the hunt's: no belief moved because a process restarted.
      case "resumed":
        break;
      // One spend event is one model call, summed the way seedFrom() sums them for
      // the harness pool: the two counters read the same events, so they agree by
      // construction. Folded here rather than patched at decision time, so the figure
      // is right mid-iteration too -- which is where a hunt that trips its ceiling
      // stops, since the iteration that crossed it is the one that never finished.
      // Ledgers written before this arm also carry hunt patches naming cost_usd;
      // a patch overwrites rather than adds, and each was written after the spend
      // it summed, so replaying one counts nothing twice.
      case "spend":
        view.hunt.cost_usd += event.payload.cost_usd ?? 0;
        break;
      // The kernel's kinds. A hunt run on the workflow engine writes none of them;
      // they are listed so the fold stays exhaustive over the shared vocabulary.
      case "call":
      case "conclusion":
      case "review":
      case "frame":
      case "content":
      case "child":
      case "finalize":
      case "narrative":
      // join_evidence is offered only with the kernel's own record, never the hunt's.
      case "join":
      // Recall is an input to the run's decisions and never a belief of the hunt's:
      // a fold that read episodic rows would make this projection depend on what
      // other runs concluded, and the fold is one run's own account of itself.
      case "recall":
      // Entity facts likewise inform and settle nothing. A hunt's is its declared-only
      // opening read (#5212); the blind spots it matched are journalled as evidence.
      case "facts":
      // The run's guarded-reader switch and its read of the recall: how it read, not what it found.
      case "guarded_reader":
      case "recall_read":
        // None is state: the narrative is an account of the fold, so it cannot also be
        // an input to it.
        break;
      default:
        // A kind added without a fold arm is a silent hole in the projection, so
        // it fails to compile rather than folding to nothing.
        return exhaustive(event);
    }
  }
  return view;
}
