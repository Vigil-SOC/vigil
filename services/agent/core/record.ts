import { defineTool, type RegisteredTool, type ToolResult } from "../contracts/tool.js";
import type {
  CallClass,
  CallPayload,
  HypothesisPayload,
  HypothesisStatus,
  JoinKey,
  JoinPayload,
  LinkPayload,
  PatchPayload,
  QuestionPayload,
} from "../contracts/events.js";
import { JOIN_KEYS } from "../contracts/events.js";
import { isEmptyResult } from "./call-view.js";
import { isVisibilityGap } from "./security.js";
import type { PluginManifest } from "../contracts/plugin.js";
import type { ToolSpec } from "./spec.js";

// The hypothesis record: beliefs, what bears on each, and what the run could not answer.
// Three kernel tools keep it and one fold reads it; a plugin may supply a richer backend.

export const PROPOSE_TOOL = "propose_hypothesis";
export const LINK_TOOL = "link_evidence";
export const QUESTION_TOOL = "open_question";
// Offered only with the kernel's own backend; listed here so a join never counts as an estate call.
export const JOIN_TOOL = "join_evidence";
export const RECORD_TOOLS = [PROPOSE_TOOL, LINK_TOOL, QUESTION_TOOL, JOIN_TOOL] as const;
// The playbook loader: what it returns is the plugin's own text, never the estate's.
export const SKILL_TOOL = "load_skill";

export type Stance = LinkPayload["relation"];

// What every agent that keeps a record is told about keeping it cheaply: a record
// write in a turn of its own is a model call that looked at nothing.
export const RECORD_GUIDANCE = [
  "## Keeping the record",
  "Write the record in the same turn as your next query, never in a turn of its own. link_evidence proposes a hypothesis by statement as it links.",
].join("\n");

export interface ProposedLink {
  evidence_id: string;
  hypothesis_id: string;
  relation: Stance;
}

// Where the three tools write. Each answers as a tool does, so a refusal reaches
// the model as one and the call is journaled as a defect.
export interface RecordBackend {
  // What link_evidence accepts. The kernel's own takes supports and weakens.
  stances: readonly Stance[];
  // What link_evidence's evidence_id names, for the tool's description.
  evidence: string;
  propose(statement: string): Promise<ToolResult>;
  link(links: readonly ProposedLink[]): Promise<ToolResult>;
  ask(question: string, hypothesisId: string | null): Promise<ToolResult>;
  // join_evidence is offered only where the backend checks joins (the kernel's own).
  join?(left: string, right: string, key: JoinKey, value: string, port: string | null): Promise<ToolResult>;
}

// --- classification ----------------------------------------------------------

// Every result is one of three things, decided here and nowhere else. A gap is the
// estate not answering; a defect is the call being wrong, and is never a gap.
export function classify(result: ToolResult): CallClass {
  if (result.ok) return "served";
  return isVisibilityGap(result.failure) ? "visibility_gap" : "defect";
}

// The server and definition a call ran against, for its ledger entry. Only an
// MCP-served answer carries a definition hash, so nothing else gets either field.
export function servedBy(result: ToolResult): { source_system?: string; definition_hash?: string } {
  return result.ok && result.definitionHash !== undefined ? { source_system: result.sourceSystem, definition_hash: result.definitionHash } : {};
}

// For a call journaled before calls carried their class.
export function classOf(call: CallPayload): CallClass {
  if (call.class !== undefined) return call.class;
  if (call.ok) return "served";
  return call.failure === "timeout" || call.failure === "unavailable" || call.failure === "backend_error" ? "visibility_gap" : "defect";
}

// The tools that answer only an optional need: their failure is no blind spot.
export function optionalTools(plugin: PluginManifest, tools: readonly ToolSpec[]): ReadonlySet<string> {
  const optional = new Set(plugin.optional ?? []);
  return new Set(tools.filter((tool) => typeof tool["provides"] === "string" && optional.has(tool["provides"])).map((tool) => tool.id));
}

// The run could not look, and its answer rests on nothing it saw (#3248): the ledger holds a
// blind spot -- a call the estate failed, or a need no tool here answers -- and no ref in
// `rests` is a served estate call. One gap beside a result the answer stands on is not this.
// A failed call to a tool in `optional` (one answering an optional need) is no blind spot.
export function starved(
  events: readonly { kind: string; payload: unknown }[],
  rests: readonly string[],
  optional: ReadonlySet<string> = new Set(),
): boolean {
  const calls = events.filter((event) => event.kind === "call").map((event) => event.payload as CallPayload);
  const blind =
    events.some((event) => event.kind === "unbound") ||
    calls.some((call) => classOf(call) === "visibility_gap" && !optional.has(call.tool));
  if (!blind) return false;
  const wanted = new Set(rests);
  const bookkeeping = new Set<string>([SKILL_TOOL, ...RECORD_TOOLS]);
  return !calls.some((call) => wanted.has(call.ref) && !bookkeeping.has(call.tool) && classOf(call) === "served");
}

// --- the fold ----------------------------------------------------------------

export interface RecordView {
  hypotheses: Map<string, HypothesisPayload>;
  links: LinkPayload[];
  questions: Map<string, QuestionPayload>;
  joins: JoinPayload[];
}

// Patches are applied too: a plugin that moves a hypothesis's status patches it.
export function recordOf(events: readonly { kind: string; payload: unknown }[]): RecordView {
  const view: RecordView = { hypotheses: new Map(), links: [], questions: new Map(), joins: [] };
  for (const event of events) {
    if (event.kind === "hypothesis") {
      const payload = event.payload as HypothesisPayload;
      view.hypotheses.set(payload.hypothesis_id, { ...payload });
    } else if (event.kind === "link") {
      view.links.push(event.payload as LinkPayload);
    } else if (event.kind === "join") {
      view.joins.push(event.payload as JoinPayload);
    } else if (event.kind === "question") {
      const payload = event.payload as QuestionPayload;
      view.questions.set(payload.question_id, { ...payload });
    } else if (event.kind === "patch") {
      const patch = event.payload as PatchPayload;
      const target =
        patch.target === "hypothesis" ? view.hypotheses.get(patch.id) : patch.target === "question" ? view.questions.get(patch.id) : undefined;
      if (target !== undefined) Object.assign(target, patch.fields);
    }
  }
  return view;
}

// --- the rows a screen reads --------------------------------------------------

export interface BearsOn {
  hypothesis_id: string;
  relation: Stance;
}

export interface RecordStanding {
  hypothesis_id: string;
  statement: string;
  status: HypothesisStatus;
  supports: number;
  weakens: number;
  // The evidence rows the caller counts that take no stance on this belief.
  neither: number;
  resolution_reason: string | null;
  provenance: string;
}

export interface RecordQuestion {
  question_id: string;
  question: string;
  hypothesis_id: string | null;
}

export interface RecordRows {
  hypotheses: RecordStanding[];
  // Keyed by evidence id: evidence attached to nothing has no entry.
  bears_on: Map<string, BearsOn[]>;
  open_questions: RecordQuestion[];
}

// What any ledger that keeps a record shows a reader. `evidence` is the rows the caller
// counts neither over, which differs by plugin. A row linked to the same hypothesis twice
// was re-weighed: the later stance stands, where the first one was.
export function recordRows(
  record: { hypotheses: ReadonlyMap<string, HypothesisPayload>; links: readonly LinkPayload[]; questions: ReadonlyMap<string, QuestionPayload> },
  evidence: Iterable<string>,
): RecordRows {
  const links = [...new Map(record.links.map((link) => [`${link.evidence_id} ${link.hypothesis_id}`, link])).values()];
  const counted = [...evidence];
  const bears_on = new Map<string, BearsOn[]>();
  for (const { evidence_id, hypothesis_id, relation } of links) bears_on.set(evidence_id, [...(bears_on.get(evidence_id) ?? []), { hypothesis_id, relation }]);
  const hypotheses = [...record.hypotheses.values()].map(({ hypothesis_id, statement, status, resolution_reason, provenance }) => {
    const own = links.filter((link) => link.hypothesis_id === hypothesis_id);
    const taken = new Set(own.filter((link) => link.relation !== "neither").map((link) => link.evidence_id));
    return {
      hypothesis_id,
      statement,
      status,
      supports: own.filter((link) => link.relation === "supports").length,
      weakens: own.filter((link) => link.relation === "weakens").length,
      neither: counted.filter((id) => !taken.has(id)).length,
      resolution_reason,
      provenance,
    };
  });
  const open_questions = [...record.questions.values()]
    .filter((question) => question.status === "open")
    .map(({ question_id, question, hypothesis_id }) => ({ question_id, question, hypothesis_id }));
  return { hypotheses, bears_on, open_questions };
}

export interface VisibilityGap {
  ref: string;
  tool: string;
  failure: string | null;
}

// What the run could not answer, declared: questions never closed, what it said it could
// not settle, and every call the estate failed to answer.
export interface DeclaredGaps {
  open_questions: string[];
  declared: string[];
  visibility: VisibilityGap[];
}

// How many claims the record holds, whatever became of them.
export function claimCount(events: readonly { kind: string; payload: unknown }[]): number {
  return recordOf(events).hypotheses.size;
}

export function declaredGaps(
  events: readonly { kind: string; payload: unknown }[],
  calls: readonly CallPayload[],
  declared: readonly string[] = [],
): DeclaredGaps {
  const record = recordOf(events);
  return {
    open_questions: [...record.questions.values()].filter((question) => question.status === "open").map((question) => question.question),
    declared: [...declared],
    visibility: calls.filter((call) => classOf(call) === "visibility_gap").map((call) => ({ ref: call.ref, tool: call.tool, failure: call.failure })),
  };
}

// The record bears on a cited ref: a supports or weakens link to a served call, or to an
// evidence record that names one among the calls it rests on (`call_refs`, which a plugin
// with records of its own keeps). What a guarded answer must stand on when the plugin
// requires a record.
export function grounded(events: readonly { kind: string; payload: unknown }[], calls: readonly CallPayload[], cited: readonly string[]): boolean {
  const served = new Set(calls.filter((call) => classOf(call) === "served").map((call) => call.ref));
  const wanted = new Set(cited);
  const rests = new Map<string, readonly string[]>();
  for (const event of events) {
    const row = event.kind === "evidence" ? (event.payload as { evidence_id?: unknown; call_refs?: unknown }) : null;
    if (typeof row?.evidence_id === "string" && Array.isArray(row.call_refs)) rests.set(row.evidence_id, row.call_refs as string[]);
  }
  return recordOf(events).links.some(
    (link) => link.relation !== "neither" && [link.evidence_id, ...(rests.get(link.evidence_id) ?? [])].some((ref) => served.has(ref) && wanted.has(ref)),
  );
}

// --- the tools ---------------------------------------------------------------

function local(id: string, description: string, parameters: Record<string, unknown>, execute: (args: Record<string, unknown>) => Promise<ToolResult>): RegisteredTool {
  return defineTool({ id, description, parameters, execute }, { maxRows: 50, timeoutMs: 600_000 }, true);
}

export function recordTools(backend: RecordBackend): RegisteredTool[] {
  return [
    local(
      PROPOSE_TOOL,
      "Put one claim about what is happening on the record. Returns its id.",
      { type: "object", additionalProperties: false, required: ["statement"], properties: { statement: { type: "string" } } },
      async (args) => {
        const statement = typeof args["statement"] === "string" ? args["statement"].trim() : "";
        if (statement === "") return refusedWith("a hypothesis needs a statement");
        return backend.propose(statement);
      },
    ),
    local(
      LINK_TOOL,
      `Record how evidence bears on hypotheses. evidence_id is ${backend.evidence}. Name each hypothesis by hypothesis_id, or by statement to propose it here. Failed or empty results are not evidence.`,
      {
        type: "object",
        additionalProperties: false,
        required: ["links"],
        properties: {
          links: {
            type: "array",
            items: {
              type: "object",
              additionalProperties: false,
              required: ["evidence_id", "stance"],
              properties: {
                evidence_id: { type: "string" },
                hypothesis_id: { type: "string" },
                statement: { type: "string" },
                stance: { type: "string", enum: [...backend.stances] },
              },
            },
          },
        },
      },
      async (args) => {
        const raw = Array.isArray(args["links"]) ? (args["links"] as Record<string, unknown>[]) : [];
        if (raw.length === 0) return refusedWith("name at least one link");
        const bad = raw.find((one) => !backend.stances.includes(String(one["stance"] ?? "") as Stance));
        if (bad !== undefined) return refusedWith(`stance must be one of ${backend.stances.join(", ")}`);
        const unnamed = raw.find((one) => typeof one["hypothesis_id"] !== "string" && typeof one["statement"] !== "string");
        if (unnamed !== undefined) return refusedWith("each link names a hypothesis_id, or a statement to propose one");
        // A statement is proposed once however many links name it, before any link
        // is written: one call keeps a whole step of the record.
        const proposed = new Map<string, string>();
        for (const one of raw) {
          const statement = typeof one["hypothesis_id"] === "string" ? null : String(one["statement"]).trim();
          if (statement === null || statement === "" || proposed.has(statement)) continue;
          const result = await backend.propose(statement);
          const id = result.ok ? (result.rows[0] as { hypothesis_id?: unknown } | undefined)?.hypothesis_id : undefined;
          if (typeof id !== "string") return result.ok ? refusedWith(`could not propose: ${statement}`) : result;
          proposed.set(statement, id);
        }
        const links = raw.map((one) => ({
          evidence_id: String(one["evidence_id"] ?? ""),
          hypothesis_id: typeof one["hypothesis_id"] === "string" ? one["hypothesis_id"] : (proposed.get(String(one["statement"]).trim()) ?? ""),
          relation: String(one["stance"]) as Stance,
        }));
        const linked = await backend.link(links);
        return linked.ok && proposed.size > 0 ? okWith([...linked.rows, { proposed: Object.fromEntries(proposed) }]) : linked;
      },
    ),
    local(
      QUESTION_TOOL,
      "Record a question you could not settle. It is reported as a gap.",
      { type: "object", additionalProperties: false, required: ["question"], properties: { question: { type: "string" }, hypothesis_id: { type: "string" } } },
      async (args) => {
        const question = typeof args["question"] === "string" ? args["question"].trim() : "";
        if (question === "") return refusedWith("a question needs text");
        return backend.ask(question, typeof args["hypothesis_id"] === "string" ? args["hypothesis_id"] : null);
      },
    ),
    ...(backend.join === undefined ? [] : [joinTool(backend.join.bind(backend))]),
  ];
}

function joinTool(join: NonNullable<RecordBackend["join"]>): RegisteredTool {
  return local(
    JOIN_TOOL,
    "State that two results you read are the same event, on a key both of them hold: a trace, MCP session, conversation or tool call id, a principal, " +
      "or a client address with its port. The value must appear in both results. Time alone joins nothing; a pair you cannot join is an open_question.",
    {
      type: "object",
      additionalProperties: false,
      required: ["left_ref", "right_ref", "key", "value"],
      properties: {
        left_ref: { type: "string" },
        right_ref: { type: "string" },
        key: { type: "string", enum: [...JOIN_KEYS] },
        value: { type: "string", description: "The shared value; for client_address, the address alone." },
        port: { type: "string", description: "For client_address only: the port both records hold." },
      },
    },
    async (args) => {
      const text = (name: string) => (typeof args[name] === "string" || typeof args[name] === "number" ? String(args[name]).trim() : "");
      const [left, right, key, value, port] = ["left_ref", "right_ref", "key", "value", "port"].map(text) as [string, string, string, string, string];
      if (!(JOIN_KEYS as readonly string[]).includes(key)) return refusedWith(`key must be one of ${JOIN_KEYS.join(", ")}; time alone joins nothing`);
      if (left === "" || right === "" || left === right) return refusedWith("a join names two different refs");
      if (value === "") return refusedWith("a join needs the value both results hold");
      if (TIMESTAMP.test(value)) return refusedWith("a time joins nothing: name a key both results hold, or open_question for the link");
      if (key === "client_address" && !/^\d{1,5}$/.test(port)) return refusedWith("client_address joins on an address and its port; an address alone joins nothing");
      return join(left, right, key as JoinKey, value, key === "client_address" ? port : null);
    },
  );
}

// --- what a join is checked against -------------------------------------------

const TIMESTAMP = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}|$)/;
const WORD = /[A-Za-z0-9]/;
// What continues a value when a word character follows it: alice is not alice@corp.example nor CORP\alice.
const JOINER = /[.:_\-@\\/]/;

// The records a result holds, as the model read it: its JSON rows, else its lines. The
// <vigil:tool_result> wrapper and the row count line are not the estate's text, so they can
// supply no match. A record that cannot be told apart from its neighbours is split finer, never
// merged: a cut result's rows are one line of JSON, so it is split where one object ends.
function recordsIn(result: string): string[] {
  const body = result.replace(/^<vigil:tool_result[^>]*>\n?/, "").replace(/\n?<\/vigil:tool_result>$/, "");
  const rows = body.replace(/^\d+ rows?\b[^\n]*\n?/, "");
  try {
    const parsed: unknown = JSON.parse(rows);
    const list: unknown[] = Array.isArray(parsed) ? parsed : [parsed];
    // A tool that wraps its answer holds its records inside: rows in an array ({total, results: [...]}),
    // or text ([{output}]), as rowsIn reads them.
    const only = list.length === 1 && list[0] !== null && typeof list[0] === "object" ? (list[0] as Record<string, unknown>) : null;
    if (only !== null && typeof only["output"] === "string") return only["output"].split("\n");
    const inner = only === null ? undefined : Object.values(only).find((one) => Array.isArray(one) && one.some((item) => item !== null && typeof item === "object"));
    return (Array.isArray(inner) ? inner : list).map((one) => leaves(one).join("\n"));
  } catch {
    return rows.split("\n").flatMap((line) => line.split(/\}\s*,\s*\{/));
  }
}

// A row's values, never its field names.
function leaves(value: unknown): string[] {
  if (value === null || value === undefined) return [];
  if (typeof value !== "object") return [String(value)];
  return (Array.isArray(value) ? value : Object.values(value)).flatMap(leaves);
}

// The value as a whole token: no character either side continues an id, address or name, so
// 10.0.0.1 is not found in 10.0.0.12 nor in 10.0.0.1.5. Hex ids match in any case.
export function holdsToken(text: string, value: string): boolean {
  const fold = /^[0-9a-f-]+$/i.test(value);
  const hay = fold ? text.toLowerCase() : text;
  const needle = fold ? value.toLowerCase() : value;
  const continues = (at: number, step: number): boolean => {
    const one = hay[at] ?? "";
    if (WORD.test(one)) return true;
    return JOINER.test(one) && WORD.test(hay[at + step] ?? "");
  };
  for (let at = hay.indexOf(needle); at !== -1; at = hay.indexOf(needle, at + 1)) {
    if (!continues(at - 1, -1) && !continues(at + needle.length, 1)) return true;
  }
  return false;
}

// One record holds the key: an address and its port in one row (or one line), separately
// or written together as address:port.
function recordHolds(record: string, value: string, port: string | null): boolean {
  if (port === null) return holdsToken(record, value);
  const joined = value.includes(":") ? `[${value}]:${port}` : `${value}:${port}`;
  return holdsToken(record, joined) || (holdsToken(record, value) && holdsToken(record, port));
}

export function okWith(rows: readonly unknown[]): ToolResult {
  return { ok: true, rows, rowCount: rows.length, capped: false, sourceSystem: "record" };
}

export function refusedWith(detail: string): ToolResult {
  return { ok: false, failure: { kind: "refused", detail } };
}

// --- the kernel's own backend --------------------------------------------------

export interface KernelRecordPorts {
  read(): Promise<readonly { kind: string; payload: unknown }[]>;
  write(kind: "hypothesis" | "link" | "question" | "join", payload: HypothesisPayload | LinkPayload | QuestionPayload | JoinPayload): Promise<void>;
}

// Why a ref is not evidence, in link's words; null when it is.
function notEvidence(ref: string, call: CallPayload | undefined): string | null {
  if (call === undefined) return `${ref} is not a result this run holds`;
  const kind = classOf(call);
  if (kind !== "served") return `${ref} was a ${kind === "defect" ? "defective call" : "visibility gap"}, not evidence`;
  // A search that found nothing is a gap, not an answer: it bears on no explanation.
  if (isEmptyResult(call.result)) return `${ref} found nothing, which bears on no explanation; open_question for what it could not see`;
  return null;
}

// Evidence is a call ref, and only one whose call was served and found something: linking a
// refused call, a timeout, or an empty search would count a blind spot as an observation.
export function kernelRecord(ports: KernelRecordPorts): RecordBackend {
  return {
    stances: ["supports", "weakens"],
    evidence: "the ref a tool result opened with, such as r3",
    propose: async (statement) => {
      const record = recordOf(await ports.read());
      const hypothesis_id = `h${record.hypotheses.size + 1}`;
      await ports.write("hypothesis", { hypothesis_id, statement, status: "active", provenance: "agent", resolution_reason: null });
      return okWith([{ hypothesis_id }]);
    },
    link: async (links) => {
      const events = await ports.read();
      const record = recordOf(events);
      const calls = events.filter((event) => event.kind === "call").map((event) => event.payload as CallPayload);
      const byRef = new Map(calls.map((call) => [call.ref, call]));
      for (const one of links) {
        if (!record.hypotheses.has(one.hypothesis_id)) return refusedWith(`${one.hypothesis_id} is not on the record; propose it first`);
        const wrong = notEvidence(one.evidence_id, byRef.get(one.evidence_id));
        if (wrong !== null) return refusedWith(wrong);
      }
      for (const one of links) await ports.write("link", one);
      return okWith([{ linked: links.length }]);
    },
    // Checked against the text the model read of each side, never its own say-so.
    join: async (left, right, key, value, port) => {
      const calls = (await ports.read()).filter((event) => event.kind === "call").map((event) => event.payload as CallPayload);
      const byRef = new Map(calls.map((call) => [call.ref, call]));
      for (const ref of [left, right]) {
        const call = byRef.get(ref);
        const wrong = notEvidence(ref, call);
        if (wrong !== null) return refusedWith(wrong);
        if ((RECORD_TOOLS as readonly string[]).includes(call!.tool) || call!.tool === SKILL_TOOL) return refusedWith(`${ref} is the record's own, not a result from the estate`);
      }
      const shown = port === null ? value : `${value} port ${port}`;
      for (const ref of [left, right]) {
        if (!recordsIn(byRef.get(ref)!.result).some((record) => recordHolds(record, value, port))) {
          const where = port === null ? "as a whole value" : "in one record";
          return refusedWith(`${ref} does not hold ${shown} ${where}, so it joins nothing; open_question for the link, naming the field that would join it`);
        }
      }
      const joined = port === null ? value : value.includes(":") ? `[${value}]:${port}` : `${value}:${port}`;
      await ports.write("join", { left_ref: left, right_ref: right, key, value: joined });
      return okWith([{ joined: `${left} ${right}`, key, value: joined }]);
    },
    ask: async (question, hypothesisId) => {
      const record = recordOf(await ports.read());
      if (hypothesisId !== null && !record.hypotheses.has(hypothesisId)) return refusedWith(`${hypothesisId} is not on the record`);
      const question_id = `q${record.questions.size + 1}`;
      await ports.write("question", { question_id, question, status: "open", hypothesis_id: hypothesisId });
      return okWith([{ question_id }]);
    },
  };
}
