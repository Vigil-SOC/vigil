// Evidence tool registry (spec §12): the read-only guard, timeouts, and the refs a run cites its searches by.
// A ref is the kernel's own (r1, r2, ... by position on the run's ledger): the kernel mints it for a search a
// model makes, and this registry for one the code makes, and both are journaled as `call` events.
import { CALL_REF } from "../../../../core/agent.js";
import type { CallPayload } from "../../../../contracts/events.js";
import { FAILURE_KIND_PROPS, isFailureKind, type FailureKind } from "../../../../contracts/sharedFacts.generated.js";
import { neverRanIn } from "../../../../core/call-view-frozen.js";
import { conform, refusalOf } from "../../../../core/stream.js";
import type { Domain } from "../types.js";

export interface ToolContext {
  allowedDomains: Domain[];
  allDomains: Domain[];
  timeoutMs: number;
  range: [string, string]; // the data's time range
  focusTime?: string; // the move's target time: the default search window is built around it
  beforeMs?: number; // how far back the default window reaches from focusTime
  minCount?: number; // mapping mode: only stats rows seen at least this often come back
}
// count: how many results a search found, stated by the tool so no reader parses it back out of data.
// kind: how a failed call failed: "refused" for a search the tool's own guard turned away before running it,
// "backend_error" for a throw or an unknown tool. A tool may leave it unset on a failed search; that is read as
// backend_error.
export interface ToolResult { ok: boolean; data?: string; error?: string; count?: number; kind?: FailureKind }

export interface EvidenceTool<I = any> {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>; // JSON Schema: the kernel offers it, `run` holds the input to it
  readOnly: true;
  run(input: I, ctx: ToolContext): Promise<ToolResult>;
}

export interface ToolCallRecord { toolCallId: string; tool: string; input: unknown; result: ToolResult }

export interface ToolRegistry {
  readonly callCount: number;
  readonly uncitable?: ReadonlySet<string>; // refs of calls that never ran (refused): numbered, but not evidence
  readonly coverage?: Record<string, number>; // searches so far per sourcetype, run-wide
  list(): EvidenceTool[];
  call(name: string, input: unknown, ctx: ToolContext): Promise<ToolCallRecord>;
  inputOf?(ref: string): unknown; // the input a past call ran with (baseline checks)
  outputOf?(ref: string): string | undefined; // what a past call returned (routine checks)
}

const REF = new RegExp(`^${CALL_REF}(\\d+)$`);

// Whether a call never ran: the kernel refused it (a tool never granted), or the tool did before running (the SPL
// guard). Both are on the ledger as failed calls; this is the one reading of them, live, on resume and in the
// projection. null: undetermined, a failed call whose kind is missing or unrecognised; it is neither evidence nor
// coverage, so callers count a call as having run only on `=== false`.
export function neverRan(call: Pick<CallPayload, "ok" | "failure" | "result">): boolean | null {
  if (call.ok) return false;
  if (!isFailureKind(call.failure)) return null;
  // Before a refusal was journaled as its own kind, the guard's refusals were backend_error, said only in the text.
  return call.failure === "backend_error" ? neverRanIn(call.result) : FAILURE_KIND_PROPS[call.failure].never_ran;
}

// A ref is citable when the run has issued it (positions 1..callCount) and the call ran.
export function issued(tools: Pick<ToolRegistry, "callCount" | "uncitable">, ref: string): boolean {
  const m = REF.exec(ref);
  return m !== null && ref === `${CALL_REF}${Number(m[1])}` && Number(m[1]) >= 1 && Number(m[1]) <= tools.callCount && !tools.uncitable?.has(ref);
}

// The sourcetypes a search reads (not the ones it excludes with NOT), counted for coverage: sourcetype=x and
// sourcetype IN (x, y). A wildcard names no source: the code's presence lookups (sweep.ts) search sourcetype=* and
// are not counted, live or on resume.
export function searchedSourcetypes(input: unknown): string[] {
  const spl = String((input as { spl?: unknown })?.spl ?? "");
  const one = [...spl.matchAll(/(NOT\s+)?sourcetype\s*=\s*"?([^"\s|)]+)"?/gi)].filter((m) => !m[1]).map((m) => m[2]!);
  const listed = [...spl.matchAll(/(NOT\s+)?sourcetype\s+IN\s*\(([^)]*)\)/gi)].filter((m) => !m[1]).flatMap((m) => m[2]!.split(",").map((x) => x.trim().replace(/^"|"$/g, "")));
  return [...new Set([...one, ...listed])].filter((st) => st && !st.includes("*"));
}

// Journals a search the code made itself (the kernel journals the ones a model makes).
export type Journal = (call: ToolCallRecord & { ms: number }) => Promise<void>;

export class Registry implements ToolRegistry {
  private tools = new Map<string, EvidenceTool>();
  // seq: the calls already on the ledger, so the next ref follows them.
  constructor(private seq = 0, private journal?: Journal) {}
  register(t: EvidenceTool): this {
    if ((t as { readOnly: unknown }).readOnly !== true) throw new Error(`tool ${t.name} is not read-only; refused`);
    this.tools.set(t.name, t);
    return this;
  }
  readonly coverage: Record<string, number> = {};
  private inputs = new Map<string, unknown>();
  inputOf(ref: string) { return this.inputs.get(ref); }
  private outputs = new Map<string, string>();
  outputOf(ref: string) { return this.outputs.get(ref); }
  list() { return [...this.tools.values()]; }
  get callCount() { return this.seq; }

  readonly uncitable = new Set<string>();

  // A call the ledger holds, as the kernel or the code journaled it: citable from here on, unless it never ran
  // (it still takes its number, so refs are never renumbered, but it is no evidence and not coverage).
  note(ref: string, input: unknown, output: string, ran = true): void {
    this.seq = Math.max(this.seq, Number(REF.exec(ref)?.[1] ?? 0));
    this.inputs.set(ref, input);
    this.outputs.set(ref, output);
    if (!ran) { this.uncitable.add(ref); return; }
    for (const st of searchedSourcetypes(input)) this.coverage[st] = (this.coverage[st] ?? 0) + 1;
  }

  // Runs one search, guarded by the tool's timeout. Takes no ref; whoever journaled the call has it.
  // conformed: the kernel's dispatch already held the input to the schema (a model's call), so it is not checked twice.
  async run(name: string, input: unknown, ctx: ToolContext, conformed = false): Promise<ToolResult> {
    const t = this.tools.get(name);
    if (!t) return { ok: false, error: `unknown tool ${name}`, kind: "backend_error" };
    let value = input;
    if (!conformed) {
      const held = conform(t.inputSchema, input);
      if (held.problems.length > 0) return { ok: false, error: `bad input: ${refusalOf(held)}`, kind: "invalid_args" };
      value = held.value;
    }
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        t.run(value, ctx),
        new Promise<ToolResult>((r) => { timer = setTimeout(() => r({ ok: false, error: `timed out after ${ctx.timeoutMs / 1000}s`, kind: "timeout" }), ctx.timeoutMs + 30_000); }),
      ]);
    } catch (e: any) {
      return { ok: false, error: String(e?.message ?? e), kind: "backend_error" };
    } finally {
      clearTimeout(timer);
    }
  }

  private reserved = 0; // the last ref handed to a call still running
  private published: Promise<unknown> = Promise.resolve(); // the last issued call, noted and journaled

  // A search the code makes itself (the rare sweep, a story's sweep): takes the next ref and journals the call.
  // Calls may overlap: the ref is taken when the call starts, and calls are noted and journaled in ref order (a
  // ref is its position on the ledger), whatever order they finish in.
  async call(name: string, input: unknown, ctx: ToolContext): Promise<ToolCallRecord> {
    this.reserved = Math.max(this.seq, this.reserved) + 1;
    const toolCallId = `${CALL_REF}${this.reserved}`;
    const started = Date.now();
    // A throw is a failed call, still journaled at its ref, so no ref is left unused.
    const ran = this.run(name, input, ctx).catch((e: any): ToolResult => ({ ok: false, error: String(e?.message ?? e), kind: "backend_error" })).then((result) => ({ result, ms: Date.now() - started }));
    const done = this.published.then(() => ran).then(async ({ result, ms }) => {
      this.note(toolCallId, input, result.ok ? result.data ?? "" : "", result.kind !== "refused");
      const record = { toolCallId, tool: name, input, result };
      await this.journal?.({ ...record, ms });
      return record;
    });
    this.published = done.catch(() => {}); // a failed journal still lets the next call publish, as when sequential
    return done;
  }
}
