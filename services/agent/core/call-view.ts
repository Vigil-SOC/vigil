
import type { CallPayload } from "../contracts/events.js";
import { exitCodeIn, failedKindIn, rowsIn } from "./call-view-frozen.js";

// One row of the Checked tab. cost_usd is the dispatch's spend, repeated on each
// of its calls: a call has no dollar cost of its own. Absent when nothing priced
// the dispatch, which a reader shows as not recorded rather than as $0. duration_ms is absent when
// the ledger predates timing, or the attempt never reached invoke. iteration is the
// dispatch's, so a reader can tie a call to the move that asked for it; absent on a
// dispatch that carries none. failed is the kind a failed call reports, as the call journaled it:
// null when it did not fail, absent when nothing recorded either way (no failure field and no text).
export interface CallView {
  question: string;
  tool: string;
  result_length: number;
  cost_usd?: number;
  duration_ms?: number;
  iteration?: number;
  // A FailureKind, or the word a newer agent wrote: kept raw so a reader shows it as unrecognised.
  failed?: string | null;
  // The exit code a shell tool's command reported in its result, when it says one: a command
  // that failed is a finding about the case, not a failed call (#5711).
  exit_code?: number;
  // A failed call's owner and the source it was tried against, only where the ledger recorded them:
  // absent owner means no attribution, never the kind's default (#6294).
  owner?: string;
  source_system?: string;
  // The call itself, for a reader checking what was asked: its ref (opened whole at
  // /runs/<id>/calls/<ref>), the query text it sent, how many rows came back, and how
  // the kernel classed the answer. Absent on a ledger that does not carry them.
  ref?: string;
  query?: string;
  rows?: number;
  class?: string;
  // The turn's own words before its calls, shared by every call of that turn: a reader
  // groups by it rather than repeating it on each row.
  thought?: string;
  // What a reasoning model reasoned on that turn, on the same rows as thought. Shown, never sent back.
  reasoning?: string;
  // The tool in words, as the plugin names it, for a reader that shows the call rather
  // than its name.
  tool_words: string;
}

// A tool's own name in words, less an MCP server prefix ("splunk-mcp_run_query" reads
// "Run query"): what a call view says when its plugin has no better words for the tool.
export function nameInWords(tool: string): string {
  const [first, ...rest] = tool.split("_");
  const name = (rest.length > 0 && first!.includes("-") ? rest.join("_") : tool).replace(/[_-]+/g, " ").trim();
  return name === "" ? "" : name[0]!.toUpperCase() + name.slice(1);
}

// The argument that is the query, by the names query tools give it; otherwise the
// arguments as written, so nothing a reader needs to check is hidden.
const QUERY_KEYS = ["spl_query", "query", "search", "kql", "sql", "q", "indicator", "value", "ip", "hostname"];

export function queryOf(args: unknown): string {
  let parsed: unknown = args;
  if (typeof args === "string") {
    try {
      parsed = JSON.parse(args);
    } catch {
      return args;
    }
  }
  if (parsed === null || typeof parsed !== "object") return String(parsed ?? "");
  const record = parsed as Record<string, unknown>;
  const key = QUERY_KEYS.find((one) => typeof record[one] === "string" && record[one] !== "");
  return key === undefined ? JSON.stringify(record) : (record[key] as string);
}

// A served result that found nothing: no rows, or one summary row whose total is 0 (search_findings'
// {query, total, findings: []}). A count it cannot read (a cut wrapper) is not empty.
export function isEmptyResult(result: string): boolean {
  const rows = rowsIn(result);
  if (rows !== 1) return rows === 0;
  const body = /^<vigil:tool_result[^>]*>\n?([\s\S]*?)\n?<\/vigil:tool_result>$/.exec(result)?.[1] ?? result;
  try {
    const parsed: unknown = JSON.parse(body.slice(body.indexOf("\n") + 1));
    const only = Array.isArray(parsed) && parsed.length === 1 ? (parsed[0] as Record<string, unknown> | null) : null;
    return only !== null && typeof only === "object" && only["total"] === 0;
  } catch {
    return false;
  }
}

// The structured fields of a journaled call, as a view hands them to callViews: what the call wrote, and
// nothing for what it did not (absent stays absent, so callViews knows to read the frozen text).
export function recordedOf(call: Pick<CallPayload, "failure" | "exit_code" | "count" | "owner" | "source_system">): { failure?: string | null; exit_code?: number | null; count?: number | null; owner?: string; source_system?: string } {
  return {
    ...(call.owner === undefined ? {} : { owner: call.owner }),
    ...(call.source_system === undefined ? {} : { source_system: call.source_system }),
    ...(call.failure === undefined ? {} : { failure: call.failure }),
    ...(call.exit_code === undefined ? {} : { exit_code: call.exit_code }),
    ...(call.count === undefined ? {} : { count: call.count }),
  };
}

// A call as a ledger recorded it. failure, exit_code and count are the structured fields: absent on a
// run recorded before they were journaled, which call-view-frozen.ts still reads from the text.
interface DispatchCalls {
  iteration?: number;
  query_intent?: string;
  cost_usd?: number;
  calls?: readonly unknown[];
}

export function callViews(dispatches: Iterable<DispatchCalls>, words: (tool: string) => string = nameInWords): CallView[] {
  const rows: CallView[] = [];
  for (const dispatch of dispatches) {
    const question = dispatch.query_intent ?? "";
    const cost_usd = dispatch.cost_usd;
    const iteration = typeof dispatch.iteration === "number" ? dispatch.iteration : undefined;
    for (const call of dispatch.calls ?? []) {
      if (typeof call !== "object" || call === null) continue;
      const record = call as { tool?: unknown; result?: unknown; duration_ms?: unknown; ref?: unknown; arguments?: unknown; class?: unknown; thought?: unknown; reasoning?: unknown; failure?: unknown; exit_code?: unknown; count?: unknown; owner?: unknown; source_system?: unknown };
      const result = typeof record.result === "string" ? record.result : "";
      const duration_ms = typeof record.duration_ms === "number" ? record.duration_ms : undefined;
      // Structure first; the frozen text reading only for a call that does not carry the field.
      const failed = typeof record.failure === "string" ? record.failure : record.failure === null ? null : typeof record.result === "string" ? (failedKindIn(result) ?? null) : undefined;
      const exit_code = typeof record.exit_code === "number" ? record.exit_code : record.exit_code === null ? undefined : exitCodeIn(result);
      const count = typeof record.count === "number" ? record.count : record.count === null ? undefined : rowsIn(result);
      rows.push({
        question,
        tool: typeof record.tool === "string" ? record.tool : "",
        tool_words: words(typeof record.tool === "string" ? record.tool : ""),
        result_length: result.length,
        ...(cost_usd === undefined ? {} : { cost_usd }),
        ...(duration_ms === undefined ? {} : { duration_ms }),
        ...(iteration === undefined ? {} : { iteration }),
        ...(failed === undefined ? {} : { failed }),
        ...(exit_code === undefined ? {} : { exit_code }),
        ...(typeof record.owner === "string" ? { owner: record.owner } : {}),
        ...(typeof record.source_system === "string" && record.source_system !== "" ? { source_system: record.source_system } : {}),
        ...(typeof record.ref === "string" ? { ref: record.ref } : {}),
        ...(queryOf(record.arguments ?? "") === "" || queryOf(record.arguments ?? "") === "{}" ? {} : { query: queryOf(record.arguments) }),
        ...(count === undefined ? {} : { rows: count }),
        ...(typeof record.class === "string" ? { class: record.class } : {}),
        ...(typeof record.thought === "string" && record.thought !== "" ? { thought: record.thought } : {}),
        ...(typeof record.reasoning === "string" && record.reasoning !== "" ? { reasoning: record.reasoning } : {}),
      });
    }
  }
  return rows;
}
