// The one place that still reads a call's failure kind, exit code and count back out of the text the model
// saw. Runs recorded before these were journaled as structure (exit_code and count on a call; failure on a
// pre-kernel dispatch) carry them only there, and ledgers are insert-only, so those runs stay readable by
// this module for good. callViews calls it only for a call whose structured field is absent; nothing that
// reads a run recorded now may. Do not edit the patterns: they describe wording already on disk.

// A failed call's result is `failed: <kind> -- <detail>` (renderFailure in core/security.ts),
// after the wrapper's opener. Anchored at the start so rows that merely contain the words do not match.
const FAILED_CALL = new RegExp(`^(?:<vigil:tool_result[^>]*>\\s*)?failed: (\\w+) -- `);

export const failedKindIn = (result: string): string | undefined => FAILED_CALL.exec(result)?.[1];

// A refusal the SPL guard made, journaled before refusals had their own kind: failure backend_error, and
// "refused:" opening the detail. Such a call never ran; later ones say so by their kind (rootcause's neverRan).
const REFUSED_CALL = /^<vigil:tool_result[^>]*>\nfailed: \w+ -- refused:/;

export const neverRanIn = (result: string): boolean => REFUSED_CALL.test(result);

// "N row(s) from <source>" opens every rendered result (core/security.ts).
const ROWS = /^(?:<vigil:tool_result[^>]*>\s*)?(\d+) rows?\b/;
// The header of a result cut at the cap: "..., cut at 20,000 of 68,312 characters: ...".
const CUT = /^(?:<vigil:tool_result[^>]*>\s*)?\d+ rows?\b[^\n]*, cut at [\d,]+ of [\d,]+ characters:/;

// The search tool's count line, "N events matched, M results (showing ...)" (rootcause/v3/tools/search.ts
// wrote it). M is the count; a purpose or window line may open
// the text first. Undefined when the text has no such line.
const COUNT_LINE = /^[\d,]+ events matched, ([\d,]+) results \(showing /m;

export function resultCountIn(text: string): number | undefined {
  const said = COUNT_LINE.exec(text)?.[1];
  return said === undefined ? undefined : Number(said.replaceAll(",", ""));
}

// A shell tool's success still says whether the command it ran failed: read_case_shell answers
// one row that opens {"case_id": ..., "exit_code": ...} (core/agents/tool_registry.py). The
// opening is matched rather than the body parsed, so a result cut at the cap still says it.
// Other tools' results, failed calls, and a null exit_code say none.
const EXIT_CODE = /^(?:<vigil:tool_result[^>]*>\s*)?1 rows?\b[^\n]*\n\[\{"case_id":"(?:[^"\\]|\\.)*","exit_code":(-?\d+)[,}]/;

export function exitCodeIn(result: string): number | undefined {
  const code = EXIT_CODE.exec(result)?.[1];
  return code === undefined ? undefined : Number(code);
}

// How many rows came back. A tool that wraps its answer ({success, query, results: [...]},
// as the Splunk tools do) reports one row, the wrapper; the rows are its results. The v3 search
// tool wraps its text as [{output}]: the count is the one its text states, none if it does not.
export function rowsIn(result: string): number | undefined {
  const said = ROWS.exec(result);
  if (said === null) return undefined;
  const count = Number(said[1]);
  if (count !== 1) return count;
  // A cut wrapper's "1" is the wrapper, not its rows, and what it held is unknown.
  if (CUT.test(result)) return undefined;
  const body = /^<vigil:tool_result[^>]*>\n?([\s\S]*?)\n?<\/vigil:tool_result>$/.exec(result)?.[1] ?? result;
  const split = body.indexOf("\n");
  try {
    const parsed: unknown = JSON.parse(body.slice(split + 1));
    const only = Array.isArray(parsed) && parsed.length === 1 ? (parsed[0] as Record<string, unknown> | null) : null;
    if (only === null || typeof only !== "object") return count;
    if (Array.isArray(only["results"])) return only["results"].length;
    return typeof only["output"] === "string" ? resultCountIn(only["output"]) : count;
  } catch {
    // A body that does not parse (a ledger from before the cut was stated) counts nothing.
    return undefined;
  }
}
