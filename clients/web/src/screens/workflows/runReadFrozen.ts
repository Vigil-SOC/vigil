/** The one place the console still reads a call's failure kind and exit code back out of the text
 *  the model saw. A run recorded before the agent journaled them as structure (exit_code on a
 *  call, failure on a pre-kernel dispatch) carries them only there, and ledgers are insert-only,
 *  so those runs stay readable by this module for good. runRead calls it only for a call whose
 *  structured field is absent; nothing that reads a run recorded now may. Do not edit the
 *  patterns: they describe wording already on disk. The agent side's twin is
 *  services/agent/core/call-view-frozen.ts. */

/** A failed call's result is the wrapped text `failed: <kind> -- <detail>` (core/security.ts). */
const FAILED_CALL = /^(?:<vigil:tool_result[^>]*>\s*)?failed: (\w+) -- /

/** read_case_shell answers one row that opens {"case_id": ..., "exit_code": ...}
 *  (core/agents/tool_registry.py), rendered under the "N row(s) from" header; the match reads that
 *  opening, so a result cut at the cap still says it. */
const EXIT_CODE = /^(?:<vigil:tool_result[^>]*>\s*)?1 rows?\b[^\n]*\n\[\{"case_id":"(?:[^"\\]|\\.)*","exit_code":(-?\d+)[,}]/

/** The failure kind the text says; null when it says none; undefined when there is no text. */
export function failedKindIn(result: unknown): string | null | undefined {
  return typeof result === 'string' ? (FAILED_CALL.exec(result)?.[1] ?? null) : undefined
}

/** The exit code the text says; null when it says none. */
export function exitCodeIn(result: unknown): number | null {
  const code = typeof result === 'string' ? EXIT_CODE.exec(result)?.[1] : undefined
  return code === undefined ? null : Number(code)
}
