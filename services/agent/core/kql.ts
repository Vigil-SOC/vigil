import type { RegisteredTool, ToolResult } from "../contracts/tool.js";
import type { Harness, TurnConfig } from "./loop.js";
import { redactCredentials } from "./security.js";

type Rejection = { detail: string; redacted: number };
export interface KqlCache {
  runId: string;
  results: Map<string, Rejection | null>;
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function location(span: unknown): string {
  if (!object(span)) return "";
  const start = object(span.start) ? span.start : span;
  const line = start.line ?? start.startLine;
  const column = start.column ?? start.startColumn;
  const positive = (n: unknown) => typeof n === "number" && Number.isSafeInteger(n) && n > 0;
  return positive(line) && positive(column) ? `[L${line}:${column}] ` : "";
}

// null is a usable pass. An indeterminate response must be retried next time.
function interpret(result: ToolResult): Rejection | null | undefined {
  if (result?.ok !== true || result.capped !== false || result.rowCount !== 1 ||
      !Array.isArray(result.rows) || result.rows.length !== 1) return;
  const row: unknown = result.rows[0];
  if (!object(row) || typeof row.valid !== "boolean" || !Array.isArray(row.diagnostics)) return;
  const errors: string[] = [];
  for (const item of row.diagnostics) {
    if (!object(item) || typeof item.severity !== "string" || typeof item.message !== "string" ||
        (item.code !== undefined && typeof item.code !== "string") ||
        (item.ruleId !== undefined && typeof item.ruleId !== "string")) return;
    if (row.valid || errors.length === 5 || item.severity.toLowerCase() !== "error" || !item.message.trim()) continue;
    const code = item.code?.trim() || item.ruleId?.trim();
    errors.push(`${location(item.span)}${code ? `${code}: ` : ""}${item.message.trim()}`);
  }
  if (!errors.length) return null;
  const { value, redacted } = redactCredentials(errors.join("\n"));
  return {
    detail: `KQL pre-flight validation failed; telemetry was not queried.\n${value.slice(0, 3000)}`,
    redacted,
  };
}

export async function preflightKql(
  target: RegisteredTool,
  args: Record<string, unknown>,
  granted: readonly RegisteredTool[],
  cfg: TurnConfig,
  harness: Pick<Harness, "dispatch" | "kqlCache">,
  hardStop: (error: unknown) => boolean,
): Promise<Rejection | null | undefined> {
  const environment = target.kql_environment;
  const query = args.query;
  if (target.local || target.provides !== "telemetry_search" || typeof environment !== "string" ||
      !environment.trim() || typeof query !== "string" || !query.trim()) return;
  const eligible = granted.filter((tool) => !tool.local && tool.provides === "kql_support" &&
    tool.read_only === true && !cfg.approvals.has(tool.id));
  const [validator] = eligible;
  if (!validator || eligible.length !== 1) return;

  cfg.signal?.throwIfAborted();
  if (harness.kqlCache?.runId !== cfg.run_id) harness.kqlCache = { runId: cfg.run_id, results: new Map() };
  const { results } = harness.kqlCache;
  const key = JSON.stringify([validator.id, environment, query]);
  if (results.has(key)) return results.get(key);

  let response: ToolResult;
  try {
    response = await harness.dispatch.invoke(validator, {
      query, environment, profile: "Hunting", lint: { enabled: false },
    }, cfg.signal, cfg.agent_id);
  } catch (error) {
    if (cfg.signal?.aborted || hardStop(error)) throw error;
    return;
  }
  cfg.signal?.throwIfAborted();
  const result = interpret(response);
  if (result !== undefined) results.set(key, result);
  return result;
}
