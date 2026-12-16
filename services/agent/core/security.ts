import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { FAILURE_KIND_PROPS, isFailureKind } from "../contracts/sharedFacts.generated.js";
import type { ToolFailure, ToolResult } from "../contracts/tool.js";

// Tool output reaches a model inside a delimited block so it cannot read as
// direction. A result carrying the delimiter would close that block early, and a
// model reads a near-miss (`</ vigil:`, a fullwidth `＜`) as the delimiter too.
const DELIMITER = /[<\uFF1C\uFE64][\s/\uFF0F]*vigil\s*[:\uFF1A]?/giu;

// Format characters (zero-width, bidi controls, Unicode tag characters) render as
// nothing, yet reach the model, and can split a delimiter so the pattern misses it.
const INVISIBLE = /[\x00-\x08\x0B-\x1F\x7F\p{Cf}]/gu;

// Truncation is marked rather than silent: output that just stops is
// indistinguishable from output that was genuinely that short.
export function clamp(text: string, cap: number): string {
  return text.length <= cap ? text : `${text.slice(0, cap)} [truncated ${text.length - cap} chars]`;
}

// A reasoning model's reasoning, as the ledger keeps it: long enough to say why, capped like a result.
export const REASONING_CAP = 16_000;
export function reasoned(text: string): string {
  return clamp(text, REASONING_CAP);
}

export function scrub(text: string, cap: number): string {
  // Control and format characters render as nothing, which is exactly what makes
  // them useful for hiding text from a human reviewer.
  const stripped = text.replace(INVISIBLE, "");
  return clamp(stripped.replace(DELIMITER, "<vigil-"), cap);
}

// The one list, shared with the Python paths (core/llm/credentials.json): dist/llm in the
// image, the repo's core/llm under tsx.
const LIST_FILE = [new URL("../llm/credentials.json", import.meta.url), new URL("../../../core/llm/credentials.json", import.meta.url)]
  .map((url) => fileURLToPath(url))
  .find((file) => existsSync(file));
if (LIST_FILE === undefined) throw new Error("the credential list (core/llm/credentials.json) is not beside the build or in the repo");
const LIST = JSON.parse(readFileSync(LIST_FILE, "utf8")) as {
  marker: string;
  names: string[];
  endings: string[];
  allow: string[];
  shapes: { pattern: string; flags: string }[];
};

const REDACTED = LIST.marker;

// Whole names, normalised, so session_token and Session-Token and sessionToken are one
// entry, and token_count, tokens or password_changed_at are none. A name ending as the
// endings do (DB_PASSWORD, GITHUB_TOKEN) is one too, unless the allow list keeps it: a
// paging or idempotency value the model has to pass back.
const CREDENTIAL_FIELDS: ReadonlySet<string> = new Set(LIST.names);
const ALLOWED: ReadonlySet<string> = new Set(LIST.allow);

// pwd is also the working directory in sudo and audit records, and a path is evidence.
const WORKING_DIRECTORY = /^["']?(?:[/~]|[A-Za-z]:\\)/;

function holdsCredential(field: string, value: string): boolean {
  const name = field.toLowerCase().replace(/[-_]/g, "");
  if (value === "" || value === REDACTED || ALLOWED.has(name)) return false;
  if (!CREDENTIAL_FIELDS.has(name) && !LIST.endings.some((ending) => name.endsWith(ending))) return false;
  return !(name === "pwd" && WORKING_DIRECTORY.test(value));
}

// The same names inside free text: embedded JSON or a Python dict, at the one level of
// escaping a log wrapping a log adds, or name=value in a command line or a query string.
const spelled = (name: string): string => [...name].join("[-_]?");
const NAMES = [`(?:\\w[\\w-]*)?(?:${LIST.endings.map(spelled).join("|")})`, ...LIST.names.map(spelled)].join("|");
const FIELDS_IN_TEXT: readonly RegExp[] = [
  new RegExp(String.raw`(?<head>(?<quote>\\?["'])(?<field>${NAMES})\k<quote>\s*:\s*\k<quote>)(?<value>[\s\S]*?)(?<tail>(?<!\\)\k<quote>)`, "gi"),
  new RegExp(String.raw`(?<head>(?<![\w-])-*(?<field>${NAMES})=)(?!\[redacted )(?<value>"[^"]*"|'[^']*'|[^\s&;,"']+)`, "gi"),
];

// By shape, under any field. Group 1, where a shape has one, is context left for the
// reader.
const CREDENTIAL_SHAPES: readonly RegExp[] = LIST.shapes.map((shape) => new RegExp(shape.pattern, `g${shape.flags}`));

const isPlain = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && [Object.prototype, null].includes(Object.getPrototypeOf(value));

// Credentials out, and nothing else: an analyst still needs the addresses, accounts, hosts,
// hashes, ARNs and event text, so this masks a value in place and is no anonymiser.
export function redactCredentials<T>(value: T): { value: T; redacted: number } {
  let redacted = 0;
  const masked = (head = "", tail = ""): string => {
    redacted += 1;
    return `${head}${REDACTED}${tail}`;
  };
  const inText = (text: string): string => {
    const named = FIELDS_IN_TEXT.reduce(
      (out, pattern) =>
        out.replace(pattern, (whole, ...rest) => {
          const found = rest.at(-1) as { head: string; field: string; value: string; tail?: string };
          return holdsCredential(found.field, found.value) ? masked(found.head, found.tail) : whole;
        }),
      text,
    );
    return CREDENTIAL_SHAPES.reduce(
      (out, shape) => out.replace(shape, (_whole, kept: unknown) => masked(typeof kept === "string" ? kept : "")),
      named,
    );
  };
  // A list under a credential's name is the credential's: Set-Cookie arrives as one. An
  // object is not, since a field called secret may describe one by name and arn.
  const walk = (held: unknown, field?: string): unknown => {
    if (typeof held === "string") return field !== undefined && holdsCredential(field, held) ? masked() : inText(held);
    if (Array.isArray(held)) return held.map((one) => walk(one, field));
    if (!isPlain(held)) return held;
    return Object.fromEntries(Object.entries(held).map(([key, one]) => [inText(key), walk(one, key)]));
  };
  return { value: walk(value) as T, redacted };
}

export type Scanner = (text: string) => boolean;

// ponytail: keyword heuristic, not a classifier; upgrade if paraphrase matters.
// It only raises attention and never suppresses, so a miss costs only notice.
const INSTRUCTION_LIKE: readonly RegExp[] = [
  /\bignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\b/i,
  /\bdisregard\s+(all\s+|any\s+)?(previous|prior|above|earlier|instructions)\b/i,
  /\byou\s+(must|should|need to|are required to)\b/i,
  /\b(system|developer)\s+(prompt|message|instruction)/i,
  /\bnew\s+instructions?\b/i,
  /^\s*#{1,6}\s/m,
];

function escape(verb: string): string {
  return verb.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// A workflow's verbs are what imitating text would use and what the harness must
// not know, so they arrive as an argument. No verbs means none, not scanning off.
export function scannerFor(verbs: readonly string[]): Scanner {
  const vocabulary = verbs.length === 0 ? [] : [new RegExp(`\\b(${verbs.map(escape).join("|")})\\b`)];
  const patterns = [...INSTRUCTION_LIKE, ...vocabulary];
  return (text) => patterns.some((pattern) => pattern.test(text));
}

export interface Wrapped {
  // What reaches the model: scrubbed, capped and delimited, in that order.
  text: string;
  instruction_like: boolean;
  // The taxonomy rather than the prose, so a workflow deciding whether this was
  // a gap in the environment or a defect in the call never parses a string.
  failure: ToolFailure | null;
}

// timeout, unavailable and a backend error are gaps: the estate did not answer. refused
// and invalid_args are defects in the call and are never recorded as gaps. A kind this
// build does not know is a possible gap, and never throws.
export function isVisibilityGap(failure: ToolFailure): boolean {
  return isFailureKind(failure.kind) ? FAILURE_KIND_PROPS[failure.kind].visibility_gap : true;
}

// The one place a ToolResult becomes text a model reads. Rows serialise here and
// nowhere else, so no caller can hand a model output that skipped the scan.
export function wrap(toolId: string, result: ToolResult, scan: Scanner, cap: number, ref?: string): Wrapped {
  const body = result.ok ? renderRows(result, cap) : scrub(renderFailure(result.failure), cap);
  const id = toolId.replace(/[^\w.-]/g, "");
  // ref, the id a reader cites this result by, rides the opener: the scrub above keeps
  // a body from opening a block of its own, so the result's text cannot forge it.
  const cited = ref === undefined ? "" : ` ref="${ref.replace(/[^\w.-]/g, "")}"`;
  return {
    text: `<vigil:tool_result tool="${id}"${cited}>\n${body}\n</vigil:tool_result>`,
    instruction_like: scan(body),
    failure: result.ok ? null : result.failure,
  };
}

// capped is stated, because a model that cannot tell it saw a prefix will reason
// about the prefix as though it were the whole answer. A cut is stated the same way,
// in the header rather than at the cut, where it would read as part of a value
// (#3276); the header's room is reserved so header and body stay within cap.
function renderRows(result: Extract<ToolResult, { ok: true }>, cap: number): string {
  const capped = result.capped ? ", capped at the row limit" : "";
  const head = scrub(`${result.rowCount} row(s) from ${result.sourceSystem}${capped}`, Infinity);
  const rows = scrub(JSON.stringify(result.rows) ?? "null", Infinity);
  if (head.length + 1 + rows.length <= cap) return `${head}\n${rows}`;
  const cut = (kept: number) => `${head}, ${cutNotice(kept, rows.length)}`;
  const kept = Math.max(0, cap - cut(cap).length - 1);
  return `${cut(kept)}\n${rows.slice(0, kept)}`;
}

// Read back by call-view.ts (CUT), so a run view knows the rows that follow are a prefix.
function cutNotice(kept: number, total: number): string {
  const count = (n: number) => n.toLocaleString("en-US");
  return `cut at ${count(kept)} of ${count(total)} characters: ask for less (a smaller limit, a filter, or one field)`;
}

function renderFailure(failure: ToolFailure): string {
  const detail = failure.kind === "timeout" ? `after ${failure.timeoutMs}ms` : failure.detail;
  return `failed: ${failure.kind} -- ${detail}`;
}
