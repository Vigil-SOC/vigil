import { AsyncLocalStorage } from "node:async_hooks";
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

// Personal data (#7002), from the one list the Python paths read too, masked only while the
// install-wide setting is on. A candidate a pattern finds must also pass its type's check.
const PERSONAL = JSON.parse(readFileSync(LIST_FILE.replace(/credentials\.json$/, "personal_data.json"), "utf8")) as {
  setting: string;
  types: { name: string; marker: string; pattern: string; check: "card" | "iban" | "" }[];
  card_brands: { from: string; to: string; lengths: number[] }[];
  iban_lengths: Record<string, number>;
};
export const PERSONAL_DATA_SETTING = PERSONAL.setting;

function luhn(digits: string): boolean {
  let total = 0;
  [...digits].reverse().forEach((ch, i) => {
    const d = Number(ch) * (i % 2 ? 2 : 1);
    total += d > 9 ? d - 9 : d;
  });
  return total % 10 === 0;
}

// Each check answers how many leading characters of the match are the value, 0 for none.
const CHECKS: Record<string, (text: string) => number> = {
  // Luhn, and a brand's prefix at that brand's length.
  card: (text) => {
    const digits = text.replace(/[ -]/g, "");
    const branded = PERSONAL.card_brands.some((b) => {
      const head = digits.slice(0, b.from.length);
      return b.from <= head && head <= b.to && b.lengths.includes(digits.length);
    });
    return branded && luhn(digits) ? text.length : 0;
  },
  // The country's length and ISO 7064 mod 97; a match that ran on into a following word is
  // cut back at a space.
  iban: (text) => {
    const length = PERSONAL.iban_lengths[text.slice(0, 2)];
    if (length === undefined) return 0;
    let end = 0;
    let seen = 0;
    while (end < text.length && seen < length) seen += text[end++] === " " ? 0 : 1;
    if (seen < length || (end < text.length && text[end] !== " ")) return 0;
    const compact = text.slice(0, end).replace(/ /g, "");
    const moved = compact.slice(4) + compact.slice(0, 4);
    const number = [...moved].map((ch) => parseInt(ch, 36).toString()).join("");
    let rest = 0;
    for (const ch of number) rest = (rest * 10 + Number(ch)) % 97;
    return rest === 1 ? end : 0;
  },
  "": (text) => text.length,
};
const PERSONAL_TYPES = PERSONAL.types.map((type) => ({ pattern: new RegExp(type.pattern, "g"), marker: type.marker, check: CHECKS[type.check]! }));

// Whether the run in progress masks personal data. Read once per run (or chat turn) from the
// stored setting and held for everything it does, so a change reaches the next run without a
// restart and a run's frames say which masking they had. Outside a run it is off.
const PERSONAL_SCOPE = new AsyncLocalStorage<boolean>();
export function withPersonalData<R>(on: boolean, body: () => R): R {
  return PERSONAL_SCOPE.run(on, body);
}
export function personalDataOn(): boolean {
  return PERSONAL_SCOPE.getStore() ?? false;
}

// Where the setting is read, when the process has a database: the worker and serve set it.
// Read fresh per run, never cached; a failed read fails the run's start like the ledger's would.
let settingStore: { query(text: string, values: unknown[]): Promise<{ rows: { value: unknown }[] }> } | undefined;
export function setPersonalDataStore(store: typeof settingStore): void {
  settingStore = store;
}
export async function personalDataSetting(): Promise<boolean> {
  if (settingStore === undefined) return false;
  // The one-row view migration 0199 grants vigil_agent, which reads no other install setting.
  const { rows } = await settingStore.query("SELECT value FROM agent_personal_data_masking", []);
  const value = rows[0]?.value as { enabled?: unknown } | null | undefined;
  return value?.enabled === true;
}

// Credentials out, and personal data when the setting is on, and nothing else: an analyst
// still needs the addresses, accounts, hosts, hashes, ARNs and event text, so this masks a
// value in place and is no anonymiser. personal is given only by a replay, which masks as the
// recorded frame did.
export function redactCredentials<T>(value: T, personal = personalDataOn()): { value: T; redacted: number } {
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
    const shaped = CREDENTIAL_SHAPES.reduce(
      (out, shape) => out.replace(shape, (_whole, kept: unknown) => masked(typeof kept === "string" ? kept : "")),
      named,
    );
    return personal ? PERSONAL_TYPES.reduce((out, type) => personalIn(out, type), shaped) : shaped;
  };
  // A match can run on into the next value (two IBANs side by side), so the search resumes
  // where the masked value ends, or one character on from a candidate the check refused.
  const personalIn = (text: string, type: (typeof PERSONAL_TYPES)[number]): string => {
    const { pattern, marker, check } = type;
    let out = "";
    let from = 0;
    pattern.lastIndex = 0;
    for (let found = pattern.exec(text); found !== null; found = pattern.exec(text)) {
      const kept = check(found[0]);
      if (kept === 0) {
        pattern.lastIndex = found.index + 1;
        continue;
      }
      redacted += 1;
      out += text.slice(from, found.index) + marker;
      from = pattern.lastIndex = found.index + kept;
    }
    return out + text.slice(from);
  };
  // A list under a credential's name is the credential's: Set-Cookie arrives as one. An
  // object is not, since a field called secret may describe one by name and arn.
  const walk = (held: unknown, field?: string): unknown => {
    if (typeof held === "string") return field !== undefined && holdsCredential(field, held) ? masked() : inText(held);
    // A card number a tool returns as a JSON number is text once the model reads it.
    if (personal && typeof held === "number" && Number.isSafeInteger(held)) {
      const text = String(held);
      const shown = inText(text);
      return shown === text ? held : shown;
    }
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
