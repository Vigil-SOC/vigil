import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { Pool } from "pg";
import { FAILURE_KIND_PROPS, isFailureKind } from "../contracts/sharedFacts.generated.js";
import type { ToolFailure, ToolResult } from "../contracts/tool.js";
import { logger } from "./log.js";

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

// The lists, shared with the Python paths (core/llm/*.json): dist/llm in the image, the
// repo's core/llm under tsx.
function listFile(name: string): string {
  const found = [new URL(`../llm/${name}`, import.meta.url), new URL(`../../../core/llm/${name}`, import.meta.url)]
    .map((url) => fileURLToPath(url))
    .find((file) => existsSync(file));
  if (found === undefined) throw new Error(`core/llm/${name} is not beside the build or in the repo`);
  return found;
}
const LIST = JSON.parse(readFileSync(listFile("credentials.json"), "utf8")) as {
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

// Personal data, masked only while the install-wide setting is on (core/llm/personal_data.json).
const PERSONAL = JSON.parse(readFileSync(listFile("personal_data.json"), "utf8")) as {
  key: string;
  card: { marker: string; pattern: string; brands: { from: string; to: string; lengths: number[] }[] };
  iban: { marker: string; pattern: string; lengths: Record<string, number> };
  ssn: { marker: string; pattern: string };
};
const CARD = new RegExp(PERSONAL.card.pattern, "g");
const IBAN = new RegExp(PERSONAL.iban.pattern, "g");
const SSN = new RegExp(PERSONAL.ssn.pattern, "g");

function luhn(digits: string): boolean {
  let total = 0;
  [...digits].reverse().forEach((ch, i) => {
    const d = Number(ch) * (i % 2 === 1 ? 2 : 1);
    total += d > 9 ? d - 9 : d;
  });
  return total % 10 === 0;
}

// A brand's prefix at one of that brand's lengths, and Luhn.
function isCard(digits: string): boolean {
  const prefix = (from: string) => digits.slice(0, from.length);
  return PERSONAL.card.brands.some((b) => b.lengths.includes(digits.length) && b.from <= prefix(b.from) && prefix(b.from) <= b.to) && luhn(digits);
}

function mod97(iban: string): boolean {
  let rest = 0;
  for (const ch of iban.slice(4) + iban.slice(0, 4)) rest = (rest * (/[A-Z]/.test(ch) ? 100 : 10) + parseInt(ch, 36)) % 97;
  return rest === 1;
}

// The country's length of characters, ending where a group does, passing mod-97. A spaced
// match can run into the next word; what follows the IBAN is kept. The marker, or null.
function maskIban(text: string): string | null {
  const need = PERSONAL.iban.lengths[text.slice(0, 2)];
  if (need === undefined) return null;
  let seen = 0;
  let cut = 0;
  while (cut < text.length && seen < need) if (text[cut++] !== " ") seen += 1;
  if (seen < need || (cut < text.length && text[cut] !== " ")) return null;
  return mod97(text.slice(0, cut).replace(/ /g, "")) ? PERSONAL.iban.marker + text.slice(cut) : null;
}

// The setting, re-read every few seconds through its one-row view, so a change needs no restart.
// No pool is off; a failed read keeps the last value read.
const SETTING_TTL_MS = 10_000;
let settingStore: Pool | undefined;
let setting = { on: false, at: -Infinity };
export function setMaskingStore(pool: Pool): void {
  settingStore = pool;
  setting = { on: false, at: -Infinity };
}
export async function personalDataMasking(): Promise<boolean> {
  const store = settingStore;
  if (store === undefined || Date.now() - setting.at < SETTING_TTL_MS) return setting.on;
  setting.at = Date.now();
  let timer: NodeJS.Timeout | undefined;
  try {
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("system_config did not answer in 3s")), 3_000);
    });
    const { rows } = await Promise.race([store.query<{ value: unknown }>("SELECT value FROM agent_personal_data_masking"), late]);
    const value = rows[0]?.value as { enabled?: unknown } | undefined;
    setting.on = value?.enabled === true;
  } catch (error) {
    logger("agent.security").warn("personal-data masking setting could not be read", { error: error instanceof Error ? error.message : String(error) });
  } finally {
    clearTimeout(timer);
  }
  return setting.on;
}

// The guarded reader's switch (agent.guarded_reader), read once when a run starts through its
// one-row view on the masking setting's pool. No cache and no last value: true is on, false and
// an absent key (NULL) are off, and anything else -- no pool, no row, an error, a timeout or a
// value that is not a boolean -- is on, failing toward the defence.
export type ReaderSetting = { on: boolean; from: "setting" | "unreadable" };
export async function storedGuardedReader(): Promise<ReaderSetting> {
  const unreadable = (why: string): ReaderSetting => {
    logger("agent.security").warn("guarded reader setting could not be read; the reader is on", { error: why });
    return { on: true, from: "unreadable" };
  };
  const store = settingStore;
  if (store === undefined) return unreadable("no settings pool");
  let timer: NodeJS.Timeout | undefined;
  try {
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("system_config did not answer in 3s")), 3_000);
    });
    const { rows } = await Promise.race([store.query<{ value: unknown }>("SELECT value FROM agent_guarded_reader"), late]);
    if (rows.length === 0) return unreadable("no autonomy.ceiling row");
    const value = rows[0]?.value;
    if (value === true) return { on: true, from: "setting" };
    if (value === false || value === null || value === undefined) return { on: false, from: "setting" };
    return unreadable(`guarded_reader is ${JSON.stringify(value)}, not a boolean`);
  } catch (error) {
    return unreadable(error instanceof Error ? error.message : String(error));
  } finally {
    clearTimeout(timer);
  }
}

// Credentials out, and with personal on, cards, IBANs and US SSNs as typed markers; nothing else:
// addresses, accounts, hosts, hashes, ARNs and event text stay, so this is no anonymiser.
export function redactCredentials<T>(value: T, personal = false): { value: T; redacted: number } {
  let redacted = 0;
  const masked = (head = "", tail = ""): string => {
    redacted += 1;
    return `${head}${REDACTED}${tail}`;
  };
  const counted = (marker: string): string => {
    redacted += 1;
    return marker;
  };
  // Until nothing changes: a marker can free a neighbour its digits had hidden (an SSN or
  // IBAN beside a card), and a second pass must change nothing.
  const onePass = (text: string): string =>
    text
      .replace(IBAN, (whole) => {
        const marked = maskIban(whole);
        return marked === null ? whole : counted(marked);
      })
      .replace(CARD, (whole: string) => (isCard(whole.replace(/[ -]/g, "")) ? counted(PERSONAL.card.marker) : whole))
      .replace(SSN, () => counted(PERSONAL.ssn.marker));
  const inPersonal = (text: string): string => {
    for (let masked = onePass(text); masked !== text; masked = onePass(masked)) text = masked;
    return text;
  };
  const inText = (text: string): string => (personal ? inPersonal(inCredentials(text)) : inCredentials(text));
  const inCredentials = (text: string): string => {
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
