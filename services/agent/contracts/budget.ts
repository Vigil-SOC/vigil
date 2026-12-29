// One of the four Phase-0 contracts. Consumed by the harness seam and by any
// workflow, which must use it rather than keep parallel accounting.

export interface TokenCounts {
  input: number;
  output: number;
  cache_read: number;
  cache_write: number;
}

// Calls, not decisions: one decision costs several model calls. max_park_ms is the
// sweeper's rather than the pool's, but it is a ceiling on the run like the rest.
export interface BudgetLimits {
  max_calls: number;
  max_cost_usd: number;
  max_wall_ms: number;
  max_park_ms: number;
}

// Seven days to answer a checkpoint: abandoning is irreversible, but an answer
// three weeks late resumes a run whose transcript describes a world that has moved.
export const DEFAULT_PARK_MS = 604_800_000;

export interface Spend {
  calls: number;
  cost_usd: number;
  tokens: TokenCounts;
}

// One model call, journaled. Tokens are the provider's and exact; cost is the
// catalog's rates over them, null when nothing could price it.
export interface SpendPayload {
  model_id: string;
  provider_type: string;
  role: string;
  tokens: TokenCounts;
  cost_usd: number | null;
  // How the rates resolved, or null when nothing priced it: a $0.00 from a catalog
  // entry and a $0.00 nobody could price are the same number and nothing alike.
  // "unknown" is that second case, kept as the string with null rates.
  pricing_source: string | null;
  // Per-token USD that produced cost_usd, and when the catalog fetched them.
  // Null together when the call is unpriced. A row written before these fields
  // existed still folds: seedFrom reads cost_usd only.
  rates: {
    input: number;
    output: number;
    cache_read: number;
    cache_write: number;
  } | null;
  fetched_at: string | null;
  // How the call ended and every request it took to get there: limiter retries, an empty
  // reply asked again, a renamed output cap, a corrective re-ask. Absent on a row written
  // before #5712, which reads as no model status recorded, never as ok.
  outcome?: "ok" | "failed";
  error?: string;
  attempts?: ModelAttempt[];
  // False when the provider died before reporting usage, so tokens are zeros nobody measured.
  // Readers say "not reported" and leave the cost unknown; budgets fold cost_usd as written.
  usage_reported?: false;
  // Set when the gateway fell back: the model asked for, while model_id and provider_type
  // name the one that answered and was priced (#6816).
  fallback_from?: { model_id: string; provider_type: string };
  // Each time the call sat in this process's limiter before a request went out: when it
  // began waiting and for how long. Excused from max_wall_ms, as a wait on a person is.
  // Absent when no request queued at all (#7605).
  queued?: QueuedWait[];
}

export interface QueuedWait {
  at: string;
  ms: number;
}

// One request of a model call. `empty` is a reply with nothing in it, asked again.
export interface ModelAttempt {
  attempt: number;
  outcome: "ok" | "failed" | "empty";
  status?: number;
  message?: string;
  duration_ms?: number;
}

// The run record stores dollars to four places (workflow_runs.total_cost_usd).
// The report's Cost line uses the same rounding, so the two cannot disagree by a fraction.
export function roundCost(usd: number): number {
  return Number(usd.toFixed(4));
}

// Sum of journaled spend. `throughSeq` drops anything written after that event,
// which is how a rewrite of the account stays off the cost the run finished at.
// A call nobody could price contributes nothing rather than a fabricated zero.
export function costOf(events: readonly { kind: string; seq?: number; payload: unknown }[], throughSeq?: number): number {
  return events.reduce((total, event) => {
    if (event.kind !== "spend") return total;
    if (throughSeq !== undefined && (event.seq ?? 0) > throughSeq) return total;
    return total + ((event.payload as SpendPayload).cost_usd ?? 0);
  }, 0);
}

// True when the run made model calls and every one was "zero": a self-hosted provider
// or a zero pricing override, so no dollar figure or dollar grant means anything for it.
// "unknown" (not priced) is not unbilled, and a run with no calls yet is not either.
export function unbilledOf(events: readonly { kind: string; payload: unknown }[]): boolean {
  const spends = events.filter((event) => event.kind === "spend");
  return spends.length > 0 && spends.every((event) => (event.payload as SpendPayload | null)?.pricing_source === "zero");
}

// One run's spend events, for every run kind. Null when the run journaled none:
// that is not a priced zero. A call nobody could price is counted and adds nothing.
// Token totals sum each event's TokenCounts. A missing field is zero.
export interface SpendAccount {
  calls: number;
  unpriced_calls: number;
  cost_usd: number;
  input: number;
  output: number;
  cache_read: number;
  cache_write: number;
}

function tokenCount(tokens: unknown, key: keyof TokenCounts): number {
  if (typeof tokens !== "object" || tokens === null) return 0;
  const value = (tokens as Partial<TokenCounts>)[key];
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

export function spendOf(events: readonly { kind: string; payload: unknown }[]): SpendAccount | null {
  let calls = 0;
  let unpriced = 0;
  let cost = 0;
  let input = 0;
  let output = 0;
  let cacheRead = 0;
  let cacheWrite = 0;
  for (const event of events) {
    if (event.kind !== "spend") continue;
    calls += 1;
    const payload = event.payload;
    const record =
      typeof payload === "object" && payload !== null ? (payload as SpendPayload) : null;
    const priced = record ? record.cost_usd : null;
    if (typeof priced === "number") cost += priced;
    else unpriced += 1;
    input += tokenCount(record?.tokens, "input");
    output += tokenCount(record?.tokens, "output");
    cacheRead += tokenCount(record?.tokens, "cache_read");
    cacheWrite += tokenCount(record?.tokens, "cache_write");
  }
  if (calls === 0) return null;
  return {
    calls,
    unpriced_calls: unpriced,
    cost_usd: roundCost(cost),
    input,
    output,
    cache_read: cacheRead,
    cache_write: cacheWrite,
  };
}

// A value, never a throw: the exhaustiveness argument applies here or nowhere.
// unpriced is a ceiling that cannot be measured rather than one that was reached.
export type Refusal =
  | { reason: "calls_exhausted"; used: number; limit: number }
  // Held against the sum, carried apart so a stated bill is never a figure nobody was charged.
  | { reason: "cost_exhausted"; used_usd: number; limit_usd: number; in_flight_usd?: number }
  | { reason: "wall_exhausted"; used_ms: number; limit_ms: number }
  | { reason: "unpriced"; calls: number };

// How many calls may go unpriced before a run holding a dollar ceiling stops.
// Not one: a single blip is what the price memo already rides out.
export const UNPRICED_TOLERANCE = 3;

// What the gateway says has been spent against this run's key. Returning null
// means it could not be read, which is not a refusal: the gateway still caps.
export interface Quota {
  spent(): Promise<{ used_usd: number; limit_usd: number } | null>;
}

// Calls and wall are the harness's to count, dollars the gateway's to enforce.
// The dollar ceiling is soft: checked before each call, while a call's cost is known only
// after it returns. This rests on a run making one model call at a time. A run can end
// above the ceiling by:
//  - the call running when it was reached, retries of an empty reply and fallback
//    requests of a structured answer included, all counted to that call;
//  - up to UNPRICED_TOLERANCE calls that could not be priced, counted as $0;
//  - calls whose usage the gateway did not report, counted from an estimate that leaves
//    out reasoning;
//  - requests a provider billed that were recorded as nothing: retried attempts, and
//    calls that failed before usage was reported;
//  - a call cut off by a crash, whose spend is never journaled.
// The unpriced allowance and the call in flight start again on each resume. A change that
// runs one run's model calls concurrently has to revisit this bound.
export interface Budget {
  readonly limits: BudgetLimits;
  readonly spent: Spend;
  beginCall(): Promise<Refusal | null>;
  // Widens a ceiling an operator extended. Widen-only, so a resumed run cannot be
  // handed a smaller allowance than the one it was already refused under, and the
  // pool stays the single authority on what a run may still spend.
  // "bookkeeping" widens max_calls for calls that are not the agent's own (the reader guard's),
  // so the allowance it is told stays what was granted and is never called raised.
  raise(limits: Partial<BudgetLimits>, kind?: "grant" | "bookkeeping"): void;
  // Every limit with what is used and left, for the brief the model is shown (core/brief.ts).
  read(): BudgetRead;
  record(payload: SpendPayload): void;
  // Hands back a call that beginCall held against the ceiling and record never settled.
  // Required, not optional: a reservation never handed back is not one call lost but
  // one lost for the rest of the run, so every abandoned call shrinks the effective
  // ceiling a little further. An implementation that has nothing to release can say so
  // in a line; the next one that forgets would not fail until a ceiling came in low.
  release(): void;
  // What a call cost, for the ledger and for max_cost_usd. Here rather than on the
  // harness because this object already owns the ceiling and the running total.
  priceOf(modelId: string, providerType: string, tokens: TokenCounts): Promise<Priced>;
}

// One limit as the run stands against it. raised: above what the pool was built with, by an
// operator's extension or a pick-up's re-grant.
export interface LimitRead {
  limit: number;
  used: number;
  left: number;
  raised: boolean;
}

export interface BudgetRead {
  // The agent's own calls, this one included. The reader guard's are bookkeeping, outside both numbers.
  calls: LimitRead;
  // Time parked on a person is not in used.
  wall_ms: LimitRead;
  // The limit is the one the gateway quota holds the run to where it answers.
  cost_usd: LimitRead;
  // free: every recorded call priced at exactly 0 (a local model), so dollars mean nothing for it.
  // unknown: calls nobody could price, counted in unpriced. billed: the figures above are real.
  dollars: "billed" | "free" | "unknown";
  unpriced: number;
  // Unpriced calls left before the run stops on them, where overspent() can fire that stop; null where it cannot.
  unpriced_left: number | null;
}

// Null cost means nothing could price it, which is not zero. The two are told apart
// everywhere downstream, so they are told apart here first.
export interface Priced {
  cost_usd: number | null;
  source: string | null;
  rates: {
    input: number;
    output: number;
    cache_read: number;
    cache_write: number;
  } | null;
  fetched_at: string | null;
}

export const ZERO_TOKENS: TokenCounts = { input: 0, output: 0, cache_read: 0, cache_write: 0 };
