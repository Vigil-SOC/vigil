import {
  UNPRICED_TOLERANCE,
  ZERO_TOKENS,
  type Budget,
  type BudgetLimits,
  type BudgetRead,
  type Priced,
  type Quota,
  type Refusal,
  type Spend,
  type SpendPayload,
  type TokenCounts,
} from "../contracts/budget.js";
import { costOf, noPrices, type Prices } from "./prices.js";

export function addTokens(left: TokenCounts, right: TokenCounts): TokenCounts {
  return {
    input: left.input + right.input,
    output: left.output + right.output,
    cache_read: left.cache_read + right.cache_read,
    cache_write: left.cache_write + right.cache_write,
  };
}

// Nothing to ask, so cost is held against the pool's own total rather than the
// gateway's. For tests and for any deployment running without a gateway key.
export const unmeteredQuota: Quota = { spent: async () => null };

// What the run has spent, off its own ledger. One spend event is one model call,
// which is what beginCall counts, so a resumed run continues its allowance.
export function seedFrom(events: readonly SpentEvent[], now = Date.now()): Seed {
  let spent: Spend = { calls: 0, cost_usd: 0, tokens: ZERO_TOKENS };
  let opened = 0;
  let unpriced = 0;
  let zero = 0;

  for (const event of events) {
    if (event.kind === "run") opened = Date.parse(event.ts);
    if (event.kind !== "spend") continue;
    const payload = event.payload as SpendPayload;
    spent = {
      calls: spent.calls + 1,
      cost_usd: spent.cost_usd + (payload.cost_usd ?? 0),
      tokens: addTokens(spent.tokens, payload.tokens),
    };
    if (payload.cost_usd === null || payload.cost_usd === undefined) unpriced += 1;
    else if (payload.pricing_source === "zero") zero += 1;
  }
  return { spent, started: opened === 0 ? 0 : opened + waitedMs(events, now), unpriced, zero };
}

// Wall time used as the budget counts it against max_wall_ms: waits on a person and in the limiter excused. A
// finished run reads to its last event, so the figure stops when the run did. Null before
// the ledger has a run event to count from.
export function wallUsedMs(events: readonly SpentEvent[], terminal: boolean, now = Date.now()): number | null {
  const last = Date.parse(events.at(-1)?.ts ?? "");
  const end = terminal && Number.isFinite(last) ? last : now;
  const { started } = seedFrom(events, end);
  return started === 0 ? null : Math.max(0, end - started);
}

interface Wait {
  from: number;
  to: number;
}

// How long the run sat waiting on a person, so max_wall_ms measures work rather
// than patience: on an unanswered checkpoint, or parked until someone extends it.
// A model call queued behind the limiter is excused too: the wait is the worker's
// capacity, not the run's doing. Crash time and retry backoff still count.
function waitedMs(events: readonly SpentEvent[], now: number): number {
  const answeredAt = new Map<string, number>();
  for (const event of events) {
    if (event.kind !== "resolution") continue;
    const { checkpoint_id: id } = event.payload as { checkpoint_id?: unknown };
    const at = Date.parse(event.ts);
    if (typeof id === "string" && Number.isFinite(at) && !answeredAt.has(id)) answeredAt.set(id, at);
  }

  // An unanswered checkpoint is still waiting, so its wait runs to now: a resume
  // must not bill the wait it is recovering from.
  const waits: Wait[] = [];
  for (const event of events) {
    if (event.kind !== "checkpoint") continue;
    const { checkpoint_id: id } = event.payload as { checkpoint_id?: unknown };
    const from = Date.parse(event.ts);
    if (typeof id !== "string" || !Number.isFinite(from)) continue;
    const to = answeredAt.get(id) ?? now;
    if (to > from) waits.push({ from, to });
  }
  waits.push(...parkedWaits(events, now));
  for (const event of events) if (event.kind === "spend") waits.push(...queuedWaits(event.payload as SpendPayload));
  return mergedMs(waits);
}

// The limiter waits one spend event carries, as intervals.
function queuedWaits(payload: SpendPayload | null): Wait[] {
  const waits: Wait[] = [];
  const queued = payload?.queued;
  for (const { at, ms } of Array.isArray(queued) ? queued : []) {
    const from = Date.parse(at);
    if (Number.isFinite(from) && typeof ms === "number" && ms > 0) waits.push({ from, to: from + ms });
  }
  return waits;
}

// Merged rather than summed: two checkpoints open at once, or two roles' calls queued
// together, waited the same seconds, and counting them twice would hand the run more
// wall time than it took.
function mergedMs(waits: Wait[]): number {
  waits = [...waits].sort((left, right) => left.from - right.from);
  let total = 0;
  let open: Wait | null = null;
  for (const wait of waits) {
    if (open !== null && wait.from <= open.to) {
      open.to = Math.max(open.to, wait.to);
      continue;
    }
    if (open !== null) total += open.to - open.from;
    open = { ...wait };
  }
  return open === null ? total : total + (open.to - open.from);
}

// A run parks by patching its own row with parked_at, and is lifted by clearing it
// or moving its status on. A park still in place runs to now, as a checkpoint does.
function parkedWaits(events: readonly SpentEvent[], now: number): Wait[] {
  const waits: Wait[] = [];
  const since = new Map<string, number>();
  for (const event of events) {
    if (event.kind !== "patch") continue;
    const { target, id, fields } = (event.payload ?? {}) as { target?: unknown; id?: unknown; fields?: Record<string, unknown> };
    if (typeof target !== "string" || typeof id !== "string" || fields === undefined || fields === null) continue;
    const row = `${target}:${id}`;
    const at = Date.parse(event.ts);
    if (!Number.isFinite(at)) continue;
    const parks = typeof fields.parked_at === "string";
    const lifts = fields.parked_at === null || (typeof fields.status === "string" && fields.status !== "parked");
    const from = since.get(row);
    if (parks) {
      if (from === undefined) since.set(row, at);
    } else if (lifts && from !== undefined) {
      if (at > from) waits.push({ from, to: at });
      since.delete(row);
    }
  }
  for (const from of since.values()) if (now > from) waits.push({ from, to: now });
  return waits;
}

// Structural rather than AgentEvent<Kinds>: the fold reads two kinds and a
// timestamp, and never needs to know whose ledger it is walking.
export interface SpentEvent {
  kind: string;
  ts: string;
  payload: unknown;
}

// What a run has spent and where its wall clock reads from, folded off the ledger.
// started is the run event pushed forward by the time it sat parked, not when it opened.
// unpriced and zero count the ledger's calls nobody could price and those priced at a zero rate,
// which the brief needs and the ceiling does not: the stop counts unpriced calls since this pick-up.
export interface Seed {
  spent: Spend;
  started: number;
  unpriced: number;
  zero: number;
}

export const FRESH: Seed = { spent: { calls: 0, cost_usd: 0, tokens: ZERO_TOKENS }, started: 0, unpriced: 0, zero: 0 };

// One pool per run. Calls and elapsed time are counted here because no gateway knows
// either; dollars come from the gateway when it answers, the local total when not.
export function budgetOf(
  limits: BudgetLimits,
  quota: Quota,
  now = Date.now,
  seed: Seed = FRESH,
  prices: Prices = noPrices,
): Budget {
  return new Pool(limits, quota, now, seed, prices);
}

class Pool implements Budget {
  private calls: number;
  private cost: number;
  private tokens: TokenCounts;
  private unpriced = 0;
  // Over the whole ledger, not since this pick-up: what the brief reports, where `unpriced` is what the stop counts.
  private unpricedAll: number;
  private zeroCalls: number;
  // Max_calls added for calls that are not the agent's own, and the limits this pool was built with.
  private bookkept = 0;
  private readonly built: BudgetLimits;
  // What the gateway quota last said the run's key may spend; null when it did not answer.
  private gatewayLimit: number | null = null;
  // Calls that cleared the ceiling but have not billed yet. A run makes one at a time, so this is 0 at a check.
  private inFlight = 0;
  // Not this.calls, which counts a call before it returns.
  private recorded: number;
  // Moved forward by the limiter waits this process records, so beginCall and read()
  // excuse them as the ledger fold does. Overlapping waits count once.
  private started: number;
  private readonly opened: number;
  private readonly queued: Wait[] = [];
  // Whether anything was meant to price these calls. noPrices is the deliberate
  // "nobody to ask", and a run that asked for no pricing is not a run in the dark.
  private readonly priced: boolean;

  constructor(
    public limits: BudgetLimits,
    private readonly quota: Quota,
    private readonly now: () => number,
    seed: Seed,
    private readonly prices: Prices,
  ) {
    this.calls = seed.spent.calls;
    this.cost = seed.spent.cost_usd;
    this.recorded = seed.spent.calls;
    this.tokens = seed.spent.tokens;
    this.unpricedAll = seed.unpriced;
    this.zeroCalls = seed.zero;
    this.built = limits;
    // The run's own start, not this process's: a resume that restarted the clock
    // would hand a killed run a fresh wall-time allowance on every attempt.
    this.opened = seed.started === 0 ? now() : seed.started;
    this.started = this.opened;
    this.priced = prices !== noPrices;
  }

  raise(limits: Partial<BudgetLimits>, kind: "grant" | "bookkeeping" = "grant"): void {
    // A limit that is not a finite number is not a limit: every comparison against
    // NaN is false, so storing one would delete the ceiling instead of raising it.
    const asked = (value: number | undefined, held: number): number =>
      typeof value === "number" && Number.isFinite(value) ? Math.max(held, value) : held;
    const calls = asked(limits.max_calls, this.limits.max_calls);
    if (kind === "bookkeeping") this.bookkept += calls - this.limits.max_calls;
    this.limits = {
      max_calls: calls,
      max_cost_usd: asked(limits.max_cost_usd, this.limits.max_cost_usd),
      max_wall_ms: asked(limits.max_wall_ms, this.limits.max_wall_ms),
      max_park_ms: asked(limits.max_park_ms, this.limits.max_park_ms),
    };
  }

  get spent(): Spend {
    return { calls: this.calls, cost_usd: this.cost, tokens: { ...this.tokens } };
  }

  // Wall before cost: a run already over time should not spend a gateway round
  // trip finding out it is also over budget.
  async beginCall(): Promise<Refusal | null> {
    const limit = this.limits.max_calls;
    if (this.calls >= limit) return { reason: "calls_exhausted", used: this.calls, limit };

    const used_ms = this.now() - this.started;
    if (used_ms >= this.limits.max_wall_ms) {
      return { reason: "wall_exhausted", used_ms, limit_ms: this.limits.max_wall_ms };
    }

    const refusal = await this.overspent();
    if (refusal !== null) return refusal;

    this.calls += 1;
    this.inFlight += 1;
    return null;
  }

  // A reserved call that never settles: the provider died before pricing, or the turn
  // was abandoned between yields. Without this the reservation stands for the life of
  // the run and quietly shrinks every later ceiling check.
  release(): void {
    this.inFlight = Math.max(0, this.inFlight - 1);
  }

  record(payload: SpendPayload): void {
    this.tokens = addTokens(this.tokens, payload.tokens);
    this.recorded += 1;
    // burn settles on the error path too, so a record without a beginCall is possible.
    this.inFlight = Math.max(0, this.inFlight - 1);
    const queued = queuedWaits(payload);
    if (queued.length > 0) {
      this.queued.push(...queued);
      this.started = this.opened + mergedMs(this.queued);
    }
    if (payload.cost_usd === null) {
      this.unpriced += 1;
      this.unpricedAll += 1;
    } else {
      this.cost += payload.cost_usd;
      if (payload.pricing_source === "zero") this.zeroCalls += 1;
    }
  }

  // The dollar limit the run is held to: the gateway's where it answers, the lower of the two. Both
  // overspent() and read() take it from here, so the figure the model is told is the one that stops it.
  private get ceiling(): number {
    return this.gatewayLimit === null ? this.limits.max_cost_usd : Math.min(this.limits.max_cost_usd, this.gatewayLimit);
  }

  // Whether overspent() can end the run on unpriced calls: pricing wired, a finite dollar limit, no gateway answering.
  private get unpricedStops(): boolean {
    return this.priced && Number.isFinite(this.limits.max_cost_usd) && this.gatewayLimit === null;
  }

  read(): BudgetRead {
    const calls = this.limits.max_calls - this.bookkept;
    const used = this.calls - this.bookkept;
    const wall = Math.max(0, this.now() - this.started);
    const limit = this.ceiling;
    const dollars = this.unpricedAll > 0 ? "unknown" : this.recorded > 0 && this.zeroCalls === this.recorded ? "free" : "billed";
    return {
      calls: { limit: calls, used, left: Math.max(0, calls - used), raised: calls > this.built.max_calls },
      wall_ms: { limit: this.limits.max_wall_ms, used: wall, left: Math.max(0, this.limits.max_wall_ms - wall), raised: this.limits.max_wall_ms > this.built.max_wall_ms },
      cost_usd: { limit, used: this.cost, left: Math.max(0, limit - this.cost), raised: this.limits.max_cost_usd > this.built.max_cost_usd },
      dollars,
      unpriced: this.unpricedAll,
      unpriced_left: this.unpricedStops ? Math.max(0, UNPRICED_TOLERANCE - this.unpriced) : null,
    };
  }

  // Zero when calls run one at a time, as they do. Should a run's calls ever overlap, this
  // holds the later ones at the average cost so far, and the first ones at nothing.
  private get reserved(): number {
    if (this.inFlight === 0 || this.recorded === 0) return 0;
    return this.inFlight * (this.cost / this.recorded);
  }

  // The backend catalog's rates, never a second copy of it. Null rather than zero
  // when nothing answered: an unpriced call must not read as a free one.
  async priceOf(modelId: string, providerType: string, tokens: TokenCounts): Promise<Priced> {
    const rates = await this.prices(modelId, providerType);
    if (rates === null) return { cost_usd: null, source: null, rates: null, fetched_at: null };
    // `unknown` keeps its name. The zeros the catalog sends for it are not rates.
    if (rates.input === null) return { cost_usd: null, source: rates.source, rates: null, fetched_at: null };
    return {
      cost_usd: costOf(rates, tokens),
      source: rates.source,
      rates: { input: rates.input, output: rates.output, cache_read: rates.cache_read, cache_write: rates.cache_write },
      fetched_at: rates.fetched_at,
    };
  }

  // An unreadable quota is not a refusal, nor a licence: the local total is held
  // against max_cost_usd either way. Every deployment takes this arm today.
  private async overspent(): Promise<Refusal | null> {
    const reported = await this.quota.spent();
    this.gatewayLimit = reported === null ? null : reported.limit_usd;
    const limit_usd = this.ceiling;
    const in_flight_usd = this.reserved;
    const promised = in_flight_usd > 0 ? { in_flight_usd } : {};
    if (reported === null) {
      // A ceiling nothing can measure is not one: cost never grows, so the comparison
      // below refuses nothing. Only where pricing was wired and is failing.
      if (this.unpricedStops && this.unpriced >= UNPRICED_TOLERANCE) {
        return { reason: "unpriced", calls: this.unpriced };
      }
      if (this.cost + in_flight_usd < limit_usd) return null;
      return { reason: "cost_exhausted", used_usd: this.cost, limit_usd, ...promised };
    }

    // The gateway prices, so where it and the fold disagree it is the authority.
    this.cost = reported.used_usd;
    if (reported.used_usd + in_flight_usd < limit_usd) return null;
    return { reason: "cost_exhausted", used_usd: reported.used_usd, limit_usd, ...promised };
  }
}
