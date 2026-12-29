import OpenAI from "openai";
import type { ToolPrincipal } from "./contracts/tool.js";
import { budgetOf, FRESH, unmeteredQuota, type Seed } from "./core/budget.js";
import { httpPrices } from "./core/prices.js";
import { Limiter } from "./core/limiter.js";
import type { Harness } from "./core/loop.js";
import { nullMemory } from "./core/memory.js";
import { httpFacts } from "./core/facts.js";
import { httpRecall } from "./core/recall.js";
import { registryOf } from "./core/registry.js";
import { remoteDispatch, skillBodies } from "./core/remote.js";
import type { Memory, State } from "./core/seams.js";
import type { RunSpec } from "./core/spec.js";
import { httpVirtualKey } from "./core/vk.js";
import { openAiSurface } from "./core/wire.js";
import { toolsFrom } from "./tools/remote.js";

export function internalToken(): string {
  return process.env["AGENT_INTERNAL_TOKEN"] ?? "";
}

// Accepted while a restart moves one process at a time. Outbound calls keep
// sending internalToken(); an empty value is unset.
export function previousInternalToken(): string {
  return process.env["AGENT_INTERNAL_TOKEN_PREVIOUS"] ?? "";
}

// One per process, not one per run. A client per run opens its own connection pool
// and reuses no keep-alive; a limiter per run means N runs get N times the rate.
// /v1 is Bifrost's OpenAI-format surface and BIFROST_URL names the gateway, not
// that surface: core/llm/router/router.py appends the same suffix to the same
// variable. Without it every call reaches the gateway root and answers 405.
//
// maxRetries: 0 because the limiter is the retry policy. The SDK's own default would
// multiply against the limiter's and the gateway's, billing every attempt.
const client = new OpenAI({
  baseURL: `${(process.env["BIFROST_URL"] ?? "http://bifrost:8080").replace(/\/+$/, "")}/v1`,
  apiKey: process.env["BIFROST_API_KEY"] ?? "unused",
  maxRetries: 0,
  timeout: Number(process.env["VIGIL_LLM_TIMEOUT_MS"] ?? 600_000),
});

// Model calls one process sends at once, and its request and token rates. Settings because
// the right numbers are the model server's, which this cannot know. Each process holds its
// own, so an install's total is these times its worker (and chat) replicas.
function positiveInt(name: string, fallback: number): number {
  const asked = Number(process.env[name]);
  return Number.isInteger(asked) && asked > 0 ? asked : fallback;
}

export function llmLimits(): { concurrency: number; rpm: number; tpm: number } {
  return {
    concurrency: positiveInt("VIGIL_LLM_CONCURRENCY", 4),
    rpm: positiveInt("VIGIL_LLM_RPM", 500),
    tpm: positiveInt("VIGIL_LLM_TPM", 400_000),
  };
}

const { concurrency, rpm, tpm } = llmLimits();
const limiter = new Limiter({ rpm, tpm }, concurrency);

// Memoised across runs, since a per-run memo dies with the run, but only for as long
// as the backend keeps its own copy: MODEL_CATALOG_REFRESH_INTERVAL_S is the variable
// core/config.py reads, and its default there.
const pricing = {
  url: process.env["VIGIL_PRICING_URL"] ?? "http://localhost:6987/internal/pricing",
  token: internalToken(),
  ttlMs: Number(process.env["MODEL_CATALOG_REFRESH_INTERVAL_S"] ?? 300) * 1000,
};
const prices = httpPrices(pricing);

// The Settings → Budgets key, sent on every model call so Bifrost's budget binds
// agent runs too. Read per process, never carried in a RunSpec.
const vk = httpVirtualKey(pricing);

// The six injected parts, assembled per run because the model, the grants and the
// budget are all the spec's. Nothing here is shared between two runs.
// The gateway's own namespacing: "<provider>/<model>". Left bare when the spec
// names no provider, which is every config written before this field existed.
function wireModel(spec: { model: string; provider?: string }): string {
  return spec.provider ? `${spec.provider}/${spec.model}` : spec.model;
}

export function harnessFor<K extends Record<string, unknown>>(
  spec: RunSpec,
  state: State<K>,
  memory: Memory = nullMemory,
  seed: Seed = FRESH,
  principal?: ToolPrincipal,
): Harness<K> {
  const tools = process.env["VIGIL_TOOLS_URL"] ?? "http://localhost:6987/internal/tools/invoke";
  return {
    // Bare id for pricing, namespaced id on the wire — see openAiSurface. Without
    // the namespace the gateway matched "gemini-2.5-flash" to whichever provider
    // claimed it first, so a chat pointed at Vertex was answered (or refused) by
    // a different account entirely. The same provider is handed to pricing: the
    // gateway bills nothing of its own, and a catalog left to guess from the
    // model's name priced a paid "llama" on a commercial host at $0.
    provider: openAiSurface(client, spec.model, limiter, spec.provider ?? "bifrost", wireModel(spec), vk, spec.effort, spec.profile, spec.fallback),
    // Grants nobody here: every run is a plugin on the kernel, which registers the
    // deployment's tools itself and grants them by the plugin's needs.
    registry: registryOf(toolsFrom(spec.tools), {}),
    dispatch: remoteDispatch({ url: tools, token: internalToken(), ...(principal === undefined ? {} : { principal }) }),
    skillBodies: skillBodies({ url: tools, token: internalToken() }),
    budget: budgetOf(spec.budgets, unmeteredQuota, Date.now, seed, prices),
    // Wrapped rather than replaced: whatever the caller passed still answers the
    // cue-shaped recall, and the keyed read is added over the same endpoint the
    // tools go to -- one address for the far side, not two to keep in step.
    // The run-start fact read (#4742) travels the same way.
    memory: httpFacts(httpRecall(memory, { url: tools, token: internalToken(), ...(principal === undefined ? {} : { principal }) }), {
      url: tools,
      token: internalToken(),
      ...(principal === undefined ? {} : { principal }),
    }),
    state,
    ...(spec.instructions === undefined ? {} : { instructions: spec.instructions }),
  };
}

// Injected so a test drives a run without a provider behind it. The seam is the
// harness itself, which is the only part of a run that reaches outside the process.
export type HarnessFactory = <K extends Record<string, unknown>>(
  spec: RunSpec,
  state: State<K>,
  memory?: Memory,
  seed?: Seed,
  // The person the run acts for. Chat passes the token the API signed for the
  // turn; the worker passes the one journaled on the run. Absent for a system hunt.
  principal?: ToolPrincipal,
) => Harness<K>;
