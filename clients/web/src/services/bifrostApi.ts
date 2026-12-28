/* Bifrost config API, reached through the backend's authenticated passthrough
   at /api/bifrost (services/api/routers/bifrost_config.py). Bifrost's own
   config store is the source of truth for providers, keys, model allow-lists,
   pricing and virtual keys — these types mirror its wire shapes rather than
   any Vigil table.

   Two shapes to know about, both Bifrost's:
   - Secrets read back masked and wrapped ({value, env_var, from_env}); writes
     take a bare string. Send `value` only when actually setting a credential —
     the passthrough substitutes the stored one otherwise.
   - Every key carries its own `status`, which is Bifrost's verdict after it
     validated the credential upstream. That is the health signal; there is no
     separate test call. */
import api from './api'
import type { Schema } from './apiTypes'

export interface BifrostSecret {
  value: string
  /** Bifrost < 1.6 */
  env_var?: string
  from_env?: boolean
  /** Bifrost >= 1.6: `env.FOO` / `vault.…`, with `type` "env" or "vault" */
  ref?: string
  type?: string
}

export interface BifrostProvider {
  name: string
  network_config?: {
    default_request_timeout_in_seconds?: number
    max_retries?: number
    stream_idle_timeout_in_seconds?: number
    retry_backoff_initial?: number
    retry_backoff_max?: number
    /** Bifrost's stored host, without a trailing `/v1`; absent for the provider's own. */
    base_url?: string
    allow_private_network?: boolean
  }
  concurrency_and_buffer_size?: { concurrency?: number; buffer_size?: number }
  /** Set on a custom provider only: a named host that speaks a built-in wire format. */
  custom_provider_config?: { base_provider_type?: string; is_key_less?: boolean }
  proxy_config?: unknown | null
  provider_status?: string
  status?: string
}

export interface BifrostKey {
  id: string
  name: string
  /** Masked + wrapped on read. Absent on write unless setting a new credential. */
  value?: BifrostSecret | string
  models: string[]
  blacklisted_models?: string[]
  weight: number
  /** Absent from Bifrost's read shape — only a write carries it. Test
      `enabled === false`, never `!enabled`: the latter reads every key the
      gateway returns as disabled. */
  enabled?: boolean
  /** Bifrost's own verdict: "success", "unknown", "list_models_failed", ... */
  status?: string
  description?: string
  use_for_batch_api?: boolean
  ollama_key_config?: { url: BifrostSecret | string }
  /** Every field here reads back masked and wrapped, project_id and region
      included — they are not secrets, but Bifrost stores them in the same
      secret shape and masks them the same way. Unwrap with `secretText`. */
  vertex_key_config?: {
    project_id?: BifrostSecret | string
    region?: BifrostSecret | string
    auth_credentials?: BifrostSecret | string
  }
  /** Bedrock: the region reads back unmasked. A key with this block and an
      empty `value` is a workload key, signed by the gateway's own AWS role. */
  bedrock_key_config?: {
    region?: BifrostSecret | string
    arn?: BifrostSecret | string
    /** Static AWS keys set outside Vigil; read back masked. */
    access_key?: BifrostSecret | string
    secret_key?: BifrostSecret | string
  }
  /** Azure: the resource endpoint reads back unmasked. Bifrost refuses an
      Azure key without it. */
  azure_key_config?: {
    endpoint?: BifrostSecret | string
    api_version?: BifrostSecret | string
  }
  /** Model name -> provider model id (a Bedrock inference profile ID or ARN,
      or an Azure deployment name).
      Reads back unmasked; the key PUT replaces the whole key, so an edit must
      send these back or they are lost. */
  aliases?: Record<string, string>
}

/** The project/region every Vertex key is scoped by, plus — for a service
    account — its JSON under `auth_credentials`. An express-mode API key sends a
    bare `value` beside this block instead.

    All three fields are omitted on an edit that isn't changing them — Bifrost
    masks each on read, and echoing a mask back stores the mask, so the
    passthrough substitutes its own copy instead. */
interface VertexKeyConfig {
  project_id?: string
  region?: string
  /** Service-account JSON. Omit on edit to keep the stored one. */
  auth_credentials?: string
}

/** True when a read-back value is Bifrost's mask rather than something a human
    typed. Bifrost masks as `prod****oglm`, and it accepts a write that echoes
    that, storing the mask verbatim — so a masked field is never sent back. */
export function isMasked(v: BifrostSecret | string | undefined): boolean {
  return secretText(v).includes('*')
}

/** The `env.FOO` reference behind a field Bifrost resolves from the environment,
    or '' when the field holds a literal.

    Unlike the value, `env_var` comes back unmasked — so a field the operator did
    not retype can be written back as its reference rather than as the mask. That
    is the only way to edit a seeded key (whose URL is `env.OLLAMA_URL`) without
    knowing what the environment resolved it to. */
export function secretEnvRef(v: BifrostSecret | string | undefined): string {
  if (typeof v !== 'object' || !v) return ''
  if (v.type === 'env') return v.ref || ''
  return v.from_env ? v.env_var || '' : ''
}

/** A custom OpenAI-compatible provider: its own name and host. The passthrough
    validates the name and URL and sets `allow_private_network` with the host. */
export interface CustomProviderWrite {
  network_config: { base_url: string }
  custom_provider_config: { base_provider_type: 'openai'; is_key_less: boolean }
}

export interface BifrostKeyWrite {
  name: string
  weight: number
  enabled: boolean
  models: string[]
  /** Omit to keep the stored credential — the passthrough fills it in. */
  value?: string
  use_for_batch_api?: boolean
  /** Vertex only — the scope, and a service account's JSON. */
  vertex_key_config?: VertexKeyConfig
  /** Ollama only — its credential is an endpoint, not a secret. Omit to keep
      the stored URL. */
  ollama_key_config?: { url: string }
  /** Bedrock only. Sent with `value: ""` it is a workload IAM role key; beside
      an omitted value, the stored API key is reused only for the same region. */
  bedrock_key_config?: { region: string; arn?: string }
  /** Azure only. Always sent: the PUT replaces the whole key. A stored API key
      is reused only for the same endpoint. */
  azure_key_config?: { endpoint: string; api_version?: string }
  aliases?: Record<string, string>
}

interface BifrostModelRates {
  input_cost_per_token?: number
  output_cost_per_token?: number
  cache_read_input_token_cost?: number
  cache_creation_input_token_cost?: number
}

/** One `/api/models/details` row. Rates are per token and are the catalogue's;
    a matching gateway pricing override arrives as a patch in `overridden_pricing`.
    `/models/parameters` no longer carries rates. */
export interface BifrostModel extends BifrostModelRates {
  name: string
  provider: string
  max_input_tokens?: number
  max_output_tokens?: number
  overridden_pricing?: BifrostModelRates
}

/** The rates the gateway bills a details row at: its override patched over the catalogue. */
export const effectiveRates = (m: BifrostModel): BifrostModelRates => ({
  input_cost_per_token: m.input_cost_per_token,
  output_cost_per_token: m.output_cost_per_token,
  cache_read_input_token_cost: m.cache_read_input_token_cost,
  cache_creation_input_token_cost: m.cache_creation_input_token_cost,
  ...m.overridden_pricing,
})

/** Pricing + capabilities for one model, from Bifrost's synced datasheet.
    Rates are per token, not per million. */
export interface BifrostModelParameters {
  provider: string
  base_model?: string
  mode?: string
  max_input_tokens?: number
  max_output_tokens?: number
  max_tokens?: number
  input_cost_per_token?: number
  output_cost_per_token?: number
  cache_read_input_token_cost?: number
  cache_creation_input_token_cost?: number
  supports_function_calling?: boolean
  supports_prompt_caching?: boolean
  supports_reasoning?: boolean
  supports_vision?: boolean
  supports_web_search?: boolean
  deprecation_date?: string
}

interface BifrostBudget {
  id?: string
  max_limit: number
  reset_duration: string
  current_usage?: number
  last_reset?: string
}

export interface BifrostRateLimit {
  id?: string
  token_max_limit?: number
  token_reset_duration?: string
  request_max_limit?: number
  request_reset_duration?: string
}

export interface BifrostVirtualKey {
  id: string
  name: string
  description?: string
  /** The sk-bf-… secret. Returned in full on create; masked afterwards. */
  value?: string
  is_active: boolean
  allowed_models?: string[]
  allowed_providers?: string[]
  budget?: BifrostBudget | null
  rate_limit?: BifrostRateLimit | null
  team_id?: string | null
  customer_id?: string | null
}

export interface BifrostVirtualKeyWrite {
  name: string
  description?: string
  is_active?: boolean
  allowed_models?: string[]
  allowed_providers?: string[]
  budget?: BifrostBudget | null
  rate_limit?: BifrostRateLimit | null
}

/** Providers Bifrost knows that a SOC deployment reaches for. Free-text in the
    UI (an unknown name comes back as Bifrost's own error), so this is only the
    datalist of suggestions, not a fixed enum. */
export const COMMON_PROVIDERS = [
  'anthropic',
  'openai',
  'ollama',
  'vertex',
  'bedrock',
  'azure',
  'gemini',
  'mistral',
  'cohere',
  'openrouter',
  'together_ai',
  'xai',
]

/** Providers whose `network_config.base_url` Bifrost v2.2.1 sends traffic to,
    each checked against a live gateway by pointing it at a stub. Left out on
    purpose: ollama, vllm and sgl take their URL on the key; azure, bedrock and
    vertex are addressed by their key's endpoint or region. */
export const BASE_URL_PROVIDERS = [
  'openai',
  'anthropic',
  'gemini',
  'mistral',
  'cohere',
  'openrouter',
  'groq',
  'xai',
  'perplexity',
  'cerebras',
  'huggingface',
  'nebius',
  'parasail',
  'replicate',
]

/** A custom provider's name, as the passthrough accepts it. */
export const CUSTOM_PROVIDER_NAME = /^[a-z0-9][a-z0-9-]{0,39}$/

const bf = '/bifrost'

export const bifrostApi = {
  listProviders: () => api.get<{ providers: BifrostProvider[] }>(`${bf}/providers`),
  // `provider` in, `name` back out — Bifrost's create payload does not use the
  // field its response does, and sending `name` fails with "Missing provider".
  createProvider: (provider: string, custom?: CustomProviderWrite) =>
    api.post<BifrostProvider>(`${bf}/providers`, { provider, ...custom }),
  // The passthrough validates, trims `/v1`, and merges this into the stored
  // document; an empty string clears the host. Nothing else is touched.
  setProviderBaseUrl: (name: string, baseUrl: string) =>
    api.put<BifrostProvider>(`${bf}/providers/${encodeURIComponent(name)}`, {
      network_config: { base_url: baseUrl },
    }),
  removeProvider: (name: string) => api.delete(`${bf}/providers/${encodeURIComponent(name)}`),

  listKeys: (provider: string) =>
    api.get<{ keys: BifrostKey[]; total: number }>(
      `${bf}/providers/${encodeURIComponent(provider)}/keys`,
    ),
  createKey: (provider: string, data: BifrostKeyWrite) =>
    api.post<BifrostKey>(`${bf}/providers/${encodeURIComponent(provider)}/keys`, data),
  updateKey: (provider: string, keyId: string, data: BifrostKeyWrite) =>
    api.put<BifrostKey>(
      `${bf}/providers/${encodeURIComponent(provider)}/keys/${encodeURIComponent(keyId)}`,
      data,
    ),
  removeKey: (provider: string, keyId: string) =>
    api.delete(
      `${bf}/providers/${encodeURIComponent(provider)}/keys/${encodeURIComponent(keyId)}`,
    ),

  listModels: (query?: string) =>
    api.get<{ models: BifrostModel[]; total: number }>(`${bf}/models`, {
      params: query ? { query } : undefined,
    }),
  // What this provider can route. Unfenced (no keys, or a `*` key) that is its whole
  // catalogue; fenced, it is only the fence — so callers widening one must union it.
  providerModels: (provider: string) =>
    api.get<{ models: BifrostModel[]; total: number }>(`${bf}/models`, {
      params: { provider, limit: 1000 },
    }),
  modelDetails: (query?: string) =>
    api.get<{ models: BifrostModel[]; total: number }>(`${bf}/models/details`, {
      params: query ? { query } : undefined,
    }),
  modelParameters: (model: string, provider: string) =>
    api.get<BifrostModelParameters>(`${bf}/models/parameters`, { params: { model, provider } }),

  /** Vigil's own verdict on Bifrost's keys — not a proxied Bifrost path. */
  routability: () => api.get<BifrostRoutability>(`${bf}/routability`),
  /** Drop the cached express probe and run it again. The next routability read reuses it. */
  recheckKey: (keyId: string) =>
    api.post<KeyVerdict>(`${bf}/routability/recheck/${encodeURIComponent(keyId)}`),

  listVirtualKeys: () =>
    api.get<{ virtual_keys: BifrostVirtualKey[] | null; count: number }>(
      `${bf}/governance/virtual-keys`,
    ),
  createVirtualKey: (data: BifrostVirtualKeyWrite) =>
    api.post<BifrostVirtualKey>(`${bf}/governance/virtual-keys`, data),
  updateVirtualKey: (id: string, data: Partial<BifrostVirtualKeyWrite>) =>
    api.put<BifrostVirtualKey>(`${bf}/governance/virtual-keys/${encodeURIComponent(id)}`, data),
  removeVirtualKey: (id: string) =>
    api.delete(`${bf}/governance/virtual-keys/${encodeURIComponent(id)}`),
}

/** Unwrap Bifrost's masked-secret wrapper for display. */
export function secretText(v: BifrostSecret | string | undefined): string {
  if (!v) return ''
  return typeof v === 'string' ? v : v.value
}

/** Bifrost prices per token; the console talks in dollars per million. */
export function perMillion(perToken: number | undefined): number | null {
  return typeof perToken === 'number' ? perToken * 1_000_000 : null
}

/** Decided by the backend (`core/llm/bifrost/mirror.py`), never re-derived
    here: Bifrost reports both a refused credential and one it could not check
    as `list_models_failed`. */
export type KeyVerdict = Schema<'KeyVerdict'>
export type KeyHealth = KeyVerdict['health']
export type BifrostRoutability = Schema<'Routability'>

/** Why a freshly-written key was refused, or null when it was not.

    Re-reads the verdict: the save has just invalidated the hook's copy. The
    reason comes from Bifrost, which is the only thing that tried the
    credential — "check the credential" on its own points at the wrong field
    for a provider whose credential is an endpoint. */
export async function keyRefusal(keyId: string | undefined): Promise<string | null> {
  if (!keyId) return null
  try {
    const { data } = await bifrostApi.routability()
    const verdict = data.keys?.[keyId]
    if (verdict?.health !== 'rejected') return null
    return verdict.description || 'Bifrost refused it and gave no reason.'
  } catch {
    return null
  }
}

/** The banner for a `keyRefusal`. An Ollama key's credential is an endpoint the
    gateway dials from its own container, so name the URL it tried — an `env.`
    reference as written, never resolved. Bifrost's own text doesn't say. */
export function refusalText(
  provider: string,
  refusal: string,
  url?: BifrostSecret | string,
): string {
  // a masked read-back names nothing
  const at = secretEnvRef(url) || (isMasked(url) ? '' : secretText(url))
  return provider === 'ollama' && at
    ? `Key stored, but the gateway could not reach Ollama at ${at}: ${refusal}`
    : `Key stored, but it cannot route: ${refusal}`
}

/** Does any Bifrost provider have a routable key? Setup's system check ORs
    this with the legacy active+default predicate. */
export async function anyRoutableBifrostProvider(): Promise<boolean> {
  const { data } = await bifrostApi.routability()
  return Object.values(data.providers || {}).some(Boolean)
}
