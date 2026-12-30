import { bifrostApi, keyRefusal, refusalText, type BifrostSecret } from '../../services/bifrostApi'

/** What a test of a provider's key (or server) showed: a `good` or a `poor` banner. */
export interface Outcome {
  tone: 'good' | 'poor'
  text: string
}

/** "A", "A and B", "A, B and C", then "A, B, C +N" past three. */
function modelList(names: string[]): string {
  const shown = names.slice(0, 3)
  if (names.length > 3) return `${shown.join(', ')} +${names.length - 3}`
  return shown.length < 2 ? shown.join('') : `${shown.slice(0, -1).join(', ')} and ${shown[shown.length - 1]}`
}

/**
 * The verdict on a key Bifrost has just been given: its own refusal text, or the
 * models the provider now routes. Failing to list models never fails a pass.
 * `url` is the Ollama endpoint the key holds, named in a refusal.
 */
export async function checkKey(
  provider: string,
  keyId: string | undefined,
  url?: BifrostSecret | string,
): Promise<Outcome> {
  const refusal = await keyRefusal(keyId)
  if (refusal) return { tone: 'poor', text: refusalText(provider, refusal, url) }
  let names: string[] = []
  try {
    const { data } = await bifrostApi.providerModels(provider)
    names = (data.models || []).map((m) => m.name)
  } catch (e) {
    // A key-less provider has no key health probe of its own, so a failed
    // model-list request is the only signal that the server could not be reached.
    if (!keyId && provider === 'lemonade') {
      const msg = (e as { response?: { data?: { detail?: string } }; message?: string })?.response?.data?.detail
        || (e as Error)?.message
        || 'Could not reach Lemonade.'
      return { tone: 'poor', text: refusalText(provider, msg, url) }
    }
    /* the pass stands without a model list */
  }
  const lead =
    provider === 'ollama'
      ? 'Ollama is reachable.'
      : provider === 'lemonade'
        ? 'Lemonade is reachable.'
        : 'Key works.'
  if (!names.length) return { tone: 'good', text: lead }
  const verb = provider === 'ollama' ? 'installed' : 'available'
  return { tone: 'good', text: `${lead} ${modelList(names)} ${names.length === 1 ? 'is' : 'are'} ${verb}.` }
}
