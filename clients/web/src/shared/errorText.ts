import { stepUpDetailOf } from '../services/stepUp'

export function responseStatus(error: unknown): number | undefined {
  const status = (error as { response?: { status?: number } })?.response?.status
  return typeof status === 'number' ? status : undefined
}

/** The API's `detail` or `error` string, else the error's own message, else the fallback. */
export function errorText(error: unknown, fallback: string): string {
  // a cancelled "Confirm it's you": the caller's message, not axios's "status code 403"
  if (stepUpDetailOf(error)) return fallback
  const data = (error as { response?: { data?: { detail?: unknown; error?: unknown } } })?.response?.data
  if (typeof data?.detail === 'string' && data.detail.trim()) return data.detail
  // a coded refusal, e.g. no_llm_provider_configured: {code, message}
  const coded = (data?.detail as { message?: unknown } | undefined)?.message
  if (typeof coded === 'string' && coded.trim()) return coded
  if (typeof data?.error === 'string' && data.error.trim()) return data.error
  const message = (error as { message?: unknown })?.message
  return typeof message === 'string' && message.trim() ? message : fallback
}
