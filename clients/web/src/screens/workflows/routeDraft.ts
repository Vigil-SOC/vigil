import type { AgentRoute } from '../../services/api'

/** The rules as typed: each list a comma-separated line, so a trailing comma survives until the next item. */
export type RouteDraft = { sources: string; techniques: string; severities: string; title_words: string; command: string }
const split = (raw: string) => raw.split(',').map((v) => v.trim()).filter(Boolean)

export const draftOf = (r: AgentRoute | null | undefined): RouteDraft => ({
  sources: r?.sources.join(', ') ?? '',
  techniques: r?.techniques.join(', ') ?? '',
  severities: r?.severities.join(', ') ?? '',
  title_words: r?.title_words.join(', ') ?? '',
  command: r?.command ?? '',
})

/** The draft as the rules the server reads; take_critical stays as saved, since the step doesn't set it. */
export function rulesOf(d: RouteDraft, saved: AgentRoute | null | undefined) {
  return {
    sources: split(d.sources),
    techniques: split(d.techniques),
    severities: split(d.severities),
    title_words: split(d.title_words),
    take_critical: saved?.take_critical ?? false,
    command: d.command.trim() || null,
  }
}

/** Whether the draft differs from the saved route, compared as the server would store the lists. */
export function routeChanged(d: RouteDraft, saved: AgentRoute | null | undefined): boolean {
  const a = rulesOf(d, saved)
  const b = rulesOf(draftOf(saved), saved)
  return JSON.stringify(a) !== JSON.stringify(b)
}
