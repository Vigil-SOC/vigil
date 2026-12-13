import { useEffect, useState } from 'react'
import { agentsApi, type AgentRoute, type RoutePreview } from '../../services/api'
import { errMsg } from './runRead'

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

export type Preview = ReturnType<typeof useRoutePreview>

/** The route as typed, tried as on over the last `days`. Debounced: each pause in typing sends the rules as they
 *  stand, and a later edit cancels the reply in flight. A 422 is the save's own reason for refusing the input. */
export function useRoutePreview(agentId: string | null, draft: RouteDraft, saved: AgentRoute | null | undefined, enabled: boolean, nonce = 0) {
  const [days, setDays] = useState('7')
  const [preview, setPreview] = useState<RoutePreview | null>(null)
  const [refused, setRefused] = useState<string | null>(null)
  const [previewErr, setPreviewErr] = useState<string | null>(null)
  const [previewing, setPreviewing] = useState(false)
  const daysN = Number(days)
  const daysOk = Number.isInteger(daysN) && daysN >= 1 && daysN <= 90
  // the saved route and the nonce (a move in the order) are part of what is tried, so either tries it again
  const key = JSON.stringify(rulesOf(draft, saved))
  const again = `${JSON.stringify(saved ?? null)}:${nonce}`

  useEffect(() => {
    if (!agentId || !daysOk || !enabled) return
    const ctl = new AbortController()
    const timer = setTimeout(() => {
      setPreviewing(true)
      agentsApi.previewRoute(agentId, daysN, JSON.parse(key), ctl.signal)
        .then((r) => { setPreview(r.data); setRefused(null); setPreviewErr(null) })
        .catch((e) => {
          if (ctl.signal.aborted) return
          setPreview(null)
          if (e?.response?.status === 422) { setRefused(errMsg(e)); setPreviewErr(null) } else { setRefused(null); setPreviewErr(errMsg(e)) }
        })
        .finally(() => { if (!ctl.signal.aborted) setPreviewing(false) })
    }, 600)
    return () => { clearTimeout(timer); ctl.abort(); setPreviewing(false) }
  }, [agentId, daysN, daysOk, key, enabled, again])

  return { days, setDays, daysOk, preview, refused, previewErr, previewing }
}
