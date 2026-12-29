/**
 * The models a hunt may name for one run (#7610), read from the same list Settings › AI models
 * shows. Naming one changes nothing about the site's assignment; unread (no access, or no
 * provider) leaves only "Site assignment".
 */

import { useEffect, useState } from 'react'
import { aiConfigApi, workflowApi, type AIModelInfo, type HuntShape, type LooksSuggestion, type LooksSuggestionBody } from '../services/api'

/** What a start sends: an active provider's id and a model it lists. */
export interface RunModel {
  provider: string
  model: string
}

export function useRunModels(enabled = true): AIModelInfo[] {
  const [models, setModels] = useState<AIModelInfo[]>([])
  useEffect(() => {
    if (!enabled) return
    let live = true
    aiConfigApi.listModels().then((r) => { if (live) setModels(r.data.models ?? []) }).catch(() => {})
    return () => { live = false }
  }, [enabled])
  return models
}

/** One <select> value per model; '' is the site assignment. */
export const runModelKey = (m: RunModel | null) => (m ? `${m.provider}\n${m.model}` : '')

export function runModelOf(key: string): RunModel | null {
  const at = key.indexOf('\n')
  return at < 0 ? null : { provider: key.slice(0, at), model: key.slice(at + 1) }
}

/** The models grouped by provider, in the order the list gave them. */
export function byProvider(models: AIModelInfo[]): [string, AIModelInfo[]][] {
  const groups = new Map<string, AIModelInfo[]>()
  for (const m of models) {
    const held = groups.get(m.provider_id)
    if (held) held.push(m)
    else groups.set(m.provider_id, [m])
  }
  return [...groups]
}

/** A picked model in words, naming its provider: a closed <select> hides its group, and two providers may list one model. */
export const runModelWords = (m: RunModel) => `${m.model} on ${m.provider}`

/** How many independent looks a hunt can start as (#7611); the server's MAX_LOOKS. */
export const LOOK_COUNTS = [1, 2, 3, 4, 5] as const

/** Shown beside every looks count (#7613): separate looks cannot share a chain of steps. */
export const SEQUENCE_LINE = 'When each step of the work needs the one before, one look in sequence is the better choice.'

const SHAPE_WORDS: Record<HuntShape, string> = { queue: 'a queue of separate hunts', one_agent: 'one agent', wide_hunt: 'a wide hunt' }

/** The suggestion as one line (#7635): its shape and reasons, then for one agent the looks' stakes.
 *  A wide hunt's line ends on its reasons: each start puts the offer to open its form beside it (#7639). */
export function suggestionLine(s: LooksSuggestion): string {
  const tail = s.shape === 'one_agent' ? s.text : s.shape === 'wide_hunt' ? null : 'Start each hunt on its own.'
  return [`Suggested: ${SHAPE_WORDS[s.shape] ?? s.shape}.`, ...(s.reasons ?? []), ...(tail ? [tail] : [])].join(' ')
}

/**
 * The shape and looks a hunt about to start is suggested (#7613, #7635), read again as its
 * Case, zone, subjects or cost limit change. For one agent its count is preselected until
 * the person picks one with `pick`.
 */
export function useLooksSuggestion(
  body: LooksSuggestionBody,
  enabled: boolean,
  setLooks: (n: number) => void,
): { suggestion: LooksSuggestion | null; pick: (n: number) => void } {
  const [suggestion, setSuggestion] = useState<LooksSuggestion | null>(null)
  const [picked, setPicked] = useState(false)
  const key = JSON.stringify(body)
  useEffect(() => {
    // Closed (the command bar stays mounted): the next open preselects afresh.
    if (!enabled) { setPicked(false); setSuggestion(null); return }
    let live = true
    // Debounced: a Case id or subject being typed asks once it settles.
    const timer = setTimeout(() => {
      workflowApi.suggestLooks(body).then(
        (r) => { if (live) setSuggestion(r.data) },
        () => { if (live) setSuggestion(null) },
      )
    }, 300)
    return () => { live = false; clearTimeout(timer) }
  }, [key, enabled]) // eslint-disable-line react-hooks/exhaustive-deps -- body is read through key
  useEffect(() => {
    // Not one agent: back to the default single look until the person picks.
    if (suggestion && !picked) setLooks(suggestion.shape === 'one_agent' && suggestion.count ? suggestion.count : 1)
  }, [suggestion, picked]) // eslint-disable-line react-hooks/exhaustive-deps -- setLooks is a state setter
  return { suggestion, pick: (n) => { setPicked(true); setLooks(n) } }
}

/** A look's model route (`<provider_type>/<model>`) as the console words it. */
export function lookModelWords(route: string | null | undefined): string {
  const at = route ? route.indexOf('/') : -1
  if (!route) return 'model not recorded'
  return at < 0 ? route : `${route.slice(at + 1)} on ${route.slice(0, at)}`
}
