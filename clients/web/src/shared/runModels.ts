/**
 * The models a hunt may name for one run (#7610), read from the same list Settings › AI models
 * shows. Naming one changes nothing about the site's assignment; unread (no access, or no
 * provider) leaves only "Site assignment".
 */

import { useEffect, useState } from 'react'
import { aiConfigApi, type AIModelInfo } from '../services/api'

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

/** A look's model route (`<provider_type>/<model>`) as the console words it. */
export function lookModelWords(route: string | null | undefined): string {
  const at = route ? route.indexOf('/') : -1
  if (!route) return 'model not recorded'
  return at < 0 ? route : `${route.slice(at + 1)} on ${route.slice(0, at)}`
}
