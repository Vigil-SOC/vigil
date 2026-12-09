import techniques from '../../../../core/reporting/dashboard_techniques.json'

const DASH = '—'

interface Meta {
  name: string
  tactic: string
}

const TECHNIQUE_META: Record<string, Meta> = techniques

function lookup(id: string): Meta | undefined {
  if (!id || id === DASH) return undefined
  return TECHNIQUE_META[id] || TECHNIQUE_META[id.split('.')[0]]
}

export function techniqueName(id: string): string {
  return lookup(id)?.name || id || DASH
}

export function techniqueTactic(id: string): string {
  return lookup(id)?.tactic || DASH
}
