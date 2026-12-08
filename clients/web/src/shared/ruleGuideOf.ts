// What entity_context.rule_guide holds, read for a screen; shared/RuleGuide.tsx draws it.

export interface RuleGuideView { note?: string; false_positives: string[] }

/** The guide a finding carries, or null when it has none worth showing. */
export function ruleGuideOf(raw: unknown): RuleGuideView | null {
  if (!raw || typeof raw !== 'object') return null
  const g = raw as Record<string, unknown>
  const note = typeof g.note === 'string' && g.note.trim() ? g.note : undefined
  const fps = Array.isArray(g.false_positives) ? g.false_positives.filter((x): x is string => typeof x === 'string' && !!x.trim()) : []
  return note || fps.length ? { note, false_positives: fps } : null
}
