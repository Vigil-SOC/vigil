// Reasoning effort a model assignment may set; core/llm/defaults.py EFFORT_LEVELS.
// '' is the model's own default effort: the key is left out of settings.
export const EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max'] as const
export type Effort = '' | (typeof EFFORTS)[number]

const LABELS: Record<string, string> = { low: 'Low', medium: 'Medium', high: 'High', xhigh: 'Extra high', max: 'Max' }
export const effortLabel = (e: string | null | undefined) => (e ? (LABELS[e] ?? e) : 'Model default')
export const EFFORT_OPTIONS: { value: string; label: string }[] = [
  { value: 'default', label: 'Model default' },
  ...EFFORTS.map((e) => ({ value: e, label: effortLabel(e) })),
]
