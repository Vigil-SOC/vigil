import type { TileState } from './integrationHealth'

export interface IntegrationFiltersValue {
  search: string
  /** '' is every category */
  category: string
  /** management only; '' is every status */
  status: '' | TileState
}

export const NO_FILTERS: IntegrationFiltersValue = { search: '', category: '', status: '' }

/** Status words, in the order the counts read. Off stays apart from Healthy and from Not verified. */
export const STATUS_LABELS: Record<TileState, string> = {
  attention: 'Need attention',
  healthy: 'Healthy',
  off: 'Off',
  unconfirmed: 'Not verified',
}
export const STATUS_DOTS: Record<TileState, string> = {
  attention: 'var(--poor)',
  healthy: 'var(--good)',
  off: 'var(--tx3)',
  unconfirmed: 'var(--fair)',
}
export const STATUS_ORDER: TileState[] = ['healthy', 'attention', 'off', 'unconfirmed']

/** The one match both views use: search over name, description and category, then each applied filter. */
export function matchesIntegration(
  f: IntegrationFiltersValue,
  e: { name: string; description?: string; category: string; status?: TileState },
): boolean {
  const q = f.search.trim().toLowerCase()
  return (
    (!f.category || f.category === e.category) &&
    (!f.status || f.status === e.status) &&
    (!q || `${e.name} ${e.description ?? ''} ${e.category}`.toLowerCase().includes(q))
  )
}

