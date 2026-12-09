/**
 * The Metrics tabs a person sees. Findings reads GET /analytics
 * (platform.read); Scoring also reads findings and exists only when some
 * connected source scores its findings. Only type imports, so it can be
 * tested on its own.
 */
import type { SourceCapabilities } from '../../services/api'

export type MetricsTab = 'cases' | 'findings' | 'scoring'

export function metricsTabs(
  hasPermission: (permission: string) => boolean,
  caps: Pick<SourceCapabilities, 'anomaly_scores'>,
): { id: MetricsTab; label: string }[] {
  const tabs: { id: MetricsTab; label: string }[] = [{ id: 'cases', label: 'Cases' }]
  const analytics = hasPermission('platform.read')
  if (analytics) tabs.push({ id: 'findings', label: 'Findings' })
  if (analytics && hasPermission('findings.read') && caps.anomaly_scores) tabs.push({ id: 'scoring', label: 'Scoring' })
  return tabs
}

export const isMetricsTab = (value: string | null): value is MetricsTab =>
  value === 'cases' || value === 'findings' || value === 'scoring'
