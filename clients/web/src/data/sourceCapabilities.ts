/**
 * What the screens show for the data the connected sources actually send
 * (GET /v1/source-profile). Decided from capabilities, never from product
 * names, so a new vendor or an install without a given source needs no change.
 *
 * Only type imports here, so the rules can be tested on their own.
 */
import type { SourceCapabilities, SourceProfileSource } from '../services/api'

/**
 * Used while the profile loads or when it can't be read: the layout the
 * console had before it knew, so a failed read never takes anything away.
 * Nothing that only makes sense with proof (scores, source evidence) is assumed.
 */
export const FALLBACK_CAPABILITIES: SourceCapabilities = {
  anomaly_scores: false,
  host_entities: true,
  user_entities: true,
  ip_entities: false,
  mitre_techniques: true,
  source_evidence: false,
  rule_detections: true,
}

/** Which entity columns the findings table carries, and which start visible. */
export interface FindingColumnPlan {
  host: boolean
  user: boolean
  ip: boolean
  /** with hosts also present the IP column starts hidden; the picker shows it */
  ipVisible: boolean
}

/**
 * Entity columns for the findings table. A column shows when the profile says
 * the sources fill it, or when a loaded row has a value anyway (an older
 * finding from before the profile's window), so nothing on screen is hidden.
 */
export function findingColumnPlan(
  caps: SourceCapabilities,
  rows: readonly { host?: string; user?: string; ip?: string }[] = [],
  empty = '—',
): FindingColumnPlan {
  const filled = (key: 'host' | 'user' | 'ip') => rows.some((row) => !!row[key] && row[key] !== empty)
  const host = caps.host_entities || filled('host')
  const user = caps.user_entities || filled('user')
  const ip = caps.ip_entities || filled('ip')
  return { host, user, ip, ipVisible: ip && !host }
}

/** The search box's placeholder names what a search can match on this install. */
export function findingsSearchPlaceholder(plan: Pick<FindingColumnPlan, 'host' | 'user' | 'ip'>): string {
  const things = ['titles']
  if (plan.host) things.push('hosts')
  if (plan.ip) things.push('IPs')
  if (plan.user) things.push('users')
  things.push('techniques')
  return `Search ${things.join(', ')}…`
}

/** Sources that scored any finding in the profile's window, busiest first. */
export function scoredSources(sources: readonly SourceProfileSource[]): string[] {
  return sources
    .filter((source) => (source.scored_share ?? 0) > 0)
    .sort((a, b) => b.findings - a.findings || a.data_source.localeCompare(b.data_source))
    .map((source) => source.data_source)
}
