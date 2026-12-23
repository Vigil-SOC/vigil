// A connector's manifest badge is the source of truth for its chip, so no
// vendor branding is hardcoded host-side; then the badge its descriptor serves,
// then the static map (both in sourceBadge). The logo resolves manifest badge, then the integration
// catalog's, then the icon.
import { sourceBadge, type SourceBadge } from '../config/sourceBadges'
import { useIntegrations } from './useIntegrations'
import type { IntegrationMetadata } from '../config/integrationSchema'
import { useExtensions } from '../extensions/ExtensionProvider'

const NEUTRAL_COLOR = '#8a90a6'
const NEUTRAL_ICON = 'link'

/** Resolves a data_source to its chip badge: a loaded extension's manifest badge, else a served
 *  definition's, else the static map. */
export function useSourceBadge(): (source?: string | null) => SourceBadge {
  const { extensions } = useExtensions()
  const catalog = useIntegrations()
  // the integration whose findings carry `key`, which a served definition names;
  // a data_source with no mapping is tried as the catalog id itself
  const integrationOf = (key: string): IntegrationMetadata | undefined =>
    catalog.find((i) => i.data_source === key) ?? catalog.find((i) => i.id === key)
  return (source) => {
    const key = (source || '').toLowerCase().trim()
    // data_source joins to a manifest id; a loaded extension's badge wins.
    const ext = key ? extensions.find((e) => e.manifest.id.toLowerCase() === key) : undefined
    const badge = ext?.manifest.badge
    const integration = key ? integrationOf(key) : undefined
    const logo = integration?.logo
    if (badge) {
      return {
        label: badge.label ?? ext!.manifest.name ?? (source || '—'),
        color: badge.color ?? NEUTRAL_COLOR,
        icon: badge.icon ?? NEUTRAL_ICON,
        logo: badge.logo ?? logo,
      }
    }
    // sourceBadge reads a served definition's badge before the static map
    return { ...sourceBadge(source), logo }
  }
}
