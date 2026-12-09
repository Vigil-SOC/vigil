/**
 * The "connect a source" slots on an empty Overview, from the integration
 * catalog: one per kind of alert source, skipping kinds already enabled, so
 * the diagram never offers a vendor list the install can't use. Only type
 * imports, so it can be tested on its own.
 */
import type { IconName } from '../../shared/icons'

export interface ConnectSlot {
  key: string
  label: string
  sub: string
  icon: IconName
}

interface CatalogEntry {
  id: string
  name: string
  category: string
}

// Catalog categories whose integrations send alerts, in the order offered.
const ALERT_CATEGORIES: { category: string; label: string; icon: IconName }[] = [
  { category: 'SIEM', label: 'Connect a SIEM', icon: 'search' },
  { category: 'EDR/XDR', label: 'Connect an EDR', icon: 'shield' },
  { category: 'Identity & Access', label: 'Connect identity', icon: 'user' },
  { category: 'Cloud Security', label: 'Connect cloud security', icon: 'cloud' },
  { category: 'Network Security', label: 'Connect network security', icon: 'globe' },
  { category: 'Detection & AI', label: 'Connect a detection model', icon: 'bolt' },
  { category: 'Data Pipeline', label: 'Connect a data pipeline', icon: 'flow' },
]

const NAMES_SHOWN = 3

function names(entries: CatalogEntry[]): string {
  const shown = entries.slice(0, NAMES_SHOWN).map((e) => e.name)
  if (entries.length > NAMES_SHOWN) return `${shown.join(', ')} and more`
  if (shown.length <= 1) return shown.join('')
  return `${shown.slice(0, -1).join(', ')} or ${shown[shown.length - 1]}`
}

export function connectSlots(catalog: readonly CatalogEntry[], enabledIds: readonly string[], max = 4): ConnectSlot[] {
  const enabled = new Set(enabledIds)
  const enabledCategories = new Set(catalog.filter((e) => enabled.has(e.id)).map((e) => e.category))
  const slots: ConnectSlot[] = []
  for (const { category, label, icon } of ALERT_CATEGORIES) {
    if (enabledCategories.has(category)) continue
    const entries = catalog.filter((e) => e.category === category)
    if (entries.length === 0) continue
    slots.push({ key: category, label, sub: names(entries), icon })
    if (slots.length >= max) break
  }
  // every kind is connected and nothing has arrived yet: point at the sources instead
  if (slots.length === 0) {
    slots.push({ key: 'check', label: 'Check your sources', sub: 'Connected, with no alerts yet', icon: 'link' })
  }
  return slots
}
