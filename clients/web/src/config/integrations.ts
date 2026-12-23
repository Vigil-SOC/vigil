import { IntegrationMetadata } from './integrationSchema'
import { basePath } from './basePath'

export const INTEGRATION_CATEGORIES = [
  'Reference / Platform',
  'Threat Intelligence',
  'EDR/XDR',
  'SIEM',
  'Data Pipeline',
  'Cloud Security',
  'Identity & Access',
  'Network Security',
  'Incident Management',
  'Communications',
  'Sandbox Analysis',
  'Forensics & Analysis',
  'Custom',
]

let served: IntegrationMetadata[] = []
let custom: IntegrationMetadata[] = []
let allIntegrations: IntegrationMetadata[] = []
const listeners = new Set<() => void>()

// Every card is served from a descriptor; saved custom integrations follow.
function merge() {
  allIntegrations = [...served, ...custom]
  listeners.forEach((l) => l())
}

let definitionsLoad: Promise<void> | null = null

/** Loads the descriptors' definitions once, or again with `force`. */
export function loadDefinitions(force = false): Promise<void> {
  if (definitionsLoad && !force) return definitionsLoad
  const load = fetch(`${basePath}/api/config/integration-definitions`, { credentials: 'include' })
    .then((r) => (r.ok ? r.json() : null))
    .catch(() => null)
    .then((data) => {
      if (!Array.isArray(data?.definitions)) return
      // a served logo is a path on this backend
      served = data.definitions.map((d: IntegrationMetadata) => (d.logo ? { ...d, logo: `${basePath}${d.logo}` } : d))
      merge()
    })
  definitionsLoad = load
  return load
}

/** Refreshes getAllIntegrations() from both served lists: the descriptors' definitions and the saved custom
 *  integrations. Resolves to the custom ones, or null when that list is refused (non-admin) or unreadable. */
export async function loadCustomIntegrations(): Promise<IntegrationMetadata[] | null> {
  const [data] = await Promise.all([
    fetch(`${basePath}/api/custom-integrations/list`, { credentials: 'include' })
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null),
    // Settings' load retries a read that failed or was refused earlier
    loadDefinitions(!served.length),
  ])
  const list: IntegrationMetadata[] | null = Array.isArray(data?.integrations)
    ? data.integrations.map((m: IntegrationMetadata) => ({ ...m, is_custom: true }))
    : null
  custom = list ?? []
  merge()
  return list
}

export function getAllIntegrations(): IntegrationMetadata[] {
  return allIntegrations
}

/** The definition served for `id` from its descriptor, if any. */
export const getServedDefinition = (id: string): IntegrationMetadata | undefined => served.find((d) => d.id === id)

/** The served definition whose findings carry `dataSource`. */
export const servedForSource = (dataSource: string): IntegrationMetadata | undefined =>
  served.find((d) => d.data_source === dataSource)

/** Calls `l` whenever getAllIntegrations() changes; returns the unsubscribe. */
export function subscribeIntegrations(l: () => void): () => void {
  listeners.add(l)
  return () => listeners.delete(l)
}
