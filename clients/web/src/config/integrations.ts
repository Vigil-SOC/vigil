import { IntegrationMetadata } from './integrationSchema'
import { basePath } from './basePath'
import githubLogo from '../assets/vendors/github.svg'
import googleLogo from '../assets/vendors/google.svg'

const INTEGRATIONS: IntegrationMetadata[] = [
  {
    id: 'github',
    name: 'GitHub',
    logo: githubLogo,
    category: 'Reference / Platform',
    description: 'Access GitHub repositories, issues, pull requests, and code search via the official MCP server.',
    functionality_type: 'Source Control & Collaboration',
    fields: [
      {
        name: 'token',
        label: 'Personal Access Token',
        type: 'password',
        required: true,
        placeholder: 'ghp_...',
        helpText: 'Generate at GitHub → Settings → Developer settings → Personal access tokens → Tokens (classic). Recommended scopes: repo, workflow, read:org, read:user, user:email.',
      },
    ],
    docs_url: 'https://docs.github.com/en/rest',
  },

  {
    id: 'firecrawl',
    name: 'Firecrawl',
    category: 'Threat Intelligence',
    description: 'Search and read web pages during an investigation — vendor advisories, CVE writeups, and reporting on an observable.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
        placeholder: 'fc-...',
        helpText: 'Get your API key from https://www.firecrawl.dev/app/api-keys',
      },
    ],
    docs_url: 'https://docs.firecrawl.dev/',
  },
  {
    id: 'gcp-threat-intel',
    name: 'Google Threat Intelligence',
    logo: googleLogo,
    category: 'Threat Intelligence',
    description: 'Google Threat Intelligence (powered by VirusTotal/Mandiant) for file, URL, domain, and IP reputation lookups, threat actor profiles, and campaign tracking.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'api_key',
        label: 'VirusTotal API Key',
        type: 'password',
        required: true,
        placeholder: 'Your VirusTotal API key',
        helpText: 'Uses your VirusTotal API key for Google Threat Intelligence queries. Get one at virustotal.com.',
      },
    ],
    docs_url: 'https://cloud.google.com/threat-intelligence/docs',
  },
]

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
let allIntegrations: IntegrationMetadata[] = [...INTEGRATIONS]
const listeners = new Set<() => void>()

// A served definition replaces a static entry of the same id; custom integrations merge in after both.
function merge() {
  const ids = new Set(served.map((d) => d.id))
  allIntegrations = [...INTEGRATIONS.filter((i) => !ids.has(i.id)), ...served, ...custom]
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
