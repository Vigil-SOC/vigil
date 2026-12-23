import type { IntegrationMetadata } from '../../config/integrationSchema'
import {
  MCP_CATEGORIES,
  SERVER_DESCRIPTIONS,
  SERVER_DISPLAY_NAMES,
  logoForServer,
  prettyServerName,
  serverForIntegration,
} from './integrationsData'
import { OAUTH_CONNECT, type ServerRow } from './integrationHealth'

/** One card of Add integration. `integration` is set when Connect opens the
 *  setup drawer; a server with no integration descriptor is only switched on. */
export interface CatalogEntry {
  key: string
  server: string
  name: string
  category: string
  description: string
  connected: boolean
  /** Saved custom integration with no MCP server row. `connected` is left as
   *  computed: clearing it would show Available and Connect and count the card
   *  as available to add. The chip reads Not running instead. */
  notRunning: boolean
  /** switched on, but the server waits on an OAuth sign-in: the chip must not read Connected */
  awaitsSignIn?: boolean
  /** the server signs in with OAuth (known even while off): its first action opens the drawer, not the switch */
  signsIn?: boolean
  /** vendor logo; absent shows the category icon */
  logo?: string
  integration?: IntegrationMetadata
}

/** The loader stamps saved custom integrations. The schema does not declare the field. */
function isCustomIntegration(integration: IntegrationMetadata): boolean {
  return (integration as { is_custom?: boolean }).is_custom === true
}

/** A server exists only when a row is named serverForIntegration(id). */
export function savedCustomWithoutServer(integration: IntegrationMetadata, rows: ServerRow[]): boolean {
  return isCustomIntegration(integration) && !rows.some((r) => r.name === serverForIntegration(integration.id))
}

const OTHER_CATEGORY = 'Other'

const categoryOf = (server: string) => MCP_CATEGORIES.find((c) => c.servers.includes(server))?.label ?? OTHER_CATEGORY

/** What the console really offers: the client catalog plus servers that have no
 *  descriptor, in category order. */
export function buildCatalog(catalog: IntegrationMetadata[], rows: ServerRow[], connectedIds: Set<string>): CatalogEntry[] {
  const fromCatalog = catalog.map((i): CatalogEntry => {
    const server = serverForIntegration(i.id)
    const row = rows.find((r) => r.name === server)
    return {
      key: `i:${i.id}`,
      server,
      name: SERVER_DISPLAY_NAMES.get(server) ?? i.name,
      category: categoryOf(server),
      description: SERVER_DESCRIPTIONS.get(server) ?? i.description,
      connected: connectedIds.has(i.id) || !!row?.connected,
      notRunning: savedCustomWithoutServer(i, rows),
      logo: i.logo,
      signsIn: row?.signsIn,
      integration: i.fields?.length ? i : undefined,
    }
  })
  const described = new Set(fromCatalog.map((e) => e.server))
  const serverOnly = rows
    // LogLM's intake row is a switch, not something to add
    .filter((r) => !r.integration && !r.loglm && !described.has(r.name))
    .map((r): CatalogEntry => ({
      key: `s:${r.name}`,
      server: r.name,
      name: SERVER_DISPLAY_NAMES.get(r.name) ?? prettyServerName(r.name),
      category: categoryOf(r.name),
      description: SERVER_DESCRIPTIONS.get(r.name) ?? 'Custom MCP integration.',
      connected: r.connected,
      notRunning: false,
      awaitsSignIn: r.setupAction === OAUTH_CONNECT,
      signsIn: r.signsIn,
      logo: logoForServer(r.name),
    }))
  const rank = (e: CatalogEntry) => {
    const i = MCP_CATEGORIES.findIndex((c) => c.label === e.category)
    return i < 0 ? MCP_CATEGORIES.length : i
  }
  return [...fromCatalog, ...serverOnly]
    // an entry with no descriptor fields is only offered if its server exists to switch on
    .filter((e) => e.integration || rows.some((r) => r.name === e.server))
    .sort((a, b) => rank(a) - rank(b))
}

/** Every category that has an entry, in display order. */
export function categoryLabels(entries: { category: string }[]): string[] {
  const labels = [...MCP_CATEGORIES.map((c) => c.label), OTHER_CATEGORY]
  return labels.filter((l) => entries.some((e) => e.category === l))
}
