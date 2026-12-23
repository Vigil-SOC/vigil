import type { IntegrationMetadata } from '../../config/integrationSchema'
import {
  MCP_CATEGORIES,
  OTHER_CATEGORY,
  categoryOf,
  categoryRank,
  serverDescription,
  serverForIntegration,
} from './integrationsData'
import { OAUTH_CONNECT, type ServerRow } from './integrationHealth'

/** One card of Add integration. `integration` is set when Connect opens the
 *  setup drawer; a definition with no fields is only switched on. */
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

/** What the console really offers: the served definitions and saved custom integrations, in category order. */
export function buildCatalog(catalog: IntegrationMetadata[], rows: ServerRow[], connectedIds: Set<string>): CatalogEntry[] {
  return catalog
    .map((i): CatalogEntry => {
      const server = serverForIntegration(i.id)
      const row = rows.find((r) => r.name === server)
      return {
        key: `i:${i.id}`,
        server,
        name: i.name,
        category: categoryOf(server),
        description: serverDescription(server) ?? i.description,
        connected: connectedIds.has(i.id) || !!row?.connected,
        notRunning: savedCustomWithoutServer(i, rows),
        awaitsSignIn: row?.setupAction === OAUTH_CONNECT,
        logo: i.logo,
        signsIn: row?.signsIn,
        integration: i.fields?.length ? i : undefined,
      }
    })
    // an entry with no fields is only offered if its server exists to switch on; LogLM's intake row is a switch, not something to add
    .filter((e) => e.integration || rows.some((r) => r.name === e.server && !r.loglm))
    .sort((a, b) => categoryRank(a.server) - categoryRank(b.server))
}

/** Every category that has an entry, in display order. */
export function categoryLabels(entries: { category: string }[]): string[] {
  const labels = [...MCP_CATEGORIES.map((c) => c.label), OTHER_CATEGORY]
  return labels.filter((l) => entries.some((e) => e.category === l))
}
