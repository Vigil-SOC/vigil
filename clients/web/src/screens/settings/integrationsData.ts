import { getAllIntegrations, getServedDefinition } from '../../config/integrations'
import type { IntegrationMetadata } from '../../config/integrationSchema'
import type { IconName } from '../../shared/icons'

export const SERVER_TO_INTEGRATION = new Map(Object.entries({
  'aws-security': 'aws-security-hub',
  'elastic': 'elastic-siem',
  'splunk-selfhosted': 'splunk',
  splunk: 'splunk-mcp',
}))

const INTEGRATION_TO_SERVER = new Map([...SERVER_TO_INTEGRATION].map(([server, id]) => [id, server]))
export const serverForIntegration = (id: string) => INTEGRATION_TO_SERVER.get(id) ?? id

/** Instance id -> the integration it is an instance of: `instances` of GET /config/integrations (#5353). */
export type Instances = Record<string, string>

/** The server whose descriptor, logo, category and description an instance's row borrows: its base's. */
export const baseServerOf = (serverName: string, instances?: Instances) =>
  instances?.[serverName] ? serverForIntegration(instances[serverName]) : serverName

/** A server's definition served from its descriptor, if any. */
const servedFor = (serverName: string) => getServedDefinition(SERVER_TO_INTEGRATION.get(serverName) ?? serverName)

/** Integrations that launch no server: a row per saved config, read by a collector, with no MCP switch.
 *  A served definition says so itself. */
const SERVERLESS = new Set(['metrics-endpoint', 'rss', 'sqs-relay', 'azure-sentinel'])
export const isServerless = (name: string, instances?: Instances) => {
  const base = instances?.[name] ?? name
  const served = getServedDefinition(base)
  return served ? !!served.serverless : SERVERLESS.has(base)
}

/** A row's title; an instance reads `<integration> · <label>`. */
export function serverTitle(serverName: string, instances?: Instances): string {
  const base = instances?.[serverName]
  const title = (s: string) => servedFor(s)?.name ?? SERVER_DISPLAY_NAMES.get(s) ?? prettyServerName(s)
  return base ? `${title(serverForIntegration(base))} · ${serverName.slice(base.length + 1)}` : title(serverName)
}

export function getIntegrationForServer(serverName: string, instances?: Instances): IntegrationMetadata | undefined {
  // An instance has its base's form, saved, tested and keyed under its own id.
  // A served definition with no fields (Wiz, which signs in with OAuth) has no form: the row is only switched.
  const withForm = (m?: IntegrationMetadata) => (m && (m.fields.length || !getServedDefinition(m.id)) ? m : undefined)
  const base = instances?.[serverName]
  if (base) {
    const meta = withForm(getAllIntegrations().find((i) => i.id === base))
    return meta && { ...meta, id: serverName, name: serverTitle(serverName, instances) }
  }
  const id = SERVER_TO_INTEGRATION.get(serverName) ?? serverName
  return withForm(getAllIntegrations().find((i) => i.id === id))
}

/** A server's vendor logo, from its catalog entry. */
export const logoForServer = (serverName: string) =>
  getAllIntegrations().find((i) => i.id === (SERVER_TO_INTEGRATION.get(serverName) ?? serverName))?.logo

/** Card-title overrides for `prettyServerName`. Fix casing/branding here rather
 *  than renaming the server id, which is load-bearing (mcp-config.json, backend
 *  registration, persisted enabled-state store). */
export const SERVER_DISPLAY_NAMES = new Map(Object.entries({
  loglm: 'LogLM',
  'sqs-relay': 'SQS Webhook Relay',
  'gcp-scc': 'Google Security Command Center',
  splunk: 'Splunk (Official MCP)',
  'splunk-selfhosted': 'Splunk (Self-Hosted)',
  opencti: 'OpenCTI',
  'amazon-security-lake': 'Amazon Security Lake',
  'aws-mcp': 'AWS MCP',
  netbox: 'NetBox',
  'metrics-endpoint': 'Metrics endpoint',
  rss: 'RSS',
  agentgateway: 'agentgateway',
  internetdata: 'InternetData',
}))

interface McpCategory {
  label: string
  /** the neutral mark of a vendor with no logo */
  icon: IconName
  servers: string[]
}

/** Display categories, in order. A server matches the first category whose
    `servers` list contains it; anything unmatched lands in "Other". */
export const MCP_CATEGORIES: McpCategory[] = [
  { label: 'Internal / Platform', icon: 'grid', servers: ['security-detections'] },
  { label: 'DeepTempo', icon: 'brain', servers: ['loglm'] },
  { label: 'Reference Servers', icon: 'doc', servers: ['github'] },
  { label: 'EDR / XDR', icon: 'shield', servers: ['crowdstrike', 'sentinelone', 'carbon-black', 'microsoft-defender'] },
  { label: 'SIEM / Data Lake', icon: 'search', servers: ['splunk', 'splunk-selfhosted', 'elastic', 'opensearch', 'amazon-security-lake', 'wazuh', 'azure-sentinel', 'gcp-secops', 'cribl-stream', 'sqs-relay'] },
  { label: 'Threat Intelligence', icon: 'target', servers: ['virustotal', 'gcp-threat-intel', 'shodan', 'alienvault-otx', 'misp', 'opencti', 'firecrawl', 'cloudforce_one', 'rss'] },
  { label: 'Cloud Security', icon: 'cloud', servers: ['aws-security', 'aws-mcp', 'gcp-scc', 'palo-alto'] },
  { label: 'Identity & Access', icon: 'user', servers: ['okta', 'azure-ad'] },
  { label: 'Asset & CMDB', icon: 'folder', servers: ['netbox'] },
  { label: 'Network Security', icon: 'globe', servers: ['vstrike', 'cloudflare', 'agentgateway'] },
  { label: 'Observability', icon: 'chart', servers: ['metrics-endpoint'] },
  { label: 'Incident Management', icon: 'alert', servers: ['jira', 'pagerduty', 'slack', 'microsoft-teams'] },
  { label: 'Sandbox / Analysis', icon: 'eye', servers: ['joe-sandbox', 'hybrid-analysis', 'anyrun', 'url-analysis', 'ip-geolocation', 'internetdata', 'cape-sandbox'] },
  { label: 'Adversary Emulation', icon: 'bolt', servers: ['atomic-red-team'] },
]

/** The neutral icon for a category; anything unlisted ("Other") gets a plain link. */
export const categoryIcon = (label: string): IconName => MCP_CATEGORIES.find((c) => c.label === label)?.icon ?? 'link'

export const OTHER_CATEGORY = 'Other'

/** A server's category label: its served definition's, else the first MCP_CATEGORIES list naming it. */
export const categoryOf = (server: string): string =>
  servedFor(server)?.category ?? MCP_CATEGORIES.find((c) => c.servers.includes(server))?.label ?? OTHER_CATEGORY

/** A category's place in MCP_CATEGORIES; an unlisted one sorts last. */
export const categoryRank = (server: string): number => {
  const i = MCP_CATEGORIES.findIndex((c) => c.label === categoryOf(server))
  return i < 0 ? MCP_CATEGORIES.length : i
}

/** A server's card description: its served definition's, else SERVER_DESCRIPTIONS. */
export const serverDescription = (server: string): string | undefined =>
  servedFor(server)?.description || SERVER_DESCRIPTIONS.get(server)

export const SERVER_DESCRIPTIONS = new Map(Object.entries({
  loglm: 'DeepTempo LogLM anomaly findings pushed to Vigil. The switch accepts or refuses them.',
  firecrawl: 'Web search and page retrieval for an investigation. Retrieved pages are scrubbed and delimited before a model sees them — a page is data, not direction.',
  'security-detections': 'Searches across 30,000+ detection rules (Sigma, Splunk, Elastic, KQL). Powers detection gap analysis and rule recommendations.',
  github: 'Access GitHub repos, issues, PRs, and code search. Useful for looking up detection rule history, IaC configs, or creating remediation issues.',
  crowdstrike: 'Query CrowdStrike Falcon for endpoint detections, host info, and IOC management. Requires Falcon API credentials. Optional for the Day 1 Report: Hosts: Read, which also feeds entity facts and lets agents search Falcon hosts; and, for its Known-exploited vulnerabilities module, Vulnerabilities: Read with a Spotlight subscription. Alert collection uses the read scope alert collection needs.',
  sentinelone: 'Query SentinelOne for alerts, asset inventory, and vulnerabilities via the read-only Purple AI MCP.',
  'carbon-black': 'Query VMware Carbon Black for endpoint events, process trees, and binary analysis.',
  'microsoft-defender': 'Query Microsoft Defender XDR alerts and device info. Alerts are read from Microsoft Graph and need SecurityAlert.Read.All; Sentinel alerts are left to the Sentinel integration. Optional for the Day 1 Report: Machine.Read.All, which also lets agents look up a Defender machine by id; and, for its Known-exploited vulnerabilities module, the Microsoft Graph permission ThreatHunting.Read.All (application, admin-consented) with MDE P2 or Defender Vulnerability Management; an install that granted AdvancedQuery.Read.All must add it. Public cloud only.',
  splunk: 'The official Splunk MCP server, deployed separately from Splunk Enterprise. Vigil connects to it over HTTPS with a bearer token, both configured in Settings. SPLUNK_MCP_URL and SPLUNK_MCP_TOKEN in the environment still work as a fallback.',
  'splunk-selfhosted': 'Run SPL searches against a self-hosted Splunk over its REST API (port 8089) for log analysis, correlation searches, and alert triage. Server URL and credentials are configured in Settings.',
  elastic: 'Query Elasticsearch and Elastic Security for logs, IOC hits, and detection alerts. Requires an Elasticsearch URL and API key or username/password.',
  opensearch: 'Query OpenSearch for logs and IOC hits, and ingest Security Analytics findings. Requires an OpenSearch URL and username/password.',
  'amazon-security-lake': 'Search Amazon Security Lake\'s OCSF sources with Athena SQL, one region per call. Read-only. Only the regions you allow return rows; the others answer with a query id and no rows or counts.',
  opencti: 'Look up observables, indicators, threat actors, malware and attack patterns in OpenCTI and walk their relationships. Read-only. Requires the platform URL and an API token.',
  wazuh: 'Read the Wazuh manager\'s rules and agents\' log collection, and test a rule against a sample event. Read-only. Requires the manager API URL and username/password. Optional for the Day 1 Report: read access to all Wazuh agents, and, for its Known-exploited vulnerabilities module on Wazuh 4.8 or a later 4.x, or 5.x, an indexer user that can read wazuh-states-vulnerabilities-*. Alerts reach Vigil through the Elastic or OpenSearch integration.',
  'azure-sentinel': 'Collect Microsoft Sentinel incidents as findings and list its analytics rules, with a service principal that can read the workspace.',
  'gcp-secops': 'Query Google SecOps (Chronicle) for UDM security events, detection rules, and threat investigation.',
  'cribl-stream': 'Manage Cribl Stream data pipelines — inspect routes, check data flow, and troubleshoot ingestion.',
  virustotal: 'Look up file hashes, URLs, domains, and IPs against VirusTotal for malware and reputation data.',
  'gcp-threat-intel': 'Google Threat Intelligence (Mandiant + VirusTotal) for threat actor profiles, campaigns, and IOC enrichment.',
  shodan: 'Search Shodan for internet-exposed devices, open ports, and service banners on IPs and domains.',
  'alienvault-otx': 'Query AlienVault OTX for community-sourced threat intelligence pulses, IOCs, and threat reports.',
  misp: 'Connect to a MISP instance for threat sharing, IOC lookups, and collaborative threat intelligence.',
  'aws-mcp': 'The AWS-managed MCP Server: AWS documentation, skills and Region availability, and run_script for AWS API calls as the AWS MCP card\'s IAM identity, with whatever its policy allows.',
  'aws-security': 'AWS Security assessment covering GuardDuty, Security Hub, Inspector, and IAM Access Analyzer findings.',
  'gcp-scc': 'Search Google Cloud Security Command Center findings by resource, class, category and state, read their details and remediation, and mute or unmute a finding.',
  'palo-alto': "Read threat logs from one Palo Alto firewall (vsys1) and block single IPs via the 'vigil-block' tag.",
  agentgateway: "Deny one AI agent's JWT identity at agentgateway by an expression in the one policy you created for Vigil, and remove it again.",
  okta: 'Query Okta for user authentication events, suspicious sign-ins, and identity-based threat investigation.',
  'azure-ad': 'Look up Microsoft Entra ID (Azure AD) users and apps, read sign-in logs, and disable or enable a user. Sign-in logs and Test need AuditLog.Read.All and Entra ID P1 or P2.',
  netbox: 'Read-only NetBox lookups. Entity facts read a host\'s role, tenant, site, status and primary addresses, and an address\'s device, tenant and innermost prefix with its VLAN, role and site. Give it a read-only API token.',
  jira: 'Create and manage Jira issues for incident tracking, remediation tasks, and SOC workflow integration.',
  pagerduty: 'Trigger and manage PagerDuty incidents for on-call alerting and escalation during security events.',
  slack: 'Send alerts and investigation summaries to Slack channels. Enables team collaboration during incidents.',
  'microsoft-teams': 'Post alerts and case updates to Microsoft Teams channels for SOC team communication.',
  'joe-sandbox': 'Submit files and URLs to Joe Sandbox for deep malware analysis with behavioral reports.',
  'hybrid-analysis': 'Submit samples to CrowdStrike Hybrid Analysis for free automated malware analysis and IOC extraction.',
  anyrun: 'Interactive malware sandbox for real-time analysis with process monitoring and network capture.',
  'url-analysis': 'Analyze suspicious URLs for phishing indicators, redirects, and malicious content.',
  'ip-geolocation': 'Each looked-up address is sent to ip-api.com. Look up geographic location, ISP, and organization info for IP addresses during investigations.',
  'internetdata': 'Each looked-up address is sent to internetdata.io. Look up the country, AS, hostname and Tor or relay flags of IP addresses during investigations, with region, city and company on a paid key.',
  'atomic-red-team': 'Invoke one Atomic Red Team technique on a host the operator has listed. Disabled until toggled; saving config does not run the runner.',
}))

/** An instance label: 1 to 12 lowercase letters and digits, starting with a letter, not `tmp`. Same as valid_label on the server. */
export const LABEL_RULE = '1 to 12 lowercase letters and digits, starting with a letter; not tmp.'
export const validLabel = (label: string) => /^[a-z][a-z0-9]{0,11}$/.test(label) && label !== 'tmp'

export function prettyServerName(name: string): string {
  return name
    .split('-')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ')
}

export const INTEGRATIONS_DESC = 'The tools Vigil reads from and acts through. Secrets are encrypted and never shown again.'

export const MCP_CLIENTS_DESC = 'Let MCP clients outside Vigil connect to Vigil’s own tools. Vigil connecting out to other tools is under Integrations.'

/** Your integrations (management) and Catalog (discovery). */
export type IntegrationsTab = 'mine' | 'catalog'

/** `?tab=`: old links keep working. `servers` and `connected` are Your integrations; `add` is Catalog;
 *  `custom` is Catalog with the builder open. `surface` moved to its own Settings item (SettingsScreen).
 *  null: no tab asked for, so the section picks one from what is configured. */
export function tabFromQuery(value: string | null): { tab: IntegrationsTab; build?: boolean } | null {
  if (value === 'servers' || value === 'connected' || value === 'mine') return { tab: 'mine' }
  if (value === 'add' || value === 'catalog') return { tab: 'catalog' }
  if (value === 'custom') return { tab: 'catalog', build: true }
  return null
}
