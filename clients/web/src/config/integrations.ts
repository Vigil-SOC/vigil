import { IntegrationField, IntegrationMetadata } from './integrationSchema'
import { basePath } from './basePath'
import awsLogo from '../assets/vendors/aws.svg'
import cloudflareLogo from '../assets/vendors/cloudflare.svg'
import deeptempoShieldLogo from '../assets/vendors/deeptempo-shield.svg'
import elasticLogo from '../assets/vendors/elastic.svg'
import githubLogo from '../assets/vendors/github.svg'
import googleLogo from '../assets/vendors/google.svg'
import googleSecopsLogo from '../assets/vendors/google-secops.svg'
import jiraLogo from '../assets/vendors/jira.svg'
import microsoftDefenderLogo from '../assets/vendors/microsoft-defender.svg'
import microsoftEntraIdLogo from '../assets/vendors/microsoft-entra-id.svg'
import microsoftTeamsLogo from '../assets/vendors/microsoft-teams.svg'
import oktaLogo from '../assets/vendors/okta.svg'
import opensearchLogo from '../assets/vendors/opensearch.svg'
import pagerdutyLogo from '../assets/vendors/pagerduty.svg'
import paloaltoLogo from '../assets/vendors/paloalto.svg'
import sentineloneLogo from '../assets/vendors/sentinelone.svg'
import slackLogo from '../assets/vendors/slack.svg'
import splunkLogo from '../assets/vendors/splunk.svg'
import virustotalLogo from '../assets/vendors/virustotal.svg'

// core/cases/closure.py ClosureCategory, less "unspecified" (not a determination).
const JIRA_CATEGORIES = ['resolved', 'false_positive', 'duplicate', 'unable_to_resolve']

/** The server's resolution_map rule (core/integrations/jira/resolution_map.py), shown before saving. */
function jiraResolutionMapRefusal(value: string): string | null {
  const seen = new Set<string>()
  for (const raw of value.split(';').map((p) => p.trim()).filter(Boolean)) {
    const at = raw.indexOf('=')
    const name = at < 0 ? '' : raw.slice(0, at).trim()
    if (!name) return `“${raw}” is not Name=category.`
    const category = raw.slice(at + 1).trim()
    if (!JIRA_CATEGORIES.includes(category)) {
      return `“${raw}” names “${category}”; a resolution maps to one of ${JIRA_CATEGORIES.join(', ')}.`
    }
    const key = name.toLowerCase()
    if (seen.has(key)) return `The resolution “${name}” is named twice.`
    seen.add(key)
  }
  return null
}

/** The server's severity_bands rule (core/integrations/http_push/fields.py), shown before saving. */
function severityBandsRefusal(value: string): string | null {
  const parts = value.split(',').map((p) => p.trim())
  const bands = parts.map(Number)
  const ok = bands.length === 3 && parts.every(Boolean) && bands.every(Number.isFinite) && bands[0] < bands[1] && bands[1] < bands[2]
  return ok ? null : 'Must be three strictly rising numbers where medium, high and critical begin, comma-separated (e.g. 4,7,9).'
}

// The server's ARN and PEM rules (core/integrations/_base/aws.py field_refusal), shown before
// saving. That a key matches its certificate is checked on save only.
const ROLE_ARN = /^arn:aws(?:-cn|-us-gov)?:iam::\d{12}:role\/(?:[\w+=,.@-]+\/)*[\w+=,.@-]{1,64}$/
const EXTERNAL_ID = /^[\w+=,.@:/-]{2,1224}$/
const raArn = (kind: string) =>
  new RegExp(`^arn:aws(?:-cn|-us-gov)?:rolesanywhere:[a-z]{2}(?:-[a-z]+)+-\\d:\\d{12}:${kind}/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
const pemBlocks = (value: string, label: string) =>
  value.match(new RegExp(`-----BEGIN ${label}-----[A-Za-z0-9+/=\\s]+-----END ${label}-----`, 'g')) ?? []

/** The Authentication select and each mode's fields, for an AWS card: `select` its own modes
 *  (Roles Anywhere is added), help and default (`iam_role` unless given); `role` the Role ARN's
 *  placeholder and help. */
function awsAuthFields(
  select: Pick<IntegrationField, 'helpText' | 'defaultIfSaved' | 'default'> & { options: Array<{ value: string; label: string }> },
  role: { placeholder: string; helpText: string },
): IntegrationField[] {
  const ra = { field: 'auth_mode', values: ['roles_anywhere'] }
  const pem = (name: string, label: string, required: boolean, helpText: string, refusal: (v: string) => string | null): IntegrationField => ({
    name, label, type: 'password', multiline: true, required, helpText, refusal, showWhen: ra,
    placeholder: `-----BEGIN ${name === 'private_key' ? 'PRIVATE KEY' : 'CERTIFICATE'}-----\n...`,
  })
  return [
    {
      name: 'auth_mode',
      label: 'Authentication',
      type: 'select',
      default: 'iam_role',
      ...select,
      options: [...select.options, { value: 'roles_anywhere', label: 'IAM Roles Anywhere' }],
    },
    {
      name: 'trust_anchor_arn',
      label: 'Trust Anchor ARN',
      type: 'text',
      required: true,
      placeholder: 'arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/…',
      helpText: 'The trust anchor holding the CA that issued the certificate below. Its region is where Vigil asks for credentials.',
      refusal: (v) => (raArn('trust-anchor').test(v.trim()) ? null : 'Must be an IAM Roles Anywhere trust anchor ARN, arn:aws:rolesanywhere:<region>:<account id>:trust-anchor/<id>.'),
      showWhen: ra,
    },
    {
      name: 'profile_arn',
      label: 'Profile ARN',
      type: 'text',
      required: true,
      placeholder: 'arn:aws:rolesanywhere:us-east-1:123456789012:profile/…',
      helpText: 'The Roles Anywhere profile that lists the role below, in the trust anchor\'s region.',
      refusal: (v) => (raArn('profile').test(v.trim()) ? null : 'Must be an IAM Roles Anywhere profile ARN, arn:aws:rolesanywhere:<region>:<account id>:profile/<id>.'),
      showWhen: ra,
    },
    {
      name: 'role_arn',
      label: 'Role ARN',
      type: 'text',
      required: false,
      placeholder: role.placeholder,
      helpText: `${role.helpText} Required for IAM Roles Anywhere: the role the certificate signs in as, one the profile lists.`,
      refusal: (v) => (ROLE_ARN.test(v.trim()) ? null : 'Must be an IAM role ARN, arn:aws:iam::<account id>:role/<name>.'),
      showWhen: { field: 'auth_mode', values: ['iam_role', 'roles_anywhere'] },
    },
    {
      name: 'external_id',
      label: 'External ID',
      type: 'text',
      required: false,
      helpText: 'Optional. Sent when assuming the role above, if its trust policy requires one.',
      refusal: (v) => (EXTERNAL_ID.test(v) ? null : 'Must be 2 to 1224 letters, digits or +=,.@:/-_.'),
      showWhen: { field: 'auth_mode', values: ['iam_role'] },
    },
    pem('certificate', 'Certificate (PEM)', true, 'The X.509 end-entity certificate, issued by the trust anchor\'s CA.', (v) =>
      pemBlocks(v, 'CERTIFICATE').length === 1 ? null : 'Must be one X.509 certificate in PEM, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----.'),
    pem('private_key', 'Private Key (PEM)', true, 'The certificate\'s RSA or EC private key, unencrypted: there is no passphrase field.', (v) =>
      /-----BEGIN ENCRYPTED PRIVATE KEY-----|Proc-Type: 4,ENCRYPTED/.test(v)
        ? 'The key is encrypted. Paste it unencrypted: there is no passphrase field.'
        : ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY'].some((l) => pemBlocks(v, l).length === 1)
          ? null
          : 'Must be an RSA or EC private key in PEM, from -----BEGIN PRIVATE KEY----- to -----END PRIVATE KEY-----.'),
    pem('certificate_chain', 'Certificate Chain (PEM)', false, 'Optional. Intermediate CA certificates between the certificate and the trust anchor.', (v) =>
      pemBlocks(v, 'CERTIFICATE').length > 0 ? null : 'Must be one or more X.509 certificates in PEM.'),
  ]
}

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
    id: 'virustotal',
    name: 'VirusTotal',
    logo: virustotalLogo,
    category: 'Threat Intelligence',
    description: 'Check file hashes, URLs, domains, and IPs against VirusTotal\'s threat intelligence database.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
        placeholder: 'Your VirusTotal API key',
        helpText: 'Get your API key from https://www.virustotal.com/gui/my-apikey',
      },
    ],
    docs_url: 'https://developers.virustotal.com/reference/overview',
  },
  {
    id: 'alienvault-otx',
    name: 'AlienVault OTX',
    category: 'Threat Intelligence',
    description: 'Access threat intelligence from AlienVault Open Threat Exchange.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
        placeholder: 'Your AlienVault OTX API key',
        helpText: 'Get your API key from https://otx.alienvault.com/api',
      },
    ],
    docs_url: 'https://otx.alienvault.com/api',
  },
  {
    id: 'shodan',
    name: 'Shodan',
    category: 'Threat Intelligence',
    description: 'Search for internet-connected devices and gather intelligence on IP addresses.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
        placeholder: 'Your Shodan API key',
        helpText: 'Get your API key from https://account.shodan.io/',
      },
    ],
    docs_url: 'https://developer.shodan.io/',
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
    id: 'misp',
    name: 'MISP',
    category: 'Threat Intelligence',
    description: 'Connect to MISP (Malware Information Sharing Platform) for threat sharing.',
    functionality_type: 'Data Enrichment',
    proxy_supported: true,
    fields: [
      {
        name: 'url',
        label: 'MISP Server URL',
        type: 'url',
        required: true,
        placeholder: 'https://misp.example.com',
      },
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
        placeholder: 'Your MISP API key',
      },
      {
        name: 'verify_ssl',
        label: 'Verify SSL Certificate',
        type: 'boolean',
        default: true,
      },
      {
        name: 'ca_cert_path',
        label: 'CA Certificate Path',
        type: 'text',
        required: false,
        placeholder: '/etc/vigil/certs/root-ca.pem',
        helpText: 'PEM trusted for this integration only, in place of the default store: the private CA that signed the server certificate. A path on the Vigil backend host; mount it into the container. Leave blank for the default store. Ignored when SSL verification is off.',
      },
    ],
    docs_url: 'https://www.misp-project.org/documentation/',
  },
  {
    id: 'opencti',
    name: 'OpenCTI',
    category: 'Threat Intelligence',
    description: 'Read-only lookups in OpenCTI: observables and their indicators, threat actors, intrusion sets, malware, attack patterns and the relationships between them. Optionally pulls TAXII collections into Vigil\'s indicator feed.',
    functionality_type: 'Data Enrichment',
    proxy_supported: true,
    fields: [
      {
        name: 'url',
        label: 'OpenCTI Platform URL',
        type: 'url',
        required: true,
        placeholder: 'https://opencti.example.com',
        helpText: 'The platform\'s base URL. Vigil calls /graphql on it.',
      },
      {
        name: 'api_token',
        label: 'API Token',
        type: 'password',
        required: true,
        placeholder: 'Your OpenCTI API token',
        helpText: 'From your OpenCTI profile. The user\'s role needs Access knowledge (KNOWLEDGE) and Allow token usage (APIACCESS_USETOKEN); add Access connectors (MODULES) to show the ingest backlog. Vigil never writes.',
      },
      {
        name: 'verify_ssl',
        label: 'Verify SSL Certificate',
        type: 'boolean',
        default: true,
      },
      {
        name: 'ca_cert_path',
        label: 'CA Certificate Path',
        type: 'text',
        required: false,
        placeholder: '/etc/vigil/certs/root-ca.pem',
        helpText: 'PEM trusted for this integration only, in place of the default store: the private CA that signed the server certificate. A path on the Vigil backend host; mount it into the container. Leave blank for the default store. Ignored when SSL verification is off.',
      },
      {
        name: 'collection_ids',
        label: 'TAXII Collection IDs',
        type: 'text',
        required: false,
        placeholder: 'collection-uuid-1,collection-uuid-2',
        helpText: 'Comma-separated TAXII 2.1 collection IDs to pull from /taxii2/ on the platform URL into Vigil\'s indicator table, with the token, SSL and proxy settings above. Leave blank for lookups only.',
      },
    ],
    docs_url: 'https://docs.opencti.io/latest/reference/api/',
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
  {
    id: 'url-analysis',
    name: 'URL Analysis',
    category: 'Threat Intelligence',
    description: 'Analyze suspicious URLs for phishing, malware, and other threats.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'service',
        label: 'Analysis Service',
        type: 'select',
        required: true,
        default: 'urlscan',
        options: [
          { value: 'urlscan', label: 'URLScan.io' },
          { value: 'google_safe_browsing', label: 'Google Safe Browsing' },
        ],
      },
    ],
    docs_url: 'https://urlscan.io/docs/api/',
  },
  {
    id: 'ip-geolocation',
    name: 'IP Geolocation',
    category: 'Threat Intelligence',
    description: 'Each looked-up address is sent to ip-api.com. Get geolocation data for IP addresses.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
        placeholder: 'Your ip-api.com Pro API key',
      },
    ],
    docs_url: 'https://ip-api.com/docs/api:json',
  },
  {
    id: 'internetdata',
    name: 'InternetData',
    category: 'Threat Intelligence',
    description: 'Each looked-up address is sent to internetdata.io. Get the country, AS, hostname and Tor or relay flags of IP addresses, with region, city and company on a paid key.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: false,
        placeholder: 'Optional: your InternetData API key',
      },
    ],
    docs_url: 'https://docs.internetdata.io/api',
  },

  {
    id: 'crowdstrike',
    name: 'CrowdStrike Falcon',
    category: 'EDR/XDR',
    description: 'Connect to CrowdStrike Falcon for endpoint detection and response with threat intelligence.',
    functionality_type: 'Detection & Response',
    fields: [
      {
        name: 'client_id',
        label: 'Client ID',
        type: 'text',
        required: true,
        placeholder: 'Your CrowdStrike client ID',
      },
      {
        name: 'client_secret',
        label: 'Client Secret',
        type: 'password',
        required: true,
        placeholder: 'Your CrowdStrike client secret',
      },
      {
        name: 'base_url',
        label: 'Base URL',
        type: 'url',
        required: true,
        default: 'https://api.crowdstrike.com',
        helpText: 'Usually https://api.crowdstrike.com or region-specific endpoint',
      },
    ],
    docs_url: 'https://www.crowdstrike.com/blog/tech-center/get-access-falcon-apis/',
  },
  {
    id: 'sentinelone',
    name: 'SentinelOne',
    logo: sentineloneLogo,
    category: 'EDR/XDR',
    description: 'Integrate with SentinelOne for autonomous endpoint protection with AI-powered threat detection.',
    functionality_type: 'Detection & Response',
    fields: [
      {
        name: 'api_url',
        label: 'API URL',
        type: 'url',
        required: true,
        placeholder: 'https://your-instance.sentinelone.net',
      },
      {
        name: 'api_token',
        label: 'API Token',
        type: 'password',
        required: true,
        placeholder: 'Your SentinelOne API token',
      },
    ],
    docs_url: 'https://usea1-partners.sentinelone.net/docs/en/using-api-tokens.html',
  },
  {
    id: 'carbon-black',
    name: 'VMware Carbon Black',
    category: 'EDR/XDR',
    description: 'Connect to VMware Carbon Black Cloud for endpoint security and threat hunting.',
    functionality_type: 'Detection & Response',
    fields: [
      {
        name: 'url',
        label: 'Carbon Black URL',
        type: 'url',
        required: true,
        placeholder: 'https://defense.conferdeploy.net',
      },
      {
        name: 'api_id',
        label: 'API ID',
        type: 'text',
        required: true,
      },
      {
        name: 'api_key',
        label: 'API Secret Key',
        type: 'password',
        required: true,
      },
      {
        name: 'org_key',
        label: 'Organization Key',
        type: 'text',
        required: true,
      },
    ],
    docs_url: 'https://developer.carbonblack.com/',
  },
  {
    id: 'microsoft-defender',
    name: 'Microsoft Defender',
    logo: microsoftDefenderLogo,
    category: 'EDR/XDR',
    description: 'Integrate with Microsoft Defender for Endpoint (MDE) for enterprise endpoint protection.',
    functionality_type: 'Detection & Response',
    fields: [
      {
        name: 'tenant_id',
        label: 'Tenant ID',
        type: 'text',
        required: true,
        placeholder: 'Your Azure AD tenant ID',
      },
      {
        name: 'client_id',
        label: 'Client ID',
        type: 'text',
        required: true,
        placeholder: 'Application (client) ID',
      },
      {
        name: 'client_secret',
        label: 'Client Secret',
        type: 'password',
        required: true,
      },
    ],
    docs_url: 'https://docs.microsoft.com/en-us/microsoft-365/security/defender-endpoint/api-hello-world',
  },
  {
    id: 'loglm',
    name: 'LogLM',
    logo: deeptempoShieldLogo,
    category: 'Detection & AI',
    description:
      'DeepTempo LogLM anomaly detections stream into Vigil as findings, and the LogLM model-admin panel mounts natively inside the console. Requires the paid, opt-in LogLM connector.',
    functionality_type: 'AI Detection & Model Admin',
    has_ui: true,
    fields: [
      {
        name: 'connectorUrl',
        label: 'Connector URL',
        type: 'url',
        required: true,
        placeholder: 'https://loglm-connector.internal',
        helpText:
          'Base URL of the LogLM connector — it serves the admin UI bundle, the extension manifest, and the session/model APIs. The browser calls this directly, so it must be reachable from the analyst\'s browser with CORS enabled.',
      },
      {
        name: 'mint_secret',
        label: 'Session secret',
        type: 'password',
        required: true,
        helpText:
          'Shared secret Vigil sends as a bearer token when it calls the connector\'s POST /session server-to-server to get short-lived, user-scoped session tokens (matches the connector\'s CONNECTOR_BFF_SESSION_MINT_SECRET). Stored encrypted server-side; never sent to the browser.',
      },
      {
        name: 'mcp_token',
        label: 'Agent access token',
        type: 'password',
        required: true,
        helpText:
          'Static bearer token the LogLM agent tools present to the connector\'s MCP endpoint (matches the connector\'s CONNECTOR_MCP_AUTH_TOKEN). Stored encrypted server-side; never sent to the browser.',
      },
    ],
    docs_url: 'https://docs.deeptempo.ai/loglm',
  },

  {
    id: 'splunk',
    name: 'Splunk',
    logo: splunkLogo,
    category: 'SIEM',
    description: 'Connect to Splunk Enterprise or Splunk Cloud for log aggregation, search, and analysis with natural language query generation.',
    functionality_type: 'Log Analysis & SIEM',
    has_ui: true,
    proxy_supported: true,
    proxy_note: 'Applies to the self-hosted REST client only, not the Splunk (Official MCP) card, which uses the deployment egress proxy.',
    fields: [
      {
        name: 'server_url',
        label: 'Splunk Server URL',
        type: 'url',
        required: true,
        placeholder: 'https://splunk.example.com:8089',
        helpText: 'Splunk management port (usually 8089)',
      },
      {
        name: 'username',
        label: 'Username',
        type: 'text',
        required: true,
        placeholder: 'admin',
      },
      {
        name: 'password',
        label: 'Password',
        type: 'password',
        required: true,
      },
      {
        name: 'verify_ssl',
        label: 'Verify SSL Certificate',
        type: 'boolean',
        default: true,
        helpText: 'Leave on. For a private CA, set the CA Certificate Path instead of turning this off.',
      },
      {
        name: 'ca_cert_path',
        label: 'CA Certificate Path',
        type: 'text',
        required: false,
        placeholder: '/etc/vigil/certs/root-ca.pem',
        helpText: 'PEM trusted for this integration only, in place of the default store: the private CA that signed the server certificate. A path on the Vigil backend host; mount it into the container. Leave blank for the default store. Ignored when SSL verification is off.',
      },
      {
        name: 'lookback_hours',
        label: 'Lookback Hours',
        type: 'number',
        required: false,
        default: 168,
        placeholder: '168',
        helpText: 'Default time range for queries (in hours, default: 168 = 7 days)',
      },
      {
        name: 'max_searches_per_hour',
        label: 'Max Rule-Check Searches per Hour',
        type: 'number',
        required: false,
        default: 30,
        placeholder: '30',
        helpText: 'How many searches Vigil\'s detection rule checks (Runs, Quiet, Sees) may send this Splunk per hour. 0 sends none. Work over the budget waits for the next sync.',
      },
      {
        name: 'quiet_max_alerts_per_day',
        label: 'Quiet: Max Alerts per Day',
        type: 'number',
        required: false,
        default: 50,
        placeholder: '50',
        helpText: 'A saved search averaging more triggered alerts (or Enterprise Security notables) per day than this (over up to 30 days) fails its Quiet check.',
      },
      {
        name: 'noisy_min_alerts',
        label: 'Noisy: Min Alerts Today',
        type: 'number',
        required: false,
        default: 100,
        placeholder: '100',
        helpText: 'A Splunk saved search fails its Noisy check when today (UTC, so far) has at least this many alerts and the multiple below of its daily mean over the 29 days before.',
      },
      {
        name: 'noisy_multiple',
        label: 'Noisy: Multiple of Daily Mean',
        type: 'number',
        required: false,
        default: 10,
        placeholder: '10',
        helpText: 'How many times its own daily mean a Splunk saved search\'s alerts today must reach to fail Noisy.',
      },
      {
        name: 'silent_days',
        label: 'Silent: Days Without Alerts',
        type: 'number',
        required: false,
        default: 7,
        placeholder: '7',
        helpText: 'A Splunk saved search with no alert in this many days fails its Silent check, if it fired on enough days of the rest of the 30.',
      },
      {
        name: 'silent_min_active_days',
        label: 'Silent: Min Active Days Before',
        type: 'number',
        required: false,
        default: 5,
        placeholder: '5',
        helpText: 'How many distinct days with alerts, before the silent days, a Splunk saved search needs to fail Silent. A rule that rarely fires is never silent.',
      },
    ],
    docs_url: 'https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTprolog',
  },
  {
    id: 'splunk-mcp',
    name: 'Splunk (Official MCP)',
    logo: splunkLogo,
    category: 'SIEM',
    description: 'Splunk\'s official MCP server, deployed separately from Splunk Enterprise. Vigil connects to it over HTTPS with a bearer token.',
    functionality_type: 'Log Analysis & SIEM',
    has_ui: true,
    fields: [
      {
        name: 'url',
        label: 'MCP Server URL',
        type: 'url',
        required: true,
        placeholder: 'https://splunk-mcp.example.com/mcp',
        helpText: 'The server\'s streamable-HTTP endpoint; https only. Stored encrypted with the token.',
      },
      {
        name: 'token',
        label: 'Bearer Token',
        type: 'password',
        required: true,
        helpText: 'Sent as Authorization: Bearer <token>. Stored encrypted server-side; never sent to the browser.',
      },
    ],
    docs_url: 'https://www.splunk.com/en_us/blog/artificial-intelligence/unlocking-ai-driven-operations-with-splunk-mcp-server-on-azure-marketplace.html',
  },
  {
    id: 'cribl-stream',
    name: 'Cribl Stream',
    category: 'Data Pipeline',
    description: 'Observability pipeline for collecting, processing, enriching, and routing security data. Normalize logs, reduce volume, and optimize data flow before AI analysis.',
    functionality_type: 'Data Pipeline & Enrichment',
    has_ui: false,
    fields: [
      {
        name: 'server_url',
        label: 'Cribl Stream Server URL',
        type: 'url',
        required: true,
        placeholder: 'https://cribl.example.com:9000',
        helpText: 'Cribl Stream API endpoint (usually port 9000)',
      },
      {
        name: 'auth_type',
        label: 'Authentication',
        type: 'select',
        required: true,
        options: [
          { value: 'local', label: 'Self-hosted (username and password)' },
          { value: 'cloud', label: 'Cribl.Cloud (API client ID and secret)' },
        ],
      },
      {
        name: 'username',
        label: 'Username',
        type: 'text',
        placeholder: 'admin',
        helpText: 'Self-hosted only.',
      },
      {
        name: 'password',
        label: 'Password',
        type: 'password',
        helpText: 'Self-hosted only.',
      },
      {
        name: 'client_id',
        label: 'Client ID',
        type: 'text',
        helpText: 'Cribl.Cloud only: an API credential from Organization > API Credentials.',
      },
      {
        name: 'client_secret',
        label: 'Client Secret',
        type: 'password',
        helpText: 'Cribl.Cloud only.',
      },
    ],
    docs_url: 'https://docs.cribl.io/stream/',
  },
  {
    id: 'elastic-siem',
    name: 'Elastic Security',
    logo: elasticLogo,
    category: 'SIEM',
    description: 'Elastic Security SIEM with advanced analytics, threat hunting, and incident response capabilities. Also hunts over an OpenSearch-based Wazuh indexer.',
    functionality_type: 'Log Analysis & SIEM',
    proxy_supported: true,
    fields: [
      {
        name: 'elasticsearch_url',
        label: 'Elasticsearch URL',
        type: 'url',
        required: true,
        placeholder: 'https://elasticsearch.example.com:9200',
        helpText: 'For a Wazuh indexer use https://<indexer>:9200 with basic auth for a user holding a read role on wazuh-alerts-* (Wazuh 4.x) or wazuh-findings-v5-* (Wazuh 5).',
      },
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: false,
        helpText: 'API key for authentication (recommended)',
      },
      {
        name: 'username',
        label: 'Username',
        type: 'text',
        required: false,
        helpText: 'Alternative to API key',
      },
      {
        name: 'password',
        label: 'Password',
        type: 'password',
        required: false,
        helpText: 'Required if using username auth',
      },
      {
        name: 'kibana_url',
        label: 'Kibana URL',
        type: 'url',
        required: false,
        placeholder: 'https://kibana.example.com:5601',
        helpText: 'Required for Elastic Security detection alert ingestion and case sync. Leave blank for a Wazuh indexer: alerts are then ingested from the index pattern directly.',
      },
      {
        name: 'index_pattern',
        label: 'Alert Index Pattern',
        type: 'text',
        required: false,
        default: '.alerts-security.alerts-default',
        helpText: 'Dot-prefixed Elastic alert indices must start with .alerts-, .internal.alerts-, or .siem-signals-. For a Wazuh indexer leave Kibana URL blank and use wazuh-alerts-4.x-* (4.x), wazuh-findings-v5-* (5.x), or both comma-separated.',
      },
      {
        name: 'network_index',
        label: 'Network Index',
        type: 'text',
        required: false,
        placeholder: 'logs-network_traffic-*',
        helpText: 'The index (or pattern) of ECS network records: source.ip, destination.ip, destination.port and event.outcome. Vigil reads it once a day for site traffic totals between declared zones and crown jewels. Leave blank to read no traffic.',
      },
      {
        name: 'min_rule_level',
        label: 'Minimum Rule Level (Wazuh)',
        type: 'number',
        required: false,
        default: 7,
        placeholder: '7',
        helpText: 'Wazuh indexer only, when Kibana URL is blank: ingest alerts at or above this rule level (1-16). Wazuh 5 rates findings low to critical instead: 1-6 ingests low and up, 7-11 medium and up, 12-14 high and up, 15-16 critical only.',
      },
      {
        name: 'verify_ssl',
        label: 'Verify SSL Certificate',
        type: 'boolean',
        default: true,
      },
      {
        name: 'ca_cert_path',
        label: 'CA Certificate Path',
        type: 'text',
        required: false,
        placeholder: '/etc/vigil/certs/root-ca.pem',
        helpText: 'PEM trusted for this integration only, in place of the default store: the private CA that signed the server certificate. A path on the Vigil backend host; mount it into the container. Leave blank for the default store. Ignored when SSL verification is off.',
      },
      {
        name: 'max_searches_per_hour',
        label: 'Max Rule-Check Searches per Hour',
        type: 'number',
        required: false,
        default: 30,
        placeholder: '30',
        helpText: 'How many searches Vigil\'s detection rule checks (Quiet, Sees) may send this cluster per hour. Work over the budget waits for the next sync.',
      },
      {
        name: 'quiet_max_alerts_per_day',
        label: 'Quiet: Max Alerts per Day',
        type: 'number',
        required: false,
        default: 50,
        placeholder: '50',
        helpText: 'A Kibana or Wazuh rule averaging more alerts per day than this (over up to 30 days) fails its Quiet check.',
      },
      {
        name: 'noisy_min_alerts',
        label: 'Noisy: Min Alerts Today',
        type: 'number',
        required: false,
        default: 100,
        placeholder: '100',
        helpText: 'A Kibana or Wazuh rule fails its Noisy check when today (UTC, so far) has at least this many alerts and the multiple below of its daily mean over the 29 days before.',
      },
      {
        name: 'noisy_multiple',
        label: 'Noisy: Multiple of Daily Mean',
        type: 'number',
        required: false,
        default: 10,
        placeholder: '10',
        helpText: 'How many times its own daily mean a Kibana or Wazuh rule\'s alerts today must reach to fail Noisy.',
      },
      {
        name: 'silent_days',
        label: 'Silent: Days Without Alerts',
        type: 'number',
        required: false,
        default: 7,
        placeholder: '7',
        helpText: 'A Kibana or Wazuh rule with no alert in this many days fails its Silent check, if it fired on enough days of the rest of the 30.',
      },
      {
        name: 'silent_min_active_days',
        label: 'Silent: Min Active Days Before',
        type: 'number',
        required: false,
        default: 5,
        placeholder: '5',
        helpText: 'How many distinct days with alerts, before the silent days, a Kibana or Wazuh rule needs to fail Silent. A rule that rarely fires is never silent.',
      },
    ],
    docs_url: 'https://www.elastic.co/guide/en/security/current/index.html',
  },
  {
    id: 'opensearch',
    name: 'OpenSearch',
    logo: opensearchLogo,
    category: 'SIEM',
    description: 'OpenSearch SIEM with the Security Analytics plugin: Sigma-rule detectors over centralized logs generate findings and alerts.',
    functionality_type: 'Log Analysis & SIEM',
    proxy_supported: true,
    fields: [
      {
        name: 'opensearch_url',
        label: 'OpenSearch URL',
        type: 'url',
        required: true,
        placeholder: 'https://opensearch.example.com:9200',
        helpText: 'The OpenSearch REST endpoint. Security Analytics findings are read from the findings indices on this cluster.',
      },
      ...awsAuthFields(
        {
          // every card saved before this choice is Basic (or no auth)
          default: 'basic',
          options: [
            { value: 'basic', label: 'Basic / no auth (self-hosted)' },
            { value: 'iam_role', label: 'IAM Role' },
          ],
          helpText: 'Basic / no auth: a user of the security plugin, or none. IAM Role and IAM Roles Anywhere sign each request with SigV4 for an Amazon OpenSearch Service domain: the default AWS credentials of the hosts Vigil runs on, optionally assuming a role, or a certificate and key saved here. See docs/aws-credentials.md.',
        },
        {
          placeholder: 'arn:aws:iam::123456789012:role/vigil-opensearch-read',
          helpText: 'IAM Role: optional, a role to assume from the host\'s credentials. The domain\'s access policy and its fine-grained access control role mapping must allow it.',
        },
      ),
      {
        name: 'region',
        label: 'Region',
        type: 'text',
        required: true,
        placeholder: 'us-east-1',
        helpText: 'The domain\'s AWS Region, which requests are signed for.',
        refusal: (v) => (/^[a-z]{2}(?:-[a-z]+)+-\d$/.test(v.trim()) ? null : 'Must be an AWS Region code, such as us-east-1.'),
        showWhen: { field: 'auth_mode', values: ['iam_role', 'roles_anywhere'] },
      },
      {
        name: 'username',
        label: 'Username',
        type: 'text',
        required: false,
        helpText: 'Basic auth user holding a read role on the findings indices, or on a Wazuh indexer\'s wazuh-alerts-* or wazuh-findings-v5-*',
        showWhen: { field: 'auth_mode', values: ['basic'] },
      },
      {
        name: 'password',
        label: 'Password',
        type: 'password',
        required: false,
        helpText: 'Required if using username auth',
        showWhen: { field: 'auth_mode', values: ['basic'] },
      },
      {
        name: 'dashboards_url',
        label: 'OpenSearch Dashboards URL',
        type: 'url',
        required: false,
        placeholder: 'https://dashboards.example.com:5601',
        helpText: 'Optional. Used only to include the Dashboards version in the connection test, with Basic / no auth only: a domain\'s AWS credentials are never sent to Dashboards.',
      },
      {
        name: 'index_pattern',
        label: 'Findings Index Pattern',
        type: 'text',
        required: false,
        default: '.opensearch-sap-*-findings-*',
        helpText: 'For hidden Security Analytics findings indices, use .opensearch-sap-<log-type>-findings-<suffix>. Use * for all log types or all suffixes. For a Wazuh indexer use wazuh-alerts-4.x-* (4.x), wazuh-findings-v5-* (5.x), or both comma-separated; Wazuh alerts at rule level 7 or above, or Wazuh 5 findings rated medium or above, are ingested.',
      },
      {
        name: 'verify_ssl',
        label: 'Verify SSL Certificate',
        type: 'boolean',
        default: true,
        // always verified when signing with AWS credentials
        showWhen: { field: 'auth_mode', values: ['basic'] },
      },
      {
        name: 'ca_cert_path',
        label: 'CA Certificate Path',
        type: 'text',
        required: false,
        placeholder: '/etc/vigil/certs/root-ca.pem',
        helpText: 'PEM trusted for this integration only, in place of the default store: the private CA that signed the server certificate. A path on the Vigil backend host; mount it into the container. Leave blank for the default store. Ignored when SSL verification is off.',
      },
    ],
    docs_url: 'https://opensearch.org/docs/latest/security-analytics/',
  },
  {
    id: 'amazon-security-lake',
    name: 'Amazon Security Lake',
    category: 'SIEM',
    description: 'Search the OCSF sources Amazon Security Lake keeps in each region with read-only Athena SQL, where the data sits. Regions, sources and OCSF versions are discovered from the Glue catalogue shared to the query access.',
    functionality_type: 'Log Analysis & SIEM',
    fields: [
      ...awsAuthFields(
        {
          options: [{ value: 'iam_role', label: 'IAM Role' }],
          helpText: 'IAM Role: the default AWS credentials of the hosts the server runs on (instance role, IRSA or Pod Identity, or a mounted shared config), optionally assuming a role. IAM Roles Anywhere: a certificate and key saved here, exchanged for the role\'s credentials. There is no access-key field. See docs/aws-credentials.md.',
        },
        {
          placeholder: 'arn:aws:iam::123456789012:role/vigil-security-lake-query',
          helpText: 'IAM Role: optional, a role to assume for querying from the host\'s credentials. The Vigil backend and the MCP runner must share that credential source: the connection test runs on the backend, queries run in the runner.',
        },
      ),
      {
        name: 'workgroup',
        label: 'Athena Workgroup',
        type: 'text',
        required: false,
        default: 'primary',
        helpText: 'The workgroup each query runs in, by the same name in every region, with a query result output location set. Athena writes every query\'s results there. That location, its lifecycle and the workgroup\'s data-scan limit are yours, and the scan limit is the only cap on Athena spend.',
      },
      {
        name: 'allowed_regions',
        label: 'Regions Returning Rows',
        type: 'text',
        required: false,
        placeholder: 'us-east-1, eu-west-1',
        helpText: 'Comma-separated region codes whose result rows Vigil receives. Empty means none. This controls what Vigil receives: a region not listed still runs each query, and answers with its query id only: no rows, row count, outcome or failure reason.',
      },
    ],
    docs_url: 'https://docs.aws.amazon.com/security-lake/latest/userguide/subscriber-query-access.html',
  },
  {
    id: 'wazuh',
    name: 'Wazuh',
    category: 'SIEM',
    description: 'Read-only access to the Wazuh manager API: loaded rules, each agent\'s log collection, and testing a rule against a sample event. With the optional indexer credential, the vulnerability state the Day 1 Report matches against Vigil\'s KEV copy. Alerts are ingested by pointing the Elastic Security or OpenSearch integration at the Wazuh indexer (wazuh-alerts-4.x-* on 4.x, wazuh-findings-v5-* on 5.x).',
    functionality_type: 'Log Analysis & SIEM',
    proxy_supported: true,
    fields: [
      {
        name: 'api_url',
        label: 'Manager API URL',
        type: 'url',
        required: true,
        placeholder: 'https://wazuh-manager.example.com:55000',
        helpText: 'The Wazuh manager\'s server API, port 55000 by default. Not the indexer or the dashboard.',
      },
      {
        name: 'username',
        label: 'Username',
        type: 'text',
        required: true,
        placeholder: 'vigil-reader',
        helpText: 'A dedicated Wazuh server API user for Vigil, with a custom role holding only agent:read on agent:id:*, rules:read on rule:file:*, and logtest:run on *:*:*. Do not use wazuh or wazuh-wui. Wazuh\'s built-in readonly role has no logtest permission. Steps: docs/wazuh-api-user.md.',
      },
      {
        name: 'password',
        label: 'Password',
        type: 'password',
        required: true,
      },
      {
        name: 'verify_ssl',
        label: 'Verify SSL Certificate',
        type: 'boolean',
        default: true,
      },
      {
        name: 'ca_cert_path',
        label: 'CA Certificate Path',
        type: 'text',
        required: false,
        placeholder: '/etc/vigil/certs/wazuh-root-ca.pem',
        helpText: 'PEM trusted for this integration only, in place of the default store: the private CA that signed the server certificate. Applies to the manager and the indexer. A path on the Vigil backend host; mount it into the container. Leave blank for the default store. Ignored when SSL verification is off.',
      },
      {
        name: 'indexer_url',
        label: 'Indexer URL',
        type: 'url',
        required: false,
        placeholder: 'https://wazuh-indexer.example.com:9200',
        helpText: 'Optional. The Wazuh indexer, port 9200 by default, read only for the Day 1 Report\'s Known-exploited vulnerabilities module on Wazuh 4.8 or a later 4.x, or Wazuh 5.x. Leave blank and that module reads not checked.',
      },
      {
        name: 'indexer_username',
        label: 'Indexer username',
        type: 'text',
        required: false,
        placeholder: 'vigil-vulnerabilities',
        helpText: 'An indexer user whose role allows read on wazuh-states-vulnerabilities-* and nothing else. Not admin.',
      },
      {
        name: 'indexer_password',
        label: 'Indexer password',
        type: 'password',
        required: false,
      },
    ],
    docs_url: 'https://documentation.wazuh.com/current/user-manual/api/reference.html',
  },
  {
    id: 'azure-sentinel',
    name: 'Microsoft Sentinel',
    category: 'SIEM',
    description: 'Microsoft Azure Sentinel cloud-native SIEM with AI-powered threat detection and response.',
    functionality_type: 'Log Analysis & SIEM',
    fields: [
      {
        name: 'tenant_id',
        label: 'Tenant ID',
        type: 'text',
        required: true,
      },
      {
        name: 'client_id',
        label: 'Client ID',
        type: 'text',
        required: true,
      },
      {
        name: 'client_secret',
        label: 'Client Secret',
        type: 'password',
        required: true,
      },
      {
        name: 'subscription_id',
        label: 'Subscription ID',
        type: 'text',
        required: true,
      },
      {
        name: 'resource_group',
        label: 'Resource Group',
        type: 'text',
        required: true,
      },
      {
        name: 'workspace_name',
        label: 'Workspace Name',
        type: 'text',
        required: true,
        helpText: 'Sentinel workspace resource name. The Log Analytics workspace GUID is a different value.',
      },
    ],
    docs_url: 'https://docs.microsoft.com/en-us/azure/sentinel/',
  },
  {
    id: 'gcp-secops',
    name: 'Google SecOps (Chronicle)',
    logo: googleSecopsLogo,
    category: 'SIEM',
    description: 'Google Security Operations (formerly Chronicle) for cloud-native threat detection, investigation, and response. Query security telemetry with UDM search and detection rules.',
    functionality_type: 'Log Analysis & SIEM',
    fields: [
      {
        name: 'project_id',
        label: 'GCP Project ID',
        type: 'text',
        required: true,
        placeholder: 'my-gcp-project',
        helpText: 'The Google Cloud project ID linked to your Chronicle instance.',
      },
      {
        name: 'customer_id',
        label: 'Chronicle Customer ID',
        type: 'text',
        required: true,
        placeholder: 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',
        helpText: 'Your Chronicle customer ID (UUID format).',
      },
      {
        name: 'region',
        label: 'Region',
        type: 'text',
        required: false,
        placeholder: 'us',
        helpText: 'Chronicle region (e.g., us, europe, asia-southeast1). Defaults to us.',
      },
      {
        name: 'service_account_key',
        label: 'Service account key (JSON)',
        type: 'password',
        multiline: true,
        json: true,
        required: false,
        placeholder: '{\n  "type": "service_account",\n  ...\n}',
        helpText: 'Optional. Paste the key file of a service account with Chronicle / SecOps read access (e.g. the Chronicle API Viewer role). The server reads it as a file only it can read. Leave blank to use the Application Default Credentials where the server runs (metadata server, workload identity).',
      },
    ],
    docs_url: 'https://cloud.google.com/chronicle/docs',
  },
  {
    id: 'aws-security-hub',
    name: 'AWS Security Hub',
    category: 'Cloud Security',
    description: 'Integrate with AWS Security Hub for centralized security findings across AWS accounts.',
    functionality_type: 'Cloud Security Posture',
    fields: [
      ...awsAuthFields(
        {
          // a card saved before this choice existed keeps its keys
          defaultIfSaved: { fields: ['access_key_id', 'secret_access_key'], value: 'access_keys' },
          options: [
            { value: 'iam_role', label: 'IAM Role' },
            { value: 'access_keys', label: 'IAM Access Keys' },
          ],
          helpText: 'IAM Role: the AWS credentials of the hosts Vigil runs on (instance or pod role, a mounted shared config), optionally assuming a role; saved access keys are never used. IAM Access Keys: a key pair saved here. IAM Roles Anywhere: a certificate and key saved here, exchanged for the role\'s credentials. See docs/aws-credentials.md.',
        },
        {
          placeholder: 'arn:aws:iam::123456789012:role/vigil-security-hub',
          helpText: 'IAM Role: optional, a role to assume from the host\'s AWS credentials; unset, those credentials read Security Hub themselves. The backend, the daemon and the MCP runner each need that credential source.',
        },
      ),
      {
        name: 'access_key_id',
        label: 'AWS Access Key ID',
        type: 'text',
        required: true,
        showWhen: { field: 'auth_mode', values: ['access_keys'] },
      },
      {
        name: 'secret_access_key',
        label: 'AWS Secret Access Key',
        type: 'password',
        required: true,
        showWhen: { field: 'auth_mode', values: ['access_keys'] },
      },
      {
        name: 'region',
        label: 'AWS Region',
        type: 'text',
        required: true,
        default: 'us-east-1',
        placeholder: 'e.g., us-east-1',
        helpText: 'Use the aggregation Region (the delegated administrator\'s home Region) and the existing poll brings in every member account\'s findings as alerts. Besides reading findings, the Day 1 Report reads which accounts and Regions this reaches, with ListFindingAggregators, GetFindingAggregator and ListMembers (or the AWS-managed read-only policy). The shipped aws-security tool server signs in the same way, then reads the whole Organization; it stays off by default and is switched on by an audited act.',
      },
    ],
    docs_url: 'https://docs.aws.amazon.com/securityhub/',
  },
  {
    id: 'aws-mcp',
    name: 'AWS MCP',
    logo: awsLogo,
    category: 'Cloud Security',
    description: 'Give agents the AWS-managed MCP Server (Agent Toolkit for AWS): AWS documentation, skills and Region availability, and run_script for AWS API calls made as the IAM identity below, with whatever its policy allows. Test checks that this identity signs in and that Vigil connects and discovers the tools, not what the identity may do in AWS.',
    functionality_type: 'Agent tools',
    fields: [
      ...awsAuthFields(
        {
          options: [
            { value: 'iam_role', label: 'IAM Role' },
            { value: 'access_keys', label: 'IAM Access Keys' },
          ],
          helpText: 'IAM Role: the AWS credentials of the hosts Vigil runs on (instance or pod role, a mounted shared config), optionally assuming a role; saved access keys are never used. IAM Access Keys: a key pair saved here; prefer a role where you can. IAM Roles Anywhere: a certificate and key saved here, exchanged for the role\'s credentials. The tools can do whatever this identity\'s IAM policy allows; a passing Test does not check its permissions. See docs/aws-mcp.md.',
        },
        {
          placeholder: 'arn:aws:iam::123456789012:role/vigil-aws-mcp',
          helpText: 'IAM Role: optional, a role to assume from the host\'s AWS credentials; unset, those credentials are used as they are. The backend and the MCP runner each need that credential source.',
        },
      ),
      {
        name: 'access_key_id',
        label: 'AWS Access Key ID',
        type: 'text',
        required: true,
        showWhen: { field: 'auth_mode', values: ['access_keys'] },
      },
      {
        name: 'secret_access_key',
        label: 'AWS Secret Access Key',
        type: 'password',
        required: true,
        showWhen: { field: 'auth_mode', values: ['access_keys'] },
      },
      {
        name: 'region',
        label: 'AWS Region',
        type: 'text',
        required: false,
        placeholder: 'e.g., us-east-1',
        helpText: 'Optional. The Region the tools operate in; blank uses the host\'s, else us-east-1. The server itself is always reached at aws-mcp.us-east-1.api.aws.',
      },
    ],
    docs_url: 'https://docs.aws.amazon.com/agent-toolkit/latest/userguide/understanding-mcp-server-tools.html',
  },
  {
    id: 'gcp-scc',
    name: 'Google Security Command Center',
    category: 'Cloud Security',
    description: 'Read Security Command Center findings and Cloud Asset Inventory for a Google Cloud project or organization, named on each call.',
    functionality_type: 'Cloud Security Posture',
    fields: [
      {
        name: 'service_account_key',
        label: 'Service account key (JSON)',
        type: 'password',
        multiline: true,
        json: true,
        required: false,
        placeholder: '{\n  "type": "service_account",\n  ...\n}',
        helpText: 'Optional. Paste the key file of a service account with read access to Security Command Center and Cloud Asset Inventory. The server reads it as a file only it can read. Leave blank to use the Application Default Credentials where the server runs (metadata server, workload identity).',
      },
      {
        name: 'organization_id',
        label: 'Organization ID',
        type: 'text',
        required: false,
        placeholder: 'e.g., 123456789',
        helpText: 'Optional. The Google Cloud organization whose Security Command Center findings Vigil reads for failing controls on a Google Cloud resource; those reads are scoped by it. Left blank, those controls read as not checked.',
      },
    ],
    docs_url: 'https://cloud.google.com/security-command-center/docs/how-to-programmatic-access',
  },
  {
    id: 'okta',
    name: 'Okta',
    logo: oktaLogo,
    category: 'Identity & Access',
    description: 'Integrate with Okta for identity and access management, SSO, and MFA.',
    functionality_type: 'Identity & Access Management',
    fields: [
      {
        name: 'domain',
        label: 'Okta Domain',
        type: 'text',
        required: true,
        placeholder: 'dev-123456.okta.com',
      },
      {
        name: 'api_token',
        label: 'API Token',
        type: 'password',
        required: true,
      },
    ],
    docs_url: 'https://developer.okta.com/docs/reference/',
  },
  {
    id: 'azure-ad',
    name: 'Azure Active Directory',
    logo: microsoftEntraIdLogo,
    category: 'Identity & Access',
    description: 'Connect to Azure AD (Entra ID) to look up users and apps, read sign-in logs, and disable or enable a user. Sign-in logs and Test need AuditLog.Read.All and Entra ID P1 or P2.',
    functionality_type: 'Identity & Access Management',
    fields: [
      {
        name: 'tenant_id',
        label: 'Tenant ID',
        type: 'text',
        required: true,
      },
      {
        name: 'client_id',
        label: 'Client ID',
        type: 'text',
        required: true,
      },
      {
        name: 'client_secret',
        label: 'Client Secret',
        type: 'password',
        required: true,
      },
    ],
    docs_url: 'https://docs.microsoft.com/en-us/azure/active-directory/',
  },
  {
    id: 'netbox',
    name: 'NetBox',
    category: 'Asset & CMDB',
    description: 'Read-only lookups in NetBox: a host\'s role, tenant, site, status and primary addresses, and an address\'s device, tenant and innermost prefix with its VLAN, role and site. Triage, investigations and hunts read them as entity facts.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'url',
        label: 'NetBox URL',
        type: 'url',
        required: true,
        placeholder: 'https://netbox.example.com',
      },
      {
        name: 'token',
        label: 'API Token',
        type: 'password',
        required: true,
        helpText: 'A read-only token: in NetBox, uncheck Write enabled when you create it. Vigil never writes.',
      },
    ],
    docs_url: 'https://github.com/netboxlabs/netbox-mcp-server',
  },
  {
    id: 'palo-alto',
    name: 'Palo Alto Networks',
    logo: paloaltoLogo,
    category: 'Network Security',
    description:
      "One PAN-OS firewall, vsys1: reads threat logs and blocks or unblocks single IPv4/IPv6 addresses by registering them under the User-ID tag 'vigil-block' (no commit, no expiry). One-time setup on the firewall: a dynamic address group filtered on 'vigil-block', used by an enabled deny or drop security rule, and an API key with User-ID and configuration read rights. Test fails until that group and rule exist.",
    functionality_type: 'Network Protection',
    fields: [
      {
        name: 'hostname',
        label: 'Firewall Hostname',
        type: 'text',
        required: true,
        placeholder: 'firewall.example.com',
      },
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
      },
      {
        name: 'verify_ssl',
        label: 'Verify SSL Certificate',
        type: 'boolean',
        default: true,
      },
      {
        name: 'ca_cert_path',
        label: 'CA Certificate Path',
        type: 'text',
        required: false,
        placeholder: '/etc/vigil/certs/root-ca.pem',
        helpText: 'PEM trusted for this integration only, in place of the default store: the private CA that signed the server certificate. A path on the Vigil backend host; mount it into the container. Leave blank for the default store. Ignored when SSL verification is off.',
      },
    ],
    docs_url: 'https://docs.paloaltonetworks.com/pan-os/10-0/pan-os-panorama-api',
  },
  {
    id: 'agentgateway',
    name: 'agentgateway',
    category: 'Network Security',
    description:
      "Denies one AI agent's JWT identity at an agentgateway (v1.8.1, Kubernetes) by adding an expression to the one AgentgatewayPolicy you create for Vigil, and removes it again. One-time setup in the cluster: that policy, targeting the Gateway with the Gateway's jwtAuthentication and a Deny of [\"false\"], and a ServiceAccount allowed only get, patch and update on it by name. Test fails until the policy is in that shape.",
    functionality_type: 'Network Protection',
    fields: [
      {
        name: 'server_url',
        label: 'API Server URL',
        type: 'text',
        required: true,
        placeholder: 'https://k8s.example.com:6443',
        helpText: 'The Kubernetes API server the MCP runner reaches. Admit it through MCP_RUNNER_EGRESS_ALLOW (Compose) or mcpRunner.networkPolicy.extraEgress (Helm).',
      },
      {
        name: 'token',
        label: 'Bearer Token',
        type: 'password',
        required: true,
        helpText: "The ServiceAccount token minted for Vigil (kubectl create token). Vigil never reads an in-cluster account.",
      },
      {
        name: 'namespace',
        label: 'Namespace',
        type: 'text',
        required: true,
        placeholder: 'agentgateway-system',
      },
      {
        name: 'policy_name',
        label: 'Policy Name',
        type: 'text',
        required: true,
        placeholder: 'vigil-deny',
        helpText: 'The AgentgatewayPolicy Vigil owns. Vigil never creates, deletes or touches another.',
      },
      {
        name: 'claim',
        label: 'Identity Claim',
        type: 'text',
        required: false,
        default: 'sub',
        helpText: "The JWT claim the Deny compares, lower-cased. Use azp where sub is the person an agent acts for.",
      },
      {
        name: 'verify_ssl',
        label: 'Verify SSL Certificate',
        type: 'boolean',
        default: true,
      },
      {
        name: 'ca_cert_path',
        label: 'CA Certificate Path',
        type: 'text',
        required: false,
        placeholder: '/etc/vigil/certs/cluster-ca.pem',
        helpText: "PEM trusted for this integration only: the cluster's CA. A path on the Vigil backend host; mount it into the container. Leave blank for the default store. Ignored when SSL verification is off.",
      },
    ],
    docs_url: 'https://github.com/Vigil-SOC/vigil/blob/main/docs/agentgateway.md',
  },
  {
    id: 'cloudflare',
    name: 'Cloudflare',
    logo: cloudflareLogo,
    category: 'Network Security',
    description:
      'Cloudflare WAF, Zero Trust Gateway, and Access response actions, plus read-only IP/domain threat lookups. Lets Vigil propose and (with approval) execute WAF blocks, Gateway DNS/HTTP block policies, and Zero Trust session revocations.',
    functionality_type: 'Network Protection',
    fields: [
      {
        name: 'api_token',
        label: 'API Token',
        type: 'password',
        required: true,
        helpText:
          'Create at Cloudflare → My Profile → API Tokens. Required scopes: Zone:Firewall Services:Edit, Account:Zero Trust:Edit, Account:Access:Edit, Account:Account Analytics:Read.',
      },
      {
        name: 'account_id',
        label: 'Account ID',
        type: 'text',
        required: false,
        helpText: 'Required for Zero Trust Gateway and Access actions.',
      },
      {
        name: 'zone_id',
        label: 'Default Zone ID',
        type: 'text',
        required: false,
        helpText:
          'Optional default zone for WAF rules. Individual actions may override this.',
      },
    ],
    docs_url: 'https://developers.cloudflare.com/api/',
  },
  {
    id: 'sqs-relay',
    name: 'SQS Webhook Relay',
    category: 'SIEM',
    description:
      'Webhooks a relay in your AWS account writes to an SQS Standard queue. The daemon long-polls the queue over an outbound connection, so Vigil needs no public endpoint; a field map turns each payload into a finding, and a message is deleted only once its finding is stored. Add another instance for each further queue.',
    functionality_type: 'Detection Feed',
    fields: [
      {
        name: 'queue_url',
        label: 'Queue URL',
        type: 'text',
        required: true,
        placeholder: 'https://sqs.us-east-1.amazonaws.com/123456789012/vigil-webhooks',
        helpText:
          'An SQS Standard queue (not FIFO) that carries the relay envelope (docs/sqs-relay.md). Vigil does not create the queue: give it a dead-letter queue (redrive policy) and a visibility timeout well above processing time. Authentication is per queue, below.',
      },
      ...awsAuthFields(
        {
          options: [{ value: 'iam_role', label: 'IAM Role' }],
          helpText: 'IAM Role: the default AWS credential chain (instance or pod role, a mounted shared config, environment), optionally assuming a queue-specific role. IAM Roles Anywhere: a certificate and key saved here, exchanged for the role\'s credentials. There are no access keys. See docs/aws-credentials.md.',
        },
        {
          placeholder: 'arn:aws:iam::123456789012:role/vigil-sqs-relay',
          helpText: 'IAM Role: optional, a role to assume for this queue from the default AWS credentials; unset, those credentials read the queue themselves. The daemon and the Vigil backend must share that credential source: the daemon polls, the backend runs Test, which reads only the queue\'s attributes.',
        },
      ),
      {
        name: 'region',
        label: 'AWS Region',
        type: 'text',
        required: false,
        placeholder: 'us-east-1',
        helpText: 'Unset: the region in the queue URL.',
      },
      {
        name: 'endpoint_url',
        label: 'Endpoint Override',
        type: 'text',
        required: false,
        helpText: 'Only for an SQS VPC endpoint or an SQS-compatible emulator; unset, the regional SQS endpoint.',
      },
      {
        name: 'min_severity',
        label: 'Severity Floor',
        type: 'select',
        required: false,
        default: '',
        options: [
          { value: '', label: 'None' },
          { value: 'low', label: 'Low' },
          { value: 'medium', label: 'Medium' },
          { value: 'high', label: 'High' },
          { value: 'critical', label: 'Critical' },
        ],
        helpText: 'Findings below it, or with no severity, are deleted from the queue unstored and counted.',
      },
      {
        name: 'severity_bands',
        label: 'Severity Bands',
        type: 'text',
        required: false,
        placeholder: '4,7,9',
        refusal: severityBandsRefusal,
        helpText: "Three rising numbers where medium, high and critical begin, e.g. 4,7,9 (GuardDuty's bands). Set: a numeric severity, or text that reads as a number, maps through them; below the first is low. Unset: only low, medium, high or critical are kept.",
      },
      {
        name: 'time_path',
        label: 'Time Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path into the envelope\'s payload, to an ISO-8601 time: dot-separated keys, a digit indexing a list (additional_data.src_ip, metadata.agents.0). Unset: the envelope\'s received_at. A time that does not parse leaves the message on the queue for its dead-letter queue.',
      },
      {
        name: 'title_path',
        label: 'Title Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path.',
      },
      {
        name: 'description_path',
        label: 'Description Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path.',
      },
      {
        name: 'severity_path',
        label: 'Severity Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path. A value other than low, medium, high or critical, or a number Severity Bands does not map, is stored as no severity.',
      },
      {
        name: 'agents_path',
        label: 'Agents Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path. Agent keys a hunt can take. A single value becomes a one-item list.',
      },
      {
        name: 'users_path',
        label: 'Users Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path. Account keys. A single value becomes a one-item list.',
      },
      {
        name: 'src_ips_path',
        label: 'Source IPs Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path. A single value becomes a one-item list.',
      },
      {
        name: 'hostnames_path',
        label: 'Hostnames Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path. A single value becomes a one-item list.',
      },
      {
        name: 'arns_path',
        label: 'ARNs Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path, to AWS ARNs (EventBridge resources, a GuardDuty finding\'s detail.arn). Findings that share an ARN are linked. A single value becomes a one-item list.',
      },
      {
        name: 'gcp_resources_path',
        label: 'Google Cloud Resources Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path, to Google Cloud full resource names (//storage.googleapis.com/projects/_/buckets/b). Findings that share one are linked. A single value becomes a one-item list.',
      },
      {
        name: 'azure_resources_path',
        label: 'Azure Resources Path',
        type: 'text',
        required: false,
        section: 'Field map',
        helpText: 'A path, as for Time Path, to Azure resource IDs (/subscriptions/<id>/resourceGroups/rg/providers/...), compared without case. Findings that share one are linked. A single value becomes a one-item list.',
      },
    ],
    docs_url: 'https://github.com/Vigil-SOC/vigil/blob/main/docs/sqs-relay.md',
  },
  {
    id: 'cloudforce_one',
    name: 'Cloudflare Cloudforce One',
    logo: cloudflareLogo,
    category: 'Threat Intelligence',
    description:
      'Cloudforce One STIX/TAXII 2.1 threat-intel feeds. Vigil polls configured collections, normalizes indicators, and enriches findings whose IOCs match. Operates independently of the Cloudflare WAF/Zero Trust integration so customers can subscribe to either or both.',
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'api_token',
        label: 'API Token',
        type: 'password',
        required: true,
        helpText:
          'Cloudflare API token with Account:Cloudforce One:Read scope.',
      },
      {
        name: 'taxii_server_url',
        label: 'TAXII 2.1 Discovery URL',
        type: 'url',
        required: true,
        default: 'https://api.cloudflare.com/client/v4/accounts/{account_id}/cloudforce-one/threat-events/taxii2/',
        placeholder: 'https://api.cloudflare.com/.../taxii2/',
        helpText:
          'TAXII 2.1 discovery endpoint. Substitute {account_id} with your Cloudflare account ID.',
      },
      {
        name: 'collection_ids',
        label: 'Collection IDs',
        type: 'text',
        required: true,
        placeholder: 'collection-uuid-1,collection-uuid-2',
        helpText:
          'Comma-separated list of TAXII collection IDs to poll. Leave empty to skip polling.',
      },
      {
        name: 'poll_interval_seconds',
        label: 'Poll Interval (seconds)',
        type: 'number',
        required: false,
        default: 900,
        helpText: 'How often Vigil pulls the latest indicators. Default 900 (15 min); minimum enforced server-side is 60.',
      },
    ],
    docs_url: 'https://developers.cloudflare.com/security-center/cloudforce-one/',
  },
  {
    id: 'metrics-endpoint',
    name: 'Metrics endpoint',
    category: 'Observability',
    description:
      'Reads Prometheus text from any URL and shows the metrics you list beside its health. Add another instance for each system.',
    functionality_type: 'Metrics',
    fields: [
      {
        name: 'url',
        label: 'Metrics URL',
        type: 'url',
        required: true,
        placeholder: 'https://host:9100/metrics',
        helpText:
          'Where the endpoint serves Prometheus text. http is allowed, but a token is never sent over it: a saved token with an http URL is refused. Addresses on the cloud-metadata range are refused.',
      },
      {
        name: 'token',
        label: 'Bearer Token',
        type: 'password',
        required: false,
        helpText: 'Sent as a bearer token on https only. Leave blank if the endpoint needs none.',
      },
      {
        name: 'interval_seconds',
        label: 'Read Interval (seconds)',
        type: 'number',
        required: false,
        default: 60,
        helpText: 'How often Vigil reads the endpoint. Default 60; minimum 15.',
      },
      {
        name: 'metric_names',
        label: 'Metric Names',
        type: 'text',
        required: true,
        placeholder: 'node_load1,node_memory_MemAvailable_bytes',
        helpText:
          'Comma-separated exact metric names, at most 50. Only these are kept, up to 200 series; a name that is not listed is never stored.',
      },
    ],
    docs_url: 'https://github.com/Vigil-SOC/vigil/blob/main/docs/metrics-endpoint.md',
  },
  {
    id: 'rss',
    name: 'RSS',
    category: 'Threat Intelligence',
    description:
      'Reads a public RSS or Atom feed (vendor advisories, CERT bulletins, research) so agents can cite recent entries. Add another instance for each feed.',
    functionality_type: 'Threat Intelligence',
    fields: [
      {
        name: 'url',
        label: 'Feed URL',
        type: 'url',
        required: true,
        placeholder: 'https://www.cisa.gov/cybersecurity-advisories/all.xml',
        helpText:
          'A public https RSS 2.0 or Atom feed that needs no sign-in. Private and loopback addresses are refused, and a redirect is not followed: save the URL the feed lives at.',
      },
      {
        name: 'interval_seconds',
        label: 'Poll Interval (seconds)',
        type: 'number',
        required: false,
        default: 900,
        helpText: 'How often Vigil reads the feed. Default 900 (15 min); minimum 300.',
      },
    ],
    docs_url: 'https://github.com/Vigil-SOC/vigil/blob/main/docs/rss.md',
  },
  {
    id: 'jira',
    name: 'Jira',
    logo: jiraLogo,
    category: 'Incident Management',
    description: 'Create and manage security incidents in Jira.',
    functionality_type: 'Incident Tracking & SOAR',
    fields: [
      {
        name: 'url',
        label: 'Jira URL',
        type: 'url',
        required: true,
        placeholder: 'https://your-domain.atlassian.net',
      },
      {
        name: 'username',
        label: 'Email/Username',
        type: 'text',
        required: true,
      },
      {
        name: 'api_token',
        label: 'API Token',
        type: 'password',
        required: true,
        helpText: 'Create API token at https://id.atlassian.com/manage-profile/security/api-tokens',
      },
      {
        name: 'project_key',
        label: 'Default Project Key',
        type: 'text',
        required: false,
        placeholder: 'SEC',
        helpText: 'Optional: Default project for creating issues',
      },
      {
        name: 'resolution_map',
        label: 'Resolution Map',
        type: 'text',
        required: false,
        placeholder: "Won't Do=false_positive; Done=resolved",
        helpText: `Which resolutions of an exported issue close its case as a person's determination: Name=category pairs separated by ";". Categories: ${JIRA_CATEGORIES.join(', ')}. An unmapped resolution goes on the case trail only. Empty: nothing closes a case.`,
        refusal: jiraResolutionMapRefusal,
      },
    ],
    docs_url: 'https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/',
  },
  {
    id: 'slack',
    name: 'Slack',
    logo: slackLogo,
    category: 'Communications',
    description: 'Send security alerts and notifications to Slack channels.',
    functionality_type: 'Alerting & Collaboration',
    fields: [
      {
        name: 'bot_token',
        label: 'Bot Token',
        type: 'password',
        required: true,
        placeholder: 'xoxb-your-bot-token',
        helpText: 'Create a Slack app at https://api.slack.com/apps',
      },
      {
        name: 'default_channel',
        label: 'Default Channel',
        type: 'text',
        required: false,
        placeholder: '#security-alerts',
        helpText: 'Optional: Default channel for notifications',
      },
    ],
    docs_url: 'https://api.slack.com/tutorials',
  },
  {
    id: 'pagerduty',
    name: 'PagerDuty',
    logo: pagerdutyLogo,
    category: 'Communications',
    description: 'Create incidents and send alerts through PagerDuty for on-call management.',
    functionality_type: 'Alerting & Collaboration',
    fields: [
      {
        name: 'api_token',
        label: 'API Token',
        type: 'password',
        required: true,
        placeholder: 'Your PagerDuty API token',
        helpText: 'Create API key at https://support.pagerduty.com/docs/api-access-keys',
      },
      {
        name: 'integration_key',
        label: 'Integration Key',
        type: 'password',
        required: true,
        placeholder: 'Service integration key',
        helpText: 'Events API v2 integration key for your service',
      },
      {
        name: 'default_urgency',
        label: 'Default Urgency',
        type: 'select',
        required: false,
        default: 'high',
        options: [
          { value: 'high', label: 'High' },
          { value: 'low', label: 'Low' },
        ],
      },
    ],
    docs_url: 'https://developer.pagerduty.com/docs/ZG9jOjExMDI5NTgw-events-api-v2-overview',
  },
  {
    id: 'microsoft-teams',
    name: 'Microsoft Teams',
    logo: microsoftTeamsLogo,
    category: 'Communications',
    description: 'Send security alerts and notifications to Microsoft Teams channels.',
    functionality_type: 'Alerting & Collaboration',
    fields: [
      {
        name: 'webhook_url',
        label: 'Webhook URL',
        type: 'password',
        required: true,
        placeholder: 'https://your-org.webhook.office.com/webhookb2/...',
        helpText: 'Create incoming webhook in Teams channel settings',
      },
      {
        name: 'tenant_id',
        label: 'Tenant ID',
        type: 'text',
        required: false,
        placeholder: 'Azure AD tenant ID (optional)',
        helpText: 'Optional: For advanced Graph API integration',
      },
    ],
    docs_url: 'https://docs.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook',
  },
  {
    id: 'hybrid-analysis',
    name: 'Hybrid Analysis',
    category: 'Sandbox Analysis',
    description: 'Analyze suspicious files using Hybrid Analysis sandbox.',
    functionality_type: 'Malware Analysis',
    fields: [
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
        helpText: 'Get your API key from https://www.hybrid-analysis.com/my-account?tab=api-key',
      },
    ],
    docs_url: 'https://www.hybrid-analysis.com/docs/api/v2',
  },
  {
    id: 'joe-sandbox',
    name: 'Joe Sandbox',
    category: 'Sandbox Analysis',
    description: 'Analyze malware using Joe Sandbox.',
    functionality_type: 'Malware Analysis',
    fields: [
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
      },
      {
        name: 'api_url',
        label: 'API URL',
        type: 'url',
        required: true,
        default: 'https://jbxcloud.joesecurity.org/api',
        helpText: 'Use https://jbxcloud.joesecurity.org/api for Joe Sandbox Cloud',
      },
    ],
    docs_url: 'https://www.joesecurity.org/joe-sandbox-cloud',
  },
  {
    id: 'anyrun',
    name: 'ANY.RUN',
    category: 'Sandbox Analysis',
    description: 'Interactive malware analysis using ANY.RUN sandbox.',
    functionality_type: 'Malware Analysis',
    fields: [
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
        helpText: 'Get your API key from https://any.run/api-documentation/',
      },
    ],
    docs_url: 'https://any.run/api-documentation/',
  },
  {
    id: 'cape-sandbox',
    name: 'CAPE Sandbox',
    category: 'Sandbox Analysis',
    description: 'Detonate files and URLs in a self-hosted CAPEv2 sandbox for behavioral analysis, IOCs, and PCAPs.',
    functionality_type: 'Malware Analysis',
    fields: [
      {
        name: 'url',
        label: 'CAPE URL',
        type: 'url',
        required: true,
        placeholder: 'https://cape.example.com',
      },
      {
        name: 'api_key',
        label: 'API Key',
        type: 'password',
        required: true,
        helpText: 'CAPEv2 REST API token, from your CAPE deployment.',
      },
    ],
    docs_url: 'https://capev2.readthedocs.io/en/latest/usage/api.html',
  },
  {
    id: 'atomic-red-team',
    name: 'Atomic Red Team',
    category: 'Forensics & Analysis',
    description: 'Invoke one Atomic Red Team technique on a host listed under Settings → Limits & autonomy; any other host is refused. Operator installs the runner; Vigil does not vendor the atomics repo.',
    functionality_type: 'Adversary Emulation',
    fields: [
      {
        name: 'runner_path',
        label: 'Runner path',
        type: 'text',
        required: true,
        placeholder: '/usr/local/bin/art-runner',
        helpText: 'Operator-installed executable. Invoked as `<runner> --technique <id> --hostname <host>` with optional `--atomics-path`.',
      },
      {
        name: 'atomics_path',
        label: 'Atomics path',
        type: 'text',
        required: false,
        placeholder: '/opt/atomic-red-team/atomics',
        helpText: 'Directory of Atomic YAML tests. Leave empty if the runner has its own default.',
      },
    ],
    docs_url: 'https://github.com/redcanaryco/atomic-red-team',
  },

  {
    id: 'vstrike',
    name: 'CloudCurrent VStrike',
    category: 'Network Security',
    description:
      "Embed VStrike's network topology UI inside Vigil case investigations. Vigil drives which network and what kill-chain to play; VStrike streams the visualization back via WebSocket. Provides segment, criticality, mission-system, blast-radius, and attack-path enrichment to every Vigil agent.",
    functionality_type: 'Data Enrichment',
    fields: [
      {
        name: 'url',
        label: 'VStrike Base URL',
        type: 'url',
        required: true,
        placeholder: 'https://vstrike.net',
        helpText: 'Base URL of your VStrike deployment.',
      },
      {
        name: 'username',
        label: 'Username',
        type: 'text',
        required: true,
        placeholder: 'deeptempo_manager',
        helpText:
          'VStrike account username. Vigil exchanges username + password for a JWT via /mcp-login and refreshes it automatically — no API key paste needed.',
      },
      {
        name: 'password',
        label: 'Password',
        type: 'password',
        required: true,
        placeholder: 'Password for the VStrike account',
        helpText:
          'VStrike account password. Stored encrypted at ~/.vigil/secrets.enc — never written to disk in plaintext.',
      },
      {
        name: 'verify_ssl',
        label: 'Verify SSL Certificate',
        type: 'boolean',
        default: true,
      },
      {
        name: 'ca_cert_path',
        label: 'CA Certificate Path',
        type: 'text',
        required: false,
        placeholder: '/etc/vigil/certs/root-ca.pem',
        helpText: 'PEM trusted for this integration only, in place of the default store: the private CA that signed the server certificate. A path on the Vigil backend host; mount it into the container. Leave blank for the default store. Ignored when SSL verification is off.',
      },
    ],
    docs_url: 'https://cloudcurrent.biz/vstrike',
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
