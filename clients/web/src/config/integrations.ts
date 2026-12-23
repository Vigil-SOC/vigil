import { IntegrationField, IntegrationMetadata } from './integrationSchema'
import { basePath } from './basePath'
import awsLogo from '../assets/vendors/aws.svg'
import githubLogo from '../assets/vendors/github.svg'
import googleLogo from '../assets/vendors/google.svg'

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
