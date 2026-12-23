// UI-agnostic, so the console wizard and config/integrations.ts can share it.
export interface IntegrationField {
  name: string
  label: string
  type: 'text' | 'password' | 'url' | 'number' | 'boolean' | 'select'
  required?: boolean
  default?: any
  placeholder?: string
  helpText?: string
  options?: Array<{ value: string; label: string }>
  // Optional grouping. Fields without a section render in the main
  // body; fields sharing a non-default section render inside a
  // collapsible accordion with that section's label.
  section?: string
  // A password field holding a pasted document (a key file): a masked textarea.
  multiline?: boolean
  // The value must parse as JSON before it is saved.
  json?: boolean
  // Why a non-blank value would be refused at save, shown before saving; null when it would not.
  refusal?: (value: string) => string | null
  // A served field the save checks: the form asks the draft check (POST .../check) before saving.
  serverChecked?: boolean
  // Shown only while `field` holds one of `values`. Hidden, it is neither required nor sent.
  showWhen?: { field: string; values: string[] }
  // The default instead, when nothing is saved for this field but every one of `fields` is
  // (a card saved before this field existed).
  defaultIfSaved?: { fields: string[]; value: string }
}

/** A field's current value: the form's, else its default (`defaultIfSaved` first). */
export const fieldValue = (f: IntegrationField, config: Record<string, unknown>, secretsSet: Record<string, boolean> = {}): unknown => {
  if (config[f.name] != null) return config[f.name]
  const d = f.defaultIfSaved
  const saved = (n: string) => secretsSet[n] === true || (config[n] !== undefined && config[n] !== '')
  return d && d.fields.every(saved) ? d.value : f.default
}

/** The fields the form shows now, by each `showWhen`. */
export const shownFields = (
  fields: IntegrationField[],
  config: Record<string, unknown>,
  secretsSet: Record<string, boolean> = {},
): IntegrationField[] =>
  fields.filter((f) => {
    if (!f.showWhen) return true
    const by = fields.find((c) => c.name === f.showWhen!.field)
    return f.showWhen.values.includes(String((by ? fieldValue(by, config, secretsSet) : config[f.showWhen.field]) ?? ''))
  })

/** What a save sends: no hidden field (a blank secret keeps its saved value, so a
 *  hidden one is kept too), and each field a `showWhen` reads, so its value is stored. */
export const configToSave = (
  fields: IntegrationField[],
  config: Record<string, unknown>,
  secretsSet: Record<string, boolean> = {},
): Record<string, unknown> => {
  const shown = new Set(shownFields(fields, config, secretsSet).map((f) => f.name))
  const out = Object.fromEntries(Object.entries(config).filter(([k]) => shown.has(k) || !fields.some((f) => f.name === k)))
  for (const f of fields) if (fields.some((o) => o.showWhen?.field === f.name)) out[f.name] = fieldValue(f, config, secretsSet)
  return out
}

/** Why a field's value cannot be saved, or null. Blank is fine: it keeps the saved one. */
export const fieldValueError = (f: IntegrationField, value: unknown): string | null => {
  if (typeof value !== 'string' || !value.trim()) return null
  if (f.refusal) return f.refusal(value)
  if (!f.json) return null
  try {
    const parsed = JSON.parse(value)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return null
  } catch {
    // falls through
  }
  return 'Not valid JSON: paste the whole key file, from { to }.'
}

// Human label and default-collapsed state for known sections. Anything
// not listed renders with the section name as its title.
export const SECTION_LABELS: Record<string, string> = {
  proxy: 'Network / Proxy (optional)',
}

// Shared "Network / Proxy" field block. Appended to any integration
// whose metadata has ``proxy_supported: true``. Applied by the integration's
// httpx clients via core/integrations/_base/proxy.py.
export const PROXY_FIELDS: IntegrationField[] = [
  {
    name: 'proxy_type',
    label: 'Proxy Type',
    type: 'select',
    section: 'proxy',
    default: 'none',
    options: [
      { value: 'none', label: 'None (direct connection)' },
      { value: 'http', label: 'HTTP proxy' },
      { value: 'socks5', label: 'SOCKS5 proxy' },
    ],
    helpText:
      'Route this integration\'s HTTP requests through a proxy. Leave as "None" for a direct connection.',
  },
  {
    name: 'proxy_host',
    label: 'Proxy Host',
    type: 'text',
    section: 'proxy',
    placeholder: 'e.g. proxy.internal',
    helpText: 'Hostname or IP of the proxy.',
  },
  {
    name: 'proxy_port',
    label: 'Proxy Port',
    type: 'number',
    section: 'proxy',
    placeholder: 'e.g. 3128, 1080',
  },
  {
    name: 'proxy_username',
    label: 'Proxy Username',
    type: 'text',
    section: 'proxy',
    helpText:
      'Auth user for the proxy. Leave blank if none.',
  },
  {
    name: 'proxy_password',
    label: 'Proxy Password',
    type: 'password',
    section: 'proxy',
    helpText:
      'Stored in the encrypted secrets store. Leave blank to keep the existing value.',
  },
]

export interface IntegrationMetadata {
  id: string
  name: string
  category: string
  description: string
  functionality_type?: string
  icon?: string
  /** Vendor logo from the design package (assets/vendors); without one the
   *  console shows the category icon. */
  logo?: string
  fields: IntegrationField[]
  docs_url?: string
  // When true, the wizard appends the shared PROXY_FIELDS block to
  // ``fields`` and renders it under the "Network / Proxy" section.
  proxy_supported?: boolean
  // Appended to the proxy type help text when the proxy covers only part of
  // the integration (e.g. one of its servers). Served from the descriptor's proxy_note.
  proxy_note?: string
  // Set on a definition served from its descriptor (GET /api/config/integration-definitions):
  // the data_source its findings carry and their chip, and whether it launches no server.
  data_source?: string
  // the card's line, when shorter than the drawer's description
  summary?: string
  // false: findings arrive by webhook, so there is no alert collection to set up
  polled?: boolean
  badge?: { label: string; color: string; icon: string }
  serverless?: boolean
}

export const fieldsWithProxy = (i: IntegrationMetadata): IntegrationField[] =>
  !i.proxy_supported
    ? i.fields
    : [
        ...i.fields,
        ...PROXY_FIELDS.map((f) =>
          f.name === 'proxy_type' && i.proxy_note
            ? { ...f, helpText: `${f.helpText} ${i.proxy_note}` }
            : f,
        ),
      ]
