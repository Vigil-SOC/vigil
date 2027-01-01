import ipaddr from 'ipaddr.js'
import type { Exclusion } from '../services/api'
import { findingIps } from './findingIps'

export const EXCLUSION_ENTITY_TYPES = [
  { value: 'ip', label: 'IP address', placeholder: '203.0.113.9' },
  { value: 'host', label: 'Host', placeholder: 'bkp-01' },
  { value: 'user', label: 'User', placeholder: 'svc-backup' },
  { value: 'domain', label: 'Domain', placeholder: 'example.internal' },
  { value: 'process', label: 'Process', placeholder: '/usr/bin/rsync' },
  { value: 'hash', label: 'File hash', placeholder: 'sha256 / md5 / sha1' },
  { value: 'url', label: 'URL', placeholder: 'https://host.example/path' },
  { value: 'email', label: 'Email', placeholder: 'svc@example.com' },
  { value: 'agent', label: 'Agent', placeholder: 'agent-id' },
  { value: 'arn', label: 'ARN', placeholder: 'arn:aws:iam::123456789012:role/name' },
  { value: 'gcp_resource', label: 'GCP resource', placeholder: '//storage.googleapis.com/...' },
  { value: 'azure_resource', label: 'Azure resource', placeholder: '/subscriptions/...' },
  { value: 'workload', label: 'Workload', placeholder: 'prod/api-server' },
] as const

export type ExclusionEntityType = (typeof EXCLUSION_ENTITY_TYPES)[number]['value']

export const MAX_EXCLUSION_ENTITY_KEYS = 8

const ENTITY_TYPE_SET = new Set<string>(EXCLUSION_ENTITY_TYPES.map((t) => t.value))
const IP_PSEUDONYM = /(^|\s)IP-[A-Z2-7]{8}$/

// Non-IP fields from core/storage/entity_context.py (CONTEXT_LISTS + CONTEXT_SCALARS).
const NON_IP_CONTEXT_FIELDS: readonly [ExclusionEntityType, readonly string[]][] = [
  ['host', ['hostnames', 'hostname']],
  ['user', ['usernames', 'users', 'user']],
  ['hash', ['file_hashes']],
  ['domain', ['domains']],
  ['process', ['processes']],
  ['url', ['urls']],
  ['email', ['emails']],
  ['agent', ['agents']],
  ['arn', ['arns']],
  ['gcp_resource', ['gcp_resources']],
  ['azure_resource', ['azure_resources']],
  ['workload', ['workloads']],
]

export interface ParsedEntityInput {
  key: string
  type: ExclusionEntityType
  value: string
  valid: boolean
  error?: string
}

export interface FindingEntityCandidate {
  key: string
  type: ExclusionEntityType
  value: string
}

export type ExclusionValidation =
  | { valid: true }
  | { valid: false; kind: 'empty' }
  | { valid: false; kind: 'invalid_ip' | 'too_many' | 'single_non_ip'; message: string }

/** Split on the first colon only so IPv6 addresses, URLs, and ARNs stay whole. */
export function splitEntityKey(key: string): { type: string; value: string } {
  const idx = key.indexOf(':')
  if (idx === -1) return { type: '', value: key }
  return { type: key.slice(0, idx), value: key.slice(idx + 1) }
}

/** Human-readable label for toasts and messages; never exposes null. */
export function formatExclusionLabel(row: Pick<Exclusion, 'ip' | 'entity_keys'>): string {
  return row.ip ?? row.entity_keys.join(' + ')
}

export function todayUtcYmd(): string {
  return new Date().toISOString().slice(0, 10)
}

/** Mirrors `core/storage/defang.py` for client-side key deduplication. */
function defangText(text: string): string {
  return text
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, '.')
    .replace(/\bh(?:xx)p/gi, 'http')
    .replace(/\[:\]/g, ':')
    .replace(/\[at\]/gi, '@')
}

/** Strict single IPv4/IPv6 validation returning canonical compressed form, or null. */
function strictIp(raw: string): string | null {
  const v = raw.trim().replace(/^\[|\]$/g, '')
  if (!v || !ipaddr.isValid(v)) return null
  return ipaddr.parse(v).toString()
}

/** Mirrors `_fold` + `defang` in core/memory/entity_keys.py for client-side deduplication. */
export function canonicalCompareKey(key: string): string {
  const { type, value } = splitEntityKey(key.trim())
  const kind = type.toLowerCase()
  const v = defangText(value.trim())
  if (kind === 'ip') {
    const canon = strictIp(v)
    return `ip:${canon ?? v.replace(/^\[|\]$/g, '').toLowerCase()}`
  }
  if (kind === 'arn' || kind === 'gcp_resource' || kind === 'workload') return `${kind}:${v}`
  if (kind === 'process' && v.startsWith('/')) return `process:${v}`
  if (kind === 'url') {
    const sep = v.indexOf('://')
    const start = sep >= 0 ? sep + 3 : 0
    let end = v.length
    for (let i = start; i < v.length; i++) {
      if (v[i] === '/' || v[i] === '?' || v[i] === '#') {
        end = i
        break
      }
    }
    return `url:${v.slice(0, end).toLowerCase()}${v.slice(end)}`
  }
  if (kind === 'azure_resource') return `azure_resource:${v.toLowerCase().replace(/\/+$/, '')}`
  return `${kind}:${v.toLowerCase()}`
}

export function dedupeEntityKeys(keys: string[]): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const key of keys) {
    const norm = canonicalCompareKey(key)
    if (seen.has(norm)) continue
    seen.add(norm)
    out.push(key)
  }
  return out
}

export function parseEntityInput(
  selectedType: ExclusionEntityType,
  raw: string,
): ParsedEntityInput | null {
  const trimmed = raw.trim()
  if (!trimmed) return null

  let type: ExclusionEntityType = selectedType
  let value = trimmed

  // Check strict IP before splitting on ':' so bare IPv6 addresses aren't split,
  // without reclassifying hex-like host/user names (e.g. "db:01") as IPs.
  const directIp = strictIp(trimmed)
  if (directIp) {
    type = 'ip'
    value = directIp
  } else {
    const colon = trimmed.indexOf(':')
    if (colon > 0) {
      const prefix = trimmed.slice(0, colon).trim().toLowerCase()
      const rest = trimmed.slice(colon + 1).trim()
      if (prefix === 'arn') {
        // Backend stores ARNs as `arn:arn:aws:...`; refuse bare `arn:` and keep full `arn:` values intact.
        type = 'arn'
        value = !rest ? '' : rest.toLowerCase().startsWith('arn:') ? rest : trimmed
      } else if (ENTITY_TYPE_SET.has(prefix)) {
        type = prefix as ExclusionEntityType
        value = rest
      }
    }
  }

  if (type === 'ip') {
    const canon = strictIp(value)
    if (!canon) {
      const unbracketed = value.replace(/^\[|\]$/g, '').trim()
      return {
        key: `ip:${unbracketed}`,
        type,
        value: unbracketed,
        valid: false,
        error: 'Enter a single IPv4 or IPv6 address, not a range.',
      }
    }
    return { key: `ip:${canon}`, type, value: canon, valid: true }
  }

  if (!value) {
    return {
      key: `${type}:`,
      type,
      value: '',
      valid: false,
      error: 'Enter a value after the entity type.',
    }
  }

  return { key: `${type}:${value}`, type, value, valid: true }
}

export function validateExclusionKeys(keys: string[]): ExclusionValidation {
  if (keys.length === 0) return { valid: false, kind: 'empty' }
  for (const key of keys) {
    const { type, value } = splitEntityKey(key)
    if (type.toLowerCase() === 'ip' && !strictIp(value)) {
      return {
        valid: false,
        kind: 'invalid_ip',
        message: 'Enter a single IPv4 or IPv6 address, not a range.',
      }
    }
  }
  if (keys.length > MAX_EXCLUSION_ENTITY_KEYS) {
    return {
      valid: false,
      kind: 'too_many',
      message: `An exclusion may name at most ${MAX_EXCLUSION_ENTITY_KEYS} distinct entity keys.`,
    }
  }
  if (keys.length === 1 && !keys[0].toLowerCase().startsWith('ip:')) {
    return {
      valid: false,
      kind: 'single_non_ip',
      message:
        'A single non-IP entity cannot be excluded on its own — pair it with at least one other entity (for example a host, user, or IP).',
    }
  }
  return { valid: true }
}

/** Extract all supported entity candidates from a finding's entity_context, deduped in order. */
export function findingEntities(
  ec: Record<string, unknown> | null | undefined,
): FindingEntityCandidate[] {
  if (!ec) return []
  const seen = new Set<string>()
  const out: FindingEntityCandidate[] = []

  const add = (type: ExclusionEntityType, rawVal: string) => {
    const value = type === 'ip' ? rawVal.trim().replace(/^\[|\]$/g, '') : rawVal.trim()
    if (!value) return
    const key = `${type}:${value}`
    const norm = canonicalCompareKey(key)
    if (seen.has(norm)) return
    seen.add(norm)
    out.push({ key, type, value })
  }

  for (const ip of findingIps(ec)) {
    if (IP_PSEUDONYM.test(ip)) continue
    const canon = strictIp(ip)
    if (!canon) continue
    add('ip', canon)
  }

  for (const [type, fieldNames] of NON_IP_CONTEXT_FIELDS) {
    for (const field of fieldNames) {
      const raw = ec[field]
      const values = Array.isArray(raw) ? raw : [raw]
      for (const v of values) {
        if (typeof v !== 'string') continue
        add(type, v)
      }
    }
  }

  return out
}
