import { isEntityType } from '../../shared/sharedFacts.generated'

/** What a start may name as a subject: the console's copy of the rule in
 *  core/workflows/hypothesis_subjects.py and the harness's `parseSubject`.
 *  `scripts/check_subject_agreement.py` runs all three on the same inputs. Only
 *  the verdict matters here (the server mints the key), so there is no case-fold.
 *  No imports beyond the generated shared facts, so that check can load it under Node. */
const HASH_LENGTHS = [32, 40, 56, 64, 96, 128]
const CASE_KEPT = new Set(['arn', 'aws_key', 'gcp_resource', 'workload'])
// JS `trim` plus U+001C-U+001F and U+0085, the edge the other two halves trim.
const EXTRA_EDGE = '\x1c\x1d\x1e\x1f\x85'
const isEdge = (ch: string) => ch.trim() === '' || EXTRA_EDGE.includes(ch)
function trim(text: string): string {
  let start = 0
  let end = text.length
  while (start < end && isEdge(text[start])) start += 1
  while (end > start && isEdge(text[end - 1])) end -= 1
  return text.slice(start, end)
}

function trimSlash(text: string): string {
  let end = text.length
  while (end > 0 && text[end - 1] === '/') end -= 1
  return text.slice(0, end)
}

const defang = (text: string) =>
  text
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, '.')
    .replace(/\bh(?:xx|XX)p/gi, 'http')
    .replace(/\[:\]/g, ':')
    .replace(/\[at\]/gi, '@')

/** Why `raw` cannot be a subject, or undefined when it can. Split on the first
 *  colon, because a url value carries its own. */
export function subjectRefusal(raw: string): string | undefined {
  const at = raw.indexOf(':')
  const kind = at < 1 ? '' : trim(raw.slice(0, at)).toLowerCase()
  if (kind === '') return 'not a type:value key'
  if (!isEntityType(kind)) return `unknown type ${kind}`

  // An ARN, an AWS key id, a Google Cloud resource name and a workload keep their case in the key,
  // so `NULL` is a value there (KEY_CASE_SENSITIVE_TYPES in services/agent/contracts/memory.ts).
  const kept = trim(defang(raw.slice(at + 1)))
  // An Azure resource ID drops a trailing `/` in the key (_fold in core/memory/entity_keys.py).
  const value = CASE_KEPT.has(kind) ? kept : (kind === 'azure_resource' ? trimSlash(kept) : kept).toLowerCase()
  if (value === '') return `${kind} has no value`
  if (value === '-' || value === 'null') return `${kind} value ${value} is a placeholder`
  if (kind === 'ip' && !isIp(value)) return 'not an IP address (no wildcards)'
  if ((kind === 'domain' || kind === 'email') && !value.includes('.')) return `${kind} must be dotted`
  if (kind === 'hash' && !(HASH_LENGTHS.includes(value.length) && /^[0-9a-f]+$/.test(value)))
    return 'hash must be 32, 40, 56, 64, 96 or 128 hex characters'
  return undefined
}

// An address is dotted-quad or colon-hex; the browser has no `isIP`.
function isIp(value: string): boolean {
  const quad = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
  if (quad.test(value)) return true
  if (!/^[0-9a-f:.]+(?:%[0-9a-z\-.:]+)?$/.test(value) || !value.includes(':')) return false
  try {
    return new URL(`http://[${value.replace(/%.*/, '')}]/`).hostname !== ''
  } catch {
    return false
  }
}
