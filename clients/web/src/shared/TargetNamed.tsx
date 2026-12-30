/** Whether Vigil found a containment's target named in its case's telemetry evidence (#7711). Holds nothing yet. */

type Stamp = {
  result?: 'named' | 'not_named' | 'unknown' | 'not_applicable'
  reason?: string
  kind?: string
  through?: string
  link_source?: string
  named_of_kind?: number
  telemetry_read?: number
  feed_skipped?: number
  not_evidence_skipped?: number
  folds?: boolean
  links_refused?: number
  error?: string
}

const NOUN: Record<string, [string, string]> = {
  host: ['host', 'hosts'],
  'user|email': ['account', 'accounts'],
  ip: ['address', 'addresses'],
  domain: ['domain', 'domains'],
  hash: ['file hash', 'file hashes'],
  agent: ['agent', 'agents'],
  workload: ['workload', 'workloads'],
}
const WORD: Record<string, string> = { named: 'Named', not_named: 'Not named', unknown: 'Unknown', not_applicable: 'Not checked' }

const stampOf = (value: unknown): Stamp | null =>
  value && typeof value === 'object' && typeof (value as Stamp).result === 'string' ? (value as Stamp) : null
const count = (n: number, [one, many]: [string, string]) => `${n} ${n === 1 ? one : many}`

/** "Target not named" for an approval line; null for a row without a checked result. */
export function targetNamedWord(value: unknown): string | null {
  const s = stampOf(value)
  if (!s || s.result === 'not_applicable') return null
  if (s.result === 'named') return 'Target named'
  if (s.result === 'not_named') return 'Target not named'
  return s.error ? 'Target not checked' : `Evidence names no ${(NOUN[s.kind ?? ''] ?? ['entity'])[0]}`
}

/** The case row's line: the result, then what was read. */
export function targetNamedLine(value: unknown): string | null {
  const s = stampOf(value)
  if (!s) return null
  const word = WORD[s.result ?? ''] ?? s.result ?? ''
  if (s.result === 'not_applicable') return `${word} · ${s.reason ?? 'not a target evidence names'}`
  if (s.error) return `${word} · not checked (${s.error})`
  const noun = NOUN[s.kind ?? ''] ?? ['entity', 'entities']
  const parts = [word]
  if (s.result === 'named' && s.link_source) parts.push(`through a link stated by ${s.link_source}`)
  parts.push(
    `${count(s.named_of_kind ?? 0, noun)} named in ${count(s.telemetry_read ?? 0, ['telemetry row', 'telemetry rows'])}`,
  )
  const skipped = (s.feed_skipped ?? 0) + (s.not_evidence_skipped ?? 0)
  if (skipped) parts.push(`${count(skipped, ['feed or non-evidence row', 'feed or non-evidence rows'])} not counted`)
  if (s.result !== 'named' && s.folds) parts.push(`a ${noun[0]} matches only in another form`)
  if (s.links_refused) parts.push(`${count(s.links_refused, ['refused link', 'refused links'])} not counted`)
  return parts.join(' · ')
}

/** Nothing for a row filed before the check, or not a containment. */
export function TargetNamed({ value }: { value: unknown }) {
  const line = targetNamedLine(value)
  if (!line) return null
  const s = stampOf(value)
  const flagged = s?.result === 'not_named' || s?.result === 'unknown'
  return (
    <div className="needs-row-score">
      <span className="needs-row-score-label">In the evidence</span>
      <span className={flagged ? 'target-named target-named-flag' : 'target-named'}>{line}</span>
    </div>
  )
}
