import type { Finding } from '../../data/data'
import { mapApiFinding, type ApiFinding } from '../../data/mappers'
import { findingsApi, type ExclusionView } from '../../services/api'
import { stateWord } from '../../shared/findingState'

const EXPORT_PAGE_SIZE = 1000

export interface FindingsExportQuery {
  severity?: string
  dataSource?: string
  exclusions: ExclusionView
  signal?: AbortSignal
  matchesRow?: (finding: Finding) => boolean
}

class ExportDriftError extends Error {}

async function fetchPagesOnce(query: FindingsExportQuery): Promise<Finding[]> {
  const seen = new Set<string>()
  const collected: Finding[] = []
  let offset = 0
  let expectedTotal: number | null = null
  let prevLastId: string | null = null
  const severityFilter = query.severity?.toLowerCase()

  while (true) {
    if (query.signal?.aborted) {
      throw new DOMException('Export cancelled', 'AbortError')
    }
    const overlap = prevLastId !== null
    const res = await findingsApi.getAll(
      {
        limit: EXPORT_PAGE_SIZE,
        offset,
        exclusions: query.exclusions,
        sort_by: 'timestamp',
        sort_order: 'desc',
        ...(query.dataSource ? { data_source: query.dataSource } : {}),
      },
      query.signal,
    )
    const { total, findings, has_more: hasMore } = res.data ?? {}
    if (
      !Number.isSafeInteger(total) || total < 0 || !Array.isArray(findings)
      || typeof hasMore !== 'boolean' || res.data.offset !== offset || res.data.limit !== EXPORT_PAGE_SIZE
    ) {
      throw new Error('Invalid findings page. Export stopped before writing a partial CSV.')
    }
    expectedTotal ??= total
    const batch = findings as ApiFinding[]
    if (
      total !== expectedTotal || batch.length !== Math.min(EXPORT_PAGE_SIZE, total - offset)
      || hasMore !== (offset + batch.length < total)
    ) {
      throw new ExportDriftError('Findings changed during export. Try again.')
    }
    if (overlap) {
      // Verify the 1-row boundary overlap so a delete+insert behind the offset
      // (which leaves `total` unchanged) cannot silently skip a boundary row.
      if (batch.length === 0 || batch[0]?.finding_id !== prevLastId) {
        throw new ExportDriftError('Findings changed during export. Try again.')
      }
    }
    const fresh = overlap ? batch.slice(1) : batch
    for (const raw of fresh) {
      const id = raw?.finding_id
      if (typeof id !== 'string' || !id.trim()) {
        throw new Error('A finding is missing its ID. Export stopped before writing a partial CSV.')
      }
      if (seen.has(id)) {
        throw new ExportDriftError('Findings changed during export. Try again.')
      }
      seen.add(id)
      const mapped = mapApiFinding(raw)
      if (severityFilter && mapped.sev.toLowerCase() !== severityFilter) continue
      if (query.matchesRow && !query.matchesRow(mapped)) continue
      collected.push(mapped)
    }
    if (!hasMore) break
    prevLastId = batch[batch.length - 1].finding_id
    offset += batch.length - 1
  }

  return collected
}

/** Pages through GET /api/v1/findings so CSV export is not capped at the 1,000
 *  rows held by the table hook. Retries once from offset 0 if rows shift while
 *  paging, then fails rather than silently skipping rows. */
export async function fetchAllFindingsForExport(query: FindingsExportQuery): Promise<Finding[]> {
  try {
    return await fetchPagesOnce(query)
  } catch (error) {
    if (error instanceof ExportDriftError && !query.signal?.aborted) {
      return await fetchPagesOnce(query)
    }
    throw error
  }
}

const FIXED_HEADERS = [
  'finding_id',
  'severity',
  'mitre_technique',
  'confidence_percent',
  'tactic',
  'source',
  'host',
  'user',
  'timestamp',
  'anomaly_score',
  'status',
]

function csvCell(value: string | number | null): string {
  // CSV escaping does not stop spreadsheet formula execution. Finding fields
  // can originate in attacker-controlled telemetry, so make formula-looking
  // strings literal before they reach Excel or similar tools.
  if (value == null) return ''
  const text = typeof value === 'string' && /^\s*[=+\-@]/.test(value)
    ? `'${value}`
    : String(value)
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

function timestamp(finding: Finding): string {
  if (typeof finding.ts === 'number' && Number.isFinite(finding.ts)) {
    const date = new Date(finding.ts)
    if (!Number.isNaN(date.getTime())) return date.toISOString()
  }
  return ''
}

// Reserve the fixed columns and existing entity names before assigning aliases.
// Compare serialized cells because formula protection can make two names identical.
function extraHeaders(keys: string[]): string[] {
  const used = new Set(FIXED_HEADERS.map(csvCell))
  const reserved = new Set(keys.map(csvCell))
  return keys.map((key) => {
    let name = key
    if (!key.trim() || used.has(csvCell(key))) {
      const base = key.trim() ? `entity.${key}` : 'entity.unnamed'
      name = base
      let suffix = 2
      while (reserved.has(csvCell(name)) || used.has(csvCell(name))) {
        name = `${base}.${suffix++}`
      }
    }
    used.add(csvCell(name))
    return name
  })
}

export function buildFindingsCsv(findings: Finding[]): string {
  const extraKeys = [...new Set(findings.flatMap((finding) => Object.keys(finding.extra ?? {})))].sort()
  const rows: (string | number | null)[][] = [
    [...FIXED_HEADERS, ...extraHeaders(extraKeys)],
    ...findings.map((finding) => [
      finding.id,
      finding.sev,
      finding.tech,
      finding.conf,
      finding.tactic,
      finding.src,
      finding.host,
      finding.user,
      timestamp(finding),
      finding.score,
      finding.status ? stateWord(finding.status, finding.caseId, finding.caseRestricted) : '',
      ...extraKeys.map((key) => finding.extra?.[key] ?? ''),
    ]),
  ]
  return `${rows.map((row) => row.map(csvCell).join(',')).join('\n')}\n`
}

export function downloadFindingsCsv(findings: Finding[], now = new Date()): void {
  const csv = buildFindingsCsv(findings)
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `vigil-findings-${now.toISOString().slice(0, 10)}.csv`
  anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
