import type { Finding } from '../../data/data'
import { mapApiFinding, type ApiFinding } from '../../data/mappers'
import { findingsApi, type ExclusionView } from '../../services/api'
import { stateWord } from '../../shared/findingState'

const EXPORT_PAGE_SIZE = 1000

export interface FindingsExportQuery {
  severity?: string
  dataSource?: string
  search?: string
  exclusions: ExclusionView
  sortBy?: 'timestamp' | 'severity'
  sortOrder?: 'asc' | 'desc'
  signal?: AbortSignal
}

class ExportDriftError extends Error {}

async function fetchPagesOnce(query: FindingsExportQuery): Promise<Finding[]> {
  const seen = new Set<string>()
  const collected: Finding[] = []
  let offset = 0
  let expectedTotal: number | null = null
  let rawCount = 0
  const severityFilter = query.severity?.toLowerCase()

  while (true) {
    if (query.signal?.aborted) {
      throw new DOMException('Export cancelled', 'AbortError')
    }
    const res = await findingsApi.getAll(
      {
        limit: EXPORT_PAGE_SIZE,
        offset,
        exclusions: query.exclusions,
        // Severity is filtered case-insensitively after mapping because the
        // list endpoint compares stored severity values case-sensitively.
        ...(query.dataSource ? { data_source: query.dataSource } : {}),
        ...(query.search ? { search: query.search } : {}),
        ...(query.sortBy ? { sort_by: query.sortBy } : {}),
        ...(query.sortOrder ? { sort_order: query.sortOrder } : {}),
      },
      query.signal,
    )
    const total = typeof res.data?.total === 'number' ? res.data.total : null
    if (expectedTotal === null) {
      expectedTotal = total
    } else if (total !== null && total !== expectedTotal) {
      throw new ExportDriftError('Findings changed during export. Try again.')
    }
    const batch = (res.data?.findings || []) as ApiFinding[]
    const hasMore = Boolean(res.data?.has_more)
    if (hasMore && batch.length < EXPORT_PAGE_SIZE) {
      throw new ExportDriftError('Findings changed during export. Try again.')
    }
    for (const raw of batch) {
      const id = raw.finding_id
      if (id && seen.has(id)) {
        throw new ExportDriftError('Findings changed during export. Try again.')
      }
      if (id) seen.add(id)
      const mapped = mapApiFinding(raw)
      if (!severityFilter || mapped.sev.toLowerCase() === severityFilter) {
        collected.push(mapped)
      }
    }
    rawCount += batch.length
    if (!hasMore || batch.length === 0) {
      if (expectedTotal !== null && rawCount !== expectedTotal) {
        throw new ExportDriftError('Findings changed during export. Try again.')
      }
      break
    }
    offset += batch.length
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

export function buildFindingsCsv(findings: Finding[]): string {
  const extraKeys = [...new Set(findings.flatMap((finding) => Object.keys(finding.extra ?? {})))].sort()
  const rows: (string | number | null)[][] = [
    [...FIXED_HEADERS, ...extraKeys],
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
