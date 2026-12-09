/**
 * The query string of an export (core/api/v1/exports_router.py). Kept free of
 * imports so it can be tested on its own.
 *
 * Findings and evidence take the finding filters; cases and case metrics the
 * case filters. A filter a dataset does not take is left out, never sent empty.
 */

export type ExportDataset = 'findings' | 'evidence' | 'cases' | 'case-metrics'

export const FINDING_DATASETS: readonly ExportDataset[] = ['findings', 'evidence']

/** open (not dismissed, in no closed case), dismissed, or resolved (in a closed case) */
export type ExportFindingState = 'open' | 'dismissed' | 'resolved'

export interface ExportFilters {
  data_source?: string
  severity?: string
  /** findings: an ExportFindingState; cases: a case status */
  status?: string
  priority?: string
  min_anomaly_score?: number | null
  max_anomaly_score?: number | null
  /** keep findings no source scored; false asks for scored findings only. The server's default is true */
  include_unscored?: boolean
  /** findings naming an analyst-excluded IP: include (the server's default), hide, or only them */
  exclusions?: 'include' | 'hide' | 'only'
  /** ISO times; `to` is exclusive */
  from?: string
  to?: string
}

const isSet = (value: string | undefined): value is string => typeof value === 'string' && value.trim() !== ''
const isNumber = (value: number | null | undefined): value is number =>
  typeof value === 'number' && Number.isFinite(value)

export function exportParams(dataset: ExportDataset, filters: ExportFilters): Record<string, string> {
  const params: Record<string, string> = {}
  if (FINDING_DATASETS.includes(dataset)) {
    if (isSet(filters.data_source)) params.data_source = filters.data_source
    if (isSet(filters.severity)) params.severity = filters.severity
    if (isSet(filters.status)) params.status = filters.status
    const bounded = isNumber(filters.min_anomaly_score) || isNumber(filters.max_anomaly_score)
    if (isNumber(filters.min_anomaly_score)) params.min_anomaly_score = String(filters.min_anomaly_score)
    if (isNumber(filters.max_anomaly_score)) params.max_anomaly_score = String(filters.max_anomaly_score)
    // false asks for scored findings only, with or without a bound; with a bound
    // say true outright too, so the file matches what the screen said
    if (filters.include_unscored === false) params.include_unscored = 'false'
    else if (bounded) params.include_unscored = 'true'
    if (filters.exclusions && filters.exclusions !== 'include') params.exclusions = filters.exclusions
  } else {
    if (isSet(filters.status)) params.status = filters.status
    if (isSet(filters.priority)) params.priority = filters.priority
  }
  if (isSet(filters.from)) params.from = filters.from
  if (isSet(filters.to)) params.to = filters.to
  return params
}

/** `/v1/exports/{dataset}.csv?…`, relative to the API base. */
export function exportCsvPath(dataset: ExportDataset, filters: ExportFilters, { bom = false } = {}): string {
  const params = new URLSearchParams(exportParams(dataset, filters))
  if (bom) params.set('bom', '1')
  const query = params.toString()
  return `/v1/exports/${dataset}.csv${query ? `?${query}` : ''}`
}

/** A `YYYY-MM-DD` day as the ISO time its local midnight starts; undefined when blank or not a day. */
export function dayStartIso(day: string): string | undefined {
  const at = localMidnight(day)
  return at ? at.toISOString() : undefined
}

/** The local midnight after a `YYYY-MM-DD` day, as ISO: an exclusive end that takes in the whole day. */
export function dayEndIso(day: string): string | undefined {
  const at = localMidnight(day)
  if (!at) return undefined
  at.setDate(at.getDate() + 1)
  return at.toISOString()
}

function localMidnight(day: string): Date | null {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day.trim())
  if (!match) return null
  const at = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]))
  return Number.isNaN(at.getTime()) ? null : at
}
