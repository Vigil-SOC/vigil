import { useEffect, useRef, useState } from 'react'
import { exportsApi, type ExportFilters, type ExportPreview } from '../../services/api'
import { Icon } from '../../shared/icons'
import { ManualCopy } from '../../shared/ManualCopy'
import { errorText } from '../../shared/errorText'
import { copyText, formatTsvForExcel } from '../../utils/copyText'
import type { DatasetInfo } from './exportDatasets'

const PAGE_SIZES = [50, 1_000, 10_000]

type CopyStatus = { kind: 'idle' } | { kind: 'copied'; text: string } | { kind: 'manual' }

/**
 * Copy for Excel, a page at a time: load a page, then copy it as tab-separated
 * text. The first page carries the column names; later pages leave them out,
 * so each paste goes straight under the rows before it. Loading comes first
 * because a browser allows a copy only right after a click.
 */
export default function CopyForExcelPanel({
  dataset,
  filters,
  queryKey,
  blocked,
}: {
  dataset: DatasetInfo
  filters: ExportFilters
  /** the dataset and filters; a change drops the loaded page */
  queryKey: string
  blocked: boolean
}) {
  const [size, setSize] = useState(1_000)
  const [page, setPage] = useState<ExportPreview | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [status, setStatus] = useState<CopyStatus>({ kind: 'idle' })

  // the page in flight; a newer load or a change of query cancels it, so a late
  // answer never lands on another selection
  const inFlight = useRef<AbortController | null>(null)
  // fixed column list from page 1 so later evidence pages stay aligned under
  // the header already pasted into Excel
  const sessionColumns = useRef<string[] | null>(null)
  const cancel = () => {
    inFlight.current?.abort()
    inFlight.current = null
  }
  useEffect(() => cancel, [])

  // new filters or a new page size start again at the first rows
  useEffect(() => {
    cancel()
    sessionColumns.current = null
    setLoading(false)
    setPage(null)
    setError(null)
    setStatus({ kind: 'idle' })
  }, [queryKey, size])

  const load = (start: number) => {
    if (blocked) return
    cancel()
    if (start === 0) sessionColumns.current = null
    const controller = new AbortController()
    inFlight.current = controller
    setLoading(true)
    setError(null)
    setStatus({ kind: 'idle' })
    const columns =
      start > 0 && dataset.id === 'evidence' && sessionColumns.current?.length
        ? sessionColumns.current
        : undefined
    exportsApi
      .getExportPreview(dataset.id, filters, { rows: size, start, columns }, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          if (start === 0) sessionColumns.current = res.data.columns
          setPage(res.data)
        }
      })
      .catch((e) => {
        if (!controller.signal.aborted) setError(errorText(e, 'The rows did not load.'))
      })
      .finally(() => {
        if (inFlight.current !== controller) return
        inFlight.current = null
        setLoading(false)
      })
  }

  const first = page ? page.start + 1 : 0
  const last = page ? page.start + page.returned : 0
  const withHeader = !!page && page.start === 0
  const tsv = () => (page ? formatTsvForExcel(page.columns, page.rows, { includeHeader: withHeader }) : '')

  const copy = () => {
    if (!page) return
    void copyText(tsv()).then((result) => {
      if (result === 'manual') {
        setStatus({ kind: 'manual' })
        return
      }
      const rows = `rows ${first.toLocaleString()}–${last.toLocaleString()}`
      setStatus({
        kind: 'copied',
        text: withHeader
          ? `Copied ${rows} with the column names. Paste into Excel.`
          : `Copied ${rows} without the column names, so they go under the rows before them.`,
      })
    })
  }

  return (
    <section className="card card-sq exports-card" aria-label="Copy for Excel">
      <div className="card-h">
        <h3 className="text-[14.5px]">Copy for Excel</h3>
        <span className="flex-1" />
        <span className="hint">For a quick paste. The CSV holds every row.</span>
      </div>
      <div className="card-b exports-copy">
        <div className="exports-copy-row">
          <label className="exports-field inline">
            <span>Rows per page</span>
            <select className="field-input" value={size} onChange={(e) => setSize(Number(e.target.value))}>
              {PAGE_SIZES.map((n) => <option key={n} value={n}>{n.toLocaleString()}</option>)}
            </select>
          </label>
          <div className="exports-pager" role="group" aria-label="Page of rows">
            <button
              type="button"
              className="btn ghost"
              disabled={blocked || loading || !page || page.start === 0}
              onClick={() => page && load(Math.max(0, page.start - size))}
            >
              <Icon name="chevL" size={14} /> Previous {size.toLocaleString()}
            </button>
            <button
              type="button"
              className="btn ghost"
              disabled={blocked || loading}
              onClick={() => load(page ? (page.has_more ? page.start + page.returned : page.start) : 0)}
            >
              {page ? (page.has_more ? `Next ${size.toLocaleString()}` : 'Reload') : `Load first ${size.toLocaleString()}`} <Icon name={page && !page.has_more ? 'refresh' : 'chevR'} size={14} />
            </button>
          </div>
          <span className="exports-page-label" role="status">
            {loading
              ? 'Loading rows…'
              : page
                ? page.returned === 0
                  ? 'No rows on this page.'
                  : `Rows ${first.toLocaleString()}–${last.toLocaleString()} loaded${page.has_more ? '' : ' · the last of them'}`
                : 'No rows loaded yet.'}
          </span>
        </div>

        {error && <p className="field-hint err" role="alert">{error}</p>}

        {page && page.returned > 0 && (
          <div className="exports-copy-row">
            <button type="button" className="btn primary" onClick={copy}>
              <Icon name={status.kind === 'copied' ? 'check' : 'copy'} /> Copy {page.returned.toLocaleString()} rows for Excel
            </button>
            <span className="exports-note" role="status">
              {status.kind === 'copied'
                ? status.text
                : withHeader
                  ? 'Includes the column names.'
                  : 'Leaves out the column names, so the rows paste under the page before.'}
            </span>
          </div>
        )}

        {status.kind === 'manual' && page && (
          <ManualCopy text={tsv()} label={`${dataset.label} rows`} rows={8} onClose={() => setStatus({ kind: 'idle' })} />
        )}
      </div>
    </section>
  )
}
