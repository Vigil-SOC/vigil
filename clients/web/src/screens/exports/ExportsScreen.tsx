import { useEffect, useMemo, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { useSourceProfile } from '../../contexts/SourceProfileProvider'
import { exportsApi, type ExportFilters, type ExportPreview } from '../../services/api'
import { dayEndIso, dayStartIso, type ExportDataset } from '../../services/exportQuery'
import { Icon } from '../../shared/icons'
import { EmptyState } from '../../shared/ui'
import { errorText } from '../../shared/errorText'
import { useToast } from '../../shell/toast'
import { downloadUrl } from '../../utils/downloadUrl'
import { availableDatasets, type DatasetInfo } from './exportDatasets'
import CopyForExcelPanel from './CopyForExcelPanel'
import './exports.css'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational']
const FINDING_STATES: [string, string][] = [
  ['open', 'Open'],
  ['dismissed', 'Dismissed'],
  ['resolved', 'Resolved (in a closed case)'],
]
const CASE_STATUSES = ['new', 'open', 'investigating', 'closed']
const PRIORITIES = ['critical', 'high', 'medium', 'low']
const PREVIEW_ROWS = 50

interface FilterForm {
  source: string
  severity: string
  findingState: string
  caseStatus: string
  priority: string
  minScore: string
  maxScore: string
  includeUnscored: boolean
  fromDay: string
  toDay: string
}

const BLANK: FilterForm = {
  source: '',
  severity: '',
  findingState: '',
  caseStatus: '',
  priority: '',
  minScore: '',
  maxScore: '',
  // on, so findings from sources that don't score (a SIEM, an EDR) stay in the file
  includeUnscored: true,
  fromDay: '',
  toDay: '',
}

/** A score bound as typed: blank is none; anything else must be a number from 0 to 1. */
function scoreBound(text: string): { value: number | null; bad: boolean } {
  if (!text.trim()) return { value: null, bad: false }
  const value = Number(text)
  return Number.isFinite(value) && value >= 0 && value <= 1 ? { value, bad: false } : { value: null, bad: true }
}

function toFilters(dataset: DatasetInfo, form: FilterForm, scored: boolean): { filters: ExportFilters; problem: string | null } {
  const from = form.fromDay ? dayStartIso(form.fromDay) : undefined
  const to = form.toDay ? dayEndIso(form.toDay) : undefined
  if (from && to && from >= to) return { filters: {}, problem: 'The start day must be on or before the end day.' }
  if (!dataset.findingFilters) {
    return { filters: { status: form.caseStatus, priority: form.priority, from, to }, problem: null }
  }
  const min = scored ? scoreBound(form.minScore) : { value: null, bad: false }
  const max = scored ? scoreBound(form.maxScore) : { value: null, bad: false }
  if (min.bad || max.bad) return { filters: {}, problem: 'Scores are numbers from 0 to 1.' }
  if (min.value !== null && max.value !== null && min.value > max.value) {
    return { filters: {}, problem: 'The lowest score must be at or below the highest.' }
  }
  return {
    filters: {
      data_source: form.source,
      severity: form.severity,
      status: form.findingState,
      min_anomaly_score: min.value,
      max_anomaly_score: max.value,
      // the checkbox shows only where a source scores; hidden, it keeps every finding
      include_unscored: scored ? form.includeUnscored : true,
      from,
      to,
    },
    problem: null,
  }
}

export default function ExportsScreen() {
  const { hasPermission } = useAuth()
  const { capabilities, sources } = useSourceProfile()
  const { notify } = useToast()
  const datasets = useMemo(() => availableDatasets(hasPermission, capabilities), [hasPermission, capabilities])
  const [datasetId, setDatasetId] = useState<ExportDataset>('findings')
  const dataset = datasets.find((d) => d.id === datasetId) ?? datasets[0]
  const [form, setForm] = useState<FilterForm>(BLANK)
  const [bom, setBom] = useState(false)
  const set = <K extends keyof FilterForm>(key: K, value: FilterForm[K]) => setForm((f) => ({ ...f, [key]: value }))

  const scored = capabilities.anomaly_scores
  const { filters, problem } = toFilters(dataset, form, scored)
  // what the preview and copy pages were read for; a change makes them stale
  const queryKey = JSON.stringify([dataset.id, filters])

  const [preview, setPreview] = useState<{ key: string; page: ExportPreview } | null>(null)
  const [previewing, setPreviewing] = useState(false)
  const [previewError, setPreviewError] = useState<string | null>(null)

  useEffect(() => {
    if (!datasets.some((d) => d.id === datasetId)) setDatasetId('findings')
  }, [datasets, datasetId])

  const download = () => {
    if (problem) return
    downloadUrl(
      exportsApi.buildExportCsvUrl(dataset.id, filters, { bom }),
      `vigil-${dataset.id}-${new Date().toISOString().slice(0, 10)}.csv`,
    )
    notify('ok', `Downloading ${dataset.label.toLowerCase()} as CSV. The file streams every matching row.`)
  }

  const loadPreview = () => {
    if (problem) return
    setPreviewing(true)
    setPreviewError(null)
    const key = queryKey
    exportsApi
      .getExportPreview(dataset.id, filters, { rows: PREVIEW_ROWS, start: 0 })
      .then((res) => setPreview({ key, page: res.data }))
      .catch((e) => setPreviewError(errorText(e, 'The preview did not load.')))
      .finally(() => setPreviewing(false))
  }

  const sourceNames = useMemo(() => sources.map((s) => s.data_source).sort(), [sources])
  const stale = preview !== null && preview.key !== queryKey

  return (
    <div className="exports-page">
      <section className="exports-datasets" aria-label="Dataset">
        <div className="exports-cap">Dataset</div>
        <div className="exports-dataset-list" role="radiogroup" aria-label="Dataset to export">
          {datasets.map((d) => (
            <button
              key={d.id}
              type="button"
              role="radio"
              aria-checked={d.id === dataset.id}
              className={`exports-dataset${d.id === dataset.id ? ' on' : ''}`}
              onClick={() => setDatasetId(d.id)}
            >
              <b>{d.label}</b>
              <span>{d.description}</span>
            </button>
          ))}
        </div>
      </section>

      <section className="card card-sq exports-card" aria-label="Filters">
        <div className="card-h">
          <h3 className="text-[14.5px]">Filters</h3>
          <span className="flex-1" />
          <button type="button" className="btn ghost" onClick={() => setForm(BLANK)}>Clear</button>
        </div>
        <div className="card-b exports-filters">
          {dataset.findingFilters ? (
            <>
              <label className="exports-field">
                <span>Source</span>
                <select className="field-input" value={form.source} onChange={(e) => set('source', e.target.value)}>
                  <option value="">All sources</option>
                  {sourceNames.map((name) => <option key={name} value={name}>{name}</option>)}
                </select>
              </label>
              <label className="exports-field">
                <span>Severity</span>
                <select className="field-input" value={form.severity} onChange={(e) => set('severity', e.target.value)}>
                  <option value="">Any</option>
                  {SEVERITIES.map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
                </select>
              </label>
              <label className="exports-field">
                <span>State</span>
                <select className="field-input" value={form.findingState} onChange={(e) => set('findingState', e.target.value)}>
                  <option value="">Any</option>
                  {FINDING_STATES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                </select>
              </label>
              {scored && (
                <div className="exports-field exports-score" role="group" aria-label="Anomaly score">
                  <span>Anomaly score</span>
                  <div className="exports-score-row">
                    <input className="field-input" type="number" inputMode="decimal" min={0} max={1} step={0.01} placeholder="From 0" aria-label="Lowest anomaly score" value={form.minScore} onChange={(e) => set('minScore', e.target.value)} />
                    <span aria-hidden="true">–</span>
                    <input className="field-input" type="number" inputMode="decimal" min={0} max={1} step={0.01} placeholder="To 1" aria-label="Highest anomaly score" value={form.maxScore} onChange={(e) => set('maxScore', e.target.value)} />
                  </div>
                  <label className="exports-check">
                    <input type="checkbox" checked={form.includeUnscored} onChange={(e) => set('includeUnscored', e.target.checked)} />
                    <span>Include unscored findings</span>
                  </label>
                </div>
              )}
            </>
          ) : (
            <>
              <label className="exports-field">
                <span>Status</span>
                <select className="field-input" value={form.caseStatus} onChange={(e) => set('caseStatus', e.target.value)}>
                  <option value="">Any</option>
                  {CASE_STATUSES.map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
                </select>
              </label>
              <label className="exports-field">
                <span>Priority</span>
                <select className="field-input" value={form.priority} onChange={(e) => set('priority', e.target.value)}>
                  <option value="">Any</option>
                  {PRIORITIES.map((p) => <option key={p} value={p}>{p[0].toUpperCase() + p.slice(1)}</option>)}
                </select>
              </label>
            </>
          )}
          <label className="exports-field">
            <span>Created from</span>
            <input className="field-input" type="date" value={form.fromDay} max={form.toDay || undefined} onChange={(e) => set('fromDay', e.target.value)} />
          </label>
          <label className="exports-field">
            <span>Created to</span>
            <input className="field-input" type="date" value={form.toDay} min={form.fromDay || undefined} onChange={(e) => set('toDay', e.target.value)} />
          </label>
          {problem && <p className="field-hint err exports-problem" role="alert">{problem}</p>}
        </div>
        <div className="exports-actions">
          <button type="button" className="btn primary" onClick={download} disabled={!!problem}>
            <Icon name="download" /> Download CSV
          </button>
          <button type="button" className="btn ghost" onClick={loadPreview} disabled={!!problem || previewing}>
            <Icon name="eye" /> {previewing ? 'Loading preview…' : stale ? 'Refresh preview' : 'Preview table'}
          </button>
          <label className="exports-check">
            <input type="checkbox" checked={bom} onChange={(e) => setBom(e.target.checked)} />
            <span>Add a UTF-8 byte order mark (for older Excel)</span>
          </label>
          <span className="exports-note">Every matching row, streamed: no row limit. Scores keep every digit; times are UTC.</span>
        </div>
      </section>

      <section className="card card-sq exports-card" aria-label="Preview">
        <div className="card-h">
          <h3 className="text-[14.5px]">Preview</h3>
          <span className="flex-1" />
          {preview && !stale && (
            <span className="hint">
              {preview.page.returned === 0
                ? 'No rows match'
                : `First ${preview.page.returned.toLocaleString()} row${preview.page.returned === 1 ? '' : 's'}${preview.page.has_more ? ' · more in the file' : ' · all of them'}`}
            </span>
          )}
        </div>
        {previewError ? (
          <EmptyState compact error icon="alert" title="Couldn’t load the preview" body={previewError} primary={{ label: 'Retry', onClick: loadPreview, icon: 'refresh' }} />
        ) : !preview ? (
          <EmptyState compact icon="grid" title="No preview yet" body={`Preview shows the first ${PREVIEW_ROWS} rows the file will hold.`} primary={problem ? undefined : { label: 'Preview table', onClick: loadPreview, icon: 'eye' }} />
        ) : (
          <>
            {stale && (
              <div className="exports-stale" role="status">
                <Icon name="info" size={14} /> The filters changed since this preview.
                <button type="button" className="btn ghost" onClick={loadPreview} disabled={!!problem || previewing}>Refresh preview</button>
              </div>
            )}
            {preview.page.returned === 0 ? (
              <EmptyState compact icon="filter" title="No rows match these filters" body="Widen the dates or clear a filter." />
            ) : (
              <div className="exports-preview" tabIndex={0} role="region" aria-label={`${dataset.label} preview`}>
                <table className="tbl compact">
                  <thead>
                    <tr>{preview.page.columns.map((c) => <th key={c} scope="col">{c}</th>)}</tr>
                  </thead>
                  <tbody>
                    {preview.page.rows.map((row, r) => (
                      <tr key={r}>
                        {row.map((cell, c) => (
                          <td key={c} title={cell || undefined}>
                            <span className="exports-cell">{cell === '' ? <span className="muted">—</span> : cell}</span>
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </section>

      <CopyForExcelPanel dataset={dataset} filters={filters} queryKey={queryKey} blocked={!!problem} />
    </div>
  )
}
