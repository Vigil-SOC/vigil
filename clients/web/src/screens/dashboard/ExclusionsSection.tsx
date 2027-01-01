import { useEffect, useMemo, useState, type FormEvent, type KeyboardEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { exclusionsApi, type Exclusion } from '../../services/api'
import {
  EXCLUSION_ENTITY_TYPES,
  MAX_EXCLUSION_ENTITY_KEYS,
  canonicalCompareKey,
  dedupeEntityKeys,
  formatExclusionLabel,
  parseEntityInput,
  splitEntityKey,
  todayUtcYmd,
  validateExclusionKeys,
  type ExclusionEntityType,
} from '../../data/exclusionEntities'
import { apiError, useExclusions } from './useExclusions'
import { ExclusionPreviewBox, useExclusionPreview } from './ExclusionPreviewBox'
import { Icon } from '../../shared/icons'
import { UtcTime } from '../../shared/UtcTime'
import { localWhen, parseUtc, utcDay } from '../../shared/utc'
import { useToast } from '../../shell/toast'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'

const ORIGIN_LABEL: Record<string, string> = {
  ad_hoc: 'Added here',
  finding: 'From finding',
  case: 'From case',
  run: 'From run',
}

const MAX_CHIPS_IN_ROW = 3

function UtcDate({ iso }: { iso?: string | null }) {
  const t = parseUtc(iso)
  const label = utcDay(iso)
  if (!t || !label) return <span>—</span>
  return (
    <time dateTime={t.toISOString()} title={`Your time: ${localWhen(iso)}`}>
      {label}
    </time>
  )
}

function EntityKeyChip({ entityKey }: { entityKey: string }) {
  const { type, value } = splitEntityKey(entityKey)
  return (
    <span className="chip mono excl-row-chip">
      <span className="excl-key-text">
        {type && <span className="excl-key-type">{type}:</span>}
        {value}
      </span>
    </span>
  )
}

function ExclusionKeysCell({ row }: { row: Exclusion }) {
  const [expanded, setExpanded] = useState(false)
  if (row.ip) return <span className="mono">{row.ip}</span>
  const keys = row.entity_keys ?? []
  const shown = expanded || keys.length <= MAX_CHIPS_IN_ROW ? keys : keys.slice(0, MAX_CHIPS_IN_ROW)
  const hiddenCount = keys.length - shown.length
  return (
    <div className="excl-cell-chips">
      {shown.map((k) => <EntityKeyChip key={k} entityKey={k} />)}
      {hiddenCount > 0 && (
        <button
          type="button"
          className="excl-more-btn mono"
          onClick={() => setExpanded(true)}
        >
          +{hiddenCount}
        </button>
      )}
      {expanded && keys.length > MAX_CHIPS_IN_ROW && (
        <button
          type="button"
          className="excl-more-btn"
          onClick={() => setExpanded(false)}
        >
          less
        </button>
      )}
    </div>
  )
}

/**
 * The exclusion list, below the findings queue. Collapsed by default: it is the
 * record of what the queue is hiding, not something an analyst works from.
 */
export default function ExclusionsSection({
  refreshKey,
  onChanged,
  onShowExcluded,
}: {
  /** bump to re-read after an exclusion made elsewhere (the finding popup) */
  refreshKey: number
  /** the queue and KPIs need re-reading after any change here */
  onChanged: () => void
  /** switch the queue to the excluded findings */
  onShowExcluded: () => void
}) {
  const { notify } = useToast()
  const { can, refreshUser } = useAuth()
  const mayAdd = can('post /api/exclusions')
  const mayRemove = can('post /api/exclusions/{exclusion_id}/remove')
  // A refusal re-reads permissions so the control goes; the typed inputs stay.
  const failText = (err: unknown, refused: string, fallback: string) => {
    if (refusalOf(err) !== 'permission') return apiError(err, fallback)
    void refreshUser()
    return refused
  }
  const [params] = useSearchParams()
  const exclude = params.get('exclude') ?? ''
  const reportId = params.get('report') ?? ''
  const runId = params.get('run') ?? ''
  const presetReason = reportId
    ? `Day 1 Report ${reportId}${runId ? `, run ${runId}` : ''}`
    : ''
  const [open, setOpen] = useState(exclude.length > 0)
  const { rows, hiddenTotal: hidden, phase, error, refused, reload, history, setHistory } = useExclusions(refreshKey)

  const [entityType, setEntityType] = useState<ExclusionEntityType>('ip')
  const [draft, setDraft] = useState(exclude)
  const [chips, setChips] = useState<string[]>([])
  const [reason, setReason] = useState(presetReason)
  const [expiresAt, setExpiresAt] = useState('')
  const [draftError, setDraftError] = useState<string | null>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)

  useEffect(() => {
    if (!exclude) return
    setOpen(true)
    setEntityType('ip')
    setDraft(exclude)
    setChips([])
    setDraftError(null)
    if (presetReason) setReason(presetReason)
  }, [exclude, presetReason])

  const parsedDraft = useMemo(() => parseEntityInput(entityType, draft), [entityType, draft])
  const effectiveKeys = useMemo(() => {
    if (parsedDraft?.valid) return dedupeEntityKeys([...chips, parsedDraft.key])
    return chips
  }, [chips, parsedDraft])

  const validation = useMemo(() => validateExclusionKeys(effectiveKeys), [effectiveKeys])
  const active = rows.filter((r) => r.active)
  const selectedTypeMeta = EXCLUSION_ENTITY_TYPES.find((t) => t.value === entityType) ?? EXCLUSION_ENTITY_TYPES[0]
  const draftInvalid = Boolean(parsedDraft && !parsedDraft.valid)

  const preview = useExclusionPreview(
    effectiveKeys,
    open && mayAdd && validation.valid && !draftInvalid,
  )

  const canAdd = validation.valid && !draftInvalid && reason.trim().length > 0 && busy === null

  const commitDraft = () => {
    if (!parsedDraft) return false
    if (!parsedDraft.valid) {
      setDraftError(parsedDraft.error ?? 'Invalid entity key.')
      return false
    }
    const norm = canonicalCompareKey(parsedDraft.key)
    if (chips.some((k) => canonicalCompareKey(k) === norm)) {
      setDraft('')
      setDraftError(null)
      return true
    }
    if (chips.length >= MAX_EXCLUSION_ENTITY_KEYS) {
      setDraftError(`An exclusion may name at most ${MAX_EXCLUSION_ENTITY_KEYS} distinct entity keys.`)
      return false
    }
    setChips((prev) => [...prev, parsedDraft.key])
    setDraft('')
    setDraftError(null)
    setFormError(null)
    return true
  }

  const removeChip = (key: string) => {
    const norm = canonicalCompareKey(key)
    setChips((prev) => prev.filter((k) => canonicalCompareKey(k) !== norm))
    setFormError(null)
  }

  const onDraftKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key !== 'Enter') return
    // Keep Enter inside the entity box to add a chip when composing a multi-entity set
    // or when the reason isn't filled in yet; otherwise let the form submit a quick single IP.
    const buildingMulti =
      chips.length > 0 || (parsedDraft !== null && parsedDraft.type !== 'ip') || !reason.trim()
    if (buildingMulti && draft.trim()) {
      e.preventDefault()
      commitDraft()
    }
  }

  const add = (e: FormEvent) => {
    e.preventDefault()
    if (!canAdd) return
    setBusy('add')
    setFormError(null)
    exclusionsApi
      .create({
        entity_keys: effectiveKeys,
        reason: reason.trim(),
        origin: 'ad_hoc',
        ...(expiresAt ? { expires_at: expiresAt } : {}),
      })
      .then((res) => {
        notify('ok', `Excluded ${formatExclusionLabel(res.data)}. Matching findings are hidden from the queue.`)
        setChips([])
        setDraft('')
        setReason('')
        setExpiresAt('')
        setDraftError(null)
        reload()
        onChanged()
      })
      .catch((err) => setFormError(failText(err, 'Your role can no longer add exclusions.', 'Could not add the exclusion')))
      .finally(() => setBusy(null))
  }

  const restore = (row: Exclusion) => {
    setBusy(row.exclusion_id)
    exclusionsApi
      .remove(row.exclusion_id)
      .then(() => {
        const n = row.hidden_findings ?? 0
        notify('ok', `${formatExclusionLabel(row)} is back in the queue${n ? ` (${n} finding${n === 1 ? '' : 's'})` : ''}.`)
        reload()
        onChanged()
      })
      .catch((err) => notify('err', failText(err, 'Your role can no longer remove exclusions.', 'Could not remove the exclusion')))
      .finally(() => setBusy(null))
  }

  return (
    <section className="exclusions" aria-labelledby="exclusions-heading">
      <button
        className="exclusions-toggle"
        aria-expanded={open}
        aria-controls="exclusions-body"
        onClick={() => setOpen((o) => !o)}
      >
        <Icon name={open ? 'chevD' : 'chevR'} size={14} />
        <span id="exclusions-heading" className="exclusions-title">Exclusions</span>
        <span className="exclusions-count">{phase === 'ready' ? active.length : '·'}</span>
        {phase === 'ready' && active.length > 0 && (
          <span className="exclusions-sub">
            hiding {hidden} finding{hidden === 1 ? '' : 's'} from the queue · still ingested and stored
          </span>
        )}
      </button>

      {open && (
        <div id="exclusions-body" className="exclusions-body">
          <p className="exclusions-help">
            Exclusions apply org-wide for a single IP address or a combination of 2–{MAX_EXCLUSION_ENTITY_KEYS} entities.
            Matching findings are hidden from every analyst&rsquo;s queue and KPIs. Nothing about the
            findings changes: removing or ending an exclusion brings them back as they were.
          </p>

          {mayAdd && (
            <>
              <form className="exclusions-form" onSubmit={add}>
                <div className="exclusions-form-row">
                  <select
                    className="exclusions-type-select"
                    aria-label="Entity type"
                    value={entityType}
                    onChange={(e) => {
                      setEntityType(e.target.value as ExclusionEntityType)
                      setDraftError(null)
                    }}
                  >
                    {EXCLUSION_ENTITY_TYPES.map((t) => (
                      <option key={t.value} value={t.value}>{t.label}</option>
                    ))}
                  </select>
                  <input
                    className="field-input mono exclusions-entity-input"
                    aria-label="Entity value or type:value"
                    placeholder={entityType === 'ip' ? 'IP address (203.0.113.9) or type:value' : `${selectedTypeMeta.placeholder} or type:value`}
                    value={draft}
                    onChange={(e) => {
                      setDraft(e.target.value)
                      setDraftError(null)
                      setFormError(null)
                    }}
                    onKeyDown={onDraftKeyDown}
                    aria-invalid={draftInvalid}
                  />
                  <button
                    className="btn ghost"
                    type="button"
                    disabled={!draft.trim() || draftInvalid || chips.length >= MAX_EXCLUSION_ENTITY_KEYS}
                    onClick={commitDraft}
                  >
                    <Icon name="plus" size={14} /> Add
                  </button>
                </div>

                {chips.length > 0 && (
                  <div className="excl-chips" aria-label="Selected entities">
                    {chips.map((key) => {
                      const { type, value } = splitEntityKey(key)
                      return (
                        <span key={key} className="chip mono excl-chip">
                          <span className="excl-key-text">
                            {type && <span className="excl-key-type">{type}:</span>}
                            {value}
                          </span>
                          <button
                            type="button"
                            className="excl-chip-x"
                            aria-label={`Remove ${key}`}
                            onClick={() => removeChip(key)}
                          >
                            <Icon name="close" size={12} />
                          </button>
                        </span>
                      )
                    })}
                  </div>
                )}

                <div className="exclusions-form-row">
                  <input
                    className="field-input exclusions-reason"
                    aria-label="Reason for excluding"
                    placeholder="Why (e.g. known scanner, scheduled backup job)"
                    value={reason}
                    maxLength={2000}
                    onChange={(e) => setReason(e.target.value)}
                  />
                  <label className="exclusions-date-wrap">
                    <span className="muted">End date (UTC)</span>
                    <input
                      className="field-input exclusions-date"
                      type="date"
                      aria-label="End date (UTC, optional)"
                      min={todayUtcYmd()}
                      value={expiresAt}
                      onChange={(e) => setExpiresAt(e.target.value)}
                    />
                  </label>
                  <button className="btn primary" type="submit" disabled={!canAdd}>
                    <Icon name="plus" /> {busy === 'add' ? 'Adding…' : 'Exclude'}
                  </button>
                </div>
              </form>

              {(draftError || (draftInvalid && parsedDraft?.error)) && (
                <div className="field-hint err">{draftError ?? parsedDraft?.error}</div>
              )}
              {!draftInvalid && !validation.valid && validation.kind !== 'empty' && (
                <div className={`field-hint${validation.kind === 'single_non_ip' ? '' : ' err'}`}>
                  {validation.message}
                </div>
              )}
              <ExclusionPreviewBox preview={preview} />
            </>
          )}
          {formError && <div className="field-hint err" role="alert">{formError}</div>}

          <div className="exclusions-bar">
            <label className="exclusions-history">
              <input type="checkbox" checked={history} onChange={(e) => setHistory(e.target.checked)} />
              Show removed
            </label>
            <span className="flex-1" />
            {active.length > 0 && (
              <button className="btn ghost" onClick={onShowExcluded}>
                <Icon name="filter" /> Show excluded findings
              </button>
            )}
          </div>

          {phase === 'error' && refused && <div className="muted">Exclusions not shown: your role can’t read them.</div>}
          {phase === 'error' && !refused && (
            <div className="muted">
              Couldn’t load exclusions: {error}{' '}
              <button className="btn ghost" onClick={reload}>Retry</button>
            </div>
          )}
          {phase === 'ready' && rows.length === 0 && (
            <div className="muted exclusions-empty">
              No exclusions yet.{mayAdd ? ' Add a single IP or entity combination above, or from a finding.' : ''}
            </div>
          )}
          {rows.length > 0 && (
            <div className="table-wrap">
              <table className="tbl exclusions-tbl">
                <thead>
                  <tr>
                    <th>Exclusion</th>
                    <th>Reason</th>
                    <th>Status / Ends (UTC)</th>
                    <th>Hidden</th>
                    <th>Excluded by (UTC)</th>
                    <th>Origin</th>
                    {mayRemove && <th aria-label="Actions" />}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr
                      key={r.exclusion_id}
                      className={r.active ? '' : r.expired ? 'exclusions-ended' : 'exclusions-removed'}
                    >
                      <td><ExclusionKeysCell row={r} /></td>
                      <td className="exclusions-reason-cell">
                        {r.reason}
                        {r.removal_reason && (
                          <div className="muted">Removal reason: {r.removal_reason}</div>
                        )}
                      </td>
                      <td className="exclusions-status-cell">
                        {r.removed_at ? (
                          <span className="muted">
                            Removed <UtcTime at={r.removed_at} /> by {r.removed_by}
                          </span>
                        ) : r.expired ? (
                          <span className="exclusions-ended-cell">
                            <span className="tag exclusions-ended-tag">Ended</span>{' '}
                            <UtcDate iso={r.expires_at} />
                          </span>
                        ) : r.expires_at ? (
                          <span>Ends <UtcDate iso={r.expires_at} /></span>
                        ) : (
                          <span className="muted">No end date</span>
                        )}
                      </td>
                      <td className="mono">{r.active ? r.hidden_findings ?? 0 : '—'}</td>
                      <td>
                        {r.created_by}
                        <div className="muted"><UtcTime at={r.created_at} /></div>
                      </td>
                      <td>
                        {ORIGIN_LABEL[r.origin] ?? r.origin}
                        {r.origin_ref && <div className="mono muted">{r.origin_ref}</div>}
                      </td>
                      {mayRemove && (
                        <td className="exclusions-actions">
                          {r.active ? (
                            <button
                              className="btn ghost"
                              disabled={busy !== null}
                              title="Stop excluding this entry; matching findings return to the queue"
                              onClick={() => restore(r)}
                            >
                              {busy === r.exclusion_id ? 'Restoring…' : 'Restore'}
                            </button>
                          ) : (
                            <span className="muted">{r.expired ? 'ended' : 'removed'}</span>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  )
}
