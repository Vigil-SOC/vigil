import { useEffect, useMemo, useRef, useState } from 'react'
import { casesApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { Popup } from '../../shared/ui'
import { wordDisplay } from './caseFold'
import { errorDetail } from './caseFormat'
import {
  ClosureFields,
  closurePayload,
  closureProblem,
  type ClosureCategory,
  type ClosureChoice,
} from './ClosureFields'

type PreviewItem = Schema<'BulkClosePreviewItem'>
type BulkCloseResult = Schema<'BulkCloseResponse'>

const SHOWN_DISPOSITIONS = new Set(['malicious', 'suspicious', 'blocked_attempt', 'needs_review'])
const ATTACK_CLOSE_OUTCOMES = new Set<string>(['attack_confirmed', 'attack_blocked'])

function resultHeadline(result: BulkCloseResult): string {
  const c = result.closed.length
  const s = result.skipped.length
  const closedText = `Closed ${c} ${c === 1 ? 'case' : 'cases'}.`
  if (s === 0) return closedText
  return `${closedText} ${s} ${s === 1 ? 'case was' : 'cases were'} not closed.`
}

function CaseBadge({ tone, children }: { tone: 'neutral' | 'warn' | 'bad' | 'good' | 'info'; children: string }) {
  return <span className={`bulk-close-badge tone-${tone}`}>{children}</span>
}

export function BulkCloseDialog({
  open,
  caseIds,
  onClose,
  onCompleted,
}: {
  open: boolean
  caseIds: string[]
  onClose: () => void
  onCompleted: (closedIds: string[]) => void
}) {
  const [loading, setLoading] = useState(false)
  const [loadErr, setLoadErr] = useState('')
  const [openedIds, setOpenedIds] = useState<string[]>([])
  const [items, setItems] = useState<PreviewItem[] | null>(null)
  const [category, setCategory] = useState<ClosureChoice>('')
  const [reason, setReason] = useState('')
  const [cause, setCause] = useState('')
  const [confirmFlagged, setConfirmFlagged] = useState(false)
  const [busy, setBusy] = useState(false)
  const [submitErr, setSubmitErr] = useState('')
  const [result, setResult] = useState<BulkCloseResult | null>(null)
  const doneRef = useRef<HTMLButtonElement>(null)
  const caseIdsRef = useRef<string[]>(caseIds)
  caseIdsRef.current = caseIds

  useEffect(() => {
    if (!open) return
    const ids = [...caseIdsRef.current]
    setOpenedIds(ids)
    setCategory('')
    setReason('')
    setCause('')
    setConfirmFlagged(false)
    setBusy(false)
    setSubmitErr('')
    setResult(null)
    setLoadErr('')
    setItems(null)
    if (!ids.length) return
    let cancelled = false
    setLoading(true)
    casesApi
      .bulkClosePreview({ case_ids: ids })
      .then(({ data }) => {
        if (!cancelled) setItems(data.cases ?? [])
      })
      .catch((e) => {
        if (!cancelled) setLoadErr(errorDetail(e, 'Couldn’t inspect the selected cases.'))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [open])

  useEffect(() => {
    if (result) doneRef.current?.focus()
  }, [result])

  const isAttackOutcome = ATTACK_CLOSE_OUTCOMES.has(category)
  const flaggedClosable = useMemo(
    () => (items ?? []).filter((c) => c.closable && c.needs_confirmation),
    [items],
  )
  const showConfirmCallout = flaggedClosable.length > 0 && !isAttackOutcome
  const problem = category ? closureProblem(category, reason) : null
  const canSubmit = !busy && !loading && items !== null && Boolean(category) && !problem

  const submit = async () => {
    if (!canSubmit || !category || !items) return
    setBusy(true)
    setSubmitErr('')
    const snapshots: Record<string, string> = {}
    for (const item of items) {
      if (item.snapshot) snapshots[item.case_id] = item.snapshot
    }
    try {
      const { data } = await casesApi.bulkClose({
        case_ids: items.map((i) => i.case_id),
        ...closurePayload(category as ClosureCategory, reason, cause),
        reason: reason.trim() || undefined,
        snapshots,
        confirmed_case_ids: confirmFlagged ? flaggedClosable.map((c) => c.case_id) : [],
      })
      setResult(data)
      onCompleted((data.closed ?? []).map((c) => c.case_id))
    } catch (e) {
      setSubmitErr(errorDetail(e, 'Couldn’t close the selected cases.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Popup
      open={open}
      onClose={() => {
        if (!busy) onClose()
      }}
      title={result ? 'Bulk close result' : `Close ${openedIds.length} selected ${openedIds.length === 1 ? 'case' : 'cases'}`}
      width={640}
      dismissible={!busy}
    >
      {result ? (
        <div className="bulk-close-result">
          <div className="bulk-close-summary" role="status" aria-live="polite">
            {resultHeadline(result)}
          </div>
          {result.closed.length > 0 && (
            <div className="bulk-close-group">
              <span className="bulk-close-label">Closed ({result.closed.length})</span>
              <ul className="bulk-close-list">
                {result.closed.map((c) => (
                  <li key={c.case_id} className="bulk-close-row">
                    <div className="bulk-close-row-head">
                      <span className="mono bulk-close-id">{c.case_id}</span>
                      {c.title && <span className="bulk-close-title">{c.title}</span>}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {result.skipped.length > 0 && (
            <div className="bulk-close-group">
              <span className="bulk-close-label">Not closed ({result.skipped.length})</span>
              <ul className="bulk-close-list">
                {result.skipped.map((c) => (
                  <li key={c.case_id} className="bulk-close-row is-skipped">
                    <div className="bulk-close-row-head">
                      <span className="mono bulk-close-id">{c.case_id}</span>
                      {c.title && <span className="bulk-close-title">{c.title}</span>}
                    </div>
                    <p className="bulk-close-note">{c.reason}</p>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className="flex justify-end gap-2.5">
            <button ref={doneRef} type="button" className="btn primary" onClick={onClose}>
              Done
            </button>
          </div>
        </div>
      ) : (
        <div className="bulk-close-body">
          <div className="bulk-close-group">
            <span className="bulk-close-label">Selected cases ({items ? items.length : openedIds.length})</span>
            {loading && (
              <p className="bulk-close-note" role="status" aria-live="polite">
                Checking selected cases…
              </p>
            )}
            {loadErr && (
              <div role="alert" className="bulk-close-error">
                {loadErr}
              </div>
            )}
            {items && items.length > 0 && (
              <ul className="bulk-close-list">
                {items.map((item) => {
                  const holding = item.holding ?? []
                  const reasons = item.confirmation_reasons ?? []
                  const disp = item.run_disposition ?? ''
                  const showDisp = SHOWN_DISPOSITIONS.has(disp)
                  const unread = item.unread_alerts ?? 0
                  return (
                    <li
                      key={item.case_id}
                      className={`bulk-close-row${item.closable ? '' : ' is-held'}`}
                    >
                      <div className="bulk-close-row-head">
                        <span className="mono bulk-close-id">{item.case_id}</span>
                        {item.title && <span className="bulk-close-title">{item.title}</span>}
                      </div>
                      <div className="bulk-close-badges">
                        {!item.available && <CaseBadge tone="neutral">Unavailable</CaseBadge>}
                        {item.available && item.already_closed && <CaseBadge tone="neutral">Already closed</CaseBadge>}
                        {item.available && item.open_challenge && <CaseBadge tone="warn">Open challenge</CaseBadge>}
                        {item.available && holding.length > 0 && <CaseBadge tone="bad">Held open</CaseBadge>}
                        {item.available && item.closable && (
                          item.needs_confirmation && !isAttackOutcome
                            ? <CaseBadge tone="warn">Needs confirmation</CaseBadge>
                            : <CaseBadge tone="good">Ready</CaseBadge>
                        )}
                        {unread > 0 && (
                          <CaseBadge tone="info">
                            {`${unread} unread ${unread === 1 ? 'alert' : 'alerts'}`}
                          </CaseBadge>
                        )}
                        {showDisp && (
                          <CaseBadge tone={disp === 'malicious' || disp === 'suspicious' ? 'bad' : 'info'}>
                            {`Run: ${wordDisplay(disp)}`}
                          </CaseBadge>
                        )}
                        {reasons.map((r) => (
                          <CaseBadge key={r} tone="warn">{r}</CaseBadge>
                        ))}
                      </div>
                      {!item.available && item.unavailable_reason && (
                        <p className="bulk-close-note">{item.unavailable_reason}</p>
                      )}
                      {item.available && item.already_closed && (
                        <p className="bulk-close-note">Already closed; existing outcome and reason will stay unchanged.</p>
                      )}
                      {item.available && item.open_challenge && (
                        <p className="bulk-close-note">Has an open agent challenge; answer it on the case.</p>
                      )}
                      {holding.length > 0 && (
                        <p className="bulk-close-note">
                          Held open (close from the case itself): {holding.map((h) => h.reason).filter(Boolean).join('; ')}
                        </p>
                      )}
                    </li>
                  )
                })}
              </ul>
            )}
          </div>

          <ClosureFields
            category={category}
            reason={reason}
            cause={cause}
            onCategory={setCategory}
            onReason={(v) => {
              setReason(v)
              setSubmitErr('')
            }}
            onCause={setCause}
          />
          {problem && (
            <p className="bulk-close-note">
              {problem}
            </p>
          )}

          {showConfirmCallout && (
            <div className="bulk-close-callout" role="group" aria-label="Confirmation required for flagged cases">
              <p className="bulk-close-callout-title">
                {flaggedClosable.length === 1
                  ? '1 selected case is flagged as malicious, suspicious, or an active attack:'
                  : `${flaggedClosable.length} selected cases are flagged as malicious, suspicious, or active attacks:`}
              </p>
              <ul className="bulk-close-callout-list">
                {flaggedClosable.map((c) => (
                  <li key={c.case_id}>
                    <span className="mono">{c.case_id}</span>
                    {c.title ? ` — ${c.title}` : ''}: {(c.confirmation_reasons ?? []).join('; ')}
                  </li>
                ))}
              </ul>
              <label className="bulk-close-confirm">
                <input
                  type="checkbox"
                  checked={confirmFlagged}
                  onChange={(e) => setConfirmFlagged(e.target.checked)}
                />
                <span>
                  {flaggedClosable.length === 1
                    ? 'Include this 1 case in this close'
                    : `Include these ${flaggedClosable.length} cases in this close`}
                </span>
              </label>
              {!confirmFlagged && (
                <p className="bulk-close-note">
                  Leave unchecked to close only the other ready cases and keep the flagged{' '}
                  {flaggedClosable.length === 1 ? 'case' : 'cases'} open.
                </p>
              )}
            </div>
          )}

          {submitErr && (
            <div role="alert" className="bulk-close-error">
              {submitErr}
            </div>
          )}

          <div className="flex justify-end gap-2.5">
            <button type="button" className="btn ghost" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button type="button" className="btn primary" onClick={() => void submit()} disabled={!canSubmit}>
              {busy ? 'Closing…' : 'Close selected'}
            </button>
          </div>
        </div>
      )}
    </Popup>
  )
}
