import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { casesApi } from '../../services/api'
import { REOPEN_REASON_REQUIRED } from '../../shared/demoMode'
import { ReopenReasonField } from '../../shared/reopenReason'
import { caseClosed, caseConflicts, closedByLine, errorDetail, type CaseClosed } from './caseFormat'

/** The case page's Reopen, for "Reopen and save" under it, and how many reopens it has sent. */
export const CaseReopen = createContext<{ reopen: (reason: string, refusal: CaseClosed) => Promise<unknown>; reopens: number } | null>(null)

/** What a reopen after this refusal expects: the close it named, so a newer close or a reopen is caught. */
export const closeRefused = (refusal: CaseClosed) =>
  ({ status: 'closed', ...(refusal.closed_at ? { closed_at: refusal.closed_at } : {}) }) as const

/** A write the seal refused (#6968), kept until the person reopens or dismisses it. */
export interface Refused {
  refusal: CaseClosed
  /** The kept write, sent again once the reopen lands. */
  again?: () => void
}

/** The refusal kept with its way on, or null for any other failure. */
export function refusedBy(error: unknown, again?: () => void): Refused | null {
  const refusal = caseClosed(error)
  return refusal ? { refusal, again } : null
}

/** The one Reopen dialog: why, then Cancel or the reopen (#7003). */
export function ReopenPanel({ value, onChange, error, busy, label, onCancel, onSubmit, children }: {
  value: string
  onChange: (value: string) => void
  error?: string
  busy: boolean
  label: string
  onCancel: () => void
  onSubmit: () => void
  /** Shown between the reason and the buttons. */
  children?: ReactNode
}) {
  return (
    <div className="case-reopen-why">
      <ReopenReasonField value={value} onChange={onChange} error={error} autoFocus />
      {children}
      <div className="case-actions">
        <button type="button" className="btn ghost" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="button" className="btn" onClick={onSubmit} disabled={busy}>{label}</button>
      </div>
    </div>
  )
}

/** Who closed the case and when, with "Reopen and save". Nothing is sent until the person asks. */
export function ClosedRefusal({ refused, again = refused.again, send, onDismiss }: {
  refused: Refused
  /** The write as the form holds it now, so what was typed since the refusal is what is sent. */
  again?: () => void
  /** A PATCH edit's own save, carrying the reopen and the edit as one request; it shows its own failures. */
  send?: (reason: string) => Promise<unknown>
  onDismiss: () => void
}) {
  const page = useContext(CaseReopen)
  // Reopened from elsewhere on the page: this refusal no longer stands, and the form still holds the change.
  const [seenReopens] = useState(page?.reopens ?? 0)
  useEffect(() => {
    if ((page?.reopens ?? 0) > seenReopens) onDismiss()
  }, [page?.reopens, seenReopens, onDismiss])
  const [why, setWhy] = useState<string | null>(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const { refusal } = refused

  const submit = async () => {
    const reason = (why ?? '').trim()
    if (!reason) { setErr(REOPEN_REASON_REQUIRED); return }
    setBusy(true)
    setErr('')
    if (send) { await send(reason); setBusy(false); return }
    try {
      // Off the case page (the merge dialog's target) the same reopen.
      if (page) await page.reopen(reason, refusal)
      else await casesApi.update(refusal.case_id, { status: 'open', reason, expected: closeRefused(refusal) })
    } catch (e) {
      setErr(caseConflicts(e) ? 'The case changed after you looked, so it was not reopened. Your change is still here.' : errorDetail(e, 'Couldn’t reopen the case'))
      setBusy(false)
      return
    }
    setBusy(false)
    again?.()
  }

  return (
    <div role="alert" className="case-edit-conflicts case-closed-refusal">
      {refusal.merged_into ? (
        <p>
          <span className="case-closed-line">
            This case was merged into <Link className="mono text-accent-2 hover:underline" to={`/cases?case=${encodeURIComponent(refusal.merged_into)}`}>{refusal.merged_into}</Link>.
          </span> Your change was not saved. Add it there, or reopen this case to save it here.
        </p>
      ) : (
        <p>
          <span className="case-closed-line">{closedByLine(refusal)}.</span> Your change was not saved. Reopen the case to save it.
        </p>
      )}
      {refusal.merged_into && why !== null && (
        <p className="muted">Reopening this case leaves its alerts and work on {refusal.merged_into}.</p>
      )}
      {why === null ? (
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn" onClick={() => setWhy('')}>Reopen and save</button>
          <button type="button" className="btn ghost" onClick={onDismiss}>Dismiss</button>
        </div>
      ) : (
        <ReopenPanel
          value={why}
          onChange={(v) => { setWhy(v); setErr('') }}
          error={err}
          busy={busy}
          label="Reopen and save"
          onCancel={() => { setWhy(null); setErr('') }}
          onSubmit={() => void submit()}
        />
      )}
    </div>
  )
}
