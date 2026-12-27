import { useState, type ReactNode } from 'react'
import { ReopenPanel } from '../screens/cases/ClosedRefusal'
import { REOPEN_REASON_REQUIRED } from './demoMode'

/** Answering an item whose case is closed (#7353): one reason, asked with the console's reopen panel, is both the
 *  reopen's and the answer's. `cases`: where the action is, the person picking when it is on several, all closed. */
export function ReopenAnswer({ cases, label, busy, error, onCancel, onSubmit, children }: {
  cases: string[]
  label: string
  busy: boolean
  error?: string
  onCancel: () => void
  onSubmit: (reason: string, caseId: string) => void
  /** Shown between the reason and the buttons. */
  children?: ReactNode
}) {
  const [why, setWhy] = useState('')
  const [pick, setPick] = useState(cases[0] ?? '')
  const [err, setErr] = useState('')
  const several = cases.length > 1
  // `cases` can change after a refusal: never submit a pick that is no longer among them
  const chosen = cases.includes(pick) ? pick : cases[0] ?? ''
  return (
    <ReopenPanel
      value={why}
      onChange={(value) => { setWhy(value); setErr('') }}
      error={err || error}
      busy={busy}
      label={label}
      onCancel={onCancel}
      onSubmit={() => (why.trim() ? onSubmit(why.trim(), several ? chosen : '') : setErr(REOPEN_REASON_REQUIRED))}
    >
      {several && (
        <label className="mt-2 flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
          Which case to reopen
          <select className="field-input normal-case tracking-normal font-normal" value={chosen} disabled={busy} onChange={(event) => setPick(event.target.value)}>
            {cases.map((id) => <option key={id} value={id}>{id}</option>)}
          </select>
        </label>
      )}
      {children}
    </ReopenPanel>
  )
}
