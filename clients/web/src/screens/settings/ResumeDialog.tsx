// Resume after an emergency Stop (#7021): offers to start the runs it interrupted again,
// names those with no case, then says which started and which did not.
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { autonomyApi, type Interrupted, type ResumeResult } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { Popup } from '../../shared/ui'
import type { SectionProps } from './types'

const caseHref = (caseId: string) => `/cases?case=${encodeURIComponent(caseId)}`
const LEAVES_OFF = 'Automatic investigation stays off until you turn it on.'

export default function ResumeDialog({
  open,
  onClose,
  onResume,
  notify,
}: {
  open: boolean
  onClose: () => void
  onResume: (restartInterrupted: boolean, caseIds: string[]) => Promise<ResumeResult>
  notify: SectionProps['notify']
}) {
  const { hasPermission } = useAuth()
  // Starting a run is the same act as running an agent: without it, resume alone
  const mayStart = hasPermission('ai_chat.use')
  const [offer, setOffer] = useState<Interrupted | null>(null)
  const [unread, setUnread] = useState(false)
  const [restart, setRestart] = useState(true) // ticked by default (D27)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<ResumeResult | null>(null)

  useEffect(() => {
    if (!open) return
    setOffer(null)
    setUnread(false)
    setRestart(mayStart)
    setResult(null)
    autonomyApi.interrupted().then(({ data }) => setOffer(data), () => setUnread(true))
  }, [open, mayStart])

  const cases = offer?.cases ?? []
  const caseless = offer?.caseless ?? []
  const n = cases.length
  const close = () => !busy && onClose()

  const confirm = async () => {
    const restarting = mayStart && restart && n > 0
    setBusy(true)
    try {
      const data = await onResume(restarting, cases.map((c) => c.case_id))
      if (restarting) {
        setResult(data)
        const left = data.not_started?.length ?? 0
        notify(left ? 'info' : 'ok', `Resumed. ${data.started?.length ?? 0} started again${left ? `, ${left} not started` : ''}.`)
      } else {
        notify('ok', `Resumed. ${LEAVES_OFF}`)
        onClose()
      }
    } catch (err) {
      notify('err', errorText(err, 'Failed to resume.'))
    } finally {
      setBusy(false)
    }
  }

  if (result) {
    const started = result.started ?? []
    const left = result.not_started ?? []
    return (
      <Popup open={open} onClose={onClose} title="Resumed" width={520}>
        <div className="text-sm text-tx-2 leading-relaxed">
          <p>{LEAVES_OFF}</p>
          {started.length > 0 && (
            <>
              <h4 className="resume-head">Started again · {started.length}</h4>
              <ul className="resume-list">
                {started.map((r) => (
                  <li key={r.investigation_id ?? r.case_id}>
                    {r.case_id ? <Link to={caseHref(r.case_id)}>{r.title || r.case_id}</Link> : r.title}
                  </li>
                ))}
              </ul>
            </>
          )}
          {left.length > 0 && (
            <>
              <h4 className="resume-head">Not started · {left.length}</h4>
              <ul className="resume-list">
                {left.map((r, i) => (
                  <li key={r.case_id ?? i}>
                    {r.case_id && <Link to={caseHref(r.case_id)}>{r.title || r.case_id}</Link>}
                    <span className="text-tx-3">{r.case_id ? ': ' : ''}{r.reason}</span>
                  </li>
                ))}
              </ul>
              <p className="text-xs text-tx-3 mt-2">An open case not started stays in Needs you, with Run investigation again.</p>
            </>
          )}
        </div>
        <div className="flex justify-end gap-2.5 mt-5">
          <button className="btn primary" onClick={onClose}>Close</button>
        </div>
      </Popup>
    )
  }

  return (
    <Popup open={open} onClose={close} title="Resume autonomy?" width={520}>
      <div className="text-sm text-tx-2 leading-relaxed">
        <p>Tools act on their own again as they did before the Stop, minus anything lowered since. Held actions stay held. {LEAVES_OFF}</p>
        {!offer && !unread && <p className="text-xs text-tx-3 mt-3">Reading the runs the Stop interrupted…</p>}
        {unread && <p className="text-xs text-tx-3 mt-3">The runs the Stop interrupted could not be read. Each still waits in Needs you.</p>}
        {n > 0 && (
          <>
            <label className="resume-offer">
              <input type="checkbox" checked={mayStart && restart} onChange={(e) => setRestart(e.target.checked)} disabled={busy || !mayStart} />
              <span>
                Start the {n === 1 ? 'interrupted run' : `${n} interrupted runs`} again, as whoever started {n === 1 ? 'it' : 'them'}, while automatic investigation stays off
              </span>
            </label>
            <ul className="resume-list">
              {cases.map((c) => (
                <li key={c.case_id}>
                  <span className="font-mono text-xs">{c.case_id}</span> {c.title !== c.case_id && c.title}
                </li>
              ))}
            </ul>
            {!mayStart && <p className="text-xs text-tx-3 mt-2">Starting them again needs permission to run agents.</p>}
            {(!restart || !mayStart) && <p className="text-xs text-tx-3 mt-2">They stay in Needs you, each with Run investigation again.</p>}
          </>
        )}
        {caseless.length > 0 && (
          <>
            <h4 className="resume-head">Interrupted with no case · not started again</h4>
            <ul className="resume-list">
              {caseless.map((r) => (
                <li key={r.run_id}>
                  <Link to={`/workflows?run=${encodeURIComponent(r.run_id)}`}>{r.name || r.run_id}</Link>
                </li>
              ))}
            </ul>
          </>
        )}
        {offer && n === 0 && caseless.length === 0 && (
          <p className="text-xs text-tx-3 mt-3">No run the Stop interrupted is waiting to be started again.</p>
        )}
      </div>
      <div className="flex justify-end gap-2.5 mt-5">
        <button className="btn ghost" onClick={close} disabled={busy}>Cancel</button>
        <button className="btn primary" onClick={confirm} disabled={busy || (!offer && !unread)}>
          {busy ? 'Working…' : mayStart && restart && n > 0 ? `Resume · start ${n} again` : 'Resume'}
        </button>
      </div>
    </Popup>
  )
}
