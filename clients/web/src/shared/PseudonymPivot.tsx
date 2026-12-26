import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../contexts/AuthContext'
import { pivotApi, type EntityPivot } from '../services/api'
import { ENTITIES_CLEAR } from '../shell/landing'
import FindingPopup from '../screens/dashboard/FindingPopup'
import { errorText } from './errorText'
import { Popup } from './ui'
import './kit.css'

// A pseudonym the server wrote for a role that hides identities: `HOST-LGGCQUFJ (laptop computer)`.
const PSEUDONYM = /\b(?:USER|HOST|IP|EMAIL)-[A-Z2-7]{8}\b/
/** Whether this person reads pseudonyms and may ask where one shows up. */
function usePivot(): boolean {
  const { hasPermission, can } = useAuth()
  return !hasPermission(ENTITIES_CLEAR) && can('get /api/pivot/entity')
}

type Phase = 'loading' | 'ready' | 'error'

function PivotList({ pseudonym, record, onClose }: { pseudonym: string; record: { caseId: string } | { findingId: string }; onClose: () => void }) {
  const [data, setData] = useState<EntityPivot | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState('')
  const [viewing, setViewing] = useState<string | null>(null)
  const key = JSON.stringify(record)
  useEffect(() => {
    let live = true
    setPhase('loading')
    pivotApi.entity(pseudonym, JSON.parse(key)).then(
      (res) => { if (live) { setData(res.data); setPhase('ready') } },
      (e) => { if (live) { setError(errorText(e, 'Could not read this')); setPhase('error') } },
    )
    return () => { live = false }
  }, [pseudonym, key])

  if (phase === 'loading') return <div className="muted flex items-center gap-2" aria-live="polite"><span className="spin" aria-hidden="true" /><span>Looking…</span></div>
  if (phase === 'error' || !data) return <div className="field-hint err" role="alert">{error}</div>
  if (!data.cases.length && !data.findings.length) {
    return <div className="muted">Nothing else you can read holds this. It may be on a case you can’t read, or the pseudonym is not one of this record’s.</div>
  }
  return (
    <div className="pivot-lists">
      {data.cases.length > 0 && (
        <section>
          <h4>Other cases</h4>
          <ul className="pivot-rows">
            {data.cases.map((c) => (
              <li key={c.case_id}>
                <Link to={`/cases?case=${encodeURIComponent(c.case_id)}`} onClick={onClose}>{c.title}</Link>
                <span className="muted mono">{c.case_id} · {c.status} · {c.priority}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {data.findings.length > 0 && (
        <section>
          <h4>Other findings</h4>
          <ul className="pivot-rows">
            {data.findings.map((f) => (
              <li key={f.finding_id}>
                <button type="button" className="pivot-open" onClick={() => setViewing(f.finding_id)}>{f.title || f.finding_id}</button>
                <span className="muted mono">{f.finding_id}{f.severity ? ` · ${f.severity}` : ''}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {data.has_more && <p className="muted pivot-more">More hold it than are listed here.</p>}
      {viewing && <FindingPopup id={viewing} onClose={() => setViewing(null)} />}
    </div>
  )
}

/**
 * A pseudonym that opens the other cases and findings holding the entity it stands for, for a person
 * who reads pseudonyms (#7127). The server resolves it against the one record it was seen in.
 * Anything else reads as plain text.
 */
export function Pseudonym({ value, caseId, findingId, className }: { value: string; caseId?: string; findingId?: string; className?: string }) {
  const pivot = usePivot()
  const [open, setOpen] = useState(false)
  if (!pivot || !PSEUDONYM.test(value) || !(caseId || findingId)) return <span className={className}>{value}</span>
  const record = caseId ? { caseId } : { findingId: findingId! }
  // The dialog is a child in React's tree: its clicks must not reach a table row's own handler.
  return (
    <span onClick={(e) => e.stopPropagation()}>
      <button
        type="button"
        className={`pivot-link ${className ?? ''}`}
        title="Other cases and findings with this"
        onClick={() => setOpen(true)}
      >
        {value}
      </button>
      {open && (
        <Popup open onClose={() => setOpen(false)} title={<span className="pivot-title mono">{value}</span>} width={520}>
          <PivotList pseudonym={value} record={record} onClose={() => setOpen(false)} />
        </Popup>
      )}
    </span>
  )
}
