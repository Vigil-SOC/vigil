import { useState } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { approvalsApi, type NeedsYouItem, type Reopen } from '../services/api'
import { errorText } from './errorText'
import { ReopenAnswer } from './ReopenAnswer'

/** A failed step's two answers: Run again, and Mark dealt with, with the reason it needs (#7013).
 *  Only people who may decide see them. On a closed case either one asks once for the reason that reopens it (#7353). */
export function FailedStepControls({
  item,
  variant,
  onChanged,
}: {
  item: NeedsYouItem
  /** Home's card buttons, or the case page's. */
  variant: 'home' | 'case'
  onChanged: () => void
}) {
  const { can } = useAuth()
  const [busy, setBusy] = useState(false)
  const [dealing, setDealing] = useState(false)
  // a closed case: which answer is asking for the reopen's reason
  const [reopening, setReopening] = useState<'again' | 'deal' | null>(null)
  const [why, setWhy] = useState('')
  const [said, setSaid] = useState('')
  const home = variant === 'home'
  const button = home ? 'home-btn' : 'btn'
  const quiet = home ? 'secondary' : 'neutral'
  const noteClass = home ? 'home-card-note' : 'needs-blocked'
  const id = item.source_id

  // the answers go to routes a hidden-identity person is refused: not offered
  if (!item.can_decide || !can('post /api/approvals/{action_id}/dealt-with')) return null

  const run = async (call: () => Promise<string | void>) => {
    setBusy(true)
    setSaid('')
    try {
      const text = await call()
      if (text) setSaid(text)
      onChanged()
    } catch (err) {
      setSaid(errorText(err, 'Could not update that step'))
    } finally {
      setBusy(false)
    }
  }
  const closed = item.closed_case
  const cases = item.case_ids ?? []
  const again = async (reopen?: Reopen) => {
    if (!item.run_again_id) return
    const res = await (item.run_again_via === 'undo' ? approvalsApi.undo(item.run_again_id, undefined, reopen) : approvalsApi.approve(item.run_again_id, undefined, undefined, reopen))
    const state = (res.data as { action?: { status?: string; execution_result?: { state?: string } } }).action
    return `Ran again: ${state?.execution_result?.state ?? state?.status ?? 'sent'}`
  }
  const deal = async (reason = why.trim(), caseId?: string) => {
    const res = await approvalsApi.dealtWith(id, reason, caseId)
    setDealing(false)
    setReopening(null)
    setWhy('')
    const { answer, recorded } = res.data
    // Someone answered first: theirs stands, and this person is told what it was.
    if (!recorded) return `Already dealt with by ${answer.by}: ${answer.why}`
  }

  if (closed && reopening) {
    return (
      <>
        <ReopenAnswer
          cases={cases}
          busy={busy}
          label={reopening === 'again' ? 'Reopen and run again' : 'Reopen and mark dealt with'}
          onCancel={() => setReopening(null)}
          onSubmit={(reason, caseId) =>
            void run(reopening === 'again' ? () => again({ reason, caseId }).finally(() => setReopening(null)) : () => deal(reason, caseId))
          }
        />
        {said && <span className={noteClass} role="status">{said}</span>}
      </>
    )
  }

  return (
    <>
      {item.run_again_id && (
        <button type="button" className={`${button} primary`} disabled={busy} onClick={() => (closed ? setReopening('again') : void run(() => again()))}>
          Run again
        </button>
      )}
      {closed ? (
        <button type="button" className={`${button} ${quiet}`} disabled={busy} onClick={() => setReopening('deal')}>
          Mark dealt with
        </button>
      ) : dealing ? (
        <form
          className={home ? 'home-reject' : 'needs-reject'}
          onSubmit={(event) => {
            event.preventDefault()
            if (why.trim()) void run(deal)
          }}
        >
          {!home && <label htmlFor={`dealt-${id}`}>Why? The reason is kept with your name; the step still reads failed.</label>}
          <textarea
            id={`dealt-${id}`}
            className="feedback-box"
            aria-label="Why it is dealt with"
            value={why}
            onChange={(event) => setWhy(event.target.value)}
            placeholder="How was this dealt with?"
            autoFocus
          />
          <button type="submit" className={`${button} ${quiet}`} disabled={busy || !why.trim()}>
            Mark dealt with
          </button>
        </form>
      ) : (
        <button type="button" className={`${button} ${quiet}`} disabled={busy} onClick={() => setDealing(true)}>
          Mark dealt with
        </button>
      )}
      {said && <span className={noteClass} role="status">{said}</span>}
    </>
  )
}
