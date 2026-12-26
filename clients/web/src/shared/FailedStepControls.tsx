import { useState } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { approvalsApi, type NeedsYouItem } from '../services/api'
import { errorText } from './errorText'

/** A failed step's two answers: Run again, and Mark dealt with, with the reason it needs (#7013).
 *  Only people who may decide see them. A closed case's item says answering there comes later. */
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
  const [why, setWhy] = useState('')
  const [said, setSaid] = useState('')
  const home = variant === 'home'
  const button = home ? 'home-btn' : 'btn'
  const quiet = home ? 'secondary' : 'neutral'
  const noteClass = home ? 'home-card-note' : 'needs-blocked'
  const id = item.source_id

  if (item.closed_case) {
    return <p className={noteClass}>Its case is closed: answering a step there comes later.</p>
  }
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
  const again = async () => {
    if (!item.run_again_id) return
    const res = await (item.run_again_via === 'undo' ? approvalsApi.undo(item.run_again_id) : approvalsApi.approve(item.run_again_id))
    const state = (res.data as { action?: { status?: string; execution_result?: { state?: string } } }).action
    return `Ran again: ${state?.execution_result?.state ?? state?.status ?? 'sent'}`
  }
  const deal = async () => {
    const res = await approvalsApi.dealtWith(id, why.trim())
    setDealing(false)
    setWhy('')
    const { answer, recorded } = res.data
    // Someone answered first: theirs stands, and this person is told what it was.
    if (!recorded) return `Already dealt with by ${answer.by}: ${answer.why}`
  }

  return (
    <>
      {item.run_again_id && (
        <button type="button" className={`${button} primary`} disabled={busy} onClick={() => void run(again)}>
          Run again
        </button>
      )}
      {dealing ? (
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
