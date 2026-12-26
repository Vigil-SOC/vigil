import { useState } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { approvalsApi, type NeedsYouItem } from '../services/api'
import { errorText } from './errorText'

/** A containment released outside Vigil: Contain it again (proposes it, through every gate a proposal meets)
 *  and Leave it released, which needs a reason kept with your name (#7014). Only people who may decide see them. */
export function ReleasedOutsideControls({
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
  const [leaving, setLeaving] = useState(false)
  const [why, setWhy] = useState('')
  const [said, setSaid] = useState('')
  const home = variant === 'home'
  const button = home ? 'home-btn' : 'btn'
  const quiet = home ? 'secondary' : 'neutral'
  const noteClass = home ? 'home-card-note' : 'needs-blocked'
  const id = item.source_id

  if (item.closed_case) {
    return <p className={noteClass}>Its case is closed: answering there comes later.</p>
  }
  // the answers go to routes a hidden-identity person is refused: not offered
  if (!item.can_decide || !can('post /api/approvals/{action_id}/released-outside')) return null

  const run = async (call: () => Promise<string | void>) => {
    setBusy(true)
    setSaid('')
    try {
      const text = await call()
      if (text) setSaid(text)
      onChanged()
    } catch (err) {
      setSaid(errorText(err, 'Could not record that answer'))
    } finally {
      setBusy(false)
    }
  }
  const again = async () => {
    await approvalsApi.outside(id, 'contain_again')
    return 'Proposed: it waits for approval like any proposal'
  }
  const leave = async () => {
    const res = await approvalsApi.outside(id, 'leave_released', why.trim())
    setLeaving(false)
    setWhy('')
    const { answer, recorded } = res.data
    // Someone answered first: theirs stands, and this person is told what it was.
    if (!recorded) return `Already left released by ${answer.by}: ${answer.why}`
  }

  return (
    <>
      {item.proposed_again_id ? (
        <span className={noteClass}>Proposed to contain it again: waiting for approval.</span>
      ) : (
        <button type="button" className={`${button} primary`} disabled={busy} onClick={() => void run(again)}>
          Contain it again
        </button>
      )}
      {leaving ? (
        <form
          className={home ? 'home-reject' : 'needs-reject'}
          onSubmit={(event) => {
            event.preventDefault()
            if (why.trim()) void run(leave)
          }}
        >
          {!home && <label htmlFor={`left-${id}`}>Why? The reason is kept with your name; the act still reads no longer in force.</label>}
          <textarea
            id={`left-${id}`}
            className="feedback-box"
            aria-label="Why it is left released"
            value={why}
            onChange={(event) => setWhy(event.target.value)}
            placeholder="Why is it fine to leave it released?"
            autoFocus
          />
          <button type="submit" className={`${button} ${quiet}`} disabled={busy || !why.trim()}>
            Leave it released
          </button>
        </form>
      ) : (
        <button type="button" className={`${button} ${quiet}`} disabled={busy} onClick={() => setLeaving(true)}>
          Leave it released
        </button>
      )}
      {said && <span className={noteClass} role="status">{said}</span>}
    </>
  )
}
