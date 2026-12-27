import { useEffect, useState } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { approvalsApi } from '../services/api'
import type { Schema } from '../services/apiTypes'
import { localInput } from './utc'
import { errorText } from './errorText'

const WEEK_MS = 7 * 24 * 3600 * 1000

/** A containment a close would leave (#7195), answered where it is listed: an act with no end time is Kept
 *  (the caller answers for it, a week on) or handed to someone else; one with an end time is ended now, as you.
 *  No reason, no confirmation. Without the permission it shows no control. A sample (`demo-`) act changes nothing. */
export function ContainmentAnswer({ actionId, timed, onChanged }: { actionId: string; timed: boolean; onChanged: () => void }) {
  const { can } = useAuth()
  const allowed = can('post /api/approvals/{action_id}/responsible')
  const demo = actionId.startsWith('demo-')
  const [naming, setNaming] = useState(false)
  const [people, setPeople] = useState<Schema<'ResponsiblePerson'>[]>([])
  const [who, setWho] = useState('')
  const [date, setDate] = useState(() => localInput(new Date(Date.now() + WEEK_MS)))
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState('')

  // who qualifies is read when the picker is opened, the caller first
  useEffect(() => {
    if (!naming || demo) return
    let live = true
    approvalsApi.responsibleChoices(actionId)
      .then(({ data }) => { if (live) { setPeople(data.people); setWho((now) => now || data.people[0]?.username || '') } })
      .catch((err) => { if (live) setSaid(errorText(err, 'Could not list who may answer for it')) })
    return () => { live = false }
  }, [naming, demo, actionId])

  if (!allowed) {
    return timed ? null : <p className="m-0 text-[12px] leading-[1.45] text-tx-3">Nobody will be named for this: closing sends it to Needs you at once.</p>
  }

  const run = async (call: () => Promise<unknown>) => {
    setBusy(true)
    setSaid('')
    try {
      if (demo) setSaid('Sample data: nothing was changed.')
      else {
        await call()
        onChanged()
      }
    } catch (err) {
      setSaid(errorText(err, timed ? 'Could not end it' : 'Could not name who answers for it'))
    } finally {
      setBusy(false)
    }
  }
  const when = date ? new Date(date) : null
  const name = (body: Schema<'ResponsibleRequest'>) => run(() => approvalsApi.nameResponsible(actionId, body))

  return (
    <>
      {timed ? (
        <button type="button" className="btn neutral" disabled={busy} onClick={() => void run(() => approvalsApi.undo(actionId))}>End now</button>
      ) : naming ? (
        <form
          className="flex min-w-0 flex-wrap items-end gap-2"
          onSubmit={(event) => {
            event.preventDefault()
            if (!when || Number.isNaN(when.getTime())) return setSaid('Pick a date and time')
            void name({ username: who || undefined, review_at: when.toISOString() })
          }}
        >
          <label className="flex min-w-0 flex-col gap-1 text-[12px] text-tx-3">
            Responsible
            <select className="field-input" value={who} disabled={busy} onChange={(event) => setWho(event.target.value)}>
              {people.map((p) => <option key={p.username} value={p.username}>{p.display_name ? `${p.display_name} (${p.username})` : p.username}</option>)}
            </select>
          </label>
          <label className="flex min-w-0 flex-col gap-1 text-[12px] text-tx-3">
            Review on
            <input type="datetime-local" className="field-input" value={date} disabled={busy} onChange={(event) => setDate(event.target.value)} />
          </label>
          <button type="submit" className="btn primary" disabled={busy || (!demo && !who)}>Name them</button>
          <button type="button" className="btn neutral" disabled={busy} onClick={() => setNaming(false)}>Cancel</button>
        </form>
      ) : (
        <>
          <button type="button" className="btn primary" disabled={busy} onClick={() => void name({})}>Keep</button>
          <button type="button" className="btn neutral" disabled={busy} onClick={() => setNaming(true)}>Name someone else</button>
        </>
      )}
      {said && <span className="needs-blocked text-[12px] text-tx-2 [overflow-wrap:anywhere]" role="status">{said}</span>}
    </>
  )
}
