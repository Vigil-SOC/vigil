import { useState } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { approvalsApi } from '../services/api'
import type { Schema } from '../services/apiTypes'
import { ResponsibleFields, useResponsibleChoice } from './Responsible'
import { errorText } from './errorText'

/** A containment a close would leave (#7195), answered where it is listed: an act with no end time is Kept
 *  (the caller answers for it, a week on) or handed to someone else; one with an end time is ended now, as you.
 *  No reason, no confirmation. Without the permission it shows no control. A sample (`demo-`) act changes nothing. */
export function ContainmentAnswer({ actionId, timed, onChanged }: { actionId: string; timed: boolean; onChanged: () => void }) {
  const { can } = useAuth()
  const allowed = can('post /api/approvals/{action_id}/responsible')
  const [naming, setNaming] = useState(false)
  // who qualifies is read when the picker is opened, the caller first
  const choice = useResponsibleChoice(actionId, naming)
  const demo = choice.demo
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState('')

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
            const body = choice.body()
            if (!body) return setSaid('Pick a date and time')
            void name(body)
          }}
        >
          <ResponsibleFields choice={choice} busy={busy} />
          <button type="submit" className="btn primary" disabled={busy || !choice.ready}>Name them</button>
          <button type="button" className="btn neutral" disabled={busy} onClick={() => setNaming(false)}>Cancel</button>
        </form>
      ) : (
        <>
          <button type="button" className="btn primary" disabled={busy} onClick={() => void name({})}>Keep</button>
          <button type="button" className="btn neutral" disabled={busy} onClick={() => setNaming(true)}>Name someone else</button>
        </>
      )}
      {(said || choice.error) && <span className="needs-blocked text-[12px] text-tx-2 [overflow-wrap:anywhere]" role="status">{said || choice.error}</span>}
    </>
  )
}
