import { useEffect, useState } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { approvalsApi } from '../services/api'
import type { Schema } from '../services/apiTypes'
import { errorText } from './errorText'
import { ReopenAnswer } from './ReopenAnswer'
import { visibleText } from './visibleText'
import { localInput } from './utc'

const WEEK_MS = 7 * 24 * 3600 * 1000

/** Who answers for a containment, in words (#7462): the name, and why nobody is answering when they no longer qualify. */
export function responsibleWords(who?: string | null, state?: string | null): string {
  if (!who) return 'Nobody answers for it'
  const note = state === 'inactive' ? ' · This account is no longer active, so nobody is answering for it.'
    : state === 'lost_access' ? ' · This account can no longer decide actions or read the case, so nobody is answering for it.' : ''
  return `Responsible: ${visibleText(who)}${note}`
}

/** The picker and review date for naming who answers: who qualifies is read when `open`, the caller first.
 *  A sample (`demo-`) act lists no one and changes nothing. */
export function useResponsibleChoice(actionId: string, open: boolean) {
  const demo = actionId.startsWith('demo-')
  const [people, setPeople] = useState<Schema<'ResponsiblePerson'>[]>([])
  const [who, setWho] = useState('')
  const [date, setDate] = useState(() => localInput(new Date(Date.now() + WEEK_MS)))
  const [error, setError] = useState('')
  useEffect(() => {
    if (!open || demo) return
    let live = true
    setError('')
    approvalsApi.responsibleChoices(actionId)
      .then(({ data }) => { if (live) { setPeople(data.people); setWho((now) => now || data.people[0]?.username || '') } })
      .catch((err) => { if (live) setError(errorText(err, 'Could not list who may answer for it')) })
    return () => { live = false }
  }, [open, demo, actionId])
  const when = date ? new Date(date) : null
  const valid = !!when && !Number.isNaN(when.getTime())
  return {
    demo, people, who, setWho, date, setDate, error, setError,
    ready: demo || !!who,
    /** The request body, or null when the date is not one. */
    body: (): Schema<'ResponsibleRequest'> | null => (valid ? { username: who || undefined, review_at: when!.toISOString() } : null),
  }
}

export function ResponsibleFields({ choice, busy, stacked = false }: { choice: ReturnType<typeof useResponsibleChoice>; busy: boolean; stacked?: boolean }) {
  const label = stacked ? 'mt-2 flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3' : 'flex min-w-0 flex-col gap-1 text-[12px] text-tx-3'
  const field = stacked ? 'field-input normal-case tracking-normal font-normal' : 'field-input'
  return (
    <>
      <label className={label}>
        Responsible
        <select className={field} value={choice.who} disabled={busy} onChange={(event) => choice.setWho(event.target.value)}>
          {choice.people.map((p) => <option key={p.username} value={p.username}>{p.display_name ? `${p.display_name} (${p.username})` : p.username}</option>)}
        </select>
      </label>
      <label className={label}>
        Review on
        <input type="datetime-local" className={field} value={choice.date} disabled={busy} onChange={(event) => choice.setDate(event.target.value)} />
      </label>
    </>
  )
}

type Refusal = { code?: string; cases?: string[] }
const refusalOf = (err: unknown) => (err as { response?: { status?: number; data?: Refusal } })?.response

/**
 * Who answers for a containment, and Change (#7504): shown when someone answers or the act can be given one. Change
 * needs `can` (the server's test) and the permission. When every case the act is on is closed it asks once for the
 * reason that reopens one, and for the pick when there are several; a 422 with a `code` takes the person back to ask.
 * A refused change leaves the case closed.
 */
export function ResponsibleLine({ actionId, responsible, state, can, closed, cases, onChanged, className = 'review-line', buttonClass }: {
  actionId: string
  responsible?: string | null
  state?: string | null
  /** `can_change_responsible` */
  can: boolean
  /** every case the act is on is closed */
  closed: boolean
  /** the closed cases one of which is reopened; empty when not known */
  cases: string[]
  onChanged: () => void
  className?: string
  /** the host's own button class, so Change sits with the buttons beside it */
  buttonClass?: string
}) {
  const { can: allowed } = useAuth()
  const [open, setOpen] = useState(false)
  const choice = useResponsibleChoice(actionId, open)
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState('')
  // a 422 can say the case is closed after all, and which ones to pick from
  const [asked, setAsked] = useState<{ closed: boolean; cases: string[] } | null>(null)
  const needReason = asked?.closed ?? closed
  const pickFrom = asked?.cases ?? cases
  if (!responsible && !can) return null

  const submit = async (reason?: string, caseId?: string) => {
    const body = choice.body()
    if (!body) return setSaid('Pick a date and time')
    setBusy(true)
    setSaid('')
    try {
      if (choice.demo) setSaid('Sample data: nothing was changed.')
      else {
        await approvalsApi.nameResponsible(actionId, body, reason ? { reason, caseId } : undefined)
        setOpen(false)
        setAsked(null)
        onChanged()
      }
    } catch (err) {
      const res = refusalOf(err)
      if (res?.status === 422 && (res.data?.code === 'reason_required' || res.data?.code === 'pick_case')) {
        setAsked({ closed: true, cases: res.data.cases ?? pickFrom })
      }
      const sent = reason !== undefined
      const why = errorText(err, 'Could not change who answers for it')
      setSaid(sent ? `${why.replace(/[.\s]*$/, '')}. The case is still closed.` : why)
    } finally {
      setBusy(false)
    }
  }

  const start = () => { setOpen(true); setSaid(''); setAsked(null) }
  return (
    <div className="flex min-w-0 flex-col gap-2">
      <p className={`${className} flex flex-wrap items-center gap-x-2 gap-y-1`}>
        <span className="min-w-0 [overflow-wrap:anywhere]">{responsibleWords(responsible, state)}</span>
        {can && allowed('post /api/approvals/{action_id}/responsible') && !open && (
          <button type="button" className={buttonClass ?? 'btn neutral'} onClick={start}>Change</button>
        )}
      </p>
      {open && (needReason ? (
        <ReopenAnswer cases={pickFrom} busy={busy} error={said || choice.error} label="Reopen and change" onCancel={() => setOpen(false)} onSubmit={(why, caseId) => void submit(why, caseId)}>
          <ResponsibleFields choice={choice} busy={busy} stacked />
        </ReopenAnswer>
      ) : (
        <form
          className="flex min-w-0 flex-wrap items-end gap-2"
          onSubmit={(event) => { event.preventDefault(); void submit() }}
        >
          <ResponsibleFields choice={choice} busy={busy} />
          <button type="submit" className={buttonClass ?? 'btn primary'} disabled={busy || !choice.ready}>Name them</button>
          <button type="button" className={buttonClass ?? 'btn neutral'} disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
        </form>
      ))}
      {open && !needReason && (said || choice.error) && <span className="needs-blocked text-[12px] text-tx-2 [overflow-wrap:anywhere]" role="status">{said || choice.error}</span>}
    </div>
  )
}
