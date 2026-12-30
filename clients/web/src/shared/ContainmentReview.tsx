import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../contexts/AuthContext'
import { approvalsApi, autonomyApi, type NeedsYouItem } from '../services/api'
import { errorText } from './errorText'
import { ReopenAnswer } from './ReopenAnswer'
import { ResponsibleLine } from './Responsible'
import { notifyCasesChanged } from '../screens/cases/useCases'
import { UtcTime } from './UtcTime'
import { localInput } from './utc'
import { visibleText } from './visibleText'
import './kit.css'

type Answer = 'keep' | 'end_time' | 'release'
type Given = { who?: string | null; at: string; answer: Answer; reason: string; set?: string | null }

const WEEK_MS = 7 * 24 * 3600 * 1000

function givenWords(one: Given, verb: string): string {
  if (one.answer === 'release') return verb.endsWith('e') ? `${verb}d` : `${verb}ed`
  return one.answer === 'keep' ? 'Kept for review again' : 'Given an end time'
}

/**
 * A containment left in force with no end time, due for review (#7015), or one whose test failed (#7678): what holds it, who
 * permitted it and who owns the case, and the three answers. Each needs a reason. On a closed
 * case the answer reopens it with that one reason (#7353). Without the permission it shows the facts and no control. `onCase`: the step beside it
 * already says whether it holds and who permitted it.
 */
export function ContainmentReview({ item, onAnswered, buttonClass, onCase = false }: { item: NeedsYouItem; onAnswered: () => void; buttonClass: string; onCase?: boolean }) {
  if (item.containment_test) return <FailedTest item={item} onAnswered={onAnswered} buttonClass={buttonClass} onCase={onCase} />
  return <Review item={item} onAnswered={onAnswered} buttonClass={buttonClass} onCase={onCase} />
}

/** Test again on a carried-out contain_workload (#7678): queues one emulated step in its workload as you; a
 *  refusal is shown as the server gave it. Hidden from a role that may not start one. */
export function TestAgain({ actionId, buttonClass, onQueued }: { actionId: string; buttonClass: string; onQueued?: () => void }) {
  const { can } = useAuth()
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState<{ error: boolean; text: string } | null>(null)
  if (!can('post /api/autonomy/emulation/test-containment/{action_id}')) return null
  const run = async () => {
    setBusy(true)
    setSaid(null)
    try {
      await autonomyApi.testContainment(actionId)
      setSaid({ error: false, text: 'Test queued: a run will try one emulated step in the workload' })
      onQueued?.()
    } catch (err) {
      setSaid({ error: true, text: errorText(err, 'Could not start the test') })
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <button type="button" className={buttonClass} disabled={busy} onClick={() => void run()}>Test again</button>
      {said && <span className={said.error ? 'review-line review-error' : 'review-line'} role={said.error ? 'alert' : 'status'}>{said.text}</span>}
    </>
  )
}

/** A contain_workload whose test failed (#7678): the workload, policy and failed run, and three answers: Test
 *  again, Release (the undo), or Keep with a reason. Keep does not lift the policy's hold on runs alone. */
function FailedTest({ item, onAnswered, buttonClass, onCase }: { item: NeedsYouItem; onAnswered: () => void; buttonClass: string; onCase: boolean }) {
  const { can } = useAuth()
  const test = item.containment_test
  const [mode, setMode] = useState<'keep' | 'release' | null>(null)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [first, setFirst] = useState<{ who?: string | null; at: string; reason: string } | null>(null)
  if (!test) return null
  const id = item.source_id
  const submit = async (why: string, caseId?: string) => {
    if (!mode || busy) return
    setBusy(true)
    setError(null)
    try {
      if (mode === 'release') {
        const res = await approvalsApi.undo(id, why, test.case_closed ? { reason: why, caseId } : undefined)
        // The vendor refused it: still in force, so the item stays, with why.
        const undone = (res.data as { action?: { status?: string; execution_result?: { error?: string } | null } }).action
        if (undone?.status === 'failed') {
          setError(`The release failed: ${undone.execution_result?.error || 'the tool refused it'}`)
          return
        }
        onAnswered()
      } else {
        const res = await approvalsApi.testKeep(id, { run_id: test.run_id ?? '', reason: why, ...(caseId ? { reopen_case_id: caseId } : {}) })
        if (res.data.answered) onAnswered()
        else {
          setFirst(res.data.answer)
          setMode(null)
        }
      }
    } catch (err) {
      setError(errorText(err, mode === 'release' ? 'Could not release it' : 'Could not keep it'))
    } finally {
      setBusy(false)
    }
  }
  const label = mode === 'keep' ? 'Keep it' : test.undo_verb
  return (
    <div className="review">
      {!onCase && <p className="review-line">{test.in_force}</p>}
      {/* On the case the act's own test line already says when it failed, with its run. */}
      {!onCase && <p className="review-line">
        Test failed{test.at && <> <UtcTime at={test.at} utc /></>}
        {test.run_id && <> · <Link to={`/workflows?run=${encodeURIComponent(test.run_id)}`}>its run</Link></>}
        {test.reason && <>: {visibleText(test.reason)}</>}
      </p>}
      <p className="review-line">Until a later test holds or a person approves one, no run alone enforces policy {visibleText(test.policy ?? '')}. Keep does not lift that.</p>
      {test.case_closed && <p className="review-line">This case is closed. Keep or {test.undo_verb} reopens it with your reason.</p>}
      {first && (
        <p className="review-line" role="status">
          Already kept by {first.who ?? 'someone'} · <UtcTime at={first.at} utc />, “{first.reason}”. Nothing was changed.
        </p>
      )}
      {!first && (
        <div className="review-actions">
          {mode === null ? (
            <>
              <TestAgain actionId={id} buttonClass={buttonClass} onQueued={onAnswered} />
              {test.can_answer && can('post /api/approvals/{action_id}/test-keep') && (
                <>
                  <button type="button" className={buttonClass} onClick={() => { setMode('release'); setError(null) }}>{test.undo_verb}</button>
                  <button type="button" className={buttonClass} onClick={() => { setMode('keep'); setError(null) }}>Keep</button>
                </>
              )}
            </>
          ) : test.case_closed ? (
            <ReopenAnswer
              cases={item.case_ids ?? []}
              busy={busy}
              label={mode === 'keep' ? 'Reopen and keep it' : `Reopen and ${test.undo_verb.toLowerCase()}`}
              onCancel={() => setMode(null)}
              onSubmit={(why, caseId) => void submit(why, caseId)}
            />
          ) : (
            <form className="review-form" onSubmit={(event) => { event.preventDefault(); void submit(reason.trim()) }}>
              <label>
                {mode === 'keep' ? 'Why keep it in force? Kept on the test result with who answered and when.' : 'Why? Later runs read it once the release is confirmed.'}
                <textarea
                  className="feedback-box"
                  rows={2}
                  maxLength={2000}
                  value={reason}
                  disabled={busy}
                  autoFocus
                  placeholder="Why?"
                  onChange={(event) => setReason(event.target.value)}
                />
              </label>
              <div className="review-actions">
                <button type="submit" className={buttonClass} disabled={busy || !reason.trim()}>{label}</button>
                <button type="button" className={buttonClass} disabled={busy} onClick={() => setMode(null)}>Cancel</button>
              </div>
            </form>
          )}
        </div>
      )}
      {error && <p className="review-line review-error" role="alert">{error}</p>}
    </div>
  )
}

function Review({ item, onAnswered, buttonClass, onCase }: { item: NeedsYouItem; onAnswered: () => void; buttonClass: string; onCase: boolean }) {
  const { can } = useAuth()
  const review = item.containment_review
  const [mode, setMode] = useState<Answer | null>(null)
  const [reason, setReason] = useState('')
  const [date, setDate] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [first, setFirst] = useState<Given | null>(null)
  if (!review) return null
  const verb = review.undo_verb
  const target = visibleText(review.target || item.title)

  const open = (next: Answer) => {
    setMode(next)
    setError(null)
    setDate(next === 'keep' ? localInput(new Date(Date.now() + WEEK_MS)) : '')
  }

  const submit = async (closedReason?: string, caseId?: string) => {
    if (!mode || busy) return
    const when = date ? new Date(date) : null
    if (mode !== 'release' && (!when || Number.isNaN(when.getTime()))) {
      setError('Pick a date and time')
      return
    }
    setBusy(true)
    setError(null)
    try {
      const res = await approvalsApi.review(item.source_id, {
        answer: mode,
        review_at: review.review_at,
        reason: closedReason ?? reason.trim(),
        date: mode === 'release' ? undefined : when?.toISOString(),
        ...(caseId ? { reopen_case_id: caseId } : {}),
      })
      if (res.data.answered) onAnswered()
      else {
        // Someone answered first: it stands, and nothing was changed.
        setFirst(res.data.answer as Given)
        setMode(null)
      }
    } catch (err) {
      setError(errorText(err, 'Could not answer the review'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="review">
      {/* On the case the step's own lines already say whether it holds and who permitted it. */}
      {!onCase && <p className="review-line">{review.in_force}</p>}
      <p className="review-line">
        Review was due <UtcTime at={review.review_at} utc />
        {!onCase && <> · Permitted by: {visibleText(review.approver)}</>} · Case owner: {review.owner ? visibleText(review.owner) : 'Unassigned'}
      </p>
      <ResponsibleLine
        actionId={item.source_id}
        responsible={review.responsible}
        state={review.responsible_state}
        can={review.can_change_responsible}
        closed={review.case_closed}
        cases={item.case_ids ?? []}
        buttonClass={buttonClass}
        onChanged={() => { notifyCasesChanged(); onAnswered() }}
      />
      {review.case_closed && <p className="review-line">This case is closed. Answering reopens it with your reason.</p>}
      {first && (
        <p className="review-line" role="status">
          Already answered by {first.who ?? 'someone'} · <UtcTime at={first.at} utc />: {givenWords(first, verb)}
          {first.answer !== 'release' && first.set ? <> (<UtcTime at={first.set} utc />)</> : null}, “{first.reason}”. Nothing was changed.
        </p>
      )}
      {review.can_answer && can('post /api/approvals/{action_id}/review') && !first && (
        <div className="review-actions">
          {mode === null ? (
            <>
              <button type="button" className={buttonClass} onClick={() => open('keep')}>Keep</button>
              <button type="button" className={buttonClass} onClick={() => open('end_time')}>Give an end time</button>
              <button type="button" className={buttonClass} onClick={() => open('release')}>{verb}</button>
            </>
          ) : review.case_closed ? (
            <ReopenAnswer
              cases={item.case_ids ?? []}
              busy={busy}
              label={mode === 'keep' ? 'Reopen and keep it' : mode === 'end_time' ? 'Reopen and set the end time' : `Reopen and ${verb.toLowerCase()}`}
              onCancel={() => setMode(null)}
              onSubmit={(why, caseId) => void submit(why, caseId)}
            >
              {mode !== 'release' && (
                <label className="mt-2 flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
                  {mode === 'keep' ? 'Review again on (7 days offered)' : 'Ends at'}
                  <input type="datetime-local" className="field-input normal-case tracking-normal font-normal" value={date} disabled={busy} onChange={(event) => setDate(event.target.value)} />
                </label>
              )}
            </ReopenAnswer>
          ) : (
            <form
              className="review-form"
              onSubmit={(event) => {
                event.preventDefault()
                void submit()
              }}
            >
              {mode !== 'release' && (
                <label>
                  {mode === 'keep' ? 'Review again on (7 days offered)' : 'Ends at'}
                  <input type="datetime-local" className="field-input" value={date} disabled={busy} onChange={(event) => setDate(event.target.value)} />
                </label>
              )}
              <label>
                Why? Kept with who answered, when and the date it replaced.
                <textarea
                  className="feedback-box"
                  rows={2}
                  maxLength={2000}
                  value={reason}
                  disabled={busy}
                  autoFocus
                  placeholder={mode === 'release' ? `Why is ${target} being released?` : 'Why?'}
                  onChange={(event) => setReason(event.target.value)}
                />
              </label>
              <div className="review-actions">
                <button type="submit" className={buttonClass} disabled={busy || !reason.trim()}>
                  {mode === 'keep' ? 'Keep it' : mode === 'end_time' ? 'Set the end time' : verb}
                </button>
                <button type="button" className={buttonClass} disabled={busy} onClick={() => setMode(null)}>Cancel</button>
              </div>
            </form>
          )}
        </div>
      )}
      {error && <p className="review-line review-error" role="alert">{error}</p>}
    </div>
  )
}
