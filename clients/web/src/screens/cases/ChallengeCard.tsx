import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { casesApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { NeedsYouGroup } from '../../shared/NeedsYouGroup'
import { Select } from '../../shared/ui'
import { UtcTime } from '../../shared/UtcTime'
import { inputCls } from './CaseSections'
import { errorDetail } from './caseFormat'
import { CLOSURE_CATEGORIES } from './useCases'

export type CaseChallenge = Schema<'CaseChallengeView'>
export type CarriedChallenge = Schema<'CarriedChallengeView'>
export type ChallengeAnswered = Schema<'ChallengeAnswerView'>

export const conclusionLabel = (value?: string | null) =>
  CLOSURE_CATEGORIES.find((item) => item.value === value)?.label ?? (value || 'no conclusion').replace(/_/g, ' ')

/** The answer already given, from a refused second answer (409), or null. */
export function firstAnswer(error: unknown): ChallengeAnswered | null {
  const response = (error as { response?: { status?: number; data?: { answered?: ChallengeAnswered | null } } })?.response
  return response?.status === 409 && response.data?.answered ? response.data.answered : null
}

/** "admin · Kept False positive · <reason>", with how they signed in when it was the dev account. */
export function AnswerLine({ answered }: { answered: ChallengeAnswered }) {
  const what = answered.answer === 'keep'
    ? `Kept ${conclusionLabel(answered.conclusion)}`
    : answered.answer === 'change'
      ? `Changed ${conclusionLabel(answered.replaced)} to ${conclusionLabel(answered.conclusion)}${answered.then === 'open' ? ', kept working' : ''}`
      : `${conclusionLabel(answered.replaced)} no longer holds`
  return (
    <div className="challenge-answer">
      <span className="case-closed-line">
        Answered by {answered.by_name}{answered.via === 'dev_mode' ? ' (dev-mode local account)' : ''} · <UtcTime at={answered.at} /> · {what}
      </span>
      {answered.reason && <p className="challenge-reason">{answered.reason}</p>}
    </div>
  )
}

/** The runs a close now would stop, read from the server's own list. Nothing shown while there are none. */
export function CloseStops({ caseId, active }: { caseId: string; active: boolean }) {
  const [runs, setRuns] = useState<Schema<'CloseStopRun'>[]>([])
  useEffect(() => {
    if (!active) { setRuns([]); return }
    let cancelled = false
    casesApi.closeStops(caseId)
      .then((res) => { if (!cancelled) setRuns(res.data.runs ?? []) })
      .catch(() => { if (!cancelled) setRuns([]) })
    return () => { cancelled = true }
  }, [caseId, active])
  if (!runs.length) return null
  return (
    <div className="challenge-stops">
      <span className="case-closed-line">Closing stops {runs.length === 1 ? 'this run' : `these ${runs.length} runs`}:</span>
      <ul>
        {runs.map((run) => (
          <li key={run.run_id}><Link to={`/workflows?run=${encodeURIComponent(run.run_id)}`}>{run.label || run.run_id}</Link></li>
        ))}
      </ul>
    </div>
  )
}

type Answer = 'keep' | 'change'

/** An agent's challenge to a person's conclusion, beside that conclusion (#7006): its evidence and runs,
 *  and Keep or Change, each with a reason. `carriedFrom` is a merged source's challenge shown on the
 *  surviving case: it is answered on the source and never closes this case. */
export function ChallengeCard({ challenge, caseClosed, canAnswer, canClose, carriedFrom, onAnswered }: {
  challenge: CaseChallenge | CarriedChallenge
  caseClosed: boolean
  canAnswer: boolean
  /** cases.close: without it, an answer may not close an open case, so Keep is off and Change keeps working. */
  canClose: boolean
  carriedFrom?: string
  onAnswered: () => void
}) {
  const [answer, setAnswer] = useState<Answer | null>(null)
  const [conclusion, setConclusion] = useState('')
  const [keepOpen, setKeepOpen] = useState(false)
  const [reason, setReason] = useState('')
  const [err, setErr] = useState('')
  const [first, setFirst] = useState<ChallengeAnswered | null>(null)
  const [busy, setBusy] = useState(false)
  const caseId = challenge.case_id ?? ''
  const stood = challenge.stood_category ?? ''
  const answered = first ?? challenge.answered ?? null
  // A carried challenge's source is closed and stays closed.
  const closed = caseClosed || !!carriedFrom
  const closes = answer === 'keep' ? !closed : answer === 'change' && !keepOpen && !closed
  const mayClose = canClose || closed

  const pick = (next: Answer) => {
    setAnswer(next)
    setErr('')
    setConclusion('')
    setKeepOpen(!mayClose)
  }

  const submit = async () => {
    if (!answer || !challenge.raised_at) return
    if (!reason.trim()) { setErr('Say why: an answer needs a reason.'); return }
    if (answer === 'change' && !conclusion) { setErr('Choose the conclusion that replaces it.'); return }
    setBusy(true)
    setErr('')
    try {
      await casesApi.answerChallenge(caseId, {
        raised_at: challenge.raised_at,
        answer,
        reason: reason.trim(),
        keep_open: answer === 'change' && keepOpen,
        ...(answer === 'change' ? { conclusion: conclusion as Schema<'ChallengeAnswer'>['conclusion'] } : {}),
      })
      setAnswer(null)
      onAnswered()
    } catch (e) {
      const prior = firstAnswer(e)
      if (prior) {
        setFirst(prior)
        setAnswer(null)
        onAnswered()
      } else {
        setErr(errorDetail(e, 'Couldn’t record your answer'))
      }
    } finally {
      setBusy(false)
    }
  }

  const evidence = challenge.evidence ?? []
  const runs = challenge.runs ?? []
  const choices = CLOSURE_CATEGORIES.filter((item) => item.value !== stood)

  return (
    <section className="case-challenge" aria-label="Challenge">
      <div className="challenge-head">
        <NeedsYouGroup group="challenge" />
        {carriedFrom && (
          <span className="case-closed-line">From merged case <Link to={`/cases?case=${encodeURIComponent(carriedFrom)}`} className="mono">{carriedFrom}</Link></span>
        )}
      </div>
      <p className="challenge-title">
        An agent would conclude {conclusionLabel(challenge.conclusion)}, against {challenge.stood_by}’s {conclusionLabel(stood)}
      </p>
      {evidence.length > 0 && (
        <ul className="challenge-evidence">
          {evidence.map((piece, n) => (
            <li key={n}>
              <p>{piece.text}</p>
              {(piece.finding_ids?.length ?? 0) > 0 && (
                <span className="challenge-ids">
                  Cites {piece.finding_ids!.map((fid) => <span key={fid} className="mono">{fid}</span>)}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      {runs.length > 0 && (
        <span className="case-closed-line challenge-runs">
          {runs.length === 1 ? 'Run' : 'Runs'}{' '}
          {runs.map((run, n) => (
            <span key={run.run_id}>
              {n > 0 && ', '}
              <Link to={`/workflows?run=${encodeURIComponent(run.run_id)}`}>{run.name || run.run_id.slice(0, 8)}</Link>
            </span>
          ))}
          {challenge.raised_at && <> · raised <UtcTime at={challenge.raised_at} /></>}
        </span>
      )}
      {answered && <AnswerLine answered={answered} />}
      {!answered && challenge.open && canAnswer && (
        <div className="challenge-form">
          <div className="case-actions">
            <button type="button" className={`btn${answer === 'keep' ? ' primary' : ''}`} aria-pressed={answer === 'keep'} onClick={() => pick('keep')} disabled={busy || !mayClose} title={mayClose ? undefined : 'Keep closes the case, which needs permission to close cases'}>
              Keep {conclusionLabel(stood)}
            </button>
            <button type="button" className={`btn${answer === 'change' ? ' primary' : ''}`} aria-pressed={answer === 'change'} onClick={() => pick('change')} disabled={busy}>
              Change
            </button>
          </div>
          {answer && (
            <>
              {answer === 'change' && (
                <label className="challenge-field">
                  <span>New conclusion</span>
                  <Select value={conclusion} placeholder="Choose one" onSelect={setConclusion} options={[...choices]} />
                </label>
              )}
              {answer === 'change' && !carriedFrom && (
                <div className="challenge-then" role="radiogroup" aria-label="Then">
                  <label><input type="radio" checked={!keepOpen} onChange={() => setKeepOpen(false)} disabled={busy || !mayClose} /> {caseClosed ? 'Leave the case closed' : 'Close the case'}</label>
                  <label><input type="radio" checked={keepOpen} onChange={() => setKeepOpen(true)} disabled={busy} /> {caseClosed ? 'Reopen it and keep working' : 'Keep working'}</label>
                </div>
              )}
              <label className="challenge-field">
                <span>Reason</span>
                <textarea
                  className={inputCls}
                  rows={3}
                  value={reason}
                  onChange={(e) => { setReason(e.target.value); setErr('') }}
                  placeholder={answer === 'keep' ? 'Why the conclusion still holds against this evidence…' : 'What the evidence changed…'}
                  style={{ resize: 'vertical' }}
                />
                <span className="challenge-hint">
                  {answer === 'keep'
                    ? closed ? 'Kept on the record with your answer. The case stays closed.' : `Kept on the record with your answer. The case closes as ${conclusionLabel(stood)}.`
                    : 'Kept on the record with your answer, as the reason for the new conclusion.'}
                  {carriedFrom && ' Answered on the merged case; this case is not changed.'}
                </span>
              </label>
              <CloseStops caseId={caseId} active={closes} />
              {err && <div className="text-[13px]" style={{ color: 'var(--crit)' }}>{err}</div>}
              <div className="case-actions challenge-submit">
                <button type="button" className="btn ghost" onClick={() => { setAnswer(null); setErr('') }} disabled={busy}>Cancel</button>
                <button type="button" className="btn primary" onClick={() => void submit()} disabled={busy}>
                  {busy ? 'Saving…' : closes ? (answer === 'keep' ? 'Keep and close' : 'Change and close') : answer === 'keep' ? 'Keep' : 'Change'}
                </button>
              </div>
            </>
          )}
        </div>
      )}
      {!answered && challenge.open && !canAnswer && (
        <span className="case-closed-line">A person with case write access answers it here.</span>
      )}
    </section>
  )
}

/** A merged case's challenge the caller can't read: the placeholder line, naming nothing. */
export function RestrictedChallenge() {
  return (
    <section className="case-challenge" aria-label="Challenge on a restricted case">
      <p className="challenge-title">An action on a restricted case</p>
      <span className="case-closed-line">Only the readers of its case can see or answer it.</span>
    </section>
  )
}
