import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { approvalsApi, type ApprovalAction, type NeedsYouItem, type Reopen } from '../../services/api'
import { useAuth } from '../../contexts/AuthContext'
import { keepReason, reasonFor, refusalOf, useDecisionFail, useDecisionOffer } from '../../shared/decisionOffer'
import { HoldButton } from '../../shared/HoldButton'
import { ContainmentState, ContainmentTargets } from '../../shared/containment'
import { PRACTICE, PRACTICE_WORDS } from '../../shared/practice'
import { canApprove, chosenCandidate, containmentOf, undoable, useOwnAccount, vendorName, type ContainmentCandidate } from '../../shared/containmentRead'
import { CallArgs } from '../../shared/CallArgs'
import { ContainmentReview, TestAgain } from '../../shared/ContainmentReview'
import { ReopenAnswer } from '../../shared/ReopenAnswer'
import { ResponsibleLine } from '../../shared/Responsible'
import { StepScore } from '../../shared/StepScore'
import { TargetNamed } from '../../shared/TargetNamed'
import { DispositionMark, RECORD_ACCEPT_BODY, recordAcceptTitle, rejectWords } from '../../shared/disposition'
import { visibleText } from '../../shared/visibleText'
import { reviewWords } from '../../shared/review'
import { UtcTime } from '../../shared/UtcTime'
import { utcWhen } from '../../shared/utc'
import { responseStatus } from '../../shared/errorText'
import { ConfirmDialog } from '../../shared/ui'
import { useToast } from '../../shell/toast'
import { useFusedDecision } from '../../shell/useFusedDecision'
import { isCaseAskAction, narrativeOf } from './caseAsks'
import { evidenceFileUrl } from './caseFormat'

/** Each kind's undo verb and the state it undoes; a kind with none (a session revoke) has no undo. */
const UNDO: Record<string, { verb: string; done: string }> = {
  isolate_host: { verb: 'Release', done: 'contained' },
  disable_user: { verb: 'Enable', done: 'disabled' },
  block_ip: { verb: 'Unblock', done: 'blocked' },
  block_domain: { verb: 'Unblock', done: 'blocked' },
  block_agent: { verb: 'Unblock', done: 'blocked' },
  slow_agent: { verb: 'Unblock', done: 'slowed' },
  block_tool: { verb: 'Unblock', done: 'blocked' },
  revoke_grant: { verb: 'Restore', done: 'revoked' },
  block_request: { verb: 'Unblock', done: 'blocked' },
  contain_workload: { verb: 'Release', done: 'contained' },
  mark_ip: { verb: 'Unmark', done: 'marked' },
}
/** Needs you items answered beside their step: a review due (#7015), a failed containment test (#7678). */
const TEST_FAILED = 'containment_test_failed'
const BESIDE_STEP = new Set<string>(['containment_review', TEST_FAILED])
const pastOf = (verb: string) => (verb.endsWith('e') ? `${verb}d` : `${verb}ed`)
/** Read again on the needs block's interval, so a requested act shows its vendor's answer. */
const POLL_MS = 20_000

type Params = {
  containment?: unknown
  undoes?: string
  tool?: string
  args?: string
  until?: string
  ended?: string
  step_score?: unknown
  /** Whether the target is named in the case's telemetry evidence (#7711). */
  target_named?: unknown
  /** How the act's test came out (#7677): a weakness retest's held or failed (proven again), or a
   *  contain_workload's emulated step: held, failed or unknown, with the reason. */
  outcome?: { outcome?: string; run_id?: string; at?: string; reason?: string | null; answered?: { who?: string; at?: string; reason?: string } }
}
/** A rule a mark carrier found naming its list when it marked (#7597). */
type MarkRule = { rulebase?: string; name?: string; action?: string; group?: string }
type Result = { state?: string; would?: string; error?: string; vendor?: string; vendor_id?: string | number; run_by?: string; undone_by?: string; answer?: { list?: string; rules?: MarkRule[] } }
const paramsOf = (a: ApprovalAction) => (a.parameters ?? {}) as Params
const resultOf = (a: ApprovalAction) => (a.execution_result ?? {}) as Result
const undoesOf = (a: ApprovalAction) => paramsOf(a).undoes

/** An approved containment's state: held by a stop, running or interrupted (the server's reading,
 *  `attempt`), or what the vendor answered. '' for one Vigil does not send. */
function stateOf(a: ApprovalAction): string {
  if (a.status === 'approved') {
    if (a.held) return 'held'
    if (undoesOf(a) || !a.attempt) return 'running'
    if (a.attempt.carried_by !== 'vigil') return ''
    return a.attempt.interrupted ? 'interrupted' : 'running'
  }
  if (a.status === 'failed') return 'failed'
  return resultOf(a).state ?? 'requested'
}

/** Statuses of a row the backend ran. `accepted` was recorded and nothing ran. */
const RAN = new Set(['approved', 'executed', 'failed'])
const OPEN = new Set(['held', 'running', 'requested'])

const FAIL = 'Could not update that decision'

/**
 * The case's asks, one list, each by its disposition. Execution, undo and run-again
 * sit on the accepted row; an undo is a lift on that act, not a row of its own.
 */
export function CaseRecommendations({ caseId, closed = false, needs, refreshKey, onRefused, onAnswered }: { caseId: string; /** this case is closed: Release and Run again reopen it first, with a reason (#7353) */ closed?: boolean; needs: NeedsYouItem[]; refreshKey: number; onRefused: () => void; onAnswered: () => void }) {
  const { can } = useAuth()
  const canDecide = can('post /api/approvals/{action_id}/undo')
  const offerOf = useDecisionOffer()
  const failText = useDecisionFail(FAIL)
  const [rows, setRows] = useState<ApprovalAction[]>([])
  const [failed, setFailed] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ id: string; text: string } | null>(null)
  const [confirming, setConfirming] = useState<ApprovalAction | null>(null)
  // a Release or Run again on a closed case, waiting for the reason that reopens it
  const [asking, setAsking] = useState<{ id: string; label: string; call: (reopen: Reopen) => Promise<unknown> } | null>(null)
  const [rejecting, setRejecting] = useState<string | null>(null)
  const [reason, setReason] = useState('')
  const [picked, setPicked] = useState<Record<string, string | null>>({})
  const [why, setWhy] = useState<Record<string, string>>({})
  const own = useOwnAccount()
  const ticket = useRef(0)
  const { pending, settled } = useToast()
  const seenSettled = useRef(settled)

  const load = useCallback(async () => {
    const mine = ++ticket.current
    try {
      const res = await approvalsApi.list({ case_id: caseId })
      if (mine !== ticket.current) return
      const actions = res.data.actions
      setRows(actions)
      setFailed(false)
      setNotice((held) => {
        if (!held) return held
        const row = actions.find((action) => action.action_id === held.id)
        return row?.disposition === 'proposed' ? held : null
      })
    } catch {
      if (mine === ticket.current) setFailed(true)
    }
  }, [caseId])

  useEffect(() => {
    void load()
    const timer = window.setInterval(() => void load(), POLL_MS)
    return () => window.clearInterval(timer)
  }, [load, refreshKey, closed])

  useEffect(() => {
    if (seenSettled.current === settled) return
    seenSettled.current = settled
    void load()
  }, [settled, load])

  const onRefuse = useCallback((err: unknown, sourceId: string) => {
    const text = failText(err)
    if (responseStatus(err) === 409) setNotice({ id: sourceId, text })
    return text
  }, [failText])
  const fused = useFusedDecision(onRefuse)

  const act = async (id: string, call: () => Promise<unknown>, propose = false) => {
    if (busy) return
    setBusy(id)
    setError(null)
    try {
      await call()
    } catch (e) {
      const text = failText(e)
      // An item rule changed under the page: read the item again
      if (refusalOf(e)) onRefused()
      // A carrier mismatch on a proposal is shown on that step. Undo and run-again
      // stay the section alert: the row is no longer proposed, so a step notice would be cleared.
      if (propose && responseStatus(e) === 409) setNotice({ id, text })
      else setError(text)
    } finally {
      setBusy(null)
      await load()
    }
  }

  const clearNotice = (id: string) => setNotice((held) => (held?.id === id ? null : held))

  const accept = (a: ApprovalAction) => {
    const id = a.action_id ?? ''
    if (!id || busy || pending.includes(id)) return
    if (a.can_carry_out === false) {
      setConfirming(a)
      return
    }
    const candidate = chosenCandidate(containmentOf(paramsOf(a).containment), picked[id] ?? null)
    clearNotice(id)
    if (a.reversibility === 'reversible') fused.approve({ source_id: id, title: a.title || 'this step' }, candidate)
    else void act(id, () => approvalsApi.approve(id, candidate), true)
  }

  const commitRecord = (a: ApprovalAction) => {
    const id = a.action_id ?? ''
    setConfirming(null)
    if (!id) return
    clearNotice(id)
    void act(id, () => approvalsApi.approve(id, undefined, true), true)
  }

  const reject = (a: ApprovalAction) => {
    const text = reason.trim()
    if (!text || a.disposition !== 'proposed') return
    const id = a.action_id ?? ''
    clearNotice(id)
    setRejecting(null)
    setReason('')
    keepReason(id, text)
    fused.reject({ source_id: id, title: a.title || 'this step' }, text, {
      done: () => keepReason(id, ''),
      // A refused reject opens its form again with what was typed
      fail: () => {
        setRejecting(id)
        setReason(text)
      },
    })
  }

  const asks = rows.filter((a) => isCaseAskAction(a) && !undoesOf(a))
  const lifts = new Map<string, ApprovalAction>()
  for (const a of rows) {
    const of = undoesOf(a)
    if (of && !lifts.has(of)) lifts.set(of, a)
  }
  // Due for review (#7015), or its test failed (#7678), and not among the asks above (a run carried it out): listed on its own.
  const asked = new Set(asks.map((a) => a.action_id))
  const unlisted = needs.filter((item) => BESIDE_STEP.has(item.kind) && !item.restricted && !asked.has(item.source_id))
  const unlistedLabel = unlisted.every((item) => item.kind === 'containment_review') ? 'Containment to review' : 'Containment to answer'
  if (asks.length === 0 && unlisted.length === 0) {
    return failed ? (
      <section className="case-needs case-recs" aria-label="Recommendations">
        <p role="alert" className="needs-error">Could not load recommendations</p>
      </section>
    ) : null
  }

  const title = confirming ? visibleText(confirming.title || 'this step') : ''

  return (
    <section className="case-needs case-recs" aria-label="Recommendations">
      {unlisted.length > 0 && (
        <div className="needs-more">
          <h3>{unlistedLabel} · {unlisted.length}</h3>
          <ul aria-label={unlistedLabel}>
            {unlisted.map((item) => (
              <li key={`${item.kind}:${item.source_id}`}>
                <div className="needs-row">
                  <span className="needs-row-title">{visibleText(item.title)}</span>
                </div>
                <ContainmentReview item={item} onAnswered={onAnswered} buttonClass="btn neutral" />
              </li>
            ))}
          </ul>
        </div>
      )}
      {asks.length > 0 && <div className="needs-more">
        <h3>Recommendations · {asks.length}</h3>
        {failed && <p role="alert" className="needs-error">Could not refresh recommendations; this list may be out of date</p>}
        {error && <p role="alert" className="needs-error">{error}</p>}
        <ul aria-label="Recommendations">
          {asks.map((a) => {
            const id = a.action_id ?? ''
            const proposed = a.disposition === 'proposed'
            const containment = containmentOf(paramsOf(a).containment)
            const recording = a.can_carry_out === false
            const noTarget = !recording && !!containment && containment.candidates.length === 0
            const ready = recording || canApprove(containment, picked[id] ?? null)
            const locked = busy !== null || pending.includes(id)
            const offer = offerOf(needs.find((item) => item.source_id === id))
            const params = paramsOf(a)
            const ran = RAN.has(a.status ?? '')
            const narrative = narrativeOf(a.reason)
            return (
              <li key={id || a.title}>
                <div className="needs-row">
                  <DispositionMark disposition={a.disposition} />
                  <span className="needs-row-title">{visibleText(a.title || 'Recommendation')}</span>
                  {proposed && (
                    <div className="needs-actions">
                      {!offer.approve ? (
                        offer.note && <span className="needs-blocked">{offer.note}</span>
                      ) : noTarget ? null : a.reversibility !== 'reversible' && !recording ? (
                        <HoldButton
                          label="Accept"
                          name={`Accept ${a.title || 'this step'}`}
                          disabled={locked || !ready}
                          onConfirm={() => accept(a)}
                        />
                      ) : (
                        <button
                          type="button"
                          className="btn primary"
                          aria-label={`Accept ${a.title || 'this step'}`}
                          disabled={locked || !ready}
                          onClick={() => accept(a)}
                        >
                          Accept
                        </button>
                      )}
                      {offer.reject && (
                        <button
                          type="button"
                          className="btn neutral"
                          aria-label={`Reject ${a.title || 'this step'}`}
                          aria-expanded={rejecting === id}
                          disabled={locked}
                          onClick={() => {
                            setRejecting((open) => (open === id ? null : id))
                            setReason(reasonFor(id))
                          }}
                        >
                          Reject
                        </button>
                      )}
                    </div>
                  )}
                </div>
                {proposed && <CallArgs tool={params.tool} args={params.args} />}
                {proposed && containment && (
                  <ContainmentTargets
                    containment={containment}
                    picked={picked[id] ?? null}
                    onPick={(candidate) => setPicked((all) => ({ ...all, [id]: candidate }))}
                    group={id}
                  />
                )}
                {proposed && params.step_score != null && (
                  <div className="needs-row-score">
                    <span className="needs-row-score-label">Step score</span>
                    <StepScore score={params.step_score} />
                  </div>
                )}
                {!undoesOf(a) && <TargetNamed value={params.target_named} />}
                {proposed && !a.restricted && reviewWords(a.review) && (
                  <p className="needs-row-reason">{reviewWords(a.review)}</p>
                )}
                {(params.outcome?.outcome || a.test) && (
                  <RetestLine
                    action={a}
                    // the failed test's item beside the step offers Test again itself
                    again={!needs.some((item) => item.kind === TEST_FAILED && item.source_id === id)}
                    onQueued={() => void load()}
                  />
                )}
                {a.disposition === 'accepted' && <AcceptedLine action={a} />}
                {a.disposition === 'rejected' && <DecidedLine who={a.approved_by} reason={a.rejection_reason} />}
                {a.disposition === 'rejected' && <AttemptLine action={a} state="rejected" />}
                {a.disposition === 'not_taken' && (
                  <DecidedLine who={a.approved_by} at={a.approved_at} reason={a.rejection_reason} />
                )}
                {a.disposition === 'ended' && a.rejection_reason && <p className="needs-row-reason">{a.rejection_reason}</p>}
                {notice?.id === id && <p role="alert" className="needs-error">{notice.text}</p>}
                {a.disposition === 'accepted' && ran && (
                  <Execution
                    action={a}
                    lift={lifts.get(id)}
                    canDecide={canDecide}
                    busy={locked}
                    why={why[id] ?? ''}
                    own={own}
                    onWhy={(text) => setWhy((all) => ({ ...all, [id]: text }))}
                    onUndo={(undoWhy) => {
                      if (closed) setAsking({ id, label: 'Reopen and release', call: (reopen: Reopen) => approvalsApi.undo(id, undoWhy, reopen) })
                      else void act(id, () => approvalsApi.undo(id, undoWhy))
                    }}
                    onAgain={() => {
                      const result = resultOf(a)
                      // An interrupted act is sent to the target already approved.
                      const target = !a.attempt?.interrupted && result.vendor && result.vendor_id !== undefined ? `${result.vendor}:${result.vendor_id}` : undefined
                      if (closed) setAsking({ id, label: 'Reopen and run again', call: (reopen: Reopen) => approvalsApi.approve(id, target, undefined, reopen) })
                      else void act(id, () => approvalsApi.approve(id, target))
                    }}
                  />
                )}
                {asking?.id === id && (
                  <ReopenAnswer
                    cases={[caseId]}
                    busy={busy !== null}
                    label={asking.label}
                    onCancel={() => setAsking(null)}
                    onSubmit={(reason, pick) => {
                      const { call } = asking
                      setAsking(null)
                      void act(id, async () => {
                        await call({ reason, caseId: pick })
                        // the case is open now: its page reads it again
                        onAnswered()
                      })
                    }}
                  />
                )}
                {a.disposition === 'accepted' && !a.restricted && <Standing action={a} />}
                {a.disposition === 'accepted' && !a.restricted && a.capture && <CaptureLine capture={a.capture} caseId={caseId} />}
                {a.after && <AfterLine action={a} />}
                {a.disposition === 'accepted' && !a.restricted && (() => {
                  // Due for review (#7015): kept, given an end time or released, here beside the step.
                  // A failed containment test (#7678) is answered the same way, here beside the step; an act can have both.
                  const beside = needs.filter((item) => BESIDE_STEP.has(item.kind) && item.source_id === id && !item.restricted)
                  const review = beside.find((item) => item.kind === 'containment_review')
                  const tests = beside.filter((item) => item.kind === TEST_FAILED).map((item) => (
                    <ContainmentReview key={item.kind} item={item} onAnswered={onAnswered} buttonClass="btn neutral" onCase />
                  ))
                  // The review item shows who answers itself: one line a step, not two.
                  return <>{tests}{review ? <ContainmentReview item={review} onAnswered={onAnswered} buttonClass="btn neutral" onCase /> : (
                    <ResponsibleLine
                      actionId={id}
                      responsible={a.responsible}
                      state={a.responsible_state}
                      can={a.can_change_responsible ?? false}
                      closed={!!a.reopen_cases?.length}
                      cases={a.reopen_cases ?? []}
                      onChanged={() => { void load(); onAnswered() }}
                      className="needs-row-reason"
                    />
                  )}</>
                })()}
                {proposed && narrative && <p className="needs-row-reason">{narrative}</p>}
                {proposed && rejecting === id && (
                  <form
                    className="needs-reject"
                    onSubmit={(event) => {
                      event.preventDefault()
                      reject(a)
                    }}
                  >
                    <label htmlFor={`reject-${id}`}>{rejectWords(containment || params.tool ? 'containment' : 'other')}</label>
                    <textarea
                      id={`reject-${id}`}
                      className="feedback-box"
                      aria-label="Rejection reason"
                      value={reason}
                      onChange={(event) => {
                        setReason(event.target.value)
                        keepReason(id, event.target.value)
                      }}
                      placeholder="Why is this being rejected?"
                      autoFocus
                    />
                    <button type="submit" className="btn neutral" disabled={locked || !reason.trim()}>
                      Confirm reject
                    </button>
                  </form>
                )}
              </li>
            )
          })}
        </ul>
      </div>}
      <ConfirmDialog
        open={confirming !== null}
        title={recordAcceptTitle(title)}
        body={RECORD_ACCEPT_BODY}
        confirmLabel="Accept"
        danger={false}
        busy={busy !== null}
        onConfirm={() => confirming && commitRecord(confirming)}
        onClose={() => setConfirming(null)}
      />
    </section>
  )
}

function DecidedLine({ who, at, reason }: { who?: string | null; at?: string | null; reason?: string | null }) {
  if (!who && !at && !reason) return null
  return (
    <p className="needs-row-reason">
      {who && <>by {who}</>}
      {at && <>{who ? ' · ' : ''}<UtcTime at={at} utc /></>}
      {reason && <span className="rec-reason">{reason}</span>}
    </p>
  )
}

function AcceptedLine({ action }: { action: ApprovalAction }) {
  const ran = RAN.has(action.status ?? '')
  const practice = resultOf(action).state === PRACTICE
  const params = paramsOf(action)
  return (
    <>
      <p className="needs-row-reason">
        {action.approved_by && <>by {action.approved_by}</>}
        {action.approved_at && <>{action.approved_by ? ' · ' : ''}<UtcTime at={action.approved_at} utc /></>}
        {!ran && <span className="rec-reason">{practice ? PRACTICE_WORDS : 'not carried out by Vigil'}</span>}
      </p>
      {/* What Vigil would have done on practice data, which it never acts on (#7216). */}
      {practice && !params.tool && resultOf(action).would && (
        <p className="needs-row-reason">Vigil would have {resultOf(action).would}.</p>
      )}
      {practice && params.tool && (
        <>
          <p className="needs-row-reason">Vigil would have run:</p>
          <CallArgs tool={params.tool} args={params.args} />
        </>
      )}
    </>
  )
}

/** What the address did after a carried-out address act (#7600): findings naming it since. No cause. */
function AfterLine({ action }: { action: ApprovalAction }) {
  const { count, last_at: last } = action.after ?? { count: 0 }
  const since = `naming ${action.target} since it was carried out`
  return (
    <p className="needs-row-reason">
      {count === 0 ? `No findings ${since}` : `${count} ${count === 1 ? 'finding' : 'findings'} ${since}`}
      {count > 0 && last && <> · <UtcTime at={last} utc /></>}
    </p>
  )
}

const NOT_RECORDED = 'not recorded'

/** The answers beside Accepted that the server derives: whether it holds now, who accepted it,
 *  who ran it and what permitted it. A step Vigil doesn't carry out is one Vigil doesn't know. */
function Standing({ action }: { action: ApprovalAction }) {
  const f = action.in_force
  if (!f) return null
  const unknown = action.can_carry_out === false || (!!action.attempt && action.attempt.carried_by !== 'vigil')
  const ranBy = resultOf(action).state === PRACTICE ? 'nobody (practice data)' : unknown ? 'outside Vigil' : resultOf(action).run_by ?? NOT_RECORDED
  return (
    <>
      {unknown && <p className="needs-row-reason">Result: Vigil doesn't know</p>}
      <p className="needs-row-reason">{f.words}</p>
      <p className="needs-row-reason">
        Accepted by: {action.approved_by ?? NOT_RECORDED} · Run by: {ranBy} · Permitted by: {action.permitted_by ?? NOT_RECORDED}
      </p>
    </>
  )
}

/** States the capture is recorded at: they carry its time. */
const CAPTURE_TIMED = new Set(['asked', 'arrived', 'failed', 'kept in tool'])

/** An isolation's host capture (#7658), as the server words it: only arrived has a package,
 *  and only that one downloads. A kept-in-tool location stays text: Vigil does not follow it. */
function CaptureLine({ capture, caseId }: { capture: NonNullable<ApprovalAction['capture']>; caseId: string }) {
  const { can } = useAuth()
  const download = capture.has_file && capture.evidence_id != null && can('get /api/v1/cases/{case_id}/evidence/{evidence_id}/file')
  return (
    <p className={capture.state === 'failed' ? 'needs-row-reason needs-error' : 'needs-row-reason'}>
      {capture.words}
      {capture.at && CAPTURE_TIMED.has(capture.state) && <> · <UtcTime at={capture.at} utc /></>}
      {download && (
        <>
          {' · '}
          <a className="text-accent-2 no-underline hover:underline" href={evidenceFileUrl(capture.case_id ?? caseId, capture.evidence_id!)} download>
            Download
          </a>
        </>
      )}
    </p>
  )
}

function Execution({
  action,
  lift,
  canDecide,
  busy,
  why,
  own,
  onWhy,
  onUndo,
  onAgain,
}: {
  action: ApprovalAction
  lift: ApprovalAction | undefined
  canDecide: boolean
  busy: boolean
  why: string
  own: (candidate: ContainmentCandidate) => boolean
  onWhy: (text: string) => void
  onUndo: (why?: string) => void
  onAgain: () => void
}) {
  const result = resultOf(action)
  const state = stateOf(action)
  const liftState = lift ? stateOf(lift) : null
  const undo = UNDO[action.action_type ?? '']
  const verb = undo?.verb ?? ''
  const candidate = containmentOf(paramsOf(action).containment)?.candidates.find(
    (c) => c.vendor === result.vendor && String(c.vendor_id) === String(result.vendor_id),
  )
  const liftable = canDecide && !!undo && state === undo.done && (!candidate || undoable(candidate)) && !(liftState && OPEN.has(liftState))
  const id = action.action_id ?? ''
  const end = paramsOf(action)
  const retry = state === 'failed' || state === 'interrupted'
  return (
    <>
      {(state || liftable || (canDecide && retry)) && <div className="needs-row">
        {state && <ContainmentState state={state} />}
        {(liftable || (canDecide && retry)) && (
          <div className="needs-actions">
            {liftable && (
              <HoldButton
                label={`Hold to ${verb.toLowerCase()}`}
                name={`Hold to ${verb.toLowerCase()} ${action.target}`}
                disabled={busy}
                onConfirm={() => onUndo(why.trim() || undefined)}
              />
            )}
            {canDecide && retry && (
              <button type="button" className="btn neutral" disabled={busy} onClick={onAgain}>
                Run again
              </button>
            )}
          </div>
        )}
      </div>}
      {result.vendor && (
        <p className="needs-row-reason">
          {candidate?.carrier ?? vendorName(result.vendor)}
          {String(result.vendor_id ?? '') !== action.target && <> · <code>{String(result.vendor_id ?? '')}</code></>}
          {candidate && candidate.name !== action.target && ` · ${candidate.name}`}
        </p>
      )}
      {!!result.answer?.rules?.length && <MarkRules list={result.answer.list} rules={result.answer.rules} />}
      {end.until && (
        <p className="needs-row-reason">
          Ends {utcWhen(end.until) ?? end.until} UTC
          {end.ended && !lift && ` · ending now: ${end.ended}`}
        </p>
      )}
      {candidate && own(candidate) && <p className="contain-own">This is your own account.</p>}
      {liftable && (
        <div className="contain-why">
          <label htmlFor={`undo-why-${id}`}>Why? Optional; later runs read it once the release is confirmed, where Vigil keeps notes on the target. For 7 days only a person may redo this act here.</label>
          <textarea
            id={`undo-why-${id}`}
            className="feedback-box"
            rows={2}
            maxLength={2000}
            value={why}
            onChange={(event) => onWhy(event.target.value)}
            placeholder={`Why is ${action.target} being ${pastOf(verb).toLowerCase()}?`}
            disabled={busy}
          />
        </div>
      )}
      {state === 'failed' && result.error && <p className="needs-error">{result.vendor ? vendorName(result.vendor) : 'The vendor'} answered: {result.error}</p>}
      <AttemptLine action={action} state={state} />
      {lift && <LiftLine lift={lift} state={liftState!} verb={verb} of={id} />}
    </>
  )
}

/** A contain_workload's test state while it has no result (#7677), in words; awaiting_result's reason says so itself. */
const TEST_STATE: Record<string, string> = { due: 'Test due', not_tested: 'Not tested', testing: 'Testing' }
const IN_FORCE_STATES = new Set(['in_force', 'cant_tell'])

/** How Vigil's test of the act came out, in plain words, and when: a weakness retest, or a
 *  contain_workload's emulated step in its workload, with its run; or, with no result yet, why
 *  it is due or not tested. A contain_workload in force offers Test again (#7678). */
function RetestLine({ action, again, onQueued }: { action: ApprovalAction; again: boolean; onQueued: () => void }) {
  const retest = paramsOf(action).outcome
  const test = action.test
  const workload = action.action_type === 'contain_workload'
  const at = utcWhen(retest?.at)
  const words = !retest?.outcome
    ? test && (test.state === 'awaiting_result' ? test.reason : `${TEST_STATE[test.state] ?? test.state}: ${test.reason}`)
    : workload
      ? retest.outcome === 'held'
        ? 'Test held: the policy stopped the emulated step'
        : retest.outcome === 'failed'
          ? 'Test failed: the emulated step ran to its end while this was in force'
          : `Test unknown${retest.reason ? `: ${retest.reason}` : ''}`
      : retest.outcome === 'held'
        ? 'Retest held: it did not prove the weakness again'
        : retest.outcome === 'failed' ? 'Retest failed: it proved the weakness again' : `Retest: ${retest.outcome}`
  const kept = retest?.outcome === 'failed' ? retest.answered : undefined
  const offer = again && workload && !action.restricted && IN_FORCE_STATES.has(action.in_force?.state ?? '')
  return (
    <>
      {words && (
        <p className="needs-row-reason">
          {words}
          {at && ` · ${at} UTC`}
          {workload && retest?.run_id && <> · <Link to={`/workflows?run=${encodeURIComponent(retest.run_id)}`}>its run</Link></>}
          {kept && <> · kept by {kept.who ?? 'someone'}{kept.reason ? `: “${kept.reason}”` : ''}</>}
        </p>
      )}
      {offer && action.action_id && (
        <div className="review-actions">
          <TestAgain actionId={action.action_id} buttonClass="btn neutral" onQueued={onQueued} />
        </div>
      )}
    </>
  )
}

/** The site's own rules a mark found naming its list: Vigil says they named it, not what they do. */
function MarkRules({ list, rules }: { list?: string; rules: MarkRule[] }) {
  return (
    <p className="needs-row-reason">
      Rules naming {list ? <code>{list}</code> : 'the list'} when marked:{' '}
      {rules.map((r, i) => (
        <span key={`${r.rulebase}/${r.name}`}>
          {i > 0 && '; '}
          {r.rulebase} rule <code>{r.name}</code> ({r.action || 'no action'}) on group <code>{r.group}</code>
        </span>
      ))}
      . Vigil does not claim what they do.
    </p>
  )
}

/** What Vigil knows and doesn't of an act's attempts, from the server's `attempt` reading. */
function AttemptLine({ action, state }: { action: ApprovalAction; state: string }) {
  const at = action.attempt
  if (!at) return state === 'held' ? <p className="needs-row-reason">Held by the stop.</p> : null
  const earlier = (head: string) =>
    at.unanswered_at && (
      <>
        {head} earlier attempt, set going <UtcTime at={at.unanswered_at} utc />
        {at.unanswered_by && ` by ${at.unanswered_by}`}, has no recorded answer
      </>
    )
  if (at.carried_by === 'run') return <p className="needs-row-reason">Carried out by the run that asked for it, not by Vigil.</p>
  if (at.carried_by === 'nobody') return <p className="needs-row-reason">Not carried out by Vigil.</p>
  const going = at.set_going_at && <UtcTime at={at.set_going_at} utc />
  // A call the tool didn't answer in time (#7169) says so; any other lost answer says only that none was recorded.
  const unanswered = at.timed_out ? "The tool didn't answer within the act timeout" : 'No answer was recorded'
  if (state === 'held') {
    return (
      <p className="needs-row-reason">
        Held by the stop.{' '}
        {at.started ? <>Releasing it will not send it: {earlier('an')} and may have reached the tool.</> : 'Releasing it from the stop sends it.'}
      </p>
    )
  }
  if (state === 'interrupted') {
    return (
      <p className="needs-row-reason">
        {at.started
          ? <>Set going {going}. {unanswered}, so Vigil cannot tell whether it took effect.{' '}
              {at.read_back ? 'The tool is being asked, and a host it shows contained is recorded as found in place.' : "The tool can't be read back for this act."}{' '}
              Running it again may repeat it.</>
          : <>Approved or released {going}; it was never sent.</>}
      </p>
    )
  }
  if (state === 'running' && at.started) return <p className="needs-row-reason">Set going {going}; {at.timed_out ? `the tool didn't answer in time, so Vigil can't tell yet whether it took effect${at.read_back ? '. The tool is being asked' : ''}` : 'no answer yet'}.</p>
  // After a refused or failed rerun, or a request not yet read done: the earlier start stands.
  if (at.started && at.unanswered_at) return <p className="needs-row-reason">{earlier('An')} and {state === 'rejected' ? 'may have reached the tool' : 'may be in force'}.</p>
  return null
}

/** The newest Release or Enable on an act: who did it and where it stands. */
function LiftLine({ lift, state, verb, of }: { lift: ApprovalAction; state: string; verb: string; of: string }) {
  // The undoer's reason, Vigil's own or a person's, after "<name> undid <id>: ".
  const said = lift.reason?.split(`undid ${of}: `)[1]
  const by = lift.approved_by ? ` by ${lift.approved_by}${said ? ` (${said})` : ''}` : ''
  if (state === 'failed') return <p className="needs-error">{verb}{by} failed: {resultOf(lift).error ?? 'the vendor refused it'}</p>
  if (state === 'held') return <p className="needs-row-reason">{verb}{by} is held by the stop.</p>
  if (OPEN.has(state)) return <p className="needs-row-reason">{verb}{by} requested; waiting for the vendor.</p>
  return <p className="needs-row-reason">{pastOf(verb)}{by}.</p>
}
