import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../contexts/AuthContext'
import { approvalsApi, autonomyApi, type NeedsYouItem } from '../services/api'
import { notifyCasesChanged } from '../screens/cases/useCases'
import { errorText } from './errorText'
import { ReopenAnswer } from './ReopenAnswer'
import { UtcTime } from './UtcTime'
import { visibleText } from './visibleText'
import './kit.css'

const TEST_AGAIN = 'post /api/autonomy/emulation/test-containment/{action_id}'

/** The test's run, linked to its page. */
export function TestRun({ runId }: { runId?: string | null }) {
  if (!runId) return null
  return <> · run <Link to={`/workflows?run=${encodeURIComponent(runId)}`} className="font-mono">{runId}</Link></>
}

/** Test again on a contain_workload (#7677): queues one emulated step in its workload. A refusal
 *  shows the endpoint's own words. Hidden from a role that may not start a run. */
export function TestAgain({ actionId, buttonClass, onStarted }: { actionId: string; buttonClass: string; onStarted?: () => void }) {
  const { can } = useAuth()
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState<{ ok: boolean; text: string } | null>(null)
  if (!can(TEST_AGAIN)) return null
  const run = async () => {
    if (busy) return
    setBusy(true)
    setSaid(null)
    try {
      const res = await autonomyApi.testContainment(actionId)
      setSaid({ ok: true, text: `Test queued on ${res.data.workload}` })
      onStarted?.()
    } catch (err) {
      setSaid({ ok: false, text: errorText(err, 'Could not start the test') })
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <button type="button" className={buttonClass} disabled={busy} onClick={() => void run()}>Test again</button>
      {said && <span className={said.ok ? 'review-line' : 'review-line review-error'} role={said.ok ? 'status' : 'alert'}>{said.text}</span>}
    </>
  )
}

type Answer = 'keep' | 'release'

/**
 * A contain_workload whose test failed and no one answered (#7678): the workload, the policy and the
 * failed run, and three answers. Keep and Release need a reason; on a closed case it also reopens it.
 * Keep does not lift the hold on the rule's next unattended enforcement. `onCase`: the step beside it
 * already says whether it holds.
 */
export function ContainmentTestFailed({ item, onAnswered, buttonClass, onCase = false }: { item: NeedsYouItem; onAnswered: () => void; buttonClass: string; onCase?: boolean }) {
  const { can } = useAuth()
  const test = item.containment_test
  const [mode, setMode] = useState<Answer | null>(null)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [first, setFirst] = useState<{ who?: string | null; at: string; reason: string } | null>(null)
  if (!test) return null
  const verb = test.undo_verb
  const workload = visibleText(test.workload || test.target || item.title)
  const mayAnswer = test.can_answer && !first

  const submit = async (why: string, caseId?: string) => {
    if (!mode || busy) return
    setBusy(true)
    setError(null)
    try {
      if (mode === 'keep') {
        const res = await approvalsApi.testKeep(item.source_id, {
          run_id: test.run_id ?? '',
          reason: why,
          ...(caseId ? { reopen_case_id: caseId } : {}),
        })
        if (!res.data.answered) {
          // Someone answered first: it stands, and nothing was changed.
          setFirst(res.data.answer)
          setMode(null)
          return
        }
      } else {
        const res = await approvalsApi.undo(item.source_id, why, test.case_closed ? { reason: why, caseId } : undefined)
        // The tool's refusal still answers 200, on a failed undo row: still in force, so say why.
        const undone = (res.data as { action?: { status?: string; execution_result?: { error?: string } | null } }).action
        if (undone?.status === 'failed') {
          setError(`The release failed: ${undone.execution_result?.error || 'the tool refused it'}`)
          return
        }
      }
      if (test.case_closed) notifyCasesChanged()
      onAnswered()
    } catch (err) {
      setError(errorText(err, mode === 'keep' ? 'Could not keep it' : `Could not ${verb.toLowerCase()} it`))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="review">
      {!onCase && <p className="review-line">{test.in_force}</p>}
      <p className="review-line">
        Test failed on {workload} under policy {visibleText(test.policy ?? 'not recorded')}
        {test.reason && <>: {visibleText(test.reason)}</>}
        {test.at && <> · <UtcTime at={test.at} utc /></>}
        <TestRun runId={test.run_id} />
      </p>
      <p className="review-line">Until a later test holds or a person approves one, only a person may enforce this policy.</p>
      {test.case_closed && <p className="review-line">This case is closed. Keep or {verb} reopens it with your reason.</p>}
      {first && (
        <p className="review-line" role="status">
          Already kept by {first.who ?? 'someone'} · <UtcTime at={first.at} utc />: “{first.reason}”. Nothing was changed.
        </p>
      )}
      <div className="review-actions">
        {mode === null ? (
          <>
            <TestAgain actionId={item.source_id} buttonClass={buttonClass} onStarted={onAnswered} />
            {mayAnswer && can('post /api/approvals/{action_id}/undo') && (
              <button type="button" className={buttonClass} onClick={() => { setMode('release'); setError(null) }}>{verb}</button>
            )}
            {mayAnswer && can('post /api/approvals/{action_id}/test-keep') && (
              <button type="button" className={buttonClass} onClick={() => { setMode('keep'); setError(null) }}>Keep</button>
            )}
          </>
        ) : test.case_closed ? (
          <ReopenAnswer
            cases={item.case_ids ?? []}
            busy={busy}
            label={mode === 'keep' ? 'Reopen and keep it' : `Reopen and ${verb.toLowerCase()}`}
            onCancel={() => setMode(null)}
            onSubmit={(why, caseId) => void submit(why, caseId)}
          />
        ) : (
          <form
            className="review-form"
            onSubmit={(event) => {
              event.preventDefault()
              void submit(reason.trim())
            }}
          >
            <label>
              {mode === 'keep' ? 'Why keep it after a failed test? Kept with who answered and when.' : `Why is ${workload} being released?`}
              <textarea
                className="feedback-box"
                rows={2}
                maxLength={2000}
                value={reason}
                disabled={busy}
                autoFocus
                onChange={(event) => setReason(event.target.value)}
              />
            </label>
            <div className="review-actions">
              <button type="submit" className={buttonClass} disabled={busy || !reason.trim()}>
                {mode === 'keep' ? 'Keep it' : verb}
              </button>
              <button type="button" className={buttonClass} disabled={busy} onClick={() => setMode(null)}>Cancel</button>
            </div>
          </form>
        )}
      </div>
      {error && <p className="review-line review-error" role="alert">{error}</p>}
    </div>
  )
}
