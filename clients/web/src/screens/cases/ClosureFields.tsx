import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { casesApi, type NeedsYouItem } from '../../services/api'
import { FALSE_POSITIVE_CAUSES, type FalsePositiveCause } from '../../shared/falsePositiveCause'
import { Popup, Select } from '../../shared/ui'
import { ContainmentAnswer } from '../../shared/ContainmentAnswer'
import { FailedStepControls } from '../../shared/FailedStepControls'
import { inputCls } from './CaseSections'
import type { Schema } from '../../services/apiTypes'
import { CaseConflicts, type CaseConflict } from './CaseConflicts'
import { FeedIndicators } from './FeedIndicators'
import { caseConflicts, errorDetail, refusedText } from './caseFormat'
import { useAuth } from '../../contexts/AuthContext'
import { API_CATEGORY, CLOSURE_CATEGORIES, closureLabel } from './useCases'
import { UtcTime } from '../../shared/UtcTime'

/** What a closer says a Case turned out to be. `duplicate` is bookkeeping rather
 *  than a determination, so it records a category and mints no verdict. */
export type ClosureCategory = (typeof CLOSURE_CATEGORIES)[number]['value']

/** A close form's category before anyone picks one. Nothing is preselected: a
 *  default would record a determination the closer never made. */
export type ClosureChoice = ClosureCategory | ''

/** The close stays disabled until a category is chosen; "Not determined" is on offer so this never blocks. */
const CLOSURE_CHOICE_NEEDED = 'Choose what it turned out to be to close the case.'

/** The two outcomes that say the activity was not real. */
const NOT_REAL: readonly string[] = ['false_alarm', 'expected_activity']

/** The determination the epic exists for. "It is benign" with nothing behind it
 *  is the one claim nobody can weigh later, so it is the one reason required. */
export function closureProblem(category: ClosureChoice, reason: string): string | null {
  return NOT_REAL.includes(category) && !reason.trim()
    ? `Say why this is ${category === 'false_alarm' ? 'a false alarm' : 'expected activity'} — it becomes the reason on the record.`
    : null
}

/** Causes a false alarm may name: "Expected activity" is its own outcome now (#7007). */
const FALSE_ALARM_CAUSES = FALSE_POSITIVE_CAUSES.filter((item) => item.value !== 'expected')

/** The body for `casesApi.closeCase`: the old word the API takes plus the exact
 *  `outcome` (#7007). A not-real close's reason is its own field. A false alarm
 *  always states the cause, null when none was chosen, so a re-close does not
 *  keep a cause this person did not pick; expected activity stores none. */
export function closurePayload(category: ClosureCategory, reason: string, cause: string) {
  const said = reason.trim() || undefined
  const known = FALSE_ALARM_CAUSES.find((item) => item.value === cause)
  const stated: FalsePositiveCause | null = known ? known.value : null
  return {
    closure_category: (API_CATEGORY[category] ?? category) as Schema<'ClosureInfo'>['closure_category'],
    ...(category in API_CATEGORY ? { outcome: category } : {}),
    ...(category === 'false_alarm'
      ? { false_positive_reason: said, false_positive_cause: stated }
      : category === 'expected_activity'
        ? { false_positive_reason: said }
        : { closure_notes: said }),
  }
}

const RUN_LINK = /\/workflows\?run=(\S+)/g

/** The server's block, with each run path as a link. The text itself is not edited here. */
function DispositionText({ text }: { text: string }) {
  const parts: ReactNode[] = []
  let last = 0
  for (const match of text.matchAll(RUN_LINK)) {
    const start = match.index ?? 0
    if (start > last) parts.push(text.slice(last, start))
    const href = match[0]
    parts.push(
      <Link key={start} to={href} onClick={(e) => e.stopPropagation()}>{href}</Link>,
    )
    last = start + href.length
  }
  if (last < text.length) parts.push(text.slice(last))
  return <div className="closure-dispositions">{parts}</div>
}

type Unsettled = Schema<'UnsettledItem'> & { run_id?: string; action_id?: string; run_again_id?: string | null; run_again_via?: string | null; timed?: boolean }

/** What a close now would record and go over, from one read (#7151): the disposition text,
 *  the open work (`close_check.unsettled` on the server) and its fingerprint, which a person's
 *  close sends back. On a closed case, also what its latest close went over. Null while it loads. */
export type ClosePreview = { text: string; unsettled: Unsettled[]; fingerprint: string; closedOver: string | null; failed?: boolean }

const UNREAD: ClosePreview = { text: '', unsettled: [], fingerprint: '', closedOver: null, failed: true }

export function useClosePreview(caseId: string, active: boolean) {
  const [preview, setPreview] = useState<ClosePreview | null>(null)
  // Bumped to read the list again, without blanking it, after a step is answered.
  const [again, setAgain] = useState(0)
  useEffect(() => {
    if (!active || !caseId) {
      setPreview(null)
      return
    }
    let cancelled = false
    casesApi.closureDispositions(caseId)
      .then(({ data }) => {
        if (!cancelled) setPreview({ text: data.text || '', unsettled: data.unsettled ?? [], fingerprint: data.unsettled_fingerprint ?? '', closedOver: data.closed_over ?? null })
      })
      .catch(() => { if (!cancelled) setPreview(UNREAD) })
    return () => { cancelled = true }
  }, [caseId, active, again])
  return [preview, setPreview, () => setAgain((n) => n + 1)] as const
}

/** The open work as it is now, from a 409 refusing a person's close: a run or step appeared after they looked. */
export function unsettledMoved(error: unknown): { unsettled: Unsettled[]; fingerprint: string } | null {
  const data = (error as { response?: { status?: number; data?: Partial<Schema<'CaseConflictResponse'>> } })?.response?.data
  return data?.unsettled && data.conflicts?.some((one) => one.field === 'unsettled')
    ? { unsettled: data.unsettled, fingerprint: data.unsettled_fingerprint ?? '' }
    : null
}

/** The fingerprint a person's close sends, so a run or step started since is caught. */
export const seenUnsettled = (preview: ClosePreview | null) => (preview?.fingerprint ? { unsettled_fingerprint: preview.fingerprint } : {})

/** A close's failed step as the controls read it: the controls show only to people who may decide (they check). */
const failedStepItem = (item: Unsettled) => ({
  kind: 'failed_step', source_id: item.action_id, title: '', reason: item.reason, created_at: '', reversibility: 'reversible',
  run_again_id: item.run_again_id, run_again_via: item.run_again_via, can_decide: true, closed_case: false,
}) as NeedsYouItem

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1)

/** What a close goes over, each item in the server's words, whatever its kind; a run links to where it is
 *  stopped, a step to where it is answered, and a failed step is answered here. `moved`: a close was refused because the list changed. */
export function UnsettledList({ preview, caseId, moved = false, onChanged }: { preview: ClosePreview | null; caseId: string; moved?: boolean; onChanged: () => void }) {
  // Tailwind, not the case page's classes: the close dialog renders outside it.
  const note = 'm-0 text-[12px] leading-[1.45] text-tx-2 [overflow-wrap:anywhere]'
  if (!preview) return <p className={note}>Checking what is still open on the case…</p>
  const intro = preview.failed
    ? <p className={note} style={{ color: 'var(--high)' }}>Couldn’t check what is still open on the case. Closing it goes over whatever is.</p>
    : preview.closedOver
      ? <p className={note}>Its last close went over {preview.closedOver}. Closing it again is not checked.</p>
      : null
  if (!preview.unsettled.length) return intro ?? <p className={note}>Nothing is left open on the case, so closing it stops no run and settles no step.</p>
  const link = 'text-accent-2 hover:underline whitespace-nowrap'
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <span className="text-xs font-semibold uppercase tracking-wide text-tx-3">Still open</span>
      {intro}
      {moved && (
        <p className="m-0 text-[12.5px] leading-[1.45]" style={{ color: 'var(--high)' }}>
          This changed after you looked, so the case was not closed. This is the list now, and what you typed is still here.
        </p>
      )}
      <ul className="m-0 flex list-none flex-col gap-1 p-0">
        {preview.unsettled.map((item, i) => (
          <li key={`${item.kind}-${item.run_id ?? item.action_id ?? i}`} className={note} style={item.kind === 'unchecked' ? { color: 'var(--high)' } : undefined}>
            {item.kind === 'unchecked' ? `Couldn’t check: ${item.reason}` : sentence(item.reason)}
            {item.run_id && <> · <Link className={link} to={`/workflows?run=${encodeURIComponent(item.run_id)}`}>Open run</Link></>}
            {item.kind === 'step' && item.action_id && <> · <Link className={link} to={`/cases?case=${encodeURIComponent(caseId)}`}>Answer on the case</Link></>}
            {item.kind === 'failed_step' && item.action_id && !item.action_id.startsWith('demo-') && (
              <div className="mt-1.5 mb-1.5 flex min-w-0 flex-wrap items-start gap-2 empty:hidden [&_form]:flex [&_form]:w-full [&_form]:flex-col [&_form]:items-start [&_form]:gap-1.5 [&_label]:text-[12px] [&_textarea]:w-full">
                <FailedStepControls item={failedStepItem(item)} variant="case" onChanged={onChanged} />
              </div>
            )}
            {item.kind === 'containment' && item.action_id && (
              <div className="mt-1.5 mb-1.5 flex min-w-0 flex-wrap items-center gap-2 empty:hidden [&_form]:w-full [&_label]:text-[12px]">
                <ContainmentAnswer actionId={item.action_id} timed={!!item.timed} onChanged={onChanged} />
              </div>
            )}
          </li>
        ))}
      </ul>
      <span className="text-[11.5px] leading-[1.45] text-tx-3">
        Settle them first, or close over them: live runs stop, proposed steps become Not taken by the closer, a failed step stays as it is, and the Record lists what the close went over.
      </span>
    </div>
  )
}

/** What closing now would record, above the buttons. Empty when there is nothing to record.
 *  Not a value of the reason field. */
export function ClosureDispositionNote({ text }: { text: string }) {
  if (!text) return null
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <span className="text-xs font-semibold uppercase tracking-wide text-tx-3">Recommendations</span>
      <DispositionText text={text} />
      <span className="text-[11.5px] font-normal normal-case tracking-normal text-tx-3 leading-[1.45]">
        Recorded with the closure. Not editable.
      </span>
    </div>
  )
}

/** The category and reason a Case is closed with; shared by Edit and Close so the rule has one home. */
export function ClosureFields({ category, reason, cause, onCategory, onReason, onCause, reasonNeeded = false }: {
  category: ClosureChoice
  reason: string
  cause: string
  /** The close answers an agent's challenge, so the reason is required (#7006). */
  reasonNeeded?: boolean
  onCategory: (c: ClosureCategory) => void
  onReason: (r: string) => void
  onCause: (c: string) => void
}) {
  return (
    <>
      <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
        <span>What it turned out to be</span>
        <Select value={category} placeholder="Choose one" onSelect={(v) => onCategory(v as ClosureCategory)} options={[...CLOSURE_CATEGORIES]} />
        {!category && (
          <span className="text-[11.5px] font-normal normal-case tracking-normal text-tx-3 leading-[1.45]">{CLOSURE_CHOICE_NEEDED}</span>
        )}
      </label>
      {category === 'false_alarm' && (
        <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
          <span>Cause</span>
          <Select
            value={cause}
            placeholder="Optional"
            onSelect={onCause}
            options={[{ value: '', label: 'Not given' }, ...FALSE_ALARM_CAUSES]}
          />
          <span className="text-[11.5px] font-normal normal-case tracking-normal text-tx-3 leading-[1.45]">
            Optional. Which kind of fix this is. Nothing chosen is recorded as no cause.
          </span>
        </label>
      )}
      <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
        <span>{category === 'false_alarm' ? 'Why it is a false alarm' : category === 'expected_activity' ? 'Why it is expected' : 'Reason'}</span>
        <textarea
          className={inputCls}
          rows={3}
          value={reason}
          onChange={(e) => onReason(e.target.value)}
          placeholder={NOT_REAL.includes(category)
            ? 'The scanner runs from that host every Sunday…'
            : reasonNeeded ? 'Required — why, since closing answers the agent’s challenge.' : 'Optional — what a reader should know about how this ended.'}
          style={{ resize: 'vertical' }}
        />
        <span className="text-[11.5px] font-normal normal-case tracking-normal text-tx-3 leading-[1.45]">
          {category === 'duplicate'
            ? 'Recorded on the case as bookkeeping. A duplicate is not a finding about the estate, so it adds nothing to memory.'
            : 'Kept as the reason on the record, and read back as why this case ended.'}
        </span>
      </label>
    </>
  )
}

/** Close a Case from its page, or re-close one the agent closed. The category starts empty unless a prepared close is passed.
 *  Calls only the close endpoint, which sets the status itself.
 *  `evidenceOpened` is sent only when the caller passes it. The list's close goes through `closurePayload` and leaves the field off.
 *  `expected` is what the person was looking at; if it moved, the close is refused and "Go ahead anyway" sends it without. */
export function CloseCaseDialog({ open, id, title = 'Close case', evidenceOpened, expected, challenge, standing, initialCategory, initialReason, onClose, onClosed, onStale, onIndicatorsWritten }: {
  open: boolean
  id: string
  title?: string
  /** An open challenge to the standing conclusion: this close answers it, so it needs a reason (#7006). */
  challenge?: ChallengeView | null
  /** The conclusion that stands, for the challenge note. */
  standing?: string
  /** A "really seen" box was ticked or unticked here; it is written at once, closed or not. */
  onIndicatorsWritten?: () => void
  /** This session opened the Evidence section before the close. Omitted, the body does not carry the flag. */
  evidenceOpened?: boolean
  expected?: Schema<'CaseExpected'>
  /** A close prepared for the person (Jira's resolution): they still confirm it. Omitted, the form starts empty. */
  initialCategory?: ClosureCategory | null
  initialReason?: string | null
  onClose: () => void
  onClosed: () => void
  /** The case moved under this close: re-read it behind the dialog. */
  onStale?: () => void
}) {
  const { refreshUser } = useAuth()
  const [category, setCategory] = useState<ClosureChoice>('')
  const [reason, setReason] = useState('')
  const [cause, setCause] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [conflicts, setConflicts] = useState<CaseConflict[]>([])
  const [preview, setPreview, reread] = useClosePreview(id, open)
  const [workMoved, setWorkMoved] = useState(false)

  useEffect(() => {
    if (open) {
      setCategory(initialCategory ?? '')
      setReason(initialReason ?? '')
      setCause('')
      setErr('')
      setConflicts([])
      setWorkMoved(false)
    }
    // Read when the dialog opens, not when the prepared close changes under it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  const submit = async (compare: boolean) => {
    if (!category) return
    const problem = closureProblem(category, reason)
      ?? (challenge && !reason.trim() ? CHALLENGE_REASON : null)
    if (problem) { setErr(problem); return }
    setBusy(true)
    setErr('')
    setConflicts([])
    setWorkMoved(false)
    try {
      await casesApi.closeCase(id, {
        ...closurePayload(category, reason, cause),
        ...(evidenceOpened === undefined ? {} : { evidence_opened: evidenceOpened }),
        ...(compare && expected ? { expected } : {}),
        ...seenUnsettled(preview),
        ...(challenge?.raised_at ? { answers_challenge: challenge.raised_at, reason: reason.trim() } : {}),
      })
      onClosed()
      onClose()
    } catch (e) {
      const moved = caseConflicts(e)
      const work = unsettledMoved(e)
      if (work && preview) {
        setPreview({ ...preview, ...work })
        setWorkMoved(true)
      }
      if (moved) {
        setConflicts(moved.filter((one) => one.field !== 'unsettled'))
        onStale?.()
      } else {
        const first = challengeAnswered(e)
        // the typed reason stays: the dialog keeps it across a refusal
        setErr(first ? `${answerLine(first)}. Your close was not recorded: reload the case to see it.` : refusedText(e, 'Couldn’t close the case', refreshUser, onStale))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Popup open={open} onClose={onClose} title={title} width={480}>
      <div className="flex flex-col gap-3.5">
        <ClosureFields category={category} reason={reason} cause={cause} onCategory={setCategory} onReason={setReason} onCause={setCause} reasonNeeded={!!challenge} />
        {challenge && (
          <p className="text-[12.5px] leading-[1.45] text-tx-2" style={{ margin: 0 }}>
            An agent’s challenge to {categoryLabel(standing) || 'the conclusion'} is open. Closing answers it: Keep if you choose {categoryLabel(standing) || 'the same conclusion'}, Change if you choose another. Say why in the reason.
          </p>
        )}
        {open && <UnsettledList preview={preview} caseId={id} moved={workMoved} onChanged={reread} />}
        {conflicts.length > 0 && (
          <CaseConflicts conflicts={conflicts} lead="This case changed after you looked. Nothing was saved, and what you typed is still here.">
            <button className="btn" onClick={() => void submit(false)} disabled={busy}>Go ahead anyway</button>
          </CaseConflicts>
        )}
        {err && <div className="text-[13px]" style={{ color: 'var(--crit)' }}>{err}</div>}
        {open && <FeedIndicators caseId={id} variant="dialog" onWritten={onIndicatorsWritten} />}
        <ClosureDispositionNote text={preview?.text ?? ''} />
        <div className="flex justify-end gap-2.5">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn primary" onClick={() => void submit(true)} disabled={busy || !category || conflicts.length > 0 || !preview}>{busy ? 'Closing…' : 'Close case'}</button>
        </div>
      </div>
    </Popup>
  )
}

type ChallengeView = Schema<'ChallengeView'>
type ChallengeAnswer = Schema<'ChallengeAnswerView'>

const CHALLENGE_REASON = 'Say why: an answer to the agent’s challenge needs a reason.'

const categoryLabel = closureLabel

/** "admin kept the conclusion", "admin changed False positive to Resolved". */
function answerLine(answer: ChallengeAnswer): string {
  if (answer.answer === 'keep') return `${answer.by} kept the conclusion`
  if (answer.answer === 'no_longer_holds') return `${answer.by} said ${categoryLabel(answer.replaced) || 'the conclusion'} no longer holds`
  return `${answer.by} changed ${categoryLabel(answer.replaced) || 'the conclusion'} to ${categoryLabel(answer.category) || 'another'}`
}

/** The answer that stands, from a 409 refusing a second answer to the same challenge. */
function challengeAnswered(error: unknown): ChallengeAnswer | null {
  const response = (error as { response?: { status?: number; data?: { answer?: ChallengeAnswer } } })?.response
  return response?.status === 409 && response.data?.answer ? response.data.answer : null
}

const shortId = (id: string) => (id.length > 12 ? id.slice(0, 8) : id)

function Cited({ ids }: { ids: string[] }) {
  if (!ids.length) return null
  const shown = ids.slice(0, 3)
  return (
    <span>
      Cites {ids.length} alert{ids.length === 1 ? '' : 's'}:{' '}
      {shown.map((one, i) => <span key={one}>{i > 0 && ', '}<span className="mono">{one}</span></span>)}
      {ids.length > shown.length && ` +${ids.length - shown.length}`}
    </span>
  )
}

/** The case that raised a question (#7170), or a placeholder when the reader can't open it (#7172). */
function RaisedFrom({ challenge }: { challenge: ChallengeView }) {
  if (challenge.from_case) {
    return (
      <span className="challenge-meta">
        Raised from <Link className="mono text-accent-2 hover:underline" to={`/cases?case=${encodeURIComponent(challenge.from_case)}`}>{challenge.from_case}</Link>
      </span>
    )
  }
  return challenge.from_case_hidden ? <span className="challenge-meta">Raised from a case you can’t open</span> : null
}

type Followup = NonNullable<Schema<'ChallengeFollowupView'>>

/** Who a challenge told, and where its follow-up and page stand (#7142). */
function FollowupLines({ followup, open }: { followup?: Followup | null; open: boolean }) {
  if (!followup) return null
  const err = { color: 'var(--crit)' }
  const told = followup.nobody
    ? 'Nobody could be told: no one who reads this case is active'
    : followup.told.length > 0 ? `Told ${followup.told.join(', ')}` : null
  return (
    <p className="challenge-meta" role="status">
      {told}
      {followup.no_lead && <> · No SOC lead reads this case</>}
      {followup.send_failed > 0 && <span style={err}> · {followup.send_failed} {followup.send_failed === 1 ? 'notice' : 'notices'} could not be sent</span>}
      {followup.followed_up_at
        ? <> · Followed up <UtcTime at={followup.followed_up_at} utc />{followup.followed_up_late && ' (late: Vigil was not running when it fell due)'}</>
        : open && followup.due_at && <> · Follow-up due <UtcTime at={followup.due_at} utc /></>}
      {followup.page === 'sent' && ' · PagerDuty paged'}
      {followup.page === 'owed' && ' · Paging PagerDuty'}
      {followup.page === 'off' && ' · PagerDuty paging is off, so nobody was paged'}
      {followup.page === 'failed' && <span style={err}> · PagerDuty page failed ({followup.page_error}); retrying</span>}
      {followup.paging_on === false && ' · PagerDuty paging is off, so the follow-up will page nobody'}
      {followup.resolve_error && <span style={err}> · An earlier PagerDuty page could not be resolved ({followup.resolve_error}); retrying</span>}
    </p>
  )
}

/** How a question ended with no answer (#7172). */
function endedLine(challenge: ChallengeView): string {
  if (challenge.ended?.reason === 'attack_gone') {
    const raiser = challenge.from_case ?? (challenge.from_case_hidden ? 'the case that raised it' : 'its case')
    return `Ended: the attack it rested on no longer stands, ${raiser} closed saying no attack`
  }
  return 'Withdrawn: the conclusion was reopened'
}

/** An agent's challenge beside the conclusion it questions (#7006): its conclusion, evidence and runs,
 *  and a person's Keep or Change, each with a reason. Once answered, the answer. */
export function ChallengeCard({ caseId, challenge, standing, standingBy, closed, canAnswer, onAnswered }: {
  caseId: string
  challenge: ChallengeView
  /** The conclusion that stands, and who made it. */
  standing: string
  standingBy: string
  closed: boolean
  canAnswer: boolean
  onAnswered: () => void
}) {
  const [mode, setMode] = useState<'keep' | 'change' | null>(null)
  const [reason, setReason] = useState('')
  const [category, setCategory] = useState<ClosureChoice>('')
  const [close, setClose] = useState(true)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  // Someone else's answer that refused this one.
  const [first, setFirst] = useState<ChallengeAnswer | null>(null)
  const answered = first ?? challenge.answered ?? null
  const would = categoryLabel(challenge.conclusion)
  const was = categoryLabel(challenge.stood_category) || categoryLabel(standing) || 'the conclusion'
  // Every answer that closes, or re-closes a closed case with a new conclusion, stops the case's runs.
  const closes = (mode === 'keep' && !closed) || (mode === 'change' && close)
  const [preview, , reread] = useClosePreview(caseId, closes)

  const reset = () => { setMode(null); setReason(''); setCategory(''); setClose(true); setErr('') }

  const submit = async () => {
    if (!mode || !challenge.raised_at) return
    if (!reason.trim()) { setErr(CHALLENGE_REASON); return }
    if (mode === 'change' && !category) { setErr('Choose the conclusion that replaces it.'); return }
    setBusy(true)
    setErr('')
    try {
      await casesApi.answerChallenge(caseId, {
        raised_at: challenge.raised_at,
        answer: mode,
        reason: reason.trim(),
        close: mode === 'keep' || close,
        ...(mode === 'change' ? { closure_category: category as ClosureCategory } : {}),
      })
      reset()
      onAnswered()
    } catch (e) {
      const stood = challengeAnswered(e)
      if (stood) { setFirst(stood); reset(); onAnswered() } else setErr(errorDetail(e, 'Couldn’t record your answer'))
    } finally {
      setBusy(false)
    }
  }

  // Raised from another case, it is a question on a case that stayed closed (#7170).
  const lead = challenge.from_case || challenge.from_case_hidden ? 'In question' : 'Challenge'

  if (challenge.ended && !answered) {
    return (
      <section className="case-closed case-challenge" aria-label="Question ended">
        <span className="case-closed-line">{lead} ended · an agent would have concluded {would || 'otherwise'}</span>
        <p className="challenge-answer">
          {endedLine(challenge)}{challenge.ended.at && <> · <UtcTime at={challenge.ended.at} utc /></>}
        </p>
        <RaisedFrom challenge={challenge} />
      </section>
    )
  }

  if (answered) {
    return (
      <section className="case-closed case-challenge" aria-label="Challenge answered">
        <span className="case-closed-line">{lead} answered · an agent would have concluded {would}</span>
        {first && <p className="challenge-meta">Someone answered first, so your answer was not recorded.</p>}
        <p className="challenge-answer">
          {answerLine(answered)}{answered.at && <> · <UtcTime at={answered.at} utc /></>}
        </p>
        {answered.reason && <p className="challenge-text">{answered.reason}</p>}
        <RaisedFrom challenge={challenge} />
      </section>
    )
  }

  const submitLabel = mode === 'keep'
    ? (closed ? 'Keep' : 'Keep and close')
    : close ? (closed ? 'Change, leave closed' : 'Change and close') : (closed ? 'Change and reopen' : 'Change, keep working')

  return (
    <section className="case-closed case-challenge" aria-label="Challenge">
      <span className="case-closed-line">{lead} · {lead === 'Challenge' && 'to '}{was}, by {standingBy}</span>
      <p className="case-closed-verdict">An agent would conclude {would || 'otherwise'}</p>
      <RaisedFrom challenge={challenge} />
      <FollowupLines followup={challenge.followup} open />
      <ul className="challenge-evidence">
        {challenge.evidence.map((piece, i) => (
          <li key={`${piece.at}-${i}`}>
            <p className="challenge-text">{piece.text}</p>
            <span className="challenge-meta">
              <Cited ids={piece.finding_ids} />
              {piece.run_id && (
                <>
                  {piece.finding_ids.length > 0 && ' · '}
                  Run <Link className="mono text-accent-2 hover:underline" to={`/workflows?run=${encodeURIComponent(piece.run_id)}`}>{shortId(piece.run_id)}</Link>
                </>
              )}
              {piece.at && <>{(piece.finding_ids.length > 0 || piece.run_id) && ' · '}<UtcTime at={piece.at} utc /></>}
            </span>
          </li>
        ))}
      </ul>
      {canAnswer && mode === null && (
        <div className="case-actions">
          <button type="button" className="btn primary" onClick={() => setMode('keep')}>Keep {categoryLabel(standing) || 'the conclusion'}</button>
          <button type="button" className="btn" onClick={() => setMode('change')}>Change</button>
        </div>
      )}
      {canAnswer && mode !== null && (
        <div className="challenge-form">
          {mode === 'change' && (
            <label className="challenge-field">
              <span>New conclusion</span>
              <Select
                value={category}
                placeholder="Choose one"
                onSelect={(v) => setCategory(v as ClosureCategory)}
                options={CLOSURE_CATEGORIES.filter((item) => item.value !== standing)}
              />
            </label>
          )}
          <label className="challenge-field">
            <span>{mode === 'keep' ? `Why ${categoryLabel(standing) || 'the conclusion'} stands` : 'Why it changes'}</span>
            <textarea
              className={inputCls}
              rows={3}
              value={reason}
              onChange={(e) => { setReason(e.target.value); setErr('') }}
              autoFocus
              style={{ resize: 'vertical' }}
            />
          </label>
          {mode === 'change' && (
            <fieldset className="challenge-choice" aria-label="Then">
              <label><input type="radio" checked={close} onChange={() => setClose(true)} disabled={busy} /> {closed ? 'Leave it closed' : 'Close the case'}</label>
              <label><input type="radio" checked={!close} onChange={() => setClose(false)} disabled={busy} /> {closed ? 'Reopen it, the new conclusion standing' : 'Keep working: it stays open, the new conclusion standing'}</label>
            </fieldset>
          )}
          {closes && <UnsettledList preview={preview} caseId={caseId} onChanged={reread} />}
          {err && <div className="text-[13px]" style={{ color: 'var(--crit)' }}>{err}</div>}
          <div className="case-actions challenge-buttons">
            <button type="button" className="btn ghost" onClick={reset} disabled={busy}>Cancel</button>
            <button type="button" className="btn primary" onClick={() => void submit()} disabled={busy}>{busy ? 'Saving…' : submitLabel}</button>
          </div>
        </div>
      )}
    </section>
  )
}

/** An open challenge on a case merged into this one: answered on its source, never here (#7006). */
export function CarriedChallengeCard({ carried }: { carried: Schema<'CarriedChallenge'> }) {
  return (
    <section className="case-closed case-challenge" aria-label="Challenge on a merged case">
      <span className="case-closed-line">Challenge · on <span className="mono">{carried.case_id}</span>, merged into this case</span>
      <p className="case-closed-verdict">
        An agent would conclude {categoryLabel(carried.conclusion) || 'otherwise'} instead of {categoryLabel(carried.stood_category) || 'its conclusion'}
      </p>
      <span className="challenge-meta">
        It is answered on {carried.title}, against that case’s conclusion; answering leaves this case as it is.{' '}
        <Link className="text-accent-2 hover:underline" to={`/cases?case=${encodeURIComponent(carried.case_id)}`}>Answer it there</Link>
      </span>
      <FollowupLines followup={carried.followup} open />
    </section>
  )
}

/** Cross-case disagreements on an open case's agent conclusion: evidence to test, never a decision (#7513). */
export function DisagreementsCard({ items }: { items: Schema<'CaseDisagreementView'>[] }) {
  if (!items.length) return null
  const label = items.length === 1 ? 'Disagreement from another case' : 'Disagreements from other cases'
  return (
    <section className="case-closed case-challenge" aria-label="Disagreements from other cases">
      <span className="case-closed-line">{label} · evidence to test, not a decision</span>
      <ul className="challenge-evidence">
        {items.map((item, i) => (
          <li key={`${item.from_case ?? 'hidden'}-${item.run_id ?? i}-${item.at ?? i}`}>
            {item.from_case_hidden ? (
              <p className="challenge-meta">Another case you can’t open disagrees with this case’s conclusion.</p>
            ) : (
              <>
                <p className="case-closed-verdict">Would conclude {categoryLabel(item.conclusion) || 'otherwise'}</p>
                {item.evidence && <p className="challenge-text">{item.evidence}</p>}
                <span className="challenge-meta">
                  {item.from_case && (
                    <>
                      From <Link className="mono text-accent-2 hover:underline" to={`/cases?case=${encodeURIComponent(item.from_case)}`}>{item.from_case}</Link>
                    </>
                  )}
                  {item.run_id && (
                    <>
                      {item.from_case && ' · '}
                      Run <Link className="mono text-accent-2 hover:underline" to={`/workflows?run=${encodeURIComponent(item.run_id)}`}>{shortId(item.run_id)}</Link>
                    </>
                  )}
                  {(item.finding_ids?.length ?? 0) > 0 && (
                    <>
                      {(item.from_case || item.run_id) && ' · '}
                      <Cited ids={item.finding_ids ?? []} />
                    </>
                  )}
                  {item.at && (
                    <>
                      {(item.from_case || item.run_id || (item.finding_ids?.length ?? 0) > 0) && ' · '}
                      <UtcTime at={item.at} utc />
                    </>
                  )}
                </span>
              </>
            )}
          </li>
        ))}
      </ul>
    </section>
  )
}
