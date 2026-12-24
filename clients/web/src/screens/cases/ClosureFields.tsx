import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { casesApi } from '../../services/api'
import { FALSE_POSITIVE_CAUSES, type FalsePositiveCause } from '../../shared/falsePositiveCause'
import { Popup, Select } from '../../shared/ui'
import { inputCls } from './CaseSections'
import type { Schema } from '../../services/apiTypes'
import { CaseConflicts, type CaseConflict } from './CaseConflicts'
import { FeedIndicators } from './FeedIndicators'
import { caseConflicts, errorDetail } from './caseFormat'
import { CLOSURE_CATEGORIES } from './useCases'
import { AnswerLine, CloseStops, conclusionLabel, firstAnswer, type CaseChallenge, type ChallengeAnswered } from './ChallengeCard'

/** What a closer says a Case turned out to be. `duplicate` is bookkeeping rather
 *  than a determination, so it records a category and mints no verdict. */
export type ClosureCategory = (typeof CLOSURE_CATEGORIES)[number]['value']

/** A close form's category before anyone picks one. Nothing is preselected: a
 *  default would record a determination the closer never made. */
export type ClosureChoice = ClosureCategory | ''

/** The close stays disabled until a category is chosen; "Unable to resolve" is on offer so this never blocks. */
const CLOSURE_CHOICE_NEEDED = 'Choose what it turned out to be to close the case.'

/** The determination the epic exists for. "It is benign" with nothing behind it
 *  is the one claim nobody can weigh later, so it is the one reason required. */
export function closureProblem(category: ClosureChoice, reason: string): string | null {
  return category === 'false_positive' && !reason.trim()
    ? 'Say why this is a false positive — it becomes the reason on the record.'
    : null
}

/** The body for `casesApi.closeCase`: a false positive's reason is its own field.
 *  A false positive always states the cause, null when none was chosen, so a
 *  re-close does not keep a cause this person did not pick. */
export function closurePayload(category: ClosureCategory, reason: string, cause: string) {
  const said = reason.trim() || undefined
  const known = FALSE_POSITIVE_CAUSES.find((item) => item.value === cause)
  const stated: FalsePositiveCause | null = known ? known.value : null
  return {
    closure_category: category,
    ...(category === 'false_positive'
      ? { false_positive_reason: said, false_positive_cause: stated }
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

/** What closing now would record, above the buttons. Empty when there is nothing to record.
 *  Not a value of the reason field. */
export function ClosureDispositionNote({ caseId, active }: { caseId: string; active: boolean }) {
  const [text, setText] = useState('')

  useEffect(() => {
    if (!active || !caseId) {
      setText('')
      return
    }
    let cancelled = false
    casesApi.closureDispositions(caseId)
      .then((res) => { if (!cancelled) setText(res.data.text || '') })
      .catch(() => { if (!cancelled) setText('') })
    return () => { cancelled = true }
  }, [caseId, active])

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
export function ClosureFields({ category, reason, cause, reasonRequired = false, onCategory, onReason, onCause }: {
  category: ClosureChoice
  reason: string
  cause: string
  /** The close answers a challenge, so a reason is needed whatever the category. */
  reasonRequired?: boolean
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
      {category === 'false_positive' && (
        <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
          <span>Cause</span>
          <Select
            value={cause}
            placeholder="Optional"
            onSelect={onCause}
            options={[{ value: '', label: 'Not given' }, ...FALSE_POSITIVE_CAUSES]}
          />
          <span className="text-[11.5px] font-normal normal-case tracking-normal text-tx-3 leading-[1.45]">
            Optional. Which kind of fix this is. Nothing chosen is recorded as no cause.
          </span>
        </label>
      )}
      <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
        <span>{category === 'false_positive' ? 'Why it is benign' : 'Reason'}</span>
        <textarea
          className={inputCls}
          rows={3}
          value={reason}
          onChange={(e) => onReason(e.target.value)}
          placeholder={category === 'false_positive'
            ? 'The scanner runs from that host every Sunday…'
            : reasonRequired ? 'Required — why, against the agent’s evidence.' : 'Optional — what a reader should know about how this ended.'}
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

/** Close a Case from its page, or re-close one the agent closed. The category starts empty every time.
 *  Calls only the close endpoint, which sets the status itself.
 *  `evidenceOpened` is sent only when the caller passes it. The list's close goes through `closurePayload` and leaves the field off.
 *  `expected` is what the person was looking at; if it moved, the close is refused and "Go ahead anyway" sends it without. */
export function CloseCaseDialog({ open, id, title = 'Close case', evidenceOpened, expected, challenge, onClose, onClosed, onStale, onIndicatorsWritten }: {
  open: boolean
  id: string
  title?: string
  /** An open challenge to the conclusion: this close answers it, so it needs a reason (#7006). */
  challenge?: CaseChallenge | null
  /** A "really seen" box was ticked or unticked here; it is written at once, closed or not. */
  onIndicatorsWritten?: () => void
  /** This session opened the Evidence section before the close. Omitted, the body does not carry the flag. */
  evidenceOpened?: boolean
  expected?: Schema<'CaseExpected'>
  onClose: () => void
  onClosed: () => void
  /** The case moved under this close: re-read it behind the dialog. */
  onStale?: () => void
}) {
  const [category, setCategory] = useState<ClosureChoice>('')
  const [reason, setReason] = useState('')
  const [cause, setCause] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [conflicts, setConflicts] = useState<CaseConflict[]>([])
  const [first, setFirst] = useState<ChallengeAnswered | null>(null)
  const answering = challenge?.open ? challenge : null

  useEffect(() => {
    if (open) {
      setCategory('')
      setReason('')
      setCause('')
      setErr('')
      setConflicts([])
      setFirst(null)
    }
  }, [open])

  const submit = async (compare: boolean) => {
    if (!category) return
    const problem = closureProblem(category, reason)
      ?? (answering && !reason.trim() ? 'A challenge is open, and closing answers it: say why.' : null)
    if (problem) { setErr(problem); return }
    setBusy(true)
    setErr('')
    setConflicts([])
    try {
      await casesApi.closeCase(id, {
        ...closurePayload(category, reason, cause),
        ...(evidenceOpened === undefined ? {} : { evidence_opened: evidenceOpened }),
        ...(compare && expected ? { expected } : {}),
        ...(answering ? { answers_challenge: answering.raised_at } : {}),
      })
      onClosed()
      onClose()
    } catch (e) {
      const moved = caseConflicts(e)
      const prior = firstAnswer(e)
      if (moved) {
        setConflicts(moved)
        onStale?.()
      } else if (prior) {
        setFirst(prior)
        onStale?.()
      } else {
        setErr(errorDetail(e, 'Couldn’t close the case'))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Popup open={open} onClose={onClose} title={title} width={480}>
      <div className="flex flex-col gap-3.5">
        {answering && (
          <div className="text-[13px] leading-[1.45]" style={{ color: 'var(--tx1)' }}>
            An agent challenged {answering.stood_by}’s {conclusionLabel(answering.stood_category)}: it would conclude {conclusionLabel(answering.conclusion)}.
            {' '}Closing answers it — {conclusionLabel(answering.stood_category)} keeps the conclusion, anything else changes it — and your reason goes on the record with the answer.
          </div>
        )}
        {first && <div className="case-page"><AnswerLine answered={first} /></div>}
        <ClosureFields category={category} reason={reason} cause={cause} reasonRequired={!!answering} onCategory={setCategory} onReason={setReason} onCause={setCause} />
        {conflicts.length > 0 && (
          <CaseConflicts conflicts={conflicts} lead="This case changed after you looked. Nothing was saved, and what you typed is still here.">
            <button className="btn" onClick={() => void submit(false)} disabled={busy}>Go ahead anyway</button>
          </CaseConflicts>
        )}
        {err && <div className="text-[13px]" style={{ color: 'var(--crit)' }}>{err}</div>}
        {open && <FeedIndicators caseId={id} variant="dialog" onWritten={onIndicatorsWritten} />}
        <ClosureDispositionNote caseId={id} active={open} />
        {answering && <div className="case-page"><CloseStops caseId={id} active={open} /></div>}
        <div className="flex justify-end gap-2.5">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn primary" onClick={() => void submit(true)} disabled={busy || !category || conflicts.length > 0}>{busy ? 'Closing…' : 'Close case'}</button>
        </div>
      </div>
    </Popup>
  )
}
