import { Link } from 'react-router-dom'
import type { Schema } from '../../services/apiTypes'
import { UtcTime } from '../../shared/UtcTime'
import { inputCls } from './CaseSections'
import { closureLabel } from './useCases'

/** Which conclusion stands on the surviving case after a merge (#7168). */
export type ConclusionChoice = 'source' | 'target' | 'neither'
type ChoiceRefusal = Schema<'ConclusionChoiceResponse'>
type Concluded = Schema<'MergeConclusion'>

/** The 422 a person's merge gets when it must say which conclusion stands, or null for any other failure. */
export function choiceNeeded(error: unknown): ChoiceRefusal | null {
  const data = (error as { response?: { status?: number; data?: Partial<ChoiceRefusal> } })?.response?.data
  return data?.code === 'conclusion_choice_required' && data.conclusions ? (data as ChoiceRefusal) : null
}

const label = (one?: Concluded | null) => (one?.category ? closureLabel(one.category) || one.category.replace(/_/g, ' ') : '')

/** One conclusion as the question shows it: category, who, when and reason. */
function ConclusionBox({ caseId, one }: { caseId: string; one?: Concluded | null }) {
  const line = 'm-0 text-[12px] leading-[1.45] text-tx-2 [overflow-wrap:anywhere]'
  return (
    <div className="flex min-w-0 flex-col gap-1 rounded border border-line px-3 py-2">
      <span className={line}><span className="mono text-tx">{caseId}</span></span>
      {one?.category ? (
        <>
          <span className="text-[13px] font-semibold text-tx [overflow-wrap:anywhere]">{label(one)}</span>
          <span className={line}>
            By {one.closed_by || 'someone'}{one.person_concluded ? '' : ' (agent)'}
            {one.closed_at && <> · <UtcTime at={one.closed_at} utc /></>}
          </span>
          <span className={`${line} whitespace-pre-line`}>{one.reason || 'No reason given'}</span>
        </>
      ) : (
        <span className={line}>No conclusion</span>
      )}
    </div>
  )
}

/** The merge dialog's question: both conclusions, A's, B's or neither, and a required reason. */
export function ConclusionQuestion({ refusal, source, target, choice, reason, error, busy, onChoice, onReason }: {
  refusal: ChoiceRefusal
  source: string
  target: string
  choice: ConclusionChoice | null
  reason: string
  error: string
  busy: boolean
  onChoice: (c: ConclusionChoice) => void
  onReason: (r: string) => void
}) {
  const { source: came, target: had } = refusal.conclusions
  const challenge = refusal.open_challenge
  const option = 'flex items-start gap-2 text-[13px] text-tx [overflow-wrap:anywhere] cursor-pointer'
  return (
    <div role="group" aria-label="Which conclusion stands" className="flex min-w-0 flex-col gap-3">
      <p className="m-0 text-[13px] leading-[1.5] text-tx-2">
        A person’s conclusion stands on <span className="mono text-tx">{source}</span>
        {challenge ? ', and an agent has challenged it' : <>, and <span className="mono text-tx">{target}</span>’s differs</>}. Choose which stands on{' '}
        <span className="mono text-tx">{target}</span>.
      </p>
      <div className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-2">
        <ConclusionBox caseId={source} one={came} />
        <ConclusionBox caseId={target} one={had} />
      </div>
      {challenge && (
        <p className="m-0 text-[12.5px] leading-[1.45] text-tx-2 [overflow-wrap:anywhere]">
          An agent would conclude {closureLabel(challenge.conclusion) || 'otherwise'} on {source}. Your choice answers it: kept if you choose {source}’s.
        </p>
      )}
      <fieldset className="m-0 flex min-w-0 flex-col gap-1.5 border-0 p-0" aria-label="Conclusion that stands">
        <label className={option}>
          <input type="radio" name="conclusion-choice" className="mt-0.5 flex-none" checked={choice === 'source'} onChange={() => onChoice('source')} disabled={busy} />
          <span>{source}’s: {label(came) || 'its conclusion'}{came?.closed_by ? `, by ${came.closed_by}` : ''}</span>
        </label>
        <label className={option}>
          <input type="radio" name="conclusion-choice" className="mt-0.5 flex-none" checked={choice === 'target'} onChange={() => onChoice('target')} disabled={busy} />
          <span>{target}’s own: {had?.category ? `${label(had)}${had.closed_by ? `, by ${had.closed_by}` : ''}` : 'no conclusion'}</span>
        </label>
        <label className={option}>
          <input type="radio" name="conclusion-choice" className="mt-0.5 flex-none" checked={choice === 'neither'} onChange={() => onChoice('neither')} disabled={busy} />
          <span>Neither: {target} is left with no conclusion</span>
        </label>
      </fieldset>
      <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
        <span>Why</span>
        <textarea
          className={inputCls}
          rows={3}
          value={reason}
          onChange={(e) => onReason(e.target.value)}
          placeholder="Required — kept on the record with your choice."
          disabled={busy}
          style={{ resize: 'vertical' }}
        />
      </label>
      {error && <div className="text-[13px]" style={{ color: 'var(--crit)' }}>{error}</div>}
    </div>
  )
}

const CHOSE: Record<string, string> = {
  source: 'Chosen to stand when it was merged',
  target: 'Not chosen when it was merged: this case kept its own',
  neither: 'Not chosen when it was merged: neither stands',
}

/** The conclusions merges brought to this case, beside its own (#7168): the one standing here marked. */
export function MergedConclusionsCard({ items, ownStands }: { items: Schema<'MergedConclusion'>[]; ownStands: boolean }) {
  if (!items.length) return null
  const standing = items.some((one) => one.stands)
  return (
    <section className="case-closed case-challenge" aria-label="Conclusions from merged cases">
      <span className="case-closed-line">Conclusions from merged cases</span>
      <ul className="challenge-evidence">
        {items.map((one, i) => (
          <li key={`${one.case_id ?? 'restricted'}-${one.merged_at ?? i}`}>
            {one.restricted ? (
              <span className="challenge-meta">A conclusion from a case you can’t open{one.stands ? ' · stands on this case' : ''}</span>
            ) : (
              <>
                <p className="challenge-answer">
                  {closureLabel(one.category) || one.category}
                  {one.stands && <span className="merged-stands"> · Stands on this case</span>}
                </p>
                <span className="challenge-meta">
                  By {one.closed_by || 'someone'}{one.person_concluded ? '' : ' (agent)'}
                  {one.closed_at && <> · <UtcTime at={one.closed_at} utc /></>}
                  {' · from '}
                  {one.case_id && <Link className="mono text-accent-2 hover:underline" to={`/cases?case=${encodeURIComponent(one.case_id)}`}>{one.case_id}</Link>}
                </span>
                {one.reason && <p className="challenge-text">{one.reason}</p>}
                {one.choice && !one.stands && <span className="challenge-meta">{CHOSE[one.choice]}</span>}
                {!one.choice && one.person_concluded && !one.stands && (
                  <span className="challenge-meta">No one chose what stands when it was merged: an agent’s close that differs from it is held for a person.</span>
                )}
              </>
            )}
          </li>
        ))}
      </ul>
      {!standing && <span className="challenge-meta">{ownStands ? 'This case’s own conclusion stands.' : 'No conclusion stands on this case.'}</span>}
    </section>
  )
}
