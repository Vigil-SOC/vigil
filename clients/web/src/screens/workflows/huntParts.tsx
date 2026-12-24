/* Pieces of a hunt that the run page, the History detail and the screen all read. They
   live apart from WorkflowsScreen so WatchPanels need not import the screen that renders it. */
import { useState } from 'react'
import { Icon } from '../../shared/icons'
import { TextInput } from '../../shared/ui'
import { workflowApi } from '../../services/api'
import { useAuth } from '../../contexts/AuthContext'
import { useFailText } from './refused'
import { explanationColor, explanationWord, wordDisplay } from '../cases/caseFold'
import { grantsFor, type Grant, type HuntEvidence, type HuntGap, type HuntView } from './runRead'

/** A gap the projection reports live. query_intent belongs to the dispatch, which
 *  the finalized report joins in and a live read cannot, so the summary carries it. */
export function liveGap(one: HuntEvidence): HuntGap {
  return {
    evidence_id: one.evidence_id,
    iteration: one.iteration,
    summary: one.summary,
    hypothesis_id: one.bears_on?.[0]?.hypothesis_id ?? null,
  }
}

/** How the evidence landed on each belief, counted from the rulings the projection
 *  already carries. Every other field on a standing is written at verdict time, so an
 *  unresolved board reported the coerced status and nothing else — nine rows saying
 *  "inconclusive" over a run that had four records supporting one of them. */
export interface Bearing { supports: number; weakens: number; ruledOut: number }

export function bearings(evidence: readonly HuntEvidence[]): Map<string, Bearing> {
  const held = new Map<string, Bearing>()
  for (const record of evidence) {
    for (const link of record.bears_on ?? []) {
      const tally = held.get(link.hypothesis_id) ?? { supports: 0, weakens: 0, ruledOut: 0 }
      if (link.relation === 'supports') tally.supports += 1
      else if (link.relation === 'weakens') tally.weakens += 1
      else tally.ruledOut += 1
      held.set(link.hypothesis_id, tally)
    }
  }
  return held
}

/** Which belief the operator put up and which is the base rate to beat; any other source is untagged. */
export function provenanceTag(provenance?: string): { text: string; title?: string } | null {
  if (provenance === 'operator') return { text: 'yours' }
  if (provenance === 'base_rate') return { text: 'the claim to beat', title: 'Seeded on every hunt as the claim to beat, not something you asked for.' }
  return null
}

/** The subjects a start named that no entity could be read from, each with why. `unhunted` says the
 *  claim has none left: it stays on the board, and the hunt did not take it up. */
export function RefusedSubjects({ subjects, unhunted = false }: { subjects?: { key: string; reason: string }[]; unhunted?: boolean }) {
  if (!subjects || subjects.length === 0) return null
  return (
    <span className="flex flex-col gap-0.5 text-[11px] text-[var(--tx2)]">
      <span className="font-bold" style={unhunted ? { color: 'var(--poor)' } : undefined}>{unhunted ? 'Not hunted · every subject was refused' : `Skipped ${subjects.length === 1 ? 'a subject' : 'subjects'}`}</span>
      {subjects.map((one) => (
        <span key={one.key} className="break-words"><span className="font-mono">{one.key}</span> · {one.reason}</span>
      ))}
    </span>
  )
}

/** The four checkpoint classes a hunt can raise (services/agent/plugins/hunt/checkpoints.ts),
 *  in plain words. The buttons are labels only: the two answers stay approve and reject. */
type CheckpointClass = 'hypothesis_approval' | 'scope_extension' | 'verdict_review' | 'budget_anomaly'
interface ClassWords { why: string; approve: string; reject: string }
const CLASS_WORDS: Record<CheckpointClass, ClassWords> = {
  hypothesis_approval: { why: 'It wants your go-ahead on the explanations it will test.', approve: 'Approve explanations', reject: 'Stop the hunt' },
  scope_extension: { why: 'It reached its scope limit and wants to look further.', approve: 'Widen scope', reject: 'Keep scope' },
  verdict_review: { why: 'It wants a person to confirm what it found before it is recorded.', approve: 'Confirm verdict', reject: 'Keep looking' },
  budget_anomaly: { why: 'It asked for a person because spending or progress looks unusual.', approve: 'Carry on', reject: 'Not convinced' },
}
// a run recorded by an older agent service may carry a class this build does not know
const GENERIC_WORDS: ClassWords = { why: 'It stopped to ask you before going on.', approve: 'Approve', reject: 'Reject' }
const wordsOf = (klass?: string): ClassWords =>
  klass !== undefined && Object.keys(CLASS_WORDS).includes(klass) ? CLASS_WORDS[klass as CheckpointClass] : GENERIC_WORDS

/** The board's "Stopped · needs you" card: the one thing waiting on a person, and the
 *  approve/reject that answers it. Shown on the run page at the newest step, and in History. */
export function OpenCheckpoint({ hunt }: { hunt: HuntView }) {
  const open = hunt.open_checkpoint
  const [busy, setBusy] = useState<string | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  // Which question was answered: the projection reports it until the run journals a resolution.
  const [answered, setAnswered] = useState<{ checkpoint_id: string; kind: string } | null>(null)
  const [why, setWhy] = useState('')
  // the answer is a directive to the run
  const may = useAuth().can('post /api/agent-runs/{run_id}/directives')
  const failText = useFailText()
  if (!open) return null

  const answer = (kind: 'approve' | 'reject') => {
    setBusy(kind)
    setFailed(null)
    workflowApi
      .steer(hunt.run_id ?? '', kind, why.trim(), { checkpoint_id: open.checkpoint_id })
      .then(() => { setAnswered({ checkpoint_id: open.checkpoint_id, kind }); setWhy('') })
      .catch((e) => setFailed(failText(e, 'answer a run')))
      .finally(() => setBusy(null))
  }

  // Answered and waiting on the run, not on a person; clears when the ledger catches up.
  if (answered?.checkpoint_id === open.checkpoint_id) {
    return (
      <div className="flex items-center gap-2 p-3.5 rounded-[14px] text-[12px] border" style={{ background: 'var(--good-bg)', borderColor: 'var(--good-ln)' }}>
        <span className="inline-flex" style={{ color: 'var(--good)' }}><Icon name="check" size={15} /></span>
        <span><b>{answered.kind}</b> sent. The run picks it up at its next turn.</span>
      </div>
    )
  }

  const words = wordsOf(open.checkpoint_class)
  const unbound = (open.context?.['unbound_capabilities'] as string[] | undefined) ?? []
  const button = 'inline-flex items-center justify-center h-7 px-2.5 rounded-[10px] border text-[12px] font-semibold whitespace-nowrap cursor-pointer disabled:opacity-60 disabled:cursor-default'

  return (
    <div
      className="flex flex-col gap-2 p-3.5 rounded-[14px] border"
      style={{ background: 'var(--poor-bg)', borderColor: 'var(--poor-ln)' }}
    >
      <span className="text-[12px] font-bold text-[var(--poor)]">Stopped · needs you</span>
      <span className="text-[14px] font-bold text-[var(--tx0)] break-words" style={{ whiteSpace: 'pre-wrap' }}>{open.question}</span>
      <span className="text-[12px] leading-[1.45] text-[var(--tx2)]">
        {words.why}
        {unbound.length > 0 && ` No tool here answers ${unbound.join(', ')}.`}
      </span>
      {!may && why.trim() && <span className="text-[12px] break-words text-[var(--tx1)]" style={{ whiteSpace: 'pre-wrap' }}>{why}</span>}
      {!may && !failed && <span className="text-[12px] text-[var(--tx2)]">Answering it needs a role that can start agent runs.</span>}
      {may && <div className="flex gap-2 items-center flex-wrap">
        <button
          type="button" disabled={busy !== null} onClick={() => answer('approve')}
          className={button} style={{ background: 'var(--ac)', color: 'var(--ac-tx)', borderColor: 'var(--ac)' }}
        >
          {words.approve}
        </button>
        <button
          type="button" disabled={busy !== null} onClick={() => answer('reject')}
          className={`${button} bg-transparent text-[var(--tx0)] border-[var(--ln2)]`}
        >
          {words.reject}
        </button>
        <TextInput
          className="grow min-w-[140px]"
          placeholder="Why — recorded with your answer, and read by the run."
          value={why}
          onChange={(e) => setWhy(e.target.value)}
        />
      </div>}
      {failed && <span className="text-[11.5px]" style={{ color: 'var(--poor)' }}>{failed}</span>}
    </div>
  )
}

/** Keep going, by a stated amount. The amount is the whole of the directive — an extend
 *  that grants nothing is refused now, so there is no press that quietly does nothing. */
export function KeepGoing({ busy, onGrant, unbilled = false, className = 'btn ghost' }: { busy: boolean; onGrant: (grant: Grant, label: string) => void; unbilled?: boolean; className?: string }) {
  return (
    <div className="flex gap-2 items-center flex-wrap" role="group" aria-label="Keep going">
      <span className="text-[11.5px] text-tx-3">Keep going:</span>
      {grantsFor(unbilled).map(([label, grant]) => (
        <button
          key={label}
          type="button"
          className={className}
          disabled={busy}
          title={`extend this run by ${label.replace('+', '')} and let it carry on from where it parked`}
          onClick={() => onGrant(grant, label)}
        >
          {label}
        </button>
      ))}
    </div>
  )
}

/** A hypothesis in the case page's word and colour. A hand-off is what happened after it was proven,
 *  said beside the word, never as a status or colour of its own. */
export function HypothesisWord({ status, supports = 0, weakens = 0, unhunted = false }: { status: string; supports?: number; weakens?: number; unhunted?: boolean }) {
  const word = explanationWord(status, supports, weakens, unhunted)
  return (
    <span className="whitespace-nowrap" style={{ color: explanationColor(word) }}>
      {wordDisplay(word)}
      {status === 'handed_off' && <span className="font-normal text-[var(--tx2)]"> · handed off</span>}
    </span>
  )
}
