import { useState, type ReactNode } from 'react'
import { RuleGuide } from '../../shared/RuleGuide'
import { CALL_CLASS } from '../../shared/sharedFacts.generated'
import { toolShown, type CallRow, type GuideRow, type RunFold } from './caseFold'
import { CallDetail } from './RunChecks'
import type { CaseLinkedFinding } from './useCases'

// Beside the run's answer: each linked alert's rule guide, and the guide's questions as the
// kernel judged them. Answered shows the results behind it, open says why. A run whose
// conclusion carries no guide (one from before the field) shows nothing about guides.

const DASH = '—'
const served = (call: CallRow) => call.class === CALL_CLASS.served || (!call.class && !call.failed)

/** The calls a question or gap cites, each opening as the Checked tab opens it. */
export function CitedCalls({ runId, refs, fold, gap = false }: { runId: string | null; refs: string[]; fold: RunFold; gap?: boolean }) {
  const [open, setOpen] = useState<string | null>(null)
  const calls = refs.flatMap((ref) => fold.calls.filter((call) => call.ref === ref).slice(0, 1))
  if (calls.length === 0) return null
  return (
    <ul className="checked-calls guide-calls">
      {calls.map((call) => {
        const ref = call.ref!
        const isOpen = open === ref
        const ok = served(call)
        const unrecorded = call.failed === undefined && !call.class
        const status = gap
          ? unrecorded
            ? 'not recorded'
            : ok
              ? typeof call.rows === 'number'
                ? `${call.rows.toLocaleString()} ${call.rows === 1 ? 'row' : 'rows'}`
                : 'served'
              : 'not served'
          : ok
            ? 'answered'
            : 'not served'
        return (
          <li key={ref} className={isOpen ? 'open' : undefined}>
            <button type="button" className="checked-call" disabled={!runId} aria-expanded={runId ? isOpen : undefined} onClick={() => setOpen(isOpen ? null : ref)}>
              <span className="mono ref">{ref}</span>
              <span className="tool">{toolShown(call)}</span>
              <span className="mono query" title={call.query}>{call.query || DASH}</span>
              {/* the kernel answers on a served ref; one the item also cites that failed is said so */}
              <span className={`num ${ok ? '' : 'poor'}`}>{status}</span>
              <span className="chev" aria-hidden="true">{runId ? (isOpen ? '▾' : '▸') : ''}</span>
            </button>
            {isOpen && runId && <CallDetail runId={runId} callRef={ref} label={toolShown(call)} />}
          </li>
        )
      })}
    </ul>
  )
}

function Group({ title, rows, children }: { title: string; rows: GuideRow[]; children: (row: GuideRow) => ReactNode }) {
  if (rows.length === 0) return null
  return (
    <div className="guide-group">
      <h4>{title} · {rows.length}</h4>
      <ul className="guide-items">
        {rows.map((row, i) => (
          <li key={i}>
            <p className="guide-q">{row.question}</p>
            {children(row)}
          </li>
        ))}
      </ul>
    </div>
  )
}

export function GuideCard({ fold, runId, linked }: { fold: RunFold | null; runId: string | null; linked: readonly CaseLinkedFinding[] }) {
  if (fold?.kind !== 'lead' || fold.guide === null) return null
  const guided = linked.filter((one) => one.rule_guide !== null)
  if (guided.length === 0) {
    return (
      <section className="case-card" aria-label="Rule guide">
        <p className="guide-none">No guide from the rule's author</p>
      </section>
    )
  }
  const answered = fold.guide.filter((row) => row.answered)
  const open = fold.guide.filter((row) => !row.answered)
  return (
    <section className="case-card case-guide" aria-label="Rule guide">
      <h3>Rule guide</h3>
      {guided.map((one) => (
        <RuleGuide key={one.finding_id} guide={one.rule_guide!} label={`From ${one.title || one.finding_id}`} />
      ))}
      {fold.guide.length === 0 && <p className="guide-none">The run accounted for none of the guide's questions.</p>}
      <Group title="Answered" rows={answered}>
        {(row) => <CitedCalls runId={runId} refs={row.refs} fold={fold} />}
      </Group>
      <Group title="Open" rows={open}>
        {(row) => <p className="guide-why">{row.open_because || 'cited no result the run holds'}</p>}
      </Group>
    </section>
  )
}
