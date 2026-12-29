import { Link } from 'react-router-dom'
import { EmptyState } from '../../shared/ui'
import { InfoTip } from '../../shared/InfoTip'
import { utcDay, utcDayClock } from '../../shared/utc'
import type { Schema } from '../../services/apiTypes'
import { closureLabel, useDisagreements, type CaseFilters } from './useCases'

type Row = Schema<'DisagreementRow'>
type Conclusion = Schema<'DisagreementConclusion'>

const TIP = {
  source: 'The case trail: each case’s close and reopen entries, a late run’s note, a run’s refused close, and an agent’s challenge to a person’s conclusion, in order. No table of its own.',
  calculation: 'A person reopened a Vigil run’s close, closed a case on the other side of what an agent concluded, or closed a case and a run then finished on the other side (attack against no attack). A run whose close a person’s standing conclusion refused is a row too, and stands until a person acts. So is a run’s challenge to a person’s conclusion (open until a person answers it or it ends), with its added evidence on the same row. One row per disagreement at its latest stage. The period goes by when the person disagreed, when the late run finished, when the close was refused, or when the challenge was raised. A late, refused or challenging run is not counted in the agreement figure or the false-close rate, and never lowers a workflow’s autonomy.',
  limit: 'Only what the trail can establish: an entry that does not say who acted makes no row. A close by chat, an API token or an outside client is not an agent’s here, and a challenge to one of those, or to the dev-mode account’s, is not a row. A case you can’t read is left out and counted.',
}

const SIDE: Record<string, string> = { attack: 'attack', no_attack: 'no attack' }
// who closed a case again, for a reopen a run did not answer
const CLOSER: Record<string, string> = {
  run: 'a Vigil run', chat: 'chat', api_token: 'an API token', mcp: 'an outside client',
  jira: 'Jira', local: 'the dev-mode account', person: 'a person', unrecorded: 'an agent (not recorded)',
}

/** The conclusion as the Record words it: the exact outcome, else the old word, with its side. */
function said(c: Conclusion): string {
  const word = closureLabel(c.outcome || c.closure_category)
  return c.side ? `${word} (${SIDE[c.side]})` : word
}

function agentLine(a: Row['agent']): string {
  if (a.kind === 'late_run') return `Run concluded ${a.disposition ? a.disposition.replace(/_/g, ' ') : 'nothing'}${a.side ? ` (${SIDE[a.side]})` : ''}, after the case closed`
  if (a.kind === 'challenge') return `Challenged: would conclude ${said(a)}`
  if (a.kind === 'refused') return `Wanted to close as ${said(a)}, refused`
  if (a.kind === 'verdict') return `Investigation said ${SIDE[a.side ?? ''] ?? 'nothing'}, no close`
  return `Closed as ${said(a)}`
}

function reasonLine(p: Row['person']): string {
  if (p.reason_state === 'given') return p.reason ?? ''
  if (p.reason_state === 'erased') return 'Reason erased'
  if (p.reason_state === 'none') return 'none given'
  return 'not recorded'
}

const ENDED_WHY: Record<string, string> = {
  reopened: 'withdrawn, the conclusion was reopened',
  attack_gone: 'the attack it rested on no longer stands',
}

function challengeStage(r: Row, c: NonNullable<Row['challenge']>): string {
  const reason = c.answer_reason_state === 'given' ? c.answer_reason : c.answer_reason_state === 'erased' ? 'reason erased' : 'none given'
  switch (r.stage) {
    case 'open': return 'Not answered yet'
    case 'keep': return `Kept the conclusion · ${reason}`
    case 'change': return `Changed to ${c.changed_to ? said(c.changed_to) : 'another conclusion'} · ${reason}`
    case 'no_longer_holds': return `Changed: no conclusion stands now · ${reason}`
    default: return `Ended with no answer: ${ENDED_WHY[c.ended_reason ?? ''] ?? 'it no longer applies'}`
  }
}

function ended(r: Row): string {
  if (r.challenge) return challengeStage(r, r.challenge)
  const closed = r.closed ? said(r.closed) : ''
  if (r.source === 'late_run' || r.source === 'refused') {
    // `closed` is the person's standing conclusion; the close stands until they act.
    switch (r.stage) {
      case 'stands': return `Closed as ${closed} stands until a person acts`
      case 'reopened': return 'Reopened after the late run, not concluded yet'
      case 'concluded': return 'Closed again on the person’s side'
      case 'agreed': return 'Closed again on the run’s side'
      case 'no_side': return 'Closed again with a conclusion that takes no side'
      default: return `Closed again by ${CLOSER[r.ended_by ?? ''] ?? 'someone else'}`
    }
  }
  switch (r.stage) {
    case 'reopened': return 'Reopened, not concluded yet'
    case 'concluded': return `Person concluded ${closed}, the other side`
    case 'agreed': return `Reopened, then closed as ${closed}, the same side`
    case 'no_side': return `Reopened, then closed as ${closed}, which takes no side`
    default: return `Reopened, then closed again by ${CLOSER[r.ended_by ?? ''] ?? 'someone else'} as ${closed}`
  }
}

/** The disagreements view of Cases: one row per disagreement, at its latest stage (#7060). */
export function Disagreements({ filters, onFilters, onSelect }: {
  filters: CaseFilters
  onFilters: (partial: Partial<CaseFilters>) => void
  onSelect: (id: string) => void
}) {
  const { data, phase, error, reload } = useDisagreements(filters)
  if (phase === 'loading') return <div className="dg-list"><EmptyState loading compact icon="folder" title="Loading disagreements…" /></div>
  if (phase === 'error' || !data) {
    return <div className="dg-list"><EmptyState error icon="alert" title="Couldn’t read the disagreements" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} /></div>
  }
  const { rows, total, left_out: leftOut } = data
  const start = data.history_starts
  const from = filters.offset + 1
  const to = filters.offset + rows.length
  return (
    <div className="dg-list">
      <p className="dg-summary" role="status">
        <b>{total.toLocaleString()}</b> disagreement{total === 1 ? '' : 's'}
        {' '}from {utcDay(data.since)} to {utcDay(new Date(Date.parse(data.until) - 1).toISOString())}
        <InfoTip label="How disagreements are counted" align="start" {...TIP} />
        {leftOut > 0 && <span className="dg-note"> · {leftOut.toLocaleString()} left out: you can’t read those cases</span>}
        <span className="dg-note"> · {start ? `History starts ${utcDayClock(start)}, so nothing earlier can be established` : 'The trail holds no history yet'}</span>
      </p>
      {rows.length === 0 ? (
        <EmptyState icon="filter" title="No disagreements in this period" body="Nobody reopened an agent’s close, closed over an agent’s conclusion, or had a late run disagree with their close, or a run’s close refused by their conclusion, in it. Try a longer period." />
      ) : (
        <ul className="dg-rows" aria-label="Disagreements">
          {rows.map((r) => <DisagreementItem key={`${r.case_id}-${r.source}-${r.disagreed_at}`} r={r} onSelect={onSelect} />)}
        </ul>
      )}
      {total > filters.limit && (
        <div className="cases-pager">
          <span>{from}–{to} of {total}</span>
          <span className="cases-pager-nav">
            <button aria-label="Previous page" disabled={filters.offset <= 0} onClick={() => onFilters({ offset: Math.max(0, filters.offset - filters.limit) })}>‹</button>
            <button aria-label="Next page" disabled={!data.has_more} onClick={() => onFilters({ offset: filters.offset + filters.limit })}>›</button>
          </span>
        </div>
      )}
    </div>
  )
}

function DisagreementItem({ r, onSelect }: { r: Row; onSelect: (id: string) => void }) {
  const { agent: a, person: p } = r
  // A late run, a refusal or a challenge leaves the person's close standing.
  const standing = r.source === 'late_run' || r.source === 'refused' || r.source === 'challenge'
  const c = r.challenge
  const who = p.name || (p.local_account ? 'The dev-mode local account' : 'A person')
  return (
    <li className="dg-row">
      <div className="dg-case">
        {r.deleted ? (
          <><span className="cg-id">{r.case_id}</span><span className="dg-muted">This case was deleted</span></>
        ) : (
          <>
            <button type="button" className="dg-open cg-id" onClick={() => onSelect(r.case_id)}>{r.case_id}</button>
            <span className="cg-title" title={r.title ?? undefined}>{r.title || 'Untitled case'}</span>
          </>
        )}
        <span className="dg-stage">{ended(r)}</span>
      </div>
      <div className="dg-cell">
        <span className="dg-label">The agent</span>
        <span>{agentLine(a)}</span>
        <span className="dg-muted">{a.kind === 'late_run' && 'Finished '}{a.kind === 'challenge' && 'Raised '}{a.kind === 'refused' && 'Refused '}{utcDayClock(a.at)}{a.run_id && <> · run {a.kind === 'late_run' || a.kind === 'refused' ? <Link state={{ backTo: 'Cases' }} className="mono" to={`/workflows?run=${encodeURIComponent(a.run_id)}`}>{a.run_id}</Link> : <span className="mono">{a.run_id}</span>}</>}{a.workflow_id && <> · {a.workflow_id}</>}</span>
        {r.challenge && <span className="dg-muted">{r.challenge.evidence_count} piece{r.challenge.evidence_count === 1 ? '' : 's'} of evidence{r.challenge.from_case && <> · raised from case {r.challenge.from_case}</>}</span>}
        {a.authority && <span className="dg-muted">Permitted by: {a.authority}</span>}
      </div>
      <div className="dg-cell">
        <span className="dg-label">The person</span>
        <span>{who}{p.local_account && p.name && ' (dev-mode local account)'} {standing ? `closed it as ${r.closed ? said(r.closed) : 'unspecified'}` : r.stage === 'reopened' || r.stage === 'closed_again' ? 'reopened it' : r.source === 'reopened' ? 'reopened it, then closed it' : 'closed it'}</span>
        <span className="dg-muted">
          {standing ? <>Closed {utcDayClock(p.at)}{r.reopened_at && <> · reopened {utcDayClock(r.reopened_at)}</>}</> : r.reopened_at ? <>Disagreed {utcDayClock(r.reopened_at)}{r.stage === 'closed_again' ? <> · closed again {utcDayClock(r.latest_at)}</> : r.stage !== 'reopened' && <> · concluded {utcDayClock(p.at)}</>}</> : <>Disagreed {utcDayClock(p.at)}</>}
        </span>
        <span className="dg-reason">Reason: {reasonLine(p)}</span>
        {c?.answer && <span className="dg-muted">{c.answered_by || 'A person'} answered {c.answered_at && utcDayClock(c.answered_at)}</span>}
        {p.reopen_reason && <span className="dg-muted">On reopening: {p.reopen_reason}</span>}
      </div>
    </li>
  )
}
