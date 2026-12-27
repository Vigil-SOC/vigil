import { EmptyState } from '../../shared/ui'
import { FilterChip } from '../../shared/FilterChip'
import { InfoTip } from '../../shared/InfoTip'
import { responsibleWords } from '../../shared/Responsible'
import { utcDay, utcDayClock } from '../../shared/utc'
import type { Schema } from '../../services/apiTypes'
import { useContainments, type CaseFilters } from './useCases'

type Row = Schema<'ContainmentRow'>

const TIP = {
  source: 'The approval rows of every containment Vigil carried out (isolate, disable, block, quarantine, slow, revoke), read as the case page reads them. Nothing is stored for this list and no tool is asked.',
  calculation: 'In force is the same answer the case page gives: Vigil last confirmed it, and no undo or outside release has been recorded since. Can’t tell is a containment Vigil cannot confirm, for example a block its tool cannot read back. Carried out alone goes by when the act ran: Vigil alone is the autonomy ceiling or a run’s own direct call; a person ran the rest. Dev mode’s local account counts as a person. A containment with no end time comes back for review a week on: Due for review lists those in force or can’t-tell whose review date has passed and nobody has answered, the same ones Needs you lists, so its number overlaps the other two. Answering a review (keep it to a later date, give it an end time, or release it) and changing who answers for a containment are done on the case page.',
  limit: 'Complete for containment Vigil ran. A step Vigil only recorded, or an act done outside Vigil, is not listed. A containment on a case you can’t read is left out and counted. There is no figure by person.',
}

const kindWord = (kind: string) => kind.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase())

/** Who ran it, as the row records it: the local account is labelled, and a row that does not say says so. */
function ranBy(r: Row): string {
  if (r.by === 'unrecorded') return 'not recorded'
  return r.by === 'local_account' ? `${r.run_by} (dev-mode local account)` : r.run_by ?? 'not recorded'
}

/** The containment views of Cases: what is in force across cases, and what Vigil carried out alone (#7184). */
export function Containments({ filters, onFilters, onSelect }: {
  filters: CaseFilters
  onFilters: (partial: Partial<CaseFilters>) => void
  onSelect: (id: string) => void
}) {
  const alone = filters.view === 'alone'
  const { data, phase, error, reload } = useContainments(filters)
  if (phase === 'loading') return <div className="dg-list"><EmptyState loading compact icon="folder" title="Loading containment…" /></div>
  // a list that can't be read says so; it never reads as none
  if (phase === 'error' || !data) {
    return <div className="dg-list"><EmptyState error icon="alert" title="Couldn’t read the containment list" body={`This is not a list of none: it could not be read, so what is contained is unknown.${error ? ` (${error})` : ''}`} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} /></div>
  }
  const { rows, total, counts, left_out: leftOut } = data
  const first = alone ? 'alone' : 'in_force'
  const second = alone ? 'person' : 'cant_tell'
  const picked = filters.sub === second || (alone ? filters.sub === 'unrecorded' : filters.sub === 'due') ? filters.sub : first
  const from = filters.offset + 1
  const to = filters.offset + rows.length
  return (
    <div className="dg-list">
      <div className="dg-picks" role="group" aria-label={alone ? 'Who ran it' : 'Whether it holds'}>
        <FilterChip list active={picked === first} label={alone ? 'Vigil alone' : 'In force'} count={(counts[first] ?? 0).toLocaleString()} onClick={() => onFilters({ sub: '' })} />
        <FilterChip list active={picked === second} label={alone ? 'A person ran it' : 'Can’t tell'} count={(counts[second] ?? 0).toLocaleString()} onClick={() => onFilters({ sub: second })} />
        {!alone && <FilterChip list active={picked === 'due'} label="Due for review" count={(counts.due ?? 0).toLocaleString()} onClick={() => onFilters({ sub: 'due' })} />}
        {alone && (counts.unrecorded > 0 || picked === 'unrecorded') && <FilterChip list active={picked === 'unrecorded'} label="Run by not recorded" count={(counts.unrecorded ?? 0).toLocaleString()} onClick={() => onFilters({ sub: 'unrecorded' })} />}
      </div>
      <p className="dg-summary" role="status">
        <b>{total.toLocaleString()}</b> containment{total === 1 ? '' : 's'}
        {alone
          ? <> {picked === 'alone' ? 'Vigil carried out alone' : picked === 'person' ? 'a person ran' : total === 1 ? 'that does not say who ran it' : 'that do not say who ran them'}, {data.since && data.until ? `${utcDay(data.since)} to ${utcDay(new Date(Date.parse(data.until) - 1).toISOString())}` : 'any time'}</>
          : <> {picked === 'in_force' ? 'in force across cases, closed cases included' : picked === 'due' ? 'in force or can’t tell whose review is due and not answered' : 'Vigil can’t confirm either way'}</>}
        <InfoTip label="How containment is listed" align="start" {...TIP} />
        <span className="dg-note"> · Complete for containment Vigil ran</span>
        {leftOut > 0 && <span className="dg-note"> · {leftOut.toLocaleString()} left out: you can’t read those cases</span>}
      </p>
      {rows.length === 0 ? (
        <EmptyState
          icon="shield"
          title={alone ? 'No containment in this list for this period' : picked === 'in_force' ? 'No containment in force' : picked === 'due' ? 'No review is due' : 'Nothing Vigil can’t tell'}
          body={alone ? 'Vigil ran no containment of this kind in it. Try a longer period.' : 'No executed containment is on record in this state.'}
        />
      ) : (
        <ul className="dg-rows" aria-label="Containment">
          {rows.map((r) => <ContainmentItem key={r.action_id} r={r} alone={alone} onSelect={onSelect} />)}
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

function ContainmentItem({ r, alone, onSelect }: { r: Row; alone: boolean; onSelect: (id: string) => void }) {
  return (
    <li className="dg-row">
      <div className="dg-case">
        <span className="cg-title" title={r.target ?? undefined}>{r.target || 'No target recorded'}</span>
        <span className="dg-muted">{kindWord(r.kind)}</span>
        {r.cases.length === 0 && <span className="dg-muted">No case</span>}
        {r.cases.map((c) => c.deleted ? (
          <span key={c.case_id}><span className="cg-id">{c.case_id}</span> <span className="dg-muted">This case was deleted</span></span>
        ) : (
          <span key={c.case_id} className="dg-casebit">
            <button type="button" className="dg-open cg-id" onClick={() => onSelect(c.case_id)}>{c.case_id}</button>{' '}
            <span title={c.title ?? undefined}>{c.title || 'Untitled case'}</span>{' '}
            <span className="dg-muted">· {c.closed ? 'closed' : 'open'}</span>
          </span>
        ))}
      </div>
      <div className="dg-cell">
        <span className="dg-label">Carried out</span>
        <span>{r.executed_at ? utcDayClock(r.executed_at) : 'not recorded'}</span>
        <span className="dg-muted">Permitted by: {r.permitted_by ?? 'not recorded'}</span>
        <span className="dg-muted">Run by: {ranBy(r)}</span>
        {alone && r.by !== 'unrecorded' && <span className="dg-muted">{r.by === 'alone' ? 'No person ran it' : 'A person ran it'}</span>}
      </div>
      <div className="dg-cell">
        <span className="dg-label">Whether it holds</span>
        <span className="dg-reason">{r.words}</span>
        <span className="dg-muted">Last confirmed: {r.confirmed_at ? utcDayClock(r.confirmed_at) : 'not confirmed'}</span>
        <span className="dg-muted">Ends: {r.until ? utcDayClock(r.until) : 'no end time'}</span>
        <Review r={r} />
        {(r.responsible || r.can_change_responsible) && <span className="dg-muted">{responsibleWords(r.responsible, r.responsible_state)}</span>}
        {r.can_change_responsible && <span className="dg-muted">Change who answers on the case page</span>}
      </div>
    </li>
  )
}

const ANSWER = { keep: 'Kept to a later date', end_time: 'Given an end time', release: 'Released' } as const

/** The review of a row with no end time: its date, and the answer's words. A keep moved the date on, so the current review is unanswered. */
function Review({ r }: { r: Row }) {
  const a = r.review_answer
  if (!r.review_at && !a) return null
  const words = a && `${ANSWER[a.answer]}${a.set ? ` (${utcDayClock(a.set)})` : ''} by ${a.who ?? 'not recorded'}, ${utcDayClock(a.at)}`
  return (
    <>
      {r.review_at && <span className="dg-muted">Review: {utcDayClock(r.review_at)}{r.review_due && ' · due'}</span>}
      <span className="dg-muted" title={a?.reason}>
        {r.review_answered ? `Answered: ${words}` : a ? `Not answered · earlier: ${words}` : 'Not answered'}
      </span>
    </>
  )
}
