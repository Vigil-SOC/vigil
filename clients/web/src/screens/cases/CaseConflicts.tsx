import type { ReactNode } from 'react'
import type { CaseRow } from '../../data/data'
import type { Schema } from '../../services/apiTypes'
import { utcDayClock } from '../../shared/utc'
import { CLOSURE_CATEGORIES, type CaseClosureView } from './useCases'

export type CaseConflict = Schema<'CaseFieldConflict'>
type ConflictField = CaseConflict['field']
type ShownClose = Pick<CaseClosureView, 'closure_category' | 'closed_by' | 'closed_by_kind'> & { closed_at?: string | null }

export const CASE_STATUS_OPTIONS = [
  { value: 'open', label: 'Open' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'closed', label: 'Closed' },
]

export const CASE_PRIO_OPTIONS: { value: CaseRow['prio']; label: string }[] = [
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'unknown', label: 'Unknown' },
]

/** "Closed <time> by <who>"; a missing or unparseable time is dropped. A Jira close is "Closed from Jira" by the resolver stored as `jira:<name>`. */
function closedBy(closure: ShownClose | null): string {
  if (!closure) return ''
  const at = utcDayClock(closure.closed_at)
  const time = at ? ` ${at}` : ''
  if (closure.closed_by_kind === 'jira') {
    const name = closure.closed_by.replace(/^jira:/, '')
    return `Closed from Jira${time ? ` on${time}` : ''}${name ? ` by ${name}` : ''}`
  }
  const who = closure.closed_by ? ` by ${closure.closed_by}` : ''
  return time || who ? `Closed${time}${who}` : ''
}

/** The whole Closed line, shared by the case page and a refused close: time, closer, category, closer kind. */
export function closedLine(closure: ShownClose | null): string {
  const kind = closure?.closed_by_kind === 'agent' ? 'agent · awaiting your review' : closure?.closed_by_kind === 'jira' ? '' : closure?.closed_by_kind
  return [closedBy(closure), CLOSURE_CATEGORIES.find((item) => item.value === closure?.closure_category)?.label ?? closure?.closure_category, kind]
    .filter(Boolean)
    .join(' · ')
}

const CONFLICT_NAME: Record<ConflictField, string> = {
  title: 'The title',
  description: 'The description',
  status: 'The status',
  priority: 'The priority',
  assignee: 'The assignee',
  closed_at: 'The close',
}

export function conflictValue(field: ConflictField, value: string): string {
  if (field === 'status') return CASE_STATUS_OPTIONS.find((o) => o.value === value)?.label ?? (value || 'blank')
  if (field === 'priority') return CASE_PRIO_OPTIONS.find((o) => o.value === value)?.label ?? (value || 'blank')
  if (field === 'assignee') return value || 'Unassigned'
  return value ? `“${value}”` : 'empty'
}

function changeText(conflict: CaseConflict): string {
  if (conflict.field !== 'closed_at') {
    return `${CONFLICT_NAME[conflict.field]} changed from ${conflictValue(conflict.field, conflict.expected ?? '')} to ${conflictValue(conflict.field, conflict.current ?? '')}.`
  }
  // Not its time: two closes often fall in the same minute, and the line below names the standing one.
  return conflict.current === 'reopened'
    ? 'The close you were looking at was undone: the case was reopened.'
    : 'The close you were looking at has been replaced.'
}

/** A refused write: what moved, who decided what and when, and the caller's way on.
 *  A reopen also moves the status; the status line says it, so the close's own line is left out. */
export function CaseConflicts({ conflicts, lead, yours, actions, children }: {
  conflicts: CaseConflict[]
  lead: string
  /** What this person has for the field, said after the change. */
  yours?: (conflict: CaseConflict) => string
  /** Buttons for one field. */
  actions?: (conflict: CaseConflict) => ReactNode
  /** Buttons for the whole write. */
  children?: ReactNode
}) {
  const shown = conflicts.some((c) => c.field === 'status') ? conflicts.filter((c) => c.field !== 'closed_at') : conflicts
  return (
    <div role="alert" className="case-edit-conflicts">
      <p>{lead}</p>
      {shown.map((conflict) => (
        <div key={conflict.field} className="case-edit-conflict">
          <p>
            {changeText(conflict)}
            {yours && ` Yours is ${yours(conflict)}.`}
            {conflict.standing_close && ` Standing now: ${closedLine(conflict.standing_close)}.`}
          </p>
          {actions?.(conflict)}
        </div>
      ))}
      {children && <div className="flex flex-wrap gap-2">{children}</div>}
    </div>
  )
}
