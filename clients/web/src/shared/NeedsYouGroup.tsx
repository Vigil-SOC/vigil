import './kit.css'

/** Which wait an open case is. Absent on an ask and on a demo case. */
export type NeedsYouGroupId = 'alarm' | 'not_settled' | 'held_dismissal' | 'challenge' | 'jira_resolution' | 'ready_to_close'

export function isNeedsYouGroup(value: string | null | undefined): value is NeedsYouGroupId {
  return value === 'alarm' || value === 'not_settled' || value === 'held_dismissal' || value === 'challenge' || value === 'jira_resolution' || value === 'ready_to_close'
}

export function needsYouGroupWord(group: NeedsYouGroupId): string {
  switch (group) {
    case 'alarm':
      return 'Alarm'
    case 'not_settled':
      return 'Not settled'
    case 'held_dismissal':
      return 'Held dismissal'
    case 'challenge':
      return 'Challenge'
    case 'jira_resolution':
      return 'Jira resolved'
    case 'ready_to_close':
      return 'Ready to close'
    default: {
      const unexpected: never = group
      return unexpected
    }
  }
}

/** The group's word beside a shape: a triangle, a circle, a diamond, a square, a ring, or an open square. */
export function NeedsYouGroup({ group }: { group: NeedsYouGroupId }) {
  return (
    <span className={`ny-group ${group}`}>
      <span className="ny-mark" aria-hidden="true" />
      {needsYouGroupWord(group)}
    </span>
  )
}
