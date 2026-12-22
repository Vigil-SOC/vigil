import './kit.css'

/** Which wait an open case is. Absent on an ask and on a demo case. */
export type NeedsYouGroupId = 'alarm' | 'not_settled' | 'held_dismissal'

export function isNeedsYouGroup(value: string | null | undefined): value is NeedsYouGroupId {
  return value === 'alarm' || value === 'not_settled' || value === 'held_dismissal'
}

export function needsYouGroupWord(group: NeedsYouGroupId): string {
  switch (group) {
    case 'alarm':
      return 'Alarm'
    case 'not_settled':
      return 'Not settled'
    case 'held_dismissal':
      return 'Held dismissal'
    default: {
      const unexpected: never = group
      return unexpected
    }
  }
}

/** The group's word beside a shape: a triangle, a circle, or a diamond. */
export function NeedsYouGroup({ group }: { group: NeedsYouGroupId }) {
  return (
    <span className={`ny-group ${group}`}>
      <span className="ny-mark" aria-hidden="true" />
      {needsYouGroupWord(group)}
    </span>
  )
}
