import './kit.css'

/** Which wait an open case is: a run ending, or an agent's challenge to a person's conclusion. Absent on an ask and on a demo case. */
export type NeedsYouGroupId = 'alarm' | 'not_settled' | 'held_dismissal' | 'challenge'

export function isNeedsYouGroup(value: string | null | undefined): value is NeedsYouGroupId {
  return value === 'alarm' || value === 'not_settled' || value === 'held_dismissal' || value === 'challenge'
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
      return 'Challenged'
    default: {
      const unexpected: never = group
      return unexpected
    }
  }
}

/** The group's word beside a shape: a triangle, a circle, a diamond, or a bar. */
export function NeedsYouGroup({ group }: { group: NeedsYouGroupId }) {
  return (
    <span className={`ny-group ${group}`}>
      <span className="ny-mark" aria-hidden="true" />
      {needsYouGroupWord(group)}
    </span>
  )
}
