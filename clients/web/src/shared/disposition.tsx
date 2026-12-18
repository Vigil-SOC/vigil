import { Icon, type IconName } from './icons'

const DISPOSITION = ['proposed', 'accepted', 'rejected', 'not_taken', 'ended'] as const
export type Disposition = (typeof DISPOSITION)[number]

type Mark = { label: string; icon: IconName; tone: string }

const MARK: Record<Disposition, Mark> = {
  proposed: { label: 'Proposed', icon: 'clock', tone: 'fair' },
  accepted: { label: 'Accepted', icon: 'check', tone: 'good' },
  rejected: { label: 'Rejected', icon: 'x2', tone: 'poor' },
  not_taken: { label: 'Not taken', icon: 'close', tone: '' },
  ended: { label: 'Ended', icon: 'stop', tone: '' },
}

export function isDisposition(value: string | null | undefined): value is Disposition {
  return (DISPOSITION as readonly string[]).includes(value ?? '')
}

/** One mapping from the API's disposition to a label and a mark. Colour is not the only difference. */
export function dispositionMark(value: string | null | undefined): Mark {
  if (!isDisposition(value)) return { label: value ? value.replace(/_/g, ' ') : 'Unknown', icon: 'info', tone: '' }
  switch (value) {
    case 'proposed':
    case 'accepted':
    case 'rejected':
    case 'not_taken':
    case 'ended':
      return MARK[value]
    default: {
      const never: never = value
      return never
    }
  }
}

export function DispositionMark({ disposition }: { disposition: string | null | undefined }) {
  const mark = dispositionMark(disposition)
  return (
    <span className={`state-pill disposition-mark${mark.tone ? ` ${mark.tone}` : ''}`}>
      <span aria-hidden="true">
        <Icon name={mark.icon} size={12} />
      </span>
      {mark.label}
    </span>
  )
}

/** Said once, only when Accept records a step Vigil will not carry out. */
export const RECORD_ACCEPT_BODY =
  "Vigil can't carry this out; you're recording that it's accepted and will be done outside Vigil."

export function recordAcceptTitle(title: string): string {
  return `Accept: ${title}`
}
