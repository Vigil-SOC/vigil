import './kit.css'
import { INVESTIGATION_STATUSES, INVESTIGATION_STATUS_PROPS } from './sharedFacts.generated'

export type PillTone = 'idle' | 'live' | 'needs' | 'closed'

// A parked run nobody is asked about reads as Idle: Needs you alone says a person is waited on.
const IDLE_CASE: ReadonlySet<string> = new Set([
  'new', 'open', 'investigating',
  ...INVESTIGATION_STATUSES.filter((s) => INVESTIGATION_STATUS_PROPS[s].parked),
])
// A live case state an agent is on, not one parked on a person: from the declared statuses.
const LIVE: ReadonlySet<string> = new Set(
  INVESTIGATION_STATUSES.filter((s) => INVESTIGATION_STATUS_PROPS[s].live && !INVESTIGATION_STATUS_PROPS[s].parked),
)
export const agentWorking = (state: string): boolean => LIVE.has(state)

/** Colour pair and word for a case's combined state; Needs you only when the needs-you read lists the case. */
export function statePill(state: string, needs = false): { tone: PillTone; label: string } {
  if (needs) return { tone: 'needs', label: 'Needs you' }
  if (state === 'closed') return { tone: 'closed', label: 'Closed' }
  if (IDLE_CASE.has(state)) return { tone: 'idle', label: 'Idle' }
  const word = state.replace(/_/g, ' ')
  return { tone: agentWorking(state) ? 'live' : 'idle', label: word.charAt(0).toUpperCase() + word.slice(1) }
}

/** The state chip; the caller writes the reason after it. */
export function StatePill({ state, needs, className, label }: { state: string; needs?: boolean; className?: string; label?: string }) {
  const pill = statePill(state, needs)
  return (
    <span className={`state-pill ${pill.tone}${className ? ` ${className}` : ''}`}>
      <span className="state-dot" aria-hidden="true" />
      {label ?? pill.label}
    </span>
  )
}
