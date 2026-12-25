// A finding's terminal state (core.findings.alert_outcomes) in the board's five
// words: New, Waiting for triage, its case id, Resolved, Dropped, plus Excluded. Both finding popups and the
// Findings table read it from here.
import { caseLabel } from './caseLabel'
export type TerminalState =
  | 'waiting'
  | 'scoring'
  | 'working'
  | 'case_idle'
  | 'needs_you'
  | 'resolved_auto'
  | 'resolved_person'
  | 'resolved_jira'
  | 'resolved_other'
  | 'dismissed'
  | 'excluded'

// resolved_other's exact closer (#7154), when the read carries it.
const OTHER_CLOSER: Record<string, string> = {
  chat: 'Closed from chat',
  api_token: 'Closed by API token',
  mcp: 'Closed by MCP client',
  local: 'Closed by local account',
  unrecorded: 'Closer not recorded',
}

/** The board's word; a live case reads as its id, or "a restricted case" when the reader can't see it. */
export function stateWord(state: string | null | undefined, caseId?: string | null, restricted?: boolean, closer?: string | null): string {
  switch (state) {
    case 'waiting':
      return 'New'
    case 'scoring':
      return 'Waiting for triage'
    case 'working':
    case 'case_idle':
    case 'needs_you':
      return caseId ? caseLabel(caseId) : restricted ? 'In a restricted case' : 'In a case'
    case 'resolved_auto':
    case 'resolved_person':
      return 'Resolved'
    case 'resolved_jira':
      return 'Closed from Jira'
    case 'resolved_other':
      return (closer && OTHER_CLOSER[closer]) || 'Resolved'
    case 'dismissed':
      return 'Dropped'
    case 'excluded':
      return 'Excluded'
    default:
      return '—'
  }
}

/** Board order, for sorting: New first, Dropped last. */
export const STATE_RANK: Record<TerminalState, number> = {
  waiting: 0,
  scoring: 1,
  working: 2,
  case_idle: 2,
  needs_you: 2,
  resolved_auto: 3,
  resolved_person: 3,
  resolved_jira: 3,
  resolved_other: 3,
  dismissed: 4,
  excluded: 4,
}
