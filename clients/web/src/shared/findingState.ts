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

/** The board's word; a live case reads as its id, or "a restricted case" when the reader can't see it. */
export function stateWord(state: string | null | undefined, caseId?: string | null, restricted?: boolean): string {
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
    case 'resolved_other':
      return 'Resolved'
    case 'resolved_jira':
      return 'Closed from Jira'
    case 'dismissed':
      return 'Dropped'
    case 'excluded':
      return 'Excluded'
    default:
      return '—'
  }
}

/** A `resolved_other` alert's closer kind (core/cases/closure.py closer_kind): the pill's short word, then its title. */
export const OTHER_CLOSER_WORD: Record<string, [string, string]> = {
  chat: ['Closed from chat', 'Closed from chat'],
  api_token: ['API token close', 'Closed with an API token'],
  mcp: ['Outside MCP close', 'Closed by an outside MCP client'],
  local: ['Local account close', 'Closed by the local account'],
  unrecorded: ['Closer not recorded', 'Closed on the agent channel, closer not recorded'],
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
