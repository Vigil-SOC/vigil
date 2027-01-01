import type { TerminalState } from '../shared/findingState'
import type { IconName } from '../shared/icons'
import type { Schema } from '../services/apiTypes'

export type ConsoleScreenKey =
  | 'overview'
  | 'triage'
  | 'dashboard'
  | 'detections'
  | 'home'
  | 'cases'
  | 'metrics'
  | 'workflows'
  | 'health'
  | 'medic'
  | 'supervisory'
  | 'report'
  | 'sitemap'
  | 'review'
  | 'settings'

/** A nav item carrying a gate only renders when the gate is satisfied. */
export interface NavGate {
  /** an integration id, matched against the enabled-integrations list */
  integration?: string
  /** shown only when the applied site declares at least one zone */
  zones?: true
}

/** Site map waits for a declared zone. */
export const NAV: [IconName, string, ConsoleScreenKey, NavGate?][] = [
  ['home', 'Home', 'home'],
  ['graph', 'Overview', 'overview'],
  ['clock', 'Triage queue', 'triage'],
  ['target', 'Detections', 'detections'],
  ['grid', 'Findings', 'dashboard'],
  ['folder', 'Cases', 'cases'],
  ['bars', 'Metrics', 'metrics'],
  ['flow', 'Agents & workflows', 'workflows'],
  ['eye', 'Medic', 'medic'],
  ['sliders', 'Proposed calibrations', 'supervisory'],
  ['doc', 'Day 1 Report', 'report'],
  ['layers', 'Site map', 'sitemap', { zones: true }],
  ['check', 'Review', 'review'],
  ['gear', 'Settings', 'settings'],
]

export interface Finding {
  id: string
  sev: 'Critical' | 'High' | 'Medium' | 'Low' | 'Unrated'
  tech: string
  mitrePredictions?: Record<string, number | null>
  /** top technique confidence, 0–100; null when no source or model gave one */
  conf: number | null
  tactic: string
  src: string
  host: string
  user: string
  time: string
  /** `time` above is display-only and not safely comparable */
  ts?: number
  score: number | null
  /** the derived terminal state (shared/findingState); null when the read carried none */
  status: TerminalState | null
  /** the case the state reads, for "Case NNNN" */
  caseId?: string | null
  /** in a restricted case the reader can't see, so there is no caseId */
  caseRestricted?: boolean
  /** entity_context keys the fixed fields don't cover. Sources disagree about
   *  these (CrowdStrike sends device_id and no dest_ips, Splunk the reverse), so
   *  they are carried through and rendered as columns derived from the rows. */
  extra?: Record<string, string>
  /** addresses on this finding an analyst has excluded; non-empty means the
   *  queue hides it by default */
  excludedIps?: string[]
  /** active exclusions (single-IP or multi-entity) matching this finding */
  excludedBy?: Schema<'FindingExclusionRef'>[]
  /** Addresses from the finding's structured IP fields, before array values become table text. */
  ips?: string[]
  volume?: string
}

export const MISSING_FINDING_SCORE = 'Not provided' as const
export const MISSING_FINDING_SEVERITY = 'Unrated' as const
export const MISSING_FINDING_TIME = 'Source time unavailable' as const
export const NO_CONFIDENCE = 'confidence not given' as const

export const CASE_EDIT_FIELDS = ['title', 'description', 'status', 'priority', 'assignee'] as const
export type CaseEditField = (typeof CASE_EDIT_FIELDS)[number]
/** The fields a person edits, as text. Blank is ''. */
export type CaseEditValues = Record<CaseEditField, string>

export interface CaseRow {
  id: string
  title: string
  desc?: string
  /** Combined state when the queue sent one, otherwise the case status. */
  status: string
  prio: 'critical' | 'high' | 'medium' | 'low' | 'unknown'
  workflowId?: string
  iterations?: number | null
  costUsd?: number | null
  maxCostUsd?: number | null
  budgetHealth?: string | null
  comments?: number
  /** Values the server sent as null: a search row says "not available" rather than 0, "—" or Open. */
  unread: { status: boolean; comments: boolean; timeLeft: boolean }
  owner: string
  /** The stored owner; '' is Unassigned. */
  ownerName: string
  /** The stored owner is not a current account. */
  ownerStale: boolean
  /** The stored owner's state from the read; null when unassigned. */
  ownerState?: 'current' | 'not_current' | null
  /** False when the owner is not on the case's team. Null when unowned or unknown. */
  ownerOnTeam?: boolean | null
  /** A handover the owner hasn't acknowledged; the server decides pending/overdue. Null when none. */
  handoff?: Schema<'CaseHandoffView'> | null
  /** A confirmed attack's alarm and where it stands; read on the case page only. Null when none. */
  alarm?: Schema<'CaseAlarmView'> | null
  /** Open challenges on cases merged into this one, each answered there (#7006); case page only. */
  carriedChallenges?: Schema<'CarriedChallenge'>[]
  /** Runs on other cases that disagree with its agent conclusion, newest first (#7513); case page only. */
  disagreements?: Schema<'CaseDisagreement'>[]
  /** The conclusions merges brought to this case, the one standing here marked (#7168); case page only. */
  mergedConclusions?: Schema<'MergedConclusion'>[]
  /** True when the case is restricted and its owner isn't a reader. */
  ownerCannotRead?: boolean | null
  /** Restricted: only ``readers`` (principal ids) and members of ``readerTeams`` (team ids) open it. */
  restricted: boolean
  /** Every alert on it is practice data (#7217); never set in demo mode. */
  practice?: boolean
  readers: string[]
  readerTeams: string[]
  teamId?: string
  teamName?: string
  findings: number
  /** Read on the case page only; the queue reads 0. */
  alertsSinceLastRun: number
  tactic: string
  age: string
  sla: string
  slaState: 'warn' | 'danger' | 'ok'
  /** "22 h 50 min left", "Timer paused" or "—" */
  timeLeft: string
  slaPaused: boolean
  /** compact time since last activity, e.g. "3h" */
  lastActive: string
  slaHealth?: string | null
  updated: string
  /** display strings can't sort */
  updatedTs?: number
  createdTs?: number
  /** True when this queue row is in the same needs-you set that sorted it first. */
  needsYou?: boolean
  /** The most urgent Needs you item's reason, when the row needs you. */
  needsReason?: string
  /** That item's group, when it is a run ending. Absent on an ask and in demo mode. */
  needsGroup?: 'alarm' | 'not_settled' | 'held_dismissal' | 'challenge' | 'jira_resolution' | 'ready_to_close'
  /** On a figure's list only (#7058): when it closed, as what, and what permitted it ("not recorded" when none is stored). */
  closedAt?: string | null
  closedAs?: string | null
  permittedBy?: string | null
  /** Closed by one of Vigil's runs: what else went the same way can start from it. */
  closedByRun?: boolean
  /** Queue rows only: every run on the case, newest first, each with its own word, for the row's verdict (#7436). */
  runs?: Schema<'CaseVerdictRun'>[]
}

/** A case read, not a queue row. `stored` is unformatted, so a display default is never taken for someone's change. */
export interface CaseRecord extends CaseRow {
  stored: CaseEditValues
}

export const TITLES: Record<ConsoleScreenKey, [string, string]> = {
  overview: ['Overview', 'What arrived today and where it went'],
  triage: ['Triage queue', 'What intake did with what arrived'],
  dashboard: ['Findings', 'Every finding, with ATT&CK and exclusions'],
  detections: ['Detection engineering', 'Review rule health, alert activity and technique coverage'],
  home: ['Home', 'What needs a person'],
  cases: ['Cases', 'Manage investigation cases'],
  metrics: ['Metrics', 'Cases and findings over time'],
  workflows: ['Agents & workflows', 'How Vigil works a case. Workflows are the plays, agents do the work, skills are what agents know how to do, and tool permissions decide what they may change on their own.'],
  health: ['Health', 'Operational health — approvals waiting, recent workflow runs, probe scores'],
  medic: ['Medic', 'What Medic watches in this install, and the incidents it records'],
  supervisory: ['Proposed calibrations', 'Setting changes it suggests, and the evidence behind each. Nothing changes until a person acts, unless automatic model changes are on.'],
  report: ['Day 1 Report', 'What this install can see, and what to fix first'],
  sitemap: ['Site map', 'The declared zones by level, what is open in each, and the links between them'],
  review: ['Review', 'Confirm a re-decision before a Case can open'],
  settings: ['Settings', 'Configure Vigil — AI, integrations, users and platform'],
}
