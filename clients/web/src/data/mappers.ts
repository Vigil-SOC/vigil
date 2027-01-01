import { format } from 'date-fns'
import { findingIps } from './findingIps'
import {
  MISSING_FINDING_SCORE,
  MISSING_FINDING_SEVERITY,
  MISSING_FINDING_TIME,
  type CaseRecord,
  type CaseRow,
  type Finding,
} from './data'
import type { Schema } from '../services/apiTypes'
import type { ApiSkill } from '../services/skillsApi'
import {
  prettyHandle,
  type Workflow,
  type AgentTemplate,
  type Skill,
} from './appData'
import type { IconName } from '../shared/icons'
import { isNeedsYouGroup } from '../shared/NeedsYouGroup'
import { techniqueTactic } from './mitre'
import type { TerminalState } from '../shared/findingState'
import { spanText } from '../shared/duration'

const DASH = '—'

export type ApiCase = Schema<'CaseSchema'>

export interface ApiFinding {
  finding_id: string
  severity?: string | null
  data_source?: string
  timestamp?: string | null
  anomaly_score?: number | null
  title?: string
  description?: string
  mitre_predictions?: Record<string, number | null>
  /** core.findings.alert_outcomes: the one state the finding is in, and its case */
  terminal_state?: string | null
  case_id?: string | null
  /** in a restricted case the reader can't see: case_id is withheld */
  case_restricted?: boolean
  /** open-ended on purpose: the key set varies by data source, so anything
   *  beyond the known names is carried through to `Finding.extra` */
  entity_context?: {
    hostnames?: string[]
    usernames?: string[]
    dest_ips?: string[]
    file_hashes?: string[]
    source_evidence?: unknown
    [key: string]: unknown
  }
  /** set by the findings API: the finding's addresses that are excluded */
  excluded_ips?: string[]
  /** set by the findings API: active exclusions matching this finding */
  excluded_by?: Schema<'FindingExclusionRef'>[]
}

export function initials(name?: string): string {
  if (!name) return DASH
  const parts = name.replace(/[._\-@]/g, ' ').trim().split(/\s+/).filter(Boolean)
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase()
  return (parts[0] || name).slice(0, 2).toUpperCase()
}

function compactAge(iso?: string): string {
  if (!iso) return DASH
  const then = new Date(iso).getTime()
  if (Number.isNaN(then)) return DASH
  const sec = Math.max(0, (Date.now() - then) / 1000)
  if (sec < 3600) return `${Math.round(sec / 60)}m`
  if (sec < 86400) return `${Math.round(sec / 3600)}h`
  return `${Math.round(sec / 86400)}d`
}

function fmt(iso: string | undefined, pattern: string): string {
  if (!iso) return DASH
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? DASH : format(d, pattern)
}

function casePrio(p?: string): CaseRow['prio'] {
  const v = (p || '').toLowerCase()
  if (v === 'critical' || v === 'high' || v === 'medium' || v === 'low' || v === 'unknown') return v
  return 'medium'
}

export function mapApiCase(c: ApiCase): CaseRecord {
  // The record's own status. Combined state belongs on the queue row; writing
  // it back through Edit would store an investigation status on the case.
  const row = mapQueueCase(c)
  return {
    ...row,
    status: c.status || 'open',
    stored: {
      title: c.title || '',
      description: c.description || '',
      status: c.status || 'open',
      priority: c.priority || '',
      assignee: c.assignee || '',
    },
  }
}

/** Queue row or a case record. Combined state is shown as given. */
interface QueueCase {
  case_id?: string | null
  title?: string | null
  description?: string | null
  status?: string | null
  priority?: string | null
  assignee?: string | null
  owner_state?: 'current' | 'not_current' | null
  owner_on_team?: boolean | null
  handoff?: Schema<'CaseHandoffView'> | null
  alarm?: Schema<'CaseAlarmView'> | null
  carried_challenges?: Schema<'CarriedChallenge'>[] | null
  disagreements?: Schema<'CaseDisagreement'>[] | null
  merged_conclusions?: Schema<'MergedConclusion'>[] | null
  owner_cannot_read?: boolean | null
  readers?: string[] | null
  reader_teams?: string[] | null
  restricted?: boolean | null
  practice?: boolean | null
  team?: { id?: string | null; name?: string | null } | null
  combined_state?: string | null
  finding_ids?: string[] | null
  findings_count?: number | null
  alerts_since_last_run?: number | null
  workflow_id?: string | null
  iteration_count?: number | null
  cost_usd?: number | null
  max_cost_usd?: number | null
  budget_health?: string | null
  comment_count?: number | null
  last_activity?: string | null
  age_seconds?: number | null
  created_at?: string | null
  updated_at?: string | null
  sla_seconds_left?: number | null
  health_status?: string | null
  needs_you?: boolean | null
  needs_you_reason?: string | null
  needs_you_group?: string | null
  sla_paused?: boolean | null
  mitre_techniques?: string[] | null
  closed_at?: string | null
  closure_category?: string | null
  outcome?: string | null
  permitted_by?: string | null
  closed_by_run?: boolean | null
  runs?: Schema<'CaseVerdictRun'>[] | null
}

function formatSpan(seconds?: number | null): string {
  if (seconds == null || Number.isNaN(seconds)) return DASH
  const sign = seconds < 0 ? '-' : ''
  const sec = Math.abs(seconds)
  if (sec < 3600) return `${sign}${Math.round(sec / 60)}m`
  if (sec < 48 * 3600) return `${sign}${Math.round(sec / 3600)}h`
  return `${sign}${Math.round(sec / 86400)}d`
}

function slaTone(health?: string | null): CaseRow['slaState'] {
  if (health === 'warning') return 'warn'
  if (health === 'critical' || health === 'breached') return 'danger'
  return 'ok'
}

function slaText(seconds?: number | null, health?: string | null): string {
  if (seconds == null && !health) return DASH
  if (seconds == null) return health || DASH
  if (!health) return formatSpan(seconds)
  return `${formatSpan(seconds)} · ${health}`
}

/** "22 h 50 min left"; paused clocks and cases with no running clock say so. */
function timeLeftText(seconds?: number | null, paused?: boolean | null): string {
  if (paused) return 'Timer paused'
  if (seconds == null || Number.isNaN(seconds)) return DASH
  const span = spanText(Math.abs(seconds))
  return seconds < 0 ? `${span} overdue` : `${span} left`
}

export function mapQueueCase(c: QueueCase): CaseRow {
  const activity = c.last_activity || c.updated_at || c.created_at || undefined
  return {
    id: c.case_id || '',
    title: c.title || c.case_id || '',
    desc: c.description || '',
    status: c.combined_state || c.status || 'open',
    prio: casePrio(c.priority ?? undefined),
    owner: initials(c.assignee ?? undefined),
    ownerName: c.assignee || '',
    ownerStale: c.owner_state === 'not_current',
    ownerState: c.owner_state,
    ownerOnTeam: c.owner_on_team,
    handoff: c.handoff ?? null,
    alarm: c.alarm ?? null,
    carriedChallenges: c.carried_challenges ?? [],
    disagreements: c.disagreements ?? [],
    mergedConclusions: c.merged_conclusions ?? [],
    ownerCannotRead: c.owner_cannot_read,
    readers: c.readers ?? [],
    readerTeams: c.reader_teams ?? [],
    restricted: Boolean(c.restricted || c.readers?.length || c.reader_teams?.length),
    practice: Boolean(c.practice),
    teamId: c.team?.id || undefined,
    teamName: c.team?.name || undefined,
    findings: c.findings_count ?? c.finding_ids?.length ?? 0,
    alertsSinceLastRun: c.alerts_since_last_run ?? 0,
    tactic: c.mitre_techniques?.[0] || DASH,
    age: c.age_seconds != null ? formatSpan(c.age_seconds) : compactAge(c.created_at ?? undefined),
    sla: slaText(c.sla_seconds_left, c.health_status),
    slaState: slaTone(c.health_status),
    timeLeft: timeLeftText(c.sla_seconds_left, c.sla_paused),
    slaPaused: c.sla_paused === true,
    lastActive: compactAge(activity),
    slaHealth: c.health_status,
    updated: fmt(activity ?? undefined, 'MMM d'),
    updatedTs: epochMs(activity ?? undefined),
    createdTs: epochMs(c.created_at ?? undefined),
    workflowId: c.workflow_id || undefined,
    iterations: c.iteration_count,
    costUsd: c.cost_usd,
    maxCostUsd: c.max_cost_usd,
    budgetHealth: c.budget_health,
    comments: c.comment_count ?? undefined,
    unread: {
      status: !(c.combined_state || c.status),
      comments: c.comment_count == null,
      timeLeft: c.sla_seconds_left == null && !c.sla_paused,
    },
    needsYou: c.needs_you === true,
    needsReason: c.needs_you_reason || undefined,
    needsGroup: isNeedsYouGroup(c.needs_you_group) ? c.needs_you_group : undefined,
    closedAt: c.closed_at,
    closedAs: c.outcome || c.closure_category,
    permittedBy: c.permitted_by,
    closedByRun: c.closed_by_run === true,
    runs: c.runs ?? undefined,
  }
}

function epochMs(s?: string): number | undefined {
  if (!s) return undefined
  const d = new Date(s)
  return Number.isNaN(d.getTime()) ? undefined : d.getTime()
}

function findingSev(s?: string | null): Finding['sev'] {
  const v = (s || '').toLowerCase()
  if (v === 'critical') return 'Critical'
  if (v === 'high') return 'High'
  if (v === 'medium') return 'Medium'
  if (v === 'low') return 'Low'
  return MISSING_FINDING_SEVERITY
}

export function formatFindingScore(score: number | null | undefined): string {
  return typeof score === 'number' ? score.toFixed(2) : MISSING_FINDING_SCORE
}

/** A technique confidence a source or model supplied; anything else is unknown. */
function scoredConf(v: unknown): number | null {
  return typeof v === 'number' && !Number.isNaN(v) ? v : null
}

/** mitre_predictions (keyed by *technique* id, e.g. "T1567.002") in display
 *  order: scored highest first (0 is a score), then unknowns. Ties and unknowns
 *  keep their source order; an unknown is never ranked against a score. */
export function rankTechniques(preds?: Record<string, unknown> | null): [string, number | null][] {
  const entries = Object.entries(preds || {}).map(([k, v]): [string, number | null] => [k, scoredConf(v)])
  const scored = entries.filter((e): e is [string, number] => e[1] !== null).sort((a, b) => b[1] - a[1])
  return [...scored, ...entries.filter((e) => e[1] === null)]
}

function topTechnique(preds?: Record<string, unknown> | null): { tech: string; conf: number | null } {
  const [top] = rankTechniques(preds)
  if (!top) return { tech: DASH, conf: null }
  return { tech: top[0], conf: top[1] === null ? null : Math.round(top[1] * 100) }
}

/** already surfaced as fixed columns; the rest become `extra` */
const MAPPED_ENTITY_KEYS = new Set(['hostnames', 'usernames'])

function extraEntities(ec: ApiFinding['entity_context']): Record<string, string> | undefined {
  if (!ec) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(ec)) {
    if (MAPPED_ENTITY_KEYS.has(k) || v == null) continue
    // Nested objects (a probe's known answer, source_evidence) are not cell text.
    if (typeof v === 'object' && !Array.isArray(v)) continue
    const text = Array.isArray(v) ? v.filter(Boolean).join(', ') : String(v)
    if (text) out[k] = text
  }
  return Object.keys(out).length ? out : undefined
}

function count(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined
}

/** Flows (or rows) the finding's sequence held: a NetFlow digest's total counts every
 *  supplied flow, even when the evidence preview is shorter. Undefined when no count is given. */
function findingVolume(source: string | undefined, ec: ApiFinding['entity_context']): string | undefined {
  const digest = ec?.netflow_digest as { total_flows?: unknown } | undefined
  const evidence = ec?.source_evidence as { telemetry_kind?: unknown; total_records?: unknown } | undefined
  const sequence = typeof ec?.sequence_id === 'string' && ec.sequence_id.trim() !== ''
  const netflow = count(digest?.total_flows) !== undefined || evidence?.telemetry_kind === 'netflow' ||
    (!evidence?.telemetry_kind && source === 'flow' && sequence)
  const rows = sequence ? count(ec?.row_count) : undefined
  const total = netflow ? count(digest?.total_flows) ?? count(evidence?.total_records) ?? rows : rows
  if (total === undefined) return undefined
  return total.toLocaleString() + ' ' + (netflow ? 'flow' : 'row') + (total === 1 ? '' : 's')
}

export function mapApiFinding(f: ApiFinding): Finding {
  const { tech, conf } = topTechnique(f.mitre_predictions)
  const ec = f.entity_context
  return {
    id: f.finding_id,
    sev: findingSev(f.severity),
    tech,
    mitrePredictions: f.mitre_predictions,
    conf,
    tactic: techniqueTactic(tech),
    src: f.data_source || DASH,
    host: ec?.hostnames?.[0] || DASH,
    user: ec?.usernames?.[0] || DASH,
    time: f.timestamp ? fmt(f.timestamp, 'MMM d, HH:mm') : MISSING_FINDING_TIME,
    ts: epochMs(f.timestamp ?? undefined),
    score: typeof f.anomaly_score === 'number' ? f.anomaly_score : null,
    status: (f.terminal_state as TerminalState | null | undefined) ?? null,
    caseId: f.case_id ?? null,
    caseRestricted: f.case_restricted ?? false,
    extra: extraEntities(ec),
    excludedIps: f.excluded_ips ?? [],
    excludedBy: f.excluded_by ?? [],
    ips: findingIps(ec),
    volume: findingVolume(f.data_source, ec),
  }
}

export interface ApiWorkflow {
  id: string
  name?: string
  description?: string
  agents?: string[]
  tools_used?: string[]
  use_case?: string
  trigger_examples?: string[]
  source?: string
  run_kind?: string
  hunt_like?: boolean
  runs_7d?: number
  /** runs a person stopped at an approval; outside the success rate */
  rejected_7d?: number
  /** fraction 0..1 */
  success_rate?: number | null
  success_level?: Workflow['successLevel']
  mean_cost_usd?: number | null
  /** what starts it: alerts, schedule, shadow; none means a person does */
  triggers?: string[]
  /** turned-off agents the workflow needs; absent means none */
  blocked_by?: string[]
  /** absent means on; only an explicit false is off */
  enabled?: boolean
  updated_at?: string
  can_disable?: boolean
  always_on_reason?: string | null
}

/** the backend carries no presentation icon, so derive one from the name */
function workflowIcon(name: string): IconName {
  const n = name.toLowerCase()
  if (n.includes('hunt')) return 'graph'
  if (n.includes('forensic')) return 'search'
  if (n.includes('investigat')) return 'shield'
  if (n.includes('phish') || n.includes('report')) return 'doc'
  if (n.includes('incident') || n.includes('response')) return 'bolt'
  return 'flow'
}

export function mapApiWorkflow(w: ApiWorkflow): Workflow {
  // the backend often returns the slug as the name (e.g. "cloud-incident")
  const raw = w.name || w.id
  const name = raw.includes(' ') ? raw : prettyHandle(raw)
  return {
    id: w.id,
    icon: workflowIcon(raw),
    name,
    desc: w.description || '',
    agents: w.agents || [],
    cmds: w.trigger_examples || [],
    source: w.source || 'file',
    useCase: w.use_case || '',
    runKind: w.run_kind || 'compose',
    // The backend derives this from the kind, so the console never has to hold a
    // list of which kinds run the hypothesis loop. Falls back to the one kind that
    // did before the flag existed, so an older backend still reads correctly.
    huntLike: w.hunt_like ?? w.run_kind === 'hunt',
    runs7d: typeof w.runs_7d === 'number' ? w.runs_7d : 0,
    rejected7d: typeof w.rejected_7d === 'number' ? w.rejected_7d : 0,
    successRate: typeof w.success_rate === 'number' ? w.success_rate : null,
    successLevel: w.success_level ?? null,
    triggers: w.triggers,
    blockedBy: w.blocked_by ?? [],
    enabled: w.enabled !== false,
    meanCostUsd: typeof w.mean_cost_usd === 'number' ? w.mean_cost_usd : null,
    updatedAt: w.updated_at,
    canDisable: w.can_disable ?? true,
    alwaysOnReason: w.always_on_reason ?? null,
  }
}

export interface ApiAgent {
  id: string
  name?: string
  description?: string
  recommended_tools?: string[]
  model?: string | null
  model_source?: AgentTemplate['modelSource']
  skills?: number
  changes?: AgentTemplate['changes']
  tool_changes?: AgentTemplate['toolChanges']
  runs_7d?: number | null
  /** fraction 0..1 */
  success_rate?: number | null
  success_level?: AgentTemplate['successLevel']
  enabled?: boolean
}

export function mapApiAgent(a: ApiAgent): AgentTemplate {
  return {
    name: a.name || a.id,
    handle: a.id,
    ini: initials(a.name || a.id),
    color: 'var(--accent)',
    does: a.description || '—',
    model: a.model ?? null,
    modelSource: a.model_source ?? null,
    skills: a.skills ?? 0,
    changes: a.changes ?? null,
    toolChanges: a.tool_changes ?? {},
    runs7d: a.runs_7d ?? null,
    successPct: a.success_rate == null ? null : a.success_rate * 100,
    successLevel: a.success_level ?? null,
    enabled: a.enabled !== false,
    custom: a.id.startsWith('custom-'),
  }
}

export function mapApiSkill(s: ApiSkill): Skill {
  return {
    id: s.name,
    name: s.name,
    desc: s.description,
    source: s.source_path,
    bundled: s.bundled,
    fileCount: s.file_count,
    reads7d: s.reads_7d ?? 0,
    agents7d: s.agents_7d ?? 0,
    held: s.scan?.held ?? false,
    library: s.source ? { label: s.source.label, ref: s.source.ref ?? null, path: s.source.path, commit: s.source.commit, skills: s.source.skills } : null,
    managed: s.managed ?? null,
  }
}
