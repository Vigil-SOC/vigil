import { useCallback, useEffect, useRef, useState } from 'react'
import { utcDayClock } from '../../shared/utc'
import { approvalsApi, casesApi } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { mapApiCase, mapQueueCase } from '../../data/mappers'
import type { CaseRecord, CaseRow } from '../../data/data'
import type { Schema } from '../../services/apiTypes'
import { ruleGuideOf, type RuleGuideView } from '../../shared/ruleGuideOf'
import { emulationOf } from '../../shared/emulationOf'
import type { FindingEmulation } from '../../services/api'

export type Phase = 'loading' | 'ready' | 'error'

/** A run on the case: an investigation, or a run started on the case with none. */
export interface CaseInvestigationRef {
  investigation_id: string | null
  status: string
  workflow_id: string
  workflow_name?: string | null
  /** The version the run recorded; null when it recorded none. */
  workflow_version?: number | null
  run_id: string
  live: boolean
  cost_usd: number
  max_cost_usd: number
  budget_health: string
  iteration_count: number
  created_at?: string | null
  /** The case's run, the one its page reads; set by the API, not a follow-up a handoff started. */
  primary?: boolean
  /** The run's own disposition word, from its terminal; null when unsaid or ended before it was kept (0174). */
  disposition?: string | null
  /** The case this run ran on, when a merge moved it here. */
  origin_case_id?: string | null
  /** That case is deleted: only the id, state and origin are given. */
  withheld?: boolean
}

export interface CaseClosureView {
  /** The old word the API still returns (resolved, false_positive, unable_to_resolve, duplicate, unspecified). */
  closure_category: string
  /** The exact one of the six outcomes; null on an older close (#7007). Shown first. */
  outcome: string | null
  closed_by: string
  /** analyst | agent | jira: the old word, kept for API consumers. */
  closed_by_kind: string
  /** Who closed it, in full: person, run, chat, api_token, mcp, jira, local or unrecorded (#7154). '' when not given. */
  closer_kind: string
  closed_at: string | null
  /** When the standing conclusion was made: an Agree moves it, closed_at stays (#7079). */
  concluded_at: string | null
  verdict: string
  /** Who gave the standing reason; empty when unknown. */
  verdict_by: string
  /** given | none | before: "before" is text that may be from an earlier close. */
  verdict_state: string
  /** A person's conclusion: it stands through a reopen, so an open case may carry it (#7004). */
  person_conclusion: boolean
  /** An agent's challenge to it, open or answered (#7005, #7006). */
  challenge: Schema<'ChallengeView'> | null
}

export type CaseStatus = NonNullable<Schema<'CaseUpdate'>['status']>

const CASE_STATUSES: Record<CaseStatus, true> = { new: true, open: true, investigating: true, closed: true }

export const isCaseStatus = (value: string): value is CaseStatus =>
  Object.prototype.hasOwnProperty.call(CASE_STATUSES, value)

/** What a close is made with: the six outcomes, then Duplicate (#7007). Feeds every close picker. */
export const CLOSURE_CATEGORIES = [
  { value: 'attack_confirmed', label: 'Attack confirmed' },
  { value: 'attack_blocked', label: 'Attack blocked' },
  { value: 'expected_activity', label: 'Expected activity' },
  { value: 'false_alarm', label: 'False alarm' },
  { value: 'no_attack_found', label: 'No attack found' },
  { value: 'not_determined', label: 'Not determined' },
  { value: 'duplicate', label: 'Duplicate' },
] as const

/** The word the API takes beside each outcome (`api_category` in core/cases/closure.py). */
export const API_CATEGORY: Record<string, string> = {
  attack_confirmed: 'resolved',
  attack_blocked: 'resolved',
  expected_activity: 'false_positive',
  false_alarm: 'false_positive',
  no_attack_found: 'unable_to_resolve',
  not_determined: 'unable_to_resolve',
}

/** Older closes keep their own word on screen: none is translated. */
const OLDER_LABELS: Record<string, string> = {
  resolved: 'Resolved',
  false_positive: 'False positive',
  unable_to_resolve: 'Unable to resolve',
}

/** A stored category's label, any word: an outcome's, Duplicate, or an older close's. */
export function closureLabel(value?: string | null): string {
  if (!value) return ''
  return CLOSURE_CATEGORIES.find((item) => item.value === value)?.label ?? OLDER_LABELS[value] ?? value.replace(/_/g, ' ')
}

/** The word a closure was stored with: its exact outcome, else the old word. */
export const storedCategory = (closure?: { closure_category: string; outcome?: string | null } | null): string =>
  closure?.outcome || closure?.closure_category || ''

export interface CaseLinkedFinding {
  finding_id: string
  title: string | null
  description: string | null
  source_link: string | null
  /** Hosts and users the alert names. */
  entities: string[]
  /** The same, typed `type:value` as a run's recall keys, and IPs, hashes and domains too. */
  entity_keys: string[]
  /** The rule's investigation guide; null when it has none. */
  rule_guide: RuleGuideView | null
  /** The emulated step that explains this alert (#6773); null when none does. */
  emulation: FindingEmulation | null
}

/** Matches ``CaseRepository`` page size. */
export const CASE_PAGE_LIMIT = 100

// `agent` is a run's close, an agent-channel close that names no run, and a case with no closure row.
// The rest are one kind each (core/cases/closer_filter.py). The server still takes `draw`; an old link or saved
// view with it opens the sampled-not-checked-yet list (see readCaseFilters).
export const CLOSED_BY_VALUES = [
  'agent', 'person', 'jira', 'run', 'chat', 'api_token', 'mcp', 'local', 'unrecorded',
] as const
export type ClosedByFilter = (typeof CLOSED_BY_VALUES)[number]

export function isClosedBy(value: string | null): value is ClosedByFilter {
  return value !== null && (CLOSED_BY_VALUES as readonly string[]).includes(value)
}

/** The figures about agents whose cases the list opens (core/cases/figure_lists.py), in the order the Figure menu offers them. */
export const FIGURE_LABELS = {
  closed_by_agent_alone: 'Closed by an agent alone',
  not_checked_yet: 'Sampled closes not checked yet',
  answered: 'Sampled closes answered',
  false_closes: 'False closes',
  overruled_or_false_closes: 'Overruled, or a false close',
  draws: 'Sampled closes',
  scored: 'Closed by a person after an agent concluded',
  agreed: 'Person agreed with the agent',
  disagreed: 'Person overruled the agent',
  agreed_unchecked: 'Agreed without opening the evidence',
  agreed_unknown: 'Agreed, evidence not known to be opened',
  unattributed: 'Closes under no single model',
  same_way: 'What else went the same way',
} as const
export type CaseFigure = keyof typeof FIGURE_LABELS

export function isFigure(value: string | null): value is CaseFigure {
  return value !== null && Object.prototype.hasOwnProperty.call(FIGURE_LABELS, value)
}

/** The model value for closes whose run used more than one model, or none. */
export const UNKNOWN_MODEL = '(unknown)'

export interface CaseFilters {
  query: string
  state: string
  needsYou: boolean
  // open cases that do not need you
  working: boolean
  // the other open cases that do not need you
  idle: boolean
  // with state 'closed': who closed it. `draw` is a sampled dismissal still on the agent channel (a run's, or an older one that names no run).
  closedBy: '' | ClosedByFilter
  // cases holding an alert created in that span
  alertsFrom: '' | '24h' | 'today' | 'all'
  // those, and also the cases opened in that span that hold no alert (the cases Overview counts)
  alertsOrNewFrom: '' | '24h' | 'today' | 'all'
  kind: string
  priority: string
  sla: '' | 'risk'
  assignee: string
  // cases with no owner, alongside any assignee
  unassigned: boolean
  workflow: string
  dataSource: string
  // a declared site zone (#7208): cases holding a finding placed in it
  zone: string
  // the cases a figure about agents counted (#7058), in the period; workflow and model scope it
  figure: '' | CaseFigure
  model: string
  // the agent close that what-else-went-the-same-way matches
  like: string
  // the disagreements view (#7060): where a person overruled an agent, by when they did
  view: '' | 'disagreements' | 'in_force' | 'alone'
  // the containment views (#7184): in force opens on those confirmed, 'cant_tell' lists the rest, 'due' those whose review is due and unanswered (#7450); alone opens on Vigil's own, 'person' on those a person ran
  sub: '' | 'cant_tell' | 'due' | 'person' | 'unrecorded'
  period: '24h' | '7d' | '30d' | 'dates'
  // the two bounds of period 'dates', UTC: a date (YYYY-MM-DD) or an exact instant (ISO datetime); either may be empty
  since: string
  until: string
  limit: number
  offset: number
}

export const INITIAL_CASE_FILTERS: CaseFilters = {
  query: '',
  state: '',
  needsYou: false,
  working: false,
  idle: false,
  closedBy: '',
  alertsFrom: '',
  alertsOrNewFrom: '',
  kind: '',
  priority: 'any',
  sla: '',
  assignee: '',
  unassigned: false,
  workflow: '',
  dataSource: '',
  zone: '',
  figure: '',
  model: '',
  like: '',
  view: '',
  sub: '',
  period: '7d',
  since: '',
  until: '',
  limit: CASE_PAGE_LIMIT,
  offset: 0,
}

interface CaseStrip {
  by_state: Record<string, number>
  sla_at_risk: number
  closed_today: number
  agent_closure_share: number
  needs_you: number
  working: number
  idle: number
}

export const EMPTY_STRIP: CaseStrip = {
  by_state: {},
  sla_at_risk: 0,
  closed_today: 0,
  agent_closure_share: 0,
  needs_you: 0,
  working: 0,
  idle: 0,
}

function toParams(f: CaseFilters, teamIds: string[]) {
  const params: NonNullable<Parameters<typeof casesApi.getAll>[0]> = {
    limit: f.limit,
    offset: f.offset,
  }
  if (f.state === 'closed') params.closed = true
  else if (f.state) params.state = f.state
  if (f.needsYou) params.needs_you = true
  if (f.working) params.working = true
  if (f.idle) params.idle = true
  if (f.closedBy) params.closed_by = f.closedBy
  if (f.alertsFrom) params.alerts_from = f.alertsFrom
  if (f.alertsOrNewFrom) params.alerts_or_new_from = f.alertsOrNewFrom
  if (f.kind) params.kind = f.kind
  if (f.priority && f.priority !== 'any') params.priority = f.priority
  if (f.sla === 'risk') params.sla_at_risk = true
  // exact, as stored: the value comes from the owner list or a ?owner= link
  if (f.assignee.trim()) params.assignee = f.assignee
  if (f.unassigned) params.unassigned = true
  if (f.workflow.trim()) params.workflow = f.workflow.trim()
  if (f.dataSource.trim()) params.data_source = f.dataSource.trim()
  if (f.query.trim()) params.query = f.query.trim()
  if (f.zone) params.zone = f.zone
  if (f.figure) {
    params.figure = f.figure
    if (f.model) params.model = f.model
    if (f.like) params.like = f.like
    // 'dates' with no dates is all time
    if (f.period !== 'dates') params.period = f.period
    else {
      if (f.since) params.since = f.since
      if (f.until) params.until = f.until
    }
  }
  if (teamIds.length) params.team = teamIds
  return params
}

/** The containment lists (#7184): in force across cases, or carried out alone in the period; mounted only while the view is on. */
export function useContainments(filters: CaseFilters) {
  const [data, setData] = useState<Schema<'ContainmentListResponse'> | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])
  const { view, sub, period, since, until, limit, offset } = filters

  useEffect(() => {
    window.addEventListener(CASES_CHANGED, reload)
    return () => window.removeEventListener(CASES_CHANGED, reload)
  }, [reload])

  useEffect(() => {
    const controller = new AbortController()
    setPhase('loading')
    setError(null)
    const params =
      view === 'alone'
        ? { list: 'alone' as const, who: sub === 'person' || sub === 'unrecorded' ? sub : ('alone' as const), ...(period === 'dates' ? { since: since || undefined, until: until || undefined } : { period }), limit, offset }
        : { list: 'in_force' as const, state: sub === 'cant_tell' || sub === 'due' ? sub : ('in_force' as const), limit, offset }
    approvalsApi
      .containments(params, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return
        setData(res.data)
        setPhase('ready')
      })
      .catch((e) => {
        if (controller.signal.aborted) return
        setError(errorText(e, 'Failed to read the containment list'))
        setPhase('error')
      })
    return () => controller.abort()
  }, [view, sub, period, since, until, limit, offset, reloadKey])

  return { data, phase, error, reload }
}

export const CASES_CHANGED = 'vigil:cases-changed'

/** Tells any mounted case list to reload, e.g. after an edit made in the drawer over it. */
export const notifyCasesChanged = () => window.dispatchEvent(new Event(CASES_CHANGED))

/** The disagreements list for the view's period; mounted only while the view is on. */
export function useDisagreements(filters: CaseFilters) {
  const [data, setData] = useState<Schema<'DisagreementListResponse'> | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])
  const { period, since, until, limit, offset } = filters

  useEffect(() => {
    window.addEventListener(CASES_CHANGED, reload)
    return () => window.removeEventListener(CASES_CHANGED, reload)
  }, [reload])

  useEffect(() => {
    const controller = new AbortController()
    setPhase('loading')
    setError(null)
    const span = period === 'dates' ? { since: since || undefined, until: until || undefined } : { period }
    casesApi
      .getDisagreements({ ...span, limit, offset }, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return
        setData(res.data)
        setPhase('ready')
      })
      .catch((e) => {
        if (controller.signal.aborted) return
        setError(errorText(e, 'Failed to load the disagreements'))
        setPhase('error')
      })
    return () => controller.abort()
  }, [period, since, until, limit, offset, reloadKey])

  return { data, phase, error, reload }
}

export function useCases(filters: CaseFilters, teamIds: string[] | null) {
  const [rows, setRows] = useState<CaseRow[]>([])
  const [total, setTotal] = useState(0)
  // restricted cases matching the filters that this reader can't see
  const [hidden, setHidden] = useState(0)
  // the case a typed id names, in any state or team, and whether the filters already list it
  const [exact, setExact] = useState<CaseRow | null>(null)
  const [exactInList, setExactInList] = useState(false)
  // what a figure's list was read for; the close's own workflow and model for what else went the same way
  const [figure, setFigure] = useState<Schema<'CaseFigureInfo'> | null>(null)
  const [strip, setStrip] = useState<CaseStrip>(EMPTY_STRIP)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    window.addEventListener(CASES_CHANGED, reload)
    return () => window.removeEventListener(CASES_CHANGED, reload)
  }, [reload])

  useEffect(() => {
    if (teamIds === null) return
    const controller = new AbortController()
    setPhase('loading')
    setError(null)
    casesApi
      .getAll(toParams(filters, teamIds), controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return
        const data = res.data as typeof res.data & {
          strip?: CaseStrip
          total?: number
          restricted_not_counted?: number
        }
        const cases = data.cases ?? []
        setExact(data.exact ? mapQueueCase(data.exact) : null)
        setExactInList(data.exact_in_list ?? false)
        setRows(cases.map((c) => mapQueueCase(c)))
        setTotal(data.total ?? cases.length)
        setHidden(data.restricted_not_counted ?? 0)
        setFigure(data.figure ?? null)
        setStrip(data.strip ?? EMPTY_STRIP)
        setPhase('ready')
      })
      .catch((e) => {
        if (controller.signal.aborted) return
        // a figure's list says why it can't be read, in the server's words
        setError(filters.figure ? errorText(e, 'Failed to load this list') : (e as { message?: string })?.message || 'Failed to load cases')
        setPhase('error')
      })
    return () => controller.abort()
  }, [filters, teamIds, reloadKey])

  return { rows, total, hidden, exact, exactInList, figure, strip, phase, error, reload }
}

function asInvestigations(raw: unknown): CaseInvestigationRef[] {
  if (!Array.isArray(raw)) return []
  return raw.flatMap((item) => {
    if (!item || typeof item !== 'object') return []
    const o = item as Record<string, unknown>
    if (typeof o.run_id !== 'string') return []
    return [{
      investigation_id: typeof o.investigation_id === 'string' ? o.investigation_id : null,
      status: typeof o.status === 'string' ? o.status : '',
      workflow_id: typeof o.workflow_id === 'string' ? o.workflow_id : '',
      workflow_name: typeof o.workflow_name === 'string' ? o.workflow_name : null,
      workflow_version: typeof o.workflow_version === 'number' ? o.workflow_version : null,
      run_id: o.run_id,
      live: o.live === true,
      cost_usd: typeof o.cost_usd === 'number' ? o.cost_usd : 0,
      max_cost_usd: typeof o.max_cost_usd === 'number' ? o.max_cost_usd : 0,
      budget_health: typeof o.budget_health === 'string' ? o.budget_health : 'healthy',
      iteration_count: typeof o.iteration_count === 'number' ? o.iteration_count : 0,
      created_at: typeof o.created_at === 'string' ? o.created_at : null,
      primary: o.primary === true,
      disposition: typeof o.disposition === 'string' ? o.disposition : null,
      origin_case_id: typeof o.origin_case_id === 'string' ? o.origin_case_id : null,
      withheld: o.withheld === true,
    }]
  })
}

function asLinkedFindings(raw: unknown): CaseLinkedFinding[] {
  if (!Array.isArray(raw)) return []
  return raw.flatMap((item) => {
    if (!item || typeof item !== 'object') return []
    const o = item as Record<string, unknown>
    if (typeof o.finding_id !== 'string' || !o.finding_id) return []
    return [{
      finding_id: o.finding_id,
      title: typeof o.title === 'string' ? o.title : null,
      description: typeof o.description === 'string' ? o.description : null,
      source_link: typeof o.source_link === 'string' && o.source_link ? o.source_link : null,
      entities: Array.isArray(o.entities) ? o.entities.filter((e): e is string => typeof e === 'string') : [],
      entity_keys: Array.isArray(o.entity_keys) ? o.entity_keys.filter((e): e is string => typeof e === 'string') : [],
      rule_guide: ruleGuideOf(o.rule_guide),
      emulation: emulationOf(o.emulation),
    }]
  })
}

function asClosure(raw: unknown): CaseClosureView | null {
  if (!raw || typeof raw !== 'object') return null
  const o = raw as Record<string, unknown>
  if (typeof o.closure_category !== 'string') return null
  return {
    closure_category: o.closure_category,
    outcome: typeof o.outcome === 'string' && o.outcome ? o.outcome : null,
    closed_by: typeof o.closed_by === 'string' ? o.closed_by : '',
    closed_by_kind: typeof o.closed_by_kind === 'string' ? o.closed_by_kind : '',
    closer_kind: typeof o.closer_kind === 'string' ? o.closer_kind : '',
    closed_at: typeof o.closed_at === 'string' && o.closed_at ? o.closed_at : null,
    concluded_at: typeof o.concluded_at === 'string' && o.concluded_at ? o.concluded_at : null,
    verdict: typeof o.verdict === 'string' ? o.verdict : '',
    verdict_by: typeof o.verdict_by === 'string' ? o.verdict_by : '',
    verdict_state: typeof o.verdict_state === 'string' ? o.verdict_state : 'none',
    person_conclusion: o.person_conclusion === true,
    challenge: o.challenge && typeof o.challenge === 'object' ? (o.challenge as Schema<'ChallengeView'>) : null,
  }
}

export interface RecheckMark {
  source: string
  closed_at: string
  run_id: string
}

function asRecheck(raw: unknown): RecheckMark | null {
  if (!raw || typeof raw !== 'object') return null
  const o = raw as Record<string, unknown>
  if (typeof o.run_id !== 'string' || !o.run_id) return null
  return {
    source: typeof o.source === 'string' ? o.source : '',
    closed_at: typeof o.closed_at === 'string' ? o.closed_at : '',
    run_id: o.run_id,
  }
}

type CaseDetailBody = Parameters<typeof mapApiCase>[0] & {
  combined_state?: unknown
  investigations?: unknown
  closure?: unknown
  linked_findings?: unknown
  opened_from?: unknown
  recheck?: unknown
  reviewers_differ?: unknown
  jira?: unknown
  opencti?: unknown
  can_move?: boolean | null
  can_merge_across?: boolean | null
  can_claim?: boolean | null
}

/** The server's answers for this reader, from the move, merge and claim routes' own checks. Null (demo mode): the permission alone decides. */
export interface CaseAnswers {
  move: boolean | null
  mergeAcross: boolean | null
  claim: boolean | null
}
const NO_ANSWERS: CaseAnswers = { move: null, mergeAcross: null, claim: null }
const answer = (value: unknown) => (typeof value === 'boolean' ? value : null)

export function useCaseDetail(id: string | null) {
  const [row, setRow] = useState<CaseRecord | null>(null)
  const [created, setCreated] = useState<string>('—')
  const [combinedState, setCombinedState] = useState('')
  const [investigations, setInvestigations] = useState<CaseInvestigationRef[]>([])
  const [closure, setClosure] = useState<CaseClosureView | null>(null)
  const [linkedFindings, setLinkedFindings] = useState<CaseLinkedFinding[]>([])
  const [openedFrom, setOpenedFrom] = useState<string | null>(null)
  const [recheck, setRecheck] = useState<RecheckMark | null>(null)
  const [reviewersDiffer, setReviewersDiffer] = useState(false)
  const [jira, setJira] = useState<Schema<'CaseJiraTicket'>[]>([])
  const [opencti, setOpencti] = useState<Schema<'CaseOpenCTI'> | null>(null)
  const [answers, setAnswers] = useState<CaseAnswers>(NO_ANSWERS)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  const active = useRef<{ id: string; refresh?: AbortController } | null>(null)

  const apply = useCallback((data: CaseDetailBody) => {
    setRow(mapApiCase(data))
    setCombinedState(typeof data.combined_state === 'string' ? data.combined_state : '')
    setInvestigations(asInvestigations(data.investigations))
    setClosure(asClosure(data.closure))
    setLinkedFindings(asLinkedFindings(data.linked_findings))
    setOpenedFrom(typeof data.opened_from === 'string' && data.opened_from ? data.opened_from : null)
    setRecheck(asRecheck(data.recheck))
    setReviewersDiffer(data.reviewers_differ === true)
    setJira(Array.isArray(data.jira) ? (data.jira as Schema<'CaseJiraTicket'>[]) : [])
    setOpencti(data.opencti && typeof data.opencti === 'object' ? (data.opencti as Schema<'CaseOpenCTI'>) : null)
    setAnswers({ move: answer(data.can_move), mergeAcross: answer(data.can_merge_across), claim: answer(data.can_claim) })
    setCreated(utcDayClock(data.created_at) ?? '—')
  }, [])

  useEffect(() => {
    if (!id) return
    const controller = new AbortController()
    const current: NonNullable<typeof active.current> = { id }
    setPhase('loading')
    setError(null)
    setRow(null)
    setCombinedState('')
    setInvestigations([])
    setClosure(null)
    setLinkedFindings([])
    setOpenedFrom(null)
    setRecheck(null)
    setReviewersDiffer(false)
    setJira([])
    setOpencti(null)
    setAnswers(NO_ANSWERS)
    casesApi
      .getById(id, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return
        apply(res.data as CaseDetailBody)
        active.current = current
        setPhase('ready')
      })
      .catch((e) => {
        if (controller.signal.aborted) return
        // the server's own words: a restricted case it hides reads as not found
        setError(errorText(e, 'Failed to load case'))
        setPhase('error')
      })
    return () => {
      controller.abort()
      current.refresh?.abort()
      active.current = null
    }
  }, [id, reloadKey, apply])

  /** Re-read the case in place: the old data stays until the new arrives, and a failed read changes nothing. */
  const refresh = useCallback(() => {
    const current = active.current
    if (!current || current.id !== id) return
    current.refresh?.abort()
    const controller = new AbortController()
    current.refresh = controller
    casesApi
      .getById(id, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) apply(res.data as CaseDetailBody)
      })
      .catch(() => undefined)
  }, [id, apply])

  return {
    row, created, combinedState, investigations, closure, linkedFindings, openedFrom,
    recheck, reviewersDiffer, jira, opencti, answers, phase, error, reload, refresh,
  }
}

/** The case this one was merged into, while this one is closed; null when it was not, or the link is one the reader can't see. */
export function useMergedInto(caseId: string, closed: boolean): { id: string; title: string } | null {
  const [into, setInto] = useState<{ caseId: string; id: string; title: string } | null>(null)
  useEffect(() => {
    if (!closed) return
    let live = true
    casesApi.getRelationships(caseId).then((res) => {
      // A case merged more than once points at the latest.
      const row = (res.data.relationships ?? [])
        .filter((r) => r.relationship_type === 'merged_into' && r.related_case_id)
        .sort((a, b) => (b.relationship_id ?? 0) - (a.relationship_id ?? 0))[0]
      if (live) setInto(row ? { caseId, id: row.related_case_id as string, title: row.related_title || '' } : null)
    }, () => { if (live) setInto(null) })
    return () => { live = false }
  }, [caseId, closed])
  return closed && into?.caseId === caseId ? into : null
}
