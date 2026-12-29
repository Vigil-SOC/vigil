import { Fragment, startTransition, useCallback, useEffect, useMemo, useRef, useState, type InputHTMLAttributes, type KeyboardEvent, type ReactNode } from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { PeriodControl } from '../../shared/PeriodControl'
import { utcDay, utcDayClock } from '../../shared/utc'
import { analyticsApi, casesApi, workflowApi, type AgreementTally } from '../../services/api'
import { CASE_EDIT_FIELDS, type CaseEditField, type CaseEditValues, type CaseRecord, type CaseRow } from '../../data/data'
import type { Schema } from '../../services/apiTypes'
import type { ChatSeed, ConsoleScreenProps } from '../../shared/types'
import {
  useCases,
  useCaseDetail,
  notifyCasesChanged,
  CASES_CHANGED,
  CASE_PAGE_LIMIT,
  INITIAL_CASE_FILTERS,
  isCaseStatus,
  isClosedBy,
  isFigure,
  closureLabel,
  FIGURE_LABELS,
  UNKNOWN_MODEL,
  type CaseFigure,
  type CaseFilters,
  type ClosedByFilter,
  type CaseStatus,
} from './useCases'
import { ConfirmDialog, EmptyState, FilterButton, FilterGroup, Popup, Select, activateOnKey } from '../../shared/ui'
import { Containments } from './Containments'
import { FilterChip } from '../../shared/FilterChip'
import { PageHead } from '../../shared/PageHead'
import { StatCard, StatCards } from '../../shared/StatCard'
import { StatePill, agentWorking, statePill, type PillTone } from '../../shared/StatePill'
import { SeverityMark } from '../../shared/SeverityMark'
import { LevelBadge, slaLevel } from '../../shared/LevelBadge'
import { InfoTip } from '../../shared/InfoTip'
import { useAuth } from '../../contexts/AuthContext'
import { NOT_CURRENT, OwnerFix, PersonPicker, isOwnerNotCurrent, isOwnerOffTeam, usePeople, type Person } from '../../shared/people'
import { refreshOpenCases, useOpenCases } from '../../shared/openCases'
import { useToast } from '../../shell/toast'
import { inputCls } from './CaseSections'
import { CasePage } from './CasePage'
import { Disagreements } from './Disagreements'
import { MergeCaseDialog } from './MergeCaseDialog'
import { MoveCaseDialog, type MoveTeam } from './MoveCaseDialog'
import { PracticeMark } from '../../shared/PracticeMark'
import { ReaderPicker, RestrictCaseDialog, RestrictHelp, RestrictedMark, useNamedTeams, useReaderNames } from './RestrictCase'
import { CASE_PRIO_OPTIONS, CASE_STATUS_OPTIONS, CaseConflicts, conflictValue, statusWord } from './CaseConflicts'
import { ClosedRefusal, closeRefused, refusedBy, type Refused } from './ClosedRefusal'
import { caseConflicts, errorDetail, refusedText, OWNER_CANNOT_READ_NOTE, STALE_OWNER_NOTE } from './caseFormat'
import { FeedIndicators } from './FeedIndicators'
import { caseVerdict, wordDisplay } from './caseFold'
import { CloseCounts } from './CloseCounts'
import { useCaseSearch, type CaseSearch, type SearchAsk } from './useCaseSearch'
import { ClosureDispositionNote, ClosureFields, closurePayload, closureProblem, seenUnsettled, UnsettledList, unsettledMoved, useClosePreview, type ClosureCategory, type ClosureChoice } from './ClosureFields'
import { BulkCloseDialog } from './BulkCloseDialog'
import { NotMeasured } from '../../shared/NotMeasured'
import { falseCloseText, weekEitherSide } from '../../shared/autonomy'
import { withDrawer } from '../../shell/drawerCase'
import { NeedsYouGroup, needsYouGroupWord } from '../../shared/NeedsYouGroup'
import { SavedViews } from '../../shared/SavedViews'
import { ENTITIES_CLEAR } from '../../shell/landing'
import { pseudonymFilter } from '../../shared/pseudonymFilter'
import { ReopenReasonField } from '../../shared/reopenReason'
import { REOPEN_REASON_REQUIRED } from '../../shared/demoMode'

const cap = (s: string) => s[0].toUpperCase() + s.slice(1)

const RATED_PRIO_OPTIONS = CASE_PRIO_OPTIONS.filter((o) => o.value !== 'unknown')

// The console's two status words: new, open and investigating all read as Open (#7153).
// The API keeps all four (core/cases/case_status.py).
const STATE_OPTIONS = [
  { value: '', label: 'Open' },
  { value: 'waiting_approval', label: 'Waiting approval' },
  { value: 'closed', label: 'Closed' },
]
// Stored words that are Open on screen: never offered as a filter of their own.
const OPEN_WORDS = new Set(['new', 'open', 'investigating'])
// Open, as a search's status list.
const OPEN_STATUSES = [...OPEN_WORDS]

/** "4 alerts · step 9 · active 3h ago · age 2d": one line, the description is on hover. */
function metaLine(c: CaseRow): string {
  return [
    `${c.findings} alert${c.findings === 1 ? '' : 's'}`,
    c.iterations != null && `step ${c.iterations}`,
    c.lastActive !== '—' && `active ${c.lastActive} ago`,
    c.age !== '—' && `age ${c.age}`,
  ].filter(Boolean).join(' · ')
}

/**
 * The row's verdict by the Summary's rule (caseVerdict) over the runs the queue sent, newest first. Where
 * no run has a word: none on the case, one still going, every run failed or stopped, or finished silent.
 * Null on a row that carries no runs (a search result).
 */
function rowVerdict(c: CaseRow): { word: string } | { note: string } | null {
  const runs = c.runs
  if (!runs) return null
  const verdict = caseVerdict(
    runs.map((run) => ({ disposition: run.disposition ?? null, label: run.workflow_name || run.workflow_id || run.run_id, phase: 'ready' as const })),
  )
  if (verdict) return { word: verdict.word }
  if (runs.length === 0) return { note: 'Not investigated yet' }
  if (runs.some((run) => run.live)) return { note: 'Run in progress' }
  if (runs.every((run) => run.status !== 'completed')) return { note: runs.length === 1 ? 'Run failed or stopped' : 'Every run failed or stopped' }
  return { note: 'No verdict' }
}

function RowVerdict({ c }: { c: CaseRow }) {
  const v = rowVerdict(c)
  if (!v) return null
  return (
    <>
      {'word' in v ? <span className="cg-verdict">Runs say <b>{wordDisplay(v.word)}</b></span> : <span className="cg-verdict">{v.note}</span>}
      {' · '}
    </>
  )
}

const TIME_LEFT_TIP = {
  source: 'The SLA policy attached to the case.',
  calculation: 'Resolution due minus now. Good while under 75% of the response or resolution window has passed, Fair from 75%, Poor from 90% or once past due.',
  limit: 'Paused while the case is on hold. Set per priority in Settings → SLA.',
}
// what the status cards count (strip in core/storage/case_repository.py, read by get_cases in cases_router.py)
const NEEDS_YOU_TIP = {
  source: 'Open cases waiting on a person — an alarm, a run that did not settle, or a held dismissal — plus pending approvals and hunts stopped at a limit, matched to their cases.',
  calculation: 'Open cases in that set. A case counts once.',
  limit: 'Counts cases on the teams in the team filter. Only the alerts-from filter narrows it further.',
}
const WORKING_TIP = {
  source: 'Open cases and the newest live run on each.',
  calculation: 'Cases whose run is assigned or executing, as the Status column shows them, less the ones that need you.',
  limit: 'Counts cases on the teams in the team filter. Only the alerts-from filter narrows it further.',
}
const NEAR_SLA_TIP = {
  source: 'The latest SLA attached to each open case.',
  calculation: 'Open cases past a due time, or with 75% or more of the response or resolution window used. These cases also count under the other cards.',
  limit: 'A paused SLA, or a case with no SLA, is not counted. The team filter and the alerts-from filter narrow it.',
}
const CLOSED_TODAY_TIP = {
  source: 'Case closure records, and the fleet false-close tally over the last 30 days.',
  calculation: 'Closures since midnight UTC. "By an agent alone" is the share of those closed by one of Vigil’s own runs; chat, API token, outside MCP and Jira closes are not in it. The 30-day figure is false closes over answered sampled dismissals, across every workflow.',
  limit: 'The count is today only, and the team filter narrows whose cases count. Opening the card lists the sampled closes not checked yet in the last 30 days, the sample the false-close figure is drawn from.',
}
const CLOSED_BY_LABEL: Record<ClosedByFilter, string> = {
  agent: 'Closed by an agent',
  person: 'Closed by a person',
  jira: 'Closed from Jira',
  run: 'Closed by a Vigil run',
  chat: 'Closed from chat',
  api_token: 'Closed with an API token',
  mcp: 'Closed by an outside MCP client',
  local: 'Closed by the dev-mode account',
  unrecorded: 'Closed by an agent, closer not recorded',
}
const STATE_WORDS = STATE_OPTIONS.filter((o) => o.value && o.value !== 'closed')
const TONE_DOT: Record<PillTone, string> = {
  needs: 'var(--poor)',
  live: 'var(--ac)',
  idle: 'var(--tx2)',
  closed: 'var(--tx2)',
}

// State and Assigned option values that are not a case state or an assignee
const NEEDS_YOU = ':needs-you'
const WORKING = ':working'
const IDLE = ':idle'
const MINE = ':mine'
const NEAR_SLA = ':near-sla'
// at-risk and overdue cases both count
const SLA_LABEL = 'Near or past SLA'
const OTHER = ':other'
const UNASSIGNED = ':unassigned'
const OWNERS_FAILED = ':owners-failed'
// an owner's option value, so a username can't collide with the values above
const OWNER = 'owner:'

type CaseOwner = Schema<'CaseOwner'>
type OwnerPick = { assignee: string; unassigned: boolean }

/** The owners stored on cases this reader can list, reloaded when a case changes; `failed` if the read failed. */
function useCaseOwners(): { owners: CaseOwner[]; failed: boolean } {
  const [state, setState] = useState<{ owners: CaseOwner[]; failed: boolean }>({ owners: [], failed: false })
  useEffect(() => {
    let cancelled = false
    let latest = 0
    const load = () => {
      const call = ++latest
      // only the latest read lands, so a slow earlier one can't overwrite it
      const keep = () => !cancelled && call === latest
      casesApi
        .getOwners()
        .then((res) => { if (keep()) setState({ owners: res.data.owners, failed: false }) })
        .catch(() => { if (keep()) setState({ owners: [], failed: true }) })
    }
    load()
    window.addEventListener(CASES_CHANGED, load)
    return () => {
      cancelled = true
      window.removeEventListener(CASES_CHANGED, load)
    }
  }, [])
  return state
}

/** The option value for an owner filter: '' is everyone's. */
function ownerValue({ assignee, unassigned }: OwnerPick, me: string): string {
  if (!assignee.trim()) return unassigned ? UNASSIGNED : ''
  return assignee === me ? MINE : OWNER + assignee
}

/** The filter an owner option sets; null for the inert "couldn't load" note. */
function ownerPick(value: string, me: string): OwnerPick | null {
  if (value === OWNERS_FAILED) return null
  if (value === MINE) return { assignee: me, unassigned: false }
  if (value === UNASSIGNED) return { assignee: '', unassigned: true }
  return { assignee: value.startsWith(OWNER) ? value.slice(OWNER.length) : '', unassigned: false }
}

/** Everyone's, Assigned to me, Unassigned, then the readable owners, stale ones labelled. A selected owner
 *  the list lacks (a ?owner= link, or the list failed) is kept, so the filter never hides. */
function ownerOptions(
  { owners, failed }: { owners: CaseOwner[]; failed: boolean },
  me: string,
  selected: string,
  extra: { value: string; label: string; count?: number }[] = [],
) {
  const listed = owners.filter((o) => o.owner !== me).map((o) => ({
    value: OWNER + o.owner,
    label: o.owner_state === 'not_current' ? `${o.owner} · ${STALE_OWNER_NOTE}` : o.owner,
  }))
  if (selected.trim() && selected !== me && !owners.some((o) => o.owner === selected)) listed.unshift({ value: OWNER + selected, label: selected })
  return [
    { value: '', label: 'Everyone’s' },
    ...(me ? [{ value: MINE, label: 'Assigned to me' }] : []),
    ...extra,
    { value: UNASSIGNED, label: 'Unassigned' },
    ...(failed ? [{ value: OWNERS_FAILED, label: 'Couldn’t load owners' }] : []),
    ...listed,
  ]
}

/** An owner filter's name in a combined option. */
const ownerLabel = (pick: OwnerPick) => (pick.assignee.trim() || (pick.unassigned ? 'Unassigned' : ''))

const KIND_WORDS: Record<string, string> = {
  investigate: 'Investigation',
  hunt: 'Hunt',
  root_cause: 'Root cause',
  adjudicate: 'Adjudicate',
  compose: 'Compose',
}
const kindWord = (kind: string) => KIND_WORDS[kind] ?? cap(kind.replace(/_/g, ' '))

/** The workflow catalog: distinct run kinds (known ones first) and workflow id → name. Empty while it loads or if it fails. */
function useWorkflowCatalog(): { kinds: string[]; names: Record<string, string> } {
  const [catalog, setCatalog] = useState<{ kinds: string[]; names: Record<string, string> }>({ kinds: [], names: {} })
  useEffect(() => {
    let cancelled = false
    workflowApi
      .listAll()
      .then((res) => {
        if (cancelled) return
        const found = new Set<string>()
        const names: Record<string, string> = {}
        for (const w of res.data?.workflows ?? []) {
          if (w.run_kind) found.add(w.run_kind)
          if (w.id && w.name) names[w.id] = w.name
        }
        const known = Object.keys(KIND_WORDS)
        setCatalog({ kinds: [...known.filter((k) => found.has(k)), ...[...found].filter((k) => !known.includes(k)).sort()], names })
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [])
  return catalog
}

function originOf(state: unknown): { pathname: string; search: string } | null {
  const o = (state as { origin?: { pathname?: unknown; search?: unknown } } | null)?.origin
  return typeof o?.pathname === 'string' ? { pathname: o.pathname, search: typeof o.search === 'string' ? o.search : '' } : null
}

// a stable empty list: a new one each render would reload the list each render
const NO_TEAMS: string[] = []
// a UTC day, or an exact instant (a lowered workflow's notice links its window to the second)
const DATE = /^\d{4}-\d\d-\d\d(T\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?)?$/
const SPANS = ['24h', 'today', 'all'] as const
const span = (v: string | null) => (SPANS as readonly (string | null)[]).includes(v) ? (v as (typeof SPANS)[number]) : ''
// URL param per filter; the first nine are linked to from Overview and notices, so their names are fixed
const PARAMS = {
  state: 'state', needsYou: 'needs_you', working: 'working', idle: 'idle', closedBy: 'closed_by',
  alertsFrom: 'alerts_from', alertsOrNewFrom: 'alerts_or_new_from', assignee: 'owner', unassigned: 'unassigned',
  query: 'q', kind: 'kind', priority: 'priority', sla: 'sla', workflow: 'workflow', dataSource: 'source',
  zone: 'zone', figure: 'figure', model: 'model', like: 'like', view: 'view', sub: 'show', period: 'period', since: 'since', until: 'until',
} as const satisfies Record<keyof Omit<CaseFilters, 'limit' | 'offset'>, string>

/** Every CaseFilters field but the page, from the URL; a missing param is the default. */
function readCaseFilters(params: URLSearchParams): Omit<CaseFilters, 'limit' | 'offset'> {
  const get = (key: keyof typeof PARAMS) => params.get(PARAMS[key]) ?? ''
  // an old link or saved view on closed_by=draw opens the figure's list, across all time
  const oldDraw = get('closedBy') === 'draw'
  const closedBy = oldDraw ? '' : get('closedBy')
  const figure = oldDraw ? 'not_checked_yet' : get('figure')
  const state = get('state')
  return {
    query: get('query'),
    // a closed_by link is about closed cases, whatever ?state says
    // an old link or saved view on new, open or investigating reads as Open
    state: isFigure(figure) ? '' : isClosedBy(closedBy) ? 'closed' : OPEN_WORDS.has(state) ? '' : /^[a-z_]+$/.test(state) ? state : '',
    needsYou: get('needsYou') === '1',
    working: get('working') === '1',
    idle: get('idle') === '1',
    closedBy: isClosedBy(closedBy) ? closedBy : '',
    alertsFrom: span(get('alertsFrom')),
    alertsOrNewFrom: span(get('alertsOrNewFrom')),
    kind: get('kind'),
    priority: get('priority') || 'any',
    sla: get('sla') === 'risk' ? 'risk' : '',
    assignee: get('assignee'),
    unassigned: get('unassigned') === '1',
    workflow: get('workflow'),
    dataSource: get('dataSource'),
    zone: get('zone'),
    figure: isFigure(figure) ? figure : '',
    model: isFigure(figure) ? get('model') : '',
    like: figure === 'same_way' ? get('like') : '',
    view: (['disagreements', 'in_force', 'alone'] as const).find((v) => v === get('view')) ?? '',
    sub: (['cant_tell', 'due', 'person', 'unrecorded'] as const).find((v) => v === get('sub')) ?? '',
    period: (['24h', '30d', 'dates'] as const).find((p) => p === get('period')) ?? (oldDraw ? 'dates' : '7d'),
    since: DATE.test(get('since')) ? get('since') : '',
    until: DATE.test(get('until')) ? get('until') : '',
  }
}

// 'mine' is My teams (the whole queue for someone on no team), 'all' Everyone's, else one team's id.
// With no ?team, a ?owner= link opens on Everyone's, so the list matches the count of that owner's cases that linked to it.
const teamDefault = (params: URLSearchParams) => (params.get(PARAMS.assignee) ? 'all' : 'mine')
const readTeam = (params: URLSearchParams) => params.get('team') || teamDefault(params)

/** The URL with these filters and team pick written in one update; a default value drops its param. */
function writeCaseFilters(prev: URLSearchParams, filters: CaseFilters, team: string): URLSearchParams {
  const next = new URLSearchParams(prev)
  for (const [field, key] of Object.entries(PARAMS) as [keyof typeof PARAMS, string][]) {
    const value = filters[field]
    const text = typeof value === 'boolean' ? (value ? '1' : '') : (field === 'priority' && value === 'any') || (field === 'period' && value === '7d') ? '' : value
    if (text) next.set(key, text)
    else next.delete(key)
  }
  // the pick is written whenever it differs from what the URL would default to, so setting an owner doesn't move it
  if (team === teamDefault(next)) next.delete('team')
  else next.set('team', team)
  return next
}


/** " · Jun 1, 2026 to Jun 30, 2026" for the window a figure's list was read for; "up to" with no start. An exact window (a notice's link) shows its clock times. */
function figureWindow(listed: { since?: string | null; until?: string | null } | null, exact = false): string {
  if (!listed?.since || !listed.until) return ''
  if (exact) return ` · ${utcDayClock(listed.since)} to ${utcDayClock(listed.until)} UTC`
  const to = utcDay(new Date(Date.parse(listed.until) - 1).toISOString())
  return Date.parse(listed.since) < Date.UTC(2000, 0, 1) ? ` · up to ${to}` : ` · ${utcDay(listed.since)} to ${to}`
}

// the chip for the cases Overview counts: alerts from the span, or opened in it with none
const COUNTED_CHIP = {
  all: 'Holds alerts, or opened with none, any day',
  today: 'Holds alerts today, or opened today with none',
  '24h': 'Holds alerts in 24h, or opened then with none',
}

export default function CasesScreen({ setViewFull, viewFull, openCase, caseSeed, onCaseSeedConsumed }: ConsoleScreenProps) {
  // the full page is a ?case=<id> param, so it is deep-linkable; rows open the drawer instead
  const [searchParams, setSearchParams] = useSearchParams()
  const selected = searchParams.get('case')
  // the filters and team pick live only in the URL, so a reload, bookmark or pasted link gives the same list.
  // ?state=closed, ?needs_you=1, ?working=1 and ?idle=1 open the list on that chip, and ?closed_by and
  // ?alerts_from and ?alerts_or_new_from narrow it, so an Overview count can link to the cases its alerts are in; ?owner opens
  // it on one assignee's cases (?unassigned=1 on cases with none), as a notice about an account's open work links.
  // The page (size and offset) stays in component state.
  const [page, setPage] = useState({ limit: CASE_PAGE_LIMIT, offset: 0 })
  // keyed on the filter values, so a drawer or detail param does not refetch the list
  const filterKey = JSON.stringify(readCaseFilters(searchParams))
  const team = readTeam(searchParams)
  // a list changed from outside (the nav, a link, Back) starts on its first page
  const [listKey, setListKey] = useState(filterKey + team)
  if (listKey !== filterKey + team) {
    setListKey(filterKey + team)
    if (page.offset) setPage({ ...page, offset: 0 })
  }
  const filters = useMemo<CaseFilters>(() => ({ ...JSON.parse(filterKey), ...page }), [filterKey, page])
  const writeFilters = useCallback(
    (next: CaseFilters, pick: string) => {
      // in a transition, like the router's URL update, so both land in one render
      startTransition(() => setPage((prev) => (prev.limit === next.limit && prev.offset === next.offset ? prev : { limit: next.limit, offset: next.offset })))
      setSearchParams((prev) => writeCaseFilters(prev, next, pick), { replace: true })
    },
    [setSearchParams],
  )
  // Expand from the drawer leaves the page it was open on in the entry's state; a link or new tab has none
  const navigate = useNavigate()
  const { state } = useLocation()
  const origin = originOf(state)
  const listParams = new URLSearchParams(origin?.pathname === '/cases' ? origin.search : searchParams)
  for (const key of ['case', 'tab', 'run', 'drawer']) listParams.delete(key)
  const listSearch = listParams.toString()
  const listHref = listSearch ? `/cases?${listSearch}` : '/cases'
  const backToList = useCallback(() => navigate(listHref), [navigate, listHref])
  const leave = useCallback(() => (origin ? navigate(origin) : backToList()), [origin, navigate, backToList])
  const collapse = useCallback(
    // the drawer reopens over the page Expand left; it counts no pushes, so closing it replaces back to that page
    () => navigate({ pathname: origin?.pathname ?? '/cases', search: withDrawer(origin?.search ?? listSearch, selected) }),
    [origin, navigate, selected, listSearch],
  )

  useEffect(() => {
    // the list fills the view and scrolls inside its card; the full page is full-bleed too, which
    // is what pins the case composer to the bottom (#2457). Asked again whenever the shell clears
    // it, as a tour starting does, or the page grows past the viewport and the composer falls under it.
    if (viewFull !== true) setViewFull(true)
  }, [setViewFull, viewFull])

  return selected ? (
    <CasesDetail
      id={selected}
      openTab={searchParams.get('tab')}
      openRun={searchParams.get('run')}
      parent={<Link className="vg-side-link" to={listHref}>Cases</Link>}
      onBack={backToList}
      onClose={leave}
      onCollapse={collapse}
      pageKey="cases"
      seed={caseSeed}
      onSeedConsumed={onCaseSeedConsumed}
    />
  ) : (
    <CasesTable filters={filters} team={team} onFilters={writeFilters} onSelect={openCase} />
  )
}

/** A text box for a filter kept in the URL. The URL lands a render behind each keystroke (router updates are
 *  transitions), so a controlled box would drop typed characters; this one keeps its own text while focused
 *  and follows the URL otherwise (a clear, Back, or a link). */
function UrlInput({ value, onValue, ...rest }: { value: string; onValue: (value: string) => void } & Omit<InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange'>) {
  const box = useRef<HTMLInputElement>(null)
  useEffect(() => {
    const el = box.current
    if (el && document.activeElement !== el && el.value !== value) el.value = value
  }, [value])
  return <input {...rest} ref={box} defaultValue={value} onChange={(e) => onValue(e.target.value)} />
}

/* small state row spanning the whole grid */
function StateRow({ children }: { children: ReactNode }) {
  return (
    <div role="row" className="cg-state">
      <div role="cell">{children}</div>
    </div>
  )
}

function CasesTable({
  filters,
  team: pickedTeam,
  onFilters,
  onSelect,
}: {
  filters: CaseFilters
  team: string
  onFilters: (next: CaseFilters, team: string) => void
  onSelect: (id: string) => void
}) {
  const { kinds, names: workflowNames } = useWorkflowCatalog()
  const owners = useCaseOwners()
  const { user, hasPermission, can } = useAuth()
  const me = user?.username ?? ''
  // Free-text search is refused a role that hides identities (#6997): no box to type into.
  const clear = hasPermission(ENTITIES_CLEAR)
  const canCreate = can('post /api/cases')
  const canBulkClose = can('post /api/cases/bulk-close')
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set())
  const [bulkCloseOpen, setBulkCloseOpen] = useState(false)
  const [selectionAnnounced, setSelectionAnnounced] = useState('')
  const touchedSelection = useRef(false)
  const headCheckRef = useRef<HTMLInputElement>(null)
  const { people, failed: peopleFailed, loaded: peopleLoaded, reload: reloadPeople } = usePeople()
  const openCases = useOpenCases()
  const { names: readerNames } = useReaderNames()
  const myTeams = people.find((person) => person.username === me)?.teams ?? []
  const mineKey = myTeams.map((team) => team.id).join('\n')
  // "Assigned to me" spans every team the person owns cases on, so it overrides the My teams default
  // (an explicitly chosen team still narrows it); the select then says Everyone's, as the list shows.
  const teamPick = pickedTeam === 'mine' && me && filters.assignee === me ? 'all' : pickedTeam
  // Teams this person can name: the teams list with users.read, else the teams on the people payload.
  const listedTeams = useNamedTeams()
  const teamChoices = useMemo(() => {
    const byId = new Map<string, string>()
    if (listedTeams) listedTeams.forEach((team) => byId.set(team.id, team.name))
    else people.forEach((person) => person.teams.forEach((team) => byId.set(team.id, team.name)))
    return [...byId].map(([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name))
  }, [listedTeams, people])
  // null until the directory answers, so a person on a team does not flash the whole queue.
  // A failed read cannot name their teams, so the list stays every readable case.
  // Sample cases belong to no team, so demo mode opens on every one: a person on a team waits for the
  // count's answer, which says whether this is demo.
  const teamIds = useMemo(() => {
    if (!peopleLoaded) return null
    if (teamPick === 'all') return []
    if (teamPick !== 'mine') return [teamPick]
    if (peopleFailed || !mineKey) return []
    if (!openCases.settled) return null
    return openCases.demo ? [] : mineKey.split('\n')
  }, [peopleLoaded, teamPick, peopleFailed, mineKey, openCases.settled, openCases.demo])
  // A query carried in from a link is not sent for a role that hides identities: it is refused.
  const sent = useMemo(() => (clear || !filters.query ? filters : { ...filters, query: '' }), [clear, filters])
  // a figure's list is every case the figure counted, whatever team owns it
  const { rows, total, hidden, exact, exactInList, figure: listed, strip, phase, error, reload } = useCases(sent, filters.view ? null : filters.figure ? NO_TEAMS : teamIds)
  // the menu badge and the Findings card count what this list opened on: read them again as it loads
  useEffect(() => {
    if (phase === 'ready') refreshOpenCases()
  }, [phase])
  const [overall, setOverall] = useState<AgreementTally | undefined>()
  const [rateReady, setRateReady] = useState(false)
  useEffect(() => {
    let live = true
    const load = () => {
      analyticsApi.getAgreement('30d').then(
        (block) => { if (live) { setOverall(block.overall); setRateReady(true) } },
        () => { if (live) { setOverall(undefined); setRateReady(true) } },
      )
    }
    load()
    window.addEventListener(CASES_CHANGED, load)
    return () => {
      live = false
      window.removeEventListener(CASES_CHANGED, load)
    }
  }, [])
  const [showAdvanced, setShowAdvanced] = useState(false)
  // Advanced search replaces the page until it ends; its state is its own, whatever the list is doing.
  const { search, start: startSearch, end: endSearch, rerun: rerunSearch } = useCaseSearch()
  const [newOpen, setNewOpen] = useState(false)
  // any change to the list's controls (or Back/Forward) ends the search; a late reply is dropped
  const controls = JSON.stringify([filters, pickedTeam])
  useEffect(() => endSearch(), [controls, endSearch])
  useEffect(() => {
    if (filters.view) setSelectedIds((prev) => (prev.size === 0 ? prev : new Set()))
  }, [filters.view])
  useEffect(() => {
    if (!touchedSelection.current) return
    const count = selectedIds.size
    setSelectionAnnounced(count === 0 ? 'Selection cleared' : `${count} ${count === 1 ? 'case' : 'cases'} selected`)
  }, [selectedIds])

  const setFilters = (partial: Partial<CaseFilters>) =>
    onFilters(
      {
        ...filters,
        ...partial,
        offset: 'offset' in partial ? partial.offset ?? 0 : 0,
      },
      pickedTeam,
    )

  // what the Filters panel holds; the chips own state, needs-you, kind and SLA
  const panelFilters =
    (filters.priority !== 'any' ? 1 : 0) +
    (filters.assignee.trim() || filters.unassigned ? 1 : 0) +
    (filters.workflow.trim() ? 1 : 0) +
    (filters.model.trim() ? 1 : 0) +
    (filters.dataSource.trim() ? 1 : 0)
  const activeFilters =
    panelFilters +
    (filters.state ? 1 : 0) +
    (filters.needsYou ? 1 : 0) +
    (filters.working ? 1 : 0) +
    (filters.idle ? 1 : 0) +
    (filters.closedBy ? 1 : 0) +
    (filters.alertsFrom ? 1 : 0) +
    (filters.alertsOrNewFrom ? 1 : 0) +
    (filters.kind ? 1 : 0) +
    (filters.sla ? 1 : 0) +
    (filters.zone ? 1 : 0) +
    (filters.figure ? 1 : 0)
  const showingSearch = search !== null
  // A typed case id outside the filters is the first row of page 1; one the filters list is already first.
  const exactOutside = !showingSearch && phase === 'ready' && filters.offset === 0 && exact !== null && !exactInList
  // A role that hides identities filters the loaded page by a typed pseudonym; nothing is sent (#7127).
  const display = clear ? rows : pseudonymFilter(rows, filters.query, (c) => [c.title, c.desc])
  const visibleRows = search
    ? (search.phase === 'results' ? search.rows : [])
    : (phase === 'ready' ? (exact && exactOutside ? [exact, ...display] : display) : [])
  const visibleIds = visibleRows.map((c) => c.id)
  const visibleSelectedCount = visibleIds.filter((id) => selectedIds.has(id)).length
  const allVisibleSelected = visibleIds.length > 0 && visibleSelectedCount === visibleIds.length
  const someVisibleSelected = visibleSelectedCount > 0 && !allVisibleSelected
  useEffect(() => {
    if (headCheckRef.current) headCheckRef.current.indeterminate = someVisibleSelected
  }, [someVisibleSelected])
  const toggleRow = (id: string) => {
    touchedSelection.current = true
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }
  const toggleVisible = () => {
    touchedSelection.current = true
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (allVisibleSelected) {
        for (const id of visibleIds) next.delete(id)
      } else {
        for (const id of visibleIds) next.add(id)
      }
      return next
    })
  }
  const clearSelection = () => {
    touchedSelection.current = true
    setSelectedIds(new Set())
  }
  const handleBulkCompleted = (closedIds: string[]) => {
    if (closedIds.length > 0) {
      touchedSelection.current = true
      setSelectedIds((prev) => {
        const next = new Set(prev)
        for (const id of closedIds) next.delete(id)
        return next
      })
    }
    notifyCasesChanged()
  }
  const openCount = Object.values(strip.by_state).reduce((sum, n) => sum + n, 0)
  const stateKeys = [
    ...STATE_WORDS.map((o) => o.value),
    // a run state the list counts (assigned, executing…) keeps its option; a stored status word does not
    ...Object.keys(strip.by_state).filter((k) => k !== 'closed' && !OPEN_WORDS.has(k) && !STATE_WORDS.some((o) => o.value === k)),
  ].filter((k) => (strip.by_state[k] ?? 0) > 0 || k === filters.state)
  const pageStart = total === 0 ? 0 : filters.offset + 1
  const pageEnd = Math.min(filters.offset + rows.length, total)
  const agentShare = strip.closed_today
    ? `${Math.round(strip.agent_closure_share * 100)}%`
    : '—'

  // the one reset, for the Filters panel's Clear all and the filter row's Clear; the search stays
  const clearAll = () =>
    setFilters({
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
    })

  // State: the needs-you, working and idle flags read as their own options; each makes its own call
  // The list the box searches, in the words the State chip uses.
  const listName = filters.needsYou ? 'Needs you' : filters.working ? 'Still working' : filters.idle ? 'Idle'
    : filters.state === 'closed' || filters.closedBy ? 'closed'
    : filters.state ? (STATE_WORDS.find((o) => o.value === filters.state)?.label ?? cap(filters.state.replace(/_/g, ' ')))
    : filters.figure ? FIGURE_LABELS[filters.figure] : 'open'
  const teamName = teamPick === 'mine' ? 'My teams' : teamChoices.find((t) => t.id === teamPick)?.name ?? 'the chosen team'
  // filters beyond the state the list is named for
  const otherFilters = panelFilters + (filters.kind ? 1 : 0) + (filters.sla ? 1 : 0) + (filters.zone ? 1 : 0) + (filters.alertsFrom ? 1 : 0) + (filters.alertsOrNewFrom ? 1 : 0)
  const searched = `Searched ${listName} cases${!filters.figure && teamIds && teamIds.length > 0 ? ` on ${teamName}` : ''}${otherFilters > 0 ? ', with other filters on' : ''}.`

  // A card opens its own list: the box, the state and every filter its number ignores are cleared, and
  // the team shown now stays. It ends an advanced search, and with it any search reply still on its way.
  const openCard = (own: Partial<CaseFilters>) => {
    endSearch()
    onFilters({ ...INITIAL_CASE_FILTERS, limit: filters.limit, alertsFrom: filters.alertsFrom, alertsOrNewFrom: filters.alertsOrNewFrom, ...own }, teamPick)
  }
  // a selected card turns off; while advanced results show, none is selected
  const toggleCard = (on: boolean, own: Partial<CaseFilters>, off: Partial<CaseFilters>) => {
    if (!on || showingSearch) return openCard(own)
    onFilters({ ...filters, ...off, offset: 0 }, teamPick)
  }
  const allOpen: Partial<CaseFilters> = { state: '', needsYou: false, working: false, idle: false, closedBy: '', figure: '', model: '', like: '' }
  const stateValue = filters.needsYou ? NEEDS_YOU : filters.working ? WORKING : filters.idle ? IDLE : filters.state
  const pickState = (v: string) =>
    setFilters(
      v === NEEDS_YOU ? { ...allOpen, needsYou: true }
        : v === WORKING ? { ...allOpen, working: true }
        : v === IDLE ? { ...allOpen, idle: true }
        : { ...allOpen, state: v },
    )
  const stateOptions = [
    { value: '', label: 'Open', count: openCount },
    { value: NEEDS_YOU, label: 'Needs you', count: strip.needs_you, dot: TONE_DOT.needs },
    { value: WORKING, label: 'Still working', count: strip.working ?? 0, dot: 'var(--ac)' },
    { value: IDLE, label: 'Idle', count: strip.idle ?? 0, dot: TONE_DOT.idle },
    ...stateKeys.map((key) => ({
      value: key,
      label: STATE_WORDS.find((o) => o.value === key)?.label ?? cap(key.replace(/_/g, ' ')),
      count: strip.by_state[key] ?? 0,
      dot: TONE_DOT[statePill(key).tone],
    })),
    { value: 'closed', label: 'Closed' },
  ]

  // Assigned: the panel's owner can sit alongside Near SLA; then one option names both
  const owner = { assignee: filters.assignee, unassigned: filters.unassigned }
  const ownerSel = ownerValue(owner, me)
  const assignedValue = filters.sla === 'risk' ? (ownerSel ? OTHER : NEAR_SLA) : ownerSel
  const assignedOptions = [
    ...ownerOptions(owners, me, filters.assignee, [{ value: NEAR_SLA, label: SLA_LABEL, count: strip.sla_at_risk }]),
    ...(filters.sla === 'risk' && ownerSel ? [{ value: OTHER, label: `${ownerSel === MINE ? 'Assigned to me' : ownerLabel(owner)} · ${SLA_LABEL}` }] : []),
  ]
  const noOwner = { assignee: '', unassigned: false }
  const noFigure = { figure: '', model: '', like: '' } as const
  const pickAssigned = (v: string) => {
    if (v === OTHER) return
    if (v === NEAR_SLA) return setFilters({ sla: 'risk', ...noOwner })
    const pick = ownerPick(v, me)
    if (pick) setFilters({ ...pick, sla: '' })
  }
  const pickPanelOwner = (v: string) => {
    const pick = ownerPick(v, me)
    if (pick) setFilters(pick)
  }

  const kindName = (c: CaseRow) => (c.workflowId && workflowNames[c.workflowId]) || c.workflowId || '—'

  return (
    <div className="cases-list">
      <div className="cases-top">
        <PageHead
          title="Cases"
          level="h1"
          description={filters.view === 'in_force' ? 'What is still contained, across every case, closed ones included.' : filters.view === 'alone' ? 'Containment Vigil carried out, by who ran it and when.' : filters.view ? 'Where a person overruled an agent, by when they did.' : filters.figure ? 'The cases a figure about agents counted, open or closed, whatever team owns them.' : `Every open case, who owns it and what it is waiting on.${clear ? '' : ' A pseudonym typed in the box filters only the cases on this page.'}`}
          actions={
            <>
              {clear && (
                <div className="search">
                  <span><Icon name="search" /></span>
                  <UrlInput
                    aria-label="Search cases"
                    placeholder={`Search this list (${listName}): title, ID, owner…`}
                    value={filters.query}
                    onValue={(query) => setFilters({ query })}
                  />
                </div>
              )}
              {!clear && (
                <div className="search" title="Matches only the cases on this page">
                  <span><Icon name="search" /></span>
                  <UrlInput
                    aria-label="Filter cases by pseudonym"
                    placeholder="Filter this page by pseudonym…"
                    value={filters.query}
                    onValue={(query) => setFilters({ query })}
                  />
                </div>
              )}
              <FilterButton
                activeCount={panelFilters}
                onClearAll={clearAll}
              >
                <FilterGroup
                  label="Priority"
                  value={filters.priority}
                  onSelect={(priority) => setFilters({ priority })}
                  options={[{ value: 'any', label: 'Any' }, ...CASE_PRIO_OPTIONS]}
                />
                <div className="filter-grp">
                  <span className="filter-grp-label">Assignee</span>
                  <Select searchable value={ownerSel} options={ownerOptions(owners, me, filters.assignee)} onSelect={pickPanelOwner} />
                </div>
                <label className="filter-grp">
                  <span className="filter-grp-label">Workflow</span>
                  <UrlInput aria-label="Workflow filter" className={inputCls} value={filters.workflow} onValue={(workflow) => setFilters({ workflow })} />
                </label>
                {filters.figure && (
                  <label className="filter-grp">
                    <span className="filter-grp-label">Model</span>
                    <UrlInput aria-label="Model filter" className={inputCls} placeholder={`${UNKNOWN_MODEL} for no single model`} value={filters.model} onValue={(model) => setFilters({ model })} />
                  </label>
                )}
                <label className="filter-grp">
                  <span className="filter-grp-label">Data source</span>
                  <UrlInput aria-label="Data source filter" className={inputCls} value={filters.dataSource} onValue={(dataSource) => setFilters({ dataSource })} />
                </label>
              </FilterButton>
              <button className="btn ghost" aria-pressed={showAdvanced} onClick={() => setShowAdvanced((v) => !v)}>
                Advanced
              </button>
              <button className="btn ghost icon" title="Refresh" aria-label="Refresh" onClick={() => { reloadPeople(); reload(); rerunSearch() }}><Icon name="refresh" /></button>
              {canCreate && <button className="btn primary" onClick={() => setNewOpen(true)}><Icon name="plus" /> New case</button>}
            </>
          }
        />
        {!filters.view && <StatCards label="Case status" className="cases-strip">
          <StatCard
            label="Needs you"
            dot={TONE_DOT.needs}
            tone="var(--poor)"
            info={<InfoTip label="How needs you is counted" {...NEEDS_YOU_TIP} />}
            value={strip.needs_you.toLocaleString()}
            onClick={() => toggleCard(filters.needsYou, { needsYou: true }, { needsYou: false })}
            pressed={!showingSearch && filters.needsYou}
          />
          <StatCard
            label="Still working"
            info={<InfoTip label="How still working is counted" {...WORKING_TIP} />}
            value={(strip.working ?? 0).toLocaleString()}
            onClick={() => toggleCard(filters.working, { working: true }, { working: false })}
            pressed={!showingSearch && filters.working}
          />
          <StatCard
            label={SLA_LABEL}
            info={<InfoTip label="How near or past SLA is counted" {...NEAR_SLA_TIP} />}
            value={strip.sla_at_risk.toLocaleString()}
            onClick={() => toggleCard(filters.sla === 'risk', { sla: 'risk' }, { sla: '' })}
            pressed={!showingSearch && filters.sla === 'risk'}
          />
          <StatCard
            label="Closed today"
            info={<InfoTip label="How closed today is counted" {...CLOSED_TODAY_TIP} />}
            value={strip.closed_today.toLocaleString()}
            sub={
              <>
                <span>{agentShare} by an agent alone</span>
                {rateReady && <span>{falseCloseText(overall) ?? <NotMeasured label="30 days" />}</span>}
              </>
            }
            onClick={() => toggleCard(filters.figure === 'not_checked_yet', { figure: 'not_checked_yet', period: '30d' }, allOpen)}
            pressed={!showingSearch && filters.figure === 'not_checked_yet'}
          />
        </StatCards>}
        <div className="filter-row" role="group" aria-label="Filters">
          <div className="filter-row-picks">
            <SavedViews screen="cases" />
            <FilterChip
              list
              active={filters.view === 'disagreements'}
              label="Disagreements"
              title="Where a person overruled an agent"
              onClick={() => setFilters(filters.view === 'disagreements' ? { view: '', period: '7d', since: '', until: '' } : { view: 'disagreements', sub: '', ...noFigure })}
            />
            <FilterChip
              list
              active={filters.view === 'in_force'}
              label="Containment in force"
              title="What is still contained, across cases, closed ones included"
              onClick={() => setFilters(filters.view === 'in_force' ? { view: '', sub: '' } : { view: 'in_force', sub: '', ...noFigure })}
            />
            <FilterChip
              list
              active={filters.view === 'alone'}
              label="Contained alone"
              title="Containment Vigil carried out without a person, in a period"
              onClick={() => setFilters(filters.view === 'alone' ? { view: '', sub: '', period: '7d', since: '', until: '' } : { view: 'alone', sub: '', ...noFigure })}
            />
            <FilterChip
              list
              active={!!filters.figure}
              label="Agent closes"
              title="The cases behind the figures about what agents did alone"
              onClick={() => setFilters(filters.figure ? { ...noFigure, period: '7d', since: '', until: '' } : { figure: 'closed_by_agent_alone', view: '', sub: '' })}
            />
            {filters.figure && (
              <Select
                name="Figure"
                value={filters.figure}
                options={Object.entries(FIGURE_LABELS)
                  .filter(([value]) => value !== 'same_way' || filters.figure === 'same_way')
                  .map(([value, label]) => ({ value, label }))}
                onSelect={(figure) => setFilters({ figure: figure as CaseFigure })}
              />
            )}
            {((filters.view && filters.view !== 'in_force') || filters.figure) && (
              <PeriodControl period={filters.period} since={filters.since.slice(0, 10)} until={filters.until.slice(0, 10)} onChange={setFilters} />
            )}
            {!filters.view && !filters.figure && (myTeams.length > 0 || teamChoices.length > 0) && (
              <Select
                name="Team"
                searchable={teamChoices.length > 8}
                value={teamPick === 'mine' && (myTeams.length === 0 || openCases.demo) ? 'all' : teamPick}
                options={[
                  // sample cases belong to no team, so demo mode has no My teams
                  ...(myTeams.length > 0 && !openCases.demo ? [{ value: 'mine', label: 'My teams' }] : []),
                  { value: 'all', label: 'Everyone’s' },
                  ...teamChoices.map((team) => ({ value: team.id, label: team.name })),
                ]}
                onSelect={(value) => onFilters({ ...filters, offset: 0 }, value)}
              />
            )}
            {!filters.view && !filters.figure && <Select name="State" value={stateValue} options={stateOptions} onSelect={pickState} />}
            {!filters.view && !filters.figure && kinds.length > 0 && (
              <Select
                name="Kind"
                value={filters.kind}
                options={[{ value: '', label: 'All kinds' }, ...kinds.map((kind) => ({ value: kind, label: kindWord(kind) }))]}
                onSelect={(kind) => setFilters({ kind })}
              />
            )}
            {/* a figure's list is scoped as its figure is: by workflow and model */}
            {filters.figure && (listed?.workflow_id || filters.workflow) && (
              <FilterChip
                list
                active
                label={`Workflow ${listed?.workflow_id || filters.workflow}`}
                count={<Icon name="close" size={11} />}
                title="Remove this filter"
                onClick={() => setFilters({ workflow: '', like: '', ...(filters.like ? { figure: 'closed_by_agent_alone' as const } : {}) })}
              />
            )}
            {filters.figure && (listed?.model || filters.model) && (
              <FilterChip
                list
                active
                label={`Model ${(listed?.model || filters.model) === UNKNOWN_MODEL ? 'unknown' : listed?.model || filters.model}`}
                count={<Icon name="close" size={11} />}
                title="Remove this filter"
                onClick={() => setFilters({ model: '', like: '', ...(filters.like ? { figure: 'closed_by_agent_alone' as const } : {}) })}
              />
            )}
            {!filters.view && <Select name="Assigned" searchable={owners.owners.length > 8} value={assignedValue} options={assignedOptions} onSelect={pickAssigned} />}
            {/* set by an Overview link; shown, and removable, so the list never looks wrong for no reason */}
            {!filters.view && filters.closedBy && (
              <FilterChip
                list
                active
                label={CLOSED_BY_LABEL[filters.closedBy]}
                count={<Icon name="close" size={11} />}
                title="Remove this filter"
                onClick={() => setFilters({ closedBy: '' })}
              />
            )}
            {!filters.view && filters.alertsFrom && (
              <FilterChip
                list
                active
                label={filters.alertsFrom === 'all' ? 'Holds alerts from any day' : filters.alertsFrom === 'today' ? 'Holds alerts from today' : 'Holds alerts from the last 24 hours'}
                count={<Icon name="close" size={11} />}
                title="Remove this filter"
                onClick={() => setFilters({ alertsFrom: '' })}
              />
            )}
            {!filters.view && filters.alertsOrNewFrom && (
              <FilterChip
                list
                active
                label={COUNTED_CHIP[filters.alertsOrNewFrom]}
                count={<Icon name="close" size={11} />}
                title="Remove this filter"
                onClick={() => setFilters({ alertsOrNewFrom: '' })}
              />
            )}
            {/* set by a Site map link */}
            {!filters.view && filters.zone && (
              <FilterChip
                list
                active
                label={`In zone ${filters.zone}`}
                count={<Icon name="close" size={11} />}
                title="Remove this filter"
                onClick={() => setFilters({ zone: '' })}
              />
            )}
          </div>
          {!filters.view && !showingSearch && phase === 'ready' && (
            <span className="filter-row-summary" role={filters.figure ? 'status' : undefined}>
              {filters.figure
                ? `${total.toLocaleString()} ${total === 1 ? 'case' : 'cases'} · ${FIGURE_LABELS[filters.figure]}${figureWindow(listed, filters.period === 'dates' && (filters.since.includes('T') || filters.until.includes('T')))}`
                : activeFilters || filters.query
                ? `Showing ${total.toLocaleString()} ${filters.state === 'closed' ? `closed case${total === 1 ? '' : 's'}` : `of ${openCount.toLocaleString()}`}`
                : `${openCount.toLocaleString()} open case${openCount === 1 ? '' : 's'}`}
              {hidden > 0 && (filters.figure ? ` · ${hidden.toLocaleString()} restricted left out: you can’t read them` : ` · ${hidden.toLocaleString()} restricted not counted (any team or state)`)}
              {teamPick === 'mine' && peopleFailed && ' · Every case you can read, because your teams couldn’t be read'}
              {activeFilters > 0 && <> · <button type="button" onClick={clearAll}>Clear</button></>}
            </span>
          )}
        </div>
      </div>
      {!filters.view && filters.state === 'closed' && !showingSearch && <CloseCounts onOpen={onSelect} />}
      {!filters.view && showAdvanced && <AdvancedSearchPanel onSearch={startSearch} onEnd={endSearch} busy={search?.phase === 'loading'} demo={openCases.demo} rows={rows} owners={owners} me={me} clear={clear} />}
      {!filters.view && search && <SearchBar search={search} demo={openCases.demo} onEnd={endSearch} />}
      <span className="sr-only" role="status" aria-live="polite">{selectionAnnounced}</span>
      {canBulkClose && !filters.view && selectedIds.size > 0 && (
        <div className="cases-bulk-bar" role="region" aria-label="Selected cases">
          <span className="cases-bulk-count">
            <b>{selectedIds.size}</b> {selectedIds.size === 1 ? 'case' : 'cases'} selected
            {visibleSelectedCount < selectedIds.size && (
              <span className="cases-bulk-offpage"> ({visibleSelectedCount} on this page)</span>
            )}
          </span>
          <span className="cases-bulk-actions">
            <button type="button" className="btn ghost" onClick={clearSelection}>Clear</button>
            <button type="button" className="btn primary" onClick={() => setBulkCloseOpen(true)}>Close selected</button>
          </span>
        </div>
      )}
      {filters.view ? (
        filters.view === 'disagreements'
          ? <Disagreements filters={filters} onFilters={(partial) => setFilters(partial)} onSelect={onSelect} />
          : <Containments filters={filters} onFilters={(partial) => setFilters(partial)} onSelect={onSelect} />
      ) : (<>
      <div className="cases-card list-scroll" data-testid="cases-scroll">
        <div className={`cases-grid${filters.figure ? ' has-close' : ''}${showingSearch ? ' has-search' : ''}`} role="table" aria-label="Cases">
          <div className="cg-row cg-head" role="row">
            <span role="columnheader">
              {canBulkClose ? (
                <input
                  ref={headCheckRef}
                  type="checkbox"
                  className="cg-check"
                  checked={allVisibleSelected}
                  disabled={visibleIds.length === 0}
                  aria-label={allVisibleSelected ? 'Deselect all cases on this page' : 'Select all cases on this page'}
                  onChange={toggleVisible}
                />
              ) : (
                <span className="sr-only">Select</span>
              )}
            </span>
            <span role="columnheader">Case</span>
            <span role="columnheader">What it is<span className="col-low-note cg-hide-note">Kind, owner and time left are hidden while Ask Vigil is open</span></span>
            <span role="columnheader" className="col-low">Kind</span>
            <span role="columnheader">Severity</span>
            <span role="columnheader">Status</span>
            <span role="columnheader">Team</span>
            {/* a figure's list gives Owner and Time left's room to the close and what permitted it */}
            {!filters.figure && <span role="columnheader" className="col-low">Owner</span>}
            {!filters.figure && <span role="columnheader" className="cg-th-info col-low">Time left (SLA)<InfoTip label="How time left is calculated" {...TIME_LEFT_TIP} /></span>}
            {filters.figure && <span role="columnheader" className="col-low">The close, and what permitted it</span>}
            <span role="columnheader"><span className="sr-only">Comments</span></span>
          </div>
          <div role="rowgroup">
            {search && <SearchStates search={search} demo={openCases.demo} onRetry={rerunSearch} onEnd={endSearch} />}
            {!search && phase === 'loading' && <StateRow><EmptyState loading table compact icon="folder" title="Loading cases…" /></StateRow>}
            {!search && phase === 'error' && (
              <StateRow>
                <EmptyState error table icon="alert" title="Couldn’t load cases" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} />
              </StateRow>
            )}
            {!search && phase === 'ready' && display.length === 0 && !exactOutside && (
              <StateRow>
                <EmptyState
                  table
                  icon={activeFilters || filters.query ? 'filter' : 'folder'}
                  title={activeFilters || filters.query ? 'No cases match these filters' : 'No cases yet'}
                  body={activeFilters || filters.query ? `${searched} Advanced searches every state and team.` : 'Create a case manually or link findings from the dashboard to start an investigation record.'}
                  primary={activeFilters || filters.query ? { label: 'Clear filters', onClick: () => { endSearch(); onFilters({ ...INITIAL_CASE_FILTERS, limit: filters.limit }, pickedTeam) }, icon: 'close' } : canCreate ? { label: 'New case', onClick: () => setNewOpen(true), icon: 'plus' } : undefined}
                />
              </StateRow>
            )}
            {(search ? search.phase === 'results' : phase === 'ready') &&
              (search ? search.rows : exact && exactOutside ? [exact, ...display] : display).map((c, i) => {
                const na = search ? c.unread : undefined // a search row says so for what it could not read
                const why = search?.matchedOn[i] ?? []
                return (
                  <Fragment key={c.id}>
                  <div
                    data-case-id={c.id}
                    role="row"
                    className={`cg-row cg-case${c.needsYou ? ' needs' : ''}${selectedIds.has(c.id) ? ' selected' : ''}`}
                    tabIndex={0}
                    onClick={() => onSelect(c.id)}
                    onKeyDown={(e) => { if (e.target === e.currentTarget) activateOnKey(() => onSelect(c.id))(e) }}
                  >
                    <span
                      role="cell"
                      title={canBulkClose ? undefined : 'You don’t have permission to close cases'}
                      onClick={(e) => e.stopPropagation()}
                      onKeyDown={(e) => e.stopPropagation()}
                    >
                      <input
                        type="checkbox"
                        className="cg-check"
                        checked={canBulkClose && selectedIds.has(c.id)}
                        disabled={!canBulkClose}
                        aria-label={`Select case ${c.id}`}
                        onChange={() => toggleRow(c.id)}
                      />
                    </span>
                    <span role="cell" className="cg-id" title={c.id}>{c.id}</span>
                    <span role="cell" className="cg-what" title={[c.needsGroup && needsYouGroupWord(c.needsGroup), c.needsReason || c.desc || c.title].filter(Boolean).join(' · ')}>
                      <span className="cg-title">{c.title}</span>
                      {why.length > 0 && <span className="cg-match">{why.map((w) => MATCHED_ON[w] ?? `Matched: ${w}`).join(' · ')}</span>}
                      {(c.needsGroup || c.needsReason) && (
                        <span className="cg-why">
                          {c.needsGroup && <NeedsYouGroup group={c.needsGroup} />}
                          {c.needsReason && <span className="cg-why-text" title={c.needsReason}>{c.needsReason}</span>}
                        </span>
                      )}
                      <span className="cg-sub">
                        <RowVerdict c={c} />
                        {c.practice && <><PracticeMark />{' · '}</>}
                        {c.restricted && <><RestrictedMark names={readerNames(c.readers, c.readerTeams)} limit={2} />{' · '}</>}
                        {metaLine(c)}
                      </span>
                    </span>
                    <span role="cell" className="cg-kind col-low" title={kindName(c)}>{kindName(c)}</span>
                    <span role="cell"><SeverityMark level={c.prio} /></span>
                    <span role="cell">
                      {na?.status ? <NotAvailable /> : (
                        <StatePill
                          state={c.status}
                          needs={c.needsYou}
                          label={!c.needsYou && agentWorking(c.status) ? 'Agent working' : undefined}
                        />
                      )}
                    </span>
                    <span role="cell" className="cg-team" title={c.teamName || undefined}>{c.teamName || '—'}</span>
                    {!filters.figure && (
                      <>
                        <span role="cell" className="cg-owner col-low">
                          <span className="cg-avatar" aria-hidden="true">{c.owner}</span>
                          <span className="cg-owner-text">
                            <span className="cg-owner-name">
                              {c.ownerName || 'Unassigned'}
                              {me && c.ownerName === me && ' (you)'}
                            </span>
                            {c.ownerStale && <span className="owner-note">{STALE_OWNER_NOTE}</span>}
                            {c.ownerOnTeam === false && <span className="owner-note">owner no longer on team</span>}
                            {c.handoff && <span className="owner-note">{c.handoff.state === 'overdue' ? 'overdue' : 'awaiting acknowledgment'}</span>}
                            {c.ownerCannotRead && <span className="owner-note">{OWNER_CANNOT_READ_NOTE}</span>}
                          </span>
                        </span>
                        <span role="cell" className="cg-time col-low">
                          {na?.timeLeft ? <NotAvailable /> : <span>{c.timeLeft}</span>}
                          {!na?.timeLeft && !c.slaPaused && c.timeLeft !== '—' && <LevelBadge level={slaLevel(c.slaHealth)} variant="pill" />}
                        </span>
                      </>
                    )}
                    {filters.figure && (
                      <span role="cell" className="cg-close col-low">
                        <span>{closureLabel(c.closedAs) || 'Not closed'}{c.closedAt && <span className="cg-close-at"> · {utcDayClock(c.closedAt)}</span>}</span>
                        <span className="cg-close-by">Permitted by: {c.permittedBy ?? 'not recorded'}</span>
                        {c.closedAt && c.closedByRun && c.status === 'closed' && (
                          <button
                            type="button"
                            className="cg-close-link"
                            onClick={(e) => { e.stopPropagation(); setFilters({ figure: 'same_way', like: c.id, workflow: '', model: '', period: 'dates', ...weekEitherSide(c.closedAt!) }) }}
                          >
                            What else went the same way
                          </button>
                        )}
                      </span>
                    )}
                    <span role="cell" className={`cg-comments${c.comments ? '' : ' none'}`}>
                      <Icon name="comment" size={13} />
                      {na?.comments ? <NotAvailable /> : c.comments ?? 0}
                    </span>
                  </div>
                  {!search && exactOutside && i === 0 && (
                    <StateRow>
                      <span className="cg-outside" role="status">
                        <b>{c.id}</b> is outside your current filters. {display.length ? 'The cases below are the list as filtered.' : 'No case in the list as filtered matches.'}
                      </span>
                    </StateRow>
                  )}
                  </Fragment>
                )
              })}
          </div>
        </div>
      </div>
      {!showingSearch && (
        <div className="cases-pager">
          <label>
            Rows per page
            <select
              aria-label="Rows per page"
              value={filters.limit}
              onChange={(e) => setFilters({ limit: Number(e.target.value) })}
            >
              {[10, 25, 50, 100].map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
          <span>
            {total === 0 ? '0 of 0' : `${pageStart}–${pageEnd} of ${total}`}
          </span>
          <span className="cases-pager-nav">
            <button aria-label="Previous page" disabled={filters.offset <= 0} onClick={() => setFilters({ offset: Math.max(0, filters.offset - filters.limit) })}><Icon name="chevL" size={14} /></button>
            <button aria-label="Next page" disabled={filters.offset + rows.length >= total} onClick={() => setFilters({ offset: filters.offset + filters.limit })}><Icon name="chevR" size={14} /></button>
          </span>
        </div>
      )}
      </>)}

      <NewCaseDialog open={newOpen} onClose={() => setNewOpen(false)} onCreated={notifyCasesChanged} />
      <BulkCloseDialog
        open={bulkCloseOpen}
        caseIds={[...selectedIds]}
        onClose={() => setBulkCloseOpen(false)}
        onCompleted={handleBulkCompleted}
      />
    </div>
  )
}

function DeleteCaseDialog({
  target,
  onClose,
  onDeleted,
}: {
  target: CaseRow | null
  onClose: () => void
  onDeleted: (deleted: CaseRow) => void
}) {
  const { notify } = useToast()
  const { refreshUser } = useAuth()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (target) setError('')
  }, [target])

  const remove = async () => {
    if (!target || busy) return
    const deleting = target
    setBusy(true)
    setError('')
    try {
      await casesApi.delete(deleting.id)
      setBusy(false)
      notify('ok', `Deleted ${deleting.id}. Linked findings were preserved.`)
      onClose()
      onDeleted(deleting)
    } catch (cause) {
      const message = refusedText(cause, `Failed to delete ${deleting.id}`, refreshUser)
      setBusy(false)
      setError(message)
      notify('err', message)
    }
  }

  return (
    <ConfirmDialog
      open={target !== null}
      title="Delete case?"
      body={
        <span className="flex flex-col gap-2">
          <span>
            Permanently delete case <span className="mono text-tx">{target?.id}</span>?
          </span>
          <span>
            The case and its case-owned records will be removed. Linked findings will remain.
            This cannot be undone.
          </span>
          {error && <span role="alert" style={{ color: 'var(--crit)' }}>{error}</span>}
        </span>
      }
      confirmLabel="Delete case"
      busy={busy}
      onConfirm={remove}
      onClose={() => {
        if (!busy) onClose()
      }}
    />
  )
}

/** Why a result matched, when the text is not in its title or ID. */
const MATCHED_ON: Record<string, string> = {
  description: 'Matched in the description',
  indicator: 'Matched an indicator on the case',
  alert: 'Matched in a linked alert',
}

function NotAvailable() {
  return <span className="cg-na" title="The server did not send this value">not available</span>
}

/** The states a search covered, from what the panel sent: its picked status, else every state. */
const statesCovered = (status: CaseSearch['status']) => (status === 'open' ? 'the open states' : status === 'closed' ? 'the closed state' : 'any state')
/** An indicator search needs 3 characters; the server says so, and a short text says it before the reply. */
const indicatorsSkipped = (s: CaseSearch) => s.indicatorsSearched === false || (s.indicatorsSearched === null && s.text.trim().length > 0 && s.text.trim().length < 3)
const restrictedNote = (n: number) => `${n.toLocaleString()} restricted not counted (any team or state)`

/** The line above the results: the only count on screen for them. */
function SearchBar({ search, demo, onEnd }: { search: CaseSearch; demo: boolean; onEnd: () => void }) {
  const done = search.phase === 'results'
  // in demo mode an empty result is not "no match": the sample cases were never read
  const sample = demo && done && search.total === 0
  const shown = search.rows.length
  return (
    <div className="adv-results-bar" role="status">
      <span>
        {search.phase === 'loading' && 'Searching…'}
        {search.phase === 'failed' && <b>The search failed</b>}
        {done && search.total === 0 && (sample ? 'Sample cases were not searched' : <>No case found in {statesCovered(search.status)}</>)}
        {done && search.total > 0 && (
          <>
            Found <b>{search.total.toLocaleString()}</b> {search.total === 1 ? 'case' : 'cases'} in {statesCovered(search.status)}
            {shown < search.total && <> · Showing the first <b>{shown.toLocaleString()}</b> of <b>{search.total.toLocaleString()}</b></>}
          </>
        )}
        {done && !sample && search.restricted > 0 && ` · ${restrictedNote(search.restricted)}`}
        {search.refreshing && ' · Updating…'}
        {done && (
          <span className="adv-results-note">
            The search box and filters above don’t apply to these results.
            {search.status && ' The status is chosen by the case’s own status, which a row can show differently while an agent is working.'}
            {indicatorsSkipped(search) && ' Indicators weren’t searched: the text is under 3 characters, and indicators need 3 or more.'}
          </span>
        )}
      </span>
      <button className="btn ghost" onClick={onEnd}>Clear search</button>
    </div>
  )
}

/** The search's loading, failed and no-match rows, whatever the list behind it is doing. */
function SearchStates({ search, demo, onRetry, onEnd }: { search: CaseSearch; demo: boolean; onRetry: () => void; onEnd: () => void }) {
  if (search.phase === 'loading') return <StateRow><EmptyState loading table compact icon="search" title="Searching cases…" /></StateRow>
  if (search.phase === 'failed') {
    return (
      <StateRow>
        <EmptyState error table icon="alert" title="The search failed" body={`${search.error}. This isn’t “no match”: nothing was found or ruled out.`} primary={{ label: 'Retry', onClick: onRetry, icon: 'refresh' }} secondary={{ label: 'Clear search', onClick: onEnd }} />
      </StateRow>
    )
  }
  if (search.rows.length > 0) return null
  const indicators = !indicatorsSkipped(search)
  return (
    <StateRow>
      <EmptyState
        table
        icon="filter"
        title={demo ? 'Advanced search doesn’t cover the sample cases' : 'No case matches this search'}
        body={demo
          ? 'The list is showing sample cases. Advanced search reads only stored cases, so this isn’t “no match”.'
          : <>
              Searched {search.text.trim() ? <>title, description, case ID{indicators && ' and indicators'}</> : 'the fields you set'} in {statesCovered(search.status)}.
              {!indicators && ' Indicators weren’t searched: the text is under 3 characters, and indicators need 3 or more.'}
              {' '}Alerts that aren’t in a case weren’t searched.
              {search.restricted > 0 && ` ${restrictedNote(search.restricted)}.`}
            </>}
        primary={{ label: 'Clear search', onClick: onEnd, icon: 'close' }}
      />
    </StateRow>
  )
}

function AdvancedSearchPanel({ onSearch, onEnd, busy, demo, rows, owners, me, clear }: {
  onSearch: (ask: SearchAsk) => void
  onEnd: () => void
  busy: boolean
  /** the list shows sample cases, which this search does not read */
  demo: boolean
  rows: CaseRow[]
  owners: { owners: CaseOwner[]; failed: boolean }
  me: string
  /** false: the role hides identities, so the full-text query is not offered */
  clear: boolean
}) {
  const [query, setQuery] = useState('')
  const [priority, setPriority] = useState('')
  const [status, setStatus] = useState('')
  const [assignee, setAssignee] = useState('')
  const [tags, setTags] = useState('')
  const [start, setStart] = useState('')
  const [end, setEnd] = useState('')
  const [sugOpen, setSugOpen] = useState(false)

  // typeahead suggestions drawn from loaded case titles/ids matching the query
  const suggestions = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return [] as { value: string; meta: string }[]
    const out: { value: string; meta: string }[] = []
    const seen = new Set<string>()
    for (const c of rows) {
      if (out.length >= 6) break
      const hay = `${c.title} ${c.id}`.toLowerCase()
      if (hay.includes(q) && !seen.has(c.title)) {
        seen.add(c.title)
        out.push({ value: c.title, meta: c.id })
      }
    }
    return out
  }, [rows, query])

  const run = () => {
    const filters: Partial<Schema<'SearchRequest'>> = {}
    if (query.trim()) filters.query_text = query.trim()
    if (priority) filters.priority = [priority]
    if (status) filters.status = status === 'open' ? OPEN_STATUSES : [status]
    const owner = ownerPick(assignee, me)
    if (owner?.assignee) filters.assignee = [owner.assignee]
    if (owner?.unassigned) filters.unassigned = true
    const tagList = tags.split(',').map((t) => t.trim()).filter(Boolean)
    if (tagList.length) filters.tags = tagList
    if (start) filters.created_after = start
    if (end) filters.created_before = `${end}T23:59:59`
    if (Object.keys(filters).length === 0) return onEnd()
    onSearch({ body: { ...filters, unassigned: filters.unassigned ?? false, wide: true, limit: 50, offset: 0 }, text: query.trim(), status: status === 'open' || status === 'closed' ? status : '' })
  }

  const reset = () => {
    setQuery(''); setPriority(''); setStatus(''); setAssignee(''); setTags(''); setStart(''); setEnd('')
    onEnd()
  }

  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'Enter') run()
  }

  return (
    <div className="adv-search">
      {clear && <label className="af span-all"><span>Full-text query</span>
        <div className="sug-wrap">
          <input
            className={inputCls}
            placeholder="Search title, description, IOCs, or case ID…"
            value={query}
            onChange={(e) => { setQuery(e.target.value); setSugOpen(true) }}
            onKeyDown={(e) => { if (e.key === 'Enter') setSugOpen(false); onKey(e) }}
            onFocus={() => setSugOpen(true)}
            onBlur={() => setTimeout(() => setSugOpen(false), 120)}
            autoComplete="off"
          />
          {sugOpen && suggestions.length > 0 && (
            <div className="drop-menu sug-menu" role="listbox">
              {suggestions.map((s) => (
                <button
                  key={s.meta}
                  type="button"
                  role="option"
                  onMouseDown={(e) => { e.preventDefault(); setQuery(s.value); setSugOpen(false) }}
                >
                  <span className="sug-val">{s.value}</span>
                  <span className="sug-meta mono">{s.meta}</span>
                </button>
              ))}
            </div>
          )}
        </div>
      </label>}
      <label className="af"><span>Priority</span>
        <Select
          value={priority}
          onSelect={setPriority}
          placeholder="Any"
          options={[
            { value: '', label: 'Any' },
            ...CASE_PRIO_OPTIONS,
          ]}
        />
      </label>
      <label className="af"><span>Status</span>
        <Select
          value={status}
          onSelect={setStatus}
          placeholder="Any"
          options={[
            { value: '', label: 'Any' },
            ...CASE_STATUS_OPTIONS,
          ]}
        />
      </label>
      <label className="af"><span>Assignee</span>
        <Select searchable value={assignee} options={ownerOptions(owners, me, ownerPick(assignee, me)?.assignee ?? '')} onSelect={(v) => v !== OWNERS_FAILED && setAssignee(v)} />
      </label>
      <label className="af"><span>Tags</span>
        <input className={inputCls} placeholder="comma-separated" value={tags} onChange={(e) => setTags(e.target.value)} onKeyDown={onKey} />
      </label>
      <label className="af"><span>From</span>
        <input className={inputCls} type="date" value={start} onChange={(e) => setStart(e.target.value)} />
      </label>
      <label className="af"><span>To</span>
        <input className={inputCls} type="date" value={end} onChange={(e) => setEnd(e.target.value)} />
      </label>
      <div className="af-actions">
        {demo && <span className="muted">Advanced search doesn’t cover the sample cases this list shows.</span>}
        <span style={{ flex: 1 }} />
        <button className="btn ghost" onClick={reset}>Clear</button>
        <button className="btn primary" onClick={run} disabled={busy}>{busy ? 'Searching…' : 'Search'}</button>
      </div>
    </div>
  )
}

function NewCaseDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: () => void }) {
  const [title, setTitle] = useState('')
  const [priority, setPriority] = useState('medium')
  const [status, setStatus] = useState<CaseStatus>('open')
  const [description, setDescription] = useState('')
  // Opening a case already closed is a close: the create route asks what the close route does.
  const canClose = useAuth().can('post /api/cases/{case_id}/close')
  // Restricted from the first insert; you are pre-ticked.
  const [restricted, setRestricted] = useState(false)
  const [readers, setReaders] = useState<string[]>([])
  const [readerTeams, setReaderTeams] = useState<string[]>([])
  const { me } = useReaderNames()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  // You are ticked once, when the directory has you; unticking yourself stays unticked.
  const [seeded, setSeeded] = useState(false)
  useEffect(() => {
    if (!restricted || seeded || !me) return
    setSeeded(true)
    setReaders((held) => (held.includes(me.principal_id) ? held : [...held, me.principal_id]))
  }, [restricted, seeded, me])

  const submit = async () => {
    if (!title.trim()) {
      setErr('Title is required.')
      return
    }
    setBusy(true)
    setErr('')
    try {
      await casesApi.create({
        title: title.trim(),
        description: description.trim(),
        finding_ids: [],
        priority,
        status,
        ...(restricted ? { restricted: true, readers, reader_teams: readerTeams } : {}),
      })
      setTitle(''); setDescription(''); setPriority('medium'); setStatus('open')
      setRestricted(false); setReaders([]); setReaderTeams([]); setSeeded(false)
      onCreated()
      onClose()
    } catch (e) {
      setErr(errorDetail(e, 'Failed to create case'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Popup open={open} onClose={onClose} title="New case" width={520}>
      <div className="flex flex-col gap-3.5">
        <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
          <span>Title</span>
          <input className={inputCls} placeholder="Case title" value={title} onChange={(e) => setTitle(e.target.value)} autoFocus />
        </label>
        <div className="grid grid-cols-2 gap-3">
          <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
            <span>Priority</span>
            <Select
              value={priority}
              onSelect={setPriority}
              options={RATED_PRIO_OPTIONS}
            />
          </label>
          <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
            <span>Status</span>
            <Select
              value={status}
              onSelect={(v) => isCaseStatus(v) && setStatus(v)}
              options={canClose ? CASE_STATUS_OPTIONS : CASE_STATUS_OPTIONS.filter((o) => o.value !== 'closed')}
            />
          </label>
        </div>
        <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
          <span>Description</span>
          <textarea className={inputCls} rows={4} placeholder="Optional description" value={description} onChange={(e) => setDescription(e.target.value)} style={{ resize: 'vertical' }} />
        </label>
        <label className="restrict-toggle">
          <input type="checkbox" checked={restricted} onChange={(e) => setRestricted(e.target.checked)} />
          <span>Restricted</span>
        </label>
        {restricted ? (
          <>
            <RestrictHelp />
            <ReaderPicker readers={readers} readerTeams={readerTeams} onReaders={setReaders} onTeams={setReaderTeams} />
          </>
        ) : (
          <p className="reader-pick-note">New cases start open; restrict a case to limit who can see it.</p>
        )}
        {err && <div role="alert" className="text-[13px]" style={{ color: 'var(--crit)' }}>{err}</div>}
        <div className="flex justify-end gap-2.5">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn primary" onClick={submit} disabled={busy}>{busy ? 'Creating…' : 'Create case'}</button>
        </div>
      </div>
    </Popup>
  )
}

// Edit names only its own fields in `expected`, so a refusal names only those.
type CaseConflict = Schema<'CaseFieldConflict'> & { field: CaseEditField }

/** A stored value outside the menu still shows as itself rather than as an empty picker. */
function withStored(options: { value: string; label: string }[], value: string) {
  return !value || options.some((o) => o.value === value) ? options : [{ value, label: value }, ...options]
}

function EditCaseDialog({ open, c, onClose, onSaved, onStale, onOffTeam, onAssignToMe, claimRefused, onClaimRefused }: {
  open: boolean
  c: CaseRecord | null
  onClose: () => void
  onSaved: () => void
  /** The case moved under this edit: re-read it behind the dialog. */
  onStale: () => void
  /** An owner on another team. A closed case has no move, so this stays unset. */
  onOffTeam?: (person: Person) => void
  onAssignToMe?: () => void
  claimRefused?: Refused | null
  onClaimRefused?: (refused: Refused | null) => void
}) {
  return (
    <Popup open={open} onClose={onClose} title="Edit case" width={520}>
      {c && (
        <EditCaseForm
          c={c}
          onClose={onClose}
          onSaved={onSaved}
          onStale={onStale}
          onOffTeam={c.status === 'closed' ? undefined : onOffTeam}
          onAssignToMe={onAssignToMe}
          claimRefused={claimRefused}
          onClaimRefused={onClaimRefused}
        />
      )}
    </Popup>
  )
}

// Mounted once per opening. Its state starts from the case as read then and does
// not follow later reads: a run re-reads the case while it works, and following
// that would wipe what is typed here and hide the change it should be compared with.
function EditCaseForm({ c, onClose, onSaved, onStale, onOffTeam, onAssignToMe, claimRefused, onClaimRefused }: {
  c: CaseRecord
  onClose: () => void
  onSaved: () => void
  onStale: () => void
  onOffTeam?: (person: Person) => void
  onAssignToMe?: () => void
  /** Assign to me (from the owner fix) refused because the case is closed. */
  claimRefused?: Refused | null
  onClaimRefused?: (refused: Refused | null) => void
}) {
  const [values, setValues] = useState<CaseEditValues>(c.stored)
  // What this edit last saw on the server, field by field. A save names these for
  // the fields it changes, so the server can refuse one that has moved since.
  const [seen, setSeen] = useState<CaseEditValues>(c.stored)
  const [conflicts, setConflicts] = useState<CaseConflict[]>([])
  const [category, setCategory] = useState<ClosureChoice>('')
  const [reason, setReason] = useState('')
  const [cause, setCause] = useState('')
  // Why a closed case is reopened: required, and kept on its Record (#7003).
  const [why, setWhy] = useState('')
  const [whyErr, setWhyErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  // The stored owner a save was refused over (OWNER_NOT_CURRENT); fixed with the picker above.
  const [staleOwner, setStaleOwner] = useState('')
  // A save the closed case refused: kept, with "Reopen and save" sending it with the reopen.
  const [refused, setRefused] = useState<Refused | null>(null)
  // An owner this dialog already saved stands over a close retried after it (#4983).
  const namedOwner = useRef(false)
  const { can, hasPermission, refreshUser } = useAuth()
  // The PATCH checks cases.assign itself, for an owner other than yourself.
  const canAssign = hasPermission('cases.assign')
  // Setting Closed goes through the close route; a closed case keeps it to show.
  const statusOptions = can('post /api/cases/{case_id}/close') || seen.status === 'closed'
    ? CASE_STATUS_OPTIONS
    : CASE_STATUS_OPTIONS.filter((o) => o.value !== 'closed')
  const { people } = usePeople()
  const set = (field: CaseEditField) => (value: string) => setValues((v) => ({ ...v, [field]: value }))

  // Only a Case crossing into closed is being closed. Re-saving one that is
  // already closed is an edit, and re-stamping it would move the closure's date
  // and re-derive its verdict for a typo fix.
  const closingFrom = (mine: CaseEditValues, stored: CaseEditValues) => mine.status === 'closed' && stored.status !== 'closed'
  const closing = closingFrom(values, seen)
  // What the close goes over (#7151), read once the status is set to Closed.
  const [preview, setPreview, reread] = useClosePreview(c.id, closing)
  const [workMoved, setWorkMoved] = useState(false)
  const reopeningFrom = (mine: CaseEditValues, stored: CaseEditValues) => stored.status === 'closed' && mine.status !== 'closed'
  const reopening = reopeningFrom(values, seen)

  // `reopenWhy`: "Reopen and save" after the closed case refused this save; one PATCH reopens and saves.
  const save = async (mine: CaseEditValues, stored: CaseEditValues, reopenWhy?: string) => {
    if (!mine.title.trim()) { setErr('Title is required.'); return }
    const isClosing = closingFrom(mine, stored)
    if (isClosing && !category) return
    const problem = isClosing ? closureProblem(category, reason) : null
    if (problem) { setErr(problem); return }
    const isReopening = reopeningFrom(mine, stored)
    if (isReopening && !why.trim()) { setWhyErr(REOPEN_REASON_REQUIRED); return }
    setWhyErr('')
    // Only what this person changed: sending the rest would write back old values
    // over someone else's edit to a field this person never touched.
    const changed = CASE_EDIT_FIELDS.filter((field) => mine[field] !== stored[field])
    if (!changed.length) { onClose(); return }
    const update: Schema<'CaseUpdate'> = {
      expected: Object.fromEntries(changed.map((field) => [field, stored[field]])),
    }
    const landed = { ...stored }
    for (const field of changed) {
      if (field !== 'status') {
        // '' (not omitted) so clearing the field clears it
        update[field] = mine[field].trim()
        landed[field] = mine[field].trim()
      } else if (!isClosing && isCaseStatus(mine.status)) {
        // The status is left off when closing: the close endpoint sets it, and a
        // PATCH carrying it too would stamp a second, unstated closure over the
        // category chosen here.
        update.status = mine.status
        landed.status = mine.status
        if (isReopening) update.reason = why.trim()
      }
    }
    if (reopenWhy && refused) {
      update.status ??= 'open'
      update.reason = reopenWhy
      update.expected = { ...update.expected, ...closeRefused(refused.refusal) }
      landed.status = update.status
    }
    setBusy(true)
    setErr('')
    setStaleOwner('')
    setWorkMoved(false)
    if (!reopenWhy) setRefused(null) // a failed reopen keeps its panel and the reason typed there
    try {
      // A close that changes nothing else sends no PATCH: the close endpoint judges it.
      if (Object.keys(update).length > 1) await casesApi.update(c.id, update)
      if ('assignee' in update) namedOwner.current = true
      setSeen(landed)
      // Second, so a close that fails leaves the edits saved and the Case open,
      // rather than closed under a title that never landed.
      if (isClosing) {
        // `category` is set: a close with none returned before the save began
        // An owner this save named stands: the close does not take the case (#4983).
        await casesApi.closeCase(c.id, {
          ...closurePayload(category as ClosureCategory, reason, cause),
          expected: { status: stored.status },
          ...seenUnsettled(preview),
          ...(namedOwner.current ? { take_ownership: false } : {}),
        })
      }
      onSaved()
      onClose()
    } catch (e) {
      const moved = caseConflicts(e)
      const shut = refusedBy(e)
      const work = unsettledMoved(e)
      if (work && preview) {
        // A run or step started after the person looked: the list now, and Save again closes over it.
        setPreview({ ...preview, ...work })
        setWorkMoved(true)
      }
      if (shut) {
        setRefused(shut)
      } else if (moved) {
        setConflicts(moved.filter((one): one is CaseConflict => one.field !== 'closed_at' && one.field !== 'concluded_at' && one.field !== 'unsettled'))
        onStale()
      } else if (isOwnerNotCurrent(e)) {
        setStaleOwner(stored.assignee)
      } else if (isOwnerOffTeam(e) && onOffTeam) {
        const person = people.find((one) => one.username === values.assignee.trim())
        if (person && person.teams.length) onOffTeam(person)
        else setErr(errorDetail(e, 'Failed to save changes'))
      } else {
        // what was typed (a close reason too) stays in the form
        setErr(refusedText(e, 'Failed to save changes', refreshUser, onStale))
      }
    } finally {
      setBusy(false)
    }
  }

  // A conflict interrupts a save the person already asked for, so the last answer
  // carries it on, now comparing with the values just shown. A third edit is caught.
  const answer = (conflict: CaseConflict, take: 'current' | 'mine') => {
    const current = conflict.current ?? ''
    const nextSeen = { ...seen, [conflict.field]: current }
    // Mine on a status that reads the same (Open over a stored investigating) keeps the stored word
    const same = conflict.field === 'status' && statusWord(current) === statusWord(values.status)
    const nextValues = take === 'current' || same ? { ...values, [conflict.field]: current } : values
    const left = conflicts.filter((other) => other.field !== conflict.field)
    setSeen(nextSeen)
    setValues(nextValues)
    setConflicts(left)
    if (!left.length) void save(nextValues, nextSeen)
  }

  return (
    <div className="flex flex-col gap-3.5">
      <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
        <span>Title</span>
        <input className={inputCls} value={values.title} onChange={(e) => set('title')(e.target.value)} autoFocus />
      </label>
      <div className="grid grid-cols-2 gap-3">
        <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
          <span>Priority</span>
          <Select value={values.priority} onSelect={set('priority')} options={withStored(CASE_PRIO_OPTIONS, values.priority)} />
        </label>
        <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
          <span>Status</span>
          <Select
            value={statusWord(values.status)}
            // Open keeps a new or investigating case's stored word, so the save sends no status
            onSelect={(v) => set('status')(v === 'closed' ? 'closed' : seen.status !== 'closed' ? seen.status : 'open')}
            options={statusOptions}
          />
        </label>
      </div>
      {closing && <ClosureFields category={category} reason={reason} cause={cause} onCategory={setCategory} onReason={setReason} onCause={setCause} />}
      {reopening && <ReopenReasonField value={why} onChange={(v) => { setWhy(v); setWhyErr('') }} error={whyErr} />}
      <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
        <span>Assignee</span>
        {canAssign ? (
          <PersonPicker
            value={values.assignee}
            state={values.assignee === c.stored.assignee ? c.ownerState : undefined}
            onSelect={set('assignee')}
            teamId={c.teamId}
            onOffTeam={onOffTeam}
            ownersOnly
          />
        ) : (
          <>
            <span className="text-[13px] font-normal normal-case tracking-normal text-tx">
              {c.ownerState === 'not_current' && values.assignee ? `${values.assignee} · ${NOT_CURRENT}` : values.assignee || 'Unassigned'}
            </span>
            <span className="text-xs font-normal normal-case tracking-normal text-tx-3">Choosing the owner needs access to assign cases.</span>
          </>
        )}
      </label>
      {staleOwner && <OwnerFix owner={staleOwner} canChange={canAssign} onAssignToMe={onAssignToMe} />}
      {claimRefused && <ClosedRefusal refused={claimRefused} onDismiss={() => onClaimRefused?.(null)} />}
      <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
        <span>Description</span>
        <textarea className={inputCls} rows={4} value={values.description} onChange={(e) => set('description')(e.target.value)} style={{ resize: 'vertical' }} />
      </label>
      {conflicts.length > 0 && (
        <CaseConflicts
          conflicts={conflicts}
          lead="This case changed while you were editing. Your edits are still here."
          yours={(conflict) => conflictValue(conflict.field, values[conflict.field as CaseEditField])}
          actions={(conflict) => (
            <div className="flex flex-wrap gap-2">
              <button className="btn ghost" onClick={() => answer(conflict as CaseConflict, 'current')} disabled={busy}>Use the current value</button>
              <button className="btn" onClick={() => answer(conflict as CaseConflict, 'mine')} disabled={busy}>Save mine anyway</button>
            </div>
          )}
        />
      )}
      {refused && <ClosedRefusal refused={refused} send={(reason) => save(values, seen, reason)} onDismiss={() => setRefused(null)} />}
      {err && <div className="text-[13px]" style={{ color: 'var(--crit)' }}>{err}</div>}
      {closing && <UnsettledList preview={preview} caseId={c.id} moved={workMoved} onChanged={reread} />}
      {closing && <FeedIndicators caseId={c.id} variant="dialog" />}
      {closing && <ClosureDispositionNote text={preview?.text ?? ''} />}
      <div className="flex justify-end gap-2.5">
        <button className="btn ghost" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={() => void save(values, seen)} disabled={busy || conflicts.length > 0 || (closing && (!category || !preview))}>{busy ? 'Saving…' : 'Save changes'}</button>
      </div>
    </div>
  )
}

export function CasesDetail({
  id,
  openTab,
  openRun,
  parent,
  onBack,
  onExpand,
  onClose,
  onCollapse,
  pageKey,
  seed,
  onSeedConsumed,
}: {
  id: string
  /** Full page only: the ?tab= and ?run= a link landed on. */
  openTab?: string | null
  openRun?: string | null
  parent: ReactNode
  /** Leave the case: back to the list, or close the drawer. */
  onBack: () => void
  /** Set only in the drawer. */
  onExpand?: () => void
  /** Full page only: × and Esc, back to the page the case was expanded from. Defaults to onBack. */
  onClose?: () => void
  /** Full page only: hand the case back to the side panel. */
  onCollapse?: () => void
  pageKey: string
  /** Command-bar text for this case's composer. */
  seed?: ChatSeed | null
  onSeedConsumed?: () => void
}) {
  const {
    row: c, created, combinedState, investigations, closure, linkedFindings, openedFrom,
    recheck, reviewersDiffer, jira, opencti, answers, phase, error, reload: reloadDetail, refresh,
  } = useCaseDetail(id)
  const { can, refreshUser } = useAuth()
  const canDelete = can('delete /api/cases/{case_id}')
  const canWrite = can('patch /api/cases/{case_id}')
  const canClose = can('post /api/cases/{case_id}/close')
  const canMerge = can('post /api/cases/{case_id}/merge')
  const canRestrict = can('post /api/cases/{case_id}/restrict')
  // The case's own answers decide what its team rules allow; absent (demo mode), the route alone does.
  const canClaim = can('post /api/cases/{case_id}/claim') && answers.claim !== false
  const canMove = can('post /api/cases/{case_id}/move') && answers.move !== false
  const [action, setAction] = useState<'edit' | 'merge' | 'delete' | 'restrict' | null>(null)
  const [move, setMove] = useState<{ owner: string; teams: MoveTeam[] } | null>(null)
  const { people } = usePeople()
  const { notify } = useToast()
  // a list left mounted behind the drawer reloads on this
  const onChanged = () => { reloadDetail(); notifyCasesChanged() }
  // An Assign to me the closed case refused: shown on the page; "Reopen and save" reopens, then assigns again.
  const [claimRefused, setClaimRefused] = useState<Refused | null>(null)
  useEffect(() => setClaimRefused(null), [id])
  const claim = async () => {
    setClaimRefused(null)
    try {
      await casesApi.claim(id)
      setAction(null)
      onChanged()
    } catch (e) {
      const shut = refusedBy(e, () => void claim())
      if (shut) setClaimRefused(shut) // the edit dialog stays open: it shows this too, and keeps what was typed
      else notify('err', refusedText(e, 'Couldn’t assign this case to you', refreshUser, refresh))
    }
  }
  const openMove = (owner: string, teams: MoveTeam[]) => {
    if (!c?.teamId || c.status === 'closed') return
    setMove({
      owner,
      teams: teams.filter((team) => team.id !== c.teamId).sort((a, b) => a.name.localeCompare(b.name)),
    })
  }
  const otherTeams = () => {
    const seen = new Map<string, MoveTeam>()
    for (const person of people) {
      for (const team of person.teams) {
        if (team.id !== c?.teamId && !seen.has(team.id)) seen.set(team.id, team)
      }
    }
    return [...seen.values()]
  }

  return (
    <>
      <CasePage
        id={id}
        openTab={openTab}
        openRun={openRun}
        c={c}
        created={created}
        combinedState={combinedState}
        investigations={investigations}
        closure={closure}
        linkedFindings={linkedFindings}
        openedFrom={openedFrom}
        recheck={recheck}
        reviewersDiffer={reviewersDiffer}
        jira={jira}
        opencti={opencti}
        phase={phase}
        error={error}
        pageKey={pageKey}
        seed={seed}
        onSeedConsumed={onSeedConsumed}
        parent={parent}
        onExpand={onExpand}
        onClose={onClose ?? onBack}
        onCollapse={onCollapse}
        onEdit={() => setAction('edit')}
        onMerge={canMerge ? () => setAction('merge') : undefined}
        onDelete={() => setAction('delete')}
        canDelete={canDelete}
        canWrite={canWrite}
        canClose={canClose}
        onChanged={onChanged}
        onRefresh={refresh}
        onClaim={canClaim ? claim : undefined}
        claimRefused={claimRefused}
        onClaimRefused={setClaimRefused}
        onMove={canMove && c?.teamId && c.status !== 'closed' && otherTeams().length > 0 ? () => openMove('', otherTeams()) : undefined}
        onRestrict={canRestrict ? () => setAction('restrict') : undefined}
      />
      {action === 'restrict' && c && (
        <RestrictCaseDialog key={c.id} c={c} onClose={() => setAction(null)} onChanged={onChanged} onRefused={refresh} />
      )}

      <EditCaseDialog
        open={action === 'edit'}
        c={c}
        onClose={() => setAction(null)}
        onSaved={onChanged}
        onStale={refresh}
        onOffTeam={canMove ? (person) => openMove(person.username, person.teams) : undefined}
        onAssignToMe={canClaim ? claim : undefined}
        claimRefused={claimRefused}
        onClaimRefused={setClaimRefused}
      />
      {move && c?.teamId && c.teamName && (
        <MoveCaseDialog
          key={`${move.owner}:${move.teams.map((team) => team.id).join()}`}
          caseId={id}
          source={{ id: c.teamId, name: c.teamName }}
          initialOwner={move.owner}
          teams={move.teams}
          onClose={() => setMove(null)}
          onRefused={refresh}
          onMoved={() => { setMove(null); setAction(null); onChanged() }}
        />
      )}
      <MergeCaseDialog
        open={action === 'merge'}
        c={c}
        acrossTeams={answers.mergeAcross !== false}
        onRefused={refresh}
        onClose={() => setAction(null)}
        onMerged={() => { notifyCasesChanged(); onBack() }}
      />
      <DeleteCaseDialog
        target={action === 'delete' ? c : null}
        onClose={() => setAction(null)}
        onDeleted={() => {
          notifyCasesChanged()
          onBack()
        }}
      />
    </>
  )
}
