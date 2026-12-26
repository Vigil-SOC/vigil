import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { usePageSnapshot } from '../../shell/pageSnapshot'
import AgentCards from './AgentCards'
import AlertRail, { SevMark } from './AlertRail'
import { UtcTime } from '../../shared/UtcTime'
import FlowDiagram from './FlowDiagram'
import { IntakeBanners } from '../../shared/AutoOpsOffBanner'
import { useAutoOpsOff } from '../../shared/useAutoOpsOff'
import { LevelBadge } from '../../shared/LevelBadge'
import { useSourceBadge } from '../../shared/useSourceBadge'
import { SEND_TO_TRIAGE_FAILED, sendFindingToTriage } from '../../shared/sendToTriage'
import { CauseSelect } from '../../shared/falsePositiveCause'
import { EmptyState, Popup } from '../../shared/ui'
import { pollWhileVisible } from '../../shared/pollWhileVisible'
import { rangeWhen, useCountRange, withRange } from '../../shared/countRange'
import { OTHER_CLOSER_WORD, stateWord } from '../../shared/findingState'
import type { ConsoleScreenProps } from '../../shared/types'
import { parseSourceEvidence } from '../../data/sourceEvidence'
import { SourceEvidenceSection } from '../dashboard/SourceEvidenceSection'
import { useJiraReadiness } from '../../shell/commandBarModel'
import { DRAWER_PARAM } from '../../shell/drawerCase'
import {
  casesApi,
  findingsApi,
  overviewApi,
  type OverviewFeedItem,
  type OverviewPayload,
} from '../../services/api'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { useAuth } from '../../contexts/AuthContext'
import { useOpensScreen } from '../../shell/consoleNav'
import { overviewCache } from './overviewCache'
import FindingDetails from '../../shared/FindingDetails'
import { caseLabel } from '../../shared/caseLabel'
import OpenNow from './OpenNow'

const NOISE_INFO =
  'The alert reads Dropped and leaves this feed and any read of open findings. Triage does not learn from the mark yet. Undo clears it.'

const POLL_MS = 10_000

type Phase = 'loading' | 'error' | 'refused' | 'ready'
// The single read of an alert that is not in the feed.
type AlertRead = { id: string; status: 'loading' | 'ready' | 'error' | 'refused' | 'missing'; item?: OverviewFeedItem }

/** "In the last 24 hours.", "Today, UTC 2026-10-29." or "All time." for the range the payload counted. */
function rangeText(data: OverviewPayload): string {
  return data.range === 'all' ? 'All time.' : data.range === 'today' ? `Today, UTC ${data.day}.` : 'In the last 24 hours.'
}

function legendTitle(data: OverviewPayload): string {
  const pct = (n: number) => Math.round(n * 100)
  return `Health: Good ${pct(data.good_at)}% and up, Fair ${pct(data.fair_at)} to ${pct(data.good_at)}%, Poor under ${pct(data.fair_at)}%.`
}

/** The popup header: severity and "id · time" over the alert name. */
function PopupTitle({ item }: { item: OverviewFeedItem }) {
  return (
    <span className="ov-pop-t">
      <span className="ov-pop-m">
        <SevMark severity={item.severity} />
        <span>{item.finding_id} · <UtcTime at={item.created_at} utc /></span>
      </span>
      <span className="ov-pop-d">{item.title || item.description || item.finding_id}</span>
    </span>
  )
}

function EvidenceBody({ item }: { item: OverviewFeedItem }) {
  const evidence = item.source_evidence
  if (!evidence) return <p>No source evidence on this finding.</p>
  if (evidence.payload_included !== false) {
    const parsed = parseSourceEvidence(evidence)
    if (parsed) return <SourceEvidenceSection evidence={parsed} />
  }
  const kind = typeof evidence.telemetry_kind === 'string' ? evidence.telemetry_kind : 'Evidence'
  const status = typeof evidence.status === 'string' ? evidence.status : 'unknown'
  const schema = typeof evidence.schema_id === 'string' ? evidence.schema_id : ''
  return (
    <p>
      {kind} · {status}
      {schema ? ` · ${schema}` : ''}
      {evidence.payload_included === false ? ' · records omitted from this list' : ''}
    </p>
  )
}

export default function OverviewScreen({ go, goSettings, openCase, setViewFull, setWallMode, chatOpen }: ConsoleScreenProps) {
  const autoOpsOff = useAutoOpsOff()
  const [searchParams, setSearchParams] = useSearchParams()
  const alertId = searchParams.get('alert') || null // an empty value is no alert
  const [range, setRange] = useCountRange()
  // A return visit starts from the last read of this range; the load on mount replaces it.
  const [data, setData] = useState<OverviewPayload | null>(() => overviewCache.get(range))
  const [phase, setPhase] = useState<Phase>(data ? 'ready' : 'loading')
  const [error, setError] = useState<string | null>(null)
  // the range the screen asked for last; a reply for another range is dropped
  const wanted = useRef(range)
  wanted.current = range
  const loadedRange = useRef(range)
  // Needs you is compared only across good live reads. Cache, failure, range, pause and a hidden tab reset it.
  const baseline = useRef<number | null>(null)
  const skipCompare = useRef(true)
  const [added, setAdded] = useState<number | null>(null)
  const [pulse, setPulse] = useState(false)
  const openNowText = (payload: OverviewPayload) => {
    const line = payload.open_now
    if (!line) return ''
    const needs = line.needs_you_denied
      ? 'Needs you not shown'
      : line.needs_you_error || !line.needs_you
        ? 'Needs you couldn’t be loaded'
        : `Needs you ${line.needs_you.count}`
    const work = line.cases_denied
      ? 'Working and Idle not shown'
      : line.cases_error
        ? 'Working and Idle couldn’t be loaded'
        : `Working ${line.working}, Idle ${line.idle}`
    const alert = line.last_alert_denied
      ? 'Last alert not shown'
      : line.last_alert_error
        ? 'Last alert couldn’t be loaded'
        : line.last_alert_at
          ? `Last alert ${line.last_alert_at}`
          : 'No alerts yet'
    const run = line.last_run_denied
      ? 'Last run ended not shown'
      : line.last_run_error
        ? 'Last run ended couldn’t be loaded'
        : line.last_run_ended_at
          ? `Last run ended ${line.last_run_ended_at}`
          : 'No run has finished yet'
    return `Open now: ${needs}. ${work}. ${alert}. ${run}.`
  }
  usePageSnapshot('overview', phase === 'ready' && data ? [
    `Overview, ${rangeWhen(data.range)}. Alerts in by source: ` + (data.arrivals.map((x) => `${x.data_source} ${x.count}`).join(', ') || 'none') + '.',
    openNowText(data),
    'Outcomes: ' + data.outcomes.map((o) => `${o.label} ${o.count ?? 'not measured'}`).join(', ') + '.',
    'Agents: ' + data.agents.map((g) => `${g.name} ${g.running} running${g.rate === null ? '' : `, ${Math.round(g.rate * 100)}% finish`}`).join('; ') + '.',
    'Newest alerts (time | severity | source | title | case):',
    ...data.feed.slice(0, 30).map((f) => [f.created_at ?? '-', f.severity ?? '-', f.data_source, f.title || f.description || f.finding_id, f.case_id ?? 'no case'].join(' | ')),
  ].join('\n') : '')
  const [wall, setWall] = useState(false)
  const [paused, setPaused] = useState(false)
  const badgeOf = useSourceBadge()
  const [read, setRead] = useState<AlertRead | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [marked, setMarked] = useState(false)
  const [marking, setMarking] = useState(false)
  const [cause, setCause] = useState('')
  const [launchNote, setLaunchNote] = useState<string | null>(null)
  const [ticketNote, setTicketNote] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const jira = useJiraReadiness()
  const { can, refreshUser } = useAuth()
  // Each control shows only when every route it calls is allowed.
  const canNoise = can('post /api/findings/{finding_id}/noise') && can('delete /api/findings/{finding_id}/noise')
  const canTriage = can('post /api/findings/{finding_id}/intake')
  const canExport = can('post /api/cases/{case_id}/export/jira')
  // Export sends the configured project key, so without reading the Jira settings it can't succeed.
  const canReadJira = can('get /api/config/integrations')
  const opens = useOpensScreen()
  // A refused action says so in words, re-reads the person's permissions (so the control goes) and offers no Retry.
  const failText = (error: unknown, refused: string, fallback: string) => {
    if (refusalOf(error) !== 'permission') return errorText(error, fallback)
    void refreshUser()
    return refused
  }
  // The feed row when there is one; else the single read; else the last item shown, so a poll that
  // drops the alert (marked as noise) does not blank the popup.
  const shown = useRef<OverviewFeedItem | null>(null)
  if (!alertId) shown.current = null
  const open =
    (alertId ? data?.feed.find((row) => row.finding_id === alertId) : null) ??
    (read?.id === alertId ? read?.item : null) ??
    (shown.current?.finding_id === alertId ? shown.current : null) ??
    null
  if (open) shown.current = open
  const openKind = open && !marked && open.terminal_state === 'resolved_other' ? open.closer_kind ?? null : null
  const openStatus = (openKind && OTHER_CLOSER_WORD[openKind]?.[0]) || (open ? stateWord(marked ? 'dismissed' : open.terminal_state, open.case_id, open.case_restricted) : '')
  const openId = useRef<string | null>(null)
  openId.current = open?.finding_id ?? null
  const hasOpen = open !== null
  const readStatus = read?.id === alertId ? read.status : 'loading'
  const feedSettled = phase !== 'loading'

  const setAlert = (id: string | null, drawer?: string) =>
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (id) next.set('alert', id)
        else next.delete('alert')
        if (drawer) next.set(DRAWER_PARAM, drawer)
        return next
      },
      { replace: id === null },
    )

  const takeNeeds = (payload: OverviewPayload, live: boolean) => {
    const count = payload.open_now?.needs_you?.count
    const good = live && typeof count === 'number' && !payload.open_now?.needs_you_error && !payload.open_now?.needs_you_denied
    if (!good) {
      setAdded(null)
      setPulse(false)
      return
    }
    if (paused || skipCompare.current || baseline.current === null) {
      baseline.current = count
      skipCompare.current = false
      setAdded(null)
      setPulse(false)
      return
    }
    if (count > baseline.current) {
      setAdded(count - baseline.current)
      setPulse(true)
    } else {
      setAdded(null)
      setPulse(false)
    }
    baseline.current = count
  }

  const load = useCallback(() => {
    const since = overviewCache.since()
    overviewApi
      .get(range)
      .then((res) => {
        overviewCache.set(res.data, since)
        if (res.data.range !== wanted.current) return
        setData(res.data)
        setPhase('ready')
        setError(null)
        takeNeeds(res.data, true)
      })
      .catch((e) => {
        setPhase(refusalOf(e) === 'permission' ? 'refused' : 'error')
        setError('Couldn’t load overview')
        setAdded(null)
        setPulse(false)
      })
  }, [range, paused])

  // Pausing clears the interval; resuming loads at once and starts a fresh one.
  // A range change loads once even while paused.
  useEffect(() => {
    const rangeChanged = loadedRange.current !== range
    loadedRange.current = range
    if (rangeChanged) {
      skipCompare.current = true
      setAdded(null)
      setPulse(false)
    }
    if (paused) {
      setAdded(null)
      setPulse(false)
      if (rangeChanged) load()
      return
    }
    load()
    return pollWhileVisible(load, POLL_MS)
  }, [load, paused, range])

  // Returning from pause or a hidden tab starts the comparison afresh.
  useEffect(() => {
    if (!paused) skipCompare.current = true
  }, [paused])
  useEffect(() => {
    const onVis = () => {
      if (!document.hidden) {
        skipCompare.current = true
        setAdded(null)
        setPulse(false)
      }
    }
    document.addEventListener('visibilitychange', onVis)
    return () => document.removeEventListener('visibilitychange', onVis)
  }, [])

  // The rail scrolls on its own, so the screen takes the full-height view.
  useEffect(() => {
    setViewFull(true)
    return () => setViewFull(false)
  }, [setViewFull])

  // An alert that is not in the feed (older than the cap, or noise-marked) comes from its own read.
  useEffect(() => {
    if (!alertId) {
      setRead(null)
      return
    }
    if (hasOpen || !feedSettled) return
    let live = true
    setRead({ id: alertId, status: 'loading' })
    overviewApi
      .alert(alertId)
      .then((res) => {
        if (live) setRead({ id: alertId, status: 'ready', item: res.data })
      })
      .catch((error) => {
        if (live) setRead({ id: alertId, status: error?.response?.status === 404 ? 'missing' : refusalOf(error) === 'permission' ? 'refused' : 'error' })
      })
    return () => {
      live = false
    }
  }, [alertId, hasOpen, feedSettled, attempt])

  useEffect(() => {
    setMarked(open?.noise_marked ?? false)
    setCause('')
    setLaunchNote(null)
    setTicketNote(null)
    setActionError(null)
  }, [open?.finding_id]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => () => setWallMode?.(false), [setWallMode])

  const toggleWall = () => {
    const next = !wall
    setWall(next)
    setWallMode?.(next)
  }

  // Escape leaves full screen. The popup's own Escape handler runs first and stops propagation,
  // so with an alert open one keypress closes only the popup.
  useEffect(() => {
    if (!wall) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return
      setWall(false)
      setWallMode?.(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [wall, setWallMode])

  const sourceLabel = open ? badgeOf(open.data_source).label : ''

  // One overlay at a time, in one navigation: a second navigate in the same click starts from the
  // location this render saw, so it would undo the first.
  const openCaseFromPopup = (id: string) => setAlert(null, id)

  const stillOpen = (findingId: string) => openId.current === findingId

  const markNoise = async () => {
    if (!open || marking) return
    const findingId = open.finding_id
    const wasMarked = marked
    setActionError(null)
    setMarking(true)
    try {
      if (wasMarked) await findingsApi.clearNoise(findingId)
      else await findingsApi.markNoise(findingId, cause || undefined)
      // Read the alert back so the Status row shows the state it landed in, in or out of the feed.
      const after = await overviewApi.alert(findingId).then((res) => res.data, () => null)
      if (stillOpen(findingId)) {
        if (after) setRead({ id: findingId, status: 'ready', item: after })
        setMarked(!wasMarked)
      }
      load()
    } catch (error) {
      if (stillOpen(findingId)) {
        setActionError(failText(error, 'Your role can no longer mark alerts as noise.', wasMarked ? 'Couldn’t clear the noise mark' : 'Couldn’t mark this finding'))
      }
    } finally {
      setMarking(false)
    }
  }

  const launch = async () => {
    if (!open) return
    const findingId = open.finding_id
    setActionError(null)
    try {
      const note = await sendFindingToTriage(findingId)
      if (!stillOpen(findingId)) return
      setLaunchNote(note)
    } catch (error) {
      if (stillOpen(findingId)) setActionError(failText(error, 'Your role can no longer send alerts to triage.', SEND_TO_TRIAGE_FAILED))
    }
  }

  const createTicket = async () => {
    if (!open?.case_id) return
    const findingId = open.finding_id
    const caseId = open.case_id
    setActionError(null)
    setTicketNote(null)
    try {
      const note = await casesApi.exportJira(caseId, jira.projectKey)
      if (stillOpen(findingId)) setTicketNote(note)
    } catch (error) {
      if (stillOpen(findingId)) setActionError(failText(error, 'Your role can no longer create tickets.', 'Jira export failed'))
    }
  }

  return (
    <div className={`ov-screen${wall ? ' wall' : ''}`}>
      <div className="ov-main">
      {(!wall || phase !== 'ready') && (
        <div className="ov-head">
          <div>
            <h1>Overview</h1>
            <p>
              {data?.empty
                ? 'Where your data comes from, what Vigil does with it, and what comes out. Nothing is connected yet, so each part below shows where to connect.'
                : `Where your data comes from, what Vigil does with it, and what came out. ${data ? rangeText(data) : ''}`.trim()}
              {data?.missing?.length ? ` Not shown: your role lacks ${data.missing.join(' and ')}.` : ''}
            </p>
          </div>
          <div className="ov-head-r">
            {data && !data.empty && (
              <div className="ov-legend" title={legendTitle(data)}>
                <LevelBadge level="good" variant="pill" />
                <LevelBadge level="fair" variant="pill" />
                <LevelBadge level="poor" variant="pill" />
              </div>
            )}
            <button type="button" className="ov-btn" aria-pressed={wall} onClick={toggleWall}>
              <Icon name="fit" size={13} />
              {wall ? 'Exit full screen' : 'Full screen'}
            </button>
            <button type="button" className="btn ghost icon" title="Refresh" aria-label="Refresh" onClick={load}>
              <Icon name="refresh" />
            </button>
          </div>
        </div>
      )}

      {data?.budget && (
        <div className="settings-banner warn" role="status">
          <Icon name="alert" size={14} />
          <span>{data.budget.message}</span>
        </div>
      )}

      {phase === 'loading' && <EmptyState loading icon="graph" title="Loading overview…" />}
      {phase === 'refused' && <EmptyState icon="lock" title="Overview not shown" body="Your role can’t read the overview." />}
      {phase === 'error' && (
        <EmptyState error icon="alert" title="Couldn’t load overview" body={error} primary={{ label: 'Retry', onClick: load, icon: 'refresh' }} />
      )}
      {phase === 'ready' && data && (
        <>
          <IntakeBanners autoOpsOff={autoOpsOff} goSettings={goSettings} />
          <OpenNow data={data} paused={paused} wall={wall} added={added} pulse={pulse} />
          <FlowDiagram data={data} wall={wall} onToggleWall={toggleWall} range={range} onRange={setRange} />
          {!wall && <AgentCards data={data} go={go} autoOpsOff={autoOpsOff} />}
        </>
      )}
      </div>

      {phase === 'ready' && data && !chatOpen && (
        <AlertRail data={data} range={range} paused={paused} onTogglePause={() => setPaused((p) => !p)} onOpen={setAlert} openCase={openCase} />
      )}

      <Popup open={alertId !== null} onClose={() => setAlert(null)} title={open ? <PopupTitle item={open} /> : (alertId ?? 'Alert')} width={860}>
        {!open && readStatus === 'missing' && <p>Alert {alertId} not found.</p>}
        {!open && readStatus === 'refused' && <p>Alert {alertId} not shown: your role can’t read alerts.</p>}
        {!open && readStatus === 'error' && (
          <>
            <p role="alert">Couldn’t load alert {alertId}.</p>
            <div><button type="button" className="btn ghost" onClick={() => setAttempt((n) => n + 1)}>Retry</button></div>
          </>
        )}
        {!open && readStatus === 'loading' && <p>Loading alert…</p>}
        {open && (
          <>
            <dl className="ov-facts">
              <div><dt>Source</dt><dd>{sourceLabel}</dd></div>
              <div><dt>Status</dt><dd>{openStatus}</dd></div>
              <div>
                <dt>Case</dt>
                <dd>
                  {open.case_id ? (
                    <button type="button" className="ov-case-link" onClick={() => openCaseFromPopup(open.case_id!)}>
                      {caseLabel(open.case_id)}
                    </button>
                  ) : (
                    'Not in a case yet'
                  )}
                </dd>
              </div>
            </dl>
            {open.title && open.description && <p className="ov-pop-desc">{open.description}</p>}
            <EvidenceBody item={open} />
            <FindingDetails findingId={open.finding_id} />
            <div className="flex items-center gap-2 flex-wrap">
              {canNoise && (
                <>
                  {!marked && <CauseSelect value={cause} onSelect={setCause} />}
                  <button type="button" className="btn ghost" onClick={markNoise} disabled={marking}>
                    {marked ? 'Undo' : 'Mark as noise'}
                  </button>
                  <button type="button" className="btn ghost icon" aria-label={NOISE_INFO} title={NOISE_INFO}>
                    <Icon name="info" size={14} />
                  </button>
                </>
              )}
              {canTriage && <button type="button" className="btn ghost" onClick={launch}>Send to triage</button>}
              {open.case_id && (
                <button type="button" className="btn ghost" onClick={() => openCaseFromPopup(open.case_id!)}>
                  Open case
                </button>
              )}
              {open.case_id && canExport && canReadJira && (
                <span title={jira.gap ?? undefined}>
                  <button type="button" className="btn ghost" onClick={createTicket} disabled={jira.gap !== null}>Create ticket</button>
                </span>
              )}
              <span title="Coming in a later release">
                <button type="button" className="btn ghost" disabled>ServiceNow</button>
              </span>
            </div>
            {launchNote && (
              <p>{opens('/triage') ? <Link to={withRange('/triage', range)}>{launchNote}</Link> : launchNote}</p>
            )}
            {open.case_id && canExport && !canReadJira && <p>Creating a Jira ticket also needs access to read integration settings.</p>}
            {ticketNote && <p>{ticketNote}</p>}
            {actionError && <p role="alert">{actionError}</p>}
            {open.source_link && (
              <div className="ov-pop-f">
                <a href={open.source_link}>Open in {sourceLabel} ↗</a>
              </div>
            )}
          </>
        )}
      </Popup>
    </div>
  )
}
