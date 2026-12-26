import { Fragment, useEffect, useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { getAllIntegrations } from '../../config/integrations'
import { sourceOf } from '../../config/sourceBadges'
import { CopyButton } from '../../shared/CopyButton'
import { Icon } from '../../shared/icons'
import { InfoTip } from '../../shared/InfoTip'
import { LevelBadge } from '../../shared/LevelBadge'
import { EmptyState, Select, TextInput, Toggle } from '../../shared/ui'
import { UtcTime } from '../../shared/UtcTime'
import { utcClock, utcWhen } from '../../shared/utc'
import {
  federationApi,
  type FederationSourceView,
  type IntakeCheckHour,
  type IntakeCheckReason,
  type IntakeCheckSummary,
  type IntegrationHealthSource,
} from '../../services/api'
import { healthId, healthLevel, healthPhrase, loglmRefused, loglmSeen, windowCounts } from './integrationHealth'
import { useIntegrationsState } from './IntegrationsState'
import { useAuth } from '../../contexts/AuthContext'
import { AccessNote, CHANGES_INTEGRATIONS, useWriteFailure } from './access'
import { useFederation } from './useSettings'
import type { SectionProps } from './types'

const SEVERITY_OPTIONS = [
  { value: '', label: 'Any' },
  { value: 'low', label: 'Low and up' },
  { value: 'medium', label: 'Medium and up' },
  { value: 'high', label: 'High and up' },
  { value: 'critical', label: 'Critical only' },
]

function nameOf(id: string): string {
  return getAllIntegrations().find((i) => sourceOf(i) === id)?.name ?? id
}

function formatDuration(sec: number): string {
  sec = Math.max(0, Math.floor(sec))
  if (sec < 60) return `${sec}s`
  if (sec < 3600) return `${Math.floor(sec / 60)}m`
  if (sec < 86400) return `${Math.floor(sec / 3600)}h`
  return `${Math.floor(sec / 86400)}d`
}

function formatRelative(iso: string | null): string {
  const t = iso ? new Date(iso).getTime() : NaN
  return Number.isNaN(t) ? 'never' : `${formatDuration((Date.now() - t) / 1000)} ago`
}

// Whole minutes read as "5 min"; anything else stays in seconds so a sub-minute
// interval is never rounded.
function formatEvery(sec: number): string {
  return sec % 60 === 0 ? `${sec / 60} min` : `${sec} s`
}

const UNIT_SECONDS = new Map([
  ...['s', 'sec', 'secs', 'second', 'seconds'].map((u) => [u, 1] as const),
  ...['m', 'min', 'mins', 'minute', 'minutes'].map((u) => [u, 60] as const),
  ...['h', 'hr', 'hrs', 'hour', 'hours'].map((u) => [u, 3600] as const),
])

/** "5", "5 min", "90s", "1h" to seconds; a bare number is minutes. null when unreadable. */
function parseEvery(text: string): number | null {
  const m = /^\s*(\d+(?:\.\d+)?)\s*([a-z]*)\s*$/i.exec(text)
  if (!m) return null
  const mult = UNIT_SECONDS.get(m[2].toLowerCase() || 'm')
  return mult ? Math.round(Number(m[1]) * mult) : null
}

const MIN_EVERY = 10
const MAX_EVERY = 86400

// A JSON dict a few keys deep; {} (or nothing) means the adapter has not saved a position yet.
function formatCursor(cursor: FederationSourceView['cursor']): string {
  if (!cursor || Object.keys(cursor).length === 0) return 'no cursor yet'
  const text = JSON.stringify(cursor)
  return text.length > 120 ? `${text.slice(0, 117)}…` : text
}

/** Edits as text so the user's own units survive; commits on blur or Enter. */
function EveryInput({
  seconds,
  onCommit,
  label,
  canEdit,
}: {
  seconds: number
  /** resolves true when the change was refused: what was typed stays as typed */
  onCommit: (seconds: number | null) => Promise<boolean> | void
  label: string
  canEdit: boolean
}) {
  const [draft, setDraft] = useState<string | null>(null)
  const commit = async () => {
    if (draft === null) return
    const next = parseEvery(draft)
    // a typed draft stays on screen, locked, once the access is gone; otherwise it clears as before
    if (next !== null && next === seconds) return setDraft(null)
    const kept = await onCommit(next)
    if (!kept) setDraft(null)
  }
  if (!canEdit && draft === null) return <>{formatEvery(seconds)}</>
  return (
    <TextInput
      className="!w-24"
      aria-label={label}
      disabled={!canEdit}
      value={draft ?? formatEvery(seconds)}
      onFocus={(e) => e.target.select()}
      onChange={(e) => setDraft(e.target.value)}
      onBlur={() => void commit()}
      onKeyDown={(e) => e.key === 'Enter' && e.currentTarget.blur()}
    />
  )
}

function LastPoll({
  s,
  name,
  source,
  failed,
}: {
  s: FederationSourceView
  name: string
  source?: IntegrationHealthSource
  failed: boolean
}) {
  // Off, unread, or a state that is not Good or Poor: no badge. Lag stays either way.
  const level = !s.enabled || failed || !source ? null : healthLevel(source.state)
  const every = formatEvery(s.interval_seconds)
  const phrase = !failed && !level && s.enabled && source ? healthPhrase(source) : ''
  const lag = s.lag_seconds == null
    ? 'Lag is not measured yet: no poll has succeeded.'
    : `Lag is ${formatDuration(s.lag_seconds)} since the last successful poll.`
  const counts = failed ? null : windowCounts(source?.record)
  const windowStart = source?.record?.dropped_window_start ?? null
  return (
    <span className="flex flex-col gap-0.5">
      <span className="inline-flex items-center gap-2">
        {failed ? <span className="int-neutral">Could not read</span> : <LevelBadge variant="pill" level={level} />}
        <span className={level ? undefined : 'muted'}>{formatRelative(s.last_poll_at)}</span>
        {phrase && <span className="muted">{phrase}</span>}
        <InfoTip
          label={`How ${name} collection is measured`}
          source={`${name} poll results. Cursor: ${formatCursor(s.cursor)}.`}
          calculation={`${lag} The badge reads Integration Health: Good when the source was last confirmed working, Poor when it is unhealthy or failing.`}
          limit={`Expected every ${every}. A failed poll does not reset the lag. No level shows while the source is off, or when Integration Health has no Good or Poor state for it.`}
        />
      </span>
      {counts && windowStart && (
        <span className="text-xs text-tx-3 max-w-[34ch] whitespace-normal">
          {counts}, since{' '}
          <time dateTime={windowStart} title={windowStart}>{formatRelative(windowStart)}</time>
          <InfoTip
            label={`About ${name} counts this hour`}
            source="Integration Health window counts for successful polls, from GET /api/integration-health."
            calculation="Returned is what the source handed Vigil, its unreadable records included. Stored was acknowledged, filtered was below the severity floor, dropped was unreadable or had no ID, and duplicate is the rest: IDs Vigil already had."
            limit="Resets an hour after the window starts. Failed polls add nothing. A negative duplicate count is an accounting error."
          />
        </span>
      )}
    </span>
  )
}

// The same words as docs/intake-check.md.
const REASON_WORDS: Record<IntakeCheckReason, string> = {
  auth_failed: 'the source refused Vigil’s credentials',
  rate_limited: 'the source rate-limited the check',
  listing_incomplete: 'the source’s alert list was incomplete',
  upstream_error: 'the source answered with an error',
}

const STATE_PILL = {
  verified: { level: 'good', label: 'Verified' },
  recovered: { level: 'good', label: 'Recovered' },
  missed: { level: 'poor', label: 'Missed' },
  could_not_check: { level: 'fair', label: 'Could not check' },
} as const

const HOURS_SHOWN = 24
const HOUR_MS = 3600_000
const RECHECK_MS = 24 * HOUR_MS
// An hour is first checked 15 min after it closes; checked_at is stamped as each hour
// finishes, up to the run's 15 min budget plus an ack wait after the run started.
const RUN_SLACK_MS = (15 + 15 + 5) * 60_000

/** False when an hour the last run surely checked is not verified. */
function verifiedToLatest(ic: IntakeCheckSummary): boolean {
  if (!ic.verified_through || !ic.checked_at) return false
  const latestEnd = Math.floor((new Date(ic.checked_at).getTime() - RUN_SLACK_MS) / HOUR_MS) * HOUR_MS
  return new Date(ic.verified_through).getTime() >= latestEnd
}

/** "13:00–14:00 UTC", with the day when it is not today. */
function hourRange(h: { window_start: string; window_end: string }): string {
  return `${utcWhen(h.window_start)}–${utcClock(h.window_end)} UTC`
}

const count = (n: number | null) => (n == null ? '—' : n)

/** The intake line: what the intake check verified, never the poll's health. */
function IntakeLine({ ic, name, open, onToggle }: {
  ic: IntakeCheckSummary | null | undefined
  name: string
  open: boolean
  onToggle: () => void
}) {
  if (!ic) return <span className="fed-intake-off">Intake check: not checked for this source</span>
  if (!ic.checked_at) return <span className="fed-intake-off">Intake check: not checked yet</span>
  const lu = ic.latest_unverified
  const at = ic.verified_through
  const through = at ? <>Verified through <UtcTime at={at} utc /></> : 'Nothing verified yet'
  const checked = <UtcTime at={ic.checked_at} utc />
  // pill and a short line side by side, the rest muted beneath
  let pill: { level: 'good' | 'fair' | 'poor'; label: string }
  let line: ReactNode
  let sub: ReactNode
  if (ic.overdue) {
    // the last verified time is history here, so the line is never green
    pill = { level: 'fair', label: 'Check overdue' }
    line = <>last checked {checked}</>
    // a missed hour stays on the line while the check is late
    sub = <>{through} as of then{lu?.state === 'missed' && ` · ${count(lu.missed)} missed ${hourRange(lu)}`}</>
  } else if (lu?.state === 'missed') {
    pill = { level: 'poor', label: `${count(lu.missed)} missed` }
    line = hourRange(lu)
    sub = through
  } else if (lu?.state === 'could_not_check') {
    pill = { level: 'fair', label: 'Could not check' }
    line = hourRange(lu)
    sub = <>{lu.reason ? `Because ${REASON_WORDS[lu.reason]}. ` : ''}{through}</>
  } else if (!verifiedToLatest(ic)) {
    // an older hour is missed, unchecked or absent: the newest bad one is not in the summary
    pill = { level: 'fair', label: 'Not verified' }
    line = <>checked {checked}</>
    sub = <>{through}; a later hour is missed or was not checked</>
  } else {
    pill = { level: 'good', label: 'Verified' }
    line = <>through <UtcTime at={at} utc /></>
    sub = <>Checked {checked}{lu?.state === 'recovered' && ` · ${count(lu.recovered)} recovered ${hourRange(lu)}`}</>
  }
  return (
    <button
      type="button"
      className="data-history-toggle fed-intake"
      aria-expanded={open}
      title={`${open ? 'Hide' : 'Show'} the ${name} intake check hours`}
      onClick={onToggle}
    >
      <Icon name={open ? 'chevD' : 'chevR'} size={13} />
      <span className="flex flex-col gap-0.5">
        <span className="inline-flex items-center gap-2 flex-wrap">
          <span className="text-xs text-tx-3">Intake check</span>
          <LevelBadge variant="pill" level={pill.level} label={pill.label} />
        </span>
        <span>{line}</span>
        <span className="text-xs text-tx-3">{sub}</span>
      </span>
    </button>
  )
}

function IdList({ ids, total, label }: { ids: string[]; total: number | null; label: string }) {
  if (ids.length === 0) return null
  return (
    <div className="fed-ids">
      <span className="text-xs text-tx-3">
        {label}
        {total != null && total > ids.length && ` (first ${ids.length} of ${total})`}
        <CopyButton text={ids.join('\n')} label={`${label.toLowerCase()} IDs`} />
      </span>
      <ul>{ids.map((id) => <li key={id} className="mono">{id}</li>)}</ul>
    </div>
  )
}

function IntakeHour({ h }: { h: IntakeCheckHour }) {
  const pill = STATE_PILL[h.state]
  const retryUntil = new Date(h.window_end).getTime() + RECHECK_MS
  const retrying = retryUntil > Date.now()
  const retry = retrying
    ? <>Vigil checks this hour again every hour until <UtcTime at={new Date(retryUntil).toISOString()} utc />.</>
    : 'Vigil no longer rechecks this hour: it closed more than 24 hours ago.'
  return (
    <li className="fed-hour">
      <div className="fed-hour-head">
        <span className="mono fed-hour-range">{hourRange(h)}</span>
        <LevelBadge variant="pill" level={pill.level} label={pill.label} />
        <span className="muted">
          {count(h.upstream)} listed · {count(h.stored)} stored · {count(h.filtered)} filtered ·{' '}
          {count(h.recovered)} recovered · {count(h.missed)} missed
          {h.min_severity && ` · floor ${h.min_severity}`} · checked <UtcTime at={h.checked_at} utc />
        </span>
      </div>
      {h.state === 'could_not_check' && (
        <p className="fed-hour-note">
          Could not check: {h.reason ? REASON_WORDS[h.reason] : 'no reason recorded'}. {retry}
        </p>
      )}
      {h.state === 'missed' && (
        <p className="fed-hour-note">
          Vigil has not stored these alerts. Look for them in the Falcon console’s endpoint alerts
          created {hourRange(h)}, by the composite IDs below. {retry}
        </p>
      )}
      {h.state === 'recovered' && (
        <p className="fed-hour-note">Vigil found these alerts missing and stored them.</p>
      )}
      <IdList ids={h.missed_ids ?? []} total={h.missed} label="Missed" />
      <IdList ids={h.recovered_ids ?? []} total={h.recovered} label="Recovered" />
    </li>
  )
}

/** The kept hours, newest first; read only while open. */
function IntakeDetail({ sourceId }: { sourceId: string }) {
  const [checks, setChecks] = useState<IntakeCheckHour[] | null>(null)
  const [failed, setFailed] = useState(false)
  const [all, setAll] = useState(false)
  useEffect(() => {
    let cancelled = false
    federationApi
      .intakeChecks(sourceId)
      .then((res) => !cancelled && setChecks(res.data.checks))
      .catch(() => !cancelled && setFailed(true))
    return () => {
      cancelled = true
    }
  }, [sourceId])
  if (failed) return <p className="fed-hour-note">Couldn’t read the intake check hours.</p>
  if (!checks) return <p className="fed-hour-note">Loading intake check hours…</p>
  if (checks.length === 0) return <p className="fed-hour-note">No hour has been checked yet.</p>
  const shown = all ? checks : checks.slice(0, HOURS_SHOWN)
  return (
    <div className="fed-intake-detail">
      <p className="fed-hour-note">
        Each whole UTC hour is checked 15 minutes after it closes and again every hour for 24 hours;
        hours are kept 7 days.
      </p>
      <ul className="fed-hours">{shown.map((h) => <IntakeHour key={h.window_start} h={h} />)}</ul>
      {checks.length > shown.length && (
        <button className="btn ghost" onClick={() => setAll(true)}>Show all {checks.length} hours</button>
      )}
    </div>
  )
}

const INTEGRATIONS_TO = '/settings?section=integrations'

export default function FederationSection({ notify }: SectionProps) {
  const { sources, globalEnabled, phase, error, refused, reload, setGlobal, patchSource, pollNow } =
    useFederation()
  const { health, int, loglm, setLoglm } = useIntegrationsState()
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canGlobal = can('put /api/federation/settings')
  const canPatch = can('patch /api/federation/sources/{source_id}')
  const canPoll = can('post /api/federation/sources/{source_id}/poll-now')
  const canLoglm = can('post /api/config/integrations')
  const [loglmBusy, setLoglmBusy] = useState(false)
  const [intakeOpen, setIntakeOpen] = useState<string | null>(null)
  const healthById = useMemo(() => {
    const byId = new Map<string, IntegrationHealthSource>()
    for (const source of health.sources ?? []) byId.set(source.source_id, source)
    return byId
  }, [health.sources])

  if (phase === 'loading') {
    return <div className="text-sm text-tx-3 py-16 text-center">Loading alert collection…</div>
  }
  if (phase === 'error') {
    // a refusal is the role's, not a fault: no retry
    return refused ? (
      <div className="py-16 text-center text-sm text-tx-3">{error}</div>
    ) : (
      <div className="py-16 text-center flex flex-col items-center gap-2.5">
        <span className="text-sm text-tx-3">Couldn’t load alert collection sources: {error}</span>
        <button className="btn ghost" onClick={reload}>Retry</button>
      </div>
    )
  }

  const onToggleGlobal = async () => {
    try {
      await setGlobal(!globalEnabled)
      notify('ok', `Alert collection turned ${!globalEnabled ? 'on' : 'off'}.`)
    } catch (e) {
      notify('err', writeFailure(e, 'Your role can no longer change alert collection. Nothing was changed.', 'Failed to update alert collection.').text)
    }
  }

  // true when the server refused the change for the role's access
  const onPatch = async (id: string, patch: Parameters<typeof patchSource>[1]) => {
    try {
      await patchSource(id, patch)
      return false
    } catch (e) {
      const f = writeFailure(e, `Your role can no longer change ${nameOf(id)}. Nothing was changed.`, () => `Failed to update ${nameOf(id)}.`)
      notify('err', f.text)
      return f.refused
    }
  }

  const onEvery = async (id: string, seconds: number | null) => {
    if (seconds === null || seconds < MIN_EVERY || seconds > MAX_EVERY) {
      notify('err', 'Poll every must be between 10 seconds and 24 hours, for example 5 min or 90 s.')
      return false
    }
    return onPatch(id, { interval_seconds: seconds })
  }

  const onPollNow = async (id: string) => {
    try {
      await pollNow(id)
      notify('ok', `Triggered poll for ${nameOf(id)}.`)
    } catch (e) {
      notify('err', writeFailure(e, 'Your role can no longer poll sources. Nothing was triggered.', () => `Failed to trigger poll for ${nameOf(id)}.`).text)
    }
  }

  // the same switch as LogLM's Integrations row
  const onLoglm = async (want: boolean) => {
    setLoglmBusy(true)
    try {
      await setLoglm(want)
      notify('ok', `LogLM findings ${want ? 'accepted again' : 'refused until you switch it on'}.`)
    } catch (e) {
      notify('err', writeFailure(e, 'Your role can no longer change integrations. LogLM was not switched.', () => `Could not switch LogLM ${want ? 'on' : 'off'}.`).text)
    }
    setLoglmBusy(false)
  }
  const ls = loglmSeen(loglm.status) ? loglm.status : null

  return (
    <>
      <section className="card card-sq settings-card wide fed-master">
        <div className="card-b">
          <div className="toggle-row">
            <div className="toggle-row-text">
              <span className="toggle-row-label font-semibold">
                Alert collection is {globalEnabled ? 'on' : 'off'}
              </span>
              <span className="toggle-row-hint">
                Master switch. Turning it off stops all alert collection; each source keeps its
                settings. Collected alerts go to triage like any other.
              </span>
            </div>
            {canGlobal && <Toggle checked={globalEnabled} onChange={onToggleGlobal} label="Alert collection" />}
          </div>
          {!(canGlobal && canPatch && canPoll && canLoglm) && <AccessNote>{CHANGES_INTEGRATIONS}</AccessNote>}
        </div>
      </section>

      <section className="card card-sq settings-card wide">
        <div className="card-b">
          {/* scrolls only below the full tier: a scroll box would clip the ⓘ popover */}
          <div className="fed-wrap">
            <table className="tbl fed-table">
              <thead>
                <tr>
                  <th style={{ minWidth: 'var(--col-main-min)' }}>
                    Source
                    <span className="col-low-note">Poll every, the severity floor and errors are hidden while Ask Vigil is open</span>
                  </th>
                  <th>On</th>
                  <th className="col-low">Poll every</th>
                  <th className="col-low">
                    <span>
                      Only alerts at or above{' '}
                      <InfoTip
                        label="What the severity floor keeps"
                        align="start"
                        text="Only Any keeps informational findings, and only while Alert collection is collecting that source."
                      />
                    </span>
                  </th>
                  <th>
                    <span>
                      Last poll and intake check{' '}
                      <InfoTip
                        label="What the intake check verifies"
                        source="The hourly intake check: every alert ID the source lists for each whole UTC hour, against the findings Vigil stored for that source."
                        calculation="Verified through is the end of the unbroken run of verified or recovered hours from the oldest kept hour. Vigil stores an alert it finds missing and records it as recovered; one it still cannot store is missed, by ID."
                        limit="Overdue when no check has run for 2 hours while the source is collecting. A healthy poll does not make the intake check green."
                      />
                    </span>
                  </th>
                  <th className="col-low">Errors</th>
                  <th className="col-act"><span className="sr-only">Poll now</span></th>
                </tr>
              </thead>
              <tbody>
                {sources.length === 0 && (
                  <tr>
                    <td colSpan={7}>
                      <EmptyState
                        table
                        compact
                        icon="graph"
                        title="No alert sources available"
                        body="Connect an integration such as Splunk, CrowdStrike, or Sentinel first. Sources appear here when the daemon starts."
                      />
                    </td>
                  </tr>
                )}
                {sources.map((s) => {
                  const name = nameOf(s.source_id)
                  // saved but its own switch is off: Integrations' word, not "never added"
                  const off = !s.is_configured && Boolean(int.config.integrations[healthId(s.source_id)])
                  const open = intakeOpen === s.source_id && Boolean(s.intake_check?.checked_at)
                  return (
                    <Fragment key={s.source_id}>
                    <tr className={open ? 'open' : undefined}>
                      <td>
                        <div className="flex flex-col">
                          <span className="font-semibold">{name}</span>
                          <span className="text-xs text-tx-3">
                            {s.is_configured ? s.source_id : off ? (
                              <>Switched off: <Link to={INTEGRATIONS_TO}>switch it on in Integrations</Link></>
                            ) : (
                              <>Not configured: <Link to={INTEGRATIONS_TO}>add it in Integrations</Link></>
                            )}
                          </span>
                        </div>
                      </td>
                      <td>
                        {canPatch ? (
                          <Toggle
                            checked={s.enabled}
                            disabled={!s.is_configured}
                            label={`Collect from ${name}`}
                            onChange={(v) => void onPatch(s.source_id, { enabled: v })}
                          />
                        ) : (
                          s.enabled ? 'On' : 'Off'
                        )}
                      </td>
                      <td className="col-low">
                        <EveryInput
                          seconds={s.interval_seconds}
                          label={`Poll ${name} every`}
                          canEdit={canPatch}
                          onCommit={(sec) => onEvery(s.source_id, sec)}
                        />
                      </td>
                      <td className="col-low">
                        {canPatch ? (
                          <div className="w-36">
                            <Select
                              value={s.min_severity || ''}
                              options={SEVERITY_OPTIONS}
                              onSelect={(v) => void onPatch(s.source_id, { min_severity: v || null })}
                            />
                          </div>
                        ) : (
                          SEVERITY_OPTIONS.find((o) => o.value === (s.min_severity || ''))?.label ?? s.min_severity
                        )}
                      </td>
                      <td>
                        <LastPoll s={s} name={name} source={healthById.get(healthId(s.source_id))} failed={health.failed} />
                        <IntakeLine
                          ic={s.intake_check}
                          name={name}
                          open={open}
                          onToggle={() => setIntakeOpen(open ? null : s.source_id)}
                        />
                      </td>
                      <td className="col-low">
                        {(s.consecutive_errors || 0) > 0 ? (
                          <span style={{ color: 'var(--fair)' }} title={s.last_error || ''}>
                            {s.consecutive_errors}
                          </span>
                        ) : (
                          <span className="muted">{s.last_poll_at ? 0 : '—'}</span>
                        )}
                      </td>
                      <td className="col-act" style={{ textAlign: 'right' }}>
                        {canPoll && (
                          <button
                            className="btn ghost"
                            disabled={!s.is_configured}
                            onClick={() => onPollNow(s.source_id)}
                            title={s.is_configured ? 'Trigger an immediate poll' : off ? 'Switched off: switch it on in Integrations first' : 'Not configured: add it in Integrations first'}
                          >
                            Poll now
                          </button>
                        )}
                      </td>
                    </tr>
                    {open && (
                      <tr className="fed-expand">
                        <td colSpan={7}><IntakeDetail sourceId={s.source_id} /></td>
                      </tr>
                    )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {ls && (
        <section className="card card-sq settings-card wide" aria-label="Pushed to Vigil">
          <div className="card-b">
            <div className="fed-wrap">
              <table className="tbl fed-table">
                <thead>
                  <tr>
                    <th style={{ minWidth: 'var(--col-main-min)' }}>Pushed to Vigil</th>
                    <th>On</th>
                    <th>Last received</th>
                    <th>This hour</th>
                    <th>
                      <span>
                        Refused while off{' '}
                        <InfoTip
                          label="About refused while off"
                          align="end"
                          source="The daemon's count of LogLM pushes it answered 503 because LogLM was off, since the daemon started."
                          limit="A refused push is not lost: the sender keeps its place and retries, so one batch can be counted more than once. Shows — when the daemon could not be read."
                        />
                      </span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>
                      <div className="flex flex-col">
                        <span className="font-semibold">LogLM</span>
                        <span className="text-xs text-tx-3">
                          {ls.intake_enabled ? 'Pushes findings to the daemon; Vigil does not poll it' : loglmRefused(ls)}
                        </span>
                      </div>
                    </td>
                    <td>
                      {canLoglm ? (
                        <Toggle checked={ls.intake_enabled} disabled={loglmBusy || int.phase !== 'ready'} label="Accept LogLM findings" onChange={onLoglm} />
                      ) : (
                        ls.intake_enabled ? 'On' : 'Off'
                      )}
                    </td>
                    <td>
                      {ls.receiving.last_at ? (
                        <time dateTime={ls.receiving.last_at} title={ls.receiving.last_at}>{formatRelative(ls.receiving.last_at)}</time>
                      ) : (
                        <span className="muted">never</span>
                      )}
                    </td>
                    <td>{ls.receiving.hour_count}</td>
                    <td>
                      {ls.rejected_while_off ? (
                        <span style={{ color: 'var(--fair)' }}>{ls.rejected_while_off}</span>
                      ) : (
                        <span className="muted">{ls.rejected_while_off ?? '—'}</span>
                      )}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}

      {/* mb-36: room under the last row for its ⓘ popover, so it opens without scrolling the pane */}
      <p className="text-xs text-tx-3 m-0 mb-36">
        Each source starts from now, with no historical backfill, and an alert pulled twice is counted
        once.
      </p>
    </>
  )
}
