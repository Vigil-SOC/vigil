import { Link } from 'react-router-dom'
import { InfoTip } from '../../shared/InfoTip'
import { UtcTime } from '../../shared/UtcTime'
import type { OverviewOpenNow, OverviewPayload } from '../../services/api'

const EVERY = 'teams=all'
const NEEDS_HREF = `/cases?needs_you=1&${EVERY}`
const WORKING_HREF = `/cases?working=1&${EVERY}`
const IDLE_HREF = `/cases?idle=1&${EVERY}`

const LINE_INFO = {
  source: 'Home’s Needs you count, and Cases’ Still working and Idle counts, with no range or team filter.',
  calculation:
    'Needs you is what waits on a person, counted by case, the same number as Home. Each case counts once, under its most urgent item: Alarm, then To approve or answer, then Not settled, then Held dismissal. Working is a case an agent is on. Idle is a case that no agent is on and that isn’t in Needs you, including one a person has taken. An upheld alarm whose response is waiting for approval counts under To approve or answer, not Alarm. A held alarm stays under Alarm even when it also has proposed actions waiting.',
  limit: 'The range control does not change these numbers. Needs you can count things the Cases list cannot show: anything waiting with no case, a case you cannot read, and a pending request on a closed case.',
}

const fmt = (n: number) => n.toLocaleString('en-US')

function Count({
  href,
  label,
  value,
  error,
  denied,
  pulse,
  added,
}: {
  href: string
  label: string
  value: number | null
  error: boolean
  denied: boolean
  pulse?: boolean
  added?: number | null
}) {
  if (denied) return null
  return (
    <span className="ov-now-nwrap">
      {error || value === null ? (
        <span className="ov-now-n">{label} couldn’t be loaded</span>
      ) : (
        <Link to={href} className={`ov-now-n${label === 'Needs you' ? ' needs' : ''}${pulse ? ' pulse' : ''}`}>
          <b>{fmt(value)}</b> {label}
        </Link>
      )}
      {added != null && added > 0 && <span className="ov-now-added">{fmt(added)} added</span>}
    </span>
  )
}

function Breakdown({ line }: { line: OverviewOpenNow }) {
  const n = line.needs_you
  if (!n || n.alarm === null) return null
  const parts = [
    n.alarm ? `${fmt(n.alarm)} Alarm` : null,
    n.approve ? `${fmt(n.approve)} To approve or answer` : null,
    n.not_settled ? `${fmt(n.not_settled)} Not settled` : null,
    n.held_dismissal ? `${fmt(n.held_dismissal)} Held dismissal` : null,
    n.unreadable ? `${fmt(n.unreadable)} you can’t read` : null,
  ].filter(Boolean)
  if (!parts.length && !n.list_cannot_show) return null
  return (
    <span className="ov-now-break">
      {parts.join(' · ')}
      {n.list_cannot_show > 0 && (
        <>
          {parts.length ? ' · ' : ''}
          Cases can’t show {fmt(n.list_cannot_show)}
        </>
      )}
    </span>
  )
}

function When({
  label,
  at,
  empty,
  error,
  denied,
}: {
  label: string
  at: string | null
  empty: string
  error: boolean
  denied: boolean
}) {
  if (denied) return null
  return (
    <span className="ov-now-when">
      {label}{' '}
      {error ? 'couldn’t be loaded' : at ? <UtcTime at={at} utc /> : empty}
    </span>
  )
}

export function showOpenNow(data: OverviewPayload): boolean {
  const line = data.open_now
  if (!line) return false
  if (!data.empty) return true
  return (line.needs_you?.count ?? 0) > 0
}

export default function OpenNow({
  data,
  paused,
  wall,
  added,
  pulse,
}: {
  data: OverviewPayload
  paused: boolean
  wall: boolean
  added: number | null
  pulse: boolean
}) {
  const line = data.open_now
  if (!line || !showOpenNow(data)) return null
  const named = wall
    ? [
        line.needs_you_denied ? 'ai_decisions.read' : null,
        line.cases_denied ? 'cases.read' : null,
        line.last_alert_denied ? 'findings.read' : null,
        line.last_run_denied ? 'automation.read' : null,
      ].filter((one): one is string => one !== null)
    : []
  return (
    <section className="ov-now" aria-label="Open now">
      <div className="ov-now-h">
        <h2>Open now</h2>
        <InfoTip align="start" label="About open now" {...LINE_INFO} />
        {paused && <span className="ov-now-paused">Paused</span>}
      </div>
      <div className="ov-now-row">
        <Count
          href={NEEDS_HREF}
          label="Needs you"
          value={line.needs_you?.count ?? null}
          error={line.needs_you_error}
          denied={!!line.needs_you_denied}
          pulse={pulse}
          added={paused ? null : added}
        />
        <Count
          href={WORKING_HREF}
          label="Working"
          value={line.working}
          error={line.cases_error}
          denied={!!line.cases_denied}
        />
        <Count
          href={IDLE_HREF}
          label="Idle"
          value={line.idle}
          error={line.cases_error}
          denied={!!line.cases_denied}
        />
      </div>
      {!line.needs_you_denied && !line.needs_you_error && line.needs_you && <Breakdown line={line} />}
      <div className="ov-now-row ov-now-times">
        <When
          label="Last alert"
          at={line.last_alert_at}
          empty="No alerts yet"
          error={line.last_alert_error}
          denied={!!line.last_alert_denied}
        />
        <When
          label="Last run ended"
          at={line.last_run_ended_at}
          empty="No run has finished yet"
          error={line.last_run_error}
          denied={!!line.last_run_denied}
        />
        {!line.cases_denied && !line.restricted_error && (line.restricted_not_counted ?? 0) > 0 && (
          <span className="ov-now-when">{fmt(line.restricted_not_counted!)} restricted not counted</span>
        )}
        {!line.cases_denied && line.restricted_error && (
          <span className="ov-now-when">Restricted cases couldn’t be loaded</span>
        )}
      </div>
      {named.length > 0 && (
        <p className="ov-now-miss">Not shown: your role lacks {named.join(' and ')}.</p>
      )}
      <div className="ov-now-live" aria-live="polite">
        {pulse && line.needs_you ? `Needs you is now ${fmt(line.needs_you.count)}` : ''}
      </div>
    </section>
  )
}
