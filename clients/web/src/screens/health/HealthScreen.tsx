import { useEffect, useState, type ReactNode } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { configApi, consoleApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { Icon } from '../../shared/icons'
import { EmptyState } from '../../shared/ui'
import { Link, useSearchParams } from 'react-router-dom'
import './runHealth.css'
import type { ConsoleScreenProps } from '../../shared/types'
import {
  PROBE_OUTCOMES, PROBE_TALLY_DAYS, RUNS_PER_WORKFLOW, RUN_STATUSES, usePendingApprovals, useProbeScores, useRunOutcomes,
  type ProbeOutcome, type ProbeScores, type ProbeSummary, type RunKindOutcomes, type RunStatus,
} from './useHealth'

const STATUS_COLOR: Record<RunStatus, string> = {
  completed: 'var(--ok)',
  failed: 'var(--crit)',
  rejected: 'var(--tx-2)',
  cancelled: 'var(--tx-faint)',
  running: 'var(--accent)',
  paused: 'var(--high)',
  other: 'var(--med)',
}

// a probe that missed or went silent is the problem this card exists to show
const PROBE_COLOR: Record<ProbeOutcome, string> = {
  hit: 'var(--ok)',
  miss: 'var(--crit)',
  silent: 'var(--high)',
}

const fmtSeconds = (s: number | null) => (s == null ? '—' : s < 60 ? `${Math.round(s)}s` : s < 3600 ? `${(s / 60).toFixed(1)}m` : `${(s / 3600).toFixed(1)}h`)

/** Approvals waiting, recent run outcomes, and known-answer probe scores —
 *  the facts the Grafana sibling shows, read from the JSON routes the console
 *  already uses. Allocation drift is deliberately absent until it is real. */
export default function HealthScreen({ go }: ConsoleScreenProps) {
  const [refresh, setRefresh] = useState(0)
  const approvals = usePendingApprovals()
  const runs = useRunOutcomes()
  const probes = useProbeScores()

  return (
    <>
      <div className="flex items-center gap-3 flex-wrap px-[22px] py-[13px] border-b border-line">
        <div className="flex-1" />
        <button
          className="btn ghost icon"
          title="Refresh"
          aria-label="Refresh"
          onClick={() => { setRefresh(n => n + 1); approvals.reload(); runs.reload(); probes.reload() }}
        >
          <Icon name="refresh" />
        </button>
      </div>

      <div className="px-[22px] pt-5 pb-3">
        <ReleaseCard key={refresh} />
      </div>

      <div className="px-[22px] pb-3">
        <Card title="Approvals waiting" note="runs parked on a person">
          {approvals.phase === 'loading' && <EmptyState loading compact icon="clock" title="Loading approvals…" />}
          {approvals.phase === 'refused' && <EmptyState compact icon="info" title="Approvals are not shown" body="Your role can’t read approvals." />}
          {approvals.phase === 'error' && <EmptyState error compact icon="alert" title="Couldn’t load approvals" body={approvals.error} primary={{ label: 'Retry', onClick: approvals.reload, icon: 'refresh' }} />}
          {/* the hook keeps the last good count through a failed poll; say so */}
          {approvals.phase === 'ready' && approvals.error && (
            <p className="text-xs text-high mb-2" role="status">Last refresh failed — showing the previous count.</p>
          )}
          {approvals.phase === 'ready' && (
            approvals.actions.length === 0 ? (
              <EmptyState compact icon="check" title="Nothing waiting" body="No workflow run is parked on an approval." />
            ) : (
              <div className="flex flex-col gap-3">
                <div className="flex items-baseline gap-2.5">
                  <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1] text-high">{approvals.actions.length}</span>
                  <span className="text-xs text-tx-faint">pending</span>
                </div>
                <button className="btn primary self-start" onClick={() => go('home')}>
                  <Icon name="brain" /> Review on Home
                </button>
              </div>
            )
          )}
        </Card>
      </div>

      <div className="px-[22px] pb-6">
        <Card title="Recent workflow runs by kind" note={`Up to ${RUNS_PER_WORKFLOW} recent runs per workflow`}>
          {runs.phase === 'loading' && <EmptyState loading compact icon="flow" title="Loading runs…" />}
          {runs.phase === 'refused' && <EmptyState compact icon="info" title="Runs are not shown" body="Your role can’t read workflow runs." />}
          {runs.phase === 'error' && <EmptyState error compact icon="alert" title="Couldn’t load runs" body={runs.error} primary={{ label: 'Retry', onClick: runs.reload, icon: 'refresh' }} />}
          {runs.phase === 'ready' && runs.unread.length > 0 && (
            <p className="text-xs text-high mb-3" role="status">
              Runs for {runs.unread.join(', ')} couldn’t be read and are missing from these counts.
            </p>
          )}
          {runs.phase === 'ready' && (
            runs.rows.every((r) => r.total === 0) ? (
              <EmptyState compact icon="flow" title="No runs yet" body="Outcomes by kind appear once a workflow has run." />
            ) : (
              <RunsBody rows={runs.rows.filter((r) => r.total > 0)} />
            )
          )}
        </Card>
      </div>

      <div className="px-[22px] pb-6">
        <Card title="Known-answer probes" note="synthetic findings the daemon triages daily and grades against a known answer">
          {probes.phase === 'loading' && <EmptyState loading compact icon="shield" title="Loading probes…" />}
          {probes.phase === 'refused' && <EmptyState compact icon="info" title="Probes are not shown" body="Your role can’t read findings." />}
          {probes.phase === 'error' && <EmptyState error compact icon="alert" title="Couldn’t load probes" body={probes.error} primary={{ label: 'Retry', onClick: probes.reload, icon: 'refresh' }} />}
          {probes.phase === 'ready' && (
            probes.probes.length === 0 ? (
              <EmptyState compact icon="shield" title="No probes have run yet" body="The daemon’s hourly probe_sweep injects three probes a day and scores each an hour later; results appear here once it has run." />
            ) : (
              <ProbesBody data={probes} />
            )
          )}
        </Card>
      </div>
    </>
  )
}

function ReleaseCard() {
  const { can, refreshUser } = useAuth()
  const canCheck = can('post /api/config/release-check')
  // a check refused for a missing permission: say so; the re-read takes the button away
  const [running, setRunning] = useState('Loading…')
  const [result, setResult] = useState<Schema<'ReleaseCheck'> | string>('Not checked')
  const [lost, setLost] = useState(false)
  const checking = result === 'Checking…'
  const target = typeof result !== 'string' && result.upgrade_available ? result.latest_version : null

  useEffect(() => {
    const controller = new AbortController()
    consoleApi.getHealth(controller.signal)
      .then(({ data }) => setRunning(data.version || 'Unknown'))
      .catch(() => setRunning('Unavailable'))
    return () => controller.abort()
  }, [])

  async function check() {
    setResult('Checking…')
    try {
      const { data } = await configApi.checkForUpdates()
      setResult(data)
    } catch (e) {
      if (refusalOf(e) === 'permission') { void refreshUser(); setLost(true); setResult('Not checked') }
      else setResult('Unavailable. Try again later.')
    }
  }

  return (
    <Card title="Vigil release" note="Stable releases">
      <div className="flex flex-col items-start gap-3 text-sm">
        <div className="flex flex-wrap gap-4" aria-live="polite">
          <span>Running — {running}</span>
          {canCheck && <span>Latest stable — {typeof result === 'string' ? result : (
            <a className="text-[var(--ac)] underline-offset-2 hover:underline" href={`https://github.com/Vigil-SOC/vigil/releases/tag/${result.latest_version}`} target="_blank" rel="noreferrer">
              {result.latest_version}
            </a>
          )}</span>}
          {typeof result !== 'string' && (
            <strong>{result.upgrade_available === null ? 'Cannot compare this build' : result.upgrade_available ? 'Upgrade available' : 'No upgrade available'}</strong>
          )}
          {target && (
            <a className="text-[var(--ac)] underline-offset-2 hover:underline" href={`https://github.com/Vigil-SOC/vigil/blob/${target}/docs/upgrading.md`} target="_blank" rel="noreferrer">Upgrade guide</a>
          )}
        </div>
        {canCheck && (
          <div className="flex flex-wrap items-center gap-3">
            <button className="btn" disabled={checking} onClick={check}>Check for updates</button>
            <span className="text-xs text-tx-3">The Vigil server will contact GitHub when you check.</span>
          </div>
        )}
        {lost && <p className="text-xs text-high" role="alert">Your role can no longer check for updates.</p>}
        {!canCheck && !lost && <p className="text-xs text-tx-3">Checking for updates needs access to change platform settings.</p>}
      </div>
    </Card>
  )
}

function ProbesBody({ data }: { data: ProbeScores }) {
  return (
    <>
      <div className="grid grid-cols-3 gap-3 mb-4">
        {PROBE_OUTCOMES.map((o) => (
          <Kpi key={o} label={`${o} · last ${PROBE_TALLY_DAYS}d`} value={String(data.tally[o])} color={data.tally[o] > 0 ? PROBE_COLOR[o] : undefined} />
        ))}
      </div>
      <div className="table-wrap">
        <table className="tbl">
          <thead>
            <tr><th>Probe</th><th>Outcome</th><th>Verdict</th><th>Expected</th><th>Time to verdict</th></tr>
          </thead>
          <tbody>
            {data.probes.map((p) => <ProbeRow key={p.name} probe={p} />)}
          </tbody>
        </table>
      </div>
    </>
  )
}

function ProbeRow({ probe }: { probe: ProbeSummary }) {
  const { latest, expected } = probe
  const verdict = latest?.verdict
  return (
    <tr>
      <td className="font-mono text-xs">{probe.name}</td>
      <td>
        {probe.awaiting ? (
          <>
            <span className="chip" style={{ color: 'var(--tx-faint)' }}>awaiting score</span>
            {latest && <span className="muted text-xs ml-2">previous: <span style={{ color: PROBE_COLOR[latest.outcome] }}>{latest.outcome}</span></span>}
          </>
        ) : latest && (
          <span className="chip" style={{ color: PROBE_COLOR[latest.outcome] }}>{latest.outcome}</span>
        )}
      </td>
      <td>
        {!latest ? <span className="muted">—</span> : !verdict ? <span className="muted">no triage</span> : (
          <>
            <VerdictPart value={verdict.severity} allowed={expected.severity} /> · <VerdictPart value={verdict.recommended_action} allowed={expected.recommended_action} />
            {verdict.confidence != null && <span className="muted text-xs ml-2">conf {verdict.confidence}</span>}
          </>
        )}
      </td>
      <td className="muted">{expected.severity.join(' | ')} · {expected.recommended_action.join(' | ')}</td>
      <td className="muted">{latest ? fmtSeconds(latest.time_to_verdict_s) : '—'}</td>
    </tr>
  )
}

/** One half of the verdict, red when it falls outside the expected answer. */
function VerdictPart({ value, allowed }: { value?: string | null; allowed: string[] }) {
  if (!value) return <span className="muted">—</span>
  return <span style={{ color: allowed.includes(value) ? 'var(--ok)' : 'var(--crit)' }}>{value}</span>
}

function RunsBody({ rows }: { rows: RunKindOutcomes[] }) {
  const [params, setParams] = useSearchParams()
  const selected = params.get('failedKind')
  const toggle = (kind: string) => {
    const next = new URLSearchParams(params)
    if (selected === kind) next.delete('failedKind')
    else next.set('failedKind', kind)
    setParams(next, { replace: true })
  }
  const total = rows.reduce((sum, row) => sum + row.total, 0)
  return (
    <>
      <div className="run-health-totals">
        <strong>{total.toLocaleString()} {total === 1 ? 'run' : 'runs'}</strong>
        {RUN_STATUSES.map((status) => {
          const count = rows.reduce((sum, row) => sum + row.byStatus[status], 0)
          return count > 0 && <span key={status}><i style={{ background: STATUS_COLOR[status] }} />{count} {status}</span>
        })}
      </div>
      {rows.map(({ runKind, total, workflows, byStatus, failures }) => {
        const open = selected === runKind
        const label = runKind.replace(/_/g, ' ')
        const statuses = RUN_STATUSES.filter((s) => byStatus[s] > 0)
        return (
          <div key={runKind} className="run-health-row">
            <div className="run-health-kind">
              <strong>{label}</strong>
              <small>{total} {total === 1 ? 'run' : 'runs'} · {workflows} {workflows === 1 ? 'workflow' : 'workflows'}</small>
            </div>
            <div className="run-health-outcomes">
              <div className="run-health-bar" aria-hidden="true">
                {statuses.map((s) => <i key={s} style={{ flex: byStatus[s], background: STATUS_COLOR[s] }} />)}
              </div>
              <div className="run-health-counts">
                {statuses.map((s) => <span key={s}>{byStatus[s]} {s}</span>)}
              </div>
            </div>
            {failures.length > 0 && (
              <button type="button" className="btn ghost" aria-label={`${open ? 'Hide' : 'Review'} failed ${label} runs`} aria-expanded={open} onClick={() => toggle(runKind)}>
                {open ? 'Hide failures' : 'Review failures'}
              </button>
            )}
            {open && failures.length > 0 && (
              <ul className="run-health-list" aria-label={`Failed ${label} runs`}>
                {failures.map(({ id, name, started }) => (
                  <li key={id}>
                    <Link to={`/workflows?run=${encodeURIComponent(id)}`} state={{ healthKind: runKind }}>
                      {name} <code>{id}</code>
                      {started != null && <time dateTime={new Date(started).toISOString()}>{new Date(started).toLocaleString()}</time>}
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )
      })}
    </>
  )
}

function Card({ title, note, children }: { title: string; note: string; children: ReactNode }) {
  return (
    <section className="card card-sq">
      <div className="card-h">
        <h3 className="text-[14.5px]">{title}</h3>
        <span className="flex-1" />
        <span className="text-xs text-tx-3">{note}</span>
      </div>
      <div className="card-b">{children}</div>
    </section>
  )
}

function Kpi({ label, value, color }: { label: string; value: string; color?: string }) {
  return (
    <div className="card card-sq p-3 flex flex-col gap-1">
      <span className="text-[11px] font-semibold tracking-[0.06em] uppercase text-tx-3">{label}</span>
      <span className="text-[22px] font-semibold tracking-[-0.02em]" style={color ? { color } : undefined}>{value}</span>
    </div>
  )
}
