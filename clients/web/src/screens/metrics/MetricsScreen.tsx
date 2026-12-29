import { useEffect } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { Icon } from '../../shared/icons'
import { EmptyState } from '../../shared/ui'
import { TabStrip } from '../../shared/TabStrip'
import './caseMetrics.css'
import FindingsMetricsPanel from './FindingsMetricsPanel'
import { Kpi } from './metricsKit'
import { useCaseMetrics, type CaseMetricsData } from './useCaseMetrics'

type MetricsTab = 'cases' | 'findings'

const RANGES: [string, number][] = [
  ['7d', 7],
  ['30d', 30],
  ['90d', 90],
]

const PRIORITY_LABELS: [string, string][] = [
  ['critical', 'Critical'],
  ['high', 'High'],
  ['medium', 'Medium'],
  ['low', 'Low'],
]

const STATUS_COLOR: Record<string, string> = {
  open: 'var(--med)',
  new: 'var(--accent)',
  investigating: 'var(--high)',
  resolved: 'var(--ok)',
  closed: 'var(--tx-faint)',
  unknown: 'var(--tx-faint)',
}

function formatDuration(hours: number | null): string {
  if (hours === null) return '—'
  if (hours <= 0) return '0m'
  if (hours < 1 / 60) return '<1m'
  if (hours < 1) return `${Math.round(hours * 60)}m`
  if (hours < 24) return `${hours.toFixed(1)}h`
  return `${(hours / 24).toFixed(1)}d`
}

function successRate(resolved: number, assigned: number): number {
  if (!assigned) return 0
  return Math.round((resolved / assigned) * 100)
}

/** Metrics: Cases, and Findings (`?tab=findings`) for those who may read
 *  findings (GET /analytics takes findings.read). A link to a tab this person
 *  can't open lands on Cases and loses the param. */
export default function MetricsScreen() {
  const { can } = useAuth()
  const [params, setParams] = useSearchParams()
  const tabs: { id: MetricsTab; label: string }[] = [{ id: 'cases', label: 'Cases' }]
  if (can('get /api/analytics')) tabs.push({ id: 'findings', label: 'Findings' })

  const asked = params.get('tab')
  const active: MetricsTab = tabs.some((t) => t.id === asked) ? (asked as MetricsTab) : 'cases'

  useEffect(() => {
    if (asked !== null && asked !== active) {
      const next = new URLSearchParams(params)
      next.delete('tab')
      setParams(next, { replace: true })
    }
  }, [asked, active, params, setParams])

  const choose = (id: MetricsTab) => {
    const next = new URLSearchParams(params)
    if (id === 'cases') next.delete('tab')
    else next.set('tab', id)
    setParams(next, { replace: true })
  }

  return (
    <>
      {tabs.length > 1 && (
        <div className="px-[22px] border-b border-line">
          <TabStrip tabs={tabs} active={active} onChange={choose} label="Metrics" />
        </div>
      )}
      {active === 'findings' ? <FindingsMetricsPanel /> : <CaseMetricsPanel />}
    </>
  )
}

function CaseMetricsPanel() {
  const [params, setParams] = useSearchParams()
  const days = RANGES.find(([, value]) => String(value) === params.get('days'))?.[1] ?? 30
  const setDays = (value: number) => {
    const next = new URLSearchParams(params)
    next.set('days', String(value))
    setParams(next, { replace: true })
  }
  const { data, phase, error, refused, reload } = useCaseMetrics(days)

  return (
    <>
      <div className="flex items-center gap-3 flex-wrap px-[22px] py-[13px] border-b border-line">
        <span className="text-[11px] font-semibold tracking-[0.06em] uppercase text-tx-3">Time range</span>
        <div className="range-tabs" role="group" aria-label="Cases opened in the last">
          {RANGES.map(([label, val]) => (
            <button key={val} aria-pressed={val === days} className={val === days ? 'active' : ''} onClick={() => setDays(val)}>
              {label}
            </button>
          ))}
        </div>
        <div className="flex-1" />
        <Link className="btn ghost no-underline" to="/cases?team=all">View open cases · all dates</Link>
        <button className="btn ghost icon" title="Refresh" aria-label="Refresh case metrics" onClick={reload}><Icon name="refresh" /></button>
      </div>

      {phase === 'loading' && <EmptyState loading icon="bars" title="Loading case metrics…" />}
      {phase === 'error' && refused && <EmptyState icon="lock" title="Case metrics not shown" body="Your role can’t read cases." />}
      {phase === 'error' && !refused && <EmptyState error icon="alert" title="Couldn’t load case metrics" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} />}
      {phase === 'ready' && data && (data.totalCases > 0 || data.hidden > 0 ? (
        <MetricsBody data={data} />
      ) : (
        <EmptyState
          icon="bars"
          title={`No cases opened in the last ${days} days`}
          body="Try a longer time range or open the case queue to review existing work."
        />
      ))}
    </>
  )
}

function MetricsBody({ data }: { data: CaseMetricsData }) {
  const { totalCases, openCases, criticalCases, hidden, mttdHours, mttrHours, mttdByPriority, mttrByPriority, byPriority, byStatus, analysts } = data

  const maxCases = Math.max(1, ...byPriority.map((p) => p.count))
  const statusTotal = byStatus.reduce((sum, s) => sum + s.count, 0)

  return (
    <>
      <div className="case-metrics-kpis grid grid-cols-4 border-b border-line">
        <Kpi label="Total Cases" note={`across all sources${hidden > 0 ? ` · ${hidden.toLocaleString()} restricted not counted` : ''}`}>
          <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{totalCases}</span>
        </Kpi>
        <Kpi label="Open Cases" note={`${criticalCases} critical · opened in the selected range, every team`}>
          <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1] text-high">{openCases}</span>
        </Kpi>
        <Kpi label="MTTD" note="mean time to detect">
          <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{formatDuration(mttdHours)}</span>
        </Kpi>
        <Kpi label="MTTR" note="mean time to resolve">
          <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{formatDuration(mttrHours)}</span>
        </Kpi>
      </div>

      <div className="case-metrics-breakdown">
        <section className="card card-sq">
          <div className="card-h"><h3>Cases by priority</h3></div>
          <div className="card-b">
            <div className="case-priority-row case-priority-head" aria-hidden="true">
              <span>Priority</span><span>Cases</span><span>Closed</span><span>Avg. detect</span><span>Avg. resolve</span>
            </div>
            {byPriority.map(({ priority, count, closed_count }) => {
              const label = PRIORITY_LABELS.find(([key]) => key === priority)?.[1]
              return (
                <div className="case-priority-row" key={priority}>
                  {label ? <Link to={`/cases?team=all&priority=${priority}`} aria-label={`Open ${label} cases, all dates`}>{label} ↗</Link> : <span className="capitalize">{priority}</span>}
                  <span><i className="case-metric-track"><i style={{ width: `${100 * count / maxCases}%` }} /></i>{count}<small>{count === 1 ? ' case' : ' cases'}</small></span>
                  <span>{closed_count}<small> closed</small></span>
                  <span><small>Avg. detect </small>{formatDuration(mttdByPriority[priority] ?? null)}</span>
                  <span><small>Avg. resolve </small>{formatDuration(mttrByPriority[priority] ?? null)}</span>
                </div>
              )
            })}
            {!byPriority.length && <p>No cases in range.</p>}
            <p className="case-metric-note">Priority links open the current queue across all dates. A dash means no measurement.</p>
          </div>
        </section>
        <section className="card card-sq">
          <div className="card-h"><h3>Case status</h3></div>
          <div className="card-b">
            {byStatus.map(({ status, count }) => (
              <div className="case-status-row" key={status}>
                <span className="capitalize">{status}</span>
                <i className="case-metric-track"><i style={{ width: `${100 * count / Math.max(1, statusTotal)}%`, background: STATUS_COLOR[status] || 'var(--tx-faint)' }} /></i>
                <b>{count}</b>
              </div>
            ))}
            {!statusTotal && <p>No cases in range.</p>}
          </div>
        </section>
      </div>

      <div className="px-[22px] pb-6">
        <div className="card card-sq">
          <div className="card-h">
            <h3 className="text-[14.5px]">Cases by assignee</h3>
            <span className="flex-1" />
            <span className="text-xs text-tx-3">{analysts.length} {analysts.length === 1 ? 'group' : 'groups'}</span>
          </div>
          <div className="table-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Assignee</th>
                  <th>Assigned</th>
                  <th>Closed</th>
                  <th>Avg Resolution</th>
                  <th>Closed %</th>
                </tr>
              </thead>
              <tbody>
                {analysts.length === 0 && (
                  <tr><td colSpan={5}><EmptyState table compact icon="lock" title="No analyst activity in range" body="Assigned and closed cases will populate this table." /></td></tr>
                )}
                {analysts.map((a) => {
                  const rate = successRate(a.cases_resolved, a.cases_assigned)
                  return (
                    <tr key={a.analyst_id}>
                      <td>{a.analyst_name || 'Unassigned'}</td>
                      <td>{a.cases_assigned}</td>
                      <td>{a.cases_resolved}</td>
                      <td className="muted">{a.cases_resolved ? formatDuration(a.avg_resolution_time) : '—'}</td>
                      <td>
                        <span className="scorebar">
                          <span className="track"><i style={{ width: `${rate}%`, background: 'var(--ok)' }} /></span>
                          <span className="num">{rate}%</span>
                        </span>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </>
  )
}
