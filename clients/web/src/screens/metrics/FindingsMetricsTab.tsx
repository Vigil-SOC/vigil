import { useMemo } from 'react'
import { EmptyState } from '../../shared/ui'
import { Heatmap, Hbars, Pie, Trend } from '../../shared/charts'
import SourceChip from '../../shared/SourceChip'
import { techniqueName } from '../../data/mitre'
import { useSourceProfile } from '../../contexts/SourceProfileProvider'
import type { AnalyticsPayload, SourceCapabilities } from '../../services/api'
import { ChartCard, Kpi, KpiRow, Legend, MetricsRangeBar, NoData } from './metricsKit'
import { bucketLabels, changeNote, count, parseServerTime, pct, rangeWindow, type RangeChoice } from './metricsFormat'
import { useAnalytics } from './useAnalytics'

const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Informational', 'Unknown']
const SEVERITY_COLOR: Record<string, string> = {
  Critical: 'var(--crit)',
  High: 'var(--high)',
  Medium: 'var(--med)',
  Low: 'var(--sev-low)',
  Informational: 'var(--tx-faint)',
  Unknown: 'var(--tx-faint)',
}
const severityRank = (name: string) => {
  const i = SEVERITY_ORDER.indexOf(name)
  return i === -1 ? SEVERITY_ORDER.length : i
}
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
const HOURS = Array.from({ length: 24 }, (_, h) => String(h).padStart(2, '0'))
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/
const looksLikeIp = (value: string) => IPV4.test(value) || (value.includes(':') && /^[0-9a-f:]+$/i.test(value))

/** Which entities the top-entities card lists, by what the sources send. */
function entityView(caps: SourceCapabilities): { title: string; keep: (entity: string) => boolean; noun: string } {
  if (caps.ip_entities && !caps.host_entities && !caps.user_entities) {
    return { title: 'Top IP addresses', keep: looksLikeIp, noun: 'IP address' }
  }
  if (caps.host_entities && !caps.ip_entities) {
    return { title: 'Top hosts', keep: (entity) => !looksLikeIp(entity), noun: 'Host' }
  }
  return { title: 'Top entities', keep: () => true, noun: 'Entity' }
}

/** Metrics › Findings: GET /analytics for the chosen window. */
export default function FindingsMetricsTab({ choice, onChoice }: { choice: RangeChoice; onChoice: (next: RangeChoice) => void }) {
  const { window, invalid } = rangeWindow(choice)
  const { data, phase, error, reload } = useAnalytics(window, !!invalid)
  const { capabilities } = useSourceProfile()

  return (
    <>
      <MetricsRangeBar value={choice} onChange={onChoice} onRefresh={reload} />
      {invalid ? null : phase === 'loading' && !data ? (
        <EmptyState loading icon="bars" title="Loading findings metrics…" />
      ) : phase === 'error' ? (
        <EmptyState error icon="alert" title="Couldn’t load findings metrics" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} />
      ) : data && data.metrics.totalFindings > 0 ? (
        <FindingsBody data={data} caps={capabilities} stale={phase === 'loading'} />
      ) : data ? (
        <EmptyState icon="bars" title="No findings in this window" body="Choose a longer range, or connect a source on Settings › Data." />
      ) : null}
    </>
  )
}

function FindingsBody({ data, caps, stale }: { data: AnalyticsPayload; caps: SourceCapabilities; stale: boolean }) {
  const hourly = useMemo(() => {
    const start = parseServerTime(data.window_start)
    const end = parseServerTime(data.window_end)
    return !!start && !!end && end.getTime() - start.getTime() <= 48 * 3_600_000
  }, [data.window_start, data.window_end])

  const series = data.timeSeriesData
  const labels = bucketLabels(series.map((p) => p.timestamp), hourly)
  const alerts = series.reduce((sum, p) => sum + p.alerts, 0)

  const severity = [...data.severityDistribution].sort((a, b) => severityRank(a.name) - severityRank(b.name))
  const severityTotal = severity.reduce((sum, s) => sum + s.value, 0)

  const sources = data.topSources
  const sourceMax = Math.max(1, ...sources.map((s) => s.count))

  const heat = useMemo(() => {
    const grid = DAYS.map(() => HOURS.map(() => 0))
    for (const cell of data.attackHeatmap) {
      if (grid[cell.dayNum] && cell.hour >= 0 && cell.hour < 24) grid[cell.dayNum][cell.hour] = cell.count
    }
    return grid
  }, [data.attackHeatmap])
  const heatTotal = heat.flat().reduce((a, b) => a + b, 0)

  const mitre = data.mitreTechniques
  const showMitre = caps.mitre_techniques || mitre.length > 0
  const mitreMax = Math.max(1, ...mitre.map((t) => t.count))

  const view = entityView(caps)
  const entities = data.affectedEntities.filter((e) => view.keep(e.entity))
  const entityMax = Math.max(1, ...entities.map((e) => e.riskScore))

  const findingsChange = changeNote(data.metrics.findingsChange)
  const casesChange = changeNote(data.metrics.casesChange)

  return (
    <div className={stale ? 'metrics-stale' : undefined} aria-busy={stale}>
      <KpiRow>
        <Kpi label="Findings" note={findingsChange ?? 'created in the window'}>{count(data.metrics.totalFindings)}</Kpi>
        <Kpi label="High & critical" note={`${pct(data.metrics.totalFindings ? alerts / data.metrics.totalFindings : null)} of findings`} tone="var(--high)">{count(alerts)}</Kpi>
        <Kpi label="Sources" note={sources.length === 1 ? 'one source sent findings' : 'sent findings in the window'}>{count(sources.length)}</Kpi>
        <Kpi label="Cases opened" note={casesChange ?? (data.metrics.restrictedNotCounted ? `${count(data.metrics.restrictedNotCounted)} restricted not counted` : 'created in the window')}>{count(data.metrics.totalCases)}</Kpi>
      </KpiRow>

      <div className="metrics-grid">
        <ChartCard
          wide
          title="Findings over time"
          legend={<Legend items={[['Findings', 'var(--accent)'], ['High & critical', 'var(--high)']]} />}
          numbers={{
            columns: ['bucket_start_utc', 'findings', 'high_and_critical', 'cases'],
            rows: series.map((p) => [parseServerTime(p.timestamp)?.toISOString() ?? p.timestamp, p.findings, p.alerts, p.cases]),
          }}
        >
          {series.length ? (
            <Trend
              seriesA={series.map((p) => p.findings)}
              seriesB={series.map((p) => p.alerts)}
              labels={labels.axis}
              pointLabels={labels.full}
              names={['Findings', 'High & critical']}
              colors={['var(--accent)', 'var(--high)']}
            />
          ) : <NoData>No findings in this window.</NoData>}
        </ChartCard>

        <ChartCard
          title="Severity"
          numbers={{ columns: ['severity', 'findings', 'share'], rows: severity.map((s) => [s.name, s.value, severityTotal ? s.value / severityTotal : null]) }}
        >
          {severityTotal ? (
            <div className="donut-wrap">
              <Pie size={160} segs={severity.map((s) => ({ v: s.value / severityTotal, color: SEVERITY_COLOR[s.name] ?? 'var(--tx-faint)', label: s.name }))} />
              <div className="legend">
                {severity.map((s) => (
                  <div className="li" key={s.name}>
                    <span className="sw" style={{ background: SEVERITY_COLOR[s.name] ?? 'var(--tx-faint)' }} />
                    <span>{s.name}</span>
                    <span className="v">{count(s.value)}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : <NoData>No severities recorded.</NoData>}
        </ChartCard>

        <ChartCard
          title={sources.length === 1 ? 'Source' : 'Top sources'}
          numbers={{ columns: ['data_source', 'findings'], rows: sources.map((s) => [s.name, s.count]) }}
        >
          {sources.length === 1 ? (
            // one source: a bar of one says nothing a sentence doesn't
            <div className="metrics-single-source">
              <SourceChip source={sources[0].name} />
              <span>sent all <b>{count(sources[0].count)}</b> findings in this window.</span>
            </div>
          ) : sources.length ? (
            <Hbars items={sources.map((s) => ({ label: s.name, val: count(s.count), pct: (s.count / sourceMax) * 100 }))} />
          ) : <NoData>No sources in this window.</NoData>}
        </ChartCard>

        <ChartCard
          wide
          title="When findings happen"
          hint="Weekday × hour of the event, UTC"
          numbers={{
            columns: ['weekday', ...HOURS.map((h) => `${h}:00`)],
            rows: heat.map((row, d) => [DAYS[d], ...row]),
          }}
        >
          {heatTotal ? (
            <Heatmap
              rowLabels={DAYS}
              colLabels={HOURS}
              values={heat}
              label={`Findings by weekday and hour, UTC. Busiest cell ${count(Math.max(...heat.flat()))}.`}
              cellTitle={(r, c, v) => `${DAYS[r]} ${HOURS[c]}:00 UTC: ${count(v)} finding${v === 1 ? '' : 's'}`}
            />
          ) : <NoData>No finding in this window carries an event time.</NoData>}
        </ChartCard>

        {showMitre && (
          <ChartCard
            title="ATT&CK techniques"
            numbers={{ columns: ['technique_id', 'technique', 'tactic', 'findings'], rows: mitre.map((t) => [t.techniqueId, t.techniqueName || techniqueName(t.techniqueId), t.tactic, t.count]) }}
          >
            {mitre.length ? (
              <Hbars
                items={mitre.map((t) => ({
                  label: `${t.techniqueId} · ${t.techniqueName || techniqueName(t.techniqueId)}`,
                  val: count(t.count),
                  pct: (t.count / mitreMax) * 100,
                }))}
              />
            ) : <NoData>No technique mapped in this window.</NoData>}
          </ChartCard>
        )}

        <ChartCard
          title={view.title}
          hint="by severity-weighted risk"
          numbers={{
            columns: [view.noun.toLowerCase().replace(/ /g, '_'), 'findings', 'critical', 'high', 'medium', 'low', 'risk_score'],
            rows: entities.map((e) => [e.entity, e.count, e.critical, e.high, e.medium, e.low, e.riskScore]),
          }}
        >
          {entities.length ? (
            <Hbars
              items={entities.slice(0, 10).map((e) => ({
                label: e.entity,
                val: `${count(e.count)} · risk ${count(e.riskScore)}`,
                pct: (e.riskScore / entityMax) * 100,
                cls: e.critical ? 'c-crit' : e.high ? 'c-high' : '',
              }))}
            />
          ) : <NoData>No {view.noun.toLowerCase()} named in this window.</NoData>}
        </ChartCard>
      </div>
    </div>
  )
}
