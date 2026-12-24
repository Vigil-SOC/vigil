import { useMemo, useState } from 'react'
import { Icon } from '../../shared/icons'
import { EmptyState } from '../../shared/ui'
import { Heatmap, Hbars, Pie, Trend } from '../../shared/charts'
import SourceChip from '../../shared/SourceChip'
import { useSourceBadge } from '../../shared/useSourceBadge'
import { techniqueName } from '../../data/mitre'
import type { AnalyticsPayload, AnalyticsRange } from '../../services/api'
import { ChartCard, Kpi, NoData } from './metricsKit'
import { useAnalytics } from './useAnalytics'

const RANGES: [AnalyticsRange, string][] = [
  ['24h', '24h'],
  ['7d', '7d'],
  ['30d', '30d'],
  ['all', 'All'],
]

const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Informational', 'Unknown']
const SEVERITY_COLOR: Record<string, string> = {
  Critical: 'var(--crit)',
  High: 'var(--high)',
  Medium: 'var(--med)',
  Low: 'var(--sev-low)',
}
const severityColor = (name: string) => SEVERITY_COLOR[name] ?? 'var(--tx-faint)'
const severityRank = (name: string) => {
  const i = SEVERITY_ORDER.indexOf(name)
  return i === -1 ? SEVERITY_ORDER.length : i
}

const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
const HOURS = Array.from({ length: 24 }, (_, h) => String(h).padStart(2, '0'))

type EntityType = AnalyticsPayload['affectedEntities'][number]['type']
const ENTITY_TITLES: [EntityType, string][] = [
  ['host', 'Top hosts'],
  ['ip', 'Top IP addresses'],
  ['user', 'Top users'],
]

const count = (n: number) => n.toLocaleString('en-US')
const plural = (n: number, one: string, many = `${one}s`) => `${count(n)} ${n === 1 ? one : many}`

// the API sends naive UTC stamps
const utc = (stamp: string) => new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(stamp) ? stamp : `${stamp}Z`)
const DAY_FMT = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric' })
const MONTH_FMT = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', year: 'numeric' })
const DAY_MS = 86_400_000
const hhmm = (t: Date) => t.toISOString().slice(11, 16)
const ymd = (t: Date) => t.toISOString().slice(0, 10)

/** A bucket's exact UTC span: `Dec 9, 08:47–09:47 UTC`, across midnight
 *  `Dec 8 23:47 – Dec 9 05:47 UTC`, and full ISO dates with times from two days up. */
function bucketSpan(start: Date, end: Date): string {
  if (end.getTime() - start.getTime() >= 2 * DAY_MS) {
    return `${ymd(start)} ${hhmm(start)} to ${ymd(end)} ${hhmm(end)} UTC`
  }
  if (ymd(start) === ymd(end)) return `${DAY_FMT.format(start)}, ${hhmm(start)}–${hhmm(end)} UTC`
  return `${DAY_FMT.format(start)} ${hhmm(start)} – ${DAY_FMT.format(end)} ${hhmm(end)} UTC`
}

/** Axis labels (about seven) and each bucket's span for its tooltip. */
function bucketLabels(points: { timestamp: string; end: string }[]): { axis: string[]; full: string[] } {
  const times = points.map((p) => utc(p.timestamp))
  const window = times.length > 1 ? times[times.length - 1].getTime() - times[0].getTime() : 0
  // the axis names what changes across the window: times in a day, days in a month, months beyond
  const axis = (t: Date) => (window <= 2 * DAY_MS ? hhmm(t) : window > 120 * DAY_MS ? MONTH_FMT.format(t) : DAY_FMT.format(t))
  const full = points.map((p, i) => bucketSpan(times[i], utc(p.end)))
  const step = Math.max(1, Math.ceil(times.length / 7))
  return { axis: times.map((t, i) => (i % step === 0 ? axis(t) : '')), full }
}

function changeNote(change: number, range: AnalyticsRange): string | null {
  if (range === 'all' || !change) return null
  return `${change > 0 ? '▲' : '▼'} ${Math.abs(change)}% vs the previous ${range}`
}

/** Metrics › Findings: GET /analytics for the chosen range. */
export default function FindingsMetricsPanel() {
  const [range, setRange] = useState<AnalyticsRange>('7d')
  const { data, phase, error, refused, reload } = useAnalytics(range)

  return (
    <>
      <div className="flex items-center gap-3 flex-wrap px-[22px] py-[13px] border-b border-line">
        <span className="text-[11px] font-semibold tracking-[0.06em] uppercase text-tx-3">Time range</span>
        <div className="range-tabs">
          {RANGES.map(([val, label]) => (
            <button key={val} className={val === range ? 'active' : ''} onClick={() => setRange(val)}>
              {label}
            </button>
          ))}
        </div>
        <div className="flex-1" />
        <button className="btn ghost icon" title="Refresh" onClick={reload}><Icon name="refresh" /></button>
      </div>

      {phase === 'error' && refused ? (
        <EmptyState icon="lock" title="Findings metrics not shown" body="Your role can’t read findings." />
      ) : phase === 'error' ? (
        <EmptyState error icon="alert" title="Couldn’t load findings metrics" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} />
      ) : !data ? (
        <EmptyState loading icon="bars" title="Loading findings metrics…" />
      ) : data.metrics.totalFindings > 0 ? (
        <div style={phase === 'loading' ? { opacity: 0.6 } : undefined} aria-busy={phase === 'loading'}>
          <FindingsBody data={data} range={range} />
        </div>
      ) : (
        <div style={phase === 'loading' ? { opacity: 0.6 } : undefined} aria-busy={phase === 'loading'}>
          {data.metrics.totalCases != null && data.metrics.totalCases > 0 && (
            <div className="fm-kpis grid border-b border-line grid-cols-2">
              <Kpi label="Findings" note={changeNote(data.metrics.findingsChange, range) ?? 'created in the window'}>
                <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">0</span>
              </Kpi>
              <Kpi
                label="Cases opened"
                note={
                  changeNote(data.metrics.casesChange ?? 0, range) ??
                  (data.metrics.restrictedNotCounted
                    ? `${count(data.metrics.restrictedNotCounted)} restricted not counted`
                    : 'created in the window')
                }
              >
                <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">
                  {count(data.metrics.totalCases)}
                </span>
              </Kpi>
            </div>
          )}
          <EmptyState icon="bars" title="No findings in this window" body="Choose a longer range, or connect a source on Settings › Data." />
        </div>
      )}
    </>
  )
}

function FindingsBody({ data, range }: { data: AnalyticsPayload; range: AnalyticsRange }) {
  const badge = useSourceBadge()
  const { metrics } = data
  const total = metrics.totalFindings

  // "All" starts in 2000; drop the empty years before the first finding
  const series = useMemo(() => {
    const all = data.timeSeriesData
    if (range !== 'all') return all
    const first = all.findIndex((p) => p.findings > 0 || (p.cases ?? 0) > 0)
    return first <= 0 ? all : all.slice(Math.min(first - 1, all.length - 2))
  }, [data.timeSeriesData, range])
  const labels = bucketLabels(series)

  const severity = [...data.severityDistribution].sort((a, b) => severityRank(a.name) - severityRank(b.name))
  const severityTotal = severity.reduce((sum, s) => sum + s.value, 0)
  const highCrit = severity.filter((s) => s.name === 'Critical' || s.name === 'High').reduce((sum, s) => sum + s.value, 0)

  const sources = data.topSources
  const single = sources.length <= 1
  const sourceMax = Math.max(1, ...sources.map((s) => s.count))
  const distinct = data.distinctSources ?? sources.length

  const heat = useMemo(() => {
    const grid = DAYS.map(() => HOURS.map(() => ({ count: 0, severe: 0 })))
    for (const cell of data.attackHeatmap) {
      if (grid[cell.dayNum]?.[cell.hour]) grid[cell.dayNum][cell.hour] = { count: cell.count, severe: cell.critical + cell.high }
    }
    return grid
  }, [data.attackHeatmap])
  const heatValues = heat.map((row) => row.map((c) => c.count))
  const heatTotal = heatValues.flat().reduce((a, b) => a + b, 0)

  const tactics = useMemo(() => {
    const by = new Map<string, AnalyticsPayload['mitreTechniques']>()
    for (const t of data.mitreTechniques) by.set(t.tactic || 'Unknown', [...(by.get(t.tactic || 'Unknown') ?? []), t])
    return [...by.entries()]
      .map(([tactic, techniques]) => ({ tactic, techniques, total: techniques.reduce((s, t) => s + t.count, 0) }))
      .sort((a, b) => b.total - a.total || a.tactic.localeCompare(b.tactic))
  }, [data.mitreTechniques])
  const techniqueMax = Math.max(1, ...data.mitreTechniques.map((t) => t.count))

  const entityGroups = ENTITY_TITLES.map(([type, title]) => ({
    type,
    title,
    rows: data.affectedEntities.filter((e) => e.type === type).slice(0, 8),
  })).filter((g) => g.rows.length > 0)

  const mitreCard = (
    <ChartCard title="MITRE ATT&CK tactics" aside={<span className="text-xs text-tx-3">top {data.mitreTechniques.length} techniques</span>}>
      {tactics.length ? (
        <div className="flex flex-col gap-5">
          {tactics.map((g) => (
            <div key={g.tactic}>
              <div className="flex justify-between text-[11px] font-semibold tracking-[0.06em] uppercase text-tx-3 mb-2.5">
                <span>{g.tactic}</span>
                <span className="font-mono">{count(g.total)}</span>
              </div>
              <Hbars
                items={g.techniques.map((t) => ({
                  label: `${t.techniqueId} · ${t.techniqueName || techniqueName(t.techniqueId)}`,
                  val: count(t.count),
                  pct: (t.count / techniqueMax) * 100,
                }))}
              />
            </div>
          ))}
        </div>
      ) : <NoData>No technique mapped in this window.</NoData>}
    </ChartCard>
  )

  return (
    <>
      <div className={`fm-kpis grid border-b border-line ${metrics.totalCases == null ? 'grid-cols-3' : 'grid-cols-4'}`}>
        <Kpi label="Findings" note={changeNote(metrics.findingsChange, range) ?? 'created in the window'}>
          <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{count(total)}</span>
        </Kpi>
        <Kpi label="High & critical" note={`${Math.round((highCrit / total) * 100)}% of findings`}>
          <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1] text-high">{count(highCrit)}</span>
        </Kpi>
        {single && sources[0] ? (
          <Kpi label="Source" note="sent every finding in the window">
            <span className="pt-2"><SourceChip source={sources[0].name} /></span>
          </Kpi>
        ) : (
          <Kpi label="Sources" note={distinct > sources.length ? `top ${sources.length} shown below` : 'sent findings in the window'}>
            <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{count(distinct)}</span>
          </Kpi>
        )}
        {metrics.totalCases != null && (
          <Kpi
            label="Cases opened"
            note={changeNote(metrics.casesChange ?? 0, range) ?? (metrics.restrictedNotCounted ? `${count(metrics.restrictedNotCounted)} restricted not counted` : 'created in the window')}
          >
            <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{count(metrics.totalCases)}</span>
          </Kpi>
        )}
      </div>

      <div className="px-[22px] pt-5 pb-3">
        <div className="fm-stack grid gap-3 grid-cols-[1.6fr_1fr]">
          <ChartCard
            title="Findings over time"
            aside={
              <div className="trend-legend">
                <span className="li"><span className="ln" style={{ background: 'var(--accent)' }} />Findings</span>
                <span className="li"><span className="ln" style={{ background: 'var(--high)' }} />High &amp; critical</span>
              </div>
            }
          >
            <Trend
              seriesA={series.map((p) => p.findings)}
              seriesB={series.map((p) => p.alerts)}
              labels={labels.axis}
              pointLabels={labels.full}
              names={['Findings', 'High & critical']}
              colors={['var(--accent)', 'var(--high)']}
            />
          </ChartCard>
          <ChartCard title="Severity distribution">
            {severityTotal ? (
              <div className="donut-wrap">
                <Pie size={170} segs={severity.map((s) => ({ v: s.value / severityTotal, color: severityColor(s.name), label: s.name }))} />
                <div className="legend">
                  {severity.map((s) => (
                    <div className="li" key={s.name}>
                      <span className="sw" style={{ background: severityColor(s.name) }} />
                      <span>{s.name}</span>
                      <span className="v">{count(s.value)}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : <NoData>No severities recorded.</NoData>}
          </ChartCard>
        </div>
      </div>

      <div className="px-[22px] pb-3">
        <ChartCard
          title="Activity by day and hour"
          aside={
            <span className="text-xs text-tx-3">
              event time, UTC{heatTotal < total ? ` · ${count(heatTotal)} of ${plural(total, 'finding')} carry one` : ''}
            </span>
          }
        >
          {heatTotal ? (
            <Heatmap
              rows={DAYS}
              cols={HOURS}
              values={heatValues}
              label={`Findings by weekday and hour of the event, UTC. Busiest hour has ${plural(Math.max(...heatValues.flat()), 'finding')}.`}
              cellTitle={(r, c, v) => `${DAYS[r]} ${HOURS[c]}:00 UTC · ${plural(v, 'finding')}${heat[r][c].severe ? ` (${count(heat[r][c].severe)} high or critical)` : ''}`}
            />
          ) : <NoData>No finding in this window carries an event time.</NoData>}
        </ChartCard>
      </div>

      <div className="px-[22px] pb-3">
        {single ? (
          mitreCard
        ) : (
          <div className="fm-stack grid gap-3 grid-cols-2">
            <ChartCard
              title="Top sources"
              aside={distinct > sources.length ? <span className="text-xs text-tx-3">{sources.length} of {count(distinct)}</span> : undefined}
            >
              <Hbars
                items={sources.map((s) => ({
                  label: badge(s.name).label,
                  val: `${count(s.count)} · ${Math.round((s.count / total) * 100)}%`,
                  pct: (s.count / sourceMax) * 100,
                }))}
              />
            </ChartCard>
            {mitreCard}
          </div>
        )}
      </div>

      <div className="px-[22px] pb-6">
        {entityGroups.length ? (
          <div className="fm-stack grid gap-3" style={{ gridTemplateColumns: `repeat(${entityGroups.length}, minmax(0, 1fr))` }}>
            {entityGroups.map((g) => (
              <ChartCard key={g.type} title={g.title} aside={<span className="text-xs text-tx-3">by severity-weighted risk</span>}>
                <Hbars
                  items={g.rows.map((e) => ({
                    label: e.entity,
                    val: `${plural(e.count, 'finding')} · risk ${count(e.riskScore)}`,
                    pct: (e.riskScore / Math.max(1, g.rows[0].riskScore)) * 100,
                    cls: e.critical ? 'c-crit' : e.high ? 'c-high' : '',
                  }))}
                />
              </ChartCard>
            ))}
          </div>
        ) : (
          <ChartCard title="Top affected entities">
            <NoData>No host, IP address or user named in this window.</NoData>
          </ChartCard>
        )}
      </div>
    </>
  )
}
