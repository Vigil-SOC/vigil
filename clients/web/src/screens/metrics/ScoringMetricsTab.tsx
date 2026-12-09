import { useMemo, useState } from 'react'
import { EmptyState } from '../../shared/ui'
import { Hbars, Histogram, Trend } from '../../shared/charts'
import { useSourceProfile } from '../../contexts/SourceProfileProvider'
import { scoredSources } from '../../data/sourceCapabilities'
import type { ScoreAnalytics } from '../../services/api'
import { ChartCard, Kpi, KpiRow, Legend, MetricsRangeBar, NoData } from './metricsKit'
import { bucketLabels, count, pct, rangeWindow, type RangeChoice } from './metricsFormat'
import { useScoreAnalytics } from './useAnalytics'

const score = (v: number | null | undefined) => (typeof v === 'number' ? v.toFixed(2) : '—')

/**
 * Metrics › Scoring: anomaly scores from any source that scores its findings
 * (GET /analytics/scores). The screen offers this tab only when the source
 * profile says some source does.
 */
export default function ScoringMetricsTab({ choice, onChoice }: { choice: RangeChoice; onChoice: (next: RangeChoice) => void }) {
  const { window, invalid } = rangeWindow(choice)
  const { sources: profileSources } = useSourceProfile()
  const [source, setSource] = useState<string | null>(null)
  const { data, phase, error, reload } = useScoreAnalytics(window, source, !!invalid)

  // the profile's scoring sources, plus any this window's read names
  const options = useMemo(() => {
    const names = new Set(scoredSources(profileSources))
    for (const row of data?.sources ?? []) if (row.scored > 0) names.add(row.data_source)
    if (source) names.add(source)
    return [...names].sort()
  }, [profileSources, data, source])

  return (
    <>
      <MetricsRangeBar value={choice} onChange={onChoice} onRefresh={reload}>
        {options.length > 1 && (
          <label className="metrics-source">
            <span>Source</span>
            <select className="field-input" value={source ?? ''} onChange={(e) => setSource(e.target.value || null)}>
              <option value="">All scoring sources</option>
              {options.map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
          </label>
        )}
      </MetricsRangeBar>
      {invalid ? null : phase === 'loading' && !data ? (
        <EmptyState loading icon="chart" title="Loading score metrics…" />
      ) : phase === 'error' ? (
        <EmptyState error icon="alert" title="Couldn’t load score metrics" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} />
      ) : data && data.scored > 0 ? (
        <ScoringBody data={data} stale={phase === 'loading'} />
      ) : data ? (
        <EmptyState
          icon="chart"
          title="No scored findings in this window"
          body={data.total > 0
            ? `${count(data.total)} findings arrived, and no source scored them. Choose a longer range or another source.`
            : 'Choose a longer range.'}
        />
      ) : null}
    </>
  )
}

function ScoringBody({ data, stale }: { data: ScoreAnalytics; stale: boolean }) {
  const points = data.drift.points
  const labels = bucketLabels(points.map((p) => p.bucket), data.drift.unit === 'hour')
  const edges = ['0', ...data.histogram.map((b) => b.upper.toFixed(2).replace(/^0(?=\.)/, '').replace(/^1\.00$/, '1'))]
  const budgetMax = Math.max(...data.alert_budget.map((b) => b.share ?? 0), 0)
  const multiSource = data.sources.length > 1

  return (
    <div className={stale ? 'metrics-stale' : undefined} aria-busy={stale}>
      <KpiRow>
        <Kpi label="Findings" note={data.data_source ? `from ${data.data_source}` : 'from every source'}>{count(data.total)}</Kpi>
        <Kpi label="Scored" note="carry an anomaly score">{count(data.scored)}</Kpi>
        <Kpi label="Unscored" note="no score from their source; kept in every list">{count(data.unscored)}</Kpi>
        <Kpi label="Scored share" note="of the findings in the window">{pct(data.total ? data.scored / data.total : null)}</Kpi>
      </KpiRow>

      <div className="metrics-grid">
        <ChartCard
          wide
          title="Score distribution"
          hint="20 bins of 0.05; scored findings only"
          numbers={{
            columns: ['bin_lower', 'bin_upper', 'findings'],
            rows: data.histogram.map((b) => [b.lower, b.upper, b.count]),
          }}
        >
          <Histogram
            bins={data.histogram.map((b) => ({ label: `${b.lower.toFixed(2)}–${b.upper.toFixed(2)}`, count: b.count }))}
            axisLabels={edges}
            label={`Anomaly score histogram of ${count(data.scored)} scored findings in 20 bins from 0 to 1.`}
          />
        </ChartCard>

        <ChartCard
          wide
          title="Median and p99 score over time"
          legend={<Legend items={[['Median', 'var(--accent)'], ['p99', 'var(--high)']]} />}
          numbers={{
            columns: ['bucket_start_utc', 'scored_findings', 'median', 'p99'],
            rows: points.map((p) => [p.bucket, p.count, p.median, p.p99]),
          }}
        >
          {points.length > 1 ? (
            <Trend
              seriesA={points.map((p) => p.median ?? 0)}
              seriesB={points.map((p) => p.p99 ?? 0)}
              labels={labels.axis}
              pointLabels={labels.full}
              names={['Median', 'p99']}
              colors={['var(--accent)', 'var(--high)']}
              fmt={(v) => v.toFixed(2)}
            />
          ) : points.length === 1 ? (
            <NoData>One {data.drift.unit} of scores so far: median {score(points[0].median)}, p99 {score(points[0].p99)}.</NoData>
          ) : <NoData>No scores to plot.</NoData>}
        </ChartCard>

        <ChartCard
          title="Alert budget by threshold"
          hint="scored findings at or above"
          numbers={{
            columns: ['threshold', 'findings_at_or_above', 'share_of_scored'],
            rows: data.alert_budget.map((b) => [b.threshold, b.count, b.share]),
          }}
        >
          <div className="metrics-budget">
            <Hbars
              items={data.alert_budget
                .filter((_, i) => i % 2 === 0 || i === data.alert_budget.length - 1)
                .map((b) => ({
                  label: `≥ ${b.threshold.toFixed(2)}`,
                  val: `${count(b.count)} · ${pct(b.share)}`,
                  pct: budgetMax ? ((b.share ?? 0) / budgetMax) * 100 : 0,
                }))}
            />
            <p className="metrics-foot">Every other threshold is drawn; the numbers hold all nineteen.</p>
          </div>
        </ChartCard>

        {multiSource && (
          <ChartCard
            title="Scored share by source"
            numbers={{
              columns: ['data_source', 'findings', 'scored', 'unscored', 'scored_share'],
              rows: data.sources.map((s) => [s.data_source, s.total, s.scored, s.unscored, s.scored_share]),
            }}
          >
            <Hbars
              items={data.sources.map((s) => ({
                label: s.data_source,
                val: `${count(s.scored)} of ${count(s.total)} · ${pct(s.scored_share)}`,
                pct: (s.scored_share ?? 0) * 100,
                cls: (s.scored_share ?? 0) > 0 ? 'c-ok' : '',
              }))}
            />
          </ChartCard>
        )}
      </div>
    </div>
  )
}
