import type { ReactNode } from 'react'
import { Icon } from '../../shared/icons'
import { ChartNumbersDisclosure } from '../../shared/charts'
import { RANGE_PILLS, rangeWindow, type RangeChoice } from './metricsFormat'
import './metrics.css'

/** Range pills and custom From/To days. Choosing a pill clears the days. */
export function MetricsRangeBar({
  value,
  onChange,
  onRefresh,
  children,
}: {
  value: RangeChoice
  onChange: (next: RangeChoice) => void
  onRefresh: () => void
  /** more controls (a source filter) after the range */
  children?: ReactNode
}) {
  const { invalid } = rangeWindow(value)
  const isCustom = !!(value.fromDay || value.toDay)
  return (
    <div className="metrics-bar">
      <span className="metrics-bar-cap">Time range</span>
      <div className="range-tabs" role="group" aria-label="Time range">
        {RANGE_PILLS.map((range) => (
          <button
            key={range}
            type="button"
            className={!isCustom && value.range === range ? 'active' : ''}
            aria-pressed={!isCustom && value.range === range}
            onClick={() => onChange({ range, fromDay: '', toDay: '' })}
          >
            {range}
          </button>
        ))}
      </div>
      <div className={`metrics-days${isCustom ? ' set' : ''}`} role="group" aria-label="Custom days">
        <label>
          <span>From</span>
          <input
            type="date"
            className="field-input"
            value={value.fromDay}
            max={value.toDay || undefined}
            onChange={(e) => onChange({ ...value, fromDay: e.target.value })}
          />
        </label>
        <label>
          <span>To</span>
          <input
            type="date"
            className="field-input"
            value={value.toDay}
            min={value.fromDay || undefined}
            onChange={(e) => onChange({ ...value, toDay: e.target.value })}
          />
        </label>
        {isCustom && (
          <button type="button" className="btn ghost" onClick={() => onChange({ ...value, fromDay: '', toDay: '' })}>
            Clear days
          </button>
        )}
      </div>
      {children}
      <div className="flex-1" />
      <button type="button" className="btn ghost icon" title="Refresh" aria-label="Refresh" onClick={onRefresh}><Icon name="refresh" /></button>
      {invalid && <p className="field-hint err metrics-bar-err" role="alert">{invalid}</p>}
    </div>
  )
}

export function Kpi({ label, note, tone, children }: { label: string; note: ReactNode; tone?: string; children: ReactNode }) {
  return (
    <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0 min-w-0">
      <span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">{label}</span>
      <div className="flex items-baseline gap-2.5">
        <span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]" style={tone ? { color: tone } : undefined}>{children}</span>
      </div>
      <span className="text-xs text-tx-faint [overflow-wrap:anywhere]">{note}</span>
    </div>
  )
}

export function KpiRow({ children }: { children: ReactNode }) {
  return <div className="metrics-kpis border-b border-line">{children}</div>
}

/** A chart card: title, optional legend or hint, the chart, and the numbers behind it. */
export function ChartCard({
  title,
  hint,
  legend,
  numbers,
  children,
  wide = false,
}: {
  title: string
  hint?: ReactNode
  legend?: ReactNode
  numbers?: { columns: string[]; rows: (string | number | null)[][] }
  children: ReactNode
  wide?: boolean
}) {
  return (
    <section className={`card card-sq metrics-card${wide ? ' wide' : ''}`} aria-label={title}>
      <div className="card-h">
        <h3 className="text-[14.5px]">{title}</h3>
        <span className="flex-1" />
        {legend}
        {hint && <span className="hint">{hint}</span>}
      </div>
      <div className="card-b">{children}</div>
      {numbers && <ChartNumbersDisclosure title={title} columns={numbers.columns} rows={numbers.rows} />}
    </section>
  )
}

export function Legend({ items }: { items: [string, string][] }) {
  return (
    <div className="trend-legend">
      {items.map(([label, color]) => (
        <span className="li" key={label}><span className="ln" style={{ background: color }} />{label}</span>
      ))}
    </div>
  )
}

export function NoData({ children }: { children: ReactNode }) {
  return <div className="text-sm text-tx-3 py-10 text-center">{children}</div>
}
