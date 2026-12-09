import { useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { copyText, formatTsvForExcel } from '../utils/copyText'
import { ManualCopy } from './ManualCopy'
import { Icon } from './icons'
import './kit.css'

// Measured wrapper width, so a chart draws in CSS pixels (1 SVG unit = 1px)
// and its text and strokes stay the page's size at any width. 0 until known.
function useWidth() {
  const ref = useRef<HTMLDivElement>(null)
  const [w, setW] = useState(0)
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    setW(el.clientWidth)
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => setW(el.clientWidth))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  return [ref, w] as const
}

// out of flow, so the drawn width never holds a shrinking grid column open
const SVG_STYLE = { position: 'absolute', top: 0, left: 0, display: 'block' } as const

interface DonutSeg {
  v: number // fraction 0..1
  color: string
  label?: string
}

/* colours go through the `fill` style, so CSS var() resolves */
export function Pie({ segs, size = 200 }: { segs: DonutSeg[]; size?: number }) {
  const r = size / 2
  const visible = segs.filter((s) => s.v > 0.0001)
  // preflight is off, so pin size/display to keep the pie a fixed circle
  const svgStyle = { display: 'block', width: size, height: size, flex: '0 0 auto' as const }
  // a single full slice can't be an arc path (start === end)
  if (visible.length === 1) {
    return (
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} style={svgStyle}>
        <circle cx={r} cy={r} r={r} style={{ fill: visible[0].color }} />
      </svg>
    )
  }
  let a0 = -Math.PI / 2
  const arcs = visible.map((s, i) => {
    const a1 = a0 + s.v * 2 * Math.PI
    const x0 = r + r * Math.cos(a0)
    const y0 = r + r * Math.sin(a0)
    const x1 = r + r * Math.cos(a1)
    const y1 = r + r * Math.sin(a1)
    const large = s.v > 0.5 ? 1 : 0
    const d = `M${r},${r} L${x0.toFixed(2)},${y0.toFixed(2)} A${r},${r} 0 ${large} 1 ${x1.toFixed(2)},${y1.toFixed(2)} Z`
    a0 = a1
    return <path key={i} d={d} style={{ fill: s.color }} stroke="var(--panel)" strokeWidth={2} strokeLinejoin="round" />
  })
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} style={svgStyle}>
      {arcs}
    </svg>
  )
}

export function Trend({
  seriesA,
  seriesB,
  labels,
  pointLabels,
  names = ['Series A', 'Series B'],
  h = 220,
  colors = ['var(--accent)', 'var(--ok)'],
  fmt,
}: {
  seriesA: number[]
  /** empty draws series A alone */
  seriesB: number[]
  labels: string[]
  pointLabels?: string[]
  names?: [string, string]
  h?: number
  colors?: [string, string]
  /** formats the axis and the tooltip; with it the axis tops at 1, 2, 4, 6 or 8 × 10ⁿ, so fractions show */
  fmt?: (v: number) => string
}) {
  const [wrapRef, w] = useWidth()
  const uid = `trend${useId().replace(/[^a-zA-Z0-9]/g, '')}` // a CSS-safe id: url(#…) has no escaping
  const svgRef = useRef<SVGSVGElement>(null)
  const [hover, setHover] = useState<number | null>(null)
  const n = seriesA.length
  const padB = 26
  const padL = fmt ? 48 : 34 // gutter so the y-axis labels sit beside, not under, the area
  const padR = 26 // room for half the last x label
  const top = 12
  const all = [...seriesA, ...seriesB]
  const max = fmt ? niceCeil(Math.max(0, ...all)) : Math.ceil(Math.max(...all) / 10) * 10 || 10
  const show = (v: number) => (fmt ? fmt(v) : v)
  const hasB = seriesB.length > 0
  const plotH = h - padB - top
  const plotW = w - padL - padR
  const X = (i: number) => padL + (i / Math.max(seriesA.length - 1, 1)) * plotW
  const Y = (v: number) => top + plotH - (v / max) * plotH

  // Monotone cubic Hermite (Fritsch–Carlson): a plain Catmull-Rom fit overshoots
  // flat→climb runs — 0,0 → 5 used to dip below 0 before rising.
  const linePath = (arr: number[]) => {
    const n = arr.length
    if (n === 0) return ''
    const xs = arr.map((_, i) => X(i))
    const ys = arr.map((v) => Y(v))
    if (n < 3) return xs.map((x, i) => `${i ? 'L' : 'M'}${x.toFixed(1)},${ys[i].toFixed(1)}`).join(' ')

    const dx: number[] = []
    const slope: number[] = []
    for (let i = 0; i < n - 1; i++) {
      dx[i] = xs[i + 1] - xs[i]
      slope[i] = (ys[i + 1] - ys[i]) / dx[i]
    }
    // tangents: average of adjacent secants, flattened at local extrema
    const m: number[] = new Array(n)
    m[0] = slope[0]
    m[n - 1] = slope[n - 2]
    for (let i = 1; i < n - 1; i++) {
      m[i] = slope[i - 1] * slope[i] <= 0 ? 0 : (slope[i - 1] + slope[i]) / 2
    }
    // clamp, so the cubic can't overshoot a segment
    for (let i = 0; i < n - 1; i++) {
      if (slope[i] === 0) {
        m[i] = 0
        m[i + 1] = 0
        continue
      }
      const a = m[i] / slope[i]
      const b = m[i + 1] / slope[i]
      const s = a * a + b * b
      if (s > 9) {
        const t = 3 / Math.sqrt(s)
        m[i] = t * a * slope[i]
        m[i + 1] = t * b * slope[i]
      }
    }
    let d = `M${xs[0].toFixed(1)},${ys[0].toFixed(1)}`
    for (let i = 0; i < n - 1; i++) {
      const c1x = xs[i] + dx[i] / 3
      const c1y = ys[i] + (m[i] * dx[i]) / 3
      const c2x = xs[i + 1] - dx[i] / 3
      const c2y = ys[i + 1] - (m[i + 1] * dx[i]) / 3
      d += ` C${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${xs[i + 1].toFixed(1)},${ys[i + 1].toFixed(1)}`
    }
    return d
  }

  const base = top + plotH
  const right = X(seriesA.length - 1)
  const area = (line: string) => `${line} L${right.toFixed(1)},${base.toFixed(1)} L${padL},${base.toFixed(1)} Z`
  const aLine = linePath(seriesA)
  const bLine = linePath(seriesB)

  const grid = []
  for (let i = 0; i <= 4; i++) {
    const gy = top + (plotH / 4) * i
    const val = fmt ? fmt(max - (max / 4) * i) : Math.round(max - (max / 4) * i)
    grid.push(
      <g key={`g${i}`}>
        <line x1={padL} y1={gy} x2={w - padR} y2={gy} stroke="var(--line-soft)" strokeWidth={1} strokeDasharray="2 5" />
        <text x={padL - 8} y={gy + 4} textAnchor="end" fontSize={11} fill="var(--tx-faint)" fontFamily="var(--mono)">{val}</text>
      </g>
    )
  }

  // ~7 labels, so the axis stays readable at any bucket count
  const xlab = labels.map((l, i) => {
    if (!l) return null
    return (
      <text key={`x${i}`} x={X(i)} y={h - 7} textAnchor="middle" fontSize={12} fill="var(--tx-faint)">{l}</text>
    )
  })

  // accounts for the left gutter, so first/last line up with the cursor
  const onMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const rect = svgRef.current?.getBoundingClientRect()
    if (!rect || rect.width === 0 || n === 0) return
    const svgX = ((e.clientX - rect.left) / rect.width) * w
    const dataFrac = (svgX - padL) / plotW
    setHover(Math.max(0, Math.min(n - 1, Math.round(dataFrac * (n - 1)))))
  }

  const tipLabels = pointLabels ?? labels
  const hx = hover != null ? X(hover) : 0
  // so the tooltip never runs off the edges
  const frac = hover != null ? hx / w : 0.5
  const tipShift = frac > 0.7 ? '-100%' : frac < 0.3 ? '0%' : '-50%'

  return (
    <div ref={wrapRef} className="trend-wrap" style={{ position: 'relative', height: h }}>
      {w > 0 && <svg
        ref={svgRef}
        width={w}
        height={h}
        viewBox={`0 0 ${w} ${h}`}
        style={SVG_STYLE}
        onPointerMove={onMove}
        onPointerLeave={() => setHover(null)}
      >
        <defs>
          <linearGradient id={`${uid}A`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={colors[0]} stopOpacity={0.32} />
            <stop offset="100%" stopColor={colors[0]} stopOpacity={0} />
          </linearGradient>
          <linearGradient id={`${uid}B`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={colors[1]} stopOpacity={0.24} />
            <stop offset="100%" stopColor={colors[1]} stopOpacity={0} />
          </linearGradient>
        </defs>
        {hasB && <path d={area(bLine)} fill={`url(#${uid}B)`} />}
        <path d={area(aLine)} fill={`url(#${uid}A)`} />
        {/* grid + axis labels render above the fill so the area never covers them */}
        {grid}
        {hasB && <path d={bLine} fill="none" stroke={colors[1]} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" opacity={0.85} />}
        <path d={aLine} fill="none" stroke={colors[0]} strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round" />
        {xlab}
        {hover != null && (
          <g pointerEvents="none">
            <line x1={hx} y1={top} x2={hx} y2={base} stroke="var(--tx-faint)" strokeWidth={1} strokeDasharray="3 3" />
            {hasB && <circle cx={hx} cy={Y(seriesB[hover])} r={3.2} fill="var(--panel)" stroke={colors[1]} strokeWidth={2} />}
            <circle cx={hx} cy={Y(seriesA[hover])} r={3.2} fill="var(--panel)" stroke={colors[0]} strokeWidth={2} />
          </g>
        )}
      </svg>}
      {hover != null && w > 0 && (
        <div
          className="trend-tip"
          style={{ left: `${(frac * 100).toFixed(2)}%`, transform: `translateX(${tipShift})` }}
        >
          {tipLabels[hover] && <div className="tt-h">{tipLabels[hover]}</div>}
          <div className="tt-row"><span className="tt-dot" style={{ background: colors[0] }} />{names[0]}<b>{show(seriesA[hover])}</b></div>
          {hasB && <div className="tt-row"><span className="tt-dot" style={{ background: colors[1] }} />{names[1]}<b>{show(seriesB[hover])}</b></div>}
        </div>
      )}
    </div>
  )
}

// the smallest 1, 2, 4, 6 or 8 x 10^n at or above v, so its quarters read whole on an
// axis of cents, calls or seconds
function niceCeil(v: number): number {
  if (v <= 0) return 1
  const p = 10 ** Math.floor(Math.log10(v))
  return [1, 2, 4, 6, 8, 10].map((m) => m * p).find((m) => m >= v * (1 - 1e-9)) ?? 10 * p
}

interface GroupRow {
  label: string
  a: number
  b: number
}

export function GroupedBars({
  rows,
  h = 240,
  colorA = 'var(--accent)',
  colorB = 'var(--ok)',
}: {
  rows: GroupRow[]
  h?: number
  colorA?: string
  colorB?: string
}) {
  const [wrapRef, w] = useWidth()
  const padB = 28
  const padL = 34
  const top = 20
  const vals = rows.flatMap((r) => [r.a, r.b])
  const max = Math.max(1, ...vals)
  const niceMax = max <= 4 ? max : Math.ceil(max / 5) * 5
  const plotH = h - padB - top
  const plotW = w - padL - 8
  const n = rows.length || 1
  const slot = plotW / n
  const barW = Math.min(28, slot * 0.26)
  const gap = Math.min(8, slot * 0.06)

  const gridLines = []
  for (let i = 0; i <= 4; i++) {
    const gy = top + (plotH / 4) * i
    const val = Math.round(niceMax - (niceMax / 4) * i)
    gridLines.push(
      <g key={`g${i}`}>
        <line x1={padL} y1={gy} x2={w - 8} y2={gy} stroke="var(--line-soft)" strokeWidth={1} strokeDasharray={i ? '2 5' : undefined} />
        <text x={padL - 8} y={gy + 4} textAnchor="end" fontSize={11} fill="var(--tx-faint)" fontFamily="var(--mono)">{val}</text>
      </g>
    )
  }

  const bar = (cx: number, v: number, color: string, key: string) => {
    const bh = (v / niceMax) * plotH
    const y = top + plotH - bh
    return (
      <g key={key}>
        <rect x={cx} y={y} width={barW} height={Math.max(bh, 0)} rx={3} style={{ fill: color }} opacity={0.9} />
        {v > 0 && (
          <text x={cx + barW / 2} y={y - 5} textAnchor="middle" fontSize={12} fontWeight={600} fill="var(--tx-2)" fontFamily="var(--mono)">{v}</text>
        )}
      </g>
    )
  }

  return (
    <div ref={wrapRef} style={{ position: 'relative', height: h }}>
      {w > 0 && <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} style={SVG_STYLE}>
      {gridLines}
      {rows.map((r, i) => {
        const center = padL + slot * i + slot / 2
        const aX = center - gap / 2 - barW
        const bX = center + gap / 2
        return (
          <g key={i}>
            {bar(aX, r.a, colorA, `a${i}`)}
            {bar(bX, r.b, colorB, `b${i}`)}
            <text x={center} y={h - 8} textAnchor="middle" fontSize={12} fill="var(--tx-3)">{r.label}</text>
          </g>
        )
      })}
      </svg>}
    </div>
  )
}

export interface HbarItem {
  label: string
  val: number | string
  pct: number
  cls?: string
}

export function Hbars({ items }: { items: HbarItem[] }) {
  return (
    <div className="hbars">
      {items.map((it, i) => (
        <div className="hbar" key={i}>
          <div className="hb-top">
            <span>{it.label}</span>
            <span className="v">{it.val}</span>
          </div>
          <div className="track">
            <i className={it.cls || ''} style={{ width: `${it.pct}%` }} />
          </div>
        </div>
      ))}
    </div>
  )
}


export interface HistogramBin {
  /** the bin's range as read ("0.45–0.50") */
  label: string
  count: number
}

/**
 * Vertical bars, one per bin, on a shared count axis. `axisLabels` names the
 * edges under the bars (one more than the bins); every `axisEvery`-th is drawn.
 */
export function Histogram({
  bins,
  axisLabels,
  axisEvery = 4,
  h = 220,
  color = 'var(--accent)',
  label,
  highlightFrom,
}: {
  bins: HistogramBin[]
  axisLabels: string[]
  axisEvery?: number
  h?: number
  color?: string
  /** what the chart shows, for screen readers; the Numbers table holds the values */
  label: string
  /** bins at or after this index are drawn in the alert colour */
  highlightFrom?: number
}) {
  const [wrapRef, w] = useWidth()
  const [hover, setHover] = useState<number | null>(null)
  const padB = 26
  const padL = 44
  const padR = 12
  const top = 12
  const plotH = h - padB - top
  const plotW = Math.max(0, w - padL - padR)
  const n = Math.max(bins.length, 1)
  const slot = plotW / n
  const gap = Math.min(4, slot * 0.18)
  const max = niceCeil(Math.max(1, ...bins.map((b) => b.count)))
  const Y = (v: number) => top + plotH - (v / max) * plotH

  const grid = []
  for (let i = 0; i <= 4; i++) {
    const gy = top + (plotH / 4) * i
    const val = max - (max / 4) * i
    grid.push(
      <g key={`g${i}`}>
        <line x1={padL} y1={gy} x2={w - padR} y2={gy} stroke="var(--line-soft)" strokeWidth={1} strokeDasharray={i === 4 ? undefined : '2 5'} />
        <text x={padL - 8} y={gy + 4} textAnchor="end" fontSize={11} fill="var(--tx-faint)" fontFamily="var(--mono)">{compactCount(val)}</text>
      </g>,
    )
  }
  const tip = hover != null ? bins[hover] : null
  const frac = hover != null && w > 0 ? (padL + slot * (hover + 0.5)) / w : 0.5
  return (
    <div ref={wrapRef} className="trend-wrap chart-wrap" style={{ position: 'relative', height: h }} role="img" aria-label={label}>
      {w > 0 && (
        <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} style={SVG_STYLE} onPointerLeave={() => setHover(null)} aria-hidden="true">
          {grid}
          {bins.map((b, i) => {
            const x = padL + slot * i + gap / 2
            const y = Y(b.count)
            const hot = highlightFrom !== undefined && i >= highlightFrom
            return (
              <g key={i} onPointerEnter={() => setHover(i)}>
                {/* the whole column takes the pointer, so a zero bin still answers */}
                <rect x={padL + slot * i} y={top} width={slot} height={plotH} fill="transparent" />
                <rect
                  x={x}
                  y={y}
                  width={Math.max(slot - gap, 1)}
                  height={Math.max(top + plotH - y, b.count > 0 ? 1.5 : 0)}
                  rx={2}
                  style={{ fill: hot ? 'var(--high)' : color }}
                  opacity={hover === null || hover === i ? 0.9 : 0.45}
                />
              </g>
            )
          })}
          {axisLabels.map((text, i) =>
            i % axisEvery === 0 || i === axisLabels.length - 1 ? (
              <text key={`x${i}`} x={padL + slot * i} y={h - 7} textAnchor="middle" fontSize={11} fill="var(--tx-faint)" fontFamily="var(--mono)">{text}</text>
            ) : null,
          )}
        </svg>
      )}
      {tip && (
        <div className="trend-tip" style={{ left: `${(frac * 100).toFixed(2)}%`, transform: `translateX(${frac > 0.7 ? '-100%' : frac < 0.3 ? '0%' : '-50%'})` }}>
          <div className="tt-h">{tip.label}</div>
          <div className="tt-row"><span className="tt-dot" style={{ background: color }} />Findings<b>{tip.count.toLocaleString()}</b></div>
        </div>
      )}
    </div>
  )
}

function compactCount(v: number): string {
  if (v >= 1_000_000) return `${+(v / 1_000_000).toFixed(1)}M`
  if (v >= 10_000) return `${Math.round(v / 1000)}k`
  if (v >= 1000) return `${+(v / 1000).toFixed(1)}k`
  return String(+v.toFixed(2))
}

/**
 * A grid of cells shaded by value: rows × columns (weekday × hour). Shades
 * the accent by share of the busiest cell; an empty cell keeps the track
 * colour, so zero and few never look alike.
 */
export function Heatmap({
  rowLabels,
  colLabels,
  values,
  label,
  colEvery = 3,
  cellTitle,
}: {
  rowLabels: string[]
  colLabels: string[]
  /** values[row][col] */
  values: number[][]
  label: string
  colEvery?: number
  cellTitle?: (row: number, col: number, value: number) => string
}) {
  const max = Math.max(0, ...values.flat())
  return (
    <div className="heatmap" role="img" aria-label={label}>
      <div className="heatmap-grid" style={{ gridTemplateColumns: `auto repeat(${colLabels.length}, minmax(0, 1fr))` }} aria-hidden="true">
        {rowLabels.map((rowLabel, r) => (
          <div className="heatmap-row" key={rowLabel} style={{ display: 'contents' }}>
            <span className="heatmap-rl">{rowLabel}</span>
            {colLabels.map((colLabel, c) => {
              const v = values[r]?.[c] ?? 0
              const share = max > 0 ? v / max : 0
              return (
                <span
                  key={colLabel}
                  className={`heatmap-cell${v > 0 ? ' on' : ''}`}
                  style={v > 0 ? { opacity: 0.18 + 0.82 * share } : undefined}
                  title={cellTitle ? cellTitle(r, c, v) : `${rowLabel} ${colLabel}: ${v.toLocaleString()}`}
                />
              )
            })}
          </div>
        ))}
        <span />
        {colLabels.map((colLabel, c) => (
          <span key={`c${colLabel}`} className="heatmap-cl">{c % colEvery === 0 ? colLabel : ''}</span>
        ))}
      </div>
      <div className="heatmap-key" aria-hidden="true">
        <span>Fewer</span>
        {[0.18, 0.38, 0.59, 0.79, 1].map((o) => <span key={o} className="heatmap-cell on" style={{ opacity: o }} />)}
        <span>More</span>
      </div>
    </div>
  )
}

/**
 * The numbers behind a chart: a disclosure with the table, and a Copy for Excel
 * button that puts the same rows on the clipboard as tab-separated text.
 */
export function ChartNumbersDisclosure({
  title,
  columns,
  rows,
  summary = 'Numbers',
}: {
  /** names what the numbers are, for the table caption and the copy box */
  title: string
  columns: string[]
  rows: (string | number | null)[][]
  summary?: ReactNode
}) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'manual'>('idle')
  const tsv = () => formatTsvForExcel(columns, rows)
  const copy = () => {
    void copyText(tsv()).then((result) => setStatus(result))
  }
  useLayoutEffect(() => {
    if (status !== 'copied') return
    const timer = setTimeout(() => setStatus('idle'), 2000)
    return () => clearTimeout(timer)
  }, [status])
  return (
    <details className="chart-numbers">
      <summary>
        <Icon name="chevR" size={12} />
        <span>{summary}</span>
        <span className="chart-numbers-count">{rows.length.toLocaleString()} row{rows.length === 1 ? '' : 's'}</span>
      </summary>
      <div className="chart-numbers-body">
        <div className="chart-numbers-actions">
          <button type="button" className="btn ghost" onClick={copy} disabled={rows.length === 0}>
            <Icon name={status === 'copied' ? 'check' : 'copy'} size={13} />
            {status === 'copied' ? 'Copied' : 'Copy for Excel'}
          </button>
          <span className="chart-numbers-note" role="status">
            {status === 'copied' ? `Copied ${rows.length.toLocaleString()} rows with the column names. Paste into Excel.` : 'Tab separated, so each value lands in its own cell.'}
          </span>
        </div>
        {status === 'manual' && <ManualCopy text={tsv()} label={title} onClose={() => setStatus('idle')} />}
        <div className="chart-numbers-table" tabIndex={0} role="region" aria-label={`${title}: numbers`}>
          <table className="tbl compact">
            <caption className="sr-only">{title}</caption>
            <thead>
              <tr>{columns.map((column) => <th key={column} scope="col">{column}</th>)}</tr>
            </thead>
            <tbody>
              {rows.map((row, r) => (
                <tr key={r}>
                  {row.map((cell, c) => (
                    <td key={c} className={typeof cell === 'number' ? 'num' : undefined}>
                      {cell === null || cell === '' ? '—' : typeof cell === 'number' ? cell.toLocaleString(undefined, { maximumFractionDigits: 6 }) : cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </details>
  )
}
