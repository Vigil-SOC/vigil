import { useId, useLayoutEffect, useRef, useState } from 'react'

// Measured wrapper width, so a chart draws in CSS pixels (1 SVG unit = 1px)
// and its text and strokes stay the page's size at any width. 0 until known.
export function useWidth() {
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
  // preflight is off, so pin size/display to keep the pie a circle; it shrinks
  // with a card narrower than `size`, never past its edge
  const svgStyle = { display: 'block', width: size, maxWidth: '100%', height: 'auto', aspectRatio: '1', flex: '0 0 auto' as const }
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
  // new data drops the hover: its index would name another bucket, or none
  const dataKey = `${seriesA.join()}|${seriesB.join()}|${(pointLabels ?? labels).join('|')}`
  const [hoverKey, setHoverKey] = useState(dataKey)
  if (hoverKey !== dataKey) {
    setHoverKey(dataKey)
    setHover(null)
  }
  const n = seriesA.length
  const at = hover != null && hover < n ? hover : null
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

  // ~7 labels, so the axis stays readable at any bucket count; on a narrow chart a
  // label that would run into the one before it is skipped
  let lastX = -Infinity
  const xlab = labels.map((l, i) => {
    if (!l || X(i) - lastX < l.length * 7 + 10) return null
    lastX = X(i)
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
    if (!Number.isFinite(dataFrac)) return
    setHover(Math.max(0, Math.min(n - 1, Math.round(dataFrac * (n - 1)))))
  }

  const tipLabels = pointLabels ?? labels
  const hx = at != null ? X(at) : 0
  const atB = hasB && at != null && at < seriesB.length
  // so the tooltip never runs off the edges
  const frac = at != null ? hx / w : 0.5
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
        {at != null && (
          <g pointerEvents="none">
            <line x1={hx} y1={top} x2={hx} y2={base} stroke="var(--tx-faint)" strokeWidth={1} strokeDasharray="3 3" />
            {atB && <circle cx={hx} cy={Y(seriesB[at])} r={3.2} fill="var(--panel)" stroke={colors[1]} strokeWidth={2} />}
            <circle cx={hx} cy={Y(seriesA[at])} r={3.2} fill="var(--panel)" stroke={colors[0]} strokeWidth={2} />
          </g>
        )}
      </svg>}
      {at != null && w > 0 && (
        <div
          className="trend-tip"
          style={{ left: `${(frac * 100).toFixed(2)}%`, transform: `translateX(${tipShift})` }}
        >
          {tipLabels[at] && <div className="tt-h">{tipLabels[at]}</div>}
          <div className="tt-row"><span className="tt-dot" style={{ background: colors[0] }} />{names[0]}<b>{show(seriesA[at])}</b></div>
          {atB && <div className="tt-row"><span className="tt-dot" style={{ background: colors[1] }} />{names[1]}<b>{show(seriesB[at])}</b></div>}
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

const HEAT_KEYS: Record<string, [number, number]> = {
  ArrowUp: [-1, 0],
  ArrowDown: [1, 0],
  ArrowLeft: [0, -1],
  ArrowRight: [0, 1],
}

/** A grid of counts, one cell per row × column, shaded by its share of the busiest
 *  cell. Square-root scaled, so a quiet cell still shows beside a burst.
 *  An ARIA grid: Tab enters at one cell, the arrow keys (and Home, End) move, and
 *  each cell names its row, column and count; the line under the grid reads out
 *  the cell in focus or under the pointer. */
export function Heatmap({
  rows,
  cols,
  values,
  label,
  cellTitle,
  colEvery = 3,
  color = 'var(--accent)',
}: {
  rows: string[]
  cols: string[]
  /** values[row][col] */
  values: number[][]
  /** what the whole grid shows, for screen readers */
  label: string
  cellTitle: (row: number, col: number, v: number) => string
  /** label every nth column, so the axis stays readable */
  colEvery?: number
  color?: string
}) {
  const gridRef = useRef<HTMLDivElement>(null)
  const [focus, setFocus] = useState<[number, number]>([0, 0])
  const [shown, setShown] = useState<[number, number] | null>(null)
  const fr = Math.max(0, Math.min(focus[0], rows.length - 1))
  const fc = Math.max(0, Math.min(focus[1], cols.length - 1))
  const max = Math.max(1, ...values.flat())
  const shade = (v: number) =>
    v > 0 ? `color-mix(in srgb, ${color} ${Math.round(18 + 82 * Math.sqrt(v / max))}%, var(--bg-3))` : 'var(--bg-2)'
  const grid = { display: 'grid', gridTemplateColumns: `34px repeat(${cols.length}, minmax(0, 1fr))`, gap: 3 } as const
  const axis = { fontSize: 11, color: 'var(--tx-faint)', fontFamily: 'var(--mono)' } as const
  const valueAt = (r: number, c: number) => values[r]?.[c] ?? 0

  const onKeyDown = (e: React.KeyboardEvent) => {
    const step = HEAT_KEYS[e.key]
    const next: [number, number] | null = step
      ? [fr + step[0], fc + step[1]]
      : e.key === 'Home' ? [fr, 0] : e.key === 'End' ? [fr, cols.length - 1] : null
    if (!next) return
    e.preventDefault()
    const r = Math.max(0, Math.min(next[0], rows.length - 1))
    const c = Math.max(0, Math.min(next[1], cols.length - 1))
    gridRef.current?.querySelector<HTMLElement>(`[data-cell="${r}:${c}"]`)?.focus()
  }

  return (
    <div>
      <div
        ref={gridRef}
        role="grid"
        aria-label={label}
        onKeyDown={onKeyDown}
        onMouseLeave={() => setShown(null)}
        style={{ display: 'flex', flexDirection: 'column', gap: 3 }}
      >
        {values.map((row, r) => (
          <div role="row" key={r} style={grid}>
            <span role="rowheader" style={{ ...axis, alignSelf: 'center' }}>{rows[r]}</span>
            {row.map((v, c) => (
              <span
                key={c}
                role="gridcell"
                className="heat-cell"
                data-cell={`${r}:${c}`}
                tabIndex={r === fr && c === fc ? 0 : -1}
                aria-label={cellTitle(r, c, v)}
                title={cellTitle(r, c, v)}
                onFocus={() => {
                  setFocus([r, c])
                  setShown([r, c])
                }}
                onBlur={() => setShown(null)}
                onMouseEnter={() => setShown([r, c])}
                style={{ height: 22, borderRadius: 3, background: shade(v) }}
              />
            ))}
          </div>
        ))}
        <div aria-hidden="true" style={grid}>
          <span />
          {cols.map((c, i) => (
            <span key={`c${i}`} style={{ ...axis, textAlign: 'center', paddingTop: 4 }}>
              {i % colEvery === 0 ? c : ''}
            </span>
          ))}
        </div>
      </div>
      <div style={{ ...axis, display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: '6px 12px', marginTop: 10 }}>
        <span aria-hidden="true" style={{ flex: '1 1 160px', minWidth: 0, color: 'var(--tx-2)' }}>
          {shown ? cellTitle(shown[0], shown[1], valueAt(shown[0], shown[1])) : ''}
        </span>
        <span aria-hidden="true" style={{ display: 'flex', alignItems: 'center', gap: 6, marginLeft: 'auto' }}>
          <span>0</span>
          {[0, 0.25, 0.5, 0.75, 1].map((f) => (
            <span key={f} style={{ width: 14, height: 10, borderRadius: 2, background: f ? shade(f * max) : 'var(--bg-2)' }} />
          ))}
          <span>{max.toLocaleString()}</span>
        </span>
      </div>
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

