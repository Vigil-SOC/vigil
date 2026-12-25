// The map: seven Purdue bands, a box per zone, internet across the top,
// undeclared at the side, and one line per pair of ends. Hand-built SVG in the
// style of shared/charts.tsx (1 unit = 1 CSS px); no layout library, no pan or zoom.
// Lines run only through the gaps under each row and a lane column at the
// right, so no line passes under a box.
import { Fragment, type KeyboardEvent } from 'react'
import { useWidth } from '../../shared/charts'
import { BANDS, INTERNET, UNDECLARED, countText, type Count, type Pair, type Zone } from './model'

export type Selection = { kind: 'zone'; name: string } | { kind: 'pair'; key: string } | null

const PAD = 12
const GAP = 12 // between boxes in a row
const ROW_GAP = 22 // under each row: the lines' tracks
const LABEL_H = 26
const END_H = 34
const ZH = 110
const LH = 16 // text line height in a box

interface Box { x: number; y: number; w: number; h: number }
// about how many characters of UI type fit in px
const fit = (text: string, px: number, size = 12) => {
  const n = Math.max(3, Math.floor(px / (size * 0.56)))
  return text.length > n ? `${text.slice(0, n - 1)}…` : text
}
const onKey = (fn: () => void) => (e: KeyboardEvent) => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault()
    fn()
  }
}

/** Dash and marker per line kind, so the kind never rests on colour alone. */
export const LINE_STYLE: Record<Pair['state'], { stroke: string; dash?: string; width: number }> = {
  expected: { stroke: 'var(--tx2)', width: 1.5 },
  declared: { stroke: 'var(--tx2)', width: 1.5 },
  undeclared: { stroke: 'var(--fair)', dash: '7 5', width: 1.75 },
  not_expected: { stroke: 'var(--poor)', dash: '2 4', width: 2.25 },
}

export function NotExpectedMark({ x, y }: { x: number; y: number }) {
  return (
    <g aria-hidden>
      <circle cx={x} cy={y} r={7} fill="var(--bg1)" stroke="var(--poor)" strokeWidth={1.5} />
      <path d={`M${x - 3},${y - 3}L${x + 3},${y + 3}M${x + 3},${y - 3}L${x - 3},${y + 3}`} stroke="var(--poor)" strokeWidth={1.5} />
    </g>
  )
}

export function SkipMark({ x, y, short = false }: { x: number; y: number; short?: boolean }) {
  const w = short ? 40 : 88
  return (
    <g aria-hidden>
      <rect x={x - w / 2} y={y - 9} width={w} height={18} rx={9} fill="var(--bg1)" stroke="var(--tx1)" strokeWidth={1} />
      <text x={x} y={y + 4} textAnchor="middle" fontSize={11} fontWeight={700} fill="var(--tx0)">{short ? 'skip' : 'skips a level'}</text>
    </g>
  )
}

export function SiteMapDrawing({
  zones, pairs, selected, onSelect, noLevelHint,
}: {
  zones: Zone[]
  /** the pairs to draw (all, or under the 40-line rule the selected zone's and the skip-level ones) */
  pairs: Pair[]
  selected: Selection
  onSelect: (s: Selection) => void
  noLevelHint: string
}) {
  const [ref, w] = useWidth()
  const narrow = w < 560
  const side = narrow ? 92 : 156
  const lanes = narrow ? 44 : Math.min(140, Math.max(100, 24 + pairs.length * 6)) // room for a pill
  const room = Math.max(0, w - PAD * 2 - side - GAP)
  const zw = Math.max(90, Math.min(210, room - lanes - GAP * 2))
  const short = zw < 170 // labels that leave room for "not shown"
  const cols = Math.max(1, Math.floor((room - lanes - GAP) / (zw + GAP)))
  // bands are as wide as the fullest row and the lanes beside it, so lines stay near their boxes
  const unlevelled = zones.filter((z) => !z.level || !BANDS.some(([n]) => n === z.level))
  const usedCols = Math.min(cols, Math.max(1, unlevelled.length, ...BANDS.map(([n]) => zones.filter((z) => z.level === n).length)))
  const bandW = Math.min(room, GAP + usedCols * (zw + GAP) + lanes)
  const zoneArea = bandW - lanes
  const laneLeft = PAD + bandW - lanes

  // rows: the seven bands, then zones with no level
  const rows: { id: string; label: string; hint?: string; zones: Zone[] }[] = BANDS.map(([n, name]) => ({
    id: n,
    label: `${n}  ${name}`,
    zones: zones.filter((z) => z.level === n),
  }))
  if (unlevelled.length) rows.push({ id: 'none', label: 'No level declared', hint: noLevelHint, zones: unlevelled })

  const boxes = new Map<string, Box>()
  const iw = Math.min(160, zoneArea)
  const internet: Box = { x: PAD + GAP, y: PAD, w: iw, h: END_H }
  let y = PAD + END_H + ROW_GAP
  const bandTop = y
  const laid = rows.map((r) => {
    const n = Math.ceil(r.zones.length / cols)
    const top = r.hint ? LABEL_H + 16 : LABEL_H // the hint on its own line
    const h = top + (n ? n * (ZH + ROW_GAP) : 8)
    r.zones.forEach((z, i) => {
      boxes.set(`zone:${z.name}`, { x: PAD + GAP + (i % cols) * (zw + GAP), y: y + top + Math.floor(i / cols) * (ZH + ROW_GAP), w: zw, h: ZH })
    })
    const band = { ...r, y, h }
    y += h
    return band
  })
  const height = y + PAD
  const undeclared: Box = { x: PAD + bandW + GAP, y: bandTop + (y - bandTop) / 2 - END_H / 2, w: side, h: END_H }
  boxes.set(INTERNET, internet)
  boxes.set(UNDECLARED, undeclared)

  const selZone = selected?.kind === 'zone' ? `zone:${selected.name}` : null
  const selPair = selected?.kind === 'pair' ? selected.key : null

  // Each pair leaves a box from its bottom edge, spread so lines sharing a box stay apart,
  // runs along the gap under the row, up or down its own lane, and into the other box the same way.
  const drawable = pairs.filter((p) => boxes.has(p.a) && boxes.has(p.b))
  const perBox = new Map<string, string[]>()
  for (const p of drawable) for (const end of [p.a, p.b]) if (end !== UNDECLARED) perBox.set(end, [...(perBox.get(end) ?? []), p.key])
  const exitX = (end: string, key: string) => {
    const b = boxes.get(end)!
    const all = perBox.get(end) ?? [key]
    const step = Math.min(10, (b.w - 24) / Math.max(1, all.length))
    return b.x + b.w / 2 + (all.indexOf(key) - (all.length - 1) / 2) * step
  }
  // a pill sits on its lane, kept inside the lane column
  const pillX = (x: number) => Math.min(Math.max(x, laneLeft + (narrow ? 20 : 44)), laneLeft + lanes - (narrow ? 20 : 44))
  const laneStep = drawable.length > 1 ? (lanes - 16) / (drawable.length - 1) : 0
  const drawn = drawable.map((p, i) => {
    const track = ((i % 3) - 1) * 5
    const laneX = laneLeft + 8 + i * laneStep
    const leg = (end: string) => {
      const b = boxes.get(end)!
      return { x: exitX(end, p.key), y: b.y + b.h, gap: b.y + b.h + ROW_GAP / 2 + track }
    }
    let d: string
    let mark: { x: number; y: number }
    const [a, b] = p.b === UNDECLARED ? [p.a, p.b] : p.a === UNDECLARED ? [p.b, p.a] : [p.a, p.b]
    const A = leg(a)
    if (b === UNDECLARED) {
      const yU = undeclared.y + undeclared.h / 2 + track
      d = `M${A.x},${A.y} V${A.gap} H${laneX} V${yU} H${undeclared.x}`
      mark = { x: pillX(laneX), y: (A.gap + yU) / 2 }
    } else {
      const B = leg(b)
      if (Math.abs(A.gap - B.gap) < 12) {
        d = `M${A.x},${A.y} V${A.gap} H${B.x} V${B.y}`
        mark = { x: (A.x + B.x) / 2, y: A.gap }
      } else {
        d = `M${A.x},${A.y} V${A.gap} H${laneX} V${B.gap} H${B.x} V${B.y}`
        mark = { x: pillX(laneX), y: (A.gap + B.gap) / 2 }
      }
    }
    return { p, d, mark }
  })
  const name = (end: string) => (end === INTERNET ? 'Internet' : end === UNDECLARED ? 'Undeclared addresses' : end.slice(5))

  const endBox = (b: Box, label: string) => (
    <g>
      <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={10} fill="var(--bg3)" stroke="var(--ln1)" />
      <text x={b.x + b.w / 2} y={b.y + 21} textAnchor="middle" fontSize={12} fontWeight={650} fill="var(--tx1)">{fit(label, b.w - 12)}</text>
    </g>
  )

  const countRow = (label: string, c: Count, row: number, b: Box, loud = false) => {
    const yy = b.y + 16 + LH * row
    const shown = c.count != null
    return (
      <>
        <text x={b.x + 10} y={yy} fontSize={11} fill="var(--tx2)">{label}</text>
        <text
          x={b.x + b.w - 10}
          y={yy}
          textAnchor="end"
          fontSize={shown ? 12 : 11}
          fontFamily={shown ? 'var(--font-mono)' : undefined}
          fontWeight={loud ? 700 : 500}
          fill={loud ? 'var(--poor)' : shown ? 'var(--tx0)' : 'var(--tx2)'}
        >
          {shown ? countText(c) : 'not shown'}
        </text>
      </>
    )
  }

  return (
    <div ref={ref} className="sm-drawing" style={{ height }}>
      {w > 0 && (
        <svg width={w} height={height} viewBox={`0 0 ${w} ${height}`} style={{ position: 'absolute', top: 0, left: 0, display: 'block' }} role="group" aria-label="Site map drawing. The same facts are in the tables.">
          <defs>
            <pattern id="sm-hatch" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
              <rect width="8" height="8" fill="var(--bg2)" />
              <line x1="0" y1="0" x2="0" y2="8" stroke="var(--ln2)" strokeWidth="3" />
            </pattern>
          </defs>

          {laid.map((band, i) => (
            <g key={band.id}>
              <rect x={PAD} y={band.y} width={bandW} height={band.h} fill={i % 2 ? 'transparent' : 'var(--bg2)'} stroke="var(--ln0)" />
              <text x={PAD + 10} y={band.y + 17} fontSize={12} fontWeight={650} fill="var(--tx1)">{fit(band.label, bandW - 20)}</text>
              {band.hint && <text x={PAD + 10} y={band.y + 33} fontSize={11} fill="var(--tx2)">{fit(band.hint, bandW - 20, 11)}</text>}
            </g>
          ))}

          {endBox(internet, 'Internet')}
          {endBox(undeclared, narrow ? 'Undeclared' : 'Undeclared addresses')}

          {laid.flatMap((band) => band.zones).map((z) => {
            const b = boxes.get(`zone:${z.name}`)!
            const open = (z.counts.open_cases.count ?? 0) > 0
            const blind = (z.blind_spots ?? []).length > 0
            const sel = selZone === `zone:${z.name}`
            const jewels = z.crown_jewels ?? []
            const pick = () => onSelect({ kind: 'zone', name: z.name })
            const label = [
              `Zone ${z.name}`,
              `${countText(z.counts.open_cases)} open cases`,
              `${countText(z.counts.waiting_alerts)} waiting alerts`,
              `${countText(z.counts.contained_machines)} contained machines`,
              blind ? `blind spot: ${(z.blind_spots ?? []).map((s) => s.what).join('; ')}` : '',
            ].filter(Boolean).join(', ')
            return (
              <g key={z.name} className="sm-hit" role="button" tabIndex={0} aria-pressed={sel} aria-label={label} onClick={pick} onKeyDown={onKey(pick)}>
                {sel && <rect x={b.x - 4} y={b.y - 4} width={b.w + 8} height={b.h + 8} rx={13} fill="none" stroke="var(--ac)" strokeWidth={2} />}
                <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={10} fill={blind ? 'url(#sm-hatch)' : 'var(--bg1)'} stroke={open ? 'var(--poor)' : 'var(--ln1)'} strokeWidth={open ? 2 : 1} />
                {/* a solid panel under the text keeps it readable over the hatch */}
                {blind && <rect x={b.x + 1} y={b.y + 1} width={b.w - 2} height={LH * 5 + 2} rx={9} fill="var(--bg1)" />}
                <text x={b.x + 10} y={b.y + 16} fontSize={12} fontWeight={700} fill="var(--tx0)">{fit(z.name, b.w - 20)}</text>
                <text x={b.x + 10} y={b.y + 16 + LH} fontSize={11} fill="var(--tx2)">
                  {fit(jewels.length ? `Crown jewels: ${jewels.join(', ')}` : 'No crown jewel', b.w - 20, 11)}
                </text>
                {countRow(short ? 'Cases' : 'Open cases', z.counts.open_cases, 2, b, open)}
                {countRow(short ? 'Alerts' : 'Waiting alerts', z.counts.waiting_alerts, 3, b)}
                {countRow('Contained', z.counts.contained_machines, 4, b)}
                {blind ? (
                  <text x={b.x + 10} y={b.y + 16 + LH * 5 + 6} fontSize={11} fontWeight={700} fill="var(--tx0)" stroke="var(--bg1)" strokeWidth={3} paintOrder="stroke">
                    {fit(`Blind: ${(z.blind_spots ?? []).map((s) => s.what).join('; ')}`, b.w - 20, 11)}
                  </text>
                ) : (
                  <text x={b.x + 10} y={b.y + 16 + LH * 5 + 6} fontSize={11} fill="var(--tx3)">No blind spot</text>
                )}
              </g>
            )
          })}

          {drawn.map(({ p, d }) => {
            const s = LINE_STYLE[p.state]
            const on = p.key === selPair || p.a === selZone || p.b === selZone
            return <path key={p.key} d={d} fill="none" stroke={on ? 'var(--ac)' : s.stroke} strokeDasharray={s.dash} strokeWidth={s.width + (on ? 1.25 : 0)} strokeLinejoin="round" />
          })}

          {/* marks and hit areas last, so a mark is never under another line */}
          {drawn.map(({ p, d, mark }) => {
            const pick = () => onSelect({ kind: 'pair', key: p.key })
            const services = p.lines.filter((l) => !l.blocked).map((l) => l.service).join(', ')
            return (
              <Fragment key={p.key}>
                <path
                  d={d}
                  className="sm-hit"
                  fill="none"
                  stroke="transparent"
                  strokeWidth={10}
                  role="button"
                  tabIndex={0}
                  aria-pressed={p.key === selPair}
                  aria-label={`Line ${name(p.a)} to ${name(p.b)}, ${services}${p.skips ? ', skips a level' : ''}`}
                  onClick={pick}
                  onKeyDown={onKey(pick)}
                />
                {p.state === 'not_expected' && <NotExpectedMark x={mark.x} y={mark.y + (p.skips ? 18 : 0)} />}
                {p.skips && <SkipMark x={mark.x} y={mark.y} short={narrow} />}
              </Fragment>
            )
          })}
        </svg>
      )}
    </div>
  )
}
