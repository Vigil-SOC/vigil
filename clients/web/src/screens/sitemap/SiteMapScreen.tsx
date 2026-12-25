// The Site map (#7208): each declared zone in its Purdue band with what is open
// in it, and one line per pair of ends from the kept site traffic totals. Drawn
// by hand in SVG (as shared/charts.tsx); the tables below hold the same facts.
// Answers about a line go through the site agent's chat: there is no write here.
import { useCallback, useEffect, useMemo, useRef, useState, type JSX, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { configApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { useWidth } from '../../shared/charts'
import { DataTable, type ColumnDef } from '../../shared/DataTable'
import { refusalOf } from '../../shared/decisionOffer'
import { errorText } from '../../shared/errorText'
import type { ConsoleScreenProps } from '../../shared/types'
import { EmptyState, activateOnKey } from '../../shared/ui'
import { UtcTime } from '../../shared/UtcTime'
import { useOpensScreen } from '../../shell/consoleNav'
import { usePageSnapshot } from '../../shell/pageSnapshot'
import { setSiteHasZones } from '../../shell/siteZones'
import { SITE_AGENT } from '../settings/SiteContextCard'
import './sitemap.css'

type Raw = Schema<'SiteMapResponse'>
type RawLine = Schema<'SiteMapLine'>
type RawZone = Schema<'SiteMapZone'>
type Count = Schema<'SiteMapCount'>
type Source = Schema<'SiteMapSource'>
// the read with its lists filled in, so nothing below reads an absent list as empty by accident
type Line = RawLine & { sources: NonNullable<RawLine['sources']> }
type Zone = Omit<RawZone, 'jewel_links'> & Required<Pick<RawZone, 'owners' | 'roles' | 'crown_jewels' | 'blind_spots' | 'cases'>> & { jewel_links: Line[] }
type MapRead = Omit<Raw, 'zones' | 'links' | 'blocked' | 'unzoned_jewel_links' | 'sources'> & {
  zones: Zone[]
  links: Line[]
  blocked: Line[]
  unzoned_jewel_links: Line[]
  sources: Source[]
}

const lineOf = (l: RawLine): Line => ({ ...l, sources: l.sources ?? [] })
function filled(raw: Raw): MapRead {
  return {
    ...raw,
    zones: (raw.zones ?? []).map((z) => ({
      ...z,
      owners: z.owners ?? [],
      roles: z.roles ?? [],
      crown_jewels: z.crown_jewels ?? [],
      blind_spots: z.blind_spots ?? [],
      cases: z.cases ?? [],
      jewel_links: (z.jewel_links ?? []).map(lineOf),
    })),
    links: (raw.links ?? []).map(lineOf),
    blocked: (raw.blocked ?? []).map(lineOf),
    unzoned_jewel_links: (raw.unzoned_jewel_links ?? []).map(lineOf),
    sources: raw.sources ?? [],
  }
}
type Rect = { x: number; y: number; w: number; h: number }

// Top to bottom, always drawn (epic #7197, decision 2).
const BANDS: [string, string][] = [
  ['5', 'Enterprise network'],
  ['4', 'Business planning and logistics'],
  ['3.5', 'Industrial DMZ'],
  ['3', 'Site operations'],
  ['2', 'Supervisory control'],
  ['1', 'Basic control'],
  ['0', 'Process'],
]
const LEVEL_NAME: Record<string, string> = Object.fromEntries(BANDS)
const HOW_TO_LEVEL = 'Declare one with level: on the zone in site/*.md.'
const HELP = 'A line is a conduit in ISA/IEC 62443 terms: traffic between two zones, or a zone and the internet or undeclared addresses, from the kept daily totals.'
// Above this many lines the map draws only the selected zone's and the skip-level ones (decision 7).
const LINE_LIMIT = 40
const STATE_WORD: Record<Line['state'], string> = {
  expected: 'Expected',
  not_expected: 'Not expected',
  undeclared: 'Not declared',
  declared: 'Declared administrator',
}
const STATE_RANK: Record<Line['state'], number> = { not_expected: 3, undeclared: 2, expected: 1, declared: 0 }
const STATE_COLOR: Record<Line['state'], string> = {
  not_expected: 'var(--poor)',
  undeclared: 'var(--fair)',
  expected: 'var(--tx2)',
  declared: 'var(--tx2)',
}
const NOT_READ_WORD: Record<string, string> = {
  cut_off: 'cut off at the row limit',
  source_failed: 'the source failed',
  no_records: 'no network records',
  no_network_index: 'no network index named',
}

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`
const dayText = (day: string) => new Date(`${day}T00:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' })
const blindText = (what?: string | null) => what || 'not described'
const levelText = (level?: string | null) => (level ? `Level ${level} · ${LEVEL_NAME[level] ?? ''}` : 'No level declared')

function endName(end: string): string {
  const [kind, name] = [end.slice(0, end.indexOf(':')), end.slice(end.indexOf(':') + 1)]
  if (end === 'internet') return 'Internet'
  if (end === 'undeclared') return 'Undeclared addresses'
  if (kind === 'zone') return name
  if (kind === 'crown_jewel') return `${name} (crown jewel)`
  if (kind === 'administrators') return `${name}’s administrators`
  return end
}
const lineKey = (l: Line) => `${l.from}|${l.to}|${l.service}|${l.blocked ? 'blocked' : ''}`
const pairKey = (a: string, b: string) => [a, b].sort().join('|')

/** A count, or the words for why it is not shown: never 0 for an unread count. */
function countText(c: Count): { text: string; full: string; shown: boolean } {
  if (c.count != null) return { text: c.count.toLocaleString(), full: c.count.toLocaleString(), shown: true }
  const full = c.not_shown ?? 'not shown'
  return { text: full.split(':')[0], full, shown: false }
}

/** Each source's connections over the window; sources may overlap, so they are not added. */
const connText = (l: Line) =>
  l.sources.length === 1 ? l.sources[0].connections.toLocaleString() : l.sources.map((s) => `${s.connections.toLocaleString()} ${s.source}`).join(' · ')
const machinesText = (l: Line) =>
  l.sources.map((s) => `${s.from_machines} → ${s.to_machines}${l.sources.length > 1 ? ` ${s.source}` : ''}`).join(' · ')

interface Pair {
  key: string
  a: string
  b: string
  links: Line[]
  state: Line['state']
  skips: boolean
}

// ---------------------------------------------------------------------------
// Drawing

const GAP = 12
const PAD = 12
const BAND_HEAD = 28
const INET_H = 40

interface Layout {
  w: number
  h: number
  bands: { key: string; label: string; y: number; h: number; empty: boolean }[]
  boxes: Map<string, Rect & { zone: Zone }>
  internet: Rect
  undeclared: Rect
}

function layoutOf(zones: Zone[], w: number): Layout {
  const side = w < 640 ? 96 : 150
  const areaW = w - side - GAP
  const boxW = Math.max(120, Math.min(212, areaW - 2 * PAD))
  const perRow = Math.max(1, Math.floor((areaW - 2 * PAD + GAP) / (boxW + GAP)))
  const internet = { x: PAD, y: 6, w: areaW - 2 * PAD, h: INET_H }
  let y = internet.y + INET_H + 26
  const top = y
  const bands: Layout['bands'] = []
  const boxes: Layout['boxes'] = new Map()
  const unlevelled = zones.filter((z) => !z.level || !(z.level in LEVEL_NAME))
  const rows: [string, string, Zone[]][] = BANDS.map(([level, name]) => [level, `${level} · ${name}`, zones.filter((z) => z.level === level)])
  if (unlevelled.length) rows.push(['none', 'No level declared', unlevelled])
  // each band starts one column on from where the one above ended, so a zone is
  // rarely straight above another and lines between bands pass through gaps
  let start = 0
  for (const [key, label, zs] of rows) {
    const boxH = 92 + (zs.some((z) => z.blind_spots.length) ? 18 : 0)
    const lines = Math.ceil(zs.length / perRow)
    const h = BAND_HEAD + (zs.length ? lines * (boxH + GAP) - GAP + PAD : 4)
    const first = zs.length < perRow ? start % perRow : 0
    zs.forEach((zone, i) => {
      boxes.set(zone.name, { x: PAD + ((first + i) % perRow) * (boxW + GAP), y: y + BAND_HEAD + Math.floor(i / perRow) * (boxH + GAP), w: boxW, h: boxH, zone })
    })
    start = first + Math.min(zs.length, perRow)
    bands.push({ key, label, y, h, empty: zs.length === 0 })
    y += h + 2
  }
  const undeclared = { x: areaW + GAP, y: top + (y - top) / 2 - 30, w: side - 4, h: 60 }
  return { w, h: y + 6, bands, boxes, internet, undeclared }
}

/** Where a line from this end leaves it toward (tx, ty): the internet bar is wide, so its point sits above the other end. */
function anchor(r: Rect, tx: number, ty: number, wide: boolean): [number, number] {
  const cx = wide ? Math.min(Math.max(tx, r.x + 24), r.x + r.w - 24) : r.x + r.w / 2
  const cy = r.y + r.h / 2
  const dx = tx - cx
  const dy = ty - cy
  if (!dx && !dy) return [cx, cy]
  const s = Math.min(dx ? r.w / 2 / Math.abs(dx) : Infinity, dy ? r.h / 2 / Math.abs(dy) : Infinity)
  return [cx + dx * s, cy + dy * s]
}

function fit(text: string, px: number, charPx = 6.6): string {
  const n = Math.max(1, Math.floor(px / charPx))
  return text.length > n ? `${text.slice(0, Math.max(1, n - 1))}…` : text
}

type Selection = { kind: 'zone'; name: string } | { kind: 'pair'; key: string } | null

function MapDrawing({
  read, pairs, selection, onSelect,
}: {
  read: MapRead
  pairs: Pair[]
  selection: Selection
  onSelect: (s: Selection) => void
}) {
  const [wrapRef, w] = useWidth()
  const lay = useMemo(() => (w ? layoutOf(read.zones, w) : null), [read.zones, w])
  const touches = (p: Pair) =>
    selection?.kind === 'zone' ? p.a === `zone:${selection.name}` || p.b === `zone:${selection.name}` : selection?.kind === 'pair' && p.key === selection.key
  const many = pairs.length > LINE_LIMIT
  const drawn = many ? pairs.filter((p) => p.skips || touches(p)) : pairs

  const rectOf = (end: string): Rect | null =>
    !lay ? null : end === 'internet' ? lay.internet : end === 'undeclared' ? lay.undeclared : end.startsWith('zone:') ? lay.boxes.get(end.slice(5)) ?? null : null
  const geometry = (p: Pair, i: number) => {
    const ra = rectOf(p.a)
    const rb = rectOf(p.b)
    if (!ra || !rb) return null
    const [pa, pb] = [anchor(ra, rb.x + rb.w / 2, rb.y + rb.h / 2, p.a === 'internet'), anchor(rb, ra.x + ra.w / 2, ra.y + ra.h / 2, p.b === 'internet')]
    const len = Math.hypot(pb[0] - pa[0], pb[1] - pa[1]) || 1
    // a slight bend, alternating, so lines along one row don't sit on each other
    const bend = Math.min(36, len * 0.12) * (i % 2 ? -1 : 1)
    const c = [(pa[0] + pb[0]) / 2 - ((pb[1] - pa[1]) / len) * bend, (pa[1] + pb[1]) / 2 + ((pb[0] - pa[0]) / len) * bend]
    // the mark sits at the curve's middle, or the nearest point along it that is not on a zone box
    const at = (t: number) => [(1 - t) ** 2 * pa[0] + 2 * (1 - t) * t * c[0] + t ** 2 * pb[0], (1 - t) ** 2 * pa[1] + 2 * (1 - t) * t * c[1] + t ** 2 * pb[1]]
    const onBox = ([x, y]: number[]) => [...lay!.boxes.values()].some((r) => x > r.x - 46 && x < r.x + r.w + 46 && y > r.y - 10 && y < r.y + r.h + 10)
    const mid = [0.5, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8].map(at).find((pt) => !onBox(pt)) ?? at(0.5)
    return { d: `M${pa[0].toFixed(1)},${pa[1].toFixed(1)} Q${c[0].toFixed(1)},${c[1].toFixed(1)} ${pb[0].toFixed(1)},${pb[1].toFixed(1)}`, mid }
  }
  const shapes = drawn.map((p, i) => ({ p, g: geometry(p, i), on: touches(p) })).filter((s) => s.g)
  const dim = selection !== null

  const lineEl = (s: (typeof shapes)[number]) => {
    const { p, g, on } = s
    const label = `${endName(p.a)} and ${endName(p.b)}: ${STATE_WORD[p.state]}${p.skips ? ', skips a level' : ''}`
    return (
      <g
        key={p.key}
        className="sm-line"
        role="button"
        tabIndex={0}
        aria-label={label}
        onClick={() => onSelect({ kind: 'pair', key: p.key })}
        onKeyDown={activateOnKey(() => onSelect({ kind: 'pair', key: p.key }))}
        style={{ opacity: dim && !on ? 0.3 : 1 }}
      >
        <title>{label}</title>
        <path d={g!.d} fill="none" stroke="transparent" strokeWidth={12} />
        <path
          d={g!.d}
          fill="none"
          style={{ stroke: STATE_COLOR[p.state] }}
          strokeWidth={(p.state === 'not_expected' ? 2.5 : 1.5) + (on ? 1 : 0)}
          strokeDasharray={p.state === 'undeclared' ? '6 4' : undefined}
        />
      </g>
    )
  }
  // the marks say what the dash says, in words, and the skip-level one says what it skips
  const markEl = (s: (typeof shapes)[number]) => {
    const { p, g, on } = s
    const [mx, my] = g!.mid
    const parts: ReactNode[] = []
    let x = 0
    if (p.state === 'not_expected') {
      parts.push(
        <g key="x" transform={`translate(${x},0)`}>
          <circle cx={8} cy={0} r={8} style={{ fill: 'var(--poor-bg)', stroke: 'var(--poor)' }} />
          <path d="M4.5,-3.5 L11.5,3.5 M11.5,-3.5 L4.5,3.5" style={{ stroke: 'var(--poor)' }} strokeWidth={1.6} />
        </g>,
      )
      x += 20
    }
    if (p.skips) {
      parts.push(
        <g key="s" transform={`translate(${x},0)`}>
          <rect x={0} y={-9} width={84} height={18} rx={9} style={{ fill: 'var(--bg1)', stroke: 'var(--tx1)' }} />
          <text x={42} y={4} textAnchor="middle" className="sm-mark-text">skips a level</text>
        </g>,
      )
      x += 84
    }
    if (!parts.length) return null
    return (
      <g key={`m-${p.key}`} transform={`translate(${(mx - x / 2).toFixed(1)},${my.toFixed(1)})`} style={{ opacity: dim && !on ? 0.4 : 1 }} aria-hidden>
        {parts}
      </g>
    )
  }

  const zoneEl = ({ x, y, w: bw, h, zone }: Rect & { zone: Zone }) => {
    const open = zone.counts.open_cases.count ?? 0
    const blind = zone.blind_spots.length > 0
    const on = selection?.kind === 'zone' && selection.name === zone.name
    const counts: [string, Count][] = [
      ['Cases', zone.counts.open_cases],
      ['Alerts', zone.counts.waiting_alerts],
      ['Contained', zone.counts.contained_machines],
    ]
    const colW = (bw - 24) / 3
    const label = [
      `Zone ${zone.name}, ${levelText(zone.level)}`,
      ...counts.map(([name, c]) => `${name} ${countText(c).full}`),
      ...(blind ? [`Blind spot: ${zone.blind_spots.map((s) => blindText(s.what)).join('; ')}`] : []),
    ].join('. ')
    return (
      <g
        key={zone.name}
        className="sm-zone"
        role="button"
        tabIndex={0}
        aria-label={label}
        aria-pressed={on}
        onClick={() => onSelect(on ? null : { kind: 'zone', name: zone.name })}
        onKeyDown={activateOnKey(() => onSelect(on ? null : { kind: 'zone', name: zone.name }))}
      >
        <title>{label}</title>
        <rect
          x={x} y={y} width={bw} height={h} rx={10}
          style={{ fill: blind ? 'var(--fair-bg)' : 'var(--bg1)', stroke: on ? 'var(--ac)' : blind ? 'var(--fair)' : open ? 'var(--poor)' : 'var(--ln1)' }}
          strokeWidth={on ? 2 : open ? 1.5 : 1}
          strokeDasharray={blind && !on ? '5 3' : undefined}
        />
        {open > 0 && <rect x={x} y={y + 8} width={4} height={h - 16} rx={2} style={{ fill: 'var(--poor)' }} />}
        <text x={x + 12} y={y + 20} className="sm-zone-name">{fit(zone.name, bw - 24, 7.6)}</text>
        <text x={x + 12} y={y + 37} className="sm-zone-sub">
          {zone.crown_jewels.length ? fit(`◆ ${zone.crown_jewels.join(', ')}`, bw - 24) : 'No crown jewel'}
        </text>
        {counts.map(([name, c], i) => {
          const t = countText(c)
          const hot = name === 'Cases' && t.shown && open > 0
          return (
            <g key={name}>
              <text x={x + 12 + i * colW} y={y + 58} className="sm-zone-sub">{name}</text>
              <text x={x + 12 + i * colW} y={y + 77} className={t.shown ? 'sm-zone-num' : 'sm-zone-none'} style={hot ? { fill: 'var(--poor)' } : undefined}>
                {t.shown ? t.text : fit(t.text, colW - 4, 6)}
              </text>
            </g>
          )
        })}
        {blind && (
          <text x={x + 12} y={y + h - 10} className="sm-zone-blind">
            {fit(`Blind: ${zone.blind_spots.map((s) => blindText(s.what)).join('; ')}`, bw - 24)}
          </text>
        )}
      </g>
    )
  }

  return (
    <div ref={wrapRef} className="sm-svg-wrap" style={{ height: lay?.h ?? 200 }}>
      {lay && (
        <svg width={lay.w} height={lay.h} viewBox={`0 0 ${lay.w} ${lay.h}`} className="sm-svg" role="group" aria-label="Site map: zones by Purdue level and the lines between them">
          {lay.bands.map((b, i) => (
            <g key={b.key}>
              <rect
                x={0} y={b.y} width={lay.undeclared.x - GAP / 2} height={b.h} rx={8}
                style={{ fill: i % 2 ? 'var(--bg2)' : 'var(--bg0)', stroke: b.key === 'none' ? 'var(--ln2)' : 'var(--ln0)' }}
                strokeDasharray={b.key === 'none' ? '4 3' : undefined}
              />
              <text x={PAD} y={b.y + 18} className="sm-band">
                {fit(b.label, lay.undeclared.x - 2 * PAD, 7)}
                {b.empty && <tspan className="sm-band-empty"> · no zone</tspan>}
              </text>
            </g>
          ))}
          <g aria-hidden>
            <rect {...rectProps(lay.internet)} rx={8} style={{ fill: 'var(--bg2)', stroke: 'var(--ln2)' }} />
            <text x={lay.internet.x + lay.internet.w / 2} y={lay.internet.y + 25} textAnchor="middle" className="sm-end">Internet</text>
            <rect {...rectProps(lay.undeclared)} rx={8} style={{ fill: 'var(--bg2)', stroke: 'var(--ln2)' }} strokeDasharray="4 3" />
            <text x={lay.undeclared.x + lay.undeclared.w / 2} y={lay.undeclared.y + 26} textAnchor="middle" className="sm-end">Undeclared</text>
            <text x={lay.undeclared.x + lay.undeclared.w / 2} y={lay.undeclared.y + 44} textAnchor="middle" className="sm-zone-sub">addresses</text>
          </g>
          {shapes.filter((s) => !s.on).map(lineEl)}
          {[...lay.boxes.values()].map(zoneEl)}
          {shapes.filter((s) => s.on).map(lineEl)}
          {shapes.map(markEl)}
        </svg>
      )}
    </div>
  )
}
const rectProps = (r: Rect) => ({ x: r.x, y: r.y, width: r.w, height: r.h })

function Legend() {
  const sample = (state: Line['state'], dash?: string, width = 1.5) => (
    <svg width={34} height={12} aria-hidden>
      <path d="M1,6 L33,6" style={{ stroke: STATE_COLOR[state] }} strokeWidth={width} strokeDasharray={dash} />
    </svg>
  )
  return (
    <ul className="sm-legend" aria-label="Key">
      <li>{sample('expected')} Expected</li>
      <li>{sample('undeclared', '6 4')} Not declared (dashed)</li>
      <li>{sample('not_expected', undefined, 2.5)} <span className="sm-legend-x" aria-hidden>×</span> Not expected</li>
      <li><span className="sm-legend-skip">skips a level</span> ends more than one band apart, or across 3.5 without ending in it</li>
      <li><span className="sm-legend-bar" aria-hidden /> Holds an open case</li>
      <li><span className="sm-legend-blind" aria-hidden /> Blind spot</li>
    </ul>
  )
}

// ---------------------------------------------------------------------------
// Header: the window, when the totals were read, and any day not read

function sourceLine(s: Source): string {
  const by = (state: string) => (s.by_day ?? []).filter((d) => d.state === state)
  const parts = [`${s.source}: read ${s.read} of ${s.of} days`]
  const notRead = by('not_read')
  if (notRead.length) parts.push(`not read ${notRead.map((d) => `${dayText(d.day)} (${NOT_READ_WORD[d.reason ?? ''] ?? d.reason ?? 'not read'})`).join(', ')}`)
  const none = by('no_read_yet')
  if (none.length) parts.push(`no read kept for ${none.map((d) => dayText(d.day)).join(', ')}`)
  const first = by('first_pass_only')
  if (first.length) parts.push(`first pass only ${first.map((d) => dayText(d.day)).join(', ')}: only crown jewel traffic and admin-type access were read`)
  return parts.join('; ')
}

function WindowHead({ read, days, onDays }: { read: MapRead; days: number; onDays: (n: number) => void }) {
  const w = read.window
  if (!w) return null
  const choices = [...new Set([...(w.choices ?? []), w.days])].sort((a, b) => a - b)
  const gaps = read.sources.filter((s) => s.read < s.of || s.first_pass_only)
  return (
    <div className="sm-head">
      <div className="sm-head-row">
        {choices.length > 1 && (
          <span className="range-seg" role="tablist" aria-label="Window">
            {choices.map((n) => (
              <button key={n} type="button" role="tab" aria-selected={n === days} onClick={() => onDays(n)}>
                {n === 1 ? '1 day' : `${n} days`}
              </button>
            ))}
          </span>
        )}
        <span className="sm-meta">
          {dayText(w.first)} – {dayText(w.last)}, {plural(w.days, 'closed UTC day')} · Totals last read{' '}
          {w.last_read_at ? <UtcTime at={w.last_read_at} utc /> : 'never'}
        </span>
      </div>
      {gaps.length > 0 && (
        <ul className="sm-gaps">
          {gaps.map((s) => <li key={s.source}>{sourceLine(s)}. A day not read is not a day with no traffic.</li>)}
        </ul>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// The selection panel

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="sm-facts">
      {rows.map(([k, v]) => (
        <div key={k}><dt>{k}</dt><dd>{v}</dd></div>
      ))}
    </dl>
  )
}

function ZonePanel({ zone, read, noTraffic, openCase }: { zone: Zone; read: MapRead; noTraffic: boolean; openCase: (id: string) => void }) {
  const opens = useOpensScreen()
  const end = `zone:${zone.name}`
  const traffic = [...read.links, ...read.blocked, ...zone.jewel_links]
    .filter((l) => l.from === end || l.to === end || zone.jewel_links.includes(l))
    .sort((a, b) => STATE_RANK[b.state] - STATE_RANK[a.state] || a.service.localeCompare(b.service))
  const casesHref = `/cases?zone=${encodeURIComponent(zone.name)}&team=all`
  const alertsHref = `/triage?zone=${encodeURIComponent(zone.name)}&range=all&state=queued`
  const cases = countText(zone.counts.open_cases)
  const alerts = countText(zone.counts.waiting_alerts)
  return (
    <>
      <h2 className="sm-panel-title">{zone.name}</h2>
      <p className="sm-panel-sub">
        {levelText(zone.level)}
        {!zone.level && ` · ${HOW_TO_LEVEL}`}
      </p>
      {zone.description && <p className="sm-prose">{zone.description}</p>}
      <Facts
        rows={[
          ['Owners', zone.owners.length ? zone.owners.map((o) => o.unassigned ? `${o.team} (${o.unassigned})` : o.team).join(', ') : 'None declared'],
          ['Roles', zone.roles.length ? zone.roles.join(', ') : 'None'],
          ['Crown jewels', zone.crown_jewels.length ? zone.crown_jewels.join(', ') : 'None'],
          ['Blind spots', zone.blind_spots.length ? zone.blind_spots.map((s) => `${blindText(s.what)}${s.file ? ` (${s.file}:${s.line})` : ''}`).join('; ') : 'None'],
          ['Open cases', cases.full],
          ['Waiting alerts', alerts.full],
          ['Contained machines', countText(zone.counts.contained_machines).full],
          ['Declared in', zone.file ? `${zone.file}:${zone.line}` : '—'],
        ]}
      />
      {zone.cases.length > 0 && (
        <ul className="sm-cases" aria-label="Open cases">
          {zone.cases.map((c) => (
            <li key={c.case_id}>
              <button type="button" className="sm-case" onClick={() => openCase(c.case_id)}>
                <span className="sm-mono">{c.case_id}</span> {c.title}
                {c.priority && <span className="sm-quiet"> · {c.priority}</span>}
              </button>
            </li>
          ))}
          {zone.cases_left_out > 0 && <li className="sm-quiet">and {plural(zone.cases_left_out, 'more case')}</li>}
        </ul>
      )}
      <div className="sm-links">
        {cases.shown && opens(casesHref) && <Link to={casesHref}>Open cases in {zone.name} ({cases.text})</Link>}
        {alerts.shown && opens(alertsHref) && <Link to={alertsHref}>Waiting alerts in {zone.name} ({alerts.text})</Link>}
      </div>
      <h3 className="sm-panel-h">Traffic in and out by service</h3>
      {traffic.length === 0 ? (
        <p className="sm-quiet">{noTraffic || !read.window ? 'Traffic is not read yet: no line can be shown.' : 'No line to or from this zone in the window.'}</p>
      ) : (
        <ul className="sm-traffic">
          {traffic.map((l) => (
            <li key={lineKey(l)}>
              <span className="sm-dir">{l.from === end ? 'Out' : l.to === end ? 'In' : 'Jewel'}</span>{' '}
              {l.from === end ? `to ${endName(l.to)}` : l.to === end ? `from ${endName(l.from)}` : `${endName(l.from)} → ${endName(l.to)}`} · {l.service} ·{' '}
              <span className="sm-mono">{connText(l)}</span> connections ·{' '}
              <b style={{ color: STATE_COLOR[l.state] }}>{l.blocked ? 'Blocked' : STATE_WORD[l.state]}</b>
            </li>
          ))}
        </ul>
      )}
    </>
  )
}

function PairPanel({
  links, read, openChat,
}: {
  links: Line[]
  read: MapRead
  openChat?: ConsoleScreenProps['openChat']
}) {
  const { can } = useAuth()
  const canAnswer = !!openChat && can('post /api/claude/chat/stream')
  const levels = Object.fromEntries(read.zones.map((z) => [`zone:${z.name}`, z.level]))
  const readOf = (source: string) => read.sources.find((s) => s.source === source)
  const days = read.window?.days ?? 0
  const [a, b] = [links[0].from, links[0].to].sort()
  const seen = (l: Line) =>
    l.sources
      .map((s) => {
        const r = readOf(s.source)
        return `${s.source}: ${s.connections.toLocaleString()} connections on ${s.days} of ${r ? `${r.read} days read` : `${days} days`}, about ${s.from_machines} machines in ${endName(l.from)} and ${s.to_machines} in ${endName(l.to)} on the busiest day`
      })
      .join('; ')
  // The person's own turn is the answer; the site agent drafts it into the proposal.
  const ask = (l: Line, expected: boolean) =>
    openChat?.(
      expected
        ? `The link from ${l.from} to ${l.to} over ${l.service} is expected. Seen in the last ${days} days: ${seen(l)}. Add it to the site proposal as an expected link.`
        : `The link from ${l.from} to ${l.to} over ${l.service} should not be there. Seen in the last ${days} days: ${seen(l)}. Add it to the site proposal as a link with expected: false.`,
      { agent: SITE_AGENT },
    )
  return (
    <>
      <h2 className="sm-panel-title">{endName(a)} ↔ {endName(b)}</h2>
      <p className="sm-panel-sub">
        {[a, b].map((e) => (e in levels ? `${endName(e)}: ${levelText(levels[e])}` : endName(e))).join(' · ')}
      </p>
      {links.some((l) => l.skips_level) && (
        <p className="sm-skip">Skips a level: its ends are more than one band apart, or it crosses 3.5 (the industrial DMZ) without ending there.</p>
      )}
      {links.map((l) => (
        <div key={lineKey(l)} className="sm-link">
          <p className="sm-link-head">
            {endName(l.from)} → {endName(l.to)} · {l.service}
          </p>
          <p className="sm-link-state" style={{ color: STATE_COLOR[l.state] }}>
            {l.blocked ? 'Blocked: attempted and refused' : STATE_WORD[l.state]}
            {l.admin && ' · admin-type access to a crown jewel'}
            {l.direction_known === false && ' · direction not known'}
          </p>
          <Facts
            rows={[
              ['Connections', connText(l)],
              ['Machines (busiest day)', machinesText(l)],
              ['Days seen', l.sources.map((s) => `${s.days} of ${readOf(s.source)?.read ?? days} read${l.sources.length > 1 ? ` (${s.source})` : ''}`).join(' · ')],
              ...(l.may_overlap ? [['Sources', 'Seen by more than one source: they may overlap, so counts are not added'] as [string, string]] : []),
              ...(l.blind_spots?.length ? [['Blind spot', l.blind_spots.join('; ')] as [string, string]] : []),
            ]}
          />
          {l.state === 'undeclared' && !l.blocked && canAnswer && (
            <div className="sm-answer">
              <button type="button" className="btn" onClick={() => ask(l, true)}>Expected</button>
              <button type="button" className="btn" onClick={() => ask(l, false)}>Not expected</button>
            </div>
          )}
        </div>
      ))}
    </>
  )
}

// ---------------------------------------------------------------------------

export default function SiteMapScreen({ openChat, openCase, goSettings }: ConsoleScreenProps): JSX.Element {
  const { user, can } = useAuth()
  const [days, setDays] = useState(7)
  const [read, setRead] = useState<MapRead | null>(null)
  const [failed, setFailed] = useState<{ text: string; refused: boolean } | null>(null)
  const [selection, setSelection] = useState<Selection>(null)
  const [tick, setTick] = useState(0)
  const panelRef = useRef<HTMLElement>(null)

  useEffect(() => {
    let live = true
    configApi.getSiteMap(days)
      .then((res) => {
        if (!live) return
        const next = filled(res.data)
        setRead(next)
        setFailed(null)
        setSiteHasZones(user?.user_id, next.declared && next.zones.length > 0)
      })
      .catch((e) => {
        if (!live) return
        const refused = refusalOf(e) === 'permission'
        setFailed({ refused, text: refused ? 'Your role can’t read platform settings.' : errorText(e, 'The site map did not load.') })
      })
    return () => { live = false }
  }, [days, tick, user?.user_id])

  // One line per pair of ends; a pair reads as its worst state and skips a level if any of its lines does.
  const pairs = useMemo<Pair[]>(() => {
    const by = new Map<string, Pair>()
    for (const l of read?.links ?? []) {
      if (l.from === l.to) continue
      const key = pairKey(l.from, l.to)
      const [a, b] = [l.from, l.to].sort()
      const p = by.get(key) ?? { key, a, b, links: [], state: 'declared', skips: false }
      p.links.push(l)
      if (STATE_RANK[l.state] >= STATE_RANK[p.state]) p.state = l.state
      p.skips ||= !!l.skips_level
      by.set(key, p)
    }
    return [...by.values()].sort((x, y) => STATE_RANK[y.state] - STATE_RANK[x.state] || x.key.localeCompare(y.key))
  }, [read])

  // Every line the read holds, once: the drawn ones, blocked, and those to a crown jewel.
  const allLines = useMemo<Line[]>(() => {
    if (!read) return []
    const seen = new Map<string, Line>()
    for (const l of [...read.links, ...read.blocked, ...read.zones.flatMap((z) => z.jewel_links), ...read.unzoned_jewel_links]) seen.set(lineKey(l), l)
    return [...seen.values()]
  }, [read])

  const select = useCallback((s: Selection, fromTable = false) => {
    setSelection(s)
    if (fromTable) requestAnimationFrame(() => panelRef.current?.scrollIntoView({ block: 'nearest' }))
  }, [])

  usePageSnapshot('sitemap', read?.declared ? [
    `Site map, last ${read.window?.days ?? days} days. Zones (zone | level | open cases | waiting alerts | contained | blind spots):`,
    ...read.zones.map((z) => [z.name, z.level ?? 'no level', countText(z.counts.open_cases).full, countText(z.counts.waiting_alerts).full, countText(z.counts.contained_machines).full, z.blind_spots.map((s) => blindText(s.what)).join('; ') || '-'].join(' | ')),
    'Lines (from | to | service | state | skips a level | connections):',
    ...allLines.slice(0, 120).map((l) => [l.from, l.to, l.service, l.blocked ? 'blocked' : l.state, l.skips_level ? 'yes' : 'no', connText(l)].join(' | ')),
  ].join('\n') : '')

  const zoneColumns = useMemo<ColumnDef<Zone>[]>(() => [
    { key: 'zone', label: 'Zone', render: (z) => <b>{z.name}</b> },
    { key: 'level', label: 'Level', render: (z) => (z.level ? `${z.level} · ${LEVEL_NAME[z.level] ?? ''}` : 'No level declared') },
    ...([['open_cases', 'Open cases'], ['waiting_alerts', 'Waiting alerts'], ['contained_machines', 'Contained']] as const).map(([k, label]): ColumnDef<Zone> => ({
      key: k,
      label,
      render: (z) => {
        const t = countText(z.counts[k])
        return t.shown ? <span className="sm-mono">{t.text}</span> : <span className="sm-quiet">{t.full}</span>
      },
    })),
    { key: 'jewels', label: 'Crown jewels', render: (z) => z.crown_jewels.join(', ') || '—' },
    { key: 'blind', label: 'Blind spots', render: (z) => <span className="sm-wrap">{z.blind_spots.map((s) => blindText(s.what)).join('; ') || '—'}</span> },
  ], [])

  const readDays = useCallback((source: string) => read?.sources.find((s) => s.source === source)?.read ?? read?.window?.days ?? 0, [read])
  const lineColumns = useMemo<ColumnDef<Line>[]>(() => [
    { key: 'from', label: 'From', render: (l) => endName(l.from) },
    { key: 'to', label: 'To', render: (l) => endName(l.to) },
    { key: 'service', label: 'Service', render: (l) => l.service },
    { key: 'state', label: 'State', render: (l) => <span style={{ color: STATE_COLOR[l.state] }}>{l.blocked ? 'Blocked' : STATE_WORD[l.state]}</span> },
    { key: 'skips', label: 'Skips a level', render: (l) => (l.skips_level ? 'Skips a level' : '—') },
    { key: 'conn', label: 'Connections', render: (l) => <span className="sm-mono">{connText(l)}</span> },
    { key: 'machines', label: 'Machines (busiest day)', render: (l) => <span className="sm-mono">{machinesText(l)}</span> },
    { key: 'days', label: 'Days seen', render: (l) => l.sources.map((s) => `${s.days} of ${readDays(s.source)} read${l.sources.length > 1 ? ` ${s.source}` : ''}`).join(' · ') },
    { key: 'sources', label: 'Sources', render: (l) => l.sources.map((s) => s.source).join(', ') },
  ], [readDays])

  if (failed && !read) {
    return (
      <div className="sm-page">
        {failed.refused
          ? <EmptyState icon="lock" title="Site map not shown" body={failed.text} />
          : <EmptyState error icon="alert" title="Couldn’t load the site map" body={failed.text} primary={{ label: 'Retry', onClick: () => setTick((n) => n + 1), icon: 'refresh' }} />}
      </div>
    )
  }
  if (!read) return <div className="sm-page"><EmptyState loading icon="link" title="Loading the site map…" /></div>
  if (!read.declared || read.zones.length === 0) {
    const canChat = !!openChat && can('post /api/claude/chat/stream')
    return (
      <div className="sm-page">
        <EmptyState
          icon="link"
          title="No zones declared"
          body={`${read.declared ? 'The applied site/ revision declares no zone' : 'No site/ revision is applied'}, so there is nothing to draw. A zone is an entry under zones: in site/*.md, with level: for its Purdue band. The site context agent can draft one from what Vigil has seen.`}
          primary={canChat ? { label: 'Describe this site with Vigil', onClick: () => openChat?.(undefined, { agent: SITE_AGENT }), icon: 'sparkle' } : undefined}
          secondary={{ label: 'Open the site in Settings', onClick: () => goSettings('autoinvestigate'), icon: 'gear' }}
        />
      </div>
    )
  }

  const selectedZone = selection?.kind === 'zone' ? read.zones.find((z) => z.name === selection.name) : undefined
  const selectedLines = selection?.kind === 'pair' ? allLines.filter((l) => pairKey(l.from, l.to) === selection.key) : []
  const noTraffic = allLines.length === 0 && !read.sources.some((s) => s.read > 0)
  const unlevelled = read.zones.some((z) => !z.level)
  const why = read.traffic_not_checked?.replace(/^not checked: /, '')

  return (
    <div className="sm-page">
      <WindowHead read={read} days={days} onDays={(n) => { setDays(n); setSelection(null); setTick((t) => t + 1) }} />
      {failed && (
        <div className="sm-notice" role="alert">
          The {plural(days, 'day')} window did not load: {failed.text} Still showing the last {plural(read.window?.days ?? 0, 'day')}.{' '}
          <button type="button" className="btn ghost" onClick={() => setTick((t) => t + 1)}>Retry</button>
        </div>
      )}
      <p className="sm-help">{HELP}</p>
      {noTraffic && (
        <div className="sm-notice" role="status">
          <b>Traffic is not read yet{why ? `: ${why}` : ''}.</b> The zones and what is open in them are drawn, with no line. Site traffic is read only when a
          binding has a traffic part and the site module is on, and only for UTC days that have closed
          {read.window?.kept_days === 0 ? ': no day is kept yet' : ''}.
        </div>
      )}
      {!noTraffic && why && <div className="sm-notice" role="status">Traffic {why}.</div>}
      <div className="sm-main">
        <section className="sm-card sm-map" aria-label="Map">
          {pairs.length > LINE_LIMIT && (
            <p className="sm-many" role="status">
              {plural(pairs.length, 'line')}: above {LINE_LIMIT} the map draws only the lines that skip a level
              {selection ? ' and the selected zone’s' : '; pick a zone to draw its lines'}. Every line is in the table.
            </p>
          )}
          <MapDrawing read={read} pairs={pairs} selection={selection} onSelect={select} />
          <Legend />
          {unlevelled && <p className="sm-quiet">A zone with no level sits in the last row. {HOW_TO_LEVEL}</p>}
        </section>
        <aside ref={panelRef} className="sm-card sm-panel" aria-label="Selected" aria-live="polite">
          {selectedZone ? (
            <ZonePanel zone={selectedZone} read={read} noTraffic={noTraffic} openCase={openCase} />
          ) : selectedLines.length ? (
            <PairPanel links={selectedLines} read={read} openChat={openChat} />
          ) : (
            <p className="sm-quiet">Pick a zone or a line, on the map or in the tables, to see its facts here.</p>
          )}
          {selection && <button type="button" className="btn ghost sm-clear" onClick={() => setSelection(null)}>Clear selection</button>}
        </aside>
      </div>
      <section className="sm-tables" aria-label="The map as tables">
        <div className="sm-card sm-table-card">
          <h2 className="sm-table-title">Zones ({read.zones.length})</h2>
          <div className="sm-table-scroll">
            <DataTable className="tbl sm-tbl" columns={zoneColumns} rows={read.zones} rowKey={(z) => z.name} onRowClick={(z) => select({ kind: 'zone', name: z.name }, true)} />
          </div>
        </div>
        <div className="sm-card sm-table-card">
          <h2 className="sm-table-title">Lines ({allLines.length})</h2>
          <div className="sm-table-scroll">
            <DataTable
              className="tbl sm-tbl"
              columns={lineColumns}
              rows={allLines}
              rowKey={lineKey}
              onRowClick={(l) => select({ kind: 'pair', key: pairKey(l.from, l.to) }, true)}
              emptyMessage={noTraffic ? 'Traffic is not read yet.' : 'No line in this window.'}
            />
          </div>
        </div>
      </section>
    </div>
  )
}
