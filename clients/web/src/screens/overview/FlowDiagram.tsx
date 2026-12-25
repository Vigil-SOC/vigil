import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties } from 'react'
import { Link } from 'react-router-dom'
import { Icon, type IconName } from '../../shared/icons'
import { InfoTip } from '../../shared/InfoTip'
import { NotMeasured } from '../../shared/NotMeasured'
import { useSourceBadge } from '../../shared/useSourceBadge'
import { VigilMark } from '../../shared/VigilLogo'
import { RangeToggle } from '../../shared/RangeToggle'
import { falseCloseText } from '../../shared/autonomy'
import { rangeWhen, withRange } from '../../shared/countRange'
import { analyticsApi, type AgreementTally, type CountRange, type OverviewOutcome, type OverviewPayload } from '../../services/api'
import './overview.css'
import { refusalOf } from '../../shared/decisionOffer'
import { useAuth } from '../../contexts/AuthContext'
import { useOpensScreen } from '../../shell/consoleNav'
import { layoutOutcomes } from './outcomeLayout'

const CONNECT_DATA = '/settings?section=data'
const EMPTY_TEXT =
  'Nothing is connected yet. Connect a source on the left and its alerts flow through the Vigil engine to the outcomes on the right.'
const MAX_SOURCES = 7
// Triage files an alert with no data source under this chip
const UNKNOWN_SOURCE = 'Unknown'
const MIN_W = 640
// The automatic-resolution node adds the fleet's 30-day false-close line under its case count.
const RATE_H = 84
const RATE_SLOT = 92
const SRC_DOT_X = 206
const SRC_NODE_W = 196
const SLOT_W = 236
const SLOT_DOT_X = 246
const ENGINE_R = 52
const ENGINE_MAX = 1.6 // the engine grows with the diagram's height, up to this scale

// The nodes that open Cases: Overview counts alerts there, Cases lists cases, so the sub-line says how many.
const CASE_NODES = new Set(['resolved_auto', 'resolved_person', 'resolved_jira', 'resolved_other', 'working', 'case_idle', 'needs_you'])
// The other closers' node lists each exact kind under its case line, two to a line; the title says it in full.
const CLOSER_H = 15
const CLOSER_WORD: Record<string, string> = { chat: 'chat', api_token: 'API token', mcp: 'MCP client', local: 'local account', unrecorded: 'not recorded' }
const closersOf = (o: OverviewOutcome) => (o.state === 'resolved_other' ? o.closers ?? [] : [])
const closerLines = (o: OverviewOutcome) => Math.ceil(closersOf(o).length / 2)
const closerHref = (kind: string) => `/cases?state=closed&closed_by=${kind}`
const cases = (n: number) => `in ${n.toLocaleString('en-US')} case${n === 1 ? '' : 's'}`
const OUTCOME_COLOR: Record<string, string> = {
  resolved_auto: 'var(--good)',
  resolved_person: 'var(--vio)',
  resolved_jira: 'var(--fair)',
  resolved_other: 'var(--tx2)',
  working: 'var(--ac)',
  case_idle: 'var(--fair)',
  needs_you: 'var(--poor)',
  dismissed: 'var(--tx3)',
  excluded: 'var(--tx3)',
  scoring: 'var(--fair)',
  waiting: 'var(--tx3)',
}
// OV-P1: where a populated outcome's count opens, and what it opens. Outcomes in a case open
// Cases on the matching chip; the others open the Triage queue on the matching state.
const OUTCOME_LINK: Record<string, [string, string]> = {
  resolved_auto: ['/cases?state=closed&closed_by=run', "Opens the cases Vigil's own runs closed"],
  resolved_person: ['/cases?state=closed&closed_by=person', 'Opens the cases a person closed'],
  resolved_jira: ['/cases?state=closed&closed_by=jira', 'Opens the cases closed from Jira'],
  working: ['/cases?working=1', 'Opens the cases with a run assigned or executing'],
  case_idle: ['/cases?idle=1', 'Opens the idle cases'],
  needs_you: ['/cases?needs_you=1', 'Opens the cases that need you'],
  dismissed: ['/triage?state=dismissed', 'Opens the Triage queue at alerts dismissed as noise'],
  excluded: ['/triage?state=excluded', 'Opens the Triage queue at alerts naming an excluded IP'],
  scoring: ['/triage?state=queued&kind=detection', 'Opens the Triage queue at alerts waiting for triage'],
  waiting: ['/triage?state=not_picked_up', 'Opens the Triage queue at alerts no one picked up'],
}
const SLOTS: { label: string; sub: string; icon: IconName }[] = [
  { label: 'Connect a SIEM', sub: 'Splunk, Sentinel or Elastic', icon: 'search' },
  { label: 'Connect an EDR', sub: 'CrowdStrike or Defender', icon: 'shield' },
  { label: 'Connect identity', sub: 'Okta or Entra ID', icon: 'user' },
  { label: 'Connect the LogLM pipeline', sub: 'Scores your network flows', icon: 'bolt' },
]

type Hover = { kind: 'src' | 'out'; key: string } | null
interface SrcNode { key: string; label: string; icon: IconName; logo?: string; count: number; href: string | null }

const fmt = (n: number) => n.toLocaleString('en-US')
const alerts = (n: number) => `${fmt(n)} alert${n === 1 ? '' : 's'}`
const rowY = (i: number, n: number, h: number, pad: number, cy: number) =>
  n <= 1 ? cy : pad + (i * (h - 2 * pad)) / (n - 1)

function strand(xa: number, ya: number, xb: number, yb: number) {
  const dx = xb - xa
  return `M ${xa} ${ya} C ${xa + dx * 0.52} ${ya}, ${xb - dx * 0.46} ${yb}, ${xb} ${yb}`
}

// The wrap's inner size, plus the height of its sideways scrollbar (0 when none shows)
function useSize() {
  const ref = useRef<HTMLDivElement>(null)
  const [size, setSize] = useState({ w: 0, h: 0, bar: 0 })
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const measure = () => setSize({ w: el.clientWidth, h: el.clientHeight, bar: el.offsetHeight - el.clientHeight })
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  return [ref, Math.max(MIN_W, size.w), size.h, size.bar] as const
}

function Particle({ path, color, dur, delay }: { path: string; color: string; dur: number; delay: number }) {
  return (
    <g className="ov-particle" style={{ color }}>
      <circle r="3.6" fill="currentColor" opacity="0.22" />
      <circle r="1.5" fill="currentColor" />
      <circle r="0.7" fill="#fff" />
      <animateMotion dur={`${dur}s`} begin={`${-delay}s`} repeatCount="indefinite" path={path} />
    </g>
  )
}

function Engine({ cx, cy, s, idle }: { cx: number; cy: number; s: number; idle: boolean }) {
  return (
    <div
      className={`ov-engine${idle ? ' idle' : ''}`}
      style={{ left: cx - 92 * s, top: cy - 92 * s, '--ov-s': s } as CSSProperties}
      aria-hidden="true"
    >
      <svg width={184 * s} height={184 * s} viewBox="-92 -92 184 184">
        <defs>
          <radialGradient id="ov-glow">
            <stop offset="0" style={{ stopColor: 'var(--ac)', stopOpacity: idle ? 0.1 : 0.34 }} />
            <stop offset="0.55" style={{ stopColor: 'var(--ac)', stopOpacity: 0.1 }} />
            <stop offset="1" style={{ stopColor: 'var(--ac)', stopOpacity: 0 }} />
          </radialGradient>
        </defs>
        <circle className="ov-glow" r="62" fill="url(#ov-glow)" />
        <circle r="88" className="ov-ring" stroke="var(--tx3)" strokeOpacity={idle ? 0.2 : 0.35} strokeWidth="5" strokeDasharray="0.9 5.3" />
        {idle && <circle r="66" className="ov-ring" stroke="var(--tx2)" strokeOpacity="0.22" strokeWidth="2" strokeDasharray="0 9" />}
        {!idle && (
          <>
            <circle r="78" className="ov-ring spin" style={{ animationDuration: '110s' }} stroke="var(--tx2)" strokeOpacity="0.5" strokeWidth="2.2" strokeDasharray="0 7.2" />
            <circle r="66" className="ov-ring spin rev" style={{ animationDuration: '80s' }} stroke="var(--tx1)" strokeOpacity="0.35" strokeWidth="2" strokeDasharray="0 9" />
            <circle r="54" className="ov-ring spin" style={{ animationDuration: '48s' }} stroke="var(--ac)" strokeOpacity="0.85" strokeWidth="2.4" strokeDasharray="0 11.3" />
            <g className="ov-ring spin rev" style={{ animationDuration: '9s' }}>
              {[[54, 0.18], [26, 0.45], [7, 1]].map(([len, op]) => (
                <circle key={len} r="66" stroke="var(--ac)" strokeOpacity={op} strokeWidth="2" strokeDasharray={`${len} 500`} />
              ))}
            </g>
          </>
        )}
      </svg>
      <VigilMark className="ov-mark" style={{ opacity: idle ? 0.45 : 1 }} />
    </div>
  )
}

interface Props {
  data: OverviewPayload
  wall: boolean
  onToggleWall: () => void
  range: CountRange
  onRange: (next: CountRange) => void
}

export default function FlowDiagram({ data, wall, onToggleWall, range, onRange }: Props) {
  const badgeOf = useSourceBadge()
  const uid = useId().replace(/:/g, '')
  const [ref, W, measuredH, bar] = useSize()
  const [hover, setHover] = useState<Hover>(null)
  // Fleet false-close rate for the automatic-resolution node. Not part of the overview payload:
  // undefined until the 30-day read settles, null when that read fails.
  const [fleetClose, setFleetClose] = useState<AgreementTally | null | undefined>(undefined)
  // A refused read reads as not shown, never as not measured.
  const { can } = useAuth()
  const mayReadFleet = can('get /api/analytics/agreement')
  const opens = useOpensScreen()
  const [fleetRefused, setFleetRefused] = useState(false)
  useEffect(() => {
    if (!mayReadFleet) return
    let live = true
    analyticsApi.getAgreement('30d').then(
      (block) => { if (live) { setFleetClose(block.overall ?? null); setFleetRefused(false) } },
      (e) => { if (live) { setFleetClose(null); setFleetRefused(refusalOf(e) === 'permission') } },
    )
    return () => { live = false }
  }, [mayReadFleet])
  const fleetHidden = !mayReadFleet || fleetRefused
  const empty = data.empty
  // The diagram fills the height Overview leaves it, never below the floor; the engine scales with it.
  // 490 leaves the taller automatic-resolution row its slot when the canvas is at its shortest.
  // The engine still treats 400 as scale 1, as it did before that row grew.
  // The other closers' lines add to it the same way.
  const extra = CLOSER_H * Math.max(0, ...data.outcomes.map(closerLines))
  const floor = (wall ? 600 : empty ? 400 : 490) + (empty ? 0 : extra)
  const H = Math.max(floor, measuredH)
  const s = Math.min(ENGINE_MAX, H / (wall ? 600 : 400))
  const cx = W / 2
  const cy = H / 2 - 4
  const x1 = cx - ENGINE_R * s // strands end here
  const xr = cx + ENGINE_R * s // bands start here
  const x2 = W - 198
  // labels follow the range the payload counted; links carry the one selected
  const all = data.range === 'all'
  const when = rangeWhen(data.range)
  // Cases always gets the range, Last 24h included: without it Cases means any day. Triage keeps withRange.
  // alerts_or_new_from keeps the cases holding alerts from the range and the cases opened in it with none.
  const linkTo = (href: string) => (href.startsWith('/cases') ? `${href}${href.includes('?') ? '&' : '?'}alerts_or_new_from=${range}&team=all` : withRange(href, range))
  const linkTitle = (href: string, text: string) =>
    href.startsWith('/cases')
      ? `${text}, holding alerts from ${all ? 'any day' : data.range === 'today' ? 'today (UTC)' : 'the last 24 hours'} or opened then with none.`
      : `${text}.`

  const sources = ((): SrcNode[] => {
    const sorted = [...data.arrivals].sort((a, b) => b.count - a.count || a.data_source.localeCompare(b.data_source))
    const one = (a: (typeof sorted)[number]): SrcNode => {
      const b = badgeOf(a.data_source)
      return {
        key: a.data_source,
        label: b.label,
        icon: b.icon as IconName,
        logo: b.logo,
        count: a.count,
        href: opens('/triage') ? withRange(`/triage?source=${encodeURIComponent(a.data_source || UNKNOWN_SOURCE)}`, range) : null,
      }
    }
    if (sorted.length <= MAX_SOURCES) return sorted.map(one)
    const rest = sorted.slice(MAX_SOURCES - 1)
    return [
      ...sorted.slice(0, MAX_SOURCES - 1).map(one),
      { key: '__more', label: `+${rest.length} more sources`, icon: 'more', count: rest.reduce((n, a) => n + a.count, 0), href: null },
    ]
  })()

  const total = data.arrivals.reduce((n, a) => n + a.count, 0)
  const measured = data.outcomes.filter((o): o is OverviewOutcome & { count: number } => o.count !== null)
  const unmeasured = data.outcomes.filter((o) => o.count === null)

  // Source strands: each source gets 1..12 strands, spread 1.4px apart where they meet the engine.
  const maxCount = Math.max(1, ...sources.map((s) => s.count))
  const counts = sources.map((s) => (s.count === 0 ? 1 : Math.min(12, Math.max(1, Math.round((12 * s.count) / maxCount)))))
  const strandTotal = counts.reduce((n, c) => n + c, 0)
  let seen = 0
  const strands = sources.map((_, i) => {
    const ya = rowY(i, sources.length, H, 30, cy)
    const paths = Array.from({ length: counts[i] }, (_, k) =>
      strand(SRC_DOT_X, ya, x1, cy + (seen + k - (strandTotal - 1) / 2) * 1.4),
    )
    seen += counts[i]
    return { ya, paths }
  })

  // Outcome bands: stacked at the engine's right edge, each landing on a row tall enough to hold it.
  const lay = layoutOutcomes(
    measured.map((o) => o.count),
    H,
    measured.map((o) => (o.state === 'resolved_auto' ? RATE_SLOT : 44 + CLOSER_H * closerLines(o))),
  )
  let top = cy - lay.th.reduce((n, t) => n + t, 0) / 2
  const bands = measured.map((o, j) => {
    const th = lay.th[j]
    const y = lay.ys[j]
    const t0 = top
    top += th
    const dx = x2 - xr
    const c = (a: number, b: number) => `${xr + dx * 0.5} ${a}, ${x2 - dx * 0.5} ${b}`
    const line = `M ${xr} ${t0 + th / 2} C ${c(t0 + th / 2, y)}, ${x2} ${y}`
    const shape =
      th > 0
        ? `M ${xr} ${t0} C ${c(t0, y - th / 2)}, ${x2} ${y - th / 2} L ${x2} ${y + th / 2} C ${x2 - dx * 0.5} ${y + th / 2}, ${xr + dx * 0.5} ${t0 + th}, ${xr} ${t0 + th} Z`
        : ''
    return { o, y, th, line, shape, zero: strand(xr, cy, x2, y), color: OUTCOME_COLOR[o.state] ?? 'var(--tx3)' }
  })

  const srcOn = (key: string) => hover?.kind === 'src' && hover.key === key
  const outOn = (key: string) => hover?.kind === 'out' && hover.key === key
  const srcDim = (key: string) => (hover?.kind === 'src' && !srcOn(key) ? 0.45 : 1)
  const outDim = (key: string) => (hover?.kind === 'out' && !outOn(key) ? 0.45 : 1)
  const leave = () => setHover(null)

  return (
    <section className="ov-flow" aria-label="How alerts flow through Vigil">
      <div className="ov-flow-h">
        <h2>How alerts flow through Vigil</h2>
        {!empty && (
          <InfoTip
            align="start"
            label="About this diagram"
            source={data.arrivals[0]?.source_text}
            calculation={`Line thickness is the number of alerts. Each alert is counted once, at the outcome it reached${all ? '' : ` ${rangeWhen(data.range)}`}. Excluded is alerts naming an excluded IP, which are not triaged and not in the feed. Not picked up is Triage's Not picked up plus Expired`}
            limit="Hover a source or an outcome to follow it"
          />
        )}
        {(!empty || wall) && (
          <span className="ov-flow-ctl">
            {!empty && <RangeToggle range={range} onChange={onRange} />}
            {wall && (
              <button type="button" className="ov-btn" aria-pressed="true" onClick={onToggleWall}>
                <Icon name="fit" size={13} />
                Exit full screen
              </button>
            )}
          </span>
        )}
      </div>
      <p className="ov-flow-sub">
        {empty
          ? EMPTY_TEXT
          : `${all ? 'All time' : data.range === 'today' ? 'Today (UTC)' : 'In the last 24 hours'}. Thicker lines carry more alerts; each alert is counted once, at the outcome it reached. Hover a source or an outcome to follow it.`}
      </p>

      <div ref={ref} className="ov-canvas-wrap" style={{ minHeight: floor + bar }}>
        <div className="ov-canvas" style={{ width: W, height: H }}>
          <svg className="ov-lines" width={W} height={H} aria-hidden="true">
            <defs>
              {bands.map((b) => {
                const hot = outOn(b.o.state)
                return (
                  <linearGradient key={b.o.state} id={`${uid}-${b.o.state}`} x1="0" x2="1" y1="0" y2="0">
                    <stop offset="0" style={{ stopColor: 'var(--tx1)', stopOpacity: 0.06 }} />
                    <stop offset="0.55" style={{ stopColor: b.color, stopOpacity: hot ? 0.45 : 0.2 }} />
                    <stop offset="1" style={{ stopColor: b.color, stopOpacity: hot ? 0.8 : 0.5 }} />
                  </linearGradient>
                )
              })}
            </defs>

            {empty &&
              SLOTS.map((_, i) => {
                const y = rowY(i, SLOTS.length, H, 30, cy)
                return <path key={i} className="ov-dotted" d={strand(SLOT_DOT_X, y, x1, cy)} />
              })}
            {empty &&
              data.outcomes
                .filter((o) => o.count !== null)
                .map((o, j, all) => (
                  <path key={o.state} className="ov-dotted" d={strand(xr, cy, x2, rowY(j, all.length, H, 52, cy))} />
                ))}

            {!empty &&
              sources.map((s, i) => {
                const { ya, paths } = strands[i]
                const on = srcOn(s.key)
                const faded = hover?.kind === 'src' && !on
                return (
                  <g key={s.key}>
                    {paths.map((d, k) => (
                      <path
                        key={k}
                        d={d}
                        className={`ov-strand${s.count === 0 ? ' zero' : ''}`}
                        style={on ? { stroke: 'var(--ac)', strokeOpacity: 0.6, strokeWidth: 1.1 } : faded ? { strokeOpacity: 0.05 } : undefined}
                      />
                    ))}
                    <circle className="ov-dot" cx={SRC_DOT_X} cy={ya} r="4" />
                  </g>
                )
              })}

            {!empty &&
              bands.map((b) => {
                const hot = outOn(b.o.state)
                const faded = hover?.kind === 'out' && !hot
                return (
                  <g key={b.o.state} style={{ opacity: faded ? 0.3 : 1 }} className="ov-band">
                    {b.th > 0 ? (
                      <path
                        d={b.shape}
                        fill={`url(#${uid}-${b.o.state})`}
                        onMouseEnter={() => setHover({ kind: 'out', key: b.o.state })}
                        onMouseLeave={leave}
                      />
                    ) : (
                      <path d={b.zero} className="ov-zero" />
                    )}
                    <circle cx={x2} cy={b.y} r="5" className="ov-dot-out" style={{ stroke: b.color }} />
                  </g>
                )
              })}

            {empty &&
              data.outcomes
                .filter((o) => o.count !== null)
                .map((o, j, all) => (
                  <circle key={o.state} className="ov-dot" cx={x2} cy={rowY(j, all.length, H, 52, cy)} r="4" />
                ))}
            {empty &&
              SLOTS.map((_, i) => <circle key={i} className="ov-dot" cx={SLOT_DOT_X} cy={rowY(i, SLOTS.length, H, 30, cy)} r="4" />)}

            {!empty &&
              sources.map((s, i) =>
                s.count > 0 ? (
                  <Particle key={s.key} path={strands[i].paths[Math.floor(strands[i].paths.length / 2)]} color="var(--ac)" dur={3.8 + (i % 4) * 0.7} delay={i * 0.9} />
                ) : null,
              )}
            {!empty &&
              bands.map((b, j) =>
                b.th > 0 ? <Particle key={b.o.state} path={b.line} color={b.color} dur={4.2 + (j % 3) * 0.9} delay={j * 1.1} /> : null,
              )}
          </svg>

          <Engine cx={cx} cy={cy} s={s} idle={empty} />
          {!empty && (
            <div className="ov-total" style={{ left: cx - 100 * s - 170, top: cy - 96 * s }}>
              <b>{fmt(total)}</b>
              <span>alerts in</span>
            </div>
          )}
          {!empty && data.case_arrivals.count > 0 && (
            <div className="ov-cases-in" style={{ left: cx - 100 * s - 170, top: cy - 96 * s + 64 }}>
              <b>
                {fmt(data.case_arrivals.count)} case{data.case_arrivals.count === 1 ? '' : 's'}, no alerts
                <InfoTip label={data.case_arrivals.info} text={data.case_arrivals.info} />
              </b>
              {data.case_arrivals.origins.map((o) => (
                <span key={o.origin}>
                  {fmt(o.count)} · {o.label}
                </span>
              ))}
            </div>
          )}
          <div className="ov-engine-label" style={{ left: cx - 92 * s, top: cy + 96 * s, width: 184 * s }}>
            <b>Vigil engine</b>
            {empty && <span>Waiting for data</span>}
          </div>

          {empty
            ? SLOTS.map((s, i) => (
                <Link
                  key={s.label}
                  to={CONNECT_DATA}
                  className="ov-slot"
                  style={{ left: 0, top: rowY(i, SLOTS.length, H, 30, cy) - 22, width: SLOT_W }}
                >
                  <span className="ov-tile accent"><Icon name={s.icon} size={15} /></span>
                  <span className="ov-txt">
                    <b>{s.label}</b>
                    <span>{s.sub}</span>
                  </span>
                </Link>
              ))
            : sources.map((s, i) => {
                const body = (
                  <>
                    <span className={`ov-tile${s.logo ? ' logo' : ''}`}>
                      {s.logo ? <img src={s.logo} alt="" /> : <Icon name={s.icon} size={15} />}
                    </span>
                    <span className="ov-txt">
                      <b>{s.label}</b>
                      <span>{alerts(s.count)}</span>
                    </span>
                  </>
                )
                const style: CSSProperties = { left: 0, top: strands[i].ya - 19, width: SRC_NODE_W, opacity: srcDim(s.key) }
                const title = `${s.label}: ${alerts(s.count)} ${when}.${s.href ? ' Opens the Triage queue for this source.' : ''}`
                return s.href ? (
                  <Link
                    key={s.key}
                    to={s.href}
                    className="ov-src"
                    style={style}
                    title={title}
                    onMouseEnter={() => setHover({ kind: 'src', key: s.key })}
                    onMouseLeave={leave}
                    onFocus={() => setHover({ kind: 'src', key: s.key })}
                    onBlur={leave}
                  >
                    {body}
                  </Link>
                ) : (
                  <div
                    key={s.key}
                    className="ov-src"
                    style={style}
                    title={title}
                    onMouseEnter={() => setHover({ kind: 'src', key: s.key })}
                    onMouseLeave={leave}
                  >
                    {body}
                  </div>
                )
              })}

          {empty
            ? data.outcomes
                .filter((o) => o.count !== null)
                .map((o, j, all) => (
                  <div key={o.state} className="ov-oslot" style={{ left: x2 + 14, top: rowY(j, all.length, H, 52, cy) - 21 }}>
                    {o.label}
                  </div>
                ))
            : bands.map((b) => {
                const closers = closersOf(b.o)
                const lines = closerLines(b.o)
                // Cases filters one closer kind at a time: the node opens it when it holds only one.
                const outcome =
                  b.o.state === 'resolved_other'
                    ? closers.length === 1
                      ? ([closerHref(closers[0].kind), 'Opens these cases'] as [string, string])
                      : undefined
                    : OUTCOME_LINK[b.o.state]
                const link = (b.o.count > 0 || (b.o.case_count ?? 0) > 0) && outcome && opens(outcome[0]) ? outcome : undefined
                const rated = b.o.state === 'resolved_auto'
                const close = rated && fleetClose !== undefined ? falseCloseText(fleetClose) : null
                const sub =
                  CASE_NODES.has(b.o.state) && b.o.case_count !== null
                    ? cases(b.o.case_count)
                    : b.o.expired_count !== null
                      ? `${fmt(b.o.expired_count)} expired`
                      : undefined
                const head = (
                  <>
                    <b style={{ color: b.color }}>{fmt(b.o.count)}</b>
                    <span>{b.o.label}</span>
                  </>
                )
                return (
                  <div
                    key={b.o.state}
                    className={`ov-out${rated ? ' ov-out-rated' : ''}`}
                    role="group"
                    // a linked count takes the focus itself
                    tabIndex={link ? undefined : 0}
                    aria-label={b.o.label}
                    style={{
                      left: x2 + 14,
                      top: b.y - (rated ? RATE_H / 2 : 19 + (CLOSER_H * lines) / 2),
                      height: rated ? undefined : 38 + CLOSER_H * lines,
                      opacity: outDim(b.o.state),
                    }}
                    onMouseEnter={() => setHover({ kind: 'out', key: b.o.state })}
                    onMouseLeave={leave}
                    onFocus={() => setHover({ kind: 'out', key: b.o.state })}
                    onBlur={leave}
                  >
                    {link ? (
                      <Link to={linkTo(link[0])} className="ov-out-l" title={`${b.o.label}: ${alerts(b.o.count)} ${when}${b.o.case_count !== null ? `, ${cases(b.o.case_count)}` : ''}. ${linkTitle(link[0], link[1])}`}>
                        {head}
                      </Link>
                    ) : (
                      <span className="ov-out-l">{head}</span>
                    )}
                    {(sub || b.o.info) && (
                      <span className="ov-out-s">
                        {sub}
                        {b.o.info && <InfoTip label={b.o.info} text={b.o.info} />}
                      </span>
                    )}
                    {lines > 0 && (
                      <span className="ov-out-ks">
                        {closers.map((c) => {
                          const words = `${fmt(c.count)} ${CLOSER_WORD[c.kind] ?? c.kind}`
                          const href = closerHref(c.kind)
                          const title = `${alerts(c.count)}, ${c.label}, ${cases(c.case_count)}.`
                          return opens(href) ? (
                            <Link key={c.kind} to={linkTo(href)} className="ov-out-k" title={`${title} Opens these cases`}>
                              {words}
                            </Link>
                          ) : (
                            <span key={c.kind} className="ov-out-k" title={title}>{words}</span>
                          )
                        })}
                      </span>
                    )}
                    {rated && fleetHidden && <span className="ov-out-fc">30-day false close not shown</span>}
                    {rated && !fleetHidden && fleetClose !== undefined && (
                      <span className="ov-out-fc">{close ?? <NotMeasured label="30-day false close" />}</span>
                    )}
                  </div>
                )
              })}
        </div>
      </div>

      {!empty && unmeasured.length > 0 && (
        <p className="ov-unmeasured">
          {unmeasured[0].unmeasured_text ?? 'Not measured yet'}:{' '}
          {unmeasured.map((o, i) => (
            <span key={o.state}>
              {i > 0 && ' · '}
              <span title={o.info ?? undefined}>{o.label}</span>
            </span>
          ))}
        </p>
      )}
    </section>
  )
}
