// Site map (#7208): the declared zones by Purdue level, what is open in each,
// and the links between them from the kept site traffic totals. Informs only:
// an answer about a line goes to the site context agent as the person's own turn.
import { useCallback, useEffect, useMemo, useRef, useState, type JSX } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { configApi } from '../../services/api'
import { DataTable, type ColumnDef } from '../../shared/DataTable'
import { EmptyState, Select } from '../../shared/ui'
import type { ConsoleScreenProps } from '../../shared/types'
import { refusalOf } from '../../shared/decisionOffer'
import { useOpensScreen } from '../../shell/consoleNav'
import { noteSiteZones } from '../../shell/siteZones'
import { FIRST_PASS, NOT_READ_WORD } from '../report/SiteItems'
import { reportStamp } from '../report/stamp'
import {
  LINE_LIMIT, bandName, buildModel, connectionsText, countText, daysText, endLabel, lineKey, lineState, zoneTraffic,
  type Count, type Line, type Model, type Pair, type SiteMap, type Zone,
} from './model'
import { LINE_STYLE, NotExpectedMark, SiteMapDrawing, SkipMark, type Selection } from './SiteMapDrawing'
import './sitemap.css'

const SITE_AGENT = { id: 'site_context', name: 'Site context agent' }
const NO_LEVEL_HINT = 'Add level: to the zone in site/*.md'
const COUNT_WORD: Record<'open_cases' | 'waiting_alerts' | 'contained_machines', string> = {
  open_cases: 'Open cases',
  waiting_alerts: 'Waiting alerts',
  contained_machines: 'Contained machines',
}
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const dayText = (day: string) => {
  const [, m, d] = day.split('-').map(Number)
  return m && d ? `${d} ${MONTHS[m - 1]}` : day
}
const zoneHref = (zone: string, to: 'cases' | 'triage') =>
  to === 'cases'
    ? `/cases?zone=${encodeURIComponent(zone)}&team=all`
    : `/triage?zone=${encodeURIComponent(zone)}&range=all&kind=detection&state=queued`

function machinesText(l: Line): string {
  return (l.sources ?? []).map((s) => `${(l.sources ?? []).length > 1 ? `${s.source}: ` : ''}about ${s.from_machines} → ${s.to_machines}`).join(' · ') || '—'
}

/** What the person tells the site agent, with the line's ends, service and totals filled in. */
function answerPrompt(l: Line, expected: boolean, map: SiteMap): string {
  const w = map.window
  const seen = (l.sources ?? [])
    .map((s) => `${s.source}: ${s.days} of ${w?.days ?? '?'} days, ${s.connections.toLocaleString()} connections, about ${s.from_machines} → ${s.to_machines} machines on its busiest day`)
    .join('; ')
  const window = w ? ` In the window ${dayText(w.first)} to ${dayText(w.last)} the site traffic totals show ${seen || 'no tally'}.` : ''
  return expected
    ? `The link from ${l.from} to ${l.to} on ${l.service} is expected.${window} Draft it into the site proposal as an expected link.`
    : `The link from ${l.from} to ${l.to} on ${l.service} is not expected: it should not be there.${window} Draft it into the site proposal as a link with expected: false.`
}

/** No source has read a day of the window: an empty map then is not "no traffic". */
const trafficUnread = (map: SiteMap) =>
  !map.window || map.window.kept_days === 0 || !(map.sources ?? []).some((s) => s.read > 0)

function Legend() {
  const line = (state: Pair['state']) => {
    const s = LINE_STYLE[state]
    return (
      <svg width={36} height={14} aria-hidden>
        <path d="M2,7 H34" stroke={s.stroke} strokeDasharray={s.dash} strokeWidth={s.width} strokeLinecap="round" />
        {state === 'not_expected' && <NotExpectedMark x={18} y={7} />}
      </svg>
    )
  }
  return (
    <ul className="sm-legend" aria-label="Legend">
      <li>{line('expected')}Expected</li>
      <li>{line('undeclared')}Not declared</li>
      <li>{line('not_expected')}Not expected</li>
      <li><svg width={92} height={20} aria-hidden><SkipMark x={46} y={10} /></svg>Ends more than one level apart, or crossing 3.5</li>
      <li><span className="sm-swatch open" aria-hidden />Holds an open case</li>
      <li><span className="sm-swatch blind" aria-hidden />Has a blind spot</li>
    </ul>
  )
}

/** The window, when the totals were last read, and every day that was not read in full. */
function TrafficHead({ map, days, setDays, zones, blocked, loading, failed }: {
  map: SiteMap; days: number; setDays: (n: number) => void; zones: Zone[]; blocked: number; loading: boolean; failed: string | null
}) {
  const w = map.window
  const choices = [...new Set([...(w?.choices ?? []), ...(w ? [w.days] : [])])].sort((a, b) => a - b)
  const sources = map.sources ?? []
  const gaps = sources.flatMap((s) =>
    (s.by_day ?? [])
      .filter((d) => d.state !== 'read')
      .map((d) => ({
        key: `${s.source}-${d.day}`,
        text: `${s.source}, ${dayText(d.day)}: ${
          d.state === 'first_pass_only' ? `first pass only (${FIRST_PASS})` : `not read, ${NOT_READ_WORD[d.reason ?? d.state] ?? d.reason ?? d.state}`
        }`,
      })),
  )
  // one sentence per count the reader can't see: the box says "not shown", this says why
  const notShown = (Object.keys(COUNT_WORD) as (keyof typeof COUNT_WORD)[])
    .map((k) => ({ k, why: zones.find((z) => z.counts[k].count == null)?.counts[k].not_shown }))
    .filter((x) => x.why)
  const noTraffic = trafficUnread(map)
  return (
    <section className="sm-card sm-head" aria-label="Traffic window">
      <div className="sm-head-row">
        {choices.length > 0 && (
          <Select
            name="Window"
            value={String(days)}
            options={choices.map((n) => ({ value: String(n), label: n === 1 ? 'Last closed day' : `Last ${n} closed days` }))}
            onSelect={(v) => setDays(Number(v))}
          />
        )}
        {w && (
          <span className="sm-quiet">
            {dayText(w.first)} to {dayText(w.last)} · {w.last_read_at ? `totals last read ${reportStamp(w.last_read_at)}` : 'totals never read'}
          </span>
        )}
        {loading && <span className="sm-quiet" role="status">Reading…</span>}
      </div>
      {failed && <p className="sm-note fair" role="alert">{failed} Showing the last read.</p>}
      {!w && map.traffic_not_checked && (
        // the totals could not be read: a failure, not a setup gap
        <p className="sm-note fair" role="status">Traffic {map.traffic_not_checked}.</p>
      )}
      {w && noTraffic && (
        <p className="sm-note fair" role="status">
          Traffic is not read yet{map.traffic_not_checked ? ` (${map.traffic_not_checked.replace(/^not checked: /, '')})` : ''}. Totals are read once a day closes,
          from a source whose binding has a <code>traffic</code> part, while the site module is on; until one of those is in place the map draws zones and counts and no lines.
        </p>
      )}
      {!noTraffic && map.traffic_not_checked && <p className="sm-note fair">{map.traffic_not_checked}</p>}
      {gaps.length > 0 && (
        <div className="sm-gaps">
          <p>Not read in full: a line missing on these days does not mean there was no traffic.</p>
          <ul>{gaps.map((g) => <li key={g.key}>{g.text}</li>)}</ul>
        </div>
      )}
      {notShown.map(({ k, why }) => (
        <p key={k} className="sm-quiet">{COUNT_WORD[k]} {why}.</p>
      ))}
      {blocked > 0 && <p className="sm-quiet">{blocked} blocked {blocked === 1 ? 'attempt is' : 'attempts are'} listed in the lines table, not drawn.</p>}
      <p className="sm-quiet">Each line is a link between two ends; in ISA/IEC 62443 terms, a conduit.</p>
    </section>
  )
}

function CountLine({ label, c, href, linkText, opens }: { label: string; c: Count; href?: string; linkText?: string; opens: (h: string) => boolean }) {
  return (
    <div className="sm-kv">
      <span>{label}</span>
      <span className={c.count != null ? 'mono' : 'sm-quiet'}>{countText(c)}</span>
      {href && c.count != null && opens(href) && <Link to={href}>{linkText}</Link>}
    </div>
  )
}

function ZonePanel({ zone, model, openCase, unread }: { zone: Zone; model: Model; openCase: (id: string) => void; unread: boolean }) {
  const opens = useOpensScreen()
  const traffic = zoneTraffic(model, zone)
  const band = bandName(zone.level)
  return (
    <>
      <h3>{zone.name}</h3>
      <p className="sm-quiet">{zone.level ? `Level ${zone.level}${band ? ` · ${band}` : ''}` : `No level declared. ${NO_LEVEL_HINT}.`}</p>
      {zone.description && <p>{zone.description}</p>}
      <dl className="sm-facts">
        <dt>Owners</dt>
        <dd>{(zone.owners ?? []).map((o) => `${o.team}${o.unassigned ? ` (${o.unassigned})` : ''}`).join(', ') || 'None declared'}</dd>
        <dt>Roles</dt>
        <dd>{(zone.roles ?? []).join(', ') || 'None'}</dd>
        <dt>Crown jewels</dt>
        <dd>{(zone.crown_jewels ?? []).join(', ') || 'None'}</dd>
        <dt>Blind spots</dt>
        <dd>
          {(zone.blind_spots ?? []).length
            ? (zone.blind_spots ?? []).map((s, i) => <div key={i}>{s.what}{s.file && <span className="mono sm-quiet"> {s.file}:{s.line}</span>}</div>)
            : 'None declared'}
        </dd>
      </dl>
      <CountLine label="Open cases" c={zone.counts.open_cases} href={zoneHref(zone.name, 'cases')} linkText="Open in Cases" opens={opens} />
      <CountLine label="Waiting alerts" c={zone.counts.waiting_alerts} href={zoneHref(zone.name, 'triage')} linkText="Open in Triage" opens={opens} />
      <CountLine label="Contained machines" c={zone.counts.contained_machines} opens={opens} />
      {(zone.cases ?? []).length > 0 && (
        <ul className="sm-list" aria-label="Open cases">
          {(zone.cases ?? []).map((c) => (
            <li key={c.case_id}>
              <button type="button" className="sm-link" onClick={() => openCase(c.case_id)}>
                <span className="mono">{c.case_id}</span> {c.title}
              </button>
              {c.priority && <span className="sm-quiet"> · {c.priority}</span>}
            </li>
          ))}
          {zone.cases_left_out > 0 && <li className="sm-quiet">and {zone.cases_left_out} more, in Cases</li>}
        </ul>
      )}
      <h4>Traffic in and out</h4>
      {traffic.length === 0 ? (
        <p className="sm-quiet">{unread ? 'Traffic is not read yet.' : 'No line in the window.'}</p>
      ) : (
        <ul className="sm-list">
          {traffic.map(({ dir, other, line }) => (
            <li key={lineKey(line)}>
              <b>{dir === 'in' ? `In from ${endLabel(other)}` : dir === 'out' ? `Out to ${endLabel(other)}` : `Within, to ${endLabel(other)}`}</b>
              {' · '}{line.service} · {connectionsText(line)} connections · <span className={`sm-state ${line.blocked ? 'blocked' : line.state}`}>{lineState(line)}</span>
            </li>
          ))}
        </ul>
      )}
    </>
  )
}

function PairPanel({ pair, map, openChat }: { pair: Pair; map: SiteMap; openChat?: ConsoleScreenProps['openChat'] }) {
  const { can } = useAuth()
  const canAnswer = !!openChat && can('post /api/claude/chat/stream')
  const of = map.window?.days ?? 0
  return (
    <>
      <h3>{endLabel(pair.a)} ↔ {endLabel(pair.b)}</h3>
      {pair.skips && <p><b>Skips a level:</b> its ends are more than one level apart, or it crosses 3.5 without ending there.</p>}
      {pair.lines.map((l) => (
        <div className="sm-line" key={lineKey(l)}>
          <p>
            <b>{endLabel(l.from)} → {endLabel(l.to)}</b> · {l.service}
          </p>
          <p><span className={`sm-state ${l.blocked ? 'blocked' : l.state}`}>{lineState(l)}</span>{l.admin && ' · admin-type access to a crown jewel'}</p>
          <dl className="sm-facts">
            <dt>Connections</dt>
            <dd>{connectionsText(l)}</dd>
            <dt>Machines on each end</dt>
            <dd>{machinesText(l)}, on its busiest day</dd>
            <dt>Days seen</dt>
            <dd>{daysText(l, of)}</dd>
          </dl>
          {l.direction_known === false && <p className="sm-quiet">Direction not known.</p>}
          {l.may_overlap && <p className="sm-quiet">Seen by more than one source: they may overlap, so the counts are not added.</p>}
          {l.why && <p className="sm-quiet">{l.why}</p>}
          {(l.blind_spots ?? []).length > 0 && <p className="sm-quiet">Blind spot: {(l.blind_spots ?? []).join('; ')}</p>}
          {l.state === 'undeclared' && !l.blocked && canAnswer && (
            <div className="sm-answer">
              <span className="sm-quiet">Tell the site context agent:</span>
              <button type="button" className="btn" onClick={() => openChat?.(answerPrompt(l, true, map), { agent: SITE_AGENT })}>Expected</button>
              <button type="button" className="btn" onClick={() => openChat?.(answerPrompt(l, false, map), { agent: SITE_AGENT })}>Not expected</button>
            </div>
          )}
        </div>
      ))}
    </>
  )
}

const SiteMapScreen: (props: ConsoleScreenProps) => JSX.Element = ({ openChat, openCase }) => {
  const { can } = useAuth()
  const [days, setDays] = useState(7)
  const [map, setMap] = useState<SiteMap | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [reread, setReread] = useState(0)
  const [selected, setSelected] = useState<Selection>(null)
  const [loading, setLoading] = useState(true)
  const panelRef = useRef<HTMLElement>(null)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    configApi
      .getSiteMap(days)
      .then((res) => {
        if (cancelled) return
        setMap(res.data)
        setFailed(null)
        noteSiteZones((res.data.zones ?? []).length > 0)
      })
      .catch((e) => {
        if (cancelled) return
        setFailed(refusalOf(e) === 'permission' ? 'Your role can’t read the site map.' : 'Vigil could not read the site map. Try again in a moment.')
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [days, reread])

  const model = useMemo(() => (map ? buildModel(map) : null), [map])
  const select = useCallback((s: Selection) => {
    setSelected(s)
    // narrow, the panel sits under the tables: bring it to the person
    requestAnimationFrame(() => panelRef.current?.scrollIntoView({ block: 'nearest' }))
  }, [])

  const zoneCols = useMemo<ColumnDef<Zone>[]>(() => [
    { key: 'name', label: 'Zone', render: (z) => <b>{z.name}</b> },
    { key: 'level', label: 'Level', render: (z) => (z.level ? `${z.level} ${bandName(z.level) ?? ''}` : 'Not declared') },
    { key: 'cases', label: 'Open cases', render: (z) => <span className={z.counts.open_cases.count != null ? 'mono' : 'sm-quiet'}>{countText(z.counts.open_cases)}</span> },
    { key: 'alerts', label: 'Waiting alerts', render: (z) => <span className={z.counts.waiting_alerts.count != null ? 'mono' : 'sm-quiet'}>{countText(z.counts.waiting_alerts)}</span> },
    { key: 'held', label: 'Contained', render: (z) => <span className={z.counts.contained_machines.count != null ? 'mono' : 'sm-quiet'}>{countText(z.counts.contained_machines)}</span> },
    { key: 'jewels', label: 'Crown jewels', render: (z) => <span className="sm-wrap">{(z.crown_jewels ?? []).join(', ') || '—'}</span> },
    { key: 'blind', label: 'Blind spots', render: (z) => <span className="sm-wrap">{(z.blind_spots ?? []).map((s) => s.what).join('; ') || '—'}</span> },
  ], [])
  const lineCols = useMemo<ColumnDef<Line>[]>(() => [
    { key: 'from', label: 'From', render: (l) => endLabel(l.from) },
    { key: 'to', label: 'To', render: (l) => endLabel(l.to) },
    { key: 'service', label: 'Service', render: (l) => <span className="mono">{l.service}</span> },
    { key: 'state', label: 'State', render: (l) => <span className={`sm-state ${l.blocked ? 'blocked' : l.state}`}>{lineState(l)}</span> },
    { key: 'skips', label: 'Skips a level', render: (l) => (model?.skipping.has(lineKey(l)) ? 'Skips a level' : '—') },
    { key: 'conn', label: 'Connections', render: (l) => <span className="mono">{connectionsText(l)}</span> },
    { key: 'days', label: 'Days seen', render: (l) => daysText(l, map?.window?.days ?? 0) },
  ], [map, model])

  if (failed && !map) {
    return (
      <div className="sm-page">
        <EmptyState error icon="alert" title="Couldn’t load the site map" body={failed} primary={{ label: 'Retry', onClick: () => setReread((n) => n + 1), icon: 'refresh' }} />
      </div>
    )
  }
  if (!map || !model) {
    return <div className="sm-page"><EmptyState loading icon="clock" title="Loading the site map…" /></div>
  }
  const canDescribe = !!openChat && can('post /api/claude/chat/stream')
  if (model.zones.length === 0) {
    return (
      <div className="sm-page">
        <EmptyState
          icon="layers"
          title="No zones are declared"
          body={
            map.declared
              ? 'The applied site declares no zone. The map draws each zone declared in site/*.md, in the band of its level.'
              : 'No site is declared. The map draws each zone declared in site/*.md, in the band of its level.'
          }
          primary={canDescribe ? { label: 'Describe this site with Vigil', onClick: () => openChat?.(undefined, { agent: SITE_AGENT }), icon: 'bot' } : undefined}
        />
      </div>
    )
  }

  const selZone = selected?.kind === 'zone' ? model.zones.find((z) => z.name === selected.name) : undefined
  const selPair = selected?.kind === 'pair' ? model.pairOf.get(selected.key) : undefined
  const limited = model.drawnPairs.length > LINE_LIMIT
  const zoneEnd = selZone ? `zone:${selZone.name}` : null
  const drawPairs = limited ? model.drawnPairs.filter((p) => p.skips || p.a === zoneEnd || p.b === zoneEnd || p === selPair) : model.drawnPairs
  const unread = trafficUnread(map)
  const pairOfLine = (l: Line) => model.pairs.find((p) => p.lines.includes(l))

  return (
    <div className="sm-page">
      <TrafficHead
        map={map}
        days={loading ? days : map.window?.days ?? days}
        setDays={setDays}
        zones={model.zones}
        blocked={model.lines.filter((l) => l.blocked).length}
        loading={loading}
        failed={failed}
      />
      <div className="sm-body">
        <section className="sm-card sm-map" aria-label="Map">
          <Legend />
          {limited && (
            <p className="sm-note" role="status">
              {model.drawnPairs.length} lines: above {LINE_LIMIT}, the map draws only the lines that skip a level
              {selZone ? ` and those of ${selZone.name}` : ' and, once you select a zone, its lines'}. Every line is in the table.
            </p>
          )}
          <SiteMapDrawing zones={model.zones} pairs={drawPairs} selected={selected} onSelect={select} noLevelHint={NO_LEVEL_HINT} />
        </section>
        <aside className="sm-card sm-panel" ref={panelRef} aria-label="Selection" aria-live="polite">
          {selZone ? (
            <ZonePanel zone={selZone} model={model} openCase={openCase} unread={unread} />
          ) : selPair ? (
            <PairPanel pair={selPair} map={map} openChat={openChat} />
          ) : (
            <p className="sm-quiet">Select a zone or a line, on the map or in a table, to see what is in it.</p>
          )}
        </aside>
        <section className="sm-tables" aria-label="Site map as tables">
          <div className="sm-card sm-table">
            <h3>Zones</h3>
            <div className="sm-scroll">
              <DataTable className="tbl" columns={zoneCols} rows={model.zones} rowKey={(z) => z.name} onRowClick={(z) => select({ kind: 'zone', name: z.name })} />
            </div>
          </div>
          <div className="sm-card sm-table">
            <h3>Lines</h3>
            <div className="sm-scroll">
              <DataTable
                className="tbl"
                columns={lineCols}
                rows={model.lines}
                rowKey={lineKey}
                emptyMessage={unread ? 'Traffic is not read yet.' : 'No line in the window.'}
                onRowClick={(l) => {
                  const p = pairOfLine(l)
                  if (p) select({ kind: 'pair', key: p.key })
                }}
              />
            </div>
          </div>
        </section>
      </div>
    </div>
  )
}

export default SiteMapScreen
