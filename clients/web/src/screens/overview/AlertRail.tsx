import { useState, type KeyboardEvent } from 'react'
import { Link } from 'react-router-dom'
import { Icon, type IconName } from '../../shared/icons'
import { InfoTip } from '../../shared/InfoTip'
import { UtcTime } from '../../shared/UtcTime'
import { OTHER_CLOSER_WORD, stateWord } from '../../shared/findingState'
import { useSourceBadge } from '../../shared/useSourceBadge'
import type { CountRange, OverviewFeedItem, OverviewPayload } from '../../services/api'
import { rangeWhen, withRange } from '../../shared/countRange'
import { useOpensScreen } from '../../shell/consoleNav'

const CONNECT_DATA = '/settings?section=data'

const TABS = [
  { key: 'all', label: 'All' },
  { key: 'crit', label: 'Crit' },
  { key: 'high', label: 'High' },
  { key: 'med', label: 'Med' },
  { key: 'low', label: 'Low' },
] as const

const SEVERITY = { crit: 'Critical', high: 'High', med: 'Medium', low: 'Low', none: '' } as const
type Sev = keyof typeof SEVERITY

// State pill colour by the board's word (stTone on the Overview board); Dropped is neutral.
function pillTone(word: string): string {
  if (word.startsWith('Case')) return 'ac'
  if (word === 'New') return 'poor'
  if (word === 'Resolved') return 'good'
  if (word === 'Waiting for triage') return 'fair'
  return ''
}

/** The severity key a row filters and paints by; anything unrecognised is "none". */
function sevKey(severity: string | null): Sev {
  const s = (severity ?? '').toLowerCase()
  if (s.startsWith('crit')) return 'crit'
  if (s.startsWith('high')) return 'high'
  if (s.startsWith('med')) return 'med'
  if (s.startsWith('low')) return 'low'
  return 'none'
}

/** The severity square and word, in the rail and the popup header. */
export function SevMark({ severity }: { severity: string | null }) {
  const key = sevKey(severity)
  return (
    <span className="ov-sev">
      <i style={{ background: `var(--sev-${key})` }} />
      {SEVERITY[key] || severity || 'Unknown'}
    </span>
  )
}

function AgentMark({ item }: { item: OverviewFeedItem }) {
  if (item.terminal_state === 'working') {
    const title = item.case_id ? `An agent is already working on it in case ${item.case_id}` : 'An agent is already working on it'
    return <span className="ov-mark-a" title={title}><Icon name="bot" size={12} /></span>
  }
  if (item.terminal_state === 'resolved_auto') {
    return <span className="ov-mark-a good" title="Resolved automatically"><Icon name="check" size={12} /></span>
  }
  return null
}

function Row({ item, onOpen, openCase, kindLink }: { item: OverviewFeedItem; onOpen: (id: string) => void; openCase: (id: string) => void; kindLink: (kind: string) => string | null }) {
  const badge = useSourceBadge()(item.data_source)
  const onKey = (e: KeyboardEvent) => {
    if (e.target !== e.currentTarget || (e.key !== 'Enter' && e.key !== ' ')) return
    e.preventDefault()
    onOpen(item.finding_id)
  }
  const text = item.title || item.description || item.finding_id
  const full = item.title && item.description ? item.description : text
  // A close that was not a run's, a person's or Jira's names its exact closer kind, and opens Cases on it.
  const kind = item.terminal_state === 'resolved_other' ? item.closer_kind ?? null : null
  const named = kind ? OTHER_CLOSER_WORD[kind] : undefined
  const word = named?.[0] ?? stateWord(item.terminal_state, item.case_id, item.case_restricted)
  const kindHref = kind && named ? kindLink(kind) : null
  // Only a live case is a link; a closed one reads Resolved.
  const live = !!item.case_id && (item.terminal_state === 'working' || item.terminal_state === 'case_idle' || item.terminal_state === 'needs_you')
  return (
    <div role="button" tabIndex={0} className="ov-row" onClick={() => onOpen(item.finding_id)} onKeyDown={onKey}>
      <div className="ov-row-1">
        <span className={`ov-st${badge.logo ? ' logo' : ''}`} title={badge.label}>
          {badge.logo ? <img src={badge.logo} alt="" /> : <Icon name={badge.icon as IconName} size={11} />}
        </span>
        <SevMark severity={item.severity} />
        <span className="ov-row-r">
          <AgentMark item={item} />
          <UtcTime className="ov-time" at={item.created_at} />
        </span>
      </div>
      <div className="ov-row-t" title={full}>{text}</div>
      <div className="ov-row-3">
        <b>{badge.label}</b>
        <span>·</span>
        <span className="ov-fid" title={item.finding_id}>{item.finding_id}</span>
        {live ? (
          <button
            type="button"
            className="ov-pill ac"
            title={word}
            onClick={(e) => {
              e.stopPropagation() // the row opens the alert
              openCase(item.case_id!)
            }}
          >
            {word}
          </button>
        ) : kindHref ? (
          <Link
            className="ov-pill"
            to={kindHref}
            title={`${named![1]}. Opens the cases closed this way`}
            onClick={(e) => e.stopPropagation()} // the row opens the alert
            onKeyDown={(e) => e.stopPropagation()}
          >
            {word}
          </Link>
        ) : (
          <span className={`ov-pill ${pillTone(word)}`} title={word}>{word}</span>
        )}
      </div>
    </div>
  )
}

interface Props {
  data: OverviewPayload
  range: CountRange
  paused: boolean
  onTogglePause: () => void
  onOpen: (id: string) => void
  openCase: (id: string) => void
}

/** "Incoming alerts": the live feed, newest first, as a right rail. */
export default function AlertRail({ data, range, paused, onTogglePause, onOpen, openCase }: Props) {
  const [tab, setTab] = useState<(typeof TABS)[number]['key']>('all')
  const opens = useOpensScreen()
  const rows = tab === 'all' ? data.feed : data.feed.filter((r) => sevKey(r.severity) === tab)
  const arrived = data.arrivals.reduce((n, a) => n + a.count, 0)
  const empty = data.empty && data.feed.length === 0 // rows win over the empty panel
  const tabLabel = TABS.find((t) => t.key === tab)!.label
  const kindLink = (kind: string) => {
    const href = `/cases?state=closed&closed_by=${kind}`
    return opens(href) ? `${href}&team=all` : null
  }
  return (
    <aside className="ov-rail" aria-label="Incoming alerts">
      <div className="ov-rail-h">
        <div className="ov-rail-t">
          <h2>Incoming alerts</h2>
          {!empty && (
            <span className={`ov-live${paused ? ' paused' : ''}`}>
              <i />
              {paused ? 'Paused' : 'Live'}
            </span>
          )}
          <span className="ov-rail-ctl">
            <InfoTip
              label="About incoming alerts"
              source="Findings as they arrive from pollers, webhooks and uploads"
              calculation="Newest first. Status is what triage did with the alert"
              limit={`Shows the latest ${data.feed_limit}`}
            />
            <button
              type="button"
              className="ov-pause"
              aria-label={paused ? 'Resume the live feed' : 'Pause the live feed'}
              title={paused ? 'Resume the live feed' : 'Pause the live feed'}
              onClick={onTogglePause}
            >
              <Icon name={paused ? 'play' : 'pause'} size={13} />
            </button>
          </span>
        </div>
        <p>{empty ? 'Alerts show here as they arrive, newest first' : `${arrived} ${rangeWhen(data.range)} · newest first · times in UTC · status is what triage did`}</p>
        {!empty && (
          <div className="ov-tabs" role="tablist" aria-label="Severity">
            {TABS.map((t) => (
              <button key={t.key} type="button" role="tab" aria-selected={tab === t.key} onClick={() => setTab(t.key)}>
                {t.label}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="ov-rail-b">
        {empty ? (
          <div className="ov-rail-empty">
            <div className="ov-empty-panel">
              <span className="ov-tile accent"><Icon name="alert" size={18} /></span>
              <b>No alerts yet</b>
              <span>Connect a SIEM, an EDR or the LogLM pipeline and alerts start arriving within minutes.</span>
              <Link className="btn primary no-underline" to={CONNECT_DATA}>Connect data</Link>
            </div>
          </div>
        ) : rows.length === 0 ? (
          <p className="ov-rail-none">{tab === 'all' ? 'No alerts.' : `No ${tabLabel} alerts.`}</p>
        ) : (
          rows.map((item) => <Row key={item.finding_id} item={item} onOpen={onOpen} openCase={openCase} kindLink={kindLink} />)
        )}
      </div>
      {!empty && (
        <div className="ov-rail-f">
          <span>Click an alert to send it to triage or open its case</span>
          {opens('/triage') && <Link to={withRange('/triage', range)}>Triage queue →</Link>}
        </div>
      )}
    </aside>
  )
}
