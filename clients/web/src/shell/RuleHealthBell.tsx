import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { createPortal } from 'react-dom'
import { detectionRulesApi, noticesApi, type HealthEntry, type HealthGroup, type HealthItem, type HealthInbox, type Notice, type Notices } from '../services/api'
import { Icon } from '../shared/icons'
import { useOverlayFocus } from '../shared/ui'
import { errorText } from '../shared/errorText'
import { refusalOf } from '../shared/decisionOffer'
import { relativeTime } from '../screens/settings/integrationHealth'
import { NEW_VERSION } from '../screens/detections/ruleStage'
import type { ConsoleScreenGoOptions } from '../shared/types'

/** Each check's flag as a person reads it, and its tone on the Rules page. */
/** Each check's flag as a person reads it, a one-line why, and its tone on the Rules page. */
const KIND: Record<string, { label: string; plural: string; why: string; tone: string }> = {
  runs: { label: 'Stopped running', plural: 'stopped running', why: 'Its query errors in the SIEM.', tone: 'poor' },
  sees: { label: 'Lost its data', plural: 'lost their data', why: 'The data it searches stopped arriving.', tone: 'fair' },
  quiet: { label: 'Too loud', plural: 'too loud', why: 'Over its alerts-per-day limit.', tone: 'high' },
  accurate: { label: 'Mostly false positives', plural: 'mostly false positives', why: 'Most of its judged alerts were not real.', tone: 'fair' },
  noisy: { label: 'Went noisy', plural: 'went noisy', why: 'Far more alerts today than its usual.', tone: 'high' },
  silent: { label: 'Went silent', plural: 'went silent', why: 'It fired regularly, then stopped.', tone: 'ac' },
  drift: { label: 'Changed outside the repo', plural: 'changed outside the repo', why: 'Edited, disabled or removed in the SIEM, not in its repo.', tone: 'ac' },
  kept: { label: 'Lost its proof', plural: 'lost their proof', why: 'Its exceptions drop every event kept from its save.', tone: 'poor' },
  revert: { label: 'Moved back to shadow', plural: 'moved back to shadow', why: 'Vigil moved it from live back to shadow. Analysts no longer get its alerts.', tone: 'fair' },
  off: { label: 'Turned off', plural: 'turned off', why: 'Vigil turned it off. It no longer runs anywhere.', tone: 'poor' },
}
const kindOf = (check: string) => KIND[check] ?? { label: `${check} failing`, plural: `${check} failing`, why: 'A check that passed now fails.', tone: 'poor' }
const SIEM_NAME: Record<string, string> = { elastic: 'Elastic', splunk: 'Splunk', wazuh: 'Wazuh', overlay: 'Vigil', repo: 'Repo' }
const POLL_MS = 60_000
const isGroup = (item: HealthItem): item is HealthGroup => item.cause === 'source' || item.cause === 'field'

/** An in-app path a notice or condition carries ('/cases?x=1'): the screen and its query. Anything else is not a link. */
const inApp = (link?: string | null) => {
  if (!link || !/^\/[a-z]/i.test(link)) return null
  const [screen, query] = link.slice(1).split('?')
  return { screen, search: query ? `?${query}` : '' }
}

/** The top bar's bell: the signed-in person's notifications, read or unread, from two sources: rule health and notices addressed to them. Live conditions sit on top. In-app only. */
export default function RuleHealthBell({ go }: { go: (screen: string, options?: ConsoleScreenGoOptions) => void }) {
  const [box, setBox] = useState<HealthInbox | null>(null)
  const [notes, setNotes] = useState<Notices | null>(null)
  const [error, setError] = useState<string | null>(null)
  // A refused rule health read, kept apart so a notices read can't clear it.
  const [healthRefused, setHealthRefused] = useState(false)
  const [open, setOpen] = useState(false)
  // Read entries sit under a closed "Earlier" row; it closes again with the panel.
  const [earlierOpen, setEarlierOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  // Rule health narrowed to the source and field items the person's teams own.
  const [mine, setMine] = useState(false)
  const { can, refreshUser } = useAuth()
  const mayRevert = can('post /api/detection-rules/rules/{rule_id}/revert')
  const mayMark = can('post /api/detection-rules/health-inbox/read')
  // Rule health is for those who may read detections; notices and conditions are for everyone.
  // can(), not the permission alone: a role without entities.clear is refused rule health (#6999).
  const canHealth = can('get /api/detection-rules/health-inbox')
  // A Vigil rule's Revert to shadow, asked in place: the entry asking why, and the ones reverted from here.
  const [asking, setAsking] = useState<number | null>(null)
  // Source and field items showing their rules, by key.
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const [reverted, setReverted] = useState<Set<number>>(new Set())
  const [pos, setPos] = useState<{ top: number; right: number } | null>(null)
  const ref = useRef<HTMLDivElement>(null)
  // Only the latest rule health read lands: a poll sent before a toggle is dropped.
  const healthSeq = useRef(0)
  const btnRef = useRef<HTMLButtonElement>(null)
  const popRef = useRef<HTMLDivElement>(null)

  const load = useCallback(() => {
    if (canHealth) {
      const seq = ++healthSeq.current
      detectionRulesApi.healthInbox(mine)
        .then((res) => { if (seq === healthSeq.current) { setBox(res.data); setHealthRefused(false); setError(null) } })
        .catch((e) => {
          if (refusalOf(e) !== 'permission') return setError(errorText(e, 'Rule health did not load.'))
          setBox(null)
          setHealthRefused(true)
        })
    }
    noticesApi.list()
      .then((res) => { setNotes(res.data); setError(null) })
      .catch((e) => setError(errorText(e, 'Notices did not load.')))
  }, [canHealth, mine])

  useEffect(() => {
    load()
    const t = window.setInterval(load, POLL_MS)
    return () => window.clearInterval(t)
  }, [load])

  const place = useCallback(() => {
    const r = ref.current?.getBoundingClientRect()
    // Anchored under the bell, but never past the left edge on a narrow screen (the panel is 380px, at most the viewport less 16px).
    if (r) setPos({ top: r.bottom + 6, right: Math.max(8, Math.min(window.innerWidth - r.right, window.innerWidth - Math.min(380, window.innerWidth - 16) - 8)) })
  }, [])

  const close = useCallback(() => setOpen(false), [])

  useOverlayFocus({
    open,
    onClose: close,
    returnFocusRef: btnRef,
    restoreFocus: 'escape',
    containsTarget: (t) => Boolean(ref.current?.contains(t) || popRef.current?.contains(t)),
    label: 'rule-health-bell',
  })

  useEffect(() => {
    // My teams is a look inside the panel: closed, the badge counts everything again.
    if (!open) { setEarlierOpen(false); setExpanded(new Set()); setMine(false); return }
    place()
    load()
    window.addEventListener('resize', place)
    return () => {
      window.removeEventListener('resize', place)
    }
  }, [open, place, load])

  const markRead = (ids: number[] | 'all') => {
    setBusy(true)
    const seq = ++healthSeq.current
    detectionRulesApi.markHealthRead(ids, mine)
      .then((res) => { if (seq === healthSeq.current) { setBox(res.data); setError(null) } })
      .catch((e) => {
        if (refusalOf(e) !== 'permission') return setError(errorText(e, 'Could not mark it read.'))
        void refreshUser()
        setError('Your role can no longer mark rule health read.')
      })
      .finally(() => setBusy(false))
  }

  // Marks every unread entry of both sources, or one notice.
  const markNotices = (ids: number[] | 'all') => {
    setBusy(true)
    noticesApi.markRead(ids)
      .then((res) => { setNotes(res.data); setError(null) })
      .catch((e) => setError(errorText(e, 'Could not mark it read.')))
      .finally(() => setBusy(false))
  }
  const markAll = () => {
    // My teams: only the items listed, not every open flag.
    if (mayMark && (box?.unread ?? 0) > 0) markRead(mine ? (box?.entries ?? []).flatMap((e) => e.change_ids) : 'all')
    if ((notes?.unread ?? 0) > 0) markNotices('all')
  }

  const openLink = (link?: string | null) => {
    const to = inApp(link)
    if (!to) return
    setOpen(false)
    go(to.screen, { search: to.search })
  }

  const openRules = (ruleIds: number[]) => {
    setOpen(false)
    go('detections', { search: `?rules=${ruleIds.join(',')}` })
  }

  const openEntry = (entry: HealthItem) => {
    if (!entry.read && mayMark) markRead(entry.change_ids)
    openRules(isGroup(entry) ? entry.rule_ids : [entry.rule_id])
  }

  const toggle = (key: string) => setExpanded((x) => {
    const next = new Set(x)
    if (!next.delete(key)) next.add(key)
    return next
  })

  const conditions = notes?.conditions ?? []
  const noticeUnread = notes?.unread ?? 0
  // Both sources' unread, and each live condition, which has no read state.
  const unread = (box?.unread ?? 0) + noticeUnread + conditions.length
  const total = (box?.total ?? 0) + (notes?.total ?? 0) + conditions.length
  const summary = box?.summary ?? null
  // With a summary, the unread entries fold into it; read ones still list.
  // The server lists unread entries only (none when the summary stands for them).
  const listed = box?.entries ?? []
  const earlier = box?.earlier ?? []
  const noticesEarlier = notes?.earlier ?? []
  const earlierTotal = (box?.earlier_total ?? 0) + (notes ? notes.total - notes.unread : 0)
  const breakdown = summary
    ? Object.entries(summary.by_check)
      .sort((a, b) => b[1] - a[1])
      .map(([check, count]) => `${count.toLocaleString()} ${kindOf(check).plural}`)
      .join(' · ')
    : ''
  const label = unread ? `Notifications, ${unread} unread` : 'Notifications'

  const noticeRow = (n: Notice) => {
    const link = inApp(n.link)
    return (
      <li key={`n${n.id}`} className={`rh-item${n.read ? '' : ' unread'}`}>
        <span className={`rh-dot ${n.priority === 'high' || n.priority === 'critical' ? 'high' : 'ac'}`} aria-hidden="true" />
        <div className="rh-body">
          <div className="rh-kind">{n.title}{n.read ? '' : <span className="rh-sr"> (unread)</span>}</div>
          <div className="rh-why">{n.message}</div>
          <div className="rh-meta">
            <span>{relativeTime(n.created_at)}</span>
            {link && <button type="button" className="rh-link" onClick={() => { if (!n.read) markNotices([n.id]); openLink(n.link) }}>Open</button>}
            {!n.read && (
              <button type="button" className="rh-link" disabled={busy} onClick={() => markNotices([n.id])}>Mark read</button>
            )}
          </div>
        </div>
      </li>
    )
  }

  const entryRow = (e: HealthEntry) => {
    const k = kindOf(e.check)
    const done = reverted.has(e.change_id)
    // Vigil's own rules only; the server refuses one that isn't live, and says so.
    const revertable = e.tool === 'overlay' && e.check !== 'revert' && e.check !== 'off' && !done
    const canRevert = mayRevert && revertable
    const why = done
      ? 'You moved it back to shadow just now. Analysts no longer get its alerts.'
      : e.check === 'revert' && e.reason === NEW_VERSION
        // A new version starts its own week in shadow: not a Revert of the rule.
        ? 'New version · back in shadow for its week. Analysts get its alerts again once it goes live.'
        : e.check === 'revert' && e.reason
          ? `Vigil moved it back to shadow: ${e.reason}. Analysts no longer get its alerts.`
          : e.check === 'off' && e.reason
            ? `Vigil turned it off: ${e.reason}. It no longer runs anywhere.`
            : e.note ? `${k.why} Its data source was not recorded.` : k.why
    return (
      <li key={e.change_id} className={`rh-item${e.read ? '' : ' unread'}`}>
        <span className={`rh-dot ${k.tone}`} aria-hidden="true" />
        <div className="rh-body">
          <div className={`rh-kind ${k.tone}`}>{k.label}{e.read ? '' : <span className="rh-sr"> (unread)</span>}</div>
          <button type="button" className="rh-rule" title={e.name} onClick={() => openEntry(e)}>{e.name}</button>
          <div className="rh-why">{why}</div>
          <div className="rh-meta">
            <span className="rh-siem">{SIEM_NAME[e.tool] ?? e.tool}</span>
            <span>{relativeTime(e.since)}</span>
            {canRevert && asking !== e.change_id && (
              <button type="button" className="rh-link" onClick={() => setAsking(e.change_id)}>Revert to shadow</button>
            )}
            {!e.read && mayMark && (
              <button type="button" className="rh-link" disabled={busy} onClick={() => markRead([e.change_id])}>Mark read</button>
            )}
          </div>
          {/* an open ask stays when a refusal takes Revert away, so its reason is kept */}
          {revertable && asking === e.change_id && (
            <RevertAsk ruleId={e.rule_id} onDone={(ok) => { setAsking(null); if (ok) setReverted((r) => new Set(r).add(e.change_id)) }} />
          )}
        </div>
      </li>
    )
  }

  // One data source with no events, or one field missing from it: the flags it causes fold under it.
  const groupRow = (g: HealthGroup) => {
    const isOpen = expanded.has(g.key)
    const rules = `${g.rules.toLocaleString()} active ${g.rules === 1 ? 'rule' : 'rules'}`
    return (
      <li key={g.key} className={`rh-item${g.read ? '' : ' unread'}`}>
        <span className="rh-dot fair" aria-hidden="true" />
        <div className="rh-body">
          <div className="rh-kind fair">
            {g.cause === 'source' ? 'Data source stopped' : <>Missing field <code className="rh-code">{g.field}</code></>}
            {g.read ? '' : <span className="rh-sr"> (unread)</span>}
          </div>
          <div className="rh-source" title={g.data_source}>{g.data_source}</div>
          <Owners g={g} />
          {/* What Sees knows, less its stored "fail: " lead. */}
          <div className="rh-why">{g.reason ? `${g.reason.replace(/^fail:\s*/i, '')}. ` : ''}Blinds {rules}.</div>
          <div className="rh-meta">
            <span className="rh-siem">{SIEM_NAME[g.siem] ?? g.siem}</span>
            <span>{relativeTime(g.since)}</span>
            <button type="button" className="rh-link" aria-expanded={isOpen} onClick={() => toggle(g.key)}>
              {isOpen ? 'Hide flags' : `Show ${g.flags.length.toLocaleString()} ${g.flags.length === 1 ? 'flag' : 'flags'}`}
            </button>
            {!g.read && mayMark && (
              <button type="button" className="rh-link" disabled={busy} onClick={() => markRead(g.change_ids)}>Mark read</button>
            )}
          </div>
          {isOpen && (
            <>
              <ul className="rh-members">
                {g.flags.map((m) => (
                  <li key={`${m.change_id}`}>
                    <span className="rh-member-name" title={m.name}>{m.name}</span>
                    <span className="rh-member-check">{g.cause === 'field' && m.check === 'sees' ? 'Missing field' : kindOf(m.check).label}</span>
                  </li>
                ))}
              </ul>
              <div className="rh-acts">
                <button type="button" className="rh-link strong" onClick={() => openEntry(g)}>
                  {g.rule_ids.length === 1 ? 'Open it on Rules' : `Open the ${g.rule_ids.length.toLocaleString()} rules on Rules`}
                </button>
              </div>
            </>
          )}
        </div>
      </li>
    )
  }
  const itemRow = (e: HealthItem) => (isGroup(e) ? groupRow(e) : entryRow(e))

  const closeIfOutside = (next: EventTarget | null) => {
    const node = next as Node | null
    if (open && node && !ref.current?.contains(node) && !popRef.current?.contains(node)) setOpen(false)
  }

  const root = ref.current?.closest('.soc-console') as HTMLElement | null
  const pop = open && pos ? (
    <div
      ref={popRef}
      className="rh-pop"
      role="dialog"
      aria-label="Notifications"
      style={{ position: 'fixed', top: pos.top, right: pos.right, zIndex: 80 }}
      onBlur={(e) => closeIfOutside(e.relatedTarget)}
    >
      <div className="rh-head">
        <span className="rh-titles">
          <span className="rh-title">Notifications{unread ? <span className="rh-count"> · {unread.toLocaleString()} unread</span> : null}</span>
        </span>
        <span className="rh-head-acts">
          {canHealth && (
            <button type="button" className={`rh-mine${mine ? ' on' : ''}`} aria-pressed={mine} title="Only the data sources your teams own" onClick={() => setMine((m) => !m)}>My teams</button>
          )}
          <button type="button" className="rh-link" disabled={!(unread - conditions.length) || busy} onClick={markAll}>Mark all read</button>
        </span>
      </div>
      {error && <p className="rh-error" role="alert">{error}</p>}
      {healthRefused && <p className="rh-empty">Rule health is not shown: your role can’t read detection rules.</p>}
      {!notes && !(canHealth && box) && !error && <p className="rh-empty">Reading notifications…</p>}
      {mine && box && box.total === 0 && <p className="rh-empty">No data source your teams own has rules blind.</p>}
      {!mine && notes && (box || !canHealth) && total === 0 && (
        <p className="rh-empty">Nothing needs you. Notices addressed to you, a warning about the system, and a live rule that stops running, loses its data, goes noisy or silent, or changes outside its repo show here.</p>
      )}
      {conditions.length > 0 && (
        <>
          <div className="rh-section">Needs attention now</div>
          <ul className="rh-list">
            {conditions.map((c, i) => (
              <li key={i} className="rh-item unread">
                <span className="rh-dot fair" aria-hidden="true" />
                <div className="rh-body">
                  <div className="rh-why">{c.message}</div>
                  {inApp(c.link) && (
                    <div className="rh-meta">
                      <button type="button" className="rh-link strong" onClick={() => openLink(c.link)}>Open</button>
                    </div>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      <ul className="rh-list">
        {summary && (
          <li className="rh-item unread rh-summary">
            <span className="rh-dot poor" aria-hidden="true" />
            <div className="rh-body">
              <div className="rh-kind">{summary.rules.toLocaleString()} rules need attention</div>
              <div className="rh-break">{breakdown}</div>
              <div className="rh-meta">Newest {relativeTime(summary.since)}</div>
              <div className="rh-acts">
                <button type="button" className="rh-link strong" onClick={() => openRules(summary.rule_ids)}>
                  {summary.rule_ids.length < summary.rules ? `Open the newest ${summary.rule_ids.length} on Rules` : 'Open them on Rules'}
                </button>
                {mayMark && <button type="button" className="rh-link" disabled={busy} onClick={() => markRead(summary.change_ids)}>Mark all read</button>}
              </div>
            </div>
          </li>
        )}
        {(notes?.notices ?? []).map((n) => noticeRow(n))}
        {listed.map((e) => itemRow(e))}
      </ul>
      {total > 0 && !unread && <p className="rh-empty">Nothing unread.</p>}
      {earlierTotal > 0 && (
        <div className="rh-earlier">
          <button type="button" className="rh-earlier-toggle" aria-expanded={earlierOpen} onClick={() => setEarlierOpen((o) => !o)}>
            <svg viewBox="0 0 24 24" aria-hidden="true" className={earlierOpen ? 'open' : ''}><path d="m9 6 6 6-6 6" /></svg>
            Earlier ({earlierTotal.toLocaleString()})
          </button>
          {earlierOpen && (
            <ul className="rh-list">
              {noticesEarlier.map((n) => noticeRow(n))}
              {earlier.map((e) => itemRow(e))}
              {(box?.earlier_total ?? 0) > earlier.length && <li className="rh-more">and {((box?.earlier_total ?? 0) - earlier.length).toLocaleString()} more, on Rules</li>}
            </ul>
          )}
        </div>
      )}
      {canHealth && (
        <div className="rh-foot">
          <button type="button" className="rh-link strong" onClick={() => { setOpen(false); go('detections') }}>All rules needing attention</button>
        </div>
      )}
    </div>
  ) : null

  return (
    <div className="rh-bell" ref={ref} onBlur={(e) => closeIfOutside(e.relatedTarget)}>
      <button
        ref={btnRef}
        type="button"
        className={`vg-bell${open ? ' active' : ''}`}
        aria-label={label}
        title={label}
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <Icon name="bell" size={18} />
        {unread > 0 && <span className="vg-bell-badge" aria-hidden="true">{unread > 99 ? '99+' : unread}</span>}
      </button>
      {pop && (root ? createPortal(pop, root) : pop)}
    </div>
  )
}

/** Who owns a source or field item, from the site's owners; with none, the selector line that would declare one. */
function Owners({ g }: { g: HealthGroup }) {
  const owners = g.owners ?? []
  if (!owners.length) {
    return (
      <div className="rh-owner">
        No owner declared. Add under the site's <code className="rh-code">owners</code>:
        {g.declare && <code className="rh-declare">{g.declare}</code>}
      </div>
    )
  }
  return (
    <div className="rh-owner">
      Owner: {owners.map((o, i) => (
        <span key={`${o.team}${i}`}>
          {i ? ', ' : ''}
          {o.resolved ?? o.team}
          {o.unassigned && <span className="rh-unassigned"> ({o.unassigned})</span>}
        </span>
      ))}
    </div>
  )
}

/** Why a person moves a live Vigil rule back to shadow, asked in the notification itself. */
function RevertAsk({ ruleId, onDone }: { ruleId: number; onDone: (ok: boolean) => void }) {
  const { refreshUser } = useAuth()
  const [refused, setRefused] = useState(false)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!reason.trim()) { setError('Say why.'); return }
    setBusy(true)
    detectionRulesApi.revertRule(ruleId, reason.trim())
      .then(() => onDone(true))
      .catch((err) => {
        // A missing permission re-reads who the person is; the typed reason stays, with no retry.
        if (refusalOf(err) === 'permission') { void refreshUser(); setRefused(true); setError('Your role can no longer revert rules.') }
        else setError(errorText(err, 'Could not revert it.'))
        setBusy(false)
      })
  }
  return (
    <form className="rh-ask" onSubmit={submit}>
      <input aria-label="Why move it back to shadow" placeholder="Why (required)" value={reason} onChange={(e) => setReason(e.target.value)} autoFocus />
      <button type="submit" className="rh-ask-go" disabled={busy || refused}>{busy ? 'Reverting…' : 'Revert'}</button>
      <button type="button" className="rh-link" onClick={() => onDone(false)}>Cancel</button>
      {error && <p className="rh-error" role="alert">{error}</p>}
    </form>
  )
}
