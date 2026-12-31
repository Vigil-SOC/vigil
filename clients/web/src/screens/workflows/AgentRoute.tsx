import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { Toggle } from '../../shared/ui'
import { useAuth } from '../../contexts/AuthContext'
import { agentsApi, casesApi, workflowApi, type AgentRoute, type RoutePreview, type RoutePreviewFinding } from '../../services/api'
import { errMsg, fmtDuration, verdictOf, type WfRunDetail } from './runRead'
import { refusalOf } from '../../shared/decisionOffer'
import { readRefused } from './refused'
import { rulesOf, type Preview, type RouteDraft } from './routeDraft'
import { closureLabel } from '../cases/useCases'
import { words } from './agentText'

/** A custom agent's route in the builder: the Route step's rules, preview and order, the saved agent's switches,
 *  and the last step's try beside investigate. The server words every refusal; nothing here re-checks a rule or a
 *  widening, though a switch says before the click why it won't move. */

/** Sentences from the check or a save, shown word for word. */
export function Said({ title, lines, tone }: { title: string; lines: string[]; tone?: 'err' }) {
  if (!lines.length) return null
  return (
    <div className="flex flex-col gap-1">
      <span className="vg-side-label">{title}</span>
      {lines.map((l, i) => <div key={i} className={tone === 'err' ? 'vg-side-err' : 'vg-side-note'}>{l}</div>)}
    </div>
  )
}

/** Values as chips, each with a remove, and "+ Add" that takes one more as typed. */
export function Chips({ label, values, onChange, mono, disabled }: {
  label: string
  values: string[]
  onChange: (next: string[]) => void
  mono?: boolean
  disabled?: boolean
}) {
  const [adding, setAdding] = useState<string | null>(null)
  const add = () => {
    const v = adding?.trim()
    if (v && !values.includes(v)) onChange([...values, v])
    setAdding(null)
  }
  return (
    <span className="vg-ab-chips">
      {values.map((v) => (
        <span key={v} className={`vg-ab-chip${mono ? ' mono' : ''}`}>
          {v}
          {!disabled && (
            <button type="button" aria-label={`Remove ${v} from ${label}`} onClick={() => onChange(values.filter((x) => x !== v))}>
              <Icon name="x2" size={10} />
            </button>
          )}
        </span>
      ))}
      {!disabled && (adding === null
        ? <button type="button" className="vg-ab-chip-add" aria-label={`Add to ${label}`} onClick={() => setAdding('')}>+ Add</button>
        : (
          <input
            className="vg-ab-chip-input"
            aria-label={`Add to ${label}`}
            autoFocus
            value={adding}
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => setAdding(e.target.value)}
            onBlur={add}
            onKeyDown={(e) => {
              if (e.key === 'Enter') { e.preventDefault(); add() }
              if (e.key === 'Escape') { e.stopPropagation(); setAdding(null) }
            }}
          />
        ))}
    </span>
  )
}

/** What a save of the route needs, said from whether the route is on; the server decides (#5763). */
export function RoutePermission({ saved }: { saved: AgentRoute | null | undefined }) {
  const { can } = useAuth()
  // raising is what resume and the config save need; lowering is what Stop needs
  const canRaise = can('post /api/autonomy/resume')
  const canLower = canRaise || can('post /api/orchestrator/kill')
  if (!saved?.on) {
    return <span className="vg-side-hint">The route is {saved ? 'off' : 'not saved yet'}, so saving it needs nothing beyond editing agents. A save never turns it on.</span>
  }
  return (
    <span className="vg-side-hint">
      The route is on. A change that narrows it needs a role that can lower autonomy; one that widens it, or can’t be shown
      to narrow it, needs a role that can raise autonomy. The server decides when you save.{' '}
      {canRaise ? 'Your role can do both.' : canLower ? 'Your role can only lower it, so a widening change saves the agent but not the route.' : 'Your role can do neither, so only the agent would save.'}
    </span>
  )
}

const RULE_ROWS: { key: Exclude<keyof RouteDraft, 'command'>; name: string; hint: string }[] = [
  { key: 'sources', name: 'source', hint: 'Known sources only' },
  { key: 'techniques', name: 'attack_technique', hint: 'Sub-techniques included' },
  { key: 'severities', name: 'severity', hint: 'An alert with no severity never matches' },
  { key: 'title_words', name: 'title_contains', hint: 'Words in the title, any case' },
]
const split = (raw: string) => raw.split(',').map((v) => v.trim()).filter(Boolean)

/** The Route step: the saved agent's switches, the rules as chips, then what they would have taken and the order. */
export function RouteStep({ agentId, savedId, draft, onDraft, saved, onRoute, onMoved, pv, readOnly, canPreview, stopped }: {
  /** the id the preview runs under; null until the id is set */
  agentId: string | null
  /** the saved agent's id: its switches and place in the order show; null for a new agent */
  savedId: string | null
  draft: RouteDraft
  onDraft: (d: RouteDraft) => void
  saved: AgentRoute | null | undefined
  onRoute: (r: AgentRoute) => void
  /** the order changed: the preview is tried again */
  onMoved: () => void
  pv: Preview
  /** the rules show as plain values */
  readOnly: boolean
  /** the person may preview the route */
  canPreview: boolean
  /** autonomy is stopped; undefined when it can't be read */
  stopped: boolean | undefined
}) {
  const [order, setOrder] = useState<AgentRoute[] | null>(null)
  // the order read refused for a missing permission, in words; other failures leave it reading
  const [orderNo, setOrderNo] = useState<string | null>(null)
  useEffect(() => {
    let cancelled = false
    agentsApi.listRoutes().then((r) => !cancelled && setOrder(r.data.routes)).catch((e) => !cancelled && setOrderNo(readRefused(e, 'agent routes')))
    return () => { cancelled = true }
  }, [saved])

  const rules = rulesOf(draft, saved)
  const noAnchor = !rules.sources.length && !rules.techniques.length
  // the order as the preview places this agent; before a preview, where it is saved, or last
  const others = (order ?? []).filter((r) => r.agent_id !== agentId)
  // a saved route's place is the live order; a new one's is where the preview tries it, last
  const at = !order ? -1 : saved ? order.findIndex((r) => r.agent_id === agentId) : pv.preview ? pv.preview.position : others.length
  const rows = order && at >= 0 ? [...others.slice(0, at), null, ...others.slice(at)] : null

  return (
    <>
      {savedId && saved
        ? <RouteSwitches agentId={savedId} route={saved} order={order} onOrder={(o) => { setOrder(o); onMoved() }} onRoute={onRoute} readOnly={readOnly} stopped={stopped} />
        : savedId && saved === null
          ? <div className="vg-ab-banner"><Icon name="info" size={14} /><span>No route is saved yet. Rules you set here save with the agent, off; its switches show once it has one.</span></div>
          : <div className="vg-ab-banner"><Icon name="info" size={14} /><span>Saved off with the agent. Turn it on, take critical alerts and move it earlier from the agent’s page after save.</span></div>}

      <div className="vg-ab-card vg-ab-form" aria-label="Rules">
        {RULE_ROWS.map(({ key, name, hint }) => (
          <div key={key} className="vg-ab-frow">
            <span className="vg-ab-flabel"><span className="mono">{name}</span><span>{hint}</span></span>
            {readOnly
              ? <span className={key !== 'title_words' ? 'mono' : undefined}>{split(draft[key]).join(', ') || 'any'}</span>
              : <Chips label={name} mono={key !== 'title_words'} values={split(draft[key])} onChange={(next) => onDraft({ ...draft, [key]: next.join(', ') })} />}
          </div>
        ))}
        {readOnly && <span className="vg-side-hint vg-ab-pad-x vg-ab-pad-b">Changing the rules needs a role that can edit workflows and agents.</span>}
      </div>
      {noAnchor && <span className="vg-side-note">No source or technique: it takes no alerts as it stands, and turning it on needs a source or a technique.</span>}
      {pv.refused && <div className="vg-side-err" role="alert">Refused as entered: {pv.refused}</div>}
      {!readOnly && <RoutePermission saved={saved} />}

      <div className="vg-ab-route-cards">
        <div className="vg-ab-card vg-ab-pad" aria-label="Preview">
          <div className="vg-ab-card-head">
            <span className="vg-ab-card-title">
              {canPreview
                ? <>What it would have taken over the last <input className="vg-ab-days" aria-label="Days" type="number" min={1} max={90} value={pv.days} onChange={(e) => pv.setDays(e.target.value)} /> days</>
                : 'What it would have taken'}
            </span>
            {canPreview && <span className="vg-side-hint">{pv.previewing ? 'previewing…' : 'nothing runs'}</span>}
          </div>
          {!canPreview
            ? <span className="vg-side-hint">Previewing a route needs a role that can edit workflows and agents and read alerts.</span>
            : (
              <>
                {!pv.daysOk && <span className="vg-side-err">Days is 1 to 90.</span>}
                {!agentId && <span className="vg-side-hint">Set the agent’s id in step 1 to preview its route.</span>}
                {pv.previewErr && <div className="vg-side-err">Couldn’t preview: {pv.previewErr}</div>}
                {pv.preview && !pv.refused && <PreviewBody p={pv.preview} agentId={agentId!} />}
              </>
            )}
        </div>
        <div className="vg-ab-card vg-ab-pad" aria-label="Order">
          <span className="vg-ab-card-title">Order</span>
          {!rows && <span className="vg-side-hint">{orderNo ? `The order is not shown. ${orderNo}` : 'Reading the order…'}</span>}
          {rows && (
            <ol className="vg-ab-order">
              {rows.map((r, i) => (
                <li key={r ? r.agent_id : 'this'} className={r ? '' : 'this'}>
                  <span className="mono">{i + 1}</span>
                  <span className="mono vg-ab-order-id">{r ? r.agent_id : agentId ?? 'this agent'}</span>
                  <span className="vg-ab-order-state">{r ? (r.on ? 'on' : 'off') : `this · ${saved ? (saved.on ? 'on' : 'off') : 'saved off'}`}</span>
                </li>
              ))}
              <li className="builtin"><span /><span className="mono">built-in routing</span><span className="vg-ab-order-state">fallback</span></li>
            </ol>
          )}
          {!saved && <span className="vg-side-hint">An unsaved agent is tried last.</span>}
        </div>
      </div>
    </>
  )
}

/** The saved agent's route switches and its place in the order, each sent to the server at once. Moving either way
 *  widens when this route or the one it passes is on: the one that ends up ahead wins the alerts they share. */
function RouteSwitches({ agentId, route, order, onOrder, onRoute, readOnly, stopped }: {
  agentId: string
  route: AgentRoute
  order: AgentRoute[] | null
  onOrder: (o: AgentRoute[]) => void
  onRoute: (r: AgentRoute) => void
  readOnly: boolean
  stopped: boolean | undefined
}) {
  const { can } = useAuth()
  // raising is what resume and the config save need; lowering is what Stop needs
  const canRaise = can('post /api/autonomy/resume')
  const canLower = canRaise || can('post /api/orchestrator/kill')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const { refreshUser } = useAuth()
  // the server decides by direction; a missing permission is said in words and re-reads the person
  const fail = (e: unknown) => {
    if (refusalOf(e) !== 'permission') return setErr(errMsg(e))
    void refreshUser()
    setErr('Your role can’t make this change to the route.')
  }
  const change = (req: Promise<{ data: AgentRoute }>) => {
    setBusy(true)
    setErr(null)
    req.then((r) => onRoute(r.data)).catch(fail).finally(() => setBusy(false))
  }
  const place = order ? order.findIndex((r) => r.agent_id === agentId) : -1
  const neighbour = (d: -1 | 1) => (place >= 0 ? order![place + d] ?? null : null)
  const move = (d: -1 | 1) => {
    if (!order || !neighbour(d)) return
    const ids = order.map((r) => r.agent_id)
    ;[ids[place + d], ids[place]] = [ids[place], ids[place + d]]
    setBusy(true)
    setErr(null)
    agentsApi.setRouteOrder(ids).then((r) => onOrder(r.data.routes)).catch(fail).finally(() => setBusy(false))
  }
  // As the server gates them: a widening needs raise autonomy and is refused while stopped; a change to a route that is
  // on and narrows it needs lower autonomy; any other change to a route that is off needs the permission to edit agents.
  // `role` marks a block the person's role makes, so the control goes; anything else leaves it there, off.
  type Block = { why: string; role: boolean } | null
  const offGate: Block = readOnly ? { why: 'Changing it while the route is off needs a role that can edit workflows and agents.', role: true } : null
  const raiseBlocked: Block = !canRaise ? { why: 'Turning it on needs a role that can raise autonomy.', role: true }
    : stopped ? { why: 'Autonomy is stopped: a widening is refused until it is resumed.', role: false } : null
  const lowerBlocked: Block = canLower ? null : { why: 'Turning it off needs a role that can lower autonomy.', role: true }
  const onBlocked = route.on ? lowerBlocked : raiseBlocked
  const critBlocked = !route.on ? offGate : route.take_critical ? lowerBlocked : raiseBlocked
  // the same rule for either way, checked against the route it would pass
  const moveBlocked = (d: -1 | 1): Block => {
    const other = neighbour(d)
    if (!other) return { why: d < 0 ? 'It is tried first.' : 'It is tried last.', role: false }
    if (!route.on && !other.on) return offGate && { why: 'Moving it needs a role that can edit workflows and agents.', role: true }
    if (!canRaise) return { why: `Moving past ${route.on ? 'a' : 'another'} route that is on needs a role that can raise autonomy.`, role: true }
    if (stopped) return { why: 'Autonomy is stopped: a move past a route that is on is refused until it is resumed.', role: false }
    return null
  }
  const earlier = moveBlocked(-1)
  const later = moveBlocked(1)
  const moveWhy = [earlier, later].find((b) => b && !/^It is tried/.test(b.why))?.why

  return (
    <div className="vg-ab-card vg-ab-pad" aria-label="Route">
      <div className="vg-ab-card-head">
        <span className="vg-ab-card-title">Route <span className={`vg-ab-pill ${route.on ? 'ok' : ''}`}>{route.on ? 'on' : 'off'}</span></span>
        <span className="vg-side-hint">Not versioned. Changes apply to the next alert.</span>
      </div>
      <div className="vg-ab-switches">
        <div className="vg-ab-switch">
          <span className="vg-ab-switch-head">
            <span className="vg-ab-card-title">Route on</span>
            {onBlocked?.role
              ? <span className="vg-ab-place">{route.on ? 'on' : 'off'}</span>
              : <Toggle checked={route.on} label="Route on" disabled={busy || !!onBlocked} title={onBlocked?.why} onChange={(v) => change(agentsApi.switchRoute(agentId, v))} />}
          </span>
          <span className="vg-side-hint">{onBlocked?.why ?? 'Turning on needs a role that can raise autonomy. Turning off needs one that can lower it.'}</span>
        </div>
        <div className="vg-ab-switch">
          <span className="vg-ab-switch-head">
            <span className="vg-ab-card-title">Take critical</span>
            {critBlocked?.role
              ? <span className="vg-ab-place">{route.take_critical ? 'on' : 'off'}</span>
              : <Toggle checked={route.take_critical} label="Take critical" disabled={busy || !!critBlocked} title={critBlocked?.why} onChange={(v) => change(agentsApi.setTakeCritical(agentId, v))} />}
          </span>
          <span className="vg-side-hint">{critBlocked?.why ?? 'Critical and isolate or block alerts. Turning on needs a role that can raise autonomy; off, one that can lower it.'}</span>
        </div>
        <div className="vg-ab-switch">
          <span className="vg-ab-switch-head">
            <span className="vg-ab-card-title">Place in order</span>
            <span className="mono vg-ab-place">{order && place >= 0 ? `#${place + 1} of ${order.length}` : '…'}</span>
          </span>
          {!(earlier?.role && later?.role) && (
            <span className="flex gap-2 flex-wrap">
              {!earlier?.role && <button type="button" className="vg-side-btn small line" disabled={busy || !!earlier} title={earlier?.why} onClick={() => move(-1)}><Icon name="arrowUp" size={12} /> Earlier</button>}
              {!later?.role && <button type="button" className="vg-side-btn small line" disabled={busy || !!later} title={later?.why} onClick={() => move(1)}><Icon name="arrowDn" size={12} /> Later</button>}
            </span>
          )}
          <span className="vg-side-hint">
            {moveWhy ?? 'A move past a route that is on needs a role that can raise autonomy: the one that ends up ahead wins the alerts they share.'}
          </span>
        </div>
      </div>
      {err && <div className="vg-side-err" role="alert">{err}</div>}
    </div>
  )
}

/** Where a previewed finding actually went, in a few words. */
function wentText(f: RoutePreviewFinding): string {
  const inCase = f.case_id ? ` in ${f.case_id}` : ''
  if (f.went === 'investigation') return `Investigated by ${f.workflow_id ?? 'a workflow'}${inCase}`
  if (f.went === 'case_review') return `Review by ${f.workflow_id ?? 'a workflow'}${f.review_state ? ` (${f.review_state})` : ''}${inCase}`
  if (f.went === 'nowhere') return `No case${f.intake_state ? ` · intake ${f.intake_state}` : ''}`
  return f.went ? `${f.went[0].toUpperCase()}${f.went.slice(1)}${inCase}` : 'Not known'
}

/** The preview reply laid out: its counts, the other routes that match, then each finding (at most 200). The check
 *  notes are left out: the last step shows them. */
function PreviewBody({ p, agentId }: { p: RoutePreview; agentId: string }) {
  const crit = p.critical_or_containment
  return (
    <>
      <span className="vg-ab-big"><b>{p.matched}</b> alerts matched</span>
      <div className="vg-ab-stats">
        <span><b>{p.taken}</b> taken</span>
        <span><b>{p.won}</b> won</span>
        <span><b>{crit.count}</b> critical or containment{crit.count > 0 && `, ${crit.taken} taken`}</span>
      </div>
      <span className="vg-side-hint">
        Tried as on{p.as_if_saved ? ' and as if saved, last in the order' : p.saved ? ' at its place in the order' : ', last in the order'}.
        Taken is what its rules would take; won is what it would get once the routes ahead of it have had theirs.
      </span>
      {p.other_routes.length > 0 && (
        <div className="vg-ab-scroll">
          <table className="vg-ab-table">
            <thead><tr><th>Other routes that match</th><th className="num">Matches</th><th className="num">Won ahead of this one</th></tr></thead>
            <tbody>
              {p.other_routes.map((o) => (
                <tr key={o.agent_id}><td className="mono">{o.agent_id}</td><td className="num">{o.matches}</td><td className="num">{o.wins}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {p.no_severity > 0 && <span className="vg-side-hint">{p.no_severity} alert{p.no_severity === 1 ? '' : 's'} had no severity and are not counted.</span>}
      {p.destinations_hidden && <span className="vg-side-hint">Case destinations are hidden without cases.read.</span>}
      {p.findings.length > 0 && (
        <details className="vg-ab-findings">
          <summary>Findings{p.findings_shown < p.matched ? ` (the newest ${p.findings_shown} of ${p.matched})` : ` (${p.findings.length})`}</summary>
          <div role="list" aria-label="Matching findings">
            {p.findings.map((f) => (
              <div key={f.finding_id} role="listitem" className="vg-ab-finding">
                <span className="vg-ab-finding-head">
                  <span className="vg-ab-finding-title">{f.title || f.finding_id}</span>
                  <span className={`vg-ab-pill${f.critical_or_containment ? ' bad' : ''}`}>{f.severity || 'no severity'}</span>
                </span>
                <span className="vg-side-hint">
                  <span className="mono">{f.finding_id}</span>{f.data_source ? ` · ${f.data_source}` : ''}
                  {' · '}{!f.taken ? 'not taken: critical' : f.winner === agentId ? 'this agent wins' : f.winner ? <>won by <span className="mono">{f.winner}</span></> : 'no route wins'}
                  {f.went && <>{' · '}{wentText(f)}</>}
                </span>
                {f.skipped.map((s) => <span key={s} className="vg-side-hint">{s}</span>)}
              </div>
            ))}
          </div>
        </details>
      )}
    </>
  )
}

// ------------------------------------------------------------------ try

type Closer = 'person' | 'agent'
type ClosedCase = { case_id: string; title: string; by: Closer; at: string | null }
type Target = { kind: 'case_id' | 'finding_id'; id: string }
const CLOSER_WORD: Record<Closer, string> = { person: 'a person', agent: 'an agent' }
const RUN_POLL_MS = 4_000

/** One try run: its status from GET /api/v1/agent-runs/{id} until it ends, then the run's verdict, confidence, time
 *  and cost as the run view reads them. */
function TryRun({ title, sub, start, mine }: { title: string; sub: string; start: { runId: string } | { err: string } | null; mine?: boolean }) {
  const runId = start && 'runId' in start ? start.runId : null
  const [status, setStatus] = useState<{ status: string; outcome?: string | null; reason?: string | null } | null>(null)
  const [detail, setDetail] = useState<WfRunDetail | null>(null)
  const [readErr, setReadErr] = useState<string | null>(null)

  useEffect(() => {
    if (!runId) return
    let cancelled = false
    let timer: ReturnType<typeof setTimeout>
    const poll = () => agentsApi.runStatus(runId)
      .then((r) => {
        if (cancelled) return
        setStatus(r.data)
        if (r.data.status !== 'terminal') { timer = setTimeout(poll, RUN_POLL_MS); return }
        return workflowApi.getRun(runId).then((d) => !cancelled && setDetail(d.data as WfRunDetail))
      })
      .catch((e) => {
        if (cancelled) return
        setReadErr(errMsg(e))
        // a refusal or a missing run won't change on its own; anything else is read again
        if (![401, 403, 404].includes(e?.response?.status)) timer = setTimeout(poll, RUN_POLL_MS)
      })
    void poll()
    return () => { cancelled = true; clearTimeout(timer) }
  }, [runId])

  const proj = (detail?.projection ?? {}) as {
    cost_usd?: unknown
    kernel?: { conclusion?: { value?: { confidence?: unknown } } }
    findings?: { answer?: { confidence?: unknown } }[]
  }
  const v = detail ? verdictOf(detail, null) : null
  // the conclusion's own confidence, a word or a number, as the run recorded it
  const rawConf = proj.kernel?.conclusion?.value?.confidence ?? proj.findings?.[0]?.answer?.confidence
  const conf = typeof rawConf === 'number' ? `${Math.round(rawConf <= 1 ? rawConf * 100 : rawConf)}%` : typeof rawConf === 'string' && rawConf ? words(rawConf) : null
  const cost = typeof detail?.total_cost_usd === 'number' ? detail.total_cost_usd : typeof proj.cost_usd === 'number' ? proj.cost_usd : null
  return (
    <div className={`vg-ab-try-col${mine ? ' mine' : ''}`} aria-label={title}>
      <span className="vg-side-hint">{title}</span>
      {!start && <span className="vg-side-hint">Starting…</span>}
      {start && 'err' in start && <div className="vg-side-err">Couldn’t start: {start.err}</div>}
      {runId && !detail && (
        <span className="vg-side-hint">
          {status?.status === 'terminal' ? 'Ended; reading the result…' : status ? `${status.status[0].toUpperCase()}${status.status.slice(1)}…` : 'Queued…'}
        </span>
      )}
      {readErr && !detail && <span className="vg-side-hint">Couldn’t read it yet: {readErr}</span>}
      {detail && v && (
        <>
          <span className="vg-ab-try-verdict">{v.disposition ? words(v.disposition) : status?.outcome ? `Ended: ${status.outcome}` : 'No verdict'}</span>
          <span className="vg-side-hint mono">{sub}</span>
          <dl className="vg-ab-try-facts">
            <dt>confidence</dt><dd>{conf ?? '—'}</dd>
            <dt>time</dt><dd className="mono">{fmtDuration(detail.duration_ms)}</dd>
            <dt>cost</dt><dd className="mono">{cost === null ? '—' : `$${cost.toFixed(cost < 1 ? 3 : 2)}`}</dd>
          </dl>
          {(v.headline || detail.result_summary || status?.reason) && (
            <span className="vg-ab-try-text">{v.headline || detail.result_summary || status?.reason}</span>
          )}
        </>
      )}
      {runId && (
        <Link className="vg-side-link text-[12px]" to={`/workflows?run=${encodeURIComponent(runId)}`} target="_blank" rel="noopener">Open the run</Link>
      )}
    </div>
  )
}

/** The case's closing verdict and who closed it; who is known only from the case list's closed_by filters. */
function CaseVerdict({ target, closers }: { target: Target; closers: Map<string, Closer> }) {
  const [closure, setClosure] = useState<{ verdict: string; category: string } | null | undefined>(undefined)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    if (target.kind !== 'case_id') return
    let cancelled = false
    casesApi.getById(target.id)
      .then((r) => !cancelled && setClosure(r.data.closure && r.data.status === 'closed' ? { verdict: r.data.closure.verdict, category: r.data.closure.outcome || r.data.closure.closure_category } : null))
      .catch((e) => !cancelled && setErr(errMsg(e)))
    return () => { cancelled = true }
  }, [target])
  const by = closers.get(target.id)
  return (
    <div className="vg-ab-try-col" aria-label="The case’s verdict">
      <span className="vg-side-hint">The case’s verdict</span>
      {target.kind === 'finding_id' && <span className="vg-side-hint">An alert has no closing verdict to compare with.</span>}
      {target.kind === 'case_id' && closure === undefined && !err && <span className="vg-side-hint">Reading the case…</span>}
      {err && <div className="vg-side-err">Couldn’t read the case: {err}</div>}
      {closure === null && <span className="vg-side-hint">The case is not closed.</span>}
      {closure && (
        <>
          <span className="vg-ab-try-verdict">{closureLabel(closure.category)}</span>
          <span className="vg-side-hint">closed by {by ? CLOSER_WORD[by] : 'unknown'}</span>
          {closure.verdict && <span className="vg-ab-try-text">{closure.verdict}</span>}
        </>
      )}
      {target.kind === 'case_id' && <Link className="vg-side-link text-[12px]" to={`/cases?case=${encodeURIComponent(target.id)}`} target="_blank" rel="noopener">Open the case</Link>}
    </div>
  )
}

/** Try it beside investigate: this agent's text and investigate's starter text run on one past case or alert, side by
 *  side with the case's closing verdict. Two runs on the try path, which files nothing and takes nothing that changes
 *  something. `onTried` hears the case or alert each try ran on. */
export function TryCompare({ manifest, agentId, blocked, onTried }: { manifest: string; agentId: string; blocked: string | null; onTried: (id: string) => void }) {
  const [cases, setCases] = useState<ClosedCase[] | null>(null)
  const [casesErr, setCasesErr] = useState<string | null>(null)
  const [kind, setKind] = useState<'case_id' | 'finding_id'>('case_id')
  const [typed, setTyped] = useState('')
  const [picked, setPicked] = useState<string | null>(null)
  const [target, setTarget] = useState<Target | null>(null)
  const [runs, setRuns] = useState<{ mine: { runId: string } | { err: string } | null; theirs: { runId: string } | { err: string } | null } | null>(null)
  const { refreshUser } = useAuth()

  useEffect(() => {
    if (blocked) return
    let cancelled = false
    const read = (by: Closer) => casesApi.getAll({ closed: true, closed_by: by, limit: 10 })
      .then((r) => r.data.cases.filter((c) => !c.restricted).map((c): ClosedCase => ({ case_id: c.case_id, title: c.title, by, at: c.last_activity ?? null })))
    Promise.all([read('person'), read('agent')])
      .then(([a, b]) => !cancelled && setCases([...a, ...b].sort((x, y) => (y.at ?? '').localeCompare(x.at ?? '')).slice(0, 12)))
      .catch((e) => !cancelled && setCasesErr(errMsg(e)))
    return () => { cancelled = true }
  }, [blocked])
  const closers = new Map((cases ?? []).map((c) => [c.case_id, c.by]))

  const go = (t: Target) => {
    setTarget(t)
    onTried(t.id)
    setRuns({ mine: null, theirs: null })
    const on = t.kind === 'case_id' ? { case_id: t.id } : { finding_id: t.id }
    // a refusal re-reads the person, so the try goes once this answer is said
    const started = (p: Promise<{ data: { run_id: string } }>) => p.then((r) => ({ runId: r.data.run_id }), (e) => {
      if (refusalOf(e) !== 'permission') return { err: errMsg(e) }
      void refreshUser()
      return { err: 'your role can no longer try agents.' }
    })
    started(agentsApi.tryManifest(manifest, on)).then((mine) => setRuns((r) => r && { ...r, mine }))
    started(agentsApi.starterManifest().then((s) => agentsApi.tryManifest(s.data.manifest, on))).then((theirs) => setRuns((r) => r && { ...r, theirs }))
  }
  const running = !!runs && (!runs.mine || !runs.theirs)
  const chosen: Target | null = typed.trim() ? { kind, id: typed.trim() } : picked ? { kind: 'case_id', id: picked } : null

  return (
    <div className="vg-ab-card vg-ab-pad" aria-label="Try it">
      <div className="vg-ab-card-head">
        <span className="vg-ab-card-title">Try it beside investigate</span>
        <span className="vg-side-hint">read-only · files nothing on the case</span>
      </div>
      {blocked ? <span className="vg-side-hint">{blocked}</span> : (
        <>
          <span className="vg-side-hint">Recent closed cases</span>
          {cases === null && !casesErr && <span className="vg-side-hint">Loading closed cases…</span>}
          {casesErr && <div className="vg-side-err">Couldn’t list closed cases: {casesErr}</div>}
          {cases?.length === 0 && <span className="vg-side-hint">No closed cases you can read.</span>}
          {!!cases?.length && (
            <div className="vg-ab-cases" role="list" aria-label="Closed cases">
              {cases.map((c) => (
                <button
                  key={c.case_id}
                  type="button"
                  role="listitem"
                  className="vg-ab-case"
                  aria-pressed={!typed.trim() && picked === c.case_id}
                  onClick={() => { setPicked(c.case_id); setTyped('') }}
                >
                  <span className="mono">{c.case_id}</span>
                  <span className="vg-ab-case-title">{c.title}</span>
                  <span className="vg-ab-pill">{c.by}</span>
                </button>
              ))}
            </div>
          )}
          <div className="vg-ab-try-go">
            <select className="vg-side-input" aria-label="Try on a" value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
              <option value="case_id">Case</option>
              <option value="finding_id">Alert</option>
            </select>
            <input
              className="vg-side-input mono"
              aria-label={kind === 'case_id' ? 'Case id' : 'Alert id'}
              value={typed}
              autoComplete="off"
              spellCheck={false}
              placeholder={`or a ${kind === 'case_id' ? 'case' : 'alert'} id`}
              onChange={(e) => setTyped(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && chosen && !running) go(chosen) }}
            />
            <button type="button" className="vg-side-btn primary" disabled={running || !chosen} onClick={() => chosen && go(chosen)}>
              <Icon name="play" size={12} /> Try · 2 runs
            </button>
          </div>
          {target && runs && (
            <div className="vg-ab-try" aria-label="Results">
              <TryRun key={`m-${target.id}-${runs.mine && 'runId' in runs.mine ? runs.mine.runId : ''}`} mine title="This agent" sub={agentId} start={runs.mine} />
              <TryRun key={`i-${target.id}-${runs.theirs && 'runId' in runs.theirs ? runs.theirs.runId : ''}`} title="investigate" sub="built-in" start={runs.theirs} />
              <CaseVerdict key={`c-${target.kind}-${target.id}`} target={target} closers={closers} />
            </div>
          )}
        </>
      )}
    </div>
  )
}
