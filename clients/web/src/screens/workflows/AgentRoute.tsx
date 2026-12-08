import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Toggle } from '../../shared/ui'
import { useAuth } from '../../contexts/AuthContext'
import { agentsApi, casesApi, workflowApi, type AgentRoute, type RoutePreview, type RoutePreviewFinding } from '../../services/api'
import { errMsg, fmtDuration, verdictOf, type WfRunDetail } from './runRead'
import { rulesOf, type RouteDraft } from './routeDraft'
import { CLOSURE_CATEGORIES } from '../cases/useCases'
import { words } from './agentText'

/** A custom agent's route in the builder: the Route step's rules and preview, the saved agent's switches and place
 *  in the order, and the Try step's comparison with investigate and the case's verdict. The server words every
 *  refusal; nothing here re-checks a rule or a widening. */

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

const LABELS: Record<keyof RouteDraft, string> = { sources: 'Sources', techniques: 'ATT&CK techniques', severities: 'Severities', title_words: 'Title words', command: 'Command' }
const HINTS: Record<keyof RouteDraft, string> = {
  sources: 'e.g. crowdstrike, splunk',
  techniques: 'e.g. T1566, T1059.001',
  severities: 'e.g. high, critical',
  title_words: 'e.g. phishing, mailbox',
  command: 'e.g. phish, without the /',
}
/** What a save of the route needs, said from whether the route is on; the server decides (#5763). */
export function RoutePermission({ saved }: { saved: AgentRoute | null | undefined }) {
  const { hasPermission } = useAuth()
  const canRaise = hasPermission('ai_autonomy.write')
  const canLower = canRaise || hasPermission('ai_autonomy.stop')
  if (!saved?.on) {
    return <span className="vg-side-hint">The route is {saved ? 'off' : 'not saved yet'}, so saving it needs nothing beyond editing agents. A save never turns it on.</span>
  }
  return (
    <span className="vg-side-hint">
      The route is on. A change that narrows it needs the permission to lower autonomy (<span className="mono">ai_autonomy.stop</span>);
      one that widens it, or can’t be shown to narrow it, needs the permission to raise it (<span className="mono">ai_autonomy.write</span>).
      The server decides when you save.{' '}
      {canRaise ? 'You have both.' : canLower ? 'You can only lower it, so a widening change saves the agent but not the route.' : 'You have neither, so only the agent would save.'}
    </span>
  )
}

/** The Route step: edit the rules and see what they would have taken, tried as on. Each edit goes to the preview,
 *  which refuses bad input with the save's own reason. */
export function RouteStep({ agentId, draft, onDraft, saved }: {
  /** the id the preview runs under; null until the id is set */
  agentId: string | null
  draft: RouteDraft
  onDraft: (d: RouteDraft) => void
  saved: AgentRoute | null | undefined
}) {
  const [days, setDays] = useState('7')
  const [preview, setPreview] = useState<RoutePreview | null>(null)
  const [refused, setRefused] = useState<string | null>(null)
  const [previewErr, setPreviewErr] = useState<string | null>(null)
  const [previewing, setPreviewing] = useState(false)
  const daysN = Number(days)
  const daysOk = Number.isInteger(daysN) && daysN >= 1 && daysN <= 90
  const rules = rulesOf(draft, saved)
  const key = JSON.stringify(rules)

  // debounced: each pause in typing sends the rules as they stand, and a later edit cancels the reply in flight
  useEffect(() => {
    if (!agentId || !daysOk) return
    const ctl = new AbortController()
    const timer = setTimeout(() => {
      setPreviewing(true)
      agentsApi.previewRoute(agentId, daysN, JSON.parse(key), ctl.signal)
        .then((r) => { setPreview(r.data); setRefused(null); setPreviewErr(null) })
        .catch((e) => {
          if (ctl.signal.aborted) return
          setPreview(null)
          if (e?.response?.status === 422) { setRefused(errMsg(e)); setPreviewErr(null) } else { setRefused(null); setPreviewErr(errMsg(e)) }
        })
        .finally(() => { if (!ctl.signal.aborted) setPreviewing(false) })
    }, 600)
    return () => { clearTimeout(timer); ctl.abort(); setPreviewing(false) }
  }, [agentId, daysN, daysOk, key])

  const noAnchor = !rules.sources.length && !rules.techniques.length
  return (
    <>
      <span className="vg-side-hint">
        Which new alerts this agent takes. An unset field is any value. Each list is separated by commas. Its place in the order and
        its switches are on the agent’s page once it is saved.
      </span>
      <div className="flex flex-col gap-3">
        {(Object.keys(LABELS) as (keyof RouteDraft)[]).map((k) => (
          <div key={k} className="vg-side-field">
            <label htmlFor={`vg-r-${k}`} className="vg-side-label">{LABELS[k]}</label>
            <input
              id={`vg-r-${k}`}
              className="vg-side-input mono"
              value={draft[k]}
              autoComplete="off"
              spellCheck={false}
              placeholder={HINTS[k]}
              onChange={(e) => onDraft({ ...draft, [k]: e.target.value })}
            />
            {k === 'techniques' && <span className="vg-side-hint">A technique takes its sub-techniques too.</span>}
            {k === 'command' && <span className="vg-side-hint">Runs this agent from the command bar; it matches no alert.</span>}
          </div>
        ))}
      </div>
      {noAnchor && <span className="vg-side-note">No source or technique: it takes no alerts as it stands, and turning it on needs a source or a technique.</span>}
      {refused && <div className="vg-side-err" role="alert">Refused as entered: {refused}</div>}
      <RoutePermission saved={saved} />

      <div className="vg-side-preview">
        <label htmlFor="vg-r-days" className="vg-side-label">What it would have taken over the last</label>
        <div className="vg-side-try">
          <input id="vg-r-days" className="vg-side-input vg-side-days" type="number" min={1} max={90} value={days} onChange={(e) => setDays(e.target.value)} />
          <span className="vg-side-hint">days{previewing ? ' · previewing…' : ''}</span>
        </div>
        {!daysOk && <span className="vg-side-err">Days is 1 to 90.</span>}
        {!agentId && <span className="vg-side-hint">Set the agent’s id in step 1 to preview its route.</span>}
        {previewErr && <div className="vg-side-err">Couldn’t preview: {previewErr}</div>}
        {preview && !refused && <PreviewBody p={preview} agentId={agentId!} />}
      </div>
    </>
  )
}

/** One switch with its label, and why it will not move, said before the click. */
function RouteSwitchRow({ label, hint, checked, blocked, busy, onChange }: {
  label: string
  hint: string
  checked: boolean
  blocked: string | null
  busy: boolean
  onChange: (v: boolean) => void
}) {
  return (
    <div className="vg-side-switch">
      <span className="flex flex-col gap-[2px] grow min-w-0">
        <span className="vg-side-label">{label}</span>
        <span className="vg-side-hint">{blocked ?? hint}</span>
      </span>
      <Toggle checked={checked} label={label} title={blocked ?? undefined} disabled={busy || !!blocked} onChange={onChange} />
    </div>
  )
}

const RULES: [keyof AgentRoute, string][] = [['sources', 'Sources'], ['techniques', 'Techniques'], ['severities', 'Severities'], ['title_words', 'Title words']]

/** A saved agent's route on its page: the rules read only, its place in the order with a move earlier, and the two
 *  switches. Each change goes to the server at once; a refusal is shown as the server words it. */
export function RoutePage({ agentId, route, loadErr, onRoute, onEdit }: {
  agentId: string
  /** undefined while loading, null when the agent has none */
  route: AgentRoute | null | undefined
  loadErr: string | null
  onRoute: (r: AgentRoute) => void
  onEdit: () => void
}) {
  const { hasPermission } = useAuth()
  const canRaise = hasPermission('ai_autonomy.write')
  const canLower = canRaise || hasPermission('ai_autonomy.stop')
  const [order, setOrder] = useState<AgentRoute[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    agentsApi.listRoutes().then((r) => !cancelled && setOrder(r.data.routes)).catch(() => {})
    return () => { cancelled = true }
  }, [agentId, route])

  const change = (req: Promise<{ data: AgentRoute }>) => {
    setBusy(true)
    setErr(null)
    req.then((r) => onRoute(r.data)).catch((e) => setErr(errMsg(e))).finally(() => setBusy(false))
  }
  const place = order ? order.findIndex((r) => r.agent_id === agentId) : -1
  const ahead = place > 0 ? order![place - 1] : null
  const moveEarlier = () => {
    if (!order || !ahead) return
    const ids = order.map((r) => r.agent_id)
    ;[ids[place - 1], ids[place]] = [ids[place], ids[place - 1]]
    setBusy(true)
    setErr(null)
    agentsApi.setRouteOrder(ids).then((r) => setOrder(r.data.routes)).catch((e) => setErr(errMsg(e))).finally(() => setBusy(false))
  }
  // moving a route that is on, this one or the one it passes, is a widening
  const moveBlocked = ahead && (route?.on || ahead.on) && !canRaise
    ? `Moving a route that is on needs ai_autonomy.write, which you do not have.`
    : null

  return (
    <div className="vg-side-card" aria-label="Route">
      <span className="vg-side-title">Route</span>
      {route === undefined && (loadErr ? <div className="vg-side-err">Couldn’t load the route: {loadErr}</div> : <span className="vg-side-hint">Loading the route…</span>)}
      {route === null && (
        <span className="vg-side-hint">
          No route, so it takes no alerts. <button type="button" className="vg-side-link" onClick={onEdit}>Set one in the Route step</button>.
        </span>
      )}
      {route && (
        <>
          <span className="vg-side-hint">
            Which new alerts this agent takes. <button type="button" className="vg-side-link" onClick={onEdit}>Edit the rules</button>.
          </span>
          <div className="flex flex-col gap-2">
            {!RULES.some(([key]) => (route[key] as string[]).length) && <span className="vg-side-note">It sets no rules, so it takes nothing.</span>}
            {RULES.map(([key, label]) => {
              const vals = route[key] as string[]
              return (
                <div key={key} className="vg-side-rule">
                  <span className="vg-side-label">{label}</span>
                  <span className="vg-side-chips">
                    {vals.length ? vals.map((v) => <span key={v} className="vg-side-chip mono">{v}</span>) : <span className="vg-side-hint">Any</span>}
                  </span>
                </div>
              )
            })}
            <div className="vg-side-rule">
              <span className="vg-side-label">Command</span>
              <span className={route.command ? 'vg-side-note mono' : 'vg-side-hint'}>{route.command ? `/${route.command}` : 'None'}</span>
            </div>
          </div>
          {order && place >= 0 && (
            <div className="vg-side-switch">
              <span className="flex flex-col gap-[2px] grow min-w-0">
                <span className="vg-side-label">Tried {place + 1} of {order.length} in the order</span>
                <span className="vg-side-hint">
                  {!ahead ? 'It is tried first.' : moveBlocked ?? <>Moving earlier puts it ahead of <span className="mono">{ahead.agent_id}</span>.</>}
                </span>
              </span>
              <button type="button" className="vg-side-btn small line shrink-0" disabled={busy || !ahead || !!moveBlocked} title={moveBlocked ?? undefined} onClick={moveEarlier}>
                Move earlier
              </button>
            </div>
          )}
          <div className="flex flex-col">
            <RouteSwitchRow
              label="Route on"
              hint={route.on ? 'New alerts that match go to this agent.' : 'Off: alerts go to the built-in rules.'}
              checked={route.on}
              busy={busy}
              blocked={route.on
                ? (canLower ? null : 'Turning it off needs ai_autonomy.stop, which you do not have.')
                : (canRaise ? null : 'Turning it on needs ai_autonomy.write, which you do not have.')}
              onChange={(v) => change(agentsApi.switchRoute(agentId, v))}
            />
            <RouteSwitchRow
              label="Take critical and containment alerts"
              hint={route.take_critical ? 'Critical alerts and isolate or block calls go to this agent too.' : 'Off: critical alerts and isolate or block calls go elsewhere.'}
              checked={route.take_critical}
              busy={busy}
              blocked={route.take_critical
                ? (canLower ? null : 'Opting out needs ai_autonomy.stop, which you do not have.')
                : (canRaise ? null : 'Opting in needs ai_autonomy.write, which you do not have.')}
              onChange={(v) => change(agentsApi.setTakeCritical(agentId, v))}
            />
          </div>
          {err && <div className="vg-side-err" role="alert">{err}</div>}
        </>
      )}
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

/** The preview reply laid out: counts, other routes, then each finding (the server sends at most 200). The check
 *  notes are left out: the Check step shows them. */
function PreviewBody({ p, agentId }: { p: RoutePreview; agentId: string }) {
  const crit = p.critical_or_containment
  return (
    <>
      <div className="vg-side-stats">
        <span><b>{p.matched}</b> matched</span>
        <span><b>{p.taken}</b> taken</span>
        <span><b>{p.won}</b> won</span>
        <span><b>{crit.count}</b> critical or containment{crit.count > 0 && `, ${crit.taken} taken`}</span>
        <span><b>{p.no_severity}</b> with no severity</span>
      </div>
      <span className="vg-side-hint">
        Over {p.days} day{p.days === 1 ? '' : 's'}, tried as on{p.as_if_saved ? ' and as if saved, last in the order' : p.saved ? ' at its place in the order' : ', last in the order'}.
        Taken is what its rules would take; won is what it would get once the routes ahead of it have had theirs.
      </span>
      {p.other_routes.length > 0 && (
        <div className="flex flex-col gap-1">
          <span className="vg-side-label">Other routes that match</span>
          {p.other_routes.map((o) => (
            <span key={o.agent_id} className="vg-side-note"><span className="mono">{o.agent_id}</span>: {o.matches} match{o.matches === 1 ? '' : 'es'}, {o.wins} won ahead of this one</span>
          ))}
        </div>
      )}
      {p.findings.length > 0 && (
        <div className="flex flex-col gap-1">
          <span className="vg-side-label">
            Findings{p.findings_shown < p.matched ? ` (the newest ${p.findings_shown} of ${p.matched})` : ''}
          </span>
          <div className="vg-side-findings" role="list" aria-label="Matching findings">
            {p.findings.map((f) => (
              <div key={f.finding_id} role="listitem" className="vg-side-finding">
                <span className="vg-side-finding-head">
                  <span className="vg-side-finding-title">{f.title || f.finding_id}</span>
                  <span className={`vg-side-mark${f.critical_or_containment ? ' poor' : ' none'}`}>{f.severity || 'no severity'}</span>
                </span>
                <span className="vg-side-hint">
                  <span className="mono">{f.finding_id}</span>{f.data_source ? ` · ${f.data_source}` : ''}
                  {' · '}{!f.taken ? 'not taken: critical' : f.winner === agentId ? 'this agent wins' : f.winner ? <>won by <span className="mono">{f.winner}</span></> : 'no route wins'}
                </span>
                <span className="vg-side-hint">Went: {wentText(f)}</span>
                {f.skipped.map((s) => <span key={s} className="vg-side-hint">{s}</span>)}
              </div>
            ))}
          </div>
        </div>
      )}
    </>
  )
}

// ------------------------------------------------------------------ try

type Closer = 'person' | 'agent'
type ClosedCase = { case_id: string; title: string; by: Closer; at: string | null }
const CLOSER_WORD: Record<Closer, string> = { person: 'a person', agent: 'an agent' }
const RUN_POLL_MS = 4_000

/** One try run: its status from GET /api/v1/agent-runs/{id} until it ends, then the run's verdict, confidence, time
 *  and cost as the run view reads them. */
function TryRun({ title, start }: { title: string; start: { runId: string } | { err: string } | null }) {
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
    <div className="vg-build-try-col" aria-label={title}>
      <span className="vg-side-label">{title}</span>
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
          <span className="vg-build-try-verdict">{v.disposition ?? (status?.outcome ? `Ended: ${status.outcome}` : 'No verdict')}</span>
          <dl className="vg-build-try-facts">
            <dt>Confidence</dt><dd>{conf ?? '—'}</dd>
            <dt>Time</dt><dd className="mono">{fmtDuration(detail.duration_ms)}</dd>
            <dt>Cost</dt><dd className="mono">{cost === null ? '—' : `$${cost.toFixed(cost < 1 ? 3 : 2)}`}</dd>
          </dl>
          {(v.headline || detail.result_summary || status?.reason) && (
            <span className="vg-build-try-text">{v.headline || detail.result_summary || status?.reason}</span>
          )}
        </>
      )}
      {runId && (
        <Link className="vg-side-link" to={`/workflows?run=${encodeURIComponent(runId)}`} target="_blank" rel="noopener">Open the run</Link>
      )}
    </div>
  )
}

/** The case's closing verdict and who closed it; who is known only from the case list's closed_by filters. */
function CaseVerdict({ target, closers }: { target: { kind: 'case_id' | 'finding_id'; id: string }; closers: Map<string, Closer> }) {
  const [closure, setClosure] = useState<{ verdict: string; category: string } | null | undefined>(undefined)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    if (target.kind !== 'case_id') return
    let cancelled = false
    casesApi.getById(target.id)
      .then((r) => !cancelled && setClosure(r.data.closure ? { verdict: r.data.closure.verdict, category: r.data.closure.closure_category } : null))
      .catch((e) => !cancelled && setErr(errMsg(e)))
    return () => { cancelled = true }
  }, [target])
  const by = closers.get(target.id)
  return (
    <div className="vg-build-try-col" aria-label="The case’s verdict">
      <span className="vg-side-label">The case’s verdict</span>
      {target.kind === 'finding_id' && <span className="vg-side-hint">An alert has no closing verdict to compare with.</span>}
      {target.kind === 'case_id' && closure === undefined && !err && <span className="vg-side-hint">Reading the case…</span>}
      {err && <div className="vg-side-err">Couldn’t read the case: {err}</div>}
      {closure === null && <span className="vg-side-hint">The case is not closed.</span>}
      {closure && (
        <>
          <span className="vg-build-try-verdict">{CLOSURE_CATEGORIES.find((c) => c.value === closure.category)?.label ?? closure.category}</span>
          <dl className="vg-build-try-facts">
            <dt>Closed by</dt><dd>{by ? CLOSER_WORD[by] : 'unknown'}</dd>
          </dl>
          {closure.verdict && <span className="vg-build-try-text">{closure.verdict}</span>}
        </>
      )}
      {target.kind === 'case_id' && <Link className="vg-side-link" to={`/cases?case=${encodeURIComponent(target.id)}`} target="_blank" rel="noopener">Open the case</Link>}
    </div>
  )
}

/** The Try step: this agent's text and investigate's starter text run on one past case or alert, side by side with the
 *  case's closing verdict. Two runs on the try path, which files nothing and takes nothing that changes something. */
export function TryCompare({ manifest }: { manifest: string }) {
  const [cases, setCases] = useState<ClosedCase[] | null>(null)
  const [casesErr, setCasesErr] = useState<string | null>(null)
  const [kind, setKind] = useState<'case_id' | 'finding_id'>('case_id')
  const [typed, setTyped] = useState('')
  const [target, setTarget] = useState<{ kind: 'case_id' | 'finding_id'; id: string } | null>(null)
  const [runs, setRuns] = useState<{ mine: { runId: string } | { err: string } | null; theirs: { runId: string } | { err: string } | null } | null>(null)

  useEffect(() => {
    let cancelled = false
    const read = (by: Closer) => casesApi.getAll({ closed: true, closed_by: by, limit: 10 })
      .then((r) => r.data.cases.filter((c) => !c.restricted).map((c): ClosedCase => ({ case_id: c.case_id, title: c.title, by, at: c.last_activity ?? null })))
    Promise.all([read('person'), read('agent')])
      .then(([a, b]) => !cancelled && setCases([...a, ...b].sort((x, y) => (y.at ?? '').localeCompare(x.at ?? '')).slice(0, 12)))
      .catch((e) => !cancelled && setCasesErr(errMsg(e)))
    return () => { cancelled = true }
  }, [])
  const closers = new Map((cases ?? []).map((c) => [c.case_id, c.by]))

  const go = (t: { kind: 'case_id' | 'finding_id'; id: string }) => {
    setTarget(t)
    setRuns({ mine: null, theirs: null })
    const on = t.kind === 'case_id' ? { case_id: t.id } : { finding_id: t.id }
    const started = (p: Promise<{ data: { run_id: string } }>) => p.then((r) => ({ runId: r.data.run_id }), (e) => ({ err: errMsg(e) }))
    started(agentsApi.tryManifest(manifest, on)).then((mine) => setRuns((r) => r && { ...r, mine }))
    started(agentsApi.starterManifest().then((s) => agentsApi.tryManifest(s.data.manifest, on))).then((theirs) => setRuns((r) => r && { ...r, theirs }))
  }
  const running = !!runs && (!runs.mine || !runs.theirs)

  return (
    <div className="vg-side-card" aria-label="Try it">
      <span className="vg-side-title">Try it beside investigate</span>
      <span className="vg-side-hint">
        A try costs two runs: this agent’s text as it stands, and investigate’s current text, on the same case. They only read: nothing is
        filed on the case, and anything that would change something is not taken.
      </span>
      <div className="flex flex-col gap-1">
        <span className="vg-side-label">Recent closed cases</span>
        {cases === null && !casesErr && <span className="vg-side-hint">Loading closed cases…</span>}
        {casesErr && <div className="vg-side-err">Couldn’t list closed cases: {casesErr}</div>}
        {cases?.length === 0 && <span className="vg-side-hint">No closed cases you can read.</span>}
        {!!cases?.length && (
          <div className="vg-side-findings" role="list" aria-label="Closed cases">
            {cases.map((c) => (
              <button
                key={c.case_id}
                type="button"
                role="listitem"
                className="vg-side-finder-tool"
                aria-pressed={target?.id === c.case_id}
                disabled={running}
                onClick={() => go({ kind: 'case_id', id: c.case_id })}
              >
                <span className="vg-side-finder-main">
                  <span className="vg-build-try-case">{c.title || c.case_id}</span>
                  <span className="vg-side-finder-desc"><span className="mono">{c.case_id}</span> · closed by {CLOSER_WORD[c.by]}</span>
                </span>
                <span className="vg-side-mark none">Try · 2 runs</span>
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="vg-side-try">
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
          placeholder={kind === 'case_id' ? 'case-…' : 'f-…'}
          onChange={(e) => setTyped(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter' && typed.trim() && !running) go({ kind, id: typed.trim() }) }}
        />
        <button type="button" className="vg-side-btn line" disabled={running || !typed.trim()} onClick={() => go({ kind, id: typed.trim() })}>
          Try · 2 runs
        </button>
      </div>
      {target && runs && (
        <div className="vg-build-try" aria-label="Results">
          <TryRun key={`m-${target.id}-${runs.mine && 'runId' in runs.mine ? runs.mine.runId : ''}`} title="This agent" start={runs.mine} />
          <TryRun key={`i-${target.id}-${runs.theirs && 'runId' in runs.theirs ? runs.theirs.runId : ''}`} title="Investigate" start={runs.theirs} />
          <CaseVerdict key={`c-${target.kind}-${target.id}`} target={target} closers={closers} />
        </div>
      )}
    </div>
  )
}
