import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Toggle } from '../../shared/ui'
import { useAuth } from '../../contexts/AuthContext'
import { agentsApi, type AgentRoute, type RoutePreview, type RoutePreviewFinding } from '../../services/api'
import { errMsg } from './runRead'

/** A saved custom agent's route and a try on a case, moved from the agent drawer unchanged; the route-and-try
 *  child of the builder epic replaces them. */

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

/** Run the open text on one case or finding, then link to the run it started. */
export function TryOnCase({ manifest }: { manifest: string }) {
  const [kind, setKind] = useState<'case_id' | 'finding_id'>('case_id')
  const [target, setTarget] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [runId, setRunId] = useState<string | null>(null)
  const go = () => {
    const tid = target.trim()
    if (!tid) return
    setBusy(true)
    setErr(null)
    setRunId(null)
    agentsApi.tryManifest(manifest, kind === 'case_id' ? { case_id: tid } : { finding_id: tid })
      .then((r) => setRunId(r.data.run_id))
      .catch((e) => setErr(errMsg(e)))
      .finally(() => setBusy(false))
  }
  return (
    <div className="vg-side-card">
      <span className="vg-side-title">Try it on a case</span>
      <span className="vg-side-hint">Runs the text as it stands, saved or not. It files nothing on the case, and anything that would change something is not taken.</span>
      <div className="vg-side-try">
        <select className="vg-side-input" aria-label="Try on a" value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
          <option value="case_id">Case</option>
          <option value="finding_id">Finding</option>
        </select>
        <input
          className="vg-side-input mono"
          aria-label={kind === 'case_id' ? 'Case id' : 'Finding id'}
          value={target}
          autoComplete="off"
          spellCheck={false}
          placeholder={kind === 'case_id' ? 'case-…' : 'f-…'}
          onChange={(e) => setTarget(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') go() }}
        />
        <button type="button" className="vg-side-btn line" disabled={busy || !target.trim()} onClick={go}>{busy ? 'Starting…' : 'Try'}</button>
      </div>
      {err && <div className="vg-side-err" role="alert">{err}</div>}
      {runId && (
        <span className="vg-side-hint">
          Started <span className="mono">{runId}</span>.{' '}
          {/* a new tab, so the drawer keeps what is not saved */}
          <Link className="vg-side-link" to={`/workflows?run=${encodeURIComponent(runId)}`} target="_blank" rel="noopener">Open it in the run view</Link>
        </span>
      )}
    </div>
  )
}

const RULES: [keyof AgentRoute, string][] = [['sources', 'Sources'], ['techniques', 'Techniques'], ['severities', 'Severities'], ['title_words', 'Title words']]

/** Where a previewed finding actually went, in a few words. */
function wentText(f: RoutePreviewFinding): string {
  const inCase = f.case_id ? ` in ${f.case_id}` : ''
  if (f.went === 'investigation') return `Investigated by ${f.workflow_id ?? 'a workflow'}${inCase}`
  if (f.went === 'case_review') return `Review by ${f.workflow_id ?? 'a workflow'}${f.review_state ? ` (${f.review_state})` : ''}${inCase}`
  if (f.went === 'nowhere') return `No case${f.intake_state ? ` · intake ${f.intake_state}` : ''}`
  return f.went ? `${f.went[0].toUpperCase()}${f.went.slice(1)}${inCase}` : 'Not known'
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

/** A custom agent's alert route: its rules read only, its place in the order, the two switches, and what it
 *  would have taken lately. Changes go to the server at once; a refusal is shown as the server words it. */
export function RouteSection({ agentId }: { agentId: string }) {
  const { hasPermission } = useAuth()
  const canRaise = hasPermission('ai_autonomy.write')
  const canLower = canRaise || hasPermission('ai_autonomy.stop')
  // undefined while loading, null when the agent has none
  const [route, setRoute] = useState<AgentRoute | null | undefined>(undefined)
  const [order, setOrder] = useState<string[] | null>(null)
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [days, setDays] = useState('7')
  const [preview, setPreview] = useState<RoutePreview | null>(null)
  const [previewErr, setPreviewErr] = useState<string | null>(null)
  const [previewing, setPreviewing] = useState(false)

  const runPreview = useCallback((n: number) => {
    setPreviewing(true)
    setPreviewErr(null)
    agentsApi.previewRoute(agentId, n)
      .then((r) => setPreview(r.data))
      .catch((e) => { setPreview(null); setPreviewErr(errMsg(e)) })
      .finally(() => setPreviewing(false))
  }, [agentId])

  useEffect(() => {
    let cancelled = false
    agentsApi.getRoute(agentId)
      .then((r) => { if (!cancelled) { setRoute(r.data); runPreview(7) } })
      .catch((e) => { if (!cancelled) { if (e?.response?.status === 404) setRoute(null); else setLoadErr(errMsg(e)) } })
    agentsApi.listRoutes().then((r) => !cancelled && setOrder(r.data.routes.map((x) => x.agent_id))).catch(() => {})
    return () => { cancelled = true }
  }, [agentId, runPreview])

  const change = (req: Promise<{ data: AgentRoute }>, rerun: boolean) => {
    setBusy(true)
    setErr(null)
    req
      .then((r) => { setRoute(r.data); if (rerun && preview) runPreview(preview.days) })
      .catch((e) => setErr(errMsg(e)))
      .finally(() => setBusy(false))
  }

  const daysN = Number(days)
  const daysOk = Number.isInteger(daysN) && daysN >= 1 && daysN <= 90
  const place = order && order.indexOf(agentId)

  return (
    <div className="vg-side-card" aria-label="Route">
      <span className="vg-side-title">Route</span>
      {route === undefined && !loadErr && <span className="vg-side-hint">Loading the route…</span>}
      {loadErr && <div className="vg-side-err">Couldn’t load the route: {loadErr}</div>}
      {route === null && <span className="vg-side-hint">No route: set one over the API or MCP.</span>}
      {route && (
        <>
          <span className="vg-side-hint">
            Which new alerts this agent takes. The rules are set over the API or MCP.
            {place != null && place >= 0 && order && <> It is tried <b className="text-tx-1">{place + 1} of {order.length}</b> in the order.</>}
          </span>
          <div className="flex flex-col gap-2">
            {/* an unset field is any value, but a route that sets none takes nothing */}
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
              <span className={route.command ? 'vg-side-note' : 'vg-side-hint'}>{route.command ?? 'None'}</span>
            </div>
          </div>
          <div className="flex flex-col">
            <RouteSwitchRow
              label="Route on"
              hint={route.on ? 'New alerts that match go to this agent.' : 'Off: alerts go to the built-in rules.'}
              checked={route.on}
              busy={busy}
              blocked={route.on
                ? (canLower ? null : 'Turning it off needs ai_autonomy.stop, which you do not have.')
                : (canRaise ? null : 'Turning it on needs ai_autonomy.write, which you do not have.')}
              onChange={(v) => change(agentsApi.switchRoute(agentId, v), false)}
            />
            <RouteSwitchRow
              label="Take critical and containment alerts"
              hint={route.take_critical ? 'Critical alerts and isolate or block calls go to this agent too.' : 'Off: critical alerts and isolate or block calls go elsewhere.'}
              checked={route.take_critical}
              busy={busy}
              blocked={route.take_critical
                ? (canLower ? null : 'Opting out needs ai_autonomy.stop, which you do not have.')
                : (canRaise ? null : 'Opting in needs ai_autonomy.write, which you do not have.')}
              onChange={(v) => change(agentsApi.setTakeCritical(agentId, v), true)}
            />
          </div>
          {err && <div className="vg-side-err" role="alert">{err}</div>}

          <div className="vg-side-preview">
            <label htmlFor="vg-a-days" className="vg-side-label">What it would have taken over the last</label>
            <div className="vg-side-try">
              <input
                id="vg-a-days"
                className="vg-side-input vg-side-days"
                type="number"
                min={1}
                max={90}
                value={days}
                onChange={(e) => setDays(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter' && daysOk) runPreview(daysN) }}
              />
              <span className="vg-side-hint">days</span>
              <button type="button" className="vg-side-btn small line" disabled={previewing || !daysOk} onClick={() => runPreview(daysN)}>
                {previewing ? 'Previewing…' : 'Preview'}
              </button>
            </div>
            {!daysOk && <span className="vg-side-err">Days is 1 to 90.</span>}
            {previewErr && <div className="vg-side-err">Couldn’t preview: {previewErr}</div>}
            {preview && <PreviewBody p={preview} agentId={agentId} />}
          </div>
        </>
      )}
    </div>
  )
}

/** The preview reply laid out: counts, other routes, check notes, then each finding (the server sends at most 200). */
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
        Over {p.days} day{p.days === 1 ? '' : 's'}, tried as on{p.saved ? '' : ', last in the order'}. Taken is what its rules would
        take; won is what it would get once the routes ahead of it in the order have had theirs.
      </span>
      {p.other_routes.length > 0 && (
        <div className="flex flex-col gap-1">
          <span className="vg-side-label">Other routes that match</span>
          {p.other_routes.map((o) => (
            <span key={o.agent_id} className="vg-side-note"><span className="mono">{o.agent_id}</span>: {o.matches} match{o.matches === 1 ? '' : 'es'}, {o.wins} won ahead of this one</span>
          ))}
        </div>
      )}
      {p.check_notes
        ? <Said title="Check notes" lines={p.check_notes} />
        : p.check_unavailable && <span className="vg-side-hint">No check notes: {p.check_unavailable}.</span>}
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
