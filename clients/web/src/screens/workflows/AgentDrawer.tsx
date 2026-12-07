import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { parseDocument } from 'yaml'
import { Icon } from '../../shared/icons'
import { ConfirmDialog, OverlayPortal, Toggle } from '../../shared/ui'
import { TabStrip } from '../../shared/TabStrip'
import { useAuth } from '../../contexts/AuthContext'
import { agentsApi, type AgentRoute, type RoutePreview, type RoutePreviewFinding } from '../../services/api'
import { skillsApi, type ApiSkill } from '../../services/skillsApi'
import type { ToolChange } from '../../data/appData'
import { errMsg } from './runRead'

const PREFIX = 'custom-'
const BLANK = `id: ${PREFIX}\ndescription: ""\nsystem: ""\nneeds: []\nconclusion: prose\n`
const RECORD_MODES = ['off', 'available', 'required'] as const
// what Structured starts from; the schema itself is edited in YAML
const STRUCTURED = { schema: { type: 'object', properties: { summary: { type: 'string' } }, required: ['summary'] }, summary_field: 'summary' }
const GUARD = { field: '', guarded: [], fallback: '', reviewer_prompt: '' }

/** One row of GET /agents/custom/_meta/tools' `catalog`: "vigil" serves Vigil's own tools. */
interface CatalogTool {
  name: string
  server: string
  description: string
}
const CAPABILITY_SERVER = 'Capabilities'

type Doc = Record<string, unknown>
const asText = (v: unknown) => (typeof v === 'string' ? v : v == null ? '' : String(v))
const asList = (v: unknown) => (Array.isArray(v) ? v.map(asText) : [])
const asMap = (v: unknown): Doc | null => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Doc) : null)

/** The manifest as fields, or why it cannot be read as any. */
function readText(text: string): { doc: Doc; error: null } | { doc: null; error: string } {
  const parsed = parseDocument(text)
  if (parsed.errors.length) return { doc: null, error: parsed.errors[0].message.split('\n')[0] }
  const doc = parsed.toJS()
  if (doc != null && !asMap(doc)) return { doc: null, error: 'the manifest is not a mapping' }
  return { doc: (doc ?? {}) as Doc, error: null }
}

/** The text with one top-level key set (or removed when `value` is undefined), comments and order kept. */
function withKey(text: string, key: string, value: unknown): string {
  const parsed = parseDocument(text)
  if (value === undefined) parsed.delete(key)
  else parsed.set(key, parsed.createNode(value))
  // no folding: a long line stays one line, and a multi-line string is a block
  return parsed.toString({ lineWidth: 0 })
}

function ToolMark({ change }: { change: ToolChange | null | undefined }) {
  if (change === null) return null
  if (!change) return <span className="vg-side-mark none">Not connected</span>
  if (change === 'asks_first') return <span className="vg-side-mark asks_first">Asks you</span>
  return (
    <span className={`vg-side-mark ${change}`}>
      On its own{change === 'on_its_own' && <span className="poor"> changes things</span>}
    </span>
  )
}

/** Find a capability or tool by name, server or description, under what serves it.
 *  Groups start folded; a search unfolds every group with a match, and Enter adds the first. */
function ToolFinder({ catalog, markOf, onAdd }: {
  catalog: CatalogTool[] | null
  markOf: (tool: string) => ToolChange | null | undefined
  onAdd: (tool: string) => void
}) {
  const [query, setQuery] = useState('')
  const [unfolded, setUnfolded] = useState<Set<string>>(new Set())
  const needle = query.trim().toLowerCase()
  const groups = useMemo(() => {
    const words = needle.split(/\s+/).filter(Boolean)
    const out = new Map<string, CatalogTool[]>()
    for (const t of catalog ?? []) {
      const text = `${t.name} ${t.server} ${t.description}`.toLowerCase()
      if (words.every((w) => text.includes(w))) out.set(t.server, [...(out.get(t.server) ?? []), t])
    }
    return [...out]
  }, [catalog, needle])
  const first = groups[0]?.[1][0]
  const fold = (server: string) => setUnfolded((s) => {
    const next = new Set(s)
    if (!next.delete(server)) next.add(server)
    return next
  })

  return (
    <div className="vg-side-finder">
      <input
        className="vg-side-input"
        aria-label="Find a capability or tool"
        value={query}
        autoComplete="off"
        disabled={!catalog?.length}
        placeholder={catalog === null ? 'Add a need…' : catalog.length ? `Find a capability or tool among ${catalog.length}` : 'Nothing more to add'}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => { if (e.key === 'Enter' && needle && first) { onAdd(first.name); setQuery('') } }}
      />
      {!!catalog?.length && (
        <div className="vg-side-finder-list" role="list" aria-label="Needs to add">
          {groups.length === 0 && <span className="vg-side-hint">Nothing matches “{query.trim()}”.</span>}
          {groups.map(([server, tools]) => {
            const open = needle !== '' || unfolded.has(server)
            return (
              <div key={server} role="listitem">
                <button type="button" className="vg-side-finder-group" aria-expanded={open} onClick={() => fold(server)}>
                  <span style={{ transform: open ? 'rotate(90deg)' : 'none', display: 'inline-flex' }}><Icon name="chevR" size={12} /></span>
                  {server === 'vigil' ? 'Vigil' : server}
                  <span className="vg-side-finder-n">{tools.length}</span>
                </button>
                {open && tools.map((t) => (
                  <button key={t.name} type="button" className="vg-side-finder-tool" title={t.description || t.name} aria-label={`Add ${t.name}`} onClick={() => onAdd(t.name)}>
                    <span className="vg-side-finder-main">
                      <span className="vg-side-tool-name">{t.name}</span>
                      {t.description && <span className="vg-side-finder-desc">{t.description}</span>}
                    </span>
                    <ToolMark change={markOf(t.name)} />
                  </button>
                ))}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

function Chip({ name, mark, onRemove }: { name: string; mark?: React.ReactNode; onRemove: () => void }) {
  return (
    <div className="vg-side-tool">
      <span className="vg-side-tool-name">{name}</span>
      {mark}
      <button type="button" className="vg-side-x" aria-label={`Remove ${name}`} onClick={onRemove}>
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M6.5 6.5l11 11M17.5 6.5l-11 11" />
        </svg>
      </button>
    </div>
  )
}

/** A whole number, or the key left out when blank. */
function intOrNone(raw: string): number | undefined {
  return raw.trim() === '' ? undefined : Number(raw)
}

/** A built-in, read only: what it is and the tools it may use. */
function BuiltIn({ agentId }: { agentId: string }) {
  const [agent, setAgent] = useState<{ name?: string; description?: string; manifest?: string; recommended_tools?: string[] } | null>(null)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    agentsApi.getAgent(agentId).then((r) => setAgent(r.data)).catch((e) => setErr(errMsg(e)))
  }, [agentId])
  if (!agent) return err ? <div className="vg-side-err">Couldn’t load agent: {err}</div> : <p className="text-[13px] text-tx-3">Loading agent…</p>
  return (
    <>
      {agent.description && <p className="text-[13px] leading-[1.5] text-tx-1">{agent.description}</p>}
      <div className="vg-side-field">
        <span className="vg-side-label">Manifest (YAML)</span>
        <pre className="vg-side-pre">{agent.manifest}</pre>
      </div>
      <div className="flex flex-col gap-2">
        <span className="vg-side-title">Tools it may use</span>
        {(agent.recommended_tools ?? []).length === 0 && <span className="vg-side-hint">No tools.</span>}
        {(agent.recommended_tools ?? []).map((t) => <div key={t} className="vg-side-tool"><span className="vg-side-tool-name">{t}</span></div>)}
      </div>
    </>
  )
}

/** Sentences from the check or a save, shown word for word. */
function Said({ title, lines, tone }: { title: string; lines: string[]; tone?: 'err' }) {
  if (!lines.length) return null
  return (
    <div className="flex flex-col gap-1">
      <span className="vg-side-label">{title}</span>
      {lines.map((l, i) => <div key={i} className={tone === 'err' ? 'vg-side-err' : 'vg-side-note'}>{l}</div>)}
    </div>
  )
}

const VIA_LABEL: Record<string, string> = { console: 'console', api: 'API', mcp: 'MCP' }

/** Run the open text on one case or finding, then link to the run it started. */
function TryOnCase({ manifest }: { manifest: string }) {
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
function RouteSection({ agentId }: { agentId: string }) {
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

/** The drawer over the Agents tab. It edits one operator manifest: the YAML text is its only state, and the
 *  fields read from and write into that text. `agentId` null builds a new agent; `describe` opens it with the
 *  describe box; `seedFrom` starts a new one from a copy of that agent's manifest; `starter` from the investigation
 *  agent's. `builtIn` shows a built-in. Once saved, the drawer stays open on the agent with what the save noted. */
export function AgentDrawer({
  agentId,
  builtIn = false,
  describe = false,
  seedFrom = null,
  starter = false,
  toolChanges = {},
  onClose,
  onSaved,
  onAsk,
}: {
  agentId: string | null
  builtIn?: boolean
  describe?: boolean
  seedFrom?: string | null
  starter?: boolean
  /** marks from the agent's list row, shown until the connected-tools list arrives */
  toolChanges?: Record<string, ToolChange>
  onClose: () => void
  /** gets the saved agent's id, so the screen can read the list again */
  onSaved: (saved: { id?: string }) => void
  /** opens Ask Vigil under this agent; absent while the agent is off */
  onAsk?: () => void
}) {
  // a new agent, once created, is edited under its id from then on
  const [createdId, setCreatedId] = useState<string | null>(null)
  const openId = agentId ?? createdId
  const isCreate = openId === null
  const [text, setText] = useState(BLANK)
  const [opened, setOpened] = useState(BLANK)
  const [phase, setPhase] = useState<'loading' | 'ready' | 'error'>(agentId === null && !seedFrom && !starter ? 'ready' : 'loading')
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [view, setView] = useState<'fields' | 'yaml'>('fields')
  const [confirmClose, setConfirmClose] = useState(false)
  // null until /_meta/tools answers, or when it fails
  const [connected, setConnected] = useState<Record<string, ToolChange> | null>(null)
  const [catalog, setCatalog] = useState<CatalogTool[] | null>(null)
  const [capabilities, setCapabilities] = useState<Set<string>>(new Set())
  const [skills, setSkills] = useState<ApiSkill[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // who saved it last and from where; by null shows nothing
  const [saved, setSaved] = useState<{ by: string | null; via: string | null }>({ by: null, via: null })
  // the last Check ('unavailable' on a 503) and the last save's notes, both of the text as it then stood
  const [check, setCheck] = useState<{ refusals: string[]; notes: string[] } | 'unavailable' | null>(null)
  const [checking, setChecking] = useState(false)
  const [saveNotes, setSaveNotes] = useState<string[] | null>(null)
  useEffect(() => { setCheck(null); setSaveNotes(null) }, [text])
  // a reply about text since edited is dropped
  const textNow = useRef(text)
  textNow.current = text

  const [aiText, setAiText] = useState('')
  const [aiFeedback, setAiFeedback] = useState('')
  const [drafted, setDrafted] = useState(false)
  const [aiBusy, setAiBusy] = useState(false)
  const [aiErr, setAiErr] = useState<string | null>(null)

  const dirty = aiText.trim() !== '' || text !== opened
  const close = useCallback(() => (dirty ? setConfirmClose(true) : onClose()), [dirty, onClose])

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') close()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [close])

  useEffect(() => {
    if (builtIn) return
    let cancelled = false
    agentsApi.getAvailableTools().then((r) => {
      if (cancelled) return
      const caps = (r.data?.capabilities || []) as { name: string; tools: string[] }[]
      setConnected((r.data?.changes || {}) as Record<string, ToolChange>)
      setCapabilities(new Set(caps.map((c) => c.name)))
      setCatalog([
        ...caps.map((c) => ({ name: c.name, server: CAPABILITY_SERVER, description: `Whichever of ${c.tools.join(', ')} is connected` })),
        ...((r.data?.catalog || []) as CatalogTool[]),
      ])
    }).catch(() => {})
    skillsApi.list().then((rows) => !cancelled && setSkills(rows)).catch(() => {})
    return () => { cancelled = true }
  }, [builtIn])

  // an agent opens on its stored text; a copy opens on the source's, under a new id; the starter under its own
  useEffect(() => {
    const source = agentId ?? seedFrom
    if (builtIn || (source === null && !starter)) return
    let cancelled = false
    const load = source === null
      ? agentsApi.starterManifest().then((r) => r.data.manifest)
      : agentsApi.getManifest(source).then((res) => {
        if (agentId && !cancelled) setSaved({ by: res.data.saved_by ?? null, via: res.data.saved_via ?? null })
        return agentId ? res.data.manifest : withKey(res.data.manifest, 'id', `${source}-copy`)
      })
    load
      .then((loaded) => {
        if (cancelled) return
        setText(loaded)
        setOpened(agentId ? loaded : BLANK)
        setPhase('ready')
      })
      .catch((e) => { if (!cancelled) { setLoadErr(errMsg(e)); setPhase('error') } })
    return () => { cancelled = true }
  }, [agentId, seedFrom, starter, builtIn])

  const read = useMemo(() => readText(text), [text])
  const doc = read.doc ?? {}
  const set = (key: string, value: unknown) => setText((t) => withKey(t, key, value))
  const id = asText(doc.id)
  const needs = asList(doc.needs)
  const chosenSkills = asList(doc.skills)
  const conclusion = asMap(doc.conclusion)
  const guard = asMap(doc.guard)

  // A tool is connected when the list knows it. Before the list arrives, or if it fails, the row's marks
  // stand in, and a tool with none is unknown (null) rather than not connected. A capability has no mark.
  const markOf = (tool: string): ToolChange | null | undefined =>
    capabilities.has(tool) ? null : connected ? connected[tool] : toolChanges[tool] ?? null
  const addable = useMemo(() => catalog && catalog.filter((t) => !needs.includes(t.name)), [catalog, needs])

  // Creating: the box is the description and a refinement is feedback on the draft. Editing: the box is the
  // change asked for, against the manifest as it stands. A draft the check refuses is not applied.
  const generate = (feedback?: string) => {
    const ask = (feedback ?? aiText).trim()
    if (!ask) return
    setAiBusy(true)
    setAiErr(null)
    const req = isCreate
      ? agentsApi.generateManifest({ description: aiText.trim(), current_draft: drafted ? text : null, feedback: feedback?.trim() || undefined })
      : agentsApi.generateManifest({ description: asText(doc.description) || id, current_draft: text, feedback: ask })
    req
      .then((res) => {
        setText(res.data.manifest)
        setDrafted(true)
        setAiFeedback('')
        if (!isCreate) setAiText('')
      })
      .catch((e) => setAiErr(errMsg(e)))
      .finally(() => setAiBusy(false))
  }

  const runCheck = () => {
    const sent = text
    setChecking(true)
    setError(null)
    agentsApi.checkManifest(sent)
      .then((r) => textNow.current === sent && setCheck({ refusals: r.data.refusals, notes: r.data.notes }))
      .catch((e) => (e?.response?.status === 503 ? setCheck('unavailable') : setError(errMsg(e))))
      .finally(() => setChecking(false))
  }

  const target = openId ?? (id || PREFIX)
  const save = async () => {
    const sent = text
    setBusy(true)
    setError(null)
    try {
      // a PUT replaces: a new agent must not land on an id that is taken
      if (isCreate) {
        const taken = await agentsApi.getManifest(target).then(() => true, () => false)
        if (taken) throw new Error(`${target} already exists. Choose another id.`)
      }
      const res = await agentsApi.putManifest(target, sent)
      setOpened(sent)
      setCreatedId(res.data.id)
      setSaved({ by: res.data.saved_by ?? null, via: res.data.saved_via ?? null })
      // the save's notes replace the last Check's: the same check, run again
      setCheck(null)
      if (textNow.current === sent) setSaveNotes(res.data.notes ?? [])
      onSaved({ id: res.data.id })
    } catch (e) {
      setError(errMsg(e))
    }
    setBusy(false)
  }

  const title = builtIn ? `Agent · ${agentId}` : isCreate ? 'New agent' : `Edit agent · ${openId!.replace(PREFIX, '')}`
  const skillOptions = (skills ?? []).filter((s) => !chosenSkills.includes(s.name))

  return (
    <OverlayPortal>
      <div className="vg-side-scrim" onMouseDown={close}>
        <aside
          className="vg-side-panel"
          role="dialog"
          aria-label={isCreate ? 'New agent' : builtIn ? 'Built-in agent' : 'Edit agent'}
          onMouseDown={(event) => event.stopPropagation()}
        >
          <div className="flex items-start gap-3">
            <span className="flex flex-col gap-[3px] grow min-w-0">
              <span className="text-[20px] font-bold leading-[1.25] tracking-[-0.2px] text-tx break-words">{title}</span>
              <span className="vg-side-hint">
                {builtIn
                  ? 'Built in, and read only. To build your own, start a new agent from the investigation agent.'
                  : 'An agent is its manifest. The fields and the YAML edit the same text.'}
              </span>
              {!builtIn && saved.by && (
                <span className="vg-side-hint">Saved by {saved.by}{saved.via ? ` from ${VIA_LABEL[saved.via] ?? saved.via}` : ''}</span>
              )}
            </span>
            {onAsk && (
              <button
                type="button"
                className="vg-side-btn small line shrink-0"
                disabled={dirty}
                title={dirty ? 'Save or discard your changes first' : 'Start a conversation that runs under this agent'}
                onClick={onAsk}
              >
                <Icon name="sparkle" size={14} /> Ask Vigil
              </button>
            )}
            <button type="button" className="vg-side-close" aria-label="Close" onClick={close}>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M6.5 6.5l11 11M17.5 6.5l-11 11" />
              </svg>
            </button>
          </div>
          {builtIn && agentId && <BuiltIn agentId={agentId} />}
          {!builtIn && phase === 'loading' && <p className="text-[13px] text-tx-3">Loading agent…</p>}
          {!builtIn && phase === 'error' && <div className="vg-side-err">Couldn’t load agent: {loadErr}</div>}
          {!builtIn && phase === 'ready' && (
            <>
              {isCreate && describe ? (
                <div className="vg-side-field">
                  <label htmlFor="vg-a-desc" className="vg-side-label">Describe the agent</label>
                  <textarea
                    id="vg-a-desc"
                    className="vg-side-input"
                    rows={2}
                    autoFocus
                    value={aiText}
                    placeholder="e.g. Triages cloud IAM misconfigurations and privilege-escalation paths in AWS/GCP."
                    onChange={(e) => setAiText(e.target.value)}
                  />
                  <div className="flex items-center justify-end gap-2.5">
                    {aiErr && <span className="vg-side-err mr-auto">{aiErr}</span>}
                    <button type="button" className="vg-side-btn small line" disabled={aiBusy || !aiText.trim()} onClick={() => generate()}>
                      <Icon name="sparkle" size={13} />&nbsp;{aiBusy ? 'Drafting…' : drafted ? 'Draft again' : 'Draft manifest'}
                    </button>
                  </div>
                  {drafted && (
                    <div className="vg-side-assist">
                      <Icon name="sparkle" size={16} />
                      <label htmlFor="vg-a-refine" className="vg-side-assist-text">Draft checked and applied below. Refine it: “add memory-forensics tools”</label>
                      <input
                        id="vg-a-refine"
                        value={aiFeedback}
                        autoComplete="off"
                        placeholder="What should change?"
                        onChange={(e) => setAiFeedback(e.target.value)}
                        onKeyDown={(e) => { if (e.key === 'Enter') generate(aiFeedback) }}
                      />
                      <button type="button" className="vg-side-btn small line" disabled={aiBusy || !aiFeedback.trim()} onClick={() => generate(aiFeedback)}>Refine</button>
                    </div>
                  )}
                </div>
              ) : !isCreate && (
                <div>
                  <div className="vg-side-assist">
                    <Icon name="sparkle" size={16} />
                    <label htmlFor="vg-a-change" className="vg-side-assist-text">
                      Describe a change and Vigil drafts it: “be more careful with finance hosts”
                    </label>
                    <input
                      id="vg-a-change"
                      value={aiText}
                      autoComplete="off"
                      placeholder="What should change?"
                      onChange={(e) => setAiText(e.target.value)}
                      onKeyDown={(e) => { if (e.key === 'Enter') generate() }}
                    />
                    <button type="button" className="vg-side-btn small line" disabled={aiBusy || !aiText.trim()} onClick={() => generate()}>
                      {aiBusy ? 'Drafting…' : 'Draft change'}
                    </button>
                  </div>
                  {aiErr && <div className="vg-side-err mt-1.5">{aiErr}</div>}
                </div>
              )}

              <TabStrip
                label="Manifest views"
                tabs={[{ id: 'fields', label: 'Fields' }, { id: 'yaml', label: 'YAML' }] as const}
                active={view}
                onChange={setView}
              />

              {view === 'yaml' && (
                <div className="vg-side-field">
                  <label htmlFor="vg-a-yaml" className="vg-side-label">Manifest (YAML)</label>
                  <textarea id="vg-a-yaml" className="vg-side-input mono" rows={24} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
                </div>
              )}

              {view === 'fields' && read.error !== null && (
                <div className="vg-side-err">
                  The YAML does not read as fields ({read.error}).{' '}
                  <button type="button" className="vg-side-link" onClick={() => setView('yaml')}>Fix it in YAML</button>
                </div>
              )}

              {view === 'fields' && read.error === null && (
                <>
                  <div className="vg-side-field">
                    <label htmlFor="vg-a-id" className="vg-side-label">Id</label>
                    <div className="flex items-center gap-2">
                      <span className="mono text-[12px] text-tx-2">{PREFIX}</span>
                      <input
                        id="vg-a-id"
                        className="vg-side-input mono"
                        value={id.startsWith(PREFIX) ? id.slice(PREFIX.length) : id}
                        autoComplete="off"
                        spellCheck={false}
                        disabled={!isCreate}
                        placeholder="phishing-triage"
                        onChange={(e) => set('id', `${PREFIX}${e.target.value}`)}
                      />
                    </div>
                    {!isCreate && <span className="vg-side-hint">The id names the agent; copy it to use another.</span>}
                  </div>
                  <div className="vg-side-field">
                    <label htmlFor="vg-a-name" className="vg-side-label">Name</label>
                    <input
                      id="vg-a-name"
                      className="vg-side-input"
                      value={asText(doc.name)}
                      autoComplete="off"
                      placeholder={id.startsWith(PREFIX) && id.length > PREFIX.length ? id.slice(PREFIX.length) : 'The id, without custom-'}
                      onChange={(e) => set('name', e.target.value === '' ? undefined : e.target.value)}
                    />
                  </div>
                  <div className="vg-side-field">
                    <label htmlFor="vg-a-description" className="vg-side-label">Description</label>
                    <textarea id="vg-a-description" className="vg-side-input" rows={3} value={asText(doc.description)} onChange={(e) => set('description', e.target.value)} />
                  </div>
                  <div className="vg-side-field">
                    <label htmlFor="vg-a-system" className="vg-side-label">System prompt</label>
                    <textarea id="vg-a-system" className="vg-side-input mono" rows={10} value={asText(doc.system)} onChange={(e) => set('system', e.target.value)} />
                  </div>

                  <div className="flex flex-col gap-2">
                    <span className="vg-side-title">Needs</span>
                    <span className="vg-side-hint">A capability binds whichever tool this deployment has for it; a tool is granted by name.</span>
                    {needs.length === 0 && <span className="vg-side-hint">No needs yet.</span>}
                    {needs.map((need) => (
                      <Chip
                        key={need}
                        name={need}
                        mark={capabilities.has(need) ? <span className="vg-side-mark none">Capability</span> : <ToolMark change={markOf(need)} />}
                        onRemove={() => set('needs', needs.filter((n) => n !== need))}
                      />
                    ))}
                    <ToolFinder catalog={addable} markOf={markOf} onAdd={(tool) => set('needs', [...needs, tool])} />
                  </div>

                  <div className="flex flex-col gap-2">
                    <span className="vg-side-title">Skills</span>
                    {chosenSkills.length === 0 && <span className="vg-side-hint">No skills.</span>}
                    {chosenSkills.map((s) => (
                      <Chip key={s} name={s} onRemove={() => set('skills', chosenSkills.length > 1 ? chosenSkills.filter((x) => x !== s) : undefined)} />
                    ))}
                    <select
                      className="vg-side-input"
                      aria-label="Add a skill"
                      value=""
                      disabled={!skillOptions.length}
                      onChange={(e) => e.target.value && set('skills', [...chosenSkills, e.target.value])}
                    >
                      <option value="">{skills === null ? 'Loading skills…' : skillOptions.length ? 'Add a skill…' : 'No more skills in the library'}</option>
                      {skillOptions.map((s) => <option key={s.name} value={s.name}>{s.name}</option>)}
                    </select>
                  </div>

                  <div className="vg-side-card">
                    <span className="vg-side-title">How it ends</span>
                    <div className="vg-side-grid">
                      <div className="vg-side-field">
                        <label htmlFor="vg-a-conclusion" className="vg-side-label">Conclusion</label>
                        <select
                          id="vg-a-conclusion"
                          className="vg-side-input"
                          value={conclusion ? 'structured' : asText(doc.conclusion) === 'prose' ? 'prose' : ''}
                          onChange={(e) => set('conclusion', e.target.value === 'prose' ? 'prose' : e.target.value === 'structured' ? STRUCTURED : undefined)}
                        >
                          {!conclusion && asText(doc.conclusion) !== 'prose' && <option value="">Not set</option>}
                          <option value="prose">Prose</option>
                          <option value="structured">Structured</option>
                        </select>
                      </div>
                      <div className="vg-side-field">
                        <label htmlFor="vg-a-record" className="vg-side-label">Hypothesis record</label>
                        <select id="vg-a-record" className="vg-side-input" value={asText(doc.record)} onChange={(e) => set('record', e.target.value || undefined)}>
                          <option value="">Default</option>
                          {RECORD_MODES.map((m) => <option key={m} value={m}>{m}</option>)}
                          {doc.record != null && !RECORD_MODES.includes(asText(doc.record) as typeof RECORD_MODES[number]) && <option value={asText(doc.record)}>{asText(doc.record)}</option>}
                        </select>
                      </div>
                      <div className="vg-side-field">
                        <label htmlFor="vg-a-turns" className="vg-side-label">Most turns</label>
                        <input id="vg-a-turns" className="vg-side-input" type="number" min={1} value={asText(doc.max_turns)} placeholder="The run's limit" onChange={(e) => set('max_turns', intOrNone(e.target.value))} />
                      </div>
                      <div className="vg-side-field">
                        <label htmlFor="vg-a-min" className="vg-side-label">Fewest results</label>
                        <input id="vg-a-min" className="vg-side-input" type="number" min={1} value={asText(doc.min_results)} placeholder="No floor" onChange={(e) => set('min_results', intOrNone(e.target.value))} />
                      </div>
                    </div>
                    <span className="vg-side-hint">
                      {conclusion
                        ? <>A structured conclusion’s schema and fields are edited in <button type="button" className="vg-side-link" onClick={() => setView('yaml')}>YAML</button>.</>
                        : 'Prose ends on what the agent last says.'}{' '}
                      The record defaults to available.
                    </span>
                  </div>

                  <div className="vg-side-card">
                    <div className="flex items-center gap-2">
                      <span className="vg-side-title grow">Guard</span>
                      <button type="button" className="vg-side-btn small line" onClick={() => set('guard', guard ? undefined : GUARD)}>
                        {guard ? 'Remove guard' : 'Add a guard'}
                      </button>
                    </div>
                    {!guard && <span className="vg-side-hint">A reviewer that holds a conclusion field’s chosen values for a second look. Needs a structured conclusion.</span>}
                    {guard && (
                      <>
                        <div className="vg-side-grid">
                          <div className="vg-side-field">
                            <label htmlFor="vg-a-gfield" className="vg-side-label">Field</label>
                            <input id="vg-a-gfield" className="vg-side-input mono" value={asText(guard.field)} autoComplete="off" onChange={(e) => set('guard', { ...guard, field: e.target.value })} />
                          </div>
                          <div className="vg-side-field">
                            <label htmlFor="vg-a-gfallback" className="vg-side-label">Held values become</label>
                            <input id="vg-a-gfallback" className="vg-side-input mono" value={asText(guard.fallback)} autoComplete="off" onChange={(e) => set('guard', { ...guard, fallback: e.target.value })} />
                          </div>
                        </div>
                        <div className="vg-side-field">
                          <label htmlFor="vg-a-guarded" className="vg-side-label">Values it holds (comma separated)</label>
                          <input
                            id="vg-a-guarded"
                            className="vg-side-input mono"
                            value={asList(guard.guarded).join(', ')}
                            autoComplete="off"
                            onChange={(e) => set('guard', { ...guard, guarded: e.target.value === '' ? [] : e.target.value.split(/,\s*/) })}
                          />
                        </div>
                        <div className="vg-side-field">
                          <label htmlFor="vg-a-greview" className="vg-side-label">Reviewer prompt</label>
                          <textarea id="vg-a-greview" className="vg-side-input" rows={3} value={asText(guard.reviewer_prompt)} onChange={(e) => set('guard', { ...guard, reviewer_prompt: e.target.value })} />
                        </div>
                      </>
                    )}
                  </div>
                </>
              )}

              {!isCreate && openId!.startsWith(PREFIX) && <RouteSection key={openId} agentId={openId!} />}

              <TryOnCase manifest={text} />

              {check === 'unavailable' && <div className="vg-side-err" role="alert">Couldn’t check: the agent service did not answer. Try again.</div>}
              {check && check !== 'unavailable' && (
                <div className="vg-side-card" aria-label="Check">
                  {check.refusals.length === 0 && <span className="vg-side-hint">The check refuses nothing.</span>}
                  <Said title="Refused" lines={check.refusals} tone="err" />
                  <Said title="Notes" lines={check.notes} />
                </div>
              )}
              {saveNotes && (
                <div className="vg-side-card" aria-label="Saved">
                  <span className="vg-side-hint">Saved.</span>
                  <Said title="Notes" lines={saveNotes} />
                </div>
              )}
              {error && <div className="vg-side-err" role="alert">{error}</div>}
              <div className="vg-side-foot">
                <button type="button" className="vg-side-btn" onClick={close}>{dirty ? 'Cancel' : 'Close'}</button>
                <button type="button" className="vg-side-btn line" disabled={checking} onClick={runCheck}>{checking ? 'Checking…' : 'Check'}</button>
                <button type="button" className="vg-side-btn primary" disabled={busy || (!isCreate && text === opened)} onClick={save}>
                  {busy ? (isCreate ? 'Creating…' : 'Saving…') : isCreate ? 'Create agent' : 'Save'}
                </button>
              </div>
            </>
          )}
        </aside>
      </div>
      <ConfirmDialog
        open={confirmClose}
        title="Discard changes?"
        body={`Your changes to ${openId ? openId.replace(PREFIX, '') : 'this agent'} are not saved.`}
        confirmLabel="Discard changes"
        onConfirm={onClose}
        onClose={() => setConfirmClose(false)}
      />
    </OverlayPortal>
  )
}
