import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Icon } from '../../shared/icons'
import { ConfirmDialog, OverlayPortal } from '../../shared/ui'
import { TabStrip } from '../../shared/TabStrip'
import { agentsApi, workflowApi, type AgentRoute } from '../../services/api'
import { skillsApi, skillsManagedText, type ApiSkill } from '../../services/skillsApi'
import type { ToolChange } from '../../data/appData'
import { errMsg } from './runRead'
import { RoutePage, RoutePermission, RouteStep, Said, TryCompare } from './AgentRoute'
import { draftOf, routeChanged, rulesOf, type RouteDraft } from './routeDraft'
import { AgentVersions, SameMark } from './AgentVersions'
import {
  GUARD_LABELS, PREFIX, STARTER_BASE, asList, asMap, asText, blindSpotNote, brief, canClose, isGuardNote, labelOf, shown,
  VIA_LABEL, linesGone, paragraphMarks, paragraphs, readText, withKey, withSubKey, words, type Doc,
} from './agentText'

/** One row of GET /agents/custom/_meta/tools' `catalog`: "vigil" serves Vigil's own tools. */
interface CatalogTool {
  name: string
  server: string
  description: string
}
const CAPABILITY_SERVER = 'Capabilities'
const RECORD_MODES = ['off', 'available', 'required'] as const
const GUARD = { field: 'disposition', guarded: [], fallback: 'needs_review', reviewer_prompt: '' }
const EFFECT_WORDS: Record<string, string> = {
  read: 'Reads only',
  reversible: 'Changes something it can undo',
  irreversible: 'Changes something it can’t undo',
}

const STEPS = ['Base and intent', 'Route', 'Steps and skills', 'Tools', 'Harmless bar', 'Check, try, save'] as const
// the top-level fields each step shows; the rest are settings no step shows
const STEP_KEYS: Record<number, string[]> = { 0: ['name', 'description'], 2: ['system', 'skills'], 3: ['needs', 'optional'], 4: ['guard', 'conclusion', 'record'] }
const SHOWN = new Set(['id', ...Object.values(STEP_KEYS).flat()])

/** What the builder compares the file with: the base's current file, or why there are no marks. */
type Base = { id: string | null; doc: Doc | null; reason: string | null }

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
    const ws = needle.split(/\s+/).filter(Boolean)
    const out = new Map<string, CatalogTool[]>()
    for (const t of catalog ?? []) {
      const text = `${t.name} ${t.server} ${t.description}`.toLowerCase()
      if (ws.every((w) => text.includes(w))) out.set(t.server, [...(out.get(t.server) ?? []), t])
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

function RemoveX({ name, onRemove }: { name: string; onRemove: () => void }) {
  return (
    <button type="button" className="vg-side-x" aria-label={`Remove ${name}`} onClick={onRemove}>
      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M6.5 6.5l11 11M17.5 6.5l-11 11" />
      </svg>
    </button>
  )
}

/** "Same as <base>" or "Differs from <base>"; nothing when there is no base to compare with. */
function Mark({ base, mine, theirs }: { base: Base; mine: unknown; theirs: unknown }) {
  if (!base.doc || !base.id) return null
  return <SameMark label={<span className="mono">{base.id}</span>} mine={mine} theirs={theirs} />
}

/** A labelled field with its mark beside the label. */
function Part({ label, htmlFor, mark, children }: { label: string; htmlFor?: string; mark?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="vg-side-field">
      <span className="vg-build-part-head">
        {htmlFor ? <label htmlFor={htmlFor} className="vg-side-label">{label}</label> : <span className="vg-side-label">{label}</span>}
        {mark}
      </span>
      {children}
    </div>
  )
}

const numOrNone = (raw: string) => (raw.trim() === '' ? undefined : Number(raw))
// split as typed, so a trailing comma survives until the next item
const listOrNone = (raw: string) => (raw.trim() === '' ? undefined : raw.split(/,\s*/))

function skillState(s: ApiSkill): { text: string; cls: string } {
  if (s.scan?.held && s.scan.state === 'pending') return { text: 'Being scanned', cls: 'asks_first' }
  if (s.scan?.held) return { text: 'Held', cls: 'held' }
  return { text: 'Ready', cls: 'read_only' }
}

/** The one place a custom agent is created and edited. The YAML text is its only state: every step reads from it and
 *  writes into it through `withKey`, so nothing the builder doesn't show is dropped. `agentId` opens a saved agent on its
 *  summary; otherwise `from` (investigate, or a custom agent to copy) starts a new one on step 1, and `intent` drafts
 *  it as soon as it opens. Each part is marked same or differs against the base's file as it is now. */
export function AgentBuilder({ agentId, from, intent, toolChanges = {}, onClose, onSaved, onAsk }: {
  agentId: string | null
  from: string | null
  intent: string | null
  /** marks from the agent's list row, shown until the connected-tools list arrives */
  toolChanges?: Record<string, ToolChange>
  onClose: () => void
  /** gets the saved agent's id and whether the save created it */
  onSaved: (id: string, created: boolean) => void
  /** opens Ask Vigil under this agent; absent while the agent is off */
  onAsk?: () => void
}) {
  // what it opened on; the address may move to the new id after a create without reopening it
  const [start] = useState({ agentId, from, intent })
  const [createdId, setCreatedId] = useState<string | null>(null)
  const openId = start.agentId ?? createdId
  const isCreate = openId === null
  const [text, setText] = useState('')
  const [opened, setOpened] = useState('')
  const [updatedAt, setUpdatedAt] = useState<string | null>(null)
  const [phase, setPhase] = useState<'loading' | 'ready' | 'error'>('loading')
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [base, setBase] = useState<Base>({ id: null, doc: null, reason: null })
  // the open step; null shows the summary alone, as a saved agent opens
  const [step, setStep] = useState<number | null>(start.agentId ? null : 0)
  const [side, setSide] = useState<'summary' | 'yaml' | 'versions'>('summary')
  const [confirmClose, setConfirmClose] = useState(false)

  const [meta, setMeta] = useState<{ changes: Record<string, ToolChange>; effects: Record<string, string>; capabilities: Map<string, string[]> } | null>(null)
  const [catalog, setCatalog] = useState<CatalogTool[] | null>(null)
  const [skills, setSkills] = useState<ApiSkill[] | null>(null)
  const [commands, setCommands] = useState<{ builtin: string[]; agents: { name: string; agent_id: string }[] } | null>(null)
  // the saved route (undefined while it loads, null when there is none) and the Route step's rules as typed
  const [route, setRoute] = useState<AgentRoute | null | undefined>(start.agentId ? undefined : null)
  const [routeDraft, setRouteDraft] = useState<RouteDraft>(draftOf(null))
  // the agent saved but its route did not: the server's reason, and a retry of the route alone
  const [routeErr, setRouteErr] = useState<string | null>(null)
  // a route read that failed for a reason other than "none": the route is left unsaved rather than guessed at
  const [routeLoadErr, setRouteLoadErr] = useState<string | null>(null)
  const routeDraftNow = useRef(routeDraft)
  routeDraftNow.current = routeDraft
  const command = route?.command ?? null
  const routeDirty = route !== undefined && routeChanged(routeDraft, route)

  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState<{ by: string | null; via: string | null }>({ by: null, via: null })
  const [version, setVersion] = useState<number | null>(null)
  // a roll back loaded this version's file; its note shows while the text is still that file
  const [rolledBack, setRolledBack] = useState<{ n: number; text: string } | null>(null)
  // the last Check ('unavailable' on a 503) and the last save's notes, both of the text as it then stood
  const [check, setCheck] = useState<{ refusals: string[]; notes: string[] } | 'unavailable' | null>(null)
  const [checking, setChecking] = useState(false)
  const [saveNotes, setSaveNotes] = useState<string[] | null>(null)
  useEffect(() => { setCheck(null); setSaveNotes(null) }, [text])
  // a reply about text since edited is dropped
  const textNow = useRef(text)
  textNow.current = text

  const [ask, setAsk] = useState(start.intent ?? '')
  const [drafting, setDrafting] = useState(false)
  const [draftErr, setDraftErr] = useState<string | null>(null)
  const [changed, setChanged] = useState<string[] | null>(null)

  const dirty = text !== opened || routeDirty || (isCreate && phase === 'ready' && changed !== null)
  const close = useCallback(() => (dirty ? setConfirmClose(true) : onClose()), [dirty, onClose])
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') close() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [close])

  useEffect(() => {
    let cancelled = false
    agentsApi.getAvailableTools().then((r) => {
      if (cancelled) return
      const caps = (r.data?.capabilities || []) as { name: string; tools: string[] }[]
      setMeta({ changes: r.data?.changes || {}, effects: r.data?.effects || {}, capabilities: new Map(caps.map((c) => [c.name, c.tools])) })
      setCatalog([
        ...caps.map((c) => ({ name: c.name, server: CAPABILITY_SERVER, description: `Whichever of ${c.tools.join(', ')} is connected` })),
        ...((r.data?.catalog || []) as CatalogTool[]),
      ])
    }).catch(() => {})
    skillsApi.list().then((rows) => !cancelled && setSkills(rows)).catch(() => {})
    workflowApi.commands().then((r) => !cancelled && setCommands(r.data)).catch(() => {})
    if (start.agentId) {
      agentsApi.getRoute(start.agentId)
        .then((r) => { if (!cancelled) { setRoute(r.data); setRouteDraft(draftOf(r.data)) } })
        .catch((e) => { if (!cancelled) { if (e?.response?.status === 404) setRoute(null); else setRouteLoadErr(errMsg(e)) } })
    }
    return () => { cancelled = true }
  }, [start])

  // The base's file as it is now: investigate's starter (its id ignored), or the saved custom agent.
  const loadBase = useCallback((id: string | null | undefined): Promise<Base> => {
    if (!id) return Promise.resolve({ id: null, doc: null, reason: 'It records no agent it was started from, so nothing is marked.' })
    if (id !== STARTER_BASE && !id.startsWith(PREFIX)) {
      return Promise.resolve({ id, doc: null, reason: `It was started from the built-in ${id}, and only investigate is compared, so nothing is marked.` })
    }
    const load = id === STARTER_BASE ? agentsApi.starterManifest() : agentsApi.getManifest(id)
    return load.then(
      (r) => ({ id, doc: readText(r.data.manifest).doc, reason: null }),
      (e) => ({ id, doc: null, reason: e?.response?.status === 404 ? `Its base ${id} no longer exists, so nothing is marked.` : `Couldn’t read its base ${id}: ${errMsg(e)}` }),
    )
  }, [])

  // a saved agent opens on its stored text; a copy on the source's under a new id; otherwise investigate's file
  useEffect(() => {
    let cancelled = false
    const { agentId: id, from: src } = start
    const copy = src && src !== STARTER_BASE ? src : null
    const load = id
      ? agentsApi.getManifest(id).then((r) => {
        setSaved({ by: r.data.saved_by ?? null, via: r.data.saved_via ?? null })
        setUpdatedAt(r.data.updated_at ?? null)
        setVersion(r.data.version ?? null)
        return loadBase(r.data.forked_from).then((b) => ({ text: r.data.manifest, base: b }))
      })
      : copy
        ? agentsApi.getManifest(copy).then((r) => ({
          text: withKey(r.data.manifest, 'id', `${copy}-copy`),
          base: { id: copy, doc: readText(r.data.manifest).doc, reason: null },
        }))
        : agentsApi.starterManifest().then((r) => ({ text: r.data.manifest, base: { id: STARTER_BASE, doc: readText(r.data.manifest).doc, reason: null } }))
    load
      .then((l) => {
        if (cancelled) return
        setText(l.text)
        setOpened(l.text)
        setBase(l.base)
        setPhase('ready')
      })
      .catch((e) => { if (!cancelled) { setLoadErr(errMsg(e)); setPhase('error') } })
    return () => { cancelled = true }
  }, [start, loadBase])

  const read = useMemo(() => readText(text), [text])
  const doc = read.doc ?? {}
  const bdoc = base.doc ?? {}
  const set = (key: string, value: unknown) => setText((t) => withKey(t, key, value))
  const id = asText(doc.id)
  const needs = asList(doc.needs)
  const optional = asList(doc.optional)
  const chosenSkills = asList(doc.skills)
  const guard = asMap(doc.guard)
  const bguard = asMap(bdoc.guard)
  const notes = check && check !== 'unavailable' ? check.notes : []

  // The intent drafts changes to the text as it stands; a refusal or a model that can't answer keeps the last good text.
  const draft = useCallback((what: string) => {
    const sent = textNow.current
    if (!what.trim() || !sent) return
    setDrafting(true)
    setDraftErr(null)
    agentsApi.generateManifest({ description: what.trim(), base: sent })
      .then((r) => {
        if (textNow.current !== sent) { setDraftErr('The text changed while it drafted, so the draft was not applied. Draft again.'); return }
        setText(r.data.manifest)
        setChanged(r.data.changed)
      })
      .catch((e) => setDraftErr(errMsg(e)))
      .finally(() => setDrafting(false))
  }, [])
  // a later /build while open drafts into the text as it stands, so nothing typed is lost
  const lastIntent = useRef(start.intent)
  useEffect(() => {
    if (!intent || intent === lastIntent.current || phase !== 'ready') return
    lastIntent.current = intent
    setAsk(intent)
    setStep(0)
    draft(intent)
  }, [intent, phase, draft])
  // /build drafts its description once the base has loaded
  const drafted = useRef(false)
  useEffect(() => {
    if (phase !== 'ready' || drafted.current || !start.intent) return
    drafted.current = true
    draft(start.intent)
  }, [phase, start, draft])

  const runCheck = (sent = text) => {
    setChecking(true)
    setError(null)
    agentsApi.checkManifest(sent)
      .then((r) => textNow.current === sent && setCheck({ refusals: r.data.refusals, notes: r.data.notes }))
      .catch((e) => (e?.response?.status === 503 ? setCheck('unavailable') : setError(errMsg(e))))
      .finally(() => setChecking(false))
  }

  const target = openId ?? (id || PREFIX)
  // A new route is saved off and an edit keeps its on/off: a save never turns anything on. The server gates the rest.
  const saveRoute = async (aid: string) => {
    const sent = routeDraft
    try {
      const r = await agentsApi.putRoute(aid, { ...rulesOf(sent, route), on: route?.on ?? false })
      setRoute(r.data)
      // rules typed while it saved stay, still marked unsaved
      if (routeDraftNow.current === sent) setRouteDraft(draftOf(r.data))
      setRouteErr(null)
    } catch (e) {
      setRouteErr(errMsg(e))
    }
  }
  const retryRoute = async () => {
    setBusy(true)
    await saveRoute(openId!)
    setBusy(false)
  }
  // the agent first, then its route; an edit that changes only the route leaves the agent's file as it is
  const save = async () => {
    const sent = text
    setBusy(true)
    setError(null)
    setRouteErr(null)
    if (!isCreate && sent === opened) {
      await saveRoute(openId!)
      setBusy(false)
      return
    }
    try {
      // a PUT replaces: a new agent must not land on an id that is taken
      if (isCreate) {
        const taken = await agentsApi.getManifest(target).then(() => true, () => false)
        if (taken) throw new Error(`${target} already exists. Choose another id.`)
      }
      // a create records its base; an edit sends the version it opened, so a save made since is refused
      const res = await agentsApi.putManifest(target, sent, isCreate ? { base: base.id ?? STARTER_BASE } : { updated_at: updatedAt })
      setOpened(sent)
      setChanged(null)
      setCreatedId(res.data.id)
      setUpdatedAt(res.data.updated_at ?? null)
      setSaved({ by: res.data.saved_by ?? null, via: res.data.saved_via ?? null })
      setVersion(res.data.version ?? null)
      setRolledBack(null)
      setCheck(null)
      if (textNow.current === sent) setSaveNotes(res.data.notes ?? [])
      if (routeDirty) await saveRoute(res.data.id)
      onSaved(res.data.id, isCreate)
    } catch (e) {
      setError(errMsg(e))
    }
    setBusy(false)
  }

  // A tool is connected when the list knows it. Before the list arrives, the row's marks stand in.
  const markOf = (tool: string): ToolChange | null | undefined =>
    meta?.capabilities.has(tool) ? null : meta ? meta.changes[tool] : toolChanges[tool] ?? null
  const addable = useMemo(() => catalog && catalog.filter((t) => !needs.includes(t.name)), [catalog, needs])

  // the slash command: the saved route's, marked as GET /api/commands has it
  const commandMark = (() => {
    if (!command) return null
    if (!commands) return null
    if (commands.builtin.includes(command)) return { ok: false, text: `Refused: /${command} is a built-in command.` }
    const holder = commands.agents.find((a) => a.name === command)
    if (holder && holder.agent_id !== openId) return { ok: false, text: `Refused: /${command} is already ${holder.agent_id}’s command.` }
    return holder ? { ok: true, text: 'Available' } : { ok: false, text: 'Not offered in the bar: the agent is off, or another route holds it.' }
  })()

  const hasVersions = !isCreate && openId!.startsWith(PREFIX)
  const title = isCreate ? 'New agent' : `Agent · ${openId!.replace(PREFIX, '')}`
  const sys = asText(doc.system)
  const bsys = asText(bdoc.system)
  const marks = base.doc ? paragraphMarks(sys, bsys) : null
  const gone = base.doc ? linesGone(sys, bsys) : 0
  const others = [...new Set([...Object.keys(doc), ...Object.keys(bdoc)])].filter((k) => !SHOWN.has(k))
  const managed = skills?.find((s) => s.managed)?.managed ?? null

  const [upload, setUpload] = useState<{ busy: boolean; text: string | null; err: boolean }>({ busy: false, text: null, err: false })
  const doUpload = (file: File) => {
    setUpload({ busy: true, text: null, err: false })
    skillsApi.upload(file)
      .then((r) => { setUpload({ busy: false, text: `Uploaded ${r.skills.map((s) => s.name).join(', ') || r.name}.`, err: false }); return skillsApi.list().then(setSkills) })
      .catch((e) => setUpload({ busy: false, text: errMsg(e), err: true }))
  }
  const [skillQuery, setSkillQuery] = useState('')
  const library = (skills ?? []).filter((s) => !chosenSkills.includes(s.name) && `${s.name} ${s.description}`.toLowerCase().includes(skillQuery.trim().toLowerCase()))

  const stepBody = (n: number) => {
    if (n === 0) return (
      <>
        <div className="vg-side-card">
          {base.doc && base.id ? (
            <span className="vg-side-hint">
              Started from <span className="mono">{base.id}</span>: {paragraphs(bsys).length} steps in its instructions,{' '}
              {asList(bdoc.skills).length} skills and {asList(bdoc.needs).length} tools.
            </span>
          ) : <span className="vg-side-hint">{base.reason}</span>}
        </div>
        <Part label="Intent" htmlFor="vg-b-intent">
          <textarea
            id="vg-b-intent"
            className="vg-side-input"
            rows={3}
            value={ask}
            placeholder="What should this agent do differently? e.g. phishing triage for our mail gateway"
            onChange={(e) => setAsk(e.target.value)}
          />
          <div className="flex items-center justify-end gap-2.5 flex-wrap">
            {changed && !drafting && !draftErr && <span className="vg-side-hint mr-auto">Drafted: changed {changed.map(labelOf).join(', ').toLowerCase()}.</span>}
            <button type="button" className="vg-side-btn small line" disabled={drafting || !ask.trim()} onClick={() => draft(ask)}>
              <Icon name="sparkle" size={13} />&nbsp;{drafting ? 'Drafting…' : 'Draft'}
            </button>
          </div>
          {draftErr && <div className="vg-side-err" role="alert">Couldn’t draft, so the file is as it was: {draftErr} Go on by hand, or draft again.</div>}
        </Part>
        <div className="flex flex-col gap-3.5">
          <Part label="Name" htmlFor="vg-b-name" mark={<Mark base={base} mine={doc.name} theirs={bdoc.name} />}>
            <input
              id="vg-b-name"
              className="vg-side-input"
              value={asText(doc.name)}
              autoComplete="off"
              placeholder={id.startsWith(PREFIX) ? id.slice(PREFIX.length) : 'The id, without custom-'}
              onChange={(e) => set('name', e.target.value === '' ? undefined : e.target.value)}
            />
          </Part>
          <Part label="Id" htmlFor="vg-b-id">
            <div className="flex items-center gap-2">
              <span className="mono text-[12px] text-tx-2">{PREFIX}</span>
              <input
                id="vg-b-id"
                className="vg-side-input mono"
                value={id.startsWith(PREFIX) ? id.slice(PREFIX.length) : id}
                autoComplete="off"
                spellCheck={false}
                disabled={!isCreate}
                onChange={(e) => set('id', `${PREFIX}${e.target.value}`)}
              />
            </div>
          </Part>
        </div>
        <Part label="Description" htmlFor="vg-b-desc" mark={<Mark base={base} mine={doc.description} theirs={bdoc.description} />}>
          <textarea id="vg-b-desc" className="vg-side-input" rows={2} value={asText(doc.description)} onChange={(e) => set('description', e.target.value)} />
        </Part>
        <Part label="Slash command">
          {command
            ? <span className="vg-side-note"><span className="mono">/{command}</span> · <span className={commandMark?.ok ? 'vg-build-ok' : 'vg-build-no'}>{commandMark?.text ?? 'Checking…'}</span></span>
            : <span className="vg-side-hint">None saved.</span>}
          <span className="vg-side-hint">Set in the <button type="button" className="vg-side-link" onClick={() => setStep(1)}>Route step</button>, which checks it as you type.</span>
        </Part>
      </>
    )
    if (n === 1) return route === undefined
      ? routeLoadErr
        ? <div className="vg-side-err">Couldn’t load the route, so it can’t be edited here: {routeLoadErr}</div>
        : <span className="vg-side-hint">Loading the route…</span>
      : <RouteStep agentId={openId ?? (id.startsWith(PREFIX) && id.length > PREFIX.length ? id : null)} draft={routeDraft} onDraft={setRouteDraft} saved={route} />
    if (n === 2) return (
      <>
        <Part label="Instructions" htmlFor="vg-b-system" mark={<Mark base={base} mine={doc.system} theirs={bdoc.system} />}>
          <textarea id="vg-b-system" className="vg-side-input mono" rows={14} value={sys} onChange={(e) => set('system', e.target.value)} />
        </Part>
        {marks && marks.some((m) => m.differs) && (
          <div className="flex flex-col gap-1.5" aria-label="Paragraphs that differ">
            <span className="vg-side-label">
              {marks.filter((m) => m.differs).length} of {marks.length} paragraphs differ from <span className="mono">{base.id}</span>
              {gone > 0 && `; ${gone} of its lines are gone`}
            </span>
            {marks.map((m, i) => m.differs && <p key={i} tabIndex={0} className="vg-build-para"><span>{m.text}</span></p>)}
          </div>
        )}
        {marks && !marks.some((m) => m.differs) && gone > 0 && <span className="vg-side-hint">{gone} of <span className="mono">{base.id}</span>’s lines are gone.</span>}
        <Part label="Skills" mark={<Mark base={base} mine={doc.skills} theirs={bdoc.skills} />}>
          {chosenSkills.length === 0 && <span className="vg-side-hint">No skills.</span>}
          {chosenSkills.map((name) => {
            const row = skills?.find((s) => s.name === name)
            const st = row ? skillState(row) : { text: skills ? 'Not in the library' : '', cls: 'held' }
            return (
              <div key={name} className="vg-side-tool">
                <span className="vg-side-tool-name">{name}</span>
                <span className={`vg-side-mark ${st.cls}`}>{st.text}</span>
                <RemoveX name={name} onRemove={() => set('skills', chosenSkills.length > 1 ? chosenSkills.filter((x) => x !== name) : undefined)} />
              </div>
            )
          })}
        </Part>
        <div className="vg-side-finder">
          <input className="vg-side-input" aria-label="Find a skill" value={skillQuery} placeholder={skills === null ? 'Loading the skill library…' : `Find a skill among ${library.length}`} onChange={(e) => setSkillQuery(e.target.value)} />
          <div className="vg-side-finder-list" role="list" aria-label="Skill library">
            {skills !== null && library.length === 0 && <span className="vg-side-hint">No more skills match.</span>}
            {library.map((s) => {
              const st = skillState(s)
              return (
                <button key={s.name} role="listitem" type="button" className="vg-side-finder-tool" aria-label={`Add ${s.name}`} onClick={() => set('skills', [...chosenSkills, s.name])}>
                  <span className="vg-side-finder-main">
                    <span className="vg-side-tool-name">{s.name}</span>
                    {s.description && <span className="vg-side-finder-desc">{s.description}</span>}
                  </span>
                  <span className={`vg-side-mark ${st.cls}`}>{st.text}</span>
                </button>
              )
            })}
          </div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <label className={`vg-side-btn small line${managed || upload.busy ? ' opacity-50 pointer-events-none' : ''}`}>
              <Icon name="upload" size={13} /> {upload.busy ? 'Uploading…' : 'Upload a skill'}
              <input type="file" accept=".md,.zip" className="sr-only" disabled={!!managed || upload.busy} onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; if (f) doUpload(f) }} />
            </label>
            <span className={upload.err ? 'vg-side-err' : 'vg-side-hint'}>{managed ? skillsManagedText(managed) : upload.text ?? 'A SKILL.md, or a .zip of skills. Held skills are kept from agents until they pass the scan.'}</span>
          </div>
        </div>
      </>
    )
    if (n === 3) return (
      <>
        <span className="vg-build-part-head">
          <span className="vg-side-hint">A capability binds whichever tool this install has for it; a tool is granted by name.</span>
          <Mark base={base} mine={doc.needs} theirs={bdoc.needs} />
        </span>
        {needs.length === 0 && <span className="vg-side-hint">No needs yet.</span>}
        {needs.map((need) => {
          const cap = meta?.capabilities.get(need)
          // the check is the authority on what is connected: Vigil's own tools are listed either way
          const unbound = notes.some((n) => n.startsWith(`Nothing connected here provides ${need},`))
          const tool = unbound ? undefined : cap ? cap.find((t) => meta?.changes[t]) : meta?.changes[need] ? need : undefined
          const opt = optional.includes(need)
          const blind = !opt ? blindSpotNote(notes, need) : undefined
          return (
            <div key={need} className="vg-build-need">
              <div className="vg-side-tool">
                <span className="vg-side-tool-name">{need}</span>
                <button
                  type="button"
                  className="vg-side-btn small"
                  title={opt ? 'Make it required: missing, it is a blind spot' : 'Make it optional: missing, the agent goes without it'}
                  onClick={() => set('optional', opt ? (optional.length > 1 ? optional.filter((o) => o !== need) : undefined) : [...optional, need])}
                >
                  {opt ? 'Optional' : 'Required'}
                </button>
                <RemoveX name={need} onRemove={() => setText((t) => {
                  const next = withKey(t, 'needs', needs.filter((x) => x !== need))
                  return opt ? withKey(next, 'optional', optional.length > 1 ? optional.filter((o) => o !== need) : undefined) : next
                })} />
              </div>
              <span className="vg-side-hint">
                {!meta ? 'Reading what is connected…' : !tool ? 'Nothing connected' : (
                  <>
                    {cap && <><span className="mono">{tool}</span> · </>}
                    {EFFECT_WORDS[meta.effects[tool]] ?? 'Effect unknown'} · {meta.changes[tool] === 'asks_first' ? 'asks for approval' : 'no approval asked'}
                  </>
                )}
              </span>
              {blind && <span className="vg-side-err">Blind spot: {blind}</span>}
            </div>
          )
        })}
        {(doc.optional !== undefined || bdoc.optional !== undefined) && <span className="vg-build-part-head"><span className="vg-side-hint">Optional needs</span><Mark base={base} mine={doc.optional} theirs={bdoc.optional} /></span>}
        <ToolFinder catalog={addable} markOf={markOf} onAdd={(tool) => set('needs', [...needs, tool])} />
        {check === null && <span className="vg-side-hint">Run the check to see which required needs would be blind spots here.</span>}
      </>
    )
    if (n === 4) return (
      <>
        <div className="vg-side-card">
          <span className="vg-side-title">{canClose(doc) ? 'Can close a case' : 'Can’t close a case'}</span>
          <span className="vg-side-hint">
            {canClose(doc)
              ? 'Its conclusion can give a verdict the reviewer double-checks, so it can close a case where autonomy lets it.'
              : 'Its conclusion can give no verdict the reviewer double-checks.'}
          </span>
        </div>
        {!guard && (
          <div className="flex items-center gap-2">
            <span className="vg-side-hint grow">No reviewer: nothing is double-checked.</span>
            <button type="button" className="vg-side-btn small line" onClick={() => set('guard', GUARD)}>Add a reviewer</button>
          </div>
        )}
        {guard && GUARD_LABELS.map(([key, label]) => {
          const v = guard[key]
          const bv = bguard?.[key]
          const fid = `vg-b-g-${key}`
          const put = (value: unknown) => setText((t) => withSubKey(t, 'guard', key, value))
          return (
            <Part key={key} label={label} htmlFor={fid} mark={<Mark base={base} mine={v} theirs={bv} />}>
              {key === 'reviewer_prompt'
                ? <textarea id={fid} className="vg-side-input" rows={6} value={asText(v)} onChange={(e) => put(e.target.value)} />
                : key === 'min_sources' || key === 'min_hypotheses'
                  ? <input id={fid} className="vg-side-input" type="number" min={1} value={asText(v)} placeholder="Not set" onChange={(e) => put(numOrNone(e.target.value))} />
                  : key === 'guarded' || key === 'uncounted'
                    ? <input id={fid} className="vg-side-input mono" value={asList(v).join(', ')} placeholder="None" autoComplete="off" onChange={(e) => put(listOrNone(e.target.value) ?? (key === 'guarded' ? [] : undefined))} />
                    : <input id={fid} className="vg-side-input mono" value={asText(v)} autoComplete="off" onChange={(e) => put(e.target.value)} />}
              {(key === 'guarded' || key === 'fallback') && v != null && v !== '' && <span className="vg-side-hint">Reads: {shown(v)}</span>}
              {base.doc && key !== 'reviewer_prompt' && <span className="vg-side-hint"><span className="mono">{base.id}</span>: {shown(bv)}</span>}
            </Part>
          )
        })}
        <Part label="Conclusion" mark={<Mark base={base} mine={doc.conclusion} theirs={bdoc.conclusion} />}>
          <span className="vg-side-hint">
            {asMap(doc.conclusion) ? 'Structured' : doc.conclusion === undefined ? 'Not set' : words(doc.conclusion)}. Its schema and fields are edited in{' '}
            <button type="button" className="vg-side-link" onClick={() => setSide('yaml')}>YAML</button>.
          </span>
        </Part>
        <Part label="Hypothesis record" htmlFor="vg-b-record" mark={<Mark base={base} mine={doc.record} theirs={bdoc.record} />}>
          <select id="vg-b-record" className="vg-side-input" value={asText(doc.record)} onChange={(e) => set('record', e.target.value || undefined)}>
            <option value="">Not set (available)</option>
            {RECORD_MODES.map((m) => <option key={m} value={m}>{words(m)}</option>)}
            {doc.record != null && !RECORD_MODES.includes(asText(doc.record) as typeof RECORD_MODES[number]) && <option value={asText(doc.record)}>{asText(doc.record)}</option>}
          </select>
          {base.doc && <span className="vg-side-hint"><span className="mono">{base.id}</span>: {shown(bdoc.record)}</span>}
        </Part>
        {guard && (
          <button type="button" className="vg-side-btn small line self-start" onClick={() => set('guard', undefined)}>Remove the reviewer</button>
        )}
        {check && check !== 'unavailable'
          ? <Said title="Against investigate’s checks, as the check words it" lines={notes.filter(isGuardNote).length ? notes.filter(isGuardNote) : ['It holds every check investigate does.']} />
          : <span className="vg-side-hint">Run the check to see how this bar compares with investigate’s.</span>}
      </>
    )
    return (
      <>
        <span className="vg-side-hint">The check is the one a save runs, shown word for word.</span>
        {rolledBack && rolledBack.text === text && (
          <div className="vg-side-card" aria-label="Roll back">
            <span className="vg-side-title">Rolling back to v{rolledBack.n}</span>
            <span className="vg-side-hint">
              {text === opened
                ? `v${rolledBack.n}’s file is the current file, so there is nothing to save.`
                : `Saving makes a new version with v${rolledBack.n}’s file, checked as any save is. The agent’s route is not versioned, so it stays as it is.`}
            </span>
          </div>
        )}
        {check === 'unavailable' && <div className="vg-side-err" role="alert">Couldn’t check: the agent service did not answer. Saving waits until the check can run; try again.</div>}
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
        {routeErr && (
          <div className="vg-side-card" aria-label="Route not saved">
            <div className="vg-side-err" role="alert">The agent is saved; its route is not: {routeErr}</div>
            <button type="button" className="vg-side-btn small line self-start" disabled={busy} onClick={retryRoute}>{busy ? 'Saving…' : 'Save the route again'}</button>
          </div>
        )}
        {!check && !saveNotes && !error && <span className="vg-side-hint">Check it, then save. {isCreate ? `It is saved at assist, recording ${base.id ?? STARTER_BASE} as its base${routeDirty ? ', then its route, off' : ''}.` : ''}</span>}
        {routeDirty && <RoutePermission saved={route} />}
        <TryCompare manifest={text} />
      </>
    )
  }

  // the summary's rows for one step's fields, or the settings no step shows
  const rows = (keys: string[]) => keys.map((k) => (
    <div key={k} className="vg-build-row">
      <span className="vg-build-row-label">{labelOf(k)}</span>
      <Mark base={base} mine={doc[k]} theirs={bdoc[k]} />
      <span className="vg-build-row-val">{k === 'system' ? `${paragraphs(sys).length} steps` : k === 'description' ? asText(doc[k]) || 'Not set' : brief(doc[k])}</span>
    </div>
  ))

  const summary = (
    <div className="flex flex-col gap-3">
      <span className="vg-side-hint">
        {base.doc ? <>Compared with <span className="mono">{base.id}</span> as it is now.</> : base.reason}
      </span>
      {STEPS.map((label, n) => (n === 1 || n === 5 ? null : (
        <div key={label} className="vg-build-group">
          <button type="button" className="vg-build-group-head" onClick={() => setStep(n)}>{label}</button>
          {rows(STEP_KEYS[n])}
          {n === 4 && <span className="vg-side-hint">{canClose(doc) ? 'Can close a case' : 'Can’t close a case'}</span>}
        </div>
      )))}
      {others.length > 0 && (
        <div className="vg-build-group">
          <span className="vg-build-group-head static">Settings no step shows</span>
          {rows(others)}
          <button type="button" className="vg-side-link" onClick={() => setSide('yaml')}>Edit them in YAML</button>
        </div>
      )}
      {!isCreate && openId!.startsWith(PREFIX)
        ? <RoutePage agentId={openId!} route={route} loadErr={routeLoadErr} onRoute={(r) => { setRoute(r); if (!routeDirty) setRouteDraft(draftOf(r)) }} onEdit={() => setStep(1)} />
        : <span className="vg-side-hint">Its route’s switches and place in the order come after the first save.</span>}
    </div>
  )

  return (
    <OverlayPortal>
      <div className="vg-side-scrim" onMouseDown={close}>
        <aside className="vg-side-panel vg-build" role="dialog" aria-label={isCreate ? 'New agent' : 'Agent'} onMouseDown={(event) => event.stopPropagation()}>
          <div className="flex items-start gap-3">
            <span className="flex flex-col gap-[3px] grow min-w-0">
              <span className="text-[20px] font-bold leading-[1.25] tracking-[-0.2px] text-tx break-words">{title}</span>
              <span className="vg-side-hint">
                {version != null && <><span className="mono">v{version}</span> · </>}
                {saved.by
                  ? <>Last saved by {saved.by}{saved.via ? ` from ${VIA_LABEL[saved.via] ?? saved.via}` : ''}</>
                  : version != null ? 'Saver not recorded' : 'An agent is its manifest. Every step and the YAML edit the same text.'}
              </span>
            </span>
            {onAsk && (
              <button type="button" className="vg-side-btn small line shrink-0" disabled={dirty} title={dirty ? 'Save or discard your changes first' : 'Start a conversation that runs under this agent'} onClick={onAsk}>
                <Icon name="sparkle" size={14} /> Ask Vigil
              </button>
            )}
            <button type="button" className="vg-side-close" aria-label="Close" onClick={close}>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M6.5 6.5l11 11M17.5 6.5l-11 11" />
              </svg>
            </button>
          </div>
          {phase === 'loading' && <p className="text-[13px] text-tx-3">Loading agent…</p>}
          {phase === 'error' && <div className="vg-side-err">Couldn’t load agent: {loadErr}</div>}
          {phase === 'ready' && (
            <>
              <div className="vg-build-body">
                <div className="vg-build-steps">
                  {read.error !== null && (
                    <div className="vg-side-err">
                      The YAML does not read as fields ({read.error}).{' '}
                      <button type="button" className="vg-side-link" onClick={() => setSide('yaml')}>Fix it in YAML</button>
                    </div>
                  )}
                  {STEPS.map((label, n) => (
                    <section key={label} className="vg-build-step" aria-label={label}>
                      <button type="button" className="vg-build-step-head" aria-expanded={step === n} onClick={() => setStep(step === n ? null : n)}>
                        <span style={{ transform: step === n ? 'rotate(90deg)' : 'none', display: 'inline-flex' }}><Icon name="chevR" size={12} /></span>
                        {label}
                      </button>
                      {step === n && read.error === null && <div className="vg-build-step-body">{stepBody(n)}</div>}
                    </section>
                  ))}
                </div>
                <div className="vg-build-side">
                  <TabStrip
                    label="Agent views"
                    tabs={[{ id: 'summary', label: 'Summary' }, { id: 'yaml', label: 'YAML' }, ...(hasVersions ? [{ id: 'versions', label: 'Versions' } as const] : [])] as const}
                    active={side}
                    onChange={setSide}
                  />
                  {side === 'summary' && summary}
                  {side === 'versions' && hasVersions && (
                    <AgentVersions
                      agentId={openId!}
                      current={version}
                      dirty={dirty}
                      onRollBack={(n, file) => { setText(file); setRolledBack({ n, text: file }); setStep(STEPS.length - 1); runCheck(file) }}
                    />
                  )}
                  {side === 'yaml' && (
                    <div className="vg-side-field">
                      <label htmlFor="vg-b-yaml" className="vg-side-label">Manifest (YAML)</label>
                      <textarea id="vg-b-yaml" className="vg-side-input mono" rows={28} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
                    </div>
                  )}
                </div>
              </div>
              <div className="vg-side-foot">
                {step !== null && (
                  <>
                    <button type="button" className="vg-side-btn line" disabled={step === 0} onClick={() => setStep(step - 1)}>Back</button>
                    {step < STEPS.length - 1 && <button type="button" className="vg-side-btn line" onClick={() => setStep(step + 1)}>Next</button>}
                  </>
                )}
                <span className="grow" />
                <button type="button" className="vg-side-btn" onClick={close}>{dirty ? 'Cancel' : 'Close'}</button>
                <button type="button" className="vg-side-btn line" disabled={checking} onClick={() => { setStep(5); runCheck() }}>{checking ? 'Checking…' : 'Check'}</button>
                <button
                  type="button"
                  className="vg-side-btn primary"
                  title={check === 'unavailable' ? 'The check can’t run, so it can’t be saved' : undefined}
                  disabled={busy || check === 'unavailable' || (!isCreate && text === opened && !routeDirty)}
                  onClick={() => { setStep(5); save() }}
                >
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
