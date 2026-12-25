import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Icon } from '../../shared/icons'
import { ConfirmDialog } from '../../shared/ui'
import { useAuth } from '../../contexts/AuthContext'
import { holdPopstate } from '../../routing/popstateHold'
import { agentsApi, autonomyApi, workflowApi, type AgentRoute, type Ceiling } from '../../services/api'
import { skillsApi, skillsManagedText, type ApiSkill } from '../../services/skillsApi'
import { workflowTier } from '../../shared/autonomy'
import type { ToolChange } from '../../data/appData'
import { errMsg } from './runRead'
import { refusalOf } from '../../shared/decisionOffer'
import { readRefused, useFailText } from './refused'
import { Chips, RoutePermission, RouteStep, TryCompare } from './AgentRoute'
import { draftOf, routeChanged, rulesOf, useRoutePreview, type RouteDraft } from './routeDraft'
import { AgentVersions, SameMark } from './AgentVersions'
import { AgentCard, type CardGroup, type CardSide } from './AgentCard'
import {
  PREFIX, STARTER_BASE, asList, asMap, asText, brief, canClose, harmlessNotes, labelOf, linesGone, paragraphMarks, paragraphSpans,
  paragraphs, permissionNote, readText, same, shown, VIA_LABEL, when, withKey, withSubKey, words, type Doc,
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
const EFFECT_WORDS: Record<string, string> = { read: 'read', reversible: 'change · reversible', irreversible: 'change · irreversible' }

const STEPS = ['Base and intent', 'Route', 'Steps and skills', 'Tools', 'Harmless bar', 'Check, try, save'] as const
const LAST = STEPS.length - 1
const TITLES = ['Base agent and intent', 'Route', 'Steps and skills', 'Tools', 'Harmless bar', 'Check, try, save']
const HINTS = [
  'A custom agent starts as a copy of its base, taken when you make it. After that it is your own file: later changes to the base don’t reach it.',
  'All set fields must match; any value within a field matches. Plain values only, no code or regular expressions. Custom routes are checked before built-in routing; the first match wins.',
  'Steps are the agent’s instructions in plain words. The agent gets only the skills it names.',
  'An unknown tool is refused. A known tool that isn’t connected here, or that needs a permission you don’t have, is a note, not an error.',
  'The evidence the agent needs before it may return the verdict harmless. Edit any value in “this agent”. Exceptions are not supported.',
  'One check before you save. A try runs the unsaved agent and investigate on the same past case, read-only.',
]
// the top-level fields the steps show; the rest are the card's other settings
const SHOWN = new Set(['id', 'name', 'description', 'system', 'skills', 'needs', 'optional', 'guard', 'conclusion', 'record'])
// the one line a read-only card carries: what access changes it, in words
const RO_LINE = 'Changing this needs a role that can edit workflows and agents.'
/** An agent file read from disk, kept exactly as read until it is edited. */
export type Imported = { name: string; text: string }
// a blank start: just what the check needs, written on the client
const BLANK = `id: ${PREFIX}new-agent
name: New agent
description: What this agent is for.
system: |
  Describe what the agent does, step by step.
conclusion: prose
`

/** What the builder compares the file with: the base's current file, or why there are no marks. */
type Base = { id: string | null; doc: Doc | null; reason: string | null }
type Check = { refusals: string[]; notes: string[] } | 'unavailable' | null

/** Find a capability or tool by name, server or description, under what serves it.
 *  Groups start folded; a search unfolds every group with a match, and Enter adds the first.
 *  "Select all" adds every match, or one group's; a lone match is just its own Add. */
function ToolFinder({ catalog, onAdd }: { catalog: CatalogTool[] | null; onAdd: (tools: string[]) => void }) {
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
  // a name can sit in more than one group: count it once
  const names = (tools: CatalogTool[]) => [...new Set(tools.map((t) => t.name))]
  const matches = names(groups.flatMap(([, tools]) => tools))
  const fold = (server: string) => setUnfolded((s) => {
    const next = new Set(s)
    if (!next.delete(server)) next.add(server)
    return next
  })

  return (
    <div className="vg-side-finder">
      <div className="vg-side-finder-top">
        <input
          className="vg-side-input"
          aria-label="Find a capability or tool"
          value={query}
          autoComplete="off"
          disabled={!catalog?.length}
          placeholder={catalog === null ? 'Add a tool…' : catalog.length ? `Add another: find a capability or tool among ${catalog.length}` : 'Nothing more to add'}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter' && needle && first) { onAdd([first.name]); setQuery('') } }}
        />
        {matches.length > 1 && (
          <button type="button" className="vg-side-btn line" onClick={() => onAdd(matches)}
            aria-label={needle ? `Select all ${matches.length} matches for ${query.trim()}` : `Select all ${matches.length} remaining tools`}>
            {needle ? `Select all ${matches.length} matches` : `Select all ${matches.length} remaining`}
          </button>
        )}
      </div>
      {!!catalog?.length && <span className="vg-side-hint">You can uncheck individual tools in the table above before saving.</span>}
      {!!catalog?.length && (
        <div className="vg-side-finder-list" role="list" aria-label="Tools to add">
          {groups.length === 0 && <span className="vg-side-hint">Nothing matches “{query.trim()}”.</span>}
          {groups.map(([server, tools]) => {
            const open = needle !== '' || unfolded.has(server)
            const label = server === 'vigil' ? 'Vigil' : server
            const all = names(tools)
            return (
              <div key={server} role="listitem">
                {/* the fold and the group's select are siblings: a button can't hold a button */}
                <div className="vg-side-finder-row">
                  <button type="button" className="vg-side-finder-group" aria-expanded={open} onClick={() => fold(server)}>
                    <span style={{ transform: open ? 'rotate(90deg)' : 'none', display: 'inline-flex' }}><Icon name="chevR" size={12} /></span>
                    {label}
                    <span className="vg-side-finder-n">{tools.length}</span>
                  </button>
                  {open && all.length > 1 && (
                    <button type="button" className="vg-side-btn line small" onClick={() => onAdd(all)}
                      aria-label={needle ? `Select ${all.length} matches in ${label}` : `Select all ${all.length} in ${label}`}>
                      {needle ? `Select ${all.length} matches` : `Select all ${all.length}`}
                    </button>
                  )}
                </div>
                {open && tools.map((t) => (
                  <button key={t.name} type="button" className="vg-side-finder-tool" title={t.description || t.name} aria-label={`Add ${t.name}`} onClick={() => onAdd([t.name])}>
                    <span className="vg-side-finder-main">
                      <span className="mono">{t.name}</span>
                      {t.description && <span className="vg-side-finder-desc">{t.description}</span>}
                    </span>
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

/** The instructions as editable text, with the paragraphs that differ from the base highlighted behind it: a mirror
 *  of the same text, laid out the same way, carries the highlights and the "differs" marks. */
function Instructions({ value, differs, onChange, readOnly }: { value: string; differs: boolean[] | null; onChange: (v: string) => void; readOnly: boolean }) {
  const spans = paragraphSpans(value)
  const parts: React.ReactNode[] = []
  let at = 0
  spans.forEach((s, i) => {
    parts.push(value.slice(at, s.start))
    const text = value.slice(s.start, s.end)
    parts.push(differs?.[i]
      ? <Fragment key={i}><span className="vg-ab-instr-badge">differs</span><mark>{text}</mark></Fragment>
      : text)
    at = s.end
  })
  // a trailing newline needs a character after it, or the mirror is a line short
  parts.push(`${value.slice(at)}\u200b`)
  // read only: the mirror itself is the text, with no box to type in
  if (readOnly) return <div className="vg-ab-instr ro"><div className="vg-ab-instr-mirror" aria-label="Instructions">{parts}</div></div>
  return (
    <div className="vg-ab-instr">
      <div className="vg-ab-instr-mirror" aria-hidden="true">{parts}</div>
      <textarea id="vg-b-system" className="vg-ab-instr-input" aria-label="Instructions" spellCheck={false} readOnly={readOnly} value={value} onChange={(e) => onChange(e.target.value)} />
    </div>
  )
}

/** A text box that shows its first line until it is clicked. */
function Folded({ id, value, onChange, readOnly }: { id: string; value: string; onChange: (v: string) => void; readOnly: boolean }) {
  const [open, setOpen] = useState(false)
  if (!open) {
    return (
      <button type="button" id={id} className="vg-ab-folded" aria-expanded={false} onClick={() => setOpen(true)}>
        <span>{value.split('\n')[0] || 'Vigil’s default'}</span>
        <Icon name="chevD" size={12} />
      </button>
    )
  }
  if (readOnly) return <pre id={id} className="vg-side-pre">{value || 'Vigil’s default'}</pre>
  return <textarea id={id} className="vg-side-input" rows={6} autoFocus value={value} onChange={(e) => onChange(e.target.value)} />
}

function skillState(s: ApiSkill | undefined, loaded: boolean): { text: string; cls: string; why: string | null } {
  if (!s) return { text: loaded ? 'missing' : '…', cls: 'bad', why: loaded ? 'Not in the skill library.' : null }
  if (s.scan?.held && s.scan.state === 'pending') return { text: 'scanning', cls: 'warn', why: 'Still being scanned. Agents can’t use it until the scan passes.' }
  if (s.scan?.held) return { text: 'held', cls: 'bad', why: 'Held by the scan. Agents can’t use it until an admin approves it.' }
  return { text: 'ready', cls: 'ok', why: null }
}

const numOrNone = (raw: string) => (raw.trim() === '' ? undefined : Number(raw))
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

/** Asks before unsaved edits are lost to a reload, the browser's Back or Forward, or a nav click. The console uses a
 *  plain BrowserRouter, so this guards itself: Back is held before the router hears it (popstateHold) and the builder's
 *  entry is put back, then `ask` gets the way to go on if the person discards. */
function useLeaveGuard(dirty: boolean, ask: (proceed: () => void) => void) {
  const here = useRef<{ state: unknown; url: string }>({ state: null, url: '' })
  const passing = useRef(false)
  // the entry to put back is the builder's own, as of its last render
  useEffect(() => { here.current = { state: window.history.state, url: window.location.href } })
  useEffect(() => {
    if (!dirty) return
    const onUnload = (e: BeforeUnloadEvent) => { e.preventDefault(); e.returnValue = '' }
    // a discard lets one navigation through, then the guard holds again
    holdPopstate(() => {
      if (passing.current) { passing.current = false; return false }
      window.history.pushState(here.current.state, '', here.current.url)
      ask(() => { passing.current = true; window.history.back() })
      return true
    })
    const onClick = (e: MouseEvent) => {
      const el = (e.target as Element | null)?.closest?.('nav.vg-nav .vg-nav-btn:not([aria-haspopup])') as HTMLElement | null
      // a modified or non-primary click opens a new tab and loses nothing, so let it through
      if (!el || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return
      if (passing.current) { passing.current = false; return }
      e.preventDefault()
      e.stopPropagation()
      ask(() => { passing.current = true; el.click() })
    }
    window.addEventListener('beforeunload', onUnload)
    document.addEventListener('click', onClick, true)
    return () => {
      holdPopstate(null)
      window.removeEventListener('beforeunload', onUnload)
      document.removeEventListener('click', onClick, true)
    }
  }, [dirty, ask])
}

/** The one place a custom agent is created and edited, as a page with a step for each part. The YAML text is its only
 *  state: every step reads from it and writes into it through `withKey`, so nothing the builder doesn't show is dropped.
 *  `agentId` opens a saved agent; otherwise `from` (investigate, blank, import with `imported`, or a custom agent to
 *  copy) starts a new one, and `intent` drafts it as soon as it opens. Each part is marked same or differs against the base's file as it is now. */
export function AgentBuilder({ agentId, from, imported = null, intent, toolChanges = {}, onClose, onSaved, onAsk }: {
  agentId: string | null
  from: string | null
  /** the file `from: 'import'` opens on */
  imported?: Imported | null
  intent: string | null
  /** marks from the agent's list row, shown until the connected-tools list arrives */
  toolChanges?: Record<string, ToolChange>
  onClose: () => void
  /** gets the saved agent's id and whether the save created it */
  onSaved: (id: string, created: boolean) => void
  /** opens Ask Vigil under this agent; absent while the agent is off */
  onAsk?: () => void
}) {
  const { can, refreshUser } = useAuth()
  const failText = useFailText()
  // a save is the check, then the put: without both the agent reads as plain values
  const readOnly = !(can('put /api/v1/agents/{agent_id}') && can('post /api/agents/custom/check'))
  const canDraft = can('post /api/agents/custom/generate')
  const canTry = can('post /api/agents/custom/try')
  const canPreview = can('post /api/agents/custom/{agent_id}/route/preview')
  const canUpload = can('post /api/skills/upload')
  // what it opened on; the address may move to the new id after a create without reopening it
  const [start] = useState({ agentId, from, intent, imported })
  const importing = !start.agentId && start.from === 'import'
  const [createdId, setCreatedId] = useState<string | null>(null)
  const openId = start.agentId ?? createdId
  const isCreate = openId === null
  const [text, setText] = useState('')
  const [opened, setOpened] = useState('')
  const [updatedAt, setUpdatedAt] = useState<string | null>(null)
  const [phase, setPhase] = useState<'loading' | 'ready' | 'error'>('loading')
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [base, setBase] = useState<Base>({ id: null, doc: null, reason: null })
  // an import opens on the check, with its file in view
  const [step, setStep] = useState(importing ? LAST : 0)
  // the steps left behind; a saved agent opens with every one done
  const [visited, setVisited] = useState<Set<number>>(() => new Set(start.agentId ? STEPS.map((_, i) => i) : []))
  const go = (n: number) => { setVisited((v) => new Set(v).add(step)); setStep(n) }
  const [side, setSide] = useState<CardSide>(importing ? 'yaml' : 'summary')
  // the discard dialog, and what to do once the person discards
  const [leaving, setLeaving] = useState<(() => void) | null>(null)
  const ask = useCallback((proceed: () => void) => setLeaving(() => proceed), [])

  const [meta, setMeta] = useState<{ changes: Record<string, ToolChange>; effects: Record<string, string>; capabilities: Map<string, string[]> } | null>(null)
  const [catalog, setCatalog] = useState<CatalogTool[] | null>(null)
  const [skills, setSkills] = useState<ApiSkill[] | null>(null)
  const [commands, setCommands] = useState<{ builtin: string[]; agents: { name: string; agent_id: string }[] } | null>(null)
  // the autonomy ceiling, for the tier and the stop; null when it can't be read
  const [ceiling, setCeiling] = useState<Ceiling | null | undefined>(undefined)
  // the saved route (undefined while it loads, null when there is none) and the rules as typed
  const [route, setRoute] = useState<AgentRoute | null | undefined>(start.agentId ? undefined : null)
  const [routeDraft, setRouteDraft] = useState<RouteDraft>(draftOf(null))
  // the agent saved but its route did not: the server's reason, and a retry of the route alone
  const [routeErr, setRouteErr] = useState<string | null>(null)
  // the route save was refused for a missing permission: said, and not offered again
  const [routeRefused, setRouteRefused] = useState(false)
  // a route read that failed for a reason other than "none": the route is left unsaved rather than guessed at
  const [routeLoadErr, setRouteLoadErr] = useState<string | null>(null)
  const routeDraftNow = useRef(routeDraft)
  routeDraftNow.current = routeDraft
  const routeDirty = route !== undefined && routeChanged(routeDraft, route)

  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // a save refused because the agent was saved since it opened: the server's words, and a reload
  const [stale, setStale] = useState<string | null>(null)
  const [saved, setSaved] = useState<{ by: string | null; via: string | null; at: string | null }>({ by: null, via: null, at: null })
  const [version, setVersion] = useState<number | null>(null)
  // a roll back loaded this version's file; its note shows while the text is still that file
  const [rolledBack, setRolledBack] = useState<{ n: number; text: string } | null>(null)
  // the last check ('unavailable' on a 503) and the last save's notes, both of the text as it then stood
  const [check, setCheck] = useState<Check>(null)
  const [checking, setChecking] = useState(false)
  const [saveNotes, setSaveNotes] = useState<string[] | null>(null)
  useEffect(() => { setCheck(null); setSaveNotes(null) }, [text])
  const [lastTry, setLastTry] = useState<string | null>(null)
  // a reply about text since edited is dropped
  const textNow = useRef(text)
  textNow.current = text

  const [askText, setAskText] = useState(start.intent ?? '')
  const [drafting, setDrafting] = useState(false)
  const [draftErr, setDraftErr] = useState<string | null>(null)
  // the draft was refused for a missing permission: the intent stays shown with the refusal, and no Draft
  const [draftRefused, setDraftRefused] = useState(false)
  const [changed, setChanged] = useState<string[] | null>(null)

  // not tied to readOnly: a save refused mid-session keeps guarding what was typed
  const dirty = text !== opened || routeDirty || (isCreate && phase === 'ready' && changed !== null)
  // a discard lets its own way out through the Back hold: closing may go back in history
  const close = useCallback(() => (dirty ? ask(() => { holdPopstate(null); onClose() }) : onClose()), [dirty, ask, onClose])
  useLeaveGuard(dirty, ask)
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape' && !event.defaultPrevented && !leaving) close() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [close, leaving])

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
    // the tier needs the permission to read autonomy; without it, or on any error, the tier is unknown
    autonomyApi.get().then((r) => !cancelled && setCeiling(r.data)).catch(() => !cancelled && setCeiling(null))
    if (start.agentId) {
      agentsApi.getRoute(start.agentId)
        .then((r) => { if (!cancelled) { setRoute(r.data); setRouteDraft(draftOf(r.data)) } })
        .catch((e) => { if (!cancelled) { if (e?.response?.status === 404) setRoute(null); else setRouteLoadErr(readRefused(e, 'agent routes') ?? errMsg(e)) } })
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
      (e) => ({ id, doc: null, reason: e?.response?.status === 404 ? `Its base ${id} no longer exists, so nothing is marked.`
        : refusalOf(e) === 'permission' ? `Your role can’t read its base ${id}, so nothing is marked.` : `Couldn’t read its base ${id}: ${errMsg(e)}` }),
    )
  }, [])

  // a saved agent opens on its stored text; a copy on the source's under a new id; otherwise investigate's file
  const loadSaved = useCallback((id: string) => agentsApi.getManifest(id).then((r) => {
    setSaved({ by: r.data.saved_by ?? null, via: r.data.saved_via ?? null, at: r.data.updated_at ?? null })
    setUpdatedAt(r.data.updated_at ?? null)
    setVersion(r.data.version ?? null)
    return loadBase(r.data.forked_from).then((b) => ({ text: r.data.manifest, base: b }))
  }), [loadBase])
  useEffect(() => {
    let cancelled = false
    const { agentId: id, from: src, imported: file } = start
    const copy = src && src !== STARTER_BASE && src !== 'blank' && src !== 'import' ? src : null
    // blank and import record no base, so nothing is marked
    const none = (reason: string) => ({ id: null, doc: null, reason })
    const load = id
      ? loadSaved(id)
      : src === 'blank'
        ? Promise.resolve({ text: BLANK, base: none('It starts blank, so nothing is marked.') })
      : src === 'import'
        ? file
          ? Promise.resolve({ text: file.text, base: none(`It was imported from ${file.name}, so nothing is marked.`) })
          : Promise.reject(new Error('the imported file is no longer here. Import it again from Create agent.'))
      : copy
        ? agentsApi.getManifest(copy).then((r) => ({
          text: withKey(r.data.manifest, 'id', `${copy}-copy`),
          base: { id: copy, doc: readText(r.data.manifest).doc, reason: null },
        }))
        : agentsApi.starterManifest().then((r) => ({ text: r.data.manifest, base: { id: STARTER_BASE, doc: readText(r.data.manifest).doc, reason: null } as Base }))
    load
      .then((l) => {
        if (cancelled) return
        setText(l.text)
        setOpened(l.text)
        setBase(l.base)
        setPhase('ready')
      })
      .catch((e) => { if (!cancelled) { setLoadErr(readRefused(e, 'this agent') ?? errMsg(e)); setPhase('error') } })
    return () => { cancelled = true }
  }, [start, loadSaved])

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
      .catch((e) => { setDraftRefused(refusalOf(e) === 'permission'); setDraftErr(failText(e, 'draft agents')) })
      .finally(() => setDrafting(false))
  }, [failText])
  // a later /build while open drafts into the text as it stands, so nothing typed is lost
  const lastIntent = useRef(start.intent)
  useEffect(() => {
    if (!intent || intent === lastIntent.current || phase !== 'ready') return
    lastIntent.current = intent
    setAskText(intent)
    setStep(0)
    draft(intent)
  }, [intent, phase, draft])
  // /build drafts its description once the base has loaded
  const drafted = useRef(false)
  useEffect(() => {
    if (phase !== 'ready' || drafted.current || !start.intent || readOnly || !canDraft) return
    drafted.current = true
    draft(start.intent)
  }, [phase, start, draft, readOnly, canDraft])

  const runCheck = useCallback((sent: string) => {
    setChecking(true)
    agentsApi.checkManifest(sent)
      .then((r) => textNow.current === sent && setCheck({ refusals: r.data.refusals, notes: r.data.notes }))
      .catch((e) => (e?.response?.status === 503 ? setCheck('unavailable') : setError(failText(e, 'check agents'))))
      .finally(() => setChecking(false))
  }, [failText])
  // the check runs as the last step opens
  const checkable = phase === 'ready' && !readOnly && read.error === null
  useEffect(() => { if (step === LAST && checkable) runCheck(textNow.current) }, [step, checkable, runCheck])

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
      // the server decides a route save by what it widens or narrows; a missing permission is said in words
      setRouteRefused(refusalOf(e) === 'permission')
      if (refusalOf(e) === 'permission') {
        void refreshUser()
        setRouteErr('your role can’t make this change to the route. Widening a route that is on needs a role that can raise autonomy; narrowing it, one that can lower it.')
      } else setRouteErr(errMsg(e))
    }
  }
  const retryRoute = async () => {
    setBusy(true)
    await saveRoute(openId!)
    setBusy(false)
  }
  // The check first, shown on the last step; then the agent, then its route. An edit that changes only the route
  // leaves the agent's file as it is.
  const save = async () => {
    const sent = text
    setBusy(true)
    setError(null)
    setStale(null)
    setRouteErr(null)
    if (!isCreate && sent === opened) {
      await saveRoute(openId!)
      setBusy(false)
      return
    }
    try {
      const c = await agentsApi.checkManifest(sent).then((r) => r.data, (e) => {
        if (e?.response?.status === 503) setCheck('unavailable')
        throw e
      })
      if (textNow.current === sent) setCheck({ refusals: c.refusals, notes: c.notes })
      if (c.refusals.length) throw new Error(`The check refuses it: ${c.refusals.join(' ')}`)
      // a PUT replaces: a new agent must not land on an id that is taken
      if (isCreate) {
        // only a 404 means free: any other failure must not let a create replace a saved agent
        const taken = await agentsApi.getManifest(target).then(() => true, (e) => { if (e?.response?.status === 404) return false; throw e })
        if (taken) throw new Error(`${target} already exists. Choose another id.`)
      }
      // a create records its base (blank and import have none); an edit sends the version it opened, so a save made since is refused
      const res = await agentsApi.putManifest(target, sent, isCreate ? (base.id ? { base: base.id } : {}) : { updated_at: updatedAt })
      setOpened(sent)
      setChanged(null)
      setCreatedId(res.data.id)
      setUpdatedAt(res.data.updated_at ?? null)
      setSaved({ by: res.data.saved_by ?? null, via: res.data.saved_via ?? null, at: res.data.updated_at ?? null })
      setVersion(res.data.version ?? null)
      setRolledBack(null)
      setVisited(new Set(STEPS.map((_, i) => i)))
      if (textNow.current === sent) setSaveNotes(res.data.notes ?? [])
      if (routeDirty) await saveRoute(res.data.id)
      // the tier a create wrote
      if (isCreate) autonomyApi.get().then((r) => setCeiling(r.data)).catch(() => {})
      onSaved(res.data.id, isCreate)
    } catch (e) {
      if ((e as { response?: { status?: number } })?.response?.status === 409) setStale(errMsg(e))
      // a refusal re-reads the person: the steps turn to plain values and keep what was typed
      else setError(e instanceof Error && !(e as { response?: unknown }).response ? e.message : failText(e, 'save agents'))
    }
    setBusy(false)
  }
  // a stale save's Reload: the agent as saved now, dropping the edits
  const reload = () => {
    if (!openId) return
    setStale(null)
    setError(null)
    loadSaved(openId).then((l) => { setText(l.text); setOpened(l.text); setBase(l.base) }).catch((e) => setError(errMsg(e)))
  }

  // A tool is connected when the list knows it. Before the list arrives, the row's marks stand in.
  const toolOf = (need: string) => {
    const cap = meta?.capabilities.get(need)
    return cap ? cap.find((t) => meta?.changes[t]) : need
  }
  const changeOf = (tool: string | undefined): ToolChange | undefined => (tool ? (meta ? meta.changes[tool] : toolChanges[tool]) : undefined)
  const addable = useMemo(() => catalog && catalog.filter((t) => !needs.includes(t.name)), [catalog, needs])

  // the slash command as typed, marked as GET /api/commands has it
  const command = routeDraft.command.trim().replace(/^\//, '')
  const commandMark = (() => {
    if (!command || !commands) return null
    if (commands.builtin.includes(command)) return { ok: false, text: `Refused: /${command} is a built-in command.` }
    const holder = commands.agents.find((a) => a.name === command)
    if (holder && holder.agent_id !== openId) return { ok: false, text: `Refused: /${command} is already ${holder.agent_id}’s command.` }
    return { ok: true, text: 'Available' }
  })()

  const previewId = openId ?? (id.startsWith(PREFIX) && id.length > PREFIX.length ? id : null)
  const [moves, setMoves] = useState(0)
  const pv = useRoutePreview(previewId, routeDraft, route, phase === 'ready' && !readOnly && canPreview && route !== undefined, moves)

  const hasVersions = !isCreate && openId!.startsWith(PREFIX)
  const sys = asText(doc.system)
  const bsys = asText(bdoc.system)
  const marks = base.doc ? paragraphMarks(sys, bsys) : null
  const gone = base.doc ? linesGone(sys, bsys) : 0
  const others = [...new Set([...Object.keys(doc), ...Object.keys(bdoc)])].filter((k) => !SHOWN.has(k))
  const managed = skills?.find((s) => s.managed)?.managed ?? null
  // the ceiling keys an agent by the workflow its runs start
  const tierEntry = workflowTier(ceiling, openId && `agent-run-${openId}`)
  const tier = isCreate ? 'assist' : ceiling === undefined ? '…' : tierEntry?.tier ?? 'tier unknown'
  const baseName = base.id ?? 'its base'

  const [upload, setUpload] = useState<{ busy: boolean; text: string | null; err: boolean }>({ busy: false, text: null, err: false })
  const doUpload = (file: File) => {
    setUpload({ busy: true, text: null, err: false })
    skillsApi.upload(file)
      .then((r) => { setUpload({ busy: false, text: `Uploaded ${r.skills.map((s) => s.name).join(', ') || r.name}.`, err: false }); return skillsApi.list().then(setSkills) })
      .catch((e) => setUpload({ busy: false, text: failText(e, 'upload skills'), err: true }))
  }
  const [skillQuery, setSkillQuery] = useState('')
  const [dropping, setDropping] = useState(false)

  /** "Same as <base>" or "Differs from <base>" on a part's header; nothing when there is no base to compare with. */
  const mark = (mine: unknown, theirs: unknown, extra?: string) => (base.doc && base.id
    ? <SameMark label={<><span className="mono">{base.id}</span>{extra}</>} mine={mine} theirs={theirs} />
    : null)
  const diffPill = (mine: unknown, theirs: unknown) => (base.doc && !same(mine, theirs) ? <span className="vg-ab-pill differs">differs</span> : null)

  const stepBody = (n: number) => {
    if (n === 0) return (
      <>
        <div className="vg-ab-card vg-ab-form">
          <div className="vg-ab-frow">
            <span className="vg-ab-flabel"><b>Base agent</b><span>investigate or one of your custom agents</span></span>
            {base.id ? (
              <span className="vg-ab-base">
                <Icon name="sparkle" size={13} />
                <span className="mono">{base.id}</span>
                {base.doc && <span className="vg-ab-base-n">{plural(paragraphs(bsys).length, 'step')} in its instructions · {plural(asList(bdoc.skills).length, 'skill')} · {plural(asList(bdoc.needs).length, 'tool')}</span>}
              </span>
            ) : null}
            {!base.doc && <span className="vg-side-hint">{base.reason}</span>}
          </div>
          {draftRefused && (
            <div className="vg-ab-frow">
              <span className="vg-ab-flabel"><b>Intent</b></span>
              <span className="flex flex-col gap-2 min-w-0">
                {askText.trim() && <span className="whitespace-pre-wrap break-words">{askText}</span>}
                <div className="vg-side-err" role="alert">Couldn’t draft, so the file is as it was: {draftErr}</div>
              </span>
            </div>
          )}
          {!readOnly && canDraft && !draftRefused && (
            <div className="vg-ab-frow">
              <label htmlFor="vg-b-intent" className="vg-ab-flabel"><b>Intent</b><span>Vigil drafts the changes into the file</span></label>
              <span className="flex flex-col gap-2 min-w-0">
                <textarea
                  id="vg-b-intent"
                  className="vg-side-input"
                  rows={3}
                  value={askText}
                  placeholder="What should this agent do differently? e.g. phishing triage for our mail gateway"
                  onChange={(e) => setAskText(e.target.value)}
                />
                <span className="flex items-center gap-2.5 flex-wrap">
                  <button type="button" className="vg-side-btn primary small" disabled={drafting || !askText.trim()} onClick={() => draft(askText)}>
                    <Icon name="sparkle" size={13} /> {drafting ? 'Drafting…' : 'Draft'}
                  </button>
                  <span className="vg-side-hint">Drafting edits the agent file. You can change everything after.</span>
                </span>
                {draftErr && <div className="vg-side-err" role="alert">Couldn’t draft, so the file is as it was: {draftErr} Go on by hand, or draft again.</div>}
              </span>
            </div>
          )}
          <div className="vg-ab-frow">
            <label htmlFor="vg-b-name" className="vg-ab-flabel"><b>Name</b>{mark(doc.name, bdoc.name)}</label>
            {readOnly ? (
              <span className="vg-ab-inline">
                <span>{asText(doc.name) || 'Not set'}</span>
                <span className="mono vg-side-hint">{id || '—'}</span>
              </span>
            ) : (
            <span className="vg-ab-inline">
              <input
                id="vg-b-name"
                className="vg-side-input vg-ab-w-md"
                value={asText(doc.name)}
                autoComplete="off"
                placeholder={id.startsWith(PREFIX) ? id.slice(PREFIX.length) : 'The id, without custom-'}
                onChange={(e) => set('name', e.target.value === '' ? undefined : e.target.value)}
              />
              <span className="vg-ab-idbox">
                <span className="mono">{PREFIX}</span>
                <input
                  aria-label="Id, after custom-"
                  className="mono"
                  value={id.startsWith(PREFIX) ? id.slice(PREFIX.length) : id}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={!isCreate}
                  onChange={(e) => set('id', `${PREFIX}${e.target.value}`)}
                />
              </span>
              <span className="vg-side-hint">{isCreate ? 'the id, set once: prefix custom-' : 'the id is set'}</span>
            </span>
            )}
          </div>
          <div className="vg-ab-frow">
            <label htmlFor="vg-b-desc" className="vg-ab-flabel"><b>Description</b><span>Shown on the agent’s page</span>{mark(doc.description, bdoc.description)}</label>
            {readOnly
              ? <span className="whitespace-pre-wrap break-words">{asText(doc.description) || 'Not set'}</span>
              : <textarea id="vg-b-desc" className="vg-side-input" rows={2} value={asText(doc.description)} onChange={(e) => set('description', e.target.value)} />}
          </div>
          <div className="vg-ab-frow">
            <label htmlFor="vg-b-cmd" className="vg-ab-flabel"><b>Slash command</b><span>Unique across built-ins and agents</span></label>
            <span className="flex flex-col gap-1.5 min-w-0">
              <span className="vg-ab-inline">
                {readOnly ? <span className="mono">{command ? `/${command}` : 'none'}</span> : (
                  <span className="vg-ab-idbox">
                    <span>/</span>
                    <input id="vg-b-cmd" value={command} autoComplete="off" spellCheck={false} placeholder="none" onChange={(e) => setRouteDraft({ ...routeDraft, command: e.target.value.replace(/^\//, '') })} />
                  </span>
                )}
                {commandMark && <span className={`vg-ab-pill ${commandMark.ok ? 'ok' : 'bad'}`}>{commandMark.ok ? 'Available' : 'Refused'}</span>}
                {route === undefined && <span className="vg-side-hint">{routeLoadErr ? `Couldn’t load the route: ${routeLoadErr}` : 'Loading the route…'}</span>}
              </span>
              {commandMark && !commandMark.ok && <span className="vg-side-err">{commandMark.text}</span>}
              {pv.refused && <span className="vg-side-err">Refused as entered: {pv.refused}</span>}
              <span className="vg-side-hint">Saved with the route, which the Route step edits. It runs this agent from the command bar and matches no alert.</span>
            </span>
          </div>
          {readOnly && <span className="vg-side-hint vg-ab-pad-x vg-ab-pad-b">{RO_LINE}</span>}
        </div>
        {changed && !drafting && !draftErr && (
          <div className="vg-ab-banner"><Icon name="sparkle" size={14} /><span>Drafted: changed {changed.map(labelOf).join(', ').toLowerCase()}. Nothing is saved yet.</span></div>
        )}
      </>
    )
    if (n === 1) return route === undefined
      ? routeLoadErr
        ? <div className="vg-side-err">Couldn’t load the route, so it can’t be edited here: {routeLoadErr}</div>
        : <span className="vg-side-hint">Loading the route…</span>
      : (
        <RouteStep
          agentId={previewId}
          savedId={hasVersions ? openId : null}
          draft={routeDraft}
          onDraft={setRouteDraft}
          saved={route}
          onRoute={(r) => { setRoute(r); if (!routeDirty) setRouteDraft(draftOf(r)) }}
          onMoved={() => setMoves((n) => n + 1)}
          pv={pv}
          readOnly={readOnly}
          canPreview={!readOnly && canPreview}
          stopped={ceiling ? ceiling.stopped : undefined}
        />
      )
    if (n === 2) {
      const bskills = asList(bdoc.skills)
      const q = skillQuery.trim().toLowerCase()
      // read only: the skills it names, not the library to pick from
      const names = [...new Set([...chosenSkills, ...(readOnly ? [] : (skills ?? []).map((s) => s.name))])]
        .filter((name) => !q || `${name} ${skills?.find((s) => s.name === name)?.description ?? ''}`.toLowerCase().includes(q))
      const toggle = (name: string, on: boolean) => {
        const next = on ? [...chosenSkills, name] : chosenSkills.filter((x) => x !== name)
        set('skills', next.length ? next : undefined)
      }
      const differing = marks?.filter((m) => m.differs).length ?? 0
      return (
        <>
          <div className="vg-ab-card">
            <div className="vg-ab-card-head vg-ab-pad-x">
              <span className="vg-ab-card-title">Instructions {mark(doc.system, bdoc.system, differing ? ` · ${plural(differing, 'paragraph')}` : '')}</span>
              <span className="vg-side-hint">{readOnly ? 'Read only' : 'Editable'}{base.doc ? ` · highlighted paragraphs differ from ${baseName}` : ''}{gone > 0 ? ` · ${plural(gone, 'line')} of ${baseName}’s gone` : ''}</span>
            </div>
            <div className="vg-ab-pad-x vg-ab-pad-b">
              <Instructions value={sys} differs={marks ? marks.map((m) => m.differs) : null} readOnly={readOnly} onChange={(v) => set('system', v)} />
            </div>
            {readOnly && <span className="vg-side-hint vg-ab-pad-x vg-ab-pad-b">{RO_LINE}</span>}
          </div>
          <div className="vg-ab-card">
            <div className="vg-ab-card-head vg-ab-pad-x">
              <span className="vg-ab-card-title">Skills {mark(doc.skills, bdoc.skills)}</span>
              <input className="vg-side-input vg-ab-w-sm" aria-label="Find a skill" value={skillQuery} placeholder={skills === null ? 'Loading the skill library…' : `Find among ${skills.length}`} onChange={(e) => setSkillQuery(e.target.value)} />
            </div>
            <div className="vg-ab-scroll vg-ab-tall">
              <table className="vg-ab-table">
                <thead><tr>{!readOnly && <th className="chk"><span className="sr-only">Named</span></th>}<th>Skill</th><th>Source</th><th className="num">Status</th></tr></thead>
                <tbody>
                  {names.length === 0 && <tr><td colSpan={4} className="vg-ab-dim">{skills === null ? 'Loading…' : readOnly && !q ? 'It names no skills.' : 'No skills match.'}</td></tr>}
                  {names.map((name) => {
                    const row = skills?.find((s) => s.name === name)
                    const st = skillState(row, skills !== null)
                    const on = chosenSkills.includes(name)
                    return (
                      <tr key={name} className={on !== bskills.includes(name) && base.doc ? 'hl' : ''}>
                        {!readOnly && <td className="chk"><input type="checkbox" aria-label={`Name ${name}`} checked={on} onChange={(e) => toggle(name, e.target.checked)} /></td>}
                        <td>
                          <span className="mono">{name}</span> {diffPill(on, bskills.includes(name))}
                          {st.why && <span className="vg-ab-sub">{st.why}</span>}
                        </td>
                        <td>{row ? (row.bundled ? 'bundled' : row.source ? `from ${row.source.label}` : 'uploaded') : '—'}</td>
                        <td className="num"><span className={`vg-ab-pill ${st.cls}`}>{st.text}</span></td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            {readOnly && <span className="vg-side-hint vg-ab-pad-x vg-ab-pad-b">{RO_LINE}</span>}
            {(readOnly || !canUpload) && upload.err && <span className="vg-side-err vg-ab-pad-x vg-ab-pad-b">{upload.text}</span>}
            {!readOnly && canUpload && (
              <div
                className={`vg-ab-drop${dropping ? ' over' : ''}`}
                onDragOver={(e) => { e.preventDefault(); setDropping(true) }}
                onDragLeave={() => setDropping(false)}
                onDrop={(e) => { e.preventDefault(); setDropping(false); const f = e.dataTransfer.files?.[0]; if (f && !managed) doUpload(f) }}
              >
                <span className="vg-ab-drop-ico"><Icon name="upload" size={16} /></span>
                <span className="flex flex-col gap-0.5 min-w-0 grow">
                  <b>Upload a skill</b>
                  <span className={upload.err ? 'vg-side-err' : 'vg-side-hint'}>
                    {managed ? skillsManagedText(managed) : upload.text ?? 'Drop a SKILL.md, or a .zip of skills. It is added to the skill library and scanned before any agent can use it.'}
                  </span>
                </span>
                <label className={`vg-side-btn small line${managed || upload.busy ? ' opacity-50 pointer-events-none' : ''}`}>
                  <Icon name="upload" size={13} /> {upload.busy ? 'Uploading…' : 'Choose file'}
                  <input type="file" accept=".md,.zip" className="sr-only" disabled={!!managed || upload.busy} onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; if (f) doUpload(f) }} />
                </label>
              </div>
            )}
          </div>
        </>
      )
    }
    if (n === 3) {
      const bneeds = asList(bdoc.needs)
      // read only: the tools it is granted; editing also lists the base's, to grant back
      const rows = readOnly ? needs : [...needs, ...bneeds.filter((x) => !needs.includes(x))]
      const toggle = (need: string, on: boolean) => setText((t) => {
        if (on) return withKey(t, 'needs', [...needs, need])
        const next = withKey(t, 'needs', needs.filter((x) => x !== need))
        return optional.includes(need) ? withKey(next, 'optional', optional.length > 1 ? optional.filter((o) => o !== need) : undefined) : next
      })
      const setOptional = (need: string, opt: boolean) => set('optional', opt ? [...optional, need] : (optional.length > 1 ? optional.filter((o) => o !== need) : undefined))
      return (
        <>
          <div className="vg-ab-card">
            <div className="vg-ab-card-head vg-ab-pad-x">
              <span className="vg-ab-card-title">Tools {mark(doc.needs, bdoc.needs)}</span>
              {(doc.optional !== undefined || bdoc.optional !== undefined) && <span className="vg-ab-card-title">Optional {mark(doc.optional, bdoc.optional)}</span>}
            </div>
            <div className="vg-ab-scroll">
              <table className="vg-ab-table vg-ab-tools">
                <thead><tr>{!readOnly && <th className="chk"><span className="sr-only">Granted</span></th>}<th>Tool</th><th>Effect</th><th>On this install</th><th className="num">If missing</th></tr></thead>
                <tbody>
                  {rows.length === 0 && <tr><td colSpan={5} className="vg-ab-dim">No tools yet.</td></tr>}
                  {rows.map((need) => {
                    const on = needs.includes(need)
                    const cap = meta?.capabilities.has(need)
                    const unbound = notes.some((x) => x.startsWith(`Nothing connected here provides ${need},`))
                    const tool = unbound ? undefined : meta ? toolOf(need) : need
                    const change = changeOf(tool)
                    const perm = tool ? permissionNote(notes, tool) : null
                    const opt = optional.includes(need)
                    const effect = tool && meta ? EFFECT_WORDS[meta.effects[tool]] : undefined
                    const install = !meta && !change ? { text: 'reading…', cls: '' }
                      : unbound || !change ? { text: opt ? 'not connected · goes without' : 'not connected = blind spot', cls: '' }
                        : perm ? { text: `needs a permission: ${perm}`, cls: 'warn' }
                          : change === 'asks_first' && effect !== 'read' ? { text: 'always asks a person', cls: 'bad' }
                            : { text: 'connected', cls: 'ok' }
                    return (
                      <tr key={need} className={on !== bneeds.includes(need) && base.doc ? 'hl' : ''}>
                        {!readOnly && <td className="chk"><input type="checkbox" aria-label={`Grant ${need}`} checked={on} onChange={(e) => toggle(need, e.target.checked)} /></td>}
                        <td>
                          <span className="vg-ab-tool"><span className="vg-ab-tool-ico"><Icon name={cap ? 'grid' : 'wrench'} size={13} /></span><span className="mono">{need}</span> {diffPill(on, bneeds.includes(need))}</span>
                          {cap && tool && <span className="vg-ab-sub">bound here to <span className="mono">{tool}</span></span>}
                        </td>
                        <td className="nowrap">{effect ?? (tool && meta ? 'unknown' : '—')}</td>
                        <td><span className={`vg-ab-pill ${install.cls}`}>{install.text}</span></td>
                        <td className="num">
                          {readOnly ? (opt ? 'Optional' : 'Required') : (
                            <span className="vg-ab-seg" role="group" aria-label={`If ${need} is missing`}>
                              <button type="button" aria-pressed={!opt} disabled={!on} onClick={() => opt && setOptional(need, false)}>Required</button>
                              <button type="button" aria-pressed={opt} disabled={!on} onClick={() => !opt && setOptional(need, true)}>Optional</button>
                            </span>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            <span className="vg-side-hint vg-ab-pad-x vg-ab-pad-b">
              Required: if nothing here provides it, the run goes on and names it as a blind spot. Optional: the run goes without it.
              {check === null && !readOnly && ' Install marks from the check show once it runs on the last step.'}
              {readOnly && ` ${RO_LINE}`}
            </span>
          </div>
          {!readOnly && <ToolFinder catalog={addable} onAdd={(tools) => setText((t) => {
            // read needs from the latest text; add only what is new, and leave optional as it is
            const current = asList(readText(t).doc?.needs)
            const additions = [...new Set(tools)].filter((tool) => !current.includes(tool))
            return additions.length ? withKey(t, 'needs', [...current, ...additions]) : t
          })} />}
        </>
      )
    }
    if (n === 4) {
      const hn = harmlessNotes(notes)
      const noted = (key: string) => hn.some((x) => x.field === key || x.field === '*')
      const prose = notes.filter((x) => x.startsWith('It ends in prose'))
      const putG = (key: string, value: unknown) => setText((t) => withSubKey(t, 'guard', key, value))
      const verdicts = asList(asMap(asMap(asMap(asMap(doc.conclusion)?.schema)?.properties)?.[asText(guard?.field)])?.enum)
      const fallbacks = verdicts.filter((v) => !asList(guard?.guarded).includes(v))
      // read only, a row's value is its words in place of the control
      const row = (key: string, label: string, hint: string | null, mine: unknown, theirs: unknown, control: React.ReactNode, plain: React.ReactNode = shown(mine)) => (
        <tr key={key} className={noted(key) ? 'warn' : ''}>
          <td><b>{label}</b>{hint && <span className="vg-ab-sub">{hint}</span>}</td>
          <td className="vg-ab-dim"><span className="vg-ab-clamp">{!base.doc ? '—' : key === 'conclusion' ? (asMap(theirs) ? 'Structured' : shown(theirs)) : key === 'reviewer_prompt' ? asText(theirs).split('\n')[0] || 'Vigil’s default' : shown(theirs)}</span></td>
          <td>{readOnly && plain !== null ? plain : control}</td>
          <td className="num nowrap">{base.doc && <>{diffPill(mine, theirs) ?? <span className="vg-ab-pill">same</span>}</>}{noted(key) && <> <span className="vg-ab-pill warn">{key === 'reviewer_prompt' ? 'noted' : 'looser'}</span></>}</td>
        </tr>
      )
      return (
        <>
          {hn.length > 0 && (
            <div className="vg-ab-banner warn" role="note"><Icon name="alert" size={14} /><span className="flex flex-col gap-1">{hn.map((x) => <span key={x.note}>{x.note}</span>)}</span></div>
          )}
          {check === null && !readOnly && (
            <span className="vg-side-hint">
              The check says how this bar compares with investigate’s. <button type="button" className="vg-side-link" disabled={checking || !checkable} onClick={() => runCheck(text)}>{checking ? 'Checking…' : 'Run the check'}</button>
            </span>
          )}
          <div className="vg-ab-card">
            <div className="vg-ab-scroll">
              <table className="vg-ab-table vg-ab-bar">
                <thead><tr><th>Field</th><th className="mono">{base.doc ? base.id : 'base'}</th><th>this agent</th><th><span className="sr-only">Mark</span></th></tr></thead>
                <tbody>
                  {guard && row('min_sources', 'Minimum sources', 'Independent sources that must agree', guard.min_sources, bguard?.min_sources,
                    <input className="vg-side-input vg-ab-w-xs" aria-label="Minimum sources" type="number" min={1} value={asText(guard.min_sources)} placeholder="Not set" onChange={(e) => putG('min_sources', numOrNone(e.target.value))} />)}
                  {guard && row('uncounted', 'Not counted', 'Evidence that never counts as a source', guard.uncounted, bguard?.uncounted,
                    <Chips label="Not counted" mono values={asList(guard.uncounted)} onChange={(next) => putG('uncounted', next.length ? next : undefined)} />,
                    asList(guard.uncounted).join(', ') || 'None')}
                  {guard && row('min_hypotheses', 'Minimum hypotheses', 'Explanations it must test', guard.min_hypotheses, bguard?.min_hypotheses,
                    <input className="vg-side-input vg-ab-w-xs" aria-label="Minimum hypotheses" type="number" min={1} value={asText(guard.min_hypotheses)} placeholder="Not set" onChange={(e) => putG('min_hypotheses', numOrNone(e.target.value))} />)}
                  {row('record', 'Hypothesis record', 'Tested explanations kept with the verdict', doc.record, bdoc.record,
                    <select className="vg-side-input vg-ab-w-sm" aria-label="Hypothesis record" value={asText(doc.record)} onChange={(e) => set('record', e.target.value || undefined)}>
                      <option value="">Not set (available)</option>
                      {RECORD_MODES.map((m) => <option key={m} value={m}>{words(m)}</option>)}
                      {doc.record != null && !RECORD_MODES.includes(asText(doc.record) as typeof RECORD_MODES[number]) && <option value={asText(doc.record)}>{asText(doc.record)}</option>}
                    </select>,
                    doc.record == null ? 'Not set (available)' : words(doc.record))}
                  {guard && row('guarded', 'Verdicts it double-checks', 'Sent to the reviewer agent first', guard.guarded, bguard?.guarded, verdicts.length ? (
                    <span className="vg-ab-chips" role="group" aria-label="Verdicts it double-checks">
                      {[...new Set([...verdicts, ...asList(guard.guarded)])].map((v) => {
                        const on = asList(guard.guarded).includes(v)
                        return <button key={v} type="button" className="vg-ab-toggle" aria-pressed={on} onClick={() => putG('guarded', on ? asList(guard.guarded).filter((x) => x !== v) : [...asList(guard.guarded), v])}>{words(v)}</button>
                      })}
                    </span>
                  ) : <Chips label="Verdicts it double-checks" mono values={asList(guard.guarded)} onChange={(next) => putG('guarded', next)} />,
                  asList(guard.guarded).map(words).join(', ') || 'None')}
                  {guard && row('fallback', 'If the bar isn’t met', null, guard.fallback, bguard?.fallback, (
                    <select className="vg-side-input vg-ab-w-sm" aria-label="If the bar isn’t met" value={asText(guard.fallback)} onChange={(e) => putG('fallback', e.target.value)}>
                      {[...new Set([...fallbacks, asText(guard.fallback)])].filter(Boolean).map((v) => <option key={v} value={v}>{words(v)}</option>)}
                    </select>
                  ))}
                  {guard && row('reviewer_prompt', 'Reviewer instructions', 'What the reviewer agent checks', guard.reviewer_prompt, bguard?.reviewer_prompt,
                    <Folded id="vg-b-reviewer" value={asText(guard.reviewer_prompt)} readOnly={false} onChange={(v) => putG('reviewer_prompt', v)} />,
                    <Folded id="vg-b-reviewer" value={asText(guard.reviewer_prompt)} readOnly onChange={() => {}} />)}
                  {guard && row('field', 'Field it checks', 'The conclusion field the reviewer reads', guard.field, bguard?.field,
                    <input className="vg-side-input vg-ab-w-sm mono" aria-label="Field it checks" value={asText(guard.field)} autoComplete="off" onChange={(e) => putG('field', e.target.value)} />,
                    <span className="mono">{asText(guard.field) || 'Not set'}</span>)}
                  {row('conclusion', 'Verdict', 'How the agent ends', doc.conclusion, bdoc.conclusion, (
                    <span className="flex flex-col gap-0.5">
                      <span>
                        {asMap(doc.conclusion) ? 'Structured' : doc.conclusion === undefined ? 'Not set' : words(doc.conclusion)} ·{' '}
                        <button type="button" className="vg-side-link" onClick={() => setSide('yaml')}>{readOnly ? 'See the YAML' : 'Edit in YAML'}</button>
                      </span>
                      {prose.map((x) => <span key={x} className="vg-side-hint">{x}</span>)}
                    </span>
                  ), null)}
                </tbody>
              </table>
            </div>
            {readOnly && <span className="vg-side-hint vg-ab-pad-x vg-ab-pad-b">{RO_LINE}</span>}
          </div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <span className="vg-side-hint">{canClose(doc) ? 'Can close a case: its conclusion can give a verdict the reviewer double-checks, where autonomy lets it.' : 'Can’t close a case: its conclusion can give no verdict the reviewer double-checks.'}</span>
            {!guard && !readOnly && <button type="button" className="vg-side-btn small line" onClick={() => set('guard', GUARD)}>Add a reviewer</button>}
            {guard && !readOnly && <button type="button" className="vg-side-btn small line" onClick={() => set('guard', undefined)}>Remove the reviewer</button>}
          </div>
          {!guard && <span className="vg-side-hint">No reviewer: nothing is double-checked.</span>}
        </>
      )
    }
    return lastStep()
  }

  const saveLabel = busy ? 'Saving…' : isCreate ? 'Save agent' : `Save · ${tier}`
  const saveLine = isCreate
    ? `Saves v1 at assist${base.id ? `, recording ${base.id} as its base` : ''}. The route is saved off.`
    : text === opened ? (routeDirty ? 'Saves the route; the file is unchanged.' : 'Nothing has changed.') : `Saves ${version != null ? `v${version + 1}` : 'a new version'}.`
  const canSave = !readOnly && !busy && check !== 'unavailable' && read.error === null && (isCreate || text !== opened || routeDirty)
  // what a save left to say: a refusal, a stale edit, a route that didn't save
  const saveTrouble = (
    <>
      {error && <div className="vg-side-err" role="alert">{error}{step !== LAST && <> <button type="button" className="vg-side-link" onClick={() => go(LAST)}>See step 6</button></>}</div>}
      {stale && (
        <div className="vg-ab-banner bad" role="alert">
          <Icon name="alert" size={14} />
          <span className="grow">Refused: {stale}</span>
          <button type="button" className="vg-side-btn small line" onClick={reload}><Icon name="refresh" size={12} /> Reload</button>
        </div>
      )}
      {routeErr && (
        <div className="vg-ab-banner bad" role="alert">
          <span className="grow">The agent is saved; its route is not: {routeErr}</span>
          {!routeRefused && <button type="button" className="vg-side-btn small line" disabled={busy} onClick={retryRoute}>{busy ? 'Saving…' : 'Save the route again'}</button>}
        </div>
      )}
      {check === 'unavailable' && <div className="vg-side-err" role="alert">Couldn’t check: the agent service did not answer. Saving waits until the check can run; try again.</div>}
    </>
  )

  const lastStep = () => {
    if (saveNotes && openId) return (
      <div className="flex flex-col gap-4" aria-label="Saved">
        <span className="vg-ab-saved-ico"><Icon name="check" size={18} /></span>
        <h3 className="vg-ab-h2">Saved <span className="mono">{openId}</span>{version != null && ` v${version}`}</h3>
        <div className="vg-ab-card vg-ab-scroll">
          <table className="vg-ab-table">
            <thead><tr><th>When</th><th>Who</th><th>From</th><th>Change</th></tr></thead>
            <tbody>
              <tr>
                <td className="mono nowrap">{saved.at ? when(saved.at) : '—'}</td>
                <td>{saved.by ?? 'not recorded'}</td>
                <td><span className="vg-ab-pill">{saved.via ? VIA_LABEL[saved.via] ?? saved.via : 'unknown'}</span></td>
                <td className="wrap">
                  {version === 1 ? 'created' : 'saved'}{version != null && ` v${version}`} · {tier === 'tier unknown' ? tier : `tier ${tier}`} · route {route ? (route.on ? 'on' : 'off') : 'none'} ·{' '}
                  <button type="button" className="vg-side-link" onClick={() => setSide('yaml')}>see the file</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div className="vg-ab-cards3">
          <div className="vg-ab-card vg-ab-pad">
            <span className="vg-ab-card-title">Manual</span>
            <span className="vg-side-hint">{route?.command ? <><span className="mono">/{route.command}</span> on a finding or case. </> : 'With no slash command, it runs from the agents list. '}It runs as the person who started it, with their access.</span>
          </div>
          <div className="vg-ab-card vg-ab-pad">
            <span className="vg-ab-card-title">Route</span>
            <span className="vg-side-hint">{route?.on ? 'On.' : 'Saved off.'} Turning it on is done on the agent’s Route step; that needs raise autonomy and is refused while autonomy is stopped.</span>
            <button type="button" className="vg-side-btn small line self-start" onClick={() => go(1)}>Open the Route step</button>
          </div>
          <div className="vg-ab-card vg-ab-pad">
            <span className="vg-ab-card-title">API · MCP</span>
            <span className="vg-side-hint">Tokens, service accounts and MCP can read the file, check, try, save, preview, narrow a route and turn it off. They can never turn a route on.</span>
          </div>
        </div>
        {saveNotes.length > 0 && <div className="vg-ab-card vg-ab-pad"><span className="vg-ab-card-title">The save noted</span>{saveNotes.map((x) => <span key={x} className="vg-side-note">{x}</span>)}</div>}
        {saveTrouble}
      </div>
    )
    const c = check && check !== 'unavailable' ? check : null
    const badge = !c ? null : c.refusals.length ? { text: 'refused', cls: 'bad' } : c.notes.length ? { text: 'passes with notes', cls: 'warn' } : { text: 'passes', cls: 'ok' }
    return (
      <>
        {rolledBack && rolledBack.text === text && (
          <div className="vg-ab-banner" aria-label="Roll back">
            <Icon name="refresh" size={14} />
            <span>
              Rolling back to v{rolledBack.n}.{' '}
              {text === opened
                ? `v${rolledBack.n}’s file is the current file, so there is nothing to save.`
                : `Saving makes a new version with v${rolledBack.n}’s file, checked as any save is. The agent’s route is not versioned, so it stays as it is.`}
            </span>
          </div>
        )}
        <div className="vg-ab-checktry">
          <div className="vg-ab-card" aria-label="Check">
            <div className="vg-ab-card-head vg-ab-pad-x">
              <span className="vg-ab-card-title">Check {badge && <span className={`vg-ab-pill ${badge.cls}`}>{badge.text}</span>}</span>
              {!readOnly && <button type="button" className="vg-side-btn small line" disabled={checking || !checkable} onClick={() => runCheck(text)}>{checking ? 'Checking…' : 'Run again'}</button>}
            </div>
            {readOnly && <span className="vg-side-hint vg-ab-pad-x vg-ab-pad-b">Checking an agent needs a role that can edit workflows and agents.</span>}
            {!readOnly && !c && <span className="vg-side-hint vg-ab-pad-x vg-ab-pad-b">{checking ? 'Checking…' : check === 'unavailable' ? 'The check can’t run.' : 'Not checked yet.'}</span>}
            {c && (
              <ul className="vg-ab-checks">
                {c.refusals.map((x) => <li key={`r${x}`} className="bad"><Icon name="alert" size={14} /><span>{x}<small>refused</small></span></li>)}
                {c.notes.map((x) => <li key={`n${x}`}><Icon name={/permission/.test(x) ? 'lock' : /tier/.test(x) ? 'shield' : 'info'} size={14} /><span>{x}<small>note</small></span></li>)}
                {!c.refusals.length && !c.notes.length && <li className="ok"><Icon name="check" size={14} /><span>The check refuses nothing.</span></li>}
              </ul>
            )}
          </div>
          <TryCompare
            manifest={text}
            agentId={id || 'this agent'}
            blocked={canTry ? null : 'Trying an agent needs a role that can edit workflows and agents and start agent runs.'}
            onTried={setLastTry}
          />
        </div>
        {!readOnly && (
          <div className="flex flex-col gap-2">
            <span className="flex items-center gap-3 flex-wrap">
              <button type="button" className="vg-side-btn primary" disabled={!canSave} title={check === 'unavailable' ? 'The check can’t run, so it can’t be saved' : undefined} onClick={save}>{saveLabel}</button>
              <span className="vg-side-hint">{saveLine}</span>
            </span>
            {routeDirty && <RoutePermission saved={route} />}
            {saveTrouble}
          </div>
        )}
        {/* a save refused mid-session: the refusal stays said, with what was typed still in the steps and the YAML */}
        {readOnly && saveTrouble}
      </>
    )
  }

  // ---- the agent card
  const rules = rulesOf(routeDraft, route)
  const list = (v: string[]) => (v.length ? v.join(', ') : 'any')
  // a code value as it reads in the file, without its underscores
  const code = (v: unknown) => (Array.isArray(v) ? asList(v) : [asText(v)]).map((x) => x.replace(/_/g, ' ')).join(', ') || 'none'
  const groups: CardGroup[] = [
    { title: 'Base', step: 0, rows: [
      { label: 'copy_of', value: base.id ?? 'none' },
      { label: 'name', value: asText(doc.name) || 'Not set', mark: base.doc ? [doc.name, bdoc.name] : undefined },
      { label: 'command', value: command ? `/${command}` : 'none' },
    ] },
    { title: 'Route', step: 1, rows: [
      { label: 'source', value: list(rules.sources) },
      { label: 'technique', value: rules.techniques.length ? `${rules.techniques.join(', ')} (+subs)` : 'any' },
      { label: 'severity', value: list(rules.severities) },
      { label: 'title_contains', value: rules.title_words.length ? plural(rules.title_words.length, 'phrase') : 'any' },
      { label: 'take_critical', value: route?.take_critical ? 'on' : 'off' },
    ] },
    { title: 'Steps · skills', step: 2, rows: [
      { label: 'instructions', value: plural(paragraphs(sys).length, 'paragraph'), mark: base.doc ? [doc.system, bdoc.system] : undefined },
      { label: 'skills', value: `${chosenSkills.length} named`, mark: base.doc ? [doc.skills, bdoc.skills] : undefined },
    ] },
    { title: 'Tools', step: 3, rows: [
      { label: 'tools', value: `${needs.length} granted`, mark: base.doc ? [doc.needs, bdoc.needs] : undefined },
      { label: 'required', value: `${needs.filter((x) => !optional.includes(x)).length} of ${needs.length}`, mark: base.doc ? [doc.optional, bdoc.optional] : undefined },
    ] },
    { title: 'Harmless bar', step: 4, rows: guard ? [
      { label: 'minimum sources', value: shown(guard.min_sources), mark: base.doc ? [guard.min_sources, bguard?.min_sources] : undefined },
      { label: 'if not met', value: code(guard.fallback), mark: base.doc ? [guard.fallback, bguard?.fallback] : undefined },
      { label: 'double-checks', value: code(guard.guarded), mark: base.doc ? [guard.guarded, bguard?.guarded] : undefined },
      { label: 'verdict', value: asMap(doc.conclusion) ? 'structured' : 'prose', mark: base.doc ? [doc.conclusion, bdoc.conclusion] : undefined },
    ] : [{ label: 'reviewer', value: 'none', mark: base.doc ? [doc.guard, bdoc.guard] : undefined }] },
    { title: 'Lifecycle', step: LAST, rows: [
      { label: 'tier', value: tier },
      { label: 'route', value: route ? (route.on ? 'on' : 'off') : route === null ? 'not saved' : '…' },
      { label: 'last try', value: lastTry ?? 'none' },
      { label: 'saved', value: version != null ? `v${version} · ${saved.via ? VIA_LABEL[saved.via] ?? saved.via : 'unknown'}` : 'no' },
    ] },
    ...(others.length ? [{
      title: 'Other settings',
      step: null,
      action: <button type="button" className="vg-side-link" onClick={() => setSide('yaml')}>Edit in YAML</button>,
      rows: others.map((k) => ({ label: k, value: brief(doc[k]), mark: base.doc ? [doc[k], bdoc[k]] as [unknown, unknown] : undefined })),
    }] : []),
  ]
  const cardLine = [`base ${base.id ?? 'none'}`, command ? `/${command}` : null, isCreate ? 'draft' : version != null ? `v${version}` : null, isCreate ? null : tier].filter(Boolean).join(' · ')

  const title = isCreate ? 'New custom agent' : openId!
  const state = isCreate ? 'Draft · unsaved' : saveNotes && !dirty ? `Saved · v${version ?? '?'} · ${tier}` : 'Edits save as a new version'
  const showFootSave = !isCreate && !readOnly && dirty && step !== LAST

  return (
    <div className="vg-ab" aria-label={isCreate ? 'New custom agent' : `Agent ${openId}`}>
      <div className="vg-ab-head">
        <div className="flex flex-col gap-1 min-w-0">
          <nav className="vg-ab-crumbs" aria-label="Breadcrumb">
            <button type="button" className="vg-side-link" onClick={close}>Agents</button>
            <span aria-hidden="true">›</span>
            <span className={isCreate ? '' : 'mono'}>{isCreate ? 'New custom agent' : openId}</span>
          </nav>
          <span className="flex items-baseline gap-2 flex-wrap min-w-0">
            {/* inline weight: the shell's unlayered h1 rule would beat a utility class */}
            <h1 className={`vg-ab-h1${isCreate ? '' : ' mono'}`} style={{ fontWeight: 700 }}>{title}</h1>
            {!isCreate && (
              <span className="vg-side-hint">
                {version != null && <><span className="mono">v{version}</span> · </>}
                {saved.by ? <>last saved by {saved.by}{saved.via ? ` from ${VIA_LABEL[saved.via] ?? saved.via}` : ''}</> : version != null ? 'saver not recorded' : ''}
              </span>
            )}
          </span>
        </div>
        <span className="vg-ab-head-right">
          <span className="vg-side-hint">{readOnly ? 'Read only' : state}</span>
          {onAsk && (
            <button type="button" className="vg-side-btn small line" disabled={dirty} title={dirty ? 'Save or discard your changes first' : 'Start a conversation that runs under this agent'} onClick={onAsk}>
              <Icon name="sparkle" size={13} /> Ask Vigil
            </button>
          )}
          <button type="button" className="vg-side-btn small line" onClick={close}>Close</button>
        </span>
      </div>
      {importing && isCreate && start.imported && (
        <div className="vg-ab-banner" role="note">
          <Icon name="upload" size={14} />
          <span>Imported <span className="mono">{start.imported.name}</span>. Review the YAML and check results before saving it as a new agent.</span>
        </div>
      )}
      {readOnly && <div className="vg-ab-banner"><Icon name="lock" size={14} /><span>Read only: changing this agent needs a role that can edit workflows and agents.{dirty ? ' Your unsaved changes are still shown here and in the YAML.' : ''}</span></div>}

      <ol className="vg-ab-stepper" aria-label="Steps">
        {STEPS.map((label, n) => {
          const done = visited.has(n)
          return (
            <li key={label} className={`${done ? 'done' : ''}${n === step ? ' open' : ''}`}>
              <button type="button" aria-current={n === step ? 'step' : undefined} aria-label={`${n + 1}. ${label}${done ? ', done' : ''}`} onClick={() => go(n)}>
                <span className="vg-ab-num">{done && n !== step ? <Icon name="check" size={12} /> : n + 1}</span>
                <span className="vg-ab-step-label">{label}</span>
              </button>
              {n < LAST && <span className="vg-ab-line" aria-hidden="true" />}
            </li>
          )
        })}
      </ol>

      {phase === 'loading' && <p className="vg-side-hint">Loading agent…</p>}
      {phase === 'error' && <div className="vg-side-err">Couldn’t load agent: {loadErr}</div>}
      {phase === 'ready' && (
        <div className="vg-ab-body">
          <div className="vg-ab-main">
            <section className="vg-ab-step" aria-label={STEPS[step]}>
              <h2 className="vg-ab-h2" style={{ fontWeight: 700 }}>{TITLES[step]}</h2>
              <p className="vg-ab-hint">{HINTS[step]}</p>
              {read.error !== null ? (
                <div className="vg-side-err">
                  The YAML does not read as fields ({read.error}).{' '}
                  <button type="button" className="vg-side-link" onClick={() => setSide('yaml')}>Fix it in YAML</button>
                </div>
              ) : (
                // read only, each step shows its values as words rather than controls
                <div className="vg-ab-fields">{stepBody(step)}</div>
              )}
            </section>
            <div className="vg-ab-foot">
              <button type="button" className="vg-side-btn line" onClick={() => (step === 0 ? close() : go(step - 1))}><Icon name="chevL" size={13} /> Back</button>
              <span className="grow" />
              <span className="vg-side-hint">Step {step + 1} of {STEPS.length}</span>
              {showFootSave && <button type="button" className="vg-side-btn line" disabled={!canSave} onClick={save}>{saveLabel}</button>}
              {step < LAST && <button type="button" className="vg-side-btn primary" onClick={() => go(step + 1)}>Next <Icon name="arrowR" size={13} /></button>}
            </div>
            {/* read only after a refused save, the refusal stays said on every step */}
            {(showFootSave || (readOnly && step !== LAST)) && saveTrouble}
          </div>
          <AgentCard
            id={id || (isCreate ? `${PREFIX}…` : openId!)}
            line={cardLine}
            side={side}
            onSide={setSide}
            hasVersions={hasVersions}
            groups={groups}
            openStep={step}
            yaml={(
              <div className="vg-side-field">
                <label htmlFor="vg-b-yaml" className="vg-side-label">Manifest (YAML)</label>
                {readOnly
                  ? <pre id="vg-b-yaml" className="vg-side-pre vg-ab-yaml">{text}</pre>
                  : <textarea id="vg-b-yaml" className="vg-side-input mono vg-ab-yaml" rows={28} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />}
              </div>
            )}
            versions={hasVersions && (
              <AgentVersions
                agentId={openId!}
                current={version}
                dirty={dirty}
                // the check runs as the last step opens, or now if it is open
                onRollBack={(n, file) => { setText(file); setRolledBack({ n, text: file }); if (step === LAST) runCheck(file); else go(LAST) }}
              />
            )}
          />
        </div>
      )}
      <ConfirmDialog
        open={leaving !== null}
        title="Discard changes?"
        body={`Your changes to ${openId ? openId.replace(PREFIX, '') : 'this agent'} are not saved.`}
        confirmLabel="Discard changes"
        onConfirm={() => { const proceed = leaving; setLeaving(null); proceed?.() }}
        onClose={() => setLeaving(null)}
      />
    </div>
  )
}
