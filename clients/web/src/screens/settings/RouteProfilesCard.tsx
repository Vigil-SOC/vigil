/* Settings · AI models · Request shapes (#6334): how Vigil words its requests to each route the site
   serves. Three layers: what the admin sets here (site), what Vigil ships, the default. An upgrade
   never writes the site layer. The agent's learned step-downs show with their evidence, and can be
   promoted into the site layer or cleared. */
import { useCallback, useEffect, useRef, useState } from 'react'
import { aiConfigApi, type RouteProfiles } from '../../services/api'
import { Icon } from '../../shared/icons'
import { UtcTime } from '../../shared/UtcTime'
import { ConfirmDialog, EmptyState, Select, SettingsCard } from '../../shared/ui'
import { useAuth, type RouteKey } from '../../contexts/AuthContext'
import { AccessNote, CHANGES_PLATFORM, readFailure, useWriteFailure } from './access'
import { COMPONENT_LABELS } from '../../config/aiComponents'
import type { SectionProps } from './types'
import './aiModels.css'

type Route = RouteProfiles['routes'][number]
type Shape = Route['profile'][number]
type Learned = Route['learned'][number]

// Where each kind applies, so an admin knows whether a site entry of it changes triage or condensing.
// The profile's cache marker is not the catalogue's "Prompt caching" chip.
const AGENT_ONLY = 'Applied by the investigation agent only; it does not change triage or condensing.'
const KIND: Record<string, { label: string; applies: string }> = {
  structured_answer: { label: 'Structured answer', applies: AGENT_ONLY },
  forced_tool: { label: 'Forcing one tool', applies: AGENT_ONLY },
  answer_tools: { label: 'Tools on an answer', applies: AGENT_ONLY },
  output_cap: { label: 'Output-cap field', applies: AGENT_ONLY },
  effort: {
    label: 'Effort placement',
    applies: 'Both place it: the agent for investigations, and Python for triage, condensing, the daemon’s tool loop and workflows.',
  },
  cache_marker: {
    label: 'Request cache marker',
    applies: `Marks the system prompt and the conversation so far for caching. Not the catalogue’s “Prompt caching” chip, which says what a model supports. ${AGENT_ONLY}`,
  },
  thinking_flag: {
    label: 'Thinking flag',
    applies: 'Python’s calls only (triage, condensing, the daemon’s tool loop and workflows), not investigations.',
  },
}

const LAYER: Record<string, string> = { site: 'Your setting', shipped: 'Shipped by Vigil', default: 'Default' }

const show = (v: unknown): string => (v === true ? 'on' : v === false ? 'off' : String(v))

const detailOf = (e: unknown, fallback: string): string => {
  const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof d === 'string' && d ? d : fallback
}

const WRITES: RouteKey[] = [
  'put /api/ai/route-profiles/entries',
  'delete /api/ai/route-profiles/entries',
  'post /api/ai/route-profiles/learned/promote',
  'delete /api/ai/route-profiles/learned',
  'put /api/ai/route-profiles',
]

type Ask = { title: string; body: string; label: string; run: () => Promise<unknown>; done: string }

export default function RouteProfilesCard({ notify }: SectionProps) {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  // Every change here (set, discard, promote, clear, replace) needs the same access; offered only when each route allows it.
  const canEdit = WRITES.every(can)
  const [data, setData] = useState<RouteProfiles | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [refused, setRefused] = useState(false)
  const [every, setEvery] = useState(false)
  const [ask, setAsk] = useState<Ask | null>(null)
  const [busy, setBusy] = useState(false)
  // The card starts closed; its content mounts on first open and then only hides, so drafts survive.
  const [open, setOpen] = useState(false)
  const [visited, setVisited] = useState(false)

  const load = useCallback(async () => {
    try {
      setData((await aiConfigApi.getRouteProfiles(every)).data)
      setFailed(null)
      setRefused(false)
    } catch (e) {
      const { text, refused } = readFailure(e, 'Request shapes are not shown: your role can’t read them.', () => detailOf(e, 'Could not load the request shapes.'))
      setFailed(text)
      setRefused(refused)
    }
  }, [every])
  useEffect(() => { void load() }, [load])

  // One action, one call; a refusal's reason is the server's.
  const act = async (call: () => Promise<unknown>, done: string) => {
    setBusy(true)
    try {
      await call()
      notify('ok', done)
      await load()
    } catch (e) {
      // a missing permission re-reads the person, so the controls go; a typed site layer stays in its box
      notify('err', writeFailure(e, 'Your role can no longer change request shapes. The change was not saved.', () => detailOf(e, 'The change was not saved.')).text)
    } finally {
      setBusy(false)
    }
  }

  const confirm = async () => {
    if (!ask) return
    await act(ask.run, ask.done)
    setAsk(null)
  }

  return (
    <SettingsCard
      wide
      id="route-profiles"
      title="Request shapes by route"
      desc="How Vigil words its requests to each route this site serves. What you set here wins over what Vigil ships, and an upgrade never changes it."
      actions={
        <button
          type="button"
          className="btn ghost"
          aria-expanded={open}
          aria-controls="route-profiles-content"
          onClick={() => { setVisited(true); setOpen(!open) }}
        >
          <Icon name={open ? 'chevD' : 'chevR'} /> {open ? 'Hide' : 'Show'}
        </button>
      }
    >
      {failed && refused && <p className="text-sm text-tx-3">{failed}</p>}
      {failed && !refused && <EmptyState error compact icon="alert" title="Couldn’t load the request shapes" body={failed} />}
      {!data && !failed && <EmptyState loading compact icon="sparkle" title="Loading request shapes…" />}
      {data && (
        <div className="rp">
          {data.site_error && (
            <div className="aim-banner" role="alert">
              <Icon name="alert" size={17} />
              <span>
                Your site layer can’t be used, so every route runs on the shipped profile. {data.site_error}
              </span>
            </div>
          )}
          {data.learned_error && (
            <div className="aim-banner" role="alert">
              <Icon name="alert" size={17} />
              <span>{data.learned_error}</span>
            </div>
          )}

          {/* The banners above stay visible while the card is closed: they say the site layer is ignored. */}
          {visited && (
            <div id="route-profiles-content" className="rp" hidden={!open}>
              {data.routes.length === 0 && (
                <p className="aim-replay-line">No served route has an entry, a learned step-down or an assigned agent yet.</p>
              )}
              {data.routes.map((r) => (
                <RouteBlock key={r.route} route={r} data={data} canEdit={canEdit} busy={busy} act={act} ask={setAsk} />
              ))}
              <div className="rp-more">
                <button className="btn ghost" onClick={() => setEvery((v) => !v)}>
                  <Icon name={every ? 'chevD' : 'chevR'} />
                  {every ? 'Show only routes in use or with an entry' : `Show all ${data.served_total} served routes`}
                </button>
              </div>

              <SiteEntries data={data} canEdit={canEdit} busy={busy} ask={setAsk} />
              <SiteText data={data} canEdit={canEdit} act={act} />
              {!canEdit && <AccessNote>{CHANGES_PLATFORM}</AccessNote>}
            </div>
          )}
        </div>
      )}
      <ConfirmDialog
        open={ask !== null}
        title={ask?.title}
        body={ask?.body}
        confirmLabel={ask?.label}
        danger={false}
        busy={busy}
        onConfirm={() => void confirm()}
        onClose={() => setAsk(null)}
      />
    </SettingsCard>
  )
}

type Common = {
  canEdit: boolean
  busy: boolean
  act: (call: () => Promise<unknown>, done: string) => Promise<void>
  ask: (a: Ask) => void
}

function RouteBlock({ route, data, canEdit, busy, act, ask }: Common & { route: Route; data: RouteProfiles }) {
  const { provider, model } = route
  return (
    // Native disclosure, closed by default; the summary keeps the step-down marker in view.
    <details className="rp-route">
      <summary className="rp-head">
        <Icon name="chevR" size={14} className="rp-chev" />
        <span className="rp-name">{route.route}</span>
        {route.components.map((c) => (
          <span key={c} className="aim-default-chip">{COMPONENT_LABELS[c]?.label ?? c}</span>
        ))}
        {route.on_step_down && <span className="rp-down">Running on a step-down</span>}
      </summary>
      <div className="table-wrap">
        <table className="tbl rp-table">
          <thead>
            <tr><th>Shape</th><th>Value</th><th>From</th><th><span className="sr-only">Action</span></th></tr>
          </thead>
          <tbody>
            {route.profile.map((s) => (
              <ShapeRow key={s.kind} shape={s} options={data.kinds[s.kind] ?? []} canEdit={canEdit && !busy}
                onSet={(value) => void act(() => aiConfigApi.setRouteProfile({ provider, model, kind: s.kind, value }), `${KIND[s.kind]?.label ?? s.kind} set for ${route.route}.`)}
                onDiscard={() => void act(() => aiConfigApi.discardRouteProfile(provider, model, s.kind), `Your ${KIND[s.kind]?.label.toLowerCase() ?? s.kind} setting is discarded.`)} />
            ))}
          </tbody>
        </table>
      </div>
      {route.learned.length > 0 && (
        <div className="table-wrap">
          <table className="tbl rp-table">
            <thead>
              <tr><th>Learned</th><th>Evidence</th><th>State</th><th><span className="sr-only">Actions</span></th></tr>
            </thead>
            <tbody>
              {route.learned.map((l) => (
                <LearnedRow key={l.kind} row={l} route={route} canEdit={canEdit && !busy} ask={ask} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </details>
  )
}

function Applies({ kind }: { kind: string }) {
  const k = KIND[kind]
  return (
    <>
      <div className="rp-kind">{k?.label ?? kind}</div>
      {k && <p className="rp-note">{k.applies}</p>}
    </>
  )
}

function ShapeRow({ shape, options, canEdit, onSet, onDiscard }: {
  shape: Shape; options: unknown[]; canEdit: boolean; onSet: (v: string | boolean) => void; onDiscard: () => void
}) {
  const choices = options.map((o) => ({ value: String(o), label: show(o) }))
  return (
    <tr>
      <td className="rp-what"><Applies kind={shape.kind} /></td>
      <td className="rp-value">
        {canEdit ? (
          <Select
            label={`${KIND[shape.kind]?.label ?? shape.kind} for this route`}
            value={String(shape.value)}
            options={choices}
            onSelect={(v) => {
              if (v !== String(shape.value)) onSet(options.find((o) => String(o) === v) as string | boolean)
            }}
          />
        ) : (
          <code>{show(shape.value)}</code>
        )}
      </td>
      <td className="rp-from">
        <div>{LAYER[shape.layer] ?? shape.layer}</div>
        {shape.claim && shape.layer !== 'default' && <p className="rp-note rp-claim">{shape.claim}</p>}
        {shape.shipped && (
          <p className="rp-note rp-differs">
            Vigil now ships <code>{show(shape.shipped.value)}</code>
            {shape.shipped.claim ? `: ${shape.shipped.claim}` : '.'}
          </p>
        )}
      </td>
      <td className="aim-nowrap">
        {canEdit && shape.layer === 'site' && (
          <button className="btn ghost" onClick={onDiscard}>Discard</button>
        )}
      </td>
    </tr>
  )
}

function LearnedRow({ row, route, canEdit, ask }: { row: Learned; route: Route; canEdit: boolean } & Pick<Common, 'ask'>) {
  const label = KIND[row.kind]?.label ?? row.kind
  const bits = `${route.route}, ${label.toLowerCase()}`
  return (
    <tr>
      <td className="rp-what">
        <div className="rp-kind">{label}</div>
        <div>stepped down to <code>{row.shape}</code></div>
      </td>
      <td className="rp-from">
        <p className="rp-note rp-full">
          Refused with status {row.status}, last seen by {row.worker}; seen {row.count} {row.count === 1 ? 'time' : 'times'}.
        </p>
        <p className="rp-note rp-full">
          First <UtcTime at={row.first_seen} /> · last <UtcTime at={row.last_seen} />
        </p>
      </td>
      <td className="aim-nowrap">{row.active ? 'Running on it' : 'Lapsed; tried above again'}</td>
      <td className="aim-nowrap">
        {canEdit && (
          <div className="rp-actions">
            <button className="btn" onClick={() => ask({
              title: 'Promote to your setting?',
              body: `${bits} will start on ${row.shape}, with no attempt above it. The learned entry is removed. Applies to the next run and Python’s next calls.`,
              label: 'Promote',
              run: () => aiConfigApi.promoteLearned(route.route, row.kind),
              done: `${label} promoted for ${route.route}.`,
            })}>Promote</button>
            <button className="btn ghost" onClick={() => ask({
              title: 'Clear what was learned?',
              body: `${bits} goes back to its declared shape. Workers read the change within a minute, not now.`,
              label: 'Clear',
              run: () => aiConfigApi.clearLearned(route.route, row.kind),
              done: `Cleared for ${route.route}. Workers read it within a minute.`,
            })}>Clear</button>
          </div>
        )}
      </td>
    </tr>
  )
}

function SiteEntries({ data, canEdit, busy, ask }: Pick<Common, 'canEdit' | 'busy' | 'ask'> & { data: RouteProfiles }) {
  if (data.site_entries.length === 0) {
    return <p className="aim-replay-line">You have set nothing: every route runs on the shipped profile.</p>
  }
  return (
    <section className="rp-route" aria-label="Your site entries">
      <div className="rp-head"><span className="rp-name">Your entries</span></div>
      <div className="table-wrap">
        <table className="tbl rp-table">
          <thead>
            <tr><th>Route or pattern</th><th>Shape</th><th>Value</th><th><span className="sr-only">Action</span></th></tr>
          </thead>
          <tbody>
            {data.site_entries.flatMap((e) =>
              e.shapes.map((s, i) => (
                <tr key={`${e.provider}/${e.model}/${s.kind}`}>
                  <td className="rp-what">
                    {i === 0 && (
                      <>
                        <div className="rp-name">{e.provider}/{e.model}</div>
                        {e.unmatched && (
                          <p className="rp-note rp-differs">Matches no route this site serves, so it is never applied.</p>
                        )}
                      </>
                    )}
                  </td>
                  <td className="rp-what"><div className="rp-kind">{KIND[s.kind]?.label ?? s.kind}</div></td>
                  <td className="rp-from">
                    <code>{show(s.value)}</code>
                    {s.claim && <p className="rp-note rp-claim">{s.claim}</p>}
                    {s.shipped && (
                      <p className="rp-note rp-differs">Vigil now ships <code>{show(s.shipped.value)}</code>.</p>
                    )}
                  </td>
                  <td className="aim-nowrap">
                    {canEdit && (
                      <button className="btn ghost" disabled={busy} onClick={() => ask({
                        title: 'Discard this entry?',
                        body: `${e.provider}/${e.model}: ${KIND[s.kind]?.label ?? s.kind} goes back to what Vigil ships, or the default.`,
                        label: 'Discard',
                        run: () => aiConfigApi.discardRouteProfile(e.provider, e.model, s.kind),
                        done: 'Entry discarded.',
                      })}>Discard</button>
                    )}
                  </td>
                </tr>
              )),
            )}
          </tbody>
        </table>
      </div>
    </section>
  )
}

/** The whole site layer as text, checked by the server as it is typed. */
function SiteText({ data, canEdit, act }: { data: RouteProfiles; canEdit: boolean; act: Common['act'] }) {
  const [open, setOpen] = useState(false)
  const [text, setText] = useState(data.site_text)
  const [reason, setReason] = useState<string | null>(null)
  const checked = useRef(0)
  const dirty = text !== data.site_text
  // The text follows the saved layer, unless the admin has edited it.
  const saved = useRef(data.site_text)
  useEffect(() => {
    setText((t) => (t === saved.current ? data.site_text : t))
    saved.current = data.site_text
  }, [data.site_text])

  useEffect(() => {
    if (!open || !dirty) { setReason(null); return }
    const turn = ++checked.current
    const timer = setTimeout(async () => {
      try {
        const res = (await aiConfigApi.validateRouteProfiles(text)).data
        if (turn === checked.current) setReason(res.ok ? null : res.error ?? 'Refused.')
      } catch (e) {
        if (turn === checked.current) setReason(detailOf(e, 'Could not check this.'))
      }
    }, 400)
    return () => clearTimeout(timer)
  }, [text, open, dirty])

  const refused = reason !== null
  return (
    <section className="rp-route" aria-label="Edit your entries as text">
      <div className="rp-head">
        <span className="rp-name">Edit as text</span>
        <button className="btn ghost" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
          <Icon name={open ? 'chevD' : 'chevR'} /> {open ? 'Hide' : 'Show'}
        </button>
      </div>
      {open && (
        <>
          <p className="rp-note">
            For support or an advanced admin: your whole site layer, in the format of Vigil’s shipped
            <code> route_profiles.yaml</code>. Normal use never needs it.
          </p>
          <textarea
            className="rp-text"
            aria-label="Site layer as text"
            spellCheck={false}
            readOnly={!canEdit}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
          {refused && <p className="rp-reason" role="alert">{reason}</p>}
          {canEdit && (
            <div className="rp-actions">
              <button
                className="btn primary"
                disabled={!dirty || refused}
                onClick={() => void act(() => aiConfigApi.replaceRouteProfiles(text), 'Site layer saved.')}
              >
                Save
              </button>
              <button className="btn ghost" disabled={!dirty} onClick={() => setText(data.site_text)}>Revert</button>
            </div>
          )}
        </>
      )}
    </section>
  )
}
