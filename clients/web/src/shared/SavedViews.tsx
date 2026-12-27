import { useCallback, useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../contexts/AuthContext'
import { savedViewsApi } from '../services/api'
import type { Schema } from '../services/apiTypes'
import { DRAWER_PARAM } from '../shell/drawerCase'
import { errorText } from './errorText'
import { ConfirmDialog, Field, Popup, Select, TextInput, useOverlayFocus } from './ui'
import { Icon } from './icons'

type View = Schema<'SavedViewOut'>
type Screen = View['screen']

// the open case, its tab and run, and the drawer are not part of the list
const NOT_THE_LIST = ['case', 'tab', 'run', DRAWER_PARAM]
const PRIVATE = ''

/** The list's own query: the URL's, less the params that open a case. */
function listQuery(search: string): string {
  const params = new URLSearchParams(search)
  for (const key of NOT_THE_LIST) params.delete(key)
  return params.toString()
}

// order-blind, so a view matches the list however its params were written
const sameList = (a: string, b: string) => {
  const norm = (q: string) => [...new URLSearchParams(q)].map(([k, v]) => `${k}=${v}`).sort().join('&')
  return norm(a) === norm(b)
}

/** Mine first, then each team's views, by team name. */
function groups(views: View[]): { label: string; views: View[] }[] {
  const byTeam = new Map<string, { label: string; views: View[] }>()
  const mine = views.filter((v) => !v.team_id)
  for (const v of views) {
    if (!v.team_id) continue
    const label = `${v.team_name ?? v.team_id}${v.team_archived ? ' (archived)' : ''}`
    const group = byTeam.get(v.team_id) ?? { label, views: [] }
    group.views.push(v)
    byTeam.set(v.team_id, group)
  }
  const teams = [...byTeam.values()].sort((a, b) => a.label.localeCompare(b.label))
  return [...(mine.length ? [{ label: 'Mine', views: mine }] : []), ...teams]
}

/**
 * The Views control of a list's filter row: open a saved view, save the list as one
 * (private or on one of my teams), rename, reshare or delete one. Opening a view
 * navigates to its query; the screen reads its filters from the URL as always.
 */
export function SavedViews({ screen }: { screen: Screen }) {
  const navigate = useNavigate()
  const { pathname, search } = useLocation()
  // A hidden-identity reader (a wall display) opens views; saving, renaming and deleting are refused them.
  const canWrite = useAuth().can('post /api/saved-views')
  const [data, setData] = useState<Schema<'SavedViewList'> | null>(null)
  const [open, setOpen] = useState(false)
  // the dialog: a new view of the current list, or an existing one being edited
  const [editing, setEditing] = useState<View | 'new' | null>(null)
  const [deleting, setDeleting] = useState<View | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const ref = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)

  const load = useCallback(() => {
    savedViewsApi.list(screen).then((r) => setData(r.data), () => setData((d) => d ?? { views: [], teams: [] }))
  }, [screen])
  useEffect(load, [load])

  useOverlayFocus({
    open,
    onClose: () => setOpen(false),
    returnFocusRef: triggerRef,
    restoreFocus: 'escape',
    containsTarget: (t) => Boolean(ref.current?.contains(t) || (t as Element).closest?.('.field-menu')),
    label: 'saved-views',
  })

  const query = listQuery(search)
  const views = data?.views ?? []
  const current = views.find((v) => sameList(v.query, query))
  const pick = (v: View) => {
    setOpen(false)
    navigate({ pathname, search: v.query ? `?${v.query}` : '' })
  }
  const startEdit = (v: View | 'new') => {
    setOpen(false)
    triggerRef.current?.focus({ preventScroll: true })
    setErr('')
    setEditing(v)
  }

  const remove = async () => {
    if (!deleting) return
    setBusy(true)
    try {
      await savedViewsApi.remove(deleting.id)
      setDeleting(null)
      load()
    } catch (e) {
      setErr(errorText(e, 'Couldn’t delete the view'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div
      className="drop saved-views"
      ref={ref}
      onBlur={(e) => {
        const next = e.relatedTarget as Element | null
        if (open && next && !ref.current?.contains(next) && !next.closest?.('.field-menu')) setOpen(false)
      }}
    >
      <button
        ref={triggerRef}
        type="button"
        className={`field-select toolbar${current ? ' set' : ''}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <span>
          {current ? (
            <>
              <span className="field-name">View:</span> {current.name}
            </>
          ) : (
            'Views'
          )}
        </span>
        <span className="dd"><Icon name="chevD" size={13} /></span>
      </button>
      {open && (
        <div className="filter-pop saved-views-pop" role="dialog" aria-label="Saved views">
          <div className="filter-pop-head">
            <span className="filter-pop-title">Saved views</span>
            {canWrite && (
              <button type="button" className="filter-clear-all" onClick={() => startEdit('new')}>
                Save view…
              </button>
            )}
          </div>
          {views.length === 0 && <p className="saved-views-empty">{canWrite ? 'No saved views yet. Set the filters, then save the list as a view.' : 'No saved views.'}</p>}
          {groups(views).map((g) => (
            <div key={g.label} className="filter-grp" role="group" aria-label={g.label}>
              <span className="filter-grp-label">{g.label}</span>
              <ul className="saved-views-list">
                {g.views.map((v) => (
                  <li key={v.id} className={v === current ? 'on' : undefined}>
                    <button type="button" className="saved-views-name" onClick={() => pick(v)} aria-current={v === current || undefined}>
                      {v.name}
                    </button>
                    {canWrite && (
                      <>
                        <button type="button" className="btn ghost icon" title="Rename" aria-label={`Rename ${v.name}`} onClick={() => startEdit(v)}>
                          <Icon name="edit" size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn ghost icon"
                          title="Delete"
                          aria-label={`Delete ${v.name}`}
                          onClick={() => {
                            setOpen(false)
                            triggerRef.current?.focus({ preventScroll: true })
                            setErr('')
                            setDeleting(v)
                          }}
                        >
                          <Icon name="trash" size={13} />
                        </button>
                      </>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      )}
      {editing && (
        <ViewDialog
          key={editing === 'new' ? 'new' : editing.id}
          view={editing === 'new' ? null : editing}
          teams={data?.teams ?? []}
          onClose={() => setEditing(null)}
          onSave={async (name, teamId) => {
            if (editing === 'new') {
              await savedViewsApi.create({ screen, name, query, team_id: teamId || null })
            } else {
              await savedViewsApi.change(editing.id, editing.mine ? { name, team_id: teamId || null } : { name })
            }
            setEditing(null)
            load()
          }}
        />
      )}
      <ConfirmDialog
        open={deleting !== null}
        title="Delete view"
        body={
          <>
            Delete <b>{deleting?.name}</b>
            {deleting?.team_id ? ` for everyone on ${deleting.team_name ?? 'its team'}` : ''}? The cases and alerts it lists are not touched.
            {err && <div className="mt-2" style={{ color: 'var(--crit)' }}>{err}</div>}
          </>
        }
        confirmLabel="Delete"
        busy={busy}
        onConfirm={() => void remove()}
        onClose={() => setDeleting(null)}
      />
    </div>
  )
}

/** Save the list as a view, or rename one; the owner also picks Private or one of their live teams. */
function ViewDialog({
  view,
  teams,
  onClose,
  onSave,
}: {
  view: View | null
  teams: Schema<'ShareTeam'>[]
  onClose: () => void
  onSave: (name: string, teamId: string) => Promise<void>
}) {
  const [name, setName] = useState(view?.name ?? '')
  const [team, setTeam] = useState(view?.team_id ?? PRIVATE)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const owner = !view || view.mine
  // a view on an archived team (or one its owner left) keeps it; the picker offers only live teams
  const options = [
    { value: PRIVATE, label: 'Private: only me' },
    ...teams.map((t) => ({ value: t.id, label: t.name })),
    ...(view?.team_id && !teams.some((t) => t.id === view.team_id)
      ? [{ value: view.team_id, label: `${view.team_name ?? view.team_id}${view.team_archived ? ' (archived)' : ''}` }]
      : []),
  ]

  const submit = async () => {
    if (!name.trim() || busy) return
    setBusy(true)
    setErr('')
    try {
      await onSave(name.trim(), team)
    } catch (e) {
      setErr(errorText(e, 'Couldn’t save the view'))
      setBusy(false)
    }
  }

  return (
    <Popup open onClose={onClose} title={view ? 'Rename view' : 'Save view'} width={440}>
      <form
        className="flex flex-col gap-3.5"
        onSubmit={(e) => {
          e.preventDefault()
          void submit()
        }}
      >
        {!view && <p className="text-[13px] text-tx-2 leading-[1.5] m-0">Saves the list as it is filtered now, under a name.</p>}
        <Field label="Name">
          <TextInput autoFocus maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        {owner ? (
          <Field label="Who sees it" hint="Everyone on a team sees its views, and can rename or delete them.">
            <Select label="Who sees it" value={team} options={options} onSelect={setTeam} searchable={options.length > 8} />
          </Field>
        ) : (
          <p className="text-[12px] text-tx-2 leading-[1.45] m-0">Shared with {view?.team_name ?? 'a team'}. Only its owner can change who sees it.</p>
        )}
        {err && <div className="text-[13px]" style={{ color: 'var(--crit)' }}>{err}</div>}
        <div className="flex justify-end gap-2.5">
          <button type="button" className="btn ghost" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn primary" disabled={busy || !name.trim()}>
            {busy ? 'Saving…' : view ? 'Save' : 'Save view'}
          </button>
        </div>
      </form>
    </Popup>
  )
}
