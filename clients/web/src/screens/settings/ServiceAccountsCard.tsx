import { useCallback, useEffect, useState } from 'react'
import { Icon } from '../../shared/icons'
import { EmptyState, Field, Popup, Select, SettingsCard, TextInput } from '../../shared/ui'
import api from '../../services/api'
import { stepUpDetailOf } from '../../services/stepUp'
import { useAuth } from '../../contexts/AuthContext'
import { ENTITIES_CLEAR } from '../../shell/landing'
import { refusalOf } from '../../shared/decisionOffer'
import AccountActDialog, { type AccountAct } from './AccountActDialog'
import RowMenu, { type RowItem } from './RowMenu'
import TokensCard from './TokensCard'
import type { Role, User } from './useSettings'
import type { SectionProps } from './types'
import { AUDIT_TO_MACHINE, ROLES_LEFT_OUT, readFailText, useFailText } from './refusals'

const NAME_RE = /^[a-z0-9][a-z0-9._-]{2,63}$/

const roleLabel = (r: Role) => (r.kind === 'legacy' ? `${r.name} (legacy)` : r.name)

const EMPTY = { name: '', purpose: '', role_id: '', accountable: '' }

/**
 * Token-only accounts for integrations: no password, no sign-in. Each answers to
 * an accountable person. Medic's is listed but managed by Medic. Deactivate,
 * reactivate or delete one here; change its role, or restore a deleted one, under Team & access.
 */
export default function ServiceAccountsCard({
  notify,
  stamp,
  onChanged,
}: SectionProps & { stamp: number; onChanged: () => void }) {
  const { hasPermission, can, refreshUser } = useAuth()
  const failText = useFailText()
  const may = {
    create: can('post /api/users/service-accounts'),
    reassign: can('put /api/users/service-accounts/{user_id}/accountable'),
    deactivate: can('post /api/users/{user_id}/deactivate'),
    reactivate: can('post /api/users/{user_id}/reactivate'),
    remove: can('delete /api/users/{user_id}'),
  }
  const [accounts, setAccounts] = useState<User[] | null>(null)
  const [people, setPeople] = useState<User[]>([])
  const [roles, setRoles] = useState<Role[]>([])
  const [known, setKnown] = useState<Set<string>>(new Set())
  const [act, setAct] = useState<{ user: User; act: AccountAct } | null>(null)
  const [failed, setFailed] = useState<{ text: string; refused: boolean } | null>(null)
  const [form, setForm] = useState(EMPTY)
  const [creating, setCreating] = useState(false)
  const [reassign, setReassign] = useState<User | null>(null)
  const [person, setPerson] = useState('')
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [tokensOf, setTokensOf] = useState<User | null>(null)

  const load = useCallback(() => {
    Promise.all([
      api.get('/users/', { params: { service_account: true, limit: 1000 } }),
      api.get('/users/', { params: { service_account: false, is_active: true, limit: 1000 } }),
      api.get('/users/roles/list'),
    ])
      .then(([a, p, r]) => {
        setAccounts(a.data.users)
        setPeople(p.data.users)
        setRoles(r.data.roles)
        setKnown(new Set(r.data.permissions ?? []))
        setFailed(null)
      })
      .catch((e) => {
        const refused = refusalOf(e) === 'permission'
        // shown only to a role that may read accounts: a refusal means the role changed
        if (refused) void refreshUser()
        setAccounts(null)
        setFailed({
          text: readFailText(e, 'Service accounts aren’t shown: your role can’t read accounts.', 'Couldn’t load service accounts'),
          refused,
        })
      })
  }, [refreshUser])
  // also reloads when an act here or in the accounts table changes an account
  useEffect(load, [load, stamp])

  const roleName = (id: string) => {
    const r = roles.find((x) => x.role_id === id)
    return r ? roleLabel(r) : id
  }
  // a role without entities.clear hides identities (#6993)
  const hidesIdentities = (roleId: string) => {
    const r = roles.find((x) => x.role_id === roleId)
    return !!r && !r.permissions[ENTITIES_CLEAR]
  }
  // the server refuses an act on an account whose role grants what the viewer lacks; don't offer it
  const covers = (roleId: string) => {
    const r = roles.find((x) => x.role_id === roleId)
    return !r || Object.keys(r.permissions).every((k) => !r.permissions[k] || !known.has(k) || hasPermission(k))
  }
  // the server gives a service account only a role the caller covers, and audit.read only with audit.forward
  const auditBlocked = (r: Role) => !!r.permissions['audit.read'] && !hasPermission('audit.forward')
  const assignable = roles.filter((r) => !r.reserved && covers(r.role_id) && !auditBlocked(r))
  const leftOutLine = [
    roles.some((r) => !r.reserved && !covers(r.role_id)) && ROLES_LEFT_OUT,
    roles.some((r) => !r.reserved && covers(r.role_id) && auditBlocked(r)) && AUDIT_TO_MACHINE,
  ]
    .filter(Boolean)
    .join(' ')
  const roleOptions = assignable.map((r) => ({ value: r.role_id, label: roleLabel(r) }))
  const personOptions = people.map((p) => ({
    value: p.user_id,
    label: p.full_name && p.full_name !== p.username ? `${p.full_name} (${p.username})` : p.username,
  }))

  const openCreate = () => {
    const viewer = assignable.find((r) => r.role_id === 'role-viewer') ?? assignable.find((r) => r.kind !== 'legacy')
    setForm({ ...EMPTY, role_id: viewer?.role_id ?? '' })
    setError('')
    setCreating(true)
  }

  const create = async () => {
    if (!NAME_RE.test(form.name)) return setError('A name is 3 to 64 lowercase letters, digits, dots, dashes or underscores.')
    if (!form.purpose.trim()) return setError('Say what it is for.')
    if (!form.role_id) return setError('Pick a role.')
    if (!form.accountable) return setError('Pick the person accountable for it.')
    setSaving(true)
    setError('')
    try {
      await api.post('/users/service-accounts', { ...form, purpose: form.purpose.trim() })
      notify('ok', `Created ${form.name}. Mint it a token to put it to work.`)
      setCreating(false)
      onChanged()
    } catch (e) {
      if (!stepUpDetailOf(e)) setError(failText(e, 'Could not create the service account'))
    } finally {
      setSaving(false)
    }
  }

  const doReassign = async () => {
    if (!reassign || !person) return
    setSaving(true)
    setError('')
    try {
      await api.put(`/users/service-accounts/${encodeURIComponent(reassign.user_id)}/accountable`, { accountable: person })
      notify('ok', `${reassign.username} is now the responsibility of the person you chose.`)
      setReassign(null)
      onChanged()
    } catch (e) {
      if (!stepUpDetailOf(e)) setError(failText(e, 'Could not reassign'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <SettingsCard
        wide
        id="service-accounts"
        title="Service accounts"
        desc="Accounts for integrations. They have no password and no sign-in: a token is how one acts, with what its role allows. Each answers to an accountable person."
        actions={
          <>
            <button className="btn ghost" onClick={load}>
              <Icon name="refresh" /> Refresh
            </button>
            {may.create && assignable.length > 0 && (
              <button className="btn primary" onClick={openCreate}>
                <Icon name="plus" /> Add service account
              </button>
            )}
          </>
        }
      >
        {may.create && roles.length > 0 && assignable.length === 0 && (
          <p className="text-xs text-tx-3 mb-3">No role can be given here. {leftOutLine}</p>
        )}
        {accounts === null ? (
          failed ? (
            <EmptyState
              compact
              error
              icon="alert"
              title={failed.text}
              primary={failed.refused ? undefined : { label: 'Retry', onClick: load, icon: 'refresh' }}
            />
          ) : (
            <EmptyState compact loading icon="link" title="Loading service accounts…" />
          )
        ) : accounts.length === 0 ? (
          <EmptyState compact icon="link" title="No service accounts" body="Add one to give an integration its own access." />
        ) : (
          <div className="table-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{ minWidth: 'var(--col-main-min)' }}>Name</th>
                  <th>Role</th>
                  <th>Accountable person</th>
                  <th>Status</th>
                  <th className="col-act" style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {accounts.map((a) => (
                  <tr key={a.user_id}>
                    <td style={{ whiteSpace: 'normal' }}>
                      <div className="flex flex-col items-start gap-1">
                        <span className="break-all">{a.username}</span>
                        {a.purpose && (
                          <span className="text-xs text-tx-3 line-clamp-2 break-words" title={a.purpose}>
                            {a.purpose}
                          </span>
                        )}
                      </div>
                    </td>
                    <td>
                      <div className="flex flex-wrap items-center gap-1">
                        <span className="chip">{roleName(a.role_id)}</span>
                        {hidesIdentities(a.role_id) && (
                          <span className="chip" title="Its role doesn’t hold entities.clear: the API refuses it every route that doesn’t hide identities yet">
                            Hidden identities
                          </span>
                        )}
                      </div>
                    </td>
                    <td style={{ whiteSpace: 'normal' }}>
                      {a.managed_by_medic ? (
                        <span className="text-xs text-tx-3">Managed by Medic</span>
                      ) : a.accountable_gone ? (
                        <span className="text-xs" style={{ color: 'var(--poor)' }}>
                          <Icon name="alert" size={11} /> Accountable person gone: reassign
                        </span>
                      ) : (
                        <span className="break-words">{a.accountable?.full_name || a.accountable?.username}</span>
                      )}
                    </td>
                    <td>
                      <span className={`state-pill ${a.status === 'active' ? 'good' : ''}`}>
                        <span className="state-dot" aria-hidden="true" />
                        {a.status === 'active' ? 'Active' : a.status[0].toUpperCase() + a.status.slice(1)}
                      </span>
                    </td>
                    <td className="col-act" style={{ textAlign: 'right' }}>
                      {(() => {
                        if (a.managed_by_medic) return null
                        // Tokens stays on the row; the rest share one ⋯ menu, as in the accounts table, so the table fits its card
                        // the server refuses an act on an account whose role grants what the caller lacks
                        const ok = covers(a.role_id)
                        const active = ok && a.status === 'active'
                        const items: RowItem[] = []
                        if (active && may.reassign) {
                          items.push({
                            label: 'Reassign',
                            icon: 'edit',
                            onSelect: () => {
                              setPerson('')
                              setError('')
                              setReassign(a)
                            },
                          })
                        }
                        if (may.deactivate && ok && (a.status === 'active' || a.status === 'locked')) {
                          items.push({ label: 'Deactivate', icon: 'pause', onSelect: () => setAct({ user: a, act: 'deactivate' }) })
                        }
                        if (may.reactivate && ok && a.status === 'deactivated') {
                          items.push({ label: 'Reactivate', icon: 'play', onSelect: () => setAct({ user: a, act: 'reactivate' }) })
                        }
                        if (may.remove && ok && ['active', 'locked', 'deactivated'].includes(a.status)) {
                          items.push({ label: 'Delete', icon: 'trash', onSelect: () => setAct({ user: a, act: 'delete' }) })
                        }
                        return (
                          <div className="inline-flex gap-1.5">
                            {/* /api/tokens checks this inline, for another's account: the person's own holding */}
                            {active && hasPermission('users.write') && (
                              <button className="btn ghost" onClick={() => setTokensOf(tokensOf?.user_id === a.user_id ? null : a)}>
                                <Icon name="link" size={14} /> Tokens
                              </button>
                            )}
                            {items.length > 0 && <RowMenu label={`More actions for service account ${a.username}`} items={items} />}
                          </div>
                        )
                      })()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <Popup open={creating} onClose={() => !saving && setCreating(false)} title="Add service account" width={460}>
          <div className="flex flex-col gap-3.5">
            {error && (
              <div className="settings-banner err">
                <Icon name="alert" size={14} /> {error}
              </div>
            )}
            <Field label="Name" hint="Its sign-in name. Lowercase; it cannot be changed.">
              <TextInput value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <Field label="Purpose">
              <TextInput
                value={form.purpose}
                maxLength={500}
                placeholder="What it does and for whom"
                onChange={(e) => setForm({ ...form, purpose: e.target.value })}
              />
            </Field>
            <Field label="Role" hint={leftOutLine || undefined}>
              <Select
                value={form.role_id}
                options={roleOptions}
                onSelect={(v) => setForm({ ...form, role_id: v })}
              />
            </Field>
            <Field label="Accountable person" hint="An active person who answers for this account.">
              <Select
                value={form.accountable}
                options={personOptions}
                searchable
                placeholder="Choose a person…"
                onSelect={(v) => setForm({ ...form, accountable: v })}
              />
            </Field>
            <div className="flex justify-end gap-2.5 mt-1">
              <button className="btn ghost" onClick={() => setCreating(false)} disabled={saving}>
                Cancel
              </button>
              <button className="btn primary" onClick={create} disabled={saving}>
                {saving ? 'Creating…' : 'Create'}
              </button>
            </div>
          </div>
        </Popup>

        <Popup open={!!reassign} onClose={() => !saving && setReassign(null)} title={`Reassign ${reassign?.username ?? ''}`} width={460}>
          <div className="flex flex-col gap-3.5">
            {error && (
              <div className="settings-banner err">
                <Icon name="alert" size={14} /> {error}
              </div>
            )}
            <Field label="Accountable person" hint="They are told. The change is kept in the audit trail.">
              <Select value={person} options={personOptions} searchable placeholder="Choose a person…" onSelect={setPerson} />
            </Field>
            <div className="flex justify-end gap-2.5 mt-1">
              <button className="btn ghost" onClick={() => setReassign(null)} disabled={saving}>
                Cancel
              </button>
              <button className="btn primary" onClick={doReassign} disabled={saving || !person}>
                {saving ? 'Saving…' : 'Reassign'}
              </button>
            </div>
          </div>
        </Popup>
        <AccountActDialog
          target={act}
          notify={notify}
          onClose={() => setAct(null)}
          onDone={() => {
            // a deactivated or deleted account's tokens are gone: close its open tokens list
            if (act && tokensOf?.user_id === act.user.user_id) setTokensOf(null)
            onChanged()
          }}
        />
      </SettingsCard>

      {tokensOf && <TokensCard key={tokensOf.user_id} notify={notify} canManage account={{ user_id: tokensOf.user_id, username: tokensOf.username }} />}
    </>
  )
}
