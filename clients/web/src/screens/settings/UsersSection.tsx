import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import '../../shared/kit.css'
import {
  ConfirmDialog,
  Field,
  Popup,
  Select,
  SettingsCard,
  TextInput,
} from '../../shared/ui'
import { useAuth } from '../../contexts/AuthContext'
import { ENTITIES_CLEAR } from '../../shell/landing'
import { HIDDEN_IDENTITY_ROUTES, ROUTE_PERMISSIONS } from '../../services/generated/permissions.generated'
import { directoryPushesApi, hiddenIdentitiesApi, signInsApi } from '../../services/api'
import { stepUpDetailOf } from '../../services/stepUp'
import { AUDIT_TO_MACHINE, ROLES_LEFT_OUT, useFailText } from './refusals'
import { SHARED_CHANNELS_OFF } from './HiddenIdentitiesCard'
import AccountActDialog, { type AccountAct } from './AccountActDialog'
import RowMenu, { type RowItem } from './RowMenu'
import DirectoryPushesCard from './DirectoryPushesCard'
import InvitesCard from './InvitesCard'
import TeamsCard from './TeamsCard'
import { CONFIRMED_BY, CompromiseBox, ResetLinkDialog } from './RecoveryDialogs'
import ServiceAccountsCard from './ServiceAccountsCard'
import SsoCard from './SsoCard'
import UserMethodsDialog from './UserMethodsDialog'
import UserSignInsDialog from './UserSignInsDialog'
import {
  useUsers,
  type AccountFilter,
  type AccountStatus,
  type MfaMethodType,
  type Role,
  type RolePayload,
  type RolesMeta,
  type User,
  type UserPayload,
} from './useSettings'
import type { SectionProps } from './types'

/** The held permissions that still open a route a hidden-identity role is refused:
 *  routes the role meets every gate of, not covered yet. Read from the generated table. */
function stillRefused(perms: Record<string, boolean>): string[] {
  const held = (p: string) => perms[p] === true
  const out = new Set<string>()
  for (const [route, gates] of Object.entries(ROUTE_PERMISSIONS)) {
    if (HIDDEN_IDENTITY_ROUTES.has(route) || !gates.every((gate) => gate.some(held))) continue
    gates.forEach((gate) => gate.filter(held).forEach((p) => out.add(p)))
  }
  return [...out].sort()
}

const EMPTY_FORM: UserPayload = {
  username: '',
  email: '',
  full_name: '',
  role_id: '',
  slack_user_id: '',
}

// A Slack member ID, as the server checks it (users.py SLACK_ID_FORMAT).
const SLACK_ID = /^[UW][A-Z0-9]+$/
const SLACK_ID_TAKEN = 'This Slack user ID is already linked to another account'
const SLACK_ID_HINT =
  'Find it in Slack: profile → ⋯ → Copy member ID. Questions this person asks Vigil in a case\'s Slack thread are answered under this account.'

function mfaTypeLabel(type: MfaMethodType): string {
  switch (type) {
    case 'authenticator_app':
      return 'Authenticator app'
    case 'security_key':
      return 'Security key'
    case 'recovery_codes':
      return 'Recovery codes'
    default: {
      const unexpected: never = type
      return unexpected
    }
  }
}

function mfaMarks(u: User) {
  // An account that signs in only through SSO, with no Vigil method, stays "At provider".
  if (u.has_sso && !u.has_password && u.mfa_method_types.length === 0) {
    return (
      <span className="status dropped" title="Two-step sign-in is up to the SSO provider">
        At provider
      </span>
    )
  }
  if (u.mfa_method_types.length === 0) {
    return <span className="chip">None</span>
  }
  return u.mfa_method_types.map((type) => (
    <span className="chip" key={type}>
      {mfaTypeLabel(type)}
    </span>
  ))
}

export default function UsersSection({ notify }: SectionProps) {
  const { can } = useAuth()
  // bumped by an account act in either place, so the table and the Service accounts card never disagree
  const [stamp, setStamp] = useState(0)
  const changed = () => setStamp((n) => n + 1)
  return (
    <>
      <SsoCard notify={notify} />
      <PeopleAndRoles notify={notify} stamp={stamp} onChanged={changed} />
      {can('get /api/users/') && can('get /api/users/roles/list') && (
        <ServiceAccountsCard notify={notify} stamp={stamp} onChanged={changed} />
      )}
    </>
  )
}

function PeopleAndRoles({ notify, stamp, onChanged }: SectionProps & { stamp: number; onChanged: () => void }) {
  const { user: me, hasPermission, can, logout } = useAuth()
  const failText = useFailText()
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [typed, setTyped] = useState('')
  const [statusFilter, setStatusFilter] = useState<AccountFilter>('current')
  const [page, setPage] = useState(0)
  // the server searches; wait for a pause in typing before asking it
  useEffect(() => {
    const t = setTimeout(() => {
      setSearch(typed)
      setPage(0)
    }, 300)
    return () => clearTimeout(t)
  }, [typed])
  const {
    users,
    total,
    restrictedNoReader,
    canEndAllSignIns,
    roles,
    rolesMeta,
    phase,
    error,
    refused,
    reload,
    updateUser,
    createRole,
    updateRole,
    deleteRole,
  } = useUsers({
    search,
    status: statusFilter,
    skip: page * PAGE,
    limit: PAGE,
    // not asked at all when the role can't read them
    enabled: can('get /api/users/') && can('get /api/users/roles/list'),
  })
  // the first stamp is the initial load, which useUsers already makes
  const firstStamp = useRef(stamp)
  useEffect(() => {
    if (stamp !== firstStamp.current) reload()
  }, [stamp, reload])
  // an act can empty the last page: step back to the last one with rows
  useEffect(() => {
    if (phase === 'ready' && page > 0 && page * PAGE >= total) setPage(Math.max(0, Math.ceil(total / PAGE) - 1))
  }, [phase, page, total])

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editing, setEditing] = useState<User | null>(null)
  const [form, setForm] = useState<UserPayload>(EMPTY_FORM)
  const [dialogError, setDialogError] = useState('')
  const [slackError, setSlackError] = useState('')
  const [saving, setSaving] = useState(false)
  const [removeOf, setRemoveOf] = useState<User | null>(null)
  const [deleting, setDeleting] = useState(false)
  const [signInsOf, setSignInsOf] = useState<User | null>(null)
  const [methodsOf, setMethodsOf] = useState<User | null>(null)
  const [everyoneOpen, setEveryoneOpen] = useState(false)
  const [everyoneReason, setEveryoneReason] = useState('')
  const [signingOut, setSigningOut] = useState(false)
  const [unlockOf, setUnlockOf] = useState<User | null>(null)
  const [confirmedBy, setConfirmedBy] = useState('')
  const [unlockReason, setUnlockReason] = useState('')
  const [unlocking, setUnlocking] = useState(false)
  const [unlockCompromise, setUnlockCompromise] = useState(false)
  const [resetOf, setResetOf] = useState<User | null>(null)
  const [accountAct, setAccountAct] = useState<{ user: User; act: AccountAct } | null>(null)

  // each row action is offered only when its own route is allowed
  const may = {
    edit: can('put /api/users/{user_id}'),
    signIns: can('get /api/users/{user_id}/sign-ins'),
    methods: can('get /api/users/{user_id}/mfa-methods'),
    unlock: can('post /api/users/{user_id}/unlock'),
    reset: can('post /api/users/{user_id}/reset-link'),
    deactivate: can('post /api/users/{user_id}/deactivate'),
    reactivate: can('post /api/users/{user_id}/reactivate'),
    restore: can('post /api/users/{user_id}/restore'),
    remove: can('delete /api/users/{user_id}'),
    removeUnused: can('post /api/users/{user_id}/remove-unused'),
  }

  if (refused) {
    return (
      <div className="settings-banner err">
        <Icon name="alert" size={14} /> Accounts and roles aren’t shown: your role can’t read them.
      </div>
    )
  }
  if (phase === 'loading') {
    return <div className="text-sm text-tx-3 py-16 text-center">Loading users…</div>
  }
  if (phase === 'error') {
    return (
      <div className="py-16 text-center flex flex-col items-center gap-2.5">
        <span className="text-sm text-tx-3">Couldn’t load users: {error}</span>
        <button className="btn ghost" onClick={reload}>Retry</button>
      </div>
    )
  }

  const roleName = (id: string) => {
    const r = roles.find((x) => x.role_id === id)
    return r ? roleLabel(r) : id
  }
  const roleOptions = roles
    .filter((r) => !r.reserved || r.role_id === form.role_id)
    .map((r) => ({
      value: r.role_id,
      label: r.description ? `${roleLabel(r)} — ${r.description}` : roleLabel(r),
    }))
  // A kept legacy role is never the default for a new account.
  const defaultRoleId =
    roles.find((r) => r.role_id === 'role-viewer')?.role_id ??
    roles.find((r) => r.kind !== 'legacy' && !r.reserved)?.role_id ??
    roles[0]?.role_id
  const editingMedic = !!editing?.managed_by_medic

  // An account whose role grants nothing the caller lacks. The server checks the same
  // rule; this only keeps the actions off rows it would refuse.
  const known = new Set(rolesMeta.permissions)
  const covers = (roleId: string) => {
    const r = roles.find((x) => x.role_id === roleId)
    return !r || granted(r.permissions).every((k) => !known.has(k) || hasPermission(k))
  }
  // only roles the caller may give (the account's own stays listed); the server checks the same rules:
  // the caller covers it, and a service account gains audit.read only from a holder of audit.forward
  const machine = !!editing && editing.principal_kind !== 'person'
  const before = roles.find((r) => r.role_id === editing?.role_id)?.permissions ?? {}
  const auditBlocked = (id: string) =>
    machine && !before['audit.read'] && !!roles.find((r) => r.role_id === id)?.permissions['audit.read'] && !hasPermission('audit.forward')
  const givable = roleOptions.filter((o) => o.value === editing?.role_id || (covers(o.value) && !auditBlocked(o.value)))
  const leftOut = roleOptions.some((o) => o.value !== editing?.role_id && !covers(o.value))
  const auditLeftOut = roleOptions.some((o) => o.value !== editing?.role_id && covers(o.value) && auditBlocked(o.value))

  const handleSignOutEveryone = async () => {
    setSigningOut(true)
    try {
      const { data } = await signInsApi.endEveryone(everyoneReason.trim())
      setEveryoneOpen(false)
      setEveryoneReason('')
      if (data.signed_out) {
        await logout()
        navigate('/login')
      } else {
        notify('ok', `Signed out ${data.ended} sign-in${data.ended === 1 ? '' : 's'}.`)
      }
    } catch (e) {
      if (!stepUpDetailOf(e)) notify('err', failText(e, 'Failed to sign everyone out'))
    } finally {
      setSigningOut(false)
    }
  }

  const handleUnlock = async () => {
    if (!unlockOf || !confirmedBy || !unlockReason.trim()) return
    setUnlocking(true)
    try {
      await signInsApi.unlock(unlockOf.user_id, confirmedBy, unlockReason.trim(), unlockCompromise)
      notify('ok', `Unlocked ${unlockOf.username}.${unlockCompromise ? ' Their API tokens were revoked.' : ''}`)
      setUnlockOf(null)
      setConfirmedBy('')
      setUnlockReason('')
      setUnlockCompromise(false)
      onChanged()
    } catch (e) {
      if (!stepUpDetailOf(e)) notify('err', failText(e, 'Failed to unlock'))
    } finally {
      setUnlocking(false)
    }
  }

  const openEdit = (u: User) => {
    setEditing(u)
    setForm({
      username: u.username,
      email: u.email,
      full_name: u.full_name,
      role_id: u.role_id,
      slack_user_id: u.slack_user_id ?? '',
    })
    setDialogError('')
    setSlackError('')
    setDialogOpen(true)
  }

  const validate = (): string | null => {
    if (!form.full_name.trim()) return 'Full name is required'
    if (!form.role_id) return 'Role is required'
    return null
  }

  const slackId = (form.slack_user_id ?? '').trim()

  const handleSave = async () => {
    const v = validate()
    setSlackError('')
    if (v) {
      setDialogError(v)
      return
    }
    setDialogError('')
    if (slackId && !SLACK_ID.test(slackId)) {
      setSlackError('A Slack user ID is U or W followed by capital letters and digits, like U01ABC2DEF.')
      return
    }
    if (!editing) return
    // Email is the holder's to change; send only the name, Slack ID and role that moved.
    const patch: Partial<UserPayload> = {}
    if (form.full_name !== editing.full_name) patch.full_name = form.full_name
    // An empty field clears the binding.
    if (slackId !== (editing.slack_user_id ?? '')) patch.slack_user_id = slackId
    // Medic's account is not reassigned; the server refuses it too.
    if (!editingMedic && form.role_id !== editing.role_id) patch.role_id = form.role_id
    setSaving(true)
    try {
      if (Object.keys(patch).length) await updateUser(editing.user_id, patch)
      notify('ok', `Updated ${form.username || editing.username}.`)
      setDialogOpen(false)
    } catch (e) {
      if (stepUpDetailOf(e)) return
      const text = failText(e, 'Failed to save user')
      // The ID is taken or malformed (users.py _check_slack_id): said under the field.
      if (text === SLACK_ID_TAKEN || text.startsWith('A Slack user ID')) setSlackError(text)
      else setDialogError(text)
    } finally {
      setSaving(false)
    }
  }

  const handleRemove = async () => {
    if (!removeOf) return
    setDeleting(true)
    try {
      await directoryPushesApi.removeUnused(removeOf.user_id)
      notify('ok', `Removed ${removeOf.username}. Its username and email are free for the next push.`)
      setRemoveOf(null)
      onChanged()
    } catch (e) {
      if (!stepUpDetailOf(e)) notify('err', failText(e, 'Failed to remove'))
    } finally {
      setDeleting(false)
    }
  }

  return (
    <>
      <SettingsCard
        wide
        title="Team & access"
        desc="Who can sign in, with which role, and the status of each account."
        actions={
          <>
            <button className="btn ghost" onClick={reload}>
              <Icon name="refresh" /> Refresh
            </button>
            {canEndAllSignIns && (
              <button className="btn ghost" onClick={() => setEveryoneOpen(true)}>
                <Icon name="logout" /> Sign everyone out
              </button>
            )}
          </>
        }
      >
        {restrictedNoReader > 0 && (
          <div className="settings-banner warn mb-3" role="status">
            <Icon name="alert" size={14} />
            <span className="min-w-0">
              {restrictedNoReader} restricted case{restrictedNoReader === 1 ? ' has' : 's have'} no active reader. An operator on the
              host can list them and name a reader with <code>python -m core.auth.recover_admin --unread-cases</code>.
            </span>
          </div>
        )}
        <div className="flex items-center gap-2.5 flex-wrap mb-3">
          <div className="search">
            <Icon name="search" />
            <input
              aria-label="Search accounts"
              placeholder="Search accounts…"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
            />
          </div>
          <div style={{ width: 220 }}>
            <Select
              value={statusFilter}
              options={STATUS_FILTERS}
              onSelect={(v) => {
                setStatusFilter(v as AccountFilter)
                setPage(0)
              }}
            />
          </div>
        </div>
        <div className="table-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th style={{ minWidth: 'var(--col-main-min)' }}>
                  Account
                  <span className="col-low-note">Last login is hidden while Ask Vigil is open</span>
                </th>
                <th>Role</th>
                <th>Sign-in &amp; MFA</th>
                <th>Status</th>
                <th className="col-low">Last Login</th>
                <th className="col-act" style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.length === 0 && (
                <tr>
                  <td colSpan={6} className="muted" style={{ textAlign: 'center', padding: '28px 0' }}>
                    {search.trim() || statusFilter !== 'current' ? 'No accounts match.' : 'No users found.'}
                  </td>
                </tr>
              )}
              {users.map((u) => (
                <tr key={u.user_id}>
                  <td className="cell-wrap">
                    {/* full name over username · email; with no full name, the username leads */}
                    <div className="cell-clamp" title={u.full_name?.trim() || u.username}>
                      {u.full_name?.trim() || u.username}
                    </div>
                    <div className="muted cell-clamp" title={u.status === 'erased' ? undefined : u.email}>
                      {u.full_name?.trim() && `${u.username} · `}
                      {/* an erased account's email is an opaque placeholder */}
                      {u.status === 'erased' ? '—' : u.email}
                    </div>
                  </td>
                  <td>
                    <div className="flex flex-col items-start gap-1">
                      <span className="chip">{roleName(u.role_id)}</span>
                      {u.break_glass && (
                        <span className="chip" title="Marked break-glass at the host">Break-glass</span>
                      )}
                      {u.principal_kind === 'service_account' && (
                        <span className="text-xs text-tx-3 whitespace-nowrap">
                          {u.managed_by_medic ? 'Managed by Medic' : 'Service account'}
                        </span>
                      )}
                    </div>
                  </td>
                  <td style={{ whiteSpace: 'normal' }}>
                    <div className="flex flex-wrap items-center gap-1.5 max-w-72">
                      {u.has_sso && <span className="chip sel">SSO</span>}
                      {u.has_password && <span className="chip">Password</span>}
                      {u.principal_kind === 'service_account' && !u.has_password && <span className="chip">Token only</span>}
                      {!u.has_sso && !u.has_password && u.principal_kind !== 'service_account' && <span className="muted">—</span>}
                      {mfaMarks(u)}
                    </div>
                  </td>
                  <td>
                    <span className={`state-pill ${STATUS_TONE[u.status]}`}>
                      <span className="state-dot" aria-hidden="true" />
                      {STATUS_LABEL[u.status]}
                    </span>
                    {u.status === 'locked' && (
                      <div className="text-xs text-tx-3 mt-1" title={lockedFrom(u)}>
                        <Icon name="lock" size={11} /> {u.locked_until ? 'Until ' + lockEnd(u.locked_until) : 'Until unlocked'}
                      </div>
                    )}
                    {u.status === 'deactivated' && u.deactivation_route && (
                      <div className="text-xs text-tx-3 mt-1 break-words">
                        {u.deactivation_route === 'sync'
                          ? 'Directory sync'
                          : u.deactivation_route === 'dormancy'
                            ? 'Dormancy'
                            : 'By a person'}
                      </div>
                    )}
                    {u.status === 'active' && u.deactivating_at && (
                      <div className="text-xs text-tx-3 mt-1" title={`No sign-in or personal MCP token use; deactivates on ${new Date(u.deactivating_at).toLocaleString()}.`}>
                        <Icon name="clock" size={11} /> Deactivating soon
                      </div>
                    )}
                  </td>
                  <td className="muted col-low">
                    {u.last_login ? new Date(u.last_login).toLocaleDateString() : 'Never'}
                  </td>
                  <td className="col-act" style={{ textAlign: 'right' }}>
                    {(() => {
                      // Edit stays on the row; the rest share one ⋯ menu so the table fits its card
                      // the server refuses every act on an account whose role grants what the caller lacks
                      const ok = covers(u.role_id)
                      const other = ok && u.user_id !== me?.user_id
                      const items: RowItem[] = []
                      if (other && live(u) && may.signIns) items.push({ label: 'Sign-ins', icon: 'clock', onSelect: () => setSignInsOf(u) })
                      if (other && live(u) && may.methods) {
                        items.push({ label: 'Sign-in methods', icon: 'shield', onSelect: () => setMethodsOf(u) })
                      }
                      if (other && may.unlock && u.status === 'locked') items.push({ label: 'Unlock', icon: 'lock', onSelect: () => setUnlockOf(u) })
                      if (other && may.reset && u.status === 'active' && u.principal_kind !== 'service_account') {
                        items.push({ label: 'Reset password', icon: 'key', onSelect: () => setResetOf(u) })
                      }
                      if (other && may.deactivate && live(u)) items.push({ label: 'Deactivate', icon: 'pause', onSelect: () => setAccountAct({ user: u, act: 'deactivate' }) })
                      if (ok && may.reactivate && u.status === 'deactivated') {
                        items.push({ label: 'Reactivate', icon: 'play', onSelect: () => setAccountAct({ user: u, act: 'reactivate' }) })
                      }
                      if (ok && may.restore && u.status === 'deleted') {
                        items.push({ label: 'Restore', icon: 'refresh', onSelect: () => setAccountAct({ user: u, act: 'restore' }) })
                      }
                      if (other && may.remove && (live(u) || u.status === 'deactivated')) items.push({ label: 'Delete', icon: 'trash', onSelect: () => setAccountAct({ user: u, act: 'delete' }) })
                      // a pushed account nobody used: its names go back to the provider
                      if (ok && may.removeUnused && u.unused_sync && (live(u) || u.status === 'deactivated')) {
                        items.push({ label: 'Remove unused account', icon: 'close', onSelect: () => setRemoveOf(u) })
                      }
                      return (
                        <div className="inline-flex gap-1.5">
                          {ok && may.edit && (live(u) || u.status === 'deactivated') && (
                            <button className="btn ghost icon" title="Edit" aria-label={`Edit ${u.username}`} onClick={() => openEdit(u)}>
                              <Icon name="edit" size={15} />
                            </button>
                          )}
                          {items.length > 0 && <RowMenu label={`More actions for ${u.username}`} items={items} />}
                        </div>
                      )
                    })()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {total > PAGE && (
          <div className="flex items-center justify-end gap-2.5 mt-3 text-xs text-tx-3">
            <span className="font-mono">
              {page * PAGE + 1}–{Math.min(total, (page + 1) * PAGE)} of {total}
            </span>
            <button className="btn ghost" disabled={page === 0} onClick={() => setPage(page - 1)}>
              Previous
            </button>
            <button className="btn ghost" disabled={(page + 1) * PAGE >= total} onClick={() => setPage(page + 1)}>
              Next
            </button>
          </div>
        )}

        <Popup
          open={dialogOpen}
          onClose={() => setDialogOpen(false)}
          title="Edit User"
          width={460}
        >
          <div className="flex flex-col gap-3.5">
            {dialogError && (
              <div className="settings-banner err">
                <Icon name="alert" size={14} /> {dialogError}
              </div>
            )}
            <Field label="Username">
              <TextInput
                value={form.username}
                disabled={!!editing}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
              />
            </Field>
            <Field label="Full Name">
              <TextInput
                value={form.full_name}
                onChange={(e) => setForm({ ...form, full_name: e.target.value })}
              />
            </Field>
            <Field label="Email">
              <TextInput
                type="email"
                value={form.email}
                disabled={!!editing}
                onChange={(e) => setForm({ ...form, email: e.target.value })}
              />
            </Field>
            <Field label="Slack user ID" hint={SLACK_ID_HINT} error={slackError}>
              <TextInput
                value={form.slack_user_id ?? ''}
                placeholder="U01ABC2DEF"
                spellCheck={false}
                autoComplete="off"
                onChange={(e) => {
                  setForm({ ...form, slack_user_id: e.target.value })
                  setSlackError('')
                }}
              />
            </Field>
            <Field
              label="Role"
              hint={
                editingMedic
                  ? 'Managed by Medic. Its gateway account stays Viewer.'
                  : editing?.no_effect.length
                    ? `${editing.no_effect.join(', ')}: stored on the role, no effect for a service account.`
                    : leftOut || auditLeftOut
                      ? [leftOut && ROLES_LEFT_OUT, auditLeftOut && AUDIT_TO_MACHINE].filter(Boolean).join(' ')
                      : undefined
              }
            >
              <Select
                value={form.role_id}
                options={givable}
                disabled={editingMedic}
                placeholder={roles.length ? 'Select a role…' : 'Loading roles…'}
                onSelect={(v) => setForm({ ...form, role_id: v })}
              />
            </Field>
            <div className="flex justify-end gap-2.5 mt-1">
              <button className="btn ghost" onClick={() => setDialogOpen(false)} disabled={saving}>
                Cancel
              </button>
              <button className="btn primary" onClick={handleSave} disabled={saving}>
                {saving ? 'Saving…' : 'Update'}
              </button>
            </div>
          </div>
        </Popup>

        {methodsOf && (
          <UserMethodsDialog
            user={methodsOf}
            notify={notify}
            canReset={methodsOf.principal_kind !== 'service_account'}
            onClose={() => setMethodsOf(null)}
            onReset={reload}
            onResetPassword={() => {
              setResetOf(methodsOf)
              setMethodsOf(null)
            }}
          />
        )}

        {resetOf && <ResetLinkDialog user={resetOf} notify={notify} onClose={() => setResetOf(null)} />}

        {signInsOf && (
          <UserSignInsDialog user={signInsOf} onClose={() => setSignInsOf(null)} notify={notify} />
        )}

        <ConfirmDialog
          open={everyoneOpen}
          title="Sign everyone out?"
          body={
            <div className="flex flex-col gap-3.5">
              <span>
                This ends every open sign-in on this install, yours too, and everyone is told. People sign in again to
                carry on.
              </span>
              <Field label="Reason" hint="Kept in the audit trail.">
                <TextInput
                  maxLength={500}
                  value={everyoneReason}
                  disabled={signingOut}
                  onChange={(e) => setEveryoneReason(e.target.value)}
                />
              </Field>
            </div>
          }
          confirmLabel="Sign everyone out"
          busy={signingOut}
          confirmDisabled={!everyoneReason.trim()}
          onConfirm={handleSignOutEveryone}
          onClose={() => !signingOut && setEveryoneOpen(false)}
        />

        <ConfirmDialog
          open={!!unlockOf}
          title="Unlock account?"
          danger={false}
          body={
            <div className="flex flex-col gap-3.5">
              <span>
                {unlockOf?.username} {unlockOf?.locked_at ? lockedFrom(unlockOf) : 'is locked.'} Unlocking lets them
                sign in again, starts their failure count over, and ends their open sign-ins. Confirm it is them first.
              </span>
              <Field label="Reason" hint="Kept in the audit trail.">
                <TextInput
                  maxLength={500}
                  value={unlockReason}
                  disabled={unlocking}
                  onChange={(e) => setUnlockReason(e.target.value)}
                />
              </Field>
              <Field label="How you confirmed it is them" hint="Kept in the audit trail.">
                <Select
                  value={confirmedBy}
                  options={CONFIRMED_BY}
                  placeholder="Choose…"
                  disabled={unlocking}
                  onSelect={setConfirmedBy}
                />
              </Field>
              <CompromiseBox checked={unlockCompromise} disabled={unlocking} onChange={setUnlockCompromise} />
            </div>
          }
          confirmLabel="Unlock"
          busy={unlocking}
          confirmDisabled={!confirmedBy || !unlockReason.trim()}
          onConfirm={handleUnlock}
          onClose={() => {
            if (unlocking) return
            setUnlockOf(null)
            setConfirmedBy('')
            setUnlockReason('')
            setUnlockCompromise(false)
          }}
        />

        <AccountActDialog target={accountAct} notify={notify} onClose={() => setAccountAct(null)} onDone={onChanged} />

        <ConfirmDialog
          open={!!removeOf}
          title={removeOf ? `Remove ${removeOf.username}?` : ''}
          body={
            <span>
              Directory sync created this account and nobody has used it. Removing it can’t be undone: its username and
              email are freed, its link to the provider goes, and it is deactivated. The provider’s next push of this
              person creates a new account.
            </span>
          }
          confirmLabel="Remove"
          busy={deleting}
          onConfirm={handleRemove}
          onClose={() => !deleting && setRemoveOf(null)}
        />
      </SettingsCard>

      {can('get /api/users/sync/pending') && can('post /api/users/sync/pending/{pending_id}/link') && (
        <DirectoryPushesCard notify={notify} onChanged={reload} />
      )}

      {can('get /api/users/teams') && <TeamsCard notify={notify} />}

      {/* gated inside, so an open invite keeps what was typed when access goes */}
      <InvitesCard
        notify={notify}
        // only roles the caller may hand out; the server checks the same rule
        roleOptions={roleOptions.filter((o) => covers(o.value))}
        rolesLeftOut={roleOptions.some((o) => !covers(o.value))}
        roleName={roleName}
        defaultRoleId={defaultRoleId}
      />

      <RolesCard
        roles={roles}
        meta={rolesMeta}
        covers={covers}
        notify={notify}
        createRole={createRole}
        updateRole={updateRole}
        deleteRole={deleteRole}
      />
    </>
  )
}

const PAGE = 50

const STATUS_LABEL: Record<AccountStatus, string> = {
  active: 'Active',
  locked: 'Locked',
  deactivated: 'Deactivated',
  deleted: 'Deleted',
  erased: 'Erased',
}

// state-pill tones: only Active and Locked carry a level
const STATUS_TONE: Record<AccountStatus, string> = {
  active: 'good',
  locked: 'fair',
  deactivated: '',
  deleted: '',
  erased: '',
}

const STATUS_FILTERS = [
  { value: 'current', label: 'Current accounts' },
  { value: 'active', label: 'Active' },
  { value: 'locked', label: 'Locked' },
  { value: 'deactivated', label: 'Deactivated' },
  { value: 'deleted', label: 'Deleted' },
  { value: 'erased', label: 'Erased' },
  { value: 'all', label: 'All, with deleted and erased' },
]

// can sign in, or could but for a lock
const live = (u: User) => u.status === 'active' || u.status === 'locked'

/** a lock lasts minutes or hours: the time alone today, else the day too, so Status stays narrow */
function lockEnd(iso: string): string {
  const d = new Date(iso)
  const time = { hour: 'numeric', minute: '2-digit' } as const
  return d.toDateString() === new Date().toDateString()
    ? d.toLocaleTimeString(undefined, time)
    : d.toLocaleString(undefined, { month: 'short', day: 'numeric', ...time })
}

// when and where the lock was set, as a sentence
function lockedFrom(u: User): string {
  const at = u.locked_at ? ` on ${new Date(u.locked_at).toLocaleString()}` : ''
  return `was locked${at}${u.locked_from ? ` from ${u.locked_from}` : ''}.`
}

function roleLabel(r: Role): string {
  return r.kind === 'legacy' ? `${r.name} (legacy)` : r.name
}

const granted = (p: Record<string, boolean>) => Object.keys(p).filter((k) => p[k])

// "findings.read" groups under "findings"
function byArea(keys: string[]): [string, string[]][] {
  const areas = new Map<string, string[]>()
  for (const k of keys) {
    const area = k.split('.')[0]
    areas.set(area, [...(areas.get(area) ?? []), k])
  }
  return [...areas.entries()]
}

type RoleDialog =
  | { mode: 'create' }
  | { mode: 'edit'; role: Role }
  | { mode: 'view'; role: Role }

const EMPTY_ROLE: RolePayload = { name: '', description: '', permissions: {}, is_display: false }

/** What stops a role being a wall display: it may hold read permissions only. Mirrors users.py. */
function displayBlockers(perms: Record<string, boolean>): string[] {
  return Object.keys(perms).filter((k) => perms[k] && !k.endsWith('.read'))
}

function RolesCard({
  roles,
  meta,
  covers,
  notify,
  createRole,
  updateRole,
  deleteRole,
}: {
  roles: Role[]
  meta: RolesMeta
  covers: (roleId: string) => boolean
  notify: SectionProps['notify']
  createRole: (p: RolePayload) => Promise<unknown>
  updateRole: (id: string, p: RolePayload) => Promise<unknown>
  deleteRole: (id: string) => Promise<unknown>
}) {
  const [dialog, setDialog] = useState<RoleDialog | null>(null)
  const [form, setForm] = useState<RolePayload>(EMPTY_ROLE)
  const [startFrom, setStartFrom] = useState('')
  const [dialogError, setDialogError] = useState('')
  const [saving, setSaving] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState<Role | null>(null)
  const [deleting, setDeleting] = useState(false)
  const { hasPermission, can } = useAuth()
  const failText = useFailText()
  // false only once read: a caller who may not read the setting sees no line
  const [sharedHidden, setSharedHidden] = useState<boolean | null>(null)
  useEffect(() => {
    hiddenIdentitiesApi
      .getSharedChannels()
      .then((res) => setSharedHidden(res.data.enabled))
      .catch(() => setSharedHidden(null))
  }, [])
  // Copy opens the create form. A custom role is changed only by someone holding all it grants.
  const canManage = can('post /api/users/roles')
  const custom = (r: Role) => r.kind !== 'builtin' && !r.reserved && covers(r.role_id)
  const canEdit = (r: Role) => custom(r) && can('put /api/users/roles/{role_id}')
  const canDrop = (r: Role) => custom(r) && !r.holders && can('delete /api/users/roles/{role_id}')
  // a role from scratch starts able to see real values, when its creator can
  const blankRole = (): RolePayload => ({
    ...EMPTY_ROLE,
    permissions: hasPermission(ENTITIES_CLEAR) ? { [ENTITIES_CLEAR]: true } : {},
  })

  const known = new Set(meta.permissions)
  // directory.sync is not grantable. A copy drops it.
  const onlyKnown = (p: Record<string, boolean>) =>
    Object.fromEntries(Object.entries(p).filter(([k]) => known.has(k) && k !== 'directory.sync'))

  const startOptions = [
    { value: '', label: 'Blank' },
    ...meta.presets.map((p) => ({ value: `preset:${p.key}`, label: `${p.name} (preset)` })),
    ...roles.map((r) => ({ value: `role:${r.role_id}`, label: `Copy of ${roleLabel(r)}` })),
  ]

  const open = (next: RoleDialog, values: RolePayload, from = '') => {
    setDialog(next)
    setForm(values)
    setStartFrom(from)
    setDialogError('')
  }
  const openCreate = () => open({ mode: 'create' }, blankRole())
  const openCopy = (r: Role) =>
    open(
      { mode: 'create' },
      { name: `${r.name} copy`, description: r.description, permissions: onlyKnown(r.permissions), is_display: false },
      `role:${r.role_id}`,
    )
  const openRole = (r: Role) =>
    open(
      canEdit(r) ? { mode: 'edit', role: r } : { mode: 'view', role: r },
      { name: r.name, description: r.description, permissions: { ...r.permissions }, is_display: !!r.is_display },
    )

  const pickStart = (v: string) => {
    setStartFrom(v)
    const [kind, id] = [v.slice(0, v.indexOf(':')), v.slice(v.indexOf(':') + 1)]
    const preset = kind === 'preset' ? meta.presets.find((p) => p.key === id) : undefined
    const role = kind === 'role' ? roles.find((r) => r.role_id === id) : undefined
    if (preset) setForm({ name: preset.name, description: preset.description, permissions: { ...preset.permissions }, is_display: false })
    else if (role) setForm({ name: `${role.name} copy`, description: role.description, permissions: onlyKnown(role.permissions), is_display: false })
    else setForm(blankRole())
  }

  const toggle = (k: string) =>
    setForm((f) => ({ ...f, permissions: { ...f.permissions, [k]: !f.permissions[k] } }))

  const handleSave = async () => {
    if (!dialog || dialog.mode === 'view') return
    if (!form.name.trim()) {
      setDialogError('A role needs a name.')
      return
    }
    const payload = { ...form, name: form.name.trim(), permissions: onlyKnown(form.permissions) }
    const blockers = payload.is_display ? displayBlockers(payload.permissions) : []
    if (blockers.length) {
      setDialogError(`A display role may hold read permissions only. Not allowed: ${blockers.join(', ')}`)
      return
    }
    setSaving(true)
    setDialogError('')
    try {
      if (dialog.mode === 'edit') {
        await updateRole(dialog.role.role_id, payload)
        notify('ok', `Updated ${payload.name}.`)
      } else {
        await createRole(payload)
        notify('ok', `Created ${payload.name}.`)
      }
      setDialog(null)
    } catch (e) {
      if (!stepUpDetailOf(e)) setDialogError(failText(e, 'Failed to save role'))
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async () => {
    if (!confirmDelete) return
    setDeleting(true)
    try {
      await deleteRole(confirmDelete.role_id)
      notify('ok', `Deleted ${confirmDelete.name}.`)
      setConfirmDelete(null)
    } catch (e) {
      if (stepUpDetailOf(e)) return
      notify('err', failText(e, 'Failed to delete role'))
      setConfirmDelete(null)
    } finally {
      setDeleting(false)
    }
  }

  const viewing = dialog?.mode === 'view' ? dialog.role : null
  const platformEquivalent = new Set(meta.platform_equivalent)
  const personOnly = new Set(meta.person_only)

  return (
    <SettingsCard
      wide
      title="Roles"
      desc="Built-in roles and the custom roles copied from them or from a preset."
      actions={
        canManage && (
          <button className="btn primary" onClick={openCreate}>
            <Icon name="plus" /> New Role
          </button>
        )
      }
    >
      {sharedHidden === false && roles.some((r) => !r.permissions[ENTITIES_CLEAR]) && (
        <div className="settings-banner info items-start mb-3">
          <Icon name="info" size={14} />
          <span className="min-w-0">{SHARED_CHANNELS_OFF} Switch on Hide identities in shared channels in Settings › System.</span>
        </div>
      )}
      {!canManage && <p className="text-xs text-tx-3 mb-3">Creating or changing roles needs access to manage roles.</p>}
      {meta.nobody_can_manage_roles && (
        <div className="settings-banner err mb-3">
          <Icon name="alert" size={14} /> Nobody on this install can manage roles. On the host, run{' '}
          <code className="font-mono">python -m core.auth.recover_admin &lt;username&gt;</code>. If Require single sign-on is on
          and the provider is down, run <code className="font-mono">python -m core.auth.require_sso_off</code> to let passwords back in.
        </div>
      )}
      {meta.new_permissions_unheld.length > 0 && (
        <div className="settings-banner info items-start mb-3">
          <Icon name="info" size={14} />
          <span className="min-w-0">
            New permissions no custom role holds yet:{' '}
            <span className="font-mono">{meta.new_permissions_unheld.join(', ')}</span>
          </span>
        </div>
      )}
      <div className="table-wrap">
        <table className="tbl">
          <thead>
            <tr>
              <th style={{ minWidth: 'var(--col-main-min)' }}>
                Role
                <span className="col-low-note">Description is hidden while Ask Vigil is open</span>
              </th>
              <th className="col-low">Description</th>
              <th>Permissions</th>
              <th>Accounts</th>
              <th className="col-act" style={{ textAlign: 'right' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {roles.map((r) => (
              <tr key={r.role_id}>
                <td>
                  <div className="flex flex-wrap items-center gap-1.5 whitespace-nowrap">
                    <span>{roleLabel(r)}</span>
                    {r.kind === 'builtin' && <span className="chip">Built-in</span>}
                    {r.reserved && <span className="chip">Directory sync</span>}
                    {!r.permissions[ENTITIES_CLEAR] && <span className="chip">Hidden identities</span>}
                    {r.is_display && <span className="chip">Display</span>}
                    {r.kind === 'legacy' && <span className="chip sel">Review</span>}
                    {r.modified && (
                      <span className="chip sel" title={Object.keys(r.diff ?? {}).join(', ')}>
                        Modified on this install
                      </span>
                    )}
                  </div>
                </td>
                <td className="muted col-low">
                  <span className="line-clamp-2 break-words" title={r.description}>
                    {r.description}
                  </span>
                </td>
                <td className="muted font-mono">{granted(r.permissions).length}</td>
                <td className="muted font-mono">{r.holders}</td>
                <td className="col-act" style={{ textAlign: 'right' }}>
                  <div className="inline-flex gap-1.5">
                    <button className="btn ghost icon" title={canEdit(r) ? 'Edit' : 'View'} onClick={() => openRole(r)}>
                      <Icon name={canEdit(r) ? 'edit' : 'eye'} size={15} />
                    </button>
                    {canManage && (
                      <button className="btn ghost icon" title="Copy" onClick={() => openCopy(r)}>
                        <Icon name="copy" size={15} />
                      </button>
                    )}
                    {canDrop(r) && (
                      <button className="btn ghost icon" title="Delete" onClick={() => setConfirmDelete(r)}>
                        <Icon name="trash" size={15} />
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Popup
        open={!!dialog}
        onClose={() => setDialog(null)}
        title={
          dialog?.mode === 'create' ? 'New Role' : dialog?.mode === 'edit' ? 'Edit Role' : viewing ? roleLabel(viewing) : ''
        }
        width={640}
      >
        <div className="flex flex-col gap-3.5">
          {dialogError && (
            <div className="settings-banner err">
              <Icon name="alert" size={14} /> {dialogError}
            </div>
          )}
          {viewing?.kind === 'builtin' && (
            <div className="settings-banner info">
              <Icon name="info" size={14} /> Built-in roles can’t be changed. Copy it to create a custom role.
            </div>
          )}
          {viewing?.modified && (
            <div className="text-xs text-tx-3">
              Modified on this install:{' '}
              {Object.entries(viewing.diff ?? {})
                .map(([k, d]) => `${k} ${String(d.catalog)} → ${String(d.role)}`)
                .join(', ')}
            </div>
          )}
          {dialog?.mode === 'create' && (
            <Field label="Start from…">
              <Select value={startFrom} options={startOptions} onSelect={pickStart} searchable />
            </Field>
          )}
          {!viewing && (
            <>
              <Field label="Name">
                <TextInput value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
              </Field>
              <Field label="Description">
                <TextInput
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                />
              </Field>
            </>
          )}
          <div>
            <div className="field-label mb-1.5">Permissions</div>
            <div
              className="grid gap-x-4 gap-y-2"
              style={{
                maxHeight: 300,
                overflowY: 'auto',
                border: '1px solid var(--line)',
                borderRadius: 6,
                padding: 10,
                // One column when the dialog is narrow, two once a name and its tag fit.
                gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 220px), 1fr))',
              }}
            >
              {byArea(meta.permissions).map(([area, keys]) => (
                <div key={area} className="flex flex-col min-w-0">
                  {keys.map((k) => (
                    <label
                      key={k}
                      className="flex flex-wrap items-center gap-x-2 gap-y-0.5 py-0.5 text-xs min-w-0"
                      style={{ cursor: viewing ? 'default' : 'pointer' }}
                    >
                      <input
                        type="checkbox"
                        checked={!!form.permissions[k]}
                        disabled={!!viewing || k === 'directory.sync'}
                        title={
                          k === 'directory.sync'
                            ? 'directory.sync is held only by directory sync and can’t be granted'
                            : undefined
                        }
                        onChange={() => toggle(k)}
                      />
                      <span className="font-mono">{k}</span>
                      {k === 'directory.sync' && (
                        <span className="text-tx-3 basis-full">not grantable</span>
                      )}
                      {platformEquivalent.has(k) && <span className="text-tx-3 whitespace-nowrap">platform-equivalent</span>}
                      {personOnly.has(k) && !!form.permissions[k] && (
                        <span className="text-tx-3">no effect for a service account</span>
                      )}
                    </label>
                  ))}
                </div>
              ))}
            </div>
          </div>
          <div>
            <label
              className="flex items-center gap-2 text-xs"
              style={{ cursor: viewing ? 'default' : 'pointer' }}
            >
              <input
                type="checkbox"
                checked={!!form.is_display}
                disabled={!!viewing}
                onChange={() => setForm((f) => ({ ...f, is_display: !f.is_display }))}
              />
              <span>Wall display</span>
            </label>
            <div className="text-xs text-tx-3 mt-1">
              A display role’s replies hide every address, internal and external. Its sign-in lasts up to 24 hours with no
              idle sign-out: a stated exception, because a wall can’t re-authenticate when idle. MFA is still asked at
              sign-in. Only a role holding read permissions may be marked, and no other role gets this session.
              {form.is_display && displayBlockers(form.permissions).length > 0 && (
                <span className="block mt-1 text-high">
                  Not allowed on a display role: <span className="font-mono">{displayBlockers(form.permissions).join(', ')}</span>
                </span>
              )}
            </div>
          </div>
          {!form.permissions[ENTITIES_CLEAR] && (
            <div className="text-xs text-tx-3">
              Without <span className="font-mono">{ENTITIES_CLEAR}</span> this role hides identities: its holders don’t see real
              users, hosts or addresses. Until each screen hides them, most screens refuse it; its holders keep their own account.{' '}
              {(() => {
                const reaching = stillRefused(form.permissions)
                return reaching.length > 0 ? (
                  <>
                    Of its permissions, these still reach routes that don’t hide them yet:{' '}
                    <span className="font-mono">{reaching.join(', ')}</span>.
                  </>
                ) : (
                  'Every route its permissions reach hides them.'
                )
              })()}
            </div>
          )}
          {viewing && viewing.unrecognised.length > 0 && (
            <div className="text-xs text-tx-3">
              Not recognised; no effect: <span className="font-mono">{viewing.unrecognised.join(', ')}</span>
            </div>
          )}
          <div className="flex justify-end gap-2.5 mt-1">
            <button className="btn ghost" onClick={() => setDialog(null)} disabled={saving}>
              {viewing ? 'Close' : 'Cancel'}
            </button>
            {viewing && canManage && (
              <button className="btn primary" onClick={() => openCopy(viewing)}>
                Copy
              </button>
            )}
            {!viewing && (
              <button className="btn primary" onClick={handleSave} disabled={saving}>
                {saving ? 'Saving…' : dialog?.mode === 'edit' ? 'Update' : 'Create'}
              </button>
            )}
          </div>
        </div>
      </Popup>

      <ConfirmDialog
        open={!!confirmDelete}
        title="Delete role?"
        body={`Delete ${confirmDelete?.name ?? 'this role'}? Nobody holds it.`}
        confirmLabel="Delete"
        busy={deleting}
        onConfirm={handleDelete}
        onClose={() => setConfirmDelete(null)}
      />
    </SettingsCard>
  )
}
