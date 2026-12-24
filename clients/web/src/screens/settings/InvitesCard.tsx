import { useCallback, useEffect, useState } from 'react'
import { basePath } from '../../config/basePath'
import { useAuth } from '../../contexts/AuthContext'
import { Icon } from '../../shared/icons'
import '../../shared/kit.css'
import { ConfirmDialog, Field, Popup, Select, SettingsCard, TextInput } from '../../shared/ui'
import { invitesApi, teamsApi } from '../../services/api'
import { stepUpDetailOf } from '../../services/stepUp'
import type { Schema } from '../../services/apiTypes'
import type { SectionProps } from './types'
import { NO_LONGER, ROLES_LEFT_OUT, readFailText, useFailText } from './refusals'

type Entry = Schema<'InviteEntry'>
type Channel = Entry['channel']
type Team = Schema<'TeamOut'>
type Option = { value: string; label: string }

/** Break a long address at @ and dots, so a narrow cell doesn't split a label mid-letter. */
function EmailLine({ email }: { email: string }) {
  const bits = email.split(/([@.])/)
  return (
    <div>
      {bits.map((bit, i) => (
        <span key={`${bit}-${i}`}>
          {bit}
          {(bit === '@' || bit === '.') && <wbr />}
        </span>
      ))}
    </div>
  )
}

/** Names on the invite, or the ids when the team list isn't available. Empty joins the default team.
 *  Under the email, in the column that stays on screen, rather than a column of its own. */
function TeamNames({ ids, teams }: { ids: string[]; teams: Team[] | null }) {
  const label = ids.length
    ? ids.map((id) => teams?.find((t) => t.id === id)?.name ?? id).join(', ')
    : 'Default team'
  return (
    <div className="cell-clamp mt-1">
      <span className="muted">Teams · </span>
      {label}
    </div>
  )
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

// UTC, 24-hour, as the rest of the console writes time
const utc = (iso: string) => `${new Date(iso).toISOString().slice(0, 16).replace('T', ' ')} UTC`

function timeLeft(iso: string): string {
  const mins = Math.floor((new Date(iso).getTime() - Date.now()) / 60000)
  if (mins <= 0) return 'Expired'
  if (mins < 60) return `${mins} min left`
  if (mins < 2880) return `${Math.floor(mins / 60)} h left`
  return `${Math.floor(mins / 1440)} d left`
}

/** What the person is sent: the server's address when it has one, else this browser's own. */
const fullLink = (issued: Schema<'InviteIssued'>) =>
  issued.link ?? `${window.location.origin}${basePath}/accept-invite?token=${issued.token}`

/** Invite someone to set up their own account, and manage the invites still waiting. */
export default function InvitesCard({
  notify,
  roleOptions,
  rolesLeftOut,
  roleName,
  defaultRoleId,
}: SectionProps & {
  /** only the roles the caller may hand out */
  roleOptions: Option[]
  /** whether some roles were left out of roleOptions */
  rolesLeftOut: boolean
  roleName: (id: string) => string
  defaultRoleId?: string
}) {
  const { can } = useAuth()
  const failText = useFailText()
  const canInvite = can('post /api/users/invites') && roleOptions.length > 0
  const canResend = can('post /api/users/invites/{link_id}/resend')
  const canRevoke = can('delete /api/users/invites/{link_id}')
  const canReadTeams = can('get /api/users/teams')
  const canRead = can('get /api/users/invites')
  // refused once: the form stays, with what was typed, but is not sent again until reopened
  const [refused, setRefused] = useState(false)
  const [teams, setTeams] = useState<Team[] | null>(null)
  const [teamsError, setTeamsError] = useState('')
  const [picked, setPicked] = useState<string[]>([])
  const [invites, setInvites] = useState<Entry[]>([])
  const [emailMissing, setEmailMissing] = useState<string[]>([])
  const [loaded, setLoaded] = useState(false)
  const [loadError, setLoadError] = useState('')

  const [open, setOpen] = useState(false)
  const [email, setEmail] = useState('')
  const [roleId, setRoleId] = useState('')
  const [channel, setChannel] = useState<Channel>('copy')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  // the link a Copy invite made, shown once
  const [shown, setShown] = useState<{ email: string; link: string; expires: string } | null>(null)
  const [revoking, setRevoking] = useState<Entry | null>(null)
  const [resending, setResending] = useState<string | null>(null)

  const reload = useCallback(() => {
    if (!canRead) return
    invitesApi
      .list()
      .then(({ data }) => {
        setInvites(data.invites)
        setEmailMissing(data.email_missing)
        setLoadError('')
      })
      .catch((e) => setLoadError(readFailText(e, 'Invites aren’t shown: your role can’t read them.', 'Failed to load invites')))
      .finally(() => setLoaded(true))
  }, [canRead])
  useEffect(reload, [reload])

  const loadTeams = useCallback(() => {
    if (!canReadTeams) return
    teamsApi.list().then(
      ({ data }) => {
        setTeams(data)
        setTeamsError('')
      },
      (e) => setTeamsError(readFailText(e, 'Teams aren’t shown: your role can’t read them.', 'Couldn’t load teams')),
    )
  }, [canReadTeams])
  useEffect(loadTeams, [loadTeams])

  const emailOn = emailMissing.length === 0
  // the server's answer for each team: whether this person's invite may name it
  const choosable = (teams ?? []).filter((t) => t.can_invite)
  const live = (teams ?? []).filter((t) => !t.archived)
  // no team may be named without access to manage teams; some, only by who can read their restricted cases
  const canPickTeams = canReadTeams && live.length > 0 && !live.every((t) => t.invite_blocked === 'permission')
  const teamsLeftOut = canPickTeams && choosable.length < live.length

  const openInvite = () => {
    setEmail('')
    setRoleId(roleOptions.some((o) => o.value === defaultRoleId) ? (defaultRoleId ?? '') : (roleOptions[0]?.value ?? ''))
    setChannel('copy')
    setPicked([])
    setError('')
    setRefused(false)
    loadTeams()
    setOpen(true)
  }

  const toggleTeam = (id: string) =>
    setPicked((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]))

  // an issued link: Copy shows it once, Email says where it went
  const issued = (res: Schema<'InviteIssued'>) => {
    if (res.invite.channel === 'copy') {
      setShown({ email: res.invite.email, link: fullLink(res), expires: res.invite.expires_at })
    } else {
      notify('ok', `Sent an invite to ${res.invite.email}. The link works for 24 hours.`)
    }
    reload()
  }

  const handleInvite = async () => {
    const to = email.trim()
    if (!EMAIL_RE.test(to)) return setError('Enter a valid email address')
    if (!roleId) return setError('Role is required')
    setBusy(true)
    setError('')
    try {
      // Chosen teams only. Omit the field and the account joins the default team.
      const teamIds = canPickTeams ? choosable.filter((t) => picked.includes(t.id)).map((t) => t.id) : []
      const { data } = await invitesApi.create({
        email: to,
        role_id: roleId,
        channel,
        ...(teamIds.length ? { team_ids: teamIds } : {}),
      })
      setOpen(false)
      issued(data)
    } catch (e) {
      if (stepUpDetailOf(e)) return
      const text = failText(e, 'Failed to invite')
      setError(text)
      setRefused(text === NO_LONGER)
    } finally {
      setBusy(false)
    }
  }

  const handleResend = async (row: Entry) => {
    setResending(row.link_id)
    try {
      // an emailed invite goes by email again while that works; otherwise it is copied.
      // The new link keeps the teams already stored; this does not send a new list.
      const via: Channel = row.channel === 'email' && emailOn ? 'email' : 'copy'
      const { data } = await invitesApi.resend(row.link_id, via)
      issued(data)
    } catch (e) {
      if (!stepUpDetailOf(e)) notify('err', failText(e, 'Failed to resend'))
    } finally {
      setResending(null)
    }
  }

  const handleRevoke = async () => {
    if (!revoking) return
    setBusy(true)
    try {
      await invitesApi.revoke(revoking.link_id)
      notify('ok', `Revoked the invite to ${revoking.email}.`)
      setRevoking(null)
      reload()
    } catch (e) {
      if (!stepUpDetailOf(e)) notify('err', failText(e, 'Failed to revoke'))
    } finally {
      setBusy(false)
    }
  }

  const copy = async () => {
    if (!shown) return
    try {
      await navigator.clipboard.writeText(shown.link)
      notify('ok', 'Link copied.')
    } catch {
      notify('err', 'Could not copy. Select the link and copy it by hand.')
    }
  }

  if (!canRead && !open) return null

  return (
    <SettingsCard
      wide
      title="Invites"
      desc="People set their own username and password through a single-use link. Nobody types a password for them."
      actions={
        canInvite && (
          <button className="btn primary" onClick={openInvite}>
            <Icon name="plus" /> Invite
          </button>
        )
      }
    >
      {can('post /api/users/invites') && roleOptions.length === 0 && (
        <p className="text-xs text-tx-3 mb-3">{ROLES_LEFT_OUT}</p>
      )}
      {loadError && (
        <div className="settings-banner err mb-3">
          <Icon name="alert" size={14} /> {loadError}
        </div>
      )}
      <div className="table-wrap">
        <table className="tbl">
          <thead>
            <tr>
              <th style={{ minWidth: 'var(--col-main-min)' }}>Email</th>
              <th>Role</th>
              <th>Invited by</th>
              <th>Sent</th>
              <th>Expires</th>
              <th className="col-act" style={{ textAlign: 'right' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {invites.length === 0 && (
              <tr>
                <td colSpan={6} className="muted" style={{ textAlign: 'center', padding: '28px 0' }}>
                  {loaded ? 'No pending invites.' : 'Loading invites…'}
                </td>
              </tr>
            )}
            {invites.map((r) => (
              <tr key={r.link_id}>
                <td className="cell-wrap">
                  <div className="invite-who">
                    <EmailLine email={r.email} />
                    <TeamNames ids={r.team_ids} teams={teams} />
                  </div>
                </td>
                <td>
                  <span className="chip">{roleName(r.role_id)}</span>
                </td>
                <td className="muted">{r.invited_by_name ?? '—'}</td>
                <td className="muted">{r.channel === 'email' ? 'By email' : 'Copied link'}</td>
                <td>
                  <span className="font-mono text-xs">{utc(r.expires_at)}</span>
                  <div className="mt-1">
                    <span className={`state-pill ${r.expired ? 'poor' : ''}`}>
                      <span className="state-dot" aria-hidden="true" />
                      {r.expired ? 'Expired' : timeLeft(r.expires_at)}
                    </span>
                  </div>
                </td>
                <td className="col-act" style={{ textAlign: 'right' }}>
                  <div className="inline-flex gap-1.5">
                    {canResend && (
                    <button
                      className="btn ghost icon"
                      disabled={resending === r.link_id}
                      onClick={() => handleResend(r)}
                      title="Resend: a new link; the earlier one stops working"
                      aria-label={`Resend the invite to ${r.email}`}
                    >
                      <Icon name="refresh" size={15} />
                    </button>
                    )}
                    {canRevoke && (
                    <button
                      className="btn ghost icon"
                      onClick={() => setRevoking(r)}
                      title="Revoke"
                      aria-label={`Revoke the invite to ${r.email}`}
                    >
                      <Icon name="close" size={15} />
                    </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Popup open={open} onClose={() => !busy && setOpen(false)} title="Invite someone" width={460}>
        <div className="flex flex-col gap-3.5">
          {error && (
            <div className="settings-banner err">
              <Icon name="alert" size={14} /> {error}
            </div>
          )}
          <Field label="Email" hint="They choose their own username and password. Inviting an address again replaces its pending invite.">
            <TextInput type="email" value={email} onChange={(e) => setEmail(e.target.value)} disabled={busy} />
          </Field>
          <Field label="Role" hint={rolesLeftOut ? ROLES_LEFT_OUT : undefined}>
            <Select
              value={roleId}
              options={roleOptions}
              placeholder="Select a role…"
              disabled={busy}
              onSelect={setRoleId}
            />
          </Field>
          {!canPickTeams && teamsError && (
            <div className="settings-banner err" role="alert">
              <Icon name="alert" size={14} /> <span className="min-w-0">{teamsError}</span>
            </div>
          )}
          {!canPickTeams && canReadTeams && teams !== null && (
            <span className="text-xs text-tx-3">They join the default team. Choosing teams needs access to manage teams.</span>
          )}
          {canPickTeams && (
            <fieldset className="flex flex-col gap-2 border-0 p-0 m-0 min-w-0">
              <legend className="field-label mb-1">Teams</legend>
              <span className="field-hint">
                None chosen: they join the default team. The teams you choose are the ones they join.
              </span>
              {teamsError && (
                <div className="settings-banner err" role="alert">
                  <Icon name="alert" size={14} /> <span className="min-w-0">{teamsError}</span>
                </div>
              )}
              {teams === null && !teamsError && <span className="text-xs text-tx-3">Loading teams…</span>}
              {teamsLeftOut && (
                <span className="text-xs text-tx-3">
                  Teams named on restricted cases you can’t read are left out: inviting to one would give access you don’t hold.
                </span>
              )}
              {choosable.length > 0 && (
                <div className="flex flex-col gap-1.5 min-w-0" style={{ maxHeight: 160, overflowY: 'auto' }}>
                  {choosable.map((t) => (
                    <label key={t.id} className="flex items-center gap-2 text-sm min-w-0">
                      <input
                        type="checkbox"
                        className="shrink-0"
                        checked={picked.includes(t.id)}
                        disabled={busy}
                        onChange={() => toggleTeam(t.id)}
                      />
                      <span className="min-w-0 break-words">{t.name}</span>
                      {t.is_default && <span className="chip shrink-0">Default</span>}
                    </label>
                  ))}
                </div>
              )}
            </fieldset>
          )}
          <fieldset className="flex flex-col gap-2 border-0 p-0 m-0">
            <legend className="field-label mb-1">How they get the link</legend>
            <label className={`flex items-start gap-2 text-sm ${emailOn ? '' : 'opacity-60'}`}>
              <input
                type="radio"
                name="invite-channel"
                className="mt-1"
                checked={channel === 'email'}
                disabled={!emailOn || busy}
                onChange={() => setChannel('email')}
              />
              <span>
                <b>Email it</b>
                <span className="block text-xs text-tx-3">
                  {emailOn
                    ? 'Vigil sends it. The link works for 24 hours.'
                    : `Not available: set ${emailMissing.join(' and ')} on the server.`}
                </span>
              </span>
            </label>
            <label className="flex items-start gap-2 text-sm">
              <input
                type="radio"
                name="invite-channel"
                className="mt-1"
                checked={channel === 'copy'}
                disabled={busy}
                onChange={() => setChannel('copy')}
              />
              <span>
                <b>Copy the link</b>
                <span className="block text-xs text-tx-3">
                  You pass it on yourself. The link works for 7 days and is shown once.
                </span>
              </span>
            </label>
          </fieldset>
          <div className="flex flex-wrap justify-end gap-2.5 mt-1">
            <button className="btn ghost" onClick={() => setOpen(false)} disabled={busy}>
              Cancel
            </button>
            <button className="btn primary" onClick={handleInvite} disabled={busy || refused}>
              {busy ? 'Working…' : channel === 'email' ? 'Send invite' : 'Create link'}
            </button>
          </div>
        </div>
      </Popup>

      <Popup open={!!shown} onClose={() => setShown(null)} title="Invite link" width={520}>
        {shown && (
          <div className="flex flex-col gap-3.5">
            <span className="text-sm text-tx-2">
              Send this to {shown.email}. It works once and expires {utc(shown.expires)}.
            </span>
            <div className="font-mono text-xs break-all rounded-[10px] bg-bg2 border border-ln0 p-3 select-all">
              {shown.link}
            </div>
            <div className="settings-banner">
              <Icon name="info" size={14} /> Shown only now. Issuing a new link for this address cancels this one.
            </div>
            <div className="flex justify-end gap-2.5">
              <button className="btn ghost" onClick={() => setShown(null)}>
                Done
              </button>
              <button className="btn primary" onClick={copy}>
                <Icon name="copy" /> Copy link
              </button>
            </div>
          </div>
        )}
      </Popup>

      <ConfirmDialog
        open={!!revoking}
        title="Revoke invite?"
        body={`The link sent to ${revoking?.email ?? ''} stops working. You can invite them again later.`}
        confirmLabel="Revoke"
        busy={busy}
        onConfirm={handleRevoke}
        onClose={() => !busy && setRevoking(null)}
      />
    </SettingsCard>
  )
}
