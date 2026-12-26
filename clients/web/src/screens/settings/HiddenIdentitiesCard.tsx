import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { ConfirmDialog, SettingsCard, ToggleRow } from '../../shared/ui'
import { useAuth } from '../../contexts/AuthContext'
import api, { hiddenIdentitiesApi } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { stepUpDetailOf } from '../../services/stepUp'
import type { SectionProps } from './types'

/** Said to admins while the setting is off and a role hides identities (#7122). */
export const SHARED_CHANNELS_OFF =
  'Identities are not hidden in what Vigil sends to Slack, Teams, PagerDuty and Jira, so people there see what a role without entities.clear does not.'

interface Reading {
  sampled_findings: number
  internal_builtin: number
  internal_declared: number
  external: number
  top_external: { address: string; findings: number }[]
}

/**
 * When pseudonyms last changed, the action that changes every one of them now,
 * what people whose role lacks entities.clear are shown of network addresses,
 * and how Vigil reads the addresses in recent findings. Real addresses appear
 * here, so the address panel is for holders of entities.clear only.
 */
export default function HiddenIdentitiesCard({ notify }: SectionProps) {
  const { can } = useAuth()
  const canSave = can('put /api/hidden-identities/settings')
  const canEditShared = can('put /api/hidden-identities/shared-channels')
  const canReadSettings = can('get /api/hidden-identities/settings')
  const canReadAddresses = can('get /api/hidden-identities/address-reading')
  const [changedAt, setChangedAt] = useState<string | null | undefined>(undefined)
  const [asking, setAsking] = useState(false)
  const [busy, setBusy] = useState(false)
  const [hideExternal, setHideExternal] = useState<boolean | null>(null)
  const [reading, setReading] = useState<Reading | null>(null)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [sharedChannels, setSharedChannels] = useState<boolean | null>(null)
  const [sharedFailed, setSharedFailed] = useState<string | null>(null)
  const [sharedBusy, setSharedBusy] = useState(false)

  const loadShared = useCallback(() => {
    setSharedFailed(null)
    hiddenIdentitiesApi
      .getSharedChannels()
      .then((res) => setSharedChannels(res.data.enabled))
      .catch((e) => setSharedFailed(errorText(e, 'Could not load the setting.')))
  }, [])
  useEffect(loadShared, [loadShared])

  const changeShared = async (on: boolean) => {
    setSharedBusy(true)
    try {
      const res = await hiddenIdentitiesApi.setSharedChannels(on)
      setSharedChannels(res.data.enabled)
      notify('ok', `Hide identities in shared channels switched ${on ? 'on' : 'off'}.`)
    } catch (e) {
      notify('err', errorText(e, 'The setting was not saved.'))
    } finally {
      setSharedBusy(false)
    }
  }

  const loadPseudonyms = useCallback(() => {
    api
      .get<{ changed_at: string | null }>('/hidden-identities/pseudonyms')
      .then(({ data }) => setChangedAt(data.changed_at))
      .catch(() => setChangedAt(null))
  }, [])

  const loadSettings = useCallback(() => {
    if (!canReadSettings && !canReadAddresses) return
    setError('')
    const jobs: Promise<void>[] = []
    if (canReadSettings) {
      jobs.push(
        api.get('/hidden-identities/settings').then((s) => {
          setHideExternal(s.data.hide_external_ips)
        }),
      )
    }
    if (canReadAddresses) {
      jobs.push(
        api.get('/hidden-identities/address-reading').then((r) => {
          setReading(r.data)
        }),
      )
    }
    Promise.all(jobs).catch((e) => setError(e?.response?.data?.detail || e?.message || 'request failed'))
  }, [canReadSettings, canReadAddresses])

  useEffect(loadPseudonyms, [loadPseudonyms])
  useEffect(loadSettings, [loadSettings])

  const rotate = async () => {
    setBusy(true)
    try {
      const { data } = await api.post<{ changed_at: string | null }>('/hidden-identities/pseudonyms/rotate')
      setChangedAt(data.changed_at)
      setAsking(false)
      notify('ok', 'Every pseudonym changed.')
    } catch (e) {
      // the confirmation dialog handles a step-up; its retry resolves this call
      if (!stepUpDetailOf(e)) notify('err', 'Couldn’t change the pseudonyms. Nothing changed.')
    } finally {
      setBusy(false)
    }
  }

  const toggle = async (value: boolean) => {
    setSaving(true)
    try {
      const { data } = await api.put('/hidden-identities/settings', { hide_external_ips: value })
      setHideExternal(data.hide_external_ips)
      notify('ok', value ? 'External IPs are now hidden too.' : 'External IPs are readable again.')
    } catch (e) {
      const err = e as { message?: string; response?: { data?: { detail?: unknown } } }
      const detail = err?.response?.data?.detail
      notify('err', (typeof detail === 'string' && detail) || err?.message || 'Failed to save the setting.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <SettingsCard
      title="Hidden identities"
      desc="People whose role hides identities see pseudonyms in place of real names and addresses. A pseudonym stays the same until it is changed here. Internal addresses are always hidden; loopback, link-local and multicast stay readable."
      actions={
        can('post /api/hidden-identities/pseudonyms/rotate') && (
          <button className="btn" onClick={() => setAsking(true)}>
            <Icon name="refresh" /> Change every pseudonym
          </button>
        )
      }
    >
      {sharedFailed && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>{sharedFailed}</span>
        </div>
      )}
      {sharedChannels === false && (
        <div className="settings-banner info items-start mb-3">
          <Icon name="info" size={14} />
          <span className="min-w-0">{SHARED_CHANNELS_OFF}</span>
        </div>
      )}
      <div className="flex flex-col gap-5 max-w-[640px]">
        <ToggleRow
          label="Hide identities in shared channels"
          hint="Case notices to Slack and Teams, Ask Vigil answers in a case thread, PagerDuty pages for proposed containment and Jira exports show pseudonyms in place of real users, hosts, email addresses and internal IP addresses. A message that can’t be checked is not sent; a PagerDuty page then goes out with no case detail. Agent tools that post to Slack or Teams are not changed. On for new installs; an upgraded install keeps it off until an admin switches it on."
          checked={sharedChannels === true}
          disabled={sharedBusy || sharedChannels === null || !canEditShared}
          onChange={changeShared}
        />
        <p className="text-sm text-tx-2 m-0">
          {changedAt === undefined
            ? 'Loading…'
            : changedAt
              ? `Pseudonyms last changed on ${new Date(changedAt).toLocaleDateString([], { day: 'numeric', month: 'long', year: 'numeric' })}.`
              : 'When pseudonyms last changed isn’t known.'}
        </p>
        {(canReadSettings || canReadAddresses) &&
          (error ? (
            <div className="flex items-center gap-2.5 text-sm text-tx-3">
              Couldn’t load hidden-identity settings: {error}
              <button className="btn ghost" onClick={loadSettings}>Retry</button>
            </div>
          ) : (
            <>
              {canReadSettings && (
                <ToggleRow
                  label="Hide external IPs too"
                  hint="Off, an external address stays readable. On, every address reads as internal · IP-… or external · IP-…, with no zone or role words."
                  checked={hideExternal === true}
                  disabled={hideExternal === null || saving || !canSave}
                  onChange={toggle}
                />
              )}
              {canReadAddresses && (
                <div className="flex flex-col gap-2">
                  <h4 className="text-sm font-semibold">How addresses read</h4>
                  {reading === null ? (
                    <span className="text-sm text-tx-3">Loading…</span>
                  ) : (
                    <>
                      <p className="text-sm text-tx-2">
                        From the addresses in the {reading.sampled_findings} most recent findings:{' '}
                        <b>{reading.internal_builtin}</b> read as internal by the built-in rule (private and shared
                        address space), <b>{reading.internal_declared}</b> as internal by a declared site zone, and{' '}
                        <b>{reading.external}</b> as external.
                      </p>
                      {reading.top_external.length > 0 && (
                        <div className="flex flex-col gap-1">
                          <span className="text-xs text-tx-3">Most frequent external addresses, by findings</span>
                          <ul className="flex flex-col gap-1 list-none p-0 m-0">
                            {reading.top_external.map((a) => (
                              <li key={a.address} className="flex justify-between gap-3 text-sm">
                                <span className="mono break-all">{a.address}</span>
                                <span className="text-tx-3">{a.findings}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                      <p className="text-xs text-tx-3">
                        IPv6 ranges and public ranges your organisation owns read as external until they are declared in{' '}
                        <Link className="underline" to="/settings?section=autoinvestigate">Site context</Link>{' '}
                        (Limits &amp; autonomy › Advanced) as a <span className="mono">cidr:</span> zone.
                      </p>
                    </>
                  )}
                </div>
              )}
            </>
          ))}
      </div>
      <ConfirmDialog
        open={asking}
        title="Change every pseudonym?"
        danger
        body={
          <div className="flex flex-col gap-2.5">
            <span>Everyone gets a new pseudonym. This breaks “the same user again” across everything people have seen: a pseudonym someone noted before no longer matches the one they see now.</span>
            <span>Replicas may briefly show different pseudonyms while the change settles.</span>
          </div>
        }
        confirmLabel="Change every pseudonym"
        busy={busy}
        onConfirm={rotate}
        onClose={() => !busy && setAsking(false)}
      />
    </SettingsCard>
  )
}
