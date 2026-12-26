import { useCallback, useEffect, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { hiddenIdentitiesApi } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { Icon } from '../../shared/icons'
import { SettingsCard, Toggle } from '../../shared/ui'
import type { SectionProps } from './types'

/** Said to admins while the setting is off and a role hides identities (#7122). */
export const SHARED_CHANNELS_OFF =
  'Identities are not hidden in what Vigil sends to Slack, Teams, PagerDuty and Jira, so people there see what a role without entities.clear does not.'

/** Settings › System: the install-wide switch for identities in shared channels. Read-only without platform.write. */
export default function HiddenIdentitiesCard({ notify }: SectionProps) {
  const { hasPermission } = useAuth()
  const canEdit = hasPermission('platform.write')
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    setFailed(null)
    hiddenIdentitiesApi
      .getSharedChannels()
      .then((res) => setEnabled(res.data.enabled))
      .catch((e) => setFailed(errorText(e, 'Could not load the setting.')))
  }, [])
  useEffect(load, [load])

  const change = async (on: boolean) => {
    setBusy(true)
    try {
      const res = await hiddenIdentitiesApi.setSharedChannels(on)
      setEnabled(res.data.enabled)
      notify('ok', `Hide identities in shared channels switched ${on ? 'on' : 'off'}.`)
    } catch (e) {
      notify('err', errorText(e, 'The setting was not saved.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <SettingsCard
      title="Hidden identities"
      desc="Roles without entities.clear see pseudonyms in place of real users, hosts, email addresses and internal IP addresses."
    >
      {failed && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>{failed}</span>
        </div>
      )}
      {enabled === false && (
        <div className="settings-banner info items-start mb-3">
          <Icon name="info" size={14} />
          <span className="min-w-0">{SHARED_CHANNELS_OFF}</span>
        </div>
      )}
      <div className="lim-row">
        <span className="lim-row-title">
          Hide identities in shared channels
          <span>
            Case notices to Slack and Teams, Ask Vigil answers in a case thread, PagerDuty pages for proposed containment and Jira exports
            show pseudonyms in place of real users, hosts, email addresses and internal IP addresses. A message that can&rsquo;t be checked is not
            sent; a PagerDuty page then goes out with no case detail. Agent tools that post to Slack or Teams are not changed. On for new
            installs; an upgraded install keeps it off until an admin switches it on.
          </span>
        </span>
        <span className="lim-row-tag">{enabled === null ? (failed ? '—' : 'Loading…') : enabled ? 'On' : 'Off'}</span>
        <span className="lim-row-ctl flex justify-end">
          <Toggle
            label="Hide identities in shared channels"
            checked={!!enabled}
            disabled={busy || enabled === null || !canEdit}
            onChange={change}
          />
        </span>
      </div>
    </SettingsCard>
  )
}
