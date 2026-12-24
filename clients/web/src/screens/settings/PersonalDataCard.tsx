import { useCallback, useEffect, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { aiConfigApi } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { Icon } from '../../shared/icons'
import { SettingsCard, Toggle } from '../../shared/ui'
import type { SectionProps } from './types'

/** Settings › AI models: the install-wide personal-data masking switch (#7002). Read-only without platform.write. */
export default function PersonalDataCard({ notify }: SectionProps) {
  const { hasPermission } = useAuth()
  const canEdit = hasPermission('platform.write')
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    setFailed(null)
    aiConfigApi
      .getPersonalDataMasking()
      .then((res) => setEnabled(res.data.enabled))
      .catch((e) => setFailed(errorText(e, 'Could not load the setting.')))
  }, [])
  useEffect(load, [load])

  const change = async (on: boolean) => {
    setBusy(true)
    try {
      const res = await aiConfigApi.setPersonalDataMasking(on)
      setEnabled(res.data.enabled)
      notify('ok', `Personal-data masking switched ${on ? 'on' : 'off'}.`)
    } catch (e) {
      notify('err', errorText(e, 'The setting was not saved.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <SettingsCard
      title="Personal data in model input"
      desc="What Vigil masks before log text reaches a model provider or an agent's stored tool results. Sign-in values are always masked."
    >
      {failed && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>{failed}</span>
        </div>
      )}
      <div className="lim-row">
        <span className="lim-row-title">
          Mask personal data
          <span>
            Payment card numbers become <code>[PAYMENT-CARD]</code>, IBANs <code>[BANK-ACCOUNT]</code> and US social security numbers{' '}
            <code>[US-SSN]</code>. Usernames, email addresses, IP addresses and hostnames stay readable. Only new model input and new tool
            results are masked; records already stored are not rewritten.
          </span>
        </span>
        <span className="lim-row-tag">{enabled === null ? (failed ? '—' : 'Loading…') : enabled ? 'On' : 'Off'}</span>
        <span className="lim-row-ctl flex justify-end">
          <Toggle label="Mask personal data" checked={!!enabled} disabled={busy || enabled === null || !canEdit} onChange={change} />
        </span>
      </div>
    </SettingsCard>
  )
}
