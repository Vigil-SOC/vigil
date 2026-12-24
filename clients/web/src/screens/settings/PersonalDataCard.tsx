/* Settings · AI models — the install-wide switch that masks personal data in what
   models read (#7002). Off by default; docs/model-input-masking.md says what each type matches. */
import { useEffect, useState } from 'react'
import { aiConfigApi } from '../../services/api'
import { EmptyState, SettingsCard, ToggleRow } from '../../shared/ui'
import { useAuth } from '../../contexts/AuthContext'
import type { SectionProps } from './types'

// A placeholder kept on one line, as the model reads it.
const Marker = ({ text }: { text: string }) => <span className="font-mono whitespace-nowrap">{text}</span>

export default function PersonalDataCard({ notify }: SectionProps) {
  const { can } = useAuth()
  const canWrite = can('put /api/ai/personal-data-masking')
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    aiConfigApi.getPersonalDataMasking().then(
      (r) => setEnabled(r.data.enabled),
      () => setFailed('The setting could not be read.'),
    )
  }, [])

  const save = async (on: boolean) => {
    setSaving(true)
    try {
      const r = await aiConfigApi.setPersonalDataMasking(on)
      setEnabled(r.data.enabled)
      notify('ok', `Personal-data masking ${r.data.enabled ? 'on' : 'off'}. It applies from the next agent run and model call.`)
    } catch {
      notify('err', `Could not switch personal-data masking ${on ? 'on' : 'off'}.`)
    }
    setSaving(false)
  }

  return (
    <SettingsCard
      id="personal-data"
      title="Personal data in model input"
      desc={
        <>
          Payment card numbers, IBANs and US social security numbers in log text are replaced with <Marker text="[PAYMENT-CARD]" />,{' '}
          <Marker text="[BANK-ACCOUNT]" /> and <Marker text="[US-SSN]" /> before a model reads them or an agent’s tool result is stored.
        </>
      }
    >
      {failed && <EmptyState error compact icon="alert" title="Couldn’t load the setting" body={failed} />}
      {enabled !== null && (
        <ToggleRow
          label="Mask personal data"
          hint={`${enabled ? 'On' : 'Off'}. Usernames, email addresses, IP addresses and hostnames stay readable. Records already stored are not rewritten.${canWrite ? '' : ' Changing this needs the platform write permission.'}`}
          checked={enabled}
          disabled={!canWrite || saving}
          onChange={(on) => void save(on)}
        />
      )}
    </SettingsCard>
  )
}
