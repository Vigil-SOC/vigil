import { useEffect, useState } from 'react'
import { day1Api } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { ToggleRow } from '../../shared/ui'
import { stepUpDetailOf } from '../../services/stepUp'

type Switches = Schema<'IdentityFindings'>
type Condition = keyof Switches

const CONDITIONS: { id: Condition; label: string; hint: string }[] = [
  { id: 'no_owner', label: 'No owner', hint: 'Entra only: Okta, AWS and Google Cloud record no owner.' },
  { id: 'unused', label: 'Unused', hint: 'Entra, AWS and Google Cloud: Okta records no last use.' },
  { id: 'old_credential', label: 'Old credential', hint: 'Entra, Okta, AWS and Google Cloud.' },
  { id: 'expiring', label: 'Expiring credential', hint: 'Entra and Google Cloud: Okta secrets and AWS keys carry no end date.' },
]

/** The identity card's Finding switches (#6580): one per application identity condition. */
export function IdentityFindingsPanel() {
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('platform.write')
  const [switches, setSwitches] = useState<Switches | null>(null)
  const [saving, setSaving] = useState<Condition | null>(null)
  const [problem, setProblem] = useState<string | null>(null)

  useEffect(() => {
    day1Api.identityFindings().then(
      ({ data }) => setSwitches(data),
      (error: unknown) => {
        // A reader without platform.read sees the report, not the switches.
        const status = (error as { response?: { status?: number } }).response?.status
        if (status !== 403) setProblem(errorText(error, 'The identity Finding switches could not be read.'))
      },
    )
  }, [])

  if (!switches) return problem ? <p role="alert">{problem}</p> : null

  const set = async (id: Condition, on: boolean) => {
    setSaving(id)
    setProblem(null)
    try {
      const { data } = await day1Api.setIdentityFindings({ [id]: on })
      setSwitches(data)
    } catch (error) {
      if (!stepUpDetailOf(error)) setProblem(errorText(error, 'The identity Finding switch was not saved.'))
    } finally {
      setSaving(null)
    }
  }

  return (
    <div className="d1-kev">
      <p className="d1-sub">Findings</p>
      <p className="d1-facts">
        While a condition is on, each read raises one Finding for each application identity meeting it. An identity
        already raised for a condition, open or closed, is not raised again. All are off until switched on.
      </p>
      {CONDITIONS.map((c) => (
        <ToggleRow
          key={c.id}
          label={c.label}
          hint={`${switches[c.id] ? 'On' : 'Off'}. ${c.hint}`}
          checked={switches[c.id]}
          disabled={!canWrite || saving !== null}
          onChange={(on) => void set(c.id, on)}
        />
      ))}
      {!canWrite && <p className="d1-facts">Changing them needs platform.write.</p>}
      {problem && <p role="alert">{problem}</p>}
    </div>
  )
}
