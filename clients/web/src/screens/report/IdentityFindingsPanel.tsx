import { useEffect, useState } from 'react'
import { day1Api } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { ToggleRow } from '../../shared/ui'
import { stepUpDetailOf } from '../../services/stepUp'
import { refusalOf } from '../../shared/decisionOffer'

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
  const { can, refreshUser } = useAuth()
  const canWrite = can('put /api/day1-report/selection/identity-findings')
  const [switches, setSwitches] = useState<Switches | null>(null)
  const [saving, setSaving] = useState<Condition | null>(null)
  const [problem, setProblem] = useState<string | null>(null)

  useEffect(() => {
    day1Api.identityFindings().then(
      ({ data }) => setSwitches(data),
      (error: unknown) =>
        setProblem(
          refusalOf(error) === 'permission'
            ? 'The identity Finding switches are not shown: your role can’t read them.'
            : errorText(error, 'The identity Finding switches could not be read.'),
        ),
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
      if (refusalOf(error) === 'permission') {
        // re-read who this is, so the switches turn into plain values
        void refreshUser()
        setProblem('Your role can no longer change the identity Finding switches.')
      } else if (!stepUpDetailOf(error)) setProblem(errorText(error, 'The identity Finding switch was not saved.'))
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
      {CONDITIONS.map((c) =>
        canWrite ? (
          <ToggleRow
            key={c.id}
            label={c.label}
            hint={`${switches[c.id] ? 'On' : 'Off'}. ${c.hint}`}
            checked={switches[c.id]}
            disabled={saving !== null}
            onChange={(on) => void set(c.id, on)}
          />
        ) : (
          <PlainRow key={c.id} label={c.label} hint={c.hint} value={switches[c.id] ? 'On' : 'Off'} />
        ),
      )}
      {!canWrite && <p className="d1-facts">Changing them needs access to change platform settings.</p>}
      {problem && <p role="alert">{problem}</p>}
    </div>
  )
}

/** A switch shown as its value, for a reader who may not change it. */
export function PlainRow({ label, hint, value }: { label: string; hint?: string; value: string }) {
  return (
    <div className="toggle-row">
      <div className="toggle-row-text">
        <span className="toggle-row-label">{label}</span>
        {hint && <span className="toggle-row-hint">{hint}</span>}
      </div>
      <span className="shrink-0 text-xs font-medium text-tx-2">{value}</span>
    </div>
  )
}
