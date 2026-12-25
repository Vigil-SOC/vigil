import { useCallback, useEffect, useState } from 'react'
import { Icon } from '../../shared/icons'
import { ConfirmDialog, SettingsCard } from '../../shared/ui'
import api from '../../services/api'
import { useAuth } from '../../contexts/AuthContext'
import { stepUpDetailOf } from '../../services/stepUp'
import type { SectionProps } from './types'

/** When pseudonyms last changed, and the action that changes every one of them now. */
export default function HiddenIdentitiesCard({ notify }: SectionProps) {
  const { can } = useAuth()
  const [changedAt, setChangedAt] = useState<string | null | undefined>(undefined)
  const [asking, setAsking] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    api
      .get<{ changed_at: string | null }>('/hidden-identities/pseudonyms')
      .then(({ data }) => setChangedAt(data.changed_at))
      .catch(() => setChangedAt(null))
  }, [])
  useEffect(load, [load])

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

  return (
    <SettingsCard
      title="Hidden identities"
      desc="People whose role hides identities see pseudonyms in place of real names and addresses. A pseudonym stays the same until it is changed here."
      actions={
        can('post /api/hidden-identities/pseudonyms/rotate') && (
          <button className="btn" onClick={() => setAsking(true)}>
            <Icon name="refresh" /> Change every pseudonym
          </button>
        )
      }
    >
      <p className="text-sm text-tx-2 m-0">
        {changedAt === undefined
          ? 'Loading…'
          : changedAt
            ? `Pseudonyms last changed on ${new Date(changedAt).toLocaleDateString([], { day: 'numeric', month: 'long', year: 'numeric' })}.`
            : 'When pseudonyms last changed isn’t known.'}
      </p>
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
