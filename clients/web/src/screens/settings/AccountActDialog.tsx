import { useState } from 'react'
import { Link } from 'react-router-dom'
import { ConfirmDialog } from '../../shared/ui'
import api from '../../services/api'
import { stepUpDetailOf } from '../../services/stepUp'
import type { User } from './useSettings'
import type { SectionProps } from './types'

export type AccountAct = 'deactivate' | 'reactivate' | 'restore' | 'delete'

const ACT_LABEL: Record<AccountAct, string> = {
  deactivate: 'Deactivate',
  reactivate: 'Reactivate',
  restore: 'Restore',
  delete: 'Delete',
}

// A person signs in; a service account only acts through its tokens, so say that instead.
const PERSON_BODY: Record<AccountAct, string> = {
  deactivate: 'Their sign-ins end and every token they hold is revoked. Reactivating later keeps their password and two-step sign-in, but not the tokens.',
  reactivate: 'They can sign in again with their password and two-step sign-in, and are told. Their old tokens stay revoked: new tokens must be minted.',
  restore: 'The account comes back deactivated, with its password and two-step sign-in, and they are told. Its tokens stay revoked. Reactivate it to let them sign in.',
  delete: 'Their sign-ins end and their tokens are revoked. The account is kept for the record, and someone with permission to delete accounts can restore it, deactivated.',
}
const SERVICE_BODY: Record<AccountAct, string> = {
  deactivate: 'Every token it holds is revoked, so whatever uses them stops working. Reactivating it later does not bring the tokens back: new tokens must be minted.',
  reactivate: 'Its old tokens stay revoked. Mint it a new token to put it back to work.',
  restore: 'The account comes back deactivated. Its tokens stay revoked: reactivate it and mint a new token to put it back to work.',
  delete: 'Every token it holds is revoked. The account is kept for the record, and someone with permission to delete accounts can restore it, deactivated.',
}

function errText(e: unknown, fallback: string): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : fallback
}

/** What the account owns that someone has to pick up, linked to Cases filtered to it. */
function OpenCases({ user }: { user: User }) {
  const hidden = user.open_cases_hidden ?? 0
  // restricted cases the viewer can't read: counted, never linked
  const hiddenNote = hidden > 0 && ` ${hidden} more restricted ${hidden === 1 ? 'case is' : 'cases are'} hidden.`
  if (!user.open_cases) {
    return hidden > 0
      ? <span>They own no open cases you can see.{hiddenNote}</span>
      : <span className="text-tx-3">They own no open cases.</span>
  }
  const n = user.open_cases
  return (
    <span>
      They own{' '}
      <Link className="underline" to={`/cases?owner=${encodeURIComponent(user.username)}`}>
        {n} open case{n === 1 ? '' : 's'}
      </Link>
      . Reassign {n === 1 ? 'it' : 'them'}.{hiddenNote}
    </span>
  )
}

/**
 * Confirms and runs a deactivate, reactivate, restore or delete on one account. The one copy
 * shared by the accounts table and the Service accounts card; step-up goes through the api client.
 */
export default function AccountActDialog({
  target,
  notify,
  onClose,
  onDone,
}: {
  target: { user: User; act: AccountAct } | null
  notify: SectionProps['notify']
  onClose: () => void
  onDone: () => void
}) {
  const [busy, setBusy] = useState(false)
  const u = target?.user
  const act = target?.act
  const service = u?.principal_kind === 'service_account'

  const run = async () => {
    if (!u || !act) return
    setBusy(true)
    try {
      const id = encodeURIComponent(u.user_id)
      if (act === 'delete') {
        await api.delete(`/users/${id}`)
        notify('ok', `Deleted ${u.username}.`)
      } else {
        const { data } = await api.post<User & { new_tokens_required?: boolean }>(`/users/${id}/${act}`)
        notify(
          'ok',
          act === 'deactivate'
            ? `Deactivated ${u.username}. ${service ? 'Its' : 'Their sign-ins ended and their'} tokens were revoked.`
            : act === 'reactivate'
              ? `Reactivated ${u.username}.${data.new_tokens_required || service ? ' New tokens must be minted.' : ''}`
              : `Restored ${u.username}. The account is deactivated until you reactivate it.`,
        )
      }
      onClose()
      onDone()
    } catch (e) {
      if (!stepUpDetailOf(e)) notify('err', errText(e, `Failed to ${act} ${u.username}`))
    } finally {
      setBusy(false)
    }
  }

  return (
    <ConfirmDialog
      open={!!target}
      title={u && act ? `${ACT_LABEL[act]} ${u.username}?` : ''}
      danger={act === 'deactivate' || act === 'delete'}
      body={
        u &&
        act && (
          <div className="flex flex-col gap-2.5">
            <span>{(service ? SERVICE_BODY : PERSON_BODY)[act]}</span>
            {(act === 'deactivate' || act === 'delete') && <OpenCases user={u} />}
          </div>
        )
      }
      confirmLabel={act ? ACT_LABEL[act] : ''}
      busy={busy}
      onConfirm={run}
      onClose={() => !busy && onClose()}
    />
  )
}
