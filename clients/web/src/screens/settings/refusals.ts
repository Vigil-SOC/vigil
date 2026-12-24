import { useCallback } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { errorText } from '../../shared/errorText'

// Team & access words for a refusal that still got through (#7041). No permission key, no Retry.
export const NO_LONGER = 'Your role no longer allows this, so nothing changed. What you typed is kept.'

// What directory sync and its group mapping need beyond reading the single sign-on card.
export const SYNC_NEEDS = 'Changing directory sync or its group mapping also needs access to change users and manage teams.'

// Where a role list leaves some out. Words, not keys: no permission or role name.
export const ROLES_LEFT_OUT = 'Roles granting access you don’t hold are left out: you can give only access you hold yourself.'

// A service account given a role that reads the audit trail: the giver must also hold audit.forward.
export const AUDIT_TO_MACHINE =
  'Giving a service account a role that reads the audit trail also needs access to forward the audit trail.'

/** The server's words for a failure, a validation list included. */
export function detailText(err: unknown, fallback: string): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (Array.isArray(detail)) return detail.map((d) => (d as { msg?: string })?.msg || JSON.stringify(d)).join(', ')
  return errorText(err, fallback)
}

/** A failed write's words. A missing permission re-reads who the person is, so the control goes. */
export function useFailText(): (err: unknown, fallback: string) => string {
  const { refreshUser } = useAuth()
  return useCallback(
    (err, fallback) => {
      if (refusalOf(err) !== 'permission') return detailText(err, fallback)
      // the role is unchanged: this one rule asks for a second permission (users.py)
      if (errorText(err, '').endsWith('to give audit.read to a service account')) return AUDIT_TO_MACHINE
      void refreshUser()
      return NO_LONGER
    },
    [refreshUser],
  )
}

/** A failed read's words: a refusal says it was refused, anything else that it failed. */
export const readFailText = (err: unknown, refused: string, fallback: string) =>
  refusalOf(err) === 'permission' ? refused : detailText(err, fallback)
