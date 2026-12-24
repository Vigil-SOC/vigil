import { useCallback } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { errorText } from '../../shared/errorText'

/** A failed read: a refusal says so in words (never a permission key); anything else, a 404 included, is the server's own words. */
export const readFailure = (err: unknown, what: string, fallback: string) =>
  refusalOf(err) ? `Your access doesn't let you read ${what}.` : errorText(err, fallback)

export const ACCESS_CHANGED = 'Your access no longer allows this, so it was not done.'

/** A failed action: a missing permission re-reads who the person is (so the control goes) and offers no Retry; else the server's words. */
export function useActionFail() {
  const { refreshUser } = useAuth()
  return useCallback((err: unknown, fallback: string) => {
    if (refusalOf(err) !== 'permission') return { text: errorText(err, fallback), refused: false }
    void refreshUser()
    return { text: ACCESS_CHANGED, refused: true }
  }, [refreshUser])
}
