import { useCallback } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { errMsg } from './runRead'

/** A read the server refused for a missing permission, in words; null for any other failure. */
export const readRefused = (e: unknown, what: string): string | null =>
  refusalOf(e) === 'permission' ? `Your role can’t read ${what}.` : null

/** The words for a failed change. A missing permission (the role changed since the page loaded) re-reads who the
 *  person is, so the control goes, and says what they can no longer do; anything else is the server's own words. */
export function useFailText(): (e: unknown, doing: string) => string {
  const { refreshUser } = useAuth()
  return useCallback((e, doing) => {
    if (refusalOf(e) !== 'permission') return errMsg(e)
    void refreshUser()
    return `Your role can no longer ${doing}.`
  }, [refreshUser])
}
