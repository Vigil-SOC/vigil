import { useCallback, type ReactNode } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { errorText } from '../../shared/errorText'

// What access changes a card, in words: no permission key, no role name.
export const CHANGES_PLATFORM = 'Changing these takes access to change platform settings.'
export const CHANGES_INTEGRATIONS = 'Changing these takes access to change integrations.'
export const CHANGES_CASES = 'Changing SLA policies takes access to change cases.'
export const CHANGES_RULES = 'Changing rule sources takes access to change detection rules.'

/** The one line per card saying what access changes what it shows. */
export function AccessNote({ children }: { children: ReactNode }) {
  return <p className="text-xs text-tx-3 mt-2">{children}</p>
}

/** The parts of an access line that apply, joined into one sentence. */
export const needs = (parts: (string | false)[]) => {
  const said = parts.filter(Boolean) as string[]
  return said.length ? `${said.join('; ').replace(/^./, (c) => c.toUpperCase())}.` : ''
}

// A fallback given as a function is the caller's own words for any other failure, used as they are;
// a string is the fallback when the server gave no reason of its own.
type Fallback = string | (() => string)
const otherwise = (err: unknown, fallback: Fallback) => (typeof fallback === 'function' ? fallback() : errorText(err, fallback))

/** A failed read: a refusal for a missing permission says so in the caller's words (no retry), anything else as the server said it. */
export const readFailure = (err: unknown, refused: string, fallback: Fallback): { text: string; refused: boolean } =>
  refusalOf(err) === 'permission' ? { text: refused, refused: true } : { text: otherwise(err, fallback), refused: false }

/** A failed write's words. A missing permission re-reads who the person is, so the control that
 * sent it goes; ``refused`` tells the caller not to offer a retry, and to keep what was typed. */
export function useWriteFailure() {
  const { refreshUser } = useAuth()
  return useCallback(
    (err: unknown, refused: string, fallback: Fallback): { text: string; refused: boolean } => {
      if (refusalOf(err) !== 'permission') return { text: otherwise(err, fallback), refused: false }
      void refreshUser()
      return { text: refused, refused: true }
    },
    [refreshUser],
  )
}
