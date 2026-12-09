import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useAuth } from './AuthContext'
import { sourceProfileApi, type SourceCapabilities, type SourceProfile, type SourceProfileSource } from '../services/api'
import { FALLBACK_CAPABILITIES } from '../data/sourceCapabilities'
import { pollWhileVisible } from '../utils/pollWhileVisible'

/** The window the console lays itself out by. */
const PROFILE_WINDOW = '30d'
// sources come and go slowly; a new one shows within minutes without a reload
const REFRESH_MS = 5 * 60_000

interface SourceProfileValue {
  /** null until the first read lands, and when it can't be read */
  profile: SourceProfile | null
  /** the profile's, else FALLBACK_CAPABILITIES: what the console showed before it knew */
  capabilities: SourceCapabilities
  sources: SourceProfileSource[]
  /** true once a profile has been read; screens that only add things wait for it */
  known: boolean
  loading: boolean
  error: string | null
  reload: () => void
}

const Ctx = createContext<SourceProfileValue>({
  profile: null,
  capabilities: FALLBACK_CAPABILITIES,
  sources: [],
  known: false,
  loading: false,
  error: null,
  reload: () => {},
})

/** The connected sources and what their data can fill. Outside the provider it answers the fallback. */
export function useSourceProfile(): SourceProfileValue {
  return useContext(Ctx)
}

export function SourceProfileProvider({ children }: { children: ReactNode }) {
  const { isAuthenticated, hasPermission } = useAuth()
  const canRead = isAuthenticated && hasPermission('findings.read')
  const [profile, setProfile] = useState<SourceProfile | null>(null)
  const [loading, setLoading] = useState(canRead)
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    if (!canRead) {
      setProfile(null)
      setLoading(false)
      return
    }
    let ctrl: AbortController | null = null
    const read = (first: boolean) => {
      ctrl?.abort()
      const mine = new AbortController()
      ctrl = mine
      if (first) setLoading(true)
      sourceProfileApi
        .getSourceProfile(PROFILE_WINDOW, mine.signal)
        .then((res) => {
          if (mine.signal.aborted) return
          setProfile(res.data)
          setError(null)
        })
        .catch((e) => {
          if (mine.signal.aborted) return
          // keep the last good profile through a background blip
          setError((e as { message?: string })?.message || 'The source profile did not load.')
        })
        .finally(() => {
          if (!mine.signal.aborted) setLoading(false)
        })
    }
    read(true)
    const stop = pollWhileVisible(() => read(false), REFRESH_MS)
    return () => {
      stop()
      ctrl?.abort()
    }
  }, [canRead, reloadKey])

  const value = useMemo<SourceProfileValue>(
    () => ({
      profile,
      capabilities: profile?.capabilities ?? FALLBACK_CAPABILITIES,
      sources: profile?.sources ?? [],
      known: profile !== null,
      loading,
      error,
      reload,
    }),
    [profile, loading, error, reload],
  )
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}
