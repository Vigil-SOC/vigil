import { useCallback, useEffect, useState } from 'react'
import { analyticsApi, type AnalyticsPayload, type AnalyticsRange } from '../../services/api'
import { errorText } from '../../shared/errorText'
import type { Phase } from '../cases/useCases'
import { refusalOf } from '../../shared/decisionOffer'

/** GET /analytics for the range; a newer range cancels the read before it.
 *  A payload is kept with the range that produced it: a refresh of the same
 *  range keeps it on screen while it loads, another range shows none until its own. */
export function useAnalytics(range: AnalyticsRange) {
  const [loaded, setLoaded] = useState<{ range: AnalyticsRange; data: AnalyticsPayload } | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    const ctrl = new AbortController()
    setPhase('loading')
    setError(null)
    analyticsApi
      .getAnalytics(range, ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return
        setLoaded({ range, data: res.data })
        setPhase('ready')
      })
      .catch((e) => {
        if (ctrl.signal.aborted) return
        setError(errorText(e, 'The findings metrics did not load.'))
        setRefused(refusalOf(e) === 'permission')
        setPhase('error')
      })
    return () => ctrl.abort()
  }, [range, reloadKey])

  return { data: loaded?.range === range ? loaded.data : null, phase, error, refused, reload }
}
