import { useCallback, useEffect, useState } from 'react'
import { analyticsApi, type AnalyticsPayload, type AnalyticsWindow, type ScoreAnalytics } from '../../services/api'
import { errorText } from '../../shared/errorText'

export type LoadPhase = 'loading' | 'ready' | 'error'

/** One read per window; a newer window cancels the read before it. `skip` holds it (an invalid custom range). */
function useWindowRead<T>(
  read: (signal: AbortSignal) => Promise<{ data: T }>,
  key: string,
  skip: boolean,
  failure: string,
) {
  const [data, setData] = useState<T | null>(null)
  const [phase, setPhase] = useState<LoadPhase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    if (skip) return
    const ctrl = new AbortController()
    setPhase('loading')
    setError(null)
    read(ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return
        setData(res.data)
        setPhase('ready')
      })
      .catch((e) => {
        if (ctrl.signal.aborted) return
        setError(errorText(e, failure))
        setPhase('error')
      })
    return () => ctrl.abort()
    // `read` closes over what `key` names; the key alone decides when to read again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, skip, reloadKey])

  return { data, phase, error, reload }
}

const windowKey = (w: AnalyticsWindow) => `${w.range}|${w.from ?? ''}|${w.to ?? ''}`

/** GET /analytics for the Findings tab. */
export function useAnalytics(window: AnalyticsWindow, skip = false) {
  return useWindowRead<AnalyticsPayload>(
    (signal) => analyticsApi.getAnalytics(window, signal),
    windowKey(window),
    skip,
    'The findings metrics did not load.',
  )
}

/** GET /analytics/scores for the Scoring tab, one source or all. */
export function useScoreAnalytics(window: AnalyticsWindow, dataSource: string | null, skip = false) {
  return useWindowRead<ScoreAnalytics>(
    (signal) => analyticsApi.getScoreAnalytics(window, dataSource, signal),
    `${windowKey(window)}|${dataSource ?? ''}`,
    skip,
    'The score metrics did not load.',
  )
}
