import { useCallback, useEffect, useState } from 'react'
import { casesApi, findingsApi, type ExclusionView } from '../../services/api'
import { pollWhileVisible } from '../../shared/pollWhileVisible'
import { mapApiFinding, type ApiFinding } from '../../data/mappers'
import type { Finding } from '../../data/data'
import type { Phase } from '../cases/useCases'

export type { Phase } from '../cases/useCases'

/** polls in the background, so new findings appear live. Findings naming an
 *  analyst-excluded IP are hidden unless the view asks for them. */
export function useFindings(exclusions: ExclusionView = 'hide') {
  const [rows, setRows] = useState<Finding[]>([])
  const [total, setTotal] = useState(0)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [staleAsOf, setStaleAsOf] = useState<Date | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    const controller = new AbortController()
    let pending = false
    let lastSuccess: Date | null = null

    // silent = background poll, so the loading state doesn't flash
    const fetchFindings = (silent: boolean) => {
      // A slow poll must not race a visibility change or the next interval.
      if (pending) return
      pending = true
      if (!silent) {
        setStaleAsOf(null)
        setPhase('loading')
        setError(null)
      }
      findingsApi
        .getAll({ limit: 1000, exclusions }, controller.signal)
        .then((res) => {
          if (controller.signal.aborted) return
          const list = (res.data?.findings || []) as ApiFinding[]
          const count = res.data?.total ?? list.length
          if (count > 0 && !list.length) throw new Error('Findings were counted but no rows loaded. Try refreshing.')
          setRows(list.map(mapApiFinding))
          setTotal(count)
          lastSuccess = new Date()
          setStaleAsOf(null)
          setError(null)
          setPhase('ready')
        })
        .catch((e) => {
          if (controller.signal.aborted) return
          if (lastSuccess) {
            setStaleAsOf(lastSuccess)
            return
          }
          setError((e as { message?: string })?.message || 'Failed to load findings')
          setPhase('error')
        })
        .finally(() => { pending = false })
    }

    fetchFindings(false)
    const stop = pollWhileVisible(() => fetchFindings(true), 10_000)
    return () => {
      controller.abort()
      stop()
    }
  }, [reloadKey, exclusions])

  return { rows, total, phase, error, reload, staleAsOf }
}

interface DashKpis {
  findingsTotal: number
  findingsCritical: number
  findingsHigh: number
  casesTotal: number
  casesOpen: number
  casesInvestigating: number
  /** restricted cases this reader can't see, not counted above */
  casesHidden: number
}

interface FindingsSummary {
  total?: number
  by_severity?: Record<string, number>
}

/** the summary endpoints, so these are true totals and not the capped list */
export function useDashboardKpis() {
  const [kpis, setKpis] = useState<DashKpis | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let pending: AbortController | null = null

    const fetchKpis = () => {
      if (pending) return
      const controller = new AbortController()
      pending = controller
      const { signal } = controller
      // excluded findings are not counted: the KPIs describe the queue
      Promise.all([findingsApi.getSummary({ exclusions: 'hide' }, signal), casesApi.getSummary(signal)])
        .then(([fRes, cRes]) => {
          if (signal.aborted) return
          const f = (fRes.data || {}) as FindingsSummary
          const c = cRes.data
          setKpis({
            findingsTotal: f.total ?? 0,
            findingsCritical: f.by_severity?.critical ?? 0,
            findingsHigh: f.by_severity?.high ?? 0,
            casesTotal: c.total ?? 0,
            casesOpen: c.by_status?.open ?? 0,
            casesInvestigating: c.by_status?.investigating ?? 0,
            casesHidden: c.restricted_not_counted ?? 0,
          })
          setPhase('ready')
        })
        .catch(() => {
          if (signal.aborted) return
          controller.abort() // stop the other summary request if it is still running
          setPhase('error')
        })
        .finally(() => { pending = null })
    }

    fetchKpis()
    const stop = pollWhileVisible(fetchKpis, 10_000)
    return () => {
      pending?.abort()
      stop()
    }
  }, [reloadKey])

  return { kpis, phase, reload }
}
