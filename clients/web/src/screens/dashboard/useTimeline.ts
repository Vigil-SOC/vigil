import { useCallback, useEffect, useState } from 'react'
import { refusalOf } from '../../shared/decisionOffer'
import { timelineApi } from '../../services/api'
import type { TimelineEvent, TimelineKind } from './attackData'
import type { Phase } from '../cases/useCases'

export const EVENT_LIMIT = 200

interface RangeEvent {
  id: string
  start?: string
  type?: string
  severity?: string
  metadata?: { finding_id?: string; technique?: string | null }
}

const sevOf = (s?: string): TimelineEvent['sev'] => {
  const v = (s || '').toLowerCase()
  return v === 'critical' || v === 'high' || v === 'medium' || v === 'low' || v === 'info' ? v : 'unknown'
}
const kindOf = (t?: string): TimelineKind => (t === 'case' ? 'case' : t === 'alert' ? 'alert' : 'finding')

export function useTimeline(start?: string, end?: string, enabled = true) {
  const [events, setEvents] = useState<TimelineEvent[]>([])
  const [hasMore, setHasMore] = useState(false)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setHasMore(false)

    if (!enabled) {
      setEvents([])
      setPhase('ready')
      setError(null)
      return () => {
        cancelled = true
      }
    }

    setPhase('loading')
    setError(null)
    setEvents([])
    timelineApi
      // The range total counts only returned events. Look one event past the cap.
      .getTimelineRange({ limit: EVENT_LIMIT + 1, start, end })
      .then((res) => {
        if (cancelled) return
        const list = (res.data?.events || []) as RangeEvent[]
        const mapped = list
          .map((ev) => ({
            id: ev.metadata?.finding_id || ev.id,
            sev: sevOf(ev.severity),
            tech: ev.metadata?.technique ?? '',
            t: ev.start ? Date.parse(ev.start) : NaN,
            kind: kindOf(ev.type),
          }))
          .filter((e) => !Number.isNaN(e.t))
          .sort((a, b) => b.t - a.t)
        setHasMore(mapped.length > EVENT_LIMIT)
        setEvents(mapped.slice(0, EVENT_LIMIT).sort((a, b) => a.t - b.t))
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setError((e as { message?: string })?.message || 'Failed to load timeline')
        setRefused(refusalOf(e) === 'permission')
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [start, end, enabled, reloadKey])

  return { events, hasMore, phase, error, refused, reload }
}
