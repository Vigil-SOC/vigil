import { useCallback, useEffect, useRef, useState } from 'react'
import { caseSearchApi } from '../../services/api'
import { mapQueueCase } from '../../data/mappers'
import type { CaseRow } from '../../data/data'
import type { Schema } from '../../services/apiTypes'
import { errorDetail } from './caseFormat'
import { CASES_CHANGED } from './useCases'

type Body = Schema<'SearchRequest'>

/** What the panel asked for, as it needs to be said back: the text and the status it picked. */
export interface SearchAsk {
  body: Body
  text: string
  /** the status the panel picked: '' is any state */
  status: 'open' | 'closed' | ''
}

export interface CaseSearch extends SearchAsk {
  phase: 'loading' | 'failed' | 'results'
  error: string
  rows: CaseRow[]
  /** matchedOn[i] belongs to rows[i] */
  matchedOn: string[][]
  total: number
  restricted: number
  /** false when the text was too short for indicators; null until the server says */
  indicatorsSearched: boolean | null
  /** the same search is running again over rows that already answer it */
  refreshing: boolean
}

/**
 * The advanced search's own state: loading, failed or results. Every request carries a token, so a reply
 * that no longer matches the current search (another search, or it ended) is dropped. A CASES_CHANGED
 * event runs the same search again.
 */
export function useCaseSearch() {
  const [search, setSearch] = useState<CaseSearch | null>(null)
  const token = useRef(0)
  const live = useRef<CaseSearch | null>(null)
  live.current = search

  const run = useCallback((ask: SearchAsk, keep: CaseSearch | null) => {
    const mine = ++token.current
    setSearch(keep
      ? { ...keep, refreshing: true }
      : { ...ask, phase: 'loading', error: '', rows: [], matchedOn: [], total: 0, restricted: 0, indicatorsSearched: null, refreshing: false })
    caseSearchApi.search(ask.body).then(
      (res) => {
        if (mine !== token.current) return
        const data = res.data
        const rows = (data.rows ?? []).map((c) => mapQueueCase(c))
        setSearch({
          ...ask,
          phase: 'results',
          error: '',
          rows,
          matchedOn: data.matched_on ?? [],
          total: data.total,
          restricted: data.restricted_not_counted,
          indicatorsSearched: data.indicators_searched ?? null,
          refreshing: false,
        })
      },
      (e) => {
        if (mine !== token.current) return
        setSearch({ ...ask, phase: 'failed', error: errorDetail(e, 'Search failed'), rows: [], matchedOn: [], total: 0, restricted: 0, indicatorsSearched: null, refreshing: false })
      },
    )
  }, [])

  const start = useCallback((ask: SearchAsk) => run(ask, null), [run])
  const end = useCallback(() => {
    token.current++
    setSearch(null)
  }, [])
  // the same search again: results already on screen answer it, so they stay until the new ones arrive
  const rerun = useCallback(() => {
    const cur = live.current
    if (cur) run(cur, cur.phase === 'results' ? cur : null)
  }, [run])

  useEffect(() => {
    window.addEventListener(CASES_CHANGED, rerun)
    return () => window.removeEventListener(CASES_CHANGED, rerun)
  }, [rerun])

  return { search, start, end, rerun }
}
