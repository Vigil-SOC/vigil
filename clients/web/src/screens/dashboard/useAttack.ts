import { useCallback, useEffect, useState } from 'react'
import { refusalOf } from '../../shared/decisionOffer'
import { attackApi } from '../../services/api'
import type { Phase } from '../cases/useCases'

const DASH = '—'

export type LayerVerdict = 'rule' | 'loglm' | 'both' | 'missed'

interface CoverageCitation {
  finding_id: string
  description?: string
  rule_name?: string
  data_source?: string
}

export interface MissedStep {
  id?: string
  index: number
  citations: CoverageCitation[]
  hostname?: string
  host?: string
  computer_name?: string
  src_ip?: string
  user?: string
  command?: string
}

export interface AttackTechnique {
  id: string
  name: string
  tactic: string
  c: number
  h: number
  m: number
  l: number
  total: number
  verdict?: LayerVerdict
  missed?: MissedStep[]
  /** non-LogLM data_sources whose Findings caught a step of this technique */
  caught_in?: string[]
}

interface RollupRow {
  technique_id: string
  technique_name: string
  tactic: string
  count?: number
  severities?: { critical?: number; high?: number; medium?: number; low?: number }
  verdict?: LayerVerdict
  missed?: MissedStep[]
  /** non-LogLM data_sources whose Findings caught a step of this technique */
  caught_in?: string[]
}

interface AttackData {
  techniques: AttackTechnique[]
  coverage: boolean
  runError: string | null
  /** sightings left out because their technique has no confidence; 0 until the rollup reports it */
  excludedOccurrences: number
  kpis: { techniques: number; detections: number; critical: number; high: number }
  tacticDist: [string, number][]
  sevDist: [string, number, string][]
}

function isLayerVerdict(value: unknown): value is LayerVerdict {
  return value === 'rule' || value === 'loglm' || value === 'both' || value === 'missed'
}

export function useAttack(minConfidence: number, timeRange: string, runId: string) {
  const [data, setData] = useState<AttackData | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  // console tabs use "All"; the API wants "all"
  const range = timeRange.toLowerCase()
  const selectedRun = runId.trim()

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    attackApi
      .getTechniqueRollup(minConfidence, range, selectedRun || undefined)
      .then((res) => {
        if (cancelled) return
        const rows = (res.data?.techniques || []) as RollupRow[]
        const coverage = Boolean(selectedRun)
        const techniques: AttackTechnique[] = rows.map((r) => {
          const s = r.severities || {}
          return {
            id: r.technique_id,
            name: r.technique_name === r.technique_id ? DASH : r.technique_name,
            tactic: r.tactic === 'Unknown' ? DASH : r.tactic,
            c: s.critical ?? 0,
            h: s.high ?? 0,
            m: s.medium ?? 0,
            l: s.low ?? 0,
            total: r.count ?? 0,
            ...(isLayerVerdict(r.verdict) ? { verdict: r.verdict } : {}),
            ...(Array.isArray(r.missed) ? { missed: r.missed } : {}),
            ...(Array.isArray(r.caught_in) ? { caught_in: r.caught_in } : {}),
          }
        })
        const sum = (k: keyof AttackTechnique) => techniques.reduce((a, t) => a + (t[k] as number), 0)
        const tacMap: Record<string, number> = {}
        techniques.forEach((t) => { tacMap[t.tactic] = (tacMap[t.tactic] || 0) + t.total })
        setData({
          techniques,
          coverage,
          runError: typeof res.data?.error === 'string' ? res.data.error : null,
          excludedOccurrences: typeof res.data?.excluded_occurrences === 'number' ? res.data.excluded_occurrences : 0,
          kpis: { techniques: techniques.length, detections: sum('total'), critical: sum('c'), high: sum('h') },
          tacticDist: Object.entries(tacMap).sort((a, b) => b[1] - a[1]),
          sevDist: [
            ['Critical', sum('c'), 'var(--crit)'],
            ['High', sum('h'), 'var(--high)'],
            ['Medium', sum('m'), 'var(--med)'],
            ['Low', sum('l'), 'var(--ok)'],
          ],
        })
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setError((e as { message?: string })?.message || 'Failed to load ATT&CK data')
        setRefused(refusalOf(e) === 'permission')
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [minConfidence, range, selectedRun, reloadKey])

  return { data, phase, error, refused, reload }
}
