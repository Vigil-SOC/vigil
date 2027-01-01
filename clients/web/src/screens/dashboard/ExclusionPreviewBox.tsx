import { useEffect, useState } from 'react'
import { isCancel } from 'axios'
import { Link } from 'react-router-dom'
import { exclusionsApi, type ExclusionPreview } from '../../services/api'
import { validateExclusionKeys } from '../../data/exclusionEntities'
import { useAuth } from '../../contexts/AuthContext'
import { Icon } from '../../shared/icons'
import { apiError } from './useExclusions'

export interface ExclusionPreviewState {
  phase: 'idle' | 'loading' | 'ready' | 'error'
  days: number
  data: ExclusionPreview | null
  error: string | null
}

const DEBOUNCE_MS = 300

/** Debounced pre-save impact preview, gated on `post /api/exclusions/preview`. */
export function useExclusionPreview(
  entityKeys: string[],
  enabled: boolean,
  days = 30,
): ExclusionPreviewState {
  const { can } = useAuth()
  const canPreview = can('post /api/exclusions/preview')
  const valid = validateExclusionKeys(entityKeys).valid
  const serialized = JSON.stringify(entityKeys)
  const [state, setState] = useState<ExclusionPreviewState>({
    phase: 'idle',
    days,
    data: null,
    error: null,
  })

  useEffect(() => {
    if (!enabled || !canPreview || !valid) {
      setState({ phase: 'idle', days, data: null, error: null })
      return
    }
    const keys = JSON.parse(serialized) as string[]
    const controller = new AbortController()
    let active = true
    setState({ phase: 'loading', days, data: null, error: null })

    const timer = window.setTimeout(() => {
      exclusionsApi
        .preview({ entity_keys: keys, days }, controller.signal)
        .then((res) => {
          if (!active || controller.signal.aborted) return
          setState({ phase: 'ready', days, data: res.data, error: null })
        })
        .catch((err) => {
          if (!active || controller.signal.aborted || isCancel(err)) return
          setState({
            phase: 'error',
            days,
            data: null,
            error: apiError(err, 'Could not load impact preview'),
          })
        })
    }, DEBOUNCE_MS)

    return () => {
      active = false
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [serialized, days, enabled, canPreview, valid])

  return state
}

/** Inline impact summary and inform-only confirmed-attack case warning. */
export function ExclusionPreviewBox({
  preview,
  onNavigateCase,
}: {
  preview: ExclusionPreviewState
  onNavigateCase?: () => void
}) {
  if (preview.phase === 'idle') return null
  if (preview.phase === 'loading') {
    return (
      <div className="excl-preview muted" aria-live="polite">
        <span className="spin excl-preview-spin" aria-hidden="true" />
        Checking impact over the last {preview.days} days…
      </div>
    )
  }
  if (preview.phase === 'error') {
    return (
      <div className="excl-preview muted" role="status">
        Impact preview unavailable: {preview.error}
      </div>
    )
  }
  const data = preview.data
  if (!data) return null

  const n = data.matching_findings
  const caseCount = data.confirmed_attack_case_count
  const samples = data.confirmed_attack_cases

  return (
    <div className="excl-preview" aria-live="polite">
      <div className="excl-preview-line">
        Would have matched <strong>{n.toLocaleString()}</strong>{' '}
        finding{n === 1 ? '' : 's'} in the last {data.days} days
      </div>
      {caseCount > 0 && (
        <div className="excl-preview-warn" role="status">
          <div className="excl-preview-warn-head">
            <Icon name="alert" size={14} />
            <span>
              Matches findings from <strong>{caseCount.toLocaleString()}</strong>{' '}
              confirmed-attack case{caseCount === 1 ? '' : 's'} closed by a person
            </span>
          </div>
          {samples.length > 0 && (
            <ul className="excl-preview-cases">
              {samples.map((c) => (
                <li key={c.case_id}>
                  <Link
                    className="underline"
                    to={`/cases?case=${encodeURIComponent(c.case_id)}`}
                    onClick={onNavigateCase}
                  >
                    {c.title}
                  </Link>{' '}
                  <span className="mono muted">{c.case_id}</span>
                </li>
              ))}
            </ul>
          )}
          {caseCount > samples.length && (
            <div className="excl-preview-more muted">
              Showing {samples.length} of {caseCount.toLocaleString()} cases.
            </div>
          )}
        </div>
      )}
    </div>
  )
}
