import { useCallback, useEffect, useState } from 'react'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { detectionRulesApi, type DetectionMetrics } from '../../services/api'

/** The rollout metrics, read once per visit to the page; ``retry`` reads them again.
 * ``error`` is the reason the read failed, as the server or browser said it; ``refused``
 * marks a read the server refused for a missing permission. */
export function useRolloutMetrics() {
  const [data, setData] = useState<DetectionMetrics | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [refused, setRefused] = useState(false)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let live = true
    setError(null)
    setRefused(false)
    detectionRulesApi.metrics()
      .then((res) => { if (live) setData(res.data) })
      .catch((e) => { if (live) { setRefused(refusalOf(e) === 'permission'); setError(errorText(e, 'no reason given')) } })
    return () => { live = false }
  }, [attempt])
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  return { data, error, refused, retry }
}
