import { useEffect, useState } from 'react'
import { configApi } from '../services/api'
import { pollWhileVisible } from './pollWhileVisible'

const POLL_MS = 15_000

/** True once automatic investigation is switched off; null until known or when the read fails. */
export function useAutoOpsOff(): boolean | null {
  const [off, setOff] = useState<boolean | null>(null)
  useEffect(() => {
    let live = true
    const read = () => {
      if (document.visibilityState === 'hidden') return
      Promise.resolve()
        .then(() => configApi.getOrchestrator())
        .then((res) => live && setOff(res?.data?.enabled === false))
        .catch(() => live && setOff(null))
    }
    read()
    const stop = pollWhileVisible(read, POLL_MS)
    return () => {
      live = false
      stop()
    }
  }, [])
  return off
}
