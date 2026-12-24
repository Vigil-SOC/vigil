import { useEffect, useState } from 'react'
import { consoleApi } from '../services/api'

/** The refusal a blank reopen reason gets, shown at the field. */
export const REOPEN_REASON_REQUIRED = 'Say why you are reopening the case.'

let demoRead: Promise<boolean> | null = null

/** Whether the backend serves demo data, read once per page load. A failed read claims nothing. */
export function useDemoMode(): boolean {
  const [demo, setDemo] = useState(false)
  useEffect(() => {
    let live = true
    demoRead ??= consoleApi
      .getHealth()
      .then((res) => Boolean(res.data?.storage?.demo_mode ?? res.data?.demo_mode))
      .catch(() => false)
    void demoRead.then((value) => { if (live) setDemo(value) })
    return () => { live = false }
  }, [])
  return demo
}

