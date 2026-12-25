import { useEffect, useSyncExternalStore } from 'react'
import { useLocation } from 'react-router-dom'
import { configApi } from '../services/api'

// Whether the applied site declares a zone, for the Site map's nav gate. Read
// again on a screen change once a minute has passed, and noted whenever the
// Site map or Settings' site card reads the site itself.
let known: boolean | null = null
let readAt = 0
let pending = false
const subs = new Set<() => void>()
const STALE_MS = 60_000

export function noteSiteZones(has: boolean) {
  readAt = Date.now()
  if (known === has) return
  known = has
  subs.forEach((f) => f())
}

// a failed read keeps what was known
function refreshSiteZones() {
  if (pending) return
  pending = true
  configApi
    .getSite()
    .then((res) => noteSiteZones((res.data.zones ?? []).length > 0))
    .catch(() => { readAt = Date.now() })
    .finally(() => { pending = false })
}

const subscribe = (f: () => void) => {
  subs.add(f)
  return () => subs.delete(f)
}

/** False until read, and while the read is not allowed or has never succeeded. */
export function useSiteHasZones(allowed: boolean): boolean {
  const has = useSyncExternalStore(subscribe, () => known)
  const { pathname } = useLocation()
  useEffect(() => {
    if (allowed && Date.now() - readAt > STALE_MS) refreshSiteZones()
  }, [allowed, pathname])
  return allowed && has === true
}
