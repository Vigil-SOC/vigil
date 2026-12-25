/* "No route out": an admin's statement that the site can't reach the internet
   (system_config site.route_out). The console offers less because of it; it
   never probes. */
import { useEffect, useState } from 'react'
import { configApi } from '../services/api'
import type { ResidencyClass } from './residency'

/** Fired after the answer is saved, so the shell and open screens re-read it. */
export const ROUTE_OUT_CHANGED = 'vigil:route-out-changed'

export const NO_ROUTE_NOTE = 'Needs a route out; this site has none'

/** The residency classes whose calls leave the site. */
export const needsRouteOut = (cls: ResidencyClass | null | undefined) => cls === 'hosted' || cls === 'your_cloud'

/** True only when the site is stated to have no route out. A refused or failed
    read claims nothing. Re-reads when `dep` changes and after a save. */
export function useNoRouteOut(dep?: unknown): boolean {
  const [none, setNone] = useState(false)
  useEffect(() => {
    let live = true
    const read = () =>
      configApi
        .getRouteOut()
        .then((res) => live && setNone(res.data.route_out === false))
        .catch(() => live && setNone(false))
    void read()
    window.addEventListener(ROUTE_OUT_CHANGED, read)
    return () => {
      live = false
      window.removeEventListener(ROUTE_OUT_CHANGED, read)
    }
  }, [dep])
  return none
}

/** Save the answer and tell the rest of the console. */
export async function saveRouteOut(routeOut: boolean) {
  const res = await configApi.putRouteOut(routeOut)
  window.dispatchEvent(new Event(ROUTE_OUT_CHANGED))
  return res.data
}
