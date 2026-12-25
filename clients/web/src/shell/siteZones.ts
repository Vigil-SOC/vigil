// Whether the applied site declares a zone, for the Site map's nav entry: read
// once per signed-in person, again when the window regains focus while no zone
// is known (a site applied later), and set by the Site map's own read.
import { useEffect, useState } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { configApi } from '../services/api'

let known: { user: string; zones: boolean } | null = null
let asked: string | null = null
const listeners = new Set<() => void>()

export function setSiteHasZones(user: string | undefined, zones: boolean) {
  if (!user || (known?.user === user && known.zones === zones)) return
  known = { user, zones }
  listeners.forEach((fn) => fn())
}

export function useSiteHasZones(): boolean {
  const { can, user } = useAuth()
  const id = user?.user_id
  const allowed = can('get /api/config/site')
  const [, bump] = useState(0)
  useEffect(() => {
    const fn = () => bump((n) => n + 1)
    listeners.add(fn)
    return () => { listeners.delete(fn) }
  }, [])
  useEffect(() => {
    if (!id || !allowed) return
    const ask = () => {
      if (asked === id || (known?.user === id && known.zones)) return
      asked = id
      configApi.getSite()
        .then((res) => setSiteHasZones(id, res.data.declared && (res.data.zones ?? []).length > 0))
        .catch(() => {})
        .finally(() => { asked = null })
    }
    if (known?.user !== id) ask()
    window.addEventListener('focus', ask)
    return () => window.removeEventListener('focus', ask)
  }, [id, allowed])
  return !!id && known?.user === id && known.zones
}
