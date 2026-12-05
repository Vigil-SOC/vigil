import { lazy, type ComponentType } from 'react'

// After a redeploy an open tab still points at the old build's hashed chunks, which
// are gone. One reload picks up the new index.html; the guard stops a build that is
// really missing a file from reloading forever (the root ErrorBoundary shows it).
export const RELOAD_GUARD_KEY = 'vigil.chunkReloadAt'
const GUARD_MS = 30_000

const CHUNK_MISSING =
  /Failed to fetch dynamically imported module|Importing a module script failed|error loading dynamically imported module|Unable to preload CSS/i

export function isChunkMissing(err: unknown): boolean {
  return CHUNK_MISSING.test(err instanceof Error ? err.message : String(err))
}

let reloading = false

// true when a reload was started; false when one already ran within GUARD_MS
export function reloadOnce(): boolean {
  const last = Number(sessionStorage.getItem(RELOAD_GUARD_KEY))
  if (last && Date.now() - last < GUARD_MS) return false
  sessionStorage.setItem(RELOAD_GUARD_KEY, String(Date.now()))
  reloading = true
  window.location.reload()
  return true
}

export function lazyScreen<T extends ComponentType<any>>(load: () => Promise<{ default: T }>) {
  // never settles, so the Suspense fallback stays up until the reload lands
  const pending = () => new Promise<{ default: T }>(() => {})
  return lazy(() =>
    load().then(
      // a prevented vite:preloadError resolves the import to undefined: the reload is on its way
      (mod) => (reloading ? pending() : mod),
      (err) => {
        if (reloading || (isChunkMissing(err) && reloadOnce())) return pending()
        throw err
      },
    ),
  )
}
