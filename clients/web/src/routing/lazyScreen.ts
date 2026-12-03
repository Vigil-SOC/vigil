import { lazy, type ComponentType } from 'react'

// Survives the sign-in-ended `sessionStorage.clear()` (AuthContext), or a truly
// missing chunk would reload forever on the signed-out path.
export const RELOAD_GUARD_KEY = 'vigil.chunkReloadAt'
const GUARD_MS = 10_000

// "Failed to fetch dynamically imported module" (Chrome/Firefox), "Importing a
// module script failed" (Safari), and Vite's own preload failures.
const CHUNK_ERROR = /dynamically imported module|importing a module script failed|unable to preload|error loading dynamically/i

// A lazy screen whose file is gone means this tab runs a stale build: reload once
// to pick up the new index.html. A second failure inside the window is real, so
// it rethrows to the error boundary.
export function lazyScreen<T extends ComponentType<any>>(load: () => Promise<{ default: T }>) {
  return lazy(() =>
    load().catch((err: unknown) => {
      const at = Number(sessionStorage.getItem(RELOAD_GUARD_KEY) || 0)
      if (!CHUNK_ERROR.test(String((err as Error)?.message ?? err)) || Date.now() - at < GUARD_MS) throw err
      sessionStorage.setItem(RELOAD_GUARD_KEY, String(Date.now()))
      location.reload()
      return new Promise<never>(() => {}) // never settles: the Suspense fallback stays up
    }),
  )
}
