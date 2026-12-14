// The case open in the drawer is ?drawer=<id> on whatever page it opens over; /cases?case=<id> is the full page.
export const DRAWER_PARAM = 'drawer'

export const drawerCaseOf = (search: string): string | null => new URLSearchParams(search).get(DRAWER_PARAM) || null

/** The query string with the drawer set to id, or without it for null. */
export function withDrawer(search: string, id: string | null): string {
  const params = new URLSearchParams(search)
  if (id) params.set(DRAWER_PARAM, id)
  else params.delete(DRAWER_PARAM)
  const next = params.toString()
  return next ? `?${next}` : ''
}

// How many drawer entries were pushed on top of the page it opened over, so closing can step back to it.
// A pasted link, or a case opened in a replacing navigation, has none and closes by replacing.
export function drawerDepth(state: unknown): number {
  const depth = (state as { drawerDepth?: unknown } | null)?.drawerDepth
  return typeof depth === 'number' && depth > 0 ? depth : 0
}

export const withDepth = (state: unknown, drawerDepth: number) => ({ ...((state as object | null) ?? {}), drawerDepth })
