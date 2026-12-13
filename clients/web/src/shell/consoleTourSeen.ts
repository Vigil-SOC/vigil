// Per-account local fallback for "I've seen the console tour". Keyed by user id
// so switching accounts in the same browser never suppresses another user's tour.
// Skip, Done, and a finished replay all write the same flag. The account
// menu starts the tour again without clearing it.
export const CONSOLE_TOUR_SEEN_KEY = 'vigil.consoleTourSeen'

function tourKey(userId?: string): string {
  return userId ? `${CONSOLE_TOUR_SEEN_KEY}.${userId}` : CONSOLE_TOUR_SEEN_KEY
}

export function readConsoleTourSeen(userId?: string): boolean {
  try {
    return localStorage.getItem(tourKey(userId)) === '1'
  } catch {
    return false
  }
}

export function markConsoleTourSeen(userId?: string): void {
  try {
    localStorage.setItem(tourKey(userId), '1')
  } catch {
    /* private mode */
  }
}
