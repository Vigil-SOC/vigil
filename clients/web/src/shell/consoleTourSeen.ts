// Per-account local fallback for "I've seen the console tour". Keyed by user id
// so switching accounts in the same browser never suppresses another user's tour.
// Skip, Done, and a finished replay all write the same flag. The account
// menu starts the tour again without clearing it.
export const CONSOLE_TOUR_SEEN_KEY = 'vigil.consoleTourSeen'

// The setup guide's own flag, kept the same way: it opens by itself once.
export const SETUP_GUIDE_SEEN_KEY = 'vigil.setupGuideSeen'

function tourKey(userId?: string, key = CONSOLE_TOUR_SEEN_KEY): string {
  return userId ? `${key}.${userId}` : key
}

export function readConsoleTourSeen(userId?: string, key?: string): boolean {
  try {
    return localStorage.getItem(tourKey(userId, key)) === '1'
  } catch {
    return false
  }
}

export function markConsoleTourSeen(userId?: string, key?: string): void {
  try {
    localStorage.setItem(tourKey(userId, key), '1')
  } catch {
    /* private mode */
  }
}
