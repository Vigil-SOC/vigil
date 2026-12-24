import { useSyncExternalStore } from 'react'
import { casesApi } from '../services/api'
import { CASES_CHANGED } from '../screens/cases/useCases'
import { DEMO_MODE_CHANGED } from '../screens/settings/useSettings'

/** The one count of open cases for this person: what Cases opens on. The server works it out for the
 *  caller, so the menu badge, the Findings card and the Cases opening list rest on one definition. */
export interface OpenCases {
  /** null until a read has answered */
  count: number | null
  /** the count covers the person's teams only */
  limitedToTeams: boolean
  /** sample data: Cases opens on every case, whatever the person's teams */
  demo: boolean
  /** the latest read failed (the last count, if any, is kept) */
  failed: boolean
  /** the person can't read cases */
  noAccess: boolean
  /** restricted cases the person may not read, in any team and state: never counted above */
  hidden: number
  /** a read has answered, one way or another */
  settled: boolean
}

const EMPTY: OpenCases = { count: null, limitedToTeams: false, demo: false, failed: false, noAccess: false, hidden: 0, settled: false }
let state = EMPTY
let generation = 0
let inFlight = false
let again = false
const listeners = new Set<() => void>()
const set = (next: OpenCases) => {
  state = next
  listeners.forEach((fn) => fn())
}

/** Reads the count again. A read already under way is followed by one more, so a change made while it
 *  runs is never left out. */
export function refreshOpenCases() {
  if (inFlight) {
    again = true
    return
  }
  inFlight = true
  const mine = generation
  casesApi
    .getSummary()
    .then((res) => {
      if (mine !== generation) return
      const { open_cases: count, limited_to_teams, demo_mode, restricted_not_counted } = res.data
      if (count == null) return set({ ...state, failed: true, settled: true })
      set({ count, limitedToTeams: limited_to_teams ?? false, demo: demo_mode ?? false, hidden: restricted_not_counted ?? 0, failed: false, noAccess: false, settled: true })
    })
    .catch((e) => {
      if (mine !== generation) return
      const denied = (e as { response?: { status?: number } })?.response?.status === 403
      set(denied ? { ...EMPTY, noAccess: true, settled: true } : { ...state, failed: true, settled: true })
    })
    .finally(() => {
      if (mine !== generation) return
      inFlight = false
      if (again) {
        again = false
        refreshOpenCases()
      }
    })
}

/** A new sign-in starts with no count, so another person's is never shown. */
export function resetOpenCases() {
  generation++
  inFlight = false
  again = false
  set(EMPTY)
}

// Any case change this console reports, and a demo mode switch, change the count.
let wired = false
function wire() {
  if (wired) return
  wired = true
  window.addEventListener(CASES_CHANGED, refreshOpenCases)
  window.addEventListener(DEMO_MODE_CHANGED, refreshOpenCases)
}

export function useOpenCases(): OpenCases {
  wire()
  return useSyncExternalStore(
    (fn) => {
      listeners.add(fn)
      return () => listeners.delete(fn)
    },
    () => state,
  )
}

/** What the number covers, in words, for hover text and accessible names. */
export function openCasesText({ count, limitedToTeams, failed }: OpenCases): string {
  if (count === null) return failed ? 'open cases couldn’t be read' : ''
  const n = count === 0 ? 'no open cases' : `${count.toLocaleString()} open case${count === 1 ? '' : 's'}`
  return limitedToTeams ? `${n}, covering your teams` : n
}
