import type { OverviewPayload } from '../../services/api'

// The last payload the Overview tab read for each count range, kept in memory across visits:
// coming back to Overview shows it at once and the load on mount replaces it, instead of a blank
// screen for the length of the read. Memory only, and emptied when the sign-in ends or the
// signed-in person changes, so one person's read is never shown to the next.
const last = new Map<OverviewPayload['range'], OverviewPayload>()
// Counts the times the copy was emptied. A read that started before the last one belongs to
// whoever was signed in then, so its reply is not kept.
let emptied = 0

export const overviewCache = {
  get: (range: OverviewPayload['range']): OverviewPayload | null => last.get(range) ?? null,
  /** Take this when a read starts, and hand it back with the reply. */
  since: (): number => emptied,
  set: (payload: OverviewPayload, since: number) => {
    if (since === emptied) last.set(payload.range, payload)
  },
  clear: () => {
    emptied += 1
    last.clear()
  },
}
