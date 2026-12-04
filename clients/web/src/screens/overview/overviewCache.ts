import type { OverviewPayload } from '../../services/api'

// The last payload the Overview tab read for each count range, kept in memory across visits:
// coming back to Overview shows it at once and the load on mount replaces it, instead of a blank
// screen for the length of the read. Memory only, and emptied when the sign-in ends, so one
// person's read is never shown to the next.
const last = new Map<OverviewPayload['range'], OverviewPayload>()

export const overviewCache = {
  get: (range: OverviewPayload['range']): OverviewPayload | null => last.get(range) ?? null,
  set: (payload: OverviewPayload) => {
    last.set(payload.range, payload)
  },
  clear: () => last.clear(),
}
