import type { LinkedProposal } from '../../services/api'
import { STAGE_NAME } from './ruleStage'

export const proposalHref = (id: string) => `/detections?tab=proposed&proposal=${encodeURIComponent(id)}`
export const ruleHref = (id: number) => `/detections?rules=${id}`

/** A proposal's state in a word: rejected (by a person, or withdrawn by Vigil) or open. */
export const proposalWord = (p: LinkedProposal) => (p.state === 'rejected' ? 'Rejected' : 'Open')

/** What found a missed run's attack, as ``origin.gap.found_by`` records it. */
export const foundByWord = (by: string) => (by === 'loglm' ? 'found by LogLM' : `found by the ${by}`)

/** An attached copy's stage in a word, as the Rules tab names it. */
export function copyStage(r: LinkedProposal['rules'][number]): string {
  if (r.status === 'removed') return 'Removed'
  return r.stage ? STAGE_NAME[r.stage] : 'Saved'
}


/** An attached copy's proof in words: shown to fire, accepted unproven with the person's reason,
 *  or why not proven, as the Rules tab says; else its last Caught reason. Null with nothing recorded. */
export function copyProof(r: LinkedProposal['rules'][number]): string | null {
  const p = r.proof
  if (!p) return null
  if (p.shown) return `Proven: ${p.shown}`
  if (p.accepted) return `Accepted unproven by ${p.accepted.by ?? 'a person'}${p.accepted.reason ? `: ${p.accepted.reason}` : ''}`
  if (p.unproven) return p.unproven.charAt(0).toUpperCase() + p.unproven.slice(1)
  return p.caught?.reason ? `Caught: ${p.caught.reason}` : null
}
