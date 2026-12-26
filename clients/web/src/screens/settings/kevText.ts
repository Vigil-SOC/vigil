import type { KevSiteEntry } from '../../services/api'

/** Who added an entry on This site's list, saying whether a person or a run did. */
export function addedBy(e: Omit<KevSiteEntry, 'cve'>) {
  const who = e.added_by ?? 'unknown'
  return e.added_by_kind === 'agent' ? `${who} (a run${e.run_id ? ` ${e.run_id}` : ''})` : `${who} (a person)`
}
export const sourceText = (s: KevSiteEntry['source']) => `${s.kind}: ${s.id ?? s.text ?? ''}`
