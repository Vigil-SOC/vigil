/** execution_result.state of an act on practice data: recorded, never run (#7216). */
export const PRACTICE = 'practice'
export const PRACTICE_WORDS = 'not carried out: practice data'

/** The toast after an approval: what the act answered, or that practice data is never acted on. */
export function approvedText(title: string, res: unknown): string {
  const state = (res as { data?: { action?: { execution_result?: { state?: string } } } })?.data?.action?.execution_result?.state
  return `Approved: ${title}${state ? ` · ${state === PRACTICE ? PRACTICE_WORDS : state}` : ''}`
}

/** core/ingestion/sample_alerts.py PRACTICE_SOURCES: a finding with one of these is not the site's data. */
export const PRACTICE_SOURCES = ['vigil-sample', 'probe'] as const
export const isPracticeSource = (source?: string | null) => (PRACTICE_SOURCES as readonly (string | null | undefined)[]).includes(source)
export const PRACTICE_TITLE = 'Practice data: Vigil does not learn from it'
