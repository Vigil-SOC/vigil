/** execution_result.state of an act on practice data: recorded, never run (#7216). */
export const PRACTICE = 'practice'
export const PRACTICE_WORDS = 'not carried out: practice data'

/** The toast after an approval: what the act answered, or that practice data is never acted on. */
export function approvedText(title: string, res: unknown): string {
  const state = (res as { data?: { action?: { execution_result?: { state?: string } } } })?.data?.action?.execution_result?.state
  return `Approved: ${title}${state ? ` · ${state === PRACTICE ? PRACTICE_WORDS : state}` : ''}`
}
