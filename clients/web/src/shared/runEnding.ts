/* How a run ended, read once for every screen: the record's terminal (outcome and stop cause) wins, and the
   run row's own columns are used only where the record has none. The row's status says whether the run finished;
   when it disagrees with the record's outcome, the record's ending is named beside it. */

import { isRunOutcome, isRunStatus, RUN_OUTCOME_PROPS, RUN_STATUS_PROPS, type RunOutcome } from './sharedFacts.generated'
import { shortRaw, stopCauseOf, type StopRead } from './stopCause'

/** concluded: it finished what it set out to. stop: a person (or an abandoned run) ended it. ceiling: it hit the limit its
 *  operator set. fault: something broke. unrecognised: an outcome this build has no entry for. */
export type EndingKind = 'concluded' | 'stop' | 'ceiling' | 'fault' | 'unrecognised'

/** One entry per outcome in services/agent/contracts/facts.json: an outcome added there fails the typecheck until it has one. */
const OUTCOMES: Record<RunOutcome, { kind: EndingKind; word: string }> = {
  completed: { kind: 'concluded', word: 'completed' },
  failed: { kind: 'fault', word: 'failed' },
  aborted: { kind: 'stop', word: 'stopped' },
  budget_exhausted: { kind: 'ceiling', word: 'stopped at budget' },
  abandoned: { kind: 'stop', word: 'abandoned' },
  data_starved: { kind: 'concluded', word: 'could not look' },
}

export interface RunEnding {
  kind: EndingKind
  /** The ending in the badge's words: "stopped at budget", "failed"; "ended, outcome not recognised" for an unknown one. */
  word: string
  /** An unrecognised outcome as the record said it, cut for display; '' for a known one. */
  shown: string
  /** The model call that stopped the run, from the same place as the outcome. */
  cause: StopRead | null
  /** Where the words came from: the record's terminal, or the row's columns because the record had none. */
  from: 'record' | 'row'
  /** The record's outcome as a person-readable line, set only when the row is finished and its status is not what that outcome gives. */
  disagrees: string | null
}

/** The outcome and stop cause a record or a row holds, as the API sent them. */
interface Said { outcome?: unknown; stop_cause?: unknown }

/** `status` is the run row's. `record` is the projection built from the run's first terminal (null when none was read); `row` is
 *  the row's own outcome columns, used only where the record has no outcome. Null when neither says how the run ended. */
export function runEnding(status: string, record: Said | null | undefined, row: Said | null | undefined): RunEnding | null {
  const from = typeof record?.outcome === 'string' && record.outcome !== '' ? 'record' : 'row'
  const said = from === 'record' ? record! : row
  const outcome = said?.outcome
  if (typeof outcome !== 'string' || outcome === '') return null
  // A record that has ended is the whole truth about its cause: a row's cause beside it belongs to nothing it holds.
  const cause = stopCauseOf(said!.stop_cause)
  if (!isRunOutcome(outcome)) {
    return { kind: 'unrecognised', word: 'ended, outcome not recognised', shown: shortRaw(outcome), cause, from, disagrees: null }
  }
  const { kind, word } = OUTCOMES[outcome]
  const finished = isRunStatus(status) && !RUN_STATUS_PROPS[status].live
  const disagrees = from === 'record' && finished && status !== RUN_OUTCOME_PROPS[outcome].run_status ? `the record says: ${word}` : null
  return { kind, word, shown: '', cause, from, disagrees }
}

/** The ending as one badge-sized phrase: the record's disagreement with the row, else the ending's word (with an unrecognised outcome's raw one). */
export function endingText(ending: RunEnding): string {
  return ending.disagrees ?? (ending.kind === 'unrecognised' ? `${ending.word} “${ending.shown}”` : ending.word)
}

/** What a screen adds beside the ending's word: the record's disagreement with the row, an unrecognised outcome's raw word, or that the
 *  words are the row's own. Null when the row's status already says it. */
export function endingNote(ending: RunEnding): string | null {
  if (ending.disagrees) return ending.disagrees
  if (ending.kind === 'unrecognised') return `“${ending.shown}”${ending.from === 'row' ? ' (from the row)' : ''}`
  return ending.from === 'row' ? `the row says: ${ending.word}` : null
}
