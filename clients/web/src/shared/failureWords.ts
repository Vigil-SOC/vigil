// A failed call in words, for every console reader that names failure kinds and owners. The
// consequences (gap, default owner) come from the shared facts; only the words live here.
import { FAILURE_KIND_PROPS, FAILURE_OWNER, isFailureKind, isFailureOwner, type FailureKind, type FailureOwner } from './sharedFacts.generated'

const KIND_WORD: Record<FailureKind, string> = {
  timeout: 'no answer in time',
  unavailable: 'couldn’t connect',
  backend_error: 'backend error',
  refused: 'refused',
  denied: 'denied',
  invalid_args: 'invalid arguments',
  not_found: 'not found',
  // no handler typed it: counted as a possible gap, never as the source's error
  undetermined: 'undetermined, counted as a possible gap',
}

const OWNER_WORD: Record<FailureOwner, string> = {
  source: 'source error',
  vigil: 'Vigil error',
  model: 'model error',
  operator: 'stopped by an operator or policy',
}

/** "12 s", "850 ms": how long the call waited, as journaled; rounded down so it never claims a longer wait. */
const waited = (ms: number) => (ms < 1000 ? `${Math.round(ms)} ms` : `${Math.floor(ms / 1000)} s`)

/** The kind as observed: a timeout says how long it waited when the call journaled it; a kind this
 *  build does not know is shown raw. */
export function kindWords(kind: string, durationMs?: number | null): string {
  if (!isFailureKind(kind)) return `unrecognised kind: ${kind}`
  if (kind === 'timeout' && typeof durationMs === 'number' && durationMs > 0) return `no answer within ${waited(durationMs)}`
  return KIND_WORD[kind]
}

/** Whose failure it is, only where the ledger recorded it: an unowned call gets no attribution, never
 *  its kind's default (a pre-#6314 backend_error may have been Vigil's own). */
export function ownerWords(owner: unknown): string | null {
  return isFailureOwner(owner) ? OWNER_WORD[owner] : null
}

/** A call an operator or policy stopped: its recorded owner says so, or, with none recorded, its kind
 *  is no gap and defaults to the operator (denied). Never a blind spot, never the model's failure. */
export function operatorStopped(call: { failed?: string | null; owner?: string }): boolean {
  if (call.owner !== undefined) return call.owner === FAILURE_OWNER.operator
  if (!call.failed || !isFailureKind(call.failed)) return false
  const props = FAILURE_KIND_PROPS[call.failed]
  return !props.visibility_gap && props.owner === FAILURE_OWNER.operator
}
