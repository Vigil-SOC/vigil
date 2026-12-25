import { useCallback } from 'react'
import { approvalsApi } from '../services/api'
import { approvedText } from '../shared/practice'
import { useToast } from './toast'

type DecisionTarget = { source_id: string; title: string }
/** What the caller does once the server has answered: `done` on success, `fail` on a refusal. */
type After = { done?: () => void; fail?: () => void }

/**
 * A reversible approve and every reject of a Needs-you item, through the toast's undo fuse.
 * Home's card and the case page's decision block both call this, so one gate behaves one way:
 * the toast owns the call, so it survives leaving the screen, and Undo sends nothing.
 * `failText` is told which item failed, because a fuse commits after the person has moved on.
 */
export function useFusedDecision(failText: (err: unknown, sourceId: string) => string) {
  const { notifyUndoable } = useToast()

  const fuse = useCallback(
    (item: DecisionTarget, noun: string, past: string | ((res: unknown) => string), commit: () => Promise<unknown>, after?: After) =>
      notifyUndoable({
        key: item.source_id,
        // Nothing is sent until the countdown ends: say so, so it never reads as done
        text: `${noun} about to be sent: ${item.title}`,
        onDone: after?.done,
        onFail: after?.fail,
        commit,
        doneText: typeof past === 'string' ? `${past}: ${item.title}` : past,
        failText: (err) => failText(err, item.source_id),
      }),
    [notifyUndoable, failText],
  )

  const approve = useCallback(
    (item: DecisionTarget, candidate?: string, after?: After) =>
      fuse(item, 'Approval', (res) => approvedText(item.title, res), () => approvalsApi.approve(item.source_id, candidate), after),
    [fuse],
  )

  const reject = useCallback(
    (item: DecisionTarget, reason: string, after?: After) =>
      fuse(item, 'Rejection', 'Rejected', () => approvalsApi.reject(item.source_id, reason), after),
    [fuse],
  )

  return { approve, reject }
}
