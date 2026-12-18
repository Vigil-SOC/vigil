import { useCallback } from 'react'
import { approvalsApi } from '../services/api'
import { useToast } from './toast'

type DecisionTarget = { source_id: string; title: string }

/**
 * A reversible approve and every reject of a Needs-you item, through the toast's undo fuse.
 * Home's card and the case page's decision block both call this, so one gate behaves one way:
 * the toast owns the call, so it survives leaving the screen, and Undo sends nothing.
 * `failText` is told which item failed, because a fuse commits after the person has moved on.
 */
export function useFusedDecision(failText: (err: unknown, sourceId: string) => string) {
  const { notifyUndoable } = useToast()

  const fuse = useCallback(
    (item: DecisionTarget, verb: string, past: string, commit: () => Promise<unknown>) =>
      notifyUndoable({
        key: item.source_id,
        text: `${verb}: ${item.title}`,
        commit,
        doneText: `${past}: ${item.title}`,
        failText: (err) => failText(err, item.source_id),
      }),
    [notifyUndoable, failText],
  )

  const approve = useCallback(
    (item: DecisionTarget, candidate?: string) => fuse(item, 'Approving', 'Approved', () => approvalsApi.approve(item.source_id, candidate)),
    [fuse],
  )

  const reject = useCallback(
    (item: DecisionTarget, reason: string) => fuse(item, 'Rejecting', 'Rejected', () => approvalsApi.reject(item.source_id, reason)),
    [fuse],
  )

  return { approve, reject }
}
