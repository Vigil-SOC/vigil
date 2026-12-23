import { useCallback } from 'react'
import { useAuth } from '../contexts/AuthContext'
import type { NeedsYouItem } from '../services/api'
import { stepUpDetailOf } from '../services/stepUp'
import { errorText, responseStatus } from './errorText'

export const NEEDS_APPROVER = 'Needs someone who can approve response actions'
export const OTHER_MUST_APPROVE = 'Someone other than you must approve this'

type Answer = Pick<NeedsYouItem, 'can_approve' | 'can_reject' | 'blocked'>

/** What the person is offered on one waiting item: the buttons, or the plain-words reason there are none. */
export interface Offer {
  approve: boolean
  reject: boolean
  note: string | null
}

/** The item's own answer from the server, over what the person's permissions allow. Absent, the permission alone decides. */
export function useDecisionOffer(): (answer?: Answer) => Offer {
  const { can } = useAuth()
  const mayApprove = can('post /api/approvals/{action_id}/approve')
  const mayReject = can('post /api/approvals/{action_id}/reject')
  return useCallback(
    (answer) => {
      const approve = mayApprove && answer?.can_approve !== false
      const reject = mayReject && answer?.can_reject !== false
      const permission = !mayApprove || answer?.blocked === 'permission'
      return { approve, reject, note: approve ? null : permission ? NEEDS_APPROVER : answer?.blocked === 'four_eyes' ? OTHER_MUST_APPROVE : null }
    },
    [mayApprove, mayReject],
  )
}

/** A 403 that is a refusal of the decision: a missing permission, or an item rule (four-eyes). "Confirm it's you" is neither. */
export function refusalOf(err: unknown): 'permission' | 'item' | null {
  if (responseStatus(err) !== 403 || stepUpDetailOf(err)) return null
  return errorText(err, '').startsWith('Permission denied') ? 'permission' : 'item'
}

/** The words for a failed decision, naming no permission key; a missing permission also re-reads who the person is. */
export function useDecisionFail(fallback: string): (err: unknown) => string {
  const { refreshUser } = useAuth()
  return useCallback(
    (err) => {
      if (refusalOf(err) === 'permission') {
        void refreshUser()
        return NEEDS_APPROVER
      }
      return errorText(err, fallback)
    },
    [refreshUser, fallback],
  )
}

/** Reasons typed for a reject, by item: they outlive the form, so a failed or undone reject gives them back. */
const typedReasons = new Map<string, string>()
export const reasonFor = (id: string) => typedReasons.get(id) ?? ''
export const keepReason = (id: string, text: string) => void (text.trim() ? typedReasons.set(id, text) : typedReasons.delete(id))
