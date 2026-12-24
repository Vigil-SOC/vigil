import type { ApprovalAction, NeedsYouItem } from '../../services/api'

const ROLLOUT = new Set(['promote_rule', 'deploy_rule', 'switch_off_rule'])

/** The decision rule `_put_action` appends after "; ", which needs-you already strips. */
const DECISION_RULE = /[a-z_][a-z0-9_.]*=[^\s;=]+(?: (?:not )?met \([0-9.]+\))?$/

export function narrativeOf(reason: string | null | undefined): string {
  if (!reason) return ''
  const cut = reason.lastIndexOf('; ')
  const tail = cut < 0 ? reason : reason.slice(cut + 2)
  if (!DECISION_RULE.test(tail)) return reason
  return cut < 0 ? '' : reason.slice(0, cut)
}

/** A case's own ask: no run, no checkpoint, not a rollout. The same line as `_not_the_cases_ask`. */
export function isCaseAskAction(action: ApprovalAction): boolean {
  const params = action.parameters
  const checkpoint = params && typeof params === 'object' ? (params as { checkpoint_id?: unknown }).checkpoint_id : undefined
  const checkpointId = typeof checkpoint === 'string' ? checkpoint.trim() : ''
  return !action.workflow_run_id && !checkpointId && !ROLLOUT.has(action.action_type ?? '')
}

/**
 * The needs-you item for that ask, so it leaves the case's Needs you block.
 * Checkpoints, parked hunts, blocked runs, open cases, gates (a run) and rollouts stay on their own cards.
 */
export function isCaseAskItem(item: NeedsYouItem): boolean {
  if (item.kind === 'checkpoint' || item.kind === 'parked' || item.kind === 'blocked' || item.kind === 'open_case' || item.kind === 'failed_step' || item.kind === 'released_outside') return false
  if (item.kind === 'recommendation') return true
  if (item.run_id || item.checkpoint_id?.trim()) return false
  if (item.tool) return true
  const candidates = item.containment && typeof item.containment === 'object'
    ? (item.containment as { candidates?: unknown }).candidates
    : undefined
  return Array.isArray(candidates) && candidates.length > 0
}
