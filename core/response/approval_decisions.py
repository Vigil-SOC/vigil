"""What follows an approval decision, for the HTTP route and the chat/MCP tool alike."""

import asyncio
import json
import logging
from typing import Any, Dict, Optional, Tuple

from core.auth.tool_principal import current_claims
from core.response.approval_service import (  # noqa: F401 (ActionNotFound re-exported)
    PRACTICE,
    PRACTICE_WORDS,
    TIMED_OUT,
    ActionNotFound,
    ApprovalService,
    PendingAction,
    case_ids_for,
    record_response,
    unanswered_start,
)

logger = logging.getLogger(__name__)


# The decision on each case the approval is on. Best effort: it is decided either way.
# An accepted row is a recorded acceptance: it is never described as approved or run.
def record_decision(
    action: PendingAction,
    decided_by: str,
    reason: Optional[str] = None,
    via: Optional[str] = None,
    again: Optional[Dict[str, Any]] = None,
) -> None:
    rejected = action.status == "rejected"
    accepted = action.status == "accepted"
    verb = "rejected" if rejected else "accepted" if accepted else "approved"
    through = f" through {via}" if via else ""
    ended = ", not carried out by Vigil" if accepted else ""
    if again:
        # An interrupted act run again: the earlier attempt stays in the history (#6977).
        ended = (
            f"; it was set going at {again.get('unanswered_at') or again.get('set_going_at')}"
            + (f" by {again['unanswered_by']}" if again.get("unanswered_by") else "")
            + (
                (
                    ", timed out, and no answer was recorded"
                    if again.get("timed_out")
                    else " and no answer was recorded"
                )
                if again.get("started")
                else " and was never sent"
            )
        )
    try:
        from core.storage.service import OPEN
        from core.workflows.run_bridge_router import _add_activity

        case_ids = case_ids_for(action)
    except Exception:  # noqa: BLE001
        logger.exception("could not resolve the cases of %s", action.action_id)
        return
    for case_id in case_ids:
        try:
            _add_activity(
                case_id,
                f"approval_{verb}",
                f"{action.title} {'run again' if again else verb} by {decided_by}{through}{ended}"
                + (f": {reason}" if rejected and reason else ""),
                {
                    "action_id": action.action_id,
                    "decided_by": decided_by,
                    "status": action.status,
                    **({"via": via} if via else {}),
                    **({"reason": reason} if rejected and reason else {}),
                },
                write=OPEN,  # an action's own result or decision: lands marked (#6967)
            )
        except Exception:  # noqa: BLE001
            logger.exception(
                "could not record the decision on %s on case %s",
                action.action_id,
                case_id,
            )


# A containment's act and what the vendor answered, on each case it is on (#5059).
# ``by`` is who ran it; None when a read found the state changed. Best effort.
def record_execution(action: PendingAction, by: Optional[str]) -> None:
    result = action.execution_result or {}
    state = result.get("state") or action.status
    # A call left running with no answer in time (#7169): its outcome is not known.
    timed_out = (unanswered_start(result) or {}).get("why") == TIMED_OUT
    if state == "running" and timed_out:
        state = TIMED_OUT
    tool = result.get("tool") or (action.parameters or {}).get("tool") or "the vendor"
    summary = f"{action.title}: {state.replace('_', ' ')} ({tool}"
    summary += f", run by {by})" if by else ")"
    if state == "failed" and result.get("error"):
        summary += f": {str(result['error'])[:300]}"
    if state == PRACTICE:
        # Recorded and not run (#7216): what Vigil would have done, and why not.
        args = json.dumps(result.get("args") or {}, sort_keys=True)[:300]
        summary = (
            f"{action.title}: {PRACTICE_WORDS}. Vigil would have run {tool} {args}"
            + (f" (decided by {by})" if by else "")
        )
    if state == TIMED_OUT:
        summary += (
            ": no answer within the act timeout; Vigil cannot tell whether it"
            " took effect"
        )
    try:
        from core.storage.service import OPEN
        from core.workflows.run_bridge_router import _add_activity

        case_ids = case_ids_for(action)
    except Exception:  # noqa: BLE001
        logger.exception("could not resolve the cases of %s", action.action_id)
        return
    for case_id in case_ids:
        try:
            _add_activity(
                case_id,
                f"containment_{state}",
                summary,
                {
                    "action_id": action.action_id,
                    "tool": result.get("tool"),
                    "vendor": result.get("vendor"),
                    "vendor_id": result.get("vendor_id"),
                    "state": state,
                    **({"run_by": by} if by else {}),
                    **({"args": result.get("args")} if state == PRACTICE else {}),
                },
                write=OPEN,  # an action's own result or decision: lands marked (#6967)
            )
        except Exception:  # noqa: BLE001
            logger.exception(
                "could not record %s on case %s", action.action_id, case_id
            )


# A rule promotion or deploy PR (#4068): audit the answer; an approval does the
# move. The decision stands if that fails: the sweep retries an approved one.
async def rollout_decided(
    action: PendingAction, decided_by: str, reason: Optional[str] = None
) -> None:
    from core.response.approval_service import ROLLOUT_ACTION_TYPES

    if action.action_type not in ROLLOUT_ACTION_TYPES:
        return
    from core.detections.inventory import rollout_approval

    try:
        await asyncio.to_thread(rollout_approval.on_decided, action, decided_by, reason)
    except Exception:  # noqa: BLE001
        logger.exception("rollout answer on %s not carried out", action.action_id)


# A drafted cloud fix (#6587): approving opens its PR or ticket, as the approver.
# The approval stands if that fails: the row reads failed and may be approved again.
async def fix_decided(action: PendingAction, decided_by: str) -> PendingAction:
    from core.response import open_fix

    try:
        return await asyncio.to_thread(open_fix.on_decided, action, decided_by)
    except Exception:  # noqa: BLE001
        logger.exception("fix %s not carried out", action.action_id)
        return action


# The whole of a rejection, for the route and the chat/MCP tool alike: the row,
# the case trail, a rollout's answer, and the paused run it was holding.
# ActionNotFound for no such action, or one on a case the caller can't read; AlreadyDecided passes through; None when the
# row would not update. Returns (action, resume_result). ``via`` is the channel a
# door sets for itself (chat); never a value from a model's arguments.
async def decide_reject(
    service: ApprovalService,
    action_id: str,
    reason: str,
    rejected_by: str,
    principal_id: Optional[str],
    via: Optional[str] = None,
) -> Optional[Tuple[PendingAction, Optional[Dict[str, Any]]]]:
    from core.workflows.run_resume import resume_run

    if service.get_action(action_id) is None:
        raise ActionNotFound(action_id)
    updated = service.reject_action(
        action_id,
        reason=reason,
        rejected_by=rejected_by,
        approved_by_principal_id=principal_id,
        via=via,
    )
    if updated is None:
        return None
    record_decision(updated, rejected_by, reason, via)
    # An unattended run withdrawing its own action is Vigil's ending, not an answer.
    claims = current_claims()
    if claims is None or claims.username:
        await asyncio.to_thread(record_response, updated)
    await rollout_decided(updated, rejected_by, reason)
    resume_result = None
    if updated.workflow_run_id:
        resume_result = await resume_run(
            updated.workflow_run_id, action_id, rejected_by
        )
    return updated, resume_result
