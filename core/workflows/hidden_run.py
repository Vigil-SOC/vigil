"""A run read or steered by a hidden-identity person (#7129, epic #6988).

A run's ledger holds raw tool output, so a reply about a run is hidden against
what its calls returned (:func:`call_results`, as the chat route does) and the
values of the case it started from. What the person types to the run follows the
chat-turn rule: each pseudonym resolves to the real value or the text is refused.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, Request

from core.agents.projections import read_events
from core.auth.hidden_identities import UNCHECKED, call_results, resolver
from core.auth.permissions import HIDE_SCOPE_KEY, KNOWN_SCOPE_KEY

logger = logging.getLogger(__name__)

UNKNOWN_NAME = (
    "{names} names nothing on this run, or more than one thing. Use a pseudonym "
    "this run or its case shows"
)


def _origin(run_id: str) -> Optional[str]:
    from core.workflows.workflow_run_service import WorkflowRunService

    row = WorkflowRunService().get_run(run_id) or {}
    case_id = (row.get("trigger_context") or {}).get("case_id")
    return str(case_id) if case_id else None


async def _known(run_id: str) -> tuple[List[Any], Optional[str]]:
    """The run's tool results and the values of its origin case, with that case."""
    from core.cases.case_brief import linked_values

    known = call_results(await read_events(run_id))
    case_id = await asyncio.to_thread(_origin, run_id)
    if case_id:
        known += await asyncio.to_thread(linked_values, [case_id])
    return known, case_id


async def hide_run_reply(request: Request, run_id: str) -> None:
    """Give the reply edge this run's known values when the caller is hidden.
    Fails closed: a ledger that can't be read is a refused reply."""
    if not request.scope.get(HIDE_SCOPE_KEY):
        return
    try:
        request.scope[KNOWN_SCOPE_KEY] = (await _known(run_id))[0]
    except Exception as exc:  # noqa: BLE001 - unchecked is never sent raw
        logger.error("run %s known values unread: %s", run_id, exc)
        raise HTTPException(status_code=500, detail=UNCHECKED) from None


async def resolve_typed(
    request: Request, run_id: str, texts: Dict[str, Optional[str]]
) -> Dict[str, Optional[str]]:
    """What a hidden person typed to ``run_id``, pseudonyms swapped for real values.
    Refused (400) when one names nothing on the run or more than one thing; a
    holder's text passes unchanged."""
    if not request.scope.get(HIDE_SCOPE_KEY):
        return texts
    try:
        known, case_id = await _known(run_id)
    except Exception as exc:  # noqa: BLE001 - never resolved against a partial run
        logger.error("run %s known values unread: %s", run_id, exc)
        raise HTTPException(status_code=500, detail=UNCHECKED) from None
    resolve = resolver(case_id, hidden=True, known=known, label=False)
    out: Dict[str, Optional[str]] = {}
    for name, text in texts.items():
        res = await asyncio.to_thread(resolve, text)
        if bad := [*res.unresolved, *res.ambiguous]:
            raise HTTPException(
                status_code=400, detail=UNKNOWN_NAME.format(names=", ".join(bad))
            )
        out[name] = res.text
    return out
