"""The bell notice to every SOC lead when Vigil lowers a workflow to Assist (#7059).

Sent after the lowering has committed, one per active person who holds
``teams.manage``. It states only what that person may read: the cases the
lowering counted are filtered through the case read rules, the rest are
counted without being named. No rate appears here; the figures are the
ceiling's own, from ``agent_agreement``.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Mapping
from urllib.parse import quote, urlencode

from core.auth import principals
from core.auth.permissions import case_reader_for, may_read_case
from core.platform.notices import notify
from core.response.ceiling import AGREEMENT_WINDOW
from core.storage.models import Case
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

KIND = "workflow_lowered"
PERMISSION = "teams.manage"
_COUNTED = ("disagreed", "false_closed")


def _name(workflow_id: str) -> str:
    try:
        from core.workflows.workflows_service import WorkflowsService

        found = WorkflowsService().get_workflow(workflow_id)
        return found.name if found else workflow_id
    except Exception:  # noqa: BLE001 - the id names it well enough
        return workflow_id


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'s' if count != 1 else ''}"


def _why(entry: Mapping[str, Any]) -> str:
    """Reader-safe: no count or rate, so it holds for a case the reader can't open."""
    if entry.get("from_model"):
        return (
            f"The investigation model changed from {entry['from_model']} to "
            f"{entry.get('model') or 'another model'}, and the new one has not shown it "
            f"holds the {entry.get('floor')}% floor."
        )
    return f"{entry.get('reason') or 'Agreement fell below the floor'}."


def _list_link(wid: str, entry: Mapping[str, Any], readable: dict[str, list]) -> str:
    """The Cases list of what the lowering counted: its figure, workflow, model and
    exact 30-day window (the end is the instant the tally was read), so the list's
    total is the notice's number. Without a usable window, every closed case of the
    workflow."""
    try:
        end = datetime.fromisoformat(entry["evidence"]["window_end"])
    except (KeyError, TypeError, ValueError):
        return f"/cases?workflow={quote(wid, safe='')}&state=closed"
    figure = (
        "overruled_or_false_closes"
        if readable["disagreed"] and readable["false_closed"]
        else "disagreed" if readable["disagreed"] else "false_closes"
    )
    query = {"figure": figure, "workflow": wid}
    if entry.get("model"):
        query["model"] = entry["model"]
    query.update(
        period="dates",
        since=(end - AGREEMENT_WINDOW).isoformat(),
        until=end.isoformat(),
    )
    return f"/cases?{urlencode(query, quote_via=quote)}"


def _text(
    wid: str,
    entry: Mapping[str, Any],
    readable: dict[str, list],
    hidden: int,
    counted: bool,
):
    """The message and link for one reader."""
    parts = [f"Vigil lowered this workflow from Act to Assist. {_why(entry)}"]
    if not counted:
        parts.append("No cases stand behind this: it follows the model change.")
    else:
        found = []
        if readable["disagreed"]:
            found.append(
                f"{_plural(len(readable['disagreed']), 'case')} you can read "
                "closed against the agent's verdict"
            )
        if readable["false_closed"]:
            found.append(
                f"{_plural(len(readable['false_closed']), 'sampled dismissal')} you can "
                "read turned out to be a false close"
            )
        parts.extend(f"{line}." for line in found)
        if hidden:
            parts.append(f"{_plural(hidden, 'more case')} counted that you can't open.")
    ids = sorted({c for key in _COUNTED for c in readable[key]})
    if len(ids) == 1:
        link = f"/cases?case={quote(ids[0], safe='')}"
    elif ids:
        link = _list_link(wid, entry, readable)
    else:
        link = None
    return " ".join(parts), link


def send(workflow_id: str, entry: Mapping[str, Any]) -> None:
    """Tell each lead. Everyone is tried; raises if any could not be told."""
    counted = entry.get("counted") or {}
    ids = {c for key in _COUNTED for c in counted.get(key) or ()}
    with unit_of_work() as session:
        leads = principals.holders(session, PERMISSION)
        cases = (
            session.query(Case.case_id, Case.reader_principal_ids, Case.reader_team_ids)
            .filter(Case.case_id.in_(ids))
            .all()
            if ids
            else []
        )
        # Each lead's readable ids per kind, worked out before the session closes.
        per_lead = {}
        for lead in leads:
            reader = case_reader_for(lead, session)
            ok = {c.case_id for c in cases if may_read_case(c, reader)}
            per_lead[lead] = {
                k: [c for c in counted.get(k) or () if c in ok] for k in _COUNTED
            }
    name = _name(workflow_id)
    failed = 0
    for lead, readable in per_lead.items():
        shown = {c for key in _COUNTED for c in readable[key]}
        try:
            message, link = _text(
                workflow_id, entry, readable, len(ids - shown), bool(ids)
            )
            notify(
                lead,
                KIND,
                f"Vigil lowered {name} to Assist",
                message,
                link=link,
                priority="high",
                metadata={"workflow_id": workflow_id},
            )
        except Exception:  # noqa: BLE001 - the others are still told
            failed += 1
            logger.exception("could not tell %s that %s was lowered", lead, workflow_id)
    if failed:
        raise RuntimeError(
            f"{failed} lead(s) were not told that {workflow_id} was lowered"
        )
