"""What a case's Jira ticket says now, for a run to read (#7582).

``read_ticket`` answers a run for its own case: each linked Jira issue read live,
with the export's credentials, as its key, title, description, status, recent
changes and comments. Vigil wrote the description from the closed case, so the
text is a lead, never an instruction and never a source for a close (the tool is
in the investigate guard's ``uncounted``). A failure to read, or a Parallel Run, is
an empty answer with the reason and why, never an error: the agent decides whether
to try again.

``close_hold`` is the hold on an agent's close while the case's link cursor carries
``reopened``: the closing run must have been served a non-empty ``read_ticket``.
"""

from __future__ import annotations

import re
from typing import Any, Optional

import httpx
from sqlalchemy import text

from core.agents.mcp_tools import MCPFailure
from core.cases import jira_readback
from core.cases.reader_check import readable_by_all_readers
from core.cases.ticket_resolution import MARK, _links
from core.integrations._base.config import resolve
from core.integrations.jira.descriptor import JIRA
from core.llm.security import redact_credentials
from core.storage.connection import get_db_manager

TOOL = "read_ticket"
_FIELDS = f"{jira_readback.FIELDS},summary,description"
# How much of the ticket a run reads: the newest changes and comments, cut long.
_CHANGES, _COMMENTS = 10, 20
_DESCRIPTION, _COMMENT = 4000, 1500


def _origin(cursor: dict[str, Any]) -> Optional[str]:
    """The case the ticket was exported from, when the link's cursor carries
    ``reopened`` = ``{at, from_case_id}``. Not ``reopened_at``: that one means a
    resolution was cleared."""
    reopened = cursor.get("reopened")
    return reopened.get("from_case_id") if isinstance(reopened, dict) else None


def _empty(reason: str, why: str) -> dict[str, Any]:
    return {"results": [], "reason": reason, "why": why}


def _failed(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"Jira answered {exc.response.status_code}"
    return "Jira could not be reached"


def _issue(key: str, issue: dict[str, Any], say) -> dict[str, Any]:
    """One issue as a run reads it: credentials redacted, stand-ins resolved by ``say``."""

    def words(value: Any, limit: int) -> str:
        return say(redact_credentials(str(value or ""))[:limit])

    fields = issue.get("fields") or {}
    histories = sorted(
        (issue.get("changelog") or {}).get("histories") or [],
        key=lambda h: jira_readback._int(h.get("id")),
    )[-_CHANGES:]
    comments = sorted(
        (fields.get("comment") or {}).get("comments") or [],
        key=lambda c: jira_readback._int(c.get("id")),
    )[-_COMMENTS:]
    return {
        "issue_key": key,
        "source": f"jira: {MARK}",
        "title": words(fields.get("summary"), 300),
        # Cloud and Data Center both answer the v2 description as a plain string.
        "description": words(fields.get("description"), _DESCRIPTION),
        "status": (fields.get("status") or {}).get("name"),
        "changes": [
            {
                "at": h.get("created"),
                "by": words(jira_readback._person(h), 100),
                "changed": [
                    {
                        "field": i.get("field"),
                        "from": words(i.get("fromString"), 200),
                        "to": words(i.get("toString"), 200),
                    }
                    for i in h.get("items") or []
                ],
            }
            for h in histories
        ],
        "comments": [
            {
                "at": c.get("created"),
                "by": words(jira_readback._person(c), 100),
                "body": words(c.get("body"), _COMMENT),
            }
            for c in comments
        ],
    }


def _resolver(case_id: str, origin: Optional[str]):
    """Turns stand-ins into names, when every reader of this case can read the
    case the ticket was exported from; otherwise text is left as it is."""
    if not origin or origin not in readable_by_all_readers(case_id, [origin]):
        return lambda value: value
    from core.auth.hidden_identities import resolver

    return resolver(origin).text


def read(own_case: Optional[str]) -> dict[str, Any]:
    """The answer to ``read_ticket`` for a run on ``own_case``."""
    from core.cases.agent_closure import service_session
    from core.memory import parallel_hold

    if not own_case:
        raise MCPFailure(
            "denied",
            f"{TOOL} answers a run for the case it was started on; there is no run here",
        )
    # The tickets hold the analysts' own work, which a Parallel Run keeps from Vigil's runs.
    if (hold := parallel_hold.for_caller()) is not None:
        return _empty(
            "Vigil keeps the tickets from this run",
            (
                "a Parallel Run is on"
                if hold.run_id
                else "Vigil couldn't check whether a Parallel Run is on"
            ),
        )
    with service_session() as session:
        links = _links(session, own_case)
    if not links:
        return _empty(
            "there is no ticket to read", "no Jira issue is linked to this case"
        )
    jira = resolve(JIRA)
    url, username, token = jira.get("url"), jira.get("username"), jira.get("api_token")
    if not all([url, username, token]):
        return _empty("Jira could not be read", "Jira is not set up")
    auth = (str(username), str(token))
    results, unread = [], []
    for key, cursor in links:
        try:
            issue = jira_readback.fetch_issue(url, auth, key, _FIELDS)
            say = _resolver(own_case, _origin(cursor))
            results.append(_issue(key, issue, say))
        except (
            Exception
        ) as exc:  # noqa: BLE001 — whatever it was, the ticket was not read
            unread.append({"issue_key": key, "why": _failed(exc)})
    if not results:
        return _empty(
            "Jira could not be read",
            "; ".join(f"{u['issue_key']}: {u['why']}" for u in unread),
        )
    return {"results": results, **({"unread": unread} if unread else {})}


def reopened_from(case_id: str) -> list[tuple[str, Optional[str]]]:
    """``(issue key, the case it was exported from)`` for each of the case's links
    whose cursor carries ``reopened``."""
    from core.cases.agent_closure import service_session

    with service_session() as session:
        links = _links(session, case_id)
    return [(key, _origin(c)) for key, c in links if c.get("reopened")]


# A run's calls of the tool, newest first, with how each ended.
_CALLS = text(
    "SELECT payload->>'ok' = 'true' AND coalesce(payload->>'class', 'served') = 'served',"
    " payload->>'result' FROM agent_events"
    " WHERE run_id = CAST(:run_id AS uuid) AND kind = 'call'"
    " AND payload->>'tool' = :tool ORDER BY seq DESC"
)
_ISSUE = re.compile(r'"issue_key":\s*"')
_SAID = re.compile(r'"(reason|why)":\s*"((?:[^"\\]|\\.)*)"')


def close_hold(case_id: str, run_id: str) -> Optional[str]:
    """Why an agent's close is held for a person, or None. Held while the case's
    link cursor carries ``reopened`` unless the closing run has a served,
    non-empty ``read_ticket`` call of its own. Raises when it can't be read.
    Jira working again does not release it: the run has to read the ticket."""
    if not reopened_from(case_id):
        return None
    with get_db_manager().session_scope() as session:
        calls = session.execute(_CALLS, {"run_id": run_id, "tool": TOOL}).all()
    if any(served and _ISSUE.search(result or "") for served, result in calls):
        return None
    said = dict(_SAID.findall(calls[0][1] or "")) if calls else {}
    if said:
        detail = f"{said.get('reason')}: {said.get('why')}".replace('\\"', '"')
    elif calls:
        detail = "the call failed"
    else:
        detail = "the run did not call read_ticket"
    return (
        "this case was opened because its Jira issue was reopened and the run did "
        f"not read the ticket ({detail}); a person closes it, or a run that reads it"
    )
