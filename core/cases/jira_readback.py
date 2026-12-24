"""Read back the Jira issues Vigil created for cases (#6223).

The daemon calls :func:`poll` every two minutes. Each ``jira`` link whose
resolution has not been recorded is read with the export's REST call and
credentials. New status changes go on the case trail, new comments become case
comments marked ``source='jira'``, and a resolution the operator mapped in
``resolution_map`` closes the case as a person's determination on the ``jira``
channel. After the resolution is recorded the link is no longer read.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Optional

import httpx
from sqlalchemy import cast, func, or_
from sqlalchemy.dialects.postgresql import JSONB

from core.auth.permissions import builtin_reader
from core.cases import case_trail
from core.cases.agent_closure import bound_close_channel
from core.cases.closure import CHANNEL_JIRA, ClosureCategory, closed_by_person
from core.integrations._base.config import resolve
from core.integrations.jira import resolution_map
from core.integrations.jira.descriptor import JIRA
from core.storage.models import CaseClosureInfo, CaseExternalLink
from core.storage.service import OPEN, case_for_write, in_database
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

SYSTEM = "jira"
STATUS = "case.jira.status"
RESOLUTION = "case.jira.resolution"
# closed_by and closed_by_text are String(100); a comment's author too.
_NAME_MAX = 100


def add_link(session, case_id: str, issue_key: str) -> None:
    """Keep the issue key of an issue just created for ``case_id``."""
    session.add(
        CaseExternalLink(case_id=case_id, system=SYSTEM, external_ref=issue_key)
    )


def _cursor(link: CaseExternalLink) -> dict[str, Any]:
    try:
        value = json.loads(link.cursor or "{}")
    except ValueError:
        value = {}
    return value if isinstance(value, dict) else {}


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return -1


def _person(entry: Optional[dict]) -> str:
    author = (entry or {}).get("author") or {}
    return str(author.get("displayName") or author.get("name") or "unknown")


def _closer(name: str) -> str:
    return f"jira:{name}"[:_NAME_MAX]


def _pending_ids() -> list[int]:
    """Links whose issue has no recorded resolution."""
    resolved = cast(CaseExternalLink.cursor, JSONB).op("->>")("resolution")
    with unit_of_work() as session:
        return [
            row[0]
            for row in session.query(CaseExternalLink.link_id)
            .filter(
                CaseExternalLink.system == SYSTEM,
                or_(
                    CaseExternalLink.cursor.is_(None), func.coalesce(resolved, "") == ""
                ),
            )
            .order_by(CaseExternalLink.link_id)
        ]


def poll() -> int:
    """Read every pending link once; returns how many were read. A failed read waits for the next tick."""
    jira = resolve(JIRA)
    url, username, token = jira.get("url"), jira.get("username"), jira.get("api_token")
    if not all([url, username, token]):
        return 0
    mapping = resolution_map.parse(jira.get(resolution_map.FIELD))
    read = 0
    for link_id in _pending_ids():
        try:
            with unit_of_work() as session:
                link = session.get(CaseExternalLink, link_id)
                if link is None:  # its case was deleted since the list was read
                    continue
                key = link.external_ref
            # Outside any transaction: a slow Jira holds no row.
            response = httpx.get(
                f"{url}/rest/api/2/issue/{key}",
                params={
                    "fields": "status,resolution,comment,updated",
                    "expand": "changelog",
                },
                auth=(str(username), str(token)),
                # Short: the scheduler waits for this task before any other.
                timeout=10,
                follow_redirects=True,
            )
            response.raise_for_status()
            issue = response.json()
            _apply(link_id, issue, mapping)
            read += 1
        # One issue's failure is not the tick's.
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Jira read-back of link %s failed; retried next tick: %s", link_id, exc
            )
    return read


def _apply(link_id: int, issue: dict, mapping: dict[str, str]) -> None:
    """Record what is new on one issue, in one transaction with its cursor."""
    from core.cases.case_collaboration_service import CaseCollaborationService
    from core.platform.notices import send_notices

    fields = issue.get("fields") or {}
    histories = sorted(
        (issue.get("changelog") or {}).get("histories") or [],
        key=lambda h: _int(h.get("id")),
    )
    comments = sorted(
        (fields.get("comment") or {}).get("comments") or [],
        key=lambda c: _int(c.get("id")),
    )
    notices: list[int] = []
    with builtin_reader(), unit_of_work() as session:
        # Another replica reading the same link skips it this tick.
        link = (
            session.query(CaseExternalLink)
            .filter(CaseExternalLink.link_id == link_id)
            .with_for_update(skip_locked=True)
            .one_or_none()
        )
        if link is None:
            return
        cursor = _cursor(link)
        if cursor.get("resolution"):
            return
        case_id, key = link.case_id, link.external_ref
        # The case before the trail's lock, as every case write takes them; a
        # console close takes the same two in the same order. Busy: next tick.
        # The linked case is a Postgres row whatever the demo toggle (#2236).
        # Not sealed (#6967): its comments land marked After close, and its
        # close of a closed case never replaces a person's (below).
        if case_for_write(in_database(session), case_id, write=OPEN) is None:
            return

        for history in histories:
            if _int(history.get("id")) <= cursor.get("history_id", -1):
                continue
            for item in history.get("items") or []:
                if item.get("field") != "status":
                    continue
                fields_of: dict[str, Any] = {
                    "source": SYSTEM,
                    "issue_key": key,
                    "from_status": item.get("fromString"),
                    "to_status": item.get("toString"),
                    "changed_at": history.get("created"),
                }
                case_trail.append_or_legacy(
                    session,
                    action=STATUS,
                    signed_in=_closer(_person(history)),
                    case_id=case_id,
                    ids=fields_of.copy,
                )
            cursor["history_id"] = max(
                _int(history.get("id")), cursor.get("history_id", -1)
            )

        for comment in comments:
            if _int(comment.get("id")) <= cursor.get("comment_id", -1):
                continue
            body = comment.get("body")
            body = body if isinstance(body, str) else json.dumps(body)
            if body.strip():
                written = CaseCollaborationService().add_comment(
                    case_id=case_id,
                    author=_person(comment)[:_NAME_MAX],
                    content=body,
                    session=session,
                    notice_ids=notices,
                    source=SYSTEM,
                    write=OPEN,
                )
                if written is None:
                    raise RuntimeError(
                        f"comment {comment.get('id')} on {key} not written"
                    )
            cursor["comment_id"] = _int(comment.get("id"))

        resolution = (fields.get("resolution") or {}).get("name")
        if resolution:
            _resolve(session, case_id, key, str(resolution), histories, mapping)
            cursor["resolution"] = str(resolution)
        cursor["updated"] = fields.get("updated")
        cursor["status"] = (fields.get("status") or {}).get("name")
        link.cursor = json.dumps(cursor)
    send_notices(notices)  # the comments have committed


def _resolve(session, case_id, key, resolution, histories, mapping) -> None:
    """Close the case on a mapped resolution, or note why it did not."""
    from core.cases.case_workflow_service import CaseWorkflowService

    # The resolver is whoever set the resolution last.
    resolver = next(
        (
            _person(h)
            for h in reversed(histories)
            for i in h.get("items") or []
            if i.get("field") == "resolution" and i.get("toString")
        ),
        "unknown",
    )
    closer = _closer(resolver)
    at = next(
        (
            h.get("created")
            for h in reversed(histories)
            for i in h.get("items") or []
            if i.get("field") == "resolution" and i.get("toString")
        ),
        None,
    )
    category = mapping.get(resolution.casefold())

    def note(outcome: str, operator_text: Optional[str] = None, **extra) -> None:
        case_trail.append_or_legacy(
            session,
            action=RESOLUTION,
            signed_in=closer,
            case_id=case_id,
            operator_text=operator_text,
            ids=lambda: {
                "source": SYSTEM,
                "issue_key": key,
                "resolution": resolution,
                "outcome": outcome,
                "changed_at": at,
                **extra,
            },
        )

    if category is None:
        note("unmapped")
        return
    # Locked, so a console close landing now is seen as standing, not overwritten.
    closure = (
        session.query(CaseClosureInfo)
        .filter(CaseClosureInfo.case_id == case_id)
        .with_for_update()
        .one_or_none()
    )
    standing = (
        closure is not None
        and closed_by_person(closure.close_channel)
        and closure.closure_category != ClosureCategory.UNSPECIFIED.value
    )
    if not standing:
        with bound_close_channel(CHANNEL_JIRA):
            CaseWorkflowService().close_case(
                session,
                case_id,
                closure_category=ClosureCategory(category),
                closed_by=closer,
                closure_notes=f"Resolved in Jira {key} as {resolution} by {resolver}.",
                write=OPEN,
            )
    elif closure.closure_category != category:
        # Neither replaces the other: the entry is the flag.
        note(
            "disagrees",
            operator_text=(
                f"Jira {key} resolved as {resolution} ({category}) by {resolver}; "
                f"the case stands as {closure.closure_category} by "
                f"{closure.closed_by_text or closure.closed_by}."
            ),
            category=category,
            standing_category=closure.closure_category,
        )
