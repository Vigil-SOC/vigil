"""Read back the Jira issues Vigil created for cases (#6223).

The daemon calls :func:`poll` every two minutes. Each ``jira`` link whose
resolution has not been recorded is read with the export's REST call and
credentials. New status changes go on the case trail, new comments become case
comments marked ``source='jira'``, and a resolution is kept in the link's cursor
for Needs you to prepare a close from (#6942). Jira never closes the case. A link
is read for as long as its case is open.

Cursor keys, plain JSON: ``history_id``, ``comment_id``, ``updated``, ``status``,
``last_read`` (ISO UTC), and while resolved ``resolution``, ``resolution_history_id``,
``resolver``, ``resolver_account_type`` (absent on Data Center), ``resolver_is_vigil``
(null when unreadable), ``resolved_at``. ``reopened_at`` once a resolution was cleared,
``kept_open`` {``by``, ``at``, ``history_id``}, ``unreadable_since``, and ``look``
{``history_id``, ``at``, ``refused``}: the look queued for a new resolution (#6945), when
it was queued, and why none was when a gate refused (``off``, ``live``, ``recent``, ``hold``,
``unreadable``); a refusal keeps the ``at`` of the look before it. A merge moves a link to the
surviving case and sets ``from_case_id`` (the first case it was on, kept through chained
merges) and ``merged_at`` (the latest merge's time). A case opened by an alert that named
a closed case's ticket holds its own link to the issue, copied from the closed case's for
``history_id``, ``comment_id``, ``updated`` and ``status`` only, with ``reopened``
{``at``, ``from_case_id``}: when it was opened and the case the ticket was exported from.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, NamedTuple, Optional

import httpx
from sqlalchemy import select

from core.auth.hidden_identities import resolver
from core.auth.permissions import builtin_reader
from core.cases import case_trail
from core.cases.case_status import CLOSED
from core.exceptions import CaseBusy
from core.integrations._base.config import resolve
from core.integrations.jira import resolution_map
from core.integrations.jira.descriptor import JIRA
from core.storage.models import Case, CaseExternalLink
from core.storage.service import OPEN, case_for_write, in_database
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

SYSTEM = "jira"
# The intake row payload's mark that its alert named an exported ticket; the value is the reference.
ROW_KEY = "ticket_ref"
STATUS = "case.jira.status"
RESOLUTION = "case.jira.resolution"
# closed_by and closed_by_text are String(100); a comment's author too.
_NAME_MAX = 100
# An unreadable issue is surfaced once it has been unreadable this long.
UNREADABLE_AFTER = timedelta(days=1)
# A case is looked at once an hour: a second resolution inside it goes to a person.
LOOK_EVERY = timedelta(hours=1)
# Vigil's own Jira account id, read once per process (with the credentials it was
# read with); a failed read is not kept.
_account: Optional[tuple[tuple[str, str], str]] = None


def add_link(session, case_id: str, issue_key: str) -> None:
    """Keep the issue key of an issue just created for ``case_id``."""
    session.add(
        CaseExternalLink(case_id=case_id, system=SYSTEM, external_ref=issue_key)
    )


class Holder(NamedTuple):
    """A case holding an exported issue, with what a case opened beside it inherits."""

    case_id: str
    priority: str
    readers: Optional[list[str]]
    reader_teams: Optional[list[str]]
    ref: str  # the issue key as its link stores it
    cursor: dict[str, Any]


class Holders(NamedTuple):
    """The cases holding one issue: ``open`` newest-opened first, ``closed`` closed last first."""

    open: list[Holder]
    closed: list[Holder]


def holders(ref: Any) -> Holders:
    """The cases holding the issue ``ref`` names, over Jira links only (never the Slack
    or OpenCTI rows kept in the same table); trimmed, without case. Sync, and raises on
    a failed read: an empty answer opens a new case."""
    from sqlalchemy import func

    from core.storage.models import CaseClosureInfo

    key = str(ref or "").strip().lower()
    if not key:
        return Holders([], [])
    with unit_of_work() as session:
        rows = session.execute(
            select(
                Case,
                CaseExternalLink.external_ref,
                CaseExternalLink.cursor,
                func.coalesce(CaseClosureInfo.closed_at, Case.updated_at),
            )
            .join(CaseExternalLink, CaseExternalLink.case_id == Case.case_id)
            .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
            .where(
                CaseExternalLink.system == SYSTEM,
                func.lower(func.btrim(CaseExternalLink.external_ref)) == key,
            )
        ).all()
        made = [
            (
                c.status == CLOSED,
                closed_at if c.status == CLOSED else c.created_at,
                Holder(
                    c.case_id,
                    c.priority,
                    list(c.reader_principal_ids or []) or None,
                    list(c.reader_team_ids or []) or None,
                    issue,
                    cursor_of(raw),
                ),
            )
            for c, issue, raw, closed_at in rows
        ]
    made.sort(key=lambda m: m[1], reverse=True)
    return Holders(
        [h for closed, _, h in made if not closed],
        [h for closed, _, h in made if closed],
    )


def reopen_link(session, case_id: str, closed: Holder) -> None:
    """In the transaction that mints ``case_id``: its own link to the closed case's issue, the
    closed case's read position copied (never its resolution, ``kept_open``, ``look``,
    ``reopened_at`` or ``unreadable_since``), and ``reopened`` naming the case the ticket
    was exported from, followed through any merge."""
    c = closed.cursor
    cursor = {
        k: c[k] for k in ("history_id", "comment_id", "updated", "status") if k in c
    }
    cursor["reopened"] = {
        "at": _stamp(),
        "from_case_id": (c.get("reopened") or {}).get("from_case_id")
        or c.get("from_case_id")
        or closed.case_id,
    }
    session.add(
        CaseExternalLink(
            case_id=case_id,
            system=SYSTEM,
            external_ref=closed.ref,
            cursor=json.dumps(cursor),
        )
    )


def _cursor(link: CaseExternalLink) -> dict[str, Any]:
    return cursor_of(link.cursor)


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


def _stamp(at: Optional[datetime] = None) -> str:
    return (at or utcnow()).isoformat() + "Z"


def _pending_ids() -> list[int]:
    """Links whose case is open: an issue is read until its case closes."""
    with unit_of_work() as session:
        return [
            row[0]
            for row in session.query(CaseExternalLink.link_id)
            .join(Case, Case.case_id == CaseExternalLink.case_id)
            .filter(CaseExternalLink.system == SYSTEM, Case.status != CLOSED)
            .order_by(CaseExternalLink.link_id)
        ]


def _vigil_account(url: str, auth: tuple[str, str]) -> Optional[str]:
    """The id of the account Vigil reads Jira as, kept for the process; None when
    unread, and a failed read is tried again next tick."""
    global _account
    if _account is None or _account[0] != (url, auth[0]):
        _account = None
        try:
            response = httpx.get(
                f"{url}/rest/api/2/myself", auth=auth, timeout=10, follow_redirects=True
            )
            response.raise_for_status()
            me = response.json()
            found = me.get("accountId") or me.get("name") or me.get("key")
            if found:
                _account = ((url, auth[0]), str(found))
        except Exception as exc:  # noqa: BLE001 — its resolutions count for nothing
            logger.warning("Jira account of Vigil not read; retried next tick: %s", exc)
    return _account[1] if _account else None


# What the poller reads; a run's ticket read adds the issue's own words.
FIELDS = "status,resolution,resolutiondate,comment,updated"


def fetch_issue(
    url: str, auth: tuple[str, str], key: str, fields: str = FIELDS
) -> dict[str, Any]:
    """One issue with its changelog, as the export's REST call reads it. Raises
    when Jira can't be read."""
    response = httpx.get(
        f"{url}/rest/api/2/issue/{key}",
        params={
            "fields": fields,
            "expand": "changelog",
        },
        auth=auth,
        # Short: the scheduler waits for this task before any other.
        timeout=10,
        follow_redirects=True,
    )
    response.raise_for_status()
    return response.json()


def poll(automatic_runs: Callable[[], bool]) -> int:
    """Read every open case's link once; returns how many were read. A failed read
    waits for the next tick. ``automatic_runs`` says whether the daemon launches runs.
    """
    jira = resolve(JIRA)
    url, username, token = jira.get("url"), jira.get("username"), jira.get("api_token")
    if not all([url, username, token]):
        return 0
    auth = (str(username), str(token))
    mapping = resolution_map.parse(jira.get(resolution_map.FIELD))
    ids = _pending_ids()
    if not ids:
        return 0
    account = _vigil_account(url, auth)
    read = 0
    for link_id in ids:
        try:
            with unit_of_work() as session:
                link = session.get(CaseExternalLink, link_id)
                if link is None:  # its case was deleted since the list was read
                    continue
                key = link.external_ref
            try:
                # Outside any transaction: a slow Jira holds no row.
                issue = fetch_issue(url, auth, key)
            except Exception as exc:  # noqa: BLE001
                _mark_unreadable(link_id, key, exc)
                continue
            _apply(link_id, issue, mapping, account, automatic_runs)
            read += 1
        # One issue's failure is not the tick's.
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Jira read-back of link %s failed; retried next tick: %s", link_id, exc
            )
    return read


def _mark_unreadable(link_id: int, key: str, exc: Exception) -> None:
    """Note since when an issue can't be read; logged once, when first set."""
    with unit_of_work() as session:
        link = (
            session.query(CaseExternalLink)
            .filter(CaseExternalLink.link_id == link_id)
            .with_for_update(skip_locked=True)
            .one_or_none()
        )
        if link is None:
            return
        cursor = _cursor(link)
        if cursor.get("unreadable_since"):
            return
        cursor["unreadable_since"] = _stamp()
        link.cursor = json.dumps(cursor)
    logger.warning("Jira issue %s cannot be read, retried every tick: %s", key, exc)


def _latest_resolution(histories: list[dict]) -> Optional[dict]:
    """The newest history that set a resolution."""
    return next(
        (
            h
            for h in reversed(histories)
            for i in h.get("items") or []
            if i.get("field") == "resolution" and i.get("toString")
        ),
        None,
    )


def _apply(
    link_id: int,
    issue: dict,
    mapping: dict[str, str],
    account: Optional[str],
    automatic_runs: Callable[[], bool],
) -> None:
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
        case_id, key = link.case_id, link.external_ref
        # The case before the trail's lock, as every case write takes them; a
        # console close takes the same two in the same order. Busy: next tick.
        # The linked case is a Postgres row whatever the demo toggle (#2236).
        # Not sealed (#6967): its comments land marked After close.
        case = case_for_write(in_database(session), case_id, write=OPEN)
        if case is None or getattr(case, "status", None) == CLOSED:
            return  # a read stops with the close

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

        # A hidden person's pseudonyms in a Jira comment are stored as the values
        # they stand for; what names nothing stays as typed, labelled. It reads
        # the case in its own session, and never refuses the write.
        resolve = resolver(case_id).text
        # With several tickets on the case the comment's text names its own.
        several = (
            session.query(CaseExternalLink)
            .filter(
                CaseExternalLink.case_id == case_id, CaseExternalLink.system == SYSTEM
            )
            .count()
            > 1
        )
        for comment in comments:
            if _int(comment.get("id")) <= cursor.get("comment_id", -1):
                continue
            body = comment.get("body")
            body = body if isinstance(body, str) else json.dumps(body)
            if body.strip():
                body = resolve(body) or body
                if several:
                    body = f"{key}: {body}"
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

        status = fields.get("status") or {}
        _record_resolution(
            session,
            cursor,
            case_id,
            key,
            fields,
            histories,
            mapping,
            account,
            (case.priority, automatic_runs),
        )
        cursor["updated"] = fields.get("updated")
        cursor["status"] = status.get("name")
        cursor["last_read"] = _stamp()
        cursor.pop("unreadable_since", None)
        link.cursor = json.dumps(cursor)
    send_notices(notices)  # the comments have committed


def resolved_as(
    fields: dict, histories: list[dict], account: Optional[str]
) -> Optional[dict[str, Any]]:
    """What one read of an issue says about its resolution, in the cursor's keys
    (``resolver_account_type`` only where Jira names one); None when it is not
    resolved. Resolved is a resolution on a status that is done: a status moved
    back reads as a reopen even where Jira kept the resolution. Changes nothing."""
    resolution = (fields.get("resolution") or {}).get("name")
    category = ((fields.get("status") or {}).get("statusCategory") or {}).get("key")
    if not resolution or category not in (None, "done"):
        return None
    # The resolver is whoever set the resolution last.
    latest = _latest_resolution(histories)
    author = (latest or {}).get("author") or {}
    at = when((latest or {}).get("created") or fields.get("resolutiondate"))
    return {
        "resolution": str(resolution),
        "resolution_history_id": None if latest is None else str(latest.get("id")),
        "resolver": _person(latest) if latest else "unknown",
        "resolved_at": _stamp(at) if at else None,
        "resolver_is_vigil": (
            None
            if account is None or not author
            else (author.get("accountId") or author.get("name") or author.get("key"))
            == account
        ),
        **(
            {"resolver_account_type": author["accountType"]}
            if author.get("accountType")
            else {}
        ),
    }


def _record_resolution(
    session, cursor, case_id, key, fields, histories, mapping, account, look
) -> None:
    """Keep the issue's resolution in ``cursor``, note a new or withdrawn one, and
    queue the one look at the case a new one starts (``look``: priority, automatic_runs).
    """
    found = resolved_as(fields, histories, account)
    was = cursor.get("resolution")

    def note(outcome: str, name: str, who: str, at: Optional[str], **extra) -> None:
        case_trail.append_or_legacy(
            session,
            action=RESOLUTION,
            signed_in=_closer(who),
            case_id=case_id,
            ids=lambda: {
                "source": SYSTEM,
                "issue_key": key,
                "resolution": name,
                "outcome": outcome,
                "changed_at": at,
                **extra,
            },
        )

    if found is None:
        if was:
            # A person reading this later sees why the prepared close went.
            for k in _RESOLVED_KEYS:
                cursor.pop(k, None)
            cursor["reopened_at"] = _stamp()
            note("reopened", str(was), "jira", cursor["reopened_at"])
        return

    resolution = found["resolution"]
    history_id, resolver = found["resolution_history_id"], found["resolver"]
    # Before this read, a cursor held only the name: fill it in, note nothing again.
    legacy = bool(was) and "resolution_history_id" not in cursor
    new = not was or (
        not legacy
        and (
            history_id != cursor.get("resolution_history_id")
            if history_id
            else resolution != was
        )
    )
    cursor.pop("resolver_account_type", None)
    cursor.update(found)
    if new:
        # A different resolution is a new answer to what a person said before.
        cursor.pop("kept_open", None)
        cursor.pop("reopened_at", None)
        mapped = mapping.get(str(resolution).casefold())
        note(
            "mapped" if mapped else "unmapped",
            str(resolution),
            resolver,
            cursor["resolved_at"],
            **({"category": mapped} if mapped else {}),
        )
        _queue_look(session, cursor, case_id, *look)


def _look_refused(session, case_id, automatic_runs) -> Optional[str]:
    """Why no look is queued now, from the first gate that refuses; None when none does."""
    from core.cases.case_records_service import run_liveness
    from core.memory import parallel_hold

    if not automatic_runs():
        return "off"
    if run_liveness(session, [case_id]).get(case_id):
        return "live"
    now = utcnow()
    # The hour is the case's: any of its issues may have been looked at.
    for (raw,) in session.query(CaseExternalLink.cursor).filter(
        CaseExternalLink.case_id == case_id, CaseExternalLink.system == SYSTEM
    ):
        at = when((cursor_of(raw).get("look") or {}).get("at"))
        if at is not None and now - at < LOOK_EVERY:
            return "recent"
    hold = parallel_hold.current()
    if hold is None:
        return None
    return "hold" if hold.run_id else "unreadable"  # unreadable: held everything


def _queue_look(session, cursor, case_id, priority, automatic_runs) -> None:
    """Queue one review of the case for the resolution just recorded. With no route
    the drain runs its fallback workflow, the built-in investigation, which can read
    the ticket. What a refusing gate or a queued look leaves is ``cursor["look"]``."""
    from core.storage.intake_queue import intake_severity_band, queue_case_review

    look = {"history_id": cursor.get("resolution_history_id")}
    # A refusal keeps when the case was last looked at, which the next gate reads.
    if (cursor.get("look") or {}).get("at"):
        look["at"] = cursor["look"]["at"]
    if refused := _look_refused(session, case_id, automatic_runs):
        cursor["look"] = {**look, "refused": refused}
        return
    queue_case_review(
        session, case_id, [], intake_severity_band(None, priority=priority)
    )
    cursor["look"] = {**look, "at": _stamp()}


# What a reopen withdraws from the cursor; ``kept_open`` and ``look`` stay.
_RESOLVED_KEYS = (
    "resolution",
    "resolution_history_id",
    "resolver",
    "resolver_account_type",
    "resolver_is_vigil",
    "resolved_at",
)


def when(value: Any) -> Optional[datetime]:
    """A time in the cursor, or from Jira ("...+0000"), as naive UTC; None if unread."""
    try:
        at = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at


def cursor_of(raw: Optional[str]) -> dict[str, Any]:
    """A link's stored cursor as a dict; empty when unset or unreadable."""
    try:
        value = json.loads(raw or "{}")
    except ValueError:
        value = {}
    return value if isinstance(value, dict) else {}


def countable(
    cursor: dict[str, Any],
    mapping: Optional[dict[str, str]] = None,
    reopened_in_vigil: bool = False,
) -> bool:
    """Whether the link's resolution is one an agent may count (#6942): mapped, set
    by a person who is not Vigil's own account, not kept open, not reopened.

    ``mapping`` is the ``resolution_map`` read now when not given. A resolver that
    could not be told is not a person. Reads no request context.
    """
    resolution = cursor.get("resolution")
    if not resolution:
        return False
    if mapping is None:
        mapping = resolution_map.parse(resolve(JIRA).get(resolution_map.FIELD))
    return (
        str(resolution).casefold() in mapping
        and cursor.get("resolver", "unknown") != "unknown"
        # Atlassian Cloud names a person "atlassian"; Data Center names no type.
        and cursor.get("resolver_account_type") in (None, "atlassian")
        and cursor.get("resolver_is_vigil") is False
        and not cursor.get("kept_open")
        and not cursor.get("reopened_at")
        and not reopened_in_vigil
    )


def before_merge(cursor: dict[str, Any], at: Any) -> bool:
    """Whether the time ``at`` is earlier than the merge that moved the link; False
    for a link never moved."""
    merged, then = when(cursor.get("merged_at")), when(at)
    return merged is not None and then is not None and then < merged


def own_resolution(cursor: dict[str, Any]) -> bool:
    """Whether the link has a resolution of its own: one that is not a moved ticket's
    resolved before the merge, which is only counted beside another's."""
    return bool(cursor.get("resolution")) and not before_merge(
        cursor, cursor.get("resolved_at")
    )


def kept_open_before_merge(cursor: dict[str, Any]) -> bool:
    """Whether a person kept the case open over this moved ticket before the merge."""
    kept = cursor.get("kept_open")
    return isinstance(kept, dict) and before_merge(cursor, kept.get("at"))


def ticket_view(key: str, cursor: dict[str, Any]) -> dict[str, Any]:
    """One issue as the case page and Needs you read it. ``unreadable_since`` shows
    only once it is a day old."""
    since = cursor.get("unreadable_since")
    start = when(since)
    old = start is not None and utcnow() - start >= UNREADABLE_AFTER
    return {
        "key": key,
        "status": cursor.get("status"),
        "last_read": cursor.get("last_read"),
        "resolution": cursor.get("resolution"),
        "resolver": cursor.get("resolver") if cursor.get("resolution") else None,
        "resolved_at": cursor.get("resolved_at"),
        "unreadable_since": since if old else None,
        "kept_open": cursor.get("kept_open") or None,
        # Where a ticket moved by a merge came from, and when it moved.
        "from_case_id": cursor.get("from_case_id"),
        "merged_at": cursor.get("merged_at"),
    }


def tickets(session, case_id: str) -> list[dict[str, Any]]:
    """The case's Jira issues, oldest first, as ``ticket_view`` reads each."""
    return [
        ticket_view(key, cursor_of(raw))
        for key, raw in session.query(
            CaseExternalLink.external_ref, CaseExternalLink.cursor
        )
        .filter(CaseExternalLink.case_id == case_id, CaseExternalLink.system == SYSTEM)
        .order_by(CaseExternalLink.link_id)
    ]


def move_links(session, source_id: str, target_id: str, merged_at: datetime) -> None:
    """In a merge's transaction: the source's Jira tickets follow the target, marked
    with where they came from (``from_case_id``, ``merged_at``). Runs with both cases
    held, and the poller takes a link before its case: a link it holds is not
    waited for. The case is busy, nothing moves (``CaseBusy``, a 423)."""
    from core.cases import slack_thread

    query = session.query(CaseExternalLink).filter(
        CaseExternalLink.case_id == source_id, CaseExternalLink.system == SYSTEM
    )
    total = query.count()
    if len(query.with_for_update(skip_locked=True).all()) < total:
        raise CaseBusy(source_id)

    def mark(raw: Optional[str]) -> str:
        cursor = cursor_of(raw)
        cursor["from_case_id"] = cursor.get("from_case_id") or source_id
        cursor["merged_at"] = _stamp(merged_at)
        return json.dumps(cursor)

    slack_thread.move_links(session, source_id, target_id, SYSTEM, mark)


def keep_open(session, case_id: str, by: str) -> list[str]:
    """A person's answer to a Jira resolution: keep the case open. Stored on each
    resolved link's cursor beside the resolution it answers, and on the trail.
    Returns the issue keys answered; none when no issue is resolved.

    The caller holds the case. The poller takes a link before its case, so a link
    it holds is not waited for: the case is busy, and nothing is written.
    """
    query = session.query(CaseExternalLink).filter(
        CaseExternalLink.case_id == case_id, CaseExternalLink.system == SYSTEM
    )
    total = query.count()
    links = (
        query.with_for_update(skip_locked=True).order_by(CaseExternalLink.link_id).all()
    )
    if len(links) < total:
        raise CaseBusy(case_id)
    kept = []
    for link in links:
        cursor = _cursor(link)
        if not cursor.get("resolution"):
            continue
        cursor["kept_open"] = {
            "by": by,
            "at": _stamp(),
            "history_id": cursor.get("resolution_history_id"),
        }
        link.cursor = json.dumps(cursor)
        kept.append(link.external_ref)
    if kept:
        case_trail.append_or_legacy(
            session,
            action=case_trail.JIRA_KEEP_OPEN,
            signed_in=by,
            case_id=case_id,
            ids=lambda: {"source": SYSTEM, "issue_keys": kept},
        )
    return kept
