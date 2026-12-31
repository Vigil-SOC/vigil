"""Case-owned Linear links. No database lock spans a GraphQL call."""

import json
import time
from uuid import uuid4

from core.audit import outside
from core.auth.permissions import deny_unless, missing_permission
from core.cases import case_trail
from core.cases.case_records_service import case_to_read, case_to_write
from core.config import is_demo_mode
from core.exceptions import NotFoundError
from core.integrations.linear.client import LinearError, Missing, Rejected, verify_url
from core.integrations.linear.destinations import (
    checked_client,
    destination,
    enabled,
    settings,
    verified,
)
from core.integrations.linear.outbound_text import fixed, prepare
from core.storage.models import CaseExternalLink
from core.storage.service import OPEN, merged_home
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow


def rows(session, case_id):
    links = (
        session.query(CaseExternalLink)
        .filter_by(case_id=case_id, system="linear")
        .order_by(CaseExternalLink.link_id)
        .all()
    )
    try:
        for link in links:
            data = json.loads(link.cursor)
            if data["state"] == "linked":
                verify_url(data["url"], data["identifier"])
            elif data["state"] != "pending" or len(links) != 1:
                raise LinearError("Conflicting Linear reservations.")
    except (ValueError, TypeError, KeyError):
        raise LinearError("Unreadable Linear link.") from None
    return links


def metadata(link):
    return json.loads(link.cursor)


def guard_pending(session, case_id):
    if any(metadata(x)["state"] == "pending" for x in rows(session, case_id)):
        raise LinearError(
            "Resolve the pending Linear request before deleting or merging."
        )


def edit(session, case_id, user, *, recover=False):
    case = case_to_write(session, case_id, write=OPEN if recover else None)
    for grant in ("cases.read", "cases.export"):
        deny_unless(user.user_id, grant, session)
    if not recover and (case.status == "closed" or merged_home(session, case_id)):
        raise LinearError("Closed and merged cases cannot change Linear links.")
    return case


def view(case_id, user):
    if is_demo_mode():
        return {"links": [], "editable": False}
    with unit_of_work() as session:
        case = case_to_read(session, case_id)
        can = missing_permission(user.user_id, "cases.export", session) is None
        editable = can and case.status != "closed" and not merged_home(session, case_id)
        links = []
        for row in rows(session, case_id):
            data = metadata(row)
            public = {
                k: data[k]
                for k in ("state", "identifier", "url", "actor", "at")
                if k in data
            }
            if can and data["state"] == "pending":
                public["release_after"] = data["reserved"] + 60
            links.append({"link_id": row.link_id, **public})
        result = {"links": links, "editable": editable, "exporter": can}
    if editable and not links:
        cfg = settings()
        if enabled(cfg):
            result["destination"] = destination(cfg)
            try:
                result["fixed"] = fixed(case_id)
            except LinearError:
                result["setup_error"] = "Check the Vigil frontend URL."
    return result


def event(session, case, row, action, user, reason=None):
    info = metadata(row)
    details = {
        "issue_uuid": row.external_ref,
        "link_id": row.link_id,
        **info["destination"],
    }
    if reason:
        details["reason"] = reason
    case.activities = (case.activities or []) + [
        {
            "activity_type": "linear_" + action,
            "timestamp": utcnow().isoformat() + "Z",
            "description": f"Linear {action}: {info.get('identifier', row.external_ref)}",
            "actor": user.username,
            "details": details,
        }
    ]
    case_trail.append_case(
        session, "case.linear." + action, case.case_id, operator_text=reason, **details
    )


def insert(session, case_id, user, target, uid, issue=None):
    info = {
        "state": "linked" if issue else "pending",
        "destination": target,
        "source": case_id,
        "actor": user.username,
        "at": utcnow().isoformat() + "Z",
    }
    if issue:
        info.update(issue)
    else:
        info["reserved"] = time.time()
    row = CaseExternalLink(
        case_id=case_id, system="linear", external_ref=uid, cursor=json.dumps(info)
    )
    session.add(row)
    session.flush()
    return row


def preflight(case_id, user):
    with unit_of_work() as session:
        edit(session, case_id, user)
        links = rows(session, case_id)
        return metadata(links[0])["state"] if links else None


def resolve_issue(case_id, user, target, ref):
    if preflight(case_id, user):
        raise LinearError("Refresh the case to see the current link.")
    remote = checked_client(target).issue(ref)
    issue = verified(remote, target)
    if preflight(case_id, user) or not current(target):
        raise LinearError("Refresh the case and destination.")
    return {**issue, "title": remote.get("title", "")}


def link_existing(case_id, user, target, uid):
    state = preflight(case_id, user)
    if state == "pending":
        return 202
    if state:
        with unit_of_work() as session:
            edit(session, case_id, user)
            if any(
                x.external_ref == uid and metadata(x)["state"] == "linked"
                for x in rows(session, case_id)
            ):
                return
        raise LinearError("Case already has a Linear link or reservation.")
    issue = verified(checked_client(target).issue(uid), target, uid)
    with unit_of_work() as session:
        case = edit(session, case_id, user)
        existing = rows(session, case_id)
        if existing:
            if metadata(existing[0])["state"] == "pending":
                return 202
            if any(
                x.external_ref == uid and metadata(x)["state"] == "linked"
                for x in existing
            ):
                return
            raise LinearError("Case already has a Linear link or reservation.")
        if not current(target):
            raise LinearError("Refresh the destination.")
        row = insert(session, case_id, user, target, uid, issue)
        event(session, case, row, "linked", user)


def current(target):
    cfg = settings()
    return enabled(cfg) and destination(cfg) == target


def unlink(case_id, user, link_id):
    with unit_of_work() as session:
        case = edit(session, case_id, user)
        for row in rows(session, case_id):
            if row.link_id == link_id and metadata(row)["state"] == "linked":
                event(session, case, row, "unlinked", user)
                session.delete(row)
                return
        raise LinearError("Link changed. Refresh the case.")


def pending(session, case_id, link_id, uid=None):
    for row in rows(session, case_id):
        if (
            row.link_id == link_id
            and metadata(row)["state"] == "pending"
            and (uid is None or uid == row.external_ref)
        ):
            return row
    raise LinearError("This request is no longer pending.")


def finish(case_id, user, link_id, uid, *, issue=None, reason=None, rejected=False):
    with unit_of_work() as session:
        case = edit(session, case_id, user, recover=True)
        row = pending(session, case_id, link_id, uid)
        info = metadata(row)
        if issue:
            if issue["uuid"] != uid or not current(info["destination"]):
                raise LinearError("Restore the original destination to reconcile.")
            row.cursor = json.dumps({**info, **issue, "state": "linked"})
            event(session, case, row, "linked", user)
        elif rejected or (reason and time.time() >= info["reserved"] + 60):
            event(
                session, case, row, "rejected" if rejected else "released", user, reason
            )
            session.delete(row)
        else:
            raise LinearError("Wait at least 60 seconds before release.")


def recover(case_id, user, link_id, reason=None):
    with unit_of_work() as session:
        edit(session, case_id, user, recover=True)
        row = pending(session, case_id, link_id)
        uid = row.external_ref
        data = metadata(row)
        if reason and time.time() < data["reserved"] + 60:
            raise LinearError("Wait at least 60 seconds before release.")
    target = data["destination"]
    client = checked_client(target, recovery=True)
    try:
        issue = verified(client.issue(uid), target, uid, created=True)
    except Missing:
        if not reason:
            raise
        finish(case_id, user, link_id, uid, reason=reason)
        return
    finish(case_id, user, link_id, uid, issue=issue)


def create(case_id, user, target, subject, summary, case_url):
    state = preflight(case_id, user)
    if state:
        return 202 if state == "pending" else 200
    fields = prepare(case_id, subject, summary, case_url)
    client = checked_client(target)
    uid = str(uuid4())
    payload = {**fields, "id": uid, "teamId": target["team_id"]}
    if target["project_id"]:
        payload["projectId"] = target["project_id"]
    # Start conservatively before commit. No process resumes a send after a crash.
    start = time.monotonic()
    with unit_of_work() as session:
        edit(session, case_id, user)
        existing = rows(session, case_id)
        if existing:
            return 202 if metadata(existing[0])["state"] == "pending" else 200
        if not current(target):
            raise LinearError("Refresh the destination.")
        actor = case_trail._actor(session, user.username)
        row = insert(session, case_id, user, target, uid)
        link_id = row.link_id
    audit = {"case_id": case_id, "issue_uuid": uid, "link_id": link_id, **target}
    try:
        seq = outside.commit_intent(actor, "case.linear.intent", **audit)
    except Exception:
        finish(case_id, user, link_id, uid, rejected=True)
        raise LinearError("Could not record intent. No issue was sent.") from None

    outcome = "unknown"
    try:
        if not current(target) or time.monotonic() > start + 30:
            raise Rejected("Destination changed or send window expired.")
        deadline = min(start + 50, time.monotonic() + 20)
        remote = client.create(payload, deadline)
        if isinstance(remote, dict) and remote.get("id") and remote["id"] != uid:
            audit["uuid_mismatch"] = True
            raise LinearError(
                "Linear returned a different UUID. Stop creation and investigate."
            )
        issue = verified(remote, target, uid, created=True)
        if time.monotonic() >= deadline:
            return 202
        outcome = "done"
        finish(case_id, user, link_id, uid, issue=issue)
        return 201
    except Rejected:
        outcome = "failed"
        finish(case_id, user, link_id, uid, rejected=True)
        raise
    except (LinearError, NotFoundError):
        if audit.get("uuid_mismatch"):
            raise
        # The provider may already have committed. Recovery only ever reads.
        return 202
    finally:
        if seq is not None:
            outside.commit_outcome(
                actor, "case.linear.outcome", intent=seq, outcome=outcome, **audit
            )
