"""Send a closed case to OpenCTI as one report (#6959, epic #6949 decisions 4-9).

The one function a person's send (``opencti_router``) and an agent's
``opencti_share_case`` call (``share``, #6960) both run. Every check runs here,
whatever the caller already showed:

- ``write_as`` on the OpenCTI integration is set (blank: Vigil never writes);
- the case is closed as ``resolved`` (an outcome that found the activity real)
  and is not restricted;
- each named indicator is recorded on the case, not a false positive, of a sent
  type (addresses, domains, URLs, hashes) with a valid STIX pattern, and not on
  the do-not-share list; the title and summary hold no listed value;
- while "Hide identities in shared channels" is on (#7248), an internal address
  is not sent, and the title, summary and indicator descriptions go out hidden.

The report's identity (name and publication date: OpenCTI derives its id from
both) is committed on a ``case_external_links`` row before the first call, so a
retry or a later send adds to the same report.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select

from core.audit import outside, trail
from core.auth.hidden_identities import hide_in_shared_channels, hide_shared, replacer
from core.auth.permissions import case_restricted
from core.cases import case_trail
from core.cases.case_ioc_service import (
    _STIX_HASH_TYPES,
    _STIX_IP_TYPES,
    CaseIOCService,
    do_not_share,
    listed_keys,
)
from core.cases.case_status import CLOSED
from core.cases.closure import ClosureCategory, api_category
from core.integrations.opencti.client import DEFAULT_MARKING, MARKINGS
from core.storage.defang import defang, trim_edges
from core.storage.models import Case, CaseClosureInfo, CaseExternalLink
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

SYSTEM = "opencti"
# Addresses, domains, URLs and hashes (decision 5). The STIX mapping also takes
# email and file_name; those are not sent.
SENT_TYPES = _STIX_IP_TYPES | _STIX_HASH_TYPES | {"domain", "url"}


class Refused(Exception):
    """A send refused before any call to OpenCTI; ``status_code`` is the 4xx/5xx."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class Failed(Exception):
    """OpenCTI did not take the send. The message is a category; upstream text
    stays in the log."""


def write_as() -> str:
    """The organization Vigil writes as; empty when writes are off."""
    from core.config import is_integration_enabled
    from core.integrations._base.config import resolve
    from core.integrations.opencti.descriptor import OPENCTI

    if not is_integration_enabled("opencti"):
        return ""
    return str(resolve(OPENCTI).get("write_as") or "").strip()


def unsendable(session, case: Case) -> Optional[str]:
    """Why this case may not be sent; None when it may."""
    if case.status != CLOSED:
        return "only a closed case can be sent"
    closure = session.get(CaseClosureInfo, case.case_id)
    stored = closure.closure_category if closure else None
    # attack_confirmed, attack_blocked and the older resolved (#7181).
    if api_category(stored) != ClosureCategory.RESOLVED.value:
        return "only a case closed as resolved can be sent"
    if case_restricted(case):
        return "a restricted case is never sent"
    return None


def offered(
    session, case_id: str, selectors: List[str], hidden: bool = False
) -> Tuple[List[Dict[str, Any]], int, List[int]]:
    """The indicators a send may carry, each with its STIX ``pattern`` and its
    context after the do-not-share list; how many the list left out; and, when
    ``hidden``, the ids left out because hiding would rewrite them (internal
    addresses: a pseudonym in a pattern is not STIX), as the hidden STIX export
    decides it."""
    rows, withheld = CaseIOCService()._export_rows(case_id, session, selectors)
    names = None
    if hidden:
        from core.cases.case_brief import linked_values

        names = replacer(linked_values([case_id]))
    out, left = [], []
    # The value as its pattern carries it (refanged, trimmed): the indicator's name.
    for r in rows:
        if r["is_false_positive"] or (r["type"] or "").lower() not in SENT_TYPES:
            continue
        pattern = CaseIOCService._map_ioc_to_stix_type(r["type"], r["value"])
        if not pattern:
            continue
        sent = defang(trim_edges(r["value"]))
        if names and (names(r["value"] or "") or names(sent)):
            left.append(r["ioc_id"])
            continue
        out.append({**r, "pattern": pattern, "sent": sent})
    return out, withheld, left


def outgoing(
    case_id: str, title: str, summary: str, rows: List[Dict[str, Any]]
) -> Tuple[str, str, List[Optional[str]]]:
    """The title, summary and each row's context as OpenCTI gets them: hidden in
    one call (so pseudonyms agree) while the setting is on, else as they are.
    Blocking; raises when the setting or hiding fails."""
    out = hide_shared(
        {
            "report_title": title,
            "report_summary": summary,
            "indicator_contexts": [r.get("context") for r in rows],
        },
        case_id,
    )
    return out["report_title"], out["report_summary"], out["indicator_contexts"]


def listed_text(selectors: List[str], **texts: Optional[str]) -> List[Dict[str, str]]:
    """Each listed value found in the named texts, as ``{field, value}``."""
    found = []
    for field, text in texts.items():
        values = dict.fromkeys(k.split(":", 1)[1] for k in listed_keys(selectors, text))
        found += [{"field": field, "value": v} for v in values]
    return found


def _link(session, case_id: str) -> Optional[CaseExternalLink]:
    return session.scalars(
        select(CaseExternalLink)
        .where(CaseExternalLink.case_id == case_id, CaseExternalLink.system == SYSTEM)
        .order_by(CaseExternalLink.link_id)
        .limit(1)
    ).first()


def _cursor(link: CaseExternalLink) -> Dict[str, Any]:
    try:
        value = json.loads(link.cursor or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def report_view(session, case_id: str) -> Optional[Dict[str, Any]]:
    """The case's report: its name, publication date and, once OpenCTI has
    answered a send, its URL. None before the first send."""
    link = _link(session, case_id)
    if link is None:
        return None
    cursor = _cursor(link)
    url = None
    if cursor.get("report_id"):
        from core.integrations._base.config import resolve
        from core.integrations.opencti.descriptor import OPENCTI

        base = str(resolve(OPENCTI).get("url") or "").rstrip("/")
        if base:
            url = f"{base}/dashboard/analyses/reports/{cursor['report_id']}"
    return {"name": link.external_ref, "published": cursor.get("published"), "url": url}


def case_view(session, case: Case) -> Dict[str, Any]:
    """What the case page shows: whether Send to OpenCTI is offered, and the report."""
    sendable = (
        case.status == CLOSED and not unsendable(session, case) and bool(write_as())
    )
    return {"sendable": sendable, "report": report_view(session, case.case_id)}


def sent_title(session, case_id: str, title: str) -> str:
    """The title the report carries: fixed at the first send, so a later send's
    is read back from the link row, not taken from the request."""
    link = _link(session, case_id)
    return link.external_ref.removesuffix(f" ({case_id})") if link else title.strip()


def _identity(case_id: str, title: str) -> Tuple[str, str]:
    """The report's name and publication date, committed on the case's link row
    before any call; a later send reads them back. The case row is locked so two
    first sends agree on one name."""
    with unit_of_work() as session:
        session.get(Case, case_id, with_for_update=True)
        link = _link(session, case_id)
        if link is None:
            published = utcnow().replace(microsecond=0).isoformat() + "Z"
            link = CaseExternalLink(
                case_id=case_id,
                system=SYSTEM,
                external_ref=f"{title.strip()} ({case_id})",
                cursor=json.dumps({"published": published}),
            )
            session.add(link)
        return link.external_ref, _cursor(link)["published"]


def _answered(case_id: str, name: str, report_id: str) -> None:
    with unit_of_work() as session:
        link = session.scalars(
            select(CaseExternalLink).where(
                CaseExternalLink.case_id == case_id,
                CaseExternalLink.system == SYSTEM,
                CaseExternalLink.external_ref == name,
            )
        ).one()
        link.cursor = json.dumps({**_cursor(link), "report_id": report_id})


def _category(exc: Exception) -> Tuple[str, str]:
    """``(answer, trail outcome)`` for a failed call; upstream text is logged."""
    from core.integrations.opencti.client import OpenCTIError

    text = str(exc)
    if isinstance(exc, OpenCTIError):
        if exc.status_code in (401, 403) or "rejected the API token" in text:
            return "OpenCTI rejected the API token", outside.REFUSED_REMOTELY
        if "not allowed" in text.lower():
            return (
                "OpenCTI refused the write: the token's role needs Create / Update "
                "knowledge (KNOWLEDGE_KNUPDATE)",
                outside.REFUSED_REMOTELY,
            )
        if "could not be reached" in text or "certificate" in text:
            return "OpenCTI could not be reached", trail.OUTCOME_FAILED
        if "holds no marking" in text:
            return text, trail.OUTCOME_FAILED
    return "OpenCTI did not take the report", trail.OUTCOME_FAILED


async def send(
    session,
    case_id: str,
    *,
    title: str,
    summary: str,
    marking: str,
    ioc_ids: List[int],
    username: Optional[str],
) -> Dict[str, Any]:
    """Create or add to the case's one OpenCTI report. Raises ``Refused`` before
    any call, ``Failed`` when OpenCTI did not take it. The caller has already
    shown it may read the case."""
    from core.integrations.opencti.client import OpenCTIError, configured_service
    from core.site import SiteUnreadable

    organization = write_as()
    if not organization:
        raise Refused(400, "OpenCTI writes are off: set Write As on the integration")
    case = session.get(Case, case_id)
    reason = unsendable(session, case)
    if reason:
        raise Refused(409, reason)
    if marking not in MARKINGS:
        raise Refused(422, f"marking must be one of {', '.join(MARKINGS)}")
    if not ioc_ids:
        raise Refused(422, "tick at least one indicator to send")
    if not (title or "").strip():
        raise Refused(422, "the report needs a title")
    try:
        selectors = do_not_share()
    except SiteUnreadable:
        # Nothing goes out unredacted.
        raise Refused(503, "the declared site could not be read; try again")
    try:
        hidden = hide_in_shared_channels()
        rows, _, left = offered(session, case_id, selectors, hidden)
    except Exception:  # noqa: BLE001 - no values in the log
        logger.error("OpenCTI send of case %s: identity hiding unreadable", case_id)
        raise Refused(503, "identity hiding could not be applied; nothing was sent")
    by_id = {r["ioc_id"]: r for r in rows}
    recorded = {
        r["ioc_id"]: r for r in CaseIOCService()._export_rows(case_id, session, [])[0]
    }
    for ioc_id in dict.fromkeys(ioc_ids):
        if ioc_id in by_id:
            continue
        if ioc_id in left:
            raise Refused(
                422,
                f"indicator {ioc_id} is an internal address, "
                "left out while identities are hidden",
            )
        row = recorded.get(ioc_id)
        if row is None:
            why = "is not recorded on this case"
        elif row["is_false_positive"]:
            why = "is marked false positive"
        elif (row["type"] or "").lower() not in SENT_TYPES:
            why = f"is of type {row['type']}, which is not sent"
        elif CaseIOCService._map_ioc_to_stix_type(row["type"], row["value"]) is None:
            why = "has no valid STIX pattern"
        else:
            why = "is on the do-not-share list"
        raise Refused(422, f"indicator {ioc_id} {why}")
    title = sent_title(session, case_id, title)
    listed = listed_text(selectors, title=title, summary=summary)
    if listed:
        where = "; ".join(f"the {x['field']} holds {x['value']}" for x in listed)
        raise Refused(422, f"Remove the do-not-share values: {where}")

    # Hiding runs after the do-not-share checks, and before anything is recorded
    # or OpenCTI is reached. A name already stored stays: it is in OpenCTI, and
    # _identity ignores the title once a link row exists.
    sent = [by_id[i] for i in dict.fromkeys(ioc_ids)]
    try:
        title, summary, contexts = await asyncio.to_thread(
            outgoing, case_id, title, summary or "", sent
        )
    except Exception:  # noqa: BLE001 - no values in the log
        logger.error("OpenCTI send of case %s: identity hiding failed", case_id)
        raise Refused(503, "identity hiding could not be applied; nothing was sent")
    sent = [{**r, "context": c} for r, c in zip(sent, contexts)]

    service, absent = configured_service()
    if service is None:
        raise Refused(400, f"OpenCTI is missing {', '.join(absent)}")
    name, published = _identity(case_id, title)
    actor = case_trail._actor(session, username)
    # A trail that cannot take the intent means the send is not attempted.
    try:
        seq = outside.commit_intent(
            actor,
            outside.OPENCTI_INTENT,
            case_id=case_id,
            report=name,
            marking=marking,
            indicators=len(sent),
        )
    except Exception as exc:
        await service.close()
        logger.error("OpenCTI send of case %s not attempted: %s", case_id, exc)
        raise Failed("Vigil could not record the send, so nothing was sent") from exc

    def outcome(result: str, **fields: Any) -> None:
        if seq is not None:
            outside.commit_outcome(
                actor,
                outside.OPENCTI_OUTCOME,
                intent=seq,
                outcome=result,
                case_id=case_id,
                report=name,
                **fields,
            )

    try:
        org_id = await service.organization(organization)
        marking_id = await service.marking(marking)
        if marking_id is None:
            raise OpenCTIError(f"OpenCTI holds no marking {marking}")
        objects, referenced = [], 0
        for r in sent:
            found = await service.existing(r["sent"], r["pattern"])
            if found:
                referenced += 1  # never upserted: OpenCTI's score and labels stand
                objects.append(found)
                continue
            objects.append(
                await service.add_indicator(
                    r["sent"],
                    r["pattern"],
                    description=r["context"],
                    created_by=org_id,
                    markings=[marking_id],
                )
            )
        report_id = await service.put_report(
            name,
            published,
            description=summary or "",
            created_by=org_id,
            markings=[marking_id],
            objects=objects,
        )
        url = service.report_url(report_id)
    except Exception as exc:
        answer, result = _category(exc)
        logger.error("OpenCTI send of case %s failed: %s", case_id, exc)
        outcome(result, error=answer)
        raise Failed(answer) from exc
    finally:
        await service.close()

    # OpenCTI holds the report now: record that first. A failed link update only
    # loses the case page's link until the next send, which finds the same report.
    outcome(trail.OUTCOME_DONE, report_id=report_id, referenced=referenced)
    try:
        _answered(case_id, name, report_id)
    except Exception:  # noqa: BLE001
        logger.exception("OpenCTI report id for case %s was not kept", case_id)
    case_trail.append_case(
        session,
        case_trail.OPENCTI_SEND,
        case_id,
        report=name,
        report_id=report_id,
        marking=marking,
        indicators=len(sent),
    )
    return {
        "report_id": report_id,
        "name": name,
        "published": published,
        "url": url,
        "sent": len(sent),
        "referenced": referenced,
    }


async def share(args: Dict[str, Any]) -> Dict[str, Any]:
    """The agent's ``opencti_share_case`` call (#6960), run in the backend after
    the tool gate: ``send`` makes every check, and a refusal or failure comes back
    as ``{"error": reason}``. The title defaults to the case's own."""
    case_id = str(args.get("case_id") or "")
    try:
        ioc_ids = [int(i) for i in args.get("ioc_ids") or []]
    except (TypeError, ValueError):
        return {"error": "ioc_ids must be the case's indicator ids (integers)"}
    if not case_id or not ioc_ids:
        return {"error": "case_id and ioc_ids required"}
    try:
        with unit_of_work() as session:
            case = session.get(Case, case_id)
            if case is None:
                return {"error": f"case {case_id} not found"}
            return await send(
                session,
                case_id,
                title=args.get("title") or case.title or "",
                summary=args.get("summary") or "",
                marking=args.get("marking") or DEFAULT_MARKING,
                ioc_ids=ioc_ids,
                username=None,
            )
    except Refused as exc:
        return {"error": exc.detail}
    except Failed as exc:
        return {"error": str(exc)}
