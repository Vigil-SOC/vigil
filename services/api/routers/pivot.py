"""Pivot from a pseudonym to the entity's other cases and findings (#7127)."""

from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request

from core.auth.hidden_identities import resolver
from core.auth.permissions import (
    HIDE_SCOPE_KEY,
    KNOWN_SCOPE_KEY,
    covered,
    permission_gate,
)
from core.cases.case_records_service import case_to_read
from core.findings.entity_pivot import pivot
from core.routing import Auth, RouterMeta
from core.storage.database_data_service import get_database_data_service
from core.storage.unit_of_work import unit_of_work

router = APIRouter()
ROUTER_META = RouterMeta(prefix="/api/pivot", tags=["pivot"], auth=Auth.REQUIRED)

EMPTY = {"cases": [], "findings": [], "has_more": False}


@router.get(
    "/entity",
    dependencies=[permission_gate("cases.read"), permission_gate("findings.read")],
)
@covered(hides=True)
def entity_pivot(
    request: Request,
    pseudonym: str = Query(..., max_length=300),
    case_id: Optional[str] = Query(None),
    finding_id: Optional[str] = Query(None),
):
    """The other cases and findings holding the entity a pseudonym stands for.

    The pseudonym is read against the one record it was seen in (a case or a
    finding the caller may read; any other answers 404) and nothing else. One
    that stands for nothing there, or for two things, answers an empty list, as
    a made-up one does. Only a person who reads pseudonyms has any to ask about.
    """
    if bool(case_id) == bool(finding_id):
        raise HTTPException(status_code=422, detail="Give a case_id or a finding_id")
    hidden = bool(request.scope.get(HIDE_SCOPE_KEY))
    if case_id:
        with unit_of_work() as session:
            case_to_read(session, case_id)
        entity = resolver(case_id, hidden=hidden, label=False).entity(pseudonym)
    else:
        finding = get_database_data_service().get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        # The finding's own values; the raw event is not among them.
        values = {
            k: v
            for k, v in finding.items()
            if k in ("title", "description", "entity_context")
        }
        ec = values.get("entity_context")
        if isinstance(ec, dict):
            values["entity_context"] = {
                k: v for k, v in ec.items() if k != "source_evidence"
            }
        entity = resolver(None, hidden=hidden, known=[values], label=False).entity(
            pseudonym
        )
    if entity is None:
        return EMPTY
    body, known = pivot(*entity, case_id=case_id or "", finding_id=finding_id or "")
    request.scope[KNOWN_SCOPE_KEY] = known
    return body
