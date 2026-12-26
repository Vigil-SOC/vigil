"""Send a closed case to OpenCTI as one report (#6959).

Gated as the Jira export is (``services/api/routers/jira_export.py``): publishing
a case outside Vigil is an export, not a read. ``core.cases.opencti_send`` checks
everything again, whatever the console sent.
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.auth.current_user import get_current_user
from core.auth.permissions import may_read_case, permission_gate
from core.cases import opencti_send
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.site import SiteUnreadable
from core.storage.models import Case, User

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/v1/cases",
    tags=["opencti-export"],
    auth=Auth.REQUIRED,
)

_GATES = [permission_gate("cases.read"), permission_gate("cases.export")]


class OpenCTIReviewRequest(BaseModel):
    title: str = ""
    summary: str = ""


class OpenCTIListedValue(BaseModel):
    """A do-not-share value found in the title or summary."""

    field: str
    value: str


class OpenCTIReport(BaseModel):
    name: str
    published: Optional[str] = None
    # Set once OpenCTI has answered a send.
    url: Optional[str] = None


class OpenCTIOutgoingContext(BaseModel):
    ioc_id: int
    context: Optional[str] = None


class OpenCTIOutgoing(BaseModel):
    """The text as OpenCTI will receive it (#7248)."""

    # The report's name: the stored one, or this title with the case id.
    name: str
    summary: str
    contexts: List[OpenCTIOutgoingContext] = []


class OpenCTIReviewResponse(BaseModel):
    # Why the case may not be sent; null when it may.
    refused: Optional[str] = None
    # The recorded indicators a send may carry.
    offered_ioc_ids: List[int] = []
    # How many recorded indicators the do-not-share list left out.
    withheld: int = 0
    listed: List[OpenCTIListedValue] = []
    report: Optional[OpenCTIReport] = None
    # "Hide identities in shared channels" is on: internal addresses are left
    # out and the outgoing text is hidden.
    identities_hidden: bool = False
    # How many indicators hiding left out (internal addresses).
    hidden_out: int = 0
    outgoing: Optional[OpenCTIOutgoing] = None
    markings: List[str] = list(opencti_send.MARKINGS)
    default_marking: str = opencti_send.DEFAULT_MARKING


class OpenCTISendRequest(BaseModel):
    title: str
    summary: str = ""
    marking: str = opencti_send.DEFAULT_MARKING
    ioc_ids: List[int] = Field(default_factory=list)


class OpenCTISendResponse(BaseModel):
    report_id: str
    name: str
    published: str
    url: str
    sent: int
    # Of those sent, how many OpenCTI already held and were referenced, not written.
    referenced: int


def _readable(session, case_id: str) -> Case:
    case = session.get(Case, case_id)
    if case is None or not may_read_case(case):
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    return case


@router.post(
    "/{case_id}/export/opencti/review",
    response_model=OpenCTIReviewResponse,
    dependencies=_GATES,
)
def review_opencti_send(
    case_id: str, body: OpenCTIReviewRequest, session: UnitOfWorkSession
):
    """What a send would carry: the indicators offered, how many the do-not-share
    list left out, and any listed value in the title or summary."""
    case = _readable(session, case_id)
    refused = None if opencti_send.write_as() else "OpenCTI writes are off"
    refused = refused or opencti_send.unsendable(session, case)
    try:
        selectors = opencti_send.do_not_share()
    except SiteUnreadable:
        raise HTTPException(
            status_code=503, detail="The declared site could not be read; try again"
        )
    title = opencti_send.sent_title(session, case_id, body.title)
    report = opencti_send.report_view(session, case_id)
    try:
        hidden = opencti_send.hide_in_shared_channels()
        rows, withheld, left = opencti_send.offered(session, case_id, selectors, hidden)
        out_title, out_summary, contexts = opencti_send.outgoing(
            case_id, title, body.summary, rows
        )
    except Exception:  # noqa: BLE001 - no values in the log
        raise HTTPException(
            status_code=503,
            detail="Identity hiding could not be applied; try again",
        )
    return {
        "refused": refused,
        "offered_ioc_ids": [] if refused else [r["ioc_id"] for r in rows],
        "withheld": withheld,
        "listed": opencti_send.listed_text(
            selectors, title=title, summary=body.summary
        ),
        "report": report,
        "identities_hidden": hidden,
        "hidden_out": len(left),
        "outgoing": {
            # A stored name stays as it is (#7248).
            "name": report["name"] if report else f"{out_title} ({case_id})",
            "summary": out_summary,
            "contexts": [
                {"ioc_id": r["ioc_id"], "context": c} for r, c in zip(rows, contexts)
            ],
        },
    }


@router.post(
    "/{case_id}/export/opencti",
    response_model=OpenCTISendResponse,
    dependencies=_GATES,
)
async def send_case_to_opencti(
    case_id: str,
    body: OpenCTISendRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    session: UnitOfWorkSession,
):
    """Create, or add to, the case's one OpenCTI report, created by the
    ``write_as`` organization and holding the ticked indicators."""
    _readable(session, case_id)
    try:
        return await opencti_send.send(
            session,
            case_id,
            title=body.title,
            summary=body.summary,
            marking=body.marking,
            ioc_ids=body.ioc_ids,
            username=current_user.username,
        )
    except opencti_send.Refused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)
    except opencti_send.Failed as exc:
        raise HTTPException(status_code=502, detail=str(exc))
