"""Findings — unversioned operator/console endpoints.

The frozen read and record-update surface lives in ``core/api/v1/findings_router.py``
and is mounted at both ``/api/v1/findings`` and (for now) ``/api/findings``.
This module keeps the routes that are *not* part of that contract, such as
the destructive wipe. They remain under ``/api/findings`` only.
"""

import asyncio
import logging
from datetime import datetime
from typing import Annotated, Any, Dict, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, StringConstraints

from core.audit import trail
from core.auth.permissions import covered, permission_gate
from core.cases import case_trail
from core.cases.agent_closure import close_channel
from core.cases.closure import CHANNEL_COOKIE, ClosedByKind, FalsePositiveCause
from core.findings import dismissal_samples
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.call_bodies import clear_finding_bodies
from core.storage.config_service import get_config_service
from core.storage.database_data_service import DatabaseDataService
from core.storage.intake_queue import insert_intake_trigger, intake_severity_band
from core.storage.models import Finding, User
from core.time import utcnow
from services.api.middleware.auth import get_current_user

router = APIRouter()
_FINDINGS_WRITE = [permission_gate("findings.write")]
router.dependencies.append(permission_gate("findings.read"))

ROUTER_META = RouterMeta(
    prefix="/api/findings",
    tags=["findings"],
    auth=Auth.REQUIRED,
)
logger = logging.getLogger(__name__)


class NoiseMarkRequest(BaseModel):
    reason: Optional[str] = None
    noise_cause: Optional[FalsePositiveCause] = None


class NoiseMarkResponse(BaseModel):
    finding_id: str
    noise_marked_at: Optional[datetime] = None
    noise_marked_by: Optional[str] = None
    noise_marked_by_kind: Optional[str] = None
    noise_reason: Optional[str] = None
    noise_cause: Optional[str] = None


class RescueRequest(BaseModel):
    # Required: a rescue says why triage's verdict was wrong.
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class RescueResponse(BaseModel):
    finding_id: str
    rescued_at: datetime
    rescued_by: str
    rescue_reason: str
    # False when the finding already had a queued intake row.
    queued: bool


class AgreeNoiseResponse(BaseModel):
    finding_id: str
    answer: str
    answered_at: datetime


class IntakeLaunchResponse(BaseModel):
    finding_id: str
    queued: bool
    already_queued: bool
    trigger_id: Optional[int] = None


def _finding_or_404(session: UnitOfWorkSession, finding_id: str) -> Finding:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.delete("/all", dependencies=[permission_gate("findings.delete")])
def clear_all_findings(
    session: UnitOfWorkSession,
    current_user: Annotated[User, Depends(get_current_user)],
):
    """Delete all findings from the database."""
    count = session.query(Finding).count()
    # The wipe cascades to the AI decision log, so name who did it first.
    get_config_service(user_id=str(current_user.user_id)).record_audit(
        config_type="findings",
        config_key="findings",
        action="delete_all",
        old_value={"count": count},
        new_value=None,
        change_reason="All findings deleted via API",
    )
    clear_finding_bodies(session)  # the calls keep their rows and facts
    session.query(Finding).delete()

    logger.info(f"Cleared {count} findings")
    return {"success": True, "deleted": count, "message": f"Deleted {count} findings"}


@router.post(
    "/{finding_id}/noise",
    response_model=NoiseMarkResponse,
    dependencies=_FINDINGS_WRITE,
)
def mark_finding_noise(
    finding_id: str,
    current_user: Annotated[User, Depends(get_current_user)],
    session: UnitOfWorkSession,
    body: Optional[NoiseMarkRequest] = None,
):
    """Dismiss the finding as noise. The body is optional.

    The console sends one only when a cause was chosen. A cause outside the
    set is rejected before this runs, so the mark does not land. No cause
    stores null.
    """
    finding = _finding_or_404(session, finding_id)
    reason = ((body.reason if body else None) or "").strip()
    finding.noise_marked_at = utcnow()
    finding.noise_marked_by = current_user.user_id
    finding.noise_marked_by_kind = ClosedByKind.ANALYST.value
    finding.noise_reason = reason or None
    finding.noise_cause = body.noise_cause.value if body and body.noise_cause else None
    # A person's later word replaces an earlier rescue.
    finding.rescued_at = None
    finding.rescued_by = None
    finding.rescue_reason = None
    case_trail.append_or_legacy(
        session,
        action=trail.ACTION_FINDING_NOISE_MARK,
        signed_in=current_user.username,
        case_id=None,
        operator_text=reason or None,
        ids=lambda: {"finding_id": finding_id},
    )
    return NoiseMarkResponse(
        finding_id=finding.finding_id,
        noise_marked_at=finding.noise_marked_at,
        noise_marked_by=finding.noise_marked_by,
        noise_marked_by_kind=finding.noise_marked_by_kind,
        noise_reason=finding.noise_reason,
        noise_cause=finding.noise_cause,
    )


@router.delete(
    "/{finding_id}/noise",
    response_model=NoiseMarkResponse,
    dependencies=_FINDINGS_WRITE,
)
def clear_finding_noise(
    finding_id: str,
    current_user: Annotated[User, Depends(get_current_user)],
    session: UnitOfWorkSession,
):
    """Clear the noise mark. The actor is the signed-in user; the columns go back to null."""
    finding = _finding_or_404(session, finding_id)
    logger.info("cleared noise mark on %s by %s", finding_id, current_user.user_id)
    # Whose dismissal this ends, read before the fields go. The sample, and any
    # answer on it, stays: undoing alone answers nothing.
    undone = dismissal_samples.undone_by(session, finding)
    if finding.noise_marked_at is not None:
        case_trail.append_or_legacy(
            session,
            action=trail.ACTION_FINDING_NOISE_CLEAR,
            signed_in=current_user.username,
            case_id=None,
            ids=lambda: {"finding_id": finding_id, **undone},
        )
    finding.noise_marked_at = None
    finding.noise_marked_by = None
    finding.noise_marked_by_kind = None
    finding.noise_reason = None
    finding.noise_cause = None
    return NoiseMarkResponse(finding_id=finding.finding_id)


@router.post(
    "/{finding_id}/rescue",
    response_model=RescueResponse,
    dependencies=_FINDINGS_WRITE,
)
def rescue_finding(
    finding_id: str,
    body: RescueRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    session: UnitOfWorkSession,
):
    """Say triage's verdict was wrong: the alert is real. Clears any noise mark,
    records who and why, and queues the finding for investigation, in one transaction.
    """
    finding = _finding_or_404(session, finding_id)
    undone = dismissal_samples.undone_by(session, finding)
    if finding.noise_marked_at is not None:
        case_trail.append_or_legacy(
            session,
            action=trail.ACTION_FINDING_NOISE_CLEAR,
            signed_in=current_user.username,
            case_id=None,
            ids=lambda: {"finding_id": finding_id, **undone},
        )
    finding.noise_marked_at = None
    finding.noise_marked_by = None
    finding.noise_marked_by_kind = None
    finding.noise_reason = None
    finding.noise_cause = None
    finding.rescued_at = utcnow()
    finding.rescued_by = current_user.user_id
    finding.rescue_reason = body.reason
    case_trail.append_or_legacy(
        session,
        action=trail.ACTION_FINDING_RESCUE,
        signed_in=current_user.username,
        case_id=None,
        operator_text=body.reason,
        ids=lambda: {"finding_id": finding_id, **undone},
    )
    # A person's rescue says the alert was real; it answers a drawn dismissal.
    dismissal_samples.answer(session, [finding_id], dismissal_samples.REAL)
    # None means a queued row already exists; the mark still stands.
    trigger_id = insert_intake_trigger(
        kind="detection",
        finding_id=finding.finding_id,
        priority=intake_severity_band("detection", finding_severity=finding.severity),
        session=session,
    )
    return RescueResponse(
        finding_id=finding.finding_id,
        rescued_at=finding.rescued_at,
        rescued_by=finding.rescued_by,
        rescue_reason=finding.rescue_reason,
        queued=trigger_id is not None,
    )


@router.post(
    "/{finding_id}/agree-noise",
    response_model=AgreeNoiseResponse,
    dependencies=_FINDINGS_WRITE,
)
def agree_noise(finding_id: str, session: UnitOfWorkSession):
    """Say the agent was right to dismiss this alert, which was drawn for a check.

    Answers the sample ``noise``. It is not a noise mark: no noise field is
    written, and the precedent never sees it. Only a signed-in person answers.
    """
    _finding_or_404(session, finding_id)
    if close_channel() != CHANNEL_COOKIE:
        raise HTTPException(
            status_code=403,
            detail="Only a person signed in to the console can answer a sampled dismissal",
        )
    sample = dismissal_samples.sample_of(session, finding_id)
    if sample is None:
        raise HTTPException(
            status_code=409,
            detail="This alert's dismissal was not drawn for a check",
        )
    if not dismissal_samples.answer(session, [finding_id], dismissal_samples.NOISE):
        raise HTTPException(
            status_code=409, detail="This dismissal is already answered"
        )
    session.refresh(sample)
    return AgreeNoiseResponse(
        finding_id=finding_id, answer=sample.answer, answered_at=sample.answered_at
    )


@router.post(
    "/{finding_id}/intake",
    response_model=IntakeLaunchResponse,
    dependencies=_FINDINGS_WRITE,
)
def launch_finding_into_intake(
    finding_id: str,
    session: UnitOfWorkSession,
):
    """Queue this finding for intake. ``already_queued`` when a queued row exists."""
    finding = _finding_or_404(session, finding_id)
    trigger_id = insert_intake_trigger(
        kind="detection",
        finding_id=finding.finding_id,
        priority=intake_severity_band("detection", finding_severity=finding.severity),
    )
    return IntakeLaunchResponse(
        finding_id=finding.finding_id,
        queued=trigger_id is not None,
        already_queued=trigger_id is None,
        trigger_id=trigger_id,
    )


# A links read waits this long for OpenCTI before it is "could not be read".
_LINKS_TIMEOUT = 15.0


@router.get("/{finding_id}/feed-links")
@covered  # OpenCTI links, no identity values
async def feed_match_links(
    finding_id: str,
    key: Annotated[str, Query(min_length=1, max_length=600)],
) -> Dict[str, Any]:
    """What OpenCTI links to the indicator behind one of this finding's feed
    matches, read on request. ``key`` names the saved match (``"<type>:<value>"``);
    the OpenCTI id is only ever the one saved on it, never one the caller sends."""
    finding = await asyncio.to_thread(DatabaseDataService().get_finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    hits = ((finding.get("ai_enrichment") or {}).get("enrichment") or {}).get(
        "threat_indicators"
    ) or {}
    hit = hits.get(key) if isinstance(hits, dict) else None
    opencti_id = hit.get("opencti_id") if isinstance(hit, dict) else None
    if not isinstance(hit, dict) or hit.get("source") != "opencti" or not opencti_id:
        raise HTTPException(
            status_code=404, detail="No OpenCTI indicator on that match"
        )

    from core.config import is_integration_enabled
    from core.integrations.opencti.client import OpenCTIError, configured_service

    def unread(kind: str, detail: str) -> Dict[str, Any]:
        return {"state": "unreadable", "error_kind": kind, "detail": detail}

    if not is_integration_enabled("opencti"):
        return unread("disabled", "The OpenCTI integration is off")
    try:
        service, absent = configured_service(timeout=_LINKS_TIMEOUT)
    except Exception as e:  # noqa: BLE001 - settings unreadable is still an answer
        logger.warning("OpenCTI settings unreadable: %s", e)
        return unread("not_configured", "OpenCTI's settings could not be read")
    if service is None:
        return unread("not_configured", f"OpenCTI is missing {', '.join(absent)}")
    try:
        related = await asyncio.wait_for(
            service.get_related(opencti_id), _LINKS_TIMEOUT + 5
        )
    except (asyncio.TimeoutError, httpx.TimeoutException):
        return unread("timeout", "OpenCTI did not answer in time")
    except OpenCTIError as e:
        cause = e.__cause__
        if isinstance(cause, httpx.TimeoutException):
            return unread("timeout", "OpenCTI did not answer in time")
        if isinstance(cause, httpx.HTTPError):
            return unread("unreachable", str(e))
        if isinstance(cause, OSError):  # an unusable CA path, which the message names
            return unread(
                "not_configured", "OpenCTI's CA certificate could not be read"
            )
        return unread("opencti_error", str(e))
    except (httpx.HTTPError, OSError) as e:
        return unread(
            "unreachable", f"OpenCTI could not be reached ({type(e).__name__})"
        )
    finally:
        await service.close()

    out = {
        "state": "links",
        "relationships": related.get("relationships") or [],
        "incoming": related.get("incoming") or [],
        "objects": related.get("objects") or [],
    }
    if not (out["relationships"] or out["incoming"] or out["objects"]):
        out["state"] = "none"
    return out
