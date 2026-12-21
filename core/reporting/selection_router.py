"""The Day 1 Report selection: jurisdictions and data or organisation kinds (#5010).

Read under ``platform.read``. Written under ``platform.write``, which already
asks "Confirm it's you". No new permission. The identity module's Finding
switches (#6580) are read and written beside it, under the same permissions.
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.auth.permissions import require_permission
from core.reporting import identity_counts
from core.reporting.selection import (
    SelectionError,
    SelectionRejected,
    SelectionView,
    SelectionWriteFailed,
    read_view,
    write_selection,
)
from core.routing import Auth, RouterMeta
from core.storage.models import User

logger = logging.getLogger(__name__)

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/day1-report/selection",
    tags=["day1-report"],
    auth=Auth.REQUIRED,
)

READ_FAILED = "The stored selection could not be read"
UNAVAILABLE = "Could not read the selection"
SAVE_FAILED = "Could not save the selection"


class SelectionWrite(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    jurisdictions: list[str] = Field(max_length=50)
    kinds: list[str] = Field(max_length=50)


def _view() -> SelectionView:
    try:
        return read_view()
    except SelectionError:
        raise HTTPException(status_code=500, detail=READ_FAILED) from None
    except (
        Exception
    ) as exc:  # noqa: BLE001 - a failed read must not look like nothing selected
        logger.error("Could not read the day 1 selection: %s", exc)
        raise HTTPException(status_code=503, detail=UNAVAILABLE) from None


@router.get("", response_model=SelectionView)
def get_selection(
    _user: User = Depends(require_permission("platform.read")),
) -> SelectionView:
    """The stored selection and the catalogue. A missing row is nothing selected."""
    return _view()


@router.put("", response_model=SelectionView)
def put_selection(
    body: SelectionWrite,
    user: User = Depends(require_permission("platform.write")),
) -> SelectionView:
    """Store a closed set of offered ids. Anything else is refused, unchanged."""
    before = identity_counts.period_days()
    try:
        write_selection(str(user.user_id), body.jurisdictions, body.kinds)
    except SelectionRejected as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except SelectionWriteFailed:
        raise HTTPException(status_code=500, detail=SAVE_FAILED) from None
    try:
        # The identity module's stale period follows the selection (#6168): recount when it moved.
        if identity_counts.period_days() != before:
            identity_counts.request()
    except Exception:  # noqa: BLE001 - the daily pass recounts anyway
        logger.exception("Identity refresh could not be requested")
    return _view()


class IdentityFindings(BaseModel):
    """Findings raised per application identity condition; all off by default."""

    model_config = ConfigDict(extra="forbid", strict=True)
    no_owner: bool
    unused: bool
    old_credential: bool
    expiring: bool


class IdentityFindingsWrite(BaseModel):
    """The switches to change; one left out stays as it is."""

    model_config = ConfigDict(extra="forbid", strict=True)
    no_owner: Optional[bool] = None
    unused: Optional[bool] = None
    old_credential: Optional[bool] = None
    expiring: Optional[bool] = None


def _switches() -> IdentityFindings:
    try:
        return IdentityFindings(**identity_counts.finding_switches())
    except Exception as exc:  # noqa: BLE001 - a failed read must not look like all off
        logger.error(
            "Could not read the identity Finding switches: %s", type(exc).__name__
        )
        raise HTTPException(
            status_code=503, detail="Could not read the Finding switches"
        ) from None


@router.get("/identity-findings", response_model=IdentityFindings)
def get_identity_findings(
    _user: User = Depends(require_permission("platform.read")),
) -> IdentityFindings:
    return _switches()


@router.put("/identity-findings", response_model=IdentityFindings)
def put_identity_findings(
    body: IdentityFindingsWrite,
    user: User = Depends(require_permission("platform.write")),
) -> IdentityFindings:
    """Turn Findings on or off per condition. Turning one on asks for a read now."""
    if not identity_counts.set_finding_switches(
        body.model_dump(exclude_none=True), str(user.user_id)
    ):
        raise HTTPException(
            status_code=500, detail="Could not save the Finding switches"
        )
    return _switches()
