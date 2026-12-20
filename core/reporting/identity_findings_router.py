"""Day 1 identity findings: one finding per application identity meeting a
switched-on condition (#6580).

Read under ``platform.read``. Written under ``platform.write``, beside the Day
1 selection write, which already asks "Confirm it's you". All conditions are
off until written. Turning one on starts an identity pass to raise its
findings; the stored (data_source, external_id) pair is what keeps a finding
to once, so the row holds nothing per identity.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict

from core.auth.permissions import require_permission
from core.reporting import identity_counts
from core.routing import Auth, RouterMeta
from core.storage.models import User

logger = logging.getLogger(__name__)

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/day1-report/identity-findings",
    tags=["day1-report"],
    auth=Auth.REQUIRED,
)

UNAVAILABLE = "Could not read the identity finding switches"
SAVE_FAILED = "Could not save the identity finding switches"


class IdentityFindingSwitches(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    no_owner: bool = False
    unused: bool = False
    old_credential: bool = False
    expiring: bool = False


@router.get("", response_model=IdentityFindingSwitches)
def get_identity_finding_switches(
    _user: User = Depends(require_permission("platform.read")),
) -> IdentityFindingSwitches:
    """Which Day 1 conditions raise a finding per matching application identity."""
    try:
        return IdentityFindingSwitches(**identity_counts.read_finding_switches())
    except Exception as exc:  # noqa: BLE001 - a failed read must not read all off
        logger.error("Could not read the identity finding switches: %s", exc)
        raise HTTPException(status_code=503, detail=UNAVAILABLE) from None


@router.put("", response_model=IdentityFindingSwitches)
def put_identity_finding_switches(
    body: IdentityFindingSwitches,
    _user: User = Depends(require_permission("platform.write")),
) -> IdentityFindingSwitches:
    """Store the switches. Turning a condition on starts a pass to raise it."""
    try:
        before = identity_counts.read_finding_switches()
    except Exception as exc:  # noqa: BLE001 - unknown before; still store
        logger.error("Could not read the identity finding switches: %s", exc)
        before = {}
    try:
        saved = identity_counts.write_finding_switches(body.model_dump())
    except Exception as exc:  # noqa: BLE001 - the row stays as it was
        logger.error("Could not save the identity finding switches: %s", exc)
        raise HTTPException(status_code=500, detail=SAVE_FAILED) from None
    try:
        if any(saved[c] and not before.get(c) for c in saved):
            identity_counts.request()
    except Exception:  # noqa: BLE001 - the daily pass recounts anyway
        logger.exception("Identity refresh could not be requested")
    return IdentityFindingSwitches(**saved)
