"""The hidden-identities install setting and how addresses read (#7117).

Not marked ``covered``: the panel holds real addresses, and a caller without
``entities.clear`` is refused here by the route gate, as on any uncovered route.
"""

from typing import List

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.dialects.postgresql import insert

from core.auth import hidden_settings, trail_events
from core.auth.permissions import permission_gate, require_permission
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import SystemConfig, User
from core.time import utcnow

router = APIRouter()
router.dependencies.append(permission_gate("platform.read"))

ROUTER_META = RouterMeta(
    prefix="/api/hidden-identities",
    tags=["hidden-identities"],
    auth=Auth.REQUIRED,
)


class AddressCount(BaseModel):
    address: str
    findings: int


class AddressReading(BaseModel):
    sampled_findings: int
    internal_builtin: int
    internal_declared: int
    external: int
    top_external: List[AddressCount]


@router.get("/settings", response_model=hidden_settings.HiddenSettings)
def get_settings(session: UnitOfWorkSession):
    """Whether hidden-identity people also see no external address."""
    return hidden_settings.read_row(session)


@router.put("/settings", response_model=hidden_settings.HiddenSettings)
def put_settings(
    body: hidden_settings.HiddenSettings,
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("platform.write")),
):
    """Replace the setting. It applies at the next request."""
    row = session.get(SystemConfig, hidden_settings.KEY)
    old = row.value.get("hide_external_ips") if row is not None else False
    value = body.model_dump()
    if row is not None:
        row.value, row.updated_by, row.updated_at = value, user.user_id, utcnow()
    else:
        session.execute(
            insert(SystemConfig)
            .values(
                key=hidden_settings.KEY,
                value=value,
                description="Hidden identities: hide external IPs too",
                config_type="auth",
                updated_by=user.user_id,
            )
            .on_conflict_do_update(
                index_elements=["key"],
                set_={
                    "value": value,
                    "updated_by": user.user_id,
                    "updated_at": utcnow(),
                },
            )
        )
    trail_events.record(
        session,
        "hidden_identities.settings_changed",
        actor=user.principal_id,
        old=old,
        new=body.hide_external_ips,
    )
    return body


@router.get("/address-reading", response_model=AddressReading)
def address_reading(session: UnitOfWorkSession):
    """How addresses in recent findings read: real values, for ``entities.clear`` only."""
    return hidden_settings.how_addresses_read(session)
