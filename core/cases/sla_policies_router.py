"""SLA Policies API endpoints."""

from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError

from core.auth.current_user import get_current_user
from core.auth.permissions import case_read_clause, permission_gate
from core.cases.case_sla_service import missed_deadlines
from core.cases.case_status import CLOSED
from core.cases.run_reports import case_for_reader, reads_run_content
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.case_repository import CaseRepository
from core.storage.case_merges import MERGED_INTO, naive
from core.storage.models import Case, CaseRelationship, CaseSLA, SLAPolicy, User
from core.storage.schemas import CaseSchema, SLAPolicySchema
from core.time import utcnow

router = APIRouter()
_CASES_WRITE = [permission_gate("cases.write")]
router.dependencies.append(permission_gate("cases.read"))

ROUTER_META = RouterMeta(
    prefix="/api/sla-policies",
    tags=["sla-policies"],
    auth=Auth.REQUIRED,
)


class SLAPolicyCreate(BaseModel):
    """Create SLA policy request."""

    policy_id: str
    name: str
    description: Optional[str] = None
    priority_level: str  # critical, high, medium, low
    response_time_hours: float
    resolution_time_hours: float
    business_hours_only: bool = True
    escalation_rules: Optional[dict] = None
    notification_thresholds: Optional[List[int]] = None
    is_active: bool = True
    is_default: bool = False


class SLAPolicyUpdate(BaseModel):
    """Update SLA policy request."""

    name: Optional[str] = None
    description: Optional[str] = None
    response_time_hours: Optional[float] = None
    resolution_time_hours: Optional[float] = None
    business_hours_only: Optional[bool] = None
    escalation_rules: Optional[dict] = None
    notification_thresholds: Optional[List[int]] = None
    is_active: Optional[bool] = None
    is_default: Optional[bool] = None


@router.get("/")
def list_sla_policies(
    session: UnitOfWorkSession,
    active_only: bool = False,
    priority_level: Optional[str] = None,
    default_only: bool = False,
):
    """
    List all SLA policies.

    Args:
        active_only: Only return active policies
        priority_level: Filter by priority level
        default_only: Only return default policies

    Returns:
        List of SLA policies
    """
    query = session.query(SLAPolicy)

    if active_only:
        query = query.filter(SLAPolicy.is_active.is_(True))

    if priority_level:
        query = query.filter(SLAPolicy.priority_level == priority_level)

    if default_only:
        query = query.filter(SLAPolicy.is_default.is_(True))

    policies = query.all()

    return {"policies": SLAPolicySchema.dump_many(policies), "total": len(policies)}


@router.get("/{policy_id}")
def get_sla_policy(policy_id: str, session: UnitOfWorkSession):
    """
    Get a specific SLA policy by ID.

    Args:
        policy_id: The policy ID

    Returns:
        SLA policy details
    """
    policy = session.query(SLAPolicy).filter(SLAPolicy.policy_id == policy_id).first()

    if not policy:
        raise HTTPException(status_code=404, detail="SLA policy not found")

    return SLAPolicySchema.dump(policy)


@router.post("/", dependencies=_CASES_WRITE)
def create_sla_policy(data: SLAPolicyCreate, session: UnitOfWorkSession):
    """
    Create a new SLA policy.

    Args:
        data: SLA policy creation data

    Returns:
        Created SLA policy
    """
    # Check if policy ID already exists
    existing = (
        session.query(SLAPolicy).filter(SLAPolicy.policy_id == data.policy_id).first()
    )

    if existing:
        raise HTTPException(
            status_code=400, detail=f"Policy with ID {data.policy_id} already exists"
        )

    # Validate priority level
    valid_priorities = ["critical", "high", "medium", "low"]
    if data.priority_level not in valid_priorities:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid priority level. Must be one of: {valid_priorities}",
        )

    # Validate time values
    if data.response_time_hours <= 0:
        raise HTTPException(
            status_code=400, detail="Response time must be greater than 0"
        )

    if data.resolution_time_hours <= 0:
        raise HTTPException(
            status_code=400, detail="Resolution time must be greater than 0"
        )

    if data.response_time_hours >= data.resolution_time_hours:
        raise HTTPException(
            status_code=400, detail="Response time must be less than resolution time"
        )

    # If setting as default, unset other defaults for this priority
    if data.is_default:
        session.query(SLAPolicy).filter(
            SLAPolicy.priority_level == data.priority_level,
            SLAPolicy.is_default.is_(True),
        ).update({"is_default": False})

    # Create policy
    policy = SLAPolicy(
        policy_id=data.policy_id,
        name=data.name,
        description=data.description,
        priority_level=data.priority_level,
        response_time_hours=data.response_time_hours,
        resolution_time_hours=data.resolution_time_hours,
        business_hours_only=data.business_hours_only,
        escalation_rules=data.escalation_rules,
        notification_thresholds=data.notification_thresholds or [75, 90, 100],
        is_active=data.is_active,
        is_default=data.is_default,
    )

    session.add(policy)
    # Flush so the read-back sees server defaults; the request's
    # unit of work commits.
    session.flush()
    session.refresh(policy)

    return SLAPolicySchema.dump(policy)


@router.put("/{policy_id}", dependencies=_CASES_WRITE)
def update_sla_policy(
    policy_id: str,
    data: SLAPolicyUpdate,
    session: UnitOfWorkSession,
):
    """
    Update an existing SLA policy.

    Args:
        policy_id: The policy ID
        data: SLA policy update data

    Returns:
        Updated SLA policy
    """
    policy = session.query(SLAPolicy).filter(SLAPolicy.policy_id == policy_id).first()

    if not policy:
        raise HTTPException(status_code=404, detail="SLA policy not found")

    # Update fields if provided
    if data.name is not None:
        policy.name = data.name

    if data.description is not None:
        policy.description = data.description

    if data.response_time_hours is not None:
        if data.response_time_hours <= 0:
            raise HTTPException(
                status_code=400, detail="Response time must be greater than 0"
            )
        policy.response_time_hours = data.response_time_hours

    if data.resolution_time_hours is not None:
        if data.resolution_time_hours <= 0:
            raise HTTPException(
                status_code=400, detail="Resolution time must be greater than 0"
            )
        policy.resolution_time_hours = data.resolution_time_hours

    # Validate response < resolution after updates
    if policy.response_time_hours >= policy.resolution_time_hours:
        raise HTTPException(
            status_code=400, detail="Response time must be less than resolution time"
        )

    if data.business_hours_only is not None:
        policy.business_hours_only = data.business_hours_only

    if data.escalation_rules is not None:
        policy.escalation_rules = data.escalation_rules

    if data.notification_thresholds is not None:
        policy.notification_thresholds = data.notification_thresholds

    if data.is_active is not None:
        policy.is_active = data.is_active

    if data.is_default is not None:
        # If setting as default, unset other defaults for this priority
        if data.is_default and not policy.is_default:
            session.query(SLAPolicy).filter(
                SLAPolicy.priority_level == policy.priority_level,
                SLAPolicy.policy_id != policy_id,
                SLAPolicy.is_default.is_(True),
            ).update({"is_default": False})

        policy.is_default = data.is_default

    policy.updated_at = utcnow()
    # Flush so the read-back sees server defaults; the request's
    # unit of work commits.
    session.flush()
    session.refresh(policy)

    return SLAPolicySchema.dump(policy)


# What the operator is told when a case still references the policy. `force` is
# not offered, because it could never have worked: `case_slas.sla_policy_id` is
# a foreign key with no `ON DELETE` clause, and the column is NOT NULL, so
# there is no detaching -- honouring the promise would have meant deleting the
# per-case SLA history, which is the record of whether the SOC answered on
# time. Deactivating retires the policy exactly as intended:
# `CaseSLAService` selects on `is_active`, so no new case takes it, and the
# cases that used it keep their deadlines and their breaches.
# {cases} is a parenthetical naming how many, or nothing when the count could
# not see them -- not a number, so the sentence reads either way.
_STILL_REFERENCED = (
    "Cannot delete an SLA policy that cases still reference{cases}. "
    "Deactivate it instead with PUT /api/sla-policies/{{policy_id}} "
    "(is_active=false): no new case will take it, and the cases that used it "
    "keep their SLA history."
)


def _still_referenced(policy_id: str, count: int | None = None) -> str:
    cases = f" ({count} case(s))" if count else ""
    return _STILL_REFERENCED.format(cases=cases).replace("{policy_id}", policy_id)


@router.delete("/{policy_id}", dependencies=_CASES_WRITE)
def delete_sla_policy(
    policy_id: str,
    session: UnitOfWorkSession,
):
    """
    Delete an SLA policy that no case references.

    Args:
        policy_id: The policy ID

    Returns:
        Success message
    """
    policy = session.query(SLAPolicy).filter(SLAPolicy.policy_id == policy_id).first()

    if not policy:
        raise HTTPException(status_code=404, detail="SLA policy not found")

    in_use = session.query(CaseSLA).filter(CaseSLA.sla_policy_id == policy_id).count()

    if in_use > 0:
        raise HTTPException(
            status_code=409, detail=_still_referenced(policy_id, in_use)
        )

    session.delete(policy)

    # Flush inside the handler so the constraint speaks while there is still
    # something here to translate it. The count above and the delete are two
    # statements, so another transaction can insert a case_slas row between
    # them: the policy reads as unused and is referenced by the time this
    # commits. At commit time, after this handler has returned, that surfaces
    # as a bare "Internal server error"; here it is the same 409 the count
    # would have given, without the number, because this path never saw one.
    try:
        session.flush()
    except IntegrityError:
        raise HTTPException(
            status_code=409, detail=_still_referenced(policy_id)
        ) from None

    return {"success": True, "message": f"SLA policy {policy_id} deleted successfully"}


@router.post("/{policy_id}/set-default", dependencies=_CASES_WRITE)
def set_default_policy(policy_id: str, session: UnitOfWorkSession):
    """
    Set a policy as the default for its priority level.

    Args:
        policy_id: The policy ID

    Returns:
        Updated policy
    """
    policy = session.query(SLAPolicy).filter(SLAPolicy.policy_id == policy_id).first()

    if not policy:
        raise HTTPException(status_code=404, detail="SLA policy not found")

    # Unset other defaults for this priority
    session.query(SLAPolicy).filter(
        SLAPolicy.priority_level == policy.priority_level,
        SLAPolicy.policy_id != policy_id,
        SLAPolicy.is_default.is_(True),
    ).update({"is_default": False})

    # Set this as default
    policy.is_default = True
    policy.updated_at = utcnow()
    # Flush so the read-back sees server defaults; the request's
    # unit of work commits.
    session.flush()
    session.refresh(policy)

    return SLAPolicySchema.dump(policy)


def _judged(session, rows):
    """``(case, sla, missed, met, measured)`` for each ``(case, sla)`` row, by the one breach rule.

    ``missed`` is what ``missed_deadlines`` says. ``met``: closed, both deadlines
    met. ``measured``: met, or missed with the response recorded. A case closed
    by a merge (closed no earlier than its ``merged_into`` row) that missed
    nothing is neither: merging says only that it is a duplicate.
    """
    merged = {}
    ids = [case.case_id for case, _ in rows]
    for case_id, made in session.query(
        CaseRelationship.case_id, CaseRelationship.created_at
    ).filter(
        CaseRelationship.relationship_type == MERGED_INTO,
        CaseRelationship.case_id.in_(ids),
    ):
        merged[case_id] = max(naive(made), merged.get(case_id, naive(made)))
    now = utcnow()
    judged = []
    for case, sla in rows:
        missed = missed_deadlines(sla, case.status, now)
        closed = naive(sla.resolution_completed_at)
        merged_away = case.case_id in merged and (
            closed is not None and closed >= merged[case.case_id]
        )
        met = (
            not missed
            and not merged_away
            and case.status == CLOSED
            and sla.response_sla_met is True
            and sla.resolution_sla_met is True
        )
        measured = sla.response_recorded and (met or bool(missed))
        judged.append((case, sla, missed, met, measured))
    return judged


@router.get("/{policy_id}/usage")
def get_policy_usage(
    policy_id: str, session: UnitOfWorkSession, since: Optional[datetime] = None
):
    """
    Get usage statistics for an SLA policy.

    Args:
        policy_id: The policy ID
        since: Count only cases whose SLA was created at or after this time

    Returns:
        Usage statistics
    """
    policy = session.query(SLAPolicy).filter(SLAPolicy.policy_id == policy_id).first()

    if not policy:
        raise HTTPException(status_code=404, detail="SLA policy not found")

    # Every count shares one window: all-time, or from `since` on, over only
    # the cases the caller may read (#4377).
    window = [CaseSLA.sla_policy_id == policy_id, case_read_clause()]
    if since is not None:
        if since.tzinfo is not None:  # created_at is naive UTC
            since = since.astimezone(timezone.utc).replace(tzinfo=None)
        window.append(CaseSLA.created_at >= since)

    rows = session.query(Case, CaseSLA).join(CaseSLA).filter(*window).all()
    judged = _judged(session, rows)
    met = sum(1 for _, _, _, m, _ in judged if m)
    measured = sum(1 for *_, m in judged if m)
    # Floored to the hundredth: 299 of 300 must never read as 100%. Empty when
    # nothing is measured, which is not 0% and not 100%.
    compliance_rate = met * 10000 // measured / 100 if measured else None

    return {
        "policy_id": policy_id,
        "policy_name": policy.name,
        "total_cases": len(rows),
        "active_cases": sum(1 for case, *_ in judged if case.status != CLOSED),
        "breached_cases": sum(1 for _, _, missed, _, _ in judged if missed),
        "measured_cases": measured,
        "compliance_rate": compliance_rate,
        "is_active": policy.is_active,
        "is_default": policy.is_default,
        # Global like /cases below: never narrowed by policy or window, so it
        # can't be used to probe one restricted case.
        "restricted_not_counted": CaseRepository(session).hidden_count(),
    }


@router.get("/{policy_id}/cases")
def get_policy_cases(
    policy_id: str,
    session: UnitOfWorkSession,
    status: Optional[str] = None,
    breached_only: bool = False,
    current_user: User = Depends(get_current_user),
):
    """
    Get all cases using a specific SLA policy.

    Args:
        policy_id: The policy ID
        status: Filter by case status
        breached_only: Only return breached cases

    Returns:
        List of cases, leaving out restricted cases the caller may not read;
        ``restricted_not_counted`` says how many there are (#4356)
    """
    policy = session.query(SLAPolicy).filter(SLAPolicy.policy_id == policy_id).first()

    if not policy:
        raise HTTPException(status_code=404, detail="SLA policy not found")

    query = (
        session.query(Case, CaseSLA)
        .join(CaseSLA)
        .filter(CaseSLA.sla_policy_id == policy_id, case_read_clause())
    )

    if status:
        query = query.filter(Case.status == status)

    rows = query.all()
    if breached_only:  # the usage count's rule, not the stored flag
        rows = [(c, s) for c, s, missed, *_ in _judged(session, rows) if missed]
    cases = [case for case, _ in rows]
    reads = reads_run_content(current_user.user_id, session)

    return {
        "policy_id": policy_id,
        "cases": [case_for_reader(c, reads) for c in CaseSchema.dump_many(cases)],
        "total": len(cases),
        "restricted_not_counted": CaseRepository(session).hidden_count(),
    }
