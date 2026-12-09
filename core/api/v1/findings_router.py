"""Findings — versioned contract surface (``/api/v1/findings``).

The read and record-update routes an external consumer relies on: list, get,
summary, and the enrich-metadata PATCH. The destructive ``/all`` wipe stays
on the unversioned router in ``services/api/routers/findings.py``. It is an
operator/console action, not part of the frozen surface.
"""

import logging
from collections.abc import Mapping
from typing import Annotated, Any, Dict, List, Literal, Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    ValidatorFunctionWrapHandler,
    WrapSerializer,
    WrapValidator,
    model_validator,
)

from core.auth.permissions import permission_gate
from core.detections.inventory.catalog import rule_for_finding
from core.findings.alert_outcomes import (
    TERMINAL_LABELS,
    stored_finding_states,
    unreadable_cases,
)
from core.findings.exclusions import current_active_ips, excluded_ips_of
from core.findings.source_evidence import (
    StoredSourceEvidence,
    normalize_finding_source_evidence,
    project_finding_source_evidence_for_list,
)
from core.routing import Auth, RouterMeta
from core.storage.database_data_service import DatabaseDataService
from core.storage.schemas.finding import FindingSchema
from core.storage.score_floor import INCLUDE_UNSCORED_TEXT, SCORE_FLOOR_TEXT
from core.storage.technique_confidence import restore_bool_confidences

router = APIRouter()
router.dependencies.append(permission_gate("findings.read"))

_FINDINGS_WRITE = [permission_gate("findings.write")]

ROUTER_META = RouterMeta(
    prefix="/api/v1/findings",
    tags=["findings"],
    auth=Auth.REQUIRED,
    legacy_prefixes=("/api/findings",),
)
logger = logging.getLogger(__name__)
data_service = DatabaseDataService()


ExclusionView = Literal["include", "hide", "only"]
# core.storage.service.FINDING_STATES
FindingState = Literal["open", "dismissed", "resolved"]

_STATE_QUERY = Query(
    None,
    description=(
        "The finding's derived state: open (not dismissed, in no closed case), "
        "dismissed, or resolved (in a closed case, not dismissed). Absent is all."
    ),
)

_SCORE_FLOOR_QUERY = Query(None, description=SCORE_FLOOR_TEXT)
_INCLUDE_UNSCORED_QUERY = Query(True, description=INCLUDE_UNSCORED_TEXT)

_EXCLUSIONS_QUERY = Query(
    "include",
    description=(
        "Findings naming an analyst-excluded IP: include them (default), hide "
        "them, or return only them. Each finding carries `excluded_ips`."
    ),
)
_SUMMARY_EXCLUSIONS_QUERY = Query(
    "include",
    description=(
        "Count findings naming an analyst-excluded IP (include, the default), "
        "leave them out (hide), or count only them (only)."
    ),
)


def _annotate_exclusions(finding: Dict[str, Any], active) -> Dict[str, Any]:
    finding["excluded_ips"] = excluded_ips_of(finding, active)
    return finding


def _annotate_states(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Each finding's terminal state, its board label and the case it reads, in one
    query; a case the reader may not read is no id, just ``case_restricted``."""
    states = stored_finding_states(data_service, [f["finding_id"] for f in findings])
    hidden = unreadable_cases(case_id for _, case_id in states.values())
    for finding in findings:
        if finding["finding_id"] not in states:
            continue
        state, case_id = states[finding["finding_id"]]
        finding["terminal_state"] = state
        finding["terminal_label"] = TERMINAL_LABELS[state]
        finding["case_restricted"] = case_id in hidden
        finding["case_id"] = None if case_id in hidden else case_id
    return findings


class FindingUpdate(BaseModel):
    """Schema for updating a finding."""

    mitre_predictions: Optional[Dict[str, Optional[float]]] = None
    predicted_techniques: Optional[List[Dict[str, Any]]] = Field(
        None, description="Deprecated and ignored."
    )
    severity: Optional[str] = None
    anomaly_score: Optional[float] = None
    entity_context: Optional[Dict[str, Any]] = None
    cluster_id: Optional[str] = None
    evidence_links: Optional[List[str]] = None

    @model_validator(mode="wrap")
    @classmethod
    def _bool_confidence_is_not_a_score(cls, data: Any, handler):
        # Copy first: float validation would turn true into 1.0 in place.
        raw = data.get("mitre_predictions") if isinstance(data, dict) else None
        if isinstance(raw, dict):
            raw = dict(raw)
        model = handler(data)
        model.mitre_predictions = restore_bool_confidences(raw, model.mitre_predictions)
        return model


class EntityContext(BaseModel):
    """Free-form entity context; ``source_evidence`` is the one named key."""

    model_config = ConfigDict(extra="allow")

    source_evidence: Optional[StoredSourceEvidence] = None


# A non-object entity_context stored in JSONB passes through untyped rather
# than failing the response; the published schema stays EntityContext | null.
def _validate_context(value: Any, handler: ValidatorFunctionWrapHandler) -> Any:
    return handler(value) if value is None or isinstance(value, Mapping) else value


# No return annotation: pydantic would publish it as the serialized schema.
def _serialize_context(value: Any, handler: SerializerFunctionWrapHandler):
    return (
        handler(value) if value is None or isinstance(value, EntityContext) else value
    )


TolerantEntityContext = Annotated[
    Optional[EntityContext],
    WrapValidator(_validate_context),
    WrapSerializer(_serialize_context),
]


class FindingRecord(FindingSchema):
    """A finding as the API returns it.

    ``FindingSchema`` stays in the storage tier, which may not import the
    findings domain, so the evidence type is narrowed here.
    """

    entity_context: TolerantEntityContext = None
    excluded_ips: List[str] = Field(default_factory=list)
    # core.findings.alert_outcomes: the one state a finding is in, and its case
    terminal_state: Optional[str] = None
    terminal_label: Optional[str] = None
    case_id: Optional[str] = None
    # In a restricted case the reader may not read: case_id is withheld.
    case_restricted: bool = False
    # core.detections.inventory.catalog.rule_for_finding; single-finding reads only
    detection_rule: Optional[Dict[str, Any]] = None


class FindingListResponse(BaseModel):
    findings: List[FindingRecord] = Field(default_factory=list)
    total: int
    offset: int
    limit: int
    has_more: bool


class FindingsSummaryResponse(BaseModel):
    total: int
    by_severity: Dict[str, int] = Field(default_factory=dict)
    by_data_source: Dict[str, int] = Field(default_factory=dict)
    by_state: Dict[str, int] = Field(default_factory=dict)


class FindingUpdateResponse(BaseModel):
    success: bool
    finding: Dict[str, Any] = Field(default_factory=dict)
    updated_fields: List[str] = Field(default_factory=list)


# exclude_unset: an envelope's absent payload keys must stay absent, not null.
@router.get("", response_model=FindingListResponse, response_model_exclude_unset=True)
def get_findings(
    severity: Optional[str] = Query(None),
    data_source: Optional[str] = Query(None),
    cluster_id: Optional[int] = Query(None),
    min_anomaly_score: Optional[float] = _SCORE_FLOOR_QUERY,
    include_unscored: bool = _INCLUDE_UNSCORED_QUERY,
    state: Optional[FindingState] = _STATE_QUERY,
    search: Optional[str] = Query(
        None,
        description="Text search across finding IDs, descriptions, entity context; "
        "whitespace/comma-separated terms must all match",
    ),
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    sort_by: str = Query("timestamp"),
    sort_order: str = Query("desc"),
    exclusions: ExclusionView = _EXCLUSIONS_QUERY,
):
    """
    Get findings with optional filters, search, and server-side pagination.

    Returns:
        Paginated list of findings with total count and has_more flag.
    """
    cluster_id_str = str(cluster_id) if cluster_id is not None else None

    total = data_service.count_findings(
        severity=severity,
        data_source=data_source,
        cluster_id=cluster_id_str,
        min_anomaly_score=min_anomaly_score,
        include_unscored=include_unscored,
        state=state,
        search_query=search,
        exclusions=exclusions,
    )
    findings = data_service.get_findings(
        limit=limit,
        offset=offset,
        severity=severity,
        data_source=data_source,
        cluster_id=cluster_id_str,
        min_anomaly_score=min_anomaly_score,
        include_unscored=include_unscored,
        state=state,
        search_query=search,
        sort_by=sort_by,
        sort_order=sort_order,
        exclusions=exclusions,
    )
    active = current_active_ips()

    return {
        "findings": _annotate_states(
            [
                _annotate_exclusions(
                    project_finding_source_evidence_for_list(finding), active
                )
                for finding in findings
            ]
        ),
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": (offset + limit) < total,
    }


@router.get(
    "/{finding_id}", response_model=FindingRecord, response_model_exclude_unset=True
)
def get_finding(finding_id: str):
    """
    Get a specific finding by ID.

    Args:
        finding_id: The finding ID

    Returns:
        Finding details
    """
    finding = data_service.get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    finding = _annotate_exclusions(
        normalize_finding_source_evidence(finding), current_active_ips()
    )
    finding["detection_rule"] = rule_for_finding(finding)
    return _annotate_states([finding])[0]


@router.get("/stats/summary", response_model=FindingsSummaryResponse)
def get_findings_summary(
    exclusions: ExclusionView = _SUMMARY_EXCLUSIONS_QUERY,
    state: Optional[FindingState] = _STATE_QUERY,
    min_anomaly_score: Optional[float] = _SCORE_FLOOR_QUERY,
    include_unscored: bool = _INCLUDE_UNSCORED_QUERY,
):
    """
    Get summary statistics for findings.

    Counted and grouped in SQL with the same exclusion and state filters as the
    list endpoint, so ``total`` matches ``GET /findings`` with no row cap (#1438).

    Returns:
        Summary statistics
    """
    return data_service.get_findings_summary(
        exclusions=exclusions,
        state=state,
        min_anomaly_score=min_anomaly_score,
        include_unscored=include_unscored,
    )


@router.patch(
    "/{finding_id}", dependencies=_FINDINGS_WRITE, response_model=FindingUpdateResponse
)
def update_finding(finding_id: str, update: FindingUpdate):
    """
    Update/enrich an existing finding.

    Add or update information on a finding, including MITRE ATT&CK technique
    mappings, severity, and other metadata.

    Args:
        finding_id: The finding ID to update
        update: Fields to update

    Returns:
        Updated finding
    """
    finding = data_service.get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    updates = {}
    for key, value in update.model_dump(exclude_none=True).items():
        updates[key] = value

    if not updates:
        raise HTTPException(status_code=400, detail="No updates provided")

    success = data_service.update_finding(finding_id, **updates)

    if not success:
        raise HTTPException(status_code=500, detail="Failed to update finding")

    updated_finding = data_service.get_finding(finding_id)
    logger.info(f"Updated finding {finding_id} with {len(updates)} fields")

    return {
        "success": True,
        "finding": updated_finding,
        "updated_fields": list(updates.keys()),
    }
