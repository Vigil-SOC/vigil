"""Detection Rules API endpoints for managing detection rule sources."""

import asyncio
import functools
import json
import logging
from dataclasses import asdict
from typing import Any, Dict, List, Literal, Optional

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from core.auth import signing_key, step_up, tool_principal, trail_events
from core.auth.current_user import get_current_user
from core.auth.permissions import permission_gate, require_permission
from core.deps import provide_detection_rules, provide_mcp_client, provide_mcp_registry
from core.detections import detection_skill, exceptions, proof_card, rule_libraries
from core.detections.detection_rules_service import (
    DEPLOY_FORMATS,
    DetectionRulesService,
    is_vendor_repo,
)
from core.detections.inventory import catalog, health_inbox, import_check, stages
from core.detections.inventory.sync import sync_repos
from core.integrations.mcp.registry import MCPRegistry, register_connected
from core.integrations.mcp.surface import acting_as
from core.routing import Auth, RouterMeta
from core.secrets import RULE_SOURCE_WRITE_REFUSED_DETAIL, state_dir_ephemeral
from core.skills.skill_library import SkillConflict, SkillError
from core.storage.config_service import (
    audited_change,
    get_config_service,
    write_config_audit,
)
from core.storage.models import User
from core.storage.unit_of_work import unit_of_work
from services.api.middleware.auth import get_current_active_user

logger = logging.getLogger(__name__)

router = APIRouter()

# Sources are what the security-detections server indexes, and reload restarts it.
_SETTINGS_WRITE = [permission_gate("detections.write")]
router.dependencies.append(permission_gate("detections.read"))


def _sources_writable() -> None:
    # A per-pod State Directory: a source written here is one only this pod knows.
    if state_dir_ephemeral():
        raise HTTPException(status_code=409, detail=RULE_SOURCE_WRITE_REFUSED_DETAIL)


_SOURCE_WRITE = [*_SETTINGS_WRITE, Depends(_sources_writable)]

ROUTER_META = RouterMeta(
    prefix="/api/detection-rules",
    tags=["detection-rules"],
    auth=Auth.REQUIRED,
)


class AddSourceRequest(BaseModel):
    """Request to add a new detection rule source."""

    name: str
    source_type: str  # 'local'; a git repo is imported (/libraries/import)
    format: str  # 'sigma', 'splunk', 'elastic', 'kql', 'wazuh', 'falco', 'tetragon', 'seclang', 'auto'
    url: Optional[str] = None
    path: Optional[str] = None
    subdirectory: str = ""
    story_subdirectory: str = ""
    deploy_target: bool = False
    # The person says this non-github.com host is GitHub Enterprise.
    github_enterprise: bool = False


def _audit_deploy_target(user: User, source: dict, old: bool, new: bool) -> None:
    """Record a deploy-target change. Best-effort: never fails the call."""
    try:
        get_config_service(user_id=str(user.user_id)).record_audit(
            config_type="detection_rules",
            config_key=f"deploy_target:{source['id']}",
            action="update" if new else "delete",
            old_value={"deploy_target": old},
            new_value={
                "source_id": source["id"],
                "name": source.get("name"),
                "format": source.get("format"),
                "git_url": source.get("git_url"),
                "github_enterprise": bool(source.get("github_enterprise")),
                "deploy_target": new,
            },
        )
    except Exception as e:  # noqa: BLE001
        logger.warning("Could not write deploy target audit log: %s", e)


def _source_record(source: dict) -> dict:
    """What the trail keeps of a rule source."""
    keys = ("id", "name", "type", "format", "git_url", "local_path")
    return {
        **{k: source.get(k) for k in keys},
        "subdirectory": source.get("subdirectory") or "",
        "deploy_target": bool(source.get("deploy_target")),
        "github_enterprise": bool(source.get("github_enterprise")),
    }


class DeployTargetRequest(BaseModel):
    """Whether this git source receives Vigil's live rules of its format."""

    deploy_target: bool
    # With deploy_target on: the person says the non-github.com host is GitHub
    # Enterprise. Omitted keeps what is saved.
    github_enterprise: Optional[bool] = None


@router.get("/sources")
def list_sources(
    service: DetectionRulesService = Depends(provide_detection_rules),
):
    """
    List all registered detection rule sources.

    Returns:
        List of sources with metadata (name, format, rule count, status, etc.)
    """
    # vendor_repo: a shipped vendor repo, which can never be a deploy target.
    # deploy_target is the one rollout honours per format, so a saved file
    # holding two flags of one format never shows both as on.
    service.refresh()  # a library imported over /mcp or by another worker
    honoured = {
        target["id"]
        for fmt in DEPLOY_FORMATS
        if (target := service.deploy_target(fmt)) is not None
    }
    sources = [
        {
            **s,
            "vendor_repo": is_vendor_repo(s.get("git_url", "")),
            "deploy_target": s.get("id") in honoured,
        }
        for s in service.list_sources()
    ]
    # writes_refused: why Add, Update and Import are refused here, shown before a click.
    return {
        "sources": sources,
        "count": len(sources),
        "writes_refused": (
            RULE_SOURCE_WRITE_REFUSED_DETAIL if state_dir_ephemeral() else None
        ),
    }


@router.get("/sources/{source_id}")
def get_source(
    source_id: str,
    service: DetectionRulesService = Depends(provide_detection_rules),
):
    """
    Get details for a specific detection rule source.

    Args:
        source_id: The source ID

    Returns:
        Source details
    """
    service.refresh()
    source = service.get_source(source_id)
    if not source:
        raise HTTPException(status_code=404, detail=f"Source not found: {source_id}")
    return source


@router.post("/sources", dependencies=_SOURCE_WRITE)
def add_source(
    request: AddSourceRequest,
    background: BackgroundTasks,
    service: DetectionRulesService = Depends(provide_detection_rules),
    current_user: User = Depends(get_current_active_user),
):
    """
    Add a new detection rule source (git repo or local directory).

    Args:
        request: Source configuration (name, type, format, url/path, etc.)

    Returns:
        The newly created source
    """
    try:
        before = (
            service.deploy_target(request.format) if request.deploy_target else None
        )
        prior = {x["id"]: _source_record(x) for x in service.list_sources()}
        source = service.add_source(
            name=request.name,
            source_type=request.source_type,
            format=request.format,
            url=request.url,
            path=request.path,
            subdirectory=request.subdirectory,
            story_subdirectory=request.story_subdirectory,
            deploy_target=request.deploy_target,
            github_enterprise=request.github_enterprise,
        )
        # Recorded after the add, which can clone for minutes: the trail's lock
        # is held to the end of its transaction. A folder already registered is
        # refreshed, not added; a refused entry takes out only a new source.
        old = prior.get(source["id"])
        try:
            with unit_of_work() as session:
                write_config_audit(
                    session,
                    config_type="detection_rules",
                    config_key=f"source:{source['id']}",
                    action="update" if old else "create",
                    old_value=old,
                    new_value=_source_record(source),
                    changed_by=str(current_user.user_id),
                )
        except Exception:
            if old is None:
                service.remove_source(source["id"])
            elif request.deploy_target:
                # Only a deploy-target mark changes what a re-registered source does.
                service.set_deploy_target(
                    source["id"], old["deploy_target"], old["github_enterprise"]
                )
            raise
        if request.deploy_target:
            was = before is not None and before.get("id") == source["id"]
            _audit_deploy_target(current_user, source, was, True)
        background.add_task(_sync_detection_rules)
        return {"success": True, "source": source}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.delete(
    "/sources/{source_id}",
    dependencies=[
        *_SETTINGS_WRITE,
        step_up.gate("detections.write", "remove a detection source"),
    ],
)
def remove_source(
    source_id: str,
    background: BackgroundTasks,
    delete_files: bool = False,
    service: DetectionRulesService = Depends(provide_detection_rules),
    current_user: User = Depends(get_current_active_user),
):
    """
    Remove a detection rule source.

    Args:
        source_id: The source ID to remove
        delete_files: Whether to delete the cloned files on disk

    Returns:
        Success status
    """
    source = service.get_source(source_id)
    if not source:
        raise HTTPException(status_code=404, detail=f"Source not found: {source_id}")
    # Recorded first: a refused entry leaves the source in place.
    with audited_change(
        str(current_user.user_id),
        config_type="detection_rules",
        config_key=f"source:{source_id}",
        action="delete",
        old_value=_source_record(source),
        new_value={"delete_files": delete_files},
    ):
        if not service.remove_source(source_id, delete_files=delete_files):
            raise HTTPException(
                status_code=404, detail=f"Source not found: {source_id}"
            )
    background.add_task(_sync_detection_rules)
    return {"success": True}


def _who(user: User) -> rule_libraries.Who:
    return str(user.user_id), user.username


def _library_http(exc: Exception) -> HTTPException:
    """A library refusal as HTTP: 404 unknown, 409 stale or clashing, else 400."""
    if isinstance(exc, LookupError):
        return HTTPException(status_code=404, detail=str(exc))
    return HTTPException(
        status_code=409 if isinstance(exc, SkillConflict) else 400, detail=str(exc)
    )


@router.post("/sources/{source_id}/update", dependencies=_SOURCE_WRITE)
async def update_source(
    source_id: str,
    background: BackgroundTasks,
    service: DetectionRulesService = Depends(provide_detection_rules),
    mcp_client=Depends(provide_mcp_client),
    registry: MCPRegistry = Depends(provide_mcp_registry),
    current_user: User = Depends(get_current_active_user),
):
    """
    Update a single detection rule source: a rule library takes its repo whole
    at the commit read now; a local source is rescanned.

    Args:
        source_id: The source ID to update

    Returns:
        Updated source details
    """
    try:
        # A clone runs up to 120s; keep it off the event loop.
        source = await asyncio.to_thread(
            service.update_source, source_id, _who(current_user)
        )
    except (LookupError, SkillError) as e:
        raise _library_http(e)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))

    # After updating, restart the security-detections MCP server to rebuild index
    await _restart_security_detections_mcp(mcp_client, service, registry)
    background.add_task(_sync_detection_rules)
    return {"success": True, "source": source}


class ReadLibraryRequest(BaseModel):
    """A repo to read (owner/repo, a GitHub link, an https URL, with @ref), or a
    library to read with its update diff."""

    repo: Optional[str] = Field(default=None, max_length=500)
    source_id: Optional[str] = Field(default=None, max_length=64)
    format: Optional[str] = Field(default=None, max_length=16)


class ImportRulesRequest(BaseModel):
    """Picked rule files at the commit read: a new library from ``repo``, or an
    update to the library ``source_id``."""

    commit: str = Field(min_length=7, max_length=64)
    picks: List[str] = Field(default_factory=list, max_length=20000)
    repo: Optional[str] = Field(default=None, max_length=500)
    source_id: Optional[str] = Field(default=None, max_length=64)
    name: Optional[str] = Field(default=None, max_length=200)
    format: Optional[str] = Field(default=None, max_length=16)


@router.post("/libraries/read", dependencies=_SETTINGS_WRITE)
async def read_library(
    request: ReadLibraryRequest,
    service: DetectionRulesService = Depends(provide_detection_rules),
):
    """The commit a repo is at and the rule files in it, grouped by folder, each
    with its language, techniques and why it cannot be picked; for a library,
    also Changed, Gone from the repo, and In the repo, not imported."""
    try:
        return await asyncio.to_thread(
            rule_libraries.read,
            service,
            repo=request.repo,
            source_id=request.source_id,
            fmt=request.format,
        )
    except (LookupError, SkillError) as e:
        raise _library_http(e)


@router.post("/libraries/import", dependencies=_SOURCE_WRITE)
async def import_library_rules(
    request: ImportRulesRequest,
    background: BackgroundTasks,
    service: DetectionRulesService = Depends(provide_detection_rules),
    mcp_client=Depends(provide_mcp_client),
    registry: MCPRegistry = Depends(provide_mcp_registry),
    current_user: User = Depends(get_current_active_user),
):
    """Import the picked files at the commit read; refused (409) when the repo
    has moved since. All or nothing; audited."""
    try:
        source = await asyncio.to_thread(
            rule_libraries.import_rules,
            service,
            request.commit,
            request.picks,
            _who(current_user),
            repo=request.repo,
            source_id=request.source_id,
            name=request.name,
            fmt=request.format,
        )
    except (LookupError, SkillError) as e:
        raise _library_http(e)
    await _restart_security_detections_mcp(mcp_client, service, registry)
    background.add_task(_sync_detection_rules)
    return {"success": True, "source": source}


@router.delete(
    "/libraries/{source_id}",
    dependencies=[
        *_SETTINGS_WRITE,
        step_up.gate("detections.write", "remove a rule library"),
    ],
)
async def remove_library(
    source_id: str,
    background: BackgroundTasks,
    service: DetectionRulesService = Depends(provide_detection_rules),
    mcp_client=Depends(provide_mcp_client),
    registry: MCPRegistry = Depends(provide_mcp_registry),
    current_user: User = Depends(get_current_active_user),
):
    """Remove a rule library and its files; the next sync marks its rules removed."""
    try:
        removed = await asyncio.to_thread(
            rule_libraries.remove, service, source_id, _who(current_user)
        )
    except (LookupError, SkillError) as e:
        raise _library_http(e)
    await _restart_security_detections_mcp(mcp_client, service, registry)
    background.add_task(_sync_detection_rules)
    return {"success": True, **removed}


@router.post("/sources/{source_id}/deploy-target", dependencies=_SETTINGS_WRITE)
def set_deploy_target(
    source_id: str,
    request: DeployTargetRequest,
    service: DetectionRulesService = Depends(provide_detection_rules),
    current_user: User = Depends(get_current_active_user),
):
    """Mark or unmark a git source as where Vigil's live rules of its format go."""
    old = bool((service.get_source(source_id) or {}).get("deploy_target"))
    try:
        source = service.set_deploy_target(
            source_id, request.deploy_target, request.github_enterprise
        )
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _audit_deploy_target(current_user, source, old, request.deploy_target)
    return {"success": True, "source": source}


@router.post("/update-all", dependencies=_SOURCE_WRITE)
async def update_all_sources(
    background: BackgroundTasks,
    service: DetectionRulesService = Depends(provide_detection_rules),
    mcp_client=Depends(provide_mcp_client),
    registry: MCPRegistry = Depends(provide_mcp_registry),
    current_user: User = Depends(get_current_active_user),
):
    """
    Update all detection rule sources: each rule library is taken whole at the
    commit read now, one after another; local sources are rescanned. A library
    that cannot be read is a ``success: false`` row saying why.

    Returns:
        Results for each source update
    """
    results = await asyncio.to_thread(service.update_all, _who(current_user))

    # After updating all, restart the security-detections MCP server
    await _restart_security_detections_mcp(mcp_client, service, registry)
    background.add_task(_sync_detection_rules)

    return {"success": True, "results": results}


# Queueing the gaps run is starting a run, as POST /api/v1/agent-runs is.
_GAPS_RUN = [permission_gate("detections.write"), permission_gate("ai_chat.use")]


@router.post("/gaps-run", dependencies=_GAPS_RUN)
async def start_gaps_run(
    request: Request, user: User = Depends(get_current_active_user)
) -> JSONResponse:
    """Start the detection gaps run now rather than on the daemon's daily tick, as
    this user. 200 when it queued, or found nothing to queue; 409 with the reason
    when refused (another gaps run unfinished, or the workflow turned off)."""
    from services.api.routers.orchestrator import _person
    from services.daemon import gaps

    outcome = await gaps.start_gaps_run(_person(user, tool_principal.sid_of(request)))
    code = {gaps.REFUSED: 409, gaps.NOT_QUEUED: 500}.get(outcome.status, 200)
    return JSONResponse(outcome.as_dict(), status_code=code)


@router.get("/stats")
def get_stats(
    service: DetectionRulesService = Depends(provide_detection_rules),
):
    """
    Get aggregate detection rule statistics.

    Returns:
        Statistics including total rules, breakdown by format, and per-source counts
    """
    stats = service.get_stats()
    return stats


@router.get("/rules")
def get_rules(
    health: Optional[
        Literal[
            "attention",
            "fails_to_run",
            "data_silent",
            "missing_field",
            "never_fired",
            "fires",
            "disabled",
            "no_fire_data",
        ]
    ] = None,
    tool: Optional[
        Literal["elastic", "splunk", "wazuh", "azure_sentinel", "microsoft_defender"]
    ] = None,
    q: Optional[str] = Query(default=None, max_length=200),
    offset: int = Query(default=0, ge=0),
    sort: Literal["worst", "most_fires", "fewest_fires", "name"] = "worst",
    flag: Optional[
        Literal["noisy", "quiet", "accurate", "silent", "drift", "kept", "caught"]
    ] = None,
    rules: Optional[str] = Query(
        default=None, max_length=4000, pattern=r"^[0-9]{1,12}(,[0-9]{1,12})*$"
    ),
    has_exceptions: bool = False,
    stage: Optional[Literal["shadow", "live", "off"]] = None,
    evidence: Optional[
        Literal[
            "unable_to_fire", "has_evidence", "not_tested", "unknown", "no_evidence"
        ]
    ] = None,
    overlaps: bool = False,
    reads: Optional[str] = Query(default=None, max_length=200),
):
    """Every listed rule copy's health with its reason and data source, capped at
    catalog.RULE_ROWS rows from ``offset``, narrowed by ``health`` ("attention"
    is every state to act on), ``tool``, ``stage`` (the copy's rollout stage), ``flag`` (a failing Noisy, Quiet,
    Accurate, Silent, drift or kept check, or a passing Caught), the search ``q`` and
    ``rules`` (comma-separated rule ids, as a rule-health entry links them), in
    ``sort`` order (worst first by default); with ``has_exceptions``, every copy
    with an active exception whatever its health; ``evidence`` (the row's
    evidence state within the proof age, from stored facts) and ``overlaps``
    (copies that share caught steps with another rule). ``reads`` (a field
    name, exact, any case) keeps the copies whose stored Sees recorded reading
    it, and adds ``fields_unknown`` (copies in the view with no recorded fields:
    not known, never "reads no field") and ``would_lose`` (each ATT&CK technique
    whose every proven rule reads it). The counts, the per-SIEM tallies and the
    blind spots cover them all. Read-only; no SIEM search."""
    rule_ids = [int(i) for i in rules.split(",")] if rules else None
    return catalog.health_listing(
        health,
        tool=tool,
        q=q,
        offset=offset,
        sort=sort,
        flag=flag,
        rule_ids=rule_ids,
        has_exceptions=has_exceptions,
        stage=stage,
        evidence=evidence,
        overlaps=overlaps,
        reads=reads,
    )


class HealthReadRequest(BaseModel):
    """Which rule-health flags to mark read: ``change_ids`` (an item's), or every open one."""

    change_ids: Optional[List[int]] = Field(default=None, max_length=1000)
    all: bool = False


def _mine(user: User, mine: bool) -> Optional[str]:
    return (user.principal_id or "") if mine else None


@router.get("/health-inbox")
def get_health_inbox(mine: bool = False, user: User = Depends(get_current_active_user)):
    """The open rule-health flags as items, newest first: one per stopped data
    source, one per missing field, one per other flag; each read or unread for the
    signed-in person, with a summary when many rule items are unread. Source and
    field items name their owners from the site, or the ``declare`` line to add;
    ``mine`` keeps the items the person's teams own. Read-only."""
    return health_inbox.inbox(user.user_id, _mine(user, mine))


@router.post("/health-inbox/read")
def read_health_inbox(
    body: HealthReadRequest,
    mine: bool = False,
    user: User = Depends(get_current_active_user),
):
    """Marks entries read for the signed-in person only; returns the inbox
    (``mine`` as for GET)."""
    if body.all == (body.change_ids is not None):
        raise HTTPException(status_code=422, detail="Send change_ids or all, not both.")
    return health_inbox.mark_read(
        user.user_id, None if body.all else body.change_ids, _mine(user, mine)
    )


@router.get("/metrics")
def get_metrics():
    """The rollout's success metrics from stored data, each with where its
    numbers come from and what that data cannot say. Read-only."""
    from core.detections.inventory import metrics

    return metrics.report()


@router.get("/coverage")
async def get_coverage(
    by_layer: bool = False,
    scope: Literal["all", "emulated", "intel"] = "all",
    techniques: Optional[List[str]] = Query(default=None),
    compare_to: Optional[str] = None,
    record_id: Optional[str] = None,
    history: bool = False,
    crown_jewel: Optional[str] = None,
    current_user: User = Depends(get_current_active_user),
):
    """ATT&CK coverage by technique and SIEM: each technique an active rule
    declares or an alert shows, proven (an active SIEM copy passes Runs and
    Sees), unproven or with no rule, split by SIEM. ``by_layer`` adds each
    technique's state per detection layer and for the layers together, with
    the measures, from the last 30 days' emulation runs: for ``scope`` (all,
    emulated, intel) or the ``techniques`` given (repeated or comma-separated).
    Each layer also carries ``judged_real``: its findings in the window, how
    many were judged and how many of those judged real, by person or agent,
    from the determinations the Accurate check reads (noise marks and closed
    Cases); emulation-raised findings counted apart; unknown under 20 judged.
    Each technique row also carries ``real_attempts`` from the last 365 days'
    closed cases that concluded real: ``blocked`` (the tool's own record of a
    block on the alert), ``reached`` (the case closed attack_confirmed: its
    conclusion, not a sensor), ``no_result`` (anything else), ``shared`` (alerts
    also on another technique, so counts do not add up across rows) and the
    alerts behind them; a line on a Case the reader can't read is counted with
    its ids withheld. For ordering work only: an attacker can shape what gets
    blocked, so these never close a case or raise autonomy, and no cell,
    measure or Day 1 record carries them.
    ``record_id`` reads a Day 1 record's kept by-layer body instead of the live
    read; ``compare_to`` (an older Day 1 record id) adds ``comparison``, each
    cell improved, regressed, newly or no longer scored, counted; ``history``
    adds each technique's state per layer in the 10 newest kept records. A run
    id on a Case the reader can't read is withheld. ``crown_jewel`` (a declared
    name) adds ``by_layer.crown_jewel``: each declared administrator path's
    techniques tested, caught, missed or not checked, what to test next, and
    ``weak_points``: its weak points in a fixed order (a silent sensor or flaw
    on the crown jewel combined with undeclared admin access to it, new
    undeclared admin access, silent sensor or blind spot from the newest Day 1
    record, known-exploited flaw, failing cloud control (AWS Security Hub
    controls on the arn: selectors of the crown jewel, its administrators and
    dependencies, read live, with the case of its alert when one arrived),
    tested and not caught, standing undeclared
    admin access, then counts of blind spots in second-hop zones and of
    techniques not tested or not checked; the traffic kinds from that record's
    site traffic section), each with its evidence,
    date, owners and one next step, plus strengths, when each source was last
    read and what was not checked. It needs platform.read too, checked before
    the site is read; flaw and cloud control items need findings.read, else each kind reads
    "needs findings.read" with no count. Read-only."""
    from core.auth.permissions import missing_permission
    from core.detections.inventory import coverage
    from core.reporting.day1 import KeptRecordError

    if crown_jewel is not None:
        # Names need the site's permission; the same refusal whatever the name.
        missing = await asyncio.to_thread(
            missing_permission, current_user.user_id, "platform.read"
        )
        if missing:
            raise HTTPException(
                status_code=403,
                detail=f"Reading a crown jewel's paths needs {missing}.",
            )
        if not crown_jewel.strip():
            raise HTTPException(status_code=422, detail="crown_jewel is empty.")

    try:
        wanted = coverage.technique_ids(techniques or ())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    try:
        return await coverage.read(
            by_layer,
            scope,
            wanted,
            None,
            compare_to,
            record_id,
            history,
            crown_jewel.strip() if crown_jewel else None,
            flaws=crown_jewel is None
            or not await asyncio.to_thread(
                missing_permission, current_user.user_id, "findings.read"
            ),
        )
    except KeptRecordError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc))


@router.get("/overlay-only")
def get_overlay_only():
    """Live overlay copies no SIEM rule runs: only Vigil detects with these,
    so Stop halts their detection. Read-only."""
    from core.detections.inventory import rollout

    return {"rules": rollout.overlay_only()}


class DeployOverlayRequest(BaseModel):
    """Which live overlay-only rules to deploy; none means all of them."""

    rule_ids: Optional[List[int]] = None


@router.post("/overlay-only/deploy", dependencies=_SETTINGS_WRITE)
def deploy_overlay_only(
    body: DeployOverlayRequest,
    user: User = Depends(get_current_active_user),
):
    """Open the deploy pull request now, as the rollout sweep would, into the
    deploy target for each live rule only Vigil runs (these, or all); a failed
    one is tried again. Says what each came to and why others were skipped."""
    from core.auth.permissions import username_has_permission
    from core.detections.inventory import rollout

    # Each outcome's trail row is written with its checks['deploy'], as this user.
    # Under Assist, someone who may approve is the approval; others are asked for.
    return rollout.deploy_overlay_only(
        body.rule_ids,
        actor=user.username,
        approver=username_has_permission(user.username, "ai_decisions.approve"),
    )


class AddExceptionRequest(BaseModel):
    """A customer-specific exception: every {field: value} pair must match."""

    match: Dict[str, Any]
    note: str


def _edited(result: Dict[str, Any]) -> Dict[str, Any]:
    """``edit_exception``'s result, its error as a 4xx carrying the same text."""
    error = result.get("error")
    if not error:
        return result
    if error.startswith(("No detection rule", "No exception")):
        status = 404
    elif "already" in error:
        status = 409
    else:
        status = 400
    raise HTTPException(status_code=status, detail=error)


@router.get("/rules/{rule_id}")
def get_rule(rule_id: int):
    """One listed rule copy: its latest version's query, parsed content and
    description, and that version's stored checks (lint, replay, runs, shadow
    and the rest); an overlay copy also carries its stage rows with their proof.
    Read-only."""
    rule = catalog.rule_detail(rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"No detection rule {rule_id}")
    return rule


@router.get("/enforcements")
def get_enforcements():
    """Per Tetragon or SecLang rule id: the act's ``kind``, how many workloads
    (``contain_workload``) or hosts (a rule-shaped ``block_request``) an act
    under it was carried out on, each one's span (carried out, undone or in
    force, seconds), how many of those a person undid, and the latest undo
    (who, when, on which, its reason), and how its contain_workload tests went:
    ``held``, ``failed`` and ``latest_test`` (workload, outcome, run_id, at).
    Read from the approval rows; read-only (#7573, #7680, #7677)."""
    from core.response.enforce_record import enforcements

    try:
        return {"rules": {str(k): v for k, v in enforcements().items()}}
    except Exception as exc:
        logger.exception("enforcements not read")
        raise HTTPException(
            status_code=503, detail="Could not read the enforcements"
        ) from exc


@router.get("/rules/{rule_id}/stages")
def get_rule_stages(rule_id: int):
    """A rule's stage rows, newest first: version, from and to stage, actor,
    reason, the earlier copies that version was saved to replace, and time;
    ``hold`` per row, as the row wrote it (null when it set none); ``held``,
    whether a person's Revert or switch off holds it; and ``replaced_by``,
    the rules saved to replace it. Read-only."""
    try:
        return {"rule_id": rule_id, **stages.history(rule_id)}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))


class StageChangeRequest(BaseModel):
    """Why a person reverts a rule, switches it off or on, releases its hold, or
    approves it as coverage."""

    reason: str = Field(min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("reason must not be blank")
        return value


def _stage_change(change, rule_id: int, body: StageChangeRequest, user: User):
    from core.agents.attribution import principal_id_for_username

    who = (user.username, principal_id_for_username(user.username) or user.username)
    try:
        return change(rule_id, who, body.reason.strip())
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.post(
    "/rules/{rule_id}/revert",
    dependencies=[
        *_SETTINGS_WRITE,
        step_up.gate("detections.write", "revert a detection"),
    ],
)
def revert_rule(
    rule_id: int,
    body: StageChangeRequest,
    current_user: User = Depends(get_current_active_user),
):
    """Moves a live rule back to shadow and holds it there: the rollout does
    not promote it again until a person releases it."""
    return _stage_change(stages.revert, rule_id, body, current_user)


@router.post("/rules/{rule_id}/switch-off", dependencies=_SETTINGS_WRITE)
def switch_off_rule(
    rule_id: int,
    body: StageChangeRequest,
    request: Request,
    current_user: User = Depends(get_current_active_user),
):
    """Switches a shadow or live rule off and holds it there; a later version
    waits in shadow until a person releases the hold. Switching a live rule off
    takes it out of production, so a person confirms it's them as for Revert
    (agents and service accounts are not asked); the next rollout sweep closes
    its open deploy PR. A shadow rule needs no confirmation. A rule that is
    neither is refused with 409."""
    live = stages.stage_of(rule_id) == "live"
    if live:
        step_up.check(request, current_user.user_id, "switch off a live detection")
    # Read in shadow: a copy promoted since is refused, not switched off unconfirmed.
    change = functools.partial(stages.switch_off, live=live)
    return _stage_change(change, rule_id, body, current_user)


@router.post("/rules/{rule_id}/switch-on", dependencies=_SETTINGS_WRITE)
def switch_on_rule(
    rule_id: int,
    body: StageChangeRequest,
    current_user: User = Depends(get_current_active_user),
):
    """Switches an off rule back on: it returns to shadow with no hold, and the
    normal rollout applies. A rule that is not off, whose source was removed, or
    whose latest version fails lint is refused with 409."""
    return _stage_change(stages.switch_on, rule_id, body, current_user)


@router.post("/rules/{rule_id}/release", dependencies=_SETTINGS_WRITE)
def release_rule(
    rule_id: int,
    body: StageChangeRequest,
    current_user: User = Depends(get_current_active_user),
):
    """Lifts a person's hold, leaving the rule in its current stage; the normal
    rollout applies again. An off rule is refused with 409: switch it on."""
    return _stage_change(stages.release, rule_id, body, current_user)


@router.post("/rules/{rule_id}/approve", dependencies=_SETTINGS_WRITE)
def approve_rule(
    rule_id: int,
    body: StageChangeRequest,
    current_user: User = Depends(get_current_active_user),
):
    """Makes a repo or local rule's latest version count as coverage although the
    import check holds it (a KQL rule, absent fields, no check can judge it). A
    version failing lint, or one not held, is refused with 409; the next version
    is held again."""
    return _stage_change(import_check.approve, rule_id, body, current_user)


@router.get("/rules/{rule_id}/findings")
def get_rule_findings(rule_id: int):
    """The findings a rule copy fired in the fires window, newest first, as the
    rules list counts them. Read-only."""
    return catalog.rule_findings(rule_id)


class ProofCardRequest(BaseModel):
    """What to export: these rules, or (none) every live rule with coverage."""

    rule_ids: Optional[List[int]] = Field(
        default=None, min_length=1, max_length=proof_card.MAX_RULES
    )


# --- Engagements: an attack Vigil did not start, recorded and scored (#5396) ---


class EngagementRequest(BaseModel):
    """An engagement's window, scope (site selectors: ``cidr:`` or an Entity
    Key), listed emulation hosts added to it, and where the attacker runs from."""

    name: str = Field(min_length=1, max_length=200)
    start: str
    end: str
    scope: List[str] = Field(default_factory=list, max_length=200)
    emulation_hosts: List[str] = Field(default_factory=list, max_length=200)
    attacker: List[str] = Field(default_factory=list, max_length=200)


class EngagementChange(BaseModel):
    """Only the fields given change; ``emulation_hosts`` adds to the scope."""

    name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    start: Optional[str] = None
    end: Optional[str] = None
    scope: Optional[List[str]] = Field(default=None, max_length=200)
    emulation_hosts: List[str] = Field(default_factory=list, max_length=200)
    attacker: Optional[List[str]] = Field(default=None, max_length=200)


class EngagementSteps(BaseModel):
    """Steps in the published step shape (docs/emulators.md), plus the
    engagement-only fields: ``address``, ``subject`` (one Entity Key such as
    ``user:svc-agent@corp``, beside or instead of hostname/address), ``campaign``,
    ``parent``, ``agent`` and ``action``."""

    steps: List[Any]


def _engagement_who(user: User) -> tuple:
    from core.agents.attribution import principal_id_for_username

    return (user.username, principal_id_for_username(user.username) or user.username)


def _engagement_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@router.get("/engagements")
def list_engagements(limit: int = Query(default=100, ge=1, le=500)):
    """The newest engagements, each with its kept and set-aside step counts."""
    from core.detections import engagements

    return engagements.list_engagements(limit)


@router.post("/engagements", dependencies=_SETTINGS_WRITE)
def record_engagement(
    body: EngagementRequest, current_user: User = Depends(get_current_active_user)
):
    """Record an engagement. It authorizes nothing. The answer names every
    declared crown jewel its scope touches; none is refused. Audited."""
    from core.detections import engagements

    return _engagement_call(
        engagements.record,
        _engagement_who(current_user),
        body.name,
        body.start,
        body.end,
        body.scope,
        body.attacker,
        body.emulation_hosts,
    )


class EngagementDraft(BaseModel):
    """A draft engagement as the console's form holds it; any field may be blank.
    The limits are EngagementRequest's, so a draft it would refuse is refused here."""

    name: str = Field(default="", max_length=200)
    start: str = ""
    end: str = ""
    scope: List[str] = Field(default_factory=list, max_length=200)
    emulation_hosts: List[str] = Field(default_factory=list, max_length=200)
    attacker: List[str] = Field(default_factory=list, max_length=200)


@router.post("/engagements/check", dependencies=_SETTINGS_WRITE)
def check_engagement(body: EngagementDraft):
    """Read a draft as recording it would: each field that would be refused,
    with why, and the crown jewels its scope touches (none is refused). Stores
    nothing; not audited."""
    from core.detections import engagements

    return engagements.check(
        body.name,
        body.start,
        body.end,
        body.scope,
        body.attacker,
        body.emulation_hosts,
    )


@router.get("/engagements/{engagement_id}")
async def read_engagement(
    engagement_id: str,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    verdict: Optional[Literal["rule", "loglm", "both", "missed", "unknown"]] = None,
    compare_to: Optional[str] = Query(default=None, max_length=64),
):
    """The engagement; its kept steps counted by verdict (and unknown ones by
    reason), with one page of them; what was set aside and why; what each layer
    raised in its window naming an in-scope entity or a declared attacker
    address; ``by_layer``, the map over its own techniques; and ``paths``, one
    per campaign. Steps unknown for LAG or a cut-off read are scored again
    first; every other verdict is as stored. ``compare_to``, another engagement,
    adds ``comparison``: cells, whether the scopes are equal, and both sides'
    path figures. Nothing about it is stored."""
    from core.detections import engagements

    try:
        return await engagements.result(
            engagement_id, offset, limit, verdict, compare_to
        )
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@router.patch("/engagements/{engagement_id}", dependencies=_SETTINGS_WRITE)
def change_engagement(
    engagement_id: str,
    body: EngagementChange,
    current_user: User = Depends(get_current_active_user),
):
    """Change an engagement. A new window or scope sorts every stored step again
    and scores the ones it now keeps. Audited."""
    from core.detections import engagements

    return _engagement_call(
        engagements.change,
        _engagement_who(current_user),
        engagement_id,
        body.name,
        body.start,
        body.end,
        body.scope,
        body.attacker,
        body.emulation_hosts,
    )


@router.post("/engagements/{engagement_id}/end", dependencies=_SETTINGS_WRITE)
def end_engagement(
    engagement_id: str, current_user: User = Depends(get_current_active_user)
):
    """End an engagement now; steps may still be imported. Audited."""
    from core.detections import engagements

    return _engagement_call(
        engagements.end, _engagement_who(current_user), engagement_id
    )


@router.post("/engagements/{engagement_id}/steps", dependencies=_SETTINGS_WRITE)
def import_engagement_steps(
    engagement_id: str,
    body: EngagementSteps,
    current_user: User = Depends(get_current_active_user),
):
    """Import the attacker's steps: up to 2,000 per post and 20,000 per
    engagement, refused whole over either with the count and limit named. A step
    names a ``hostname``, ``address`` and/or ``subject`` (one Entity Key, e.g. an
    agent's ``user:`` identity or its MCP server's ``url:``); with none it is set
    aside. Says how many were taken, set aside and refused. Audited."""
    from core.detections import engagements

    return _engagement_call(
        engagements.import_steps,
        _engagement_who(current_user),
        engagement_id,
        body.steps,
    )


@router.post("/proof-card")
def export_proof_card(
    body: ProofCardRequest, user: User = Depends(get_current_active_user)
):
    """A zip of the proof card: proof-card.json (proof-card/v1), its Ed25519
    signature, a PDF of the same data, and the public key. Read-only on the
    inventory; makes the instance's signing key on first use. The trail records
    each export, and the key's making, as this user."""
    try:
        card, data = proof_card.export(body.rule_ids, actor=user.user_id)
    except signing_key.SigningKeyUnavailable as e:
        raise HTTPException(status_code=503, detail=str(e))
    stamp = card["exported_at"][:19].replace(":", "").replace("-", "")
    return Response(
        content=data,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="vigil-proof-card_{card["kind"]}_{stamp}.zip"'
        },
    )


@router.get("/proof-card/key")
def get_proof_card_key(user: User = Depends(get_current_active_user)):
    """The public key proof cards are signed with, and its id; made on first
    use, which the trail records as this user."""
    try:
        return signing_key.public_key(actor=user.user_id)
    except signing_key.SigningKeyUnavailable as e:
        raise HTTPException(status_code=503, detail=str(e))


def _audited_write_gate(attempted: str):
    """The detections.write gate, with a refusal on the audit trail: a skill
    carries a rule's queries, exceptions and proof out of this Vigil."""
    inner = require_permission("detections.write")

    def _check(request: Request, user: User = Depends(get_current_user)) -> User:
        try:
            return inner(request, user)
        except HTTPException as exc:
            if exc.status_code == 403:
                trail_events.refused(
                    "auth.denied", actor=user.principal_id, attempted=attempted
                )
            raise

    # Introspectable by the role x route matrix test, as require_permission's is.
    _check.permission, _check.unsafe_only = "detections.write", False  # type: ignore[attr-defined]
    return Depends(_check)


@router.post(
    "/rules/{rule_id}/detection-skill",
    dependencies=[_audited_write_gate("detection_skill.export")],
)
def export_detection_skill(rule_id: int, user: User = Depends(get_current_active_user)):
    """A zip of the rule as a Detection Skill: each copy's file, its exceptions
    and its signed proof card, signed together. ``rule_id`` is any of the rule's
    overlay copies, or a SIEM copy linked to one. The trail records the export
    as this user."""
    try:
        manifest, data = detection_skill.export(rule_id, actor=user.user_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except detection_skill.Refused as e:
        raise HTTPException(status_code=400, detail=str(e))
    except signing_key.SigningKeyUnavailable as e:
        raise HTTPException(status_code=503, detail=str(e))
    stamp = manifest["exported_at"][:19].replace(":", "").replace("-", "")
    return Response(
        content=data,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="vigil-detection-skill_{rule_id}_{stamp}.zip"'
        },
    )


def _events(raw: Optional[str], name: str) -> Optional[list]:
    if not raw:
        return None
    try:
        events = json.loads(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"{name} is not valid JSON")
    if not isinstance(events, list):
        raise HTTPException(status_code=400, detail=f"{name} must be a JSON list")
    return events


def _event_ids(raw: Optional[str]) -> Optional[dict]:
    if not raw:
        return None
    try:
        ids = json.loads(raw)
    except ValueError:
        raise HTTPException(
            status_code=400, detail="proven_event_ids is not valid JSON"
        )
    if not isinstance(ids, dict):
        raise HTTPException(
            status_code=400,
            detail='proven_event_ids must be a JSON object: {"splunk": [...], "elastic": [...]}',
        )
    return ids


@router.post("/detection-skill/import", dependencies=_SETTINGS_WRITE)
async def import_detection_skill(
    file: UploadFile = File(...),
    public_key_pem: str = Form("", max_length=4096),
    proven_event_ids: Optional[str] = Form(None),
    ruled_out_events: Optional[str] = Form(None),
    user: User = Depends(get_current_active_user),
):
    """Import a Detection Skill zip as a new rule, in shadow. ``public_key_pem``
    is the exporting Vigil's key (its GET /proof-card/key); ``proven_event_ids``
    (a JSON object of SIEM -> event ids) and ``ruled_out_events`` (a JSON list)
    prove the copies on the SIEM as a new rule's save does. Refused, with
    the reason, on a failed signature, hash, lint or replay. The trail records
    the import, or its refusal, as this user."""
    data = await file.read(detection_skill.MAX_ZIP_BYTES + 1)
    result = await asyncio.to_thread(
        detection_skill.import_skill,
        data,
        public_key_pem,
        user.user_id,
        user.username,
        _event_ids(proven_event_ids),
        _events(ruled_out_events, "ruled_out_events"),
    )
    if result.get("error") and not result.get("saved"):
        raise HTTPException(status_code=400, detail=result["error"])
    return result


@router.get("/rules/{rule_id}/exceptions")
def get_rule_exceptions(rule_id: int):
    """An overlay copy's exceptions, active and removed, each with its per-day
    matches; ``handed_off`` when a SIEM copy runs the rule, so Vigil applies none."""
    try:
        return exceptions.of_copy(rule_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get(
    "/rules/{rule_id}/kept-events",
    dependencies=[Depends(require_permission("findings.read"))],
)
def get_rule_kept_events(rule_id: int):
    """The events kept as an overlay copy's proof at save, each whole, with the
    active exception ids that match it (``dropped_by``) and, on a Sigma copy,
    whether its current form still matches (``form_matches``), as the kept check
    judges them. Event content, so ``findings.read`` too. Read-only."""
    from core.detections import proof_events

    with unit_of_work() as session:
        kept = proof_events.events(session, rule_id)
    if kept is None:
        raise HTTPException(status_code=404, detail=f"No detection rule {rule_id}")
    return {"rule_id": rule_id, "events": kept}


@router.post("/rules/{rule_id}/exceptions", dependencies=_SETTINGS_WRITE)
def add_rule_exception(
    rule_id: int,
    request: AddExceptionRequest,
    current_user: User = Depends(get_current_active_user),
):
    """Add an exception to an overlay copy, attributed to the signed-in user."""
    with acting_as(current_user.username):
        return _edited(
            exceptions.edit_exception(
                "add", rule_id=rule_id, match=request.match, note=request.note
            )
        )


@router.delete(
    "/rules/{rule_id}/exceptions/{exception_id}", dependencies=_SETTINGS_WRITE
)
def remove_rule_exception(
    rule_id: int,
    exception_id: int,
    reason: str = Query(max_length=2000),
    current_user: User = Depends(get_current_active_user),
):
    """Remove (soft) one of an overlay copy's exceptions, with a reason."""
    if exceptions.rule_of(exception_id) != rule_id:
        raise HTTPException(
            status_code=404,
            detail=f"No exception {exception_id} on rule {rule_id}",
        )
    with acting_as(current_user.username):
        return _edited(
            exceptions.edit_exception(
                "remove", exception_id=exception_id, reason=reason
            )
        )


@router.get("/mcp-env")
def get_mcp_env(
    service: DetectionRulesService = Depends(provide_detection_rules),
):
    """
    Get the environment variables that would be passed to the Security-Detections-MCP server.

    Returns:
        Dictionary of environment variable names to their values
    """
    env_vars = service.get_mcp_env_vars()
    return {"env_vars": env_vars}


@router.post("/reload", dependencies=_SETTINGS_WRITE)
async def reload_service(
    service: DetectionRulesService = Depends(provide_detection_rules),
    mcp_client=Depends(provide_mcp_client),
    registry: MCPRegistry = Depends(provide_mcp_registry),
):
    """
    Reload the detection rules service (re-reads config and rescans all sources),
    syncs every source into the detection rule tables, and restarts the
    security-detections MCP server.

    Returns:
        Success status with updated stats and what the sync wrote per source
    """
    await asyncio.to_thread(service.reload)
    reports = await asyncio.to_thread(sync_repos)

    # Restart the MCP server
    await _restart_security_detections_mcp(mcp_client, service, registry)

    stats = await asyncio.to_thread(service.get_stats)
    return {
        "success": True,
        "stats": stats,
        "sync": [asdict(report) for report in reports],
    }


def _sync_detection_rules() -> None:
    """Sync after a source changed. Runs after the response; a failure is only logged."""
    try:
        sync_repos()
    except Exception as e:  # noqa: BLE001 -- the hourly daemon sync retries
        logger.warning(f"Detection rule sync failed: {e}")


async def _restart_security_detections_mcp(
    mcp_client, service: DetectionRulesService, registry: MCPRegistry
):
    """
    Restart the security-detections MCP server to pick up new/updated rule sources.
    This triggers a re-index of all detection rules in the MCP server.
    """
    try:
        if mcp_client and mcp_client.mcp_service:
            mcp_service = mcp_client.mcp_service
            server_name = "security-detections"

            if server_name in mcp_service.servers:
                # Update the server's env vars with latest paths from detection_rules_service
                env_vars = service.get_mcp_env_vars()

                server = mcp_service.servers[server_name]
                server.env.update(env_vars)

                # Restart, not disable: a failed reconnect must not hide tools.
                await mcp_client.disconnect_from_server(server_name)
                reconnected = await mcp_client.connect_to_server(
                    server_name, persistent=True
                )
                if reconnected:
                    try:
                        register_connected(registry, mcp_client, server_name)
                    except Exception as exc:  # noqa: BLE001
                        logger.debug(
                            "MCP registry register during restart failed for %s: %s",
                            server_name,
                            exc,
                        )

                logger.info(f"Restarted {server_name} MCP server with updated env vars")
            else:
                logger.warning(f"MCP server '{server_name}' not found in service")
    except Exception as e:
        logger.warning(f"Could not restart security-detections MCP: {e}")
