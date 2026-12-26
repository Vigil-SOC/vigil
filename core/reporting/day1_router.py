"""Day 1 Report: the latest record, Home's line, an on-demand run, and module switches.

The page is read under ``platform.read``. The visibility module is included
only when the caller holds ``integrations.read``, and coverage only with
``detections.read``. Each settings check is included only when the caller
holds that check's permission. The stored record stays complete. Running one,
turning a module on or off, and setting how often it runs again take
``platform.write``.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Literal, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from core.auth.permissions import require_permission
from core.deps import provide_process_health
from core.platform.process_health import ProcessHealth
from core.reporting import identity_counts, kev_hosts
from core.reporting.checks import IDENTITY, KEV, MODULES
from core.reporting.day1 import read_record, run_on_demand, status
from core.reporting.enablement import (
    RECURRING_MAX_DAYS,
    disabled_module_ids,
    recurring_days,
    set_module_enabled,
    set_recurring_days,
)
from core.reporting.forecast import Day1Forecast
from core.routing import Auth, RouterMeta
from core.storage.models import User

logger = logging.getLogger(__name__)

router = APIRouter()

NO_REPORT = "No Day 1 Report yet."

ROUTER_META = RouterMeta(
    prefix="/api/day1-report",
    tags=["day1-report"],
    auth=Auth.REQUIRED,
)


class Day1Provider(BaseModel):
    """One provider type the model components reach. Never an address or key."""

    provider_type: str
    # The class from core.llm.residency; the console labels it.
    residency: str
    reason: Optional[str] = None
    components: List[str] = Field(default_factory=list)
    statements: List[str] = Field(default_factory=list)
    self_hosted_by: Optional[str] = None
    self_hosted_at: Optional[str] = None


class Day1Evidence(BaseModel):
    fix: Optional[str] = None
    source_id: Optional[str] = None
    brings: Optional[str] = None
    state: Optional[str] = None
    last_data: Optional[str] = None
    labels: List[str] = Field(default_factory=list)
    comparison: Optional[str] = None
    screen: Optional[str] = None
    prerequisites: List[str] = Field(default_factory=list)
    coverage: Optional[str] = None
    # Where model processing runs: the providers reached, and the unscored
    # CJIS sentence for counsel.
    providers: List[Day1Provider] = Field(default_factory=list)
    counsel: Optional[str] = None
    # When a coverage check was stored, or when a host-count read finished.
    # The section shows it as the result's age.
    checked_at: Optional[str] = None
    # Host-count integers. Unset when that read did not cover the list.
    listed: Optional[int] = None
    days_7_to_30: Optional[int] = None
    over_30_days: Optional[int] = None
    never_connected: Optional[int] = None
    degraded: Optional[int] = None
    # Security Hub reach: member accounts by state, and the aggregator's linking
    # mode with a count of Regions. Counts only; no account or Region is named.
    members: Optional[int] = None
    members_reaching: Optional[int] = None
    members_not_yet: Optional[int] = None
    members_other: Optional[int] = None
    linking_mode: Optional[str] = None
    linked_regions: Optional[int] = None
    excluded_regions: Optional[int] = None
    # Site counts. Unset when that check was not checked.
    checked: Optional[int] = None
    unseen: Optional[int] = None
    outside: Optional[int] = None
    unowned: Optional[int] = None
    undeclared: Optional[int] = None
    # Systems of record's records (#5426): sharing no Entity Key with a host a
    # sensor listed, and with nothing to match on. Unset when not checked.
    unmatched: Optional[int] = None
    nothing_to_match: Optional[int] = None
    # A crown jewel's declared dependencies the seen check counted (#5840).
    dependencies: Optional[int] = None
    dependencies_unseen: Optional[int] = None
    # The role check (#5840): systems of record's stated roles against the
    # declared ones. Counts only; the run before's are in its reason.
    agrees: Optional[int] = None
    differs: Optional[int] = None
    not_stated: Optional[int] = None
    # Deployment Hardening, from the survey (#5533): the workload a check is
    # about, the documented exception it passed under, how many items failed,
    # and a source that applies to this install's declared kind (DISA).
    workload: Optional[str] = None
    exception: Optional[str] = None
    count: Optional[int] = None
    also_applies: List[str] = Field(default_factory=list)
    # The rule the check applies, with its source, clause and date checked.
    rule: Optional[str] = None
    # Known-exploited vulnerabilities (#5915): totals naming no CVE and no host.
    entries: Optional[int] = None
    hosts: Optional[int] = None
    ransomware: Optional[int] = None
    covered: Optional[int] = None
    # Records stored before #5918; later ones count every vendor's in set_aside.
    under_evaluation: Optional[int] = None
    # Records the vendor set aside (#5918), hosts its sensor doesn't cover, and
    # "unverified: not yet run against a real <vendor> tenant" until one has been.
    set_aside: Optional[int] = None
    uncovered: Optional[int] = None
    unverified: Optional[str] = None
    # The KEV copy matched against: its release, how it arrived, its stale
    # text and how many entries it removed; and the source's last complete read.
    release: Optional[str] = None
    arrived: Optional[str] = None
    stale: Optional[str] = None
    removed: Optional[int] = None
    refreshed_at: Optional[str] = None
    # Identity counts (#6168): enabled admins read, those with no MFA method
    # registered or no registration record, guest admins (apart), accounts read
    # of the tenant's total, and the stale period counted. Members and guests
    # of the stale count are `members` and `guests`. Counts only.
    admins: Optional[int] = None
    unregistered: Optional[int] = None
    no_record: Optional[int] = None
    guests: Optional[int] = None
    eligible_unread: Optional[bool] = None
    period_days: Optional[int] = None
    read: Optional[int] = None
    total: Optional[int] = None
    # Decoy checks (#6355): crown jewels with no confirmed decoy on any path,
    # and declared decoys with how many are not confirmed. Counts only.
    no_decoy: Optional[int] = None
    decoys: Optional[int] = None
    unconfirmed: Optional[int] = None


class Day1Comparison(BaseModel):
    kind: Literal["new", "fixed", "unchanged", "not_in_compared_run", "named"]
    prior_outcome: Optional[
        Literal["pass", "fail", "not_checked", "needs_a_person", "no_value"]
    ] = None
    prior_evidence: Optional[Day1Evidence] = None
    # Set when the outcome changed because a cited value or a kind moved.
    change: Optional[str] = None


class Day1Proposed(BaseModel):
    cited_value: str
    source_id: str
    scope: str


class Day1Check(BaseModel):
    id: str
    module: str
    outcome: Literal["pass", "fail", "not_checked", "needs_a_person", "no_value"]
    reason: str
    evidence: Day1Evidence = Field(default_factory=Day1Evidence)
    comparison: Optional[Day1Comparison] = None
    cited_value: Optional[str] = None
    source_id: Optional[str] = None
    clause: Optional[str] = None
    link: Optional[str] = None
    date_checked: Optional[str] = None
    scope: Optional[str] = None
    proposed: List[Day1Proposed] = Field(default_factory=list)
    gap: Optional[str] = None
    window: Optional[str] = None


class Day1Selection(BaseModel):
    jurisdictions: List[str] = Field(default_factory=list)
    kinds: List[str] = Field(default_factory=list)
    unreadable: Optional[str] = None


class Day1Listed(BaseModel):
    source_id: str
    brings: str


class HistoryWindow(BaseModel):
    source: str
    start: str
    end: str
    outside: int


class HistoryImportRead(BaseModel):
    id: str
    source: str
    imported_at: str
    has_ticket_detail: bool
    included: bool
    note: Optional[str] = None
    left_out: List[str] = Field(default_factory=list)
    unmapped: List[str] = Field(default_factory=list)
    unmapped_note: Optional[str] = None
    unmapped_count: int = 0
    bulk_not_tested: Optional[int] = None


class HistoryFigure(BaseModel):
    label: str
    k: int
    n: int
    kind: Literal["measured", "estimated"]
    definition: str
    window_start: str
    window_end: str
    low: Optional[float] = None
    high: Optional[float] = None


class HistoryBand(BaseModel):
    label: str
    count: int


class HistoryTime(BaseModel):
    definition: str
    kind: Literal["measured", "estimated"]
    window_start: str
    window_end: str
    count: int
    opened_missing: int
    median: Optional[str] = None
    p90: Optional[str] = None
    bands: Optional[List[HistoryBand]] = None


class HistoryBulk(HistoryFigure):
    not_tested: List[str] = Field(default_factory=list)


class HistoryPerDay(BaseModel):
    count: int
    span_days: float
    per_day: Optional[float] = None
    kind: Literal["measured", "estimated"]
    definition: str
    window_start: str
    window_end: str


class HistorySeverity(BaseModel):
    severity: str
    closures: int
    dispositions: List[HistoryFigure] = Field(default_factory=list)
    time_to_close: List[HistoryTime] = Field(default_factory=list)
    bulk: HistoryBulk
    per_day: HistoryPerDay


class HistorySource(BaseModel):
    source: str
    window_start: str
    window_end: str
    outside: int
    closures: int
    dispositions: List[HistoryFigure] = Field(default_factory=list)
    time_to_close: List[HistoryTime] = Field(default_factory=list)
    bulk: HistoryBulk
    per_day: HistoryPerDay
    by_severity: List[HistorySeverity] = Field(default_factory=list)


class HistoryRecheckEntry(BaseModel):
    ticket: str
    source: str
    closed_at: str
    disposition: str
    severity: str
    reasons: List[str] = Field(default_factory=list)
    title: Optional[str] = None
    text_note: Optional[str] = None


class HistoryTuningEntry(BaseModel):
    group: Literal["rule", "title", "entity"]
    rule_id: Optional[str] = None
    ticket: Optional[str] = None
    label: Optional[str] = None
    entity_type: Optional[str] = None
    text_note: Optional[str] = None
    source: str
    window_start: str
    window_end: str
    judged: int
    true_positives: int
    low: Optional[float] = None
    high: Optional[float] = None
    kind: Literal["measured", "estimated"]
    definition: str
    where: str
    exclude_link: Optional[str] = None
    exclude_note: Optional[str] = None


class HistoryBefore(BaseModel):
    not_checked: Optional[str] = None
    how: Optional[str] = None
    notes: List[str] = Field(default_factory=list)
    imports: List[HistoryImportRead] = Field(default_factory=list)
    windows: List[HistoryWindow] = Field(default_factory=list)
    sources: List[HistorySource] = Field(default_factory=list)


class HistoryRecheck(BaseModel):
    not_checked: Optional[str] = None
    how: Optional[str] = None
    notes: List[str] = Field(default_factory=list)
    imports: List[HistoryImportRead] = Field(default_factory=list)
    windows: List[HistoryWindow] = Field(default_factory=list)
    total: Optional[int] = None
    entries: List[HistoryRecheckEntry] = Field(default_factory=list)


class HistoryTuning(BaseModel):
    not_checked: Optional[str] = None
    how: Optional[str] = None
    notes: List[str] = Field(default_factory=list)
    imports: List[HistoryImportRead] = Field(default_factory=list)
    windows: List[HistoryWindow] = Field(default_factory=list)
    candidates: List[HistoryTuningEntry] = Field(default_factory=list)


CappedGroupName = Literal["top", "control"]
CappedDirectionName = Literal[
    "not_real_not_real",
    "not_real_real",
    "undetermined_real",
    "undetermined_not_real",
    "not_real_undetermined",
    "undetermined_undetermined",
    "could_not",
]


class CappedDirection(BaseModel):
    direction: CappedDirectionName
    k: int
    low: Optional[float] = None
    high: Optional[float] = None


class CappedTicket(BaseModel):
    ticket: str
    source: str
    group: CappedGroupName
    direction: CappedDirectionName
    reason: Optional[str] = None
    title: Optional[str] = None
    entities: List[str] = Field(default_factory=list)
    text_note: Optional[str] = None


class CappedCost(BaseModel):
    runs: int = 0
    calls: Optional[int] = None
    wall_ms: Optional[int] = None
    dollars: Optional[float] = None
    priced_at_zero: bool = False
    local_model: bool = False
    unpriced: bool = False
    unread: bool = False


class CappedGroup(BaseModel):
    group: CappedGroupName
    n: int
    rows: List[CappedDirection] = Field(default_factory=list)
    after_close: int = 0
    approximate: int = 0
    tickets: List[CappedTicket] = Field(default_factory=list)


class CappedBatch(BaseModel):
    batch_id: str
    status: str
    groups: List[CappedGroup] = Field(default_factory=list)
    cost: CappedCost


class HistoryCappedRecheck(BaseModel):
    not_checked: Optional[str] = None
    how: Optional[str] = None
    awaiting_list: bool = False
    none_run: bool = False
    open_only: bool = False
    finished: Optional[CappedBatch] = None
    stopped: Optional[CappedBatch] = None


class LayerMove(BaseModel):
    technique: str
    name: Optional[str] = None
    layer: str
    # changed: to or from prevented on the combined row, neither better nor worse.
    kind: Literal[
        "improved", "regressed", "newly_scored", "no_longer_scored", "changed"
    ]
    # Null on the side that has no such cell.
    before: Optional[str] = None
    after: Optional[str] = None


class LayerCounts(BaseModel):
    improved: int
    regressed: int
    newly_scored: int
    no_longer_scored: int
    changed: int
    unchanged: int
    not_compared: int


class LayersComparison(BaseModel):
    counts: LayerCounts
    moves: List[LayerMove] = Field(default_factory=list)


class KevHost(BaseModel):
    host: str
    short_name: str
    source: str
    # Whether the offer pass would hunt it ("due") or what holds it, read live. Set
    # only on a detected entry's host.
    hunt: Optional[str] = None
    # Its newest hunt's outcome and Case link, read live for this reader; "hunt on a Case
    # you can't read" (no link) for a Case they may not read. Never stored.
    result: Optional[str] = None
    case_link: Optional[str] = None


class KevDraft(BaseModel):
    # The draft's stage in words, or why there is none.
    state: str
    # The Detections link and the CVE the draft was raised for, when a proposal exists.
    link: Optional[str] = None
    cve: Optional[str] = None


class KevTechnique(BaseModel):
    technique: str
    # The technique the flaw is exploited through, rather than an impact technique.
    exploitation: bool
    # None when no ATT&CK release has the technique (``release`` says so).
    covered: Optional[bool] = None
    coverage: Optional[str] = None
    release: Optional[str] = None
    # None without ``detections.read`` (the entry's ``draft_needs``) or when none is due.
    draft: Optional[KevDraft] = None


class KevFollow(BaseModel):
    """What became of an entry, read live; repeated on each source's row for the CVE."""

    # "not mapped (CTID, <date>)" when CTID doesn't map the entry.
    unmapped: Optional[str] = None
    techniques: List[KevTechnique] = Field(default_factory=list)
    # The permission the draft side needs, when the reader lacks it.
    draft_needs: Optional[str] = None


class KevEntry(BaseModel):
    cve: str
    ransomware: bool
    # "detected", or the vendor's own label for a record it set aside
    # ("under evaluation in Wazuh", "suppressed in CrowdStrike").
    state: str
    hosts: List[KevHost]
    # Only a detected entry has them; a set-aside one gains none.
    follow: Optional[KevFollow] = None
    hunt: Optional[str] = None
    # Set only while a catalog beside CISA's is held: "CISA KEV (2024-01-01), …" and
    # "Known (CISA KEV)" / "Unknown" / "not stated by <names>".
    listed_by: Optional[str] = None
    ransomware_use: Optional[str] = None
    # Asserted only with a weaker word ("suspected"), which ``state`` carries: not counted.
    held: bool = False


class KevRankedEntry(BaseModel):
    cve: str
    # A catalog's knownRansomwareCampaignUse is Known; anything else reads Unknown.
    ransomware: bool
    listed_by: Optional[str] = None
    ransomware_use: Optional[str] = None


class KevOtherEntry(BaseModel):
    cve: str
    # The vendor's own label ("suppressed in CrowdStrike"), or a held entry's word; not ranked.
    state: str
    listed_by: Optional[str] = None


class KevFindings(BaseModel):
    count: int
    critical: int
    high: int
    medium: int
    low: int


class KevRankedHost(BaseModel):
    host: str
    short_name: str
    ransomware: bool
    entries: List[KevRankedEntry]
    other: List[KevOtherEntry] = Field(default_factory=list)
    findings: KevFindings
    # critical x10, high x5, medium x2, low x1, as the analytics ranking weights them.
    score: int
    # A declared crown jewel's name; shown beside the host, never moves it.
    crown_jewel: Optional[str] = None


class KevSourceList(BaseModel):
    source: str
    label: str
    # Set instead of a list when the last complete read isn't served.
    not_checked: Optional[str] = None
    # "unverified: not yet run against a real <vendor> tenant", until one has been.
    unverified: Optional[str] = None
    refreshed_at: Optional[str] = None
    release: Optional[str] = None
    copy_notes: Optional[str] = None
    covered: Optional[int] = None
    # Registered hosts the read didn't cover; None when not counted.
    uncovered: Optional[int] = None
    entries: List[KevEntry] = Field(default_factory=list)
    other: List[KevEntry] = Field(default_factory=list)
    # Hosts carrying a detected entry, ranked; at most the first 50.
    hosts: List[KevRankedHost] = Field(default_factory=list)
    hosts_more: int = 0
    findings_days: Optional[int] = None
    findings_since: Optional[str] = None
    # The inputs that are not read, as one line.
    not_read: Optional[str] = None
    # Set when the entries' follow-through could not be read.
    follow_not_read: Optional[str] = None
    # Set when ``kev.follow_through`` is switched off: the entries carry no follow-through.
    follow_off: Optional[str] = None


class KevFollowTotals(BaseModel):
    """The KEV follow-through counts frozen at the build: counts only, never a CVE or host."""

    entries: int = 0
    # Entries a hunt has launched on, and due ones the offer pass would still offer.
    hunted: Optional[int] = None
    due: Optional[int] = None
    # Entries not hunted, by reason: "a rule names the CVE", "queued", "no usable host name".
    not_hunted: Dict[str, int] = Field(default_factory=dict)
    # Drafts by stage, with "not mapped" entries; None on the desktop app (``drafts_line``).
    drafts: Dict[str, int] = Field(default_factory=dict)
    # The desktop app's "not available" line, in place of hunt and draft counts.
    hunts_line: Optional[str] = None
    drafts_line: Optional[str] = None
    not_checked: Optional[str] = None


class KevList(BaseModel):
    """The KEV module's per-entry list, read from the store when viewed (#5916)."""

    # The permission the list needs, when the reader lacks it.
    needs: Optional[str] = None
    sources: List[KevSourceList] = Field(default_factory=list)


class UnknownModule(BaseModel):
    """A module id a stored record lists that this release doesn't have."""

    module: str
    # The Vigil version stored on the record that lists it.
    vigil_version: str


class Day1Report(BaseModel):
    id: str
    run_id: str
    recorded_at: str
    started_at: str
    trigger: Literal["readiness", "fallback", "on_demand", "recurring"]
    actor_id: Optional[str] = None
    actor_name: Optional[str] = None
    vigil_version: str
    preface: Optional[str] = None
    modules: List[str]
    withheld: List[str]
    # Modules on this record that this release doesn't have. Not withheld.
    unknown_modules: List[UnknownModule] = Field(default_factory=list)
    # Modules on the compared record that this release doesn't have.
    not_compared: List[UnknownModule] = Field(default_factory=list)
    compared_at: Optional[str] = None
    # Modules the compared run had and this one did not run.
    not_run: List[str] = Field(default_factory=list)
    # A recurring run: a section the caller can't read got worse since the last run.
    hidden_worse: bool = False
    checks: List[Day1Check]
    selection: Optional[Day1Selection] = None
    # Modules the caller may read. Visibility, history and the forecast stay
    # on their own fields; this is the remainder.
    evidence: Dict[str, Any] = Field(default_factory=dict)
    switched_off: List[Day1Listed]
    history_before: Optional[HistoryBefore] = None
    history_recheck: Optional[HistoryRecheck] = None
    history_tuning: Optional[HistoryTuning] = None
    history_capped_recheck: Optional[HistoryCappedRecheck] = None
    forecast: Optional[Day1Forecast] = None
    # Coverage by layer against the compared run. Read, never stored.
    coverage_comparison: Union[
        LayersComparison, Literal["not_in_compared_run"], None
    ] = None
    kev_list: Optional[KevList] = None
    kev_follow_totals: Optional[KevFollowTotals] = None


class Day1Module(BaseModel):
    id: str
    enabled: bool


class Day1ModuleBody(BaseModel):
    enabled: bool


class Day1Recurring(BaseModel):
    # Whole days between runs. 0 is off.
    days: int = Field(ge=0, le=RECURRING_MAX_DAYS)


class Day1Status(BaseModel):
    running_since: Optional[str] = None
    incomplete_since: Optional[str] = None
    latest_id: Optional[str] = None
    latest_at: Optional[str] = None


def presented(user_id: str, record_id: Optional[str]) -> Optional[dict[str, Any]]:
    """The record as GET /api/day1-report returns it, or None. /mcp reads it here too."""
    body = read_record(user_id, record_id)
    return (
        None
        if body is None
        else Day1Report.model_validate(body).model_dump(mode="json")
    )


def _report(
    user_id: str, record_id: Optional[str], daemon: Optional[str] = None
) -> Day1Report:
    body = read_record(user_id, record_id, daemon)
    if body is None:
        raise HTTPException(status_code=404, detail=NO_REPORT)
    return Day1Report.model_validate(body)


@router.get("/modules", response_model=List[Day1Module])
def day1_modules(
    _user: User = Depends(require_permission("platform.read")),
) -> List[Day1Module]:
    """Which report modules the next run includes. No row means every module."""
    disabled = disabled_module_ids()
    return [
        Day1Module(id=module_id, enabled=module_id not in disabled)
        for module_id in MODULES
    ]


@router.put("/modules/{module_id}", response_model=Day1Module)
def set_day1_module(
    module_id: str,
    body: Day1ModuleBody,
    user: User = Depends(require_permission("platform.write")),
) -> Day1Module:
    """Turn a report module on or off for the next run. The record stays as written."""
    if module_id not in MODULES:
        raise HTTPException(status_code=404, detail="Unknown report module.")
    switched_on = body.enabled and module_id in disabled_module_ids()
    saved = set_module_enabled(module_id, body.enabled, str(user.user_id))
    if not saved:
        raise HTTPException(status_code=500, detail="Could not save the report module.")
    if switched_on and module_id == KEV.id:
        # Switching the KEV module on starts a refresh; the toggle doesn't wait for it.
        try:
            kev_hosts.request()
        except Exception:  # noqa: BLE001 - the daily pass reads it anyway
            logger.exception("KEV refresh could not be requested")
    if switched_on and module_id == IDENTITY.id:
        try:
            identity_counts.request()
        except Exception:  # noqa: BLE001 - the daily pass reads it anyway
            logger.exception("Identity refresh could not be requested")
    return Day1Module(id=module_id, enabled=body.enabled)


@router.get("/recurring", response_model=Day1Recurring)
def day1_recurring(
    _user: User = Depends(require_permission("platform.read")),
) -> Day1Recurring:
    """How often the report runs again on its own. No row is every 7 days."""
    return Day1Recurring(days=recurring_days())


@router.put("/recurring", response_model=Day1Recurring)
def set_day1_recurring(
    body: Day1Recurring,
    user: User = Depends(require_permission("platform.write")),
) -> Day1Recurring:
    """Set the interval in whole days, or 0 to switch recurring runs off."""
    if not set_recurring_days(body.days, str(user.user_id)):
        raise HTTPException(status_code=500, detail="Could not save the interval.")
    return body


@router.get("/status", response_model=Day1Status)
def day1_status(
    _user: User = Depends(require_permission("platform.read")),
) -> Day1Status:
    """Whether a report is being written, failed to finish, or is ready to open."""
    return Day1Status.model_validate(status())


@router.get("", response_model=Day1Report)
async def day1_report(
    record: Optional[str] = Query(None),
    user: User = Depends(require_permission("platform.read")),
    processes: ProcessHealth = Depends(provide_process_health),
) -> Day1Report:
    """The latest Day 1 Report, or the one named by ``record``. The KEV list's hunt and
    draft words read the background service's state now; nothing is stored."""
    daemon = (await processes.read())["daemon"]
    return await asyncio.to_thread(_report, user.user_id, record, daemon)


@router.post("", response_model=Day1Report)
async def run_day1_report(
    request: Request,
    user: User = Depends(require_permission("platform.write")),
) -> Day1Report:
    """Run the Day 1 Report now. Tells the person who started it."""
    try:
        record_id = await run_on_demand(
            user.principal_id, request.app.state.process_health
        )
    except Exception:  # noqa: BLE001 - the start stays, Home shows it did not complete
        logger.exception("on-demand day 1 report did not complete")
        raise HTTPException(status_code=500, detail="Internal server error") from None
    daemon = (await request.app.state.process_health.read())["daemon"]
    return await asyncio.to_thread(_report, user.user_id, record_id, daemon)
