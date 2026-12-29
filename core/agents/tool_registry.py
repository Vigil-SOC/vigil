# The built-in backend tools, and the one place they are executed. BACKEND_TOOLS
# is the manifest: a name absent from it is not a backend tool.

from __future__ import annotations

import asyncio
import contextvars
import functools
import inspect
import json
import logging
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import asdict
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, Optional, Tuple

from core.agents.attribution import current_claims
from core.agents.mcp_tools import MCPFailure
from core.agents.projections import pack_completed_hunts, read_replay
from core.auth.permissions import (
    APPROVE_PERMISSION,
    permission_refusal,
    run_content_refusal,
)
from core.auth.principals import CHAT_PLUGIN_ID, agent_principal_id
from core.cases import person_edits
from core.cases.agent_closure import (
    actor,
    closing_run,
    service_session,
    title_edited_activity,
)
from core.cases.assignee import OwnerNotReader, require_owner_reads
from core.cases.case_handoff import (
    OwnerCannotWrite,
    OwnerOffTeam,
    assignee_needs_assign,
    newly_set_owner,
    note_owner,
    record_response,
    require_case_owner_on_team,
    require_owner_can_write,
    require_owner_on_team,
)
from core.cases.case_sla_service import open_case
from core.cases.case_status import (
    CASE_STATUSES,
    CLOSED,
    CaseStatus,
    StatusChange,
    record_status_change,
    status_change,
)
from core.cases.closure import (
    CHALLENGE_TOOL,
    CLOSE_CHOICES,
    ChallengeOpen,
    ChallengeRefused,
    ClosedByKind,
    ClosureCategory,
    ConclusionStands,
    FalsePositiveCause,
    MergeHeld,
    api_category,
    exact_outcome,
    false_positive_cause_value,
    same_conclusion,
)
from core.cases.linked_entities import finding_entity_summary
from core.detections.inventory.catalog import rule_for_finding
from core.findings.anomaly_score import stored_anomaly_score
from core.integrations.mcp.surface import current_caller
from core.llm.tool_schemas import ALL_TOOLS as BACKEND_TOOLS
from core.llm.tool_schemas import FIND_INTEGRATION_TOOLS, INTEGRATION_TOOLS
from core.memory.recall_contract import RECALL_TOOL
from core.skills.skill_hold import agent_skills
from core.skills.skill_library import READ_SKILL_TOOL, read_skill
from core.storage.connection import statement_timeout_deadline
from core.storage.models import Finding
from core.teams import default_team
from core.workflows.workflow_run_service import run_unreadable

if TYPE_CHECKING:
    from core.integrations.mcp.registry import MCPRegistry

logger = logging.getLogger(__name__)

# The integration tools are chat's alone (#1959), so they are not in ALL_TOOLS.
# call_integration_tool is unwrapped by tools_router into the call it stands for.
MANIFEST: Dict[str, Dict[str, Any]] = {
    tool["name"]: tool for tool in (*BACKEND_TOOLS, *INTEGRATION_TOOLS)
}

Args = Dict[str, Any]

# The entity fact read: the run-start read (#4742) and the lookup (#6473), see _entity_facts.
FACTS_TOOL = "read_entity_facts"
# What a CVE is (#7371), from each tool bound to vulnerability_record; bound to none.
VULNERABILITY_TOOL = "read_vulnerability_record"
# The site proposal's save (#5229): core/site_proposal.py; not on /mcp.
SITE_PROPOSAL_TOOL = "save_site_proposal"

# Every chat tool names the permission execute_backend_tool checks, except
# call_integration_tool: it is checked as the tool it names. A run no
# person started is bound by its run claims and holds no role: the autonomy
# ceiling governs it at invoke. A caller bound to nothing is refused.
TOOL_PERMISSIONS: Dict[str, str] = {
    "analyze_coverage": "detections.read",
    "search_detections": "detections.read",
    "identify_gaps": "detections.read",
    "get_coverage_stats": "detections.read",
    "detection_metrics": "detections.read",
    "emulate_next": "detections.read",
    "get_detection_count": "detections.read",
    "lint_detections": "detections.read",
    "check_detection_candidate": "detections.read",
    "save_detection_rule": "detections.write",
    "detection_rule_exception": "detections.write",
    "reconstruct_run": "detections.read",
    "link_detection_rule": "detections.write",
    SITE_PROPOSAL_TOOL: "ai_chat.use",
    "list_findings": "findings.read",
    "search_findings": "findings.read",
    "get_findings_stats": "findings.read",
    "get_finding": "findings.read",
    "dismiss_finding": "findings.write",
    "list_cases": "cases.read",
    "read_case_shell": "cases.read",
    "create_case": "cases.write",
    "add_finding_to_case": "cases.write",
    "update_case": "cases.write",
    # Any run that can read the case may challenge it (#7005): not a case write,
    # so not held to its own case; tools_router still holds it to the Stop.
    CHALLENGE_TOOL: "cases.read",
    "restrict_case": "cases.restrict",
    "change_case_readers": "cases.restrict",
    "add_resolution_step": "cases.write",
    "list_completed_hunts": "automation.read",
    "replay_hunt": "automation.read",
    "get_technique_rollup": "findings.read",
    "list_pending_approvals": "ai_decisions.read",
    "get_approval_action": "ai_decisions.read",
    "approve_action": APPROVE_PERMISSION,
    "reject_action": APPROVE_PERMISSION,
    "get_approval_stats": "ai_decisions.read",
    "lookup_indicators": "findings.read",
    "propose_feed_hunts": "findings.read",
    "list_rss_entries": "integrations.read",
    VULNERABILITY_TOOL: "findings.read",
    "list_weaknesses": "findings.read",
    RECALL_TOOL: "automation.read",
    FACTS_TOOL: "findings.read",
    "check_hunt_coverage": "automation.read",
    "list_learning_episodes": "automation.read",
    "export_learning_episodes": "automation.read",
    READ_SKILL_TOOL: "automation.read",
    FIND_INTEGRATION_TOOLS: "integrations.read",
    # A wide hunt's lead starts and steers its own parts, as start_run and
    # send_directive take ai_chat.use; reading them is a run read.
    "set_parts": "ai_chat.use",
    "start_part": "ai_chat.use",
    "steer_part": "ai_chat.use",
    "read_parts": "automation.read",
}


# Own tools that take only a read permission and still write (#7005): every check
# of "is this a write" holds them as writes (the Stop, a try, the write marks).
READ_PERMISSION_WRITES = frozenset({CHALLENGE_TOOL})

# Permissions that write to a case: a run may name only its own case (#6686).
CASE_WRITES = frozenset({"cases.write", "cases.restrict"})


# Linking a finding to a case puts its summary on the case page, so it takes
# findings.read as well as cases.write. A run no person started is unaffected.
LINK_FINDINGS = "findings.read"


# Tools answering with what runs read or concluded (hunts, verdicts, replays):
# they also take findings.read and cases.read, as run reads over HTTP do.
RUN_CONTENT_TOOLS = frozenset(
    {
        "list_completed_hunts",
        "replay_hunt",
        RECALL_TOOL,
        "list_learning_episodes",
        "export_learning_episodes",
        "read_parts",
    }
)


def required_permission(tool: str) -> Optional[str]:
    """The permission one of Vigil's own tools checks, or None for any other name.

    A built-in names it here; a tool on Vigil's MCP server names it with
    ``@requires``.
    """
    if tool in TOOL_PERMISSIONS:
        return TOOL_PERMISSIONS[tool]
    from core.integrations.mcp import in_process

    return in_process.required_permission(tool)


# Those of names a call to which only reads: Vigil's own gated by a read permission, an
# outside tool classed a read. What a try may take (#5674), all a Slack turn gets (#7103).
def read_tools(names: Iterable[str]) -> frozenset[str]:
    from core.response.ceiling import is_read, own_tool_names, tool_classes

    names = list(names)
    own = own_tool_names()
    classes = tool_classes(names)
    return frozenset(
        n
        for n in names
        if (
            (required_permission(n) or "").endswith(".read")
            and n not in READ_PERMISSION_WRITES
            if n in own
            else is_read(classes.get(n))
        )
    )


# A page of findings is what a hunt groups alerts by, so each carries the hosts,
# users and indicators it names (#2277), bounded; the raw record stays behind
# get_finding, which a hunt opens only for the alerts worth reading in full.
def _compact(finding: Args, state: Optional[str] = None) -> Args:
    return {
        "finding_id": finding.get("finding_id"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "anomaly_score": stored_anomaly_score(finding),
        "data_source": finding.get("data_source"),
        "cluster_id": finding.get("cluster_id"),
        "timestamp": finding.get("timestamp"),
        "state": state,
        "summary": (finding.get("description") or "")[:200],
        "entities": finding_entity_summary(finding.get("entity_context")),
    }


# Addresses each IP facet of a search lists; the rest are counted, not named.
TOP_IPS = 10


def _compact_page(data: Any, findings: list) -> list:
    from core.findings.alert_outcomes import stored_finding_states

    states = stored_finding_states(data, [f.get("finding_id") for f in findings])
    return [
        _compact(f, states.get(f.get("finding_id"), (None, None))[0]) for f in findings
    ]


# A page of summaries fits result_cap once rendered (#3276): the schemas cap limit at
# PAGE_LIMIT, and a page stops before its compact JSON passes PAGE_CHARS, so the
# counts and paging beside it are read whole. has_more and next_offset describe
# the entries returned, not the limit asked for.
PAGE_LIMIT = 25
PAGE_CHARS = 12_000


def _page(data: Any, findings: list, *, offset: int, limit: int, total: int) -> Args:
    page, used = [], 0
    for summary in _compact_page(data, findings):
        used += len(_compact_json(summary)) + 1
        if page and used > PAGE_CHARS:
            break
        page.append(summary)
    end = offset + len(page)
    more = end < total
    return {
        "offset": offset,
        "limit": limit,
        "returned": len(page),
        "has_more": more,
        **({"next_offset": end} if more else {}),
        "findings": page,
    }


def _compact_json(value: Any) -> str:
    return json.dumps(value, default=str, ensure_ascii=False, separators=(",", ":"))


def _page_limit(limit: Any) -> int:
    try:
        return min(max(int(limit), 1), PAGE_LIMIT)
    except (TypeError, ValueError):
        return 20


# The derived states a findings read filters by (core.storage.service.FINDING_STATES).
FINDING_STATES = ("open", "dismissed", "resolved")


# A refused argument raises invalid_args, so a run records a defect in the call
# and not a blind spot (#5683). Blank is unset: the filter is skipped.
def _finding_state(state: Optional[str]) -> Optional[str]:
    if not state:
        return None
    if state not in FINDING_STATES:
        raise MCPFailure(
            "invalid_args",
            f"state must be one of {', '.join(FINDING_STATES)}, got {state!r}",
        )
    return state


def _data():
    from core.storage.database_data_service import get_database_data_service

    return get_database_data_service()


# An ID Vigil issued (#6340) is not_found only once the store answered it has none;
# a store not reached is unavailable, never an empty answer. Demo mode answers.
STORE_DOWN = "Vigil's database could not be reached"


# The data service, or unavailable when it is not reading its database.
def _reached() -> Any:
    data = _data()
    if not data.is_demo_mode() and not data.is_using_database():
        raise MCPFailure("unavailable", STORE_DOWN)
    return data


# A lost database connection as the unavailable it is; None for anything else,
# a statement cancelled at its deadline included.
def unreached(exc: BaseException) -> Optional[MCPFailure]:
    from psycopg2.errors import QueryCanceled

    from core.storage.service import _is_connection_error

    if not isinstance(exc, Exception) or not _is_connection_error(exc):
        return None
    if isinstance(getattr(exc, "orig", None), QueryCanceled):
        return None
    return MCPFailure("unavailable", f"{STORE_DOWN} ({type(exc).__name__})")


# "no such case: X", naming this run's own where it has one; never a list of others.
def no_such(thing: str, ident: Any, own: Optional[str] = None) -> MCPFailure:
    hint = f"; this run's {thing} is {own}" if own and own != ident else ""
    return MCPFailure("not_found", f"no such {thing}: {ident}{hint}")


# The case the calling run belongs to now, for a not_found's hint and the own-case check.
def _own_case() -> Optional[str]:
    from core.memory.recall import _run_case

    return _run_case(current_claims())


def no_such_case(case_id: Any) -> MCPFailure:
    return no_such("case", case_id, _own_case())


# A run started on a case writes to that case only (#6686); None for /mcp callers
# and people, who carry no run. A write that names another case is denied.
def not_own_case(case_id: Any) -> Optional[MCPFailure]:
    own = _own_case()
    if own and str(case_id) != own:
        return MCPFailure(
            "denied",
            f"case_id {case_id} is not this run's own case; this run's case is {own}",
        )
    return None


def _own_run() -> Optional[str]:
    claims = current_claims()
    return claims.run_id if claims else None


# The not_found (or unavailable) for a run the store does not hold; None when it does.
def _absent_run(run_id: str) -> Optional[MCPFailure]:
    from core.workflows.workflow_run_service import WorkflowRunService

    if WorkflowRunService().get_run(run_id) is not None:
        return None
    return missing("run", run_id, _own_run())


# Whether the store answers the caller has no such case (absent or withheld), for a
# read or write that answers None for a failure too. Raises when it can't say.
def _no_case(case_id: str) -> bool:
    from core.cases.case_access import READ, case_access

    data = _reached()
    if not data.is_using_database():
        return data.get_case(case_id) is None
    return case_access(case_id) != READ


# Why a case read answered None: not_found when the store says the caller has no
# such case, else unavailable (the read itself failed).
def case_gone(case_id: str) -> MCPFailure:
    if _no_case(case_id):
        return no_such_case(case_id)
    return MCPFailure("unavailable", f"case {case_id} could not be read")


# no_such for a read that answers None for a failed read too (approvals, runs):
# not_found only if the database answers now, else unavailable.
def missing(thing: str, ident: Any, own: Optional[str] = None) -> MCPFailure:
    from core.storage.connection import get_db_manager

    if not get_db_manager().health_check():
        return MCPFailure("unavailable", STORE_DOWN)
    return no_such(thing, ident, own)


def _approvals():
    from core.response.approval_service import ApprovalService

    return ApprovalService()


def list_findings(
    *,
    severity: Optional[str] = None,
    data_source: Optional[str] = None,
    state: Optional[str] = None,
    cluster_id: Optional[str] = None,
    min_anomaly_score: Optional[float] = None,
    sort_by: str = "timestamp",
    sort_order: str = "desc",
    offset: int = 0,
    limit: int = 20,
) -> Args:
    state = _finding_state(state)
    filters = {
        "severity": severity,
        "data_source": data_source,
        "state": state,
        "cluster_id": cluster_id,
        "min_anomaly_score": min_anomaly_score,
        "exclusions": "hide",
    }
    limit = _page_limit(limit)
    data = _data()
    total = data.count_findings(**filters)
    findings = data.get_findings(
        limit=limit,
        offset=offset,
        sort_by=sort_by,
        sort_order=sort_order,
        **filters,
    )
    return {
        "total": total,
        **_excluded_note(data, filters),
        **_page(data, findings, offset=offset, limit=limit, total=total),
    }


def _excluded_note(data: Any, filters: Args) -> Args:
    """How many matches name an analyst-excluded IP. Those are left out of the
    page and the counts, as the analysts' own queue leaves them out, and only
    counted here so the agent knows they exist."""
    # Subtracting an earlier visible count would count new arrivals as hidden.
    hidden = data.count_findings(**{**filters, "exclusions": "only"})
    return {"excluded_ip_findings": hidden} if hidden > 0 else {}


# The counts cover every match, not the page, and come before it so a capped
# result keeps them (#2312). Findings on an excluded IP are left out of both.
def search_findings(**args: Any) -> Args:
    filters = {key: args.get(key) for key in ("severity", "data_source", "state")}
    filters["state"] = _finding_state(filters["state"])
    filters["search_query"] = args.get("query", "")
    filters["exclusions"] = "hide"
    limit = _page_limit(args.get("limit", 20))
    offset = args.get("offset", 0)
    data = _data()
    counts = data.get_findings_summary(**filters, top_ips=TOP_IPS)
    if counts is None:
        raise MCPFailure("unavailable", "Findings summary unavailable")
    total = counts.pop("total")
    findings = []
    if total != 0 or offset < 0:
        findings = data.get_findings(
            limit=limit,
            offset=offset,
            sort_by=args.get("sort_by", "anomaly_score"),
            sort_order=args.get("sort_order", "desc"),
            **filters,
        )
    return {
        "query": filters["search_query"],
        "total": total,
        **_excluded_note(data, filters),
        **counts,
        **_page(data, findings, offset=offset, limit=limit, total=total),
    }


# Counted as list_findings and search_findings count: excluded-IP findings out.
def get_findings_stats(**_args: Any) -> Args:
    data = _data()
    summary = data.get_findings_summary(exclusions="hide")
    if summary is None:
        raise MCPFailure("unavailable", "Findings summary unavailable")
    total = summary.pop("total")
    return {"total_findings": total, **summary, **_excluded_note(data, {})}


# What an agent reads of one finding (#3276): the small fields and the stored
# triage first, entity_context last, its flow preview cut to a sample, so the
# rendered result fits result_cap. The REST endpoints still serve it whole.
# records_offset pages through the stored records, SAMPLE_RECORDS at a time, a
# page stopping early once its compact JSON passes RECORDS_CHARS (#4916).
SAMPLE_RECORDS = 5
RECORDS_CHARS = 8_000
SAMPLE_RAW_TEXT = 2_000
SAMPLE_PORT_RANGES = 16
_HEAD = (
    "finding_id",
    "title",
    "severity",
    "data_source",
    "timestamp",
    "created_at",
    "updated_at",
    "anomaly_score",
    "cluster_id",
    "external_id",
    "description",
    "mitre_predictions",
)
_TRIAGE_KEYS = (
    "ai_triage",
    "ai_triage_error",
    "triage_confidence",
    "category",
    "recommended_action",
    "triage_reasoning",
)


# FindingSchema drops these. The frozen finding response stays without them;
# the agent read puts the columns back on the dict it already returns.
_NOISE_FIELDS = (
    "noise_marked_at",
    "noise_marked_by",
    "noise_marked_by_kind",
    "noise_reason",
    "noise_cause",
    "rescued_at",
    "rescued_by",
    "rescue_reason",
)


def _iso_utc(value: Any) -> Any:
    if not isinstance(value, datetime):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _attach_noise(shaped: Args, finding_id: str) -> None:
    with service_session() as session:
        row = session.get(Finding, finding_id)
        if row is None:
            return
        for key in _NOISE_FIELDS:
            shaped[key] = _iso_utc(getattr(row, key))
        # The emulated step that explains the alert (#6773): a Case's agent reads it.
        shaped["emulation"] = row.emulation


def get_finding(*, finding_id: str, records_offset: Any = 0) -> Any:
    finding = _reached().get_finding(finding_id)
    if not isinstance(finding, dict):
        raise no_such("finding", finding_id)
    try:
        records_offset = max(int(records_offset or 0), 0)
    except (TypeError, ValueError):
        records_offset = 0
    shaped = _for_agent(finding, records_offset)
    shaped["detection_rule"] = rule_for_finding(finding)
    if _data().is_using_database():
        _attach_noise(shaped, finding_id)
    return shaped


def _for_agent(finding: Args, records_offset: int = 0) -> Args:
    enrichment = finding.get("ai_enrichment")
    enrichment = dict(enrichment) if isinstance(enrichment, dict) else enrichment
    shaped: Args = {key: finding.get(key) for key in _HEAD if key in finding}
    if isinstance(enrichment, dict) and (triage := _triage(enrichment)):
        shaped["triage"] = triage
        for key in _TRIAGE_KEYS:
            enrichment.pop(key, None)
    rest = {k: v for k, v in finding.items() if k not in _HEAD}
    rest.pop("entity_context", None)
    rest.pop("ai_enrichment", None)
    shaped.update(rest)
    if enrichment:
        shaped["ai_enrichment"] = enrichment
    if "entity_context" in finding:
        shaped["entity_context"] = _sampled_context(
            finding["entity_context"], records_offset
        )
    return shaped


# The daemon's triage as one labelled block, rather than scattered ai_enrichment keys.
def _triage(enrichment: Args) -> Optional[Args]:
    stored = enrichment.get("ai_triage")
    result = stored.get("result") if isinstance(stored, dict) else None
    triage = dict(result) if isinstance(result, dict) else {}
    for key, name in (
        ("triage_confidence", "confidence"),
        ("category", "category"),
        ("recommended_action", "recommended_action"),
        ("triage_reasoning", "reasoning"),
    ):
        if enrichment.get(key) is not None:
            triage.setdefault(name, enrichment[key])
    if isinstance(stored, dict) and stored.get("timestamp"):
        triage["triaged_at"] = stored["timestamp"]
    if enrichment.get("ai_triage_error"):
        triage["error"] = enrichment["ai_triage_error"]
    return triage or None


def _records_page(records: list, offset: int) -> Tuple[list, str]:
    page, used = [], 0
    for record in records[offset : offset + SAMPLE_RECORDS]:
        used += len(_compact_json(record)) + 1
        if page and used > RECORDS_CHARS:
            break
        page.append(record)
    total, end = len(records), offset + len(page)
    if not page:
        return page, f"none: records_offset {offset} is past the {total} stored"
    shown = f"records {offset + 1}-{end} of the {total} stored; "
    if end < total:
        return page, shown + f"has_more, next_offset {end}: pass records_offset={end}"
    return page, shown + "none remain"


def _sampled_context(context: Any, records_offset: int = 0) -> Any:
    if not isinstance(context, dict):
        return context
    context = dict(context)
    evidence = context.get("source_evidence")
    if isinstance(evidence, dict):
        evidence = dict(evidence)
        records = evidence.get("records")
        if isinstance(records, list):
            page, shown = _records_page(records, records_offset)
            # Labelled only when the page is not every record.
            if len(page) < len(records):
                evidence["records"] = page
                evidence["records_shown"] = (
                    f"{shown}; netflow_digest counts every flow"
                    if "netflow_digest" in context
                    else shown
                )
        raw = evidence.get("raw_text")
        if isinstance(raw, str) and len(raw) > SAMPLE_RAW_TEXT:
            evidence["raw_text"] = raw[:SAMPLE_RAW_TEXT]
            evidence["raw_text_shown"] = f"{SAMPLE_RAW_TEXT} of {len(raw)} characters"
        # Last, so whatever still overflows is cut from the preview.
        context.pop("source_evidence")
        context["source_evidence"] = evidence
    digest = context.get("netflow_digest")
    if isinstance(digest, dict) and isinstance(digest.get("pairs"), list):
        # A pair's port ranges run to 256 entries; port_count and top_ports stay.
        digest = dict(digest)
        digest["pairs"] = [
            (
                {k: v for k, v in pair.items() if k != "port_ranges"}
                if isinstance(pair, dict)
                and len(pair.get("port_ranges") or ()) > SAMPLE_PORT_RANGES
                else pair
            )
            for pair in digest["pairs"]
        ]
        context["netflow_digest"] = digest
    return context


# A dismissal is the finding's terminal state. The actor is the caller and the
# kind is agent, as with a status edit that closes a case; the reason is what makes it a record.
def dismiss_finding(
    *, finding_id: str, reason: str, noise_cause: Optional[str] = None
) -> Args:
    if refusal := permission_refusal("findings.write"):
        return refusal
    from core.audit import trail
    from core.cases import case_trail
    from core.cases.agent_closure import actor, run_agent, service_session, workflow_run
    from core.findings import dismissal_samples
    from core.time import utcnow

    reason = (reason or "").strip()
    if not reason:
        raise MCPFailure("invalid_args", "A reason is required to dismiss a finding")
    try:
        cause = false_positive_cause_value(noise_cause)
    except ValueError:
        causes = ", ".join(member.value for member in FalsePositiveCause)
        raise MCPFailure(
            "invalid_args",
            f"{noise_cause!r} is not a false-positive cause; use one of {causes}",
        ) from None
    with service_session() as session:
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise no_such("finding", finding_id)
        finding.noise_marked_at = utcnow()
        finding.noise_marked_by = actor()
        finding.noise_marked_by_kind = ClosedByKind.AGENT.value
        finding.noise_reason = reason
        finding.noise_cause = cause
        run_id = run_agent()[1]
        # What permitted it: the write permission checked above; no autonomy
        # ceiling gates a dismissal.
        case_trail.append_or_legacy(
            session,
            action=trail.ACTION_FINDING_DISMISS,
            signed_in=actor(),
            case_id=None,
            operator_text=reason,
            ids=lambda: {
                "finding_id": finding_id,
                "run_id": run_id,
                "permitted": {"text": "findings.write"},
            },
        )
        # A workflow run's own dismissal is drawn, in this transaction; chat,
        # an API token and an outside MCP client are not (#7061).
        if workflow_run()[0]:
            dismissal_samples.draw(
                session, finding_id, dismissal_samples.KIND_RUN, reason, run_id
            )
        return {
            "success": True,
            "finding_id": finding_id,
            "noise_marked_by": finding.noise_marked_by,
            "noise_marked_by_kind": finding.noise_marked_by_kind,
            "noise_reason": reason,
            "noise_cause": cause,
        }


# The case fields a list row carries; the full record stays behind get_case.
CASE_ROW_FIELDS = (
    "case_id",
    "title",
    "status",
    "priority",
    "assignee",
    "owner_state",
    "team",
    "tags",
    "created_at",
    "updated_at",
    "restricted",
)
CASE_PAGE_LIMIT = 100


def list_cases(
    *,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    priority: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> Args:
    try:
        limit = min(max(int(limit), 1), CASE_PAGE_LIMIT)
    except (TypeError, ValueError):
        limit = 50
    offset = max(int(offset or 0), 0)
    # The agent schema admits "" for these; a blank means the filter is unset.
    status, priority, severity = status or None, priority or None, severity or None
    # Cases have no severity column: severity names a priority, so both
    # filters, and the cap, run in SQL. Two different priorities match nothing.
    if severity and priority and severity != priority:
        cases = []
    else:
        # One row past the page says whether another page exists. A failed
        # read raises; an empty list means nothing matched.
        cases = _reached().get_cases(
            limit=limit + 1,
            offset=offset,
            status=status,
            priority=priority or severity,
        )
    rows, used = [], 0
    for case in _with_owner_state([dict(c) for c in cases[:limit]]):
        row = {k: case.get(k) for k in CASE_ROW_FIELDS}
        row["finding_count"] = len(case.get("finding_ids") or [])
        used += len(_compact_json(row)) + 1
        if rows and used > PAGE_CHARS:
            break
        rows.append(row)
    end = offset + len(rows)
    more = len(rows) < len(cases)
    return {
        "offset": offset,
        "limit": limit,
        "returned": len(rows),
        "has_more": more,
        **({"next_offset": end} if more else {}),
        "cases": rows,
    }


def get_case(*, case_id: str) -> Any:
    from core.cases.run_reports import case_for_caller

    case = _reached().get_case(case_id)
    if case:
        return case_for_caller(_with_owner_state([dict(case)])[0])
    # get_case answers None for a read that failed too. Absent and withheld are one answer.
    raise case_gone(case_id)


def _with_owner_state(cases: list) -> list:
    """Copies of ``cases`` with ``owner_state``, from one lookup. Demo has no accounts."""
    from core.cases.agent_closure import service_session
    from core.cases.assignee import with_owner_state

    if not _data().is_using_database():
        return with_owner_state(None, cases)
    with service_session() as session:
        return with_owner_state(session, cases)


def _check_status(status: str) -> None:
    if status not in CASE_STATUSES:
        raise MCPFailure(
            "invalid_args",
            f"Unknown case status {status!r}; use one of {list(CASE_STATUSES)}",
        )


def held_close(
    case_id: Optional[str] = None,
    *,
    finding_ids: Optional[list] = None,
    left_open: bool = True,
    priority: Any = None,
) -> Optional[Args]:
    """The refusal when autonomy holds a model's close (#4819), else None.

    The run is the bound one, never an argument; none (an /mcp caller) or one
    with no workflow (chat) follows the fleet. The case's findings, or for a
    case not yet opened those ``finding_ids`` names, are checked for a declared
    crown jewel (#5227). A workflow with a cap holds a case whose ``priority``
    (a callable, read only under a cap) is above it or unrated (#5770). A close
    here has no step score, so a workflow with a bar holds it as unknown
    (#5276). A cap or bar hold writes one trail entry. A held close of an
    existing case leaves a "Left open for a person" activity, unless
    ``left_open`` is False, and writes nothing else.
    """
    from core.cases import case_journal_service
    from core.response.ceiling import (
        BarHeld,
        CapHeld,
        close_held,
        finding_keys,
        record_hold,
    )

    claims = current_claims()
    run_id = claims.run_id if claims else None
    held = close_held(
        run_id,
        lambda: finding_keys(case_id=case_id, finding_ids=finding_ids or ()),
        priority=priority,
    )
    if not held:
        return None
    message = f"Left open for a person: {held}"
    if not case_id and isinstance(held, CapHeld):
        # A case not yet opened: nothing on a case, so the trail says it.
        record_hold(held, "close", None, run_id)
    if case_id and left_open:
        # Once per hold, where the case says so; not on each retried call.
        if isinstance(held, (BarHeld, CapHeld)):
            record_hold(held, "close", case_id, run_id)
        details = {"reason": held, **({"run_id": run_id} if run_id else {})}
        case_journal_service.append_activity(
            _data(), case_id, "case_left_open", message, details
        )
    return {"error": message}


def conclusion_refusal(case_id: str, category: Optional[str] = None) -> Optional[Args]:
    """Vigil's own agent refused where a person's conclusion stands (#7004): a
    reopen (no ``category``), or a close naming another conclusion. Read before
    anything is written; ``close_case``/``reopen_case`` check again under the lock.
    """
    if current_claims() is None or not _data().is_using_database():
        return None
    from core.cases.case_workflow_service import standing_conclusion

    with service_session() as session:
        stands = standing_conclusion(session, case_id)
    if not stands or category == "unspecified":
        return None
    if category is not None and same_conclusion(category, stands["closure_category"]):
        return None
    return conclusion_stands(
        ConclusionStands(
            stands["outcome"] or stands["closure_category"],
            stands["closed_by"],
            reopen=category is None,
        )
    )


def merged_conclusion_refusal(case_id: str, category: str) -> Optional[Args]:
    """Vigil's own agent's close refused where a person's conclusion came with a
    merge and nobody has chosen what stands since (#7168). Read before anything
    is written; ``close_case`` checks again under the lock."""
    if current_claims() is None or not _data().is_using_database():
        return None
    from core.cases import merge_refusal as rule
    from core.cases.closure import MergedConclusionStands, person_concluded
    from core.storage.models import CaseClosureInfo

    with service_session() as session:
        closure = session.get(CaseClosureInfo, case_id)
        if person_concluded(session, closure):
            return None  # the case's own conclusion: conclusion_refusal's
        came = rule.merged_conclusion(session, case_id, closure, category)
    if not came:
        return None
    return conclusion_stands(
        MergedConclusionStands(
            came.get("category"),
            came.get("closed_by") or "a person",
            came["case_id"],
            category,
        )
    )


# Vigil's own agent's close refused while a challenge is open (#7005). Read
# before anything is written; close_case checks again under the lock.
def challenge_refusal(case_id: str) -> Optional[Args]:
    if current_claims() is None or not _data().is_using_database():
        return None
    from core.cases.closure import conclusion_author, open_challenge
    from core.storage.models import CaseClosureInfo

    with service_session() as session:
        closure = session.get(CaseClosureInfo, case_id)
        if open_challenge(closure) is None:
            return None
        exc = ChallengeOpen(closure.closure_category, conclusion_author(closure))
    return conclusion_stands(exc)


# A run's close or rename refused after a merge (#7078). Read before anything is
# written; close_case checks again under the lock.
def merge_refusal(case_id: str) -> Optional[Args]:
    from core.cases import merge_refusal as rule

    run_id = closing_run()
    if not run_id or not _data().is_using_database():
        return None
    with service_session() as session:
        why = rule.refusal(session, case_id, run_id)
    return {"error": str(MergeHeld(why)), "code": MergeHeld.code} if why else None


def conclusion_stands(exc: ConclusionStands) -> Args:
    """The refusal as a tool answers it."""
    return {
        "error": str(exc),
        "code": exc.code,
        "standing_conclusion": {
            "closure_category": api_category(exc.category),
            "outcome": exact_outcome(exc.category),
            "closed_by": exc.author,
            # Came with a case merged into this one (#7168).
            **({"from_case": exc.from_case} if getattr(exc, "from_case", None) else {}),
        },
    }


def _resolve_assignee(
    raw: str, current: Optional[str] = None
) -> Tuple[Optional[str], Optional[Args]]:
    """The username ``raw`` names, or the refusal to hand back to the agent."""
    from core.cases.agent_closure import service_session
    from core.cases.assignee import AssigneeRefused, resolve_assignee

    try:
        with service_session() as session:
            return resolve_assignee(session, raw, current=current), None
    except AssigneeRefused as exc:
        return None, {"error": exc.message}


def _stated_priority(
    stated: Optional[str], finding_ids: Optional[list]
) -> Optional[str]:
    from core.response.ceiling import finding_priorities, highest_priority

    return highest_priority([stated, *finding_priorities(finding_ids or ())])


def _closing_priority(stored: Any, requested: Optional[str]) -> Optional[str]:
    from core.response.ceiling import highest_priority, priority_band

    return highest_priority([stored, requested]) if priority_band(stored) else None


def _lowering_refused(before: Any, after: str) -> Optional[Args]:
    """The refusal when the bound run's cap forbids this priority change (#5770)."""
    from core.response.ceiling import lowers_capped, read_ceiling, workflow_of

    claims = current_claims()
    run_id = claims.run_id if claims else None
    if not run_id:
        return None
    try:
        held = lowers_capped(read_ceiling(), workflow_of(run_id), before, after)
    except Exception as exc:  # noqa: BLE001 — no answer is not permission
        logger.exception("autonomy not read; priority change for run %s held", run_id)
        held = f"the autonomy setting could not be read ({type(exc).__name__})"
    return {"error": f"Priority not lowered to {after}: {held}"} if held else None


def _run_capped() -> bool:
    """Whether the bound run's workflow has a cap (#5793); a failed read counts as one."""
    from core.response.ceiling import read_ceiling, workflow_cap, workflow_of

    claims = current_claims()
    run_id = claims.run_id if claims else None
    if not run_id:
        return False
    try:
        return workflow_cap(read_ceiling(), workflow_of(run_id)) is not None
    except Exception:  # noqa: BLE001 — no answer is not permission
        logger.exception("autonomy not read; run %s treated as capped", run_id)
        return True


def create_case(
    *,
    title: str,
    description: str = "",
    severity: Optional[str] = None,
    priority: Optional[str] = None,
    finding_ids: Optional[list] = None,
    status: CaseStatus = "new",
    assignee: Optional[str] = None,
    tags: Optional[list] = None,
) -> Args:
    if refusal := permission_refusal("cases.write"):
        return refusal
    if assignee is not None and (refusal := permission_refusal("cases.assign")):
        return refusal
    if finding_ids and (refusal := permission_refusal(LINK_FINDINGS)):
        return refusal
    if status == CLOSED and (refusal := permission_refusal("cases.close")):
        return refusal
    _check_status(status)
    # Under a cap the case opens at no lower than its findings, and unrated stays
    # unrated, so a later close is judged on what the run could not pick (#5793).
    if _run_capped():
        opening = _stated_priority(priority or severity, finding_ids) or "unknown"
    else:
        opening = priority or severity or "medium"
    # Before the case is opened, so a held close leaves no case behind.
    closing = status == CLOSED
    if closing and (refusal := held_close(finding_ids=finding_ids, priority=opening)):
        return refusal
    # A stated owner, including a clear, stands over the closer (#4983).
    named_owner = assignee is not None
    if assignee is not None:
        # Before the case is opened, so a refusal leaves no case behind.
        assignee, refusal = _resolve_assignee(assignee)
        if refusal:
            return refusal
        if assignee:
            try:
                with service_session() as session:
                    require_owner_can_write(session, assignee)
                    # Before the insert, against the team the insert will use.
                    team = default_team(session)
                    require_owner_on_team(session, assignee, team.team_id, "{case_id}")
            except (OwnerCannotWrite, OwnerOffTeam) as exc:
                return {"error": exc.message, "code": exc.code}
    data = _data()
    ids = finding_ids or []
    case = open_case(
        data,
        title=title,
        finding_ids=ids,
        priority=opening,
        description=description,
        # A closed case is opened, then closed, so it gets its closure row.
        status="new" if closing else status,
        assignee=assignee,
    )
    if not case:
        return {"error": "Failed to create case"}
    if closing:
        try:
            with service_session() as session:
                record_status_change(
                    session,
                    case["case_id"],
                    StatusChange.CLOSE,
                    closed_by=actor(),
                    by_model=True,
                    take_ownership=not named_owner,
                )
        except Exception:  # noqa: BLE001 — no open case left behind for a retry
            logger.exception("could not close new case %s", case["case_id"])
            data.delete_case(case["case_id"])
            return {"error": "Failed to create case"}
        case = data.get_case(case["case_id"]) or case
    # The new owner is told, whoever created it (#7018). The case is committed.
    if assignee and data.is_using_database():
        try:
            with service_session() as session:
                note_owner(
                    session, case_id=case["case_id"], previous=None, new=assignee
                )
                record_response(session, case["case_id"], assignee)
        except Exception:  # noqa: BLE001 — the case stands without the notice
            logger.exception("owner of new case %s not told", case["case_id"])
    # Tags are an edit after the case exists. The owner is on the creation entry.
    edits: Args = {}
    if tags:
        edits["tags"] = tags
    if edits:
        from core.storage.service import OPEN

        # Part of opening it, so not sealed by the close just made (#6967).
        data.update_case(case["case_id"], write=OPEN, **edits)
        case = data.get_case(case["case_id"]) or case
    return {
        "success": True,
        "case_id": case.get("case_id"),
        "title": case.get("title"),
        "status": case.get("status"),
        "finding_count": len(ids),
    }


def update_case(
    *,
    case_id: str,
    title: Optional[str] = None,
    description: Optional[str] = None,
    status: Optional[CaseStatus] = None,
    priority: Optional[str] = None,
    assignee: Optional[str] = None,
    add_note: Optional[str] = None,
    reason: Optional[str] = None,
    dropped_suggestions: Optional[list] = None,
) -> Args:
    if refusal := permission_refusal("cases.write"):
        return refusal
    status = status or None  # blank is no change
    if status is not None:
        _check_status(status)
    reason = (reason or "").strip() or None
    if reason and status is None:
        return {
            "error": "A reason goes with a close or a reopen: send the status "
            "it explains, or leave the reason out"
        }
    from core.time import utcnow

    data = _reached()
    case = data.get_case(case_id)
    if not case:
        raise case_gone(case_id)
    change = status_change(case.get("status"), status)
    # A close needs cases.close; a reopen stays on cases.write (#6996).
    if change is StatusChange.CLOSE and (refusal := permission_refusal("cases.close")):
        return refusal
    # Only a person reopens over a person's conclusion (#7004).
    if change is StatusChange.REOPEN and (refusal := conclusion_refusal(case_id)):
        return refusal
    # No agent closes while a challenge is open (#7005).
    if change is StatusChange.CLOSE and (refusal := challenge_refusal(case_id)):
        return refusal
    # No run from before a merge, or while one that came with it works (#7078).
    if change is StatusChange.CLOSE and (refusal := merge_refusal(case_id)):
        return refusal
    # Vigil's own agent (a run's or console chat's signed claims) says why it
    # reopens; an outside /mcp client may leave it out (#7003).
    if change is StatusChange.REOPEN and not reason and current_claims() is not None:
        return {
            "error": "Say why you are reopening the case: send a reason with the "
            "status. Nothing was changed."
        }
    # Before anything is written, so a held close leaves the case as it was.
    if change is StatusChange.CLOSE and (
        refusal := held_close(
            case_id,
            # A raise in the same call counts; unrated stays unrated (#5770).
            priority=lambda: _closing_priority(case.get("priority"), priority),
        )
    ):
        return refusal
    # A run under a cap may not lower a case above it, or unrated, to it or under.
    if priority and (refusal := _lowering_refused(case.get("priority"), priority)):
        return refusal
    updates: Args = {}
    # One new entry per list, added under the case's lock with the rest.
    entries: Args = {}
    claims = current_claims()
    # A run's own agent (no principal behind the call) renames through the run's
    # retitle rule, after the rest is written.
    run_title = (
        title
        if title
        and not current_caller()
        and claims
        and claims.run_id
        and data.is_using_database()
        else None
    )
    if title and not run_title:
        updates["title"] = title
        # Marked only when a principal stands behind the call (chat, /mcp): a run's
        # own agent renaming the case must not hold off the run's retitle.
        if current_caller() and (edited := title_edited_activity(case, title)):
            entries["activities"] = edited
    if description:
        updates["description"] = description
    if status is not None:
        updates["status"] = status
    if priority:
        updates["priority"] = priority
    if assignee is not None:
        # Blank unassigns; re-sending the stored value keeps it.
        stored_owner = case.get("assignee")
        updates["assignee"], refusal = _resolve_assignee(assignee, current=stored_owner)
        if refusal:
            return refusal
        new_owner = updates["assignee"]
        if assignee_needs_assign(stored_owner, new_owner, actor()):
            if refusal := permission_refusal("cases.assign"):
                return refusal
        if named := newly_set_owner(stored_owner, new_owner):
            try:
                with service_session() as session:
                    require_owner_can_write(session, named)
                    require_case_owner_on_team(session, case, named, case_id)
                    require_owner_reads(session, case, named)
            except (OwnerCannotWrite, OwnerOffTeam, OwnerNotReader) as exc:
                return {"error": exc.message, "code": exc.code}
    if add_note:
        entries["notes"] = {
            "timestamp": utcnow().isoformat() + "Z",
            "content": add_note,
        }

    # Open work keeps a current owner or none, refused before anything is
    # written. Demo mode has no accounts to judge against.
    from core.cases.assignee import OwnerNotCurrent, require_current_owner

    owner = updates["assignee"] if "assignee" in updates else case.get("assignee")
    if data.is_using_database():
        try:
            with service_session() as session:
                require_current_owner(
                    session,
                    owner,
                    is_open=updates.get("status", case.get("status")) != CLOSED,
                )
        except OwnerNotCurrent as exc:
            return {"error": exc.message, "code": exc.code}

    # An agent's close over open work (#7149): a run's waits and closes by itself;
    # chat's and an outside /mcp caller's are refused with the list (#7151). Last
    # before the write, so nothing refused after it leaves a hold behind.
    waiting: Optional[Args] = None
    if change is StatusChange.CLOSE and data.is_using_database():
        waiting = _close_waits(case_id, reason, dropped_suggestions)
        if waiting and "error" in waiting:
            return waiting
        if waiting and waiting.get("waiting_to_close"):
            status, change = None, None
            updates.pop("status", None)

    # A run's own call (not chat, not /mcp) leaves a field a person set since the
    # run began, unless it names the value standing (#6966).
    guarded = (
        claims.run_id
        if claims
        and claims.run_id
        and claims.agent_id != agent_principal_id(CHAT_PLUGIN_ID)
        and data.is_using_database()
        else None
    )
    held: Args = {}
    from core.exceptions import CaseClosed
    from core.storage.service import EDIT, OPEN

    # A new owner is told in the write's transaction (#7018).
    handing = data.is_using_database() and bool(
        newly_set_owner(case.get("assignee"), updates.get("assignee"))
    )
    # What lets this model close, read before the write takes the case's lock.
    # Read for any close asked: the locked row below may turn it into one.
    authority = None
    if status == "closed":
        from core.cases.case_workflow_service import close_authority_now

        authority = close_authority_now()
    # A closed case is sealed (#6967): Vigil's agents reopen it first, and the
    # reopen may carry the other edits. An outside /mcp client's write lands
    # marked, and the answer says so, from the write's own session.
    write = OPEN if status not in (None, CLOSED) else EDIT
    sealed = case.get("status") == CLOSED
    # The write and a close share one session, so a refused close leaves the
    # case as it was. A write with no close owns its own session.
    try:
        written = _write_case_update(
            data,
            case_id,
            updates,
            entries,
            held,
            change=change,
            guarded=guarded,
            run_title=run_title,
            assignee=assignee,
            write=write,
            own_session=bool(change or guarded or sealed or handing),
            previous_owner=case.get("assignee") if handing else None,
            handing=handing,
            reason=reason,
            authority=authority,
            closed_over=(waiting or {}).get("closed_over"),
        )
    except CaseClosed as exc:
        return closed_refusal(exc)
    except ConclusionStands as exc:
        # The reopen's lock found a person's conclusion: nothing was written.
        return conclusion_stands(exc)
    except MergeHeld as exc:
        return {"error": str(exc), "code": exc.code}
    if "error" in written:
        return written
    change = written.get("change")
    result: Args = {"success": True, "case_id": case_id, **(waiting or {})}
    if after_close := written.get("after_close"):
        result["after_close"] = after_close
    if into := written.get("merged_into"):
        result["merged_into"] = into
    if change is StatusChange.REOPEN and data.is_using_database():
        from core.cases.case_workflow_service import standing_conclusion

        # An outside caller's reopen keeps a person's conclusion on the case.
        with service_session() as session:
            if standing := standing_conclusion(session, case_id):
                result["standing_conclusion"] = standing
    # A status a person's edit held back is explained by refused_note; a
    # waiting close keeps its reason for the close.
    if (
        reason
        and not change
        and not (waiting or {}).get("waiting_to_close")
        and "status" not in held
    ):
        result["reason_note"] = (
            f"the case was already {status}; the rest was saved and the reason "
            "was not recorded"
            if status == case.get("status")
            else "only a close or a reopen keeps a reason; the rest was saved "
            "and the reason was not recorded"
        )
    if held:
        result["refused"] = held
        result["refused_note"] = person_edits.refusal_text(held)
    if run_title:
        from core.workflows.run_bridge_router import _retitle_case

        try:
            # After the close commits, so a case this call closed keeps its title.
            why = _retitle_case(case_id, claims.run_id, run_title)
        except Exception:  # noqa: BLE001 — the rest of the call is written
            why = "the title could not be written"
        result["title_applied"] = why is None
        result["title_note"] = (
            "the case was renamed"
            if why is None
            else f"the title was not applied: {why}"
        )
    return result


def _close_waits(
    case_id: str, reason: Optional[str], dropped: Optional[list]
) -> Optional[Args]:
    """What an agent's close over open work does instead (#7149): chat is refused
    with the list; a run's close is stored as waiting, and the answer says so.
    An outside /mcp client's is refused with the list too (#7151); when only
    unread alerts remain, ``closed_over`` is what the close goes over.
    None when the close goes ahead: settled, or no agent of Vigil's asks it."""
    from core.cases import close_check
    from core.cases.close_check import said, unsettled

    claims = current_claims()
    chat = claims is not None and claims.agent_id == agent_principal_id(CHAT_PLUGIN_ID)
    if claims is None:
        if close_check.closer_kind() != close_check.OUTSIDE:
            return None
        items = unsettled(case_id)
        if why := close_check.outside_refusal(items, False, console=True):
            return {
                "error": why,
                "code": "close_unsettled",
                "unsettled": items,
            }
        return {"closed_over": items} if items else None
    if not (chat or claims.run_id):
        return None
    not_dropped: list = []
    if dropped and not chat:
        from core.response.approval_service import drop_suggestions

        _, not_dropped = drop_suggestions(
            case_id, dropped, claims.run_id, claims.agent_id
        )
    items = unsettled(case_id, closing_run=None if chat else claims.run_id, agent=True)
    if not items:
        return {"not_dropped": not_dropped} if not_dropped else None
    if chat:
        return {
            "error": f"Not closed: work is still open on the case: {said(items)}. "
            "A person closes over open work from the case's Close dialog, which "
            "lists it. Nothing was changed.",
            "code": "close_unsettled",
            "unsettled": items,
        }
    from core.workflows.run_bridge_router import hold_close

    if not hold_close(
        case_id, claims.run_id, None, items, reason=reason, not_dropped=not_dropped
    ):
        return {
            "error": f"Not closed: work is still open on the case: {said(items)}, "
            "and this run's earlier close no longer stands, so a person decides. "
            "Nothing was changed.",
            "code": "close_unsettled",
            "unsettled": items,
        }
    return {
        "waiting_to_close": True,
        "unsettled": items,
        **({"not_dropped": not_dropped} if not_dropped else {}),
        "message": "The case is Waiting to close: it closes by itself once "
        f"nothing is left. Waiting for: {said(items)}",
    }


# Conclusions a challenge may name: the six outcomes and duplicate (#7007).
CHALLENGE_CONCLUSIONS = tuple(c.value for c in CLOSE_CHOICES)


# A live run disputes a person's conclusion (#7005), on any case it reads: the one
# write not held to its own case. An open challenge takes its evidence instead.
def challenge_conclusion(
    *,
    case_id: str,
    conclusion: str = "",
    evidence: str = "",
    finding_ids: Optional[list] = None,
) -> Args:
    claims = current_claims()
    if (
        claims is None
        or not claims.run_id
        or claims.agent_id == agent_principal_id(CHAT_PLUGIN_ID)
    ):
        return {
            "error": "Only a live run challenges a person's conclusion; a person "
            "disputes one in the console. Nothing was changed."
        }
    conclusion = str(conclusion or "").strip().lower()
    evidence = str(evidence or "").strip()
    missing = [
        n for n, v in (("conclusion", conclusion), ("evidence", evidence)) if not v
    ]
    if missing:
        return {
            "error": f"Missing {' and '.join(missing)}: a challenge says the "
            "conclusion you would reach and the evidence it rests on. Nothing was "
            "changed.",
            "code": "challenge_incomplete",
            "missing": missing,
        }
    if conclusion not in CHALLENGE_CONCLUSIONS:
        return {
            "error": f"conclusion must be one of {', '.join(CHALLENGE_CONCLUSIONS)}, "
            f"got {conclusion!r}. Nothing was changed.",
            "code": "challenge_incomplete",
        }
    if not _reached().is_using_database():
        return {"error": "Demo cases can't be challenged"}
    # The case-read check: a case the run can't read is not there.
    if _no_case(case_id):
        raise no_such_case(case_id)
    # Bounded: model text, stored on the case and its entry.
    evidence = evidence[:4000]
    ids = list(
        dict.fromkeys(str(i).strip()[:100] for i in finding_ids or [] if str(i).strip())
    )[:50]
    # Another case, closed: held on this run until its attack is upheld (#7170);
    # open with an agent's conclusion, until this run's answer stands (#7513).
    own = _own_case()
    if case_id != own and (
        held := _held_challenge(
            claims.run_id, case_id, conclusion, evidence, ids, has_case=bool(own)
        )
    ):
        return held
    from core.cases.case_workflow_service import CaseWorkflowService

    try:
        with service_session() as session:
            done = CaseWorkflowService().challenge(
                session,
                case_id,
                conclusion=ClosureCategory(conclusion),
                evidence=evidence,
                finding_ids=ids,
                run_id=claims.run_id,
            )
    except ChallengeRefused as exc:
        return {"error": exc.message, "code": exc.code}
    if done is None:
        raise no_such_case(case_id)
    stood = done["challenge"].get("stood") or {}
    said = (
        "Raised a challenge"
        if done["raised"]
        else "Added your evidence to the challenge already open"
    ) + (", and reopened the case" if done["reopened"] else "")
    return {
        "success": True,
        "case_id": case_id,
        "raised": done["raised"],
        "reopened": done["reopened"],
        "message": f"{said}. The person's conclusion stands "
        f"({stood.get('category')}, by {done['author']}) until a "
        "person answers it; no agent may close the case meanwhile.",
    }


def _held_challenge(
    run_id: str,
    case_id: str,
    conclusion: str,
    evidence: str,
    ids: list,
    has_case: bool = True,
) -> Optional[Args]:
    """The answer to a challenge of another, closed case (#7170), or of another
    open case whose conclusion is an agent's (#7513); None where #7005's path
    answers: a person's conclusion or an open challenge, or no conclusion."""
    from core.cases import held_challenges
    from core.cases.closure import closure_says_real, open_challenge, person_concluded
    from core.cases.open_disagreements import has_agent_conclusion
    from core.storage.models import Case, CaseClosureInfo

    with service_session() as session:
        case = session.get(Case, case_id)
        if case is None:
            return None
        closure = session.get(CaseClosureInfo, case_id)
        standing = closure.closure_category if closure else None
        is_open = case.status != "closed"
        # Open: #7005's path unless the conclusion standing is an agent's, and
        # this run has a case of its own: only a case's run delivers held calls.
        if is_open and (
            not has_case
            or person_concluded(session, closure)
            or open_challenge(closure)
            or not has_agent_conclusion(session, case_id)
        ):
            return None
    if is_open:
        # Any conclusion: this one is evidence for the case, not a decision.
        held_challenges.hold(
            run_id,
            held_challenges.held_call(
                case_id, conclusion, evidence, ids, standing, kind="open"
            ),
        )
        return {
            "success": True,
            "case_id": case_id,
            "held": True,
            "message": f"Held on this run; {case_id} was not changed. Once this "
            "run ends with an answer that stands, your evidence is shown on "
            f"{case_id} as another case's disagreement, for its next run to "
            "test. Its conclusion, status and priority stay as they are.",
        }
    if closure_says_real(conclusion) is not True:
        return {
            "error": f"{case_id} is closed and not this run's case: a challenge to "
            "it must conclude an attack (attack_confirmed or attack_blocked). "
            "Nothing was changed.",
            "code": "not_attack",
        }
    if closure_says_real(standing) is not False:
        return {
            "error": f"{case_id} is closed as {standing or 'nothing'}, which does "
            "not say there was no attack, so there is nothing for an attack "
            "verdict to correct. Nothing was changed.",
            "code": "not_no_attack",
        }
    held_challenges.hold(
        run_id,
        held_challenges.held_call(case_id, conclusion, evidence, ids, standing),
    )
    return {
        "success": True,
        "case_id": case_id,
        "held": True,
        "message": f"Held on this run; {case_id} was not changed and stays closed. "
        "It takes effect only if this run ends with a malicious verdict that "
        "review upholds: then an agent's conclusion is corrected where autonomy "
        "allows it, and any other is put in question for a person.",
    }


def closed_refusal(exc: Any) -> Args:
    """A tool's answer to the seal's refusal (#6967): who closed the case and
    when, and that it must be reopened first. Final: nothing retries it."""
    body = exc.body
    return {
        "error": exc.message,
        "code": "case_closed",
        "closed_by": body.get("closed_by"),
        "closed_at": body.get("closed_at"),
        "reopen": "Reopen the case first (status open); the reopen may carry "
        "the other edits.",
        # Merged away (#7104): add to this case instead.
        **({"merged_into": into} if (into := body.get("merged_into")) else {}),
    }


def _write_case_update(
    data: Any,
    case_id: str,
    updates: Args,
    entries: Args,
    held: Args,
    *,
    change: Any,
    guarded: Optional[str],
    run_title: Optional[str],
    assignee: Optional[str],
    write: str,
    own_session: bool,
    reason: Optional[str],
    authority: Optional[dict],
    previous_owner: Optional[str] = None,
    handing: bool = False,
    closed_over: Optional[list] = None,
) -> Args:
    """``update_case``'s write: ``{"change": ...}``, with ``after_close`` when
    it landed on a closed case, or an ``error``; ``held`` receives the fields a
    person's edit kept."""
    from core.storage.service import EDIT, landed_after_close, landed_merged_into

    with service_session() if own_session else nullcontext() as session:
        if guarded and updates:
            from core.storage.models import Case
            from core.storage.service import case_for_write

            # Read under the lock the write below takes again in this session.
            row = case_for_write(session, case_id, write=write)
            if isinstance(row, Case):
                held.update(person_edits.refused(session, row, guarded, updates))
            for field in list(held):
                updates.pop(field)
            # A reopen a person's edit held is no reopen: the rest is sealed.
            if "status" not in updates:
                write = EDIT
            # From the locked row: the case may have moved since the read above.
            if isinstance(row, Case):
                change = status_change(row.status, updates.get("status"))
            if held and not (updates or entries or run_title):
                return {
                    "error": person_edits.refusal_text(held),
                    "code": "edited_by_person",
                    "refused": held,
                }
        if (updates or entries) and not data.append_to_case(
            case_id, entries, session=session, write=write, **updates
        ):
            return {"error": "Failed to update case"}
        if handing and "assignee" in updates:  # a person's later edit may hold it
            note_owner(
                session,
                case_id=case_id,
                previous=previous_owner,
                new=updates["assignee"],
            )
            record_response(
                session,
                case_id,
                newly_set_owner(previous_owner, updates["assignee"]),
            )
        if change:
            record_status_change(
                session,
                case_id,
                change,
                closed_by=actor(),
                by_model=change is StatusChange.CLOSE,
                take_ownership=assignee is None,
                reason=reason,
                authority=authority,
                closed_over=closed_over,
            )
        landed = landed_after_close(session, case_id) if session else None
        into = landed_merged_into(session, case_id) if session else None
    written: Args = {"change": change}
    if landed:
        written["after_close"] = landed
    if into:
        written["merged_into"] = into
    return written


# Restricting a case and removing readers (#4358). Both narrow, so any caller
# holding cases.restrict may; widening (adding a reader, lifting) is a person's own
# act in the console and is refused here by case_readers itself. A case the
# caller can't read is not found.
PERSON_IN_CONSOLE = "A person must do this in the console"


def _restricter(session: Any) -> Any:
    """Never a person acting directly. A chat turn or run acts for its bound person
    (none when unattended); an MCP caller for its credential's person, or as
    itself when that is a service account."""
    from core.auth import principals
    from core.cases.agent_closure import principal_for_username
    from core.cases.case_readers import Restricter
    from core.integrations.mcp.surface import current_caller
    from core.storage.models import Principal

    claims = current_claims()
    if claims is not None:
        return Restricter(principal_id=None, for_person=claims.person_id)
    caller = current_caller()
    principal = principal_for_username(session, caller) if caller else None
    row = session.get(Principal, principal) if principal else None
    if row is not None and row.kind == principals.SERVICE_ACCOUNT:
        return Restricter(principal_id=principal, service_account=True)
    return Restricter(principal_id=None, for_person=principal)


def _named(session: Any, names: Optional[list]) -> Optional[list]:
    """Principal ids for usernames or ids; one that names nobody is passed on as
    sent, for case_readers to refuse."""
    from core.cases.agent_closure import principal_for_username
    from core.storage.models import Principal

    if names is None:
        return None
    ids = []
    for name in names:
        text = str(name or "").strip()
        if text and session.get(Principal, text) is None:
            text = principal_for_username(session, text) or text
        ids.append(text)
    return ids


def _change_readers(case_id: str, change: Callable[[Any, Any, Any], Any]) -> Args:
    from core.cases.case_readers import ReadersRefused
    from core.storage.models import Case
    from core.storage.service import OPEN, case_for_write

    if not _data().is_using_database():
        return {"error": "Demo cases can't be restricted"}
    try:
        with service_session() as session:
            # Who may read a case is never sealed (#6967).
            case = case_for_write(session, case_id, write=OPEN)
            if not isinstance(case, Case):
                raise no_such_case(case_id)
            readers = change(session, case, _restricter(session))
            teams = list(case.reader_team_ids or [])
    except ReadersRefused as exc:
        # Chat and MCP have no direct person: say where it can be done.
        message = exc.message
        if message.startswith("A person must do this"):
            message = message.replace("A person must do this", PERSON_IN_CONSOLE, 1)
        return {"error": message, "code": exc.code}
    return {
        "success": True,
        "case_id": case_id,
        "readers": readers,
        "reader_teams": teams,
    }


def restrict_case(
    *, case_id: str, readers: Optional[list] = None, reader_teams: Optional[list] = None
) -> Args:
    for permission in ("cases.write", "cases.restrict"):
        if refusal := permission_refusal(permission):
            return refusal
    from core.cases import case_readers

    def change(session: Any, case: Any, actor: Any) -> Any:
        # An unattended run names nobody of its own: only the defaults, then removals.
        if readers is not None and actor.principal_id is None and not actor.for_person:
            raise case_readers.ReadersRefused(
                "A run no person started names no reader: restrict without a "
                "list (the owner and task assignees), then remove names"
            )
        return case_readers.restrict(
            session, case, _named(session, readers), actor, reader_teams
        )

    return _change_readers(case_id, change)


def change_case_readers(
    *,
    case_id: str,
    remove: Optional[list] = None,
    add: Optional[list] = None,
    remove_teams: Optional[list] = None,
    add_teams: Optional[list] = None,
) -> Args:
    for permission in ("cases.write", "cases.restrict"):
        if refusal := permission_refusal(permission):
            return refusal
    from core.cases import case_readers

    return _change_readers(
        case_id,
        lambda session, case, actor: case_readers.change_readers(
            session,
            case,
            actor,
            add=_named(session, add) or (),
            remove=_named(session, remove) or (),
            add_teams=add_teams or (),
            remove_teams=remove_teams or (),
        ),
    )


# One read-only bash command over a case's view, run in the agent-shell sidecar
# (#4199). Named for its lead verb: attribution.effectful reads it as a read.
# A non-zero exit is an answer; a sidecar that is down or a command past its
# limit is unavailable, which a run records as a visibility gap.
async def _read_case_shell(args: Args) -> Args:
    import base64

    import httpx

    from core.cases.case_view import render_case_view, shell_address, shell_token
    from core.memory.recall import _run_case

    command = str(args.get("command") or "")
    if not command.strip():
        raise MCPFailure("invalid_args", "read_case_shell needs a command")
    # A run started on a case reads it without retyping its id (#5708).
    own_case = await asyncio.to_thread(_run_case, current_claims())
    case_id = str(args.get("case_id") or "").strip() or own_case or ""
    if not case_id:
        raise MCPFailure(
            "invalid_args",
            "read_case_shell needs a case_id: this run isn't tied to a case",
        )
    socket, url = shell_address()
    if not socket and not url:
        raise MCPFailure(
            "unavailable", "no case shell is configured on this deployment"
        )
    view = await render_case_view(case_id)
    if view is None:
        # An id that exists is always honoured; a wrong one names the run's case.
        hint = f"; this run's case is {own_case}" if own_case else ""
        raise MCPFailure("not_found", f"no such case: {case_id}{hint}")
    transport = httpx.AsyncHTTPTransport(uds=socket) if socket else None
    token = shell_token()
    try:
        async with httpx.AsyncClient(
            transport=transport,
            base_url=url or "http://shell",
            timeout=httpx.Timeout(None, connect=5.0),
            headers={"Authorization": f"Bearer {token}"} if token else None,
        ) as client:
            response = await client.post(
                "/run",
                json={"command": command, "view": base64.b64encode(view).decode()},
            )
    except httpx.HTTPError as exc:
        raise MCPFailure(
            "unavailable", f"the case shell could not be reached: {exc}"
        ) from None
    answer = (
        response.json()
        if response.headers.get("content-type", "").startswith("application/json")
        else {}
    )
    if response.status_code == 400:
        raise MCPFailure("invalid_args", str(answer.get("error") or response.text))
    if response.status_code == 401:
        raise MCPFailure(
            "unavailable",
            (
                "the case shell refused this backend's SHELL_TOKEN"
                if token
                else "the case shell requires a bearer and this backend has no SHELL_TOKEN"
            ),
        )
    if response.status_code != 200:
        raise MCPFailure(
            "unavailable",
            f"the case shell answered {response.status_code}: {answer.get('error') or response.text[:300]}",
        )
    if answer.get("timed_out"):
        # The shell answered: too slow, not unreachable. Its own limit, not the tool's bound.
        limit = answer.get("timeout_ms")
        raise MCPFailure(
            "timeout",
            f"the command passed its {limit} ms limit and was killed",
            timeout_ms=limit if isinstance(limit, int) else None,
        )
    return {
        "case_id": case_id,
        "exit_code": answer.get("exit_code"),
        "stdout": answer.get("stdout", ""),
        "stderr": answer.get("stderr", ""),
        # Cut by the shell, so nothing downstream cuts it again unannounced.
        "truncated": bool(answer.get("truncated")),
        # The full length of stdout, so the agent knows how much a tail -c has left.
        "stdout_bytes": answer.get("stdout_bytes"),
    }


def _raise_to_finding(data: Any, case_id: str, finding_id: str) -> None:
    """Under a cap, a case rated below a finding it now holds rises to it (#5793)."""
    from core.response.ceiling import (
        finding_priorities,
        highest_priority,
        priority_band,
    )

    case = data.get_case(case_id) or {}
    stored = priority_band(case.get("priority"))
    band = highest_priority(finding_priorities([finding_id]))
    # An unrated case is already held as unrated; never lowered here.
    if stored and band and highest_priority([stored, band]) != stored:
        data.update_case(case_id, priority=band)


def add_finding_to_case(*, case_id: str, finding_id: str) -> Args:
    if refusal := permission_refusal("cases.write") or permission_refusal(
        LINK_FINDINGS
    ):
        return refusal
    from core.cases import case_journal_service

    data = _data()
    try:
        linked = case_journal_service.link_finding(
            data, case_id, finding_id, strict=True
        )
    except LookupError:
        raise no_such("alert", finding_id)
    if linked is None:
        if _no_case(case_id):
            raise no_such_case(case_id)
        return {"error": f"Failed to add {finding_id} to {case_id}"}
    if _run_capped():
        _raise_to_finding(data, case_id, finding_id)
    return {
        "success": True,
        "message": (
            f"Added {finding_id} to {case_id}"
            if linked
            else f"{finding_id} was already on {case_id}"
        ),
    }


def add_resolution_step(
    *,
    case_id: str,
    description: str,
    action_taken: str,
    result: Optional[str] = None,
) -> Args:
    if refusal := permission_refusal("cases.write"):
        return refusal
    from core.cases import case_journal_service

    step = case_journal_service.append_resolution_step(
        _data(),
        case_id,
        description=description,
        action_taken=action_taken,
        result=result,
    )
    if step is None:
        if _no_case(case_id):
            raise no_such_case(case_id)
        return {"error": f"Failed to add resolution step to {case_id}"}
    return {
        "success": True,
        "message": f"Added resolution step to {case_id}",
        "step": step,
    }


def get_technique_rollup(
    *, min_confidence: float = 0.0, time_range: str = "all"
) -> Args:
    from core.threat_intel.occurrence_rollup import occurrence_rollup

    return occurrence_rollup(
        min_confidence=min_confidence,
        time_range=time_range,
        service=_data(),
    )


async def list_completed_hunts(*, start: str, end: str, limit: int = 200) -> Any:
    return await pack_completed_hunts(start=start, end=end, limit=limit)


# A whole replay carries two digests per decision and ran to ~450,000 characters,
# which the tool result cap truncated to nothing useful. The tool answers a
# bounded summary of a step or range instead: no digests, the latest steps when
# none is asked for, and a hard ceiling on the text either way.
REPLAY_MAX_STEPS = 5
REPLAY_MAX_RECALLED = 5
REPLAY_NOTE_CHARS = 200
REPLAY_MAX_CHARS = 8_000


def _step(value: Any, name: str) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        raise MCPFailure(
            "invalid_args", f"replay_hunt {name} must be a whole step number"
        ) from None


def _clip(text: Any, limit: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _replay_summary(report: Args, first: Optional[int], last: Optional[int]) -> Args:
    decisions = [d for d in report.get("decisions") or [] if isinstance(d, dict)]
    if first is None and last is None:
        picked = decisions[-REPLAY_MAX_STEPS:]
        window = "latest steps"
    else:
        lo = first if first is not None else 0
        picked = [
            d
            for d in decisions
            if lo
            <= int(d.get("iteration") or 0)
            <= (last if last is not None else 10**9)
        ]
        window = f"steps {lo} to {last if last is not None else 'the end'}"
    omitted = max(len(picked) - REPLAY_MAX_STEPS, 0)
    picked = picked[:REPLAY_MAX_STEPS]
    steps = [
        {
            "step": d.get("iteration"),
            "decision_id": d.get("decision_id"),
            "action": d.get("action"),
            "target": d.get("target"),
            "cost_usd": d.get("cost_usd"),
            "reproduced": d.get("mismatch") is None,
            "mismatch": _clip(d.get("mismatch"), REPLAY_NOTE_CHARS) or None,
            "exact": d.get("exact"),
        }
        for d in picked
    ]
    recalled = [str(n) for n in report.get("recalled") or []]
    summary: Args = {
        "hunt_id": report.get("hunt_id"),
        "window": window,
        "steps_in_run": len(decisions),
        "steps": steps,
        "recalled": [
            _clip(n, REPLAY_NOTE_CHARS) for n in recalled[:REPLAY_MAX_RECALLED]
        ],
    }
    if omitted:
        summary["omitted_steps"] = (
            f"{omitted} more steps matched; ask for a narrower step or range"
        )
    if len(recalled) > REPLAY_MAX_RECALLED:
        summary["omitted_recalled"] = len(recalled) - REPLAY_MAX_RECALLED
    # Shed from the oldest end until it fits, saying so rather than cutting a row.
    while len(json.dumps(summary, default=str)) > REPLAY_MAX_CHARS and summary["steps"]:
        summary["steps"] = summary["steps"][1:]
        summary["omitted_steps"] = (
            "output limit reached; ask for a narrower step or range"
        )
    return summary


# None from the read is "nothing to replay"; a model needs a body, not null.
async def replay_hunt(
    *,
    run_id: str,
    decision_id: Optional[str] = None,
    step: Any = None,
    from_step: Any = None,
    to_step: Any = None,
) -> Any:
    if not run_id:
        raise MCPFailure(
            "invalid_args", "replay_hunt is missing a required argument: run_id"
        )
    first, last = _step(from_step, "from_step"), _step(to_step, "to_step")
    only = _step(step, "step")
    if only is not None:
        first = last = only
    # agent-serve answers any run id, so a run on a case the caller can't read
    # (#4359) is refused here, worded as one with nothing to replay.
    if await asyncio.to_thread(run_unreadable, str(run_id)):
        raise no_such("run", run_id, _own_run())
    report = await read_replay(str(run_id), decision_id or None)
    if report is None:
        if (absent := await asyncio.to_thread(_absent_run, str(run_id))) is not None:
            raise absent
        return {"error": f"Nothing to replay for run {run_id}"}
    return _replay_summary(report, first, last)


_SECURITY_TOOLS = frozenset(
    {
        "analyze_coverage",
        "search_detections",
        "identify_gaps",
        "get_coverage_stats",
        "detection_metrics",
        "emulate_next",
        "get_detection_count",
        "lint_detections",
        "check_detection_candidate",
        "save_detection_rule",
        "detection_rule_exception",
        "reconstruct_run",
        "link_detection_rule",
    }
)


def _decided(action: Any, verb: str) -> Args:
    if action:
        from core.response.approval_service import attach_reviews

        attach_reviews([action])
        return asdict(action)
    return {"error": f"Action not found or cannot be {verb}"}


# The tool names a hash the way an analyst does. Feed rows store hash_*.
_TOOL_HASH_TYPES = {"md5": "hash_md5", "sha1": "hash_sha1", "sha256": "hash_sha256"}


# The local indicator database, fed by the threat-feed poller. A miss is returned
# as a row: an indicator no feed knows is a finding, not an empty answer.
def _indicator_lookup(args: Args) -> Any:
    from core.threat_intel.threat_feed_service import lookup_indicators

    values = args.get("values") or ([args["value"]] if args.get("value") else [])
    if not values:
        raise MCPFailure(
            "invalid_args", "lookup_indicators is missing a required argument: values"
        )

    indicator_type = args.get("indicator_type", "ip")
    hits = lookup_indicators(
        _TOOL_HASH_TYPES.get(indicator_type, indicator_type),
        [str(v) for v in values],
    )
    return [
        {
            **(hits.get(value) or {}),
            # The row names the value as asked, not the feed's stored spelling.
            "indicator_type": indicator_type,
            "indicator_value": value,
            "known": value in hits,
        }
        for value in values
    ]


# Recent feed rows through the coverage check (#905). Proposes; never hunts.
def _propose_feed_hunts(args: Args) -> Any:
    from core.threat_intel.threat_feed_service import (
        RECENT_INDICATOR_LIMIT,
        propose_hunts_from_recent_indicators,
    )

    try:
        limit = int(args.get("limit", RECENT_INDICATOR_LIMIT))
    except (TypeError, ValueError):
        raise MCPFailure(
            "invalid_args", f"limit must be an integer, got {args.get('limit')!r}"
        ) from None
    return propose_hunts_from_recent_indicators(limit=limit)


# The RSS cache the collector fills (services/api/rss_facts.py). Reads only;
# agents never name a URL or fetch anything.
def _rss_entries(args: Args) -> Any:
    from core.integrations.rss.entries import list_entries

    try:
        return list_entries(
            feed_id=args.get("feed_id"),
            since=args.get("since"),
            limit=args.get("limit", 20),
            cursor=args.get("cursor"),
        )
    except ValueError as exc:
        raise MCPFailure("invalid_args", str(exc)) from None


# What a CVE is (#7371): data about the flaw, never which hosts carry it.
async def _vulnerability_record(args: Args) -> Any:
    from core.integrations import entity_facts

    try:
        return await entity_facts.read_vulnerability(args.get("cve"))
    except entity_facts.NotACve as exc:
        raise MCPFailure("invalid_args", str(exc)) from None


# Weaknesses a weakness_test tool proved (#7381), stored with their state history.
def _weaknesses(args: Args) -> Any:
    from core.detections.weaknesses import list_weaknesses

    try:
        return list_weaknesses(target=args.get("target"), state=args.get("state"))
    except ValueError as exc:
        raise MCPFailure("invalid_args", str(exc)) from None


_INTEL_TOOLS: Dict[str, Callable[[Args], Any]] = {
    "lookup_indicators": _indicator_lookup,
    "list_rss_entries": _rss_entries,
    "propose_feed_hunts": _propose_feed_hunts,
    VULNERABILITY_TOOL: _vulnerability_record,
    "list_weaknesses": _weaknesses,
}


# Episodic memory (#732). One mapping and not a list of rows, so
# tools_router._rows does not slice the Sightings, Verdicts and Gaps into rows of
# their own and lose which list each came from. The import is deferred as the
# other families' are: this module is imported to answer "is this a backend
# tool", which must not drag a database session factory in behind it.
def _recall(args: Args) -> Any:
    from core.memory.recall import recall_entity

    return recall_entity(args)


# The entity fact read. The harness's run-start read (#4742) sends entity_keys
# and gets the journaled read, unchanged; the lookup (#6473) offered to chat,
# /mcp and agents sends entities and an optional at. Either way the case is the
# calling run's own, never one an agent names. One mapping, as _recall.
async def _entity_facts(args: Args) -> Any:
    from core.integrations import entity_facts
    from core.memory.recall import _run_case

    lookup = "entities" in args
    keys = args.get("entities") if lookup else args.get("entity_keys")
    if isinstance(keys, str) and lookup:
        keys = [keys]
    if not isinstance(keys, list):
        raise MCPFailure("invalid_args", "entities must be a list of Entity Keys")
    own = await asyncio.to_thread(_run_case, current_claims())
    asked = str(args.get("case_id") or "").strip() or None
    if asked and asked != own:
        raise MCPFailure(
            "denied",
            f"case_id {asked} is not this run's own case; the case is the run's"
            + (f" ({own})" if own else ", and this call has none"),
        )
    at = None
    if lookup and args.get("at") not in (None, ""):
        try:
            at = entity_facts.parse_at(args["at"])
        except ValueError:
            raise MCPFailure("invalid_args", "at must be an ISO 8601 time") from None
    if lookup and await asyncio.to_thread(_investigating, current_claims()):
        # An investigation holds the address at a time only (#6475); the run-start
        # read above (entity_keys) is unchanged.
        refused = [str(k) for k in keys if not str(k).startswith("ip:")]
        if at is None or refused:
            why = f"refused: {', '.join(refused)}" if refused else "no `at` given"
            raise MCPFailure(
                "invalid_args", f"{entity_facts.INVESTIGATE_SCOPE} ({why})"
            )
    try:
        if lookup:
            return await entity_facts.lookup([str(k) for k in keys], at, own)
        # declared_only (#5211): the applied site revision's rows alone; no source asked.
        held = await entity_facts.read_keys(
            [str(k) for k in keys], own, args.get("declared_only") is True
        )
    except entity_facts.CaseUnreadable as exc:
        raise MCPFailure("denied", str(exc)) from None
    return held.journaled()


# Whether the calling run is an investigation, by the kind it was opened as.
def _investigating(claims: Any) -> bool:
    from core.workflows.run_resume import run_kind_of

    run_id = getattr(claims, "run_id", None)
    return bool(run_id) and run_kind_of(run_id) == "investigate"


# Report in, one of three answers out (#903). Reads only; never starts a hunt.
def _check_hunt_coverage(args: Args) -> Any:
    from core.memory.hunt_coverage import check_coverage

    try:
        return check_coverage(
            report=args.get("report"),
            entity_keys=args.get("entity_keys") or (),
            techniques=args.get("techniques") or (),
        )
    except ValueError as exc:
        raise MCPFailure("invalid_args", str(exc)) from None


# Learning episodes (#906): a window over Distil markers, and a JSONL export of a
# chosen subset. Mappings, for the same reason as _recall.
def _list_learning_episodes(args: Args) -> Any:
    from core.memory.learning_episodes import list_learning_episodes

    return list_learning_episodes(args)


def _export_learning_episodes(args: Args) -> Any:
    from core.memory.learning_episodes import export_learning_episodes

    return export_learning_episodes(args)


_MEMORY_TOOLS: Dict[str, Callable[[Args], Any]] = {
    RECALL_TOOL: _recall,
    FACTS_TOOL: _entity_facts,
    "check_hunt_coverage": _check_hunt_coverage,
    "list_learning_episodes": _list_learning_episodes,
    "export_learning_episodes": _export_learning_episodes,
}


def list_pending_approvals(**args: Any) -> Any:
    from core.response.approval_service import screen_actions

    limit = args.get("limit", 50)
    actions = _approvals().list_pending_approvals()[:limit]
    return [asdict(action) for action in screen_actions(actions)]


# A containment is resolved, or its requested state read again, as it is read (#5059).
async def get_approval_action(*, action_id: str) -> Args:
    from core.response import containment
    from core.response.approval_service import screen_action

    action = await asyncio.to_thread(_approvals().get_action, action_id)
    action = await containment.on_read(action, await containment.live_registry())
    # One on a case the caller can't read screens to None: not found, as a missing one.
    if (screened := screen_action(action)) is None:
        raise await asyncio.to_thread(missing, "approval action", action_id)
    return asdict(screened)


# Chat and MCP do not approve. The row stays as it is; a person confirms it
# on the Approvals screen. A run no person started passes permission_refusal,
# and this does not add a second denial for that case.
def approve_action(*, action_id: str) -> Args:
    if refusal := permission_refusal(APPROVE_PERMISSION):
        return refusal
    from core.response.approval_service import may_decide, review_words

    action = _approvals().get_action(action_id)
    # One on a case the caller can't read is not found, as on the route (#4359).
    if action is None or not may_decide(action):
        raise missing("approval action", action_id)
    words = review_words(action.review)
    message = "Confirm this action in Approvals. Chat cannot approve it."
    if words:
        message = f"{message} {words}."
    return {
        "action_id": action.action_id,
        "status": action.status,
        "review": action.review,
        "message": message,
    }


async def reject_action(*, action_id: str, reason: str) -> Args:
    from core.cases.agent_closure import acting_principal, actor
    from core.response.approval_decisions import ActionNotFound, decide_reject
    from core.response.approval_service import AlreadyDecided

    if refusal := permission_refusal(APPROVE_PERMISSION):
        return refusal
    claims = current_claims()
    # A run no person started holds no role, so it may withdraw only what its own
    # run raised, never a decision that is waiting on someone else.
    if claims is not None and not claims.username:
        action = _approvals().get_action(action_id)
        if action is None:
            raise missing("approval action", action_id)
        origin = action.workflow_run_id or (action.parameters or {}).get("run_id")
        if not origin or origin != claims.run_id:
            return {"error": f"Action {action_id} was not raised by this run"}
    try:
        decided = await decide_reject(
            _approvals(), action_id, reason, actor(), acting_principal(), via="chat"
        )
    except ActionNotFound:
        raise missing("approval action", action_id) from None
    except AlreadyDecided as e:
        return {"error": str(e)}
    return _decided(decided and decided[0], "rejected")


def get_approval_stats(**_args: Any) -> Any:
    return _approvals().get_stats()


# Names executed by the function of the same name in this module. Looked up
# when called, so the MCP wrappers and this door share that function.
# get_case is not here: agents read a case through read_case_shell, and
# get_case is kept only for the MCP tool that calls it.
_OWNED = frozenset(
    {
        "list_findings",
        "search_findings",
        "get_findings_stats",
        "get_finding",
        "dismiss_finding",
        "list_cases",
        "create_case",
        "add_finding_to_case",
        "update_case",
        CHALLENGE_TOOL,
        "add_resolution_step",
        "restrict_case",
        "change_case_readers",
        "get_technique_rollup",
        "list_completed_hunts",
        "replay_hunt",
        "list_pending_approvals",
        "get_approval_action",
        "approve_action",
        "reject_action",
        "get_approval_stats",
    }
)

# The owned tools that only read. Each is a plain function over blocking
# database reads, and one slow read on the event loop holds every other
# request on the worker, so these run in threads. The tools that write stay
# on the loop: they are short, and what they start may need it.
_READS = frozenset(
    {
        "list_findings",
        "search_findings",
        "get_findings_stats",
        "get_finding",
        "list_cases",
        "get_technique_rollup",
        "list_pending_approvals",
        "get_approval_stats",
    }
)


# Their own few threads, so a slow read that outlives its caller's timeout
# holds one of these and its database connection, not a thread the rest of
# the app shares. A read waiting for a free thread is dropped when its caller
# gives up.
_READ_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="tool-read")


async def _run_read(
    fn: Callable[..., Any], args: Args, deadline: Optional[float]
) -> Any:
    def read() -> Any:
        with statement_timeout_deadline(deadline):
            return fn(**args)

    call = functools.partial(contextvars.copy_context().run, read)
    return await asyncio.get_running_loop().run_in_executor(_READ_POOL, call)


# Returns (result, handled). handled is False only when the name is no backend
# tool at all, which is the caller's cue to try MCP.
async def execute_backend_tool(
    tool_name: str,
    tool_input: Optional[Args],
    registry: Optional["MCPRegistry"] = None,
    *,
    deadline: Optional[float] = None,
) -> Tuple[Any, bool]:
    try:
        return await _execute_backend_tool(
            tool_name, tool_input, registry, deadline=deadline
        )
    # A tool that lost Vigil's database is unavailable, not a broken handler.
    except Exception as exc:
        if (failure := unreached(exc)) is not None:
            raise failure from exc
        raise


async def _execute_backend_tool(
    tool_name: str,
    tool_input: Optional[Args],
    registry: Optional["MCPRegistry"],
    *,
    deadline: Optional[float],
) -> Tuple[Any, bool]:
    args = dict(tool_input or {})
    # permission_refusal reads the permissions-module binding. A caller bound to
    # nothing is refused.
    permission = TOOL_PERMISSIONS.get(tool_name)
    if permission and (refusal := permission_refusal(permission)):
        return refusal, True
    if permission in CASE_WRITES and "case_id" in args:
        failure = await asyncio.to_thread(not_own_case, args["case_id"])
        if failure is not None:
            raise failure
    if tool_name in RUN_CONTENT_TOOLS and (refusal := run_content_refusal()):
        return refusal, True

    if tool_name == FIND_INTEGRATION_TOOLS and registry is not None:
        from core.agents.integration_tools import find_integration_tools

        return find_integration_tools(registry, **args), True

    if tool_name == "read_case_shell":
        return await _read_case_shell(args), True

    if tool_name == SITE_PROPOSAL_TOOL:
        from core.site_proposal import save_site_proposal

        fields = ("files", "provenance", "questions")
        saved = await save_site_proposal(
            **{k: args.get(k) for k in fields}, registry=registry
        )
        return saved, True

    from core.workflows import wide_hunt

    if tool_name in wide_hunt.TOOLS:
        return await wide_hunt.execute(tool_name, args), True

    if tool_name in _READS:
        return await _run_read(globals()[tool_name], args, deadline), True

    if tool_name in _OWNED:
        result = globals()[tool_name](**args)
        if inspect.isawaitable(result):
            result = await result
        return result, True

    if tool_name in _SECURITY_TOOLS:
        from core.detections.tools import get_security_detection_tools

        return await getattr(get_security_detection_tools(), tool_name)(**args), True

    if tool_name in _INTEL_TOOLS:
        result = _INTEL_TOOLS[tool_name](args)
        if inspect.isawaitable(result):
            result = await result
        return result, True

    if tool_name in _MEMORY_TOOLS:
        result = _MEMORY_TOOLS[tool_name](args)
        if inspect.isawaitable(result):
            result = await result
        return result, True

    # Agent skills: read from disk, except those the scan holds, which read as
    # absent so the agent cannot learn their content. The verdicts come from the
    # database, hence off the event loop.
    if tool_name == READ_SKILL_TOOL:
        visible = await asyncio.to_thread(agent_skills)
        name = args.get("name")
        # A held skill reads as absent, so it answers exactly as a missing one. The
        # holds are read from the database, so a database that is down holds them all.
        if isinstance(name, str) and name and all(s.name != name for s in visible):
            if _data().is_demo_mode():
                raise no_such("skill", name)
            raise await asyncio.to_thread(missing, "skill", name)
        return read_skill(name, args.get("file"), skills=visible), True

    return None, False
