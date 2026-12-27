"""Case, overview, triage, and needs-you reads over demo rows.

Demo mode keeps findings and cases in memory. These screens used to read
Postgres anyway, so the banner said the data was demo while the pages showed
the database, or nothing. None of this opens a database connection.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
from typing import Optional

from core.cases.assignee import owner_states
from core.cases.combined_state import QueueItem
from core.cases.linked_entities import finding_entities
from core.findings.arrival_counts import is_not_evidence_source, range_window
from core.findings.source_evidence import (
    project_finding_source_evidence_for_list,
    stored_rule_guide,
)
from core.findings.source_link import resolve_source_link
from core.platform.demo_data_service import DemoDataService

_EPOCH = datetime(1970, 1, 1)
_CLOSED = "closed"


def load_demo() -> tuple[list[dict], list[dict]]:
    service = DemoDataService()
    return service.get_findings(10000), service.get_cases(10000)


def parse_utc(value: object) -> Optional[datetime]:
    """Naive UTC, matching the timestamps the database reads return."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _ord(value: Optional[datetime]) -> float:
    if value is None:
        return float("-inf")
    return (value - _EPOCH).total_seconds()


def _ids(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str) and item]


def _text(value: object) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def best_case_by_finding(cases: list[dict]) -> dict[str, dict]:
    """Newest case that links each finding. Tie-break is the case id."""
    best: dict[str, tuple[tuple, dict]] = {}
    for case in cases:
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            continue
        updated = parse_utc(case.get("updated_at")) or parse_utc(case.get("created_at"))
        rank = (_ord(updated), case_id)
        for finding_id in _ids(case.get("finding_ids")):
            current = best.get(finding_id)
            if current is None or rank > current[0]:
                best[finding_id] = (rank, case)
    return {finding_id: pair[1] for finding_id, pair in best.items()}


def terminal_state(case: Optional[dict], *, dismissed: bool = False) -> str:
    """The same partition the live read uses, for rows that have no live run.

    A dismissal wins. Every non-closed demo case is on the needs-you list, so
    its findings are needs-you rather than working: nothing is actually running.
    A closed case has no closure row, which counts as an agent close.
    """
    if dismissed:
        return "dismissed"
    if case is None:
        return "waiting"
    if (case.get("status") or "") == _CLOSED:
        return "resolved_auto"
    return "needs_you"


def open_case_ids(cases: list[dict]) -> set[str]:
    """Demo cases that are not closed. Nothing is investigating them for real."""
    return {
        case_id
        for case in cases
        if (case_id := case.get("case_id"))
        and isinstance(case_id, str)
        and (case.get("status") or "") != _CLOSED
    }


def _when(finding: dict) -> Optional[datetime]:
    return parse_utc(finding.get("timestamp") or finding.get("created_at"))


def in_window(when: Optional[datetime], window) -> bool:
    """True when ``when`` falls in ``[start, end)``, or always when ``window`` is None."""
    if window is None:
        return True
    return when is not None and window[0] <= when < window[1]


def _noise(finding: dict) -> bool:
    return bool(finding.get("noise_marked") or finding.get("noise_marked_at"))


def _evidence(finding: dict) -> Optional[dict]:
    projected = project_finding_source_evidence_for_list(
        {"entity_context": finding.get("entity_context")}
    )
    context = projected.get("entity_context")
    if not isinstance(context, dict):
        return None
    evidence = context.get("source_evidence")
    return evidence if isinstance(evidence, dict) else None


def feed_item(finding: dict, case: Optional[dict], *, link_configs: dict) -> dict:
    when = _when(finding)
    data_source = (
        finding.get("data_source")
        if isinstance(finding.get("data_source"), str)
        else ""
    )
    title = finding.get("title") if isinstance(finding.get("title"), str) else None
    description = (
        finding.get("description")
        if isinstance(finding.get("description"), str)
        else None
    )
    return {
        "finding_id": finding.get("finding_id"),
        "severity": finding.get("severity"),
        "data_source": data_source,
        "title": title,
        "description": description,
        "created_at": when.isoformat() if when else None,
        "source_evidence": _evidence(finding),
        "source_link": resolve_source_link(
            {
                "evidence_links": finding.get("evidence_links") or [],
                "data_source": data_source,
                "external_id": finding.get("external_id"),
            },
            configs=link_configs,
        ),
        "case_id": case.get("case_id") if case else None,
        "terminal_state": terminal_state(case, dismissed=_noise(finding)),
        "noise_marked": _noise(finding),
    }


def alertless_demo_cases(cases: list[dict], findings: list[dict], window) -> list[dict]:
    """Demo cases holding no alert, opened in ``window``, as the live read's rows.

    Demo cases have no run, no trail and no merge, so the origin is not recorded.
    """
    held = {
        f["finding_id"]
        for f in findings
        if isinstance(f.get("finding_id"), str) and not _noise(f)
    }
    return [
        {
            "case_id": case["case_id"],
            "terminal_state": terminal_state(case),
            "origin": "not_recorded",
        }
        for case in cases
        if isinstance(case.get("case_id"), str)
        and not held.intersection(_ids(case.get("finding_ids")))
        and in_window(parse_utc(case.get("created_at")), window)
    ]


def overview_parts(
    findings: list[dict],
    cases: list[dict],
    *,
    window,
    feed_limit: int,
) -> dict:
    """Arrivals, the states of findings created in ``window`` (every finding when None), and the feed.

    Agents and outcome nodes stay with Overview.
    """
    evidence_findings = [
        finding
        for finding in findings
        if not is_not_evidence_source(finding.get("data_source"))
    ]
    linked = best_case_by_finding(cases)
    arrivals: dict[str, int] = {}
    states = []
    for finding in evidence_findings:
        when = _when(finding)
        if not in_window(when, window):
            continue
        source = (
            finding.get("data_source")
            if isinstance(finding.get("data_source"), str)
            else ""
        )
        arrivals[source] = arrivals.get(source, 0) + 1
        case = linked.get(finding.get("finding_id"))
        states.append(
            {
                "finding_id": finding.get("finding_id"),
                "data_source": source,
                "terminal_state": terminal_state(case, dismissed=_noise(finding)),
                "case_id": case.get("case_id") if case else None,
            }
        )
    configs: dict = {}
    ranked = sorted(
        (finding for finding in evidence_findings if not _noise(finding)),
        key=lambda finding: (
            _when(finding) is not None,
            _ord(_when(finding)),
            finding.get("finding_id") or "",
        ),
        reverse=True,
    )
    feed = [
        feed_item(finding, linked.get(finding.get("finding_id")), link_configs=configs)
        for finding in ranked[:feed_limit]
    ]
    alertless = alertless_demo_cases(cases, findings, window)
    return {
        "empty": not evidence_findings
        and not alertless_demo_cases(cases, findings, None),
        "alertless": alertless,
        "arrivals": [
            {"data_source": name, "count": arrivals[name]} for name in sorted(arrivals)
        ],
        "states": states,
        "feed": feed,
    }


def overview_alert(
    findings: list[dict], cases: list[dict], finding_id: str
) -> Optional[dict]:
    linked = best_case_by_finding(cases)
    for finding in findings:
        if finding.get("finding_id") == finding_id:
            return feed_item(finding, linked.get(finding_id), link_configs={})
    return None


def linked_findings(finding_ids: object, findings: list[dict]) -> list[dict]:
    """Case detail rows for ids the case already stores, in that order."""
    by_id = {
        finding["finding_id"]: finding
        for finding in findings
        if isinstance(finding.get("finding_id"), str)
    }
    configs: dict = {}
    rows = []
    for finding_id in _ids(finding_ids):
        finding = by_id.get(finding_id)
        if finding is None:
            continue
        data_source = (
            finding.get("data_source")
            if isinstance(finding.get("data_source"), str)
            else ""
        )
        rows.append(
            {
                "finding_id": finding_id,
                "title": (
                    finding.get("title")
                    if isinstance(finding.get("title"), str)
                    else None
                ),
                "description": (
                    finding.get("description")
                    if isinstance(finding.get("description"), str)
                    else None
                ),
                "entities": finding_entities(finding.get("entity_context")),
                "rule_guide": stored_rule_guide(finding.get("entity_context")),
                "source_link": resolve_source_link(
                    {
                        "evidence_links": finding.get("evidence_links") or [],
                        "data_source": data_source,
                        "external_id": finding.get("external_id"),
                    },
                    configs=configs,
                ),
            }
        )
    return rows


def _matches(
    case: dict,
    *,
    findings_by_id: dict[str, dict],
    query: Optional[str],
    priority: Optional[str],
    assignee: Optional[str],
    unassigned: bool,
    state: Optional[str],
    closed: Optional[bool],
    sla_at_risk: bool,
    needs_you_only: bool,
    needs_you_ids: set[str],
    workflow_constrained: bool,
    data_source: Optional[str],
    working: bool,
    idle: bool,
    closed_by: Optional[str],
    alerts_from_ids: Optional[set[str]],
    counted_ids: Optional[set[str]] = None,
    team_ids: Optional[set[str]] = None,
    figure_ids: Optional[set[str]] = None,
) -> bool:
    # Demo cases have no workflow and no SLA, so those filters keep nothing.
    if workflow_constrained or sla_at_risk:
        return False
    status = (case.get("status") or "").strip()
    if closed_by:
        closed = True
    if figure_ids is not None:  # a figure's list is open and closed cases alike
        if (case.get("case_id") or "") not in figure_ids:
            return False
    elif closed is True:
        if status != _CLOSED:
            return False
    elif state:
        if status != state:
            return False
    elif status == _CLOSED:
        return False
    case_id = case.get("case_id") or ""
    if needs_you_only and case_id not in needs_you_ids:
        return False
    # Demo closes have no closure row; the demo tells them as its agents' runs, so
    # they read as a run's close (Overview's Resolved automatically opens ``run``).
    # A case's sampled close needs ``sampled_at``, which a demo case does not have.
    # (An alert's drawn dismissal is on one demo finding: see ``_demo_triage``.)
    # Demo cases have no live run, so no demo case is being worked.
    if working:
        return False
    # Idle is open and not needs-you; every open demo case needs you, so none.
    if idle and (status == _CLOSED or case_id in needs_you_ids):
        return False
    if closed_by not in (None, "agent", "run"):
        return False
    if alerts_from_ids is not None and not alerts_from_ids.intersection(
        _ids(case.get("finding_ids"))
    ):
        return False
    if counted_ids is not None and case_id not in counted_ids:
        return False
    if priority and (case.get("priority") or "") != priority:
        return False
    if assignee is not None or unassigned:
        owner = case.get("assignee") or ""
        if not (
            (assignee is not None and owner == assignee) or (unassigned and not owner)
        ):
            return False
    if data_source:
        sources = {
            findings_by_id.get(finding_id, {}).get("data_source")
            for finding_id in _ids(case.get("finding_ids"))
        }
        if data_source not in sources:
            return False
    if query:
        haystack = " ".join(
            str(case.get(field) or "")
            for field in ("title", "description", "case_id", "assignee")
        ).lower()
        if query.lower() not in haystack:
            return False
    if team_ids is not None and _case_team_id(case) not in team_ids:
        return False
    return True


def _case_team_id(case: dict) -> Optional[str]:
    team = case.get("team")
    if isinstance(team, dict) and isinstance(team.get("id"), str):
        return team["id"]
    team_id = case.get("team_id")
    return team_id if isinstance(team_id, str) else None


def _in_span(
    case: dict, alerts_from_ids: Optional[set[str]], counted_ids: Optional[set[str]]
) -> bool:
    if counted_ids is not None and case.get("case_id") not in counted_ids:
        return False
    if alerts_from_ids is None:
        return True
    return bool(alerts_from_ids.intersection(_ids(case.get("finding_ids"))))


def case_owners(cases: list[dict]) -> list[dict]:
    """Distinct non-blank demo owners, each with its state (none current: no database)."""
    names = sorted(
        {o for c in cases if isinstance(o := c.get("assignee"), str) and o.strip()}
    )
    states = owner_states(None, names)
    return [{"owner": name, "owner_state": states[name]} for name in names]


def demo_figure_ids(cases: list[dict], figure: str) -> set[str]:
    """The sample cases a figure's list holds: the oldest closed case is an agent
    close drawn into the sample and not checked yet, and the oldest case still open
    is a close a person overruled by reopening it. No sample case has a workflow, so
    none is matched to a model, and the other figures are empty."""

    def oldest(status_is_closed: bool) -> list[dict]:
        rows = [
            c
            for c in cases
            if isinstance(c.get("case_id"), str)
            and (c.get("status") == _CLOSED) is status_is_closed
        ]

        def key(c: dict) -> tuple:
            return (parse_utc(c.get("created_at")) or datetime.max, c["case_id"])

        return sorted(rows, key=key)[:1]

    sampled, overruled = oldest(True), oldest(False)
    by_figure = {
        "closed_by_agent_alone": sampled,
        "draws": sampled,
        "not_checked_yet": sampled,
        "disagreed": overruled,
        "scored": overruled,
    }
    return {c["case_id"] for c in by_figure.get(figure, [])}


def case_queue(
    cases: list[dict],
    findings: list[dict],
    *,
    now: datetime,
    limit: int,
    offset: int,
    query: Optional[str] = None,
    priority: Optional[str] = None,
    assignee: Optional[str] = None,
    unassigned: bool = False,
    state: Optional[str] = None,
    closed: Optional[bool] = None,
    sla_at_risk: bool = False,
    needs_you_only: bool = False,
    workflow_constrained: bool = False,
    data_source: Optional[str] = None,
    working: bool = False,
    idle: bool = False,
    closed_by: Optional[str] = None,
    alerts_from: Optional[str] = None,
    alerts_or_new_from: Optional[str] = None,
    teams: Optional[list[str]] = None,
    finding_ids: Optional[set[str]] = None,
    figure: Optional[str] = None,
) -> dict:
    """One page of demo cases, in the queue's shape. ``finding_ids`` keeps cases
    holding one of those findings (a zone's, #7207). ``figure`` keeps a figure's
    list (``demo_figure_ids``).

    The strip follows ``alerts_from``, ``alerts_or_new_from`` and ``teams``, and ignores the other
    filters. ``waiting`` is open unowned cases: a demo case has no live run.
    """
    needs = open_case_ids(cases)
    findings_by_id = {
        finding["finding_id"]: finding
        for finding in findings
        if isinstance(finding.get("finding_id"), str)
    }
    # Cases holding an alert from the span; None leaves the filter off.
    window = None if alerts_from is None else range_window(alerts_from, now)
    alerts_from_ids = (
        None
        if alerts_from is None
        else {
            finding_id
            for finding_id, finding in findings_by_id.items()
            if not _noise(finding) and in_window(_when(finding), window)
        }
    )
    # Cases holding an alert from the span, or opened in it holding none.
    counted_ids = None
    if alerts_or_new_from is not None:
        counted_window = range_window(alerts_or_new_from, now)
        held = {
            finding_id
            for finding_id, finding in findings_by_id.items()
            if not _noise(finding) and in_window(_when(finding), counted_window)
        }
        counted_ids = {
            case["case_id"]
            for case in cases
            if isinstance(case.get("case_id"), str)
            and held.intersection(_ids(case.get("finding_ids")))
        } | {
            row["case_id"]
            for row in alertless_demo_cases(cases, findings, counted_window)
        }
    team_ids = set(teams) if teams and figure is None else None
    figure_ids = None if figure is None else demo_figure_ids(cases, figure)
    matched = [
        case
        for case in cases
        if _matches(
            case,
            findings_by_id=findings_by_id,
            query=query,
            priority=priority,
            assignee=assignee,
            unassigned=unassigned,
            state=state,
            closed=closed,
            sla_at_risk=sla_at_risk,
            needs_you_only=needs_you_only,
            needs_you_ids=needs,
            workflow_constrained=workflow_constrained,
            data_source=data_source,
            working=working,
            idle=idle,
            closed_by=closed_by,
            alerts_from_ids=alerts_from_ids,
            counted_ids=counted_ids,
            team_ids=team_ids,
            figure_ids=figure_ids,
        )
    ]
    if finding_ids is not None:
        matched = [
            case
            for case in matched
            if finding_ids.intersection(_ids(case.get("finding_ids")))
        ]
    # A case id typed in the box names that case whatever the filters are.
    typed = (query or "").strip().lower()
    exact_case = next(
        (c for c in cases if typed and (c.get("case_id") or "").lower() == typed),
        None,
    )
    exact_id = exact_case.get("case_id") if exact_case else None
    exact_listed = exact_case is not None and any(c is exact_case for c in matched)
    matched.sort(
        key=lambda case: (
            0 if exact_listed and case is exact_case else 1,
            0 if (case.get("case_id") or "") in needs else 1,
            -_ord(
                parse_utc(case.get("updated_at")) or parse_utc(case.get("created_at"))
            ),
            case.get("case_id") or "",
        )
    )
    page = matched[offset : offset + limit]
    # The page's rows, plus the named case's when the filters leave it out.
    first_page_hit = exact_listed and offset == 0
    shown = page + ([exact_case] if exact_case and not first_page_hit else [])
    items = []
    for case in shown:
        case_id = case.get("case_id") or ""
        created = parse_utc(case.get("created_at"))
        updated = parse_utc(case.get("updated_at")) or created
        age = (now - created).total_seconds() if created else 0.0
        assignee_value = (
            case.get("assignee") if isinstance(case.get("assignee"), str) else ""
        )
        description = case.get("description")
        items.append(
            asdict(
                QueueItem(
                    case_id=case_id,
                    title=case.get("title") or case_id,
                    priority=case.get("priority"),
                    assignee=assignee_value or None,
                    combined_state=(case.get("status") or "open").strip() or "open",
                    workflow_id=None,
                    findings_count=len(_ids(case.get("finding_ids"))),
                    iteration_count=None,
                    cost_usd=None,
                    max_cost_usd=None,
                    budget_health=None,
                    comment_count=0,
                    last_activity=updated,
                    age_seconds=max(age, 0.0),
                    sla_seconds_left=None,
                    health_status=None,
                    needs_you=case_id in needs,
                    needs_you_reason=(
                        description
                        if case_id in needs
                        and isinstance(description, str)
                        and description
                        else None
                    ),
                    description=description if isinstance(description, str) else None,
                    sla_paused=False,
                    # No database in demo mode, so no stored owner is current.
                    owner_state=owner_states(None, [assignee_value]).get(
                        assignee_value
                    ),
                    team=(
                        case.get("team") if isinstance(case.get("team"), dict) else None
                    ),
                )
            )
        )
    exact = None
    if exact_id:
        exact = items[0] if first_page_hit else items.pop()
    if figure is not None:  # sample closes keep no trail, so nothing permitted them
        for item in items:
            item.update(
                closed_at=item["last_activity"],
                closure_category=None,
                outcome=None,
                permitted_by="not recorded",
                closed_by_run=False,
            )
    by_state: dict[str, int] = {}
    waiting = 0
    for case in cases:
        if team_ids is not None and _case_team_id(case) not in team_ids:
            continue
        if not _in_span(case, alerts_from_ids, counted_ids):
            continue
        status = (case.get("status") or "").strip()
        if not status or status == _CLOSED:
            continue
        by_state[status] = by_state.get(status, 0) + 1
        owner = case.get("assignee") or ""
        if not (isinstance(owner, str) and owner.strip()):
            waiting += 1
    return {
        "cases": items,
        "exact": exact,
        "exact_in_list": exact_listed,
        "figure": None if figure is None else {"figure": figure},
        "total": len(matched),
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(page) < len(matched),
        "strip": {
            "by_state": by_state,
            "sla_at_risk": 0,
            "closed_today": 0,
            "agent_closure_share": 0.0,
            "needs_you": sum(by_state.values()),
            "waiting": waiting,
            "working": 0,
            # every open demo case needs you, so none is idle
            "idle": 0,
        },
    }


# The one sample case with a resolved Jira issue and a prepared close (#6942).
_DEMO_RESOLVED_AT = "2026-01-15T09:30:00+00:00"


def demo_jira(cases: list[dict]) -> Optional[tuple[str, dict]]:
    """``(case id, its Jira block)`` for the first open demo case, oldest first."""
    open_cases = [
        (parse_utc(c.get("created_at")) or datetime.max, c["case_id"])
        for c in cases
        if c.get("status") != _CLOSED and isinstance(c.get("case_id"), str)
    ]
    if not open_cases:
        return None
    case_id = min(open_cases)[1]
    issue = {
        "key": "SEC-101",
        "status": "Done",
        "last_read": _DEMO_RESOLVED_AT,
        "resolution": "False Positive",
        "resolver": "Dana Ortiz",
        "resolved_at": _DEMO_RESOLVED_AT,
        "unreadable_since": None,
        "kept_open": None,
        "from_case_id": None,
        "merged_at": None,
    }
    return case_id, {
        "issues": [issue],
        # An agent looked after the resolution and concluded the opposite, so nothing
        # is filled in (#7183).
        "prepared": {
            "category": None,
            "reason": None,
            "note": (
                "An agent looked at this after Jira resolved it and concluded "
                "something else (malicious): pick what was found."
            ),
        },
        "unsettled": ["1 alert since the last run"],
        "agent": {
            "run_id": "demo-look-1",
            "at": "2026-01-15T10:05:00+00:00",
            "disposition": "malicious",
            "category": None,
            "jira_category": "false_alarm",
            "reason": (
                "The sign-in came from an address no other session of this user "
                "has used, and the same host then ran an encoded PowerShell command."
            ),
        },
    }


def _open_case_ids(cases: list[dict]) -> list[str]:
    """The open sample cases' ids, oldest first."""
    return [
        c["case_id"]
        for c in sorted(
            (
                c
                for c in cases
                if c.get("status") != _CLOSED and isinstance(c.get("case_id"), str)
            ),
            key=lambda c: (
                parse_utc(c.get("created_at")) or datetime.max,
                c["case_id"],
            ),
        )
    ]


def held_case_id(cases: list[dict]) -> Optional[str]:
    """The sample case whose close is held, with a Ready to close item (#7152)."""
    ids = _open_case_ids(cases)
    return ids[2] if len(ids) > 2 else None


def demo_failed_step(case_id: str) -> dict:
    """The sample failed step (#7190): the sample's own, no row behind it."""
    return {
        "kind": "failed_step",
        "step": "failed",
        "action_id": f"demo-step-{case_id}",
        "title": "Disable account j.rivera",
        "reason": "Failed: the identity provider answered 503 and the account is still active",
    }


def demo_containment(case_id: str) -> dict:
    """The sample containment (#7195) a close would leave: untimed, nobody answers for it."""
    return {
        "kind": "containment",
        "action_id": f"demo-containment-{case_id}",
        "timed": False,
        "reason": "Isolate host WS-0142 is in force with no end time and nobody answers for it",
    }


def needs_you_items(cases: list[dict], case_id: Optional[str] = None) -> dict:
    """Non-closed demo cases, oldest first. Home opens the case; nothing is approved."""
    wanted = _text(case_id)
    rows = []
    for case in cases:
        if (case.get("status") or "") == _CLOSED:
            continue
        current = case.get("case_id")
        if not isinstance(current, str) or not current:
            continue
        if wanted is not None and current != wanted:
            continue
        created = parse_utc(case.get("created_at"))
        description = (
            case.get("description") if isinstance(case.get("description"), str) else ""
        )
        # Same stamp the approval rows use. A zoneless value parses as local time.
        created_at = (
            "" if created is None else created.replace(tzinfo=timezone.utc).isoformat()
        )
        rows.append(
            (
                created or datetime.max,
                current,
                {
                    "kind": "open_case",
                    "source_id": current,
                    "title": case.get("title") or current,
                    "case_title": case.get("title") or current,
                    "reason": description or (case.get("status") or "open"),
                    "created_at": created_at,
                    "reversibility": "reversible",
                    "case_id": current,
                    "case_ids": [current],
                    "run_id": None,
                    "checkpoint_id": None,
                    "checkpoint_class": None,
                    "hypotheses": [],
                },
            )
        )
    rows.sort(key=lambda row: (row[0], row[1]))
    items = [row[2] for row in rows]
    sample = demo_jira(cases)
    for item in items:
        if sample and item["case_id"] == sample[0]:
            item.update(group="jira_resolution", jira=sample[1])
            item["reason"] = (
                f"Jira {sample[1]['issues'][0]['key']} resolved as False Positive by Dana Ortiz"
            )
    # The next open case, oldest first, is a containment left in force with no end
    # time, due for review (#7015): shown with no answer, as demo mode carries out nothing.
    open_ids = _open_case_ids(cases)
    for item in items:
        if len(open_ids) > 1 and item["case_id"] == open_ids[1]:
            item.update(
                kind="containment_review",
                title="Containment to review: Isolate host WS-0142",
                reason="In force with no end time; it was due for review",
                containment_review={
                    "action_type": "isolate_host",
                    "target": "WS-0142",
                    "undo_verb": "Release",
                    "review_at": item["created_at"],
                    "carried_out_at": item["created_at"],
                    "in_force": "In force: Vigil last confirmed it recently",
                    "approver": "Dana Ortiz's acceptance",
                    "owner": None,
                    "case_closed": False,
                    "can_answer": False,
                },
            )
    # The third, an agent's close waiting on a person's own step (#7152). Demo mode
    # stores no Keep open; Close changes only the demo data.
    for item in items:
        if len(open_ids) > 2 and item["case_id"] == open_ids[2]:
            step = "Reset password for j.rivera (person) is proposed"
            failed = demo_failed_step(item["case_id"])
            item.update(
                group="ready_to_close",
                reason="Ready to close: the investigation concluded benign. "
                f"Waiting on you for: {step}; {failed['title']}: {failed['reason']}",
                ready_to_close={
                    "run_id": f"demo-run-{item['case_id']}",
                    "disposition": "benign",
                    "conclusion": "The investigation concluded benign",
                    "summary": "The sign-ins came from the user's new laptop on the "
                    "corporate VPN: the device is enrolled and the MFA prompts match.",
                    "held_at": item["created_at"] or None,
                    "person": [
                        {"kind": "step", "status": "pending", "reason": step},
                        {**failed, "reason": f"{failed['title']}: {failed['reason']}"},
                        demo_containment(item["case_id"]),
                    ],
                    "vigil": [
                        {
                            "kind": "alerts",
                            "finding_ids": [],
                            "reason": "1 alert no completed run has read",
                        }
                    ],
                    "prepared": {
                        "category": "expected_activity",
                        "reason": "Closed as expected activity: the investigation "
                        "concluded benign",
                    },
                    "can_keep_open": False,
                },
            )

    def failed_item(case: dict) -> dict:
        step = demo_failed_step(case["case_id"])
        return {
            **{k: v for k, v in step.items() if k != "action_id"},
            "source_id": step["action_id"],
            "created_at": case["created_at"],
            "reversibility": "reversible",
            "case_id": case["case_id"],
            "case_ids": [case["case_id"]],
            "case_title": case.get("case_title") or case.get("title"),
            "run_id": None,
            "closed_case": False,
        }

    held = held_case_id(cases)
    # The held close's failed step is answered inside its Ready to close.
    for item in items:
        if item["case_id"] == held and item.get("ready_to_close"):
            item["ready_to_close"]["steps"] = [failed_item(item)]
    if items and items[-1]["case_id"] != held:
        # One failed step, on the newest open case: the sample's own, no row behind it.
        items.append(failed_item(items[-1]))
    # The closed case in question from a linked case, until answered (#7172).
    pair = demo_question(cases)
    question = pair and demo_challenge(pair[0]["case_id"], cases)
    if (
        question
        and not question["challenge"]["answered"]
        and wanted in (None, pair[0]["case_id"])
    ):
        case, raiser = pair
        items.insert(
            0,
            {
                "kind": "open_case",
                "group": "challenge",
                "source_id": case["case_id"],
                "title": case.get("title") or case["case_id"],
                "reason": "In question: Triage agent's false alarm. An agent would "
                f"conclude attack confirmed, from {raiser['case_id']}",
                "created_at": question["challenge"]["raised_at"] or "",
                "reversibility": "reversible",
                "case_id": case["case_id"],
                "case_ids": [case["case_id"]],
                "run_id": None,
                "checkpoint_id": None,
                "checkpoint_class": None,
                "hypotheses": [],
            },
        )
    # A case counts once, whatever it holds.
    return {"count": len({c for i in items for c in i["case_ids"]}), "items": items}


# The one sample closed case in question from a linked case (#7172).
_DEMO_QUESTION_CONCLUSION = "attack_confirmed"
_DEMO_QUESTION_STOOD = "false_alarm"


def demo_question(cases: list[dict]) -> Optional[tuple[dict, dict]]:
    """``(closed case, raising case)``: the oldest closed demo case, an agent's
    false alarm put in question from the oldest other case that is open."""

    def oldest(rows):
        return min(
            rows,
            key=lambda c: (
                parse_utc(c.get("created_at")) or datetime.max,
                c["case_id"],
            ),
            default=None,
        )

    valid = [c for c in cases if isinstance(c.get("case_id"), str)]
    by_id = {c["case_id"]: c for c in valid}
    # Chosen once and kept on the demo data, so later edits do not move it.
    for case in valid:
        if (raiser := by_id.get(case.get("demo_raised_from") or "")) is not None:
            return case, raiser
    closed = oldest(c for c in valid if c.get("status") == _CLOSED)
    raiser = closed and oldest(
        c for c in valid if c is not closed and c.get("status") != _CLOSED
    )
    if not (closed and raiser):
        return None
    closed["demo_raised_from"] = raiser["case_id"]
    return closed, raiser


def demo_challenge(case_id: str, cases: list[dict]) -> Optional[dict]:
    """The sample question's closure view on its closed case, with any answer
    stored on the demo case (``demo_answer``)."""
    pair = demo_question(cases)
    if pair is None or pair[0]["case_id"] != case_id:
        return None
    case, raiser = pair
    at = case.get("created_at")
    finding_ids = _ids(raiser.get("finding_ids"))[:1]
    answered = case.get("demo_answer")
    standing = case.get("demo_conclusion") or _DEMO_QUESTION_STOOD
    return {
        "closure_category": standing,
        "outcome": standing,
        "false_positive_cause": None,
        "closed_by": "Triage agent",
        "closed_by_kind": "agent",
        "closer_kind": "run",
        "closed_at": at,
        "verdict": "The sign-ins matched the account's usual automation.",
        "verdict_by": "Triage agent",
        "verdict_state": "given",
        "person_conclusion": False,
        "challenge": {
            "conclusion": _DEMO_QUESTION_CONCLUSION,
            "from_case": raiser["case_id"],
            "from_case_hidden": False,
            "ended": None,
            "raised_at": at,
            "stood_category": _DEMO_QUESTION_STOOD,
            "evidence": [
                {
                    "text": "The same service account signed in from a Tor exit "
                    f"on {raiser['case_id']}, and its token was used from both "
                    "places within the hour: the earlier sign-ins were not its "
                    "automation.",
                    "finding_ids": finding_ids,
                    "run_id": f"demo-run-{raiser['case_id']}",
                    "at": at,
                }
            ],
            "finding_ids": finding_ids,
            "runs": [f"demo-run-{raiser['case_id']}"],
            "answered": answered,
        },
    }


def answer_demo_question(
    case_id: str,
    *,
    raised_at: str,
    answer: str,
    reason: str,
    by: str,
    category: Optional[str],
    close: bool,
) -> Optional[dict]:
    """Answer the sample question in the demo data; None when ``case_id`` is not
    it or it was answered (the database path's 409s)."""
    _findings, cases = load_demo()
    view = demo_challenge(case_id, cases)
    if (
        view is None
        or view["challenge"]["answered"]
        or raised_at != view["challenge"]["raised_at"]
    ):
        return None
    change = answer == "change"
    answered = {
        "answer": answer,
        "at": datetime.now(timezone.utc).isoformat(),
        "reason": reason,
        "by": by,
        "replaced": view["closure_category"] if change else None,
        "category": category if change else None,
    }
    updates: dict = {"demo_answer": answered}
    if change:
        updates["demo_conclusion"] = category
        if not close:
            updates["status"] = "open"
    DemoDataService().update_case(case_id, **updates)
    return answered
