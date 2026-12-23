"""Edits to the lists a Case carries: activities, timeline, steps, techniques, findings.

Activities, timeline entries, resolution steps and techniques are JSON lists on
the Case record, so adding one is a read, an append and a write rather than an
insert. Findings are not: each link is its own row, inserted or deleted on its
own, so an alert attached at the same moment is not written away.

They live here because two callers perform them -- the `/api/v1` routes and
Vigil's MCP tools -- and each had written the read-append-write out for itself,
against a different service: the routes through ``DatabaseDataService``, which
answers in dictionaries, the tools through ``DatabaseService``, which answers in
ORM objects. Two spellings of one operation over one column is how the two
surfaces come to disagree about what a Case says.

Each function answers ``None`` when the Case does not exist, so a caller can say
so in its own idiom -- a 404 from a route, an error payload from a tool. A
refused trail append raises ``TrailWriteError`` and a paused trail
``trail.Paused`` (a 500 and a 503 at a route), with nothing written.

The data service is passed in rather than held here. Constructing one runs
``init_database`` and a health check, so it is a resource a process owns once;
a module global caching it would be ambient state that the caller cannot see,
substitute, or test around.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from core.cases.agent_closure import activity_actor
from core.storage.database_data_service import DatabaseDataService
from core.time import utcnow

logger = logging.getLogger(__name__)


# Entry types Vigil writes for itself and later reads back as its own record
# (run reports, close decisions, proposals, joins, leads, merges). A caller's
# activity may not use one, or it would be read as Vigil's.
RESERVED_PREFIX = "agent_run_"
RESERVED_TYPES = frozenset(
    {
        "actions_proposed",
        "action_already_requested",
        "proposal_rejected",
        "case_left_open",
        "case_merged",
        "case_title_edited",
        "alert_added",
        "intake_failure",
        "lead",
        "run_retried",
    }
)


def reserved_activity_type(activity_type: str) -> bool:
    """Whether ``activity_type`` is one only Vigil may write."""
    kind = (activity_type or "").strip().lower()
    return kind.startswith(RESERVED_PREFIX) or kind in RESERVED_TYPES


def _now() -> str:
    return utcnow().isoformat() + "Z"


def _existing(
    service: DatabaseDataService, case_id: str, field: str
) -> Optional[List[Any]]:
    """The Case's current value for ``field``, or None when there is no Case.

    An absent field reads as an empty list: a Case that has never had an
    activity has no activities, which is not the same as not existing.
    """
    case = service.get_case(case_id)
    if not case:
        return None
    return case.get(field) or []


def append_activity(
    service: DatabaseDataService,
    case_id: str,
    activity_type: str,
    description: str,
    details: Optional[Dict] = None,
) -> Optional[Dict]:
    """Record that something happened on this Case. Returns the new entry."""
    activities = _existing(service, case_id, "activities")
    if activities is None:
        return None

    # The actor is the session (cookie user, bound caller, or nobody). The
    # body does not name one: a client-supplied actor would be a claim.
    entry = {
        "timestamp": _now(),
        "activity_type": activity_type,
        "description": description,
        "details": details or {},
        **activity_actor(),
    }
    activities.append(entry)

    if not service.update_case(case_id, activities=activities):
        logger.error("Could not append an activity to case %s", case_id)
        return None
    return entry


def append_resolution_step(
    service: DatabaseDataService,
    case_id: str,
    description: str,
    action_taken: str,
    result: Optional[str] = None,
) -> Optional[Dict]:
    """Record a remediation step. Returns the new step."""
    steps = _existing(service, case_id, "resolution_steps")
    if steps is None:
        return None

    step = {
        "timestamp": _now(),
        "description": description,
        "action_taken": action_taken,
        "result": result,
    }
    steps.append(step)

    if not service.update_case(case_id, resolution_steps=steps):
        logger.error("Could not append a resolution step to case %s", case_id)
        return None
    return step


def append_timeline_entry(
    service: DatabaseDataService,
    case_id: str,
    event_description: str,
    event_time: Optional[str] = None,
    event_type: str = "investigation",
    details: Optional[Dict] = None,
) -> Optional[Dict]:
    """Record when something happened, not when it was written down.

    ``event_time`` is the event's own time and defaults to now. The list is
    kept in that order rather than insertion order, because a timeline read
    out of order is worse than no timeline.
    """
    timeline = _existing(service, case_id, "timeline")
    if timeline is None:
        return None

    entry = {
        "timestamp": event_time or _now(),
        "event_type": event_type,
        "description": event_description,
        "details": details or {},
    }
    timeline.append(entry)
    timeline.sort(key=lambda e: e["timestamp"])

    if not service.update_case(case_id, timeline=timeline):
        logger.error("Could not append a timeline entry to case %s", case_id)
        return None
    return entry


def merge_mitre_techniques(
    service: DatabaseDataService, case_id: str, technique_ids: List[str]
) -> Optional[Dict]:
    """Add technique ids the Case does not already carry.

    A union, not an append: naming a technique twice is not a second sighting
    of it. Returns which ids were new and the full set afterwards.
    """
    existing = _existing(service, case_id, "mitre_techniques")
    if existing is None:
        return None

    before = set(existing)
    added = sorted(set(technique_ids) - before)
    combined = sorted(before | set(technique_ids))

    if not service.update_case(case_id, mitre_techniques=combined):
        logger.error("Could not add techniques to case %s", case_id)
        return None
    return {"added": added, "all": combined}


def link_finding(
    service: DatabaseDataService, case_id: str, finding_id: str, *, wait=False
) -> Optional[bool]:
    """Attach a Finding to a Case. True if this call attached it, False if already on.

    None when the Case does not exist or the write failed. Linking a Finding
    twice is not an error and writes nothing. An id that names no finding is
    not a missing case: nothing is written and this returns True, because the
    route turns None into a 404 or a 500. ``wait`` waits for a busy case
    without a limit, for a link nothing would retry.
    """
    result = service.add_finding_to_case(case_id, finding_id, wait=wait)
    if result is False or result is None:
        logger.error("Could not link finding %s to case %s", finding_id, case_id)
        return None
    if result.case_missing:
        return None
    if result.finding_missing or result.attached:
        return True
    return False


def link_findings(
    service: DatabaseDataService, case_id: str, new_finding_ids: List[str]
) -> Optional[Dict[str, List[str]]]:
    """Attach many Findings in one transaction and one trail entry.

    Returns ``{"added": [...], "failed": [...]}``. ``added`` is what this call
    newly attached; ``failed`` is what was already on the Case. When the write
    fails, ``failed`` is the whole list. ``None`` when the Case does not exist.
    """
    result = service.add_findings_to_case(case_id, new_finding_ids)
    if result is None:
        return None
    if result is False:
        logger.error("Could not link findings %s to case %s", new_finding_ids, case_id)
        return {"added": [], "failed": list(new_finding_ids)}
    return result


def unlink_finding(
    service: DatabaseDataService, case_id: str, finding_id: str
) -> Optional[bool]:
    """Detach a Finding. True if this call detached it, False if it was not on."""
    result = service.remove_finding_from_case(case_id, finding_id)
    if result is False or result is None:
        logger.error("Could not unlink finding %s from case %s", finding_id, case_id)
        return None
    if result.case_missing:
        return None
    return bool(result.detached)
