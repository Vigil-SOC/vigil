"""The Site map read (#7207): every zone with its level and what is open in it,
and the links between zones from the kept site traffic totals.

Open cases and waiting alerts are placed by their findings' Entity Keys, and
in-force containments by their target, all through ``core.site.place``. Links
are the Day 1 Report's ``traffic_section`` with its cap and fan-out merge off;
this module adds only the skip-level mark. Nothing is stored, nothing is read
from a source, and the read informs only.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select

from core import site
from core.auth.permissions import case_read_clause, missing_permission
from core.config import is_demo_mode
from core.findings.alert_outcomes import alert_group
from core.findings.arrival_counts import is_evidence_finding
from core.reporting.site_report import _window, traffic_section
from core.site_traffic import KEEP_DAYS
from core.storage.models import Case, Finding, case_findings
from core.storage.models.site_traffic import SiteTrafficRead
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

CASES_SHOWN = 25  # open cases listed per zone; the rest are counted
ALERTS_SHOWN = 50  # waiting alert ids listed per zone; the rest are counted
WINDOW_CHOICES = (1, 7, 30, KEEP_DAYS)
_PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_JEWEL_ENDS = ("crown_jewel:", "administrators:")
_DMZ = site.LEVELS.index("3.5")

Count = Dict[str, Any]  # {"count": int | None, "not_shown": str | None}


def _count(n: Optional[int], why: Optional[str] = None) -> Count:
    return {"count": n, "not_shown": why}


def _open_cases() -> List[Tuple[Any, ...]]:
    """(case id, title, priority, finding id, entity context) per finding on an
    open case the caller may read: the Cases list's restricted-case rule."""
    if is_demo_mode():
        from core.findings.demo_reads import load_demo

        findings, cases = load_demo()
        by_id = {f.get("finding_id"): f for f in findings}
        return [
            (
                c["case_id"],
                c.get("title") or c["case_id"],
                c.get("priority"),
                fid,
                (by_id.get(fid) or {}).get("entity_context"),
            )
            for c in cases
            if c.get("case_id") and (c.get("status") or "") != "closed"
            for fid in c.get("finding_ids") or []
        ]
    with unit_of_work() as session:
        return [
            tuple(r)
            for r in session.execute(
                select(
                    Case.case_id,
                    Case.title,
                    Case.priority,
                    Finding.finding_id,
                    Finding.entity_context,
                )
                .join(case_findings, case_findings.c.case_id == Case.case_id)
                .join(Finding, Finding.finding_id == case_findings.c.finding_id)
                .where(Case.status != "closed", case_read_clause())
            ).all()
        ]


def _waiting_alerts() -> List[Tuple[Any, ...]]:
    """(finding id, entity context) of each alert waiting for triage: Triage's
    ``queued`` state, ``alert_group`` ``scoring``. Demo alerts never wait."""
    if is_demo_mode():
        return []
    with unit_of_work() as session:
        return [
            tuple(r)
            for r in session.execute(
                select(Finding.finding_id, Finding.entity_context).where(
                    is_evidence_finding(), alert_group() == "scoring"
                )
            ).all()
        ]


def _contained() -> List[Tuple[str, List[str]]]:
    """(target, its keys) of each executed containment in force that the caller
    may read; a row on a restricted case they can't read is left out."""
    from core.response.approval_service import (
        CONTAINMENT_TYPES,
        ActionStatus,
        ApprovalActionRow,
        _row_to_pending,
    )
    from core.response.containment import IN_FORCE, _readable

    # Read here, not through list_actions: its cap and its swallowed errors would
    # read as fewer contained machines, or none.
    with unit_of_work() as session:
        executed = [
            _row_to_pending(r)
            for r in session.scalars(
                select(ApprovalActionRow).where(
                    ApprovalActionRow.status == ActionStatus.EXECUTED.value,
                    ApprovalActionRow.action_type.in_(sorted(CONTAINMENT_TYPES)),
                )
            )
        ]
    held = [a for a in executed if (a.in_force or {}).get("state") == IN_FORCE]
    return [(a.target, site.target_keys(a.target)) for a in _readable(held)]


def _level(
    end: str, levels: Dict[str, Optional[str]], jewel_zone: Dict[str, Optional[str]]
) -> Optional[str]:
    """A zone's level; a crown jewel's is its declared zone's. Else none."""
    kind, _, name = end.partition(":")
    if kind == "crown_jewel":
        name, kind = jewel_zone.get(name) or "", "zone"
    return levels.get(name) if kind == "zone" else None


def skips_level(a: Optional[str], b: Optional[str]) -> bool:
    """Ends more than one band apart, or crossing the 3.5 band without ending in
    it. No mark when either end has no level (internet, undeclared, unlevelled)."""
    if a is None or b is None:
        return False
    low, high = sorted((site.LEVELS.index(a), site.LEVELS.index(b)))
    return high - low > 1 or low < _DMZ < high


def _traffic_times(now: datetime) -> Dict[str, Any]:
    """The window choices (closed days kept, at most KEEP_DAYS) and when the
    totals were last read."""
    with unit_of_work() as session:
        first, read_at = session.execute(
            select(func.min(SiteTrafficRead.day), func.max(SiteTrafficRead.read_at))
        ).one()
    last = _window(1, now)[-1]
    kept = 0 if first is None else max(0, min(KEEP_DAYS, (last - first).days + 1))
    return {
        "kept_days": kept,
        "choices": [n for n in WINDOW_CHOICES if n < kept] + ([kept] if kept else []),
        "last_read_at": read_at.isoformat() + "Z" if read_at else None,
    }


def site_map(user_id: str, days: int) -> Dict[str, Any]:
    row = site.applied_site(fresh=True)
    now = utcnow()
    view = site.site_view(row, report=False, proposal=False)
    out: Dict[str, Any] = {
        "declared": view["declared"],
        "revision": view.get("revision"),
        "zones": [],
        "links": [],
        "blocked": [],
        "unzoned_jewel_links": [],
        "window": None,
        "sources": [],
        "traffic_not_checked": None,
        "checked_at": now.isoformat() + "Z",
    }
    if not view["declared"]:
        out["traffic_not_checked"] = "not checked: no site is declared"
        return out
    zones = view["zones"]
    levels = {z["name"]: z.get("level") for z in zones}

    # What is open in each zone; a count the caller may not read is not shown.
    def placed(permission: Optional[str], read, keys) -> Tuple[Dict, Optional[str]]:
        if permission and missing_permission(user_id, permission):
            return {}, f"not shown: needs {permission}"
        try:
            rows = read()
        except Exception as exc:  # noqa: BLE001 - the rest of the map stands
            logger.error("site map %s not read: %s", read.__name__, type(exc).__name__)
            return {}, "not read: it could not be read"
        return {"rows": rows, "zones": site.place(keys(rows), row)}, None

    cases, cases_why = placed(
        "cases.read",
        _open_cases,
        lambda rows: [(r[0], site.finding_keys(r[4])) for r in rows],
    )
    alerts, alerts_why = placed(
        "findings.read",
        _waiting_alerts,
        lambda rows: [(r[0], site.finding_keys(r[1])) for r in rows],
    )
    contained, contained_why = placed(
        "ai_decisions.read", _contained, lambda rows: rows
    )
    case_info = {r[0]: (r[1], r[2]) for r in cases.get("rows", [])}

    items = row.get("items") or {}
    for zone in zones:
        name, selectors = zone["name"], zone.get("selectors") or []

        def overlaps(other: Dict[str, Any], field: str = "selectors") -> bool:
            return any(
                site.selectors_overlap(a, b)
                for a in selectors
                for b in other.get(field) or []
            )

        case_ids = sorted(
            set(cases.get("zones", {}).get(name, [])),
            key=lambda c: (_PRIORITY.get(str(case_info[c][1]).lower(), 9), c),
        )
        alert_ids = sorted(set(alerts.get("zones", {}).get(name, [])))
        machines = set(contained.get("zones", {}).get(name, []))
        out["zones"].append(
            {
                "name": name,
                "level": zone.get("level"),
                "description": zone.get("description"),
                "file": zone.get("file"),
                "line": zone.get("line"),
                "owners": zone.get("owners") or [],
                "roles": sorted(
                    {r["name"] for r in items.get("roles") or [] if overlaps(r)}
                ),
                "crown_jewels": [
                    j["name"]
                    for j in items.get("crown_jewels") or []
                    if j.get("zone") == name
                ],
                "blind_spots": [
                    {
                        "what": s.get("what"),
                        "file": s.get("file"),
                        "line": s.get("line"),
                    }
                    for s in items.get("blind_spots") or []
                    if overlaps(s)
                ],
                "counts": {
                    "open_cases": _count(
                        None if cases_why else len(case_ids), cases_why
                    ),
                    "waiting_alerts": _count(
                        None if alerts_why else len(alert_ids), alerts_why
                    ),
                    "contained_machines": _count(
                        None if contained_why else len(machines), contained_why
                    ),
                },
                "cases": [
                    {
                        "case_id": c,
                        "title": case_info[c][0],
                        "priority": case_info[c][1],
                    }
                    for c in case_ids[:CASES_SHOWN]
                ],
                "cases_left_out": max(0, len(case_ids) - CASES_SHOWN),
                "alert_ids": alert_ids[:ALERTS_SHOWN],
                "alerts_left_out": max(0, len(alert_ids) - ALERTS_SHOWN),
                "jewel_links": [],
            }
        )

    # Links: every line, uncapped and unmerged; the classification is the report's.
    try:
        _check, section = traffic_section(
            row, days, now, limit=None, fan_out=False, day_states=True
        )
        out["window"] = {**section["window"], **_traffic_times(now)}
    except Exception as exc:  # noqa: BLE001 - zones and counts still read
        logger.error("site map traffic: %s", type(exc).__name__)
        out["traffic_not_checked"] = "not checked: could not read the kept site traffic"
        return out
    out["sources"] = section["sources"]
    out["traffic_not_checked"] = section.get("not_checked")
    by_zone = {z["name"]: z for z in out["zones"]}
    jewel_zone = {j["name"]: j.get("zone") for j in items.get("crown_jewels") or []}
    for kind in ("links", "blocked"):
        for line in section[kind]:
            if kind == "blocked":
                line = {**line, "blocked": True}
            # Set once, before the line is listed under any jewel's zone.
            line["skips_level"] = skips_level(
                _level(line["from"], levels, jewel_zone),
                _level(line["to"], levels, jewel_zone),
            )
            jewels = [
                e.partition(":")[2]
                for e in (line["from"], line["to"])
                if e.startswith(_JEWEL_ENDS)
            ]
            if not jewels:
                out[kind].append(line)
                continue
            # A crown jewel or its administrators: listed under the jewel's zone.
            homes = {jewel_zone.get(j) for j in jewels}
            for home in homes:
                target = by_zone.get(home) if home else None
                if target is None:
                    out["unzoned_jewel_links"].append(line)
                else:
                    target["jewel_links"].append(line)
    return out
