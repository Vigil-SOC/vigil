"""Whether a contain_workload's policy has earned enforce at this site (#7573).

A run no person started may enforce a Tetragon policy on a workload only when
the policy has shown here what it matches: it resolves to one Tetragon rule
(``catalog.tetragon_policies``), no person released a ``contain_workload`` under
it on any workload within ``reversals.HOLD``, no finding resolving to it was
judged false by a person within ``enforce_live_days``, its current version holds
a fresh Caught pass, and it has been live that long. Otherwise the act waits
for a person, with one sentence naming the first thing missing. A person's
approval never meets this hold. Everything is read from rows Vigil already
keeps; the same approval rows give a rule's enforcements on its detail.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from sqlalchemy import select, text

from core.ingestion.sample_alerts import practice_action_sql
from core.response.proposal_targets import workload_target
from core.response.reversals import (
    HOLD,
    PersonHold,
    _tool_vendor_id,
    _when,
    by_person,
    reason_of,
)
from core.storage.models import ApprovalAction as ApprovalActionRow
from core.time import utcnow

logger = logging.getLogger(__name__)

KIND = "contain_workload"


def _rows(session: Any, since: Optional[datetime] = None) -> List[ApprovalActionRow]:
    """Every contain_workload row on real data, oldest first; ``since`` bounds
    when it was decided."""
    query = select(ApprovalActionRow).where(
        ApprovalActionRow.action_type == KIND,
        # A decision on practice data counts for nothing (#7216).
        text("NOT " + practice_action_sql()),
    )
    if since is not None:
        query = query.where(ApprovalActionRow.approved_at >= since)
    return list(
        session.scalars(query.order_by(ApprovalActionRow.approved_at.asc())).all()
    )


def _released(row: ApprovalActionRow) -> bool:
    """A person's Release: an undo row a person asked for and did not reject."""
    return (
        bool((row.parameters or {}).get("undoes"))
        and row.status != "rejected"
        and by_person(row.approved_by, row.approved_by_principal_id)
    )


def _pair(target: Optional[str]) -> Optional[Tuple[str, str, str]]:
    """(workload, namespace, policy) of a ``<ns>/<name>@<policy>`` target."""
    found = workload_target((target or "").strip())
    if not found or not found[1]:
        return None
    return found[0], found[0].partition("/")[0], found[1]


def _rule_ids(session: Any, rows: Iterable[ApprovalActionRow]) -> Dict[str, int]:
    """Each row's action id -> the id of the Tetragon rule its policy resolves to."""
    from core.detections.inventory.catalog import tetragon_policies
    from core.storage.models import DetectionRule

    pairs = {r.action_id: p for r in rows if (p := _pair(r.target))}
    found = tetragon_policies(session, {(ns, pol) for _, ns, pol in pairs.values()})
    out = {}
    for action_id, (_, ns, pol) in pairs.items():
        rule = found.get((ns, pol))
        if isinstance(rule, DetectionRule):
            out[action_id] = rule.id
    return out


def _target(tool: str, values: Iterable[str], args: Optional[Mapping[str, Any]]):
    """The call's ``<ns>/<name>@<policy>``: a proposal's target, else the
    carrier's own workload and policy arguments on a direct call."""
    for v in values:
        if isinstance(v, str) and (found := _pair(v)):
            return found
    return _pair(_tool_vendor_id(tool, args))


def enforce_held(
    tool: str, values: Iterable[str], args: Optional[Mapping[str, Any]] = None
) -> Optional[str]:
    """Why a run no person started may not enforce this workload's policy yet,
    or None when the policy has earned enforce. Unreadable state holds the act."""
    from core.detections.inventory import accurate, caught
    from core.detections.inventory.catalog import CURRENT_STAGE, tetragon_policies
    from core.detections.inventory.readers import OVERLAY_SOURCE
    from core.detections.inventory.rollout_limits import read_stored_limits
    from core.storage.models import DetectionRule, DetectionRuleVersion
    from core.storage.unit_of_work import unit_of_work

    found = _target(tool, values, args)
    if found is None:
        return PersonHold("the call names no workload and policy to enforce")
    _workload, ns, policy = found
    head = f"policy {policy} has not earned enforce: "
    try:
        limits = read_stored_limits()
        # Approval rows are stored naive UTC; rule times and Caught's are aware.
        naive, now = utcnow(), datetime.now(timezone.utc)
        with unit_of_work() as session:
            rule = tetragon_policies(session, [(ns, policy)])[(ns, policy)]
            if not isinstance(rule, DetectionRule):
                if rule.get("candidates"):
                    return PersonHold(head + rule["reason"])
                return PersonHold(
                    head
                    + f"Vigil lists no Tetragon policy named {policy}"
                    + (f" (nor {ns}/{policy})" if ns else "")
                )
            if rule.status != "active":
                return PersonHold(head + f"Vigil's inventory lists it as {rule.status}")
            # A person's Release of this policy on any workload, within the reversal hold.
            rows = [r for r in _rows(session, naive - HOLD) if _released(r)]
            ids = _rule_ids(session, rows)
            mine = [r for r in rows if ids.get(r.action_id) == rule.id]
            if mine:
                last = mine[-1]
                why = (reason_of(last) or "").strip()
                return PersonHold(
                    head + f"{last.approved_by} released it on {_pair(last.target)[0]} "
                    f"on {_when(last.approved_at)} ({why or 'no reason given'}); "
                    f"until {_when(last.approved_at + HOLD)} only a person may "
                    "enforce it"
                )
            days = limits.enforce_live_days
            window = now - timedelta(days=days)
            # A finding resolving to it a person judged false within those days.
            for entry in accurate._false_of(session, rule):
                at = entry.get("at")
                if not entry.get("person") or not at:
                    continue
                at = datetime.fromisoformat(at)
                at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
                if days and at >= window:
                    return PersonHold(
                        head + f"a finding judged false on {at:%Y-%m-%d} "
                        f"({entry['finding_id']}), within {days} days"
                    )
            version = session.get(DetectionRuleVersion, (rule.id, rule.latest_version))
            proof = ((version.checks if version else None) or {}).get("caught")
            if (proof or {}).get("result") != "pass":
                return PersonHold(
                    head + f"no fresh Caught pass on v{rule.latest_version}"
                )
            if caught.stale(proof, limits.caught_max_days, now):
                return PersonHold(
                    head + f"its Caught pass on v{rule.latest_version} is older than "
                    f"{limits.caught_max_days} days"
                )
            if rule.source == OVERLAY_SOURCE:
                current = session.execute(
                    select(CURRENT_STAGE.c.stage, CURRENT_STAGE.c.at).where(
                        CURRENT_STAGE.c.rule_id == rule.id
                    )
                ).first()
                if current is None or current.stage != "live":
                    stage = current.stage if current else "no stage"
                    return PersonHold(head + f"Vigil's copy is in {stage}, not live")
                since = current.at
            else:
                # A library rule: live since the inventory first listed it.
                since = session.scalar(
                    select(DetectionRuleVersion.first_seen)
                    .where(DetectionRuleVersion.rule_id == rule.id)
                    .order_by(DetectionRuleVersion.first_seen.asc())
                    .limit(1)
                )
            if since is not None and since.tzinfo is None:
                since = since.replace(tzinfo=timezone.utc)
            lived = (now - since) // timedelta(days=1) if since else 0
            if lived < days:
                return PersonHold(head + f"{lived} of {days} days in live")
    except Exception as exc:  # noqa: BLE001 — no answer is not permission
        logger.error("policy %s's record not read; act held: %s", policy, exc)
        return PersonHold(
            f"policy {policy}'s record could not be read ({type(exc).__name__})"
        )
    return None


def enforcements() -> Dict[int, Dict[str, Any]]:
    """Per Tetragon rule id: the workloads a contain_workload under it was carried
    out on, how many of those a person released, and the latest Release."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        rows = _rows(session)
        ids = _rule_ids(session, rows)
    by_id = {r.action_id: r for r in rows}
    out: Dict[int, Dict[str, Any]] = {}
    for row in rows:
        undoes = (row.parameters or {}).get("undoes")
        original = by_id.get(undoes) if undoes else row
        rule_id = ids.get(original.action_id) if original else None
        if rule_id is None:
            continue
        workload = _pair(original.target)[0]
        seen = out.setdefault(
            rule_id, {"workloads": set(), "released": set(), "latest": None}
        )
        if not undoes and row.status == "executed":
            seen["workloads"].add(workload)
        elif undoes and _released(row):
            seen["released"].add(workload)
            seen["latest"] = {
                "workload": workload,
                "by": row.approved_by,
                "at": row.approved_at.isoformat() if row.approved_at else None,
                "reason": (reason_of(row) or "").strip() or None,
            }
    return {
        rid: {
            "enforced": len(seen["workloads"]),
            "released": len(seen["released"] & seen["workloads"]),
            "latest_release": seen["latest"],
        }
        for rid, seen in out.items()
        if seen["workloads"]
    }
