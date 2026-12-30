"""Whether a policy or rule a run no person started would enforce has earned
enforce at this site (#7573, #7680).

Two kinds enforce a rule: a ``contain_workload`` a Tetragon policy on a workload
(``<ns>/<name>@<policy>``), and a rule-shaped ``block_request`` one SecLang rule
on one listed host (``<host>@<rule id>``). Such an act may run unattended only
when its rule resolves to one rule of that language (Vigil's copy first, then
one library rule), no person undid an act of that kind under it on any target
within ``reversals.HOLD``, no finding resolving to it was judged false by a
person within ``enforce_live_days``, its current version holds a fresh Caught
pass, and it has been live that long; a contain_workload's policy also must not
have its newest test read failed with no person's approval under it since
(#7677). Otherwise the act waits for a person,
with one sentence naming the first thing missing. A person's approval never
meets this hold. Everything is read from rows Vigil already keeps; the same
approval rows give a rule's enforcements on its detail.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from sqlalchemy import select, text

from core.ingestion.sample_alerts import practice_action_sql
from core.integrations.bindings import merged, shipped
from core.response.proposal_targets import (
    request_target,
    rule_hosts,
    undone,
    workload_target,
)
from core.response.reversals import (
    HOLD,
    PersonHold,
    _kind_of_act,
    _tool_vendor_id,
    _when,
    by_person,
    reason_of,
)
from core.storage.models import ApprovalAction as ApprovalActionRow
from core.time import utcnow

logger = logging.getLogger(__name__)


def _workload(t: str) -> Optional[Tuple[str, Tuple[str, str], str]]:
    found = workload_target(t)
    if not found or not found[1]:
        return None
    return found[0], (found[0].partition("/")[0], found[1]), found[1]


def _rule_on_host(t: str) -> Optional[Tuple[str, str, str]]:
    found = request_target(t)
    return (found[0], found[1], found[1]) if found else None


def _tetragon(session: Any, keys: Iterable[Any]) -> Dict[Any, Any]:
    from core.detections.inventory.catalog import tetragon_policies

    return tetragon_policies(session, keys)


def _seclang(session: Any, keys: Iterable[Any]) -> Dict[Any, Any]:
    from core.detections.inventory.catalog import seclang_rules

    return seclang_rules(session, keys)


# Per kind: its target parsed as (what it acts on, the lookup key, the rule's
# name), the lookup, and its words.
KINDS: Dict[str, Dict[str, Any]] = {
    "contain_workload": {
        "parse": _workload,
        "lookup": _tetragon,
        "rule": "policy",
        "none": lambda key: f"Vigil lists no Tetragon policy named {key[1]}"
        + (f" (nor {key[0]}/{key[1]})" if key[0] else ""),
        "unnamed": "the call names no workload and policy to enforce",
        "undid": "released",
    },
    "block_request": {
        "parse": _rule_on_host,
        "lookup": _seclang,
        "rule": "rule",
        "none": lambda key: f"Vigil lists no SecLang rule with id {key}",
        "unnamed": "the call names no host and rule to block",
        "undid": "unblocked",
    },
}


def _parse(kind: str, target: Optional[str]):
    return KINDS[kind]["parse"]((target or "").strip())


def _rows(
    session: Any, kinds: Iterable[str], since: Optional[datetime] = None
) -> List[ApprovalActionRow]:
    """Every row of ``kinds`` on real data, oldest first; ``since`` bounds when
    it was decided."""
    query = select(ApprovalActionRow).where(
        ApprovalActionRow.action_type.in_(list(kinds)),
        # A decision on practice data counts for nothing (#7216).
        text("NOT " + practice_action_sql()),
    )
    if since is not None:
        query = query.where(ApprovalActionRow.approved_at >= since)
    return list(
        session.scalars(query.order_by(ApprovalActionRow.approved_at.asc())).all()
    )


def _released(row: ApprovalActionRow) -> bool:
    """A person's undo: an undo row a person asked for and did not reject."""
    return (
        bool((row.parameters or {}).get("undoes"))
        and row.status != "rejected"
        and by_person(row.approved_by, row.approved_by_principal_id)
    )


def _rule_ids(session: Any, rows: Iterable[ApprovalActionRow]) -> Dict[str, int]:
    """Each rule-shaped row's action id -> the id of the rule it resolves to."""
    from core.storage.models import DetectionRule

    out = {}
    rows = list(rows)
    for kind, spec in KINDS.items():
        parsed = {
            r.action_id: p
            for r in rows
            if r.action_type == kind and (p := _parse(kind, r.target))
        }
        found = spec["lookup"](session, {p[1] for p in parsed.values()})
        for action_id, (_, key, _) in parsed.items():
            if isinstance(rule := found.get(key), DetectionRule):
                out[action_id] = rule.id
    return out


def _target(kind: str, tool: str, values: Iterable[str], args):
    """The call's rule-shaped target: a proposal's, else the carrier's own
    id and scope arguments on a direct call."""
    for v in values:
        if isinstance(v, str) and (found := _parse(kind, v)):
            return found
    return _parse(kind, _tool_vendor_id(tool, args))


def on_rule(
    tool: str, values: Iterable[str], args: Optional[Mapping[str, Any]] = None
) -> bool:
    """Whether a block_request call is rule-shaped, not an expression: it names
    ``<host>@<rule id>``, or goes to a carrier that takes a rule id (scope_arg),
    whose call is then held unless its arguments name one rule on one host."""
    values = list(values)
    if _target("block_request", tool, values, args) is not None:
        return True
    if any(isinstance(v, str) and rule_hosts(v)[0] for v in values):
        return False  # an expression goes on as before
    found = merged().get(tool) or shipped().get(tool)
    entry = found.carrier if found else None
    return bool(
        entry and entry.get("act") == "block_request" and entry.get("scope_arg")
    )


def enforce_held(
    tool: str,
    values: Iterable[str],
    args: Optional[Mapping[str, Any]] = None,
    *,
    kind: Optional[str] = None,
) -> Optional[str]:
    """Why a run no person started may not enforce this policy or rule yet, or
    None when it has earned enforce. Unreadable state holds the act."""
    from core.detections.inventory import accurate, caught
    from core.detections.inventory.catalog import CURRENT_STAGE
    from core.detections.inventory.readers import OVERLAY_SOURCE
    from core.detections.inventory.rollout_limits import read_stored_limits
    from core.storage.models import DetectionRule, DetectionRuleVersion
    from core.storage.unit_of_work import unit_of_work

    kind = kind or _kind_of_act(tool) or "contain_workload"
    spec = KINDS[kind]
    found = _target(kind, tool, values, args)
    if found is None:
        return PersonHold(spec["unnamed"])
    _on, key, name = found
    head = f"{spec['rule']} {name} has not earned enforce: "
    try:
        limits = read_stored_limits()
        # Approval rows are stored naive UTC; rule times and Caught's are aware.
        naive, now = utcnow(), datetime.now(timezone.utc)
        with unit_of_work() as session:
            rule = spec["lookup"](session, [key])[key]
            if not isinstance(rule, DetectionRule):
                if rule.get("candidates"):
                    return PersonHold(head + rule["reason"])
                return PersonHold(head + spec["none"](key))
            if rule.status != "active":
                return PersonHold(head + f"Vigil's inventory lists it as {rule.status}")
            # A person's undo under this rule on any target, within the reversal hold.
            rows = [r for r in _rows(session, [kind], naive - HOLD) if _released(r)]
            ids = _rule_ids(session, rows)
            mine = [r for r in rows if ids.get(r.action_id) == rule.id]
            if mine:
                last = mine[-1]
                why = (reason_of(last) or "").strip()
                return PersonHold(
                    head + f"{last.approved_by} {spec['undid']} it on "
                    f"{_parse(kind, last.target)[0]} "
                    f"on {_when(last.approved_at)} ({why or 'no reason given'}); "
                    f"until {_when(last.approved_at + HOLD)} only a person may "
                    "enforce it"
                )
            if kind == "contain_workload" and (
                failed := _failed_test(session, rule.id)
            ):
                return PersonHold(head + failed)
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
        logger.error("%s %s's record not read; act held: %s", spec["rule"], name, exc)
        return PersonHold(
            f"{spec['rule']} {name}'s record could not be read ({type(exc).__name__})"
        )
    return None


def _tested(row: ApprovalActionRow) -> Optional[Dict[str, Any]]:
    """A carried-out contain_workload's containment test result
    (``parameters.outcome``), or None; a weakness retest's on the same key is not."""
    from core.response.containment_tests import KIND_TAG

    said = (row.parameters or {}).get("outcome")
    if (
        row.action_type != "contain_workload"
        or row.status != "executed"
        or not isinstance(said, dict)
        or said.get("kind") != KIND_TAG
    ):
        return None
    return said if said.get("outcome") and said.get("at") else None


def _failed_test(session: Any, rule_id: int) -> Optional[str]:
    """Why a failed test holds this rule's next unattended contain_workload
    (#7677): the newest test under it reads failed, and no person approved a
    contain_workload under it since. None otherwise."""
    rows = _rows(session, ["contain_workload"])
    ids = _rule_ids(session, rows)
    mine = [r for r in rows if ids.get(r.action_id) == rule_id]
    tests = [(r, t) for r in mine if (t := _tested(r))]
    if not tests:
        return None
    row, test = max(tests, key=lambda rt: str(rt[1]["at"]))
    if test["outcome"] != "failed":
        return None
    at = _parse_at(test["at"])
    if any(
        r.approved_at
        and at is not None
        and r.approved_at.replace(tzinfo=timezone.utc) > at
        and r.status in ("approved", "executed")
        and not (r.parameters or {}).get("undoes")
        and by_person(r.approved_by, r.approved_by_principal_id)
        for r in mine
    ):
        return None
    return (
        f"its test on {_parse('contain_workload', row.target)[0]} failed on "
        f"{_when(at)} (run "
        f"{test.get('run_id') or 'not recorded'}): the emulated step ran to its end "
        "while the act was in force. Until a later test holds, or a person approves "
        "one, only a person may enforce it"
    )


def _parse_at(value: Any) -> Optional[datetime]:
    try:
        at = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return at if at.tzinfo else at.replace(tzinfo=timezone.utc)


def _iso(at: Any) -> Optional[str]:
    return at.isoformat() if isinstance(at, datetime) else at or None


def _span(row: ApprovalActionRow) -> Dict[str, Any]:
    """When an enforcement was carried out, when it was undone (None while in
    force), and how long it lasted in seconds (None in force or untimed). An act
    its carrier reads gone (#7716) is not in force: its span ends at ``gone_since``,
    with ``undone_at`` left None since no one undid it."""
    result = row.execution_result or {}
    out = result.get("released_outside")
    ended = result.get("undone_at") or (
        out.get("at") if isinstance(out, dict) else None
    )
    over = undone(row.action_type, result) or bool(ended)
    # An undo or outside release wins over gone; a later held read pops gone_since.
    gone = None if over else result.get("gone_since") or None
    end_at = ended if over else gone
    seconds = None
    if end_at and row.executed_at:
        try:
            end = datetime.fromisoformat(str(end_at).replace("Z", "+00:00"))
            start = row.executed_at.replace(tzinfo=timezone.utc)
            end = end if end.tzinfo else end.replace(tzinfo=timezone.utc)
            seconds = max(0, int((end - start).total_seconds()))
        except ValueError:
            pass
    return {
        "carried_out_at": _iso(row.executed_at),
        "undone_at": _iso(ended) if over else None,
        "gone_since": _iso(gone),
        "in_force": not (over or gone),
        "seconds": seconds,
    }


def enforcements() -> Dict[int, Dict[str, Any]]:
    """Per Tetragon or SecLang rule id: the workloads or hosts an act under it
    was carried out on, how long each lasted, how many of those a person undid,
    the latest undo, and how its acts' tests went (``held``, ``failed``,
    ``latest_test``)."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        rows = _rows(session, KINDS)
        ids = _rule_ids(session, rows)
    by_id = {r.action_id: r for r in rows}
    out: Dict[int, Dict[str, Any]] = {}
    for row in rows:
        undoes = (row.parameters or {}).get("undoes")
        original = by_id.get(undoes) if undoes else row
        rule_id = ids.get(original.action_id) if original else None
        if rule_id is None:
            continue
        on = _parse(original.action_type, original.target)[0]
        seen = out.setdefault(
            rule_id,
            {
                "kind": original.action_type,
                "on": [],
                "released": set(),
                "latest": None,
                "tests": [],
            },
        )
        if not undoes and row.status == "executed":
            seen["on"].append({"on": on, **_span(row)})
            if test := _tested(row):
                seen["tests"].append({"workload": on, **test})
        elif undoes and _released(row):
            seen["released"].add(on)
            seen["latest"] = {
                "on": on,
                "by": row.approved_by,
                "at": row.approved_at.isoformat() if row.approved_at else None,
                "reason": (reason_of(row) or "").strip() or None,
            }
    return {
        rid: {
            "kind": seen["kind"],
            "enforced": len({e["on"] for e in seen["on"]}),
            "released": len(seen["released"] & {e["on"] for e in seen["on"]}),
            "latest_release": seen["latest"],
            "enforcements": seen["on"],
            # A contain_workload's tests (#7677): how many held and failed, the newest.
            "held": sum(t["outcome"] == "held" for t in seen["tests"]),
            "failed": sum(t["outcome"] == "failed" for t in seen["tests"]),
            "latest_test": max(
                (
                    {k: t.get(k) for k in ("workload", "outcome", "run_id", "at")}
                    for t in seen["tests"]
                ),
                key=lambda t: str(t["at"]),
                default=None,
            ),
        }
        for rid, seen in out.items()
        if seen["on"]
    }
