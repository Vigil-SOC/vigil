"""The rule-health flags as each person's inbox, behind the console's bell.

Vigil's own moves are entries too, until the rule's stage moves again: a Revert
of a live rule (live -> shadow, check "revert") and turning a live or shadow rule
off (check "off", e.g. its new version failed lint). Their ids are negative.

A flag is one open check (``catalog.open_flags``): a rule whose Runs, Sees, Quiet,
Accurate, Noisy, Silent or drift went pass -> fail, unknowns skipped. It is known
by that change row's id, so a check that clears and breaks again comes back
unread. A flag that clears leaves the inbox.

Flags fold into items by cause (``items``, #6775):

- source: every Sees flag whose cause is a data source with no events, one item
  per ``catalog.source_key`` (SIEM, source), with the Runs and Silent flags of the
  rules it blinds;
- field: every Sees flag missing a field, one item per (SIEM, source, field); a
  rule missing two fields is in both;
- rule and drift: one item per flag, as before, Vigil's moves included.

Read state is per person: the change ids they read, in their
``user_preferences`` row under ``READ_KEY``. Each write keeps only ids still
open, so the list never outgrows the open flags. An item is read when all its
flags are; the client marks an item read by sending its ``change_ids``.

A source or field item names its owners (#6776): each ``owners`` entry of the
applied site with a ``data_source:<siem>:<source>`` selector matching the item's
(SIEM, source), resolved against active teams. An item no owner matches carries
``declare``, the selector line to add under ``owners``. ``mine`` keeps the items
a person's teams own. When such an item opens, each member of its owning team
who holds ``detections.read`` gets one notice per sync naming every new item
(``notify_owners``); the notice rows are the record of who was told.

What the bell's panel shows is kept short. Source and field items always list.
Up to ``SUMMARY_AT`` unread rule and drift items are listed one per flag; past
that they fold into one summary instead: the unread count by check and the rules
they name, for one link to Rules filtered to them (``RULES_LINKED`` at most,
newest first). A read item leaves the list; the newest ``EARLIER`` of them are
kept under "Earlier", with their count.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Set

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from core import site
from core.detections.inventory import catalog
from core.storage.connection import get_db_manager
from core.storage.models import CaseNotification, TeamMembership, UserPreference

logger = logging.getLogger(__name__)

READ_KEY = "rule_health_read"
SUMMARY_AT = 5
# Read flags kept under "Earlier", newest first; earlier_total counts them all.
EARLIER = 5
# Rule ids a summary links to: the Rules URL carries them.
RULES_LINKED = 200
# Change ids one read request carries (HealthReadRequest's cap).
READ_AT_ONCE = 1000
GROUPED = ("source", "field")
# A rule's flags that go under its source item: the outage causes them too.
UNDER_SOURCE = ("runs", "silent")
# The notice an owning team's members get when its source or field items open.
NOTICE_KIND = "rule_source_down"


def inbox(user_id: str, mine: Optional[str] = None) -> Dict[str, Any]:
    """The open flags, newest first, each marked read or not for ``user_id``;
    with ``mine`` (a principal id), only the items that principal's teams own."""
    return _inbox(_mine(items(_open()), mine), _read_ids(user_id))


def mark_read(
    user_id: str, change_ids: Optional[Iterable[int]] = None, mine: Optional[str] = None
) -> Dict[str, Any]:
    """Marks ``change_ids`` read for ``user_id``, or every open flag when None;
    returns the inbox after (``mine`` as for ``inbox``). An id that names no open
    flag is ignored."""
    flags = _open()
    open_ids = {flag["change_id"] for flag in flags}
    picked = open_ids if change_ids is None else open_ids & set(change_ids)
    read = _update_read(user_id, lambda before: (before & open_ids) | picked)
    return _inbox(_mine(items(flags), mine), read)


def owned_by(
    listed: List[Dict[str, Any]], principal_id: Optional[str]
) -> List[Dict[str, Any]]:
    """The items one of ``principal_id``'s teams owns; none with no principal."""
    from core.auth.permissions import teams_of

    teams = teams_of(principal_id)
    return [
        i
        for i in listed
        if any(o.get("team_id") in teams for o in i.get("owners") or [])
    ]


def _mine(
    listed: List[Dict[str, Any]], principal_id: Optional[str]
) -> List[Dict[str, Any]]:
    return listed if principal_id is None else owned_by(listed, principal_id)


def _open() -> List[Dict[str, Any]]:
    flags = catalog.open_flags() + catalog.open_vigil_moves()
    return sorted(flags, key=lambda f: f["since"], reverse=True)


def items(flags: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """``flags`` (open flags and Vigil's moves) folded by cause, newest first.
    Each item has ``key``, ``cause``, ``since`` and ``change_ids``; a rule or drift
    item is its flag; a source or field item has ``siem``, ``data_source``,
    ``field`` (a field item), ``reason`` (its newest Sees flag's), ``rules`` (the
    active rules it blinds), ``since`` (its oldest flag), ``rule_ids`` and ``flags``."""
    groups: Dict[tuple, List[Dict[str, Any]]] = {}
    source_of: Dict[int, tuple] = {}
    for flag in flags:
        if flag["cause"] == "source":
            key = ("source",) + catalog.source_key(flag["siem"], flag["data_source"])
            groups.setdefault(key, []).append(flag)
            source_of[flag["rule_id"]] = key
        elif flag["cause"] == "field":
            for field in flag["missing_fields"]:
                key = ("field",) + catalog.source_key(
                    flag["siem"], flag["data_source"], str(field)
                )
                groups.setdefault(key, []).append(flag)
    out = []
    for flag in flags:
        if flag["cause"] in GROUPED:
            continue
        under = (
            source_of.get(flag["rule_id"]) if flag["check"] in UNDER_SOURCE else None
        )
        if under:
            groups[under].append(flag)
        else:
            out.append(
                {
                    **flag,
                    "key": f"flag:{flag['change_id']}",
                    "change_ids": [flag["change_id"]],
                }
            )
    owned = _owners() if groups else lambda siem, source: ([], None)
    for key, members in groups.items():
        sees = [m for m in members if m["check"] == "sees"]
        owners, declare = owned(key[1], key[2])
        item = {
            "key": ":".join(key),
            "cause": key[0],
            "siem": key[1],
            "data_source": key[2],
            "reason": max(sees, key=lambda m: m["since"])["reason"],
            "rules": len({m["rule_id"] for m in sees if m["status"] == "active"}),
            "since": min(m["since"] for m in members),
            "change_ids": [m["change_id"] for m in members],
            "rule_ids": list(dict.fromkeys(m["rule_id"] for m in members)),
            "flags": [
                {
                    k: m.get(k)
                    for k in (
                        "change_id",
                        "rule_id",
                        "name",
                        "tool",
                        "check",
                        "reason",
                        "since",
                    )
                }
                for m in sorted(members, key=lambda m: m["since"], reverse=True)
            ],
        }
        if len(key) > 3:
            item["field"] = key[3]
        item["owners"] = owners
        if declare:
            item["declare"] = declare
        out.append(item)
    return sorted(out, key=lambda i: i["since"], reverse=True)


def _owners() -> Callable[[str, str], tuple]:
    """(siem, source) -> (its owners, the ``declare`` line when none matches), read
    from the applied site's ``owners`` with teams resolved once."""
    row = site.applied_site()
    declared = (
        (row.get("items") or {}).get("owners") or [] if site.declared(row) else []
    )
    declared = [
        o for o in declared if any(s.startswith("data_source:") for s in o["selectors"])
    ]
    teams = site._active_teams() if declared else {}
    resolved = [site.resolve_owner(o, teams) for o in declared]

    def owned(siem: str, source: str) -> tuple:
        key = site.data_source_key(siem, source)
        owners = [
            {
                k: o[k]
                for k in ("team", "team_id", "resolved", "unassigned", "file", "line")
                if k in o
            }
            for o in resolved
            if any(site.selector_matches(s, key) for s in o["selectors"])
        ]
        # Quoted, so a source opening with * or holding ": " is still one string.
        return owners, (
            None if owners else f"- {json.dumps(f'data_source:{siem}:{source}')}"
        )

    return owned


def _inbox(listed: List[Dict[str, Any]], read: Set[int]) -> Dict[str, Any]:
    entries = [
        {**item, "read": all(c in read for c in item["change_ids"])} for item in listed
    ]
    unread = [entry for entry in entries if not entry["read"]]
    earlier = [entry for entry in entries if entry["read"]]
    # The fold is for rule and drift items only: source and field items always list.
    single = [entry for entry in unread if entry["cause"] not in GROUPED]
    summary = None
    if len(single) > SUMMARY_AT:
        rule_ids = list(dict.fromkeys(entry["rule_id"] for entry in single))
        summary = {
            "count": len(single),
            "by_check": dict(Counter(entry["check"] for entry in single)),
            "rules": len(rule_ids),
            "rule_ids": rule_ids[:RULES_LINKED],
            # What its Mark all read sends: not the source and field items listed.
            "change_ids": [c for entry in single for c in entry["change_ids"]][
                :READ_AT_ONCE
            ],
            "since": single[0]["since"],
        }
    return {
        # Unread items, less the rule and drift ones the summary stands for.
        "entries": [e for e in unread if e["cause"] in GROUPED] if summary else unread,
        "earlier": earlier[:EARLIER],
        "earlier_total": len(earlier),
        "total": len(entries),
        "unread": len(unread),
        "summary": summary,
    }


def _ids(preferences: Any) -> Set[int]:
    raw = preferences.get(READ_KEY) if isinstance(preferences, dict) else None
    if not isinstance(raw, list):
        return set()
    return {i for i in raw if isinstance(i, int) and not isinstance(i, bool)}


def _read_ids(user_id: str) -> Set[int]:
    with get_db_manager().session_scope() as session:
        row = session.get(UserPreference, user_id)
        return _ids(row.preferences if row else {})


def _update_read(user_id: str, update: Callable[[Set[int]], Set[int]]) -> Set[int]:
    """Applies ``update`` to the stored ids under a row lock; returns the new set.
    Other preference keys are kept."""
    with get_db_manager().session_scope() as session:
        session.execute(
            insert(UserPreference)
            .values(user_id=user_id, preferences={})
            .on_conflict_do_nothing(index_elements=["user_id"])
        )
        row = session.get(UserPreference, user_id, with_for_update=True)
        preferences = dict(row.preferences or {})
        read = update(_ids(preferences))
        preferences[READ_KEY] = sorted(read)
        row.preferences = preferences
        return read


# --- Telling the owners (#6776) ----------------------------------------------


def _naive(iso: str) -> datetime:
    at = datetime.fromisoformat(iso)
    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at


def _line(item: Dict[str, Any]) -> str:
    siem = item["siem"].capitalize()
    what = (
        f"{siem} {item['data_source']}"
        if item["cause"] == "source"
        else f"{siem} {item['data_source']}, field {item['field']}"
    )
    reason = (item.get("reason") or "").removeprefix("fail: ").strip()
    rules = f"{item['rules']} active {'rule' if item['rules'] == 1 else 'rules'}"
    return f"{what}: {reason or 'failing'}; blinds {rules}."


def notify_owners() -> int:
    """Tells each owning team's members of its source and field items opened since
    it was last told; returns the notices written. One notice per member per sync
    names every new item. An item is new to a team unless a notice of this kind to
    that team holds its key and was created at or after its Sees flags opened, so
    a source that recovers and stops again is told again."""
    from core.auth.permissions import holders
    from core.platform import notices

    by_team: Dict[str, List[Dict[str, Any]]] = {}
    for item in items(_open()):
        if item["cause"] not in GROUPED:
            continue
        for owner in item["owners"]:
            if owner.get("team_id"):
                by_team.setdefault(owner["team_id"], []).append(item)
    if not by_team:
        return 0
    readers = set(holders("detections.read"))
    sent = 0
    for team_id, owned in by_team.items():
        owned = list({i["key"]: i for i in owned}.values())
        # The item's own outage: its Sees flags, not a Silent flag left from before.
        opened = {
            i["key"]: _naive(
                min(f["since"] for f in i["flags"] if f["check"] == "sees")
            )
            for i in owned
        }
        with get_db_manager().session_scope() as session:
            told = session.execute(
                select(
                    CaseNotification.created_at, CaseNotification.notification_metadata
                ).where(
                    CaseNotification.notification_type == NOTICE_KIND,
                    CaseNotification.notification_metadata["team_id"].astext == team_id,
                    CaseNotification.created_at >= min(opened.values()),
                )
            ).all()
            members = set(
                session.scalars(
                    select(TeamMembership.principal_id).where(
                        TeamMembership.team_id == team_id
                    )
                )
            )
        new = [
            i
            for i in owned
            if not any(
                at >= opened[i["key"]] and i["key"] in (meta or {}).get("item_keys", [])
                for at, meta in told
            )
        ]
        recipients = sorted(members & readers)
        if not new or not recipients:
            continue
        team = next(o for o in new[0]["owners"] if o.get("team_id") == team_id)
        rule_ids = list(dict.fromkeys(r for i in new for r in i["rule_ids"]))
        title = f"Rules went blind on data {team['resolved']} owns"
        message = "\n".join(_line(i) for i in new)
        for principal_id in recipients:
            notices.notify(
                principal_id,
                NOTICE_KIND,
                title,
                message,
                link=f"/detections?rules={','.join(map(str, rule_ids[:RULES_LINKED]))}",
                priority="high",
                metadata={"team_id": team_id, "item_keys": [i["key"] for i in new]},
            )
            sent += 1
    return sent
