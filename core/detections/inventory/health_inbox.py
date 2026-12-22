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

What the bell's panel shows is kept short. Source and field items always list.
Up to ``SUMMARY_AT`` unread rule and drift items are listed one per flag; past
that they fold into one summary instead: the unread count by check and the rules
they name, for one link to Rules filtered to them (``RULES_LINKED`` at most,
newest first). A read item leaves the list; the newest ``EARLIER`` of them are
kept under "Earlier", with their count.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable, Dict, Iterable, List, Optional, Set

from sqlalchemy.dialects.postgresql import insert

from core.detections.inventory import catalog
from core.storage.connection import get_db_manager
from core.storage.models import UserPreference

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


def inbox(user_id: str) -> Dict[str, Any]:
    """The open flags, newest first, each marked read or not for ``user_id``."""
    return _inbox(items(_open()), _read_ids(user_id))


def mark_read(
    user_id: str, change_ids: Optional[Iterable[int]] = None
) -> Dict[str, Any]:
    """Marks ``change_ids`` read for ``user_id``, or every open flag when None;
    returns the inbox after. An id that names no open flag is ignored."""
    flags = _open()
    open_ids = {flag["change_id"] for flag in flags}
    picked = open_ids if change_ids is None else open_ids & set(change_ids)
    read = _update_read(user_id, lambda before: (before & open_ids) | picked)
    return _inbox(items(flags), read)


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
    for key, members in groups.items():
        sees = [m for m in members if m["check"] == "sees"]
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
        out.append(item)
    return sorted(out, key=lambda i: i["since"], reverse=True)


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
