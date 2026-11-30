"""Tuning progress: the Day 1 and Production Start tuning lists, a month on (#5474).

Read-only. Both lists are read from the records that froze them, never rebuilt.
Each rule entry says whether the rule got a new version or was switched off
since its list was made, and each entry with tickets in the capped re-check
says how many of them Vigil re-decided as not real. Parallel Run pairs are not
read: nothing stores them yet.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.auth.permissions import missing_permission
from core.reporting.checks import HISTORY_CAPPED, TUNING
from core.reporting.day1 import (
    FALLBACK,
    ON_DEMAND,
    PRODUCTION,
    PRODUCTION_ON_DEMAND,
    READINESS,
    _iso,
)
from core.reporting.history_sections import _aware, _row
from core.storage.models import (
    DetectionRule,
    DetectionRuleCheckChange,
    DetectionRuleVersion,
    HistoryTicket,
    ReportRecord,
)
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

MODULE_ID = "proof.tuning_progress"
HISTORY_KEY = "history.tuning"
_DAY1 = (READINESS, FALLBACK, ON_DEMAND)
_PRODUCTION = (PRODUCTION, PRODUCTION_ON_DEMAND)
_TEXT_NEEDS = "Those fields need automation.read."
_NO_RULE = "no rule to check"
_NOT_KNOWN = "not known"
_OFF = ("disabled", "removed")
_GROUPS = ("top", "control")


def produce(evidence: dict[str, Any]) -> dict[str, Any]:
    """The body stored at ``evidence["proof.tuning_progress"]``.

    ``evidence`` is the record being built: the capped re-check body is read
    from it, so no second reader of the batch exists.
    """
    try:
        with unit_of_work() as session:
            return _produce(session, evidence)
    except Exception as exc:  # noqa: BLE001 - the other modules still complete
        logger.error(
            "Proof Report could not read tuning progress: %s", type(exc).__name__
        )
        return {"not_checked": "not checked: could not read tuning progress."}


def present(user_id: str, stored: Any) -> dict[str, Any]:
    """The body for this reader. Title text needs ``automation.read``."""
    if not isinstance(stored, dict):
        return {"not_checked": "not checked: could not read tuning progress."}
    with unit_of_work() as session:
        text_ok = missing_permission(user_id, "automation.read", session) is None
    shown = dict(stored)
    shown["lists"] = []
    for block in stored.get("lists") or []:
        entries = []
        for entry in block.get("entries") or []:
            entry = dict(entry)
            if not text_ok and entry.get("group") == "title":
                entry["label"] = None
                entry["text_note"] = _TEXT_NEEDS
            entries.append(entry)
        shown["lists"].append({**block, "entries": entries})
    return shown


def _produce(session: Session, evidence: dict[str, Any]) -> dict[str, Any]:
    tickets, recheck = _recheck(session, evidence.get(HISTORY_CAPPED.id))
    blocks = []
    restricted = 0
    for name, triggers in (("history", _DAY1), ("production", _PRODUCTION)):
        record = _latest(session, triggers)
        key = HISTORY_KEY if name == "history" else TUNING.id
        block: dict[str, Any] = {
            "list": name,
            "recorded_at": _iso(record.recorded_at) if record is not None else None,
            "note": None,
            "entries": [],
        }
        stored = (record.evidence or {}).get(key) if record is not None else None
        if record is None:
            block["note"] = "No report of this list yet."
        elif not isinstance(stored, dict) or "candidates" not in stored:
            block["note"] = "That report has no tuning list."
        else:
            seen = stored.get("left_out")
            if name == "production" and isinstance(seen, dict):
                restricted = int(seen.get("restricted") or 0)
            for row in stored["candidates"]:
                if isinstance(row, dict):
                    block["entries"].append(
                        _entry(session, name, row, record.recorded_at, tickets)
                    )
        blocks.append(block)
    return {"lists": blocks, "recheck": recheck, "restricted_left_out": restricted}


def _latest(session: Session, triggers: tuple[str, ...]) -> Optional[ReportRecord]:
    return (
        session.query(ReportRecord)
        .filter(ReportRecord.trigger.in_(triggers))
        .order_by(ReportRecord.recorded_at.desc())
        .first()
    )


def _recheck(
    session: Session, stored: Any
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The finished batch's tickets, each with its history ticket's rule and title."""
    batch = stored.get("finished") if isinstance(stored, dict) else None
    if not isinstance(batch, dict):
        return [], {"note": "No finished capped re-check in this report."}
    pairs = {
        (row["import_id"], row["ticket_id"])
        for row in batch.get("tickets") or []
        if row.get("import_id") and row.get("ticket_id")
    }
    found: dict[tuple[str, str], HistoryTicket] = {}
    if pairs:
        rows = session.scalars(
            select(HistoryTicket).where(
                HistoryTicket.import_id.in_({imp for imp, _ in pairs})
            )
        ).all()
        for row in rows:
            key = (row.import_id, row.ticket_id)
            if key in pairs and (
                key not in found or row.position < found[key].position
            ):
                found[key] = row
    tickets = []
    for row in batch.get("tickets") or []:
        ticket = found.get((row.get("import_id"), row.get("ticket_id")))
        if ticket is None:
            continue
        tickets.append(
            {
                "group": row.get("group"),
                "direction": row.get("direction"),
                "rule_id": ticket.rule_id or None,
                "title": (ticket.title or "").strip() or None,
            }
        )
    return tickets, {"batch_id": batch.get("batch_id"), "status": batch.get("status")}


def _entry(
    session: Session,
    name: str,
    row: dict[str, Any],
    recorded_at: datetime,
    tickets: list[dict[str, Any]],
) -> dict[str, Any]:
    group = row.get("group")
    ref = row.get("ref") if isinstance(row.get("ref"), dict) else {}
    label = None
    keys: set[str] = set()
    rule: dict[str, Any] = {"state": "none", "line": _NO_RULE}
    if group == "rule":
        if name == "history":
            vendor = row.get("rule_id")
            keys = {vendor} if isinstance(vendor, str) and vendor else set()
            found = _by_key(session, vendor, row.get("source"))
            label = vendor
        else:
            found = session.get(DetectionRule, row.get("rule_id"))
            keys = {
                key
                for key in (row.get("native_key"), row.get("name"))
                if isinstance(key, str) and key
            }
            label = row.get("name") or row.get("native_key")
        rule = _rule_state(session, found, recorded_at)
    elif group == "title":
        label = _title(session, name, row, ref, recorded_at)
    # Entity entries have no rule, and the re-check is not read against them.
    counted = group in ("rule", "title")
    return {
        "list": name,
        "recorded_at": _iso(recorded_at),
        "group": group,
        "source": row.get("source"),
        "label": label,
        "text_note": None,
        "ticket": ref.get("ticket_id"),
        "rule": rule,
        "recheck": (
            _counts(tickets, group, keys, label if group == "title" else None)
            if counted
            else None
        ),
    }


def _title(
    session: Session, name: str, row: dict, ref: dict, recorded_at: datetime
) -> Optional[str]:
    """Stripped, as the list grouped it. A history title lives on its ticket."""
    if name == "production":
        raw = row.get("title")
    else:
        ticket, note = _row(session, ref, recorded_at)
        raw = None if note or ticket is None else ticket.title
    return (raw.strip() if isinstance(raw, str) else "") or None


def _by_key(session: Session, vendor: Any, source: Any) -> Optional[DetectionRule]:
    """native_key first, then name, as the Production Start list matches them."""
    if not isinstance(vendor, str) or not vendor:
        return None
    for column in (DetectionRule.native_key, DetectionRule.name):
        rules = session.scalars(
            select(DetectionRule).where(column == vendor).order_by(DetectionRule.id)
        ).all()
        if rules:
            same = [r for r in rules if str(r.source).lower() == str(source).lower()]
            return (same or rules)[0]
    return None


def _rule_state(
    session: Session, rule: Optional[DetectionRule], since: datetime
) -> dict[str, Any]:
    if rule is None:
        return {"state": "unknown", "line": _NOT_KNOWN}
    since = _aware(since)
    version = session.scalar(
        select(DetectionRuleVersion)
        .where(
            DetectionRuleVersion.rule_id == rule.id,
            DetectionRuleVersion.first_seen > since,
        )
        .order_by(DetectionRuleVersion.first_seen.desc())
    )
    off = session.scalar(
        select(DetectionRuleCheckChange)
        .where(
            DetectionRuleCheckChange.rule_id == rule.id,
            DetectionRuleCheckChange.check_key == "status",
            DetectionRuleCheckChange.new_result.in_(_OFF),
            DetectionRuleCheckChange.changed_at > since,
        )
        .order_by(DetectionRuleCheckChange.changed_at.desc())
    )
    return {
        "state": "checked",
        "id": rule.id,
        "name": rule.name,
        "native_key": rule.native_key,
        "status": rule.status,
        "changed_at": _iso(version.first_seen) if version else None,
        "version": version.version if version else None,
        "switched_off_at": _iso(off.changed_at) if off else None,
        "switched_off_to": off.new_result if off else None,
    }


def _counts(
    tickets: list[dict[str, Any]],
    group: str,
    keys: set[str],
    title: Optional[str],
) -> dict[str, Any]:
    """k of n per group. Top and control are never pooled."""
    if group == "rule":
        own = [t for t in tickets if t["rule_id"] in keys]
    else:
        own = [t for t in tickets if title and t["title"] == title]
    counts = {}
    for name in _GROUPS:
        mine = [t for t in own if t["group"] == name]
        counts[name] = {
            "k": sum(t["direction"] == "not_real_not_real" for t in mine),
            "n": len(mine),
        }
    return counts
