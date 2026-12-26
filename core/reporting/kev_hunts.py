"""The "KEV hunts per day" setting and the last offer pass's record (#6001).

A whole number from 0 up: how many KEV hunts the daemon's offer pass
(``services/daemon/kev_hunts.py``) may launch in a day. 0 is off. It has its own
key; the re-check ceiling's is not reused. The row's audited updater is "enabled
by" on every row the pass queues.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

from sqlalchemy import select, text

from core.detections.inventory.catalog import covered_cves
from core.memory.entity_keys import entity_key
from core.memory.hunt_coverage import RETRY, due_at
from core.storage.config_service import get_config_service
from core.storage.models import (
    LIVE_INVESTIGATION_STATUSES,
    PARKED_INVESTIGATION_STATUSES,
    STOPPED_INVESTIGATION_STATUSES,
    Case,
    IntakeTrigger,
    Investigation,
    SystemConfig,
    User,
)
from core.storage.models.episodic import EpisodicCoverageEntry
from core.storage.unit_of_work import unit_of_work
from core.workflows.hypothesis_subjects import subject_refusal

PER_DAY_KEY = "kev.hunts.per_day"
PASS_KEY = "kev.hunts.pass"
# The intake row's trigger_type: not "scheduled" (that holds back the nightly
# hunt's clock) and not "intel" (that is the feed poller's count).
TRIGGER = "kev"


def per_day() -> int:
    """The setting. A missing or malformed row is 0. A failed read raises."""
    with unit_of_work() as session:
        row = session.get(SystemConfig, PER_DAY_KEY)
        value = row.value.get("per_day") if row is not None else None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def enabled_by() -> Optional[str]:
    """Who last saved the setting."""
    with unit_of_work() as session:
        row = session.get(SystemConfig, PER_DAY_KEY)
        return row.updated_by if row is not None else None


def saved() -> Dict[str, Any]:
    """The setting's row for the console: who saved it (a user name where the id
    resolves) and when, and the last offer pass. Empty fields when never written."""
    with unit_of_work() as session:
        row = session.get(SystemConfig, PER_DAY_KEY)
        by = row.updated_by if row is not None else None
        name = (
            session.query(User.username).filter(User.user_id == by).scalar()
            if by
            else None
        )
        at = row.updated_at if row is not None else None
        last = session.get(SystemConfig, PASS_KEY)
        return {
            "by": name or by,
            # Stored naive, as UTC.
            "at": at.isoformat() + "Z" if at is not None else None,
            "last_pass": last.value if last is not None else None,
        }


def set_per_day(count: int, user_id: str) -> bool:
    """Store the setting. ``platform.write`` is the caller's gate; there is no upper bound."""
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise ValueError("KEV hunts per day must be a whole number, at least 0.")
    return get_config_service(user_id=user_id).set_system_config(
        key=PER_DAY_KEY,
        value={"per_day": count},
        description="How many KEV hunts the offer pass may launch in a day",
        config_type="kev",
        change_reason=f"KEV hunts per day set to {count}",
    )


def record_pass(at: str, offered: int, block: Optional[str]) -> None:
    """Keep the last pass: when, how many rows it queued, and the one block that
    stopped it. One small row, like ``kev.sources``; no audit entry per tick."""
    with unit_of_work() as session:
        session.execute(
            text(
                "INSERT INTO system_config (key, value, description, config_type) "
                "VALUES (:k, CAST(:v AS jsonb), 'KEV hunts: the last offer pass', 'kev') "
                "ON CONFLICT (key) DO UPDATE SET value = CAST(:v AS jsonb), "
                "updated_at = now()"
            ),
            {
                "k": PASS_KEY,
                "v": json.dumps({"at": at, "offered": offered, "block": block}),
            },
        )


# --- what the offer pass and the Day 1 Report's list both read -----------------------
# One place decides whether a (CVE, host) pair is due, so the pass, the console panel
# and the list cannot disagree.

# A run waiting on a person (paused) is not in flight but is not finished either.
_LIVE = LIVE_INVESTIGATION_STATUSES
# Ended without a conclusion: not offered again.
_ENDED = STOPPED_INVESTIGATION_STATUSES


def daemon_wait(state: Optional[str]) -> Optional[str]:
    """Why nothing is hunted or drafted while the background service isn't running, from
    ``ProcessHealth``'s daemon state. None: it is running, or no state was read (no claim).
    An unread state is not called off."""
    return {
        "not_running": "background service off",
        "unhealthy": "background service not serving",
        "unknown": "could not read the background service",
    }.get(state or "")


class Held(str):
    """A hold in the pass's words, with its ``reason``: the same few words whatever the
    date or status in the text, so a count can group by it (the report's frozen totals).
    """

    reason: str

    def __new__(cls, reason: str, text: str):
        self = super().__new__(cls, text)
        self.reason = reason
        return self


# ``Held.reason``s of a pair a hunt launched on; the other reasons are not hunted yet.
HUNTED = (
    "running",
    "waiting on a person",
    "ended without a conclusion",
    "hunted recently",
    "covered by an earlier hunt",
)
RULE_NAMES = "a rule names the CVE"
NO_HOST_NAME = "no usable host name"
QUEUED = "queued"


class Row(NamedTuple):
    """A queued or launched KEV row, newest first."""

    state: str
    cve: str
    keys: List[str]
    investigation_id: Optional[str]
    decided_at: Optional[datetime]
    # The catalogs listing the CVE when it was offered; None on rows from before #7367.
    catalogs: Optional[Tuple[str, ...]] = None


class Due(NamedTuple):
    """The CVEs a pass could offer, in offer order, each with its due hosts (and
    the sources that saw them). ``covered`` of ``total`` CVEs have a rule."""

    cves: List[Tuple[str, Dict[str, List[str]]]]
    covered: int
    total: int
    invs: Dict[str, tuple]
    cases: Dict[str, str]


def host_refusal(host: str) -> Optional[str]:
    """Why ``host`` cannot be a hunt subject, or None. A stored "-" or "null"
    would be refused at the start and fail the run (#5668)."""
    return subject_refusal(f"host:{host}")


def host_key(host: str) -> str:
    """The host's Entity Key, or "" when it names no usable host."""
    return "" if host_refusal(host) else entity_key("host", host)


def due_context(session, rows: List[Row]):
    """What ``hold`` reads: the launched hunts and their Cases, the hunts' coverage
    entries, and the newest KEV row naming each (CVE, host key)."""
    invs, cases = _hunts(session, rows)
    newest: Dict[Tuple[str, str], Row] = {}
    for row in rows:  # newest first: the first row naming a pair speaks for it
        for key in row.keys:
            newest.setdefault((row.cve, key), row)
    return invs, cases, _coverage(session, rows), newest


def due_cves(context, pairs: List[Dict[str, str]], now) -> Due:
    """Read-only: the one place due-ness is decided, for the pass and the console panel.
    ``context`` is ``due_context``'s read, taken in a transaction the caller has
    already closed: the coverage read here is its own, and nothing waits on it."""
    invs, cases, coverage, newest = context
    by_cve: Dict[str, List[dict]] = {}
    for pair in pairs:
        by_cve.setdefault(pair["cve"], []).append(pair)

    named = covered_cves(by_cve)
    out: List[Tuple[str, Dict[str, List[str]]]] = []
    covered = 0
    for cve, group in by_cve.items():
        if cve in named:
            covered += 1
            continue
        due: Dict[str, List[str]] = {}
        for pair in group:
            key = host_key(pair["host"])
            if key and not hold(cve, key, newest, invs, cases, coverage, now):
                due.setdefault(pair["host"], []).append(pair["source"])
        if due:
            out.append((cve, due))
    return Due(out, covered, len(by_cve), invs, cases)


CANT_READ = "hunt on a Case you can't read"
CASE_LINK = "/cases?case="


def hunt_states(
    session,
    pairs: List[Tuple[str, str]],
    now,
    named: Optional[Callable[[str], bool]] = None,
    reader: Optional[str] = None,
) -> Tuple[Dict[Tuple[str, str], Optional[str]], Dict[Tuple[str, str], dict]]:
    """Read-only, for the Day 1 Report's list: each (CVE, host)'s hold in the pass's
    own words (``hold``); None is due, a pair the pass would offer. A CVE a rule
    names (``named``) is not hunted at all. With ``reader`` (a principal id), also the
    result of the newest hunt launched on a pair, from the same read (``results``)."""
    if named is None:
        named = covered_cves({cve for cve, _ in pairs}).__contains__
    invs, cases, coverage, newest = due_context(session, kev_rows(session))
    out: Dict[Tuple[str, str], Optional[str]] = {}
    for cve, host in pairs:
        key = host_key(host)
        out[cve, host] = (
            Held(RULE_NAMES, "not hunted: an active rule names this CVE")
            if named(cve)
            else (
                Held(NO_HOST_NAME, "not hunted: no usable host name")
                if not key
                else hold(cve, key, newest, invs, cases, coverage, now)
            )
        )
    found = results(session, pairs, newest, invs, coverage, reader) if reader else {}
    return out, found


def results(
    session, pairs, newest, invs, coverage, reader: str
) -> Dict[Tuple[str, str], dict]:
    """The outcome of each pair's newest hunt, once it has launched and concluded on a
    Case, and a link to that Case; for a Case ``reader`` may not read, only ``CANT_READ``.
    The Cases are read in one query and tested with ``may_read_case``."""
    from core.auth.permissions import case_reader_for, may_read_case

    found: Dict[Tuple[str, str], Tuple[str, str]] = {}
    for cve, host in pairs:
        key = host_key(host)
        row = newest.get((cve, key)) if key else None
        if row is None or row.state != "launched" or not row.investigation_id:
            continue
        case_id = invs.get(row.investigation_id, (None, None))[1]
        # Entries are newest first; only this hunt's own entry is its result.
        entry = next(
            (
                e
                for e in coverage.get((cve, key), [])
                if e.investigation_id == row.investigation_id and e.outcome
            ),
            None,
        )
        if case_id and entry:
            found[cve, host] = (case_id, entry.outcome)
    if not found:
        return {}
    rows = session.query(
        Case.case_id, Case.reader_principal_ids, Case.reader_team_ids
    ).filter(Case.case_id.in_({c for c, _ in found.values()}))
    principal = session.query(User.principal_id).filter(User.user_id == reader).scalar()
    who = case_reader_for(principal or reader, session)
    readable = {r.case_id: may_read_case(r, who) for r in rows}
    return {
        pair: (
            {"outcome": outcome.replace("_", " "), "link": CASE_LINK + case_id}
            if readable[case_id]
            else {"outcome": CANT_READ, "link": None}
        )
        for pair, (case_id, outcome) in found.items()
        if case_id in readable
    }


def kev_rows(session) -> List[Row]:
    found = (
        session.query(
            IntakeTrigger.state,
            IntakeTrigger.payload,
            IntakeTrigger.investigation_id,
            IntakeTrigger.decided_at,
        )
        .filter(
            IntakeTrigger.kind == "schedule",
            IntakeTrigger.payload["trigger_type"].astext == TRIGGER,
            IntakeTrigger.state.in_(("queued", "launched")),
        )
        .order_by(IntakeTrigger.id.desc())
        .all()
    )
    rows = []
    for state, payload, inv_id, decided_at in found:
        payload = payload or {}
        subjects = payload.get("hypothesis_subjects")
        keys = [
            k
            for v in (subjects.values() if isinstance(subjects, dict) else [])
            if isinstance(v, list)
            for k in v
            if isinstance(k, str)
        ]
        rows.append(
            Row(
                state,
                str(payload.get("cve") or ""),
                keys,
                inv_id,
                decided_at,
                names(payload["catalogs"]) if "catalogs" in payload else None,
            )
        )
    return rows


def names(value) -> Tuple[str, ...]:
    """Catalog names as stored on an offer or a gap; anything malformed is dropped."""
    return tuple(
        n for n in (value if isinstance(value, list) else []) if isinstance(n, str)
    )


def _hunts(session, rows: List[Row]) -> Tuple[Dict[str, tuple], Dict[str, str]]:
    """Launched hunts' (status, case_id) by investigation id, and their Cases' status."""
    ids = [r.investigation_id for r in rows if r.investigation_id]
    invs = {
        i: (status, case_id)
        for i, status, case_id in session.query(
            Investigation.investigation_id, Investigation.status, Investigation.case_id
        ).filter(Investigation.investigation_id.in_(ids))
    }
    case_ids = {c for _, c in invs.values() if c}
    cases = dict(
        session.query(Case.case_id, Case.status).filter(Case.case_id.in_(case_ids))
    )
    return invs, cases


def _coverage(
    session, rows: List[Row]
) -> Dict[Tuple[str, str], List[EpisodicCoverageEntry]]:
    """KEV hunts' coverage entries per (CVE, host key), newest first. Read as Vigil:
    straight off the table, so no restricted Case hides a hunt's entry from it."""
    cve_of = {r.investigation_id: r.cve for r in rows if r.investigation_id}
    out: Dict[Tuple[str, str], List[EpisodicCoverageEntry]] = {}
    if not cve_of:
        return out
    e = EpisodicCoverageEntry
    for entry in session.scalars(
        select(e)
        .where(e.investigation_kind == "hunt", e.investigation_id.in_(list(cve_of)))
        .order_by(e.concluded_at.desc(), e.id.desc())
    ):
        out.setdefault((cve_of[entry.investigation_id], entry.key), []).append(entry)
    return out


def hold(cve, key, newest, invs, cases, coverage, now) -> Optional[str]:
    """Why a pair is not due, or None when it is: its newest KEV hunt is queued or
    running, waits on a person, ended without concluding, is inside ``RETRY`` of its
    launch, or its coverage entries (``due_at``) still stand. No KEV hunt names it:
    due."""
    row = newest.get((cve, key))
    if row is None:
        return None
    if row.state == "queued":
        return Held(QUEUED, "hunt queued")
    status, case_id = invs.get(row.investigation_id, (None, None))
    if status in PARKED_INVESTIGATION_STATUSES:
        return Held(
            "waiting on a person",
            f"hunt {status.replace('_', ' ')}: waiting for a person",
        )
    if status in _LIVE:
        return Held("running", "hunt running")
    if status in _ENDED:
        return Held("ended without a conclusion", f"hunt {status} without a conclusion")
    if row.decided_at is not None and row.decided_at >= now - RETRY:
        return Held("hunted recently", f"hunted in the last {RETRY.days} days")
    entries = coverage.get((cve, key), [])
    if not entries:
        return None
    # Proven or handed off waits on a person while the hunt's Case is open.
    if entries[0].outcome in ("proven", "handed_off") and cases.get(case_id) not in (
        None,
        "closed",
    ):
        return Held(
            "waiting on a person",
            f"hunt {entries[0].outcome.replace('_', ' ')}: waiting for a person on its Case",
        )
    again = due_at(key, entries)
    return (
        None
        if again is None
        else Held(
            "covered by an earlier hunt", f"hunted: covered until {again:%Y-%m-%d}"
        )
    )
