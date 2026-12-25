"""Parallel Run pairing in the Proof Report (#5469).

The analysts' tickets of a run beside Vigil's alerts, paired by vendor alert id
only, never by entity or time. Triage is read per alert and the investigation
per Case, never pooled. Stored at ``evidence["proof.pairing"]``:

- the counts, frozen, from the run's ticket table when the record is made, and
  the time figures (#5471): the analysts' close and Vigil's first verdict on the
  paired alerts, and the one ratio, between two closes of the same alert;
- per pair only the vendor alert reference and Vigil's own verdicts.

The analysts' close and the ticket text are read from ``parallel_run_tickets``
when the page opens (:func:`present`), and each pair's direction is worked out
then, so deleting the run's tickets leaves the counts and removes the rest. A
ticket's text is untrusted data: shown as plain text, never sent to an agent.
No closer is stored or read. A failed read is "not checked".
"""

from __future__ import annotations

import json
import logging
import re
from bisect import bisect_right
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from statistics import median
from typing import Any, Callable, Iterable, Optional

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from core.agents.run_record import FIRST_TERMINAL
from core.audit import trail
from core.auth.permissions import case_reader_for, may_read_case, missing_permission
from core.call_view_frozen import BODY
from core.cases.close_time import closed_at
from core.cases.closure import KIND_RUN, closer_kind, closure_says_real
from core.detections.inventory.accurate import MIN_JUDGED
from core.integrations._base.ids import EXTERNAL_ID_MAX, fit_id
from core.integrations.bindings import merged
from core.reporting.analytics_service import _NOT_REAL, _REAL
from core.reporting.day1 import _iso
from core.reporting.parallel_run import cutoff, naive_utc
from core.reporting.production_agreement import _figure
from core.reporting.production_alerts import _floors, _naive
from core.reporting.production_time import _restricted
from core.storage.models import (
    Case,
    CaseClosureInfo,
    Finding,
    ParallelRun,
    ParallelRunTicket,
    User,
    case_findings,
)
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

PAIR_CAP = 200
QUIET_GAP = timedelta(hours=6)
_CHUNK = 2000
_IN_PROGRESS = "in progress, not final"
_NEEDS_CASES = "Investigation verdicts need cases.read."
_NEEDS_TEXT = "The analysts' close and ticket text need automation.read."
_READ_FAILED = "not checked: could not read the Parallel Run pairing"
_UUID = (
    "'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'"
)
# The analysts' ticket, in the order a ticket that counts nowhere is named.
_APART = ("open", "after_cutoff", "bulk", "approximate", "no_verdict")
_SIDES = ("real", "not_real")
# A ticket whose close time cannot enter the analysts' time, in the order it is named.
_TIME_APART = ("open", "after_cutoff", "bulk", "close_unknown")
_NO_PARALLEL = "No Parallel Run has been paired."
_ANALYSTS_DEF = (
    "The analysts' time to close: the ticket's own creation time to its close, per"
    " paired alert (the earliest close when an alert has several tickets). Tickets"
    " still open, closed after the cut-off, closed in bulk or with an unknown close"
    " time are counted apart."
)
_APPROX_DEF = (
    "A close time the export only estimates, such as a Sentinel incident's last"
    " modification. Shown here, and never in a ratio."
)
_FIRST_DEF = (
    "Vigil's time to first verdict: the alert's creation to its first verdict, over"
    " the same paired alerts. A first verdict is not a close, so no ratio is made with it."
)
_TRIAGE_POOL = (
    "Alerts Vigil dismissed at triage",
    "Vigil's close is the agent's noise mark at triage.",
)
_CASE_POOL = (
    "Alerts on a Case Vigil closed alone",
    "Vigil's close is the Case's close, when one of Vigil's own workflow runs made it."
    " A close by a person, Jira, chat, an API token, an outside MCP client or the local"
    " account is not Vigil's alone, nor is one whose closer was not recorded.",
)
_RATIO_DEF = (
    " The analysts' close is a ticket close with a known time, never an approximate one."
    " Under {n} pairs it is k of n alerts Vigil closed first, and the two median"
    " durations. From {n} it adds the median of the analysts' close over Vigil's close"
    " on each alert, and a 95% range on the share Vigil closed first."
)
# A Case whose analysts' side is a side, counted apart because the two sides may
# have read each other (#5470). Named in the order they are tried: a Case that
# meets both is counted under the first only, so none is counted twice.
_INDEPENDENCE = ("stored_copy", "live_search", "write_back")
# The analysts' tool carries the incident status; Sentinel's is the only one Vigil
# knows. Only the status is read from the stored copy, never its owner.
_SENTINEL_STATUS = Finding.entity_context["source_evidence"]["records"][0][
    "status"
].astext
# The first time Vigil itself recorded a status change on a Case: its close, its
# reopen (#7003), or a ``case.status`` entry where the trail is in use. Never ``cases.updated_at``,
# which moves on any edit.
_STATUS_TIMES = text("""
    SELECT case_id, min(at) FROM (
        SELECT case_id, closed_at AS at FROM case_closure_info
        WHERE case_id = ANY(:ids)
        UNION ALL
        SELECT payload->>'case_id', occurred_at AT TIME ZONE 'UTC'
        FROM audit_trail
        WHERE payload->>'case_id' = ANY(:ids)
          AND (payload->>'action' IN ('case.close', 'case.reopen')
               OR (payload->>'action' IN ('case.status', 'case.edit')
                   AND payload->>'status' IS NOT NULL))
    ) t GROUP BY case_id
    """)
_NO_TRAIL = text("""
    SELECT case_id, closed_at FROM case_closure_info WHERE case_id = ANY(:ids)
    """)

# _CLOSURE_VERDICTS's selection rule (the newest investigate terminal with a
# disposition on a run started on the Case, not deleted, Case not opened from a
# re-check), for Cases open or closed after the window too, up to ``:bound``.
_INVESTIGATION = text(f"""
    SELECT c.case_id, t.disposition, t.ts, t.workflow_id
    FROM cases c
    JOIN LATERAL (
        SELECT e.payload->>'disposition' AS disposition, e.ts, r.workflow_id
        FROM workflow_runs r
        JOIN agent_events e
          ON e.run_id = CAST(substring(r.run_id FROM {_UUID}) AS uuid)
        WHERE r.trigger_context->>'case_id' = c.case_id
          AND r.deleted_at IS NULL
          AND {FIRST_TERMINAL}
          AND e.run_kind = 'investigate'
          AND coalesce(e.payload->>'disposition', '') <> ''
          AND e.ts <= (CAST(:bound AS timestamp) AT TIME ZONE 'UTC')
        ORDER BY e.ts DESC, e.seq DESC
        LIMIT 1
    ) t ON true
    WHERE c.case_id = ANY(:ids) AND c.recheck_mark IS NULL
    """)


# Every call an investigation on the Case made by the bound; the result only for
# a live search, the rest are counted so a Case with no calls reads "not checked".
_CALLS = text(f"""
    SELECT r.trigger_context->>'case_id',
           CASE WHEN e.payload->>'tool' = ANY(:tools) THEN e.payload->>'result' END
    FROM workflow_runs r
    JOIN agent_events e
      ON e.run_id = CAST(substring(r.run_id FROM {_UUID}) AS uuid)
    WHERE r.trigger_context->>'case_id' = ANY(:ids)
      AND r.deleted_at IS NULL
      AND e.kind = 'call'
      AND e.run_kind = 'investigate'
      AND e.ts <= (CAST(:bound AS timestamp) AT TIME ZONE 'UTC')
    """)
# A result cut at the cap (services/agent/core/call-view.ts, CUT): a prefix only.
_ROWS_HEAD = re.compile(r"^\d+ rows?\b")
_CUT = re.compile(r"^\d+ rows?\b[^\n]*, cut at [\d,]+ of [\d,]+ characters:")
# Per source family, where a record carries the vendor alert id and its status,
# and the statuses that read closed. A source with none is not checked.
_LIVE_FIELDS = {
    "elastic": (
        ("_id",),
        ("kibana.alert.workflow_status", "signal.status"),
        {"closed"},
    ),
    # The REST incident, or a KQL SecurityIncident row.
    "sentinel": (
        ("name", "id", "IncidentName"),
        ("status", "properties.status", "Status"),
        {"closed"},
    ),
    "splunk": (
        ("source_event_id", "event_id", "_cd"),
        ("status_label", "status"),
        {"closed", "5"},
    ),
}


def _family(source: str) -> Optional[str]:
    if "sentinelone" in source:
        return None  # not Microsoft Sentinel
    return next((f for f in _LIVE_FIELDS if f in source), None)


def produce(
    run_ids: list[str],
    window_end: datetime,
    last_shown: Optional[Callable[[], Optional[dict]]] = None,
) -> dict[str, Any]:
    """The body stored at ``evidence["proof.pairing"]``.

    ``run_ids`` are the report's own list: each run frozen since the previous Proof
    run, then the one not final. Each is paired on its own, never pooled.
    ``last_shown``, given when none froze since, reads the latest frozen run and
    the record that showed it, so it is named and not paired again.
    """
    try:
        now = _naive(window_end)
        with unit_of_work() as session:
            found = {
                r.run_id: r
                for r in session.query(ParallelRun).filter(
                    ParallelRun.run_id.in_(run_ids)
                )
            }
            floors = _floors()
            body: dict[str, Any] = {
                "runs": [
                    _run(session, found[i], now, floors) for i in run_ids if i in found
                ]
            }
            since = last_shown() if last_shown is not None else None
            if since is not None:
                body["none_since"] = since
            return body
    except Exception as exc:  # noqa: BLE001 - the other modules still complete
        logger.error("Proof Report could not pair a run: %s", type(exc).__name__)
        return {"not_checked": f"{_READ_FAILED} ({type(exc).__name__})."}


# --- the analysts' side -----------------------------------------------------


def _keys(source: str, ref: str) -> set[str]:
    """The stored ``external_id`` forms of a vendor alert id. Sentinel's is prefixed."""
    keys = {fit_id("", ref, EXTERNAL_ID_MAX)}
    if "sentinel" in source:
        keys.add(fit_id("", f"sentinel-{ref}", EXTERNAL_ID_MAX))
    return keys


def _status(row: Any, limit: datetime) -> str:
    """What one ticket says. Only ``real`` and ``not_real`` can agree or disagree."""
    if row.closed_at is None:
        return "open"
    if row.closed_at > limit:
        return "after_cutoff"
    if row.bulk_closed:
        return "bulk"
    if row.closed_approximate:
        return "approximate"
    if row.category is None:
        return "no_verdict"
    # "benign" is the stored word an imported history writes; the closure
    # vocabulary does not know it.
    real = False if row.category == "benign" else closure_says_real(row.category)
    return "no_verdict" if real is None else "real" if real else "not_real"


def _side(statuses: Iterable[str]) -> str:
    """One word for the tickets on an alert or Case: a side, ``differed``, or why none."""
    held = set(statuses)
    sides = held & set(_SIDES)
    if len(sides) == 2:
        return "differed"
    if sides:
        return sides.pop()
    return next((s for s in _APART if s in held), "no_verdict")


def _tickets(session: Session, run_id: str, limit: datetime) -> list[tuple]:
    """``(source, alert ids, status, created_at, closed_at, close_unknown)`` per ticket. No text, no closer."""
    rows = session.query(
        ParallelRunTicket.source,
        ParallelRunTicket.alert_ids,
        ParallelRunTicket.created_at,
        ParallelRunTicket.closed_at,
        ParallelRunTicket.closed_approximate,
        ParallelRunTicket.category,
        ParallelRunTicket.bulk_closed,
        ParallelRunTicket.close_unknown,
    ).filter(ParallelRunTicket.run_id == run_id)
    return [
        (
            r.source,
            list(r.alert_ids or []),
            _status(r, limit),
            r.created_at,
            r.closed_at,
            r.close_unknown,
        )
        for r in rows
    ]


# --- Vigil's side -------------------------------------------------------------


def _vigil(word: Optional[str]) -> Optional[str]:
    if not word:
        return None
    return (
        "real" if word in _REAL else "not_real" if word in _NOT_REAL else "undetermined"
    )


def _alerts(session: Session, run: ParallelRun, bound: datetime) -> list[dict]:
    """Every alert from the run's sources made in its window, with its triage verdict.

    Placed by the vendor's creation time (``timestamp``), as a ticket is. A verdict
    first recorded after the bound is not Vigil's side of this run.
    """
    verdict = Finding.ai_enrichment["ai_triage"]["result"]["verdict"].astext
    rows = session.execute(
        select(
            Finding.finding_id,
            Finding.data_source,
            Finding.external_id,
            Finding.timestamp,
            Finding.first_verdict_at,
            verdict,
            Finding.created_at,
            _SENTINEL_STATUS,
        ).where(
            Finding.data_source.in_(run.sources or []),
            Finding.timestamp >= run.started_at,
            Finding.timestamp <= run.planned_end,
        )
    ).all()
    out = []
    for fid, source, ext, made, first, word, stored, status in rows:
        late = first is not None and first > bound
        out.append(
            {
                "id": fid,
                "source": source,
                "ref": ext,
                "made": made,
                "first": None if late else first,
                "triage": None if late else _vigil(word),
                "stored": stored,
                "status": status,
            }
        )
    return out


def _cases(session: Session, ids: list[str], bound: datetime) -> dict[str, tuple]:
    """Per alert, the Case that holds Vigil's newest investigation verdict: ``(case, side, workflow)``."""
    cases: dict[str, set[str]] = defaultdict(set)
    for at in range(0, len(ids), _CHUNK):
        for fid, cid in session.execute(
            select(case_findings.c.finding_id, case_findings.c.case_id).where(
                case_findings.c.finding_id.in_(ids[at : at + _CHUNK])
            )
        ):
            cases[fid].add(cid)
    wanted = sorted({c for held in cases.values() for c in held})
    verdicts: dict[str, tuple] = {}
    for at in range(0, len(wanted), _CHUNK):
        for cid, word, ts, workflow in session.execute(
            _INVESTIGATION, {"ids": wanted[at : at + _CHUNK], "bound": bound}
        ):
            verdicts[cid] = (_vigil(word), ts, workflow)
    out = {}
    for fid, held in cases.items():
        best = max(
            (c for c in held if c in verdicts),
            key=lambda c: verdicts[c][1],
            default=None,
        )
        if best is not None:
            out[fid] = (best, verdicts[best][0], verdicts[best][2])
    return out


# --- one run ------------------------------------------------------------------


def _run(
    session: Session, run: ParallelRun, now: datetime, floors: dict[str, Any]
) -> dict[str, Any]:
    limit = cutoff(run.planned_end)
    bound = min(limit, now)
    frozen = run.frozen_at is not None
    arrived = {a.source for a in run.arrivals}
    alerts = _alerts(session, run, bound)
    hidden = _restricted(session, [a["id"] for a in alerts])
    left = {(a["source"], a["ref"]) for a in alerts if a["id"] in hidden}
    alerts = [a for a in alerts if a["id"] not in hidden]
    held = _cases(session, [a["id"] for a in alerts], bound)
    for a in alerts:
        a["case"], a["investigation"], a["workflow"] = held.get(
            a["id"], (None, None, None)
        )
    seconds = [
        (a["first"] - a["made"]).total_seconds()
        for a in alerts
        if a["first"] is not None and a["made"] is not None
    ]
    body: dict[str, Any] = {
        "run_id": run.run_id,
        "in_progress": not frozen,
        "label": None if frozen else _IN_PROGRESS,
        "window": {
            "start": _iso(run.started_at),
            "end": _iso(run.planned_end),
            "cutoff": _iso(limit),
        },
        "frozen_at": _iso(run.frozen_at),
        "freeze_reason": run.freeze_reason,
        "sources": list(run.sources or []),
        "restricted_left_out": len(hidden),
        "vigil": {
            "alerts": len(alerts),
            "triage": dict(Counter(a["triage"] or "none" for a in alerts)),
            "first_verdict": {
                "n": len(seconds),
                "median_seconds": round(median(seconds)) if seconds else None,
            },
        },
    }
    if not frozen or not arrived:
        body["tickets"] = None
        return body
    rows = _tickets(session, run.run_id, limit)
    body.update(_pair(session, run, alerts, left, rows, arrived, floors, bound))
    return body


def _pair(
    session: Session,
    run: ParallelRun,
    alerts: list[dict],
    left: set[tuple],
    rows: list[tuple],
    arrived: set[str],
    floors: dict[str, Any],
    bound: datetime,
) -> dict[str, Any]:
    by_key: dict[tuple[str, str], list[tuple]] = defaultdict(list)
    by_time: dict[tuple[str, str], list[tuple]] = defaultdict(list)
    for source, refs, status, made, closed, unknown in rows:
        spent = _kind(status, unknown), _seconds(made, closed)
        for ref in refs:
            for key in _keys(source, ref):
                by_key[(source, key)].append((status, closed))
                by_time[(source, key)].append(spent)
    pairs, lone = [], []
    for a in alerts:
        held = by_key.get((a["source"], a["ref"]))
        if held:
            statuses = [s for s, _ in held]
            pairs.append(
                {
                    **a,
                    "analysts": _side(statuses),
                    "statuses": statuses,
                    "times": by_time[(a["source"], a["ref"])],
                    # When the analysts closed it, for the tickets that name a side.
                    "closes": [c for s, c in held if s in _SIDES and c is not None],
                }
            )
        else:
            lone.append(a)
    held = {(a["source"], a["ref"]) for a in alerts}
    # Case by case: the analysts' words across all of the Case's paired alerts.
    cases: dict[str, dict] = {}
    for p in pairs:
        if p["case"]:
            c = cases.setdefault(
                p["case"],
                {
                    "i": p["investigation"],
                    "workflow": p["workflow"],
                    "statuses": [],
                    "copy": False,
                    "elastic": [],
                    "alerts": [],
                },
            )
            c["statuses"] += p["statuses"]
            c["alerts"].append((p["source"], p["ref"]))
            c["copy"] = c["copy"] or _read_copy(p)
            if p["source"] == "elastic":
                c["elastic"] += p["closes"]
    for c in cases.values():
        c["analysts"] = _side(c["statuses"])
    times = _status_times(
        session,
        [k for k, c in cases.items() if c["elastic"] and c["analysts"] in _SIDES],
    )
    live = _live_search(session, cases, bound)
    no_time = 0
    for k, c in cases.items():
        c["group"] = _independence(c, times.get(k))
        no_time += bool(c["elastic"] and c["analysts"] in _SIDES and k not in times)
    unpaired = _unpaired_tickets(session, rows, held, left)
    start, end = run.started_at, run.planned_end
    shown = sorted(
        pairs, key=lambda p: _direction(p["triage"], p["analysts"]) == "agree"
    )
    return {
        "tickets": {
            "kept": len(rows),
            "paired": len(rows) - sum(unpaired["reasons"].values()),
            "unpaired": unpaired["reasons"],
            "arrived": sorted(arrived),
        },
        "triage": _tally(
            [(p["triage"], p["analysts"]) for p in pairs], "alert", start, end
        ),
        "investigation": _tally(
            [(c["i"], c["group"] or c["analysts"]) for c in cases.values()],
            "Case",
            start,
            end,
        ),
        # Per investigate workflow, for the track record: counts only, no case id.
        "by_workflow": _by_workflow(cases, start, end),
        # Elastic Cases whose status-change time Vigil has no record of.
        "independence": {
            "elastic_cases_no_status_time": no_time,
            # Per source, where live searches were not checked or could not be read.
            "live_search": [
                {
                    "source": s,
                    "status_field": _family(s) is not None,
                    "no_calls": live["no_calls"][s],
                    "unreadable": live["unreadable"][s],
                }
                for s in run.sources or []
            ],
        },
        # Paired, the analysts' ticket still open at the cut-off, a Vigil verdict already in.
        "open_with_verdict": sum(
            1
            for p in pairs
            if p["analysts"] in ("open", "after_cutoff")
            and (p["triage"] or p["investigation"])
        ),
        "unpaired_alerts": {
            "count": len(lone),
            "no_triage_verdict": sum(1 for a in lone if a["triage"] is None),
            "no_tickets_from_source": sum(
                1 for a in lone if a["source"] not in arrived
            ),
        },
        "quiet": unpaired["gaps"],
        "per_source": _per_source(run, alerts, pairs, lone, rows, arrived, floors),
        "time": _guard_time(session, pairs, bound, start, end),
        "pairs": [
            {
                "source": p["source"],
                "ref": p["ref"],
                "triage": p["triage"],
                "case": p["case"],
                "investigation": p["investigation"],
                # The group its Case was counted apart in, if any.
                "apart": cases[p["case"]]["group"] if p["case"] else None,
            }
            for p in shown[:PAIR_CAP]
        ],
        "pairs_total": len(pairs),
    }


def _by_workflow(cases: dict[str, dict], start: datetime, end: datetime) -> dict:
    """Each workflow's independent investigation agreement. A Case counted apart
    in any group is left out of the figures and counted."""
    held: dict[str, list[dict]] = defaultdict(list)
    for c in cases.values():
        if c["workflow"]:
            held[c["workflow"]].append(c)
    return {
        wid: {
            **_tally(
                [(c["i"], c["analysts"]) for c in mine if not c["group"]],
                "Case",
                start,
                end,
            ),
            "counted_apart": sum(1 for c in mine if c["group"]),
        }
        for wid, mine in held.items()
    }


def _read_copy(pair: dict) -> bool:
    """Whether Vigil's stored copy of this alert may carry the analysts' close.

    Sentinel: the incident status as first fetched reads Closed; with no readable
    status, as any other source: the alert was stored after the analysts closed it.
    """
    if "sentinel" in pair["source"] and pair["status"]:
        return pair["status"].strip().lower() == "closed"
    stored = pair["stored"]
    return stored is not None and any(
        naive_utc(stored) > naive_utc(c) for c in pair["closes"]
    )


def _status_times(session: Session, ids: list[str]) -> dict[str, datetime]:
    """Per Case, when Vigil first recorded a status change. A Case with none is absent."""
    if not ids:
        return {}
    out: dict[str, datetime] = {}
    query = _STATUS_TIMES if trail.in_use(session) else _NO_TRAIL
    for at in range(0, len(ids), _CHUNK):
        for cid, when in session.execute(query, {"ids": ids[at : at + _CHUNK]}):
            if when is not None and (cid not in out or when < out[cid]):
                out[cid] = naive_utc(when)
    return out


def _independence(case: dict, changed: Optional[datetime]) -> Optional[str]:
    """The group a Case with a side is counted apart in, or None when independent.

    ``stored_copy``: Vigil may have read the analysts' answer. ``live_search``:
    so may it, its own search results showing the alert closed. ``write_back``:
    Vigil's status reached Elastic before the analysts closed, so they may have
    seen it. Only the Case's investigation is touched; triage never reads the
    stored copy. A Case counts when any of its paired alerts meets the rule.
    """
    if case["analysts"] not in _SIDES:
        return None
    if case["copy"]:
        return "stored_copy"
    if case.get("live"):
        return "live_search"
    if changed is not None and any(changed < naive_utc(c) for c in case["elastic"]):
        return "write_back"
    return None


def _live_search(
    session: Session, cases: dict[str, dict], bound: datetime
) -> dict[str, Counter]:
    """Mark each Case with a side whose own live search showed a paired alert closed.

    A live search is a call on a tool bound to ``telemetry_search`` now. Returns,
    per source, the Cases with no recorded call by the bound and those where the
    alert's record was seen but its status could not be read; neither is apart.
    """
    out: dict[str, Counter] = {"no_calls": Counter(), "unreadable": Counter()}
    wanted = sorted(
        k
        for k, c in cases.items()
        if c["analysts"] in _SIDES and any(_family(s) for s, _ in c["alerts"])
    )
    if not wanted:
        return out
    tools = [b.tool for b in merged().values() if b.capability == "telemetry_search"]
    calls: dict[str, list[str]] = defaultdict(list)
    for at in range(0, len(wanted), _CHUNK):
        for cid, result in session.execute(
            _CALLS, {"ids": wanted[at : at + _CHUNK], "tools": tools, "bound": bound}
        ):
            calls[cid].append(result)
    for k in wanted:
        c = cases[k]
        checked = [(s, r) for s, r in dict.fromkeys(c["alerts"]) if _family(s)]
        if k not in calls:
            for s in {s for s, _ in checked}:
                out["no_calls"][s] += 1
            continue
        seen = {(s, r): _sighting(s, r, calls[k]) for s, r in checked}
        c["live"] = "closed" in seen.values()
        if not c["live"]:
            for s in {s for (s, _), how in seen.items() if how == "unreadable"}:
                out["unreadable"][s] += 1
    return out


def _sighting(source: str, ref: str, results: list[Optional[str]]) -> Optional[str]:
    """How the alert showed in the live searches: ``closed``, ``unreadable``, or None."""
    ids, statuses, closed = _LIVE_FIELDS[_family(source)]
    # The id as the record carries it: Sentinel's stored id is prefixed.
    raw = ref.removeprefix("sentinel-")
    found = None
    for result in results:
        if not result or raw not in result:
            continue
        held = BODY.match(result)
        body = held.group(1) if held else result
        head, _, rows = body.partition("\n")
        if not _ROWS_HEAD.match(head):
            continue  # a failed call: no rows
        try:
            parsed = None if _CUT.match(head) else json.loads(rows)
        except ValueError:
            parsed = None
        if parsed is None:
            found = "unreadable"
            continue
        for record in _records(parsed):
            if not any(
                ref in _keys(source, str(record[f]))
                for f in ids
                if isinstance(record.get(f), (str, int))
            ):
                continue
            status = next(
                (v for f in statuses if (v := _field(record, f)) is not None), None
            )
            if status is None:
                found = "unreadable"
            elif str(status).strip().lower() in closed:
                return "closed"
    return found


def _records(value: Any) -> Iterable[dict]:
    """Every object in a parsed result, however the tool wrapped its rows."""
    if isinstance(value, dict):
        yield value
        value = list(value.values())
    if isinstance(value, list):
        for one in value:
            yield from _records(one)


def _field(record: dict, path: str) -> Any:
    """A field by its dotted name, flattened or nested."""
    if path in record:
        return record[path]
    here: Any = record
    for part in path.split("."):
        if not isinstance(here, dict) or part not in here:
            return None
        here = here[part]
    return here


# --- time ----------------------------------------------------------------------


def _seconds(made: Optional[datetime], closed: Optional[datetime]) -> Optional[float]:
    if made is None or closed is None:
        return None
    return max((closed - made).total_seconds(), 0.0)


def _kind(status: str, unknown: bool) -> str:
    """Where a ticket's time goes: ``exact``, ``approximate``, or why it has none."""
    if unknown:
        return "close_unknown"
    return "exact" if status in ("real", "not_real", "no_verdict") else status


def _analysts_time(tickets: list[tuple]) -> tuple[str, Optional[float]]:
    """One alert's analysts' time: its earliest known close, else approximate, else why none."""
    for kind in ("exact", "approximate"):
        held = [s for k, s in tickets if k == kind and s is not None]
        if held:
            return kind, min(held)
    return (
        next((k for k in _TIME_APART if any(k == t[0] for t in tickets)), "open"),
        None,
    )


def _median(values: list[float]) -> Optional[int]:
    return round(median(values)) if values else None


def _vigil_closes(
    session: Session, pairs: list[dict], bound: datetime
) -> tuple[dict[str, datetime], dict[str, datetime]]:
    """Per paired alert id, when Vigil closed it alone: a triage dismissal, a Case."""
    ids = [p["id"] for p in pairs]
    triage: dict[str, datetime] = {}
    cases: dict[str, list[tuple[datetime, bool]]] = defaultdict(list)
    for at in range(0, len(ids), _CHUNK):
        chunk = ids[at : at + _CHUNK]
        for fid, marked in session.execute(
            select(Finding.finding_id, Finding.noise_marked_at).where(
                Finding.finding_id.in_(chunk),
                Finding.noise_marked_by_kind == "agent",
                Finding.noise_marked_at.isnot(None),
            )
        ):
            triage[fid] = marked
        for fid, when, channel, run_id in session.execute(
            select(
                case_findings.c.finding_id,
                closed_at(),
                CaseClosureInfo.close_channel,
                CaseClosureInfo.closed_by_run_id,
            )
            .select_from(case_findings)
            .join(Case, Case.case_id == case_findings.c.case_id)
            .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
            .where(case_findings.c.finding_id.in_(chunk), Case.status == "closed")
        ):
            cases[fid].append((when, closer_kind(channel, run_id) != KIND_RUN))
    # Only a Case one of Vigil's own runs closed is Vigil's alone (#7154): a
    # person's, Jira's, chat's or a token's close means someone else did it.
    alone = {
        fid: min(w for w, _ in held)
        for fid, held in cases.items()
        if not any(other for _, other in held)
    }
    inside = lambda held: {f: w for f, w in held.items() if w <= bound}  # noqa: E731
    return inside(triage), inside(alone)


def _pool(
    named: tuple[str, str],
    rows: list[tuple[float, float]],
    vigil: int,
    start: datetime,
    end: datetime,
) -> dict[str, Any]:
    """The ratio's one pool: ``(Vigil's close, the analysts' close)`` per alert."""
    label, said = named
    n = len(rows)
    first = sum(1 for v, a in rows if v < a)
    ratio = None
    if n >= MIN_JUDGED:
        ratio = round(median(a / max(v, 1.0) for v, a in rows), 1)
    why = None
    if n == 0:
        why = (
            "No paired alert was closed by Vigil alone."
            if vigil == 0
            else f"{vigil} paired alerts were closed by Vigil alone, none with an"
            " analysts' close of a known, non-approximate time."
        )
    return {
        "label": label,
        "definition": said + _RATIO_DEF.format(n=MIN_JUDGED),
        "pairs": n,
        "vigil_closes": vigil,
        "vigil_closed_first": first,
        "vigil_median_seconds": _median([v for v, _ in rows]),
        "analysts_median_seconds": _median([a for _, a in rows]),
        "ratio": ratio,
        "figure": _figure(
            "Vigil closed first",
            first,
            n,
            "Of the pairs, those Vigil closed first.",
            start,
            end,
        ),
        "why": why,
    }


def _guard_time(
    session: Session, pairs: list[dict], bound: datetime, start: datetime, end: datetime
) -> dict[str, Any]:
    try:
        return _time(session, pairs, bound, start, end)
    except Exception as exc:  # noqa: BLE001 - the counts still stand
        logger.error("Proof Report could not read pair times: %s", type(exc).__name__)
        return {
            "not_checked": f"not checked: could not read the times ({type(exc).__name__})."
        }


def _time(
    session: Session, pairs: list[dict], bound: datetime, start: datetime, end: datetime
) -> dict[str, Any]:
    """The analysts' time and Vigil's side by side, and the one ratio. Aggregates only."""
    mine = {id(p): _analysts_time(p["times"]) for p in pairs}
    exact = [s for kind, s in mine.values() if kind == "exact"]
    approx = [s for kind, s in mine.values() if kind == "approximate"]
    apart = Counter(kind for kind, _ in mine.values() if kind in _TIME_APART)
    first = [
        (p["first"] - p["made"]).total_seconds()
        for p in pairs
        if p["first"] is not None and p["made"] is not None
    ]
    triage, cases = _vigil_closes(session, pairs, bound)
    pools = {}
    for key, named, held in (
        ("triage", _TRIAGE_POOL, triage),
        ("cases", _CASE_POOL, cases),
    ):
        # A close before the alert was made is not a time to close: left out.
        both = [
            ((held[p["id"]] - p["made"]).total_seconds(), mine[id(p)][1])
            for p in pairs
            if p["id"] in held
            and p["made"] is not None
            and held[p["id"]] >= p["made"]
            and mine[id(p)][0] == "exact"
        ]
        vigil = sum(1 for p in pairs if p["id"] in held)
        pools[key] = _pool(named, both, vigil, start, end)
    return {
        "pairs": len(pairs),
        "analysts": {
            "definition": _ANALYSTS_DEF,
            "n": len(exact),
            "median_seconds": _median(exact),
            "approximate": {
                "definition": _APPROX_DEF,
                "n": len(approx),
                "median_seconds": _median(approx),
            },
            "apart": {k: apart[k] for k in _TIME_APART},
        },
        "vigil": {
            "definition": _FIRST_DEF,
            "n": len(first),
            "median_seconds": _median(first),
        },
        "speed": pools,
    }


def _direction(vigil: Optional[str], analysts: Optional[str]) -> Optional[str]:
    """How one pair stands. None when the analysts' side is not a side."""
    if analysts == "differed":
        return "differed"
    if analysts not in _SIDES:
        return None
    if vigil not in _SIDES:
        return "vigil_no_side"
    if vigil == analysts:
        return "agree"
    return f"vigil_{vigil}_analysts_{analysts}"


def _tally(items: list[tuple], unit: str, start: datetime, end: datetime) -> dict:
    """Both directions of agreement, per ``unit``. Anything but a side is counted apart."""
    n = Counter(_direction(v, a) or a for v, a in items)
    both = Counter((v, a) for v, a in items if v in _SIDES and a in _SIDES)
    ar, an = both[("real", "real")], both[("not_real", "not_real")]
    vr_an, vn_ar = both[("real", "not_real")], both[("not_real", "real")]

    def fig(label: str, k: int, total: int, said: str) -> dict:
        return _figure(label, k, total, said, start, end)

    return {
        "unit": unit,
        "pairs": len(items),
        "agree": ar + an,
        "vigil_real_analysts_not_real": vr_an,
        "vigil_not_real_analysts_real": vn_ar,
        "vigil_no_side": n["vigil_no_side"],
        "differed": n["differed"],
        "apart": {key: n[key] for key in (*_APART, *_INDEPENDENCE)},
        "figures": [
            fig(
                "Vigil said real where the analysts said real",
                ar,
                ar + vn_ar,
                f"Of the {unit}s the analysts called real, those Vigil also called real.",
            ),
            fig(
                "Vigil said not real where the analysts said not real",
                an,
                an + vr_an,
                f"Of the {unit}s the analysts called not real, those Vigil also called not real.",
            ),
            fig(
                "The analysts said real where Vigil said real",
                ar,
                ar + vr_an,
                f"Of the {unit}s Vigil called real, those the analysts also called real.",
            ),
            fig(
                "The analysts said not real where Vigil said not real",
                an,
                an + vn_ar,
                f"Of the {unit}s Vigil called not real, those the analysts also called not real.",
            ),
        ],
    }


# --- unpaired tickets -----------------------------------------------------------


def _unpaired_tickets(
    session: Session, rows: list[tuple], held: set, left: set
) -> dict[str, Any]:
    """Tickets with no alert in the window, by the reason Vigil knows.

    ``left`` is the alerts on a restricted Case: left out, so their tickets are
    counted as that and no more.
    """
    lone = [
        (source, refs, made)
        for source, refs, _status, made, _closed, _unknown in rows
        if not any((source, key) in held for ref in refs for key in _keys(source, ref))
    ]
    where: dict[str, set[str]] = defaultdict(set)
    wanted = {
        key for source, refs, _ in lone for ref in refs for key in _keys(source, ref)
    }
    ordered = sorted(wanted)
    for at in range(0, len(ordered), _CHUNK):
        for ext, source in session.execute(
            select(Finding.external_id, Finding.data_source).where(
                Finding.external_id.in_(ordered[at : at + _CHUNK])
            )
        ):
            where[ext].add(source)
    reasons: Counter = Counter()
    stretches: dict[tuple, int] = Counter()
    times: dict[str, list] = {}
    for source, refs, made in lone:
        found = {
            s for ref in refs for k in _keys(source, ref) for s in where.get(k, ())
        }
        if not refs:
            reasons["no_alert_id"] += 1
        elif any((source, k) in left for ref in refs for k in _keys(source, ref)):
            reasons["restricted_case"] += 1
        elif found - {source}:
            reasons["second_instance"] += 1
        elif source in found:
            reasons["outside_window"] += 1
        else:
            if source not in times:
                times[source] = [
                    t
                    for (t,) in session.execute(
                        select(Finding.timestamp)
                        .where(
                            Finding.data_source == source,
                            Finding.timestamp.isnot(None),
                        )
                        .order_by(Finding.timestamp)
                    )
                ]
            seen = times[source]
            at = bisect_right(seen, made)
            if not seen or at == 0:
                reasons["before_collection"] += 1
            elif at < len(seen) and seen[at] - seen[at - 1] >= QUIET_GAP:
                reasons["quiet_gap"] += 1
                stretches[(source, seen[at - 1], seen[at])] += 1
            else:
                reasons["not_known"] += 1
    gaps = [
        {"source": s, "from": _iso(a), "to": _iso(b), "tickets": n}
        for (s, a, b), n in sorted(stretches.items(), key=lambda kv: kv[0][1])
    ]
    return {"reasons": dict(reasons), "gaps": gaps}


def _per_source(
    run: ParallelRun,
    alerts: list[dict],
    pairs: list[dict],
    lone: list[dict],
    rows: list[tuple],
    arrived: set[str],
    floors: dict[str, Any],
) -> list[dict]:
    paired = Counter(p["source"] for p in pairs)
    unpaired = Counter(a["source"] for a in lone)
    stored = Counter(a["source"] for a in alerts)
    tickets = Counter(r[0] for r in rows)
    return [
        {
            "source": source,
            "alerts": stored[source],
            "paired_alerts": paired[source],
            "unpaired_alerts": unpaired[source],
            "tickets": tickets[source],
            "tickets_arrived": source in arrived,
            # A ticket under this floor was never stored; the export carries no severity.
            "min_severity": floors.get(source),
        }
        for source in run.sources or []
    ]


# --- the reader -------------------------------------------------------------------


def present(user_id: str, stored: Any) -> dict[str, Any]:
    """The body for this reader.

    Per-pair investigation verdicts need ``cases.read`` and leave out a Case this
    reader may not read; the analysts' close and ticket text need
    ``automation.read``. The counts are the frozen ones either way.
    """
    if not isinstance(stored, dict) or "runs" not in stored:
        return stored if isinstance(stored, dict) else {"not_checked": _READ_FAILED}
    with unit_of_work() as session:
        cases_ok = missing_permission(user_id, "cases.read", session) is None
        text_ok = missing_permission(user_id, "automation.read", session) is None
        user = session.get(User, user_id)
        reader = case_reader_for(user.principal_id, session) if user else None
        runs = [
            _present_run(session, run, cases_ok, text_ok, reader)
            for run in stored["runs"]
        ]
    return {**stored, "runs": runs}


def _present_run(
    session: Session, run: dict, cases_ok: bool, text_ok: bool, reader: Any
) -> dict[str, Any]:
    shown = dict(run)
    if not cases_ok:
        # Per-workflow investigation agreement is the track record's, gated as it is.
        shown.pop("by_workflow", None)
    speed = (run.get("time") or {}).get("speed")
    if not cases_ok and isinstance(speed, dict):
        # The Case pool is a Case close: the same reader gate as the Case verdicts.
        shown["time"] = {
            **run["time"],
            "speed": {k: v for k, v in speed.items() if k != "cases"},
            "cases_note": _NEEDS_CASES,
        }
    if not isinstance(run.get("pairs"), list):
        return shown
    limit = naive_utc(datetime.fromisoformat(run["window"]["cutoff"].rstrip("Z")))
    live = _live(session, run, limit)
    cases = _readable(session, run["pairs"], cases_ok, reader)
    pairs = []
    for pair in run["pairs"]:
        out = {"source": pair["source"], "ref": pair["ref"], "triage": pair["triage"]}
        if cases_ok:
            allowed = pair["case"] is None or pair["case"] in cases
            out["case"] = pair["case"] if allowed else None
            out["apart"] = pair.get("apart") if allowed else None
            out["investigation"] = pair["investigation"] if allowed else None
        mine = live.get((pair["source"], pair["ref"]))
        out["tickets"] = None
        # The close is read from the table, so it is gated as the text is.
        if mine is not None and text_ok:
            out["analysts"] = _side(t["status"] for t in mine)
            out["direction"] = _direction(pair["triage"], out["analysts"])
            out["tickets"] = [
                {k: t[k] for k in ("ticket_id", "title", "text")} for t in mine
            ]
        pairs.append(out)
    shown["pairs"] = pairs
    shown["tickets_present"] = bool(live)
    if not cases_ok:
        shown["investigation_note"] = _NEEDS_CASES
    if not text_ok:
        shown["text_note"] = _NEEDS_TEXT
    return shown


def _readable(
    session: Session, pairs: list[dict], cases_ok: bool, reader: Any
) -> set[str]:
    """The Cases among the pairs this reader may read now. A deleted Case is none."""
    wanted = {p["case"] for p in pairs if p.get("case")}
    if not cases_ok or not wanted:
        return set()
    return {
        c.case_id
        for c in session.query(Case).filter(Case.case_id.in_(wanted))
        if may_read_case(c, reader)
    }


def _live(session: Session, run: dict, limit: datetime) -> dict[tuple, list[dict]]:
    """The run's tickets still stored, by the pair they belong to. Empty after a delete."""
    wanted = {(p["source"], p["ref"]) for p in run["pairs"]}
    rows = session.query(ParallelRunTicket).filter(
        ParallelRunTicket.run_id == run["run_id"]
    )
    out: dict[tuple, list[dict]] = defaultdict(list)
    for t in rows:
        item = {
            "status": _status(t, limit),
            "ticket_id": t.ticket_id,
            "title": t.title,
            "text": t.ticket_text,
        }
        for ref in t.alert_ids or []:
            for key in _keys(t.source, ref):
                if (t.source, key) in wanted:
                    out[(t.source, key)].append(item)
    return out
