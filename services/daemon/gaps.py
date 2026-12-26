"""The detection gaps run: queued by the daemon's daily tick, or on demand by a person
over ``POST /api/detection-rules/gaps-run`` or ``start_gaps_run`` on /mcp (#4738).

One at a time: a start is refused while another gaps run is unfinished, and the
read_raised … write_raised span holds an advisory lock so two starts can't raise the
same evidence twice.
"""

import asyncio
import logging
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional

from sqlalchemy import func, select

from core import kev_ctid
from core.detections import gap_run
from core.detections.engineering import proposals
from core.detections.inventory import catalog
from core.detections.tools import get_security_detection_tools
from core.reporting import kev_hosts
from core.storage.connection import get_db_manager
from core.workflows.routing import DETECTION_GAPS_WORKFLOW

logger = logging.getLogger(__name__)

GAPS_RUN_LOCK_KEY = 0x7669_6769_6C47_4150  # "vigilGAP"

QUEUED, NOTHING_TO_RAISE, BLIND_SPOTS_ONLY, REFUSED, NOT_QUEUED = (
    "queued",
    "nothing_to_raise",
    "blind_spots_only",
    "refused",
    "not_queued",
)

# The gaps workflow is one agent alone, switched with the agent (the workflows
# route refuses agent-run- ids); the console's words for that toggle.
WORKFLOW_OFF = (
    f"The detection gaps run is turned off: its workflow {DETECTION_GAPS_WORKFLOW} "
    "is off. Turn it on in Workflows → Agents with the 'MITRE ATT&CK analyst on' "
    "toggle."
)

_HYPOTHESIS = (
    "Draft a detection rule for each detection gap below that you judge "
    "real, check it with check_detection_candidate and save it with "
    "save_detection_rule. Each gap is tracked as a detection proposal and "
    "the rules you save attach to it; open no Case. The save's gap_replays "
    "shows whether the rule fired on the attack the gap's hunts proved: if "
    "not, revise and save again."
)
# A rule counts as covering a CVE only when it names it in a field Vigil reads.
_KEV_HINT = (
    " A known exploited gap names its CVE: put it in the rule's "
    "tags (cve.<year>-<number>) so the rule is known to cover it. What the "
    "CVE is can be read with read_vulnerability_record."
)
# A rename gap is no technique to draft: the goal is new versions of Vigil's copies.
_RENAME_HINT = (
    " A likely renamed field names Vigil's own copies that still read the old "
    "field: read each with search_detections(rule_id=…) and save it under its "
    "own id reading the new field, so it lands as a new version of that rule."
)


@dataclass
class GapsRunOutcome:
    """What a start did. ``status`` is one of QUEUED, NOTHING_TO_RAISE,
    BLIND_SPOTS_ONLY, REFUSED or NOT_QUEUED; ``message`` says it in words."""

    status: str
    message: str
    proposal_ids: List[str] = field(default_factory=list)
    intake_id: Optional[int] = None
    floor: Optional[int] = None
    blind_spots: List[str] = field(default_factory=list)
    # Served KEV entries this run did not draft for, and why: not mapped by CTID, a
    # blind spot, or a technique not in Vigil's ATT&CK release.
    kev_notes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in (None, [])}


@contextmanager
def _try_lock() -> Iterator[bool]:
    """Session advisory lock for one start; yields False when another holds it."""
    engine = get_db_manager().engine
    if engine is None:
        raise RuntimeError("Database not initialized")
    with engine.connect() as conn:
        got = bool(
            conn.execute(select(func.pg_try_advisory_lock(GAPS_RUN_LOCK_KEY))).scalar()
        )
        conn.commit()
        try:
            yield got
        finally:
            if got:
                conn.execute(select(func.pg_advisory_unlock(GAPS_RUN_LOCK_KEY)))
                conn.commit()


async def start_gaps_run(person: Optional[Dict[str, str]] = None) -> GapsRunOutcome:
    """Queue a mitre_analyst run on the gaps identify_gaps lists over the last
    WINDOW_DAYS, counting only evidence no earlier run raised, at or above the
    floor and not on a technique a rule is already proposed or in shadow for
    (proposals.worked), in order; none when there are none. The order is
    evidence-backed gaps, then KEV gaps, then intel gaps, and the run takes five.
    With OpenCTI configured, the techniques its newest intrusion sets and
    reports name are checked here too, in code, and each one with no proven rule
    is a gap raised once. So are the techniques CTID ties to each KEV entry the
    Day 1 Report serves on a host: each with no working rule is a KEV gap, and an
    entry's exploitation technique counts only when a rule names its CVE. A likely
    field rename (one candidate) Vigil's own copies read the old name of is a
    rename gap, raised once while open, outside the five: the run redrafts them.

    The run opens no Case: each raised gap a rule can answer is a detection
    proposal holding the gap and its evidence ids, the run carries their ids in
    its trigger_context, and the rules it saves are attached to them. A blind
    spot is a missing data source no rule answers, shown on the Detections page:
    it is never handed to the run, and is reported as new the day it is raised (it
    is remembered as raised while it stays open), so a start that raises only blind
    spots, or nothing, queues nothing. What was raised is remembered
    only once the run has queued, or found nothing to queue.

    ``person`` is ``started_by`` and ``principal`` of whoever started it (the
    orchestrator's ``_person``); with one the row is ``trigger_type`` "manual", so
    the daily clock doesn't count it. None is the daily tick.
    """
    if gap_run.gaps_run_off():
        return GapsRunOutcome(REFUSED, WORKFLOW_OFF)
    with _try_lock() as got:
        if not got:
            return GapsRunOutcome(
                REFUSED, "Another detection gaps run is being started right now."
            )
        # Inside the lock, so two starts can't both find none.
        unfinished = proposals.unfinished_gap_run()
        if unfinished is not None:
            intake_id, investigation_id = unfinished
            which = (
                f"investigation {investigation_id}"
                if investigation_id
                else "still queued"
            )
            return GapsRunOutcome(
                REFUSED,
                f"A detection gaps run is unfinished (intake row {intake_id}, "
                f"{which}); start another once it ends.",
                intake_id=intake_id,
            )
        return await _raise_and_queue(person)


async def _raise_and_queue(person: Optional[Dict[str, str]]) -> GapsRunOutcome:
    from core.storage.intake_queue import insert_intake_trigger

    started = datetime.now(timezone.utc)
    window_start = started - timedelta(days=gap_run.WINDOW_DAYS)
    before = gap_run.read_raised()
    intel = await gap_run.recent_intel()
    # Off the loop: the report reads the ledger and Findings synchronously.
    served = await asyncio.to_thread(gap_run.served_kev)
    mapped = {e.cve: m for e in served if (m := kev_ctid.mapped(e.cve))}
    report = await asyncio.to_thread(
        asyncio.run,
        get_security_detection_tools().identify_gaps(
            since_days=gap_run.WINDOW_DAYS,
            since=window_start,
            techniques=sorted(
                intel.keys()
                | {t for m in mapped.values() for t in m.exploitation + m.other}
            )
            or None,
        ),
    )
    alerts = await asyncio.to_thread(gap_run.alert_ids, window_start)
    # Off the loop: rename gaps read the rules behind them.
    gaps = await asyncio.to_thread(gap_run.gaps_in, report, alerts, before, intel)
    # Each CVE asked once, and only those with an exploitation technique to judge.
    named = await asyncio.to_thread(
        catalog.covered_cves, [c for c, m in mapped.items() if m.exploitation]
    )
    kev_found, kev_notes = gap_run.kev_gaps(
        served, report, named, await asyncio.to_thread(catalog.siem_rules_by_technique)
    )
    if off := await asyncio.to_thread(kev_hosts.follow_off):
        # served_kev is empty while it is off; the run says why.
        kev_notes = [f"no KEV gap raised: {off}"]
    worked_techniques, worked_cves = await asyncio.to_thread(proposals.worked)
    raised, held = gap_run.to_raise(
        gaps + kev_found,
        before,
        worked_techniques,
        window_start=window_start,
        covered_cves=worked_cves,
    )
    after = gap_run.after_run(before, started, window_start, gaps, raised, held)
    to_draft = gap_run.rule_gaps(raised)
    blind = [g.line() for g in raised if g.kind == gap_run.BLIND]
    if not to_draft:
        gap_run.write_raised(after)
        if blind:
            return GapsRunOutcome(
                BLIND_SPOTS_ONLY,
                "Only new blind spots, which no rule answers; nothing queued.",
                floor=gap_run.GAP_FLOOR,
                blind_spots=blind,
                kev_notes=kev_notes,
            )
        return GapsRunOutcome(
            NOTHING_TO_RAISE,
            f"No new gaps a rule can answer at or above {gap_run.GAP_FLOOR}; "
            "nothing queued.",
            floor=gap_run.GAP_FLOOR,
            kev_notes=kev_notes,
        )

    hypothesis = (
        _HYPOTHESIS
        + (_KEV_HINT if any(g.kind == gap_run.KEV for g in to_draft) else "")
        + (_RENAME_HINT if any(g.kind == gap_run.RENAME for g in to_draft) else "")
        + " New gaps, in order: "
        + "; ".join(g.line() for g in to_draft)
    )
    # Each gap a rule can answer, with its evidence, as a proposal the run's saves
    # attach to. A record that fails costs the record, not the run.
    try:
        proposal_ids = proposals.for_gaps(to_draft)
    except Exception:  # noqa: BLE001
        logger.exception("Detection gaps run: the gaps were not recorded")
        proposal_ids = []
    queued = None
    try:
        queued = insert_intake_trigger(
            kind="schedule",
            priority="low",
            payload={
                "workflow_id": DETECTION_GAPS_WORKFLOW,
                "trigger_type": "manual" if person else "scheduled",
                "finding_ids": [],
                "hypothesis": hypothesis,
                # The run's record is the run and its proposals, not a Case.
                "no_case": True,
                # Read off the run's trigger_context when it saves a rule; kept even
                # when empty, so the run counts as unfinished while it works.
                "gap_proposal_ids": proposal_ids,
                **(person or {}),
            },
        )
    finally:
        if queued is None and proposal_ids:
            try:
                proposals.withdraw_gaps(
                    proposal_ids,
                    "The gaps run was not queued; it raises this again.",
                )
            except Exception:  # noqa: BLE001 -- never hides why it was not queued
                logger.exception("Detection gaps run: drafts not withdrawn")
    if queued is None:
        # Nothing was queued: remember nothing, so the next run raises it again.
        return GapsRunOutcome(NOT_QUEUED, "The gaps run's intake row was not queued.")
    gap_run.write_raised(after)
    return GapsRunOutcome(
        QUEUED,
        hypothesis,
        proposal_ids=proposal_ids,
        intake_id=queued,
        floor=gap_run.GAP_FLOOR,
        blind_spots=blind,
        kev_notes=kev_notes,
    )
