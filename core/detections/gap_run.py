"""What the daily detection gaps run raises: the gaps in identify_gaps' report over a
rolling window, counting only evidence no earlier run raised, at or above a floor,
not on a technique a rule is already proposed or in shadow for, ranked by count.
Plain code over the report; the agent the run queues reads the full report again
itself.

The run remembers what it raised, not when it last ran: each missed run and each
alert it raised (or held back because a rule for its technique is already being
worked), by id, and each blind spot. A window re-read each day catches what a time
marker would skip for good: evidence committed after a run started, an alert
labelled after it was stored, and sightings that reach the floor only over several
days."""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

from core.detections.gaps import TECHNIQUE_ID, read_alert_labels
from core.storage.connection import get_db_manager
from core.storage.models import SystemConfig
from core.threat_intel.mitre_lookup import ATTACK_ID

logger = logging.getLogger(__name__)

RAISED_KEY = "detection_gaps.raised"
# Defaults, not settings yet.
# How far back each run reads alerts and Verdicts.
WINDOW_DAYS = 30
# A missed-runs or paper-only gap is raised once it has this many runs or alerts in
# the window that no run raised yet; one analyst-confirmed new run is enough by
# itself, as identify_gaps lists a group with 2+ runs or 1+ confirmed. A blind spot
# is a standing state, not a count of sightings: it is raised once whatever it
# starves, and ranked by that.
GAP_FLOOR = 2
# Rule gaps (all but blind spots) one run is handed, biggest first: about five tool
# calls each in the analyst's 24-turn run. The rest wait for a later batch, unraised.
MAX_RULE_GAPS = 5

# Recent threat intel read each run: the newest-updated intrusion sets and
# reports in OpenCTI, and the ATT&CK techniques each uses or holds.
INTEL_ENTITIES = (("intrusion_set", 10), ("report", 10))
# Each entity's attack patterns read, at most (relationships and contained objects).
INTEL_RELATED = 500
# Seconds the run waits for OpenCTI: to connect, then for all its reads.
INTEL_TIMEOUT = 30

MISSED, PAPER, INTEL, BLIND = "missed", "paper", "intel", "blind"
_LABEL = {
    MISSED: "runs no rule caught",
    PAPER: "covered on paper only",
    INTEL: "named in recent threat intel, no proven rule",
    BLIND: "blind spot (data source)",
}
_UNIT = {MISSED: ("run", "runs"), PAPER: ("alert", "alerts")}
_KIND_ORDER = {MISSED: 0, PAPER: 1, INTEL: 2, BLIND: 3}


@dataclass(frozen=True)
class Raised:
    """What earlier runs raised: run keys ("kind:id") and alert ids, each per
    technique ("T1016|kind:id"; see ``raised_key``) with when, and the blind spots
    raised and still open."""

    runs: Mapping[str, str] = field(default_factory=dict)
    alerts: Mapping[str, str] = field(default_factory=dict)
    blind_spots: FrozenSet[str] = frozenset()
    # Intel technique gaps raised, each with when.
    intel: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Gap:
    kind: str
    # The technique, or the data source of a blind spot.
    subject: str
    # New missed runs, new alerts on a paper-only technique, or rules a blind spot starves.
    count: int
    confirmed: int = 0
    # The run keys or alert ids counted, recorded once the gap is raised.
    evidence: Tuple[str, ...] = ()
    # The intrusion sets and reports that name an intel gap's technique.
    sources: Tuple[str, ...] = ()

    def line(self) -> str:
        if self.kind == BLIND:
            n = f"{self.count} rule{'' if self.count == 1 else 's'} starved"
        elif self.kind == INTEL:
            n = "named by " + ", ".join(self.sources)
        else:
            one, many = _UNIT[self.kind]
            n = f"{self.count} new {one if self.count == 1 else many}"
        confirmed = f", {self.confirmed} confirmed" if self.confirmed else ""
        return f"{self.subject} {_LABEL[self.kind]} ({n}{confirmed})"


def read_raised() -> Raised:
    with get_db_manager().session_scope() as session:
        row = session.get(SystemConfig, RAISED_KEY)
        value = dict(row.value) if row else {}
    return Raised(
        dict(value.get("runs") or {}),
        dict(value.get("alerts") or {}),
        frozenset(value.get("blind_spots") or ()),
        dict(value.get("intel") or {}),
    )


def write_raised(raised: Raised) -> None:
    """Store what was raised. Run state, not configuration: no config audit row."""
    value = {
        "runs": dict(raised.runs),
        "alerts": dict(raised.alerts),
        "blind_spots": sorted(raised.blind_spots),
        "intel": dict(raised.intel),
    }
    with get_db_manager().session_scope() as session:
        row = session.get(SystemConfig, RAISED_KEY)
        if row is None:
            session.add(
                SystemConfig(
                    key=RAISED_KEY,
                    value=value,
                    description="What the daily detection gaps run has raised",
                    config_type="detections",
                    updated_by="system",
                )
            )
        else:
            row.value = value
            row.updated_by = "system"


def alert_ids(since: datetime) -> Dict[str, List[str]]:
    """Each technique's alerts stored since ``since``, by finding id, labelled as
    identify_gaps reads them (whenever the label was written)."""
    out: Dict[str, List[str]] = {}
    for finding_id, labels in read_alert_labels("", since).by_alert.items():
        for technique in {
            label.strip().upper()
            for label in labels
            if TECHNIQUE_ID.match(label.strip())
        }:
            out.setdefault(technique, []).append(finding_id)
    return out


async def intel_techniques(service: Any) -> Dict[str, List[str]]:
    """Each ATT&CK technique the newest intrusion sets and reports in OpenCTI use
    or hold, with the names of those that do. Fixed reads in a fixed order, so the
    same OpenCTI content gives the same techniques every run."""
    named: Dict[str, Set[str]] = {}
    read = []
    for entity_type, newest in INTEL_ENTITIES:
        found = await service.search_entities("", entity_type, limit=newest)
        entities = list(found.get("entities") or ())
        read.append(f"{len(entities)} {entity_type}")
        for entity in entities:
            name = entity.get("name") or entity["id"]
            used = await service.techniques_of(entity["id"], limit=INTEL_RELATED)
            if used["total"] > used["read"]:
                logger.warning(
                    "Threat intel: %s names %d attack patterns; the gaps run read %d",
                    name,
                    used["total"],
                    used["read"],
                )
            for technique in used["techniques"]:
                technique = technique.strip().upper()
                # OpenCTI intel stays ATT&CK-only (#5556).
                if ATTACK_ID.match(technique):
                    named.setdefault(technique, set()).add(name)
    logger.info(
        "Threat intel: read the newest %s; %d techniques named",
        " and ".join(read),
        len(named),
    )
    return {t: sorted(names) for t, names in sorted(named.items())}


async def recent_intel() -> Dict[str, List[str]]:
    """``intel_techniques`` from the configured OpenCTI; empty when OpenCTI is off,
    unconfigured or not answering, and the run goes on without intel.

    Connecting through the process's MCP client is the configured check (enabled,
    set up, credentials), and it binds OpenCTI's tools to the agent run the gaps
    queue, which still uses them to draft rules."""
    import asyncio

    from core.integrations.mcp.client import process_mcp_client
    from core.integrations.opencti.client import OpenCTIError, configured_service

    client = process_mcp_client()
    try:
        # Bounded: a wedged server must not hold up every other scheduled task.
        on = client is not None and await asyncio.wait_for(
            client.connect_to_server("opencti"), timeout=INTEL_TIMEOUT
        )
    except asyncio.TimeoutError:
        logger.warning("OpenCTI did not answer; the gaps run skips threat intel")
        on = False
    service = configured_service(timeout=INTEL_TIMEOUT)[0] if on else None
    if service is None:
        return {}
    try:
        return await asyncio.wait_for(intel_techniques(service), timeout=INTEL_TIMEOUT)
    except (asyncio.TimeoutError, OpenCTIError) as exc:
        logger.warning("The gaps run skips threat intel: %s", str(exc) or "timed out")
        return {}
    finally:
        await service.close()


def _run_key(run: Mapping[str, Any]) -> str:
    return f"{run['investigation_kind']}:{run['investigation_id']}"


def raised_key(technique: str, key: str) -> str:
    """A run key or alert id as stamped for one technique: evidence shared with a
    technique a run deferred stays new for it."""
    return f"{technique.strip().upper()}|{key}"


def is_raised(stamps: Mapping[str, str], technique: str, key: str) -> bool:
    # A bare key is a stamp from before per-technique keys; it ages out of the window.
    return raised_key(technique, key) in stamps or key in stamps


def gaps_in(
    report: Dict[str, Any],
    alerts: Mapping[str, List[str]],
    raised: Raised,
    intel: Optional[Mapping[str, List[str]]] = None,
) -> List[Gap]:
    """Every gap the report lists, counting only evidence no run raised yet, and
    each technique recent intel names that ``techniques_checked`` calls a gap."""
    gaps = []
    for group in report["runs_rules_missed"]["groups"]:
        t = group["technique"]
        new = [
            k
            for k in (_run_key(r) for r in group["runs"])
            if not is_raised(raised.runs, t, k)
        ]
        confirmed = [
            k
            for k in (_run_key(r) for r in group.get("confirmed_runs") or ())
            if not is_raised(raised.runs, t, k)
        ]
        gaps.append(
            Gap(MISSED, group["technique"], len(new), len(confirmed), tuple(new))
        )
    for technique in report["covered_on_paper_only"]:
        new = tuple(
            sorted(
                f
                for f in alerts.get(technique.upper(), ())
                if not is_raised(raised.alerts, technique, f)
            )
        )
        gaps.append(Gap(PAPER, technique, len(new), 0, new))
    checked = report.get("techniques_checked") or {}
    for technique in checked.get("gaps") or ():
        sources = tuple((intel or {}).get(technique) or ())
        if sources:
            gaps.append(Gap(INTEL, technique, len(sources), 0, (technique,), sources))
    gaps += [
        Gap(BLIND, spot["data_source"], len(spot.get("rules") or ()))
        for spot in report["blind_spots"]
    ]
    return gaps


def to_raise(
    gaps: Iterable[Gap],
    raised: Raised,
    covered: Set[str],
    floor: int = GAP_FLOOR,
    window_start: Optional[datetime] = None,
) -> Tuple[List[Gap], List[Gap]]:
    """(the gaps to raise, biggest first; the technique gaps held back). Every blind
    spot, and at most MAX_RULE_GAPS rule gaps: the rest are in neither list, so
    nothing of theirs is stamped and a later batch raises them.
    ``covered`` is the techniques a rule is already proposed or in shadow for
    (proposals.worked_techniques): a gap on one is held back, its evidence kept.
    A technique is raised at or above the floor of new evidence (or one new
    confirmed run); a blind spot when no run raised it while it stayed open."""
    # An intel gap raised before the window is raised again while intel names it.
    since = window_start.isoformat() if window_start else ""
    to, held = [], []
    for gap in gaps:
        if gap.kind == BLIND:
            if gap.subject not in raised.blind_spots:
                to.append(gap)
        elif gap.kind == INTEL and raised.intel.get(gap.subject, "") >= since:
            continue  # raised within the window
        elif gap.subject.upper() in covered:
            if gap.evidence:
                held.append(gap)
        elif gap.kind == INTEL or gap.count >= floor or gap.confirmed:
            to.append(gap)
    to.sort(key=lambda g: (-g.count, _KIND_ORDER[g.kind], g.subject))
    rules = [g for g in to if g.kind != BLIND][MAX_RULE_GAPS:]
    return [g for g in to if g not in rules], held


def after_run(
    raised: Raised,
    started: datetime,
    window_start: datetime,
    gaps: Iterable[Gap],
    to: Iterable[Gap],
    held: Iterable[Gap],
) -> Raised:
    """What is remembered once the run succeeds: the evidence it raised, and what it
    held back (a rule for that technique is already being worked), at ``started``;
    what was raised before the window drops out (its evidence is older, so the window
    can't hold it again); a blind spot stays while it is still open."""
    at = started.isoformat()
    start = window_start.isoformat()
    runs = {k: v for k, v in raised.runs.items() if v >= start}
    alerts = {k: v for k, v in raised.alerts.items() if v >= start}
    intel = {k: v for k, v in raised.intel.items() if v >= start}
    for gap in list(to) + list(held):
        if gap.kind == INTEL:
            intel.update({e: at for e in gap.evidence})
        elif gap.kind in (MISSED, PAPER):
            bucket = runs if gap.kind == MISSED else alerts
            bucket.update({raised_key(gap.subject, e): at for e in gap.evidence})
    still_open = {g.subject for g in gaps if g.kind == BLIND}
    blind = (
        raised.blind_spots | {g.subject for g in to if g.kind == BLIND}
    ) & still_open
    return Raised(runs, alerts, frozenset(blind), intel)


def rule_gaps(raised: Iterable[Gap]) -> List[Gap]:
    """The raised gaps the run is handed, in order: all but blind spots. A blind spot
    is a missing data source no rule answers; the Detections page shows it."""
    return [g for g in raised if g.kind != BLIND]
