"""What the daily detection gaps run raises: the gaps in identify_gaps' report over a
rolling window, counting only evidence no earlier run raised, at or above a floor,
not on a technique a rule is already proposed or in shadow for, ranked by count.
Plain code over the report; the agent the run queues reads the full report again
itself.

The run remembers what it raised, not when it last ran: each missed run and each
alert it raised (or held back because a rule for its technique is already being
worked), by id, each blind spot, and each likely field rename handed over. A window
re-read each day catches what a time marker would skip for good: evidence committed
after a run started, an alert labelled after it was stored, and sightings that reach
the floor only over several days."""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

from core.agents.enablement import disabled_agent_ids
from core.detections.gaps import TECHNIQUE_ID, read_alert_labels
from core.storage.connection import get_db_manager
from core.storage.models import SystemConfig
from core.threat_intel.mitre_lookup import ATTACK_ID
from core.workflows.enablement import is_enabled
from core.workflows.routing import DETECTION_GAPS_WORKFLOW

logger = logging.getLogger(__name__)

RAISED_KEY = "detection_gaps.raised"
# The agent behind the gaps run's workflow: its own switch is the toggle the console shows.
_GAPS_AGENT = DETECTION_GAPS_WORKFLOW.removeprefix("agent-run-")


def gaps_run_off() -> bool:
    """The gaps run is switched off: its workflow, or its agent."""
    return (
        not is_enabled(DETECTION_GAPS_WORKFLOW) or _GAPS_AGENT in disabled_agent_ids()
    )


# Defaults, not settings yet.
# How far back each run reads alerts and Verdicts.
WINDOW_DAYS = 30
# A missed-runs or paper-only gap is raised once it has this many runs or alerts in
# the window that no run raised yet; one analyst-confirmed new run is enough by
# itself, as identify_gaps lists a group with 2+ runs or 1+ confirmed. A blind spot
# is a standing state, not a count of sightings: it is raised once whatever it
# starves, and ranked by that.
GAP_FLOOR = 2
# Rule gaps (all but blind spots) one run is handed, in order: about five tool calls
# each in the analyst's 24-turn run. The rest wait for a later batch, unraised.
MAX_RULE_GAPS = 5

# Recent threat intel read each run: the newest-updated intrusion sets and
# reports in OpenCTI, and the ATT&CK techniques each uses or holds.
INTEL_ENTITIES = (("intrusion_set", 10), ("report", 10))
# Each entity's attack patterns read, at most (relationships and contained objects).
INTEL_RELATED = 500
# Seconds the run waits for OpenCTI: to connect, then for all its reads.
INTEL_TIMEOUT = 30

MISSED, PAPER, INTEL, KEV, BLIND = "missed", "paper", "intel", "kev", "blind"
# A likely field rename (one candidate) Vigil's own copies read the old name of.
RENAME = "rename"
_LABEL = {
    MISSED: "runs no rule caught",
    PAPER: "covered on paper only",
    INTEL: "named in recent threat intel, no proven rule",
    KEV: "known exploited",
    BLIND: "blind spot (data source)",
}
_UNIT = {MISSED: ("run", "runs"), PAPER: ("alert", "alerts")}
_KIND_ORDER = {MISSED: 0, PAPER: 1, INTEL: 2, KEV: 2, BLIND: 3}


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
    # KEV gaps raised, each with when: "T1190|CVE-2024-1234" for an exploitation
    # technique (one per CVE), the bare technique for any other.
    kev: Mapping[str, str] = field(default_factory=dict)
    # Rename pairs raised and still open ("source|old|new"), each with when.
    renames: Mapping[str, str] = field(default_factory=dict)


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
    # A KEV gap: its CVE, whether its technique is that CVE's exploitation technique,
    # and its place among the KEV gaps. The place is worked out here and never recorded.
    cve: str = ""
    exploitation: bool = False
    rank: Tuple[Any, ...] = ()
    # A rename gap: (old field, new field) and the overlay copies to redraft.
    renamed: Tuple[str, str] = ("", "")
    copies: Tuple[int, ...] = ()
    # A missed gap's (run key, what found it: "loglm" or the run kind) per new run.
    found_by: Tuple[Tuple[str, str], ...] = ()

    def line(self) -> str:
        if self.kind == RENAME:
            old, new = self.renamed
            ids = ", ".join(str(i) for i in self.copies)
            return (
                f"{self.subject} likely renamed field {old} → {new} "
                f"(Vigil's copies reading {old}: rule_id {ids})"
            )
        if self.kind == KEV:
            # The catalogs that listed it when raised; none stored reads as CISA's.
            names = ", ".join(self.sources) or "CISA KEV"
            return f"{self.subject} known exploited ({names}): {self.cve}"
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
        dict(value.get("kev") or {}),
        dict(value.get("renames") or {}),
    )


def write_raised(raised: Raised) -> None:
    """Store what was raised. Run state, not configuration: no config audit row."""
    value = {
        "runs": dict(raised.runs),
        "alerts": dict(raised.alerts),
        "blind_spots": sorted(raised.blind_spots),
        "intel": dict(raised.intel),
        "kev": dict(raised.kev),
        "renames": dict(raised.renames),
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


@dataclass(frozen=True)
class Served:
    """A KEV entry on at least one served host. ``hosts`` only orders; it is never
    recorded or shown."""

    cve: str
    ransomware: bool
    hosts: int
    # The catalogs listing it, stored with its gap as ``Gap.sources``.
    catalogs: Tuple[str, ...] = ()


def served_kev() -> List[Served]:
    """The KEV entries the Day 1 Report's KEV section serves on a host (current copy,
    complete read within 7 days: ``kev_hosts.ranked_pairs``), in KEV gap order:
    a catalog's ransomware flag Known first, then distinct hosts served, then CVE id."""
    from core import kev
    from core.reporting import kev_hosts
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        pairs = kev_hosts.ranked_pairs(session)
        by_id = {v["cveID"]: v for v in kev.effective(session)["vulnerabilities"]}
    hosts: Dict[str, Set[str]] = {}
    for pair in pairs:
        hosts.setdefault(pair["cve"], set()).add(pair["host"])
    return sorted(
        (
            Served(
                c,
                by_id[c]["knownRansomwareCampaignUse"] == "Known",
                len(h),
                tuple(x["name"] for x in by_id[c]["catalogs"]),
            )
            for c, h in hosts.items()
            if c in by_id  # a catalog removed between the two reads
        ),
        key=lambda e: (not e.ransomware, -e.hosts, e.cve),
    )


class KevJudge:
    """How one KEV technique stands, from ``identify_gaps``' report over the served
    techniques: the gaps run and the Day 1 Report's per-entry list both ask it, so the
    list cannot disagree with the run. ``covered`` is the CVEs a rule names
    (``catalog.covered_cves``); ``siem_rules`` is ``catalog.siem_rules_by_technique``.
    """

    def __init__(
        self,
        report: Dict[str, Any],
        covered: Set[str],
        siem_rules: Mapping[str, Set[int]],
    ) -> None:
        checked = report.get("techniques_checked") or {}
        self.valid = {row["technique"] for row in checked.get("rows") or ()}
        self.unknown = {
            u["technique"]: u["reason"] for u in checked.get("unknown") or ()
        }
        self.open = set(checked.get("gaps") or ())
        self.starved = {
            rule["rule_id"]: spot["data_source"]
            for spot in report.get("blind_spots") or ()
            for rule in spot.get("rules") or ()
        }
        self.covered = covered
        self.siem_rules = siem_rules

    def verdict(self, technique: str, exploitation: bool, cve: str) -> Tuple[str, str]:
        """(``unknown``, why) when no ATT&CK release has it, ``skip`` for an id that
        is not one, ``covered``, (``blind``, its data sources) or ``gap``."""
        if technique in self.unknown:
            return "unknown", self.unknown[technique]
        if technique not in self.valid:
            return "skip", ""
        if exploitation and cve in self.covered:
            return "covered", ""
        if not exploitation and technique not in self.open:
            return "covered", ""
        rules = self.siem_rules.get(technique) or set()
        if rules and rules <= self.starved.keys():
            return "blind", ", ".join(sorted({self.starved[r] for r in rules}))
        return "gap", ""


def kev_techniques(found: Any) -> List[Tuple[str, bool]]:
    """A mapped entry's (technique, is its exploitation technique), exploitation first."""
    techniques = [(t, True) for t in found.exploitation] + [
        (t, False) for t in found.other
    ]
    return sorted(techniques, key=lambda x: (not x[1], x[0]))


def kev_gaps(
    served: Iterable[Served],
    report: Dict[str, Any],
    covered: Set[str],
    siem_rules: Mapping[str, Set[int]],
) -> Tuple[List[Gap], List[str]]:
    """(a KEV gap for each uncovered technique CTID ties to a served entry; what was
    not drafted and why, as words). ``report`` is identify_gaps' over the served
    techniques: a plain technique is a gap when its ``techniques_checked`` calls it
    one, an exploitation technique when no rule names its CVE (``covered``), whatever
    other rules declare it. A technique in no ATT&CK release is reported, not drafted;
    one every SIEM rule of which fails Sees on a data source is a blind spot and takes
    no place; an entry CTID doesn't map is not drafted (a proven hunt leads there)."""
    from core import kev_ctid

    judge = KevJudge(report, covered, siem_rules)
    gaps: List[Gap] = []
    unmapped: List[str] = []
    notes: List[str] = []
    for place, entry in enumerate(served):
        found = kev_ctid.mapped(entry.cve)
        if found is None:
            unmapped.append(entry.cve)
            continue
        for technique, exploitation in kev_techniques(found):
            kind, detail = judge.verdict(technique, exploitation, entry.cve)
            if kind == "unknown":
                notes.append(
                    f"{entry.cve} {technique}: technique not in Vigil's ATT&CK "
                    f"release ({detail})"
                )
            elif kind == "blind":
                notes.append(
                    f"{entry.cve} {technique}: not drafted: blind spot {detail}"
                )
            elif kind == "gap":
                key = raised_key(technique, entry.cve) if exploitation else technique
                gaps.append(
                    Gap(
                        KEV,
                        technique,
                        0,
                        evidence=(key,),
                        sources=entry.catalogs,
                        cve=entry.cve,
                        exploitation=exploitation,
                        rank=(place, not exploitation, technique),
                    )
                )
    if unmapped:
        notes.append(
            f"{len(unmapped)} served entries {kev_ctid.unmapped_text()}: "
            + ", ".join(unmapped)
        )
    for note in notes:
        logger.info("KEV gaps: %s", note)
    return gaps, notes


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
        found_by = tuple(
            (k, r.get("found_by") or r["investigation_kind"])
            for k, r in ((_run_key(r), r) for r in group["runs"])
            if not is_raised(raised.runs, t, k)
        )
        new = [k for k, _ in found_by]
        confirmed = [
            k
            for k in (_run_key(r) for r in group.get("confirmed_runs") or ())
            if not is_raised(raised.runs, t, k)
        ]
        gaps.append(
            Gap(
                MISSED,
                group["technique"],
                len(new),
                len(confirmed),
                tuple(new),
                found_by=found_by,
            )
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
    # One gap per source name: blind_spots splits a name two SIEMs share.
    blind: Dict[str, int] = {}
    for spot in report["blind_spots"]:
        name = spot["data_source"]
        blind[name] = blind.get(name, 0) + len(spot.get("rules") or ())
    gaps += [Gap(BLIND, name, rules) for name, rules in blind.items()]
    return gaps + rename_gaps(report["blind_spots"])


def rename_key(source: str, old: str, new: str) -> str:
    return f"{source}|{old}|{new}"


def rename_gaps(spots: Iterable[Mapping[str, Any]]) -> List[Gap]:
    """A rename gap per likely rename (one candidate) on a blind spot's ``renames``
    that Vigil's own copies read: the overlay copies among its rules, and those a
    SIEM rule among them runs in place of. None without a copy to redraft; a pair
    two SIEMs share under one source name is one gap."""
    from core.detections.inventory.readers import OVERLAY_SOURCE

    pairs: Dict[str, Tuple[str, str, str, Set[int]]] = {}
    for spot in spots:
        for item in spot.get("renames") or ():
            if len(item.get("to") or ()) != 1:
                continue  # none or several candidates: shown, never claimed
            ids = [r["rule_id"] for r in item.get("rules") or ()]
            if not ids:
                continue
            source, old, new = spot["data_source"], item["field"], item["to"][0]
            pair = pairs.setdefault(
                rename_key(source, old, new), (source, old, new, set())
            )
            pair[3].update(_vigil_copies(ids, OVERLAY_SOURCE))
    return [
        Gap(
            RENAME,
            source,
            len(ids),
            evidence=(key,),
            renamed=(old, new),
            copies=tuple(sorted(ids)),
        )
        for key, (source, old, new, ids) in sorted(pairs.items())
        if ids
    ]


def _vigil_copies(rule_ids: List[int], overlay: str) -> Set[int]:
    """Of these rules, the overlay copies, plus each active overlay copy a SIEM rule
    among them was handed off from (``rollout.handed_off``): linked to it, or to the
    repo rule carrying its key (a Splunk one also by name)."""
    from sqlalchemy import or_, select

    from core.detections.inventory import rollout
    from core.detections.inventory.catalog import REPO_PREFIX
    from core.storage.models import DetectionRule

    with get_db_manager().session_scope() as session:
        rules = session.scalars(
            select(DetectionRule).where(DetectionRule.id.in_(rule_ids))
        ).all()
        own = {r.id for r in rules if r.source == overlay}
        origin_ids = {
            r.origin_rule_id
            for r in rules
            if r.source != overlay and r.link_kind in rollout.HANDOFF_LINKS
        }
        origins = session.scalars(
            select(DetectionRule).where(DetectionRule.id.in_(origin_ids - {None}))
        ).all()
        candidates = {
            o.id for o in origins if o.source == overlay and o.status == "active"
        }
        for o in origins:
            if not o.source.startswith(REPO_PREFIX):
                continue
            same = DetectionRule.native_key == o.native_key
            if o.language == "splunk":
                same = or_(same, DetectionRule.name == o.name)
            candidates |= set(
                session.scalars(
                    select(DetectionRule.id).where(
                        DetectionRule.source == overlay,
                        DetectionRule.status == "active",
                        DetectionRule.language == o.language,
                        same,
                    )
                ).all()
            )
    return own | rollout.handed_off(sorted(candidates - own))


def to_raise(
    gaps: Iterable[Gap],
    raised: Raised,
    covered: Set[str],
    floor: int = GAP_FLOOR,
    window_start: Optional[datetime] = None,
    covered_cves: Set[str] = frozenset(),
) -> Tuple[List[Gap], List[Gap]]:
    """(the gaps to raise, in order; the technique gaps held back). Every blind spot
    and rename gap not raised yet, and at most MAX_RULE_GAPS rule gaps: the rest are in neither list, so nothing of
    theirs is stamped and a later batch raises them.

    The rule gaps go in classes: evidence-backed (count, then kind, then technique),
    then KEV (``Gap.rank``), then intel (as evidence-backed). A technique raised in
    more than one class is one gap in the highest, except a KEV exploitation
    technique, which is per CVE and stands beside any other gap on its technique.
    The run takes the first MAX_RULE_GAPS; when a KEV gap is raised and none is among
    them, the last place goes to the first KEV gap.

    ``covered`` is the techniques a rule is already proposed or in shadow for
    (proposals.worked), ``covered_cves`` the CVEs it is for: a gap on one is held
    back, its evidence kept (a KEV exploitation gap is held by its CVE alone).
    A technique is raised at or above the floor of new evidence (or one new
    confirmed run); a blind spot when no run raised it while it stayed open."""
    # An intel or KEV gap raised before the window is raised again while it stays.
    since = window_start.isoformat() if window_start else ""

    def recent(stamps: Mapping[str, str], key: str) -> bool:
        return key in stamps and stamps[key] >= since

    blind, evidence, kev, intel, held, renames = [], [], [], [], [], []
    for gap in gaps:
        if gap.kind == BLIND:
            if gap.subject not in raised.blind_spots:
                blind.append(gap)
        elif gap.kind == RENAME:
            # No technique: outside MAX_RULE_GAPS and the covered hold; once while open.
            if gap.evidence[0] not in raised.renames:
                renames.append(gap)
        elif gap.kind == INTEL and recent(raised.intel, gap.subject):
            continue  # raised within the window
        elif gap.kind == KEV and recent(raised.kev, gap.evidence[0]):
            continue
        elif (
            gap.cve in covered_cves
            if gap.kind == KEV and gap.exploitation
            else gap.subject.upper() in covered
        ):
            if gap.evidence:
                held.append(gap)
        elif gap.kind == KEV:
            kev.append(gap)
        elif gap.kind == INTEL:
            intel.append(gap)
        elif gap.count >= floor or gap.confirmed:
            evidence.append(gap)
    by_count = lambda g: (-g.count, _KIND_ORDER[g.kind], g.subject)  # noqa: E731
    evidence.sort(key=by_count)
    # One gap per technique in its highest class; a shared KEV technique goes to the
    # highest-ranked entry.
    seen = {g.subject for g in evidence}
    kev.sort(key=lambda g: g.rank)
    ranked = []
    for gap in kev:
        if not gap.exploitation:
            if gap.subject in seen:
                continue
            seen.add(gap.subject)
        ranked.append(gap)
    seen |= {g.subject for g in ranked if not g.exploitation}
    intel = sorted((g for g in intel if g.subject not in seen), key=by_count)
    rules = evidence + ranked + intel
    taken = rules[:MAX_RULE_GAPS]
    if ranked and not any(g.kind == KEV for g in taken):
        taken = rules[: MAX_RULE_GAPS - 1] + [ranked[0]]
    blind.sort(key=by_count)
    return taken + renames + blind, held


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
    can't hold it again); a blind spot or rename pair stays while it is still open."""
    at = started.isoformat()
    start = window_start.isoformat()
    runs = {k: v for k, v in raised.runs.items() if v >= start}
    alerts = {k: v for k, v in raised.alerts.items() if v >= start}
    intel = {k: v for k, v in raised.intel.items() if v >= start}
    kev = {k: v for k, v in raised.kev.items() if v >= start}
    for gap in list(to) + list(held):
        if gap.kind == INTEL:
            intel.update({e: at for e in gap.evidence})
        elif gap.kind == KEV:
            kev.update({e: at for e in gap.evidence})
        elif gap.kind in (MISSED, PAPER):
            bucket = runs if gap.kind == MISSED else alerts
            bucket.update({raised_key(gap.subject, e): at for e in gap.evidence})
    still_open = {g.subject for g in gaps if g.kind == BLIND}
    blind = (
        raised.blind_spots | {g.subject for g in to if g.kind == BLIND}
    ) & still_open
    open_pairs = {g.evidence[0] for g in gaps if g.kind == RENAME}
    renames = {k: v for k, v in raised.renames.items() if k in open_pairs}
    renames.update({g.evidence[0]: at for g in to if g.kind == RENAME})
    return Raised(runs, alerts, frozenset(blind), intel, kev, renames)


def rule_gaps(raised: Iterable[Gap]) -> List[Gap]:
    """The raised gaps the run is handed, in order: all but blind spots (rename gaps
    too: the run redrafts Vigil's copies). A blind spot
    is a missing data source no rule answers; the Detections page shows it."""
    return [g for g in raised if g.kind != BLIND]
