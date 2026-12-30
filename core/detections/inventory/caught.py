"""Caught: whether a rule version alerted on a real attack step.

The evidence is Vigil's own: compose runs scored as ``learning_episodes`` scores
them (each emulated step's cited findings, judged by
``reconstruction.coverage_report``'s step rule), and proven hunt and Case
Verdicts over the last LOOKBACK_DAYS, each one step reconstructed as
``gaps.missed_runs_report`` does (a cut-off Findings read gives no credit).
LogLM and probe citations are not a rule alerting and are skipped.

Each cited finding resolves to the version that fired it through
``catalog.resolve_findings``, which picks the version first seen at or before
the alert, so a version is never credited on alerts from before it existed.
It passes only when its rule declares the step's technique, at parent level
(T1059.001 ~ T1059): correlation is host, IP or user plus time, so without it
any noisy rule on the host would pass. A pass records ``technique`` and ``at``,
and from an emulation also ``hostname`` and ``run_id`` (``engagement_id`` for a
step of an engagement, #5398).

A catch newer than a version's stored result renews it: a pass gets the newer
``at``, ``technique`` and reason (a catch as old or older writes nothing, so a
re-read catch adds no change row). A Verdict renewing an emulation's pass keeps
its ``hostname`` and drops its ``run_id``. ``stale()`` reads a pass older than
``rollout_limits.caught_max_days`` as stale; nothing is written as it ages.

Emulation runs finished in the last RUNS_WINDOW are read on every sync, so a
catch is recorded within the hour. At most once per HOLD_SECONDS per process
the read looks back LOOKBACK_DAYS instead, with proven Verdicts over the same
days, so repeat catches renew; misses and shadow searches still come from
RUNS_WINDOW alone. An emulated step that missed (the runner exited 0, past
``reconstruction.LAG``, and no rule-origin Finding cites it) writes ``fail`` on a
version whose stored pass came from an emulation of the same technique (parent
level) on the same host (an engagement step naming no host: its ``subject``,
#5592), and is newer than that pass. The change row keeps the
earlier pass, so the pass -> fail shows as a flag; a later catch writes pass
again. A version with no result is untested.

A rule in shadow has no Findings to cite, so each scored emulated step (not
unknown, with a host and a window) on a technique an active overlay copy in
shadow declares (parent level) searches that copy once in its SIEM, as rollout
runs it (``rollout._query`` / ``_splunk_query`` / ``_wazuh_query``), over the
step's window padded by ``siem_replay.CLAIM_PAD``, spending one search of that
SIEM's hourly budget under ``caught:<rule id>``. As the runner does, the copy's
active exceptions drop the docs they match (an EQL sequence hit by its top-level
doc) before a hit is credited. A hit left on the step's host inside that window
(``siem_replay.Claim.holds``) is a pass on the copy's latest version, which
``rollout.shown_to_fire`` counts; a search whose hits were all excepted is a
miss. A spent budget, missing config or failed search writes nothing: the step
is tried again on a later sync while its run is in RUNS_WINDOW; a search that answered is not repeated for that step. This
path never writes fail, and skips a copy already passing. Its pass carries
``shadow``: while the copy is still in shadow, a later step no live rule caught
does not fail it (that miss is about live rules, not this copy).
An engagement step with only a subject is never shadow-searched: the report
counts those under ``no_host``.

Beside the result, with no change rows, each judged rule's latest version keeps
facts the reads need without a SIEM search (``facts``), each with the date
counting began (``counted_since``), written on its first evaluation:
``caught_miss``, the newest scored step (whatever its verdict) on a technique
the rule declares exactly that it missed, from the steps the sweep read (a
version first seen after the step is not blamed); for a rule that makes
Findings, no citation on the step resolves to the version; for a shadow copy,
its own search answered no hit on the host. And on the daily pass,
``overlaps``: the other rules of its SIEM (not its own copies) cited on every
step it was cited on, when those are at least OVERLAP_MIN_STEPS steps from
OVERLAP_MIN_RUNS runs; the list is replaced each day.

Each sync also marks the findings a finished compose run's caught steps explain
(``emulated.mark_episodes``, #6773). The mark changes nothing Caught credits.

And, with no change rows, each rule in view of a compose run's labelled
variations (``tools._count_variations``, #6788) keeps ``resilience`` on its
latest version: from its newest run read, the technique it caught the lowest
share of (caught, total, unknown, not_separable, missed labels, run id, host,
``at``). It is written again each sync while the run is read; Caught's pass or
fail never reads it.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from sqlalchemy import or_, select, tuple_

from core.detections import exceptions, gaps
from core.detections.inventory import catalog, readers, sees
from core.detections.reconstruction import _LOG_LM
from core.ingestion.sample_alerts import PRACTICE_SOURCES
from core.storage.connection import get_db_manager
from core.storage.models import DetectionRule, DetectionRuleVersion, Finding
from core.threat_intel.mitre_lookup import technique_parent

# The sources Caught credits or fails: a provider inventory (Sentinel) is not one.
# A runtime rule, overlay or library, is judged by its language.
_JUDGED = (
    DetectionRule.source.in_(catalog.RESOLVES)
    | (DetectionRule.source == readers.OVERLAY_SOURCE)
    | catalog.RUNTIME_RULES
)

logger = logging.getLogger(__name__)

CHECK = "caught"
LOOKBACK_DAYS = 30
HOLD_SECONDS = 24 * 3600.0
# Sources that cannot prove a rule caught: LogLM and practice data.
_SKIPPED = (_LOG_LM, *PRACTICE_SOURCES)

RUNS_WINDOW = timedelta(days=1)

# Facts kept beside Caught's result, with no change rows: a version's newest
# missed step, and the rules cited on every step it was cited on.
MISS_CHECK = "caught_miss"
OVERLAP_CHECK = "overlaps"
OVERLAP_MIN_STEPS = 3
OVERLAP_MIN_RUNS = 3  # an engagement counts as a run

# When this process last read Verdicts (time.monotonic()).
_last_swept: Optional[float] = None
# (rule id, version, run id, step start) a shadow search answered, with the run's
# time: the step is past LAG, so the answer stands and is not searched again.
_answered: Dict[Tuple[int, int, str, datetime], datetime] = {}


@dataclass
class Evidence:
    """One attack step: when, its techniques, what names it, the findings cited on it."""

    at: datetime
    techniques: Set[str]
    label: str
    finding_ids: List[str]
    hostname: Optional[str] = None
    run_id: Optional[str] = None
    engagement: bool = False  # run_id is an engagement's id (#5398)


@dataclass
class Miss:
    """An emulated step no rule caught: the run, its technique and host."""

    at: datetime
    technique: str
    hostname: str
    run_id: str
    engagement: bool = False


@dataclass
class Step:
    """A scored emulated step with a host and a window: what a shadow copy is searched over."""

    at: datetime
    technique: str
    hostname: str
    run_id: str
    start: datetime
    end: datetime
    engagement: bool = False


@dataclass
class Scored:
    """Any scored emulated step, whatever its verdict: what misses and overlaps read."""

    at: datetime
    technique: str
    run_id: str
    engagement: bool
    hostname: Optional[str]
    subject: Optional[str]
    finding_ids: List[str]


@dataclass
class CaughtReport:
    source: str = "caught"
    runs: int = 0
    verdicts: int = 0
    findings: int = 0
    missed: int = 0
    written: int = 0
    failed: int = 0
    # Shadow copies searched over an emulated step's window, and those credited.
    searched: int = 0
    shadow: int = 0
    # Scored engagement steps naming only a subject (#5592): the shadow search
    # queries a SIEM by host, so none is run for them.
    no_host: int = 0
    # Versions whose newest miss / overlaps were written (no change rows).
    misses: int = 0
    overlaps: int = 0
    # Verdicts were not read this sync (HOLD_SECONDS); emulation runs always are.
    held: bool = False
    # Findings an emulated step explains, marked this sync (#6773).
    marked: int = 0
    # Versions whose variation result was written (no change rows, #6788).
    resilience: int = 0
    # Defender's WMI blocks without an alert (#6452): runs, hosts read, stopped.
    event_blocks: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


# A technique's own parent (AML.T0051.000 -> AML.T0051); response/step_confidence imports it.
_parent = technique_parent


def _cited(steps: Iterable[Any]) -> List[str]:
    return [
        str(c["finding_id"])
        for step in steps
        if isinstance(step, dict)
        for c in step.get("citations") or []
        if isinstance(c, dict)
        and c.get("finding_id")
        and c.get("data_source") not in _SKIPPED
    ]


def _utc(value: Any) -> datetime:
    when = catalog._when(value)
    return when or datetime.min.replace(tzinfo=timezone.utc)


def resolve_cited(
    session: Any, finding_ids: Iterable[str]
) -> Dict[str, Dict[str, Any]]:
    """Each finding id's ``catalog.resolve_findings`` row (resolved or not)."""
    ids = set(finding_ids)
    if not ids:
        return {}
    findings = {
        fid: {
            "data_source": source,
            "timestamp": ts,
            "entity_context": {
                "source_evidence": found,
                "detection_rule": named,
                catalog.SENSOR_RULE: sensor,
            },
        }
        for fid, source, ts, found, named, sensor in session.execute(
            select(
                Finding.finding_id,
                Finding.data_source,
                Finding.timestamp,
                Finding.entity_context["source_evidence"],
                Finding.entity_context["detection_rule"],
                Finding.entity_context[catalog.SENSOR_RULE],
            ).where(Finding.finding_id.in_(ids))
        )
    }
    return catalog.resolve_findings(session, findings, full=False)


def _named(run_id: str, engagement: bool, host: Optional[str]) -> str:
    """What an emulated step's text names: its compose run or its engagement."""
    on = f" on {host}" if host else ""
    if engagement:
        return f"engagement {run_id} (red team engagement{on})"
    return f"emulation {run_id} (compose run{on})"


def _id_of(item: Any) -> Dict[str, str]:
    return {("engagement_id" if item.engagement else "run_id"): item.run_id}


def _from_runs(
    start: datetime,
    end: datetime,
    read: Optional[List[Dict[str, Any]]] = None,
    scored: Optional[List[Scored]] = None,
) -> Tuple[List[Evidence], List[Miss], List[Step], List[datetime]]:
    """Each caught and each missed step of each finished compose run, by host
    (an engagement step with none, by its subject), each scored step with a host
    and window (whatever its verdict), and when each scored step with only a
    subject ran: those are not shadow-searched. ``read`` collects the episodes,
    ``scored`` every scored step with its citations."""
    from core.memory.learning_episodes import emulation_episodes

    caught, missed, steps, unsearched = [], [], [], []
    episodes = asyncio.run(emulation_episodes(start, end))
    if read is not None:
        read.extend(episodes)
    for episode in episodes:
        concluded = _utc(episode.get("concluded_at"))
        run_id = episode["investigation_id"]
        engaged = bool(episode.get("engagement_id"))
        for row in episode["payload"].get("techniques") or []:
            for step in row.get("steps") or []:
                host = step.get("hostname")
                # Where the step ran: its host, else the identity it targeted
                # or the workload it ran in (#7676).
                workload = step.get("workload")
                subject = step.get("subject") or (
                    f"workload:{workload}" if workload else None
                )
                place = host or subject
                verdict = step.get("verdict")
                began, ended = (
                    catalog._when(step.get(k)) for k in ("started_at", "ended_at")
                )
                # An engagement may run for weeks: each step is dated by its own end.
                at = (ended or concluded) if engaged else concluded
                if verdict != "unknown" and scored is not None:
                    scored.append(
                        Scored(
                            at,
                            row["technique_id"],
                            run_id,
                            engaged,
                            host,
                            None if host else subject,
                            _cited([step]),
                        )
                    )
                if verdict != "unknown" and host and began and ended:
                    steps.append(
                        Step(
                            at, row["technique_id"], host, run_id, began, ended, engaged
                        )
                    )
                elif verdict != "unknown" and place and began and ended:
                    unsearched.append(at)
                if verdict in ("rule", "both"):
                    caught.append(
                        Evidence(
                            at,
                            {row["technique_id"]},
                            _named(run_id, engaged, place),
                            _cited([step]),
                            place,
                            run_id,
                            engaged,
                        )
                    )
                elif verdict in ("missed", "loglm") and place:
                    missed.append(Miss(at, row["technique_id"], place, run_id, engaged))
    return caught, missed, steps, unsearched


def _from_verdicts(since_days: int) -> List[Evidence]:
    """Each proven Verdict as one step, as ``missed_runs_report`` reconstructs it."""
    out = []
    for v in gaps.read_ledger(since_days):
        if v["outcome"] != "proven" or not v["techniques"]:
            continue
        why, record = gaps.reconstruct_verdict(v, gaps.read_window_findings)
        if why:
            continue
        kind = "Case" if v["investigation_kind"] == "case" else "hunt"
        out.append(
            Evidence(
                _utc(v["concluded_at"]),
                set(v["techniques"]),
                f"{kind} {v['investigation_id']} (proven, {v['trust']})",
                _cited([record]),
            )
        )
    return out


def stale(stored: Any, max_days: int, now: Optional[datetime] = None) -> bool:
    """Whether a stored Caught result is a pass older than ``max_days``
    (``rollout_limits.caught_max_days``). A pass with no readable ``at`` is not."""
    if not isinstance(stored, Mapping) or stored.get("result") != "pass":
        return False
    at = catalog._when(stored.get("at"))
    if at is None:
        return False
    return (now or datetime.now(timezone.utc)) - at > timedelta(days=max_days)


def _day(at: datetime) -> str:
    return f", {at:%Y-%m-%d}" if at.year > 1 else ""


def declared_versions(
    session: Any, keys: Set[Tuple[int, int]]
) -> Dict[Tuple[int, int], Tuple[str, Set[str], Any]]:
    """Each (rule id, version) of a judged source: its source, its rule's
    techniques at parent level and its stored Caught result."""
    if not keys:
        return {}
    return {
        (rid, ver): (source, {_parent(t) for t in techniques or []}, caught)
        for rid, ver, source, techniques, caught in session.execute(
            select(
                DetectionRuleVersion.rule_id,
                DetectionRuleVersion.version,
                DetectionRule.source,
                DetectionRule.techniques,
                DetectionRuleVersion.checks[CHECK],
            )
            .join(DetectionRule, DetectionRule.id == DetectionRuleVersion.rule_id)
            .where(
                tuple_(DetectionRuleVersion.rule_id, DetectionRuleVersion.version).in_(
                    keys
                ),
                _JUDGED,
            )
        )
    }


def judge(
    session: Any, evidence: List[Evidence], misses: Iterable[Miss] = ()
) -> Dict[Tuple[int, int], Tuple[str, Dict[str, Any]]]:
    """Per (rule id, version) a new Caught result: its rule's source and the result.

    The newest evidence names a version. A pass is written on a version whose
    stored result (pass or fail) is older than the catch, so a newer catch renews
    a pass; a fail on a
    rule's latest version whose stored pass is an emulation of a missed step's
    technique on its host, older than the miss, when no version of that rule
    caught a step at or after the miss.
    """
    resolved = {
        fid: (r["rule_id"], r["version"])
        for fid, r in resolve_cited(
            session, {fid for e in evidence for fid in e.finding_ids}
        ).items()
        if r["resolved"]
    }
    versions = declared_versions(session, set(resolved.values()))
    out: Dict[Tuple[int, int], Tuple[str, Dict[str, Any]]] = {}
    # The newest catch per version, whether or not it is written.
    newest: Dict[Tuple[int, int], datetime] = {}
    # The newest catch by any version of each rule: a flag is per rule.
    caught_rule: Dict[int, datetime] = {}
    for e in sorted(evidence, key=lambda e: e.at, reverse=True):
        for fid in e.finding_ids:
            key = resolved.get(fid)
            if key is None or key in newest or key not in versions:
                continue
            source, declared, stored = versions[key]
            technique = next(
                (t for t in sorted(e.techniques) if _parent(t) in declared), None
            )
            if technique is None:
                continue
            newest[key] = e.at
            caught_rule[key[0]] = max(caught_rule.get(key[0], e.at), e.at)
            stored = stored if isinstance(stored, dict) else {}
            if stored.get("at") and _utc(stored["at"]) >= e.at:
                continue  # a result as new or newer stands (a pass is not renewed twice)
            result = {
                "result": "pass",
                "reason": f"pass: caught in {e.label}, {technique}{_day(e.at)}",
                "technique": technique,
                "at": e.at.isoformat(),
            }
            if e.hostname:
                result["hostname"] = e.hostname
                if e.run_id:
                    result.update(_id_of(e))
            elif stored.get("result") == "pass" and stored.get("hostname"):
                # A Verdict renewing an emulation's pass keeps its host, so a later
                # miss there still fails it; the reason now names the Verdict.
                result["hostname"] = stored["hostname"]
            out[key] = (source, result)

    misses = sorted(misses, key=lambda m: m.at, reverse=True)
    if not misses:
        return out
    held = DetectionRuleVersion.checks[CHECK]
    stage = catalog.CURRENT_STAGE
    for rid, ver, source, stored in session.execute(
        select(
            DetectionRuleVersion.rule_id,
            DetectionRuleVersion.version,
            DetectionRule.source,
            held,
        )
        .join(DetectionRule, DetectionRule.id == DetectionRuleVersion.rule_id)
        .outerjoin(stage, stage.c.rule_id == DetectionRule.id)
        .where(
            _JUDGED,
            # A miss is no live rule alerting: it says nothing of a copy still in
            # shadow whose pass came from its own search.
            or_(
                held["shadow"].astext.is_(None),
                stage.c.stage.is_distinct_from("shadow"),
            ),
            # Only the version the rule runs now: a flag on an old one never clears.
            DetectionRuleVersion.version == DetectionRule.latest_version,
            held["result"].astext == "pass",
            held["hostname"].astext.isnot(None),
            held["technique"].astext.isnot(None),
        )
    ):
        key = (rid, ver)
        passed_at = _utc(stored.get("at"))
        miss = next(
            (
                m
                for m in misses
                if _parent(m.technique) == _parent(stored["technique"])
                and m.hostname.casefold() == str(stored["hostname"]).casefold()
                and m.at > passed_at
            ),
            None,
        )
        if miss is None or caught_rule.get(rid, passed_at) >= miss.at:
            continue
        out[key] = (
            source,
            {
                "result": "fail",
                "reason": (
                    f"fail: missed in {_named(miss.run_id, miss.engagement, miss.hostname)}, "
                    f"{miss.technique}{_day(miss.at)}"
                ),
                "technique": miss.technique,
                "hostname": miss.hostname,
                **_id_of(miss),
                "at": miss.at.isoformat(),
            },
        )
    return out


def _siem(
    language: str, instance: Optional[str] = None
) -> Optional[Tuple[str, int, Any, Any]]:
    """(budget integration, per hour, service, rollout's query) a copy of this
    language is searched with, or None when its SIEM is not configured."""
    from core.detections.inventory import kibana, rollout, splunk, wazuh_sees

    if language == "splunk":
        config = rollout._splunk_config(instance)
        if config is None:
            return None
        integration = instance or splunk.SOURCE
        return (
            integration,
            splunk.per_hour_of(config),
            splunk.service_of(config, integration),
            rollout._splunk_query,
        )
    if language == "elastic":
        config = rollout._elastic_config()
        query = rollout._query
    else:  # Wazuh: its archive on elastic-siem's indexer and budget
        why, config = wazuh_sees.indexer()
        config = None if why else config
        query = rollout._wazuh_query
    if config is None:
        return None
    per_hour = config.get("max_searches_per_hour")
    per_hour = sees.DEFAULT_PER_HOUR if per_hour is None else max(int(per_hour), 0)
    return rollout.INTEGRATION, per_hour, kibana.service_of(config), query


def _events(siem: str, doc: Mapping[str, Any]) -> List[Any]:
    """A hit as Events: an EQL sequence hit is each of its events."""
    from core.detections.engineering import siem_replay

    seq = (doc.get("_source") or {}).get("sequence")
    if isinstance(seq, list):
        return [siem_replay.event_of(siem, {"_source": e}) for e in seq if e]
    return [siem_replay.event_of(siem, doc)]


async def _search(
    language: str,
    siem: Tuple[str, int, Any, Any],
    pairs: List[Tuple[Any, List[Step]]],
    excepted: Mapping[int, List[Tuple[int, Dict[str, Any]]]],
    exact: Mapping[int, Set[str]],
    answered: Dict[Tuple[int, int], Optional[Step]],
) -> Tuple[int, Dict[Tuple[int, int], Dict[str, Any]]]:
    """Each copy searched over its steps' windows, newest first, until one holds a
    hit no active exception of the copy matches. ``answered`` gets each copy a
    search answered for, with its newest step that answered no hit on a technique
    the copy declares exactly (the search matches at parent level), or None."""
    from core.detections.engineering import siem_replay
    from core.integrations._base import search_budget

    integration, per_hour, service, query = siem
    searched, out = 0, {}
    try:
        for copy, steps in pairs:
            for step in steps:
                claim = siem_replay.claim_of(
                    f"emulation:{step.run_id}",
                    {"hostnames": [step.hostname]},
                    step.start,
                    step.end,
                )
                # Spent: the rest wait for a later sync. A key apart from rollout's.
                if not search_budget.spend(
                    integration, per_hour, f"caught:{copy.rule_id}"
                ):
                    return searched, out
                searched += 1
                try:
                    _, docs = await query(service, copy, claim.start, claim.end)
                except Exception as exc:  # noqa: BLE001 -- untested this tick
                    logger.warning(
                        "detection rules: Caught shadow search of %s failed: %s",
                        copy.name,
                        exc,
                    )
                    continue
                _answered[(copy.rule_id, copy.version, step.run_id, step.start)] = (
                    step.at
                )
                # As rollout._except: an excepted doc is no hit.
                docs, _, _ = exceptions.split(docs, excepted.get(copy.rule_id, []))
                key = (copy.rule_id, copy.version)
                answered.setdefault(key, None)
                if not any(claim.holds(e) for d in docs for e in _events(language, d)):
                    if answered[key] is None and step.technique in exact.get(
                        copy.rule_id, set()
                    ):
                        answered[key] = step  # newest first: the newest miss
                    continue
                out[(copy.rule_id, copy.version)] = {
                    "result": "pass",
                    "reason": (
                        f"pass: caught in shadow in {_named(step.run_id, step.engagement, step.hostname)}, "
                        f"{step.technique}{_day(step.at)}"
                    ),
                    "technique": step.technique,
                    "hostname": step.hostname,
                    **_id_of(step),
                    "at": step.at.isoformat(),
                    "shadow": True,
                }
                break
    finally:
        close = getattr(service, "close", None)
        if close is not None and asyncio.iscoroutinefunction(close):
            await close()
    return searched, out


def shadow_proof(
    steps: List[Step],
    taken: Set[Tuple[int, int]],
    report: CaughtReport,
    answered: Optional[Dict[Tuple[int, int], Optional[Step]]] = None,
) -> Dict[Tuple[int, int], Dict[str, Any]]:
    """A pass per shadow overlay copy whose search over a matching emulated step's
    window returned an event on that step's host. ``taken`` (versions judge()
    already wrote) are not searched. ``answered`` collects each copy a search
    answered for, with its newest miss (see _search)."""
    from core.detections.inventory import rollout, wazuh_shadow

    if not steps or rollout._stopped():  # Stop halts Vigil's own searches
        return {}
    copies = [
        c
        for c in rollout._copies()
        if c.stage == "shadow"
        # A Defender or Sentinel copy has no Caught search; a runtime copy's
        # sensor runs it, never Vigil.
        and c.language not in (rollout.KQL, *rollout.RUNTIME)
        and (c.checks.get(CHECK) or {}).get("result") != "pass"
        and (c.rule_id, c.version) not in taken
        and (
            not rollout.runnable(c.rule)
            if c.language == "elastic"
            else (
                str(c.rule.get("search") or "").strip()
                if c.language == "splunk"
                else not wazuh_shadow.translate(c.toml).why
            )
        )
    ]
    if not copies:
        return {}
    skip = rollout.handed_off([c.rule_id for c in copies])
    with get_db_manager().session_scope() as session:
        exact = {
            rid: set(techniques or [])
            for rid, techniques in session.execute(
                select(DetectionRule.id, DetectionRule.techniques).where(
                    DetectionRule.id.in_([c.rule_id for c in copies])
                )
            )
        }
    declared = {rid: {_parent(t) for t in ts} for rid, ts in exact.items()}
    newest = sorted(steps, key=lambda s: s.at, reverse=True)
    oldest = min(s.at for s in steps)
    for k in [k for k, at in _answered.items() if at < oldest]:
        del _answered[k]  # its run has left RUNS_WINDOW
    by_target: Dict[Tuple[str, Optional[str]], List[Tuple[Any, List[Step]]]] = {}
    for c in copies:
        if c.rule_id in skip:
            continue
        stored = c.checks.get(CHECK) or {}
        fail_at = _utc(stored.get("at")) if stored.get("at") else None
        mine = [
            s
            for s in newest
            if _parent(s.technique) in declared.get(c.rule_id, set())
            and (fail_at is None or s.at > fail_at)  # a newer fail stands
            and (c.rule_id, c.version, s.run_id, s.start) not in _answered
        ]
        if mine:
            instance = (
                rollout.splunk_instance(c.rule) if c.language == "splunk" else None
            )
            by_target.setdefault((c.language, instance), []).append((c, mine))
    # Read once, outside the async searches: active() opens its own session.
    excepted = exceptions.active(
        [c.rule_id for pairs in by_target.values() for c, _ in pairs]
    )
    out: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for (language, instance), pairs in by_target.items():
        try:  # one SIEM unreachable leaves the others' searches standing
            siem = _siem(language, instance)
            if siem is None:
                continue
            searched, found = asyncio.run(
                _search(
                    language,
                    siem,
                    pairs,
                    excepted,
                    exact,
                    {} if answered is None else answered,
                )
            )
        except Exception as exc:  # noqa: BLE001 -- untested this tick
            logger.warning(
                "detection rules: Caught %s shadow search failed: %s",
                instance or language,
                exc,
            )
            continue
        report.searched += searched
        out.update(found)
    return out


def _never_logged(new: Mapping[str, Any], before: Optional[tuple]) -> bool:
    return False  # a stored fact, not a result: no change rows


def _place(item: Any) -> Dict[str, str]:
    if item.hostname:
        return {"hostname": item.hostname}
    subject = getattr(item, "subject", None)
    return {"subject": subject} if subject else {}


def facts(
    scored: List[Scored],
    answered: Mapping[Tuple[int, int], Optional[Step]],
    since: datetime,
    overlaps: bool,
    report: CaughtReport,
) -> None:
    """Store each judged rule's newest missed step and, with ``overlaps`` (the
    daily pass), the rules of its SIEM cited on every step it was cited on.

    ``since`` is when the steps read start; each fact keeps the date counting
    began (``counted_since``) from its first write. A citation miss is only on
    a rule that makes Findings (a SIEM rule, a live overlay copy not handed
    off), on its latest version, first seen at or before the step, declaring
    the step's exact technique, and not the version a citation resolves to. A
    shadow copy's misses are only its own searches' (``answered``)."""
    from core.detections.inventory import rollout

    now = datetime.now(timezone.utc)
    stage = catalog.CURRENT_STAGE
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.latest_version,
                DetectionRule.source,
                DetectionRule.language,
                DetectionRule.techniques,
                stage.c.stage,
                DetectionRuleVersion.first_seen,
                DetectionRuleVersion.checks[MISS_CHECK],
                DetectionRuleVersion.checks[OVERLAP_CHECK],
                stage.c.at,
            )
            .join(
                DetectionRuleVersion,
                (DetectionRuleVersion.rule_id == DetectionRule.id)
                & (DetectionRuleVersion.version == DetectionRule.latest_version),
            )
            .outerjoin(stage, stage.c.rule_id == DetectionRule.id)
            .where(
                DetectionRule.status == "active",
                DetectionRule.source.in_(catalog.RESOLVES)
                # A library runtime rule runs in its sensor, as a SIEM rule in its SIEM.
                | (
                    catalog.RUNTIME_RULES
                    & (DetectionRule.source != readers.OVERLAY_SOURCE)
                )
                | (
                    (DetectionRule.source == readers.OVERLAY_SOURCE)
                    & stage.c.stage.in_(("live", "shadow"))
                ),
            )
        ).all()
        overlay = [r.id for r in rows if r.source == readers.OVERLAY_SOURCE]
        handed = rollout.handed_off(overlay)
        rules = {r.id: r for r in rows if r.id not in handed}
        cited = {
            fid: (r["rule_id"], r["version"])
            for fid, r in resolve_cited(
                session, {f for s in scored for f in s.finding_ids}
            ).items()
            if r["resolved"]
        }
        family = (
            catalog._rule_of_copy(session, set(rules)) if overlaps and rules else {}
        )
    by_step = [{cited[f] for f in s.finding_ids if f in cited} for s in scored]
    newest = sorted(range(len(scored)), key=lambda i: scored[i].at, reverse=True)

    misses: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for rid, r in rules.items():
        key = (rid, r.latest_version)
        if r.stage == "shadow" and key not in answered:
            continue  # no search answered: not counted yet
        stored = dict(r[7] or {})
        stored.pop("checked_at", None)
        first_seen = catalog._when(r.first_seen) or now
        # A shadow copy is searched over RUNS_WINDOW's steps alone.
        start = now - RUNS_WINDOW if r.stage == "shadow" else since
        new = {
            **stored,
            "counted_since": stored.get("counted_since")
            or max(first_seen, start).isoformat(),
        }
        # No miss before counting began, nor, for an overlay copy, before it
        # entered its stage: a live copy cited nothing while it was in shadow.
        floor = max(first_seen, _utc(new["counted_since"]))
        if r.source == readers.OVERLAY_SOURCE:
            floor = max(floor, catalog._when(r[9]) or floor)
        if r.stage == "shadow":
            miss: Any = answered[key]
        else:
            miss = next(
                (
                    scored[i]
                    for i in newest
                    if scored[i].technique in (r.techniques or [])
                    and floor <= scored[i].at
                    and key not in by_step[i]
                ),
                None,
            )
        if (
            miss is not None
            and miss.at >= floor
            and (not stored.get("at") or _utc(stored["at"]) < miss.at)
        ):
            for k in ("run_id", "engagement_id", "hostname", "subject"):
                new.pop(k, None)
            new.update(
                at=miss.at.isoformat(),
                technique=miss.technique,
                **_id_of(miss),
                **_place(miss),
            )
        misses[key] = new
    report.misses = sees.write_check(MISS_CHECK, misses, _never_logged)
    if not overlaps:
        return

    # Each rule's scored steps: cited by any of its versions, on a technique it
    # declares (parent level, as Caught credits).
    parents = {
        rid: {_parent(t) for t in r.techniques or []} for rid, r in rules.items()
    }
    on: Dict[int, Set[int]] = {}
    for i, keys in enumerate(by_step):
        for rid, _ in keys:
            if rid in rules and _parent(scored[i].technique) in parents[rid]:
                on.setdefault(rid, set()).add(i)

    def siem(r: Any) -> Tuple[str, str]:
        return (r.source, r.language if r.source == readers.OVERLAY_SOURCE else "")

    found: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for rid, r in rules.items():
        if r.stage == "shadow":
            continue  # a shadow copy cites nothing
        stored = r[8] or {}
        mine = on.get(rid, set())
        runs = {(scored[i].engagement, scored[i].run_id) for i in mine}
        pairs = []
        if len(mine) >= OVERLAP_MIN_STEPS and len(runs) >= OVERLAP_MIN_RUNS:
            pairs = [
                {"rule_id": other, "steps": len(mine), "runs": len(runs)}
                for other, theirs in sorted(on.items())
                if other != rid
                and family.get(other) != family.get(rid)
                and siem(rules[other]) == siem(r)
                and mine <= theirs
            ]
        first_seen = catalog._when(r.first_seen) or now
        found[(rid, r.latest_version)] = {
            "counted_since": stored.get("counted_since")
            or max(first_seen, since).isoformat(),
            "rules": pairs,
            "at": now.isoformat(),
        }
    report.overlaps = sees.write_check(OVERLAP_CHECK, found, _never_logged)


def resilience(episodes: List[Dict[str, Any]]) -> int:
    """Store each rule's variation result from its newest compose run read
    (``checks["resilience"]`` on its latest version, no change rows): the run
    report's own count (``tools._name_rules``), the technique with the lowest
    caught/total when the rule is in view for several. A result older than the
    one stored is not written."""
    import copy

    from core.detections.tools import _name_rules

    best: Dict[int, Tuple[Tuple[Any, ...], Dict[str, Any]]] = {}
    for episode in episodes:
        payload = episode.get("payload") or {}
        rows = payload.get("techniques") or []
        # Variations are read on a compose run's stored emulator answers only.
        if episode.get("engagement_id") or not any(
            s.get("variation") for t in rows for s in t.get("steps") or []
        ):
            continue
        payload = copy.deepcopy(payload)
        _name_rules(payload, variations=True)
        at = _utc(episode.get("concluded_at"))
        for row in payload.get("techniques") or []:
            hosts = sorted(
                {
                    s["hostname"]
                    for s in row["steps"]
                    if s.get("variation") and s.get("hostname")
                }
            )
            for counts in row.get("by_rule") or []:
                total = counts.get("total")
                # Newest run first, then the lowest share caught; no ratio last.
                rank = (at, -(counts["caught"] / total) if total else -2.0)
                rid = counts["rule_id"]
                if rid in best and best[rid][0] >= rank:
                    continue
                best[rid] = (
                    rank,
                    {
                        "technique": row["technique_id"],
                        "caught": counts.get("caught"),
                        "total": total,
                        "unknown": counts["unknown"],
                        "not_separable": counts["not_separable"],
                        "missed": counts["missed"],
                        "run_id": episode["investigation_id"],
                        "hostname": ", ".join(hosts) or None,
                        "at": at.isoformat(),
                    },
                )
    if not best:
        return 0
    with get_db_manager().session_scope() as session:
        latest = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.latest_version,
                DetectionRuleVersion.checks[catalog.RESILIENCE_CHECK]["at"].astext,
            )
            .outerjoin(DetectionRuleVersion, catalog._latest_join())
            .where(DetectionRule.id.in_(list(best)))
        ).all()
    results = {
        (rid, version): best[rid][1]
        for rid, version, stored_at in latest
        if not stored_at or _utc(stored_at) <= best[rid][0][0]
    }
    return sees.write_check(catalog.RESILIENCE_CHECK, results, _never_logged)


def sweep() -> CaughtReport:
    """Credit each rule version cited on a matching attack step, and fail one an
    emulation shows no longer catches. Verdicts are read at most once per hold.
    A shadow copy is searched once per matching emulated step, from its SIEM's
    budget, and credited when a hit is on the step's host in its window."""
    global _last_swept
    report = CaughtReport()
    due = _last_swept is None or time.monotonic() - _last_swept >= HOLD_SECONDS
    report.held = not due
    try:
        end = datetime.now(timezone.utc)
        recent = end - RUNS_WINDOW
        # The daily read renews passes from LOOKBACK_DAYS of catches; misses and
        # shadow searches stay on RUNS_WINDOW, so an old miss fails nothing.
        episodes: List[Dict[str, Any]] = []
        scored: List[Scored] = []
        since = end - timedelta(days=LOOKBACK_DAYS) if due else recent
        runs, misses, steps, unsearched = _from_runs(since, end, episodes, scored)
        report.runs = len({e.run_id for e in runs} | {m.run_id for m in misses})
        misses = [m for m in misses if m.at >= recent]
        steps = [s for s in steps if s.at >= recent]
        report.no_host = sum(at >= recent for at in unsearched)
        verdicts = _from_verdicts(LOOKBACK_DAYS) if due else []
        report.missed = len(misses)
        report.verdicts = len(verdicts)
        evidence = runs + verdicts
        report.findings = len({fid for e in evidence for fid in e.finding_ids})
        with get_db_manager().session_scope() as session:
            caught = judge(session, evidence, misses)
        try:  # the join made again as a run ends (#6773); credit is unchanged
            from core.detections.inventory import emulated

            report.marked = emulated.mark_episodes(episodes)
        except Exception as exc:  # noqa: BLE001 -- tried again on the next pass
            logger.warning("detection rules: emulation marks not written: %s", exc)
        # judge()'s result for a version wins over a shadow search's.
        answered: Dict[Tuple[int, int], Optional[Step]] = {}
        try:
            shadow = shadow_proof(steps, set(caught), report, answered)
        except Exception as exc:  # noqa: BLE001 -- judge()'s results still write
            logger.warning("detection rules: Caught shadow proof failed: %s", exc)
            report.error = f"shadow: {type(exc).__name__}: {exc}"
            shadow = {}
        report.shadow = len(shadow)
        for key, result in shadow.items():
            caught.setdefault(key, (readers.OVERLAY_SOURCE, result))
        by_source: Dict[str, Dict[Tuple[int, int], Dict[str, Any]]] = {}
        for key, (source, result) in caught.items():
            by_source.setdefault(source, {})[key] = result
        for source, results in by_source.items():
            report.written += sees.write_check(CHECK, results, source=source)
        report.failed = sum(r["result"] == "fail" for _, r in caught.values())
        try:  # Caught's results above are written whatever happens here
            facts(scored, answered, since, due, report)
        except Exception as exc:  # noqa: BLE001 -- tried again on the next pass
            logger.warning("detection rules: Caught misses/overlaps failed: %s", exc)
            report.error = report.error or f"facts: {type(exc).__name__}: {exc}"
        try:  # Caught's results above are written whatever happens here
            report.resilience = resilience(episodes)
        except Exception as exc:  # noqa: BLE001 -- tried again on the next pass
            logger.warning("detection rules: variation results not written: %s", exc)
            report.error = report.error or f"resilience: {type(exc).__name__}: {exc}"
        try:  # Defender's PsExec/WMI rule, for compose runs' WMI steps (#6452)
            from core.detections.inventory import defender_blocks

            report.event_blocks = defender_blocks.search(
                [e for e in episodes if _utc(e.get("concluded_at")) >= recent], end
            )
        except Exception as exc:  # noqa: BLE001 -- tried again on the next pass
            logger.warning("detection rules: Defender WMI blocks not read: %s", exc)
            report.event_blocks = {"error": f"{type(exc).__name__}: {exc}"}
        if due:
            _last_swept = time.monotonic()
    except Exception as exc:  # noqa: BLE001 -- the sync's own reports stand
        logger.warning("detection rules: Caught sweep failed: %s", exc)
        report.error = f"{type(exc).__name__}: {exc}"
    logger.info("detection rules: Caught %s", report)
    return report
