"""Step confidence (#5265): one score for a step an investigation takes on its own.

A step is a dismissal (the run concluded benign or false_positive and the case is
closed, or held for a person), a blocked attempt (closed as resolved, or held),
or a containment the run proposed. The score is
worked out from stored records only: no model call and nothing per vendor.

The rule, version 7 (#7709). Eight factors, each a number from 0 to 1, unknown, or
not applicable (``value: None, applies: False``: the factor does not bear on
this step). The case's earliest finding is the one by timestamp, then stored time.

- **Precedent.** The step's kind is that of the case's earliest finding: the
  detection rule that fired it when the catalog resolves one, else its (data
  source, title). This is the grouping of
  ``_groups`` in ``core/reporting/production_tuning.py``. For a rule, the counts
  are those the Accurate sweep stored on the rule's latest version
  (``checks['accurate']``); for a title they are counted now, over every stored
  finding of that source and title that resolves to no rule, leaving out sample
  and probe data. Only people's determinations count: ``analyst`` is how many
  findings a person judged, ``false_person`` how many of those the person called
  not real. A dismissal agrees with "not real" (``false_person``), a containment
  or blocked attempt with "real" (``analyst - false_person``). The value is the 95% Wilson lower
  bound of agreeing out of ``analyst``; nobody judged gives 0.
- **Blind spots.** The agent counts the calls that the estate failed (timeout,
  unavailable, backend error) to a tool answering a required need, where no
  later call to the same tool was served. Any such call gives 0, none gives 1;
  a run that did not say is unknown.
- **Run quality.** From the terminal's ``capped``, ``citation_count`` and
  ``grounded``: 0 when the run was capped, cited nothing it holds, or its review
  was not grounded; 1 when all three were said and none flags; else unknown.
- **Rule-made steps.** When ``facts`` carries ``proposed_by: "rule"`` (a step a
  rule proposed before any run reported, such as a decoy lead's first step),
  blind spots, run quality and outside influence do not apply: their inputs are
  still stored, with the reason "a rule proposed this step before any run
  reported" (a containment keeps outside influence's own reason).
- **Proven detection.** Not applicable to a dismissal. When the earliest finding
  resolves to a rule, its latest version's Caught result (``checks['caught']``):
  a pass gives 1, a fail or none 0, and a rule whose source Caught does not judge
  0. Otherwise the newest Day 1 record with a by-layer body: the cell for each of
  the finding's techniques (parent level, as Caught matches) on the layer named by
  its data source; any ``validated`` gives 1, else 0, as does no record, row or
  cell. A finding with no technique label gives 0. Proof has an age: a pass whose
  ``at``, or a newest record whose ``recorded_at``, is more than the proof age
  (``caught_max_days`` on the rollout limits, Settings › Limits & autonomy) before
  now is stale and gives 0, by ``caught.stale``; an older record is not looked for.
  Both carry ``stale`` and ``max_days`` in the inputs. When the earliest finding
  is tied to a decoy (the ``decoy`` on this case's ``lead`` activity for that
  finding, else ``payload.lead.decoy`` on its intake row, read as the built-in
  reader), neither is read, whatever reported the decoy: the decoy's newest
  concluded test read (``decoys.tests``, open tests skipped) gives 1 when it
  passed and its ``passed_at`` is inside the proof age, else 0. The inputs are
  ``via: "decoy_test"``, the decoy's name, the test's state and ``at``,
  ``stale`` and ``max_days``.
- **Detector score.** The earliest finding's ``anomaly_score``: as-is for a
  containment or blocked attempt, 1 minus it for a dismissal. Not applicable
  when null; unknown, with the reason "outside 0..1", when outside 0..1.
- **Seen before.** Dismissals only. Findings not linked to this case, stored no
  later than its newest finding, of the same kind and sharing a host, user
  (``entity_context``) or IP with the case's findings, compared as Entity Keys.
  The newest person's determination across them (closes and noise marks)
  decides: not real gives 1, real or none 0; a case naming no entity gives 0. The
  read is bounded at SEEN_LIMIT findings and says when it hit that.
- **Rule guide.** Not applicable to a containment, or to a case none of whose
  findings carries a non-empty ``entity_context.rule_guide``. Otherwise the
  terminal's counts: ``guide_answered / guide_questions`` (answered unsaid reads
  0, the value at most 1), unknown when ``guide_questions`` is 0 or unsaid. The
  inputs are counts only (``guide_present``, ``questions``, ``answered``), never
  a question's text: the questions are model-written.
- **Outside influence.** Not applicable to a containment ("the disposition
  guard counts no sources for a containment") or a rule-made step. From the
  terminal's ``outside_influence`` counts, which the guarded reader's labels
  give per cited result: unknown, with its reason, when the run did not send
  them, no guard counted sources, the plugin's conclusion names no fields, or
  the reader was off or unsaid. A result is clean when it names a field
  (``observed + outside >= 1``) and none it rests on was subject-written or
  unreported by the reader; a capability is clean when any of its results is.
  The value is 1 when the clean capabilities reach the guard's ``min_sources``
  (1 when it has none), else 0. The inputs are counts and capability ids only.

Inputs never hold the id of another case, finding or run. Each factor is read
on its own: one that fails is unknown with ``error`` naming the cause, and the
others stand.

Which factors are in force is read from the autonomy ceiling (#5277): the
``confidence.*`` switches in INTENT.md or on Settings › Limits & autonomy. An
off factor's inputs are still worked out and stored for display; it never
enters the score.

The score is the lowest factor in force that applies. It is unknown when such a
factor is unknown, unless a known one is already 0. With no factor in force, or
none in force that applies, nothing is left to lower it: the value is 1, the
band is ``none`` ("no factors in force"), and there is no lowest factor and no
raise line. That is a person's choice to count nothing, not an unknown, so
switching factors off never lowers a score or makes a known one unknown. The
band is display only. The line on what would raise the score is built from the
lowest factor's inputs, never from text the model wrote. Each score records the
rule version, the factors in force and the applied INTENT.md revision, so it can
be worked again from the same records.
"""

from __future__ import annotations

import json
import logging
import math
from typing import Any, Dict, Optional

from sqlalchemy import Text, cast, func, or_, select

RULE_VERSION = 7
DISMISSAL = "dismissal"
CONTAINMENT = "containment"
# A real attack that failed (#5364): agrees with "real", as a containment does.
BLOCKED_ATTEMPT = "blocked_attempt"
FACTORS = (
    "precedent",
    "blind_spots",
    "run_quality",
    "proven_detection",
    "detector_score",
    "seen_before",
    "rule_guide",
    "outside_influence",
)
# Display only: nothing reads the band to decide.
BANDS = ((0.8, "high"), (0.5, "medium"), (0.0, "low"))
# The band when every factor is switched off: "no factors in force", not unknown.
NONE_IN_FORCE = "none"
# Findings seen_before reads at most, newest first.
SEEN_LIMIT = 200
# This case's entities seen_before searches on at most.
SEEN_ENTITIES = 50
NOT_APPLICABLE = {"value": None, "applies": False}
# A step a rule proposed (#6371): no run reported, so the run factors do not apply.
RULE_MADE = "a rule proposed this step before any run reported"
# outside_influence's counts per result, as the terminal sends them (#7709).
INFLUENCE_COUNTS = ("observed", "subject", "outside", "unreported")

logger = logging.getLogger(__name__)


def score(step: str, case_id: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """The step's score. ``facts`` is ``TerminalUpdate.standing()``: the run's
    three facts, its ``blind_spots`` count and ``unserved_tools``, and the rule
    guide's ``guide_questions`` and ``guide_answered`` counts, and the
    ``outside_influence`` counts, None where unsaid."""
    from core.response.ceiling import factors_in_force, read_ceiling
    from core.response.config import applied_intent

    factors = {
        "precedent": _read("precedent", precedent, step, case_id),
        "blind_spots": _read("blind_spots", blind_spots, facts),
        "run_quality": _read("run_quality", run_quality, facts),
        "proven_detection": _read("proven_detection", proven_detection, step, case_id),
        "detector_score": _read("detector_score", detector_score, step, case_id),
        "seen_before": _read("seen_before", seen_before, step, case_id),
        "rule_guide": _read("rule_guide", rule_guide, step, case_id, facts),
        "outside_influence": _read("outside_influence", outside_influence, step, facts),
    }
    if facts.get("proposed_by") == "rule":
        for name in ("blind_spots", "run_quality", "outside_influence"):
            # A containment's own not-applicable reason comes first (#7709).
            if factors[name].get("applies") is not False:
                factors[name] = {**factors[name], **NOT_APPLICABLE, "reason": RULE_MADE}
    in_force = factors_in_force(read_ceiling())
    value, lowest = combine({name: factors[name] for name in in_force})
    return {
        "step": step,
        "value": value,
        # No lowest only when nothing in force applies: see the module docstring.
        "band": band(value) if lowest else NONE_IN_FORCE,
        "lowest": lowest,
        "raise": raise_line(lowest, factors[lowest]) if lowest else None,
        "factors": factors,
        "factors_in_force": in_force,
        "rule_version": RULE_VERSION,
        "intent_revision": applied_intent().get("revision"),
    }


def _read(name: str, read: Any, *args: Any) -> Dict[str, Any]:
    """One factor's read; a failure makes that factor unknown, not the whole score."""
    try:
        return read(*args)
    except Exception as exc:  # noqa: BLE001 — the other factors stand
        logger.exception("could not read step-score factor %s", name)
        cause = (str(exc).strip().splitlines() or [""])[0][:200]
        return {"value": None, "error": cause or type(exc).__name__}


def combine(factors: Dict[str, Dict[str, Any]]) -> tuple:
    """(score, lowest factor) over the factors that apply: the minimum, unknown
    when one is and none is 0; (1, None) when none applies."""
    values = {
        name: f.get("value")
        for name, f in factors.items()
        if f.get("applies") is not False
    }
    if not values:
        return 1.0, None
    known = {name: v for name, v in values.items() if v is not None}
    unknown = [name for name, v in values.items() if v is None]
    lowest = min(known, key=known.get) if known else None
    if lowest is not None and known[lowest] == 0:
        return 0.0, lowest
    if unknown:
        return None, unknown[0]
    return known[lowest], lowest


def band(value: Optional[float]) -> str:
    if value is None:
        return "unknown"
    return next(name for floor, name in BANDS if value >= floor)


def quote(step_score: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """What an activity or the trail quotes: value, band, lowest factor and the
    factors in force, so a score with none in force reads as that."""
    if not step_score:
        return None
    return {
        k: step_score.get(k)
        for k in ("value", "band", "lowest", "factors_in_force", "rule_version")
    }


def blind_spots(facts: Dict[str, Any]) -> Dict[str, Any]:
    count = facts.get("blind_spots")
    return {
        "value": None if count is None else (0.0 if count else 1.0),
        "count": count,
        "tools": facts.get("unserved_tools") or [],
    }


def run_quality(facts: Dict[str, Any]) -> Dict[str, Any]:
    capped, count, grounded = (
        facts.get("capped"),
        facts.get("citation_count"),
        facts.get("grounded"),
    )
    flagged = [
        name
        for name, hit in (
            ("capped", capped is True),
            ("cited_nothing", count == 0),
            ("not_grounded", grounded is False),
        )
        if hit
    ]
    said = None not in (capped, count, grounded)
    value = 0.0 if flagged else (1.0 if said else None)
    return {
        "value": value,
        "capped": capped,
        "citation_count": count,
        "grounded": grounded,
        "flagged": flagged,
    }


def precedent(step: str, case_id: str) -> Dict[str, Any]:
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        first = _first(session, case_id)
    if first is None:
        read = {"kind": None, "analyst": 0, "false_person": 0}
    else:
        read = finding_precedent(first.finding_id)
    analyst, false_person = read["analyst"], read["false_person"]
    agreeing = false_person if step == DISMISSAL else analyst - false_person
    return {
        "value": _bound(agreeing, analyst),
        "kind": read["kind"],
        "analyst": analyst,
        "false_person": false_person,
        "agreeing": agreeing,
        **({"checked_at": read["checked_at"]} if "checked_at" in read else {}),
    }


def finding_precedent(finding_id: str) -> Dict[str, Any]:
    """People's precedent for a finding's kind: the kind, ``analyst``,
    ``false_person`` and ``bound``, the Wilson lower bound of "not real" (#5772)."""
    from core.storage.models import Finding
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        title = session.execute(
            select(Finding.title).where(Finding.finding_id == finding_id)
        ).scalar_one_or_none()
        kind = _finding_kind(session, finding_id, title)
        counts = _counts(session, kind) if kind else None
    analyst = int((counts or {}).get("analyst") or 0)
    false_person = int((counts or {}).get("false_person") or 0)
    return {
        "kind": kind,
        "analyst": analyst,
        "false_person": false_person,
        "bound": _bound(false_person, analyst),
        # A rule the Accurate sweep has not checked yet has no stored counts.
        **(
            {"checked_at": counts.get("checked_at")}
            if kind and kind["kind"] == "rule" and counts
            else {}
        ),
    }


def _bound(agreeing: int, analyst: int) -> float:
    from core.reporting.analytics_service import _wilson

    bounds = _wilson(agreeing, analyst)
    return bounds[0] if bounds else 0.0


def _first(session: Any, case_id: str) -> Any:
    """The case's earliest finding: id, title, data source, anomaly score."""
    from core.storage.models import Finding, case_findings

    return session.execute(
        select(
            Finding.finding_id,
            Finding.title,
            Finding.data_source,
            Finding.anomaly_score,
        )
        .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
        .where(case_findings.c.case_id == case_id)
        .order_by(
            Finding.timestamp.asc().nulls_last(),
            Finding.created_at.asc(),
            Finding.finding_id,
        )
        .limit(1)
    ).first()


def _kind(session: Any, case_id: str) -> Optional[Dict[str, Any]]:
    """The kind of the case's earliest finding, as ``_groups`` keys it."""
    first = _first(session, case_id)
    return (
        None if first is None else _finding_kind(session, first.finding_id, first.title)
    )


def _finding_kind(
    session: Any, finding_id: str, title: Optional[str]
) -> Optional[Dict[str, Any]]:
    """One finding's kind, as ``_groups`` keys it; None when it is not stored."""
    from core.detections.inventory.accurate import _findings
    from core.storage.models import Finding

    found = _findings(session, Finding.finding_id == finding_id, sources=None)
    return _kinds(session, found, {finding_id: title}).get(finding_id)


def _kinds(
    session: Any, found: Dict[str, Dict[str, Any]], titles: Dict[str, Optional[str]]
) -> Dict[str, Dict[str, Any]]:
    """Each of ``found``'s kinds (``accurate._findings`` rows), as ``_groups`` keys it."""
    from core.detections.inventory import catalog
    from core.reporting.production_tuning import _groups

    resolved = catalog.resolve_findings(session, found, full=False) if found else {}
    out = {}
    for fid, row in found.items():
        (group,) = _groups({fid: row}, {fid: titles.get(fid)}, resolved, {}).values()
        out[fid] = (
            {"kind": "rule", "rule_id": group["rule_id"], "name": group["name"]}
            if group["kind"] == "rule"
            else {"kind": "title", "source": group["source"], "title": group["title"]}
        )
    return out


def proven_detection(step: str, case_id: str) -> Dict[str, Any]:
    """Whether the earliest finding's detection is proven to catch its technique."""
    from core.detections.inventory.rollout_limits import read_limits
    from core.storage.unit_of_work import unit_of_work

    if step == DISMISSAL:
        return dict(NOT_APPLICABLE)
    max_days = read_limits().caught_max_days  # the proof age, read once
    with unit_of_work() as session:
        first = _first(session, case_id)
        if first is None:
            return {"value": 0.0, "applies": True, "via": None}
        decoy = _tied_decoy(case_id, first.finding_id)
        if decoy is not None:
            return _decoy_test(decoy, max_days)
        kind = _kind(session, case_id)
        if kind and kind["kind"] == "rule":
            return _caught(session, kind["rule_id"], max_days)
        return _by_layer(session, first.finding_id, first.data_source, max_days)


def _tied_decoy(case_id: str, finding_id: str) -> Optional[str]:
    """The decoy the finding is tied to on this case: its ``lead`` activity, else
    its intake row's ``payload.lead``. Read as the built-in reader, as
    ``decoys._last_reads`` does: decoy lead cases are restricted."""
    from core.auth.permissions import builtin_reader
    from core.storage.models import Case
    from core.storage.models import IntakeTrigger as T
    from core.storage.unit_of_work import unit_of_work

    with builtin_reader(), unit_of_work() as session:
        activities = session.scalar(
            select(Case.activities).where(Case.case_id == case_id)
        )
        for a in activities or []:
            d = a.get("details") if isinstance(a, dict) else None
            if (
                isinstance(d, dict)
                and a.get("activity_type") == "lead"
                and d.get("finding_id") == finding_id
                and d.get("decoy")
            ):
                return str(d["decoy"])
        decoy = T.payload["lead"]["decoy"].astext
        return session.scalar(
            select(decoy)
            .where(T.finding_id == finding_id, decoy.isnot(None), decoy != "")
            .order_by(T.created_at.desc())
            .limit(1)
        )


def _decoy_test(decoy: str, max_days: int) -> Dict[str, Any]:
    """The tied decoy's newest concluded test read: a pass inside the proof age
    gives 1. An open test is skipped, so scheduling one never drops a proof."""
    from core.decoys import OPEN, PASSED, _with_tests
    from core.detections.inventory.caught import stale

    test = next(
        (t for t in _with_tests().get(decoy, []) if t.get("state") != OPEN), None
    )
    state = (test or {}).get("state")
    at = (test or {}).get("passed_at") if state == PASSED else None
    is_stale = stale({"result": "pass", "at": at}, max_days) if at else False
    return {
        "value": 1.0 if state == PASSED and not is_stale else 0.0,
        "applies": True,
        "via": "decoy_test",
        "decoy": decoy,
        "state": state,
        "at": at,
        "stale": is_stale,
        "max_days": max_days,
    }


def _caught(session: Any, rule_id: Any, max_days: int) -> Dict[str, Any]:
    """The rule's latest version's Caught result: result, technique and at only."""
    from core.detections.inventory.caught import _JUDGED, CHECK, _parent, stale
    from core.storage.models import DetectionRule, DetectionRuleVersion

    row = session.execute(
        select(
            DetectionRule.source,
            DetectionRule.techniques,
            _JUDGED.label("judged"),
            DetectionRuleVersion.checks[CHECK],
        )
        .join(DetectionRule, DetectionRule.id == DetectionRuleVersion.rule_id)
        .where(
            DetectionRule.id == rule_id,
            DetectionRuleVersion.version == DetectionRule.latest_version,
        )
    ).first()
    source, techniques, judged, held = row or (None, None, False, None)
    held = held if isinstance(held, dict) else {}
    caught = (
        {k: held.get(k) for k in ("result", "technique", "at")}
        if held.get("result")
        else None
    )
    is_stale = stale(caught, max_days)
    passed = bool(judged) and (caught or {}).get("result") == "pass" and not is_stale
    return {
        "value": 1.0 if passed else 0.0,
        "applies": True,
        "via": "caught",
        "source": source,
        "judged": bool(judged),
        "techniques": sorted({_parent(t) for t in techniques or [] if t}),
        "caught": caught,
        "stale": is_stale,
        "max_days": max_days,
    }


def _techniques(session: Any, finding_id: str) -> list:
    """The finding's ATT&CK and ATLAS technique labels at parent level (tactic-name keys dropped)."""
    from core.detections.inventory.caught import _parent
    from core.storage.models import FindingMitrePrediction
    from core.threat_intel.mitre_lookup import TECHNIQUE_ID

    labels = session.execute(
        select(FindingMitrePrediction.technique_id).where(
            FindingMitrePrediction.finding_id == finding_id
        )
    ).scalars()
    return sorted({_parent(t) for t in labels if TECHNIQUE_ID.match((t or "").strip())})


def _by_layer(
    session: Any, finding_id: str, layer: str, max_days: int
) -> Dict[str, Any]:
    """The newest kept by-layer body's states for the finding's techniques on its layer."""
    from core.detections.inventory.caught import _parent, stale
    from core.reporting.day1 import COVERAGE, DAY1_TRIGGERS, _iso, _layers_body
    from core.storage.models import ReportRecord

    out: Dict[str, Any] = {
        "value": 0.0,
        "applies": True,
        "via": "by_layer",
        "layer": layer,
        "techniques": _techniques(session, finding_id),
        "record_id": None,
        "stale": False,
        "max_days": max_days,
    }
    if not out["techniques"]:
        return out
    record = (
        session.query(ReportRecord)
        .filter(
            ReportRecord.trigger.in_(DAY1_TRIGGERS),
            ReportRecord.evidence[COVERAGE.id].has_key("techniques"),
        )
        .order_by(ReportRecord.recorded_at.desc())
        .first()
    )
    body = _layers_body(record) if record is not None else None
    if body is None:
        return out
    # Per technique, each matching row's cell state on this layer (cell evidence left out).
    states: Dict[str, list] = {t: [] for t in out["techniques"]}
    for row in body["techniques"]:
        if not isinstance(row, dict) or not row.get("technique"):
            continue
        cell = (row.get("layers") or {}).get(layer)
        parent = _parent(str(row["technique"]))
        if parent in states and isinstance(cell, dict):
            states[parent].append(cell.get("state"))
    validated = any("validated" in s for s in states.values())
    recorded_at = _iso(record.recorded_at)
    # Caught's one age rule, on the record's date as if it were a pass.
    is_stale = stale({"result": "pass", "at": recorded_at}, max_days)
    out.update(
        value=1.0 if validated and not is_stale else 0.0,
        record_id=record.record_id,
        recorded_at=recorded_at,
        states=states,
        stale=is_stale,
    )
    return out


def detector_score(step: str, case_id: str) -> Dict[str, Any]:
    """The source's own score of the earliest finding; 1 minus it for a dismissal."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        first = _first(session, case_id)
    raw = first.anomaly_score if first is not None else None
    if raw is None:
        return dict(NOT_APPLICABLE)
    dismissal = step == DISMISSAL
    out = {"applies": True, "score": raw, "source": first.data_source}
    out["inverted"] = dismissal
    if not 0.0 <= raw <= 1.0:  # a source bug shows as unknown, not clamped (NaN too)
        # JSONB refuses NaN and Infinity, so a non-finite score is kept as text.
        out["score"] = raw if math.isfinite(raw) else str(raw)
        return {"value": None, **out, "reason": "outside 0..1"}
    return {"value": 1.0 - raw if dismissal else raw, **out}


def _named(context: Any, ips: Any) -> list:
    """(Entity Key, type, value) for each host, user and IP one finding names."""
    from core.cases.linked_entities import SUMMARY_KEYS, _values
    from core.memory.entity_keys import entity_key

    named = [
        (kind, v)
        for kind, keys in (
            ("host", SUMMARY_KEYS["hosts"]),
            ("user", SUMMARY_KEYS["users"]),
        )
        for key in keys
        for v in _values(context, key)
    ] + [("ip", str(ip)) for ip in ips or []]
    return [(entity_key(kind, v), kind, v) for kind, v in named if entity_key(kind, v)]


def seen_before(step: str, case_id: str) -> Dict[str, Any]:
    """Whether a person already called this kind not real on this case's entities."""
    from core.detections.inventory.accurate import _closes, _findings, determination_of
    from core.storage.models import Finding, case_findings
    from core.storage.unit_of_work import unit_of_work

    if step != DISMISSAL:
        return dict(NOT_APPLICABLE)
    out: Dict[str, Any] = {
        "value": 0.0,
        "applies": True,
        "entity": None,
        "judged": False,
    }
    with unit_of_work() as session:
        kind = _kind(session, case_id)
        own = select(case_findings.c.finding_id).where(
            case_findings.c.case_id == case_id
        )
        mine = session.execute(
            select(Finding.entity_context, Finding.ip_addresses).where(
                Finding.finding_id.in_(own)
            )
        ).all()
        newest = session.execute(
            select(func.max(Finding.created_at)).where(Finding.finding_id.in_(own))
        ).scalar()
        entities: Dict[str, Dict[str, str]] = {}
        for context, ips in mine:
            for key, etype, value in _named(context, ips):
                if len(entities) < SEEN_ENTITIES:
                    entities.setdefault(key, {"type": etype, "value": value})
        if kind is None or not entities:
            return out
        out["entity"] = next(iter(entities.values()))

        def like(value: str) -> str:
            quoted = json.dumps(value, ensure_ascii=False)
            return "%" + "".join("\\" + c if c in "%_\\" else c for c in quoted) + "%"

        text = cast(Finding.entity_context, Text)
        found_by = [
            text.ilike(like(e["value"]), escape="\\")
            for e in entities.values()
            if e["type"] != "ip"
        ]
        ips = [e["value"] for e in entities.values() if e["type"] == "ip"]
        if ips:
            found_by.append(Finding.ip_addresses.overlap(ips))
        # By entity first, newest first and bounded; the kind is checked after.
        rows = session.execute(
            select(
                Finding.finding_id,
                Finding.title,
                Finding.entity_context,
                Finding.ip_addresses,
            )
            .where(
                or_(*found_by),
                Finding.finding_id.notin_(own),
                Finding.created_at <= newest,
            )
            .order_by(Finding.created_at.desc(), Finding.finding_id)
            .limit(SEEN_LIMIT)
        ).all()
        out["bounded"] = len(rows) >= SEEN_LIMIT
        shared = {
            fid: next(k for k, _, _ in _named(ctx, fips) if k in entities)
            for fid, _, ctx, fips in rows
            if any(k in entities for k, _, _ in _named(ctx, fips))
        }
        if not shared:
            return out
        titles = {fid: title for fid, title, _, _ in rows if fid in shared}
        found = _findings(session, Finding.finding_id.in_(list(shared)), sources=None)
        kinds = _kinds(session, found, titles)
        same = [fid for fid in found if kinds.get(fid) == kind]
        closes = (
            _closes(session, Finding.finding_id.in_(same), sources=None) if same else {}
        )
    judged = [
        (won, shared[fid])
        for fid in same
        for won in [determination_of(closes.get(fid, []), *found[fid]["noise"])]
        if won is not None and won.analyst
    ]
    if not judged:
        return out
    won, key = max(judged, key=lambda j: j[0].at)
    out.update(
        value=0.0 if won.real else 1.0,
        entity=entities[key],
        judged=True,
        real=won.real,
        at=won.at.isoformat(),
    )
    return out


def rule_guide(step: str, case_id: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """How many of the rule guide's questions the run answered with a held result."""
    from core.storage.models import Finding, case_findings
    from core.storage.unit_of_work import unit_of_work

    questions, answered = facts.get("guide_questions"), facts.get("guide_answered")
    with unit_of_work() as session:
        contexts = session.execute(
            select(Finding.entity_context)
            .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
            .where(case_findings.c.case_id == case_id)
        ).scalars()
        present = any(
            isinstance(c, dict)
            and isinstance(c.get("rule_guide"), dict)
            and c["rule_guide"]
            for c in contexts
        )
    # Counts only, stored whether the factor applies or not.
    out = {"guide_present": present, "questions": questions, "answered": answered}
    if step == CONTAINMENT or not present:
        return {**NOT_APPLICABLE, **out}
    if not questions:  # 0 or unsaid: unknown
        return {"value": None, "applies": True, **out}
    return {"value": min((answered or 0) / questions, 1.0), "applies": True, **out}


def outside_influence(step: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """Whether the results a dismissal rests on name only fields the sensor or an
    outsider wrote, never the subject, as many capabilities as the guard needs.
    Unknown unless the terminal says ``guarded`` is true: a malformed or unsaid
    ``guarded`` never scores (#7718)."""
    raw = facts.get("outside_influence")
    sent = isinstance(raw, dict)
    oi = raw if sent else {}
    min_sources = oi.get("min_sources")
    needed = (
        min_sources
        if isinstance(min_sources, int)
        and not isinstance(min_sources, bool)
        and min_sources > 0
        else 1
    )
    capabilities: Dict[str, Dict[str, Any]] = {}
    for r in oi.get("results") or []:
        cap = capabilities.setdefault(
            r["capability"], {**dict.fromkeys(INFLUENCE_COUNTS, 0), "clean": False}
        )
        for k in INFLUENCE_COUNTS:
            cap[k] += r[k]
        # Decided per result, never from the sums.
        if r["observed"] + r["outside"] >= 1 and r["subject"] + r["unreported"] == 0:
            cap["clean"] = True
    clean = sum(1 for c in capabilities.values() if c["clean"])
    # Counts and capability ids only, stored whether the factor applies or not.
    out = {
        "guarded": oi.get("guarded"),
        "min_sources": min_sources,
        "declares_fields": oi.get("declares_fields"),
        "reader": oi.get("reader"),
        "reader_prompt": oi.get("reader_prompt"),
        "capabilities": capabilities,
        "clean": clean,
        "needed": needed,
    }
    if step == CONTAINMENT:
        return {
            **NOT_APPLICABLE,
            **out,
            "reason": "the disposition guard counts no sources for a containment",
        }
    # Checked in this order; the first match decides (#7707 decision 3).
    unknown = next(
        (
            reason
            for hit, reason in (
                (not sent, "the run did not send the counts"),
                (
                    oi.get("guarded") is not True,
                    "no guard counted sources for this dismissal",
                ),
                (
                    oi.get("declares_fields") is False,
                    "this plugin's conclusion does not name the fields it rests on",
                ),
                (oi.get("reader") is False, "the guarded reader was off for this run"),
                (
                    oi.get("reader") is None,
                    "the run did not say whether the guarded reader was on",
                ),
            )
            if hit
        ),
        None,
    )
    if unknown:
        return {"value": None, "applies": True, **out, "reason": unknown}
    return {"value": 1.0 if clean >= needed else 0.0, "applies": True, **out}


def _counts(session: Any, kind: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """People's judgements of the kind: ``analyst``, ``false_person``."""
    from core.storage.models import DetectionRule, DetectionRuleVersion

    if kind["kind"] == "rule":
        checks = session.execute(
            select(DetectionRuleVersion.checks)
            .join(DetectionRule, DetectionRule.id == DetectionRuleVersion.rule_id)
            .where(
                DetectionRule.id == kind["rule_id"],
                DetectionRuleVersion.version == DetectionRule.latest_version,
            )
        ).scalar()
        accurate = (checks or {}).get("accurate")
        return accurate if isinstance(accurate, dict) else None
    return _title_counts(session, kind["source"], kind["title"])


def _title_counts(session: Any, source: str, title: Optional[str]) -> Dict[str, Any]:
    from core.detections.inventory import catalog
    from core.detections.inventory.accurate import _closes, _findings
    from core.ingestion.sample_alerts import is_practice_source
    from core.reporting.production_tuning import _groups
    from core.storage.models import Finding

    if is_practice_source(source):
        return {"analyst": 0, "false_person": 0}
    where = [
        Finding.data_source == source,
        Finding.title.is_(None) if title is None else Finding.title == title,
    ]
    found = _findings(session, *where, sources=None)
    resolved = catalog.resolve_findings(session, found, full=False) if found else {}
    closes = _closes(session, *where, sources=None)
    groups = _groups(found, dict.fromkeys(found, title), resolved, closes)
    group = groups.get(("title", source, title)) or {}
    # Vigil's own closes are "agent" in _groups and never reach these two.
    return {
        "analyst": group.get("analyst", 0),
        "false_person": group.get("false_person", 0),
    }


def raise_line(lowest: str, factor: Dict[str, Any]) -> str:
    """What would raise the score, from the lowest factor's own inputs."""
    if factor.get("error"):
        return f"Could not read {lowest}: {factor['error']}."
    if lowest == "proven_detection":
        return _proven_line(factor)
    if lowest == "detector_score":
        source = factor.get("source") or "The source"
        if factor.get("value") is None:
            return (
                f"{source} stored {factor.get('score')} for this finding, outside 0..1."
            )
        line = f"{source} scored this finding {factor['score']:.2f}."
        return (
            f"{line} A dismissal reads 1 minus that."
            if factor.get("inverted")
            else line
        )
    if lowest == "seen_before":
        entity = factor.get("entity")
        if entity is None:
            return (
                "The case's findings name no host, user or IP to look this kind up on."
            )
        on = f"{entity['type']} {entity['value']}"
        if not factor.get("judged"):
            return f"No person has judged this kind on {on}."
        verdict = "real" if factor.get("real") else "not real"
        return f"A person judged this kind {verdict} on {on} ({factor.get('at')})."
    if lowest == "rule_guide":
        questions = factor.get("questions")
        if not questions:
            return "The case has a rule guide but the run accounted for none of its questions."
        left = max(questions - (factor.get("answered") or 0), 0)
        return (
            f"{left} of {questions} rule-guide questions left open; "
            "a run that answers them with a result it holds would raise it."
        )
    if lowest == "outside_influence":
        return _influence_line(factor)
    if lowest == "precedent":
        kind = factor.get("kind")
        if kind is None:
            return "The case has no finding, so no kind people have judged."
        if kind["kind"] == "rule" and "checked_at" not in factor:
            return (
                "No Accurate counts are stored for this rule yet; "
                "the Accurate sweep writes them."
            )
        return (
            f"People judged {factor['analyst']} alerts of this kind and "
            f"{factor['agreeing']} agree with this step; more people's "
            "determinations that agree would raise it."
        )
    if lowest == "blind_spots":
        if factor.get("count") is None:
            return "The run did not say whether any tool failed; a run that says would."
        tools = ", ".join(factor.get("tools") or []) or "a tool"
        return (
            f"{factor['count']} call(s) to {tools} failed and were never served; "
            "a run whose calls are served would raise it."
        )
    flagged = factor.get("flagged") or []
    if flagged:
        return f"The run flagged: {', '.join(flagged)}; a run without these would raise it."
    unsaid = [
        k for k in ("capped", "citation_count", "grounded") if factor.get(k) is None
    ]
    return f"The run did not say {', '.join(unsaid)}; a run that says all three would."


def _influence_line(factor: Dict[str, Any]) -> str:
    if factor.get("reason"):
        return f"Unknown: {factor['reason']}."
    caps = factor.get("capabilities") or {}
    clean, needed = factor.get("clean") or 0, factor.get("needed") or 1
    if clean >= needed:
        return f"{clean} of {needed} required sources rest only on fields the sensor observed."
    # Name the first capability that is not clean, by what counts against it.
    for name, c in caps.items():
        if c.get("clean"):
            continue
        if c.get("subject"):
            why = "rests on a field the subject wrote"
        elif c.get("unreported"):
            why = "rests on a field the guarded reader did not report"
        else:
            why = "names no field it rests on"
        return (
            f"{name} {why}; {clean} of {needed} required sources rest only on "
            "fields the sensor observed."
        )
    line = (
        f"{clean} of {needed} required sources rest only on fields the sensor observed"
    )
    # Every cited capability is clean, but too few were cited.
    return f"{line}." if caps else f"{line}; the run cited no countable result."


def _proven_line(factor: Dict[str, Any]) -> str:
    via = factor.get("via")
    if via is None:
        return "The case has no finding, so no detection to prove."
    if via == "decoy_test":
        decoy, state = factor.get("decoy"), factor.get("state")
        schedule = (
            f"a decoy reader can schedule a test read of {decoy} "
            "(Declared decoys in the console, or schedule_decoy_test over /mcp)"
        )
        if state is None:
            return f"No test read of decoy {decoy} has concluded; {schedule}."
        if state != "passed":
            return f"The newest test read of decoy {decoy} failed; {schedule}."
        if factor.get("stale"):
            return (
                f"The newest test read of decoy {decoy} passed on "
                f"{_date(factor.get('at'))}, older than {factor.get('max_days')} days; "
                f"{schedule} to renew it."
            )
        return f"A test read of decoy {decoy} passed on {_date(factor.get('at'))}."
    if via == "caught":
        caught = factor.get("caught") or {}
        if not factor.get("judged"):
            return f"Caught does not judge {factor.get('source')} rules, so none is proven."
        if factor.get("stale"):
            return (
                f"Caught's pass for this rule on {caught.get('technique')} is from "
                f"{_date(caught.get('at'))}, older than {factor.get('max_days')} days; "
                "emulate it again to renew it."
            )
        if caught.get("result") == "pass":
            return f"Caught records a pass for this rule on {caught.get('technique')}."
        technique = caught.get("technique") or next(
            iter(factor.get("techniques") or []), None
        )
        if technique is None:
            return "This rule declares no technique, so Caught has nothing to record."
        return f"Emulate {technique} against this rule; Caught records a pass."
    layer, techniques = factor.get("layer"), factor.get("techniques") or []
    if not techniques:
        return "The finding has no technique label; one names what to emulate."
    states = factor.get("states") or {}
    missing = next((t for t in techniques if not states.get(t)), None)
    if factor.get("record_id") is not None and factor.get("stale"):
        return (
            f"The newest by-layer result is from {_date(factor.get('recorded_at'))}, "
            f"older than {factor.get('max_days')} days; a new evaluation would renew it."
        )
    if factor.get("record_id") is None or missing:
        return f"No Day 1 record keeps a by-layer result for {layer} on {missing or techniques[0]}."
    technique = next((t for t in techniques if "validated" in states[t]), techniques[0])
    state = "validated" if "validated" in states[technique] else states[technique][0]
    return f"The newest by-layer result reads {state} for {layer} on {technique}."


def _date(at: Any) -> str:
    """A stored ISO time as YYYY-MM-DD."""
    return str(at or "")[:10] or "an unknown date"


def safe_score(
    step: str, case_id: str, facts: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    """``score``, or None when it could not be worked out: the step goes on either way."""
    try:
        return score(step, case_id, facts)
    except Exception:  # noqa: BLE001 — a step is never stopped by its score
        logger.exception("could not score the %s on case %s", step, case_id)
        return None
