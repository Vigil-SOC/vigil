"""Prior hunts over a set of entity keys and ATT&CK techniques (#899).

``recall_entity`` is a capped, per-key read built for a worker mid-run, and
``GET /workflows/{id}/runs`` is unfiltered history. Neither answers the
operator's question "what has already hunted these keys or this technique, and
is anything hunting them now?" -- so this is a separate read (epic #886).

Coverage (``core/memory/hunt_coverage.py``) reads only the in-flight half, as
the daemon's lead attachment does; since #5294 it answers what has concluded
from ``episodic_coverage_entries``. The concluded half stays for the detection
catalogue's list of past hunts per technique, which decides nothing.

Concluded hunts come from ``episodic_verdicts``: a Verdict is a hit when its
``subject_entities`` overlaps the keys *or* its ``techniques`` overlaps the
T-IDs (ATT&CK or ATLAS) or any sub-technique under one. A dimension the caller
did not ask about adds no predicate, so a key-only query never needs a
technique match. ``origin_run_id`` comes from the
Distil marker of the same investigation, never from ``agent_events``.

In-flight hunts are ``workflow_runs`` in a non-terminal status, matched on what
the operator declared when starting them (``trigger_context``): the subjects
keyed by hypothesis statement, and a T-ID appearing in the hypothesis text. A
scheduled hunt that declared nothing is not a hit. The run's projection is not
read -- subjects are not on ``HypothesisStanding``.

Only the concluded half follows Entity Links (#6582, epic #6573 D7), one hop and
within an address link's window, as recall does. In-flight matching, and so
coverage and lead attach, stay on the asked keys: a key match there steers an
action.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from sqlalchemy import DateTime, Integer, String
from sqlalchemy import Text as SAText
from sqlalchemy import bindparam, cast, select, text
from sqlalchemy.dialects.postgresql import ARRAY as PGArray
from sqlalchemy.orm import Session

from core.agents.projections import THREAT_HUNT_WORKFLOW_ID
from core.memory.entity_keys import normalise_keys
from core.storage.models import Case, WorkflowRun
from core.storage.models.episodic import EpisodicDistilMarker
from core.storage.unit_of_work import unit_of_work
from core.threat_intel.mitre_lookup import TECHNIQUE_ID
from core.workflows.run_status import LIVE_RUN_STATUSES
from core.workflows.workflow_run_service import LIST_RUNS_MAX, WorkflowRunService

Row = Dict[str, Any]


# The linked keys, each with its address window and its index into ``vias``.
_LINKED = (
    "unnest(CAST(:linked AS text[]), CAST(:win_from AS timestamptz[]), "
    "CAST(:win_to AS timestamptz[]), CAST(:via AS integer[])) AS k(key, wfrom, wto, via)"
)
_LINKED_MATCH = (
    "v.subject_entities @> ARRAY[k.key] AND (k.wfrom IS NULL OR "
    "coalesce(v.last_seen, v.concluded_at) BETWEEN k.wfrom AND k.wto)"
)

# The same overlap idiom recall.py uses, which is what the GIN indexes answer,
# or a linked key inside its window.
_KEYS_OVERLAP = (
    "v.subject_entities && CAST(:keys AS text[])"
    " OR (v.subject_entities && CAST(:linked AS text[])"
    f" AND EXISTS (SELECT 1 FROM {_LINKED} WHERE {_LINKED_MATCH}))"
)
_TECHNIQUES_OVERLAP = "v.techniques && CAST(:techniques AS text[])"

_ARRAY_PARAMS = (
    bindparam("keys", type_=PGArray(SAText)),
    bindparam("techniques", type_=PGArray(SAText)),
    bindparam("hidden", type_=PGArray(SAText)),
    bindparam("linked", type_=PGArray(SAText)),
    bindparam("win_from", type_=PGArray(DateTime(timezone=True))),
    bindparam("win_to", type_=PGArray(DateTime(timezone=True))),
    bindparam("via", type_=PGArray(Integer)),
)


def _concluded_statement(predicate: str) -> Any:
    return text(f"""
        SELECT v.investigation_id, v.hypothesis_id, v.statement, v.outcome,
               v.concluded_at, m.origin_run_id,
               ARRAY(SELECT unnest(v.subject_entities)
                     INTERSECT SELECT unnest(CAST(:keys AS text[]))) AS matched_keys,
               ARRAY(SELECT unnest(v.techniques)
                     INTERSECT SELECT unnest(CAST(:techniques AS text[]))) AS matched_techniques,
               ARRAY(SELECT k.via FROM {_LINKED} WHERE {_LINKED_MATCH}) AS via_indexes
        FROM episodic_verdicts AS v
        LEFT JOIN episodic_distil_markers AS m
               ON m.investigation_kind = v.investigation_kind
              AND m.investigation_id = v.investigation_id
        WHERE v.investigation_kind = 'hunt' AND ({predicate})
          AND NOT (v.investigation_id = ANY(CAST(:hidden AS text[])))
          AND (CAST(:as_of AS timestamptz) IS NULL
               OR v.concluded_at <= CAST(:as_of AS timestamptz))
        ORDER BY v.concluded_at DESC, v.id DESC
        LIMIT :cap
        """).bindparams(*_ARRAY_PARAMS)


# One statement per shape of question rather than a predicate built from
# strings at call time: the empty dimension must contribute no clause at all,
# not a clause against an empty array.
_CONCLUDED = {
    (True, False): _concluded_statement(_KEYS_OVERLAP),
    (False, True): _concluded_statement(_TECHNIQUES_OVERLAP),
    (True, True): _concluded_statement(f"{_KEYS_OVERLAP} OR {_TECHNIQUES_OVERLAP}"),
}


def normalise_techniques(techniques: Iterable[str]) -> List[str]:
    """Well-formed T-IDs, upper-cased and deduped in order; anything else dropped."""
    seen: List[str] = []
    for raw in techniques:
        candidate = str(raw).strip().upper()
        if TECHNIQUE_ID.match(candidate) and candidate not in seen:
            seen.append(candidate)
    return seen


def expand_techniques(techniques: Sequence[str]) -> List[str]:
    """Each asked id plus every catalogue id under it (ATT&CK and ATLAS), so T1078
    reaches T1078.004 and AML.T0051 reaches AML.T0051.000. A sub-technique does
    not expand to its parent."""
    from core.threat_intel.mitre_lookup import atlas_techniques, attack_techniques

    catalogue = [*attack_techniques(), *atlas_techniques()[1]]
    expanded = list(techniques)
    for asked in techniques:
        expanded.extend(
            one
            for one in catalogue
            if one.startswith(f"{asked}.") and one not in expanded
        )
    return expanded


def _iso(value: Any) -> Any:
    """ISO-8601 in UTC with ``Z``, whether the tier hands back a datetime or a
    string (``list_runs`` has already serialised its rows)."""
    if isinstance(value, datetime):
        value = (value.astimezone(timezone.utc) if value.tzinfo else value).isoformat()
    return value.replace("+00:00", "Z") if isinstance(value, str) else value


def _hidden_hunts(session: Session) -> List[str]:
    """Hunts whose run is on a case the caller can't read (#4717): the Distil
    marker -> run -> trigger_context.case_id join gaps._unreadable_runs uses.
    Excluded in the statement, so the cap counts only what is shown."""
    from core.auth.permissions import case_read_clause

    return list(
        session.scalars(
            select(EpisodicDistilMarker.investigation_id)
            .join(
                WorkflowRun,
                WorkflowRun.run_id == cast(EpisodicDistilMarker.origin_run_id, String),
            )
            .join(Case, Case.case_id == WorkflowRun.trigger_context["case_id"].astext)
            .where(
                EpisodicDistilMarker.investigation_kind == "hunt", ~case_read_clause()
            )
        )
    )


def _concluded(
    session: Session,
    keys: Sequence[str],
    techniques: Sequence[str],
    expansion: Any = None,
    as_of: Optional[datetime] = None,
) -> List[Row]:
    statement = _CONCLUDED[(bool(keys), bool(techniques))]
    joins = expansion.joins if expansion else []
    vias = expansion.vias if expansion else []
    params = {
        "keys": list(keys),
        "linked": [j[0] for j in joins],
        "win_from": [j[1] for j in joins],
        "win_to": [j[2] for j in joins],
        "via": [j[3] for j in joins],
        # matched_techniques intersects with this, so it stays what was cited.
        "techniques": expand_techniques(techniques),
        "hidden": _hidden_hunts(session),
        "as_of": as_of,
        "cap": LIST_RUNS_MAX,
    }
    rows: List[Row] = []
    for row in session.execute(statement, params).mappings():
        matched_keys = sorted(row["matched_keys"] or [])
        hit: Row = {
            "investigation_id": row["investigation_id"],
            "hypothesis_id": row["hypothesis_id"],
            "statement": row["statement"],
            "outcome": row["outcome"],
            "concluded_at": _iso(row["concluded_at"]),
            "origin_run_id": (
                str(row["origin_run_id"]) if row["origin_run_id"] else None
            ),
            "matched_keys": matched_keys,
            "matched_techniques": sorted(row["matched_techniques"] or []),
        }
        # Matched only through a link: which linked keys, from which source.
        if not matched_keys and row["via_indexes"]:
            hit["via"] = [
                dict(vias[i]) for i in dict.fromkeys(sorted(row["via_indexes"]))
            ]
        rows.append(hit)
    return rows


def _declared_subjects(context: Mapping[str, Any]) -> List[str]:
    """Every key the operator declared, whichever statement it was keyed to.

    Stored as the caller sent it (``{statement: [keys]}``), so the shape is
    checked rather than trusted, and the keys are normalised the same way the
    query's were so a case difference cannot hide a match.
    """
    declared = context.get("hypothesis_subjects")
    if not isinstance(declared, dict):
        return []
    keys = [
        key
        for subjects in declared.values()
        if isinstance(subjects, list)
        for key in subjects
        if isinstance(key, str) and key.strip()
    ]
    return normalise_keys(keys)


def _in_flight_match(
    run: Mapping[str, Any], keys: Sequence[str], techniques: Sequence[str]
) -> Optional[Row]:
    context = run.get("trigger_context") or {}
    declared = set(_declared_subjects(context))
    matched_keys = sorted(key for key in keys if key in declared)

    hypothesis = context.get("hypothesis")
    if not isinstance(hypothesis, str):
        hypothesis = ""
    # Whole-token, so T1566 is not found inside T15661. A parent id still matches
    # a sub-technique in prose (T1071 in "T1071.001") -- a hypothesis is text the
    # operator wrote, not a cited list, and the concluded side's exact overlap
    # cannot be reproduced against it.
    matched_techniques = sorted(
        t
        for t in techniques
        if re.search(rf"\b{re.escape(t)}\b", hypothesis, re.IGNORECASE)
    )

    if not matched_keys and not matched_techniques:
        return None
    return {
        "run_id": run.get("run_id"),
        "case_id": context.get("case_id"),
        "status": run.get("status"),
        "started_at": _iso(run.get("started_at")),
        "hypothesis": hypothesis,
        "matched_keys": matched_keys,
        "matched_techniques": matched_techniques,
    }


def _in_flight(
    runs: WorkflowRunService, keys: Sequence[str], techniques: Sequence[str]
) -> List[Row]:
    hits: List[Row] = []
    for status in LIVE_RUN_STATUSES:
        for run in runs.list_runs(
            workflow_id=THREAT_HUNT_WORKFLOW_ID,
            status=status,
            limit=LIST_RUNS_MAX,
            readable=True,
        ):
            hit = _in_flight_match(run, keys, techniques)
            if hit is not None:
                hits.append(hit)
    # One order across both statuses rather than two newest-first pages laid
    # end to end, and the same ceiling as the concluded half.
    hits.sort(key=lambda hit: (hit["started_at"] or "", hit["run_id"] or ""))
    hits.reverse()
    return hits[:LIST_RUNS_MAX]


def in_flight_hunts(
    keys: Sequence[str],
    techniques: Sequence[str],
    runs: Optional[WorkflowRunService] = None,
) -> List[Row]:
    """The in-flight half alone, for keys and T-IDs already normalised."""
    return _in_flight(runs or WorkflowRunService(), keys, techniques)


def _caller_as_of() -> Optional[datetime]:
    """The calling run's memory freeze (a look's group start), from its claims."""
    from core.auth.tool_principal import current_claims
    from core.workflows.redecision_hold import memory_as_of

    claims = current_claims()
    return memory_as_of(claims.run_id) if claims is not None else None


def list_prior_hunts(
    entity_keys: Iterable[str],
    techniques: Iterable[str] = (),
    *,
    session: Optional[Session] = None,
    runs: Optional[WorkflowRunService] = None,
) -> Dict[str, Any]:
    """Concluded and in-flight hunts touching any of the keys or techniques.

    Keys and T-IDs are normalised here so a caller's spelling and the stored
    form agree. Nothing to ask about is an empty answer rather than an error,
    and nothing here is logged: this is an operator's listing, not a worker's
    recall, and the read log is the recall contract's.
    """
    keys = normalise_keys(list(entity_keys))
    t_ids = normalise_techniques(techniques)
    result: Dict[str, Any] = {
        "keys": keys,
        "techniques": t_ids,
        "concluded": [],
        "in_flight": [],
    }
    if not keys and not t_ids:
        return result

    # A look of a hunt (#7611) lists only what concluded before its group began,
    # as its recall does, so a sibling that finished first is not among them.
    as_of = _caller_as_of()
    expansion = None
    if keys:
        from core.memory.recall import follow

        expansion = follow(keys, as_of or datetime.now(timezone.utc))
        # What the concluded half followed: links read, or unreadable.
        result["links"] = expansion.links
    with unit_of_work(session) as db:
        result["concluded"] = _concluded(db, keys, t_ids, expansion, as_of)
    result["in_flight"] = in_flight_hunts(keys, t_ids, runs)
    return result
