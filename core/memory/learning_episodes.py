"""What Vigil learned in a window (#906, #907).

``recall_entity`` answers by entity and the Ledger by run; neither answers "what
did we learn last month". The Distil already materialised every conclusion a hunt
or Case reached, and stamped each investigation with a marker when it did. One
marker is one learning episode. A finished compose run whose projection carries
an execute trace is one too: it is scored when listed or exported, from Findings
and that trace, and is not a Distil row. This module lists both in a time window
and writes a chosen subset to a JSONL file under the State Directory. No table,
no route, no daemon job.

A Distil episode is an envelope off the marker -- ``kind``, ``investigation_id``,
``origin_run_id`` (null on a Case), ``concluded_at`` -- with the investigation's
Verdicts and Gaps as ``payload``, in the same shape ``recall_entity`` returns
them. A marker with neither is still an episode: concluding nothing is a
conclusion. An emulation episode uses the same envelope with ``kind``
``emulation``, both ids the run id, and the coverage report as ``payload``.
An engagement that ended in the window is one too: ``investigation_id`` and
``engagement_id`` its id, ``origin_run_id`` null, and the same payload built
from its stored verdicts (``core/detections/engagements.py``), never scored here.

Export redacts by default. ``identified=False`` keeps every entity's *type* and
drops its value (``ip:10.0.0.7`` becomes ``ip:*``), on Verdicts and Gaps alike,
so the file says what kinds of things were concluded about without naming the
customer's hosts. Statements, rationale, outcomes and stances are never touched.
On an emulation episode the same flag drops host, ip, user, command and target
off its steps (and the address a target-side citation matched), and the device,
program and command of each block Defender's event data recorded (#6452), and
leaves technique ids, verdicts, and citation text.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from sqlalchemy import (
    String,
    and_,
    cast,
    exists,
    func,
    not_,
    or_,
    select,
    text,
    tuple_,
)
from sqlalchemy.orm import Session

from core.agents.mcp_tools import MCPFailure
from core.agents.projections import parse_window_instant, read_projection
from core.config import vigil_path
from core.detections.reconstruction import (
    _EVIDENCE_KEYS,
    UNLISTED_TARGET,
    EmulatedSteps,
    coverage_report,
    steps_from_dispatch_results,
)
from core.detections.tools import get_security_detection_tools
from core.ingestion.sample_alerts import practice_case_sql
from core.memory.recall import attach_sources, gap_row, iso, verdict_row
from core.storage.models import Case, WorkflowRun
from core.storage.models.episodic import (
    EpisodicDistilMarker,
    EpisodicGap,
    EpisodicVerdict,
)
from core.storage.unit_of_work import unit_of_work
from core.workflows.run_status import FINISHED_RUN_STATUSES, LIVE_RUN_STATUSES
from core.workflows.workflow_run_service import LIST_RUNS_MAX, WorkflowRunService

logger = logging.getLogger(__name__)

Args = Dict[str, Any]
Pair = Tuple[str, str]

LIST_TOOL = "list_learning_episodes"
EXPORT_TOOL = "export_learning_episodes"

# Marker query only. Emulation is scored from a compose run at read time, so it
# is not a Distil kind. ``analyst`` markers are not investigations a customer
# asked about.
EPISODE_KINDS: Tuple[str, ...] = ("hunt", "case")
_EXPORT_KINDS: Tuple[str, ...] = EPISODE_KINDS + ("emulation",)
# Cancelled compose runs are not episodes. Failed ones are: the trace still ran.
_COMPOSE_STATUSES: Tuple[str, ...] = tuple(
    s for s in FINISHED_RUN_STATUSES if s != "cancelled"
)
DEFAULT_LIMIT = 200

# A restricted case's conclusions are offered only to runs on that case (#4358);
# a window of what Vigil learned is no such run, so they are left out of it. A
# hunt run on such a case (its run's trigger_context.case_id) is too (#4717).
_RESTRICTED = or_(
    func.coalesce(func.cardinality(Case.reader_principal_ids), 0) > 0,
    func.coalesce(func.cardinality(Case.reader_team_ids), 0) > 0,
)
_OPEN_CASE_ONLY = and_(
    not_(
        and_(
            EpisodicDistilMarker.investigation_kind == "case",
            exists().where(
                Case.case_id == EpisodicDistilMarker.investigation_id, _RESTRICTED
            ),
        )
    ),
    not_(
        and_(
            EpisodicDistilMarker.investigation_kind == "hunt",
            exists().where(
                WorkflowRun.run_id == cast(EpisodicDistilMarker.origin_run_id, String),
                Case.case_id == WorkflowRun.trigger_context["case_id"].astext,
                _RESTRICTED,
            ),
        )
    ),
)

# Practice (epic #7196) writes a marker and nothing else, and is no episode: a
# practice case, or a hunt whose run is practice (is_practice_run, in SQL).
_M = EpisodicDistilMarker.__tablename__
_NOT_PRACTICE = text(f"""NOT ({_M}.investigation_kind = 'case'
        AND {practice_case_sql(f"{_M}.investigation_id")})
    AND NOT ({_M}.investigation_kind = 'hunt' AND EXISTS (
        SELECT 1 FROM workflow_runs AS pr
        WHERE pr.run_id = CAST({_M}.origin_run_id AS text)
          AND (pr.trigger_context->>'practice' = 'true'
               OR {practice_case_sql("pr.trigger_context->>'case_id'")})))""")

_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")


def _refuse(tool: str, detail: str) -> MCPFailure:
    return MCPFailure("invalid_args", f"{tool}: {detail}")


def _bound(tool: str, value: Any, *, end: bool) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise _refuse(tool, "start and end are required ISO-8601 timestamps")
    try:
        parsed = parse_window_instant(value, end=end)
    except ValueError:
        raise _refuse(tool, f"{value!r} is not an ISO-8601 timestamp") from None
    # parse_window_instant answers naive UTC to match workflow_runs; the episodic
    # columns are timestamptz, so the offset goes back on.
    return parsed.replace(tzinfo=timezone.utc)


def _envelope(marker: EpisodicDistilMarker) -> Dict[str, Any]:
    return {
        "kind": marker.investigation_kind,
        "investigation_id": marker.investigation_id,
        "origin_run_id": (
            str(marker.origin_run_id) if marker.origin_run_id is not None else None
        ),
        "concluded_at": iso(marker.concluded_at),
        "payload": {"verdicts": [], "gaps": []},
    }


def _payloads(db: Session, episodes: Mapping[Pair, Dict[str, Any]]) -> None:
    """Fill each envelope's payload from the Verdict and Gap tables in place."""
    if not episodes:
        return
    pairs = list(episodes)
    verdicts_by_id: Dict[int, Dict[str, Any]] = {}
    for table, build, bucket in (
        (EpisodicVerdict.__table__, verdict_row, "verdicts"),
        (EpisodicGap.__table__, gap_row, "gaps"),
    ):
        stmt = (
            select(table)
            .where(
                tuple_(table.c.investigation_kind, table.c.investigation_id).in_(pairs)
            )
            .order_by(table.c.hypothesis_id, table.c.id)
        )
        for row in db.execute(stmt).mappings():
            built = build(row)
            key = (row["investigation_kind"], row["investigation_id"])
            episodes[key]["payload"][bucket].append(built)
            if bucket == "verdicts":
                verdicts_by_id[row["id"]] = built
    attach_sources(db, verdicts_by_id)


def _episodes(
    db: Session, markers: Iterable[EpisodicDistilMarker]
) -> List[Dict[str, Any]]:
    by_pair = {
        (m.investigation_kind, m.investigation_id): _envelope(m) for m in markers
    }
    _payloads(db, by_pair)
    return list(by_pair.values())


def _instant(value: Any) -> datetime:
    """UTC instant for a marker stamp or a run ``finished_at``.

    ``dump_summary`` emits ``+00:00`` and markers emit ``Z``, and a whole second
    omits the fraction. Those strings do not sort in time order.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return datetime.min.replace(tzinfo=timezone.utc)
    else:
        return datetime.min.replace(tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _stamp(value: Any) -> Any:
    if not isinstance(value, (datetime, str)) or value == "":
        return None
    return iso(_instant(value))


def _distil_page(
    start: datetime,
    end: datetime,
    limit: int,
    session: Optional[Session],
) -> Tuple[List[Dict[str, Any]], int]:
    marker = EpisodicDistilMarker
    window = (
        marker.investigation_kind.in_(EPISODE_KINDS),
        marker.concluded_at >= start,
        marker.concluded_at <= end,
        _OPEN_CASE_ONLY,
        _NOT_PRACTICE,
    )
    with unit_of_work(session) as db:
        total = db.scalar(select(func.count()).select_from(marker).where(*window)) or 0
        markers = db.scalars(
            select(marker)
            .where(*window)
            .order_by(
                marker.concluded_at.desc(),
                marker.investigation_kind,
                marker.investigation_id,
            )
            .limit(limit)
        ).all()
        return _episodes(db, markers), int(total)


def _compose_runs(
    start: datetime,
    end: datetime,
    unread: Optional[List[str]] = None,
    live: bool = False,
) -> List[Dict[str, Any]]:
    """Compose runs finished in [start, end]; with ``live``, those still going too."""
    service = WorkflowRunService()
    runs: List[Dict[str, Any]] = []
    seen = set()
    for status in (*(LIVE_RUN_STATUSES if live else ()), *_COMPOSE_STATUSES):
        finished = status not in LIVE_RUN_STATUSES
        page = service.list_runs(
            run_kind="compose",
            status=status,
            finished_after=start if finished else None,
            finished_at=end if finished else None,
            limit=LIST_RUNS_MAX,
        )
        if unread is not None and len(page) >= LIST_RUNS_MAX:
            unread.append(
                f"{status} compose runs in the window reach the {LIST_RUNS_MAX}-run "
                "read cap; older ones were not read"
            )
        for run in page:
            run_id = run.get("run_id")
            if not run_id or run_id in seen:
                continue
            seen.add(run_id)
            runs.append(run)
    return runs


async def _score(run: Mapping[str, Any], projection: Any) -> Optional[Dict[str, Any]]:
    """One projection read, then the coverage path. An empty trace is absent."""
    if projection is None:
        return None
    read = steps_from_dispatch_results(projection)
    return await _scored(run, read.steps, read.notes()) if read.steps else None


async def _scored(
    run: Mapping[str, Any],
    trace: List[Any],
    notes: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    run_id = str(run["run_id"])
    reconstructed = await get_security_detection_tools().reconstruct_run(steps=trace)
    payload = {**coverage_report(trace, reconstructed), **(notes or {})}
    # What could not be read for this run (the listed hosts or addresses).
    unread = [*(notes or {}).get("unread", []), *reconstructed.get("unread", [])]
    if unread:
        payload["unread"] = unread
    # What Defender's event data recorded on its WMI steps (#6452), from the run.
    from core.detections.inventory import defender_blocks

    defender_blocks.annotate(payload, run_id)
    return {
        "kind": "emulation",
        "investigation_id": run_id,
        "origin_run_id": run_id,
        "concluded_at": _stamp(run.get("finished_at")),
        "payload": payload,
    }


async def emulation_traces(
    start: datetime, end: datetime
) -> List[Tuple[Dict[str, Any], List[Dict[str, Any]]]]:
    """(run, emulated steps) of each compose run finished in [start, end] with one."""
    return [(run, read.steps) for run, read in await _emulated_runs(start, end)]


async def live_emulated_runs(
    since: datetime,
) -> List[Tuple[Dict[str, Any], EmulatedSteps]]:
    """(run, emulated steps) of each compose run going now or finished since
    ``since``: what intake reads before a Case opens (#6773)."""
    return await _emulated_runs(since, datetime.now(timezone.utc), live=True)


async def _emulated_runs(
    start: datetime,
    end: datetime,
    unread: Optional[List[str]] = None,
    live: bool = False,
) -> List[Tuple[Dict[str, Any], EmulatedSteps]]:
    """``unread``, when given, collects what could not be read: a capped list
    of runs, or a projection that failed (rather than one that is absent)."""
    runs = await asyncio.to_thread(_compose_runs, start, end, unread, live)
    projections = await asyncio.gather(
        *(read_projection(r["run_id"], strict=unread is not None) for r in runs),
        return_exceptions=unread is not None,
    )
    out = []
    for run, projection in zip(runs, projections):
        if isinstance(projection, BaseException):
            # Not named: the run may be on a Case the reader cannot read.
            if unread is not None:
                unread.append(
                    "a compose run's emulator answers could not be read: "
                    f"{projection}"
                )
            continue
        read = steps_from_dispatch_results(projection)
        if read.unread and unread is not None:
            unread.append(read.unread)  # its steps may all have been set aside
        if read.steps:
            out.append((run, read))
    return out


async def emulation_episodes(
    start: datetime, end: datetime, unread: Optional[List[str]] = None
) -> List[Dict[str, Any]]:
    """Compose runs finished in [start, end] with emulated steps, each scored on
    the filtered steps only: nothing set aside reaches caught or the gaps report.
    Then each engagement ending in the window, from its stored verdicts (#5398).
    ``unread``, when given, collects each read that failed or was capped."""
    from core.detections import engagements

    runs = [
        await _scored(run, read.steps, read.notes())
        for run, read in await _emulated_runs(start, end, unread)
    ]
    try:
        engaged = await asyncio.to_thread(engagements.emulation_episodes, start, end)
    except Exception as exc:  # noqa: BLE001 -- compose runs still read
        logger.warning("Engagements not read as emulation episodes: %s", exc)
        if unread is not None:
            unread.append(f"the engagements could not be read: {exc}")
        engaged = []
    return runs + engaged


def _newest(episodes: List[Dict[str, Any]], limit: int) -> List[Dict[str, Any]]:
    # Stable: concluded_at descending, then kind, then id. The marker query
    # uses that order, and the merge has to agree or a tie flips the page.
    episodes.sort(key=lambda episode: (episode["kind"], episode["investigation_id"]))
    episodes.sort(
        key=lambda episode: _instant(episode.get("concluded_at")), reverse=True
    )
    return episodes[:limit]


async def list_episodes(
    start: datetime,
    end: datetime,
    *,
    limit: int = DEFAULT_LIMIT,
    session: Optional[Session] = None,
) -> Dict[str, Any]:
    """Hunt, Case, and emulation episodes that concluded in [start, end].

    Newest first. ``total`` counts every match so a caller shown ``limit``
    episodes can tell a quiet month from a truncated one. A compose run with
    no execute trace, or whose projection cannot be read, is not a match.
    """
    if start > end:
        raise _refuse(LIST_TOOL, "start must be at or before end")
    distil, marker_total = _distil_page(start, end, limit, session)
    emulations = await emulation_episodes(start, end)
    # The newest ``limit`` markers plus every emulation in the window is enough
    # for the merged page: any marker older than that page is older than
    # ``limit`` markers, so it cannot enter the top of the union.
    episodes = _newest(distil + emulations, limit)
    total = marker_total + len(emulations)
    return {
        "start": iso(start),
        "end": iso(end),
        "episodes": episodes,
        "total": total,
        "dropped": max(total - len(episodes), 0),
    }


def _redact_key(key: str) -> str:
    kind, sep, _value = key.partition(":")
    return f"{kind}:*" if sep else "*"


def redact(episode: Dict[str, Any]) -> Dict[str, Any]:
    """The episode with every subject entity reduced to its type."""
    payload = {
        bucket: [
            {
                **row,
                "subject_entities": [_redact_key(k) for k in row["subject_entities"]],
            }
            for row in rows
        ]
        for bucket, rows in episode["payload"].items()
    }
    return {**episode, "payload": payload}


def _selection(tool: str, raw: Any) -> List[Pair]:
    """``[{kind, investigation_id}]`` to pairs; order kept, duplicates dropped."""
    if raw is None:
        raw = []
    if not isinstance(raw, (list, tuple)):
        raise _refuse(tool, "episodes must be a list of {kind, investigation_id}")
    pairs: List[Pair] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise _refuse(tool, "episodes must be a list of {kind, investigation_id}")
        kind, ident = item.get("kind"), item.get("investigation_id")
        if kind not in _EXPORT_KINDS or not ident:
            raise _refuse(
                tool,
                f"each episode needs kind in {list(_EXPORT_KINDS)} and investigation_id",
            )
        pair = (str(kind), str(ident))
        if pair not in pairs:
            pairs.append(pair)
    return pairs


def _export_path(name: Optional[str]) -> Path:
    stem = _SAFE_NAME.sub("_", name or "").strip("._-")
    if not stem:
        stem = "learning_episodes_" + datetime.now(timezone.utc).strftime(
            "%Y%m%d_%H%M%S"
        )
    return vigil_path("exports", f"{stem}.jsonl", write=True)


def _marker_episodes(
    pairs: Sequence[Pair], session: Optional[Session]
) -> Dict[Pair, Dict[str, Any]]:
    marker = EpisodicDistilMarker
    with unit_of_work(session) as db:
        markers = db.scalars(
            select(marker).where(
                tuple_(marker.investigation_kind, marker.investigation_id).in_(pairs),
                _OPEN_CASE_ONLY,
                _NOT_PRACTICE,
            )
        ).all()
        by_pair = {(m.investigation_kind, m.investigation_id): m for m in markers}
        episodes = _episodes(db, [by_pair[p] for p in pairs if p in by_pair])
    return {(e["kind"], e["investigation_id"]): e for e in episodes}


def _compose_terminal(run: Optional[Mapping[str, Any]]) -> bool:
    if not run or run.get("status") not in _COMPOSE_STATUSES:
        return False
    return (run.get("trigger_context") or {}).get("run_kind") == "compose"


async def _emulation_by_id(run_id: str) -> Optional[Dict[str, Any]]:
    run = WorkflowRunService().get_run(run_id)
    if not isinstance(run, Mapping) or not _compose_terminal(run):
        # Not a compose run: an engagement's id, read from its stored verdicts.
        from core.detections import engagements

        return await asyncio.to_thread(engagements.episode, run_id)
    return await _score(run, await read_projection(run_id))


async def emulation_as_it_stands(run_id: str) -> Optional[Dict[str, Any]]:
    """``run_id`` scored now, finished or not (the calling agent's own run,
    #5373), concluded now so it reads newest. None for no run or no steps."""
    run = WorkflowRunService().get_run(run_id)
    if not isinstance(run, Mapping):
        return None
    now = datetime.now(timezone.utc)
    return await _score({**run, "finished_at": now}, await read_projection(run_id))


# An engagement step also names its address, the identity it targets (subject)
# and the attacker's agent and action; an emulated step the host it acted toward.
_STRIPPED = (
    *_EVIDENCE_KEYS,
    "address",
    "subject",
    "agent",
    "action",
    "target",
    UNLISTED_TARGET,
)


_BLOCK_STRIPPED = ("device", "device_name", "program", "command")


def _strip_emulation(episode: Dict[str, Any]) -> Dict[str, Any]:
    """Drop host, ip, user, command and target (and an engagement step's address,
    subject, agent and action) from steps, missed and set-aside steps, and the hosts and handles
    the run's notes name. Citations stay."""

    def strip(steps: Any) -> List[Any]:
        return [
            (
                {
                    key: value
                    for key, value in step.items()
                    # reason may quote the runner's own error text.
                    if key not in _STRIPPED and key != "reason"
                }
                if isinstance(step, dict)
                else step
            )
            for step in steps or []
        ]

    def stripped(steps: Any) -> List[Any]:
        # Target-side citations: the address matched on the target goes too.
        out = strip(steps)
        for step in out:
            if isinstance(step, dict) and "target_citations" in step:
                step["target_citations"] = [
                    {k: v for k, v in c.items() if k != "matched_address"}
                    for c in step["target_citations"]
                    if isinstance(c, dict)
                ]
        return out

    techniques = []
    for technique in episode["payload"].get("techniques") or []:
        if not isinstance(technique, dict):
            techniques.append(technique)
            continue
        techniques.append(
            {
                **technique,
                "steps": stripped(technique.get("steps")),
                "missed": strip(technique.get("missed")),
            }
        )
    payload = {**episode["payload"], "techniques": techniques}
    # What was set aside names hosts; the export keeps only how much.
    if "set_aside" in payload:
        payload["set_aside"] = strip(payload["set_aside"])
    if "no_technique" in payload:
        payload["no_technique"] = strip(payload["no_technique"])
    payload.pop("outside_hosts", None)
    payload.pop("unfinished", None)
    # A block keeps its word, kind and time; its host, program and command go.
    if isinstance(payload.get("event_blocks"), dict):
        payload["event_blocks"] = {
            **payload["event_blocks"],
            "rows": [
                {k: v for k, v in row.items() if k not in _BLOCK_STRIPPED}
                for row in payload["event_blocks"].get("rows") or []
                if isinstance(row, dict)
            ],
        }
    return {**episode, "payload": payload}


def _for_export(episode: Dict[str, Any], *, identified: bool) -> Dict[str, Any]:
    if identified:
        return episode
    if episode["kind"] == "emulation":
        return _strip_emulation(episode)
    return redact(episode)


async def export_episodes(
    selection: Sequence[Pair],
    *,
    identified: bool = False,
    name: Optional[str] = None,
    session: Optional[Session] = None,
) -> Dict[str, Any]:
    """Write the selected episodes as JSONL under the State Directory.

    Selection is ``(kind, investigation_id)``: a hunt and a Case can share an
    id. An emulation id is scored again from that run's projection. Pairs that
    name nothing are reported, not invented. An empty result writes nothing
    and answers ``path: null``.
    """
    pairs = list(selection)
    by_pair: Dict[Pair, Dict[str, Any]] = {}
    marker_pairs = [pair for pair in pairs if pair[0] in EPISODE_KINDS]
    if marker_pairs:
        by_pair.update(_marker_episodes(marker_pairs, session))
    for kind, ident in pairs:
        if kind != "emulation":
            continue
        episode = await _emulation_by_id(ident)
        if episode is not None:
            by_pair[(kind, ident)] = episode
    # Back in the order the caller asked for.
    episodes = [by_pair[pair] for pair in pairs if pair in by_pair]
    found = set(by_pair)
    missing = [
        {"kind": k, "investigation_id": i} for k, i in pairs if (k, i) not in found
    ]
    if not episodes:
        return {
            "path": None,
            "written": 0,
            "identified": identified,
            "missing": missing,
        }

    episodes = [_for_export(episode, identified=identified) for episode in episodes]
    path = _export_path(name)
    with path.open("w", encoding="utf-8") as handle:
        for episode in episodes:
            handle.write(json.dumps(episode, default=str) + "\n")
    return {
        "path": str(path),
        "written": len(episodes),
        "identified": identified,
        "missing": missing,
    }


async def list_learning_episodes(args: Args) -> Dict[str, Any]:
    """The backend tool: ``start``/``end`` window, optional ``limit``."""
    supplied = dict(args or {})
    start = _bound(LIST_TOOL, supplied.get("start"), end=False)
    end = _bound(LIST_TOOL, supplied.get("end"), end=True)
    limit = supplied.get("limit", DEFAULT_LIMIT)
    if not isinstance(limit, int) or limit < 1:
        raise _refuse(LIST_TOOL, "limit must be a positive integer")
    return await list_episodes(start, end, limit=limit)


async def export_learning_episodes(args: Args) -> Dict[str, Any]:
    """The backend tool: ``episodes`` pairs, ``identified`` flag, optional ``name``.

    ``limit`` is what tools_router injects into every call and means nothing
    here; a selection is not a page.
    """
    supplied = dict(args or {})
    supplied.pop("limit", None)
    pairs = _selection(EXPORT_TOOL, supplied.get("episodes"))
    identified = supplied.get("identified", False)
    if not isinstance(identified, bool):
        raise _refuse(EXPORT_TOOL, "identified must be a boolean")
    name = supplied.get("name")
    if name is not None and not isinstance(name, str):
        raise _refuse(EXPORT_TOOL, "name must be a string")
    if identified:
        # Real names leave only for a person who may see them; the argument is
        # the agent's word, so the person the run works for is checked here (#7120).
        from core.auth.permissions import ENTITIES_CLEAR, username_has_permission
        from core.auth.tool_principal import current_claims
        from core.integrations.mcp.surface import current_caller

        claims = current_claims()
        # An outside MCP session carries no run claims; its caller is the person.
        person = (claims.username if claims else None) or current_caller()
        if not person:
            raise _refuse(EXPORT_TOOL, "identified needs a person behind this run")
        if not await asyncio.to_thread(username_has_permission, person, ENTITIES_CLEAR):
            raise _refuse(
                EXPORT_TOOL,
                f"identified needs {ENTITIES_CLEAR}, which the person this run works for lacks",
            )
    return await export_episodes(pairs, identified=identified, name=name)
