"""Mark a finding one of Vigil's own emulated steps explains (#6773).

The rule is Caught's credit rule: a step of a compose run (never an engagement)
on a listed host joins the finding through ``reconstruction.reconstruct``, the
finding resolves (``catalog.resolve_findings``) to a version of a source Caught
judges, that rule declares the step's technique at parent level, its
``data_source`` is not LogLM or a probe, and its activity (``first_activity_at``,
else ``timestamp``) starts no earlier than the step. Host and time alone never
mark a finding.

The mark is ``findings.emulation``: ``{run_id, step, technique, hostname,
marked_at}``, written once and never cleared. Intake reads it before offering an
alert (runs going now or finished within ``reconstruction.LAG``), the drain before
it opens a Case, and ``caught.sweep`` once a run has finished. A marked finding
opens no Case and Accurate leaves it out; Caught's credit is unchanged.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from sqlalchemy import select, update

from core.detections.inventory import catalog
from core.detections.inventory.caught import _SKIPPED, _parent, declared_versions
from core.detections.reconstruction import (
    LAG,
    AddressesOf,
    _as_values,
    _entities_from_context,
    _parse_time,
    _window,
    normal_address,
    reconstruct,
)
from core.storage.connection import get_db_manager
from core.storage.models import Finding

logger = logging.getLogger(__name__)

# On a detection row's payload: the gate queued it. A row a person queued is
# their later word, so the drain does not hold it back.
GATE_KEY = "offered_by_gate"

# How long intake waits on the runs' read before it offers the alert unmarked.
CHECK_SECONDS = 20.0

# (run id, its emulated steps), newest run first.
Runs = Iterable[Tuple[str, List[Dict[str, Any]]]]


def reason_of(mark: Mapping[str, Any]) -> str:
    """Why a marked finding was not offered, naming the run and the step."""
    return (
        f"Not offered: emulation. Compose run {mark.get('run_id')}, step "
        f"{mark.get('step')} ({mark.get('technique')} on {mark.get('hostname')}) "
        "explains this alert."
    )


def _activity_start(finding: Mapping[str, Any]) -> Optional[datetime]:
    context = finding.get("entity_context")
    first = context.get("first_activity_at") if isinstance(context, dict) else None
    return _parse_time(first) or _parse_time(finding.get("timestamp"))


def marks(
    session: Any,
    findings: Mapping[str, Mapping[str, Any]],
    runs: Runs,
    addresses_of: Optional[AddressesOf],
) -> Dict[str, Dict[str, Any]]:
    """Each finding id (of ``findings``, by id) an emulated step explains -> its mark."""
    findings = {
        fid: f for fid, f in findings.items() if f.get("data_source") not in _SKIPPED
    }
    resolved = {
        fid: (r["rule_id"], r["version"])
        for fid, r in catalog.resolve_findings(session, findings, full=False).items()
        if r["resolved"]
    }
    versions = declared_versions(session, set(resolved.values()))
    declared = {
        fid: versions[key][1] for fid, key in resolved.items() if key in versions
    }
    if not declared:
        return {}
    rows = [{**findings[fid], "finding_id": fid} for fid in declared]
    now = datetime.now(timezone.utc).isoformat()
    out: Dict[str, Dict[str, Any]] = {}
    for run_id, steps in runs:
        for step, record in zip(steps, reconstruct(steps, rows, addresses_of)["steps"]):
            window = _window(step)
            technique = str(step.get("technique_id") or "").strip().upper()
            if window is None or not technique:
                continue
            for cite in record["citations"]:
                fid = cite["finding_id"]
                if fid in out or _parent(technique) not in declared.get(fid, ()):
                    continue
                began = _activity_start(findings[fid])
                if began is None or began < window[0]:
                    continue  # activity before the step is not the step's
                label = step.get("id")
                out[fid] = {
                    "run_id": run_id,
                    "step": record["index"] if label in (None, "") else label,
                    "technique": technique,
                    "hostname": step.get("hostname"),
                    **({"workload": step["workload"]} if step.get("workload") else {}),
                    "marked_at": now,
                }
    return out


def stamp(session: Any, finding_id: str, mark: Dict[str, Any]) -> Dict[str, Any]:
    """Write ``mark`` on a finding with none; the mark the finding holds after."""
    session.execute(
        update(Finding)
        .where(Finding.finding_id == finding_id, Finding.emulation.is_(None))
        .values(emulation=mark)
    )
    held = session.scalar(
        select(Finding.emulation).where(Finding.finding_id == finding_id)
    )
    return held or mark


def _stored(session: Any, ids: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """The unmarked findings of ``ids`` as stored, by id."""
    return {
        fid: {"data_source": source, "timestamp": ts, "entity_context": context}
        for fid, source, ts, context in session.execute(
            select(
                Finding.finding_id,
                Finding.data_source,
                Finding.timestamp,
                Finding.entity_context,
            ).where(Finding.finding_id.in_(list(ids)), Finding.emulation.is_(None))
        )
    }


def names_listed(finding: Mapping[str, Any], emulation: Any) -> bool:
    """Whether the finding names a host, an address or a workload (#7676) listed
    for emulation."""
    context = finding.get("entity_context")
    if not isinstance(context, dict):
        return False
    if any(emulation.listed(h) for h in _entities_from_context(context)["hostnames"]):
        return True
    if any(emulation.listed_workload(w) for w in _as_values(context.get("workloads"))):
        return True
    listed = {a for addrs in emulation.addresses.values() for a in addrs}
    return bool(listed) and any(
        normal_address(v) in listed
        for key in ("src_ip", "src_ips", "dst_ip", "dst_ips")
        for v in _as_values(context.get(key))
    )


async def explain(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The finding's mark, written now if a step of a compose run going now or
    finished within LAG explains it; None otherwise. A finding naming no listed
    host or address reads no run."""
    from core.memory.learning_episodes import live_emulated_runs
    from core.response.emulation import read_emulation

    if finding.get("emulation"):
        return finding["emulation"]
    fid = finding.get("finding_id")
    if not fid or finding.get("data_source") in _SKIPPED:
        return None
    emulation = await asyncio.to_thread(read_emulation)
    if not names_listed(finding, emulation):
        logger.debug("emulation check: %s names no listed host; no run read", fid)
        return None
    since = datetime.now(timezone.utc) - LAG
    # A slow read raises here, and the caller offers the alert as before.
    read = await asyncio.wait_for(live_emulated_runs(since), CHECK_SECONDS)
    runs = [(str(run["run_id"]), steps.steps) for run, steps in read]
    logger.info("emulation check: %s read %d compose run(s)", fid, len(runs))
    if not runs:
        return None

    def _write() -> Optional[Dict[str, Any]]:
        with get_db_manager().session_scope() as session:
            # The finding as stored (its evidence normalized), as Caught resolves it.
            found = _stored(session, [fid]) or {fid: finding}
            mark = marks(session, found, runs, emulation.addresses_of)
            return stamp(session, fid, mark[fid]) if fid in mark else None

    return await asyncio.to_thread(_write)


def mark_episodes(episodes: Iterable[Mapping[str, Any]]) -> int:
    """Mark the cited findings of finished compose runs' caught steps that meet
    the rule (the join made again as a run ends). How many were marked."""
    from core.response.emulation import read_emulation

    runs: List[Tuple[str, List[Dict[str, Any]]]] = []
    cited = set()
    for episode in episodes:
        if episode.get("engagement_id") or episode.get("kind") != "emulation":
            continue  # an engagement's steps never mark a finding
        steps = []
        for row in episode["payload"].get("techniques") or []:
            for step in row.get("steps") or []:
                if step.get("verdict") not in ("rule", "both"):
                    continue
                ids = [
                    c["finding_id"]
                    for c in step.get("citations") or []
                    if c.get("finding_id") and c.get("data_source") not in _SKIPPED
                ]
                if not ids:
                    continue
                cited.update(ids)
                steps.append(
                    {
                        "id": step.get("id", step.get("index")),
                        "technique_id": row["technique_id"],
                        **{
                            k: step[k]
                            for k in ("hostname", "workload", "started_at", "ended_at")
                            if step.get(k)
                        },
                    }
                )
        if steps:
            runs.append((str(episode["investigation_id"]), steps))
    if not cited:
        return 0
    emulation = read_emulation()
    with get_db_manager().session_scope() as session:
        findings = _stored(session, cited)
        if not findings:
            return 0
        found = marks(session, findings, runs, emulation.addresses_of)
        for fid, mark in found.items():
            stamp(session, fid, mark)
    return len(found)
