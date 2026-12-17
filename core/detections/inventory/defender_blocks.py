"""Blocks without an alert: Defender's PsExec/WMI rule on emulated WMI steps (#6452).

Microsoft Defender's attack surface reduction rule "Block process creations
originating from PSExec and WMI commands" raises no alert; it records each block
(and, in audit mode, each would-be block) only in its event data. The Caught pass
(``caught.sweep``) reads that here, for compose runs in ``caught.RUNS_WINDOW``:

- only T1047 steps (epic #6447, decision 5), once each is past
  ``reconstruction.LAG``, on each pass until the run is a day old;
- only the listed emulation hosts such a step ran on or acted toward (its
  ``target``), one Graph ``runHuntingQuery`` per host per pass
  (ThreatHunting.Read.All): it resolves the host's ``DeviceName`` (bare or FQDN)
  to device ids in the same KQL, and reads ``DeviceEvents`` of the rule's two
  action types started by ``WmiPrvSE.exe``, from 7 days and 1 hour before the
  earliest step through the latest step's end;
- never when Stop is on (``rollout._stopped``), and never for the map.

What it read is kept on the run (``workflow_runs.event_blocks``), never as a
Finding: ``rows`` (blocks and audit rows, the shape of a Finding's
``entity_context.blocked``) and ``steps`` (per WMI step, read and when, or why
not). The run's emulation episode carries both to the coverage read, which ties
them with ``coverage.tie_blocks``. Not yet run against a real Defender tenant.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select, update

from core.storage.connection import get_db_manager
from core.storage.models import WorkflowRun

logger = logging.getLogger(__name__)

TECHNIQUE = "T1047"
SOURCE = "microsoft_defender"
# The rule's two action types: a block, and an audit-mode record (history only).
_ACTIONS = ("AsrPsexecWmiChildProcessBlocked", "AsrPsexecWmiChildProcessAudited")
WORDS = dict(zip((a.casefold() for a in _ACTIONS), ("blocked", "audited")))
LOOKBACK = timedelta(days=7)  # what makes a program unusual for the host
BEFORE = timedelta(hours=1)  # "blocked earlier in this hour"
ROW_CAP = 10_000  # newest first; a full answer was not read in full
CALL_S = 60.0

NOT_CONNECTED = "Microsoft Defender is not connected"
NOT_FOUND = "the host is not found in Defender"
MANY = "the host matches more than one onboarded device in Defender"
OLD = "the run is older than the search covers (a day)"
STOPPED = "Stop is on: Vigil's own searches are halted"
NOT_YET = (
    "not read yet: the hourly pass reads a step from 30 minutes after its end, "
    "until its run is a day old"
)
UNMATCHED = "Vigil did not match the program to the test"
UNVERIFIED = "unverified: not yet run against a real Microsoft Defender tenant"


def _utc(value: Any) -> Optional[datetime]:
    from core.detections.inventory import catalog

    return catalog._when(value)


def step_key(technique: Any, hostname: Any, started_at: Any) -> str:
    """One WMI step's key in the column: technique, host and start (UTC)."""
    at = _utc(started_at)
    return "|".join(
        [
            str(technique or "").strip().upper(),
            str(hostname or "").strip().lower(),
            at.astimezone(timezone.utc).isoformat() if at else "",
        ]
    )


def _wmi_steps(episode: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        step
        for row in episode.get("payload", {}).get("techniques") or []
        if isinstance(row, dict)
        and str(row.get("technique_id") or "").strip().upper() == TECHNIQUE
        for step in row.get("steps") or []
        if isinstance(step, dict)
    ]


_KINDS = {
    "timeout": "no answer in time",
    "unreachable": "could not be reached",
    "parse": "an unreadable answer",
}


def _failure(exc: Any, signing_in: bool = False) -> str:
    """Why a read did not run, from a ``MachineReadError``: never "nothing blocked"."""
    status = getattr(exc, "status_code", None)
    kind = getattr(exc, "kind", "error")
    if kind == "no_credential":
        return NOT_CONNECTED
    what = f"HTTP {status}" if kind == "http" else _KINDS.get(kind, kind)
    if signing_in:
        return f"the sign-in to Microsoft Defender failed ({what}); tried again on the next pass"
    if status == 403:
        return (
            "Microsoft Defender refused the search (HTTP 403): the "
            "ThreatHunting.Read.All permission may be missing"
        )
    what = "rate limited, HTTP 429" if status == 429 else what
    return (
        f"the call to Microsoft Defender failed ({what}); tried again on the next pass"
    )


def _kql(host: str, start: datetime, end: datetime) -> str:
    """One host's devices and the rule's WMI-started rows in [start, end]."""
    bare = host.split(".", 1)[0]
    actions = ", ".join(json.dumps(a) for a in _ACTIONS)
    return (
        f"let host = {json.dumps(host)};\n"
        f"let bare = {json.dumps(bare)};\n"
        # Each device's latest onboarding state: a reimaged machine's old id, or
        # one only discovered, is not a second device.
        "let devices = DeviceInfo | where Timestamp > ago(30d)"
        " | where DeviceName =~ host or DeviceName =~ bare"
        ' or DeviceName startswith strcat(bare, ".")'
        " | summarize arg_max(Timestamp, OnboardingStatus) by DeviceId"
        ' | where OnboardingStatus == "Onboarded" | project DeviceId;\n'
        "let events = DeviceEvents"
        f" | where Timestamp between (datetime({_kdt(start)}) .. datetime({_kdt(end)}))"
        f" | where ActionType in ({actions})"
        ' | where InitiatingProcessFileName =~ "WmiPrvSE.exe"'
        " | where DeviceId in (devices)"
        f" | top {ROW_CAP} by Timestamp desc"
        ' | project Row = "event", Timestamp, DeviceName, ActionType, FileName,'
        " ProcessCommandLine;\n"
        'union (devices | summarize Devices = count() | extend Row = "devices"), events'
    )


def _kdt(at: datetime) -> str:
    return at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read(
    defender: Any, host: str, start: datetime, end: datetime
) -> Tuple[Optional[str], List[Dict[str, Any]], datetime]:
    """(why not, the rows, read in full from) for one host. Rows name the listed
    host as their device, as the step does."""
    from core.integrations.microsoft_defender.ingestion import MachineReadError

    try:
        found = defender.hunting_query(_kql(host, start, end), CALL_S)
    except MachineReadError as exc:
        return _failure(exc), [], start
    parse = _failure(MachineReadError("parse"))
    if not all(isinstance(r, dict) for r in found):
        return parse, [], start
    found = [{str(k).casefold(): v for k, v in r.items()} for r in found]
    counted = [r.get("devices") for r in found if r.get("row") == "devices"]
    if len(counted) != 1 or isinstance(counted[0], bool):
        return parse, [], start
    if not isinstance(counted[0], int):
        return parse, [], start
    if counted[0] == 0:
        return NOT_FOUND, [], start
    if counted[0] > 1:
        return MANY, [], start
    rows = []
    for r in (r for r in found if r.get("row") == "event"):
        at = _utc(r.get("timestamp"))
        word = WORDS.get(str(r.get("actiontype") or "").casefold())
        if at is None or word is None:
            return parse, [], start
        rows.append(
            {
                "source": SOURCE,
                "word": word,
                "kind": "process",
                "program": r.get("filename") or None,
                "command": r.get("processcommandline") or None,
                "device": host,
                "device_name": r.get("devicename") or None,
                "at": at.isoformat(),
                "techniques": [TECHNIQUE],
            }
        )
    # Capped: only what is newer than the oldest row read was read in full.
    full_from = min(_utc(r["at"]) for r in rows) if len(rows) >= ROW_CAP else start
    return None, rows, full_from  # type: ignore[return-value]


def search(episodes: List[Dict[str, Any]], now: datetime) -> Dict[str, Any]:
    """Read the rule's rows for each compose run's ready WMI steps and store them
    on the run. ``episodes`` are the pass's compose runs in RUNS_WINDOW."""
    from core.detections.inventory import rollout
    from core.detections.reconstruction import LAG
    from core.integrations._base.config import missing, resolve
    from core.integrations.microsoft_defender.descriptor import MICROSOFT_DEFENDER
    from core.integrations.microsoft_defender.ingestion import (
        MachineReadError,
        MicrosoftDefenderIngestion,
    )

    report: Dict[str, Any] = {"runs": 0, "hosts": 0, "stopped": False}
    # Per run, its WMI steps past LAG: (key, hosts, start, end).
    ready: Dict[str, List[Tuple[str, List[str], datetime, datetime]]] = {}
    for episode in episodes:
        if episode.get("engagement_id") or episode.get("kind") != "emulation":
            continue
        for step in _wmi_steps(episode):
            start, end = _utc(step.get("started_at")), _utc(step.get("ended_at"))
            host = step.get("hostname")
            if not host or start is None or end is None or end + LAG > now:
                continue
            hosts = [host, *([step["target"]] if step.get("target") else [])]
            ready.setdefault(str(episode["investigation_id"]), []).append(
                (step_key(TECHNIQUE, host, start), hosts, start, end)
            )
    if not ready:
        return report
    report["runs"] = len(ready)
    with get_db_manager().session_scope() as session:
        stored = dict(
            session.execute(
                select(WorkflowRun.run_id, WorkflowRun.event_blocks).where(
                    WorkflowRun.run_id.in_(list(ready))
                )
            ).all()
        )
    # One read per host over every run's range: (why, rows, full from).
    reads: Dict[str, Tuple[Optional[str], List[Dict[str, Any]], datetime]] = {}
    why_all: Optional[str] = None
    if rollout._stopped():  # Stop halts Vigil's own searches
        why_all, report["stopped"] = STOPPED, True
    elif missing(
        resolve(MICROSOFT_DEFENDER), "tenant_id", "client_id", "client_secret"
    ):
        why_all = NOT_CONNECTED
    else:
        defender = MicrosoftDefenderIngestion()
        try:
            defender.graph_token(CALL_S)
        except MachineReadError as exc:
            why_all = _failure(exc, signing_in=True)
        span: Dict[str, Tuple[str, datetime, datetime]] = {}
        for steps in ready.values():
            for _, hosts, start, end in steps:
                for host in hosts:
                    name, lo, hi = span.get(host.lower(), (host, start, end))
                    span[host.lower()] = (name, min(lo, start), max(hi, end))
        for low, (name, lo, hi) in ([] if why_all else span.items()):
            if rollout._stopped():
                report["stopped"] = True
                break
            reads[low] = _read(defender, name, lo - LOOKBACK - BEFORE, hi)
            report["hosts"] += 1
    stamp = now.isoformat()
    for run_id, steps in ready.items():
        held = stored.get(run_id) if isinstance(stored.get(run_id), dict) else {}
        rows = [r for r in held.get("rows") or [] if isinstance(r, dict)]
        status = dict(held.get("steps") or {})
        lo = min(s for _, _, s, _ in steps) - LOOKBACK - BEFORE
        hi = max(e for _, _, _, e in steps)
        for low, (why, found, full_from) in reads.items():
            if why or not any(h.lower() == low for _, hs, _, _ in steps for h in hs):
                continue
            # This host's rows replaced by the new read, within this run's range.
            rows = [r for r in rows if str(r.get("device")).lower() != low] + [
                {**r, "history_from": max(full_from, lo).isoformat()}
                for r in found
                if lo <= _utc(r["at"]) <= hi  # type: ignore[operator]
            ]
        for key, hosts, start, _ in steps:
            # Each side's own reason, named by side (never by host: it is exported).
            whys, done, part = [why_all] if why_all else [], [], []
            for side, host in zip(("its host", "its target"), hosts):
                if why_all:  # one reason for the whole pass
                    break
                why, _, full_from = reads.get(host.lower(), (STOPPED, [], start))
                if why:
                    whys.append(f"on {side}: {why}")
                    continue
                done.append(side)
                if full_from > start - LOOKBACK - BEFORE:
                    part.append(
                        f"on {side}, Defender's answer reached {ROW_CAP} rows: only "
                        f"those from {full_from.isoformat()} on were read"
                    )
            if not whys:
                status[key] = {
                    "state": "read",
                    "at": stamp,
                    **({"in_part": part} if part else {}),
                }
            elif (status.get(key) or {}).get("state") != "read":
                status[key] = {
                    "state": "not_read",
                    "why": "; ".join(whys),
                    "at": stamp,
                    **({"read_on": done} if done else {}),
                }
            else:  # an earlier read stands; this pass's failure is said beside it
                status[key] = {
                    **status[key],
                    "retry": {"why": "; ".join(whys), "at": stamp},
                }
        with get_db_manager().session_scope() as session:
            session.execute(
                update(WorkflowRun)
                .where(WorkflowRun.run_id == run_id)
                .values(event_blocks={"rows": rows, "steps": status})
            )
    logger.info("detection rules: Defender WMI blocks read %s", report)
    return report


def stored(run_id: str) -> Optional[Dict[str, Any]]:
    """A run's column, or None for a run never searched."""
    with get_db_manager().session_scope() as session:
        value = session.scalar(
            select(WorkflowRun.event_blocks).where(WorkflowRun.run_id == run_id)
        )
    return value if isinstance(value, dict) else None


def annotate(payload: Dict[str, Any], run_id: str) -> None:
    """Carry the run's column into its episode: each WMI step's read line
    (``event_read``) and the rows (``event_blocks``)."""
    try:
        held = stored(run_id)
    except Exception as exc:  # noqa: BLE001 -- each WMI step says why
        payload["event_blocks"] = {
            "error": f"the blocks Defender recorded without an alert could not be read: {exc}"
        }
        return
    if not held:
        return
    status = held.get("steps") or {}
    for step in _wmi_steps({"payload": payload}):
        line = status.get(
            step_key(TECHNIQUE, step.get("hostname"), step.get("started_at"))
        )
        if isinstance(line, dict):
            step["event_read"] = line
    payload["event_blocks"] = {"rows": list(held.get("rows") or [])}
