"""A capture of an isolated host, asked of the tool that isolated it (#7656).

An ``isolate_host`` carrier with a ``capture`` part (docs/acts.md, "Carrying a
capture") is asked for a capture of the same vendor ID straight after the act's
answer is recorded. What it says lives on a ``host_capture`` evidence row of the
case: custody "asked", then "arrived" (the package in the case's evidence
directory, hashed), "failed" or "kept in tool". The act's row holds only
``execution_result.capture``. Nothing here changes the act or raises into it.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import time
from typing import Any, Dict, List, Optional

from core.integrations import bindings
from core.time import utcnow

logger = logging.getLogger(__name__)

HOST_CAPTURE = "host_capture"
ASKED, ARRIVED, FAILED, KEPT = "asked", "arrived", "failed", "kept in tool"
NO_CARRIER = "no connected carrier can capture"
# What a practice act records in place of asking (#7216).
WOULD_HAVE_ASKED = "would have asked"
# Who writes the entries after "asked".
VIGIL = "vigil"
_FETCH_TIMEOUT_MS = 60_000
# A waiting capture is read again at most this often per process.
_REREAD_SECONDS = 10.0
_last_read: Dict[int, float] = {}
_ANSWER_CHARS = 2000


def _limit() -> int:
    from core.config import get_settings

    return int(get_settings().max_upload_size_mb) * 1024 * 1024


def _kept(answer: Any) -> Any:
    """A tool's answer as a custody entry keeps it: whole when small (its own
    times included), else its first characters."""
    text = json.dumps(answer, default=str)
    return answer if len(text) <= _ANSWER_CHARS else {"truncated": text[:_ANSWER_CHARS]}


def _field(answer: Any, path: str) -> Any:
    for step in path.split("."):
        answer = answer.get(step) if isinstance(answer, dict) else None
    return answer


def _entry(vendor: Any) -> Optional[Dict[str, Any]]:
    return next(
        (e for e in bindings.carriers(bindings.CAPTURE_ACT) if e["server"] == vendor),
        None,
    )


def _asking(entry: Optional[Dict[str, Any]], registry) -> bool:
    """Whether ``entry`` can capture now: a capture part, its tools connected."""
    if entry is None or not entry.get("capture"):
        return False
    names = set(registry.get_tool_names())
    return all(t in names for t in bindings.capture_tools(entry))


def _wants(action) -> bool:
    from core.response.containment import REQUESTED, _undoes
    from core.response.proposal_targets import DONE_STATE

    state = (action.execution_result or {}).get("state")
    return (
        action.action_type == bindings.CAPTURE_ACT
        and not _undoes(action)
        and action.status == "executed"
        and state in (REQUESTED, DONE_STATE[bindings.CAPTURE_ACT])
    )


def practice(action) -> Optional[Dict[str, Any]]:
    """``execution_result.capture`` for an isolation on practice data: what
    Vigil would have asked, nothing called."""
    from core.response.containment import _vendor_of

    if action.action_type != bindings.CAPTURE_ACT:
        return None
    entry = _entry(_vendor_of(action.parameters or {})[0])
    if entry is None or not entry.get("capture"):
        return {"not_available": NO_CARRIER}
    label = entry["carrier"] or entry["server"]
    return {WOULD_HAVE_ASKED: f"{label} for a capture ({entry['capture']['ask']})"}


async def after_act(action, claims, registry) -> None:
    """Ask for a capture once an isolation's answer is recorded on ``action``.
    Its own try: no outcome here changes the act or raises into it."""
    try:
        if _wants(action):
            await _ask_for_act(action, claims, registry)
    except Exception:  # noqa: BLE001 — the isolation stands either way
        logger.exception("capture after %s not asked", action.action_id)


async def _ask_for_act(action, claims, registry) -> None:
    from core.auth.tool_principal import bound_claims
    from core.integrations.mcp.surface import acting_as
    from core.response.approval_service import ApprovalService, case_ids_for
    from core.response.containment import live_registry

    service = ApprovalService()
    result = action.execution_result or {}
    entry = _entry(result.get("vendor"))
    registry = await live_registry(registry)
    if not _asking(entry, registry):
        await asyncio.to_thread(
            service.note_capture, action.action_id, {"not_available": NO_CARRIER}
        )
        return
    cases = await asyncio.to_thread(case_ids_for, action)
    if not cases:
        await asyncio.to_thread(
            service.note_capture,
            action.action_id,
            {"not_available": "the isolation is on no case to keep a capture on"},
        )
        return
    try:
        with bound_claims(claims), acting_as(getattr(claims, "username", None)):
            capture = await _ask(
                entry,
                registry,
                case_id=cases[0],
                vendor_id=result.get("vendor_id"),
                host=action.target or str(result.get("vendor_id")),
                note=f"Vigil {action.action_id}: capture after {action.title}",
                by=result.get("run_by") or VIGIL,
                permitted=result.get("permitted") or {},
                action_id=action.action_id,
            )
    except Exception as exc:  # noqa: BLE001 — said on the act, never raised into it
        logger.exception("capture after %s not recorded", action.action_id)
        capture = {"not_available": f"the capture could not be recorded: {exc}"}
    await asyncio.to_thread(service.note_capture, action.action_id, capture)


async def _ask(
    entry: Dict[str, Any],
    registry,
    *,
    case_id: str,
    vendor_id: Any,
    host: str,
    note: str,
    by: str,
    permitted: Dict[str, Any],
    action_id: Optional[str],
) -> Dict[str, Any]:
    """Call the ask tool and open the evidence row: ``{evidence_id}``, or
    ``{not_available: <the tool's words>}`` and no row when it refused."""
    from core.response.containment import _ACT_TIMEOUT_MS, _call

    part = entry["capture"]
    ask = bindings.catalogue_name(entry["server"], part["ask"])
    asked_at = utcnow().isoformat()
    answer, error = await _call(
        registry,
        ask,
        {entry["id_arg"]: vendor_id, entry["note_arg"]: note},
        action_id,
        _ACT_TIMEOUT_MS,
    )
    if error:
        return {"not_available": str(error)}
    return await asyncio.to_thread(
        _open_row,
        entry,
        answer or {},
        case_id=case_id,
        vendor_id=vendor_id,
        host=host,
        by=by,
        permitted=permitted,
        action_id=action_id,
        asked_at=asked_at,
    )


def _open_row(
    entry, answer, *, case_id, vendor_id, host, by, permitted, action_id, asked_at
):
    from core.cases.case_evidence_service import CaseEvidenceService

    part = entry["capture"]
    handle = _field(answer, part["handle"])
    if handle in (None, ""):
        return {"not_available": f"{part['ask']} answered no {part['handle']}"}
    label = entry["carrier"] or entry["server"]
    flat = lambda t: bindings.catalogue_name(entry["server"], t)  # noqa: E731
    evidence = CaseEvidenceService().add_evidence(
        case_id=case_id,
        evidence_type=HOST_CAPTURE,
        name=f"Capture of {host}"[:200],
        collected_by=by,
        description=f"A capture of {host} asked of {label} after it was isolated",
        source=label,
        custody={
            "action": ASKED,
            "notes": f"Asked {label} for a capture of {host}",
            "permitted": permitted,
            "carrier": label,
            "server": entry["server"],
            "ask_tool": flat(part["ask"]),
            "read_tool": flat(part["read"]["tool"]),
            "fetch_tool": flat(part["fetch"]["tool"]),
            "capture": part,
            "handle": handle,
            "vendor_id": vendor_id,
            "action_id": action_id,
            "asked_at": asked_at,
            "answered_at": utcnow().isoformat(),
            "answer": _kept(answer),
        },
    )
    if evidence is None:
        raise RuntimeError(f"capture of {host} not recorded on {case_id}")
    return {"evidence_id": evidence.evidence_id}


async def after_direct(tool: str, args: Dict[str, Any], result: Any, claims) -> None:
    """A run's own call of a bound capture ask tool, on a run with a case: the
    same row, polled the same way. No action, approval or count."""
    try:
        entry = next(
            (
                e
                for e in bindings.carriers(bindings.CAPTURE_ACT)
                if e.get("capture")
                and bindings.catalogue_name(e["server"], e["capture"]["ask"]) == tool
            ),
            None,
        )
        if entry is None or claims is None or not claims.run_id:
            return
        await asyncio.to_thread(_open_direct, entry, tool, args, result, claims)
    except Exception:  # noqa: BLE001 — the call has been made either way
        logger.exception("capture asked by %s not recorded", tool)


def _open_direct(entry, tool, args, result, claims) -> None:
    from core.agents.mcp_tools import row_error
    from core.agents.tools_router import _errored, _rows
    from core.cases.case_access import run_case_id
    from core.response.approval_service import accepted_by
    from core.response.ceiling import autonomy_permit, read_ceiling
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        case_id = run_case_id(session, claims.run_id)
    rows = _rows(result)
    if not case_id or _errored(result) or row_error(rows):
        return
    vendor_id = args.get(entry["id_arg"])
    person = claims.username
    _open_row(
        entry,
        next((r for r in rows if isinstance(r, dict)), {}),
        case_id=case_id,
        vendor_id=vendor_id,
        host=str(args.get("target") or vendor_id),
        by=person or f"run {claims.run_id}",
        permitted=(
            accepted_by(person)
            if person
            else autonomy_permit(read_ceiling(), claims.run_id)
        ),
        action_id=None,
        asked_at=utcnow().isoformat(),
    )


# ---- Reading it again --------------------------------------------------------


def _waiting(case_id: Optional[str]) -> List[Dict[str, Any]]:
    """The host_capture rows whose last custody entry is "asked", on open cases
    (one case's with ``case_id``): what each needs to be read again."""
    from sqlalchemy import text

    from core.cases.case_status import CLOSED
    from core.storage.unit_of_work import unit_of_work

    query = (
        "SELECT e.evidence_id, e.case_id, c.status, e.chain_of_custody "
        "FROM case_evidence e JOIN cases c ON c.case_id = e.case_id "
        "WHERE e.evidence_type = :kind "
        "AND e.chain_of_custody -> -1 ->> 'action' = :asked"
        + (" AND e.case_id = :case_id" if case_id else "")
    )
    params = {"kind": HOST_CAPTURE, "asked": ASKED, "case_id": case_id}
    with unit_of_work() as session:
        rows = session.execute(text(query), params).mappings().all()
    out = []
    for row in rows:
        if row["status"] == CLOSED:
            # The seal holds (#6967): a capture still asked on a closed case is
            # left at "asked" and not read again.
            logger.debug(
                "capture %s on closed case %s left at asked",
                row["evidence_id"],
                row["case_id"],
            )
            continue
        out.append(
            {
                "evidence_id": row["evidence_id"],
                "case_id": row["case_id"],
                "asked": row["chain_of_custody"][-1],
            }
        )
    return out


async def poll(registry=None, case_id: Optional[str] = None) -> int:
    """Read each waiting capture again (one case's with ``case_id``) and record
    what it says. One failing never stops the rest. Returns how many changed."""
    from core.response.containment import live_registry

    try:
        waiting = await asyncio.to_thread(_waiting, case_id)
    except Exception:  # noqa: BLE001 — read again on the next pass
        logger.exception("waiting captures not read")
        return 0
    now = time.monotonic()
    due = [
        w
        for w in waiting
        if now - _last_read.get(w["evidence_id"], -1e9) >= _REREAD_SECONDS
    ]
    if not due:
        return 0
    for w in due:
        _last_read[w["evidence_id"]] = now
    registry = await live_registry(registry)
    done = await asyncio.gather(
        *(_reread(w, registry) for w in due), return_exceptions=True
    )
    for w, one in zip(due, done):
        if isinstance(one, BaseException):
            logger.error("capture %s not read again", w["evidence_id"], exc_info=one)
    return sum(1 for one in done if one is True)


async def _reread(waiting: Dict[str, Any], registry) -> bool:
    from core.cases.case_evidence_service import CaseEvidenceService
    from core.response.containment import _call

    asked = waiting["asked"]
    part, handle, action_id = asked["capture"], asked["handle"], asked.get("action_id")
    service = CaseEvidenceService()
    custody = lambda action, notes, **detail: asyncio.to_thread(  # noqa: E731
        service.add_chain_of_custody_entry,
        waiting["case_id"],
        waiting["evidence_id"],
        action,
        VIGIL,
        notes,
        None,
        detail,
        ASKED,
    )
    answer, error = await _call(
        registry,
        asked["read_tool"],
        {part["read"]["arg"]: handle},
        action_id,
        as_data=True,
    )
    if error:
        logger.info("capture %s not read: %s", waiting["evidence_id"], error)
        return False
    state = bindings.read(part["read"]["state"], answer or {})
    if state == "requested":
        return False
    read = {"read_at": utcnow().isoformat(), "answer": _kept(answer)}
    if state == FAILED:
        words = json.dumps(answer, default=str)[:500]
        return await custody(FAILED, f"{asked['carrier']} answered {words}", **read)
    limit = _limit()
    rows, error = await _call(
        registry,
        asked["fetch_tool"],
        {part["fetch"]["arg"]: handle, "max_bytes": limit},
        action_id,
        _FETCH_TIMEOUT_MS,
        every_row=True,
    )
    if error:
        logger.info("capture %s not fetched: %s", waiting["evidence_id"], error)
        return False
    blob = next((r for r in rows if isinstance(r.get("blob"), str)), None)
    place = next((r for r in rows if r.get("location")), None)
    reported = next(
        (r.get("size") for r in rows if isinstance(r.get("size"), int)), None
    )
    if blob is not None:
        # The size the tool reports, else the blob's own, before anything is written.
        size = (
            reported
            if reported is not None
            else len(blob["blob"]) * 3 // 4 - blob["blob"][-2:].count("=")
        )
        if size <= limit:
            try:
                data = base64.b64decode(blob["blob"], validate=True)
            except (binascii.Error, ValueError):
                return await custody(
                    FAILED,
                    f"{asked['fetch_tool']} sent a package that is not base64",
                    **read,
                )
            del blob["blob"]  # the decoded bytes are the one copy kept
            if len(data) <= limit:
                stored = await asyncio.to_thread(
                    service.record_arrival,
                    waiting["case_id"],
                    waiting["evidence_id"],
                    blob.get("name") or "capture",
                    data,
                    VIGIL,
                    {
                        **read,
                        "mime_type": blob.get("mime_type"),
                        "name": blob.get("name"),
                    },
                )
                return stored is not None
        place = place or {"location": blob.get("uri") or f"in {asked['carrier']}"}
        size_words = f" ({size} bytes, over the {limit} byte limit)"
    elif place is not None:
        size_words = ""
    else:
        words = json.dumps(rows, default=str)[:500]
        return await custody(
            FAILED,
            f"{asked['fetch_tool']} answered neither a package nor a location: {words}",
            **read,
        )
    until = place.get("until")
    notes = f"Kept in {asked['carrier']} at {place['location']}{size_words}"
    if until:
        notes += f" until {until}"
    return await custody(KEPT, notes, location=place["location"], until=until, **read)


# ---- What the case shows of it (#7658) ---------------------------------------

OUTCOMES = (ASKED, ARRIVED, FAILED, KEPT)
NOT_AVAILABLE = "not_available"
# A capture recorded on a row the caller can't read, or one no longer there.
UNREADABLE = "unreadable"


def _bytes(n: Any) -> str:
    if not isinstance(n, int):
        return "size not recorded"
    for unit, scale in (("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= scale:
            return f"{n / scale:.1f} {unit} ({n} bytes)"
    return f"{n} bytes"


def row_state(custody: Any, sha256: Optional[str], size: Any) -> Dict[str, Any]:
    """A host_capture row's state: its last asked/arrived/failed/kept entry (an
    access entry after it changes nothing), with what that entry says."""
    custody = custody if isinstance(custody, list) else []
    last = next((e for e in reversed(custody) if e.get("action") in OUTCOMES), None)
    asked = custody[0] if custody else {}
    out: Dict[str, Any] = {
        "state": last["action"] if last else NOT_AVAILABLE,
        "at": last.get("timestamp") if last else None,
        "carrier": asked.get("carrier"),
        "sha256": None,
        "size": None,
        "location": None,
        "until": None,
    }
    if last is None:
        return {**out, "words": "No capture: its record has no custody entry for it"}
    notes = str(last.get("notes") or "")
    if last["action"] == ASKED:
        words = (
            f"Capture asked of {out['carrier'] or 'the tool'}; nothing has arrived yet"
        )
    elif last["action"] == ARRIVED:
        out.update(sha256=sha256 or last.get("sha256"), size=size or last.get("size"))
        words = f"Capture arrived: sha256 {out['sha256']}, {_bytes(out['size'])}"
    elif last["action"] == FAILED:
        words = f"Capture failed: {notes or 'the tool gave no words'}"
    else:
        out.update(location=last.get("location"), until=last.get("until"))
        words = (
            f"Capture {notes[:1].lower()}{notes[1:]}"
            if notes
            else "Capture kept in the tool"
        )
    return {**out, "words": words}


def reading(
    capture: Any, row: Any = None, readable: bool = True
) -> Optional[Dict[str, Any]]:
    """What ``execution_result.capture`` says, for the case page, standing and
    /mcp alike. None when there is no capture key. ``row`` is the host_capture
    evidence row it names, when it names one."""
    if not isinstance(capture, dict) or not capture:
        return None
    base = {
        "evidence_id": capture.get("evidence_id"),
        "reason": None,
        "has_file": False,
        "case_id": None,
    }
    if "evidence_id" in capture:
        if row is None or not readable:
            which = f"(evidence {capture['evidence_id']})"
            words = (
                f"A capture is recorded {which} on a case you can't read"
                if row is not None
                else f"The capture's record {which} can't be found"
            )
            return {
                **base,
                **row_state(None, None, None),
                "state": UNREADABLE,
                "words": words,
            }
        state = row_state(row.chain_of_custody, row.file_hash_sha256, row.file_size)
        # The row's own case: the act may be on several.
        return {
            **base,
            **state,
            "has_file": bool(row.file_path and row.file_hash_sha256),
            "case_id": row.case_id,
        }
    empty = row_state(None, None, None)
    if WOULD_HAVE_ASKED in capture:
        what = capture[WOULD_HAVE_ASKED]
        words = f"Practice data: Vigil would have asked {what}; nothing was called"
        return {**base, **empty, "state": WOULD_HAVE_ASKED, "words": words}
    reason = str(capture.get(NOT_AVAILABLE) or "no reason recorded")
    return {
        **base,
        **empty,
        "state": NOT_AVAILABLE,
        "reason": reason,
        "words": f"No capture: {reason}",
    }


def attach(actions, session=None) -> None:
    """Set ``capture`` on each isolation in ``actions`` that has a capture key:
    one query for the evidence rows they name. Only on rows the caller may read."""
    of = {
        a.action_id: (a.execution_result or {}).get("capture")
        for a in actions
        if a.action_type == bindings.CAPTURE_ACT
    }
    if not of:
        return
    readings = _readings(of, session)
    for a in actions:
        if a.action_id in readings:
            a.capture = readings[a.action_id]


def _readings(of: Dict[str, Any], session=None) -> Dict[str, Any]:
    """``reading`` of each action's capture key, the rows it names read in one
    query on ``session`` (or one of its own)."""
    from core.auth.permissions import may_read_case
    from core.storage.models import Case, CaseEvidence
    from core.storage.unit_of_work import unit_of_work

    named = {k: c.get("evidence_id") for k, c in of.items() if isinstance(c, dict)}
    ids = {i for i in named.values() if i is not None}
    readings: Dict[str, Any] = {}
    with unit_of_work(session) as session:
        rows = {}
        if ids:
            found = (
                session.query(CaseEvidence, Case)
                .join(Case, Case.case_id == CaseEvidence.case_id)
                .filter(
                    CaseEvidence.evidence_id.in_(ids),
                    CaseEvidence.evidence_type == HOST_CAPTURE,
                )
            )
            rows = {e.evidence_id: (e, may_read_case(c)) for e, c in found.all()}
        # Read inside the session: the rows' columns are not loaded after it.
        for key, capture in of.items():
            row, ok = rows.get(named.get(key), (None, True))
            readings[key] = reading(capture, row, ok)
    return readings
