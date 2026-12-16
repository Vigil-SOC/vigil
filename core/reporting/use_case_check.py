"""Use case check (#6050): every shipped scenario on the install's investigation model.

A person starts it. The agent service lists its scenarios and runs each one in
memory (services/agent/use-case-check.ts); this module drives that at
concurrency 2, as Investigation Replay drives its cases, and keeps the result as
a Report Record with trigger ``use_case_check``. The run row says why a check
ended with no record. One check runs at a time. Nothing here changes the model
assignment, and the change since the previous check is worked out on read.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime, timedelta
from typing import Any, Optional

import httpx
from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Session

from core.agents.projections import _headers, agent_route
from core.llm import target
from core.reporting.day1 import _actor_name, _iso
from core.reporting.investigation_replay import (
    CONCURRENCY,
    STALE,
    WALL,
    WALL_S,
    _record_calls,
)
from core.storage.models import ReportRecord, ReportRun
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow
from core.version import __version__

logger = logging.getLogger(__name__)

USE_CASE_CHECK = "use_case_check"
NO_CHECK = "No use case check yet."
RUNNING = "A use case check is already running."
_LOCK = 6050
# A scenario answers within one wall (its request times out there); past that and a
# margin for the answer to land, a check that has not moved is stale.
_QUIET = WALL + timedelta(minutes=5)
# The agent cuts a scenario off at its wall and then answers "stopped"; wait past it.
_ANSWER_S = WALL_S + 120
# Held until done, so a running check is not collected mid-run.
_tasks: set[asyncio.Task] = set()


def _open(session: Session) -> list[ReportRun]:
    """Check runs with no record and no reason: running, or stopped without a word."""
    return (
        session.query(ReportRun)
        .outerjoin(ReportRecord, ReportRecord.run_id == ReportRun.run_id)
        .filter(
            ReportRun.trigger == USE_CASE_CHECK,
            ReportRecord.record_id.is_(None),
            ReportRun.reason.is_(None),
        )
        .order_by(ReportRun.started_at.desc())
        # Locked, so a drive's progress cannot land between this read and a stale mark.
        .with_for_update(of=ReportRun)
        .all()
    )


def _stale(run: ReportRun, now: datetime) -> bool:
    return now - (run.progressed_at or run.started_at) >= _QUIET


def begin(actor_id: str) -> tuple[str, str, str, Optional[str]]:
    """Resolve the model and claim the one check. Returns (run_id, provider_type,
    model, effort): the investigation assignment's effort, None for the model's own.

    Nothing is written when no model resolves or a check is already running.
    """
    resolved = target.resolve_component("investigation")
    if resolved is None:
        raise HTTPException(status_code=503, detail=target.NO_PROVIDER_DETAIL)
    provider_type, model = resolved
    effort = target.resolve_effort("investigation")
    now = utcnow()
    with unit_of_work() as session:
        session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LOCK})
        for run in _open(session):
            if not _stale(run, now):
                raise HTTPException(status_code=409, detail=RUNNING)
            run.reason = STALE
        run_id = str(uuid.uuid4())
        session.add(
            ReportRun(
                run_id=run_id,
                started_at=now,
                trigger=USE_CASE_CHECK,
                actor_id=actor_id,
                progressed_at=now,
            )
        )
    return run_id, provider_type, model, effort


def _owned(session: Session, run_id: str) -> Optional[ReportRun]:
    """The run row, locked, while this drive still owns it."""
    run = (
        session.query(ReportRun)
        .filter(ReportRun.run_id == run_id)
        .with_for_update()
        .one_or_none()
    )
    return run if run is not None and run.reason is None else None


def _progress(run_id: str) -> bool:
    """Note that the check moved. False once it no longer owns its row."""
    with unit_of_work() as session:
        run = _owned(session, run_id)
        if run is None:
            return False
        run.progressed_at = utcnow()
        return True


def _fail(run_id: str, reason: str) -> None:
    with unit_of_work() as session:
        run = _owned(session, run_id)
        if run is not None:
            run.reason = reason
            run.progressed_at = utcnow()


def _record(
    run_id: str,
    actor_id: str,
    provider_type: str,
    model: str,
    effort: Optional[str],
    results: list[dict],
) -> Optional[str]:
    with unit_of_work() as session:
        if _owned(session, run_id) is None:
            return None
        record_id = str(uuid.uuid4())
        session.add(
            ReportRecord(
                record_id=record_id,
                run_id=run_id,
                recorded_at=utcnow(),
                trigger=USE_CASE_CHECK,
                actor_id=actor_id,
                vigil_version=__version__,
                modules=[USE_CASE_CHECK],
                checks=[],
                evidence={
                    USE_CASE_CHECK: {
                        "provider_type": provider_type,
                        "model": model,
                        "effort": effort,
                        "scenarios": results,
                    }
                },
                preface=None,
            )
        )
    return record_id


def _detail(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.text[:300]
    detail = body.get("detail") if isinstance(body, dict) else None
    return str(detail) if detail else response.text[:300]


class HarnessFailure(Exception):
    """The check could not run a scenario: not a scenario outcome."""


async def _list(client: httpx.AsyncClient) -> list[str]:
    try:
        response = await client.get(
            agent_route("/scenarios"), headers=_headers(), timeout=60
        )
    except Exception as exc:  # noqa: BLE001 -- unreachable is the harness's failure
        raise HarnessFailure(f"the agent service could not be reached: {exc}") from exc
    if response.status_code != 200:
        raise HarnessFailure(
            f"the agent service refused the scenarios ({response.status_code}): {_detail(response)}"
        )
    ids = [
        one.get("id")
        for one in (response.json().get("scenarios") or [])
        if isinstance(one, dict) and isinstance(one.get("id"), str)
    ]
    if not ids:
        raise HarnessFailure("the agent service ships no scenarios")
    return ids


def _kept(body: dict[str, Any]) -> dict[str, Any]:
    """One scenario's result as the record keeps it: no calls (they are call rows)."""
    calls = [c for c in body.get("calls") or [] if isinstance(c, dict)]
    return {
        "scenario": body.get("scenario"),
        "use_case": body.get("use_case"),
        "outcome": body.get("outcome"),
        "reason": body.get("reason"),
        "expectations": [
            e for e in body.get("expectations") or [] if isinstance(e, dict)
        ],
        "elapsed_ms": body.get("elapsed_ms"),
        "cost_usd": body.get("cost_usd"),
        # What the harness showed the model each call, held against what it promises.
        "harness": [h for h in body.get("harness") or [] if isinstance(h, dict)],
        "calls": len(calls),
        # A call the ledger could not price leaves cost_usd short of the spend.
        "unpriced": any(
            c.get("usage_reported") is False or not isinstance(c.get("rates"), dict)
            for c in calls
        ),
    }


async def _one(
    client: httpx.AsyncClient,
    scenario: str,
    provider_type: str,
    model: str,
    effort: Optional[str] = None,
) -> dict[str, Any]:
    """One scenario on the named model. No effort sends none: the model's own."""
    request: dict[str, Any] = {
        "provider": provider_type,
        "model": model,
        "profile": target.route_profile(provider_type, model),
    }
    if effort:
        request["effort"] = effort
    try:
        response = await client.post(
            agent_route(f"/scenarios/{scenario}/run"),
            json=request,
            headers=_headers(),
            timeout=_ANSWER_S,
        )
    except Exception as exc:  # noqa: BLE001 -- unreachable is the harness's failure
        raise HarnessFailure(
            f"{scenario}: the agent service did not answer: {exc}"
        ) from exc
    if response.status_code != 200:
        raise HarnessFailure(
            f"{scenario}: the agent service refused the run ({response.status_code}): {_detail(response)}"
        )
    body = response.json()
    if not isinstance(body, dict):
        raise HarnessFailure(f"{scenario}: the agent service's answer is not an object")
    return body


async def drive(
    run_id: str,
    actor_id: str,
    provider_type: str,
    model: str,
    effort: Optional[str] = None,
) -> None:
    """Run every scenario at concurrency 2, then write the record or the reason."""
    gate = asyncio.Semaphore(CONCURRENCY)
    results: dict[str, dict[str, Any]] = {}
    failure: Optional[str] = None
    stopped = False

    async def run(client: httpx.AsyncClient, scenario: str) -> None:
        nonlocal failure, stopped
        async with gate:
            # A failed or superseded check starts nothing more; the one in flight
            # finishes and keeps its calls.
            if stopped or failure:
                return
            # Caught here, so the client stays open for the scenario still in flight.
            try:
                body = await _one(client, scenario, provider_type, model, effort)
                # Real money was spent even if the check is failing meanwhile.
                await asyncio.to_thread(
                    _record_calls, f"scenario:{scenario}", body, USE_CASE_CHECK
                )
                results[scenario] = _kept(body)
                if not await asyncio.to_thread(_progress, run_id):
                    stopped = True
            except HarnessFailure as exc:
                failure = failure or str(exc)
            except Exception as exc:  # noqa: BLE001 -- ends the check, not the drive
                logger.exception("use case check %s: %s failed", run_id, scenario)
                failure = failure or f"{scenario}: the check failed: {exc}"

    try:
        async with httpx.AsyncClient(timeout=None) as client:
            ids = await _list(client)
            await asyncio.gather(*(run(client, one) for one in ids))
        if failure:
            raise HarnessFailure(failure)
        if not stopped:
            kept = [results[one] for one in ids]
            await asyncio.to_thread(
                _record, run_id, actor_id, provider_type, model, effort, kept
            )
    except HarnessFailure as exc:
        logger.warning("use case check %s did not complete: %s", run_id, exc)
        await asyncio.to_thread(_fail, run_id, str(exc))
    except Exception as exc:  # noqa: BLE001 -- the row has to leave running
        logger.exception("use case check %s failed", run_id)
        await asyncio.to_thread(_fail, run_id, f"the check failed: {exc}")


async def start(actor_id: str) -> dict[str, Any]:
    """Claim the check and run it in the background. Returns the run and its model."""
    run_id, provider_type, model, effort = await asyncio.to_thread(begin, actor_id)
    task = asyncio.create_task(drive(run_id, actor_id, provider_type, model, effort))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return {
        "run_id": run_id,
        "provider_type": provider_type,
        "model": model,
        "effort": effort,
        "status": await asyncio.to_thread(status),
    }


def status() -> dict[str, Any]:
    """A check running, the latest that ended with no record and why, and the latest record."""
    now = utcnow()
    with unit_of_work() as session:
        latest = (
            session.query(ReportRecord)
            .filter(ReportRecord.trigger == USE_CASE_CHECK)
            .order_by(ReportRecord.recorded_at.desc())
            .first()
        )
        unfinished = (
            session.query(ReportRun)
            .outerjoin(ReportRecord, ReportRecord.run_id == ReportRun.run_id)
            .filter(
                ReportRun.trigger == USE_CASE_CHECK,
                ReportRecord.record_id.is_(None),
            )
            .order_by(ReportRun.started_at.desc())
            .all()
        )
        running = next(
            (r for r in unfinished if r.reason is None and not _stale(r, now)), None
        )
        ended = next(
            (
                r
                for r in unfinished
                if r is not running
                and (latest is None or r.started_at > latest.recorded_at)
            ),
            None,
        )
        return {
            "running_since": _iso(running.started_at) if running else None,
            "incomplete_since": _iso(ended.started_at) if ended else None,
            "incomplete_reason": (ended.reason or STALE) if ended else None,
            "latest_id": latest.record_id if latest else None,
            "latest_at": _iso(latest.recorded_at) if latest else None,
        }


def _key(expectation: dict[str, Any]) -> str:
    """An expectation as written, without what the run saw."""
    return json.dumps(
        {k: v for k, v in expectation.items() if k not in ("held", "saw")},
        sort_keys=True,
    )


def _compare(current: dict[str, Any], prior: Optional[dict[str, Any]]) -> None:
    """Mark each scenario and expectation with the previous check's, in place."""
    before = {
        s.get("scenario"): s
        for s in (prior or {}).get("scenarios") or []
        if isinstance(s, dict)
    }
    for scenario in current.get("scenarios") or []:
        was = before.pop(scenario.get("scenario"), None)
        if prior is None:
            scenario["change"] = None
            continue
        if was is None:
            scenario["change"] = {"kind": "new"}
            continue
        held = {_key(e): e.get("held") for e in was.get("expectations") or []}
        moved = 0
        for expectation in scenario.get("expectations") or []:
            key = _key(expectation)
            expectation["was_held"] = held.get(key)
            if key in held and held[key] != expectation.get("held"):
                moved += 1
        same = was.get("outcome") == scenario.get("outcome") and moved == 0
        scenario["change"] = {
            "kind": "unchanged" if same else "changed",
            "prior_outcome": was.get("outcome"),
        }
    # Scenarios the previous check ran and this one did not.
    current["not_run"] = [
        {"scenario": s.get("scenario"), "use_case": s.get("use_case")}
        for s in before.values()
    ]


def read_record(record_id: Optional[str]) -> Optional[dict[str, Any]]:
    """One check record, or the latest, with the change since the check before it."""
    with unit_of_work() as session:
        query = session.query(ReportRecord).filter(
            ReportRecord.trigger == USE_CASE_CHECK
        )
        if record_id:
            record = query.filter(ReportRecord.record_id == record_id).one_or_none()
        else:
            record = query.order_by(ReportRecord.recorded_at.desc()).first()
        if record is None:
            return None
        prior = (
            query.filter(ReportRecord.recorded_at < record.recorded_at)
            .order_by(ReportRecord.recorded_at.desc())
            .first()
        )
        run = session.get(ReportRun, record.run_id)
        check = dict((record.evidence or {}).get(USE_CASE_CHECK) or {})
        check["scenarios"] = [
            {**s, "expectations": [dict(e) for e in s.get("expectations") or []]}
            for s in check.get("scenarios") or []
            if isinstance(s, dict)
        ]
        prior_check = (prior.evidence or {}).get(USE_CASE_CHECK) if prior else None
        _compare(check, prior_check)
        return {
            "id": record.record_id,
            "run_id": record.run_id,
            "recorded_at": _iso(record.recorded_at),
            "started_at": _iso(run.started_at if run else record.recorded_at),
            "trigger": record.trigger,
            "actor_id": record.actor_id,
            "actor_name": _actor_name(session, record.actor_id),
            "vigil_version": record.vigil_version,
            "provider_type": check.get("provider_type"),
            "model": check.get("model"),
            "effort": check.get("effort"),
            "scenarios": check["scenarios"],
            "not_run": check.get("not_run") or [],
            "compared": (
                {
                    "id": prior.record_id,
                    "recorded_at": _iso(prior.recorded_at),
                    "provider_type": prior_check.get("provider_type"),
                    "model": prior_check.get("model"),
                }
                if prior is not None and isinstance(prior_check, dict)
                else None
            ),
        }
