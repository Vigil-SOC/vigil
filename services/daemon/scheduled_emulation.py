"""The scheduled emulation (#6771).

An hourly scheduler task. When the schedule in the ``emulation`` row is on and
``every_days`` have passed since the last ``scheduled_emulation`` intake row, it
queues one run of the gaps workflow (the MITRE analyst) with no Case, naming the
techniques whose Caught proof is stale or will be before the next run. The run,
its host check and Caught's renewal are the ones an Emulate already uses; this
decides only when a run starts and what it is asked to renew.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import and_, or_, select

from core.response import emulation
from core.storage.connection import get_db_manager
from core.storage.intake_queue import insert_intake_trigger
from core.storage.models import IntakeTrigger, Investigation
from core.storage.models.workflow import LIVE_INVESTIGATION_STATUSES
from core.time import utcnow
from core.workflows.routing import DETECTION_GAPS_WORKFLOW

logger = logging.getLogger(__name__)

TRIGGER = "scheduled_emulation"
_EPOCH = datetime.min.replace(tzinfo=timezone.utc)


async def run_pass() -> Optional[int]:
    """The scheduler task. Blocking reads and the insert run in a worker thread."""
    from core.integrations.mcp.client import process_mcp_client
    from core.integrations.mcp.registry import learn_undialled

    client = process_mcp_client()
    # The daemon dials no server on its own: learn what each enabled one holds,
    # as the API does at boot, so ``blocked`` sees the tools a run is given.
    if client is not None and (await asyncio.to_thread(emulation.read_emulation)).on:
        await learn_undialled(client)
    return await asyncio.to_thread(offer, client)


def _registry(client: Any) -> Any:
    """A registry of the enabled servers whose tools this process knows."""
    from core.integrations.mcp.registry import MCPRegistry, register_connected

    registry = MCPRegistry()
    if client is not None:
        for name, on in client.mcp_service.get_all_enabled_states().items():
            if on:
                register_connected(registry, client, name)
    return registry


def _rows():
    return select(IntakeTrigger).where(
        IntakeTrigger.kind == "schedule",
        IntakeTrigger.payload["trigger_type"].astext == TRIGGER,
    )


def _unfinished() -> bool:
    """An earlier scheduled emulation is still queued, or its run is not finished
    (working, paused or waiting on a person)."""
    with get_db_manager().session_scope() as session:
        stmt = (
            _rows()
            .outerjoin(
                Investigation,
                Investigation.investigation_id == IntakeTrigger.investigation_id,
            )
            .where(
                or_(
                    IntakeTrigger.state == "queued",
                    and_(
                        IntakeTrigger.state == "launched",
                        Investigation.status.in_(LIVE_INVESTIGATION_STATUSES),
                    ),
                )
            )
            .limit(1)
        )
        return session.execute(stmt).first() is not None


def _last_named() -> Dict[str, datetime]:
    """Each technique a past scheduled emulation named, and when it last did."""
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            _rows().with_only_columns(IntakeTrigger.created_at, IntakeTrigger.payload)
        ).all()
    named: Dict[str, datetime] = {}
    for created, payload in rows:
        at = created.replace(tzinfo=timezone.utc)
        for t in (payload or {}).get("techniques") or ():
            if isinstance(t, str) and (t not in named or at > named[t]):
                named[t] = at
    return named


def due_techniques(every_days: int, count: int) -> List[str]:
    """Caught techniques whose newest pass is stale by the next run: never named
    by a scheduled emulation first, then the one named longest ago, then the
    oldest pass."""
    from core.detections.inventory.catalog import _when
    from core.detections.inventory.coverage import coverage

    read = coverage()
    horizon = datetime.now(timezone.utc) + timedelta(days=every_days)
    max_age = timedelta(days=read["caught_max_days"])
    due = {
        row["technique"]: at
        for row in read["techniques"]
        if row["caught"] > 0
        and (at := _when(row.get("caught_at"))) is not None
        and at + max_age < horizon
    }
    named = _last_named()
    order = sorted(due, key=lambda t: (t in named, named.get(t, _EPOCH), due[t], t))
    return order[:count]


def hypothesis(techniques: List[str], hosts: List[str]) -> str:
    return (
        f"The Caught proof of {', '.join(techniques)} is stale or will be before "
        "the next scheduled emulation. Read the attack-emulation skill, then emulate "
        f"each technique on the listed hosts ({', '.join(hosts)}) to renew its "
        "Caught proof. Name in the report any technique the emulator does not hold."
    )


def offer(client: Any = None) -> Optional[int]:
    """Queue the scheduled emulation when it is due; the intake row id, or None."""
    from services.daemon.scheduler import _last_scheduled_at

    settings = emulation.read_stored()
    if not settings.on:
        return None
    last = _last_scheduled_at(DETECTION_GAPS_WORKFLOW, TRIGGER, strict=True)
    if last is not None and utcnow() - last < timedelta(days=settings.every_days):
        return None
    if why := emulation.blocked(settings, _registry(client)):
        logger.info("Scheduled emulation not started: %s", why)
        return None
    if _unfinished():
        logger.info("Scheduled emulation not started: the last one is unfinished")
        return None
    techniques = due_techniques(settings.every_days, settings.techniques)
    if not techniques:
        logger.info(
            "Scheduled emulation not started: no caught technique is stale "
            "within %d days",
            settings.every_days,
        )
        return None
    queued = insert_intake_trigger(
        kind="schedule",
        priority="low",
        payload={
            "workflow_id": DETECTION_GAPS_WORKFLOW,
            "trigger_type": TRIGGER,
            "no_case": True,
            "finding_ids": [],
            "techniques": techniques,
            "hypothesis": hypothesis(techniques, list(settings.hosts)),
        },
    )
    logger.info(
        "Queued a scheduled emulation (intake row %s): %s",
        queued,
        ", ".join(techniques),
    )
    return queued
