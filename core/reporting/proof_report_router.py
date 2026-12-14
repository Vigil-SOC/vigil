"""Proof Report: the latest record, the status line, and an on-demand run.

Read under ``platform.read``. Running one takes ``platform.write``, at any
time, with or without a declared start. The stored record stays complete;
``_present`` leaves out a module the caller cannot read.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from core.auth.permissions import require_permission
from core.reporting.checks import PAIRING, TUNING_PROGRESS, VALUE
from core.reporting.day1 import PROOF_ON_DEMAND
from core.reporting.day1_router import HistoryCappedRecheck, UnknownModule
from core.reporting.production import notify_finished, read_record
from core.reporting.production_report_router import ProductionReportStatus
from core.reporting.proof import KIND, begin_on_demand, finish, status
from core.reporting.proof_pairing import present as present_pairing
from core.reporting.proof_tuning import present as present_tuning_progress
from core.reporting.proof_value import present as present_value
from core.routing import Auth, RouterMeta
from core.storage.models import User

logger = logging.getLogger(__name__)

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/proof-report",
    tags=["proof-report"],
    auth=Auth.REQUIRED,
)


class ProofReport(BaseModel):
    id: str
    run_id: str
    recorded_at: str
    started_at: str
    trigger: Literal["proof", "proof_on_demand"]
    actor_id: Optional[str] = None
    actor_name: Optional[str] = None
    vigil_version: str
    preface: Optional[str] = None
    modules: List[str]
    withheld: List[str]
    # Modules on this record that this release doesn't have. Not withheld.
    unknown_modules: List[UnknownModule] = Field(default_factory=list)
    # evidence["proof"]: the start in force, the edition, any skipped edition.
    evidence: Dict[str, Any] = Field(default_factory=dict)
    history_capped_recheck: Optional[HistoryCappedRecheck] = None


def _report(user_id: str, record_id: Optional[str]) -> ProofReport:
    body = read_record(user_id, record_id, KIND)
    if body is None:
        raise HTTPException(status_code=404, detail="No Proof Report yet.")
    stored = (body.get("evidence") or {}).get(TUNING_PROGRESS.id)
    if stored is not None:
        # Title text on the section needs automation.read.
        body["evidence"][TUNING_PROGRESS.id] = present_tuning_progress(user_id, stored)
    pairing = (body.get("evidence") or {}).get(PAIRING.id)
    if pairing is not None:
        # Per-pair verdicts and the analysts' tickets are gated per reader.
        body["evidence"][PAIRING.id] = present_pairing(user_id, pairing)
    stored_value = (body.get("evidence") or {}).get(VALUE.id)
    if stored_value is not None:
        # The Case pool of the speed line is a Case close: gated as Case verdicts are.
        body["evidence"][VALUE.id] = present_value(user_id, stored_value)
    return ProofReport.model_validate(body)


@router.get("/status", response_model=ProductionReportStatus)
def proof_report_status(
    _user: User = Depends(require_permission("platform.read")),
) -> ProductionReportStatus:
    """Whether a Proof Report is being written, failed to finish, or is ready."""
    return ProductionReportStatus.model_validate(status())


@router.get("", response_model=ProofReport)
def proof_report(
    record: Optional[str] = Query(None),
    user: User = Depends(require_permission("platform.read")),
) -> ProofReport:
    """The latest Proof Report, or the one named by ``record``."""
    return _report(user.user_id, record)


@router.post("", response_model=ProofReport)
async def run_proof_report(
    user: User = Depends(require_permission("platform.write")),
) -> ProofReport:
    """Run the Proof Report now. Tells the person who started it."""
    run_id = await asyncio.to_thread(begin_on_demand, user.principal_id)
    try:
        record_id = await asyncio.to_thread(
            finish, run_id, PROOF_ON_DEMAND, user.principal_id
        )
    except (
        Exception
    ):  # noqa: BLE001 - the start stays, the page shows it did not complete
        logger.exception("on-demand proof report did not complete")
        raise HTTPException(status_code=500, detail="Internal server error") from None
    await asyncio.to_thread(
        notify_finished, PROOF_ON_DEMAND, user.principal_id, record_id, KIND
    )
    return await asyncio.to_thread(_report, user.user_id, record_id)
