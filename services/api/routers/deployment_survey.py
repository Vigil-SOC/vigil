"""Upload and read the Deployment Survey the Day 1 Report's Deployment Hardening
module scores (#5533).

The survey comes from ``vigil-support.sh survey``. Only the latest is kept, in
one ``system_config`` row. It is an attack-surface map, so both endpoints need
``platform.write`` and the trail records only the file's SHA-256, size and mode.
"""

from __future__ import annotations

import os
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel

from core.auth import trail_events
from core.auth.current_user import get_current_user
from core.auth.permissions import permission_gate
from core.reporting import deployment_survey
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import User

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/deployment-survey",
    tags=["deployment-survey"],
    auth=Auth.REQUIRED,
)


class SurveyStatus(BaseModel):
    present: bool
    collected_utc: Optional[str] = None
    uploaded_at: Optional[str] = None
    mode: Optional[str] = None
    host: Optional[str] = None
    cluster: Optional[str] = None
    namespace: Optional[str] = None
    vigil_version: Optional[str] = None
    elevated: Optional[bool] = None
    wsl2: Optional[bool] = None
    # Written by another Vigil version: the report reads it as not checked.
    stale: bool = False
    sha256: Optional[str] = None


@router.get(
    "", response_model=SurveyStatus, dependencies=[permission_gate("platform.write")]
)
def get_survey(session: UnitOfWorkSession):
    """When the stored survey was collected, and where it is from."""
    return deployment_survey.summary(deployment_survey.stored(session))


@router.post(
    "", response_model=SurveyStatus, dependencies=[permission_gate("platform.write")]
)
def upload_survey(
    session: UnitOfWorkSession,
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
):
    """Replace the stored survey with ``file``, after every check passes.

    The reply is the refusal reason, a fixed sentence, on a 4xx."""
    size = file.file.seek(0, os.SEEK_END)
    file.file.seek(0)
    if size > deployment_survey.MAX_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"The file is over {deployment_survey.MAX_BYTES // 1024} KB.",
        )
    raw = file.file.read(deployment_survey.MAX_BYTES + 1)
    try:
        survey = deployment_survey.parse(raw)
    except deployment_survey.Refused as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    digest = deployment_survey.sha256(raw)
    deployment_survey.store(session, survey, digest)
    # No host, cluster or namespace name goes on the trail.
    trail_events.record(
        session,
        "deployment_survey.uploaded",
        actor=user.principal_id,
        sha256=digest,
        bytes=len(raw),
        mode=survey["mode"],
    )
    return deployment_survey.summary(deployment_survey.stored(session))
