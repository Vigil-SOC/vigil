"""Vulnerability record — versioned contract surface (``/api/v1/vulnerabilities``, #7371).

What a CVE is, read live from each tool bound to ``vulnerability_record``
(``entity_facts.read_vulnerability``): one entry per tool under its own label,
never merged. Data about the flaw, never which hosts carry it. Nothing is
stored. Gated on ``findings.read``, as the entity facts read beside it.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from core.auth.permissions import permission_gate
from core.integrations import entity_facts
from core.routing import Auth, RouterMeta

router = APIRouter()
router.dependencies.append(permission_gate("findings.read"))

ROUTER_META = RouterMeta(
    prefix="/api/v1/vulnerabilities",
    tags=["vulnerabilities"],
    auth=Auth.REQUIRED,
)


class VulnerabilitySource(BaseModel):
    label: str
    # When this tool was read, ISO 8601 UTC.
    read_at: str
    # The fields its binding lists: "not stated" where it gave none.
    fields: Optional[Dict[str, Any]] = None
    # Set instead of fields: "no record of <CVE> at <label>" or "not checked: <reason>".
    record: Optional[str] = None
    unverified: Optional[str] = None


class VulnerabilityRecord(BaseModel):
    cve: str
    # False: no tool is bound, or none bound is set up and switched on.
    set_up: bool
    # "the vulnerability lookup is not set up" when set_up is false.
    record: Optional[str] = None
    sources: List[VulnerabilitySource] = Field(default_factory=list)


@router.get(
    "/{cve}", response_model=VulnerabilityRecord, response_model_exclude_none=True
)
async def get_vulnerability(cve: str):
    try:
        return await entity_facts.read_vulnerability(cve)
    except entity_facts.NotACve as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
