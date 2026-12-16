"""Advanced Case Search API endpoints."""

from typing import Optional

from fastapi import APIRouter, Query

from core.auth.permissions import permission_gate
from core.cases.case_search_service import CaseSearchService
from core.routing import Auth, RouterMeta
from core.storage.case_repository import CaseRepository
from core.storage.unit_of_work import unit_of_work

router = APIRouter()
router.dependencies.append(permission_gate("cases.read"))

ROUTER_META = RouterMeta(
    prefix="/api/cases/search",
    tags=["case-search"],
    auth=Auth.REQUIRED,
)
search_service = CaseSearchService()


@router.get("/full-text")
def full_text_search(
    query: str,
    search_comments: bool = True,
    search_evidence: bool = True,
    limit: int = Query(50, ge=1, le=1000),
):
    """
    Full-text search across cases and related entities.

    Args:
        query: Search query
        search_comments: Include comments
        search_evidence: Include evidence
        limit: Maximum results

    Returns:
        Search results grouped by type
    """
    results = search_service.search_full_text(
        query, search_comments, search_evidence, limit
    )
    return results


@router.get("/by-ioc")
def search_by_ioc(
    ioc_value: str,
    ioc_type: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
):
    """
    Find cases containing a specific IOC.

    Args:
        ioc_value: IOC value to search
        ioc_type: Optional IOC type filter
        limit: Maximum cases

    Returns:
        Cases containing the IOC, and how many restricted cases were hidden
    """
    with unit_of_work() as session:
        cases = search_service.search_by_ioc(
            ioc_value, ioc_type, limit, session=session
        )
        return {
            "cases": cases,
            "restricted_not_counted": CaseRepository(session).hidden_count(),
        }
