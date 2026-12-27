"""
Case Search Service - Advanced search and filtering.

Handles full-text search, complex queries, and saved searches.
"""

import logging
from datetime import datetime
from typing import Dict, List, Optional

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from core.auth.permissions import case_read_clause
from core.cases.assignee import with_owner_state
from core.cases.case_matcher import match_cases
from core.storage.case_repository import CaseRepository
from core.storage.models import Case, CaseComment, CaseEvidence
from core.storage.schemas import CaseSchema
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)


def _matched_cases(session: Session, case_ids, limit: int) -> List[Case]:
    """The readable cases among ``case_ids``, most recently updated first."""
    return (
        session.query(Case)
        .filter(Case.case_id.in_(list(case_ids)), case_read_clause())
        .order_by(Case.updated_at.desc(), Case.case_id)
        .limit(limit)
        .all()
    )


class CaseSearchService:
    """Service for searching cases."""

    def __init__(self):
        """Initialize the search service."""

    def search_cases(
        self,
        query_text: Optional[str] = None,
        status: Optional[List[str]] = None,
        priority: Optional[List[str]] = None,
        assignee: Optional[List[str]] = None,
        unassigned: bool = False,
        tags: Optional[List[str]] = None,
        mitre_techniques: Optional[List[str]] = None,
        created_after: Optional[datetime] = None,
        created_before: Optional[datetime] = None,
        updated_after: Optional[datetime] = None,
        updated_before: Optional[datetime] = None,
        has_sla_breach: Optional[bool] = None,
        limit: int = 100,
        offset: int = 0,
        wide: bool = False,
        session: Optional[Session] = None,
    ) -> Dict:
        """
        Search cases with advanced filters.

        Args:
            query_text: Full-text search query
            status: List of statuses to filter by
            priority: List of priorities to filter by
            assignee: List of assignees to filter by
            tags: List of tags (case must have all)
            mitre_techniques: List of MITRE techniques
            created_after: Created after date
            created_before: Created before date
            updated_after: Updated after date
            updated_before: Updated before date
            has_sla_breach: Filter by SLA breach status
            limit: Maximum results to return
            offset: Results offset for pagination
            wide: Match the text with ``match_cases`` (title, description, case ID,
                indicators); the result then carries ``reasons`` and ``indicators_searched``
            session: Database session (optional)

        Returns:
            Dictionary with results and metadata
        """
        with unit_of_work(session) as session:
            extra: Dict = {}
            case_ids = None
            if wide and (query_text or "").strip():
                # The matcher decided the text; the repository only narrows its ids.
                found = match_cases(session, query_text)
                case_ids, query_text = list(found.reasons), None
                extra = {
                    "reasons": found.reasons,
                    "indicators_searched": found.indicators_searched,
                }
            elif wide:
                extra = {"reasons": {}, "indicators_searched": True}
            cases, total_count = CaseRepository(session).search(
                case_ids=case_ids,
                query_text=query_text,
                status=status,
                priority=priority,
                assignee=assignee,
                unassigned=unassigned,
                tags=tags,
                mitre_techniques=mitre_techniques,
                created_after=created_after,
                created_before=created_before,
                updated_after=updated_after,
                updated_before=updated_before,
                has_sla_breach=has_sla_breach,
                limit=limit,
                offset=offset,
            )

            return {
                "results": with_owner_state(session, CaseSchema.dump_many(cases)),
                "total": total_count,
                "limit": limit,
                "offset": offset,
                "has_more": (offset + len(cases)) < total_count,
                "restricted_not_counted": CaseRepository(session).hidden_count(),
                **extra,
            }

    def search_full_text(
        self,
        query_text: str,
        search_comments: bool = True,
        search_evidence: bool = True,
        limit: int = 50,
        session: Optional[Session] = None,
    ) -> Dict:
        """
        Perform full-text search across cases and related entities.

        Args:
            query_text: Search query
            search_comments: Include comments in search
            search_evidence: Include evidence in search
            limit: Maximum results
            session: Database session (optional)

        Returns:
            Dictionary with search results, and ``restricted_not_counted``: the restricted cases
            the reader may not read, never filtered by the query (#4356)
        """
        with unit_of_work(session) as session:
            # A comment or evidence hit counts only inside a case the reader reads.
            readable = select(Case.case_id).where(case_read_clause())
            results = {
                "cases": [],
                "comments": [],
                "evidence": [],
                "restricted_not_counted": CaseRepository(session).hidden_count(),
            }

            # Search cases: indicators are search_by_ioc's, not this branch's.
            cases = _matched_cases(
                session,
                match_cases(session, query_text, indicators=False).reasons,
                limit,
            )

            results["cases"] = [
                {
                    "case_id": case.case_id,
                    "title": case.title,
                    "description": case.description,
                    "match_type": "case",
                }
                for case in cases
            ]

            # Search comments
            if search_comments:
                comments = (
                    session.query(CaseComment)
                    .filter(
                        CaseComment.content.icontains(query_text, autoescape=True),
                        CaseComment.case_id.in_(readable),
                    )
                    .limit(limit)
                    .all()
                )

                results["comments"] = [
                    {
                        "case_id": comment.case_id,
                        "comment_id": comment.comment_id,
                        "author": comment.author,
                        "content": comment.content,
                        "match_type": "comment",
                    }
                    for comment in comments
                ]

            # Search evidence
            if search_evidence:
                evidence_items = (
                    session.query(CaseEvidence)
                    .filter(
                        or_(
                            CaseEvidence.name.icontains(query_text, autoescape=True),
                            CaseEvidence.description.icontains(
                                query_text, autoescape=True
                            ),
                        ),
                        CaseEvidence.case_id.in_(readable),
                    )
                    .limit(limit)
                    .all()
                )

                results["evidence"] = [
                    {
                        "case_id": evidence.case_id,
                        "evidence_id": evidence.evidence_id,
                        "name": evidence.name,
                        "description": evidence.description,
                        "match_type": "evidence",
                    }
                    for evidence in evidence_items
                ]

            return results

    def search_by_ioc(
        self,
        ioc_value: str,
        ioc_type: Optional[str] = None,
        limit: int = 100,
        session: Optional[Session] = None,
    ) -> List[Dict]:
        """
        Find cases by a typed value: their title, description, ID, recorded
        indicators, or the indicators their linked alerts name (``match_cases``).

        Args:
            ioc_value: IOC value to search for
            ioc_type: Optional IOC type filter
            limit: Maximum cases returned, most recently updated first
            session: Database session (optional)

        Returns:
            List of cases containing the IOC, each once; restricted cases the
            reader may not read are left out
        """
        with unit_of_work(session) as session:
            matches = match_cases(session, ioc_value, ioc_type=ioc_type).reasons
            results = CaseSchema.dump_many(_matched_cases(session, matches, limit))
            for row in results:
                if matches[row["case_id"]] == {"alert"}:
                    row["match_type"] = "alert"
            return results
