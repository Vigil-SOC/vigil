"""
JIRA Export API - Export cases and remediation to JIRA.

Provides endpoints to export case reports and remediation steps to JIRA.
"""

import logging
from typing import Annotated, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from core.audit import outside, trail
from core.auth.hidden_identities import UNCHECKED, hide_shared
from core.auth.permissions import may_read_case, permission_gate
from core.cases import case_trail
from core.cases.jira_readback import add_link
from core.integrations._base.config import resolve
from core.integrations.jira.descriptor import JIRA
from core.integrations.jira.issues import create_issue
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import Case, User
from services.api.errors import INTERNAL_ERROR_DETAIL
from services.api.middleware.auth import get_current_user

logger = logging.getLogger(__name__)

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["jira-export"],
    auth=Auth.REQUIRED,
)


# Request/Response Models
class JiraExportRequest(BaseModel):
    """JIRA export request."""

    project_key: str
    include_findings: bool = True
    include_timeline: bool = True


class JiraExportResponse(BaseModel):
    """JIRA export response."""

    success: bool
    issue_key: Optional[str] = None
    subtasks_created: int = 0
    url: Optional[str] = None
    error: Optional[str] = None


def _note_jira_outcome(seq, actor, case_id, project_key, outcome, **fields) -> None:
    """Record the outcome. No entry when this push has no intent to answer."""
    if seq is None or actor is None:
        return
    outside.commit_outcome(
        actor,
        outside.JIRA_OUTCOME,
        intent=seq,
        outcome=outcome,
        case_id=case_id,
        project_key=project_key,
        **fields,
    )


def _export_failure(exc: Exception) -> JiraExportResponse:
    """Answer a failed export with a category; the exception text (Jira URL,
    upstream body, database detail) stays in the log."""
    logger.error("JIRA export failed: %s", exc)
    if isinstance(exc, httpx.HTTPStatusError):
        error = f"JIRA API error: HTTP {exc.response.status_code}"
    elif isinstance(exc, (httpx.HTTPError, httpx.InvalidURL)):
        error = "JIRA API error: could not reach Jira"
    else:
        error = INTERNAL_ERROR_DETAIL
    return JiraExportResponse(success=False, error=error)


# Publishing a case outside Vigil is an export, not a read.
@router.post(
    "/cases/{case_id}/export/jira",
    response_model=JiraExportResponse,
    dependencies=[permission_gate("cases.read"), permission_gate("cases.export")],
)
def export_case_to_jira(
    case_id: str,
    request: JiraExportRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    session: UnitOfWorkSession,
):
    """
    Export a case to JIRA as a ticket with findings as subtasks.

    Args:
        case_id: Case ID to export
        request: Export configuration
        current_user: Current authenticated user
        session: Database session

    Returns:
        Export result with JIRA issue key
    """
    # Before the Jira config, so a case the caller may not read answers 404
    # whatever is configured, as one that isn't there.
    case = session.get(Case, case_id)
    if case is None or not may_read_case(case):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case {case_id} not found",
        )

    # get_integration_config strips secrets, so the token is never in that dict.
    jira = resolve(JIRA)
    url = jira.get("url")
    username = jira.get("username")
    token = jira.get("api_token")
    project_key = (jira.get("project_key") or "").strip()

    if not all([url, username, token, project_key]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="JIRA not configured. Set its url, username, api_token and project_key.",
        )
    # The service account publishes only to the project the operator configured.
    if request.project_key.strip() != project_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="project_key is not the configured Jira project",
        )

    seq = None
    actor = None
    try:
        # Build description
        description = f"*Case Report: {case.title}*\n\n"
        description += f"*Priority:* {case.priority}\n"
        description += f"*Status:* {case.status}\n"
        description += (
            f"*Created:* {case.created_at.isoformat() if case.created_at else 'N/A'}\n"
        )
        team_name = case.team.name if case.team is not None else "Unknown"
        description += f"*Team:* {team_name}\n"
        description += f"*Assigned To:* {case.assignee or 'Unassigned'}\n\n"

        if case.description:
            description += f"*Description:*\n{case.description}\n\n"

        # Findings link through the case, not a case_id column on Finding.
        findings = list(case.findings or [])
        if findings:
            description += f"*Findings ({len(findings)}):*\n"
            for f in findings[:10]:  # Limit to 10
                label = getattr(f, "title", None) or f.finding_id
                description += f"- [{(f.severity or 'unknown').upper()}] {label}\n"
            if len(findings) > 10:
                description += f"- ... and {len(findings) - 10} more\n"
            description += "\n"

        # resolution_steps is the column. case.metadata is SQLAlchemy's MetaData.
        steps = case.resolution_steps or []
        if isinstance(steps, list) and steps:
            description += "*Resolution Steps:*\n"
            for i, step in enumerate(steps[:5], 1):
                text = (
                    step.get("description", "N/A") if isinstance(step, dict) else "N/A"
                )
                description += f"{i}. {text}\n"
            description += "\n"

        # Add link
        description += f"*Full report available in AI SOC (Case ID: {case_id})*\n"

        # Map priority
        priority_map = {
            "critical": "Highest",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
        }
        jira_priority = priority_map.get(case.priority.lower(), "Medium")

        # Subtasks as they will be created: their text, hidden along with the issue's.
        summary = f"[Security Case] {case.title}"
        subtasks = []
        if request.include_findings and findings:
            for finding in findings[:5]:  # Limit to 5 subtasks
                subtasks.append(
                    {
                        "summary": f"[{(finding.severity or 'unknown').upper()}] {getattr(finding, 'title', None) or finding.finding_id}",
                        "description": finding.description or "See parent issue",
                    }
                )
        # Identities hidden while the setting is on (#7122), before anything is
        # recorded or sent. Nothing is created when that can't be checked.
        try:
            hidden = hide_shared(
                {"summary": summary, "description": description, "subtasks": subtasks},
                case_id,
            )
        except Exception:  # noqa: BLE001 - no values in the log
            logger.error("JIRA export of %s not attempted: hiding failed", case_id)
            return JiraExportResponse(success=False, error=UNCHECKED)
        summary, subtasks = hidden["summary"], hidden["subtasks"]
        # The exporter is the operator, not a hidden identity: outside the hiding.
        description = (
            hidden["description"]
            + f"*Exported by: {current_user.full_name} ({current_user.email})*\n"
        )

        # One intent covers the issue and its subtasks, committed before either
        # request. A trail that cannot take it means the push is not attempted.
        # The request session is not used for the entry, and is not committed here.
        try:
            if outside.recording():
                actor = case_trail._actor(session, current_user.username)
                seq = outside.commit_intent(
                    actor,
                    outside.JIRA_INTENT,
                    case_id=case_id,
                    project_key=project_key,
                )
        except Exception as exc:
            logger.error("JIRA export not attempted: %s", exc)
            return JiraExportResponse(success=False, error=INTERNAL_ERROR_DETAIL)

        # Create main issue
        issue_key = create_issue(
            jira,
            {
                "project": {"key": project_key},
                "summary": summary,
                "description": description,
                "issuetype": {"name": "Task"},
                "priority": {"name": jira_priority},
                "labels": ["security", "ai-soc", f"case-{case_id}"],
            },
        )
        # Kept so the daemon reads the issue back (#6223); commits with the request.
        add_link(session, case_id, issue_key)

        # Create subtasks for findings if requested
        subtasks_created = 0
        subtasks_failed = 0
        if request.include_findings and findings:
            for finding, sub in zip(findings[:5], subtasks):
                subtask_fields = {
                    "project": {"key": project_key},
                    "parent": {"key": issue_key},
                    "summary": sub["summary"],
                    "description": sub["description"][:500],
                    "issuetype": {"name": "Sub-task"},
                }

                try:
                    create_issue(jira, subtask_fields)
                    subtasks_created += 1
                except Exception as e:
                    subtasks_failed += 1
                    logger.warning(
                        f"Failed to create subtask for finding {finding.finding_id}: {e}"
                    )
                    continue

        logger.info(
            f"Case {case_id} exported to JIRA: {issue_key} by {current_user.username}"
        )

        # A created issue is done even when some subtasks failed.
        _note_jira_outcome(
            seq,
            actor,
            case_id,
            project_key,
            trail.OUTCOME_DONE,
            issue_key=issue_key,
            subtasks_created=subtasks_created,
            subtasks_failed=subtasks_failed,
        )
        return JiraExportResponse(
            success=True,
            issue_key=issue_key,
            subtasks_created=subtasks_created,
            url=f"{url}/browse/{issue_key}",
        )

    except HTTPException:
        raise
    except Exception as e:
        _note_jira_outcome(
            seq,
            actor,
            case_id,
            project_key,
            outside.error_outcome(e),
        )
        return _export_failure(e)
