"""Workflow selection and initial workdir files for autonomous investigations."""

import logging
from typing import Any, Dict, List, Optional

from core.documents.fence import FINDING_NOTE, fenced, fenced_document
from core.llm.security import redact_credentials
from core.threat_intel.mitre_lookup import iter_techniques, top_technique
from core.time import utcnow
from core.workflows.routing import FALLBACK_WORKFLOW, is_critical_or_containment

logger = logging.getLogger(__name__)

# The brief lists this many of the findings a run was opened on.
BRIEF_FINDINGS = 5


def select_workflow(finding: Dict[str, Any]) -> str:
    """Select the most appropriate workflow for a finding based on its characteristics."""
    severity = (finding.get("severity") or "").lower()
    category = (finding.get("category") or "").lower()
    mitre = finding.get("mitre_predictions") or {}

    if is_critical_or_containment(finding):
        return FALLBACK_WORKFLOW

    if category in ("malware", "ransomware"):
        return "forensic-analysis"

    if len(mitre) >= 3:
        return "full-investigation"

    if severity == "high":
        return "full-investigation"

    return FALLBACK_WORKFLOW


def _infer_title(finding: Dict[str, Any], workflow_id: str) -> str:
    desc = finding.get("description") or ""
    ctx = finding.get("entity_context") or {}

    subject_parts = []
    hostnames = ctx.get("hostnames") or (
        [ctx["hostname"]] if ctx.get("hostname") else []
    )
    if hostnames:
        subject_parts.append(hostnames[0])

    src_ips = ctx.get("src_ips") or ([ctx["src_ip"]] if ctx.get("src_ip") else [])
    if src_ips and not subject_parts:
        subject_parts.append(src_ips[0])

    subject = subject_parts[0] if subject_parts else "Unknown Entity"

    top = top_technique(iter_techniques(finding))
    if top:
        tid = top.get("technique_id") or top.get("id")
        return f"Suspicious Activity on {subject} ({tid})"

    if desc:
        short = desc[:60].rstrip()
        if len(desc) > 60:
            short += "..."
        return short

    workflow_names = {
        "incident-response": "Incident Response",
        "full-investigation": "Full Investigation",
        "threat-hunt": "Threat Hunt",
        "forensic-analysis": "Forensic Analysis",
    }
    return f"{workflow_names.get(workflow_id, 'Investigation')} - {subject}"


def generate_initial_state(
    investigation_id: str,
    workflow_id: str,
    case_id: Optional[str],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Generate the initial state.json for an investigation."""
    return {
        "investigation_id": investigation_id,
        "workflow_id": workflow_id,
        "case_id": case_id,
        "status": "executing",
        "current_step": 1,
        "trigger_finding_ids": [
            f.get("finding_id") for f in findings if f.get("finding_id")
        ],
        "created_at": utcnow().isoformat(),
        "discovered_iocs": {},
        "discovered_entities": {},
        "blockers": [],
    }


def generate_initial_context(
    findings: List[Dict[str, Any]],
    case_id: Optional[str] = None,
    document: Optional[str] = None,
    goal: Optional[str] = None,
    metadata_only: bool = False,
) -> str:
    """Generate the initial context.md with trigger finding summaries.

    ``metadata_only`` (a decoy lead's run) leaves each description out: the
    title, source, time and Entity Keys stand in for it.

    ``goal`` is what a run with no hypothesis board (one agent on its own) is
    asked to do; its brief is the only place the agent reads it.

    ``document`` is whatever a person handed the ask -- a URL, a path, or the
    report text. It goes in whole and unparsed, ahead of the findings: a run
    never reads the trigger payload, so the brief is the only way it arrives.
    It is fenced, because a pasted third-party report is written by someone
    other than the analyst, and its own headings or instructions must not read
    as the brief's.
    """
    lines = ["# Investigation Context", ""]
    if case_id:
        lines.extend([f"case_id: {case_id}", ""])
    if goal:
        lines.extend(["## Goal", "", redact_credentials(goal).strip(), ""])
    if document:
        lines.extend(
            [
                "## Attached Document",
                "",
                *fenced_document(redact_credentials(document)),
                "",
            ]
        )
    lines.extend(["## Trigger Findings", ""])
    if findings:
        lines.extend([FINDING_NOTE, ""])

    listed = findings[:BRIEF_FINDINGS]
    for f in listed:
        fid = f.get("finding_id", "unknown")
        sev = f.get("severity", "unknown")
        lines.append(f"### {fid} (Severity: {sev})")
        if metadata_only:
            from core.memory.entity_keys import finding_entity_keys

            lines.append(
                fenced(
                    f"title: {f.get('title') or ''}\n"
                    f"source: {f.get('data_source') or 'unknown'}\n"
                    f"time: {f.get('timestamp') or 'unknown'}\n"
                    f"keys: {', '.join(finding_entity_keys([f])) or 'none'}"
                )
            )
        else:
            desc = redact_credentials(f.get("description") or "No description")[:200]
            lines.append(fenced(f"{f['title']}\n{desc}" if f.get("title") else desc))
        lines.append("")

    # The trigger list is not the case: say when the case holds more than it.
    held = case_finding_count(case_id) if case_id else None
    if held is not None and held > len(listed):
        lines.append(
            f"This case holds {held} findings; read them all in findings/index.tsv with read_case_shell."
        )
        lines.append("")

    if case_id and has_jira_link(case_id):
        lines.extend(
            [
                "This case has a linked Jira issue; read_case_ticket answers whether "
                "its resolution stands as a source.",
                "",
            ]
        )

    lines.append("## Progress Notes")
    lines.append("")

    return "\n".join(lines)


def has_jira_link(case_id: str) -> bool:
    """Whether the case has a linked Jira issue; False when unreadable."""
    try:
        from core.cases.jira_readback import SYSTEM
        from core.storage.models import CaseExternalLink
        from core.storage.unit_of_work import unit_of_work

        with unit_of_work() as session:
            return (
                session.query(CaseExternalLink.link_id)
                .filter(
                    CaseExternalLink.case_id == case_id,
                    CaseExternalLink.system == SYSTEM,
                )
                .first()
                is not None
            )
    except Exception:  # noqa: BLE001 — the brief goes without the line
        logger.warning("Could not read the Jira links of case %s", case_id)
        return False


def case_finding_count(case_id: str) -> Optional[int]:
    """How many findings are attached to the case now, or None when unreadable."""
    try:
        from sqlalchemy import func, select

        from core.storage.models import case_findings
        from core.storage.unit_of_work import unit_of_work

        with unit_of_work() as session:
            return session.execute(
                select(func.count())
                .select_from(case_findings)
                .where(case_findings.c.case_id == case_id)
            ).scalar_one()
    except Exception:
        logger.warning("counting findings on %s failed", case_id, exc_info=True)
        return None
