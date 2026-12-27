"""Workflow selection and initial workdir files for autonomous investigations."""

import logging
from typing import Any, Dict, List, Optional

from core.cases.case_sla_service import case_title
from core.cases.earlier_runs import brief_section as earlier_runs_section
from core.cases.open_disagreements import brief_section as disagreements_section
from core.documents.fence import FINDING_NOTE, fenced, fenced_document
from core.llm.security import redact_credentials
from core.threat_intel.mitre_lookup import iter_techniques, top_technique
from core.time import utcnow
from core.workflows.routing import FALLBACK_WORKFLOW, is_critical_or_containment

logger = logging.getLogger(__name__)

# The brief lists this many of the findings a run was opened on.
BRIEF_FINDINGS = 5
_TITLE_LIMIT = 200
_ENTITY_LIMIT = 80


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

    top = top_technique(iter_techniques(finding))
    tid = (top.get("technique_id") or top.get("id")) if top else None

    raw_title = str(finding.get("title") or "")
    if raw_title.strip():
        entity = (
            case_title(str(subject_parts[0]), _ENTITY_LIMIT) if subject_parts else ""
        )
        suffix = f" on {entity}" if entity else ""
        if tid:
            suffix += f" ({case_title(str(tid))})"
        # Cut the alert title before appending suffixes so callers' [:200] keeps them.
        budget = _TITLE_LIMIT - len(suffix)
        title = (
            case_title(raw_title, budget)
            if budget > 0
            else case_title(raw_title, _TITLE_LIMIT)
        )
        if title:
            return f"{title}{suffix}" if budget > 0 else title

    subject = subject_parts[0] if subject_parts else "Unknown Entity"

    if top:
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

    # What earlier runs on this case concluded: leads to weigh (#7523).
    if case_id and (section := earlier_runs_section(case_id)):
        lines.extend([section, ""])

    # Another case's run found this one's conclusion wrong: a claim to test (#7513).
    if case_id and (section := disagreements_section(case_id)):
        lines.extend([section, ""])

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


def linked_closed_section(case_id: str) -> str:
    """The brief's section on the closed cases intake linked to ``case_id`` (#7170).

    Each one every reader of the new case can open: its id, title, standing
    conclusion, who concluded it, when, and the standing reason. A restricted
    case is listed only when its readers include all of the new case's. Empty
    when there are none, or on any failure: the brief goes without it.
    """
    try:
        from sqlalchemy import or_

        from core.auth.permissions import builtin_reader
        from core.cases.closure import conclusion_author, trust_word
        from core.response.approval_service import _restricted_cases
        from core.storage.models import Case, CaseClosureInfo, CaseRelationship
        from core.storage.unit_of_work import unit_of_work

        with builtin_reader(), unit_of_work() as session:
            linked = {
                a if b == case_id else b
                for a, b in session.query(
                    CaseRelationship.case_id, CaseRelationship.related_case_id
                ).filter(
                    or_(
                        CaseRelationship.case_id == case_id,
                        CaseRelationship.related_case_id == case_id,
                    ),
                    CaseRelationship.relationship_type == "related_to",
                )
            } - {case_id}
            rows = (
                session.query(Case, CaseClosureInfo)
                .join(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
                .filter(Case.case_id.in_(linked), Case.status == "closed")
                .order_by(CaseClosureInfo.closed_at.desc())
                .all()
                if linked
                else []
            )
            if not rows:
                return ""
            _hidden, readers = _restricted_cases(
                {case_id, *(c.case_id for c, _ in rows)}
            )
            own = set(readers.get(case_id) or [])
            lines: List[str] = []
            for case, closure in rows:
                # Unrestricted, every reader opens it; restricted, only when the
                # new case is too and all its readers are this one's.
                if case.case_id in readers and (
                    case_id not in readers or not own <= set(readers[case.case_id])
                ):
                    continue
                when = (
                    closure.closed_at.strftime("%Y-%m-%d %H:%M UTC")
                    if closure.closed_at
                    else "unknown"
                )
                lines.extend(
                    [
                        f"### {case.case_id}",
                        f"conclusion: {closure.closure_category} "
                        f"({trust_word(closure.close_channel)}: "
                        f"{conclusion_author(closure)}), closed {when}",
                        fenced(
                            f"title: {redact_credentials(case.title or '')}\n"
                            "reason: "
                            + redact_credentials(
                                closure.standing_reason or "none given"
                            )[:500]
                        ),
                        "",
                    ]
                )
    except Exception:  # noqa: BLE001 — the brief goes without the section
        logger.warning("linked closed cases of %s not read", case_id, exc_info=True)
        return ""
    if not lines:
        return ""
    return "\n".join(
        [
            "## Linked Closed Cases",
            "",
            "Closed cases intake linked to this one. If your evidence shows one of "
            "these conclusions was wrong, call challenge_conclusion on that case.",
            "",
            *lines,
        ]
    )
