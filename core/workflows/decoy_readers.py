"""Readers of a decoy Case's hunt: subjects and listed readers (#7592, #7593).

The database part of making a reader a subject of the live decoy hunt on a
Case, shared by the daemon's bait join (``Orchestrator._add_reader``) and the
``/mcp`` tool an agent on the hunt uses to promote a listed reader of a burst.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select

from core.agents.builtins import ORCHESTRATOR_ACTOR
from core.agents.projections import THREAT_HUNT_WORKFLOW_ID as THREAT_HUNT
from core.workflows.hypothesis_subjects import (
    kept_subjects,
    statements_of,
    subject_refusal,
)

# Readers that are subjects of one Case's decoy hunt; later ones are listed.
MAX_SUBJECTS = 10


def live_hunt(session: Any, case_id: str) -> Tuple[Any, Any]:
    """``(live run, live Investigation)`` of the threat hunt on ``case_id``;
    the run row is locked to the end of ``session``'s transaction."""
    from core.storage.models import (
        LIVE_INVESTIGATION_STATUSES,
        Investigation,
        WorkflowRun,
    )
    from core.workflows.run_status import LIVE_RUN_STATUSES

    run = session.scalars(
        select(WorkflowRun)
        .where(
            WorkflowRun.trigger_context["case_id"].astext == case_id,
            WorkflowRun.workflow_id == THREAT_HUNT,
            WorkflowRun.status.in_(LIVE_RUN_STATUSES),
        )
        .order_by(WorkflowRun.started_at.desc())
        .limit(1)
        .with_for_update()
    ).first()
    inv = session.scalars(
        select(Investigation)
        .where(
            Investigation.case_id == case_id,
            Investigation.workflow_id == THREAT_HUNT,
            Investigation.status.in_(LIVE_INVESTIGATION_STATUSES),
        )
        .order_by(Investigation.created_at.desc())
        .limit(1)
    ).first()
    return run, inv


def reader_claims(
    finding: Dict, entry: Dict[str, str], keys: List[str]
) -> Tuple[Dict, Dict[str, List[str]]]:
    """``(proposal, new)``: the decoy lead proposal for this read, and the
    claims it would put up on ``keys``, each with the keys it may name."""
    from core.workflows import insider_lead

    finding_id = finding.get("finding_id", "unknown")
    proposal = insider_lead.lead_for(finding_id, finding, "decoy", entry)["proposal"]
    claims = statements_of(proposal["hypothesis"])
    new = {
        c: [k for k in ks if k in keys and subject_refusal(k) is None]
        for c, ks in kept_subjects(proposal["hypothesis_subjects"], claims).items()
    }
    return proposal, {c: ks for c, ks in new.items() if ks}


def merged_subjects(held: Dict, new: Dict[str, List[str]]) -> Optional[Dict]:
    """``held`` with ``new`` added; None past ``MAX_SUBJECTS`` keys."""
    have = {k for ks in held.values() if isinstance(ks, list) for k in ks}
    if len(have | {k for ks in new.values() for k in ks}) > MAX_SUBJECTS:
        return None
    return {**held, **new}


def add_to_live_run(
    session: Any,
    run: Any,
    new: Dict[str, List[str]],
    note: str,
    actor: str = ORCHESTRATOR_ACTOR,
) -> bool:
    """Add ``new`` to ``run``'s ``hypothesis_subjects`` and ``hypothesis``, and
    send it one ``note`` directive, in ``session``'s transaction. False when
    that would take it past ``MAX_SUBJECTS`` keys (nothing written). Raises
    ``RunAlreadyEnded`` when the run cannot take a note."""
    from core.agents.directives import enqueue_directive

    ctx = dict(run.trigger_context or {})
    subjects = merged_subjects(dict(ctx.get("hypothesis_subjects") or {}), new)
    if subjects is None:
        return False
    asked = statements_of(ctx.get("hypothesis"))
    ctx["hypothesis_subjects"] = subjects
    ctx["hypothesis"] = "\n".join(asked + [c for c in new if c not in asked])
    enqueue_directive(session, run.run_id, "note", note, actor)
    run.trigger_context = ctx
    return True
