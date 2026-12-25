"""What practice taught memory, and the sweep that removes it (epic #7196).

The sample-alert clear runs it in its own session, before it deletes the
cases, so the cases are still there to resolve from. The status read counts
the same selections, so ``learned`` is what a clear would remove.

Hunt rows and reversal notes whose case was cleared before this sweep existed
cannot be traced back to it, and are left. A swept hunt keeps a zeroed marker,
so it is not derived again. Verdicts are the exception: one whose
every source is a practice source goes whatever investigation it was for.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence

from sqlalchemy import and_, delete, exists, false, func, or_, select, text, update
from sqlalchemy.orm import Session

from core.ingestion.sample_alerts import PRACTICE_SOURCES
from core.memory.distil import clear_investigation
from core.memory.recall_contract import InvestigationKind
from core.storage.models import (
    ApprovalAction,
    EpisodicCoverageEntry,
    EpisodicDistilMarker,
    EpisodicGap,
    EpisodicSighting,
    EpisodicVerdict,
    EpisodicVerdictSource,
)

# Hunts on a swept case (the offered.py join), or run in demo mode, unless
# their case is a restricted one the clear keeps.
_HUNTS = text("""
    SELECT DISTINCT m.investigation_id
    FROM episodic_distil_markers AS m
    JOIN workflow_runs AS r ON r.run_id = CAST(m.origin_run_id AS text)
    WHERE m.investigation_kind = 'hunt'
      AND (r.trigger_context->>'case_id' = ANY(CAST(:cases AS text[]))
           OR (r.trigger_context->>'practice' = 'true'
               AND NOT coalesce(r.trigger_context->>'case_id', '') = ANY(CAST(:kept AS text[]))))
    """)

# Hunts on a restricted case the clear keeps: their memory stays.
_KEPT_HUNTS = text("""
    SELECT DISTINCT m.investigation_id
    FROM episodic_distil_markers AS m
    JOIN workflow_runs AS r ON r.run_id = CAST(m.origin_run_id AS text)
    WHERE m.investigation_kind = 'hunt'
      AND r.trigger_context->>'case_id' = ANY(CAST(:kept AS text[]))
    """)

# Approval rows that could resolve to a swept case, narrowed in Python by the
# resolver approval_service uses.
_ACTIONS = text("""
    SELECT a.action_id FROM approval_actions AS a
    WHERE a.parameters->>'case_id' = ANY(CAST(:cases AS text[]))
       OR (jsonb_typeof(a.parameters->'case_ids') = 'array'
           AND a.parameters->'case_ids' ?| CAST(:cases AS text[]))
       OR a.workflow_run_id IN (SELECT run_id FROM workflow_runs
                                WHERE trigger_context->>'case_id' = ANY(CAST(:cases AS text[])))
       OR a.parameters->>'investigation_id' IN (
              SELECT investigation_id FROM investigations
              WHERE case_id = ANY(CAST(:cases AS text[])))
       OR (jsonb_typeof(a.evidence) = 'array'
           AND a.evidence ?| CAST(ARRAY(SELECT finding_id FROM case_findings
                                        WHERE case_id = ANY(CAST(:cases AS text[]))) AS text[]))
    """)


@dataclass
class PracticeMemory:
    """The sweep's selections: what practice wrote, by investigation."""

    case_ids: List[str]
    kept_ids: List[str]
    hunt_ids: List[str]
    kept_hunt_ids: List[str]
    action_ids: List[str]

    def owned(self, model):
        clauses = [
            and_(
                model.investigation_kind == kind.value, model.investigation_id.in_(ids)
            )
            for kind, ids in (
                (InvestigationKind.CASE, self.case_ids),
                (InvestigationKind.HUNT, self.hunt_ids),
            )
            if ids
        ]
        return or_(*clauses) if clauses else false()

    def verdicts(self):
        """Owned, or every source a practice source (and at least one)."""
        source = EpisodicVerdictSource
        all_practice = and_(
            exists().where(source.verdict_id == EpisodicVerdict.id),
            ~exists().where(
                source.verdict_id == EpisodicVerdict.id,
                or_(
                    source.source_system.is_(None),
                    source.source_system.not_in(PRACTICE_SOURCES),
                ),
            ),
            # A restricted case the clear keeps keeps its memory, its hunts' too.
            ~and_(
                EpisodicVerdict.investigation_kind == InvestigationKind.CASE.value,
                EpisodicVerdict.investigation_id.in_(self.kept_ids or [""]),
            ),
            ~and_(
                EpisodicVerdict.investigation_kind == InvestigationKind.HUNT.value,
                EpisodicVerdict.investigation_id.in_(self.kept_hunt_ids or [""]),
            ),
        )
        return or_(self.owned(EpisodicVerdict), all_practice)

    def selections(self) -> Dict[str, tuple]:
        """Per count, the model and the clause that selects its rows."""
        return {
            "sightings": (EpisodicSighting, self.owned(EpisodicSighting)),
            "verdicts": (EpisodicVerdict, self.verdicts()),
            "gaps": (EpisodicGap, self.owned(EpisodicGap)),
            "coverage": (EpisodicCoverageEntry, self.owned(EpisodicCoverageEntry)),
            # Case markers only: a hunt keeps its marker (zeroed by the sweep),
            # or the Hunt Distil would offer its run again and, its case gone,
            # derive it as real.
            "markers": (
                EpisodicDistilMarker,
                and_(
                    EpisodicDistilMarker.investigation_kind
                    == InvestigationKind.CASE.value,
                    EpisodicDistilMarker.investigation_id.in_(self.case_ids or [""]),
                ),
            ),
            "approvals": (
                ApprovalAction,
                (
                    ApprovalAction.action_id.in_(self.action_ids)
                    if self.action_ids
                    else false()
                ),
            ),
        }


def practice_memory(
    session: Session, case_ids: Sequence[str], kept_ids: Sequence[str]
) -> PracticeMemory:
    """Build the selections for the cases a clear removes (``case_ids``) and
    keeps (``kept_ids``)."""
    cases, kept = list(case_ids), list(kept_ids)
    hunts = [
        str(r)
        for r in session.execute(_HUNTS, {"cases": cases, "kept": kept}).scalars()
    ]
    kept_hunts = [
        str(r) for r in session.execute(_KEPT_HUNTS, {"kept": kept}).scalars()
    ]
    actions: List[str] = []
    if cases:
        from core.response.approval_service import (
            _case_ids_for_action,
            _case_lookups,
            _row_to_pending,
        )

        ids = list(session.execute(_ACTIONS, {"cases": cases}).scalars())
        rows = session.query(ApprovalAction).filter(ApprovalAction.action_id.in_(ids))
        pending = [_row_to_pending(row) for row in rows] if ids else []
        lookups = _case_lookups(pending, session)[:3]
        swept = set(cases)
        for action in pending:
            # Only when every case it is on goes.
            resolved = _case_ids_for_action(action, *lookups)
            if resolved and swept.issuperset(resolved):
                actions.append(action.action_id)
    return PracticeMemory(cases, kept, hunts, kept_hunts, actions)


def count_practice_memory(session: Session, memory: PracticeMemory) -> Dict[str, int]:
    return {
        name: int(session.scalar(select(func.count()).select_from(model).where(where)))
        for name, (model, where) in memory.selections().items()
    }


def sweep_practice_memory(session: Session, memory: PracticeMemory) -> Dict[str, int]:
    """Delete what ``memory`` selects and return how many rows of each went.

    Hunt rows and reversal notes whose case was cleared before this sweep
    existed cannot be traced to a practice case, and are left."""
    counts = count_practice_memory(session, memory)
    selections = memory.selections()
    for kind, ids in (
        (InvestigationKind.CASE, memory.case_ids),
        (InvestigationKind.HUNT, memory.hunt_ids),
    ):
        for investigation_id in ids:
            clear_investigation(session, kind, investigation_id)
    # Sources go with their verdicts through the foreign key.
    for name in ("verdicts", "markers", "approvals"):
        model, where = selections[name]
        session.execute(
            delete(model).where(where).execution_options(synchronize_session=False)
        )
    if memory.hunt_ids:
        session.execute(
            update(EpisodicDistilMarker)
            .where(
                EpisodicDistilMarker.investigation_kind == InvestigationKind.HUNT.value,
                EpisodicDistilMarker.investigation_id.in_(memory.hunt_ids),
            )
            .values(sightings_written=0, verdicts_written=0, gaps_written=0)
            .execution_options(synchronize_session=False)
        )
    return counts


def sweep_cleared_cases(
    session: Session, case_ids: List[str], kept_ids: List[str]
) -> Dict[str, int]:
    """The sample clear's sweep, for ``delete_findings_from_source``."""
    return sweep_practice_memory(session, practice_memory(session, case_ids, kept_ids))


def learned(data_source: str) -> int:
    """How many memory rows the clear of ``data_source`` would remove."""
    from core.storage.connection import get_db_manager
    from core.storage.service import DatabaseService

    with get_db_manager().session_scope() as session:
        case_ids, kept_ids = DatabaseService.source_cases(session, data_source)
        memory = practice_memory(session, case_ids, kept_ids)
        return sum(count_practice_memory(session, memory).values())
