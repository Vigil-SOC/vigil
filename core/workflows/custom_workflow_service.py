"""
CRUD service for database-backed custom workflows.

Provides persistence for user-created workflows alongside the file-based
WORKFLOW.md definitions that WorkflowsService already loads from disk.
"""

import logging
import re
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from core.storage.config_service import write_config_audit
from core.storage.connection import get_db_manager
from core.storage.models import CustomWorkflow
from core.storage.schemas import CustomWorkflowSchema
from core.time import utcnow

logger = logging.getLogger(__name__)


_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slugify(name: str) -> str:
    """Produce a short, URL-safe slug from a workflow name."""
    slug = _SLUG_RE.sub("-", name.lower()).strip("-")
    return slug[:60] or "workflow"


def _generate_workflow_id(name: str) -> str:
    """Build a unique workflow_id: wf-<slug>-<short-uuid>."""
    return f"wf-{_slugify(name)}-{uuid.uuid4().hex[:8]}"


# Fields whose change is a new definition version.
_DEFINITION_FIELDS = ("name", "description", "use_case", "trigger_examples", "phases")


def _normalize_phases(phases: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Fill schema defaults so a phase saved without them equals one with them."""
    # Deferred: the router imports this module.
    from core.workflows.workflows_router import WorkflowPhaseSchema

    out = []
    for phase in phases or []:
        try:
            out.append(WorkflowPhaseSchema.model_validate(phase).model_dump())
        except Exception:
            out.append(phase)
    return out


def _definition_value(key: str, value: Any) -> Any:
    """Comparable form of a definition field; None and empty are the same."""
    if key == "phases":
        return _normalize_phases(value)
    return value or ("" if key in ("name", "description", "use_case") else [])


def _recorded(wf: CustomWorkflow) -> Dict[str, Any]:
    """What the trail keeps of a workflow: its definition, version and state."""
    return {
        **{key: getattr(wf, key) for key in _DEFINITION_FIELDS},
        "is_active": wf.is_active,
        "version": wf.version,
    }


# One entry per change, on the caller's session so it commits with it.
def _audit(session, workflow_id: str, action: str, before, after, changed_by) -> None:
    if changed_by and before != after:
        write_config_audit(
            session,
            config_type="custom_workflow",
            config_key=workflow_id,
            action=action,
            old_value=before,
            new_value=after,
            changed_by=changed_by,
        )


def _validate_agent_ids(phases: List[Dict[str, Any]]) -> None:
    """Ensure every phase's agent_id resolves against the unified pool.

    Avoids the silent-failure-at-execution-time pattern where a workflow
    references a renamed/deleted custom agent. Built-ins + DB-backed
    custom agents are both checked. Raises ``ValueError`` listing every
    unknown id so the UI can surface all of them at once.
    """
    if not phases:
        return
    # Deferred to keep this service import-cheap for callers that only
    # want a .get() and don't touch the AgentManager.
    try:
        from core.agents.manager import AgentManager

        known = set(AgentManager().agents.keys())
    except Exception as e:
        # If the agent registry isn't available (e.g. DB down during a
        # migration) we skip validation rather than block writes.
        logger.warning("Skipping workflow agent validation: %s", e)
        return

    missing: List[str] = []
    for idx, phase in enumerate(phases, start=1):
        aid = (phase or {}).get("agent_id")
        if aid and aid not in known:
            missing.append(f"phase {idx}: '{aid}'")
    if missing:
        raise ValueError(
            "Unknown agent_id(s) in workflow phases: "
            + "; ".join(missing)
            + ". Pick a built-in or an existing custom agent, or start one from the investigation agent."
        )


class CustomWorkflowService:
    """Persistence service for database-backed custom workflows."""

    def create(
        self,
        payload: Dict[str, Any],
        created_by: str,
        changed_by: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Create a new custom workflow.

        Args:
            payload: Dict with keys matching CustomWorkflow columns. Required:
                name, description, phases. Optional: use_case, trigger_examples,
                workflow_id.
            created_by: Username of the session user creating the workflow.
            changed_by: User id the audit entry names; none writes no entry.

        Returns:
            The created workflow as a dict.
        """
        if not payload.get("name"):
            raise ValueError("name is required")
        if not payload.get("description"):
            raise ValueError("description is required")

        _validate_agent_ids(payload.get("phases") or [])

        workflow_id = payload.get("workflow_id") or _generate_workflow_id(
            payload["name"]
        )

        db = get_db_manager()
        with db.session_scope() as session:
            wf = CustomWorkflow(
                workflow_id=workflow_id,
                name=payload["name"],
                description=payload["description"],
                use_case=payload.get("use_case"),
                trigger_examples=payload.get("trigger_examples") or [],
                phases=payload.get("phases") or [],
                is_active=payload.get("is_active", True),
                created_by=created_by,
                version=1,
            )
            session.add(wf)
            session.flush()
            _audit(session, workflow_id, "create", None, _recorded(wf), changed_by)
            result = CustomWorkflowSchema.dump(wf)
        logger.info(f"Created custom workflow: {workflow_id}")
        return result

    def get(self, workflow_id: str) -> Optional[Dict[str, Any]]:
        """Get a custom workflow by ID."""
        db = get_db_manager()
        with db.session_scope() as session:
            wf = session.get(CustomWorkflow, workflow_id)
            return CustomWorkflowSchema.dump(wf) if wf else None

    def list(self, active_only: bool = True) -> List[Dict[str, Any]]:
        """List custom workflows."""
        db = get_db_manager()
        with db.session_scope() as session:
            stmt = select(CustomWorkflow)
            if active_only:
                stmt = stmt.where(CustomWorkflow.is_active.is_(True))
            stmt = stmt.order_by(CustomWorkflow.updated_at.desc())
            rows = session.execute(stmt).scalars().all()
            return CustomWorkflowSchema.dump_many(rows)

    def update(
        self,
        workflow_id: str,
        updates: Dict[str, Any],
        changed_by: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Update a workflow. Increments version once, only when a definition field
        (name, description, use_case, trigger_examples, phases) changes.

        Args:
            workflow_id: The workflow to update.
            updates: Partial dict of fields to change.
            changed_by: User id the audit entry names; none writes no entry.

        Returns:
            Updated dict, or None if not found.
        """
        allowed = {
            "name",
            "description",
            "use_case",
            "trigger_examples",
            "phases",
            "is_active",
        }
        if "phases" in updates and updates["phases"] is not None:
            _validate_agent_ids(updates["phases"])

        db = get_db_manager()
        with db.session_scope() as session:
            wf = session.get(CustomWorkflow, workflow_id)
            if not wf:
                return None

            before = _recorded(wf)
            changed = False
            for key, value in updates.items():
                if key in allowed and value is not None:
                    if key in _DEFINITION_FIELDS and _definition_value(
                        key, value
                    ) != _definition_value(key, getattr(wf, key)):
                        changed = True
                    setattr(wf, key, value)
            if changed:
                wf.version = (wf.version or 1) + 1
            wf.updated_at = utcnow()
            session.flush()
            _audit(session, workflow_id, "update", before, _recorded(wf), changed_by)
            result = CustomWorkflowSchema.dump(wf)
        logger.info(
            f"Updated custom workflow: {workflow_id} (version={result['version']})"
        )
        return result

    def delete(self, workflow_id: str, changed_by: Optional[str] = None) -> bool:
        """Soft-delete by setting is_active=False. Returns True if found."""
        db = get_db_manager()
        with db.session_scope() as session:
            wf = session.get(CustomWorkflow, workflow_id)
            if not wf:
                return False
            before = _recorded(wf)
            wf.is_active = False
            wf.updated_at = utcnow()
            _audit(session, workflow_id, "delete", before, _recorded(wf), changed_by)
        logger.info(f"Soft-deleted custom workflow: {workflow_id}")
        return True
