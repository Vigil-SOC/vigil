"""
Case Workflow Service - Manages case templates and workflow automation.

Handles template management, playbook execution, auto-assignment,
and task automation.
"""

import logging
import secrets
from typing import Dict, List, Optional

from sqlalchemy.orm import Session

from core.auth.permissions import may_read_case
from core.cases import case_readers, case_trail
from core.cases.agent_closure import (
    activity_actor,
    actor_identity,
    close_channel,
    closing_person,
    current_credential_id,
    record_close,
)
from core.cases.case_collaboration_service import remove_watchers_who_cannot_read
from core.cases.case_handoff import (
    move_reopened_archived_team,
    note_owner,
    owner_on_team,
    require_merge_source,
)
from core.cases.closure import (
    CHANNEL_AGENT,
    ClosureCategory,
    closed_by_person,
    false_positive_cause_value,
    trust_word,
)
from core.cases.closure_block import append_closure_block
from core.exceptions import NotFoundError, default_on_error
from core.storage.case_insert import insert_case
from core.storage.models import Case, CaseTask, CaseTemplate, User
from core.storage.shared_ioc_repository import reconcile_case_safely
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

# A close that did not mention the cause. Distinct from an explicit null,
# which clears one a false-positive close had stored.
_CAUSE_OMITTED = object()

logger = logging.getLogger(__name__)

# unknown sits below low: a rated Case keeps its rating when merged with an
# unrated one, and two unrated Cases stay unknown. Names the ranker would
# also call unknown rank the same, so list.index cannot throw.
_MERGE_PRIORITY_RANK = {
    "unknown": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def preferred_merge_priority(target: str, source: str) -> str:
    """The higher-rated of two Case priorities. Unrecognized names rank as unknown."""
    if _MERGE_PRIORITY_RANK.get(source, 0) > _MERGE_PRIORITY_RANK.get(target, 0):
        return source
    return target


def _case_review_threshold(session: Session) -> int:
    """``case_review_threshold`` as saved in ``orchestrator.settings``, else the
    daemon's default, as the daemon reads it."""
    from core.daemon_config import OrchestratorConfig
    from core.storage.models import SystemConfig

    cfg = session.query(SystemConfig).filter_by(key="orchestrator.settings").first()
    saved = (
        cfg.value.get("case_review_threshold")
        if cfg and isinstance(cfg.value, dict)
        else None
    )
    return int(saved if saved is not None else OrchestratorConfig.case_review_threshold)


def _review_after_merge(session: Session, target: Case, activity: dict) -> None:
    """Queue a review of the target when the merge brought its alerts since the
    last run to the threshold and doubled it, and say so on ``activity``. Only
    this volume rule applies to a case merge. Never raises: in a savepoint, so a
    failure leaves the merge to commit."""
    from sqlalchemy.orm.attributes import flag_modified

    from core.cases.case_records_service import review_volume_due
    from core.storage.intake_queue import intake_severity_band, queue_case_review

    case_id = target.case_id
    moved = activity["details"]["finding_ids"]
    # The merge's findings and case_merged activity are what the count reads.
    session.flush()
    try:
        with session.begin_nested():
            unread = review_volume_due(
                session, case_id, _case_review_threshold(session)
            )
            if unread is None:
                return
            inserted, _ = queue_case_review(
                session,
                case_id,
                moved,
                intake_severity_band(None, priority=target.priority),
            )
    except Exception:
        logger.exception(
            "Case %s was merged but its review could not be queued", case_id
        )
        return
    review = f"{unread} alert{'' if unread == 1 else 's'} since the last run"
    activity["description"] += (
        f"; queued a review ({review})"
        if inserted
        else f"; added to the queued review ({review})"
    )
    activity["details"]["review_queued"] = review
    flag_modified(target, "activities")


class CaseWorkflowService:
    """Service for managing case workflows and templates."""

    def __init__(self):
        """Initialize the workflow service."""

    @default_on_error(None)
    def create_template(
        self,
        name: str,
        template_type: str,
        description: Optional[str] = None,
        default_priority: str = "medium",
        default_status: str = "open",
        default_sla_policy_id: Optional[str] = None,
        task_templates: Optional[List[Dict]] = None,
        playbook_steps: Optional[List[Dict]] = None,
        applicable_mitre_techniques: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        session: Optional[Session] = None,
    ) -> Optional[CaseTemplate]:
        """
        Create a new case template.

        Args:
            name: Template name
            template_type: Type of template
            description: Template description
            default_priority: Default case priority
            default_status: Default case status
            default_sla_policy_id: Default SLA policy ID
            task_templates: List of task template dictionaries
            playbook_steps: List of playbook step dictionaries
            applicable_mitre_techniques: List of MITRE technique IDs
            tags: List of tags
            session: Database session (optional)

        Returns:
            Created CaseTemplate or None
        """
        with unit_of_work(session) as session:
            # Generate template ID
            timestamp = utcnow().strftime("%Y%m%d%H%M%S")
            template_id = f"template-{template_type}-{timestamp}"

            template = CaseTemplate(
                template_id=template_id,
                name=name,
                description=description,
                template_type=template_type,
                default_priority=default_priority,
                default_status=default_status,
                default_sla_policy_id=default_sla_policy_id,
                task_templates=task_templates or [],
                playbook_steps=playbook_steps or [],
                applicable_mitre_techniques=applicable_mitre_techniques or [],
                tags=tags or [],
                is_active=True,
                usage_count=0,
            )

            session.add(template)

            logger.info(f"Created case template: {template_id}")
            return template

    def get_template(
        self, template_id: str, session: Optional[Session] = None
    ) -> Optional[CaseTemplate]:
        """
        Get a case template by ID.

        Args:
            template_id: Template ID
            session: Database session (optional)

        Returns:
            CaseTemplate or None
        """
        with unit_of_work(session) as session:
            return (
                session.query(CaseTemplate)
                .filter(CaseTemplate.template_id == template_id)
                .first()
            )

    def list_templates(
        self,
        template_type: Optional[str] = None,
        active_only: bool = True,
        session: Optional[Session] = None,
    ) -> List[CaseTemplate]:
        """
        List case templates.

        Args:
            template_type: Filter by template type
            active_only: Only return active templates
            session: Database session (optional)

        Returns:
            List of CaseTemplate objects
        """
        with unit_of_work(session) as session:
            query = session.query(CaseTemplate)

            if template_type:
                query = query.filter(CaseTemplate.template_type == template_type)

            if active_only:
                query = query.filter(CaseTemplate.is_active.is_(True))

            return query.order_by(CaseTemplate.usage_count.desc()).all()

    @default_on_error(None)
    def create_case_from_template(
        self,
        template_id: str,
        title: str,
        description: Optional[str] = None,
        assignee: Optional[str] = None,
        finding_ids: Optional[List[str]] = None,
        override_priority: Optional[str] = None,
        session: Optional[Session] = None,
    ) -> Optional[Case]:
        """
        Create a new case from a template.

        Args:
            template_id: Template ID
            title: Case title
            description: Case description
            assignee: Case assignee
            finding_ids: List of finding IDs to attach
            override_priority: Override template's default priority
            session: Database session (optional)

        Returns:
            Created Case or None
        """
        with unit_of_work(session) as session:
            # Get template
            template = (
                session.query(CaseTemplate)
                .filter(CaseTemplate.template_id == template_id)
                .first()
            )

            if not template or not template.is_active:
                logger.info(f"Template {template_id} not found or inactive")
                return None

            # Generate case ID
            timestamp = utcnow().strftime("%Y%m%d%H%M%S")
            case_id = f"case-{timestamp}"

            case = insert_case(
                session,
                case_id=case_id,
                title=title,
                description=description or template.description or "",
                priority=override_priority or template.default_priority,
                status=template.default_status,
                assignee=assignee,
                tags=template.tags.copy() if template.tags else [],
                mitre_techniques=(
                    template.applicable_mitre_techniques.copy()
                    if template.applicable_mitre_techniques
                    else []
                ),
                notes=[],
                timeline=[
                    {
                        "timestamp": utcnow().isoformat(),
                        "event": f"Case created from template: {template.name}",
                    }
                ],
                activities=[],
                resolution_steps=[],
            )

            # Create tasks from template
            if template.task_templates:
                for task_tmpl in template.task_templates:
                    task = CaseTask(
                        case_id=case.case_id,
                        title=task_tmpl.get("title", ""),
                        description=task_tmpl.get("description", ""),
                        priority=task_tmpl.get("priority", "medium"),
                        status="pending",
                        task_order=task_tmpl.get("order", 0),
                        checklist_items=task_tmpl.get("checklist_items", []),
                    )
                    session.add(task)

            # Assign SLA if template has one.
            #
            # Falling back rather than refusing: a template is edited once and
            # used for a long time, so the policy it names can be retired or
            # deleted long afterwards, and nobody is present to be told. The
            # alternative is a case with no response deadline, no resolution
            # deadline and no breach tracking, discovered when the numbers do
            # not add up. The service says out loud which policy it could not
            # use and what it assigned instead.
            if template.default_sla_policy_id:
                from core.cases.case_sla_service import CaseSLAService

                sla_service = CaseSLAService()
                assignment = sla_service.assign_sla_to_case(
                    case.case_id,
                    template.default_sla_policy_id,
                    session,
                    fall_back_to_default=True,
                )
                if not assignment:
                    logger.error(
                        "Case %s was created from template %s with no SLA: %s",
                        case.case_id,
                        template.template_id,
                        assignment.outcome.value,
                    )

            # Increment template usage
            template.usage_count += 1

            # Attach findings if provided
            if finding_ids:
                from core.storage.case_repository import CaseRepository

                # One IN query, not one per id. Walking the input keeps its
                # order and repeats, and an unknown id is skipped as before.
                by_id = {
                    finding.finding_id: finding
                    for finding in CaseRepository(session).resolve_findings(finding_ids)
                }
                for finding_id in finding_ids:
                    finding = by_id.get(finding_id)
                    if finding:
                        # Flush before a repeat, as the per-id query's
                        # autoflush did, or case_findings gets the row twice.
                        if finding in case.findings:
                            session.flush()
                        case.findings.append(finding)
                reconcile_case_safely(session, case.case_id)

            note_owner(session, case_id=case.case_id, previous=None, new=assignee)
            logger.info(f"Created case {case_id} from template {template_id}")
            return case

    @default_on_error(False)
    def update_template(
        self, template_id: str, updates: Dict, session: Optional[Session] = None
    ) -> bool:
        """
        Update a case template.

        Args:
            template_id: Template ID
            updates: Dictionary of fields to update
            session: Database session (optional)

        Returns:
            True if successful
        """
        with unit_of_work(session) as session:
            template = (
                session.query(CaseTemplate)
                .filter(CaseTemplate.template_id == template_id)
                .first()
            )

            if not template:
                logger.info(f"Template {template_id} not found")
                return False

            # Update allowed fields
            allowed_fields = [
                "name",
                "description",
                "default_priority",
                "default_status",
                "default_sla_policy_id",
                "task_templates",
                "playbook_steps",
                "applicable_mitre_techniques",
                "tags",
                "is_active",
            ]

            for field, value in updates.items():
                if field in allowed_fields and hasattr(template, field):
                    setattr(template, field, value)

            logger.info(f"Updated template {template_id}")
            return True

    @default_on_error(False)
    def delete_template(
        self, template_id: str, session: Optional[Session] = None
    ) -> bool:
        """
        Delete (deactivate) a case template.

        Args:
            template_id: Template ID
            session: Database session (optional)

        Returns:
            True if successful
        """
        with unit_of_work(session) as session:
            template = (
                session.query(CaseTemplate)
                .filter(CaseTemplate.template_id == template_id)
                .first()
            )

            if not template:
                logger.info(f"Template {template_id} not found")
                return False

            # Soft delete by deactivating
            template.is_active = False

            logger.info(f"Deactivated template {template_id}")
            return True

    def close_case(
        self,
        session: Session,
        case_id: str,
        *,
        closure_category: ClosureCategory,
        closed_by: str,
        root_cause: Optional[str] = None,
        lessons_learned: Optional[str] = None,
        recommendations: Optional[str] = None,
        executive_summary: Optional[str] = None,
        false_positive_reason: Optional[str] = None,
        closure_notes: Optional[str] = None,
        evidence_opened: Optional[bool] = None,
        false_positive_cause: object = _CAUSE_OMITTED,
        on_trail: bool = True,
        by_model: bool = False,
        take_ownership: bool = True,
        step_score: Optional[dict] = None,
    ):
        """Mark a case closed and record its closure metadata.

        Returns the ``CaseClosureInfo`` row, or None if the case is unknown.

        The one place a Case's closure is written. Every path that closes a Case
        comes through here -- the two API endpoints, both MCP tools and a merge
        -- because a second writer that set some of these is a second definition
        of what a closure is, and because closing also stops the SLA resolution
        clock and indexes the Case's IOCs. Episodic memory reads these rows as
        Verdicts (#733), so a path that skipped either would produce a Case that
        is closed differently from every other closed Case.

        Who closed it is ``closed_by``. A live username is stored as that
        user's principal id, and the username stays in ``closed_by_text``. A
        run id, ``system``, or any other non-username stays text. An unset
        caller stores no principal; the text is ``agent``.

        The channel is not an argument, and the client cannot send it.
        ``analyst`` is only a person whose access cookie ``get_current_user``
        accepted -- the cookie wins when a bearer is also present. A bearer
        token, an MCP credential, a verified tool principal, an unset caller,
        and the dev-mode bypass are ``agent``.

        **An unstated close never overwrites a standing determination.** A
        status edit closes with ``unspecified``, which is not a determination,
        so where one is standing it leaves the category, the closer and the
        write-up alone: otherwise a console status edit after a considered close
        would erase the analyst's determination, and an agent's would silently
        downgrade its Trust from ``analyst`` to ``agent``.

        Where none is standing -- a Case closing for the first time, or one
        whose reopen retracted what it had determined -- this close owns the
        row, closer included. Holding the closer back there records the
        *previous* closer: an agent's status edit after an analyst's reopened
        close would inherit Trust ``analyst``, and memory would carry a
        determination no person made.

        An agent ``false_positive`` close with no ``sampled_at`` is drawn one
        in twenty (``secrets.randbelow(20) == 0``). A hit sets ``sampled_at``.
        A later close does not draw again. ``evidence_opened`` is stored only
        on a person's close that writes the determination; an agent close and
        an absent field store null. A status edit that leaves a standing
        determination draws nothing and changes neither column.

        ``false_positive_cause`` is touched only on the determining branch.
        Any category other than ``false_positive`` clears it. A false-positive
        close that states the field, including null, stores that. One that
        omits the field leaves a standing cause. A value outside the set raises
        ``ValueError`` before anything is written.

        **A person's determining close takes the case** (#4983), unless the
        same save named an owner (``take_ownership=False``). A closer who does
        not resolve, cannot read the case, or is off its team leaves the owner
        alone and the close still lands.
        """
        if false_positive_cause is _CAUSE_OMITTED:
            stated_cause: object = _CAUSE_OMITTED
        elif false_positive_cause is None or isinstance(false_positive_cause, str):
            stated_cause = false_positive_cause_value(false_positive_cause)
        else:
            raise ValueError(f"{false_positive_cause!r} is not a false-positive cause")

        from core.cases.case_sla_service import CaseSLAService
        from core.storage.models import CaseClosureInfo

        case = session.query(Case).filter(Case.case_id == case_id).first()
        if not case:
            return None

        category = ClosureCategory(closure_category)
        principal, actor_text = actor_identity(session, closed_by)
        stored_by = principal or actor_text
        channel = close_channel()
        if closed_by_person(channel):
            from core.response.ceiling import drop_after_commit

            # A person's closure can take a workflow under its floor (#3624).
            drop_after_commit(session)

        case.status = "closed"

        # Updated in place rather than merged over: merging a fresh row nulls
        # every field this call did not state, so a re-close would erase the
        # root cause and lessons learned of the close before it.
        closure = session.get(CaseClosureInfo, case_id)
        # The branch that writes the category and the channel. An unspecified
        # status edit over a standing determination is not it.
        determining = closure is None or (
            category is not ClosureCategory.UNSPECIFIED
            or closure.closure_category == ClosureCategory.UNSPECIFIED.value
        )
        if closure is None:
            closure = CaseClosureInfo(
                case_id=case_id,
                closure_category=category.value,
                closed_by=stored_by,
                closed_by_text=actor_text,
                close_channel=channel,
            )
            session.add(closure)
        elif determining:
            if (
                trust_word(closure.close_channel) == "analyst"
                and channel == CHANNEL_AGENT
            ):
                logger.info(
                    "Case %s was closed by an analyst and is being re-closed by "
                    "an agent as %s; its Verdict's Trust drops to agent",
                    case_id,
                    category.value,
                )
            closure.closure_category = category.value
            closure.closed_by = stored_by
            closure.closed_by_text = actor_text
            closure.close_channel = channel

        if determining:
            if (
                channel == CHANNEL_AGENT
                and category is ClosureCategory.FALSE_POSITIVE
                and closure.sampled_at is None
            ):
                if secrets.randbelow(20) == 0:
                    closure.sampled_at = utcnow()
            closure.evidence_opened = (
                evidence_opened if closed_by_person(channel) else None
            )
            if category is not ClosureCategory.FALSE_POSITIVE:
                closure.false_positive_cause = None
            elif stated_cause is not _CAUSE_OMITTED:
                closure.false_positive_cause = stated_cause

        closure.closed_at = utcnow()
        # Stated fields only. None means this call had nothing to say about the
        # field, which is not the same as saying it is empty.
        for field, value in (
            ("root_cause", root_cause),
            ("lessons_learned", lessons_learned),
            ("recommendations", recommendations),
            ("executive_summary", executive_summary),
            ("false_positive_reason", false_positive_reason),
        ):
            if value is not None:
                setattr(closure, field, value)
        # Notes accumulate. A stated note is added after what is already there:
        # replacing the field would drop an earlier disposition block and any
        # text a person had written (#6483).
        if closure_notes is not None and closure_notes.strip():
            existing = closure.closure_notes or ""
            added = closure_notes.strip()
            closure.closure_notes = (
                existing.rstrip("\n") + "\n\n" + added if existing.strip() else added
            )

        CaseSLAService().mark_resolution_complete(case_id, session)
        session.flush()
        reconcile_case_safely(session, case_id)
        # A merge's close is part of the merge's one entry.
        if on_trail:
            record_close(
                session,
                principal_id=principal,
                case_id=case_id,
                actor_text=actor_text,
                category=category.value,
                by_model=by_model,
                credential_id=current_credential_id(),
                sampled=closure.sampled_at is not None,
                evidence_opened=closure.evidence_opened,
                step_score=step_score,
            )
            if determining and take_ownership:
                self._take_on_close(session, case)
        from core.response.approval_service import settle_for_close

        # Its unanswered asks end with it, not taken, in this transaction (#5107).
        # The disposition block is appended after that, in this same transaction,
        # including a close that leaves a standing determination (#6483).
        settle_for_close(session, case_id, closing_person() or actor_text, principal)
        append_closure_block(session, case_id)
        return closure

    @staticmethod
    def _take_on_close(session: Session, case: Case) -> None:
        """Give the case to the person who closed it, appended after the close.

        Every skip is silent: the close stands. A trail failure is not a skip.
        """
        from core.cases.assignee import (
            AssigneeRefused,
            owner_reads_case,
            resolve_assignee,
        )

        closer = closing_person()
        if not closer:
            return
        try:
            new = resolve_assignee(session, closer, current=case.assignee)
        except AssigneeRefused:
            logger.info(
                "Case %s closed by %r, who resolves to no account; owner left",
                case.case_id,
                closer,
            )
            return
        previous = (case.assignee or "").strip() or None
        new = (new or "").strip() or None
        if new is None or new == previous:
            return
        if not owner_reads_case(session, case, new):
            return
        if case.team_id and not owner_on_team(session, new, case.team_id):
            return
        case.assignee = new
        case.updated_at = utcnow()
        case_trail.append_update(
            session, case.case_id, {"assignee": previous}, {"assignee": new}
        )

    def reopen_case(self, session: Session, case_id: str) -> None:
        """Retract what closing the Case determined, keeping what it wrote.

        A Case is reopened because its determination was wrong or premature, so
        the determination goes and the post-incident write-up stays: root cause,
        lessons learned and the executive summary are work, not a verdict, and
        deleting them is a data loss nobody asked for.

        What must not survive is the category, or the sample drawn from it.
        Left standing, the next status edit -- which states no category of its
        own -- would close the Case back into the determination the reopen
        retracted, and episodic memory would re-derive the Verdict the analyst
        reopened the Case to overturn. ``sampled_at`` is cleared so a later
        agent dismissal can be drawn again. The cause is cleared with the
        category. ``evidence_opened`` stays.
        """
        from core.storage.models import CaseClosureInfo

        closure = session.get(CaseClosureInfo, case_id)
        if closure is not None:
            closure.closure_category = ClosureCategory.UNSPECIFIED.value
            # The draw does not outlive the determination it was taken from.
            closure.sampled_at = None
            closure.false_positive_cause = None
        move_reopened_archived_team(session, case_id)
        from core.response.approval_service import reopen_settled

        # What the close settled is asked again (#5107).
        reopen_settled(session, case_id)

    def merge_cases(
        self,
        target_case_id: str,
        source_case_id: str,
        merged_by: str = "system",
        merger: Optional[User] = None,
    ) -> Optional[int]:
        """Absorb ``source_case_id`` into ``target_case_id``.

        Moves findings, timeline, activities, IOCs, evidence, tasks, and
        comments across; closes the source and links it with a 'merged_into'
        relationship. Returns the number of findings moved, and raises
        ``NotFoundError`` naming whichever case is missing, or that the merger
        can't read. ``merger`` is the signed-in user, for the reader rules
        (``case_readers.merge_readers``); without one, a merge that widens a
        restricted case's readers is refused.

        Runs in its own transaction — the whole merge must land or none of it,
        its trail entry included.
        """
        from core.storage.models import (
            CaseClosureInfo,
            CaseComment,
            CaseEvidence,
            CaseIOC,
            CaseRelationship,
        )

        with unit_of_work() as session:
            target = session.query(Case).filter_by(case_id=target_case_id).first()
            source = (
                session.query(Case)
                .filter_by(case_id=source_case_id)
                .with_for_update()
                .first()
            )
            # A case the merger can't read is not there (#4354).
            if not target or not may_read_case(target):
                raise NotFoundError(f"Target case {target_case_id} not found")
            if not source or not may_read_case(source):
                raise NotFoundError(f"Source case {source_case_id} not found")
            if source.team_id != target.team_id:
                require_merge_source(session, merged_by, source.team_id)
            case_readers.merge_readers(
                session,
                target,
                source,
                case_readers.http_restricter(session, merger) if merger else None,
            )
            remove_watchers_who_cannot_read(session, target)

            target_finding_ids = {f.finding_id for f in target.findings}
            moved_findings = 0
            moved_finding_ids: List[str] = []
            for finding in list(source.findings):
                if finding.finding_id not in target_finding_ids:
                    target.findings.append(finding)
                    moved_findings += 1
                    moved_finding_ids.append(finding.finding_id)
                source.findings.remove(finding)

            target.timeline = (target.timeline or []) + (source.timeline or [])
            target.activities = (target.activities or []) + (source.activities or [])
            target.resolution_steps = (target.resolution_steps or []) + (
                source.resolution_steps or []
            )
            target.mitre_techniques = list(
                set((target.mitre_techniques or []) + (source.mitre_techniques or []))
            )
            target.tags = list(set((target.tags or []) + (source.tags or [])))

            now = utcnow()
            merged_activity = {
                "timestamp": now.isoformat() + "Z",
                "activity_type": "case_merged",
                "description": f"Merged case {source_case_id} into this case",
                "details": {
                    "source_case_id": source_case_id,
                    "source_title": source.title,
                    "target_case_id": target_case_id,
                    "findings_moved": moved_findings,
                    "finding_ids": moved_finding_ids,
                    "merged_by": merged_by,
                },
                **activity_actor(merged_by, session),
            }
            target.activities.append(merged_activity)

            if target.priority and source.priority:
                target.priority = preferred_merge_priority(
                    target.priority, source.priority
                )

            # Reparent the source's child records onto the target. Tolerated
            # per-model, as before the extraction: a merge still completes if
            # one child table is unavailable.
            for model in (CaseIOC, CaseEvidence, CaseTask, CaseComment):
                try:
                    rows = session.query(model).filter_by(case_id=source_case_id).all()
                except Exception:
                    continue
                for row in rows:
                    row.case_id = target_case_id

            session.add(
                CaseRelationship(
                    case_id=source_case_id,
                    related_case_id=target_case_id,
                    relationship_type="merged_into",
                    created_by=merged_by,
                    notes=f"Case merged into {target_case_id}",
                )
            )

            # A merge closes the source, and what it concluded is that this
            # record is the same record as another one -- which is the
            # `duplicate` category, and the category that writes no Verdict.
            # Left unrecorded, the close reads to episodic memory as one with no
            # stated reason and mints an inconclusive Verdict for a Case that
            # concluded nothing, counting the target's determination twice.
            #
            # A source that already determined something keeps it. `duplicate`
            # is a stated category, so `close_case` would let it overwrite an
            # analyst's `false_positive` -- and being the category that writes
            # no Verdict, it would withdraw the one already written. A merge
            # relates two records; it does not overturn what one of them found.
            from core.response.approval_service import reparent_for_merge

            # The source's asks follow its evidence rather than settle (#5107).
            reparent_for_merge(session, source_case_id, target_case_id, merged_by)
            # Moved asks no longer name the source. On an already-closed target
            # they would otherwise never appear in any closure notes (#6483).
            if target.status == "closed":
                append_closure_block(session, target_case_id, settling=False)
            standing = session.get(CaseClosureInfo, source_case_id)
            stated = (standing.closure_category or "").strip() if standing else ""
            if stated not in ("", ClosureCategory.UNSPECIFIED.value):
                logger.info(
                    "Case %s closed as %s is being merged into %s; the merge "
                    "records the relationship and leaves the determination",
                    source_case_id,
                    stated,
                    target_case_id,
                )
            else:
                self.close_case(
                    session,
                    source_case_id,
                    closure_category=ClosureCategory.DUPLICATE,
                    closed_by=merged_by,
                    closure_notes=f"Merged into {target_case_id}",
                    on_trail=False,
                )

            # Both Cases changed what they hold, whether or not the close ran.
            reconcile_case_safely(session, source_case_id)
            reconcile_case_safely(session, target_case_id)

            source.description = (source.description or "") + (
                f"\n\n[MERGED] This case was merged into {target_case_id} "
                f"by {merged_by} on {now.isoformat()}Z"
            )
            if moved_finding_ids:
                _review_after_merge(session, target, merged_activity)
            # One entry, on the target. The trail's case filter also matches
            # source_case_id, so the source's record finds it too.
            case_trail.append_or_legacy(
                session,
                action=case_trail.MERGE,
                signed_in=merged_by,
                case_id=target_case_id,
                ids=lambda: {
                    "source_case_id": source_case_id,
                    "findings_moved": moved_findings,
                },
            )
            return moved_findings
