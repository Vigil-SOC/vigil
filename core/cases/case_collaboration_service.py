"""
Case Collaboration Service - Comments, watchers, and collaboration.

Handles case comments, @mentions, watchers, and activity feeds.
"""

import logging
from typing import Dict, List, Optional
from urllib.parse import quote

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from core.auth.permissions import CaseReader, may_read_case
from core.cases import case_trail
from core.cases.case_notification_service import (
    extract_mentions,
    may_receive,
    principal_of,
)
from core.cases.case_records_service import case_to_read, case_to_write
from core.exceptions import NotFoundError, SOCError
from core.platform.notices import notify, send_notices
from core.storage.models import Case, CaseAuditLog, CaseComment, CaseWatcher
from core.storage.service import COMMENT, EDIT, OPEN, case_held, closed_since
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)


def _comment_audit(
    session: Session,
    case_id: str,
    comment_id: int,
    action: str,
    actor: str,
    previous: str,
    current: str,
) -> None:
    """Name who changed a comment, and keep the wording they replaced.

    The case record reads ``entity_type == case`` rows, and its text is the
    summary, so the previous wording has to be in that sentence. On the trail
    the previous wording is ``operator_text``, beside the hash.
    """
    verb = "edited" if action == "update" else "deleted"
    case_trail.append_or_legacy(
        session,
        action=(
            case_trail.COMMENT_UPDATE
            if action == "update"
            else case_trail.COMMENT_DELETE
        ),
        signed_in=actor,
        case_id=case_id,
        operator_text=previous,
        legacy=CaseAuditLog(
            entity_type="case",
            entity_id=case_id,
            action=action,
            field_name="content",
            old_value=previous,
            new_value=current,
            change_summary=(
                f"{actor} {verb} comment {comment_id}. Previous text: {previous}"
            ),
            changed_by=actor,
        ),
        ids=lambda: {"comment_id": comment_id},
    )


def _watcher_audit(
    session: Session,
    action: str,
    case_id: str,
    user_id: str,
    signed_in: Optional[str],
) -> None:
    """The watcher's principal id is hashed; a ``user_id`` that names no live
    account (a free string the route accepts) goes beside it instead."""
    principal = _principal_of(session, user_id)
    case_trail.append_or_legacy(
        session,
        action=action,
        signed_in=signed_in,
        case_id=case_id,
        operator_text=None if principal else user_id,
        ids=lambda: {"watcher": principal},
    )


_principal_of = principal_of


def remove_watchers_who_cannot_read(session: Session, case: Case) -> List[str]:
    """Remove every watcher who can't read ``case``, one ``case.watcher.remove``
    entry each, by whoever is bound. For a restrict, a narrowing, or a merge."""
    from core.auth.permissions import case_restricted

    if not case_restricted(case):
        return []
    case = case_held(session, case)
    removed: List[str] = []
    watchers = (
        session.query(CaseWatcher).filter(CaseWatcher.case_id == case.case_id).all()
    )
    for watcher in watchers:
        if may_receive(session, case, watcher.user_id):
            continue
        session.delete(watcher)
        _watcher_audit(
            session, case_trail.WATCHER_REMOVE, case.case_id, watcher.user_id, None
        )
        removed.append(watcher.user_id)
    return removed


class WatcherRefused(SOCError):
    """The named watcher may not read the case."""

    status_code = 409

    def __init__(self, message: str):
        super().__init__(message, "WATCHER_REFUSED")


class CaseCollaborationService:
    """Service for managing case collaboration."""

    def __init__(self):
        """Initialize the collaboration service."""

    def add_comment(
        self,
        case_id: str,
        author: str,
        content: str,
        parent_comment_id: Optional[int] = None,
        session: Optional[Session] = None,
        notice_ids: Optional[List[int]] = None,
        source: Optional[str] = None,
        write: str = COMMENT,
    ) -> Optional[CaseComment]:
        """
        Add a comment to a case.

        Args:
            case_id: Case ID
            author: Comment author
            content: Comment content
            parent_comment_id: Parent comment ID for threading
            session: Database session (optional)
            notice_ids: With a joined session, receives the ids of the notices
                written, for the caller to ``send_notices`` once it commits
            source: Where a comment not written in Vigil came from (``jira``).
                Its author is that system's name for the person, so the trail
                names it ``<source>:<author>`` and never resolves it to an account.
            write: ``COMMENT``, a person's or an agent's, which the seal on a
                closed case lets a person add and refuses to an agent (#6967);
                ``OPEN`` for a readback (Jira, Slack), never refused. Either
                lands marked After close.

        Returns:
            Created CaseComment or None

        Mentioned people and watchers get a bell notice, mailed after the
        commit. An owned session rolls back and this returns None, as
        ``default_on_error`` did. A joined session does not roll back — the
        caller commits — so a trail failure propagates and that commit does
        not happen.
        """
        joined = session is not None
        try:
            with unit_of_work(session) as session:
                case = case_to_write(session, case_id, write=write)
                mentions = extract_mentions(content)

                comment = CaseComment(
                    case_id=case_id,
                    parent_comment_id=parent_comment_id,
                    author=author,
                    content=content,
                    mentions=mentions,
                    is_edited=False,
                    is_deleted=False,
                    source=source,
                    after_close=closed_since(session, case),
                )

                session.add(comment)

                # From outside Vigil, the author is never taken for an account.
                actor = f"{source}:{author}" if source else author
                sent = self._notify_comment(session, case, actor, content, mentions)

                # No CaseAuditLog today. The trail row, when there is one,
                # commits with the comment or not at all.
                case_trail.append_or_legacy(
                    session,
                    action=case_trail.COMMENT,
                    signed_in=actor,
                    case_id=case_id,
                    ids=lambda: {"comment_id": comment.comment_id, "source": source},
                )

                logger.info(f"Added comment to case {case_id} by {author}")
            if joined:
                if notice_ids is not None:
                    notice_ids.extend(sent)
            else:
                send_notices(sent)  # the comment has committed
            return comment
        except Exception as exc:
            if isinstance(exc, NotFoundError) or case_trail.propagates(exc, joined):
                raise
            logger.exception("CaseCollaborationService.add_comment failed")
            return None

    @staticmethod
    def _notify_comment(
        session: Session,
        case: Case,
        author: str,
        content: str,
        mentions: List[str],
    ) -> List[int]:
        """Bell notices for a new comment: one per person mentioned, one per watcher.

        Each person is named by username or account id and told once of each
        kind; the author is not told. A mention naming no account sends nothing. A
        watcher who switched ``new_comment`` off, or who may not read the
        case, gets none (``notify``'s ``about_case``). Returns the notice ids
        to mail after the commit.
        """
        author_principal = principal_of(session, author)
        snippet = content if len(content) <= 100 else content[:100] + "..."
        link = f"/cases?case={quote(case.case_id, safe='')}"
        told = {  # per kind; starting with the author keeps them out
            "comment_mention": {author_principal},
            "new_comment": {author_principal},
        }
        sent: List[int] = []

        def tell(name: str, kind: str, title: str, message: str) -> None:
            principal = principal_of(session, name)
            if principal is None or principal in told[kind]:
                return
            told[kind].add(principal)
            notice_id = notify(
                principal,
                kind,
                title,
                message,
                link=link,
                metadata={"case_id": case.case_id, "comment_author": author},
                session=session,
                about_case=case.case_id,
            )
            if notice_id is not None:
                sent.append(notice_id)

        for name in mentions:
            tell(
                name,
                "comment_mention",
                "Mentioned in Comment",
                f'{author} mentioned you in case "{case.title}": {snippet}',
            )
        watchers = session.query(CaseWatcher).filter(
            CaseWatcher.case_id == case.case_id
        )
        for watcher in watchers:
            if (watcher.notification_preferences or {}).get("new_comment", True):
                tell(
                    watcher.user_id,
                    "new_comment",
                    "New Comment",
                    f"{author} added a comment",
                )
        return sent

    def update_comment(
        self,
        case_id: str,
        comment_id: int,
        new_content: str,
        edited_by: str,
        session: Optional[Session] = None,
    ) -> bool:
        """
        Update a comment on this case.

        Args:
            case_id: Case the comment must belong to
            comment_id: Comment ID
            new_content: New comment content
            edited_by: Signed-in user making the edit
            session: Database session (optional)

        Returns:
            True if the comment was on this case and was updated
        """
        with unit_of_work(session) as session:
            comment = self._comment_on_case(session, case_id, comment_id)
            if comment is None:
                return False

            previous = comment.content
            comment.content = new_content
            comment.is_edited = True
            comment.mentions = extract_mentions(new_content)
            _comment_audit(
                session,
                case_id,
                comment_id,
                "update",
                edited_by,
                previous,
                new_content,
            )
            return True

    def delete_comment(
        self,
        case_id: str,
        comment_id: int,
        deleted_by: str,
        soft_delete: bool = True,
        session: Optional[Session] = None,
    ) -> bool:
        """
        Delete a comment on this case.

        Args:
            case_id: Case the comment must belong to
            comment_id: Comment ID
            deleted_by: Signed-in user deleting it
            soft_delete: If True, mark as deleted; if False, hard delete
            session: Database session (optional)

        Returns:
            True if the comment was on this case and was deleted
        """
        with unit_of_work(session) as session:
            comment = self._comment_on_case(session, case_id, comment_id)
            if comment is None:
                return False

            previous = comment.content
            if soft_delete:
                comment.is_deleted = True
                comment.content = "[deleted]"
                current = comment.content
            else:
                session.delete(comment)
                current = "[deleted]"
            _comment_audit(
                session,
                case_id,
                comment_id,
                "delete",
                deleted_by,
                previous,
                current,
            )
            return True

    def _comment_on_case(
        self, session: Session, case_id: str, comment_id: int
    ) -> Optional[CaseComment]:
        """The comment, read under its case's lock for an edit or delete.

        One there at the close is sealed with the case; one added after it
        follows today's rules (#6967). Its mark never changes, so it is read
        before the lock."""
        after_close = session.scalar(
            select(CaseComment.after_close).where(
                CaseComment.comment_id == comment_id, CaseComment.case_id == case_id
            )
        )
        case_to_write(session, case_id, write=COMMENT if after_close else EDIT)
        return (
            session.query(CaseComment)
            .filter(
                CaseComment.comment_id == comment_id,
                CaseComment.case_id == case_id,
            )
            .first()
        )

    def get_case_comments(
        self,
        case_id: str,
        include_deleted: bool = False,
        session: Optional[Session] = None,
    ) -> List[CaseComment]:
        """
        Get all comments for a case.

        Args:
            case_id: Case ID
            include_deleted: Include deleted comments
            session: Database session (optional)

        Returns:
            List of CaseComment objects
        """
        with unit_of_work(session) as session:
            case_to_read(session, case_id)
            query = session.query(CaseComment).filter(CaseComment.case_id == case_id)

            if not include_deleted:
                query = query.filter(CaseComment.is_deleted.is_(False))

            return query.order_by(CaseComment.created_at.asc()).all()

    def add_watcher(
        self,
        case_id: str,
        user_id: str,
        notification_preferences: Optional[Dict] = None,
        session: Optional[Session] = None,
        added_by: Optional[str] = None,
    ) -> Optional[CaseWatcher]:
        """
        Add a watcher to a case.

        Args:
            case_id: Case ID
            user_id: User ID to add as watcher
            notification_preferences: Notification preferences
            session: Database session (optional)
            added_by: Signed-in username; unset is the bound caller

        Returns:
            Created CaseWatcher or None

        A new watcher is one ``case.watcher.add`` entry; a failed append fails
        the write, as ``add_comment``.
        """
        joined = session is not None
        try:
            with unit_of_work(session) as session:
                case = case_to_write(session, case_id, write=OPEN)
                # Someone who may not read the case can't watch it.
                principal = _principal_of(session, user_id)
                if not may_read_case(case, CaseReader(principal)):
                    raise WatcherRefused(
                        f"{user_id} can't read this case, so can't watch it"
                    )
                # Check if already watching
                existing = (
                    session.query(CaseWatcher)
                    .filter(
                        and_(
                            CaseWatcher.case_id == case_id,
                            CaseWatcher.user_id == user_id,
                        )
                    )
                    .first()
                )

                if existing:
                    logger.info(f"User {user_id} already watching case {case_id}")
                    return existing

                watcher = CaseWatcher(
                    case_id=case_id,
                    user_id=user_id,
                    notification_preferences=notification_preferences or {},
                )

                session.add(watcher)
                _watcher_audit(
                    session, case_trail.WATCHER_ADD, case_id, user_id, added_by
                )

                logger.info(f"Added watcher {user_id} to case {case_id}")
                return watcher
        except Exception as exc:
            if isinstance(exc, SOCError) or case_trail.propagates(exc, joined):
                raise
            logger.exception("CaseCollaborationService.add_watcher failed")
            return None

    def remove_watcher(
        self,
        case_id: str,
        user_id: str,
        session: Optional[Session] = None,
        removed_by: Optional[str] = None,
    ) -> bool:
        """
        Remove a watcher from a case.

        Args:
            case_id: Case ID
            user_id: User ID to remove
            session: Database session (optional)
            removed_by: Signed-in username; unset is the bound caller

        Returns:
            True if successful

        One ``case.watcher.remove`` entry; a failed append fails it, as
        ``add_watcher``.
        """
        joined = session is not None
        try:
            with unit_of_work(session) as session:
                case_to_write(session, case_id, write=OPEN)
                watcher = (
                    session.query(CaseWatcher)
                    .filter(
                        and_(
                            CaseWatcher.case_id == case_id,
                            CaseWatcher.user_id == user_id,
                        )
                    )
                    .first()
                )

                if not watcher:
                    return False

                session.delete(watcher)
                _watcher_audit(
                    session, case_trail.WATCHER_REMOVE, case_id, user_id, removed_by
                )

                logger.info(f"Removed watcher {user_id} from case {case_id}")
                return True
        except Exception as exc:
            if isinstance(exc, NotFoundError) or case_trail.propagates(exc, joined):
                raise
            logger.exception("CaseCollaborationService.remove_watcher failed")
            return False

    def get_case_watchers(
        self, case_id: str, session: Optional[Session] = None
    ) -> List[CaseWatcher]:
        """
        Get all watchers for a case.

        Args:
            case_id: Case ID
            session: Database session (optional)

        Returns:
            List of CaseWatcher objects
        """
        with unit_of_work(session) as session:
            case_to_read(session, case_id)
            return (
                session.query(CaseWatcher).filter(CaseWatcher.case_id == case_id).all()
            )
