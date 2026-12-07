"""Who a case notice is for: resolving names, and reading a comment's @mentions."""

import re
from typing import List, Optional

from sqlalchemy.orm import Session

from core.storage.models import Case, User


def principal_of(session: Session, name: str) -> Optional[str]:
    """A watcher or a mention is named by username or by account id."""
    from core.cases.agent_closure import principal_for_username

    principal = principal_for_username(session, name)
    if principal is None:
        row = session.get(User, name)
        principal = row.principal_id if row is not None else None
    return principal


def may_receive(session: Session, case: Optional[Case], name: str) -> bool:
    """Notices about a restricted case go only to its readers (#4357)."""
    from core.cases.assignee import principal_reads_case

    if case is None:
        return True
    return principal_reads_case(case, principal_of(session, name), session)


# The notification types a watcher can switch off via
# ``case_watchers.notification_preferences``. This is the whole vocabulary:
# each sender reads the column with ``prefs.get(notification_type, True)``, so a
# key outside this set is stored but never consulted — it looks like a
# suppression switch and silently is not one. Register a type here when you add
# a sender that reads it. See #553.
#
# Types that never read a watcher's preferences (``comment_mention``,
# ``stale_case``) are deliberately absent.
WATCHER_NOTIFICATION_TYPES = frozenset(
    {
        "new_comment",  # case_collaboration_service, through notices.notify
        "alert_joined",  # services/daemon/orchestrator.py, through notices.notify
    }
)


def extract_mentions(text: str) -> List[str]:
    """The distinct ``@name`` mentions in text (alphanumeric, ``_``, ``-``, ``.``)."""
    return list(set(re.findall(r"@([\w.-]+)", text)))
