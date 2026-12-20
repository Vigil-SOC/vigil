"""What an identity provider's reader returns to the Day 1 Report's identity module (#6168, #6169).

Counts only. A reader returns one of these or a ``NotRead`` with its reason; no
user name, ID or address is ever part of either.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional


@dataclass
class NotRead:
    reason: str


@dataclass
class Admins:
    """Enabled admins read, by what their MFA registration says. Counts only."""

    read: int  # enabled member admins with a registration record or not
    unregistered: int  # members with no MFA method registered
    no_record: int  # members with no registration record yet
    guests: int  # enabled guest admins, counted apart
    eligible_unread: bool  # PIM-eligible assignments could not be read


@dataclass
class Stale:
    """Enabled accounts past the period, members and guests apart."""

    members: int
    guests: int
    read: int
    total: Optional[int]


# The application identity conditions (#6577), in the order the report shows them.
CONDITIONS = ("no_owner", "unused", "old_credential", "expiring")


@dataclass
class Apps:
    """Application identities read, and how many meet each condition. A condition
    the provider can't answer has a reason in ``unread`` and no count, never 0.
    ``keys`` holds matching entity keys per condition, only for conditions the
    caller switched on; held in memory for the pass, never stored."""

    read: int  # application identities read
    total: Optional[int]
    counted: int  # the ones the conditions cover
    apart: dict[str, int] = field(default_factory=dict)  # by design, by kind
    counts: dict[str, int] = field(default_factory=dict)
    unread: dict[str, str] = field(default_factory=dict)
    keys: dict[str, list[str]] = field(default_factory=dict)


def cutoff(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


def parse(stamp: Any) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None
