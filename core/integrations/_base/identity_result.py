"""What an identity provider's reader returns to the Day 1 Report's identity module (#6168, #6169).

Counts only. A reader returns one of these or a ``NotRead`` with its reason; no
user name, ID or address is ever part of either.
"""

from dataclasses import dataclass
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


def cutoff(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


def parse(stamp: Any) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None
