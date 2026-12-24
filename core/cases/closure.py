"""How a Case closes: the categories, and who did it.

One module rather than a constant in each writer, because three of them close a
Case — the HTTP close, the MCP tool, and the status edit the console actually
uses — and episodic memory reads what all three wrote. A vocabulary spelled in
four places is a vocabulary that disagrees with itself the first time one is
edited.
"""

from __future__ import annotations

from enum import Enum
from typing import Mapping, Optional, Sequence

# No repo imports there, so no cycle back into memory.
from core.memory.recall_contract import VerdictOutcome


class ClosureCategory(str, Enum):
    """What closing the Case determined.

    ``UNSPECIFIED`` is the one that is not a determination. It exists because
    the console closes a Case by setting its status and asks for no category,
    and the alternative to recording that plainly is either dropping the close
    from memory or picking a determination on the analyst's behalf. Recorded, it
    reads as what it is — closed, no reason stated — and becomes an inconclusive
    Verdict rather than a claim nobody made.
    """

    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"
    UNABLE_TO_RESOLVE = "unable_to_resolve"
    UNSPECIFIED = "unspecified"


# The state of a case's standing reason (``CaseClosureInfo.standing_reason_state``).
REASON_BEFORE = "before"  # closed before closes kept their own reasons
REASON_NONE = "none"  # the standing close gave no reason
REASON_GIVEN = "given"


class FalsePositiveCause(str, Enum):
    """Which kind of fix a false-positive determination is.

    It refines a ``false_positive`` close and a noise mark. Absence is a null
    column, not a member: ``not_given`` is not stored.
    """

    EXPECTED = "expected"
    TOO_BROAD = "too_broad"
    DATA = "data"
    OTHER = "other"


def false_positive_cause_value(value: str | None) -> str | None:
    """The cause to store. ``None`` stays null; anything else must be in the set."""
    if value is None:
        return None
    try:
        return FalsePositiveCause(value.strip()).value
    except ValueError:
        raise ValueError(f"{value!r} is not a false-positive cause") from None


class ClosedByKind(str, Enum):
    """The Trust word a reader shows, and the kind a noise mark stores.

    A closure does not store this word. It stores how the caller authenticated,
    and Trust is derived from that: ``analyst`` only for a person on the
    console cookie. Noise marking still writes the word itself; that path has
    no session to derive from.
    """

    ANALYST = "analyst"
    AGENT = "agent"


# What each closure category concluded: the one mapping episodic memory writes
# Verdicts from and agent agreement scores against. ``duplicate`` is absent on
# purpose: a Case closed as a duplicate concluded nothing about the activity, it
# said this record is the same record as another one. Writing an inconclusive
# Verdict for it would put a claim in memory that nobody made, and writing a
# proven one would count one determination twice.
CLOSURE_OUTCOMES: Mapping[ClosureCategory, VerdictOutcome] = {
    ClosureCategory.RESOLVED: VerdictOutcome.PROVEN,
    ClosureCategory.FALSE_POSITIVE: VerdictOutcome.FALSE_POSITIVE,
    ClosureCategory.UNABLE_TO_RESOLVE: VerdictOutcome.INCONCLUSIVE,
    ClosureCategory.UNSPECIFIED: VerdictOutcome.INCONCLUSIVE,
}

# ``close_channel`` values. Trust is derived; the client cannot send either.
CHANNEL_COOKIE = "cookie"
CHANNEL_AGENT = "agent"
# A Jira resolution the operator mapped: a person's close made outside Vigil (#6223).
CHANNEL_JIRA = "jira"
# The channels that read as a person; the SQL filters match this same set.
PERSON_CHANNELS = (CHANNEL_COOKIE, CHANNEL_JIRA)


def trust_word(channel: str | None) -> str:
    """``analyst`` for a person's console cookie or a mapped Jira resolution."""
    if channel in PERSON_CHANNELS:
        return ClosedByKind.ANALYST.value
    return ClosedByKind.AGENT.value


def closed_by_person(channel: str | None) -> bool:
    """A person closed it; no closure row (``None``) counts as an agent close."""
    return trust_word(channel) == ClosedByKind.ANALYST.value


def _dev_principal(session) -> str | None:
    """The principal the DEV_MODE bypass closes as, or None off dev mode."""
    # Lazy: no repo import at module level (see the memory import above).
    from core.config import get_settings

    if not get_settings().dev_mode:
        return None
    from core.auth.current_user import dev_principal

    if bound := dev_principal.get():
        return bound
    # Outside a request (a run's or /mcp tool call): the admin the bypass resolves to.
    from core.storage.models import User

    row = session.query(User.principal_id).filter(User.username == "admin").first()
    return row[0] if row else None


def person_concluded(session, closure) -> bool:
    """Whether a person's conclusion stands on this closure row (#7004).

    A console close (``cookie``), or one through the dev-mode bypass, whose
    stored channel is ``agent`` and whose closer is the dev principal. Jira is
    not a person here. ``unspecified`` concluded nothing, so it never stands.
    """
    if closure is None or closure.closure_category == ClosureCategory.UNSPECIFIED.value:
        return False
    if closure.close_channel == CHANNEL_COOKIE:
        return True
    return (
        closure.close_channel == CHANNEL_AGENT
        and bool(closure.closed_by)
        and closure.closed_by == _dev_principal(session)
    )


def conclusion_author(closure) -> str:
    """Who made the standing conclusion, as the console names them."""
    return (closure.closed_by_text or closure.closed_by or "a person").strip()


# The one agent tool that disputes a person's conclusion (#7005).
CHALLENGE_TOOL = "challenge_conclusion"


class ConclusionStands(Exception):
    """A close or reopen by Vigil's own agent refused: a person's conclusion stands."""

    code = "conclusion_stands"

    def __init__(
        self,
        category: str,
        author: str,
        *,
        reopen: bool = False,
        message: Optional[str] = None,
    ):
        self.category, self.author = category, author
        act = "reopen the case or change it" if reopen else "change it"
        super().__init__(
            message
            or f"A person's conclusion stands on this case: {category}, by {author}. "
            f"Only a person can {act}. If your evidence says otherwise, call "
            f"{CHALLENGE_TOOL} with the conclusion you would reach and that "
            "evidence: it reopens the case with your challenge for a person to "
            "answer. Nothing was changed."
        )


class ChallengeOpen(ConclusionStands):
    """Any agent's close refused while a challenge on the case is open (#7005)."""

    code = "challenge_open"

    def __init__(self, category: str, author: str):
        super().__init__(
            category,
            author,
            message=f"A challenge to a person's conclusion on this case ({category}, "
            f"by {author}) is open, so no agent may close the case until a person "
            f"answers it in the console. Add any new evidence with {CHALLENGE_TOOL}. "
            "Nothing was changed.",
        )


class ChallengeRefused(Exception):
    """A challenge refused before anything is written, with what to do instead."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.message, self.code = message, code


# How a person answers a challenge (#7006).
ANSWER_KEEP = "keep"
ANSWER_CHANGE = "change"
ANSWER_NO_LONGER_HOLDS = "no_longer_holds"


class ChallengeAnswerRefused(Exception):
    """An answer refused before anything is written. ``status`` is the HTTP
    code; ``answered`` the answer already given, on a second answer."""

    def __init__(
        self,
        message: str,
        code: str,
        status: int = 422,
        answered: Optional[dict] = None,
    ):
        super().__init__(message)
        self.message, self.code, self.status, self.answered = (
            message,
            code,
            status,
            answered,
        )


def open_challenge(closure) -> Optional[dict]:
    """The challenge on this closure row while no person has answered it (#7005)."""
    challenge = getattr(closure, "challenge", None)
    if not isinstance(challenge, dict) or challenge.get("answered"):
        return None
    return challenge


def principal_name(session, principal_id: Optional[str]) -> str:
    """A person's name read live from their principal, so an erasure reaches it."""
    from core.storage.models import Principal, User

    if not principal_id:
        return "a person"
    principal = session.get(Principal, principal_id)
    if principal is not None and (principal.label or "").strip():
        return principal.label.strip()
    user = session.query(User.username).filter(User.principal_id == principal_id)
    row = user.first()
    return row[0] if row else "a person"


def answer_view(session, answered: Optional[dict]) -> Optional[dict]:
    """A stored answer as callers show it: the answerer named live (#7006)."""
    if not isinstance(answered, dict):
        return None
    return {**answered, "by_name": principal_name(session, answered.get("by"))}


def closure_says_real(category: str | None) -> bool | None:
    """Real or not by the closure vocabulary; None when it determined neither."""
    try:
        outcome = CLOSURE_OUTCOMES.get(ClosureCategory(category))
    except ValueError:
        return None
    if outcome is VerdictOutcome.PROVEN:
        return True
    if outcome is VerdictOutcome.FALSE_POSITIVE:
        return False
    return None


__all__: Sequence[str] = (
    "CHANNEL_AGENT",
    "CHANNEL_COOKIE",
    "CHANNEL_JIRA",
    "CHALLENGE_TOOL",
    "ANSWER_CHANGE",
    "ANSWER_KEEP",
    "ANSWER_NO_LONGER_HOLDS",
    "CLOSURE_OUTCOMES",
    "ChallengeAnswerRefused",
    "ChallengeOpen",
    "ChallengeRefused",
    "ClosedByKind",
    "answer_view",
    "principal_name",
    "ClosureCategory",
    "ConclusionStands",
    "FalsePositiveCause",
    "PERSON_CHANNELS",
    "closed_by_person",
    "closure_says_real",
    "conclusion_author",
    "false_positive_cause_value",
    "open_challenge",
    "person_concluded",
    "trust_word",
)
