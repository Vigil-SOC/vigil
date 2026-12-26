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

    # What a close found (#7007): the words a close is made in now.
    ATTACK_CONFIRMED = "attack_confirmed"
    ATTACK_BLOCKED = "attack_blocked"
    EXPECTED_ACTIVITY = "expected_activity"
    FALSE_ALARM = "false_alarm"
    NO_ATTACK_FOUND = "no_attack_found"
    NOT_DETERMINED = "not_determined"
    DUPLICATE = "duplicate"
    UNSPECIFIED = "unspecified"
    # Older closes and API callers' words: still stored and accepted, never
    # translated (D38).
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    UNABLE_TO_RESOLVE = "unable_to_resolve"


# The six outcomes a close says it found, in the order the console offers them.
OUTCOMES: Sequence[ClosureCategory] = (
    ClosureCategory.ATTACK_CONFIRMED,
    ClosureCategory.ATTACK_BLOCKED,
    ClosureCategory.EXPECTED_ACTIVITY,
    ClosureCategory.FALSE_ALARM,
    ClosureCategory.NO_ATTACK_FOUND,
    ClosureCategory.NOT_DETERMINED,
)
# What a person or agent may close with: the six, plus Duplicate.
CLOSE_CHOICES: Sequence[ClosureCategory] = (*OUTCOMES, ClosureCategory.DUPLICATE)
# The word API callers still send and receive for each outcome (D37).
_API_WORDS: Mapping[ClosureCategory, ClosureCategory] = {
    ClosureCategory.ATTACK_CONFIRMED: ClosureCategory.RESOLVED,
    ClosureCategory.ATTACK_BLOCKED: ClosureCategory.RESOLVED,
    ClosureCategory.EXPECTED_ACTIVITY: ClosureCategory.FALSE_POSITIVE,
    ClosureCategory.FALSE_ALARM: ClosureCategory.FALSE_POSITIVE,
    ClosureCategory.NO_ATTACK_FOUND: ClosureCategory.UNABLE_TO_RESOLVE,
    ClosureCategory.NOT_DETERMINED: ClosureCategory.UNABLE_TO_RESOLVE,
}


def api_category(value: str | None) -> str | None:
    """The old word for a stored category: an outcome's, else the value as stored."""
    try:
        return _API_WORDS.get(ClosureCategory(value), ClosureCategory(value)).value
    except ValueError:
        return value


def exact_outcome(value: str | None) -> str | None:
    """The stored outcome when it is one of the six; None for every older word."""
    try:
        return value if ClosureCategory(value) in OUTCOMES else None
    except ValueError:
        return None


def api_closure(payload: dict) -> dict:
    """A serialized closure as API callers read it: the old word, plus the exact outcome."""
    stored = payload.get("closure_category")
    return {
        **payload,
        "closure_category": api_category(stored),
        "outcome": exact_outcome(stored),
    }


def requested_category(
    category: ClosureCategory | str, outcome: ClosureCategory | str | None
) -> ClosureCategory:
    """What a close request stores: the exact outcome when one is sent, else the
    word sent (an old word stays the old word). ValueError when the two disagree."""
    category = ClosureCategory(category)
    if outcome is None:
        return category
    outcome = ClosureCategory(outcome)
    if outcome not in OUTCOMES:
        raise ValueError(f"{outcome.value!r} is not one of the six outcomes")
    if category.value not in (outcome.value, api_category(outcome.value)):
        raise ValueError(
            f"outcome {outcome.value!r} is a {api_category(outcome.value)!r} close, "
            f"not {category.value!r}"
        )
    return outcome


def same_conclusion(a: str | None, b: str | None) -> bool:
    """Whether an agent's close agrees with a standing conclusion: the same word
    for API callers, so a run's ``expected_activity`` agrees with a person's older
    ``false_positive`` exactly as its ``false_positive`` did before (#7007)."""
    return a == b or (a is not None and api_category(a) == api_category(b))


def says_false(value: str | None) -> bool:
    """A close that the activity was not real: false alarm, expected activity, or the old word."""
    return closure_says_real(value) is False


# The state of a case's standing reason (``CaseClosureInfo.standing_reason_state``).
REASON_BEFORE = "before"  # closed before closes kept their own reasons
REASON_NONE = "none"  # the standing close gave no reason
REASON_GIVEN = "given"


class FalsePositiveCause(str, Enum):
    """Which kind of fix a false-positive determination is.

    It refines a ``false_alarm`` (or older ``false_positive``) close and a noise
    mark. Absence is a null column, not a member: ``not_given`` is not stored.
    An ``expected_activity`` close stores no cause: the outcome says it, and
    readers that bucket by cause read it as ``expected`` (``false_cause``).
    """

    EXPECTED = "expected"
    TOO_BROAD = "too_broad"
    DATA = "data"
    OTHER = "other"


def false_cause(category: str | None, cause: str | None) -> str | None:
    """The cause a reader buckets a close under: an expected-activity close is ``expected``."""
    if category == ClosureCategory.EXPECTED_ACTIVITY.value:
        return FalsePositiveCause.EXPECTED.value
    return cause


# The categories a false-positive cause refines on a close.
CAUSE_CATEGORIES = (ClosureCategory.FALSE_ALARM, ClosureCategory.FALSE_POSITIVE)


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
    # A close made in Jira: findable and labelled, neither a person's conclusion
    # nor an agent's (#6941).
    JIRA = "jira"


# What each closure category concluded: the one mapping episodic memory writes
# Verdicts from and agent agreement scores against. ``duplicate`` is absent on
# purpose: a Case closed as a duplicate concluded nothing about the activity, it
# said this record is the same record as another one. Writing an inconclusive
# Verdict for it would put a claim in memory that nobody made, and writing a
# proven one would count one determination twice.
CLOSURE_OUTCOMES: Mapping[ClosureCategory, VerdictOutcome] = {
    ClosureCategory.ATTACK_CONFIRMED: VerdictOutcome.PROVEN,
    ClosureCategory.ATTACK_BLOCKED: VerdictOutcome.PROVEN,
    ClosureCategory.EXPECTED_ACTIVITY: VerdictOutcome.FALSE_POSITIVE,
    ClosureCategory.FALSE_ALARM: VerdictOutcome.FALSE_POSITIVE,
    ClosureCategory.NO_ATTACK_FOUND: VerdictOutcome.INCONCLUSIVE,
    ClosureCategory.NOT_DETERMINED: VerdictOutcome.INCONCLUSIVE,
    ClosureCategory.RESOLVED: VerdictOutcome.PROVEN,
    ClosureCategory.FALSE_POSITIVE: VerdictOutcome.FALSE_POSITIVE,
    ClosureCategory.UNABLE_TO_RESOLVE: VerdictOutcome.INCONCLUSIVE,
    ClosureCategory.UNSPECIFIED: VerdictOutcome.INCONCLUSIVE,
}

# ``close_channel`` values. Trust is derived; the client cannot send either.
CHANNEL_COOKIE = "cookie"
CHANNEL_AGENT = "agent"
# A Jira resolution the operator mapped, made outside Vigil (#6223): not read as
# a person's close nor as an agent's (#6941).
CHANNEL_JIRA = "jira"
# Closes from an outside door, each its own channel so none reads as an agent's (#7056):
# console chat, an API token (or any non-person login), an outside /mcp client, and
# dev mode's local account.
CHANNEL_CHAT = "chat"
CHANNEL_API_TOKEN = "api_token"
CHANNEL_MCP = "mcp"
CHANNEL_LOCAL = "local"
# The channels that read as a person; the SQL filters match this same set.
PERSON_CHANNELS = (CHANNEL_COOKIE,)

# Who closed a case, in one word (#7056). Every count and filter reads this.
KIND_PERSON = "person"
KIND_RUN = "run"  # one of Vigil's workflow runs
KIND_CHAT = "chat"
KIND_API_TOKEN = "api_token"
KIND_MCP = "mcp"
KIND_JIRA = "jira"
KIND_LOCAL = "local"  # dev mode's local account: neither a person nor an agent
# The agent channel with no run on the row: nothing says who, so nothing is guessed.
KIND_UNRECORDED = "unrecorded"
CLOSER_KINDS = (
    KIND_PERSON,
    KIND_RUN,
    KIND_CHAT,
    KIND_API_TOKEN,
    KIND_MCP,
    KIND_JIRA,
    KIND_LOCAL,
    KIND_UNRECORDED,
)
# The one channel-to-kind table. The agent channel splits on the run id (below);
# the SQL filters derive their channel sets from this too.
_CHANNEL_KINDS: Mapping[str, str] = {
    CHANNEL_COOKIE: KIND_PERSON,
    CHANNEL_JIRA: KIND_JIRA,
    CHANNEL_CHAT: KIND_CHAT,
    CHANNEL_API_TOKEN: KIND_API_TOKEN,
    CHANNEL_MCP: KIND_MCP,
    CHANNEL_LOCAL: KIND_LOCAL,
}
# Closes Vigil's own runs made, and the ones that cannot say: what ``agent`` filters.
AGENT_KINDS = (KIND_RUN, KIND_UNRECORDED)
# Neither a person nor an agent: in no person or run figure.
NEITHER_KINDS = (KIND_JIRA, KIND_LOCAL)


def closer_kind(channel: str | None, run_id: str | None = None) -> str:
    """Who closed it: person, run, chat, api_token, mcp, jira, local or unrecorded.

    A run is the agent channel with ``closed_by_run_id`` set. An agent-channel row
    with none (older closes, and no closure row) is ``unrecorded``.
    """
    if channel in _CHANNEL_KINDS:
        return _CHANNEL_KINDS[channel]
    return KIND_RUN if run_id else KIND_UNRECORDED


def kind_channels(kind: str) -> tuple[str, ...]:
    """The stored channels a kind is on; a run and unrecorded share ``agent``."""
    if kind in AGENT_KINDS:
        return (CHANNEL_AGENT,)
    return tuple(c for c, k in _CHANNEL_KINDS.items() if k == kind)


def trust_word(channel: str | None) -> str:
    """``analyst`` for a person's console cookie, ``jira`` for a Jira close, else ``agent``."""
    if channel in PERSON_CHANNELS:
        return ClosedByKind.ANALYST.value
    if channel == CHANNEL_JIRA:
        return ClosedByKind.JIRA.value
    return ClosedByKind.AGENT.value


def closed_by_person(channel: str | None) -> bool:
    """A person closed it on the console; a Jira close is not that."""
    return trust_word(channel) == ClosedByKind.ANALYST.value


def closed_by_agent(channel: str | None) -> bool:
    """An agent closed it; no closure row (``None``) counts as an agent close."""
    return trust_word(channel) == ClosedByKind.AGENT.value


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
    stored channel is ``local`` (``agent`` before that channel) and whose closer
    is the dev principal. Jira is
    not a person here. ``unspecified`` concluded nothing, so it never stands.
    """
    if closure is None or closure.closure_category == ClosureCategory.UNSPECIFIED.value:
        return False
    if closure.close_channel == CHANNEL_COOKIE:
        return True
    # Dev mode's close: the local channel, or ``agent`` on rows from before it had one.
    return (
        closure.close_channel in (CHANNEL_AGENT, CHANNEL_LOCAL)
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
            "answers it; a person answers it on the case's page in the console. "
            f"Add any new evidence with {CHALLENGE_TOOL}. Nothing was changed.",
        )


class MergedConclusionStands(ConclusionStands):
    """Vigil's own agent's close refused (#7168): a person's conclusion came with
    a case merged into this one, and no person has chosen what stands here since."""

    code = "merged_conclusion_stands"

    def __init__(self, category: str, author: str, from_case: str, would: str):
        self.from_case, self.would = from_case, would
        super().__init__(
            category,
            author,
            message=f"A person's conclusion came with case {from_case}, merged into "
            f"this case: {category}, by {author}. Until a person chooses what stands "
            f"here, no agent may close it as {would}; a person will see both "
            f"conclusions. If your evidence says otherwise, leave the case open and "
            f"say why in a note. Nothing was changed.",
        )


class MergeHeld(Exception):
    """A close by one of Vigil's runs refused after a merge (#7078): ``why`` says
    which rule (``merge_refusal.refusal``). A person's close is never refused."""

    code = "merge_holds_close"

    def __init__(self, why: str):
        self.why = why
        super().__init__(f"Not closed: {why}. Nothing was changed.")


class ChallengeRefused(Exception):
    """A challenge refused before anything is written, with what to do instead."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.message, self.code = message, code


# A person's answers to a challenge (#7006).
ANSWER_KEEP = "keep"
ANSWER_CHANGE = "change"
ANSWER_NO_LONGER_HOLDS = "no_longer_holds"
# How a challenge ended with no answer (#7172), stored as ``ended.reason``.
ENDED_REOPENED = "reopened"
ENDED_ATTACK_GONE = "attack_gone"


def open_challenge(closure) -> Optional[dict]:
    """The challenge on this closure row while no person has answered it (#7005)
    and nothing ended it (#7172)."""
    challenge = getattr(closure, "challenge", None)
    if (
        not isinstance(challenge, dict)
        or challenge.get("answered")
        or challenge.get("ended")
    ):
        return None
    return challenge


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


# The stored words that said the activity was real, and that it was not.
REAL_CATEGORIES = tuple(c.value for c in ClosureCategory if closure_says_real(c.value))
NOT_REAL_CATEGORIES = tuple(c.value for c in ClosureCategory if says_false(c.value))


__all__: Sequence[str] = (
    "AGENT_KINDS",
    "CHANNEL_AGENT",
    "CHANNEL_API_TOKEN",
    "CHANNEL_CHAT",
    "CHANNEL_COOKIE",
    "CHANNEL_JIRA",
    "CHANNEL_LOCAL",
    "CHANNEL_MCP",
    "CLOSER_KINDS",
    "KIND_API_TOKEN",
    "KIND_CHAT",
    "KIND_JIRA",
    "KIND_LOCAL",
    "KIND_MCP",
    "KIND_PERSON",
    "KIND_RUN",
    "KIND_UNRECORDED",
    "NEITHER_KINDS",
    "ANSWER_CHANGE",
    "ANSWER_KEEP",
    "ANSWER_NO_LONGER_HOLDS",
    "ENDED_ATTACK_GONE",
    "ENDED_REOPENED",
    "CHALLENGE_TOOL",
    "CAUSE_CATEGORIES",
    "CLOSE_CHOICES",
    "CLOSURE_OUTCOMES",
    "NOT_REAL_CATEGORIES",
    "OUTCOMES",
    "REAL_CATEGORIES",
    "api_category",
    "api_closure",
    "exact_outcome",
    "false_cause",
    "says_false",
    "ChallengeOpen",
    "ChallengeRefused",
    "ClosedByKind",
    "ClosureCategory",
    "requested_category",
    "same_conclusion",
    "ConclusionStands",
    "FalsePositiveCause",
    "MergeHeld",
    "MergedConclusionStands",
    "PERSON_CHANNELS",
    "closed_by_agent",
    "closed_by_person",
    "closer_kind",
    "closure_says_real",
    "conclusion_author",
    "false_positive_cause_value",
    "kind_channels",
    "open_challenge",
    "person_concluded",
    "trust_word",
)
