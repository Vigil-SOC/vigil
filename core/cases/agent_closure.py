"""Who an agent tool call acts as, and the session it writes in."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Iterator, Optional

from sqlalchemy.orm import Session

from core.audit import trail
from core.cases.closure import (
    CHANNEL_AGENT,
    CHANNEL_API_TOKEN,
    CHANNEL_CHAT,
    CHANNEL_COOKIE,
    CHANNEL_LOCAL,
    CHANNEL_MCP,
    closed_by_person,
)
from core.integrations.mcp.surface import current_caller
from core.storage.connection import get_db_session
from core.time import utcnow

# No principal bound: nobody is behind the call, as in a hunt.
CALLER_UNAUTHENTICATED = "agent"

# One trail entry per close. The username sits beside the hash.
CLOSE_ACTION = "case.close"

_http: ContextVar[Optional["HttpActor"]] = ContextVar("vigil_http_actor", default=None)
_credential: ContextVar[Optional[str]] = ContextVar(
    "vigil_close_credential", default=None
)
# A channel Vigil's own code binds for a close it makes on a person's behalf
# outside Vigil (the Jira poll). Never a request's or a tool's argument.
_bound_channel: ContextVar[Optional[str]] = ContextVar(
    "vigil_close_channel", default=None
)


@dataclass(frozen=True)
class HttpActor:
    """The person ``get_current_user`` just accepted, and which door it was."""

    username: str
    principal_id: Optional[str]
    # ``cookie`` or ``bearer``. Dev mode notes nothing: the bypass is not a cookie.
    via: str
    person: bool


def note_http_actor(
    *,
    username: str,
    principal_id: Optional[str],
    via: str,
    person: bool,
) -> HttpActor:
    """Remember the signed-in user for the rest of this request."""
    actor = HttpActor(
        username=username,
        principal_id=principal_id if isinstance(principal_id, str) else None,
        via=via,
        person=person,
    )
    _http.set(actor)
    return actor


def clear_http_actor() -> None:
    """A request that did not accept a session has no HTTP actor."""
    _http.set(None)


def current_http_actor() -> Optional[HttpActor]:
    """Who ``get_current_user`` accepted for this request, if anyone."""
    return _http.get()


@contextmanager
def bound_credential(credential_id: Optional[str]) -> Iterator[None]:
    """The MCP credential this call authenticated with, beside the username."""
    token = _credential.set(credential_id)
    try:
        yield
    finally:
        _credential.reset(token)


def current_credential_id() -> Optional[str]:
    return _credential.get()


@contextmanager
def bound_close_channel(channel: str) -> Iterator[None]:
    """Close as ``channel`` inside this block; the Jira poll binds ``jira``."""
    token = _bound_channel.set(channel)
    try:
        yield
    finally:
        _bound_channel.reset(token)


def _is_chat(claims) -> bool:
    """Whether these signed claims are console chat's, not a run's."""
    # Lazy: tool_principal reads the JWT secret on import, which an upgrade lacks.
    from core.auth.principals import CHAT_PLUGIN_ID, agent_principal_id

    return claims.agent_id == agent_principal_id(CHAT_PLUGIN_ID)


def close_channel() -> str:
    """How the closer signed in, the kind of door a close came through (#7056).

    ``cookie`` only when the access cookie authenticated a person; the cookie
    wins when a bearer is also present, because that is the door
    ``get_current_user`` already took. Otherwise ``chat`` (console chat's signed
    claims), ``api_token`` (a token, a bearer or a service account), ``mcp`` (an
    outside /mcp client), ``local`` (the dev-mode bypass), else ``agent``: a
    run's tool calls and anything with nobody bound. A channel bound by
    ``bound_close_channel`` wins over all of them. Only a cookie is a person.
    """
    bound = _bound_channel.get()
    if bound is not None:
        return bound
    actor = _http.get()
    if actor is not None and actor.via == "cookie" and actor.person:
        return CHANNEL_COOKIE
    # Lazy: tool_principal reads the JWT secret on import, which an upgrade lacks.
    from core.auth.tool_principal import current_claims

    if (claims := current_claims()) is not None:
        return CHANNEL_CHAT if _is_chat(claims) else CHANNEL_AGENT
    from core.integrations.mcp.surface import surface_user

    if surface_user():
        return CHANNEL_MCP
    if actor is not None:
        return CHANNEL_API_TOKEN
    from core.auth.current_user import dev_principal

    if dev_principal.get() is not None and not current_caller():
        return CHANNEL_LOCAL
    return CHANNEL_AGENT


def closing_run(run_id: Optional[str] = None) -> Optional[str]:
    """The Vigil workflow run behind this close, else None.

    ``run_id`` is a run's own close (the run bridge). Otherwise the bound claims'
    run, unless they are chat's: a chat turn's claims carry a run id too, and chat
    is not a run (#7056).
    """
    from core.auth.tool_principal import current_claims

    claims = current_claims()
    if run_id or claims is None or _is_chat(claims):
        return run_id
    return claims.run_id


def closer_is_person() -> bool:
    """A person is behind this close or reopen: the console cookie, or the
    dev-mode bypass (stored as ``agent``; see ``person_concluded``) (#7004)."""
    if close_channel() == CHANNEL_COOKIE:
        return True
    if _bound_channel.get() is not None or current_caller():
        return False
    from core.auth.tool_principal import current_claims
    from core.config import get_settings

    if current_claims() is not None or not get_settings().dev_mode:
        return False
    from core.auth.current_user import dev_principal

    return dev_principal.get() is not None


def own_agent(run_id: Optional[str] = None) -> bool:
    """Vigil's own agent: a run's or console chat's signed claims, or a run's
    own close after it ended (``run_id``). An /mcp client or API token is not."""
    from core.auth.tool_principal import current_claims

    return run_id is not None or current_claims() is not None


# Who the closed-case seal holds for (#6967, epic D11, D29).
SEAL_OUTSIDE = "outside"
SEAL_PERSON = "person"
SEAL_AGENT = "agent"


def seal_caller() -> str:
    """Who is asking, for the seal on a closed case, from how they signed in.

    ``outside``: an API token, a bearer session or an outside /mcp client, none
    with tool claims; the seal marks their writes instead, until the next major
    version. ``person``: the console's cookie, or the dev-mode bypass, which is
    a person here only (``close_channel`` keeps it an agent). ``agent``: Vigil's
    own agents and chat, and anything with nobody bound (the daemon, run delivery).
    """
    # Lazy: tool_principal reads the JWT secret on import, which an upgrade lacks.
    from core.auth.current_user import dev_principal
    from core.auth.tool_principal import current_claims
    from core.integrations.mcp.surface import surface_user

    if current_claims() is not None:
        return SEAL_AGENT
    actor = _http.get()
    if (actor is not None and actor.via in ("token", "bearer")) or surface_user():
        return SEAL_OUTSIDE
    if close_channel() == CHANNEL_COOKIE or (
        actor is None and dev_principal.get() is not None
    ):
        return SEAL_PERSON
    return SEAL_AGENT


def closing_person() -> Optional[str]:
    """The person a close is on behalf of, or None when no person is behind it.

    The access cookie, or a console chat turn whose signed claims name the chat
    assistant. A run a person started carries the case-working agent, not chat,
    so it is not that person's close (#4983).
    """
    if close_channel() == CHANNEL_COOKIE:
        actor = _http.get()
        return actor.username if actor is not None else None
    # Lazy: tool_principal reads the JWT secret on import, which an upgrade lacks.
    from core.auth.tool_principal import current_claims

    claims = current_claims()
    if claims is not None and _is_chat(claims):
        return claims.username or None
    return None


def stop_actor(run_id: Optional[str] = None) -> str:
    """Who a close's stop of the case's runs names (#7150): the person, the
    closing run, an API token's user, else ``system``."""
    person = closing_person()
    if person:
        return person
    run = run_id or run_agent()[1]
    if run:
        return run
    actor = _http.get()
    if actor is not None and actor.username:
        return actor.username
    return "system"


def run_agent() -> tuple[Optional[str], Optional[str]]:
    """``(agent principal, run id)`` of the run whose signed claims are bound.

    The agent is the one the playbook names for the running phase, else the
    run's own. ``(None, None)`` outside a run's tool call.
    """
    # Lazy: tool_principal reads the JWT secret on import, which an upgrade lacks.
    from core.auth.tool_principal import current_claims

    claims = current_claims()
    if claims is None:
        return None, None
    from core.agents.phase_actor import phase_actor

    return phase_actor(claims.run_id or "") or claims.agent_id, claims.run_id


def _headless_agent() -> Optional[str]:
    """The run's agent when no person is behind the call, else None."""
    if current_caller() or _http.get() is not None:
        return None
    return run_agent()[0]


def principal_for_username(session: Session, username: str) -> Optional[str]:
    """The principal id of a live username, or None.

    Deleted principals are not live. A run id, ``system``, or any other
    non-username is left as text — this does not mint ``agent:<key>``.
    """
    if not username:
        return None
    from core.storage.models import Principal, User

    row = (
        session.query(User.principal_id)
        .join(Principal, Principal.principal_id == User.principal_id)
        .filter(User.username == username, Principal.deleted_at.is_(None))
        .one_or_none()
    )
    return None if row is None else row[0]


def actor_identity(
    session: Optional[Session] = None, explicit: Optional[str] = None
) -> tuple[Optional[str], str]:
    """``(principal id or None, actor text)`` for this call.

    ``explicit`` is text the caller already had (a merge's ``merged_by``, a
    run id). Otherwise the text is the bound caller, the signed-in username,
    the agent of a run no person started, or ``agent`` when nobody is bound.
    An unset caller with no run stores no principal.
    """
    http = _http.get()
    caller = current_caller()
    # A run no person started: its agent is already a principal id, not a username.
    agent = _headless_agent()
    if agent and explicit in (None, agent):
        return agent, agent
    if explicit is None:
        if caller:
            name = caller
        elif http is not None and http.username:
            name = http.username
        else:
            return None, CALLER_UNAUTHENTICATED
    else:
        name = explicit or CALLER_UNAUTHENTICATED
    # The sentinel is not a username, even if an account is named "agent".
    if name == CALLER_UNAUTHENTICATED and caller is None and http is None:
        return None, CALLER_UNAUTHENTICATED
    if session is None:
        from core.storage.unit_of_work import unit_of_work

        with unit_of_work() as owned:
            principal = principal_for_username(owned, name)
    else:
        principal = principal_for_username(session, name)
    return principal, name


def acting_principal() -> Optional[str]:
    """The principal this tool call acts as, for a row that names its proposer.

    Inside a run, its signed claims name who (the person, else the agent); over
    /mcp, the bound caller does.
    """
    from core.auth.tool_principal import current_claims

    claims = current_claims()
    if claims is not None:
        return claims.person_id or claims.agent_id
    return actor_identity()[0]


# The activity a title edit by a person (the API, or an agent acting for one)
# leaves; its presence on a case means the title is a person's, and an
# investigation's retitle leaves it alone.
TITLE_EDITED = "case_title_edited"


def title_edited_activity(case: dict, title: str) -> Optional[dict]:
    """The TITLE_EDITED entry for an update that changes the title; None when
    ``title`` is the title already."""
    old = case.get("title")
    if title == old:
        return None
    return {
        "timestamp": utcnow().isoformat() + "Z",
        "activity_type": TITLE_EDITED,
        "description": f"Title edited: {old} \u2192 {title}",
        "details": {},
        **activity_actor(),
    }


def activity_actor(
    explicit: Optional[str] = None, session: Optional[Session] = None
) -> dict[str, str]:
    """Principal id and the text kept beside it, for one new activity entry.

    Old activity JSON is not rewritten. The text already on the entry stays;
    this only adds the actor of the call that is appending.
    """
    principal, actor_text = actor_identity(session, explicit)
    fields = {"actor_text": actor_text}
    if principal:
        fields["actor"] = principal
    return fields


_trail_ready = trail.in_use

# Who closed, on the case.close trail entry (#4819).
CLOSED_AS_MODEL = "model"
CLOSED_AS_PERSON = "person"
CLOSED_AS_API = "api"


def record_close(
    session: Session,
    *,
    principal_id: Optional[str],
    case_id: str,
    actor_text: str,
    category: str,
    by_model: bool = False,
    credential_id: Optional[str] = None,
    sampled: bool = False,
    evidence_opened: Optional[bool] = None,
    step_score: Optional[dict] = None,
    channel: Optional[str] = None,
    reason: Optional[str] = None,
    replaces: Optional[dict] = None,
    stood: Optional[dict] = None,
    run_id: Optional[str] = None,
    no_conclusion: bool = False,
    authority: Optional[dict] = None,
    closed_over: Optional[list] = None,
    from_case: Optional[str] = None,
    replaced_text: Optional[dict] = None,
    bulk_close: bool = False,
) -> None:
    """Append the close to the trail in the caller's transaction.

    No ``case_audit_logs`` row: a close does not write one today.
    ``sampled`` is whether the row is in the dismissal sample.
    ``evidence_opened`` is the flag stored on this close, null included.
    ``closed_as`` is ``model`` when the close passed the autonomy check
    (``by_model``), ``person`` for a console or mapped Jira close, else ``api``.
    ``step_score`` is an investigation dismissal's quoted score (#5275).
    A close also ends the case's alarm for good (#7019).

    #7003: ``channel`` is the stored ``close_channel``. ``reason`` sits beside
    the hash; the payload says only whether one was given. ``replaces`` is the
    standing close this one overwrote (category, stored closer id, channel,
    time), never a name. A model close records its ``authority``: the workflow
    and its tier or the fleet setting, with the run (``close_authority``).
    ``run_id`` is a run's own close; otherwise the bound run's.
    ``no_conclusion`` marks a case created closed. ``stood`` is a person's
    conclusion that stood over this close's ``category`` (#7004), in the shape
    of ``replaces``. ``closed_over`` is what a person's or outside caller's
    close went over (#7151), each item without its reason text. ``from_case``
    is the case whose run corrected the conclusion of this still-closed case
    (#7170). ``replaced_text`` is the closure text this close overwrote or
    cleared, by field: the payload names the fields, the text sits beside the
    hash in ``personal``, where erasure blanks it and the feed never reads it.
    """
    from core.cases import case_alarm

    case_alarm.on_close(session, case_id, actor_text)
    if not _trail_ready(session):
        return
    reason = (reason or "").strip() or None
    payload: dict[str, Any] = {
        "action": CLOSE_ACTION,
        "case_id": case_id,
        "category": category,
        "closed_as": (
            CLOSED_AS_MODEL
            if by_model
            else (
                CLOSED_AS_PERSON if closed_by_person(close_channel()) else CLOSED_AS_API
            )
        ),
        "sampled": sampled,
        "evidence_opened": evidence_opened,
    }
    if principal_id:
        payload["actor"] = principal_id
    if credential_id:
        payload["credential_id"] = credential_id
    if step_score:
        payload["step_score"] = step_score
    run_id = run_id or run_agent()[1]
    if run_id:
        payload["run_id"] = run_id
    if channel:
        payload["channel"] = channel
    payload["reason_given"] = reason is not None
    if replaces:
        payload["replaces"] = replaces
    if stood:
        payload["stood"] = stood
    if no_conclusion:
        payload["no_conclusion"] = True
    if by_model and authority:
        payload["authority"] = authority
    if closed_over:
        # Ids only: an item's reason text may name a person, so it stays off the hash.
        payload["closed_over"] = [
            {k: v for k, v in i.items() if k != "reason"} for i in closed_over
        ]
        # The dev-mode bypass closes as a person, labelled the local account.
        if closer_is_person() and close_channel() != CHANNEL_COOKIE:
            payload["local_account"] = True
    if from_case:
        payload["from_case"] = from_case
    if replaced_text:
        payload["replaced_fields"] = list(replaced_text)
    if bulk_close:
        payload["bulk_close"] = True
    from core.auth.hidden_author import hidden_flag

    # Only when true, so any other author's entry is what it always was (#7125).
    payload.update(hidden_flag(session))
    trail.append(
        session,
        payload,
        actor_text=actor_text or CALLER_UNAUTHENTICATED,
        **({"personal": {"replaced": replaced_text}} if replaced_text else {}),
        **({"operator_text": reason} if reason else {}),
    )


def workflow_run() -> tuple[Optional[str], Optional[str]]:
    """``(agent, run id)`` of a workflow run with no person behind the call, else
    ``(None, None)``. Console chat's claims, an /mcp client and an API token are
    not a run, so a ``run_id`` alone does not make one (#7061)."""
    from core.auth.principals import CHAT_PLUGIN_ID, agent_principal_id
    from core.auth.tool_principal import current_claims

    agent = _headless_agent()
    claims = current_claims()
    if (
        not agent
        or claims is None
        or claims.agent_id == agent_principal_id(CHAT_PLUGIN_ID)
    ):
        return None, None
    return agent, claims.run_id


# Who this server acts as when it writes a name into a record.
#
# A caller that supplies its own name is not identifying itself, it is choosing
# what the record will say, so the name comes from the credential the door
# bound: the /mcp surface, or chat through the principal token
# /internal/tools/invoke verifies. A call with no person behind it binds nothing
# but its signed claims, so it records the run's agent.
def actor() -> str:
    """Who this call writes into a record. Never an argument the model supplied."""
    return current_caller() or _headless_agent() or CALLER_UNAUTHENTICATED


@contextmanager
def service_session() -> Iterator:
    """A session of the caller's own, committed if the work returns.

    Tools reach the database directly rather than through the API, so each
    call owns its transaction. One definition, so commit means one thing.
    """
    session = get_db_session()
    try:
        yield session
        session.commit()
    finally:
        session.close()
