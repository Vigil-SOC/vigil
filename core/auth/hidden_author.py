"""Whether the person behind a write works with identities hidden (#7125).

Apart from ``hidden_identities`` so a case write can ask without pulling the
hider's imports (``core.site`` and what it reaches) into its import graph.
"""

from __future__ import annotations

from typing import Any

# What the case Record says of a determination whose author worked hidden (#7125).
AUTHOR_HIDDEN_WORD = "identities hidden"


def author_hidden(session: Any) -> bool:
    """Whether the person behind this write lacks ``entities.clear`` right now.

    The person is whoever the call is bound to: the console or a token's user, an
    /mcp caller, or the person in a chat turn. A run's own tool call, a system
    write and an unbound one have no person, and agents see real values: False.
    Read at the write, never later: roles change.
    """
    from core.auth.permissions import ENTITIES_CLEAR, missing_permission
    from core.auth.tool_principal import current_claims
    from core.cases.agent_closure import _bound_channel, _http, _is_chat
    from core.integrations.mcp.surface import current_caller
    from core.storage.models import User

    if _bound_channel.get() is not None:  # the Jira poll and the like
        return False
    if (claims := current_claims()) is not None:
        username = claims.username if _is_chat(claims) else None
    else:
        actor = _http.get()
        username = current_caller() or (actor.username if actor else None)
    if not username:
        return False
    user = session.query(User).filter(User.username == username).first()
    return (
        user is not None
        and missing_permission(user.user_id, ENTITIES_CLEAR, session) is not None
    )


def hidden_flag(session: Any) -> dict:
    """``{"author_hidden": True}`` for a hidden author, else nothing, so an entry by
    anyone else stays byte for byte what it was."""
    return {"author_hidden": True} if author_hidden(session) else {}
