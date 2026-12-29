"""Role-permission gates for routes and tools.

``Auth.REQUIRED`` only proves a login. What the login's role may do is the
``roles.permissions`` grant, checked here. Lives in ``core`` beside
``current_user`` so contract routers under ``core.api.v1`` can use it without a
``core -> services`` import.
"""

from __future__ import annotations

import functools
import importlib.util
import logging
import secrets
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select

from core.auth import current_user as current_user_module
from core.auth import step_up
from core.auth.auth_cookies import ACCESS_COOKIE_NAME
from core.auth.auth_service import AuthService
from core.auth.current_user import get_current_user
from core.auth.mcp_credential_service import looks_like_mcp_token
from core.auth.tool_principal import current_claims
from core.integrations.mcp.surface import current_caller
from core.storage import case_read_hook
from core.storage.models import Case, Role, TeamMembership, User
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

APPROVE_PERMISSION = "ai_decisions.approve"
# Medic, the install's health watcher: view it, and every write (feedback,
# pack). Seeded by 45_medic_permissions.sql; pinned by test_medic_route_matrix.
MEDIC_READ_PERMISSION = "medic.read"
MEDIC_ADMIN_PERMISSION = "medic.admin"
# Erases re-decision ledgers once the import is gone. A person's own act.
LEDGERS_ERASE = "ledgers.erase"
# Real entity values (users, hosts, addresses). A role without it is a
# hidden-identity role: the route gate below refuses it every route not covered.
ENTITIES_CLEAR = "entities.clear"

# The permission vocabulary (#2915). ``permissions`` is each name's origin.
# ``builtins`` is what an unmodified built-in holds once 0008 has run.
# A revision must not import this: its grants are frozen literals.
# users.*, findings.*, cases.read/write/delete, audit.*, medic.*,
# ai_chat.use, ai_decisions.approve and integrations.write stay as they are
# and are not re-originated. settings.read and settings.write are gone:
# 0030 removed them from every role; "split from" below records the origin.
_SIGNED_IN_READ = "signed-in read"
_NEW_CAPABILITY = "new capability"
_EVERY_ROLE = "held by every role"


def _split_from(parent: str) -> str:
    return f"split from {parent}"


CATALOG = {
    "permissions": {
        "detections.read": _split_from("settings.read"),
        "detections.write": _split_from("settings.write"),
        "automation.read": _split_from("settings.read"),
        "automation.write": _split_from("settings.write"),
        "ai_autonomy.read": _split_from("settings.read"),
        "ai_autonomy.write": _split_from("settings.write"),
        "ai_autonomy.stop": _split_from("settings.write"),
        "platform.read": _split_from("settings.read"),
        "platform.write": _split_from("settings.write"),
        "integrations.read": _SIGNED_IN_READ,
        "integrations.install": _split_from("integrations.write"),
        "cases.assign": _split_from("cases.write"),
        # Closing (and merging, which closes the source) and changing who may
        # read a case reach further than editing it (#6996).
        "cases.close": _split_from("cases.write"),
        "cases.restrict": _split_from("cases.write"),
        # Sends a whole case outside Vigil in one signed file. Apart from
        # cases.read so not every reader of a case can carry all of it out.
        "cases.export": _NEW_CAPABILITY,
        "cases.move": _NEW_CAPABILITY,
        "roles.manage": _NEW_CAPABILITY,
        "teams.manage": _NEW_CAPABILITY,
        "sessions.manage": _NEW_CAPABILITY,
        "ai_decisions.read": _SIGNED_IN_READ,
        # Held only by the directory-sync account, on no built-in role (#4423).
        "directory.sync": _NEW_CAPABILITY,
        # Releases a held operator skill to agents. Apart from automation.write
        # so whoever uploads a skill cannot also approve it.
        "skills.approve": _NEW_CAPABILITY,
        # Erases re-decision ledgers after the import is gone. Apart from
        # findings.write, which deletes the import and keeps the ledgers.
        LEDGERS_ERASE: _NEW_CAPABILITY,
        # Every role held real values before it existed; taking it away hides them.
        ENTITIES_CLEAR: _EVERY_ROLE,
    },
    "builtins": {
        "role-admin": {
            "ai_autonomy.read": True,
            "ai_autonomy.stop": True,
            "ai_autonomy.write": True,
            "ai_chat.use": True,
            "ai_decisions.approve": True,
            "ai_decisions.read": True,
            "audit.forward": True,
            "audit.manage": True,
            "audit.read": True,
            "automation.read": True,
            "automation.write": True,
            "cases.assign": True,
            "cases.close": True,
            "cases.delete": True,
            "cases.export": True,
            "cases.move": True,
            "cases.read": True,
            "cases.restrict": True,
            "cases.write": True,
            "detections.read": True,
            "detections.write": True,
            ENTITIES_CLEAR: True,
            "findings.delete": True,
            "findings.read": True,
            "findings.write": True,
            "integrations.install": True,
            "integrations.read": True,
            "integrations.write": True,
            LEDGERS_ERASE: True,
            "medic.admin": True,
            "medic.read": True,
            "platform.read": True,
            "platform.write": True,
            "roles.manage": True,
            "sessions.manage": True,
            "skills.approve": True,
            "teams.manage": True,
            "users.delete": True,
            "users.read": True,
            "users.write": True,
        },
        "role-analyst": {
            "ai_autonomy.read": True,
            "ai_chat.use": True,
            "ai_decisions.approve": False,
            "ai_decisions.read": True,
            "automation.read": True,
            "cases.assign": True,
            "cases.close": True,
            "cases.delete": False,
            "cases.read": True,
            "cases.restrict": True,
            "cases.write": True,
            "detections.read": True,
            ENTITIES_CLEAR: True,
            "findings.delete": False,
            "findings.read": True,
            "findings.write": True,
            "integrations.read": True,
            "integrations.write": False,
            "platform.read": True,
            "users.read": False,
        },
        "role-manager": {
            "ai_autonomy.read": True,
            "ai_autonomy.stop": True,
            "ai_autonomy.write": True,
            "ai_chat.use": True,
            "ai_decisions.approve": True,
            "ai_decisions.read": True,
            "audit.read": True,
            "automation.read": True,
            "automation.write": True,
            "cases.assign": True,
            "cases.close": True,
            "cases.delete": True,
            "cases.export": True,
            "cases.move": True,
            "cases.read": True,
            "cases.restrict": True,
            "cases.write": True,
            "detections.read": True,
            "detections.write": True,
            ENTITIES_CLEAR: True,
            "findings.delete": True,
            "findings.read": True,
            "findings.write": True,
            "integrations.install": True,
            "integrations.read": True,
            "integrations.write": True,
            "medic.read": True,
            "platform.read": True,
            "platform.write": True,
            "teams.manage": True,
            "users.delete": False,
            "users.read": True,
            "users.write": True,
        },
        "role-senior-analyst": {
            "ai_autonomy.read": True,
            "ai_autonomy.stop": True,
            "ai_chat.use": True,
            "ai_decisions.approve": True,
            "ai_decisions.read": True,
            "automation.read": True,
            "cases.assign": True,
            "cases.close": True,
            "cases.delete": False,
            "cases.move": True,
            "cases.read": True,
            "cases.restrict": True,
            "cases.write": True,
            "detections.read": True,
            ENTITIES_CLEAR: True,
            "findings.delete": True,
            "findings.read": True,
            "findings.write": True,
            "integrations.install": True,
            "integrations.read": True,
            "integrations.write": True,
            "platform.read": True,
            "users.read": True,
        },
        "role-viewer": {
            "ai_autonomy.read": True,
            "ai_chat.use": False,
            "ai_decisions.approve": False,
            "ai_decisions.read": True,
            "automation.read": True,
            "cases.read": True,
            "detections.read": True,
            ENTITIES_CLEAR: True,
            "findings.read": True,
            "integrations.read": True,
            "platform.read": True,
            "users.read": False,
        },
    },
}

# Every key a role may hold: Admin holds them all.
KNOWN_PERMISSIONS = frozenset(CATALOG["permissions"]) | frozenset(
    CATALOG["builtins"]["role-admin"]
)
# A new capability goes to the built-ins only. Read from the catalog's origin,
# so a later permission with that origin joins this set on its own.
NEW_CAPABILITIES = frozenset(
    name for name, origin in CATALOG["permissions"].items() if origin == _NEW_CAPABILITY
)
# Platform-equivalent: installing integration code runs code as Vigil. In no preset.
PLATFORM_EQUIVALENT = frozenset({"integrations.install"})


# Permissions whose writes ask "Confirm it's you" unless the sign-in confirmed
# inside the window: the privileged idle limit, up to 12 hours, or 10 minutes
# when that limit is 0 (#4179, core/auth/step_up.py). The value is
# the action the dialog's title names. A route that gates on one of these through
# ``deny_unless`` asks by itself, so ``require_permission`` and an inline check
# are covered alike; a handler that records its own 403s adds ``step_up.gate``.
# Never ai_decisions.approve: routine approvals must not ask.
# Never detections.write: only reverting or switching off a live rule and removing
# a source ask, and those routes gate themselves. Minting a token asks when the holder has
# any permission in this set.
# Machines are never asked, whatever they hold.
STEP_UP = {
    "platform.write": "change settings",
    "integrations.write": "change integrations",
    "integrations.install": "install an integration",
    "ai_autonomy.write": "change AI autonomy",
    "sessions.manage": "change session settings",
    "roles.manage": "change roles",
    "skills.approve": "approve a skill",
    "users.write": "change users",
    "users.delete": "delete a user",
    LEDGERS_ERASE: "erase re-decision ledgers",
}


def _without(base: dict, *keys: str) -> dict:
    return {k: v for k, v in base.items() if k not in keys}


# Decision 4 of #2851. "Start from…" choices: copying one writes an ordinary
# custom role, so a later change here never reaches a copy.
PRESETS = {
    "soc-lead": {
        "name": "SOC Lead",
        "description": "Manager without platform powers.",
        "permissions": _without(
            CATALOG["builtins"]["role-manager"],
            "platform.write",
            "integrations.install",
            "ai_autonomy.write",
        ),
    },
    "detection-engineer": {
        "name": "Detection Engineer",
        "description": "Analyst plus detections and automation.",
        "permissions": {
            **CATALOG["builtins"]["role-analyst"],
            "detections.write": True,
            "automation.write": True,
        },
    },
    # Hidden-identity seats (#6997): no entities.clear, so every covered route
    # hides identities and every other one refuses. Neither closes or restricts.
    "junior-analyst": {
        "name": "Junior Analyst",
        "description": "Works cases and alerts with identities hidden. Can't close or restrict a case.",
        "permissions": {
            k: True
            for k in (
                "findings.read",
                "cases.read",
                "ai_decisions.read",
                "ai_chat.use",
                "automation.read",
                "cases.write",
                "cases.assign",
                "cases.move",
            )
        },
    },
    "case-contributor": {
        "name": "Case Contributor",
        "description": "Reads, comments on and hands over cases, with identities hidden. No alerts or chat.",
        "permissions": {k: True for k in ("cases.read", "cases.write", "cases.assign")},
    },
    "auditor": {
        "name": "Auditor",
        "description": "Reads everything, including the audit trail, and exports cases. No writes.",
        "permissions": {
            k: True
            for k in sorted(KNOWN_PERMISSIONS)
            if k.endswith(".read") or k in ("cases.export", ENTITIES_CLEAR)
        },
    },
}


@functools.cache
def _catalog_diff() -> Callable[[dict, dict], dict]:
    # The revision's own key diff; ``versions`` is not a package.
    path = Path(__file__).parents[1] / "upgrade/versions/0008_permission_catalog.py"
    spec = importlib.util.spec_from_file_location("permission_catalog_0008", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module._diff


def builtin_diff(role_id: str, permissions: dict) -> dict:
    """How a built-in row differs from the catalog, per key. Empty when it doesn't."""
    return _catalog_diff()(dict(permissions or {}), CATALOG["builtins"][role_id])


_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def missing_permission(user_id: str, permission: str, session=None) -> Optional[str]:
    """The permission a refusal should name, or None when the call is allowed.

    A gate checks the name it declares. With no session, one is opened here.
    """
    if session is not None:
        return (
            None
            if AuthService.check_permission(user_id, permission, session=session)
            else permission
        )
    from contextlib import ExitStack

    from sqlalchemy.exc import SQLAlchemyError

    with ExitStack() as stack:
        try:
            owned = stack.enter_context(unit_of_work())
            # A session connects on first use: connect here, so a host that
            # cannot be reached is refused rather than read later.
            owned.connection()
        except (RuntimeError, SQLAlchemyError):
            # Unreadable denies (decision 2 of #2851). The check still runs
            # without a session, so dev mode and a test stub answer; the real
            # check cannot open the database either, and its error is a deny.
            try:
                allowed = AuthService.check_permission(user_id, permission)
            except Exception:
                logger.warning("database unreachable: %s refused", permission)
                return permission
            return None if allowed else permission
        return missing_permission(user_id, permission, owned)


def holders(permission: str) -> list[str]:
    """Principal ids of the active people, service accounts apart, who hold
    ``permission``: who a notice about it is for. (Not the MCP token holders.)"""
    with unit_of_work() as session:
        people = (
            session.query(User.user_id, User.principal_id)
            .filter(User.is_active.is_(True), User.service_account.isnot(True))
            .all()
        )
        return [
            principal
            for user_id, principal in people
            if missing_permission(user_id, permission, session) is None
        ]


def deny_unless(user_id: str, permission: str, session=None) -> None:
    """403 naming the permission the gate declares."""
    missing = missing_permission(user_id, permission, session)
    if missing is None:
        # A privileged write asks to confirm it's you, here, so a route that checks
        # inline is covered too. A read never asks.
        request = current_user_module.current_request.get()
        if (
            permission in STEP_UP
            and request is not None
            and request.method not in _SAFE_METHODS
        ):
            step_up.check(request, user_id, STEP_UP[permission])
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Permission denied: {missing} required",
    )


# A credential is refused before the role check (decision 9). 403, including
# in dev mode, where the session dependency would otherwise accept it.
MCP_CREDENTIAL_DENIED = "An MCP credential cannot do this"
SIGN_IN_REQUIRED = "A person sign-in is required"


def require_permission(
    permission: str, *, unsafe_only: bool = False
) -> Callable[..., User]:
    """Dependency that answers 403 unless the signed-in user holds ``permission``.

    ``unsafe_only`` skips GET/HEAD/OPTIONS, for a router-level gate that guards
    the writes of a router whose reads stay open to every role.
    """

    def _check(request: Request, user: User = Depends(get_current_user)) -> User:
        if unsafe_only and request.method in _SAFE_METHODS:
            return user
        deny_unless(user.user_id, permission)
        return user

    # Introspectable by the role x route matrix test.
    _check.permission, _check.unsafe_only = permission, unsafe_only
    return _check


def _presented_token(request: Request, authorization: Optional[str]) -> Optional[str]:
    token = request.cookies.get(ACCESS_COOKIE_NAME)
    if token:
        return token
    if not authorization:
        return None
    parts = authorization.split()
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None


def reject_mcp_credential(request: Request, authorization: Optional[str]) -> None:
    """403 before a permission check when the caller is a credential.

    ``current_caller`` is set for the duration of an MCP tool call. A bearer
    that looks like a credential is the same refusal on the HTTP routes.
    """
    token = _presented_token(request, authorization)
    if current_caller() is not None or (token and looks_like_mcp_token(token)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=MCP_CREDENTIAL_DENIED
        )


async def resolve_signed_in_user(
    request: Request,
    authorization: Optional[str] = Header(None),
) -> User:
    """The session user, after a credential has already been refused."""
    reject_mcp_credential(request, authorization)
    user = await current_user_module.get_current_user(request, authorization)
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="User account is inactive"
        )
    return user


def require_person_permission(
    permission: str, *either: str, refuse_machine: bool = False
) -> Callable[..., User]:
    """``permission`` (or any of ``either``) held by a person principal, never by a credential.

    The kind check is ``AuthService.check_permission``, which refuses a
    non-person for ``audit.forward`` and ``audit.manage`` even when dev mode
    grants every role permission. A missing sign-in is refused first, except
    in dev mode, which has no token; ``refuse_machine`` refuses a service
    account's sign-in the same way. The role matrix reads ``permission``.
    """

    def _check(request: Request, user: User = Depends(resolve_signed_in_user)) -> User:
        if not current_user_module.DEV_MODE:
            claims = getattr(request.state, "access_claims", None)
            if (
                not isinstance(claims, dict)
                or not claims.get("sid")
                or (
                    refuse_machine
                    and current_user_module.is_machine_request(user, request)
                )
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED, detail=SIGN_IN_REQUIRED
                )
        if any(missing_permission(user.user_id, other) is None for other in either):
            return user
        deny_unless(user.user_id, permission)
        return user

    # ``either`` is read by the generated route table: any one of them also passes.
    _check.permission, _check.unsafe_only, _check.either = permission, False, either
    return _check


def permission_gate(permission: str, *, unsafe_only: bool = False) -> Depends:
    """``Depends(require_permission(...))``, ready for ``dependencies=[...]``."""
    return Depends(require_permission(permission, unsafe_only=unsafe_only))


# ---- Hidden-identity roles (#6993) ------------------------------------------
# A caller whose role lacks entities.clear reaches only routes marked covered:
# routes that hide identities, or hold none (a person's own account). The mark
# is on the route itself; there is no list of covered routes anywhere else.
HIDDEN_ROUTE = (
    "This is hidden for hidden-identity roles: your role does not hold "
    f"{ENTITIES_CLEAR}, and this route does not hide identities yet"
)


# Free-text search confirms a guessed real value by what it finds: a hidden
# caller sending it to a route that hides identities is refused (#6994).
SEARCH_HIDDEN = (
    "Search is off for hidden-identity roles: a search by a real name or "
    "address would confirm it. Filter by severity, source or state instead"
)
# The free-text query parameters refused there: findings' `search`, the case
# list's `query` (#6997). POST /cases/search refuses its body's `query_text`.
SEARCH_PARAMS = ("search", "query")
# Set on the request scope when this reply is to be hidden; read by the reply
# edge (services/api/middleware/hidden_identities.py). A handler may read it
# only to put the reply's extra known values (hide(known=)) under KNOWN_SCOPE_KEY.
HIDE_SCOPE_KEY = "vigil.hide_identities"
KNOWN_SCOPE_KEY = "vigil.hide_known"
# Set beside HIDE_SCOPE_KEY when the caller's role is a wall display (#7119): the
# reply edge hides every address then, whatever the install setting says.
DISPLAY_SCOPE_KEY = "vigil.hide_display"
# A per-report route (an export, #7120) also sets this when it hides: the report's
# own salt, so its pseudonyms match no other report's, and whether it hides every
# external address too. A handler may only turn ``all_ips`` off (STIX keeps its
# external indicators readable).
REPORT_SCOPE_KEY = "vigil.hide_report"
# The query flag with which a holder of entities.clear asks a per-report route to hide.
HIDE_FLAG = "hide_identities"


def is_display_role(role_id: Optional[str]) -> bool:
    """Whether the role is one an admin marked as a wall display."""
    if not role_id:
        return False
    with unit_of_work() as session:
        return bool(
            session.scalar(select(Role.is_display).where(Role.role_id == role_id))
        )


def covered(
    endpoint: Optional[Callable] = None, *, hides: bool = False, report: bool = False
) -> Callable:
    """Mark a route a hidden-identity caller may reach. Put it under the route decorator.

    ``@covered`` is for a route holding no identity values (a person's own
    account, counts). ``@covered(hides=True)`` is for one that does: its reply
    to a hidden caller is rewritten by ``core.auth.hidden_identities``.
    ``report=True`` (with ``hides``) is for an export: it is hidden under a
    per-report salt, and a holder of ``entities.clear`` may ask for that too
    with ``hide_identities=true``.
    """

    def mark(fn: Callable) -> Callable:
        fn.hidden_identity_covered = True  # type: ignore[attr-defined]
        if hides or report:
            fn.hides_identities = True  # type: ignore[attr-defined]
        if report:
            fn.hides_per_report = True  # type: ignore[attr-defined]
        return fn

    return mark(endpoint) if endpoint is not None else mark


def hidden_identity_gate(user_dependency: Callable) -> Callable[..., None]:
    """Dependency refusing a caller without ``entities.clear`` on an uncovered route.

    ``user_dependency`` is the router's own auth dependency, so FastAPI resolves
    the caller once. The caller is whoever the credential names: a session, an
    API token, a service account. Run tokens never reach a gated router
    (``/internal/*``), so an agent working for a hidden person is never refused.
    On a route that hides identities, a hidden caller's reply is marked to be
    hidden and their ``search`` is refused.
    """

    def _gate(request: Request, user: User = Depends(user_dependency)) -> None:
        endpoint = request.scope.get("endpoint")
        if getattr(endpoint, "hidden_identity_covered", False) and not getattr(
            endpoint, "hides_identities", False
        ):
            return
        report = getattr(endpoint, "hides_per_report", False)
        if missing_permission(user.user_id, ENTITIES_CLEAR) is None:
            # A holder gets real values unless they ask a per-report route to hide.
            asked = request.query_params.get(HIDE_FLAG, "").strip().lower()
            if not (report and asked in ("1", "true", "yes", "on")):
                return
        elif not getattr(endpoint, "hides_identities", False):
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail=HIDDEN_ROUTE)
        if any((request.query_params.get(k) or "").strip() for k in SEARCH_PARAMS):
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail=SEARCH_HIDDEN)
        request.scope[HIDE_SCOPE_KEY] = True
        if is_display_role(user.role_id):
            request.scope[DISPLAY_SCOPE_KEY] = True
        if report:  # one salt per request: nothing of it is stored
            request.scope[REPORT_SCOPE_KEY] = {
                "salt": secrets.token_hex(16),
                "all_ips": True,
            }

    # Read by the generated route table: a route behind this gate and not
    # covered is closed to a hidden-identity caller.
    _gate.hidden_identity_gate = True  # type: ignore[attr-defined]
    return _gate


# A run's record holds what the run read: whole alert records and case material.
# Reading a run, or a verdict or report it left, takes both reads, as reading
# those directly does: a role holding automation.read or ai_chat.use alone
# oversees automation without reading alerts or cases through it.
RUN_CONTENT_READ = ("findings.read", "cases.read")
RUN_CONTENT_GATES = [permission_gate(name) for name in RUN_CONTENT_READ]


def run_content_refusal() -> Optional[dict[str, str]]:
    """``permission_refusal`` for each of ``RUN_CONTENT_READ``: the first one refused."""
    for name in RUN_CONTENT_READ:
        if refusal := permission_refusal(name):
            return refusal
    return None


def username_has_permission(username: str, permission: str) -> bool:
    """Whether the account named ``username`` holds ``permission``.

    For paths that carry only a username (chat and MCP tool calls). An unknown
    account holds nothing, except under DEV_MODE, which holds built-in Admin.
    """
    with unit_of_work() as session:
        user = session.query(User).filter(User.username == username).first()
        return (
            missing_permission(user.user_id if user else "", permission, session)
            is None
        )


def permission_refusal(permission: str) -> Optional[dict[str, str]]:
    """An error when the bound principal does not hold ``permission``.

    A credential has no permissions of its own. The person it names is checked
    against their live role, so a demotion or a role edit applies on the next
    call. A run no person started is bound by its signed run claims, not a
    role: the autonomy ceiling governs it at invoke. Nothing bound at all is
    refused (#3306).
    """
    caller = current_caller()
    if caller is None:
        if current_claims() is not None:
            return None
        logger.warning("unbound caller refused: %s required", permission)
        return {"error": f"no principal is bound: {permission} required"}
    if username_has_permission(caller, permission):
        return None
    logger.warning("%s refused: %s required", caller, permission)
    return {"error": f"{caller} may not do this: {permission} required"}


# ---- Restricted cases (#4352, #4354, #4360) --------------------------------
# The one read rule. A caller may read a case when it is open (no reader named),
# or its bound principal is on the reader list or on a team named there (#4360;
# archived teams too: archiving changes nothing a team grants), or it is an
# unattended run with no person bound: the one built-in reader class (decision A). A person's token
# and an agent acting for a person read as that person. Nothing bound reads no
# restricted case. No Admin bypass: DEV_MODE takes the same test as its dev user.


@dataclass(frozen=True)
class CaseReader:
    """``team_ids`` None means not yet looked up: read from ``team_memberships``
    when a case names a team."""

    principal_id: Optional[str] = None
    builtin: bool = False
    team_ids: Optional[frozenset] = None


def teams_of(principal_id: Optional[str], session: Any = None) -> frozenset:
    """Every team ``principal_id`` is on, archived ones included."""
    if not principal_id:
        return frozenset()
    from sqlalchemy import select

    with unit_of_work(session) as session:
        return frozenset(
            session.scalars(
                select(TeamMembership.team_id).where(
                    TeamMembership.principal_id == principal_id
                )
            )
        )


def case_reader_for(principal_id: Optional[str], session: Any = None) -> CaseReader:
    """A reader for ``principal_id`` with its teams looked up now (on ``session``)."""
    return CaseReader(principal_id, team_ids=teams_of(principal_id, session))


_builtin_reader: ContextVar[bool] = ContextVar("vigil_builtin_reader", default=False)


@contextmanager
def builtin_reader() -> Iterator[None]:
    """Vigil's own unattended work with no run claims (intake, the agent layer's
    run bridge): the built-in reader class, as a run with no person is."""
    token = _builtin_reader.set(True)
    try:
        yield
    finally:
        _builtin_reader.reset(token)


async def builtin_reader_request() -> None:
    """Router dependency: this whole request is Vigil's own unattended work.

    Async, so the flag is set in the request's own task and its endpoint (or the
    threadpool copy of that context) sees it; the task ends with the request.
    """
    _builtin_reader.set(True)


def current_case_reader() -> CaseReader:
    """Who is reading, from the context the permission check already reads."""
    from core.cases.agent_closure import current_http_actor, principal_for_username

    claims = current_claims()
    if claims is not None:
        if claims.person_id:
            return CaseReader(claims.person_id)
        from core.response.ceiling import execution_held

        # A run no person started reads open cases only while stopped, or while
        # the ceiling can't be read; Vigil's own non-run work keeps every case.
        return CaseReader() if execution_held() else CaseReader(builtin=True)
    if _builtin_reader.get():
        return CaseReader(builtin=True)
    caller = current_caller()
    if caller:
        with unit_of_work() as session:
            return CaseReader(principal_for_username(session, caller))
    actor = current_http_actor()
    if actor is not None:
        return CaseReader(actor.principal_id)
    return CaseReader(current_user_module.dev_principal.get())


def acting_person() -> Optional[str]:
    """The person this call acts as: a person's own session or personal token.
    A run's token (even one a person started), a service account or nobody is
    None."""
    from core.auth import principals
    from core.storage.models import Principal

    if current_claims() is not None:
        return None
    reader = current_case_reader()
    if reader.builtin or not reader.principal_id:
        return None
    with unit_of_work() as session:
        principal = session.get(Principal, reader.principal_id)
        person = principal is not None and principal.kind == principals.PERSON
    return reader.principal_id if person else None


def _read_terms(
    reader: CaseReader,
    is_open: Any,
    named: Callable[[str], Any],
    on_team: Callable[[CaseReader], Any],
):
    """The definition, once. ``None`` reads every case; else any one term."""
    if reader.builtin:
        return None
    if reader.principal_id is None:
        return [is_open]
    return [is_open, named(reader.principal_id), on_team(reader)]


def case_restricted(case: Any) -> bool:
    """Whether a case row names any reader."""
    return bool(
        getattr(case, "reader_principal_ids", None)
        or getattr(case, "reader_team_ids", None)
    )


def may_read_case(case: Any, reader: Optional[CaseReader] = None) -> bool:
    """The single-record test, on a ``Case`` row."""
    teams = getattr(case, "reader_team_ids", None) or []

    def on_team(reader: CaseReader) -> bool:
        held = reader.team_ids
        if held is None:
            # On the row's own session, when it has one: no second connection.
            from sqlalchemy.orm import object_session
            from sqlalchemy.orm.exc import UnmappedInstanceError

            try:
                session = object_session(case)
            except UnmappedInstanceError:
                session = None
            held = teams_of(reader.principal_id, session)
        return any(team in held for team in teams)

    terms = _read_terms(
        reader or current_case_reader(),
        not case_restricted(case),
        lambda principal: principal in (case.reader_principal_ids or []),
        # Deferred: the membership lookup runs only when no earlier term reads it.
        lambda reader: (lambda: on_team(reader)) if teams else False,
    )
    return terms is None or any(t() if callable(t) else t for t in terms)


def case_read_clause(reader: Optional[CaseReader] = None):
    """The same test as a SQL clause on ``cases``."""
    from sqlalchemy import String, and_, exists, false, func, or_, true
    from sqlalchemy.dialects.postgresql import array

    is_open = and_(
        func.coalesce(func.cardinality(Case.reader_principal_ids), 0) == 0,
        func.coalesce(func.cardinality(Case.reader_team_ids), 0) == 0,
    )

    def on_team(reader: CaseReader):
        if reader.team_ids is not None:
            if not reader.team_ids:
                return false()
            return func.coalesce(
                Case.reader_team_ids.overlap(
                    array(sorted(reader.team_ids), type_=String(50))
                ),
                false(),
            )
        return exists().where(
            TeamMembership.principal_id == reader.principal_id,
            Case.reader_team_ids.any(TeamMembership.team_id),
        )

    terms = _read_terms(
        reader or current_case_reader(),
        is_open,
        # Never NULL, so the negation (cases left out) is exact too.
        lambda principal: func.coalesce(
            Case.reader_principal_ids.any(principal), false()
        ),
        on_team,
    )
    return true() if terms is None else or_(*terms)


case_read_hook.install(sys.modules[__name__])
