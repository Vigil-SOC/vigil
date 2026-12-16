"""Operator agents: plugin manifests stored on custom_agents (#4023, #4024)."""

import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import func

from core.agents.manager import CUSTOM_AGENT_ID_PREFIX
from core.agents.operator_manifest import (
    ManifestCheck,
    ManifestRefused,
    check_operator_manifest,
    manifest_needs,
    read_manifest,
)
from core.auth import principals
from core.storage.config_service import write_config_audit
from core.storage.connection import get_db_manager
from core.storage.models import CustomAgent, CustomAgentVersion, User

logger = logging.getLogger(__name__)

_ID_LINE = re.compile(r"^id:.*$", re.MULTILINE)
# A plugin file's trailing roles: block, with the comment lines just above it.
_ROLES_BLOCK = re.compile(r"(?:^#[^\n]*\n)*^roles:.*\Z", re.MULTILINE | re.DOTALL)

# The one plugin an operator copies from (#5662), as the backend image ships it.
STARTER_SOURCE = "investigate"
STARTER_FILE = (
    Path(__file__).resolve().parents[2]
    / "services/agent/plugins"
    / STARTER_SOURCE
    / "plugin.yaml"
)

# Where a save came from, carried on its audit entry: supervisory is a card
# applied or undone on the Supervisory model page (#6226).
VIAS = ("console", "api", "mcp", "supervisory")


def request_via(request: Any) -> Optional[str]:
    """console for a cookie session, api for a token or bearer; None when the
    request noted no sign-in (dev mode)."""
    actor = getattr(getattr(request, "state", None), "vigil_http_actor", None)
    door = getattr(actor, "via", None)
    if door == "cookie":
        return "console"
    return "api" if door in ("token", "bearer") else None


NEW_AGENT_NOTE = "It's a new agent, so it will start at the assist tier."


class StaleEdit(Exception):
    """The agent was saved after the caller opened it (#5927)."""


def _naive_utc(value: datetime) -> datetime:
    # updated_at is stored as naive UTC.
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


# One entry per manifest change, on the caller's session so it commits with it.
def _audit_manifest(
    session: Any,
    agent_id: str,
    action: str,
    before: Optional[str],
    after: Optional[str],
    changed_by: Optional[str],
    via: Optional[str] = None,
) -> None:
    if not changed_by or before == after:
        return
    write_config_audit(
        session,
        config_type="custom_agent",
        config_key=agent_id,
        action=action,
        old_value=None if before is None else {"manifest": before},
        new_value=None if after is None else {"manifest": after},
        changed_by=changed_by,
        via=via,
    )


# The first of custom-<source>, custom-<source>-2, ... that ``claim`` takes.
def _first_free(source: str, claim: Callable[[str], bool]) -> Optional[str]:
    base = f"{CUSTOM_AGENT_ID_PREFIX}{source}"
    for n in range(1, 1000):
        candidate = base if n == 1 else f"{base}-{n}"
        if claim(candidate):
            return candidate
    return None


# Who saved each agent's current version and from where, by id. A version the
# upgrade could not attribute has no saver, and is left out.
def _savers(
    session: Any, agent_ids: Iterable[str]
) -> Dict[str, Tuple[str, Optional[str]]]:
    ids = list(agent_ids)
    if not ids:
        return {}
    rows = (
        session.query(
            CustomAgentVersion.agent_id,
            CustomAgentVersion.saved_by,
            CustomAgentVersion.saved_via,
        )
        .join(
            CustomAgent,
            (CustomAgent.id == CustomAgentVersion.agent_id)
            & (CustomAgent.version == CustomAgentVersion.version),
        )
        .filter(CustomAgentVersion.agent_id.in_(ids))
        .all()
    )
    names = _names(session, {by for _, by, _ in rows if by})
    return {
        key: (names.get(by, by), via if via in VIAS else None)
        for key, by, via in rows
        if by
    }


def _names(session: Any, user_ids: Iterable[str]) -> Dict[str, str]:
    ids = set(user_ids)
    if not ids:
        return {}
    return dict(
        session.query(User.user_id, User.username).filter(User.user_id.in_(ids))
    )


class CustomAgentService:
    """Read, check, store and delete operator manifests."""

    def list_manifests(self) -> List[Dict[str, Any]]:
        db_manager = get_db_manager()
        with db_manager.session_scope() as session:
            rows = session.query(CustomAgent).order_by(CustomAgent.id).all()
            saved = _savers(session, [row.id for row in rows])
            return [_manifest_row(row, saved.get(row.id)) for row in rows]

    def get_manifest(self, agent_id: str) -> Optional[Dict[str, Any]]:
        db_manager = get_db_manager()
        with db_manager.session_scope() as session:
            row = session.get(CustomAgent, agent_id)
            if row is None:
                return None
            return _manifest_row(row, _savers(session, [agent_id]).get(agent_id))

    def list_versions(self, agent_id: str) -> List[Dict[str, Any]]:
        """Every version of ``agent_id``, newest first, without files; a deleted
        agent's too. Empty when it has none."""
        with get_db_manager().session_scope() as session:
            rows = (
                session.query(CustomAgentVersion)
                .filter(CustomAgentVersion.agent_id == agent_id)
                .order_by(CustomAgentVersion.version.desc())
                .all()
            )
            names = _names(session, {row.saved_by for row in rows if row.saved_by})
            return [_version_row(row, names) for row in rows]

    def get_version(self, agent_id: str, number: int) -> Optional[Dict[str, Any]]:
        """One version of ``agent_id`` with its exact file; None when absent."""
        with get_db_manager().session_scope() as session:
            row = session.get(CustomAgentVersion, (agent_id, number))
            if row is None:
                return None
            names = _names(session, [row.saved_by] if row.saved_by else [])
            return {**_version_row(row, names), "manifest": row.manifest}

    def check_manifest(
        self, text: str, registry: Any = None, user_id: Optional[str] = None
    ) -> ManifestCheck:
        """The check a save runs, plus a note when the id is not stored yet.

        CheckUnavailable when agent-serve cannot be asked."""
        check = check_operator_manifest(text, registry, user_id)
        if check.ok and check.id and not self._stored(check.id):
            check.notes.append(NEW_AGENT_NOTE)
        return check

    def save_manifest(
        self,
        agent_id: str,
        text: str,
        user: Any,
        via: Optional[str],
        registry: Any = None,
        base: Optional[str] = None,
        opened: Optional[datetime] = None,
    ) -> Tuple[Dict[str, Any], bool]:
        """Check, then store, ``text`` under ``agent_id`` for ``user``; (row with
        the check's notes, created). Every save path calls this.

        ``base``, the agent this one was started from, is recorded as
        ``forked_from`` on create and ignored on replace. ``opened`` is the
        ``updated_at`` the caller read: a replace of a row saved since is refused.

        ManifestRefused carries the first refusal, CheckUnavailable a check that
        could not run, IntegrityError another create of the same id first,
        StaleEdit a save over a change made after ``opened``.
        """
        user_id = str(user.user_id)
        if base is not None and not self._stored(agent_id):
            if base != STARTER_SOURCE and not (
                base.startswith(CUSTOM_AGENT_ID_PREFIX) and self._stored(base)
            ):
                raise ManifestRefused(
                    f"Its base {base} is neither {STARTER_SOURCE} nor a saved "
                    "custom agent."
                )
        check = self.check_manifest(text, registry, user_id)
        if not check.ok:
            raise ManifestRefused(check.refusals[0])
        if check.id != agent_id:
            raise ManifestRefused(f"Its id is {check.id}, not {agent_id}.")
        row, created = self.put_manifest(agent_id, text, user_id, via, base, opened)
        return {**row, "notes": check.notes}, created

    def put_manifest(
        self,
        agent_id: str,
        text: str,
        changed_by: Optional[str] = None,
        via: Optional[str] = None,
        base: Optional[str] = None,
        opened: Optional[datetime] = None,
    ) -> Tuple[Dict[str, Any], bool]:
        """Store a manifest under ``agent_id``; (row, created). A create also
        writes the agent's workflow at assist, in the same transaction, and
        records ``base`` as ``forked_from``; a replace leaves whatever tier a
        person gave it, and is StaleEdit when the row changed after ``opened``."""
        db_manager = get_db_manager()
        with db_manager.session_scope() as session:
            # Locked, so no save lands between the comparison and this write.
            agent = (
                session.query(CustomAgent)
                .filter_by(id=agent_id)
                .with_for_update()
                .one_or_none()
            )
            created = agent is None
            if created and opened is not None:
                raise StaleEdit(f"{agent_id} was deleted after you opened it.")
            if not created and opened is not None:
                if agent.updated_at != _naive_utc(opened):
                    who = _savers(session, [agent_id]).get(agent_id)
                    when = agent.updated_at.isoformat(timespec="seconds") + "Z"
                    by = f" by {who[0]}" + (f" ({who[1]})" if who[1] else "")
                    raise StaleEdit(
                        f"{agent_id} was saved{by if who else ''} at {when}, after "
                        "you opened it. Reopen it to see that change, then save again."
                    )
            before = None if created else agent.manifest
            # The same file again writes nothing: no version, no audit entry, no new updated_at.
            if before == text:
                return (
                    _manifest_row(agent, _savers(session, [agent_id]).get(agent_id)),
                    False,
                )
            # Past the highest number ever stored for this id, so a re-save after
            # a delete keeps counting. Two creates of one id collide on the key.
            number = (
                session.query(func.max(CustomAgentVersion.version))
                .filter(CustomAgentVersion.agent_id == agent_id)
                .scalar()
                or 0
            ) + 1
            if created:
                # First, before any insert or trail append: the ceiling row is
                # locked before the trail, the order every ceiling write takes.
                if changed_by:
                    _start_at_assist(session, agent_id, changed_by)
                agent = CustomAgent(id=agent_id, manifest=text, forked_from=base)
                principals.ensure_agent(
                    session, agent_id, agent_id.removeprefix(CUSTOM_AGENT_ID_PREFIX)
                )
                session.add(agent)
            agent.manifest = text
            _audit_manifest(
                session,
                agent_id,
                "create" if created else "update",
                before,
                text,
                changed_by,
                via,
            )
            agent.version = number
            session.flush()
            # A trigger sets updated_at on update; return what is stored, the token
            # a later save sends, and the version's save time, so it names this one.
            session.refresh(agent, ["updated_at"])
            session.add(
                CustomAgentVersion(
                    agent_id=agent_id,
                    version=agent.version,
                    manifest=text,
                    saved_at=agent.updated_at,
                    saved_by=changed_by,
                    saved_via=via,
                )
            )
            session.flush()
            saved = _savers(session, [agent_id]).get(agent_id)
            return _manifest_row(agent, saved), created

    def starter_manifest(self) -> Dict[str, str]:
        """investigate's plugin file as an operator's starting point: its id line
        set to the first free ``custom-investigate[-n]`` and its roles block cut,
        comments kept. Stores nothing."""
        text = STARTER_FILE.read_text(encoding="utf-8")
        new_id = _first_free(STARTER_SOURCE, lambda one: not self._stored(one))
        if new_id is None:
            raise RuntimeError(f"no free id for a copy of {STARTER_SOURCE}")
        text = _ID_LINE.sub(f"id: {new_id}", text, count=1)
        text = _ROLES_BLOCK.sub("", text).rstrip() + "\n"
        return {"id": new_id, "manifest": text}

    def _stored(self, agent_id: str) -> bool:
        with get_db_manager().session_scope() as session:
            return session.get(CustomAgent, agent_id) is not None

    def delete_agent(self, agent_id: str, changed_by: Optional[str] = None) -> bool:
        db_manager = get_db_manager()
        with db_manager.session_scope() as session:
            # The row before the trail, the order a save takes them in, so the two can't deadlock.
            agent = (
                session.query(CustomAgent)
                .filter_by(id=agent_id)
                .with_for_update()
                .one_or_none()
            )
            if not agent:
                return False
            _audit_manifest(
                session, agent_id, "delete", agent.manifest, None, changed_by
            )
            # The principal outlives the agent, so old records still name it.
            principals.mark_deleted(session, principals.agent_principal_id(agent_id))
            session.delete(agent)
            return True


async def start_try(
    text: str,
    case_id: Optional[str],
    finding_id: Optional[str],
    registry: Any,
    workflows: Any,
    triggered_by: str,
    principal: Any,
) -> str:
    """Start ``agent-try-<run_id>``: the unsaved manifest ``text`` on one open
    past case or alert (#5674); its run_id. The try route and MCP try_agent call
    this. StartRefused (with its HTTP status) for the target or the start,
    ManifestRefused for the manifest, CheckUnavailable when it can't be checked.
    """
    import asyncio

    from core.agents.operator_manifest import vet_manifest
    from core.workflows.start_case import (
        StartRefused,
        check_finding_open,
        check_named,
    )
    from core.workflows.workflows_service import AGENT_TRY_PREFIX

    if bool(case_id) == bool(finding_id):
        raise StartRefused(400, "Name one case_id or one finding_id to try it on")
    if case_id:
        check_named(case_id, False, open_only=True)
    else:
        from core.storage.database_data_service import DatabaseDataService

        if not DatabaseDataService().get_finding(finding_id):
            raise StartRefused(404, f"Finding {finding_id} not found")
        check_finding_open(finding_id)
    await asyncio.to_thread(vet_manifest, text, registry)
    result = await workflows.execute_workflow(
        AGENT_TRY_PREFIX,
        {"case_id": case_id} if case_id else {"finding_id": finding_id},
        triggered_by=triggered_by,
        principal=principal,
        trial_manifest=text,
    )
    if not result.get("success"):
        raise StartRefused(
            422 if result.get("refused") else 503,
            result.get("error") or "The try could not start",
        )
    return result["run_id"]


# A new agent's workflow entry, at assist: only a person widens what it does alone.
def _start_at_assist(session: Any, agent_id: str, changed_by: str) -> None:
    from core.response.ceiling import ASSIST, set_workflow_tier, workflow_entry
    from core.workflows.workflows_service import AGENT_RUN_PREFIX

    set_workflow_tier(
        f"{AGENT_RUN_PREFIX}{agent_id}",
        workflow_entry(ASSIST, None, None, changed_by),
        changed_by,
        # Assist never widens; a bar or cap left by an earlier agent of this id is kept.
        raises=False,
        keep_bar=True,
        keep_cap=True,
        session=session,
    )


def _manifest_row(
    row: CustomAgent, saved: Optional[Tuple[str, Optional[str]]] = None
) -> Dict[str, Any]:
    doc = read_manifest(row.manifest)
    return {
        "id": row.id,
        "description": str(doc.get("description") or ""),
        "needs": manifest_needs(doc),
        "skills": [str(s) for s in doc.get("skills") or [] if isinstance(s, str)],
        "manifest": row.manifest,
        "forked_from": row.forked_from,
        "saved_by": saved[0] if saved else None,
        "saved_via": saved[1] if saved else None,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "version": row.version,
    }


def _version_row(row: CustomAgentVersion, names: Dict[str, str]) -> Dict[str, Any]:
    return {
        "agent_id": row.agent_id,
        "version": row.version,
        "saved_at": row.saved_at,
        "saved_by": names.get(row.saved_by, row.saved_by) if row.saved_by else None,
        "saved_via": row.saved_via if row.saved_via in VIAS else None,
    }
