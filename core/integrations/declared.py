"""Declared shipped integrations (#5812): ``integrations/<id>.md`` in the declared directory.

The single home of a declared integration: the strict parser, the
``integrations.applied`` row the daemon writes, what waits for a person, the
apply (shared by the daemon and the accept), the accept, the console's 409 and
the view. Secrets never appear in a file: the descriptor names them, and they
stay in Settings or the environment.

Each file's YAML front matter holds only these keys; the body is for people:

- ``enabled`` (true/false, required): the integration's switch and its MCP
  servers' switches;
- ``fields``: non-secret field name -> value. When present the mapping
  replaces the integration's saved settings (stored secrets are kept); when
  absent the settings are left as they are;
- ``instance_of``: required on an instance id (#5353), refused elsewhere.

A catalogue server with no descriptor takes ``enabled`` alone. Only files whose
hash changed are considered on a poll. One that moves where a set credential
goes (:func:`destination_moved`) waits for a person holding
``integrations.install``; the rest applies. A removed file leaves its
integration as it is, and unmanaged.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

from core.frontmatter import (
    FrontmatterError,
    frontmatter_alias_line,
    frontmatter_anchor_line,
    frontmatter_node,
    split_frontmatter,
)
from core.intent import IntentRejected
from core.time import utcnow

logger = logging.getLogger(__name__)

INTEGRATIONS_APPLIED_KEY = "integrations.applied"
INTEGRATIONS_DIR_NAME = "integrations"
DESCRIPTION = "Declared integrations/ revision applied by the daemon"
# The ceiling on one revision. Constants on purpose: no setting, no env var.
MAX_INTEGRATIONS_BYTES = 256 * 1024
MAX_INTEGRATIONS_FILES = 128
KEYS = ("enabled", "fields", "instance_of")
# The shared proxy block's non-secret fields (clients/web integrationSchema.ts).
PROXY_FIELDS = ("proxy_type", "proxy_host", "proxy_port", "proxy_username")
NOT_COPIED = "created from the declared directory"
# skipped[<id>] while a person's accept is being applied; only then does the
# accept stand in for the move test, so a later file with the same bytes asks again.
ACCEPTED_APPLYING = "accepted; being applied"
NOTHING_DECLARED = "Nothing is declared: VIGIL_INTENT_DIR is not set"

IntegrationRejected = IntentRejected  # file, line, reason


class IntegrationsRefused(Exception):
    """An accept that cannot apply: ``status_code`` and ``detail`` for the route."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


# --- Ids and fields ----------------------------------------------------------


def _catalogue_only() -> frozenset[str]:
    """Catalogue servers no descriptor owns: they take ``enabled`` alone."""
    from core.integrations._base.descriptor import iter_descriptors
    from core.sources import catalogue_names

    owned = {d.id for d in iter_descriptors()}
    owned |= {s for d in iter_descriptors() for s in d.mcp_server_names}
    return catalogue_names() - owned


def kind_of(integration_id: str) -> Tuple[Optional[str], Optional[str]]:
    """``(kind, None)`` with kind ``descriptor``, ``instance`` or ``catalogue``,
    or ``(None, why it cannot be declared)``."""
    from core.audit.feed import INTEGRATION_ID as AUDIT_FEED
    from core.integrations._base.descriptor import get_descriptor
    from core.integrations.integration_bridge_service import base_of
    from core.sources import INTEGRATION_PREFIX

    if integration_id == AUDIT_FEED:
        return None, f"{integration_id} is the audit feed; it has its own route"
    if integration_id.startswith(INTEGRATION_PREFIX):
        return None, "a declared source is spelled in sources/, not integrations/"
    if integration_id == "loglm":
        # its descriptor is display data only; the switch is finding intake, set in Settings
        return None, "loglm's switch is its finding intake; switch it in Settings"
    if get_descriptor(integration_id) is not None:
        return "descriptor", None
    if base_of(integration_id):
        return "instance", None
    if integration_id in _catalogue_only():
        return "catalogue", None
    from core.integrations._base.descriptor import iter_descriptors

    for d in iter_descriptors():
        if integration_id in d.mcp_server_names:
            return (
                None,
                f"{integration_id} is {d.id}'s server: declare integrations/{d.id}.md",
            )
    return (
        None,
        f"{integration_id!r} is not a shipped integration, instance or catalogue server",
    )


def declarable_fields(integration_id: str) -> Tuple[Dict[str, bool], str]:
    """Field -> secret for a descriptor id or an instance (its base's), and
    the id whose descriptor names them."""
    from core.integrations._base.descriptor import get_descriptor
    from core.integrations.integration_bridge_service import base_of
    from core.integrations.integration_secrets import PROXY_SUPPORTED, secret_fields_for

    base = base_of(integration_id) or integration_id
    descriptor = get_descriptor(base)
    fields = {f.name: f.secret for f in (descriptor.fields if descriptor else ())}
    if base in PROXY_SUPPORTED:
        fields.update({f: False for f in PROXY_FIELDS})
    for secret in secret_fields_for(integration_id):
        fields[secret] = True
    return fields, base


def servers_for(integration_id: str) -> Tuple[str, ...]:
    """The MCP servers whose switch follows the integration's ``enabled``."""
    from core.integrations.integration_bridge_service import IntegrationBridgeService

    if kind_of(integration_id)[0] == "catalogue":
        return (integration_id,)
    return IntegrationBridgeService.server_names_for(integration_id)


# --- Parser ------------------------------------------------------------------


def _mapping(node: Any) -> Dict[str, Tuple[Any, Any]]:
    if not isinstance(node, yaml.MappingNode):
        return {}
    return {str(k.value): (k, v) for k, v in node.value}


def parse_file(name: str, content: str) -> Dict[str, Any]:
    """One integration, or :class:`IntegrationRejected`. ``name`` is ``integrations/<id>.md``."""
    from core.integrations.integration_bridge_service import INSTANCE_OF, base_of

    integration_id = name.rsplit("/", 1)[-1][: -len(".md")]
    kind, refused = kind_of(integration_id)
    if refused:
        raise IntegrationRejected(name, 1, refused)
    try:
        front, offset = split_frontmatter(content)
    except FrontmatterError as exc:
        problem = getattr(exc.__cause__, "problem", None)
        raise IntegrationRejected(
            name, exc.line, f"invalid YAML: {problem}" if problem else str(exc)
        ) from exc
    if front is None:
        raise IntegrationRejected(name, 1, "no YAML front matter")
    # An anchor with no alias expands nothing, but is refused all the same.
    alias = frontmatter_alias_line(content) or frontmatter_anchor_line(content)
    if alias:
        raise IntegrationRejected(
            name, alias, "YAML anchors and aliases are not allowed"
        )
    root, first = frontmatter_node(content)

    def line(node: Any) -> int:
        return first + node.start_mark.line if node is not None else first

    def refuse_duplicates(node: Any) -> None:
        if isinstance(node, yaml.MappingNode):
            seen: set = set()
            for key_node, value_node in node.value:
                if key_node.value in seen:
                    raise IntegrationRejected(
                        name, line(key_node), f"duplicate key {key_node.value!r}"
                    )
                seen.add(key_node.value)
                refuse_duplicates(value_node)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                refuse_duplicates(child)

    refuse_duplicates(root)
    keys = _mapping(root)
    for key in front:
        if key not in KEYS:
            raise IntegrationRejected(
                name,
                line(keys.get(str(key), (None,))[0]),
                f"unknown key {key!r}; expected one of {', '.join(KEYS)}",
            )

    def at(key: str) -> int:
        return line(keys.get(key, (None, None))[0])

    lines: Dict[str, int] = {}
    if not isinstance(front.get("enabled"), bool):
        where = at("enabled") if "enabled" in front else first
        raise IntegrationRejected(name, where, "enabled must be true or false")
    lines["enabled"] = at("enabled")

    base = base_of(integration_id) if kind == "instance" else None
    if kind == "instance":
        if front.get(INSTANCE_OF) != base:
            where = at(INSTANCE_OF) if INSTANCE_OF in front else first
            raise IntegrationRejected(
                name, where, f"an instance id needs instance_of: {base}"
            )
        lines[INSTANCE_OF] = at(INSTANCE_OF)
    elif INSTANCE_OF in front:
        raise IntegrationRejected(
            name, at(INSTANCE_OF), f"{integration_id} is not an instance id"
        )

    fields: Optional[Dict[str, Any]] = None
    if "fields" in front:
        if kind == "catalogue":
            raise IntegrationRejected(
                name,
                at("fields"),
                f"{integration_id} has no settings fields; it takes enabled alone",
            )
        raw = front["fields"]
        if not isinstance(raw, dict):
            raise IntegrationRejected(name, at("fields"), "fields must be a mapping")
        known, owner = declarable_fields(integration_id)
        nodes = _mapping(keys["fields"][1])
        fields = {}
        for field, value in raw.items():
            where = line(nodes.get(str(field), (None,))[0])
            if not isinstance(field, str) or field not in known:
                raise IntegrationRejected(
                    name,
                    where,
                    f"unknown field {field!r}; {owner} declares "
                    f"{', '.join(f for f, s in known.items() if not s) or 'none'}",
                )
            if known[field]:
                raise IntegrationRejected(
                    name,
                    where,
                    f"{field} is a secret: set it in Settings or the environment, "
                    "never in the declared directory",
                )
            # A YAML date, binary or non-finite float would not store.
            if not isinstance(value, (str, int, float, bool)) or (
                isinstance(value, float) and not math.isfinite(value)
            ):
                raise IntegrationRejected(
                    name, where, f"{field} must be text, a number or true/false"
                )
            if owner == "http-push":
                from core.integrations.http_push.fields import field_refusal

                if why := field_refusal(field, value):
                    raise IntegrationRejected(name, where, f"{field} {why}")
            if owner == "sqs-relay":
                from core.integrations.sqs_relay.fields import (
                    field_refusal as relay_refusal,
                )

                if why := relay_refusal(field, value):
                    raise IntegrationRejected(name, where, f"{field} {why}")
            if owner in ("aws-security-hub", "aws-mcp", "amazon-security-lake"):
                from core.integrations._base import aws

                modes = (
                    aws.ROLE_MODES
                    if owner == "amazon-security-lake"
                    else aws.AUTH_MODES
                )
                if why := aws.field_refusal(field, value, modes):
                    raise IntegrationRejected(name, where, f"{field} {why}")
            if owner == "opensearch":
                from core.integrations.opensearch.descriptor import (
                    field_refusal as opensearch_refusal,
                )

                if why := opensearch_refusal(field, value):
                    raise IntegrationRejected(name, where, f"{field} {why}")
            if owner == "jira":
                from core.integrations.jira.resolution_map import (
                    field_refusal as jira_refusal,
                )

                if why := jira_refusal(field, value):
                    raise IntegrationRejected(name, where, f"{field} {why}")
            fields[field] = value
            lines[f"fields.{field}"] = where
        if owner in (
            "sqs-relay",
            "aws-security-hub",
            "aws-mcp",
            "amazon-security-lake",
            "opensearch",
        ):
            from core.integrations._base.aws import role_refusal

            if why := role_refusal(fields):
                raise IntegrationRejected(
                    name, lines.get("fields.external_id", first), why
                )

    return {
        "id": integration_id,
        "kind": kind,
        "file": name,
        "line": first,
        "lines": lines,
        "enabled": front["enabled"],
        "fields": fields,
        "instance_of": base,
        "body": content[offset:].strip(),
        "hash": hashlib.sha256(content.encode("utf-8")).hexdigest(),
    }


def parse_integrations(files: Sequence[Tuple[str, str]]) -> Dict[str, Dict[str, Any]]:
    """Id -> declaration of one revision, or :class:`IntegrationRejected` for all of it."""
    if len(files) > MAX_INTEGRATIONS_FILES:
        raise IntegrationRejected(
            INTEGRATIONS_DIR_NAME,
            1,
            f"{len(files)} files is over the ceiling of {MAX_INTEGRATIONS_FILES}",
        )
    size = sum(len(text.encode("utf-8")) for _, text in files)
    if size > MAX_INTEGRATIONS_BYTES:
        raise IntegrationRejected(
            INTEGRATIONS_DIR_NAME,
            1,
            f"{size} bytes is over the ceiling of {MAX_INTEGRATIONS_BYTES} bytes",
        )
    out: Dict[str, Dict[str, Any]] = {}
    for name, text in files:
        decl = parse_file(name, text)
        out[decl["id"]] = decl
    return out


# --- The applied row ---------------------------------------------------------

_APPLIED_TTL_SECONDS = 10.0
_applied_cache: Tuple[float, Dict[str, Any]] = (float("-inf"), {})


def applied_integrations(*, fresh: bool = False) -> Dict[str, Any]:
    """The ``integrations.applied`` row through a short cache; ``{}`` when absent."""
    global _applied_cache
    now = time.monotonic()
    at, value = _applied_cache
    if fresh or now - at >= _APPLIED_TTL_SECONDS:
        try:
            from core.storage.config_service import get_config_service

            row = get_config_service().read_system_config(INTEGRATIONS_APPLIED_KEY)
            value = row if isinstance(row, dict) else {}
        except Exception as exc:  # noqa: BLE001
            logger.debug("integrations.applied not read; keeping last: %s", exc)
        _applied_cache = (now, value)
    return value


def update_applied(change, actor: str) -> Dict[str, Any]:
    """``integrations.applied`` read, changed and written under the row lock."""
    from core.sources import update_row

    updated = update_row(INTEGRATIONS_APPLIED_KEY, DESCRIPTION, change, actor)
    applied_integrations(fresh=True)
    return updated


def managed(row: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, Any]]:
    """Id -> declaration, for the files of the applied revision; ``{}`` with no directory."""
    row = applied_integrations(fresh=True) if row is None else row
    return (row.get("integrations") or {}) if row.get("directory") else {}


# --- What waits, and the apply -----------------------------------------------


def credential_set(integration_id: str) -> bool:
    """A credential of the integration is set: stored, or in the environment."""
    from core.integrations.integration_secrets import secret_fields_for
    from core.secrets import get_secret

    return any(
        get_secret(key) or os.environ.get(key)
        for key in secret_fields_for(integration_id).values()
    )


def _stored(integration_id: str) -> Optional[Dict[str, Any]]:
    from core.storage.config_service import get_config_service

    return get_config_service().get_integration_config(integration_id)


def new_config(
    decl: Dict[str, Any], current: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    """The settings the file asks for: its ``fields``, or the saved ones when it
    names none; an instance keeps its ``instance_of``."""
    from core.integrations.integration_bridge_service import INSTANCE_OF

    config = (
        dict(decl["fields"])
        if decl.get("fields") is not None
        else dict((current or {}).get("config") or {})
    )
    if decl.get("instance_of"):
        config[INSTANCE_OF] = decl["instance_of"]
    return config


def _base_tools(base: str) -> Optional[List[str]]:
    """The base server's tool names as this process last listed them, or None."""
    from core.integrations.integration_bridge_service import launched_server
    from core.integrations.mcp.client import process_mcp_client
    from core.integrations.mcp.registry import _cached_tools

    server = launched_server(base) or base
    tools = (getattr(process_mcp_client(), "tools_cache", None) or {}).get(server)
    if tools is None:
        tools = _cached_tools().get(server)
    return None if tools is None else [t["name"] for t in tools if t.get("name")]


def instance_problem(
    decl: Dict[str, Any], current: Optional[Dict[str, Any]]
) -> Optional[str]:
    """Why an instance file cannot be applied now, by the checks a console
    creation makes; None for anything else, or an instance already saved."""
    from core.integrations.integration_bridge_service import instance_refusal, instances
    from core.sources import applied_sources

    base = decl.get("instance_of")
    if not base:
        return None
    saved = instances()
    if decl["id"] in saved:
        return None
    if current is not None:
        return f"{decl['id']} is taken: an integration has this id"
    return instance_refusal(
        decl["id"],
        base,
        base_tools=_base_tools(base),
        taken=list(applied_sources().get("sources") or {}),
        other_instances=list(saved),
    )


def plan(
    decl: Dict[str, Any], accepted: Optional[str] = None
) -> Tuple[str, Optional[str]]:
    """``("apply" | "pending" | "skipped", why)`` for one considered file.
    ``accepted`` is the file hash a person accepted, which applies as it is."""
    from core.integrations.integration_secrets import destination_moved

    current = _stored(decl["id"])
    if problem := instance_problem(decl, current):
        return "skipped", problem
    config = new_config(decl, current)
    if (
        accepted != decl["hash"]
        and destination_moved(
            decl["id"], (current or {}).get("config") or {}, config, cleared=True
        )
        and credential_set(decl["id"])
    ):
        return "pending", (
            "it moves where a set credential goes; a person holding "
            "integrations.install accepts it, and the stored credentials are deleted"
        )
    return "apply", None


def apply(decl: Dict[str, Any], actor: str, reason: str, session) -> List[str]:
    """Write the file's settings and switches: the integration row through the
    config service, and each of its MCP servers' switches with a trail entry
    in ``session``. Returns the servers switched."""
    from core.integrations.mcp.service import MCPService
    from core.storage.config_service import ConfigService, write_config_audit

    integration_id = decl["id"]
    current = _stored(integration_id)
    if not ConfigService(user_id=actor).set_integration_config(
        integration_id=integration_id,
        config=new_config(decl, current),
        enabled=decl["enabled"],
        change_reason=reason,
    ):
        raise IntegrationsRefused(
            500, f"{integration_id}: its settings were not stored"
        )
    state = MCPService.enabled_state()
    switched = [
        s
        for s in servers_for(integration_id)
        if MCPService.is_server_enabled(s, state) != decl["enabled"]
    ]
    for server in switched:
        write_config_audit(
            session,
            config_type="mcp",
            config_key=f"mcp.server:{server}",
            action="update",
            old_value={"enabled": not decl["enabled"]},
            new_value={"enabled": decl["enabled"]},
            changed_by=actor,
            change_reason=reason,
        )
        state[server] = decl["enabled"]
    if switched:
        MCPService._save_enabled_state(MCPService, state, session)  # type: ignore[arg-type]
    return switched


def stored_credential_keys(integration_id: str) -> List[str]:
    """Credentials the encrypted store holds for the integration; a value the
    environment supplies is not the store's to delete."""
    from core.integrations.integration_secrets import secret_fields_for
    from core.secrets_manager import get_secrets_manager

    store = get_secrets_manager().write_backend
    return sorted(k for k in secret_fields_for(integration_id).values() if store.get(k))


# --- Accepting ---------------------------------------------------------------


def accept_integrations(
    ids: Sequence[str], revision: str, digest: str, user_id: str, who: str
) -> Dict[str, Any]:
    """A person's accept of pending files, checked again on the locked row.

    Under the row lock each one's stored credentials are deleted with a trail
    entry and the accept is recorded, as an accepted source URL move does.
    Then each file applies in its own transaction (the config service writes
    the trail itself, so it cannot run inside the locked one); one that fails
    stays skipped, and the daemon's next poll applies it as accepted.
    """
    from core.sources import SourcesRefused, delete_stored, record_credential_deletes

    wanted = sorted(set(ids))

    def change(current: Dict[str, Any], session) -> Tuple[Dict[str, Any], str]:
        if current.get("revision") != revision or current.get("hash") != digest:
            raise IntegrationsRefused(
                409,
                f"The applied integrations revision is now {current.get('revision')}; "
                "review it again",
            )
        pending = dict(current.get("pending") or {})
        if not wanted:
            raise IntegrationsRefused(409, "Name the integrations you reviewed")
        if not_pending := [i for i in wanted if i not in pending]:
            raise IntegrationsRefused(
                409, f"Not pending: {', '.join(not_pending)}; review them again"
            )
        decls = current.get("integrations") or {}
        for integration_id in wanted:
            if problem := instance_problem(
                decls[integration_id], _stored(integration_id)
            ):
                raise IntegrationsRefused(409, f"{integration_id}: {problem}")
        accepted = dict(current.get("accepted") or {})
        skipped = dict(current.get("skipped") or {})
        notes: List[str] = []
        doomed: List[str] = []
        for integration_id in wanted:
            keys = record_credential_deletes(
                session,
                integration_id,
                user_id,
                "declared destination moved",
                keys=stored_credential_keys(integration_id),
            )
            doomed += keys
            notes.append(f"{integration_id} ({len(keys)} credential(s) cleared)")
            pending.pop(integration_id)
            skipped[integration_id] = ACCEPTED_APPLYING
            accepted[integration_id] = {
                "hash": decls[integration_id]["hash"],
                "revision": revision,
                "by": user_id,
                "by_name": who,
                "at": utcnow().isoformat(),
            }
        reason = (
            f"integrations revision {revision}: accepted by {who}: {', '.join(notes)}"
        )
        delete_stored(doomed)  # last, after every trail entry is in
        return {
            **current,
            "pending": pending,
            "skipped": skipped,
            "accepted": accepted,
            "reason": reason,
        }, reason

    try:
        row = update_applied(change, user_id)
    except SourcesRefused as exc:  # delete_stored's refusal
        raise IntegrationsRefused(exc.status_code, exc.detail) from exc

    from core.storage.unit_of_work import unit_of_work

    decls = row.get("integrations") or {}
    done: Dict[str, Dict[str, Any]] = {}
    for integration_id in wanted:
        decl = decls[integration_id]
        # A newer file since the accept is the daemon's to consider, not this one's.
        now = (applied_integrations(fresh=True).get("integrations") or {}).get(
            integration_id
        ) or {}
        if now.get("hash") != decl["hash"]:
            continue
        is_new = bool(decl.get("instance_of")) and _stored(integration_id) is None
        try:
            with unit_of_work() as session:
                apply(decl, user_id, row.get("reason") or "accepted", session)
        except Exception:  # noqa: BLE001 - left skipped: the daemon applies it
            logger.exception("integrations: accepted %s not applied", integration_id)
            continue
        done[integration_id] = {"hash": decl["hash"], "new": is_new}

    def settle(current: Dict[str, Any], _s) -> Tuple[Optional[Dict[str, Any]], str]:
        skipped = dict(current.get("skipped") or {})
        applied = dict(current.get("applied") or {})
        created = dict(current.get("created") or {})
        for integration_id, d in done.items():
            if ((current.get("integrations") or {}).get(integration_id) or {}).get(
                "hash"
            ) != d["hash"]:
                continue  # a newer file since: the daemon considers it
            skipped.pop(integration_id, None)
            applied[integration_id] = d["hash"]
            if d["new"]:
                created[integration_id] = {
                    "not_copied": NOT_COPIED,
                    "at": utcnow().isoformat(),
                }
        reason = f"integrations revision {revision}: applied {', '.join(done) or 'none'} as accepted"
        return {
            **current,
            "skipped": skipped,
            "applied": applied,
            "created": created,
            "reason": reason,
        }, reason

    return update_applied(settle, user_id)


def accepted_hash(row: Dict[str, Any], integration_id: str) -> Optional[str]:
    """The file hash a person accepted and that is not applied yet, or None."""
    if (row.get("skipped") or {}).get(integration_id) != ACCEPTED_APPLYING:
        return None
    return ((row.get("accepted") or {}).get(integration_id) or {}).get("hash")


# --- The console's 409 -------------------------------------------------------


def _same(a: Any, b: Any) -> bool:
    return a == b or (a is not None and b is not None and str(a) == str(b))


def _where(decl: Dict[str, Any], key: str, row: Dict[str, Any]) -> str:
    return (
        f"{decl['file']}:{decl['lines'].get(key, decl['line'])} at revision "
        f"{row.get('revision') or 'unknown'}"
    )


def console_refusal(
    integration_id: str,
    asked: Dict[str, Any],
    asked_enabled: bool,
    stored: Optional[Dict[str, Any]],
    row: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Why a Settings save of one integration is refused in declared mode, or
    None. Switching on what the file switches off, or changing a field the
    file sets, is refused; a switch-off, a row re-sent unchanged, a field set
    back to the declared value and a secret always pass."""
    row = applied_integrations(fresh=True) if row is None else row
    decl = managed(row).get(integration_id)
    if decl is None:
        return None
    stored = stored or {}
    where = f" Change it in the declared directory {row['directory']}."
    if asked_enabled and not decl["enabled"] and not stored.get("enabled"):
        return (
            f"{integration_id} is managed by {_where(decl, 'enabled', row)}, which "
            f"declares enabled: false; it cannot be switched on here.{where}"
        )
    saved = stored.get("config") or {}
    for field, declared in (decl.get("fields") or {}).items():
        value = asked.get(field)
        if not _same(value, saved.get(field)) and not _same(value, declared):
            return (
                f"{integration_id}.{field} is managed by "
                f"{_where(decl, f'fields.{field}', row)} (declared "
                f"{declared!r}); it cannot be changed here.{where}"
            )
    return None


def server_refusal(server: str, currently_enabled: bool) -> Optional[str]:
    """Why switching ``server`` on is refused: its integration's file says off."""
    if currently_enabled:
        return None
    row = applied_integrations(fresh=True)
    for integration_id, decl in managed(row).items():
        if not decl["enabled"] and server in servers_for(integration_id):
            return (
                f"{server} belongs to {integration_id}, managed by "
                f"{_where(decl, 'enabled', row)}, which declares enabled: false; it "
                f"cannot be switched on here. Change it in the declared directory "
                f"{row['directory']}."
            )
    return None


# --- View --------------------------------------------------------------------


def _pending_change(decl: Dict[str, Any]) -> Dict[str, Any]:
    """What accepting a pending file alters, old against new, and the stored
    credentials it deletes. Field values are non-secret by construction."""
    current = _stored(decl["id"])
    saved = (current or {}).get("config") or {}
    asked = new_config(decl, current)
    changed = sorted(
        f for f in set(saved) | set(asked) if not _same(saved.get(f), asked.get(f))
    )
    return {
        "kind": "new" if current is None else "changed",
        "enabled_from": None if current is None else bool(current.get("enabled")),
        "enabled_to": decl["enabled"],
        "fields": [
            {"field": f, "from": saved.get(f), "to": asked.get(f)} for f in changed
        ],
        "credentials_deleted": stored_credential_keys(decl["id"]),
    }


def integrations_view(row: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """``GET /api/config/integrations/declared``. Never a credential value."""
    row = applied_integrations(fresh=True) if row is None else row
    directory = row.get("directory")
    base: Dict[str, Any] = {
        "directory": directory,
        "declared": bool(directory),
        "revision": row.get("revision"),
        "hash": row.get("hash"),
        "state": "none",
        "reason": NOTHING_DECLARED,
        "applied_at": row.get("applied_at"),
        "rejected": None,
        "integrations": [],
    }
    if not directory:
        from core.intent import declared_dir

        if declared_dir() is not None:
            base["reason"] = "Waiting for the daemon to apply the declared directory"
        return base
    base.update(
        state=row.get("state") or "none",
        reason=row.get("reason") or "",
        rejected=row.get("rejected"),
    )
    pending = row.get("pending") or {}
    skipped = row.get("skipped") or {}
    accepted = row.get("accepted") or {}
    created = row.get("created") or {}
    for integration_id, decl in sorted((row.get("integrations") or {}).items()):
        status = (
            "pending"
            if integration_id in pending
            else "skipped" if integration_id in skipped else "applied"
        )
        mine = accepted.get(integration_id)
        base["integrations"].append(
            {
                "id": integration_id,
                "file": decl.get("file"),
                "line": decl.get("line"),
                "enabled": decl.get("enabled"),
                "fields": decl.get("fields"),
                "instance_of": decl.get("instance_of"),
                "servers": list(servers_for(integration_id)),
                "status": status,
                "why": (pending.get(integration_id) or {}).get("why")
                or skipped.get(integration_id),
                "pending": _pending_change(decl) if status == "pending" else None,
                "not_copied": (created.get(integration_id) or {}).get("not_copied"),
                "accepted": (
                    {k: mine.get(k) for k in ("revision", "by_name", "at")}
                    if mine
                    else None
                ),
            }
        )
    return base
