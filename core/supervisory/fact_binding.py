"""A ``facts.<tool>`` card's values, and why its binding save would refuse now (#6227).

The card's from and to values are the tool's stored binding (its class row's
``binding``) before and after, as canonical JSON; ``null`` is no stored binding,
the shipped one in force. Apply and undo write them through the class-row
binding save (``core.api.v1.autonomy_router.write_binding``).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from core.supervisory.store import FACTS

# (tool, value it should hold now, value to write) -> why the save refuses, or None.
BindingCheck = Callable[[str, str, str], "str | None"]


def tool_of(key: str) -> str:
    return key.removeprefix(FACTS)


def canonical(binding: dict | None) -> str:
    """One spelling per binding, so ``same_value`` and the resuggest hold match."""
    return json.dumps(binding, sort_keys=True, separators=(",", ":"))


def parse(value: str) -> dict | None:
    found = json.loads(value)
    if found is not None and not isinstance(found, dict):
        raise ValueError(f"{value} is not a binding")
    return found


def stored_now(session, tool: str) -> tuple[bool, str]:
    """Whether the tool has a class row, and its stored binding as canonical JSON."""
    from core.storage.models import ToolEffectClass

    row = session.get(ToolEffectClass, tool)
    return row is not None, canonical(row.binding if row is not None else None)


def refusal(
    session,
    user_id: str | None,
    tool: str,
    expected: str,
    value: str,
    listed: dict[str, str],
    applied: dict[str, Any],
    machine: bool = False,
) -> str | None:
    """Why writing ``value`` to ``tool``'s binding would be refused now, or None:
    the permission, a machine caller, a binding changed since the card, a tool
    with no class row, its server not connected, autonomy stopped, or INTENT.md."""
    from core.auth.permissions import missing_permission
    from core.integrations import bindings
    from core.response.ceiling import read_ceiling
    from core.response.config import managed_tool_key, managed_widening

    if user_id is not None and missing_permission(user_id, "ai_autonomy.write"):
        return "Binding a tool needs ai_autonomy.write"
    try:
        after = parse(value)
    except ValueError:
        return f"{value} is not a binding"
    loosens = bindings.binding_loosens(tool, after)
    if machine and loosens:
        return "A service account or API token cannot bind a tool to a capability"
    classified, now = stored_now(session, tool)
    if now != canonical(parse(expected)):
        return (
            f"{tool}'s binding changed since: it is not the one this change starts from"
        )
    if not classified:
        return f"{tool} has no class yet; classify it in Limits & autonomy first"
    server = (after or {}).get("server")
    if (after or {}).get("facts") and server not in set(listed.values()):
        return f"{server} is not connected; connect it to read facts from {tool}"
    if loosens:
        try:
            if read_ceiling().stopped:
                return "Stopped: resume first"
        except Exception:  # noqa: BLE001
            return "Could not read the autonomy ceiling"
    key = managed_tool_key(tool, listed.get(tool), applied)
    return (key and managed_widening(key, {"binding": after}, applied)) or None


def checker(
    user_id: str | None,
    listed: dict[str, str],
    applied: dict[str, Any],
    machine: bool = False,
) -> BindingCheck:
    """:func:`refusal` for one page read, as ``user_id`` would click."""
    from core.storage.unit_of_work import unit_of_work

    def check(tool: str, expected: str, value: str) -> str | None:
        with unit_of_work() as session:
            return refusal(
                session, user_id, tool, expected, value, listed, applied, machine
            )

    return check
