"""INTENT.md's ``tools`` section (#5811): its parser and its label.

Apart from :mod:`core.intent` because the rules reach the bindings and the
ceiling, which ``core.intent`` must not import: ``core.ingestion`` reaches it
through ``core.sources``, and they reach ``core.federation`` (import-linter).
The applier hands :func:`tools_parser` to ``parse_intent_strict``.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Mapping

from core.integrations import bindings
from core.intent import (
    TOOL_ENTRY_KEYS,
    TOOLS,
    IntentRejected,
    tool_key,
    tool_of_key,
)
from core.response.effect_classes import EFFECT_CLASSES, loosens

_SHA256 = re.compile(r"[0-9a-f]{64}")


def tools_parser(
    remote: Iterable[str], own: Iterable[str]
) -> Callable[[Any, Dict[str, int], str], Dict[str, Dict[str, Any]]]:
    """:func:`parse_tools` for ``parse_intent_strict``, with ``remote`` (the
    remote servers) and ``own`` (``own_tool_names()``) bound."""
    remote, own = frozenset(remote), frozenset(own)
    return lambda section, lines, name: parse_tools(section, lines, name, remote, own)


def parse_tools(
    section: Any, lines: Dict[str, int], name: str, remote: frozenset, own: frozenset
) -> Dict[str, Dict[str, Any]]:
    """``{"tools.<server>.<tool>": {"class", "binding"?, "definition_hash"?}}``,
    or :class:`IntentRejected`.

    ``class`` is an effect class. ``binding`` is the ``PUT`` route's shape,
    checked by the route's own rules and carried in its stored form (``{}``
    binds nothing; left out or null, the shipped binding). ``definition_hash`` is
    required on a tool of a remote server and refused on any other. Vigil's own
    tools take no class.
    """
    if section is None or section == {}:
        return {}
    if not isinstance(section, dict):
        raise IntentRejected(name, lines.get(TOOLS), "tools: not a mapping")
    out: Dict[str, Dict[str, Any]] = {}
    seen: Dict[str, str] = {}  # catalogue name -> key: a_b.c and a.b_c are one tool
    for server, tools in section.items():
        at = lines.get(f"{TOOLS}.{server}")
        if not isinstance(server, str) or not server:
            raise IntentRejected(name, at, f"tools: {server!r} is not a server name")
        if server == bindings.VIGIL:
            raise IntentRejected(
                name, at, "tools.vigil: Vigil's own tools take no class"
            )
        if not isinstance(tools, dict):
            raise IntentRejected(name, at, f"tools.{server}: not a mapping of tools")
        for tool, entry in tools.items():
            key = tool_key(server, str(tool))
            at = lines.get(key)
            catalogue = bindings.catalogue_name(server, str(tool))
            if catalogue in own:
                raise IntentRejected(
                    name, at, f"{key}: {catalogue} is Vigil's own and takes no class"
                )
            if catalogue in seen:
                raise IntentRejected(
                    name, at, f"{key}: names {catalogue}, as {seen[catalogue]} does"
                )
            seen[catalogue] = key
            if not isinstance(entry, dict):
                raise IntentRejected(
                    name,
                    at,
                    f"{key}: not a mapping of class, binding and definition_hash",
                )
            for inner in entry:
                if inner not in TOOL_ENTRY_KEYS:
                    raise IntentRejected(
                        name,
                        lines.get(f"{key}.{inner}", at),
                        f"unknown key {key}.{inner}",
                    )
            if "class" not in entry:
                raise IntentRejected(name, at, f"{key}: class is required")
            if entry["class"] not in EFFECT_CLASSES:
                raise IntentRejected(
                    name,
                    lines.get(f"{key}.class", at),
                    f"{key}.class: {entry['class']!r} is not one of {', '.join(EFFECT_CLASSES)}",
                )
            # Left out, or null, the binding is the shipped one: a declared tool
            # spells its whole role, so a console binding is a widening.
            parsed: Dict[str, Any] = {"class": entry["class"], "binding": None}
            raw = entry.get("binding")
            if raw is not None:
                try:
                    parsed["binding"] = bindings.requested_binding(
                        catalogue, bindings.binding_body(raw), server, {}
                    )
                except ValueError as exc:  # InvalidBinding, or a malformed part
                    where = lines.get(f"{key}.binding", at)
                    raise IntentRejected(name, where, f"{key}.binding: {exc}") from exc
            digest = entry.get("definition_hash")
            where = lines.get(f"{key}.definition_hash", at)
            if server in remote:
                if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
                    raise IntentRejected(
                        name,
                        where,
                        f"{key}.definition_hash: a tool of remote server {server} "
                        "needs its definition's 64-hex SHA-256",
                    )
                parsed["definition_hash"] = digest
            elif "definition_hash" in entry:
                raise IntentRejected(
                    name,
                    where,
                    f"{key}.definition_hash: {server} is not a remote server; only a "
                    "remote server's tool is pinned",
                )
            out[key] = parsed
    return out


def tool_label(key: str, want: Mapping[str, Any], have: Mapping[str, Any]) -> str:
    """The one comparison of a tool entry, over the parts both name.

    ``want`` is what would be applied (a declared entry, or a console change);
    ``have`` what holds (the stored class row as effective class, binding and
    pinned hash, or the declared entry). A first class or a looser one, a
    binding that binds something (``binding_loosens``) and a different pin each
    loosen; the entry loosens if any part does.
    """
    server, tool = tool_of_key(key)
    parts: List[str] = []
    if "class" in want and "class" in have:
        a, b = want["class"], have["class"]
        parts.append("same" if a == b else "loosen" if loosens(b, a) else "tighten")
    if "binding" in want and "binding" in have:
        a, b = want["binding"], have["binding"]
        name = bindings.catalogue_name(server, tool)
        parts.append(
            "same"
            if a == b
            else "loosen" if bindings.binding_loosens(name, a) else "tighten"
        )
    if "definition_hash" in want and "definition_hash" in have:
        same = want["definition_hash"] == have["definition_hash"]
        parts.append("same" if same else "loosen")
    if "loosen" in parts:
        return "loosen"
    return "tighten" if "tighten" in parts else "same"
