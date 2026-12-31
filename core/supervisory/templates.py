"""The template rules a drafted call is built by, shared by the checks that draft
one: the run start fact read (:mod:`core.supervisory.checks.run_start`) and a
Phase's procedure (:mod:`core.supervisory.checks.procedures`).

A call's arguments are read leaf by leaf; a leaf equal (without case) to the
value of an opening entity key (``kind:value``) of one kind becomes
``"{value}"``, and every other leaf stays a constant.
"""

from __future__ import annotations

import json
from typing import Any

PLACEHOLDER = "{value}"


def leaves(value: Any, path: tuple = ()):
    """(path, value) for each scalar in a call's arguments."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaves(v, (*path, k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from leaves(v, (*path, i))
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        yield path, value


def set_at(args: Any, path: tuple, to: Any) -> Any:
    """``args`` with the leaf at ``path`` replaced by ``to``."""
    if not path:
        return to
    if isinstance(args, dict):
        return {
            k: set_at(v, path[1:], to) if k == path[0] else v for k, v in args.items()
        }
    return [set_at(v, path[1:], to) if i == path[0] else v for i, v in enumerate(args)]


def opening(keys: Any) -> dict[str, set[str]]:
    """Opening entity keys (``kind:value``) as lower-cased values per kind."""
    out: dict[str, set[str]] = {}
    for k in keys if isinstance(keys, list) else []:
        if isinstance(k, str) and ":" in k:
            kind, value = k.split(":", 1)
            out.setdefault(kind, set()).add(value.lower())
    return out


def arguments(call: dict[str, Any]) -> dict | None:
    """A call's arguments as an object, or None when they are not one."""
    try:
        args = json.loads(call.get("arguments") or "null")
    except ValueError:
        return None
    return args if isinstance(args, dict) else None


def match(run: dict[str, Any], kind: str):
    """The run's first call whose argument is an opening key's value of
    ``kind``: (call, argument path, arguments), or None."""
    values = opening(run["keys"]).get(kind, set())
    for call in run["calls"]:
        args = arguments(call)
        if args is None:
            continue
        for path, v in leaves(args):
            if str(v).lower() in values:
                return call, path, args
    return None


def served(call: dict[str, Any]) -> bool:
    if "class" in call:
        return call["class"] == "served"
    return call.get("ok") is True
