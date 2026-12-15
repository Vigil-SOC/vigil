"""A Vigil tool's input schema as the agent checks a call against it (#6290).

Vigil's tools are Python functions with fixed keywords, so the top level is
closed: an unknown key is caught by the agent's check, dropped and named, rather
than reaching the handler as a TypeError. Only the agent's view: outside
``/mcp`` callers keep the frozen schemas as declared.
"""

from __future__ import annotations

import copy
from typing import Any, Dict


def closed(schema: Dict[str, Any], blank_enums: bool = False) -> Dict[str, Any]:
    """A copy of ``schema`` closed at the top level; an empty one is left as it is.

    ``blank_enums``: ``""`` on an optional string enum goes through as sent
    (#5683), for handlers that read it as unset. Not for ``/mcp`` tools, whose
    Literal arguments refuse it.
    """
    if not schema or schema.get("type", "object") != "object":
        return schema
    out = copy.deepcopy(schema)
    out.setdefault("additionalProperties", False)
    if not blank_enums:
        return out
    required = set(out.get("required") or [])
    for name, prop in (out.get("properties") or {}).items():
        allowed = prop.get("enum") if isinstance(prop, dict) else None
        # A string enum only: "" on a number's enum would still fail its type.
        if (
            name not in required
            and isinstance(allowed, list)
            and all(isinstance(a, str) for a in allowed)
            and "" not in allowed
        ):
            prop["enum"] = [*allowed, ""]
    return out
