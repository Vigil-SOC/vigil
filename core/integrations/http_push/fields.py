"""The push source's field map and limits: one rule for the declared parse and the Settings save.

A path is dot-separated keys; a digit segment indexes a list
(``additional_data.src_ip``, ``metadata.agents.0``). Nothing else: no
wildcards, no expressions, no empty segments.
"""

from __future__ import annotations

import re
from typing import Any, Optional

# Map field -> where it lands on the contract-1 record.
PATH_FIELDS = {
    "id_path": "id",
    "time_path": "timestamp",
    "title_path": "title",
    "description_path": "description",
    "severity_path": "severity",
    "agents_path": "agents",
    "users_path": "users",
    "src_ips_path": "src_ips",
    "hostnames_path": "hostnames",
}
SEVERITIES = ("low", "medium", "high", "critical")
PATH_MAX = 256
# A segment is any run of characters but the dot and whitespace.
_SEGMENT = re.compile(r"[^.\s]+")
PATH_RULE = (
    "dot-separated keys, a digit segment indexing a list "
    "(e.g. additional_data.src_ip or metadata.agents.0); no spaces or empty segments"
)


def field_refusal(field: str, value: Any) -> Optional[str]:
    """Why ``value`` cannot be saved in ``field``; None when it can (or is unset)."""
    if value is None or value == "":
        return None
    if field in PATH_FIELDS:
        if not isinstance(value, str) or len(value) > PATH_MAX:
            return f"must be a path of at most {PATH_MAX} characters"
        if not all(_SEGMENT.fullmatch(s) for s in value.split(".")):
            return f"is not a path: {PATH_RULE}"
    elif field == "max_per_hour":
        if isinstance(value, str) and value.strip().isdigit():
            value = int(value)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            return "must be a whole number of at least 1"
    elif field == "min_severity":
        if not isinstance(value, str) or value.lower() not in SEVERITIES:
            return f"must be one of {', '.join(SEVERITIES)}"
    return None


def resolve_path(body: Any, path: str) -> Any:
    """The value at ``path`` in ``body``; ``KeyError`` when it does not resolve."""
    node = body
    for seg in path.split("."):
        if isinstance(node, dict) and seg in node:
            node = node[seg]
        elif isinstance(node, list) and seg.isdigit() and int(seg) < len(node):
            node = node[int(seg)]
        else:
            raise KeyError(path)
    return node
